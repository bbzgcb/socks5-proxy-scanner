"""经代理建立隧道并独立校验目标 URL（状态码 + 播放列表内容）。"""
from __future__ import annotations

import gzip
import ipaddress
import socket
import ssl
import time
from dataclasses import dataclass
from urllib.parse import urlsplit, urljoin

USER_AGENT = "okhttp/3.8.1"
REDIRECT_CODES = {301, 302, 303, 307, 308}
SOCKS5_ERRORS = {
    1: "代理内部错误", 2: "规则不允许连接", 3: "网络不可达",
    4: "主机不可达", 5: "连接被拒绝", 6: "TTL 过期", 7: "命令不支持",
    8: "地址类型不支持",
}


class TesterError(Exception):
    pass


@dataclass
class FetchResult:
    status: int
    headers: dict
    body: bytes
    url: str
    code_note: str = ""
    elapsed_ms: float = 0.0


@dataclass
class ValidationResult:
    state: str
    note: str
    rtt_ms: float
    speed_kbps: float = 0.0
    segment_bytes: int = 0
    segments: int = 0


def _remaining(deadline: float) -> float:
    rem = deadline - time.monotonic()
    if rem <= 0:
        raise TesterError("超时")
    return rem


def _recv_some(sock: socket.socket, size: int, deadline: float) -> bytes:
    sock.settimeout(_remaining(deadline))
    return sock.recv(size)


def _recv_exact(sock: socket.socket, size: int, deadline: float) -> bytes:
    buf = b""
    while len(buf) < size:
        chunk = _recv_some(sock, size - len(buf), deadline)
        if not chunk:
            raise TesterError("连接被提前关闭")
        buf += chunk
    return buf


def _connect(host: str, port: int, deadline: float) -> socket.socket:
    try:
        sock = socket.create_connection((host, port), timeout=_remaining(deadline))
    except OSError as exc:
        raise TesterError(f"连接代理失败: {exc}") from exc
    sock.settimeout(_remaining(deadline))
    return sock


def _socks5_connect(proxy_host: str, proxy_port: int, host: str, port: int,
                    deadline: float) -> socket.socket:
    sock = _connect(proxy_host, proxy_port, deadline)
    try:
        sock.sendall(b"\x05\x01\x00")
        ver, method = _recv_exact(sock, 2, deadline)
        if ver != 5:
            raise TesterError("非 SOCKS5 响应")
        if method == 0xFF:
            raise TesterError("代理拒绝免认证方式")
        if method != 0:
            raise TesterError(f"代理要求认证方式 0x{method:02x}")
        try:
            ip = ipaddress.ip_address(host)
            atyp = 1 if ip.version == 4 else 4
            addr = ip.packed
        except ValueError:
            try:
                raw = host.encode("idna")
            except UnicodeError:
                raw = host.encode("utf-8")
            atyp = 3
            addr = bytes([len(raw)]) + raw
        sock.sendall(b"\x05\x01\x00" + bytes([atyp]) + addr + port.to_bytes(2, "big"))
        head = _recv_exact(sock, 4, deadline)
        if head[0] != 5:
            raise TesterError("SOCKS5 响应异常")
        if head[3] == 1:
            _recv_exact(sock, 4, deadline)
        elif head[3] == 4:
            _recv_exact(sock, 16, deadline)
        elif head[3] == 3:
            length = _recv_exact(sock, 1, deadline)[0]
            _recv_exact(sock, length, deadline)
        else:
            raise TesterError("SOCKS5 地址类型异常")
        _recv_exact(sock, 2, deadline)
        if head[1] != 0:
            raise TesterError(f"SOCKS5 隧道失败: {SOCKS5_ERRORS.get(head[1], head[1])}")
        return sock
    except Exception:
        sock.close()
        raise


def _socks4a_connect(proxy_host: str, proxy_port: int, host: str, port: int,
                     deadline: float) -> socket.socket:
    sock = _connect(proxy_host, proxy_port, deadline)
    try:
        try:
            raw_ip = ipaddress.IPv4Address(host).packed
            body = raw_ip + b"\x00"
        except ipaddress.AddressValueError:
            body = b"\x00\x00\x00\x01" + b"\x00" + host.encode("idna", errors="ignore") + b"\x00"
        sock.sendall(b"\x04\x01" + port.to_bytes(2, "big") + body)
        resp = _recv_exact(sock, 8, deadline)
        if resp[1] != 0x5A:
            raise TesterError(f"SOCKS4A 隧道失败: 0x{resp[1]:02x}")
        return sock
    except Exception:
        sock.close()
        raise


def _http_connect_tunnel(proxy_host: str, proxy_port: int, host: str, port: int,
                         deadline: float) -> socket.socket:
    sock = _connect(proxy_host, proxy_port, deadline)
    try:
        target = f"{host}:{port}"
        req = (f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n"
               f"Proxy-Connection: keep-alive\r\n\r\n").encode("ascii", "ignore")
        sock.sendall(req)
        head = b""
        while b"\r\n\r\n" not in head:
            chunk = _recv_some(sock, 4096, deadline)
            if not chunk:
                raise TesterError("HTTP 代理提前断开")
            head += chunk
            if len(head) > 65536:
                raise TesterError("HTTP 代理响应过大")
        status_line = head.split(b"\r\n", 1)[0].decode("latin1")
        parts = status_line.split()
        if len(parts) < 2 or parts[1] != "200":
            raise TesterError(f"HTTP 代理 CONNECT 失败: {status_line.strip()}")
        return sock
    except Exception:
        sock.close()
        raise


def _open_connection(ptype: str, proxy_host: str, proxy_port: int, host: str, port: int,
                     scheme: str, deadline: float) -> tuple[socket.socket, bool]:
    ptype = ptype.upper()
    if ptype == "HTTP" and scheme == "http":
        return _connect(proxy_host, proxy_port, deadline), False
    if ptype in ("SOCKS5", "SOCKS5H"):
        sock = _socks5_connect(proxy_host, proxy_port, host, port, deadline)
    elif ptype == "SOCKS4A":
        sock = _socks4a_connect(proxy_host, proxy_port, host, port, deadline)
    elif ptype in ("HTTP", "HTTPS"):
        sock = _http_connect_tunnel(proxy_host, proxy_port, host, port, deadline)
    else:
        raise TesterError(f"不支持的代理类型: {ptype}")
    if scheme == "https":
        # 仅做可用性探测，不校验证书，避免自签/异常证书造成误判。
        ctx = ssl._create_unverified_context()
        try:
            sock.settimeout(_remaining(deadline))
            sock = ctx.wrap_socket(sock, server_hostname=host)
            sock.settimeout(_remaining(deadline))
        except Exception as exc:
            sock.close()
            raise TesterError(f"TLS 握手失败: {exc}") from exc
    return sock, True


def _read_http_response(sock: socket.socket, deadline: float, body_limit: int = 262144) -> tuple[int, dict, bytes]:
    raw = b""
    ttfb = None
    while b"\r\n\r\n" not in raw:
        chunk = _recv_some(sock, 8192, deadline)
        if not chunk:
            raise TesterError("未收到完整响应头")
        if ttfb is None:
            ttfb = time.monotonic()
        raw += chunk
        if len(raw) > 262144:
            raise TesterError("响应头过大")
    head, _, rest = raw.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    try:
        parts = lines[0].decode("latin1").split()
        status = int(parts[1])
    except Exception as exc:
        raise TesterError(f"响应状态行无效: {lines[0][:80]!r}") from exc
    headers = {}
    for line in lines[1:]:
        if b":" in line:
            key, _, val = line.partition(b":")
            headers[key.decode("latin1").strip().lower()] = val.decode("latin1").strip()
    body = rest
    try:
        if headers.get("transfer-encoding", "").lower() == "chunked":
            body = _read_chunked(sock, rest, body_limit, deadline)
        elif "content-length" in headers:
            need = min(int(headers["content-length"]), body_limit)
            while len(body) < need:
                chunk = _recv_some(sock, 65536, deadline)
                if not chunk:
                    break
                body += chunk
            body = body[:need]
        else:
            while len(body) < body_limit:
                chunk = _recv_some(sock, 65536, deadline)
                if not chunk:
                    break
                body += chunk
    except (socket.timeout, TesterError):
        pass
    if headers.get("content-encoding", "").lower() == "gzip":
        try:
            body = gzip.decompress(body)
        except OSError:
            pass
    return status, headers, body


def _read_chunked(sock: socket.socket, buf: bytes, limit: int, deadline: float) -> bytes:
    body = b""
    while len(body) < limit:
        while b"\r\n" not in buf:
            buf += _recv_exact(sock, 1, deadline)
        line, _, buf = buf.partition(b"\r\n")
        try:
            size = int(line.split(b";")[0], 16)
        except ValueError:
            break
        if size == 0:
            break
        while len(buf) < size + 2:
            buf += _recv_exact(sock, size + 2 - len(buf), deadline)
        body += buf[:size]
        buf = buf[size + 2:]
    return body[:limit]


def fetch_via_proxy(ptype: str, proxy_addr: str, url: str, timeout: float = 10.0,
                    body_limit: int = 262144, request_headers: dict | None = None) -> FetchResult:
    deadline = time.monotonic() + timeout
    started = time.monotonic()
    proxy_host, _, proxy_port_text = proxy_addr.rpartition(":")
    try:
        proxy_port = int(proxy_port_text)
    except ValueError as exc:
        raise TesterError("代理地址格式错误") from exc
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise TesterError("URL 无效")
    scheme = parts.scheme
    host = parts.hostname
    port = parts.port or (443 if scheme == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    sock, tunneled = _open_connection(ptype, proxy_host, proxy_port, host, port, scheme, deadline)
    try:
        host_header = host
        if (scheme == "https" and port != 443) or (scheme == "http" and port != 80):
            host_header = f"{host}:{port}"
        target = url if (ptype.upper() == "HTTP" and scheme == "http") else path
        extra = ""
        for key, value in (request_headers or {}).items():
            if "\r" in key or "\n" in key or "\r" in value or "\n" in value:
                continue
            extra += f"{key}: {value}\r\n"
        request = (
            f"GET {target} HTTP/1.1\r\nHost: {host_header}\r\n"
            f"User-Agent: {USER_AGENT}\r\nAccept: */*\r\n"
            f"Accept-Encoding: identity\r\n{extra}Connection: close\r\n\r\n"
        ).encode("latin1")
        sock.sendall(request)
        status, headers, body = _read_http_response(sock, deadline, body_limit)
        return FetchResult(status=status, headers=headers, body=body, url=url,
                           elapsed_ms=(time.monotonic() - started) * 1000.0)
    except socket.timeout as exc:
        raise TesterError("请求超时") from exc
    except OSError as exc:
        raise TesterError(f"网络错误: {exc}") from exc
    finally:
        try:
            sock.close()
        except Exception:
            pass


def _fetch_follow(ptype: str, proxy_addr: str, url: str, timeout: float,
                  body_limit: int = 262144,
                  request_headers: dict | None = None) -> tuple[FetchResult, str]:
    deadline = time.monotonic() + timeout
    current = url
    for _ in range(5):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TesterError("请求超时")
        result = fetch_via_proxy(ptype, proxy_addr, current, remaining, body_limit, request_headers)
        location = result.headers.get("location", "")
        if result.status in REDIRECT_CODES and location:
            current = urljoin(current, location)
            continue
        return result, current
    raise TesterError("重定向次数过多")


def fetch_follow(ptype: str, proxy_addr: str, url: str, timeout: float,
                 body_limit: int = 262144, request_headers: dict | None = None) -> tuple[FetchResult, str]:
    return _fetch_follow(ptype, proxy_addr, url, timeout, body_limit, request_headers)


def _looks_like_hls(url: str, headers: dict, body: bytes) -> bool:
    if urlsplit(url).path.lower().endswith(".m3u8"):
        return True
    if "mpegurl" in headers.get("content-type", "").lower():
        return True
    return body[:1024].lstrip().startswith(b"#EXTM3U")


def _first_playlist_uri(body: bytes) -> str:
    try:
        text = body.decode("utf-8", errors="replace")
    except Exception:
        return ""
    for line in text.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            return line
    return ""


SEGMENT_LIMIT = 8 * 1024 * 1024


def _validate_segment(ptype: str, proxy_addr: str, playlist_url: str, body: bytes,
                      deadline: float) -> tuple[int, float, str]:
    """下载首个媒体分片，返回 (字节数, KB/s, 备注)。会穿透多级播放列表。"""
    current = urljoin(playlist_url, _first_playlist_uri(body))
    if not current:
        return 0, 0.0, "播放列表无媒体分片"
    for _ in range(3):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TesterError("分片下载超时")
        result, final_url = _fetch_follow(ptype, proxy_addr, current, remaining, SEGMENT_LIMIT)
        if not 200 <= result.status < 300:
            raise TesterError(f"分片 HTTP {result.status}")
        head = result.body[:512].lstrip().lower()
        if head.startswith(b"#extm3u"):
            uri = _first_playlist_uri(result.body)
            if not uri:
                return 0, 0.0, "播放列表无媒体分片"
            current = urljoin(final_url, uri)
            continue
        if head.startswith(b"<") or b"<html" in head:
            raise TesterError("分片返回网页而非媒体")
        expected = int(result.headers.get("content-length") or 0)
        if expected and len(result.body) < min(expected, SEGMENT_LIMIT) * 0.95:
            raise TesterError("分片下载不完整")
        size = len(result.body)
        elapsed = max(result.elapsed_ms / 1000.0, 0.001)
        speed = size / 1024.0 / elapsed
        return size, speed, ""
    raise TesterError("播放列表层级过深")


def validate_target(ptype: str, proxy_addr: str, url: str, timeout: float,
                    mode: str = "playlist") -> ValidationResult:
    """校验 URL 并测量真实分片下载速度，用于质量评估。"""
    started = time.monotonic()
    try:
        result, final_url = _fetch_follow(ptype, proxy_addr, url, timeout)
    except TesterError as exc:
        return ValidationResult("error", str(exc), (time.monotonic() - started) * 1000.0)
    rtt = (time.monotonic() - started) * 1000.0
    if not 200 <= result.status < 400:
        return ValidationResult("fail", f"HTTP {result.status}", rtt)
    if mode == "status":
        return ValidationResult("pass", "", rtt)
    if not _looks_like_hls(final_url, result.headers, result.body):
        return ValidationResult("fail", "内容不是播放列表", rtt)
    if b"#extm3u" not in result.body[:8192].lower():
        return ValidationResult("fail", "内容不是播放列表", rtt)
    try:
        seg_bytes, speed, note = _validate_segment(
            ptype, proxy_addr, final_url, result.body, started + timeout)
    except TesterError as exc:
        return ValidationResult("fail", f"分片不可用：{exc}", rtt)
    return ValidationResult("pass", note, rtt, speed_kbps=speed,
                            segment_bytes=seg_bytes, segments=1 if seg_bytes else 0)


def check_target(ptype: str, proxy_addr: str, url: str, timeout: float,
                 mode: str = "playlist") -> tuple[str, str, float]:
    result = validate_target(ptype, proxy_addr, url, timeout, mode)
    return result.state, result.note, result.rtt_ms
