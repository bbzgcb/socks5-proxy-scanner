"""通过代理的本地 HLS 中继服务器：让播放器经代理拉取真实视频流。"""
from __future__ import annotations

import base64
import re
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import PurePosixPath
from urllib.parse import parse_qs, urljoin, urlsplit

from .tester import TesterError, fetch_follow

PLAYLIST_LIMIT = 4 * 1024 * 1024
MEDIA_LIMIT = 64 * 1024 * 1024
URI_ATTR = re.compile(r'URI="([^"]+)"')
KNOWN_EXTS = {
    ".m3u8", ".ts", ".m4s", ".mp4", ".m4a", ".aac", ".mp3", ".ac3",
    ".eac3", ".webvtt", ".vtt", ".jpg", ".jpeg", ".png", ".key",
}
CONTENT_TYPES = {
    ".m3u8": "application/vnd.apple.mpegurl",
    ".ts": "video/mp2t",
    ".m4s": "video/iso.segment",
    ".mp4": "video/mp4",
    ".m4a": "audio/mp4",
    ".aac": "audio/aac",
    ".key": "application/octet-stream",
}


def _encode_url(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


def _decode_url(token: str) -> str:
    padded = token + "=" * (-len(token) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8")
    except Exception:
        return ""


class RelayStats:
    def __init__(self):
        self.lock = threading.Lock()
        self.started = time.monotonic()
        self.first_media = 0.0
        self.total_bytes = 0
        self.media_requests = 0
        self.playlist_requests = 0
        self.failures = 0

    def add_media(self, size: int) -> None:
        with self.lock:
            if not self.first_media:
                self.first_media = time.monotonic()
            self.total_bytes += size
            self.media_requests += 1

    def add_playlist(self) -> None:
        with self.lock:
            self.playlist_requests += 1

    def add_failure(self) -> None:
        with self.lock:
            self.failures += 1

    def snapshot(self) -> dict:
        with self.lock:
            now = time.monotonic()
            base = self.first_media or self.started
            elapsed = max(now - base, 0.001)
            return {
                "elapsed": now - self.started,
                "media_kbps": self.total_bytes / 1024.0 / elapsed if self.first_media else 0.0,
                "total_bytes": self.total_bytes,
                "media_requests": self.media_requests,
                "playlist_requests": self.playlist_requests,
                "failures": self.failures,
            }


class _RelayHandler(BaseHTTPRequestHandler):
    server_version = "S5Relay/2.0"

    def log_message(self, fmt, *args):
        pass

    def _relay(self, head_only: bool = False) -> None:
        srv = self.server
        parts = urlsplit(self.path)
        expected = f"/{srv.token}/"
        if not parts.path.startswith(expected):
            self.send_error(404)
            return
        qs = parse_qs(parts.query)
        target = _decode_url(qs.get("u", [""])[0])
        scheme = urlsplit(target).scheme if target else ""
        if scheme not in ("http", "https"):
            self.send_error(400, "invalid target")
            return
        is_playlist_request = parts.path.endswith(".m3u8")
        range_header = self.headers.get("Range", "")
        request_headers = {"Range": range_header} if range_header else None
        try:
            result, final_url = fetch_follow(
                srv.proxy_type, srv.proxy_addr, target,
                timeout=srv.timeout,
                body_limit=PLAYLIST_LIMIT if is_playlist_request else MEDIA_LIMIT,
                request_headers=request_headers,
            )
        except TesterError as exc:
            srv.stats.add_failure()
            self._send_text(502, f"relay error: {exc}")
            return
        body = result.body
        content_type = result.headers.get("content-type", "").split(";")[0].strip()
        if body[:8192].lstrip().startswith(b"#EXTM3U"):
            srv.stats.add_playlist()
            text = body.decode("utf-8", errors="replace")
            rewritten = self._rewrite_playlist(text, final_url)
            payload = rewritten.encode("utf-8")
            self._send_bytes(200, payload, "application/vnd.apple.mpegurl", no_store=True, head_only=head_only)
            return
        srv.stats.add_media(len(body))
        if not content_type or content_type == "application/octet-stream":
            suffix = urlsplit(final_url).path.lower()
            for ext, ctype in CONTENT_TYPES.items():
                if suffix.endswith(ext):
                    content_type = ctype
                    break
            else:
                content_type = "application/octet-stream"
        extra = {}
        if result.status == 206 and result.headers.get("content-range"):
            extra["Content-Range"] = result.headers["content-range"]
        self._send_bytes(result.status if result.status in (200, 206) else result.status,
                         body, content_type, no_store=False, head_only=head_only, extra=extra)

    def _rewrite_playlist(self, text: str, base_url: str) -> str:
        srv = self.server
        out = []
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.startswith("#"):
                out.append(URI_ATTR.sub(
                    lambda m: 'URI="%s"' % self._local_url(urljoin(base_url, m.group(1))), line))
            else:
                out.append(self._local_url(urljoin(base_url, stripped)))
        return "\r\n".join(out) + "\r\n"

    def _local_url(self, target: str) -> str:
        srv = self.server
        # ffmpeg 的 HLS 解复用器只接受带已知扩展名的分片 URL，
        # 因此本地中继路径必须保留远端文件扩展名。
        path = urlsplit(target).path
        ext = PurePosixPath(path).suffix.lower()
        if ext not in KNOWN_EXTS:
            if "m3u8" in path.lower() or "m3u8" in urlsplit(target).query.lower():
                ext = ".m3u8"
            else:
                ext = ".ts"
        return f"http://127.0.0.1:{srv.server_address[1]}/{srv.token}/fetch{ext}?u={_encode_url(target)}"

    def _send_text(self, status: int, text: str) -> None:
        self._send_bytes(status, text.encode("utf-8", errors="replace"), "text/plain; charset=utf-8")

    def _send_bytes(self, status: int, body: bytes, content_type: str,
                    no_store: bool = False, head_only: bool = False, extra: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Connection", "close")
        if no_store:
            self.send_header("Cache-Control", "no-store")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if not head_only:
            try:
                self.wfile.write(body)
            except Exception:
                pass

    def do_GET(self):
        self._relay(False)

    def do_HEAD(self):
        self._relay(True)


class HlsRelay:
    def __init__(self, ptype: str, proxy_addr: str, playlist_url: str, timeout: float = 12.0):
        self.token = secrets.token_hex(8)
        self.stats = RelayStats()
        self.playlist_url = playlist_url
        self._server = ThreadingHTTPServer(("127.0.0.1", 0), _RelayHandler)
        self._server.daemon_threads = True
        self._server.token = self.token
        self._server.proxy_type = ptype
        self._server.proxy_addr = proxy_addr
        self._server.timeout = timeout
        self._server.stats = self.stats
        self._thread: threading.Thread | None = None

    def start(self) -> str:
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        port = self._server.server_address[1]
        return f"http://127.0.0.1:{port}/{self.token}/playlist.m3u8?u={_encode_url(self.playlist_url)}"

    def stop(self) -> None:
        try:
            self._server.shutdown()
        except Exception:
            pass
        try:
            self._server.server_close()
        except Exception:
            pass
