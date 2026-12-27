"""proxy.exe 引擎的包装：配置生成、进程管理、输出解析、结果聚合。"""
from __future__ import annotations

import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

import yaml

EXAMPLE_URLS = [
    "http://live2.rxip.sc96655.com/live/emdy4k_8000.m3u8?E=1&U=1&A=1&K=1&P=1&S=1",
    "http://ott.mobaibox.com/PLTV/4/224/3221228732/index.m3u8",
    "http://iptv.cdn.ha.chinamobile.com/PLTV/88888888/224/3221227262/1.m3u8",
    "http://ott.fj.chinamobile.com/PLTV/88888888/224/3221226908/index.m3u8",
    "http://iptvrr.sh.chinamobile.com:6060/cms001/ch00000090990000001022/index.m3u8",
    "http://ottrrs.hl.chinamobile.com/PLTV/88888888/224/3221226559/index.m3u8",
    "http://hwottcdn.ln.chinamobile.com/PLTV/11/224/3221226731/index.m3u8",
    "http://zxrr.jx.chinamobile.com:8080/PLTV/88888910/224/3221226386/index.m3u8",
    "http://tvgslb.hn.chinamobile.com:8089/180000001001/00000000000000020000000000182562/1.m3u8",
    "http://cdnrrs.gz.chinamobile.com/PLTV/88888888/224/3221225777/1/01.m3u8?fmt=ts2hls",
]

REAL_IP_APIS = [
    "http://ip.3322.net/",
    "http://ifconfig.me/ip",
    "http://myip.ipip.net/",
]

IP_INFO_APIS = [{
    "url": "https://opendata.baidu.com/api.php?co=&resource_id=6006&oe=utf8&query={ip}",
    "code_key": "status",
    "expected_code": "0",
    "province_key": "data.0.location",
    "isp_key": "data.0.location",
}]

DURATION_UNITS_MS = {"ns": 1e-6, "µs": 1e-3, "us": 1e-3, "ms": 1.0, "s": 1000.0}

STATE_PENDING = "pending"
STATE_VALID = "valid"
STATE_SUSPECT = "suspect"
STATE_INVALID = "invalid"


@dataclass
class ProxyResult:
    addr: str
    ptype: str = "SOCKS5"
    url_ok: dict = field(default_factory=dict)      # url -> rtt_ms
    url_fail: dict = field(default_factory=dict)    # url -> attempts
    url_validate: dict = field(default_factory=dict)  # url -> pending/pass/fail/error/skip
    exit_ip: str = ""
    location: str = ""
    isp: str = ""
    state: str = STATE_PENDING
    note: str = ""
    best_rtt: float = 0.0
    last_url: str = ""
    speed_values: list = field(default_factory=list)  # 每次通过校验的分片下载速度 KB/s
    speed_kbps: float = 0.0
    segment_bytes: int = 0
    quality: float = -1.0

    @property
    def valid_urls(self) -> list:
        return [u for u in self.url_ok if self.url_validate.get(u) not in ("fail",)]


def find_engine(configured: str | None = None) -> str | None:
    candidates = []
    if configured:
        candidates.append(configured)
    here = Path(sys.executable).parent if getattr(sys, "frozen", False) else Path(__file__).resolve().parent.parent
    candidates.append(str(here / "proxy.exe"))
    if getattr(sys, "_MEIPASS", None):
        candidates.append(str(Path(sys._MEIPASS) / "proxy.exe"))
    candidates.append(str(Path.cwd() / "proxy.exe"))
    for c in candidates:
        if c and os.path.isfile(c):
            return c
    return None


def parse_duration(text: str) -> float:
    m = re.match(r"^\s*([0-9.]+)\s*(ns|µs|us|ms|s)?\s*$", text)
    if not m:
        return 0.0
    value = float(m.group(1))
    return value * DURATION_UNITS_MS.get(m.group(2) or "ms", 1.0)


def split_geo(raw: str) -> tuple[str, str]:
    raw = raw.strip()
    if not raw or raw == "未知":
        return "", ""
    tokens = raw.split()
    for k in range(1, len(tokens) // 2 + 1):
        if tokens[:k] == tokens[k:2 * k]:
            return " ".join(tokens[:k]), " ".join(tokens[2 * k:])
    if len(tokens) >= 2:
        return " ".join(tokens[:-1]), tokens[-1]
    return raw, ""


def parse_line(line: str) -> tuple[str, dict] | None:
    norm = line.replace("：", ":")
    if "成功" in norm and "可用" in norm and "代理:" in norm:
        m = re.search(r"可用(?P<ptype>\S+?)代理:\s*(?P<addr>\S+)", norm)
        if not m:
            return None
        payload = {"addr": m.group("addr"), "ptype": m.group("ptype")}
        tail = norm[m.end():]
        if "出口IP:" in tail:
            geo_part, _, url_part = tail.partition("成功访问:")
            exit_part = geo_part.split("出口IP:", 1)[1].strip()
            tokens = exit_part.split()
            if tokens:
                payload["exit_ip"] = tokens[0]
                payload["location"], payload["isp"] = split_geo(" ".join(tokens[1:]))
        else:
            _, _, url_part = tail.partition("成功访问:")
        url = ""
        duration = 0.0
        if url_part:
            url_part = url_part.strip()
            if "耗时:" in url_part:
                url, _, dur = url_part.rpartition("耗时:")
                duration = parse_duration(dur)
            else:
                url = url_part
            url = url.strip()
            if url:
                payload["url"] = url
        payload["rtt_ms"] = duration
        return "success", payload

    if "失败" in norm and "代理" in norm and "访问" in norm:
        m = re.search(
            r"失败:\s*(?P<ptype>\S+?)代理\s+(?P<addr>\S+)\s+访问\s+(?P<url>\S+)\s+失败[，,]?\s*尝试\s*(?P<attempts>\d+)\s*次后仍失败",
            norm,
        )
        if m:
            return "failure", {
                "addr": m.group("addr"),
                "ptype": m.group("ptype"),
                "url": m.group("url"),
                "attempts": int(m.group("attempts")),
            }

    m = re.search(r"代理\s+(?P<addr>\S+)\s+无法连接[，,]?跳过", norm)
    if m:
        return "failure", {"addr": m.group("addr"), "ptype": "", "url": "", "attempts": 0}

    return None


class ScanSession:
    """在 GUI 线程内使用的结果聚合器。"""

    def __init__(self, proxies: list[str], urls: list[str], ptype: str,
                 threshold: str, at_least: int, validate_mode: str):
        self.proxies = proxies
        self.urls = urls
        self.ptype = ptype
        self.threshold = threshold  # any / all / at_least
        self.at_least = at_least
        self.validate_mode = validate_mode  # playlist / status / off
        self.rows: dict[str, ProxyResult] = {}
        self.started_at = 0.0
        self.finished = False
        self.stopped = False

    def _row(self, addr: str, ptype: str = "") -> ProxyResult:
        row = self.rows.get(addr)
        if row is None:
            row = ProxyResult(addr=addr, ptype=ptype or self.ptype.upper())
            self.rows[addr] = row
        elif ptype and row.ptype != ptype:
            row.ptype = ptype
        return row

    def _threshold_met(self, count: int, total: int) -> bool:
        if self.threshold == "all":
            return total > 0 and count >= total
        if self.threshold == "at_least":
            return count >= max(1, min(self.at_least, total))
        return count >= 1

    def _apply_state(self, row: ProxyResult) -> bool:
        failed = [u for u in row.url_ok if row.url_validate.get(u) == "fail"]
        ok_count = len(row.url_ok) - len(failed)
        total = len(self.urls) or 1

        if ok_count and self._threshold_met(ok_count, total):
            row.state = STATE_VALID
            if failed and "校验" not in row.note:
                row.note = "部分 URL 校验未通过"
        elif len(row.url_ok) + len(row.url_fail) >= total:
            row.state = STATE_SUSPECT if failed else STATE_INVALID
            if not row.note:
                row.note = "未达到通过条件" if row.url_ok else "目标 URL 均不可达"
        else:
            row.state = STATE_PENDING
        self._recalc_quality(row)
        return row.state != STATE_PENDING

    def _recalc_quality(self, row: ProxyResult) -> None:
        """质量分：URL 通过率 + 实测分片速度 + 响应时延，0-100。"""
        if row.state == STATE_PENDING:
            row.quality = -1.0
            return
        if row.state == STATE_INVALID:
            row.quality = 0.0
            return
        total = max(1, len(self.urls))
        passed = len([u for u in row.url_ok if row.url_validate.get(u) != "fail"])
        ratio = passed / total
        latency = max(0.0, 1.0 - min(row.best_rtt or 5000.0, 5000.0) / 5000.0)
        if self.validate_mode == "playlist":
            speed_norm = min(1.0, math.log2(1.0 + max(row.speed_kbps, 0.0)) / math.log2(4097.0))
            score = 100.0 * (0.50 * ratio + 0.35 * speed_norm + 0.15 * latency)
        else:
            score = 100.0 * (0.75 * ratio + 0.25 * latency)
        if row.state == STATE_SUSPECT:
            score *= 0.6
        row.quality = round(max(0.0, min(100.0, score)), 1)

    def on_success(self, data: dict) -> ProxyResult:
        row = self._row(data["addr"], data.get("ptype", ""))
        url = data.get("url") or ""
        rtt = float(data.get("rtt_ms") or 0.0)
        if url:
            row.url_ok[url] = rtt
            is_http = url.lower().startswith(("http://", "https://"))
            row.url_validate.setdefault(
                url, "pending" if (self.validate_mode != "off" and is_http) else "skip")
        row.best_rtt = min([row.best_rtt, rtt] or [rtt]) if row.best_rtt else rtt
        row.last_url = url or row.last_url
        if data.get("exit_ip") and data["exit_ip"] != "未知":
            row.exit_ip = data["exit_ip"]
        if data.get("location"):
            row.location = data["location"]
        if data.get("isp"):
            row.isp = data["isp"]
        self._apply_state(row)
        return row

    def on_failure(self, data: dict) -> ProxyResult:
        row = self._row(data["addr"], data.get("ptype", ""))
        url = data.get("url") or ""
        if url:
            row.url_fail[url] = int(data.get("attempts") or 0)
        self._apply_state(row)
        return row

    def needs_validation(self, row: ProxyResult, url: str) -> bool:
        if self.validate_mode == "off" or not url.lower().startswith(("http://", "https://")):
            return False
        return row.url_validate.get(url) == "pending"

    def on_validation(self, addr: str, url: str, state: str, note: str, rtt_ms: float,
                      speed_kbps: float = 0.0, segment_bytes: int = 0) -> ProxyResult | None:
        row = self.rows.get(addr)
        if row is None:
            return None
        row.url_validate[url] = state
        if note:
            row.note = note
        if rtt_ms > 0:
            row.url_ok[url] = min(row.url_ok.get(url, rtt_ms) or rtt_ms, rtt_ms)
        if state == "pass" and speed_kbps > 0:
            row.speed_values.append(speed_kbps)
            row.speed_kbps = sum(row.speed_values) / len(row.speed_values)
            row.segment_bytes = max(row.segment_bytes, segment_bytes)
        self._apply_state(row)
        return row

    def finalize(self, stopped: bool = False) -> None:
        self.finished = True
        self.stopped = stopped
        for row in self.rows.values():
            if stopped and row.state == STATE_PENDING:
                row.note = row.note or "扫描已停止"
                continue
            self._apply_state(row)
            if row.state == STATE_PENDING:
                row.state = STATE_INVALID
                row.note = row.note or "未能完成测试"

    def counts(self) -> dict:
        valid = sum(1 for r in self.rows.values() if r.state == STATE_VALID)
        suspect = sum(1 for r in self.rows.values() if r.state == STATE_SUSPECT)
        invalid = sum(1 for r in self.rows.values() if r.state == STATE_INVALID)
        tested = valid + suspect + invalid
        rtts = [r.best_rtt for r in self.rows.values() if r.state == STATE_VALID and r.best_rtt]
        avg = sum(rtts) / len(rtts) if rtts else 0.0
        speeds = [r.speed_kbps for r in self.rows.values() if r.state == STATE_VALID and r.speed_kbps > 0]
        qualities = [r.quality for r in self.rows.values() if r.state in (STATE_VALID, STATE_SUSPECT) and r.quality > 0]
        return {
            "total": len(self.proxies),
            "tested": tested,
            "valid": valid,
            "suspect": suspect,
            "invalid": invalid,
            "avg_rtt": avg,
            "avg_speed": sum(speeds) / len(speeds) if speeds else 0.0,
            "avg_quality": sum(qualities) / len(qualities) if qualities else 0.0,
        }


def build_config(urls: list[str], ptype: str, timeout: int, attempts: int,
                 threads: int, proxy_file: str = "proxies.txt",
                 success_file: str = "success.txt") -> dict:
    # validateContent 恒设为 False：引擎内置的内容校验要求播放列表包含
    # #EXT-X-VERSION，会把大量合法 m3u8 误判为失败；内容校验由本程序完成。
    return {
        "urlPaths": urls,
        "proxyTypes": [ptype],
        "proxyAuthEnabled": False,
        "proxyUsername": "",
        "proxyPassword": "",
        "proxyTimeout": int(timeout),
        "validateContent": False,
        "retryTimes": max(1, int(attempts)),
        "retryIntervalSeconds": 1,
        "RealIPApiURLs": list(REAL_IP_APIS),
        "ip_info_apis": [dict(item) for item in IP_INFO_APIS],
        "uaHeaders": {"User-Agent": ["okhttp/3.8.1"]},
        "HttpProxy": {"Enabled": False},
        "maxConcurrentRequests": max(1, int(threads)),
        "successfulIPsFile": success_file,
        "cidrFile": proxy_file,
        "FileBufferSize": 200,
        "logEnabled": False,
    }


class EngineRunner:
    def __init__(self, engine_path: str, proxies: list[str], urls: list[str], options: dict,
                 on_event, on_line, on_exit):
        self.engine_path = engine_path
        self.proxies = proxies
        self.urls = urls
        self.options = options
        self.on_event = on_event
        self.on_line = on_line
        self.on_exit = on_exit
        self._stop = threading.Event()
        self._proc: subprocess.Popen | None = None
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        proc = self._proc
        if proc and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.kill()
                except Exception:
                    pass

    def _run(self) -> None:
        temp_dir = tempfile.mkdtemp(prefix="s5scan_")
        exit_code = -1
        try:
            cfg = build_config(self.urls, self.options["ptype"], self.options["timeout"],
                               self.options["attempts"], self.options["threads"],
                               os.path.join(temp_dir, "proxies.txt"),
                               os.path.join(temp_dir, "success.txt"))
            with open(os.path.join(temp_dir, "proxies.txt"), "w", encoding="utf-8", newline="\n") as f:
                f.write("\n".join(self.proxies) + "\n")
            cfg_path = os.path.join(temp_dir, "config.yaml")
            with open(cfg_path, "w", encoding="utf-8") as f:
                yaml.safe_dump(cfg, f, allow_unicode=True, sort_keys=False)

            startup = subprocess.STARTUPINFO()
            startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            startup.wShowWindow = subprocess.SW_HIDE
            self._proc = subprocess.Popen(
                [self.engine_path, f"-config={cfg_path}"],
                cwd=temp_dir,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
                creationflags=subprocess.CREATE_NO_WINDOW,
                startupinfo=startup,
            )
            assert self._proc.stdout is not None
            for raw in self._proc.stdout:
                line = raw.rstrip("\r\n")
                if not line:
                    continue
                if self._stop.is_set():
                    break
                self.on_line(line)
                parsed = parse_line(line)
                if parsed:
                    self.on_event(parsed[0], parsed[1])
            try:
                exit_code = self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
                exit_code = -9
        except Exception as exc:
            self.on_line(f"[错误] 引擎运行失败: {exc}")
        finally:
            self._proc = None
            shutil.rmtree(temp_dir, ignore_errors=True)
            self.on_exit(exit_code, self._stop.is_set())


_IPV4_OCTET = r"(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)"
_PROXY_PATTERN = re.compile(
    r"(?<![\d.])"
    rf"(?P<ip>(?:{_IPV4_OCTET}\.){{3}}{_IPV4_OCTET})"
    r"(?:\s*[:：]\s*(?P<colon_port>\d{1,5})"
    r"|[\s,;，；、|]+(?P<space_port>\d{2,5}))"
    r"(?!\d)"
)


@dataclass
class ProxyExtraction:
    proxies: list[str] = field(default_factory=list)
    matches: int = 0
    duplicates: int = 0
    invalid: int = 0


def extract_proxies_detailed(text: str) -> ProxyExtraction:
    """从任意文本中提取 IP:端口，支持一行多个、协议前缀、空格/中英文逗号分隔。"""
    out = ProxyExtraction()
    seen: set[str] = set()
    for m in _PROXY_PATTERN.finditer(text or ""):
        ip = m.group("ip")
        port_text = m.group("colon_port") or m.group("space_port")
        try:
            octets = [int(part) for part in ip.split(".")]
            port = int(port_text)
        except (TypeError, ValueError):
            out.invalid += 1
            continue
        if any(not 0 <= part <= 255 for part in octets) or not 0 < port <= 65535:
            out.invalid += 1
            continue
        out.matches += 1
        addr = f"{'.'.join(str(part) for part in octets)}:{port}"
        if addr in seen:
            out.duplicates += 1
            continue
        seen.add(addr)
        out.proxies.append(addr)
    return out


def extract_proxies(text: str) -> list[str]:
    return extract_proxies_detailed(text).proxies
