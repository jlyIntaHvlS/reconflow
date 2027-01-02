#!/usr/bin/env python3
"""ReconFlow 扫描引擎公共库：事件流、限速、HTTP/DNS、工具探测、范围校验。

所有阶段脚本都通过 emit() 往 stdout 输出 NDJSON 事件，由编排器实时消费落库。
零第三方依赖，仅使用 Python 标准库。
"""
from __future__ import annotations

import concurrent.futures
import base64
import ipaddress
import json
import os
import random
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
WORDLISTS = ROOT / "wordlists"
LOCAL_BIN = Path.home() / ".local" / "bin"

# 让外部工具（subfinder/httpx/ffuf/amass/nmap/nuclei/naabu）可被找到（跨平台）
_extra_paths = [str(LOCAL_BIN), "/opt/homebrew/bin", "/usr/local/bin", "/snap/bin", "/usr/bin"]
if os.name == "nt":
    _extra_paths += [str(Path.home() / "scoop" / "shims"), r"C:\Program Files\Go\bin"]
os.environ["PATH"] = os.pathsep.join([p for p in _extra_paths if os.path.isdir(p)] + [os.environ.get("PATH", "")])

_print_lock = threading.Lock()
_start = time.time()

UA = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 ReconFlow/2.0 (Authorized Security Assessment)"


# --------------------------------------------------------------------------- 事件流
def emit(event: dict) -> None:
    event.setdefault("ts", round(time.time() - _start, 3))
    with _print_lock:
        sys.stdout.write(json.dumps(event, ensure_ascii=False, default=str) + "\n")
        sys.stdout.flush()


def log(level: str, message: str, **extra) -> None:
    emit({"type": "log", "level": level, "message": str(message), **extra})


def action(name: str, tool: str, status: str = "done", detail: str = "") -> None:
    """Record an executed/skipped scan action and its tool for display in the frontend Steps → Actions view."""
    emit({"type": "action", "name": str(name), "tool": str(tool), "status": str(status),
          "detail": str(detail)[:300]})


def progress(stage: str, pct: float, label: str = "") -> None:
    emit({"type": "progress", "stage": stage, "pct": round(max(0, min(100, pct)), 1), "label": label})


def record(table: str, data: dict, stage: str = "") -> None:
    emit({"type": "record", "table": table, "stage": stage, "data": data})


def stat(key: str, value, stage: str = "") -> None:
    emit({"type": "stat", "key": key, "value": value, "stage": stage})


def issue(kind: str, host: str, detail: str = "", evidence: str = "", source: str = "") -> None:
    """Emit a scan problem (WAF, blocked IP, filtered ports, ...) so the UI can show it."""
    emit({"type": "issue", "kind": str(kind), "host": str(host), "detail": str(detail)[:600],
          "evidence": str(evidence)[:800], "source": str(source)})


def fatal(message: str) -> None:
    emit({"type": "error", "message": message})
    sys.exit(2)


# --------------------------------------------------------------------------- 工作目录数据
def workfile(work: str, name: str) -> Path:
    base = Path(work).resolve()
    p = (base / name).resolve()
    try:
        inside = p.is_relative_to(base)
    except AttributeError:
        inside = str(p).startswith(str(base) + os.sep)
    if not inside:
        raise ValueError(f"workfile path escapes workdir: {name}")
    return p


# All stage data lives in SQLite (table stage_data), keyed by "<task workdir name>:<file name>".
# SQLite is bundled with Python on macOS / Windows / Linux, so the same code path works everywhere.
_DATA_DB = os.environ.get("RECONFLOW_DB") or str(Path(__file__).resolve().parent.parent / "data" / "reconflow.db")


def _data_key(work: str, name: str) -> str:
    return f"{Path(work).name}:{name}"


def _data_conn():
    import sqlite3
    Path(_DATA_DB).parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(_DATA_DB, timeout=30)
    con.execute("PRAGMA busy_timeout=30000")
    con.execute("CREATE TABLE IF NOT EXISTS stage_data (k TEXT PRIMARY KEY, v TEXT)")
    return con


def load_data(work: str, name: str, default=None):
    try:
        con = _data_conn()
        try:
            r = con.execute("SELECT v FROM stage_data WHERE k=?", (_data_key(work, name),)).fetchone()
        finally:
            con.close()
        if r is None:
            return default if default is not None else []
        return json.loads(r[0])
    except Exception:
        return default if default is not None else []


def save_data(work: str, name: str, obj) -> None:
    val = json.dumps(obj, ensure_ascii=False)
    con = _data_conn()
    try:
        with con:
            con.execute("INSERT INTO stage_data(k,v) VALUES(?,?) "
                        "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (_data_key(work, name), val))
    finally:
        con.close()


def append_data(work: str, name: str, rows: list) -> list:
    cur = load_data(work, name, [])
    cur.extend(rows)
    save_data(work, name, cur)
    return cur


# --------------------------------------------------------------------------- 外部工具
def tool(name: str) -> str | None:
    return shutil.which(name)


def run_tool(cmd: list, timeout: int = 120, input_text: str | None = None):
    """Execute external tool, returns (returncode, stdout, stderr). Never throws exceptions."""
    try:
        p = subprocess.run(
            [str(c) for c in cmd], input=input_text, capture_output=True, text=True,
            timeout=timeout, errors="replace",
        )
        return p.returncode, p.stdout or "", p.stderr or ""
    except subprocess.TimeoutExpired as e:
        out = (e.stdout or b"").decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        err = (e.stderr or b"").decode(errors="replace") if isinstance(e.stderr, bytes) else (e.stderr or "")
        return 124, out, ("timeout: " + err).strip()[:2000]
    except FileNotFoundError:
        return 127, "", "not found"
    except Exception as e:
        return 1, "", str(e)


def tools_report() -> dict:
    names = ["subfinder", "amass", "httpx", "naabu", "nmap", "ffuf", "nuclei",
             "yak", "dig", "jq", "curl"]
    return {n: bool(tool(n)) for n in names}


# --------------------------------------------------------------------------- 限速
class RateLimiter:
    """Simple token interval rate limiter, controls outbound packet rate."""

    def __init__(self, rps: float = 20):
        self.interval = 1.0 / max(0.1, float(rps))
        self._lock = threading.Lock()
        self._next = 0.0
        self.rps = rps

    def wait(self):
        with self._lock:
            now = time.monotonic()
            t = max(now, self._next)
            self._next = t + self.interval
        delay = t - time.monotonic()
        if delay > 0:
            time.sleep(delay)


def parallel(fn, items, workers: int = 20, limiter: RateLimiter | None = None):
    """Concurrent execution, returns [(item, result)], swallows per-item exceptions."""
    def wrap(it):
        try:
            if limiter:
                limiter.wait()
            return fn(it)
        except Exception as e:
            return {"_error": str(e)}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as ex:
        return list(zip(items, ex.map(wrap, items)))


# --------------------------------------------------------------------------- 域名 / 范围
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$")


def normalize_domain(value: str) -> str:
    v = (value or "").strip().lower()
    v = re.sub(r"^https?://", "", v)
    v = v.split("/")[0].split(":")[0].strip(".")
    if v.startswith("*."):
        v = v[2:]
    return v


def valid_domain(value: str) -> bool:
    return bool(DOMAIN_RE.match(value))


def in_scope(host: str, root: str, allow_private: bool = False) -> bool:
    """Strict scope validation: only target root domain and its subdomains allowed; IP only allows public addresses."""
    h = normalize_domain(host)
    r = normalize_domain(root)
    if not h or not r:
        return False
    try:
        ipaddress.ip_address(h)
        return is_public_ip(h, allow_private)
    except ValueError:
        pass
    return h == r or h.endswith("." + r)


def is_public_ip(ip: str, allow_private: bool = False) -> bool:
    try:
        a = ipaddress.ip_address(ip)
        if allow_private:
            return True
        return not (a.is_private or a.is_loopback or a.is_link_local or a.is_reserved or a.is_multicast)
    except ValueError:
        return False


def _getaddrinfo(host: str, family: int, timeout: float) -> list:
    """getaddrinfo with timeout; does not modify process global socket timeout."""
    ex = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    fut = ex.submit(socket.getaddrinfo, host, None, family, socket.SOCK_STREAM)
    try:
        infos = fut.result(timeout=max(0.1, float(timeout)))
    except Exception:
        return []
    finally:
        ex.shutdown(wait=False)
    return sorted({i[4][0] for i in infos})


def resolve(host: str, timeout: float = 2.0) -> list:
    """A/AAAA resolution -> IPv4/IPv6 list."""
    return _getaddrinfo(host, socket.AF_UNSPEC, timeout)


def resolve_v4(host: str, timeout: float = 2.0) -> list:
    return _getaddrinfo(host, socket.AF_INET, timeout)


def doh_resolve(host: str, timeout: float = 5.0) -> list:
    """DNS over HTTPS fallback resolution (dnsx multi-protocol approach): switch to DoH JSON API when local UDP/TCP is hijacked or filtered."""
    import json as _json
    import urllib.parse as _up
    import urllib.request as _ur
    for base in ("https://dns.google/resolve", "https://cloudflare-dns.com/dns-query"):
        try:
            url = base + "?" + _up.urlencode({"name": host, "type": "A"})
            req = _ur.Request(url, headers={"Accept": "application/dns-json", "User-Agent": "ReconFlow/3.0"})
            with _ur.urlopen(req, timeout=timeout) as r:
                data = _json.loads(r.read().decode("utf-8", "replace"))
            ips = [a.get("data") for a in data.get("Answer", []) if a.get("type") == 1 and a.get("data")]
            if ips:
                return sorted(set(ips))
        except Exception:
            continue
    return []


def dig(query: str, qtype: str = "A", timeout: int = 6) -> list:
    if not tool("dig"):
        return []
    rc, out, _ = run_tool(["dig", "+short", "+time=2", "+tries=1", query, qtype], timeout=timeout)
    return [l.strip().rstrip(".") for l in out.splitlines() if l.strip()] if rc == 0 else []


# --------------------------------------------------------------------------- HTTP 客户端
def _insecure_ssl_context() -> ssl.SSLContext:
    """New unverified certificate context per request (asset probing needs to access self-signed/expired certificate sites)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


def http_fetch(url: str, timeout: float = 6.0, method: str = "GET", headers: dict | None = None,
               body_limit: int = 160000, follow: bool = True) -> dict:
    """Returns {ok,url,status,headers,body,length,ip,elapsed,error,title,server}."""
    out = {"ok": False, "url": url, "status": 0, "headers": {}, "body": "", "length": 0,
           "ip": "", "elapsed": 0.0, "error": "", "title": "", "server": ""}
    try:
        import evasion as _ev
        _ua = _ev.pick_ua()
        hdrs = _ev.stealth_headers({"Accept": "*/*"})
        hdrs["User-Agent"] = _ua
    except Exception:
        hdrs = {"User-Agent": UA, "Accept": "*/*", "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
                "Connection": "close"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, data=None, headers=hdrs, method=method)
    t0 = time.time()
    try:
        _handlers = [
            urllib.request.HTTPSHandler(context=_insecure_ssl_context()),
            _NoRedirect() if not follow else urllib.request.HTTPRedirectHandler(),
        ]
        try:
            import evasion as _ev2
            _px = _ev2.proxies()
            if _px:
                # 支持 RECONFLOW_PROXY / RECONFLOW_PROXIES（逗号分隔）轮换出口 IP（替换代理被封的应对）
                _p = _px[int(time.time() * 1000) % len(_px)]
                _handlers.append(urllib.request.ProxyHandler({"http": _p, "https": _p}))
        except Exception:
            pass
        opener = urllib.request.build_opener(*_handlers)
        with opener.open(req, timeout=timeout) as r:
            raw = r.read(body_limit + 1)
            ip = ""
            try:
                sock = getattr(getattr(getattr(r, "fp", None), "raw", None), "_sock", None)
                if sock is not None:
                    ip = sock.getpeername()[0] or ""
            except Exception:
                ip = ""
            out.update(ok=True, status=r.status, url=r.geturl(),
                       headers={k.lower(): v for k, v in r.headers.items()},
                       body=raw[:body_limit].decode("utf-8", "replace"),
                       length=len(raw), ip=ip)
    except urllib.error.HTTPError as e:
        try:
            raw = e.read(body_limit + 1)
        except Exception:
            raw = b""
        out.update(ok=True, status=e.code, headers={k.lower(): v for k, v in e.headers.items()},
                   body=raw[:body_limit].decode("utf-8", "replace"), length=len(raw))
    except Exception as e:
        out["error"] = f"{type(e).__name__}: {e}"[:200]
    out["elapsed"] = round(time.time() - t0, 3)
    out["server"] = out["headers"].get("server", "")
    m = re.search(r"<title[^>]*>(.*?)</title>", out["body"], re.I | re.S)
    if m:
        out["title"] = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", "", m.group(1))).strip()[:180]
    return out


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None


def http_bytes(url: str, timeout: float = 4.0, limit: int = 262144) -> dict:
    """Fetch binary resource (e.g. /favicon.ico). Returns {ok,status,body(bytes),content_type}."""
    out = {"ok": False, "status": 0, "body": b"", "content_type": ""}
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "*/*", "Connection": "close"})
    try:
        opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=_insecure_ssl_context()))
        with opener.open(req, timeout=timeout) as r:
            out["status"] = r.status
            out["content_type"] = (r.headers.get("Content-Type") or "").lower()
            out["body"] = r.read(limit + 1)[:limit]
            out["ok"] = r.status == 200
    except urllib.error.HTTPError as e:
        out["status"] = e.code
    except Exception:
        pass
    return out


def probe_urls(urls: list, workers: int = 20, timeout: float = 6.0, limiter=None, method="GET"):
    def fn(u):
        return http_fetch(u, timeout=timeout, method=method)
    return parallel(fn, urls, workers=workers, limiter=limiter)


def _decode_der_cert(der: bytes) -> dict:
    """Decode binary DER certificate into same-structure dict as getpeercert() (required under CERT_NONE)."""
    if not der:
        return {}
    path = ""
    try:
        pem = ssl.DER_cert_to_PEM_cert(der)
        fd, path = tempfile.mkstemp(suffix=".pem")
        with os.fdopen(fd, "w", encoding="ascii") as f:
            f.write(pem)
        decoder = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
        if not decoder:
            return {}
        return decoder(path) or {}
    except Exception:
        return {}
    finally:
        if path:
            try:
                os.unlink(path)
            except OSError:
                pass


def tls_info(host: str, port: int = 443, timeout: float = 4.0) -> dict:
    """Certificate and TLS version info (under CERT_NONE, decode certificate from DER manually)."""
    info = {"host": host, "port": port, "tls_version": "", "cert_subject": "", "cert_issuer": "",
            "not_after": "", "days_left": None, "self_signed": False, "san": [], "error": ""}
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, port), timeout=timeout) as s:
            with ctx.wrap_socket(s, server_hostname=host) as ss:
                info["tls_version"] = ss.version()
                cert = ss.getpeercert()
                if not cert:
                    cert = _decode_der_cert(ss.getpeercert(binary_form=True))
                if cert:
                    sub_tuples = cert.get("subject", ())
                    iss_tuples = cert.get("issuer", ())
                    sub = dict(x[0] for x in sub_tuples) if sub_tuples else {}
                    iss = dict(x[0] for x in iss_tuples) if iss_tuples else {}
                    info["cert_subject"] = sub.get("commonName", "")
                    info["cert_issuer"] = iss.get("organizationName", iss.get("commonName", ""))
                    info["not_after"] = cert.get("notAfter", "")
                    try:
                        dt = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                        info["days_left"] = (dt - datetime.now(timezone.utc)).days
                    except Exception:
                        pass
                    info["self_signed"] = bool(sub_tuples and iss_tuples and sub_tuples == iss_tuples)
                    # tlsx 思路：证书 SAN 里常包含还没被字典枚举到的子域
                    sans = []
                    for typ, val in (cert.get("subjectAltName") or ()):
                        if str(typ).upper() == "DNS" and val:
                            v = str(val).lower().lstrip("*.").rstrip(".")
                            if v and v not in sans:
                                sans.append(v)
                    info["san"] = sans
    except Exception as e:
        info["error"] = str(e)[:160]
    return info


# --------------------------------------------------------------------------- TCP 端口
def tcp_probe(host: str, port: int, timeout: float = 1.2) -> dict | None:
    """TCP connect probe + lightweight banner grabbing."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(0.9)
            banner = ""
            try:
                if port in (80, 443, 8080, 8000, 8443, 8888, 9000, 9200, 5601, 7001, 8081, 8090):
                    s.sendall(b"HEAD / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n")
                banner = s.recv(512).decode("utf-8", "replace").strip()
            except Exception:
                pass
            return {"host": host, "port": port, "banner": re.sub(r"\s+", " ", banner)[:300]}
    except Exception:
        return None


SERVICE_MAP = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3",
    143: "imap", 443: "https", 445: "smb", 993: "imaps", 995: "pop3s", 1433: "mssql",
    1521: "oracle", 2049: "nfs", 2181: "zookeeper", 2375: "docker-api", 3128: "proxy",
    3306: "mysql", 3389: "rdp", 5432: "postgresql", 5601: "kibana", 5900: "vnc",
    5984: "couchdb", 6379: "redis", 7001: "weblogic", 7002: "weblogic", 8000: "http-alt",
    8080: "http-proxy", 8081: "http-alt", 8088: "http-alt", 8443: "https-alt", 8888: "http-alt",
    9000: "http-alt", 9042: "cassandra", 9200: "elasticsearch", 9300: "elasticsearch",
    11211: "memcached", 27017: "mongodb", 50000: "sap", 61616: "activemq",
}

HIGH_RISK_PORTS = {
    21: "FTP plaintext transmission / anonymous login risk", 22: "SSH remote management exposed (weak password focus)", 23: "Telnet plaintext remote management",
    445: "SMB file sharing exposed (EternalBlue-type risk)", 1433: "Microsoft SQL Server exposed",
    1521: "Oracle database exposed", 2049: "NFS share exposed", 2181: "Zookeeper unauthorized access",
    2375: "Docker Remote API unauthorized (can directly take host)", 3306: "MySQL database exposed",
    3389: "RDP remote desktop exposed (weak password/blue screen vulnerability)", 5432: "PostgreSQL exposed",
    5601: "Kibana console exposed", 5900: "VNC remote desktop exposed", 5984: "CouchDB unauthorized",
    6379: "Redis unauthorized access (can write SSH public key)", 7001: "WebLogic console / T3 protocol",
    9200: "Elasticsearch unauthorized access", 11211: "Memcached unauthorized (amplification attack)",
    27017: "MongoDB unauthorized access", 61616: "ActiveMQ admin port", 9042: "Cassandra exposed",
}


def parse_ports(spec: str) -> list:
    out = []
    for part in (spec or "").split(","):
        part = part.strip()
        if "-" in part:
            try:
                a_s, b_s = part.split("-", 1)
                a, b = max(1, int(a_s)), min(65535, int(b_s))
                if a <= b:
                    out.extend(range(a, b + 1))
            except Exception:
                pass
        elif part.isdigit():
            out.append(int(part))
    return sorted(set(p for p in out if 0 < p < 65536))


# --------------------------------------------------------------------------- 档位
PROFILES = {
    "quick": {
        "label": "quick", "rps": 25, "workers": 25, "timeout": 4,
        "sub_sources": True, "bruteforce": False, "max_subs": 200,
        "ports": "21,22,80,443,445,3306,3389,6379,8080,8443,9200,27017",
        "paths": "top", "nuclei": False, "tls": True, "methods": False,
    },
    "standard": {
        "label": "standard", "rps": 30, "workers": 30, "timeout": 5,
        "sub_sources": True, "bruteforce": True, "max_subs": 800,
        "ports": "21,22,23,25,53,80,110,143,443,445,993,995,1433,1521,2049,2181,2375,3128,3306,3389,5432,5601,5900,5984,6379,7001,7002,8000,8080,8081,8088,8443,8888,9000,9042,9200,9300,11211,27017,61616",
        "paths": "full", "nuclei": True, "tls": True, "methods": True,
    },
    "deep": {
        "label": "deep", "rps": 20, "workers": 20, "timeout": 7,
        "sub_sources": True, "bruteforce": True, "max_subs": 2000,
        "ports": "1-1024,1433,1521,2049,2181,2375,3128,3306,3389,5432,5601,5900,5984,6379,7001,7002,8000,8080,8081,8088,8090,8443,8888,9000,9042,9200,9300,10000,11211,27017,50000,61616",
        "paths": "full", "nuclei": True, "tls": True, "methods": True,
    },
}


def stage_args():
    """Parse unified command-line arguments for all stage scripts."""
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--work", required=True)
    ap.add_argument("--target", required=True)
    ap.add_argument("--profile", default="standard", choices=list(PROFILES) + ["hw"])
    ap.add_argument("--stage", default="")
    ap.add_argument("--task", default="")
    a = ap.parse_args()
    if a.profile == "hw":  # 旧档位名兼容
        a.profile = "standard"
    a.cfg = dict(PROFILES[a.profile])  # copy: stages may flip switches from feature settings
    try:
        import json as _json
        af = _json.loads(os.environ.get("RECONFLOW_FEATURES") or "{}")
    except Exception:
        af = {}
    a.features = af
    a.feat = lambda name: bool(int(af.get(name, 1)))
    a.limiter = RateLimiter(a.cfg["rps"])
    Path(a.work).mkdir(parents=True, exist_ok=True)
    return a


def dedup(rows: list, key=lambda x: x) -> list:
    seen, out = set(), []
    for r in rows:
        k = key(r)
        if k not in seen:
            seen.add(k)
            out.append(r)
    return out