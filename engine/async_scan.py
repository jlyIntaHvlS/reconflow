#!/usr/bin/env python3
"""Pure-Python asyncio pentest primitives used by the ReconFlow stages.

Everything here is driven by asyncio (no external binaries), so the same code runs on
macOS / Windows / Linux.  Politeness controls (important: frequent scanning gets the
scanner IP banned):

* one shared token-bucket limiter per scan (requests per second, plus 15% random jitter)
* per-call concurrency caps so a single host is never hammered
* soft-404 baseline filtering for directory probing (fewer false hits)
* default-credential probe is opt-in, <= 1 request/sec, stops on lockout wording
"""
from __future__ import annotations

import asyncio
import random
import socket

try:
    from common import http_fetch
except Exception:  # imported from tests without engine/ on sys.path
    from engine.common import http_fetch


class AsyncRateLimiter:
    """Token bucket: guarantees at most `rps` requests/s globally, with jitter."""

    def __init__(self, rps: float = 8.0, jitter: float = 0.15):
        self.rps = max(0.1, float(rps))
        self._base_rps = self.rps
        self.interval = 1.0 / self.rps
        self.jitter = jitter
        self._next = 0.0
        self._lock = asyncio.Lock()

    async def acquire(self):
        async with self._lock:
            now = asyncio.get_event_loop().time()
            t = max(now, self._next)
            self._next = t + self.interval * (1.0 + random.random() * self.jitter)
            delay = t - now
        if delay > 0:
            await asyncio.sleep(delay)

    def slow_down(self, factor: float = 0.5, min_rps: float | None = None):
        """Called when 429 / WAF blocking is hit: halve the rate (floor at 30% of base rate, at least 1 rps) and briefly cool down."""
        floor = min_rps if min_rps is not None else max(1.0, self._base_rps * 0.3)
        self.rps = max(floor, self.rps * factor)
        self.interval = 1.0 / self.rps
        self._next = max(self._next, asyncio.get_event_loop().time() + min(4.0, 1.0 / self.rps))

    def speed_up(self, factor: float = 1.2, max_rps: float | None = None):
        """Gently restore the rate after consecutive normal responses (cap returns to base rate)."""
        cap = max_rps if max_rps is not None else self._base_rps
        self.rps = min(cap, self.rps * factor)
        self.interval = 1.0 / self.rps


# ------------------------------------------------------------------ TCP ports
async def tcp_probe(host: str, port: int, timeout: float = 1.5):
    """Return (state, banner) where state is open / refused / timeout / error."""
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
    except asyncio.TimeoutError:
        return "timeout", ""
    except ConnectionRefusedError:
        return "refused", ""
    except Exception:
        return "error", ""
    banner = ""
    try:
        data = await asyncio.wait_for(reader.read(256), timeout=0.5)
        banner = data[:200].decode("latin1", "replace").strip()
    except Exception:
        pass
    try:
        writer.close()
    except Exception:
        pass
    return "open", banner


async def tcp_open(host: str, port: int, timeout: float = 1.5):
    """Return banner text if TCP connects, else None."""
    state, banner = await tcp_probe(host, port, timeout)
    return banner if state == "open" else None


async def scan_ports(targets, ports, rps: float = 60.0, timeout: float = 1.5,
                     concurrency: int = 400, per_host: int = 80, progress=None, notes=None):
    """Async TCP connect scan across targets x ports, globally rate-limited.

    notes (list, optional): receives {"kind","host","detail","evidence","source"} records, e.g. hosts whose
    ports all time out -> likely a firewall dropping packets.
    """
    limiter = AsyncRateLimiter(rps)
    global_sem = asyncio.Semaphore(concurrency)
    host_sems = {h: asyncio.Semaphore(per_host) for h in targets}
    rows = []
    states = {h: {"open": 0, "timeout": 0, "refused": 0, "error": 0} for h in targets}
    total = max(1, len(targets) * len(ports))
    done = 0

    async def one(host, port):
        nonlocal done
        try:
            async with host_sems[host]:
                async with global_sem:
                    await limiter.acquire()
                    state, banner = await tcp_probe(host, port, timeout)
                    states[host][state] += 1
                    if state == "open":
                        rows.append({"host": host, "port": int(port), "banner": banner,
                                     "service": "", "source": "python-asyncio"})
        finally:
            done += 1
            if progress and done % 150 == 0:
                progress(done / total)

    await asyncio.gather(*[one(h, p) for h in targets for p in ports])
    if notes is not None:
        for h, st in states.items():
            attempts = st["open"] + st["timeout"] + st["refused"] + st["error"]
            if attempts >= 3 and st["open"] == 0 and st["timeout"] >= attempts * 0.6:
                notes.append({"kind": "firewall", "host": h,
                              "detail": "All scanned ports timed out (no RST); suspected firewall/ACL packet filtering",
                              "evidence": f"Timeout {st['timeout']} / {attempts} attempts, open {st['open']}",
                              "source": "python-asyncio port scan"})
    return rows


# ------------------------------------------------------------------ DNS brute
async def dns_brute(root: str, words, rps: float = 25.0, workers: int = 25, progress=None):
    """Async DNS dictionary resolution (getaddrinfo in worker threads, rate-limited)."""
    limiter = AsyncRateLimiter(rps)
    sem = asyncio.Semaphore(workers)
    out = []
    total = max(1, len(words))
    done = 0

    async def one(w):
        nonlocal done
        try:
            async with sem:
                await limiter.acquire()
                host = f"{w}.{root}"
                try:
                    infos = await asyncio.to_thread(socket.getaddrinfo, host, None, socket.AF_INET)
                    ips = sorted({i[4][0] for i in infos})
                except Exception:
                    return
                if ips:
                    out.append({"domain": host, "ips": ips, "source": "python-dns-brute"})
        finally:
            done += 1
            if progress and done % 100 == 0:
                progress(done / total)

    await asyncio.gather(*[one(w) for w in words])
    return out


# ------------------------------------------------------------------ HTTP probe
async def probe_http(urls, rps: float = 12.0, timeout: float = 5.0, workers: int = 12, progress=None):
    """Async liveness / header / title probe using the shared blocking HTTP helper in threads."""
    limiter = AsyncRateLimiter(rps)
    sem = asyncio.Semaphore(workers)
    out = []
    total = max(1, len(urls))
    done = 0

    async def one(url):
        nonlocal done
        try:
            async with sem:
                await limiter.acquire()
                resp = await asyncio.to_thread(http_fetch, url, timeout, "GET", None, 80000, False)
                out.append((url, resp))
        finally:
            done += 1
            if progress and done % 40 == 0:
                progress(done / total)

    await asyncio.gather(*[one(u) for u in urls])
    return out


# ------------------------------------------------------------------ path fuzz
DIR_CHILD_WORDS = ("admin", "login", "signin", "api", "backup", "bak", "config", "conf", "data", "db", "debug", "docs", "files",
                   "images", "include", "includes", "js", "log", "logs", "old", "private", "src", "static",
                   "temp", "test", "tmp", "upload", "uploads", "user", "users", "v1", "v2")


async def dir_fuzz(bases, paths, rps: float = 8.0, timeout: float = 5.0, workers: int = 10, progress=None,
                   notes=None, recurse: bool = True):
    """Async directory / sensitive-file probe with per-base soft-404 baseline filtering.

    notes (list, optional): receives WAF / blocked records when responses look like 429 rate limiting or a WAF block page.
    """
    import waf as _waf
    blocked_stat = {b: {"429": 0, "block": 0, "waf": ""} for b in bases}
    limiter = AsyncRateLimiter(rps)
    sem = asyncio.Semaphore(workers)
    root_tag = str(abs(hash(tuple(bases))))[-6:]

    # 1) soft-404 baseline per base (one random nonexistent path)
    async def baseline(b):
        async with sem:
            await limiter.acquire()
            return await asyncio.to_thread(http_fetch, f"{b}/rf-nonexistent-{root_tag}-9f3a",
                                           timeout, "GET", None, 2000, False)

    bl = {}
    for b, r in zip(bases, await asyncio.gather(*[baseline(b) for b in bases])):
        bl[b] = (r.get("status", 404), r.get("length", 0), (r.get("body", "") or "")[:400])

    hits = []
    jobs = [(b, p) for b in bases for p in paths]
    total = max(1, len(jobs))
    done = 0

    async def one(b, p):
        nonlocal done
        try:
            async with sem:
                await limiter.acquire()
                resp = await asyncio.to_thread(http_fetch, f"{b}/{p.lstrip('/')}", timeout, "GET",
                                               None, 60000, False)
            if not isinstance(resp, dict) or resp.get("error"):
                return
            st = int(resp.get("status", 0))
            _hdrs = resp.get("headers") or {}
            _b = resp.get("body") or ""
            if st == 429:
                blocked_stat[b]["429"] += 1
                return
            _blk = _waf.blocked(st, _hdrs, _b)
            if _blk:
                blocked_stat[b]["block"] += 1
                if not blocked_stat[b]["waf"]:
                    blocked_stat[b]["waf"] = _waf.detect(_hdrs, _b, st) or ""
                return
            if st not in (200, 204, 206, 301, 302, 303, 307, 308, 401, 403):
                return
            length = int(resp.get("length", 0) or 0)
            body = resp.get("body", "") or ""
            bs, blen, bbody = bl.get(b, (404, 0, ""))
            if st == bs and abs(length - blen) <= max(60, blen * 0.05):
                return  # soft-404
            if bbody and body[:400] == bbody:
                return
            if st == 200 and length < 8:
                return
            hits.append({"url": f"{b}/{p.lstrip('/')}", "status": st, "length": length,
                         "title": resp.get("title", ""), "body": body[:60000],
                         "source": "python-asyncio"})
        finally:
            done += 1
            if progress and done % 100 == 0:
                progress(done / total)

    await asyncio.gather(*[one(b, p) for b, p in jobs])

    # 递归一层（feroxbuster/ffuf -recursion 思路）：对像目录的命中（3xx/401/403/目录名）在其下再探 30 个常见子项
    if recurse and hits:
        _dirish = ("admin", "api", "backup", "upload", "uploads", "static", "assets", "user", "users", "files",
                   "docs", "js", "app", "web", "portal", "manage", "manager", "test", "dev")
        dirs = [h for h in hits
                if h["status"] in (301, 302, 303, 307, 308, 401, 403)
                or h["url"].rstrip("/").split("/")[-1].lower() in _dirish][:3]
        for h in dirs:
            du = h["url"].rstrip("/") + "/"
            await limiter.acquire()
            rb = await asyncio.to_thread(http_fetch, du + f"rf-none-{root_tag}", timeout, "GET", None, 2000, False)
            bs = int((rb or {}).get("status", 404) or 0)
            blen = int((rb or {}).get("length", 0) or 0)
            for w in DIR_CHILD_WORDS:
                await limiter.acquire()
                r = await asyncio.to_thread(http_fetch, du + w, timeout, "GET", None, 20000, False)
                if not isinstance(r, dict) or r.get("error"):
                    continue
                st = int(r.get("status", 0) or 0)
                ln = int(r.get("length", 0) or 0)
                if st not in (200, 204, 206, 301, 302, 303, 401, 403):
                    continue
                if st == bs and abs(ln - blen) <= max(40, blen * 0.05):
                    continue
                hits.append({"url": du + w, "status": st, "length": ln, "title": r.get("title", ""),
                             "body": (r.get("body") or "")[:20000], "source": "python-asyncio (recursive d1)"})
    if notes is not None:
        from urllib.parse import urlparse as _up
        for b, stt in blocked_stat.items():
            if stt["429"] or stt["block"]:
                host = _up(b).hostname or b
                wname = stt["waf"]
                notes.append({"kind": "blocked", "host": host,
                              "detail": ("Path probing rate-limited/blocked:" + (f"429×{stt['429']} " if stt["429"] else "")
                                         + (f"Block page ×{stt['block']}" if stt["block"] else "")
                                         + (f"（{wname}）" if wname else "")),
                              "evidence": b, "source": "python-asyncio path probing"})
                if wname:
                    notes.append({"kind": "waf", "host": host, "detail": f"Detected WAF/protection device: {wname}",
                                  "evidence": b, "source": "WAF fingerprint library"})
    return hits


# ------------------------------------------------------------------ default credentials (opt-in)
LOCK_WORDS = ("incorrect", "invalid", "failed", "denied", "wrong", "Error", "Failed", "Incorrect", "Locked")


async def default_cred_probe(bases, login_paths=("admin/login", "login", "admin"), rps: float = 1.0,
                             timeout: float = 6.0):
    """Very small opt-in default-credential check: 3 pairs per endpoint, <=1 req/s, stops on lockout text.

    Returns list of {url, username, password, note}.  Only use on systems you own or are authorized to test.
    """
    import urllib.parse
    import urllib.request
    import ssl
    limiter = AsyncRateLimiter(rps, jitter=0.3)
    pairs = [("admin", "admin"), ("admin", "123456"), ("root", "root")]
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    hits = []
    for b in bases:
        for lp in login_paths:
            url = f"{b.rstrip('/')}/{lp}"
            # check the login page exists first (one GET)
            await limiter.acquire()
            page = await asyncio.to_thread(http_fetch, url, timeout, "GET", None, 20000, True)
            if not isinstance(page, dict) or page.get("status") not in (200, 401):
                continue
            for user, pwd in pairs:
                await limiter.acquire()
                data = urllib.parse.urlencode({"username": user, "password": pwd}).encode()
                req = urllib.request.Request(url, data=data, method="POST", headers={
                    "User-Agent": "ReconFlow/3.0", "Content-Type": "application/x-www-form-urlencoded"})
                try:
                    def do_post():
                        try:
                            op = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx))
                            with op.open(req, timeout=timeout) as r:
                                return r.status, dict(r.headers), r.read(20000).decode("utf-8", "replace")
                        except urllib.error.HTTPError as e:
                            return e.code, dict(e.headers or {}), (e.read()[:20000].decode("utf-8", "replace") if e.fp else "")
                    st, hdrs, body = await asyncio.to_thread(do_post)
                except Exception:
                    continue
                low = body.lower()
                if any(w in low for w in LOCK_WORDS):
                    break  # looks like a failed login/lockout -> stop probing this endpoint
                set_cookie = hdrs.get("Set-Cookie") or hdrs.get("set-cookie") or ""
                if set_cookie and st in (200, 301, 302, 303):
                    hits.append({"url": url, "username": user, "password": pwd,
                                 "note": f"HTTP {st} + Set-Cookie after login POST"})
                    break
            if hits and hits[-1]["url"] == url:
                continue
    return hits
