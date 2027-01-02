#!/usr/bin/env python3
"""阶段 3 · 存活探测、Web 指纹识别与传输安全核查。

对应「Web 应用资产识别 / 指纹库 / 传输保密性」。输出 alive.json。
httpx 可用时用于快速批量存活筛选，随后由引擎补齐完整响应头与正文用于规则匹配。
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))
from common import (action, emit, http_bytes, http_fetch, load_data, log, parallel, progress, record,
                    run_tool, save_data, stage_args, stat, tls_info, tool)
from fingerprint import detect, favicon_hash
import common

a = stage_args()
root, cfg, work = a.target, a.cfg, a.work
subs = load_data(work, "subs.json", [{"domain": root}])
hosts = load_data(work, "hosts.json", [])
log("info", f"[Liveness Check] Started: {len(subs)} candidate domains")
progress("alive", 5, "Build probe targets")

# 只探测有解析记录或根域的域名，控制发包量
resolvable = {h["host"] for h in hosts if h.get("ips")}
candidates = [s["domain"] for s in subs if s["domain"] in resolvable or s["domain"] == root]
if root not in candidates:
    candidates.insert(0, root)  # 根域必须进入探测，无论上游 DNS 结果如何
cap = min(len(candidates), 160 if a.profile == "standard" else (60 if a.profile == "quick" else 320))
candidates = candidates[:cap]
urls = []
for d in candidates:
    urls.append(f"https://{d}")
    urls.append(f"http://{d}")
(Path(work) / "probe_urls.txt").write_text("\n".join(urls) + "\n", encoding="utf-8")
log("info", f"Constructed {len(urls)} probe URLs (HTTPS/HTTP dual protocol)")

# ---------------------------------------------------------------- httpx 快速筛选
httpx_hits = {}
if tool("httpx") and not a.feat("py_engine"):
    log("info", "Call httpx for bulk liveness probing")
    out_file = str(Path(work) / "httpx.jsonl")
    cmd = ["httpx", "-l", str(Path(work) / "probe_urls.txt"), "-silent", "-json",
           "-status-code", "-title", "-tech-detect", "-timeout", str(cfg["timeout"]),
           "-threads", str(min(cfg["workers"], 50)), "-o", out_file]
    rc, out, err = run_tool(cmd, timeout=240)
    try:
        for line in Path(out_file).read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip().startswith("{"):
                continue
            j = json.loads(line)
            u = j.get("url") or j.get("input") or ""
            if u:
                httpx_hits[u] = j
    except Exception as e:
        log("warn", f"httpx result parsing error: {str(e)[:100]}")
    log("ok", f"httpx reported {len(httpx_hits)} live")
    action("HTTP liveness probing", "httpx", "done", f"{len(httpx_hits)} alive")
else:
    log("warn", "httpx unavailable; using built-in HTTP probe")
    action("HTTP liveness probing", "httpx", "skipped", "Tool unavailable")
progress("alive", 45, "Fill in response headers and body")

# ---------------------------------------------------------------- 详细抓取
# httpx 结果作为「存活主机清单」，再对每台主机做 https/http 双协议细抓：
# 既补齐响应头与正文供规则引擎匹配，也能检出「仍可明文 HTTP 访问」的风险。
if httpx_hits:
    live_hosts = []
    for u in httpx_hits:
        h = (urlparse(u).hostname or "").lower()
        if h and h not in live_hosts:
            live_hosts.append(h)
    targets = [f"{sch}://{h}" for h in live_hosts[:cap] for sch in ("https", "http")]
    log("info", f"httpx confirmed {len(live_hosts)} live hosts, dual-protocol completed {len(targets)} responses")
else:
    targets = urls
limiter = common.RateLimiter(cfg["rps"])


def job(u):
    return http_fetch(u, timeout=cfg["timeout"], follow=True)


results = parallel(job, targets, workers=cfg["workers"], limiter=limiter)
seen_host, alive = set(), []

def push(r, u=""):
    """Normalize a single response into a live asset and write it to the event stream."""
    if isinstance(r, dict) and "_error" in r:
        return False
    if not r.get("ok") or not r.get("status"):
        return False
    host = (urlparse(r["url"]).hostname or "").lower()
    key = (host, r["url"].split(":", 1)[0])
    if key in seen_host:
        return False  # 同一 host 的 http/https 各保留一条，用于明文传输检测
    seen_host.add(key)
    tech = detect(r)
    hx = httpx_hits.get(u or r["url"], {})
    if hx.get("tech"):
        names = {t["name"] for t in tech}
        for t in (hx["tech"] if isinstance(hx["tech"], list) else [hx["tech"]]):
            nm = str(t).split(":")[0].strip()
            if nm and nm not in names:
                tech.append({"name": nm, "version": "", "category": "httpx"})
    alive.append({
        "url": r["url"], "host": host, "status": r["status"], "title": r["title"],
        "server": r["server"], "headers": r["headers"], "body": r["body"][:60000],
        "length": r["length"], "ip": r["ip"], "elapsed": r["elapsed"],
        "tech": tech, "methods_allow": "",
    })
    record("asset", {"kind": "url", "value": r["url"], "ip": r["ip"], "status": r["status"],
                     "title": r["title"], "tech": ", ".join(t["name"] for t in tech),
                     "server": r["server"], "source": "Liveness probe", "cdn": ""}, "alive")
    return True

for u, r in results:
    push(r, u)

if not alive:
    log("warn", "Batch probe returned no results; running fallback probe on root domain")
    for u in (f"https://{root}", f"http://{root}"):
        push(http_fetch(u, timeout=cfg["timeout"]), u)
action("Liveness probing fallback", "Built-in HTTP client", "done", f"{len(targets)} URLs")
action("Web fingerprinting", "Built-in fingerprint library", "done", f"{sum(len(r['tech']) for r in alive)} fingerprints")

# ---------------------------------------------------------------- HTTP 方法 / TLS
if cfg["methods"] and alive:
    def opt(r):
        return http_fetch(r["url"], timeout=4, method="OPTIONS", follow=False)
    sample = alive[:min(20, len(alive))]
    for r, res in parallel(opt, sample, workers=10, limiter=common.RateLimiter(15)):
        if isinstance(res, dict) and "_error" not in res:
            r["methods_allow"] = res["headers"].get("allow", "")

# ---------------------------------------------------------------- favicon hash
# Shodan 兼容 fmhash：同一套系统 / SaaS 常复用相同图标，可按 hash 归并资产。
fav_targets = alive[:30]
if fav_targets:
    log("info", f"Compute favicon hash for {len(fav_targets)} sites")
    def fav_job(r):
        return http_bytes(r["url"].rstrip("/") + "/favicon.ico", timeout=4)
    for r, fav in parallel(fav_job, fav_targets, workers=10, limiter=common.RateLimiter(15)):
        if not isinstance(fav, dict) or not fav.get("ok"):
            continue
        raw, ct = fav.get("body", b""), fav.get("content_type", "")
        is_img = raw[:4] in (b"\x00\x00\x01\x00", b"\x89PNG") or raw[:3] == b"GIF" \
            or b"<svg" in raw[:512].lower() or ct.startswith("image/")
        if not (is_img and 8 <= len(raw) <= 262144):
            continue
        h = favicon_hash(raw)
        if h == -1:
            continue
        r["favicon_hash"] = h
        r["tech"].append({"name": f"favicon:{h}", "version": "", "category": "Favicon"})
    action("Favicon fingerprinting", "Built-in hashing", "done", f"{sum(1 for r in alive if r.get('favicon_hash'))} sites")
else:
    action("Favicon fingerprinting", "Built-in hashing", "skipped", "No live sites")

tls_rows = []
if cfg["tls"]:
    tls_hosts = []
    for r in alive:
        if r["url"].startswith("https://") and r["host"] not in tls_hosts:
            tls_hosts.append(r["host"])
    for h, t in parallel(lambda h: tls_info(h, 443, cfg["timeout"]), tls_hosts[:25], workers=8):
        if isinstance(t, dict) and "_error" not in t:
            tls_rows.append(t)
if cfg["tls"]:
    action("TLS certificate verification", "Built-in TLS detection", "done", f"{len(tls_rows)} items")
else:
    action("TLS certificate verification", "Built-in TLS detection", "skipped", "Profile not enabled")
save_data(work, "tls.json", tls_rows)

# 证书 SAN 子域扩展（tlsx 思路）：SAN 里出现范围内的新主机 → 并入 hosts.json 并记为资产
try:
    _known = {h.get("host") for h in hosts} | {r.get("host") for r in alive}
    _san_new = []
    for t in tls_rows:
        for san in (t.get("san") or []):
            if san and san not in _known and common.in_scope(san, root):
                _known.add(san)
                _san_new.append({"host": san, "ips": common.resolve_v4(san, timeout=1.5), "cname": "",
                                 "source": "TLS certificate SAN", "cdn": "", "cclass": ""})
    if _san_new:
        hosts.extend(_san_new)
        save_data(work, "hosts.json", hosts)
        for hrow in _san_new:
            record("asset", {"kind": "subdomain", "value": hrow["host"], "source": "TLS certificate SAN"})
        log("ok", f"Certificate SAN discovered {len(_san_new)} new subdomains: {', '.join(h['host'] for h in _san_new[:5])}")
        action("Certificate SAN subdomain expansion", "Built-in TLS detection", "done", f"{len(_san_new)} new hosts")
    else:
        action("Certificate SAN subdomain expansion", "Built-in TLS detection", "done", "No new hosts")
    stat("san_subdomains", len(_san_new), "alive")
except Exception as e:
    log("warn", f"Certificate SAN extension error: {str(e)[:100]}")

# WAF / 防火墙指纹 → 记为「扫描遇到的问题」（单次扫描与公司资产页都会展示）
try:
    from common import issue as _issue
    import waf as _waf
    _seen = set()
    for _r in alive:
        _w = _waf.detect(_r.get("headers") or {}, _r.get("body") or "", int(_r.get("status") or 0))
        if _w and _r.get("host") not in _seen:
            _seen.add(_r.get("host"))
            _issue("waf", _r.get("host", ""), f"Detected WAF/protection device: {_w}",
                   f"HTTP {_r.get('status')} {_r.get('url', '')}", "WAF fingerprint library")
    if _seen:
        action("WAF fingerprinting", "Built-in WAF fingerprint database", "done", f"{len(_seen)} hosts matched WAF/protection devices")
    else:
        action("WAF fingerprinting", "Built-in WAF fingerprint database", "done", "No match against known WAF fingerprints")
except Exception as _e:
    log("warn", f"WAF fingerprinting error: {str(_e)[:80]}")

save_data(work, "alive.json", alive)
stat("alive", len(alive), "alive")
stat("fingerprints", sum(len(r["tech"]) for r in alive), "alive")
progress("alive", 100, f"{len(alive)} live web assets")
log("ok", f"[Liveness Check] Completed: {len(alive)} live URLs, {len({r['host'] for r in alive})} hosts, {len(tls_rows)} TLS checks")
