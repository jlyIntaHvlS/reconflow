#!/usr/bin/env python3
"""阶段 2 · DNS 解析与暴露面归一（A/CNAME/NS/MX/TXT/AXFR、C 段聚合、CDN 识别）。

对应「资产梳理 / 攻击路径预判 / 域名与解析安全」。输出 hosts.json、ips.txt。
"""
from __future__ import annotations

import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))
from common import (action, emit, load_data, log, parallel, progress, record, resolve_v4, doh_resolve,
                    run_tool, save_data, stage_args, stat, tool, dig)
from fingerprint import CDN_HINTS
import common

a = stage_args()
root, cfg, work = a.target, a.cfg, a.work
subs = load_data(work, "subs.json", [{"domain": root, "source": "Root domain"}])
wildcard = load_data(work, "wildcard.json", {"wildcard": False}).get("wildcard", False)
log("info", f"[DNS resolution] Started, {len(subs)} domains to resolve")
progress("dns", 5, "Resolve A / CNAME records")

# ---------------------------------------------------------------- NS / MX / TXT / AXFR
ns = [x.rstrip(".") for x in (dig(root, "NS") or [])]
mx = dig(root, "MX")
txt = dig(root, "TXT")
axfr = ""
if tool("dig") and ns:
    for n in ns[:2]:
        rc, out, _ = run_tool(["dig", "+short", "+time=2", "+tries=1", "axfr", f"@{n.rstrip('.')}", root], timeout=8)
        if rc == 0 and out.strip() and root in out and "XFR size" not in out:
            axfr = n.rstrip(".")
            break
log("info", f"NS: {len(ns)} | MX: {len(mx)} | TXT: {len(txt)} | AXFR: {'available(' + axfr + ')' if axfr else 'restricted'}")
action("NS/MX/TXT resolution", "dig", "done", f"NS {len(ns)} / MX {len(mx)} / TXT {len(txt)}")
action("Zone transfer detection", "dig", "done", f"AXFR {'available: ' + axfr if axfr else 'restricted'}")
if ns:
    stat("ns", len(ns), "dns")

# ---------------------------------------------------------------- 逐域解析
def job(s):
    d = s["domain"]
    ips = resolve_v4(d, timeout=2.0)
    if not ips:
        ips = doh_resolve(d, timeout=4.0)  # DoH 兜底（本地 DNS 被过滤/劫持时）
    cname = ""
    c = dig(d, "CNAME")
    if c:
        cname = c[0].rstrip(".")
    return {"host": d, "ips": ips, "cname": cname, "source": s.get("source", "")}


results = parallel(job, subs, workers=min(cfg["workers"], 40), limiter=common.RateLimiter(min(cfg["rps"] * 2, 80)))
rows = []
for it, r in results:
    if isinstance(r, dict) and "_error" not in r:
        rows.append(r)
    else:
        rows.append({"host": it["domain"], "ips": [], "cname": "", "source": it.get("source", "")})
progress("dns", 65, "C-class aggregation and CDN identification")

# 根域兜底：任何情况下根域都应进入资产库并参与后续端口/存活探测
if root not in [r["host"] for r in rows]:
    rows.append({"host": root, "ips": resolve_v4(root, timeout=2), "cname": "", "source": "Root domain fallback"})

# ---------------------------------------------------------------- C 段 / CDN
csegments = Counter()
cdn_count = 0
for r in rows:
    cdn = ""
    cname = (r["cname"] or "").lower()
    hint = next((h for h in CDN_HINTS if h in cname), "")
    if hint:
        cdn = hint
    r["cdn"] = cdn
    r["cclass"] = ""
    if r["ips"]:
        r["cclass"] = ".".join(r["ips"][0].split(".")[:3]) + ".0/24"
        csegments[r["cclass"]] += 1
    if cdn:
        cdn_count += 1
    record("asset", {"kind": "host", "value": r["host"], "ip": ",".join(r["ips"]),
                     "cname": r["cname"], "cdn": cdn, "cclass": r["cclass"],
                     "source": r["source"], "status": 0, "title": "", "tech": "", "server": ""}, "dns")

ips = sorted({ip for r in rows for ip in r["ips"] if common.is_public_ip(ip)})
action("A/CNAME resolution", "Built-in resolver", "done", f"Resolved {len(rows)} domains")
action("C-segment aggregation", "Built-in aggregation", "done", f"{len(csegments)} C-segments")
action("CDN identification", "Built-in rules", "done", f"{cdn_count} CDN assets")
save_data(work, "hosts.json", rows)
(Path(work) / "ips.txt").write_text("\n".join(ips) + "\n", encoding="utf-8")
save_data(work, "dns_meta.json", {"ns": ns, "mx": mx, "txt": txt, "axfr": axfr,
                                  "wildcard": wildcard, "csegments": dict(csegments),
                                  "cdn_count": cdn_count})
stat("hosts", len(rows), "dns")
stat("ips", len(ips), "dns")
stat("csegments", len(csegments), "dns")
emit({"type": "meta", "stage": "dns", "axfr": axfr, "wildcard": wildcard,
      "csegments": dict(csegments), "cdn_count": cdn_count, "ns": ns, "mx": mx, "txt": txt})
progress("dns", 100, f"Resolved {len(rows)} domains / {len(ips)} IPs / {len(csegments)} C segments")
log("ok", f"[DNS resolution] Done: {sum(1 for r in rows if r['ips'])} resolvable domains, {len(ips)} unique IPs, {cdn_count} CDN assets")
