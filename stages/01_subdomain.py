#!/usr/bin/env python3
"""阶段 1 · 子域名枚举（被动情报 + 证书透明 + 搜索引擎 + DNS 字典爆破 + 泛解析检测）。

对应「互联网暴露面梳理 / 影子资产发现」。输出 subs.json。
"""
from __future__ import annotations

import json
import random
import re
import string
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))
from common import (WORDLISTS, action, emit, http_fetch, in_scope, log, parallel, progress,
                    record, resolve_v4, run_tool, save_data, stage_args, stat, tool, valid_domain)
import common

a = stage_args()
root, cfg, work = a.target, a.cfg, a.work
# feature switches from Settings (unchecked in the UI -> disabled here)
if not a.feat("sub_passive"):
    cfg["sub_sources"] = False
if not a.feat("sub_brute"):
    cfg["bruteforce"] = False
log("info", f"[Subdomain enumeration] Started, target {root}, profile {cfg['label']}")
progress("subdomain", 3, "Initialize recon sources")

found = {}  # domain -> source


def add(items, source):
    n = 0
    for d in items:
        d = (d or "").strip().lower().strip(".").replace("\r", "")
        d = re.sub(r"^https?://", "", d).split("/")[0].split(":")[0]
        if not valid_domain(d) or not in_scope(d, root):
            continue
        if d not in found:
            found[d] = source
            n += 1
    return n


add([root], "Root domain")

# ---------------------------------------------------------------- 被动源 1: subfinder
if cfg["sub_sources"] and tool("subfinder"):
    log("info", "Call subfinder passive enumeration")
    tmo = {"quick": 75, "standard": 90, "deep": 90}[a.profile]
    # subfinder -max-time 单位为分钟；外层再设硬超时
    rc, out, err = run_tool(["subfinder", "-d", root, "-silent", "-timeout", "8", "-max-time", "1"], timeout=tmo)
    n = add(out.splitlines(), "subfinder")
    log("ok", f"subfinder found {n} subdomains" + (f"（{err.strip()[:80]}）" if rc not in (0,) and err.strip() else ""))
    action("Passive subdomain enumeration", "subfinder", "done", f"Found {n}")
    # 被动源偶发限流时，用 amass passive 兜底，避免子域阶段空手而归
    if n == 0 and tool("amass") and a.profile != "quick":
        log("info", "subfinder returned no results; fallback to amass passive for supplementation")
        prefix = str(Path(work) / ".amass")
        rc2, out2, err2 = run_tool(["amass", "enum", "-passive", "-d", root, "-timeout", "1", "-oA", prefix], timeout=90)
        lines = out2.splitlines()
        af = Path(prefix + ".txt")
        if af.is_file():
            lines += af.read_text(encoding="utf-8", errors="replace").splitlines()
        n2 = add(lines, "amass passive")
        log("ok", f"amass passive discovered {n2} subdomains")
        action("Passive enumeration supplement", "amass", "done", f"Found {n2}")
else:
    log("warn", "subfinder unavailable or skipped by profile; using built-in passive sources")
    action("Passive subdomain enumeration", "subfinder", "skipped", "Tool unavailable or skipped by profile")
progress("subdomain", 15, "Passive intelligence sources")

# ---------------------------------------------------------------- 被动源 2: 证书透明日志
def crtsh():
    urls = [f"https://crt.sh/?q=%25.{root}&output=json",
            f"https://crt.sh/?q={root}&output=json"]
    out = []
    for u in urls:
        r = http_fetch(u, timeout=6)
        if not r["ok"] or not r["body"].strip().startswith("["):
            continue
        try:
            for item in json.loads(r["body"]):
                for v in (item.get("name_value", ""), item.get("common_name", "")):
                    out.extend(str(v).replace("\\n", "\n").splitlines())
        except Exception:
            pass
        break
    return [x.strip().lstrip("*.") for x in out]


def hackertarget():
    r = http_fetch(f"https://api.hackertarget.com/hostsearch/?q={root}", timeout=6)
    if not r.get("ok"):
        return []
    return [l.split(",", 1)[0] for l in r["body"].splitlines() if "," in l]


def rapiddns():
    r = http_fetch(f"https://rapiddns.io/subdomain/{root}?full=1", timeout=6)
    if not r.get("ok"):
        return []
    return re.findall(r"[\w.-]+\." + re.escape(root), r["body"], re.I)


def anubis():
    r = http_fetch(f"https://jldc.me/anubis/subdomains/{root}", timeout=6)
    if not r.get("ok"):
        return []
    try:
        return [x for x in json.loads(r["body"]) if isinstance(x, str)]
    except Exception:
        return []


if cfg["sub_sources"]:
    sources = [("Certificate transparency logs crt.sh", crtsh), ("HackerTarget", hackertarget),
               ("RapidDNS", rapiddns), ("AnubisDB", anubis)]
    for i, (name, fn) in enumerate(sources, 1):
        atool = "crt.sh" if "crt.sh" in name else name
        aname = "Certificate transparency logs" if "crt.sh" in name else "Passive intelligence sources"
        try:
            n = add(fn(), name)
            log("ok" if n else "info", f"{name} found {n} subdomains")
            action(aname, atool, "done", f"Found {n}")
        except Exception as e:
            log("warn", f"{name} source unavailable: {str(e)[:100]}")
            action(aname, atool, "skipped", str(e)[:120])
        progress("subdomain", 15 + 20 * i / len(sources), "Passive intelligence sources")

COMMON = {"www", "www2", "m", "api", "admin", "mail", "vpn", "oa", "sso", "portal", "app",
          "web", "login", "dev", "test", "git", "jenkins", "db", "redis", "es", "cdn",
          "static", "assets", "img", "file", "upload", "pay", "order", "user", "member",
          "manage", "console", "monitor", "nacos", "actuator", "swagger", "auth", "open",
          "gw", "gateway", "service", "svc", "shop", "mall", "crm", "erp", "bi", "data"}

# ---------------------------------------------------------------- 主动 DNS 爆破
wildcard = False
if cfg["bruteforce"]:
    progress("subdomain", 40, "DNS dictionary brute force")
    words = [w.strip() for w in (WORDLISTS / "subdomains.txt").read_text(encoding="utf-8").splitlines()
             if w.strip() and not w.startswith("#")]
    # 字典按档位截断（SecLists 扩充后更长）：快速 400 / 标准 1000 / 深度全量，控制请求量避免被限流
    _cap = {"quick": 400, "standard": 1000}.get(cfg.get("label", ""), 0)
    if _cap and len(words) > _cap:
        words = words[:_cap]
    # 泛解析检测：随机不存在的子域
    rnd = "rf" + "".join(random.choices(string.ascii_lowercase + string.digits, k=14))
    wc_ips = resolve_v4(f"{rnd}.{root}", timeout=2)
    wildcard = bool(wc_ips)
    if wildcard:
        log("warn", f"Detected DNS wildcard resolution (random subdomains resolve to {','.join(wc_ips)}); brute force will deduplicate by IP fingerprint")
    action("Wildcard detection", "Built-in resolver", "done", "Wildcard resolution detected" if wildcard else "No wildcard resolution found")
    log("info", f"DNS dictionary brute force: {len(words)} entries, concurrency {cfg['workers']}")
    candidates = [f"{w}.{root}" for w in words]

    def job(d):
        ips = resolve_v4(d, timeout=1.6)
        return (d, ips) if ips else None

    if a.feat("py_engine"):
        import asyncio
        import async_scan
        pyr = asyncio.run(async_scan.dns_brute(root, words, rps=min(cfg["rps"], 40), workers=cfg["workers"]))
        results = [(r["domain"], (r["domain"], r["ips"])) for r in pyr]
        action("DNS dictionary brute force", "Python asyncio", "done", f"Resolved {len(pyr)} subdomains")
    else:
        results = parallel(job, candidates, workers=cfg["workers"], limiter=common.RateLimiter(min(cfg["rps"], 60)))
        action("DNS dictionary brute force", "Built-in thread pool", "done", f"{len(candidates)} candidates")
    baseline = set(wc_ips) if wildcard else set()
    n = 0
    for it, res in results:
        if isinstance(res, dict) or not res:
            continue
        d, ips = res
        # 泛解析按 IP 去重，但 CDN 共用 IP 的常见业务前缀（www/api 等）可能是真实资产，保留
        _label = d[: -len(root)].rstrip(".") if d.endswith("." + root) else d
        if baseline and set(ips) <= baseline and _label.split(".")[0] not in COMMON:
            continue  # 泛解析噪声
        if d not in found:
            found[d] = "DNS dictionary brute force"
            n += 1
    log("ok", f"DNS brute force found {n} new subdomains")
    action("DNS dictionary brute force", "Built-in resolver", "done", f"{len(words)} wordlist entries, {n} added")
else:
    log("info", "Quick verification profile skips DNS dictionary brute force")
    action("DNS dictionary brute force", "Built-in resolver", "skipped", "Skipped by quick verification profile")
progress("subdomain", 75, "Normalize results")

# ---------------------------------------------------------------- 收尾：智能排序 + 可解析性优先
# 被动源常掺入大量示例/随机子域（CT 日志噪声），必须按资产价值排序后再截断，
# 并对高分候选做一次并发解析验证，保证根域与真实资产进入后续流水线。

def score(d):
    if d == root:
        return 100000
    label = d[: -len(root)].rstrip(".")
    src = found.get(d, "")
    s = 3000 if src == "DNS dictionary brute force" else 0
    if label in COMMON:
        s += 6000
    elif label.split(".")[0] in COMMON:
        s += 2500
    s += max(0, 300 - len(label) * 5)
    if label.isdigit():
        s -= 800
    if re.search(r"\d{6,}", label):
        s -= 600
    if len(label) > 24:
        s -= 500
    if re.search(r"[a-z]{3,}\d{4,}|\d{4,}[a-z]{3,}", label):
        s -= 400
    return s

ordered = sorted(found.items(), key=lambda kv: -score(kv[0]))
shortlist = ordered[:max(60, int(cfg["max_subs"] * 1.5))]
log("info", f"{len(found)} candidates; performing resolution validation on the top {len(shortlist)} high-value candidates")
probe = parallel(lambda kv: bool(resolve_v4(kv[0], timeout=1.2)), shortlist,
                 workers=min(cfg["workers"] * 2, 60), limiter=common.RateLimiter(120))
verified = [kv for kv, ok in probe if ok and not isinstance(ok, dict)]
rest = [kv for kv, ok in probe if not ok or isinstance(ok, dict)] + ordered[len(shortlist):]

def is_noise(d):
    """One-off/random example subdomains commonly found in certificate transparency logs are not real assets."""
    if d == root:
        return False
    label = d[: -len(root)].rstrip(".")
    if label.isdigit() or len(label) > 24:
        return True
    if re.search(r"\d{6,}", label) or re.search(r"[a-z]{3,}\d{4,}|\d{4,}[a-z]{3,}", label):
        return True
    if re.fullmatch(r"[0-9a-f]{16,}", label):
        return True
    return False

# subfinder 对被大量用作示例/测试的域会吐出上万条证书日志脏数据；
# 判定为异常海量源时，只采信「可解析」与「常见业务词/字典爆破」条目。
subfinder_n = sum(1 for s in found.values() if s == "subfinder")
noisy_source = subfinder_n > 5000
if noisy_source:
    log("warn", f"Passive source returned {subfinder_n} unusually large results (likely certificate-log noise domains); only resolvable and high-value entries accepted")
clean_rest = [kv for kv in rest if not is_noise(kv[0]) and (not noisy_source or score(kv[0]) >= 2500)]
chosen = (verified + clean_rest)[:cfg["max_subs"]]
if root not in [d for d, _ in chosen]:
    chosen.insert(0, (root, "Root domain"))
    chosen = chosen[:cfg["max_subs"]]
log("ok", f"Resolved and verified {len(verified)} high-value assets; removed {len(rest) - len(clean_rest)} CT random-noise entries, finally kept {len(chosen)}")

subs = [{"domain": d, "source": s, "root": root} for d, s in chosen]
save_data(work, "subs.json", subs)
(Path(work) / "subdomains.txt").write_text("\n".join(s["domain"] for s in subs) + "\n", encoding="utf-8")
save_data(work, "wildcard.json", {"wildcard": wildcard})

for s in subs:
    record("asset", {"kind": "subdomain", "value": s["domain"], "source": s["source"],
                     "ip": "", "status": 0, "title": "", "tech": "", "server": ""}, "subdomain")
stat("subdomains", len(subs), "subdomain")
emit({"type": "meta", "stage": "subdomain", "wildcard": wildcard})
progress("subdomain", 100, f"Found {len(subs)} subdomains")
log("ok", f"[subdomain] Done: {len(subs)} assets (wildcard: {'yes' if wildcard else 'no'})")
