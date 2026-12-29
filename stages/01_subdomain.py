#!/usr/bin/env python3
"""阶段 1 · 子域名枚举（被动情报 + 证书透明 + 搜索引擎 + DNS 字典爆破 + 泛解析检测）。

对应 HW「互联网暴露面梳理 / 影子资产发现」。输出 subs.json。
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
from common import (WORDLISTS, emit, http_fetch, in_scope, log, parallel, progress,
                    record, resolve_v4, run_tool, save_data, stage_args, stat, tool, valid_domain)
import common

a = stage_args()
root, cfg, work = a.target, a.cfg, a.work
log("info", f"[子域枚举] 启动，目标 {root}，档位 {cfg['label']}")
progress("subdomain", 3, "初始化侦察源")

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


add([root], "根域")

# ---------------------------------------------------------------- 被动源 1: subfinder
if cfg["sub_sources"] and tool("subfinder"):
    log("info", "调用 subfinder 被动枚举")
    rc, out, err = run_tool(["subfinder", "-d", root, "-silent", "-timeout", "8", "-max-time", "90"], timeout=110)
    n = add(out.splitlines(), "subfinder")
    log("ok", f"subfinder 发现 {n} 个子域名" + (f"（{err.strip()[:80]}）" if rc not in (0,) and err.strip() else ""))
else:
    log("warn", "subfinder 不可用或档位跳过，改用内置被动源")
progress("subdomain", 15, "被动情报源")

# ---------------------------------------------------------------- 被动源 2: 证书透明日志
def crtsh():
    urls = [f"https://crt.sh/?q=%25.{root}&output=json",
            f"https://crt.sh/?q={root}&output=json"]
    out = []
    for u in urls:
        r = http_fetch(u, timeout=10)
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
    r = http_fetch(f"https://api.hackertarget.com/hostsearch/?q={root}", timeout=10)
    return [l.split(",", 1)[0] for l in r["body"].splitlines() if "," in l]


def rapiddns():
    r = http_fetch(f"https://rapiddns.io/subdomain/{root}?full=1", timeout=10)
    return re.findall(r"[\w.-]+\." + re.escape(root), r["body"], re.I)


def anubis():
    r = http_fetch(f"https://jldc.me/anubis/subdomains/{root}", timeout=10)
    try:
        return [x for x in json.loads(r["body"]) if isinstance(x, str)]
    except Exception:
        return []


if cfg["sub_sources"]:
    sources = [("证书透明日志 crt.sh", crtsh), ("HackerTarget", hackertarget),
               ("RapidDNS", rapiddns), ("AnubisDB", anubis)]
    for name, fn in sources:
        try:
            n = add(fn(), name)
            log("ok" if n else "info", f"{name} 发现 {n} 个子域名")
        except Exception as e:
            log("warn", f"{name} 源不可用：{str(e)[:100]}")
        progress("subdomain", 15 + 20 * (sources.index((name, fn)) + 1) / len(sources), "被动情报源")

# ---------------------------------------------------------------- 主动 DNS 爆破
wildcard = False
if cfg["bruteforce"]:
    progress("subdomain", 40, "DNS 字典爆破")
    words = [w.strip() for w in (WORDLISTS / "subdomains.txt").read_text(encoding="utf-8").splitlines()
             if w.strip() and not w.startswith("#")]
    # 泛解析检测：随机不存在的子域
    rnd = "rf" + "".join(random.choices(string.ascii_lowercase + string.digits, k=14))
    wc_ips = resolve_v4(f"{rnd}.{root}", timeout=2)
    wildcard = bool(wc_ips)
    if wildcard:
        log("warn", f"检测到 DNS 泛解析（随机子域解析到 {','.join(wc_ips)}），爆破将按 IP 指纹去重")
    log("info", f"DNS 字典爆破 {len(words)} 条，并发 {cfg['workers']}")
    candidates = [f"{w}.{root}" for w in words]

    def job(d):
        ips = resolve_v4(d, timeout=1.6)
        return (d, ips) if ips else None

    results = parallel(job, candidates, workers=cfg["workers"], limiter=common.RateLimiter(min(cfg["rps"], 60)))
    baseline = set(wc_ips) if wildcard else set()
    n = 0
    for it, res in results:
        if isinstance(res, dict) or not res:
            continue
        d, ips = res
        if baseline and set(ips) <= baseline:
            continue  # 泛解析噪声
        if d not in found:
            found[d] = "DNS 字典爆破"
            n += 1
    log("ok", f"DNS 爆破新增 {n} 个子域名")
else:
    log("info", "快速核验档位跳过 DNS 字典爆破")
progress("subdomain", 75, "结果归一化")

# ---------------------------------------------------------------- 收尾
subs = [{"domain": d, "source": s, "root": root} for d, s in sorted(found.items())]
if len(subs) > cfg["max_subs"]:
    log("warn", f"子域名数 {len(subs)} 超出档位上限 {cfg['max_subs']}，按来源优先级截断")
    subs = subs[:cfg["max_subs"]]
save_data(work, "subs.json", subs)
(Path(work) / "subdomains.txt").write_text("\n".join(s["domain"] for s in subs) + "\n", encoding="utf-8")
save_data(work, "wildcard.json", {"wildcard": wildcard})

for s in subs:
    record("asset", {"kind": "subdomain", "value": s["domain"], "source": s["source"],
                     "ip": "", "status": 0, "title": "", "tech": "", "server": ""}, "subdomain")
stat("subdomains", len(subs), "subdomain")
emit({"type": "meta", "stage": "subdomain", "wildcard": wildcard})
progress("subdomain", 100, f"发现 {len(subs)} 个子域名")
log("ok", f"[子域枚举] 完成，共 {len(subs)} 个资产（泛解析: {'是' if wildcard else '否'}）")
