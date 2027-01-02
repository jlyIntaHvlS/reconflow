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
    tmo = {"quick": 75, "standard": 90, "deep": 90}[a.profile]
    # subfinder -max-time 单位为分钟；外层再设硬超时
    rc, out, err = run_tool(["subfinder", "-d", root, "-silent", "-timeout", "8", "-max-time", "1"], timeout=tmo)
    n = add(out.splitlines(), "subfinder")
    log("ok", f"subfinder 发现 {n} 个子域名" + (f"（{err.strip()[:80]}）" if rc not in (0,) and err.strip() else ""))
    action("被动子域枚举", "subfinder", "done", f"发现 {n} 个")
    # 被动源偶发限流时，用 amass passive 兜底，避免子域阶段空手而归
    if n == 0 and tool("amass") and a.profile != "quick":
        log("info", "subfinder 无结果，改用 amass passive 补充")
        prefix = str(Path(work) / ".amass")
        rc2, out2, err2 = run_tool(["amass", "enum", "-passive", "-d", root, "-timeout", "1", "-oA", prefix], timeout=90)
        lines = out2.splitlines()
        af = Path(prefix + ".txt")
        if af.is_file():
            lines += af.read_text(encoding="utf-8", errors="replace").splitlines()
        n2 = add(lines, "amass passive")
        log("ok", f"amass passive 发现 {n2} 个子域名")
        action("被动枚举补充", "amass", "done", f"发现 {n2} 个")
else:
    log("warn", "subfinder 不可用或档位跳过，改用内置被动源")
    action("被动子域枚举", "subfinder", "skipped", "工具不可用或档位跳过")
progress("subdomain", 15, "被动情报源")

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
    sources = [("证书透明日志 crt.sh", crtsh), ("HackerTarget", hackertarget),
               ("RapidDNS", rapiddns), ("AnubisDB", anubis)]
    for i, (name, fn) in enumerate(sources, 1):
        atool = "crt.sh" if "crt.sh" in name else name
        aname = "证书透明日志" if "crt.sh" in name else "被动情报源"
        try:
            n = add(fn(), name)
            log("ok" if n else "info", f"{name} 发现 {n} 个子域名")
            action(aname, atool, "done", f"发现 {n} 个")
        except Exception as e:
            log("warn", f"{name} 源不可用：{str(e)[:100]}")
            action(aname, atool, "skipped", str(e)[:120])
        progress("subdomain", 15 + 20 * i / len(sources), "被动情报源")

COMMON = {"www", "www2", "m", "api", "admin", "mail", "vpn", "oa", "sso", "portal", "app",
          "web", "login", "dev", "test", "git", "jenkins", "db", "redis", "es", "cdn",
          "static", "assets", "img", "file", "upload", "pay", "order", "user", "member",
          "manage", "console", "monitor", "nacos", "actuator", "swagger", "auth", "open",
          "gw", "gateway", "service", "svc", "shop", "mall", "crm", "erp", "bi", "data"}

# ---------------------------------------------------------------- 主动 DNS 爆破
wildcard = False
if cfg["bruteforce"]:
    progress("subdomain", 40, "DNS 字典爆破")
    words = [w.strip() for w in (WORDLISTS / "subdomains.txt").read_text(encoding="utf-8").splitlines()
             if w.strip() and not w.startswith("#")]
    # 字典按档位截断（SecLists 扩充后更长）：快速 400 / 标准 1000 / 深度全量，控制请求量避免被限流
    _cap = {"快速": 400, "标准": 1000}.get(cfg.get("label", ""), 0)
    if _cap and len(words) > _cap:
        words = words[:_cap]
    # 泛解析检测：随机不存在的子域
    rnd = "rf" + "".join(random.choices(string.ascii_lowercase + string.digits, k=14))
    wc_ips = resolve_v4(f"{rnd}.{root}", timeout=2)
    wildcard = bool(wc_ips)
    if wildcard:
        log("warn", f"检测到 DNS 泛解析（随机子域解析到 {','.join(wc_ips)}），爆破将按 IP 指纹去重")
    action("泛解析检测", "内置解析器", "done", "命中泛解析" if wildcard else "未发现泛解析")
    log("info", f"DNS 字典爆破 {len(words)} 条，并发 {cfg['workers']}")
    candidates = [f"{w}.{root}" for w in words]

    def job(d):
        ips = resolve_v4(d, timeout=1.6)
        return (d, ips) if ips else None

    if a.feat("py_engine"):
        import asyncio
        import async_scan
        pyr = asyncio.run(async_scan.dns_brute(root, words, rps=min(cfg["rps"], 40), workers=cfg["workers"]))
        results = [(r["domain"], (r["domain"], r["ips"])) for r in pyr]
        action("DNS 字典爆破", "Python asyncio", "done", f"解析出 {len(pyr)} 个子域")
    else:
        results = parallel(job, candidates, workers=cfg["workers"], limiter=common.RateLimiter(min(cfg["rps"], 60)))
        action("DNS 字典爆破", "内置线程池", "done", f"候选 {len(candidates)} 条")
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
            found[d] = "DNS 字典爆破"
            n += 1
    log("ok", f"DNS 爆破新增 {n} 个子域名")
    action("DNS 字典爆破", "内置解析器", "done", f"{len(words)} 条字典，新增 {n} 个")
else:
    log("info", "快速核验档位跳过 DNS 字典爆破")
    action("DNS 字典爆破", "内置解析器", "skipped", "快速核验档位跳过")
progress("subdomain", 75, "结果归一化")

# ---------------------------------------------------------------- 收尾：智能排序 + 可解析性优先
# 被动源常掺入大量示例/随机子域（CT 日志噪声），必须按资产价值排序后再截断，
# 并对高分候选做一次并发解析验证，保证根域与真实资产进入后续流水线。

def score(d):
    if d == root:
        return 100000
    label = d[: -len(root)].rstrip(".")
    src = found.get(d, "")
    s = 3000 if src == "DNS 字典爆破" else 0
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
log("info", f"候选 {len(found)} 个，对前 {len(shortlist)} 个高价值候选做解析验证")
probe = parallel(lambda kv: bool(resolve_v4(kv[0], timeout=1.2)), shortlist,
                 workers=min(cfg["workers"] * 2, 60), limiter=common.RateLimiter(120))
verified = [kv for kv, ok in probe if ok and not isinstance(ok, dict)]
rest = [kv for kv, ok in probe if not ok or isinstance(ok, dict)] + ordered[len(shortlist):]

def is_noise(d):
    """证书透明日志里常见的一次性/随机示例子域，不是真实资产。"""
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
    log("warn", f"被动源返回 {subfinder_n} 条异常海量结果（疑似证书日志噪声域），仅采信可解析与高价值条目")
clean_rest = [kv for kv in rest if not is_noise(kv[0]) and (not noisy_source or score(kv[0]) >= 2500)]
chosen = (verified + clean_rest)[:cfg["max_subs"]]
if root not in [d for d, _ in chosen]:
    chosen.insert(0, (root, "根域"))
    chosen = chosen[:cfg["max_subs"]]
log("ok", f"解析验证通过 {len(verified)} 个高价值资产；剔除 CT 随机噪声 {len(rest) - len(clean_rest)} 条，最终保留 {len(chosen)} 个")

subs = [{"domain": d, "source": s, "root": root} for d, s in chosen]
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
