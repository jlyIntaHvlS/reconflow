#!/usr/bin/env python3
"""阶段 6 · 漏洞检测与风险评级（内置规则引擎 + 可选 nuclei 模板增强）。

对应「漏洞扫描 / 渗透测试 / 基线检查 / 弱口令排查入口 / 敏感信息检查」。
输出 vulns.json、summary.json。所有结论均标注「确认 / 疑似」，不做任何利用性攻击。
"""
from __future__ import annotations

import json
import re
import sys
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))
from common import action, emit, load_data, log, progress, record, run_tool, save_data, stage_args, stat, tool
from vuln_rules import evaluate, summarize

a = stage_args()
root, cfg, work = a.target, a.cfg, a.work
if not a.feat("nuclei"):
    cfg["nuclei"] = False
if not a.feat("vulns"):
    log("info", "[漏洞检测] 已在设置中关闭，跳过")
    action("漏洞规则引擎", "内置规则", "skipped", "设置中已关闭")
    save_data(work, "vulns.json", [])
    stat("vulns", 0, "vulns")
    progress("vulns", 100, "skipped")
    raise SystemExit(0)
log("info", "[漏洞检测] 启动内置规则引擎")
progress("vulns", 5, "装载检测上下文")

alive = load_data(work, "alive.json", [])
paths = load_data(work, "paths.json", [])
ports = load_data(work, "ports.json", [])
tls = load_data(work, "tls.json", [])
hosts = load_data(work, "hosts.json", [])
meta = load_data(work, "dns_meta.json", {})

ctx = {
    "root": root, "alive": alive, "paths": paths, "ports": ports, "tls": tls,
    "dns": [{"host": h["host"], "cname": h.get("cname", ""), "ips": h.get("ips", [])} for h in hosts],
    "wildcard": meta.get("wildcard", False), "axfr": meta.get("axfr", ""),
}
# 防御性兜底：即便上游存活阶段异常，也保证根域接受一次基础检测
if not ctx["alive"]:
    from common import http_fetch
    from fingerprint import detect
    r = http_fetch(f"https://{root}", timeout=cfg["timeout"])
    if r["ok"] and r["status"]:
        ctx["alive"] = [{"url": r["url"], "status": r["status"], "headers": r["headers"],
                         "body": r["body"], "title": r["title"], "server": r["server"],
                         "tech": detect(r), "methods_allow": ""}]
        log("warn", "上游存活结果为空，已对根域补充基础检测")
# 若存活列表为空，再用端口扫描得到的非标准 Web 端口补全 alive（例如 http://host:8080）
if not ctx["alive"]:
    from common import http_fetch as _hf
    from fingerprint import detect as _detect
    _hosts = load_data(work, "hosts.json", [])
    _names = {h.get("host") for h in _hosts if h.get("host")} | {root}
    for _p in ports:
        _port = int(_p.get("port", 0) or 0)
        _h = _p.get("host", "")
        if _port in (80, 443, 8000, 8080, 8081, 8088, 8443, 8888, 9000) and _h in _names:
            _scheme = "https" if _port in (443, 8443) else "http"
            _u = f"{_scheme}://{_h}:{_port}"
            _r = _hf(_u, timeout=cfg["timeout"])
            if _r["ok"] and _r["status"]:
                ctx["alive"].append({"url": _r["url"], "status": _r["status"], "headers": _r["headers"],
                                     "body": _r["body"], "title": _r["title"], "server": _r["server"],
                                     "tech": _detect(_r), "methods_allow": ""})
    if ctx["alive"]:
        log("ok", f"用端口扫描结果补全存活 Web 记录 {len(ctx['alive'])} 条")
vulns = evaluate(ctx)
log("ok", f"内置规则引擎产出 {len(vulns)} 条风险项")
action("漏洞规则引擎", "内置规则", "done", f"{len(vulns)} 条风险项")
progress("vulns", 50, "特征规则匹配完成")

# ---------------------------------------------------------------- Python 扩展检查（CORS / 开放重定向 / 可选默认口令）
try:
    import extra_checks
    import takeover
    _urls = sorted({r["url"] for r in ctx["alive"] if r.get("url")})[:8]
    ex = (extra_checks.check_cors(_urls, timeout=cfg["timeout"])
          + extra_checks.check_open_redirect(_urls, timeout=cfg["timeout"])
          + extra_checks.check_cookie_flags(_urls, timeout=cfg["timeout"]))
    ex += takeover.check(hosts, timeout=cfg["timeout"])
    if a.feat("creds") and _urls:
        ex += extra_checks.check_default_creds([u.rstrip("/") for u in _urls[:4]], timeout=cfg["timeout"])
    if ex:
        vulns += ex
    log("ok", f"Python 扩展检查（CORS/开放重定向/Cookie 属性" + ("/默认口令" if a.feat("creds") else "") + f"）发现 {len(ex)} 条")
    action("扩展 Web 检查", "Python 内置检查", "done", f"{len(ex)} 条")
except Exception as e:
    log("warn", f"扩展检查异常：{str(e)[:100]}")

# ---------------------------------------------------------------- nuclei 模板增强
nuclei_hits = 0
if cfg["nuclei"] and tool("nuclei") and ctx["alive"]:
    log("info", "调用 nuclei 模板库（限定 critical/high/medium，排除危险标签）")
    urls = sorted({r["url"] for r in ctx["alive"]})[:60]
    (Path(work) / "nuclei_targets.txt").write_text("\n".join(urls) + "\n", encoding="utf-8")
    out_file = str(Path(work) / "nuclei.jsonl")
    cmd = ["nuclei", "-l", str(Path(work) / "nuclei_targets.txt"), "-severity", "critical,high,medium",
           "-rl", "20", "-c", "10", "-timeout", "5", "-duc", "-silent", "-jsonl", "-o", out_file,
           "-etags", "dos,fuzz,bruteforce,headless,intrusive"]
    rc, out, err = run_tool(cmd, timeout=300)
    try:
        for line in Path(out_file).read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip().startswith("{"):
                continue
            j = json.loads(line)
            info = j.get("info", {}) or {}
            cls = info.get("classification", {}) or {}
            sev = str(info.get("severity", "info")).lower()
            sev_map = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危", "info": "信息"}
            cve = cls.get("cve-id", "")
            if isinstance(cve, list):
                cve = ",".join(cve)
            vulns.append({
                "rule": "NUCLEI-" + str(j.get("template-id", j.get("templateID", "unknown"))),
                "title": f"{info.get('name', '模板命中')}" + (f" ({cve})" if cve else ""),
                "severity": sev_map.get(sev, "中危"), "category": "已知高危漏洞",
                "asset": re.sub(r"^https?://", "", j.get("host", "")).split("/")[0],
                "url": j.get("matched-at", j.get("host", "")),
                "description": info.get("description", "") or "nuclei 模板命中，详见模板说明与响应证据。",
                "evidence": f"模板: {j.get('template-id','')} | matched-at: {j.get('matched-at','')} | {str(j.get('matcher-name',''))}",
                "remediation": (cls.get("cwe-id", "") and "参考 CWE 修复建议；") + "按官方公告升级组件或修正配置，并复测验证。",
                "remediation_en": (("See the CWE guidance; " if cls.get("cwe-id", "") else "") +
                                   "upgrade the component or fix the configuration per the vendor advisory, then re-test."),
                "confidence": "确认", "cwe": ",".join(cls.get("cwe-id", []) or []) if isinstance(cls.get("cwe-id"), list) else str(cls.get("cwe-id", "")),
                "owasp": "A06 自带缺陷和过时的组件", "cve": cve,
                "cvss": float(cls.get("cvss-score") or 0) or {"严重": 9.5, "高危": 7.8, "中危": 5.5}.get(sev_map.get(sev, ""), 0),
                "source": "nuclei 模板",
            })
            nuclei_hits += 1
    except Exception as e:
        log("warn", f"nuclei 结果解析失败：{str(e)[:100]}")
    log("ok", f"nuclei 命中 {nuclei_hits} 条")
    action("模板化漏洞检测", "nuclei", "done", f"命中 {nuclei_hits} 条")
elif cfg["nuclei"]:
    log("info", "nuclei 未安装，使用内置规则引擎完成全量检测")
    action("模板化漏洞检测", "nuclei", "skipped", "工具未安装")
progress("vulns", 80, "风险分级与去重")

# ---------------------------------------------------------------- 归一化
seen, uniq = set(), []
for v in vulns:
    k = (v["rule"], v["asset"], v["url"])
    if k in seen:
        continue
    seen.add(k)
    uniq.append(v)
from vuln_rules import SEV_ORDER
uniq.sort(key=lambda x: (-SEV_ORDER.get(x["severity"], 0), x["category"], x["rule"]))

sev_count = summarize(uniq)
cat_count = dict(Counter(v["category"] for v in uniq))
rule_count = dict(Counter(v["rule"] for v in uniq).most_common(20))
summary = {
    "root": root, "profile": cfg["label"], "total": len(uniq),
    "severity": sev_count, "categories": cat_count, "top_rules": rule_count,
    "assets": {"subdomains": len(load_data(work, "subs.json", [])),
               "alive": len(alive), "ports": len(ports), "paths": len(paths)},
    "nuclei_hits": nuclei_hits,
    "priority": {
        "P0-立即整改": sev_count.get("严重", 0) + sev_count.get("高危", 0),
        "P1-限期整改": sev_count.get("中危", 0),
        "P2-持续加固": sev_count.get("低危", 0) + sev_count.get("信息", 0),
    },
}
save_data(work, "vulns.json", uniq)
save_data(work, "summary.json", summary)
for v in uniq:
    record("vuln", v, "vulns")
for k, n in sev_count.items():
    stat("sev_" + k, n, "vulns")
stat("vulns", len(uniq), "vulns")
progress("vulns", 100, f"确认 {len(uniq)} 条风险项")
log("ok", f"[漏洞检测] 完成：严重 {sev_count.get('严重',0)} / 高危 {sev_count.get('高危',0)} / "
          f"中危 {sev_count.get('中危',0)} / 低危 {sev_count.get('低危',0)} / 信息 {sev_count.get('信息',0)}")
