#!/usr/bin/env python3
"""阶段 5 · 敏感路径 / 目录探测（ffuf 优先，内置并发 HTTP 兜底 + 软 404 过滤）。

对应「敏感信息清理 / 未授权访问 / 管理后台暴露面」。输出 paths.json。
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))
from common import (WORDLISTS, action, emit, http_fetch, load_data, log, parallel, progress,
                    record, run_tool, save_data, stage_args, stat, tool)
import common

a = stage_args()
root, cfg, work = a.target, a.cfg, a.work
if not a.feat("paths"):
    log("info", "[敏感路径] 已在设置中关闭，跳过")
    action("路径探测", "内置探测", "skipped", "设置中已关闭")
    save_data(work, "paths.json", [])
    stat("paths", 0, "paths")
    progress("paths", 100, "skipped")
    raise SystemExit(0)
alive = load_data(work, "alive.json", [])
ports = load_data(work, "ports.json", [])
log("info", "[敏感路径] 启动")
progress("paths", 5, "构造路径探测目标")

# 本次已解析出的授权 IP 白名单（ip_bases 与最终范围复核共用）
allowed_ips = set()
ipfile = Path(work) / "ips.txt"
if ipfile.exists():
    allowed_ips = {x.strip() for x in ipfile.read_text(encoding="utf-8").splitlines() if x.strip()}

dict_file = WORDLISTS / "sensitive_paths.txt"
paths = [p.strip() for p in dict_file.read_text(encoding="utf-8").splitlines() if p.strip() and not p.startswith("#")]
# ffuf 不识别 # 注释行，单独生成过滤后的词表
ffuf_words = Path(work) / ".ffuf-words.txt"
ffuf_words.write_text("\n".join(paths) + "\n", encoding="utf-8")
if cfg["paths"] == "top":
    paths = paths[:40]

# base URL：存活 Web 资产，按 host 去重、https 优先；再补充非标准 HTTP 端口
base_map = {}
for r in sorted(alive, key=lambda x: (not x["url"].startswith("https://"), x["url"])):
    base_map.setdefault(r["host"], r["url"].rstrip("/"))
web_ports = {int(p["port"]) for p in ports if int(p["port"]) in (80, 443, 8000, 8080, 8081, 8088, 8443, 8888, 9000, 7001, 5601, 9200)}
# IP 形式的基点常被 CDN/WAF 统一拦截，噪声大；仅深度档限量补充
ip_bases = []
if a.profile == "deep":
    for p in ports:
        port = int(p["port"])
        host = p["host"] or ""
        if port in web_ports and host not in base_map and re.match(r"^\d+\.\d+\.\d+\.\d+$", host):
            # 仅允许本次 DNS 阶段解析出的授权 IP，且必须是公网地址，防止越界探测
            if host not in allowed_ips or not common.is_public_ip(host):
                continue
            scheme = "https" if port in (443, 8443) else "http"
            ip_bases.append(f"{scheme}://{host}:{port}")
bases = list(base_map.values())[:8 if a.profile != "quick" else 4] + ip_bases[:2]
# 非标准 Web 端口（来自端口扫描、且属于范围内主机名）也作为探测基点，例如 http://host:8080
_hosts = load_data(work, "hosts.json", [])
host_names = {h.get("host") for h in _hosts if h.get("host")} | {root}
# 仅对根域 + 最多 3 个主机补充非标准 Web 端口基点（防止泛解析出大量子域把请求数放大）
_prefer = ([root] if root in host_names else []) + [h for h in sorted(host_names) if h != root][:3]
for p in ports:
    port = int(p.get("port", 0) or 0)
    h = p.get("host", "")
    if port in web_ports and port not in (80, 443) and h in _prefer:
        scheme = "https" if port == 8443 else "http"
        u = f"{scheme}://{h}:{port}"
        if u not in bases:
            bases.append(u)
if not bases:
    bases = [f"https://{root}"]
log("info", f"{len(bases)} 个探测基点 × {len(paths)} 条路径")

results = []
ffuf_done = False
py_done = False
# ---------------------------------------------------------------- pure-Python asyncio engine (default)
if a.feat("py_engine"):
    py_done = True
    import asyncio
    import async_scan
    _notes = []
    results = asyncio.run(async_scan.dir_fuzz(
        bases, paths, rps=min(float(cfg["rps"]), 12.0), timeout=cfg["timeout"],
        progress=lambda f: progress("paths", 8 + 70 * f, "asyncio 路径探测中"), notes=_notes))
    from common import issue as _issue
    for _n in _notes:
        _issue(_n["kind"], _n["host"], _n["detail"], _n.get("evidence", ""), _n.get("source", ""))
    log("ok", f"Python asyncio 路径探测命中 {len(results)} 条")
    action("路径探测", "Python asyncio", "done", f"{len(bases)} 个基点，命中 {len(results)} 条")
# ---------------------------------------------------------------- ffuf
if not py_done and tool("ffuf") and a.profile != "quick":
    ffuf_done = True
    for i, b in enumerate(bases):
        out_file = str(Path(work) / f".ffuf.{i}.json")
        rc, out, err = run_tool(["ffuf", "-u", f"{b}/FUZZ", "-w", str(ffuf_words),
                                 "-mc", "200,204,206,301,302,401,403", "-t", "30",
                                 "-timeout", "5", "-of", "json", "-o", out_file, "-s"], timeout=180)
        try:
            j = json.loads(Path(out_file).read_text(encoding="utf-8"))
            for r in j.get("results", []):
                results.append({"url": r.get("url", ""), "status": int(r.get("status", 0)),
                                "length": int(r.get("length", 0)), "title": "", "body": "",
                                "source": "ffuf"})
        except Exception as e:
            log("warn", f"ffuf 结果解析失败：{str(e)[:80]}")
        progress("paths", 5 + 70 * (i + 1) / max(1, len(bases)), "ffuf 目录探测")
    log("ok", f"ffuf 命中 {len(results)} 条")
    action("路径探测", "ffuf", "done" if results else "done",
           f"{len(bases)} 个基点，命中 {len(results)} 条")
    # 补齐命中项的正文（规则匹配需要）
    def enrich(r):
        return http_fetch(r["url"], timeout=cfg["timeout"], follow=False)
    for r, resp in parallel(enrich, results, workers=15, limiter=common.RateLimiter(cfg["rps"])):
        if isinstance(resp, dict) and "_error" not in resp:
            r["body"] = resp["body"][:60000]
            r["title"] = resp["title"]
            r["length"] = resp["length"] or r["length"]
    # WAF 统一响应 / 软 404 过滤：宁可少报，也不把 403 拦截页当「敏感文件暴露」
    baselines = {}
    for b in bases:
        rr = http_fetch(f"{b}/rf-nonexistent-{root.replace('.','')}-9f3a", timeout=cfg["timeout"], follow=False)
        baselines[b] = (rr["status"], rr["length"], rr["body"][:400])
    def valid(r):
        # 401/403 可能是需认证入口或敏感文件被拒，不能一律丢弃；
        # 用软 404 / WAF 统一响应基线过滤，保留与基线不同的真实命中。
        b = next((x for x in bases if r["url"].startswith(x + "/")), None)
        if not b:
            return True
        bs, bl, bb = baselines[b]
        if r["status"] == bs and abs(r["length"] - bl) <= max(60, bl * 0.05):
            return False
        if bb and r["body"][:400] == bb:
            return False
        return True
    before = len(results)
    results = [r for r in results if valid(r)]
    action("软 404 基线过滤", "内置过滤", "done", f"过滤 {before - len(results)} 条噪声")
    if before - len(results):
        log("info", f"过滤 WAF 统一响应 / 软 404 噪声 {before - len(results)} 条，保留有效命中 {len(results)} 条")
elif not py_done:
    log("info", "使用内置并发 HTTP 路径探测")
    action("路径探测", "ffuf", "skipped", "工具不可用或快速档位跳过")

# ---------------------------------------------------------------- 内置兜底
# ffuf 不可用、执行失败或零命中时都回退内置并发探测，避免单个外部工具故障导致阶段空跑。
if not results and not py_done:
    if ffuf_done:
        log("warn", "ffuf 无有效命中，回退内置 HTTP 路径探测")
    action("路径探测兜底", "内置 HTTP 客户端", "done", f"{len(bases)} 个基点 × {len(paths)} 条路径")
    jobs = [(b, p) for b in bases for p in paths]
    def job(bp):
        b, p = bp
        return http_fetch(f"{b}/{p}", timeout=cfg["timeout"], follow=False)
    res = common.parallel(job, jobs, workers=cfg["workers"], limiter=common.RateLimiter(cfg["rps"]))
    # 软 404 基线：每个 base 取一个随机路径
    baseline = {}
    for b in bases:
        r = http_fetch(f"{b}/rf-nonexistent-{root.replace('.','')}-9f3a", timeout=cfg["timeout"], follow=False)
        baseline[b] = (r["status"], r["length"])
    done = 0
    for (b, p), r in res:
        done += 1
        if done % 200 == 0:
            progress("paths", 5 + 85 * done / max(1, len(jobs)), f"已探测 {done}/{len(jobs)}")
        if isinstance(r, dict) and "_error" in r:
            continue
        if r["status"] not in (200, 204, 206, 301, 302, 401, 403):
            continue
        bs, bl = baseline.get(b, (404, 0))
        if r["status"] == bs and abs(r["length"] - bl) <= max(60, bl * 0.05):
            continue  # 软 404
        # 软 404 已由上面的基线比对拦截；此处只剔除近似空响应。
        # 阈值不能设高：.git/HEAD、.DS_Store、备份占位等暴露点本身就只有几十字节。
        if r["status"] == 200 and r["length"] < 8:
            continue
        results.append({"url": f"{b}/{p}", "status": r["status"], "length": r["length"],
                        "title": r["title"], "body": r["body"][:60000], "source": "http-probe"})

# ---------------------------------------------------------------- 归一化
# 范围复核：只允许目标根域/子域，或本次已解析出的授权 IP
action("敏感路径规则匹配", "内置规则", "done")
seen, uniq = set(), []
for r in results:
    h = urlparse(r["url"]).hostname or ""
    if not (common.in_scope(h, root) or h in allowed_ips):
        continue
    if r["url"] in seen:
        continue
    seen.add(r["url"])
    r["path"] = urlparse(r["url"]).path.lstrip("/")
    uniq.append(r)
uniq.sort(key=lambda x: (x["status"] != 200, x["url"]))
save_data(work, "paths.json", uniq)
for r in uniq:
    record("asset", {"kind": "path", "value": r["url"], "status": r["status"],
                     "title": r["title"], "source": r["source"], "ip": "", "tech": "", "server": ""}, "paths")
stat("paths", len(uniq), "paths")
progress("paths", 100, f"命中 {len(uniq)} 条敏感路径")
log("ok", f"[敏感路径] 完成：{len(uniq)} 条命中（含管理入口 / 配置 / 文档 / 备份）")
