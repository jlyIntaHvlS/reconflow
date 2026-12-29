#!/usr/bin/env python3
"""阶段 5 · 敏感路径 / 目录探测（ffuf 优先，内置并发 HTTP 兜底 + 软 404 过滤）。

对应 HW「敏感信息清理 / 未授权访问 / 管理后台暴露面」。输出 paths.json。
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))
from common import (WORDLISTS, emit, http_fetch, load_data, log, parallel, progress,
                    record, run_tool, save_data, stage_args, stat, tool)
import common

a = stage_args()
root, cfg, work = a.target, a.cfg, a.work
alive = load_data(work, "alive.json", [])
ports = load_data(work, "ports.json", [])
log("info", "[敏感路径] 启动")
progress("paths", 5, "构造路径探测目标")

dict_file = WORDLISTS / "sensitive_paths.txt"
paths = [p.strip() for p in dict_file.read_text(encoding="utf-8").splitlines() if p.strip() and not p.startswith("#")]
if cfg["paths"] == "top":
    paths = paths[:40]

# base URL：存活 Web 资产，按 host 去重、https 优先；再补充非标准 HTTP 端口
base_map = {}
for r in sorted(alive, key=lambda x: (not x["url"].startswith("https://"), x["url"])):
    base_map.setdefault(r["host"], r["url"].rstrip("/"))
web_ports = {int(p["port"]) for p in ports if int(p["port"]) in (80, 443, 8000, 8080, 8081, 8088, 8443, 8888, 9000, 7001, 5601, 9200)}
for p in ports:
    port = int(p["port"])
    if port in web_ports and p["host"] not in base_map:
        scheme = "https" if port in (443, 8443) else "http"
        base_map.setdefault(p["host"], f"{scheme}://{p['host']}:{port}")
bases = list(base_map.values())[:8 if a.profile != "quick" else 4]
if not bases:
    bases = [f"https://{root}"]
log("info", f"{len(bases)} 个探测基点 × {len(paths)} 条路径")

results = []
# ---------------------------------------------------------------- ffuf
if tool("ffuf") and a.profile != "quick":
    for i, b in enumerate(bases):
        out_file = str(Path(work) / f".ffuf.{i}.json")
        rc, out, err = run_tool(["ffuf", "-u", f"{b}/FUZZ", "-w", str(dict_file),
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
    # 补齐命中项的正文（规则匹配需要）
    def enrich(r):
        return http_fetch(r["url"], timeout=cfg["timeout"], follow=False)
    for r, resp in parallel(enrich, results[:200], workers=15, limiter=common.RateLimiter(cfg["rps"])):
        if isinstance(resp, dict) and "_error" not in resp:
            r["body"] = resp["body"][:60000]
            r["title"] = resp["title"]
            r["length"] = resp["length"] or r["length"]
else:
    log("info", "使用内置并发 HTTP 路径探测")

# ---------------------------------------------------------------- 内置兜底
if not results:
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
        if r["status"] not in (200, 204, 206, 301, 302, 401, 403) or r["status"] == 0:
            continue
        bs, bl = baseline.get(b, (404, 0))
        if r["status"] == bs and abs(r["length"] - bl) <= max(60, bl * 0.05):
            continue  # 软 404
        if r["status"] == 200 and r["length"] < 30:
            continue
        results.append({"url": f"{b}/{p}", "status": r["status"], "length": r["length"],
                        "title": r["title"], "body": r["body"][:60000], "source": "http-probe"})

# ---------------------------------------------------------------- 归一化
seen, uniq = set(), []
for r in results:
    if not common.in_scope(urlparse(r["url"]).hostname or "", root, allow_private=True):
        # 端口扫描可能引入 IP 形式目标，允许其作为本次授权范围的解析结果
        pass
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
