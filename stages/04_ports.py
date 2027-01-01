#!/usr/bin/env python3
"""阶段 4 · 端口发现与服务识别（nmap/naabu 优先，内置 TCP connect + banner 兜底）。

对应「端口扫描 / 服务识别 / 高危端口暴露面收敛」。输出 ports.json。
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))
from common import (SERVICE_MAP, action, emit, load_data, log, parse_ports, progress, record,
                    run_tool, save_data, stage_args, stat, tcp_probe, tool)
import common

a = stage_args()
root, cfg, work = a.target, a.cfg, a.work
if not a.feat("ports"):
    log("info", "[端口扫描] 已在设置中关闭，跳过")
    action("端口扫描", "内置探测", "skipped", "设置中已关闭")
    save_data(work, "ports.json", [])
    stat("ports", 0, "ports")
    progress("ports", 100, "skipped")
    raise SystemExit(0)
hosts = load_data(work, "hosts.json", [])
alive = load_data(work, "alive.json", [])
ports_spec = cfg["ports"]
ports = parse_ports(ports_spec)

# 目标：有解析记录的域名 + 存活主机 + 独立 IP（限量，避免失控）
targets = []
for h in hosts:
    if h.get("ips") and h["host"] not in targets:
        targets.append(h["host"])
for r in alive:
    if r.get("host") and r["host"] not in targets:
        targets.append(r["host"])
for ip in (Path(work) / "ips.txt").read_text(encoding="utf-8").splitlines() if (Path(work) / "ips.txt").exists() else []:
    if ip.strip() and ip.strip() not in targets and common.is_public_ip(ip.strip()):
        targets.append(ip.strip())

max_hosts = 12 if a.profile == "deep" else 20
if len(targets) > max_hosts:
    # 优先保留存活 Web 主机
    alive_hosts = {r["host"] for r in alive}
    targets = sorted(targets, key=lambda t: (t not in alive_hosts, targets.index(t)))[:max_hosts]
ports = ports[:1200]
log("info", f"[端口扫描] 启动：{len(targets)} 个目标 × {len(ports)} 个端口（{cfg['label']}）")
progress("ports", 5, "准备端口集")

rows = []
use_py = bool(a.feat("py_engine")) and bool(targets)
# ---------------------------------------------------------------- pure-Python asyncio scanner (default)
if use_py:
    import asyncio
    import async_scan
    py_rps = min(120.0, max(20.0, cfg["rps"] * 3))
    log("info", f"[端口扫描] Python asyncio：{len(targets)} 个目标 × {len(ports)} 个端口，全局限速 {py_rps:.0f} req/s")
    _notes = []
    rows += asyncio.run(async_scan.scan_ports(
        targets, ports, rps=py_rps, timeout=1.6 if a.profile != "deep" else 1.2,
        progress=lambda f: progress("ports", 10 + 70 * f, "asyncio 端口扫描中"), notes=_notes))
    from common import issue as _issue
    for _n in _notes:
        _issue(_n["kind"], _n["host"], _n["detail"], _n.get("evidence", ""), _n.get("source", ""))
    for r in rows:
        r["service"] = SERVICE_MAP.get(r["port"], "unknown")
    log("ok", f"Python asyncio 扫描发现 {len(rows)} 个开放端口")
    action("端口扫描", "Python asyncio", "done", f"{len(rows)} 个开放端口")
# ---------------------------------------------------------------- nmap
if not use_py and tool("nmap") and targets:
    log("info", "调用 nmap 进行 TCP 连接扫描与服务探测")
    (Path(work) / "nmap_targets.txt").write_text("\n".join(targets) + "\n", encoding="utf-8")
    rc, out, err = run_tool(["nmap", "-iL", str(Path(work) / "nmap_targets.txt"), "-p", ports_spec,
                             "-sT", "-Pn", "-n", "-T4", "--open", "-oG", "-"], timeout=420)
    for line in out.splitlines():
        if "Ports:" not in line:
            continue
        m = re.search(r"Host: (\S+)", line)
        if not m:
            continue
        host = m.group(1)
        chunk = line.split("Ports:", 1)[1]
        for item in chunk.split(","):
            p = item.strip().split("/")
            if len(p) >= 2 and p[0].isdigit() and "open" in p[1]:
                port = int(p[0])
                rows.append({"host": host, "port": port, "service": SERVICE_MAP.get(port, p[4] if len(p) > 4 else "unknown"),
                             "banner": "", "source": "nmap"})
    log("ok", f"nmap 发现 {len(rows)} 个开放端口")
    action("端口扫描", "nmap", "done", f"{len(rows)} 个开放端口")
# ---------------------------------------------------------------- naabu
elif not use_py and tool("naabu") and targets:
    log("info", "调用 naabu 端口扫描")
    (Path(work) / "naabu_targets.txt").write_text("\n".join(targets) + "\n", encoding="utf-8")
    # -Pn：跳过主机发现（ICMP 被封的主机也能扫到）；-timeout 单位毫秒
    rc, out, err = run_tool(["naabu", "-l", str(Path(work) / "naabu_targets.txt"), "-p", ports_spec,
                             "-silent", "-Pn", "-timeout", "1500"], timeout=300)
    for line in out.splitlines():
        if ":" in line:
            h, _, p = line.strip().rpartition(":")
            if p.isdigit():
                rows.append({"host": h, "port": int(p), "service": SERVICE_MAP.get(int(p), "unknown"),
                             "banner": "", "source": "naabu"})
    log("ok", f"naabu 发现 {len(rows)} 个开放端口")
    action("端口扫描", "naabu", "done", f"{len(rows)} 个开放端口")
# ---------------------------------------------------------------- 内置兜底
if not rows and targets and not use_py:
    log("info", "使用内置 TCP 连接扫描（含 banner 抓取）")
    jobs = [(h, p) for h in targets for p in ports]
    workers = min(220, cfg["workers"] * 7)
    limiter = common.RateLimiter(min(cfg["rps"] * 8, 300))
    def job(hp):
        return tcp_probe(hp[0], hp[1], timeout=1.1 if a.profile != "deep" else 0.9)
    results = common.parallel(job, jobs, workers=workers, limiter=limiter)
    done = 0
    for (h, p), r in results:
        done += 1
        if done % 2000 == 0:
            progress("ports", 5 + 90 * done / max(1, len(jobs)), f"已探测 {done}/{len(jobs)}")
        if isinstance(r, dict) and "_error" not in r and r:
            rows.append({"host": h, "port": p, "service": SERVICE_MAP.get(p, "unknown"),
                         "banner": r.get("banner", ""), "source": "tcp-connect"})
    log("ok", f"内置扫描发现 {len(rows)} 个开放端口")
    if not tool("nmap"):
        action("端口扫描", "nmap", "skipped", "工具不可用")
    if not tool("naabu"):
        action("端口扫描", "naabu", "skipped", "工具不可用")
    action("TCP 连接探测", "内置探测", "done", f"{len(rows)} 个开放端口")

# ---------------------------------------------------------------- 归一化
seen, uniq = set(), []
for r in rows:
    k = (r["host"], r["port"])
    if k not in seen:
        seen.add(k)
        if not r.get("service") or r["service"] == "unknown":
            r["service"] = SERVICE_MAP.get(r["port"], "unknown")
        uniq.append(r)
uniq.sort(key=lambda x: (x["host"], x["port"]))
action("服务与 banner 识别", "内置规则", "done", f"{len(uniq)} 个端口")
save_data(work, "ports.json", uniq)
for r in uniq:
    record("port", r, "ports")
stat("ports", len(uniq), "ports")
stat("port_hosts", len({r["host"] for r in uniq}), "ports")
progress("ports", 100, f"{len(uniq)} 个开放端口")
log("ok", f"[端口扫描] 完成：{len(uniq)} 个开放端口，{len({r['host'] for r in uniq})} 台主机")
