#!/usr/bin/env python3
"""阶段 8 · Yakit 原生能力增强（桥接 Yak 脚本到平台事件流）。

调用 yak/ 下的 Yakit 原生脚本，把它们的 NDJSON 事件转发成平台事件，
并合并进 vulns.json / summary.json，使报告与 UI 看到同一份风险数据。
未安装 Yak 引擎时友好跳过，不影响检查项闭环。
"""
from __future__ import annotations

import json
import subprocess
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "engine"))
from common import (action, emit, in_scope, load_data, log, progress, record, save_data,
                    stage_args, stat, tool)

ROOT = Path(__file__).resolve().parent.parent
YAK_DIR = ROOT / "yak"

a = stage_args()
root, cfg, work = a.target, a.cfg, a.work

yak = tool("yak")
if not a.feat("yakit"):
    log("info", "Yakit enhancement is disabled in settings, skipping")
    action("Native risk scripts", "Yak", "skipped", "Disabled in settings")
    stat("yak_enhance", 0, "yakit")
    progress("yakit", 100, "skipped")
    raise SystemExit(0)
if not yak:
    log("info", "Yakit engine not installed, skipping native capability enhancement")
    action("Native risk scripts", "Yak", "skipped", "Engine not installed")
    stat("yak_enhance", 0, "yakit")
    progress("yakit", 100, "skipped")
    raise SystemExit(0)

alive = load_data(work, "alive.json", [])
https = [r["url"] for r in alive if str(r.get("url", "")).startswith("https://")]
base = https[0] if https else (alive[0]["url"] if alive else f"https://{root}")
host = urlparse(base).hostname or root
# 范围复核：桥接阶段同样只允许授权根域及其子域
if not in_scope(host, root):
    log("warn", "No live Web assets within the authorized scope found for the Yakit enhancement stage, skipping")
    action("Native risk scripts", "Yak", "skipped", "No live Web assets within authorized scope")
    stat("yak_enhance", 0, "yakit")
    progress("yakit", 100, "skipped")
    raise SystemExit(0)

log("info", f"Yakit engine available, invoking native risk rule script, base {base}")
progress("yakit", 10, "Starting Yakit native script")

script = YAK_DIR / "50_vuln_rules.yak"
cmd = [yak, str(script), "--target", root, "--work", str(work),
       "--profile", a.profile, "--stage", "yakit", "--task", str(a.task), "--base", base]

extra = []
import os
import threading
_env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUTF8="1")
try:
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         text=True, encoding="utf-8", errors="replace", cwd=str(ROOT), bufsize=1,
                         env=_env)
except Exception as e:
    log("warn", f"Yakit script failed to start: {str(e)[:150]}")
    action("Native risk scripts", "Yak", "failed", str(e)[:120])
    stat("yak_enhance", 0, "yakit")
    progress("yakit", 100, "failed")
    raise SystemExit(0)


def _drain(proc):
    """Must drain stderr in a side thread; otherwise, when yak produces a lot of output, the pipe fills up and blocks the child process."""
    try:
        for ln in proc.stderr:
            if ln.strip() and ("[INFO]" not in ln and "[ERRO]" not in ln and "[WARN]" not in ln):
                log("warn", "[Yakit] " + ln.strip()[:200])
    except Exception:
        pass


threading.Thread(target=_drain, args=(p,), daemon=True).start()

for line in p.stdout:
    line = line.strip()
    if not line.startswith("{"):
        continue
    try:
        e = json.loads(line)
    except Exception:
        continue
    typ = e.get("type")
    if typ == "log":
        log(e.get("level", "info"), "[Yakit] " + str(e.get("message", ""))[:300])
    elif typ == "record" and e.get("table") == "vuln":
        d = e.get("data") or {}
        if d.get("rule"):
            record("vuln", d, "yakit")
            extra.append(d)
    elif typ == "stat":
        k = str(e.get("key"))
        stat(k if k.startswith("yak_") else "yak_" + k, e.get("value"), "yakit")
try:
    rc = p.wait(timeout=10)
except Exception:
    p.terminate()
    try:
        rc = p.wait(timeout=5)
    except Exception:
        p.kill()
        rc = -9
if rc not in (0, None):
    log("warn", f"Yakit script exit code {rc}; risk records already output were retained")

# ---------------------------------------------------------------- 合并进报告数据
cur = load_data(work, "vulns.json", [])
seen = {(v.get("rule"), v.get("asset"), v.get("url")) for v in cur}
for v in extra:
    k = (v.get("rule"), v.get("asset"), v.get("url"))
    if k not in seen:
        seen.add(k)
        cur.append(v)
save_data(work, "vulns.json", cur)

summary = load_data(work, "summary.json", {})
if summary:
    sev = dict(Counter(v.get("severity", "信息") for v in cur))
    summary["total"] = len(cur)
    summary["severity"] = sev
    summary["categories"] = dict(Counter(v.get("category", "") for v in cur))
    summary["priority"] = {
        "P0 - Immediate remediation": sev.get("严重", 0) + sev.get("高危", 0),
        "P1 - Remediate within deadline": sev.get("中危", 0),
        "P2 - Continuous hardening": sev.get("低危", 0) + sev.get("信息", 0),
    }
    summary["yak_enhanced"] = True
    save_data(work, "summary.json", summary)

stat("yak_enhance", len(extra), "yakit")
progress("yakit", 100, f"Yakit native rules added {len(extra)} entries")
action("Native risk scripts", "Yak", "done", f"Added {len(extra)} risk items")
log("ok", f"[Yakit enhancement] Done: native rules added {len(extra)} risks, merged into report")
