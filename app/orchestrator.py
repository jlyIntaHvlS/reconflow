#!/usr/bin/env python3
"""扫描编排器：把 UI 的一次「开始扫描」拆解为按序触发的独立阶段脚本。

所有扫描动作都由子进程脚本执行；编排器只负责调度、事件消费、落库、超时与取消。
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

import db

ROOT = Path(__file__).resolve().parent.parent
STAGES_DIR = ROOT / "stages"
OUTPUT = ROOT / "output"
PY = sys.executable

STAGES = [
    {"key": "subdomain", "label": "Subdomain enumeration", "script": "01_subdomain.py", "timeout": 300,
     "desc": "Passive intelligence / certificate transparency / DNS brute force / wildcard detection",
     "actions": [("Passive subdomain enumeration", "subfinder"), ("Passive enumeration supplement", "amass"),
                 ("Certificate transparency logs", "crt.sh"), ("Passive intelligence sources", "HackerTarget"),
                 ("Passive intelligence sources", "RapidDNS"), ("Passive intelligence sources", "AnubisDB"),
                 ("Wildcard detection", "Built-in resolver"), ("DNS dictionary brute force", "Built-in resolver")]},
    {"key": "dns", "label": "DNS normalization and C-segment aggregation", "script": "02_dns.py", "timeout": 300,
     "desc": "A/CNAME/NS/MX/TXT/AXFR, CDN, and C-segment statistics",
     "actions": [("NS/MX/TXT resolution", "dig"), ("Zone transfer detection", "dig"),
                 ("A/CNAME resolution", "Built-in resolver"), ("C-segment aggregation", "Built-in aggregation"),
                 ("CDN identification", "Built-in rules")]},
    {"key": "alive", "label": "Liveness probing and web fingerprinting", "script": "03_alive.py", "timeout": 420,
     "desc": "HTTP status code / title / component fingerprint / TLS check",
     "actions": [("HTTP liveness probing", "httpx"), ("Liveness probing fallback", "Built-in HTTP client"),
                 ("Web fingerprinting", "Built-in fingerprint library"), ("TLS certificate verification", "Built-in TLS detection"),
                 ("Favicon fingerprinting", "Built-in hashing")]},
    {"key": "ports", "label": "Port and service identification", "script": "04_ports.py", "timeout": 600,
     "desc": "TCP ports / banners / high-risk port exposure",
     "actions": [("Port scanning", "nmap"), ("Port scanning", "naabu"),
                 ("TCP connection probing", "Built-in probing"), ("Service and banner identification", "Built-in rules")]},
    {"key": "paths", "label": "Sensitive path probing", "script": "05_paths.py", "timeout": 600,
     "desc": "Config files / unauthenticated endpoints / admin panels / backups",
     "actions": [("Path probing", "ffuf"), ("Path probing fallback", "Built-in HTTP client"),
                 ("Soft 404 baseline filtering", "Built-in filtering"), ("Sensitive path rule matching", "Built-in rules")]},
    {"key": "vulns", "label": "Vulnerability detection and risk rating", "script": "06_vulns.py", "timeout": 600,
     "desc": "Built-in rule engine + optional nuclei templates",
     "actions": [("Vulnerability rule engine", "Built-in rules"), ("Template-based vulnerability detection", "nuclei")]},
    {"key": "pentest", "label": "Penetration testing (SQLi / XSS / captcha)", "script": "09_pentest.py", "timeout": 420,
     "desc": "Active verification based on scan results: SQL injection, reflected XSS, captcha AI assessment",
     "actions": [("SQL injection detection", "Python asyncio"), ("Reflected XSS detection", "Python asyncio"),
                 ("Captcha AI assessment", "AI")]},
    {"key": "yakit", "label": "Yakit native capability enhancement", "script": "08_yakit.py", "timeout": 240,
     "desc": "Invoke Yak native risk scripts and bridge them into platform event streams and reports",
     "actions": [("Native risk scripts", "Yak")]},
    {"key": "report", "label": "Report generation", "script": "07_report.py", "timeout": 120,
     "desc": "HTML / Markdown / JSON deliverables",
     "actions": [("HTML / Markdown / JSON reports", "Built-in report engine")]},
]
for _s in STAGES:
    _s["actions"] = [{"name": n, "tool": t} for n, t in _s.get("actions", [])]

# 从引擎公共库读工具可用性（避免依赖注入）
sys.path.insert(0, str(ROOT / "engine"))
from common import tools_report, normalize_domain, valid_domain, in_scope  # noqa: E402


class ScanManager:
    def __init__(self):
        self._cancel = {}
        self._lock = threading.Lock()
        self.active = {}

    def start(self, project: dict, profile: str = "standard") -> int:
        """Create a task and start the scan in the background."""
        if profile == "hw":
            profile = "standard"
        if profile not in ("quick", "standard", "deep"):
            profile = "standard"
        if not project.get("authorized"):
            raise ValueError("Authorization not confirmed, refusing to start scan")
        domain = normalize_domain(project["domain"])
        if not valid_domain(domain):
            raise ValueError("Invalid target domain")
        workdir = OUTPUT / f"p{project['id']}-t{int(time.time() * 1000) % 100000000}"
        workdir.mkdir(parents=True, exist_ok=True)
        tid = db.create_task(project["id"], profile, str(workdir))
        with self._lock:
            self._cancel[tid] = threading.Event()
        for s in STAGES:
            db.set_stage(tid, s["key"], s["label"], "pending")
        db.add_log(tid, "info", f"Task #{tid} created | Project: {project['name']} | Target: {domain} | Profile: {profile}")
        t = threading.Thread(target=self._run, args=(tid, project, domain, profile, workdir), daemon=True)
        t.start()
        return tid

    def cancel(self, tid: int) -> bool:
        with self._lock:
            ev = self._cancel.get(int(tid))
        if ev and not ev.is_set():
            ev.set()
            db.add_log(int(tid), "warn", "Cancel received, stopping the current stage script…")
            return True
        return False

    def is_running(self, tid: int) -> bool:
        t = db.get_task(int(tid))
        return bool(t and t["status"] in ("queued", "running"))

    # ------------------------------------------------------------ 主流程
    def _run(self, tid, project, domain, profile, workdir):
        ev = self._cancel[tid]
        stats, meta, report = {}, {}, {}
        db.update_task(tid, status="running", stage="Authorization and scope validation")
        db.set_stage(tid, "scope", "Authorization and scope validation", "running")
        db.add_log(tid, "ok", f"Authorization confirmed: project \"{project['name']}\" has declared written authorization for {domain}")
        db.add_log(tid, "info", f"Scope locked: only {domain} and subdomains allowed; internal/loopback addresses and unrelated domains denied by default")
        task_doc = {
            "project": project["name"], "root": domain, "profile": profile,
            "started_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "task_id": tid, "authorized": True,
        }
        (workdir / "task.json").write_text(json.dumps(task_doc, ensure_ascii=False, indent=1), encoding="utf-8")
        try:
            db.set_stage_data(workdir.name, "task.json", task_doc)
        except Exception:
            pass
        tools = tools_report()
        (workdir / "tools.json").write_text(json.dumps(tools, ensure_ascii=False, indent=1), encoding="utf-8")
        db.add_log(tid, "info", "Available external tools:" + (", ".join(k for k, v in tools.items() if v) or "None (built-in engine fallback)"))
        db.set_stage(tid, "scope", "Authorization and scope validation", "done", 100, {"tools": sum(tools.values())})
        db.add_stage_action(tid, {"stage": "scope", "name": "Authorization and scope validation", "tool": "Built-in validation", "status": "done"})

        total = len(STAGES)
        for i, s in enumerate(STAGES):
            if ev.is_set():
                db.set_stage(tid, s["key"], s["label"], "skipped")
                continue
            db.update_task(tid, stage=s["label"], progress=round(100 * i / total, 1))
            db.set_stage(tid, s["key"], s["label"], "running")
            db.add_log(tid, "info", f"▶ Stage {i+1}/{total}: {s['label']} — {s['desc']}")
            stage_stats, ok = self._exec_stage(tid, s, domain, profile, workdir, ev, stats, meta, report)
            stats.update(stage_stats)
            aborted = ev.is_set()
            final_status = "skipped" if aborted else ("done" if ok else "failed")
            db.set_stage(tid, s["key"], s["label"], final_status, 100 if ok and not aborted else 0, stage_stats)
            db.update_task(tid, progress=round(100 * (i + 1) / total, 1), stats=json.dumps(stats, ensure_ascii=False),
                           meta=json.dumps(meta, ensure_ascii=False), report=json.dumps(report, ensure_ascii=False))
            db.add_log(tid, "warn" if (aborted or not ok) else "ok",
                       ("■ Stage interrupted (cancelled by user)" if aborted else ("✔" if ok else "⚠")) + f"Stage {i+1}/{total} {s['label']} complete")

        if ev.is_set():
            db.update_task(tid, status="cancelled", finished_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                           stage="Cancelled", error="Cancelled by user")
            db.add_log(tid, "warn", "Task cancelled (discovered results retained)")
        else:
            # 汇总来自报告阶段的结构化摘要
            try:
                summary = db.get_stage_data(workdir.name, "summary.json", {})
                stats["summary"] = summary
            except Exception:
                pass
            db.update_task(tid, status="completed", progress=100, stage="Completed",
                           finished_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                           stats=json.dumps(stats, ensure_ascii=False),
                           meta=json.dumps(meta, ensure_ascii=False),
                           report=json.dumps(report, ensure_ascii=False))
            n = db.counts(tid)
            db.add_log(tid, "ok", f"✔ Scan complete: {n['subdomains']} subdomains, {n['alive']} live assets,"
                                  f"{n['ports']} open ports, {n['vulns']} risks, report generated")
        with self._lock:
            self._cancel.pop(tid, None)
        try:  # 通知公司资产：任务结束后刷新该次公司扫描的增减差异
            import company
            company.on_task_finished(tid)
        except Exception:
            pass
        try:  # 单次扫描的域名属于某公司资产时，结果并入公司资产清单
            import company as _company
            _company.sync_single_scan(tid)
        except Exception:
            pass

    # ------------------------------------------------------------ 单阶段执行
    def _exec_stage(self, tid, s, domain, profile, workdir, ev, stats, meta, report):
        cmd = [PY, str(STAGES_DIR / s["script"]), "--work", str(workdir),
               "--target", domain, "--profile", profile, "--stage", s["key"], "--task", str(tid)]
        collected = {}
        start = time.time()
        try:
            try:
                import db as _db
                _feats = json.dumps(_db.get_features())
            except Exception:
                _feats = "{}"
            env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUTF8="1", RECONFLOW_FEATURES=_feats)
            p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                 encoding="utf-8", errors="replace", cwd=str(ROOT), bufsize=1, env=env)
        except Exception as e:
            db.add_log(tid, "error", f"Failed to start stage script: {e}")
            return {}, False

        def drain_stderr(proc):
            try:
                for line in proc.stderr:
                    if line.strip():
                        db.add_log(tid, "warn", "stderr: " + line.strip()[:300])
            except Exception:
                pass

        threading.Thread(target=drain_stderr, args=(p,), daemon=True).start()
        state = {"reason": None}

        def watchdog():
            """Independent watchdog: still terminates the stage script on timeout/cancel even when it has produced no output for a long time."""
            while p.poll() is None:
                if ev.is_set():
                    state["reason"] = "cancelled"
                    break
                if time.time() - start > s["timeout"]:
                    state["reason"] = "timeout"
                    break
                time.sleep(0.4)
            if state["reason"]:
                try:
                    p.terminate()
                    p.wait(timeout=5)
                except Exception:
                    try:
                        p.kill()
                    except Exception:
                        pass

        threading.Thread(target=watchdog, daemon=True).start()
        ok = True
        try:
            for line in p.stdout:
                if ev.is_set() or state["reason"] or time.time() - start > s["timeout"]:
                    state["reason"] = state["reason"] or ("cancelled" if ev.is_set() else "timeout")
                    break
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    e = json.loads(line)
                except Exception:
                    continue
                self._handle_event(tid, s["key"], e, collected, stats, meta, report)
            else:
                try:
                    p.wait(timeout=10)
                except Exception:
                    p.terminate()
                if p.returncode not in (0, None) and not state["reason"]:
                    ok = False
                    db.add_log(tid, "warn", f"Stage script exit code {p.returncode}")
        except Exception as ex:
            ok = False
            db.add_log(tid, "error", f"Stage execution error: {str(ex)[:200]}")
            try:
                p.kill()
            except Exception:
                pass
        if state["reason"] == "cancelled":
            db.add_log(tid, "warn", "Cancel command took effect; stage process terminated")
        elif state["reason"] == "timeout":
            ok = False
            db.add_log(tid, "warn", f"Stage timed out ({s['timeout']}s), terminating process and continuing to next stage")
        return collected, ok

    def _handle_event(self, tid, stage, e, collected, stats, meta, report):
        typ = e.get("type")
        if typ == "log":
            level = {"ok": "ok", "warn": "warn", "error": "error"}.get(e.get("level", "info"), "info")
            db.add_log(tid, level, e.get("message", ""))
        elif typ == "record":
            table, d = e.get("table", ""), e.get("data", {})
            collected[table] = collected.get(table, 0) + 1
            if table == "asset":
                db.add_asset(tid, d)
            elif table == "port":
                db.add_port(tid, d)
            elif table == "vuln":
                db.add_vuln(tid, d)
        elif typ == "stat":
            k, v = e.get("key"), e.get("value")
            collected[k] = v
            stats[k] = v
        elif typ == "progress":
            db.set_stage(tid, stage, "", "running", e.get("pct", 0))
        elif typ == "action":
            db.add_stage_action(tid, {"stage": e.get("stage") or stage, "name": e.get("name", ""),
                                      "tool": e.get("tool", ""), "status": e.get("status", "done"),
                                      "detail": e.get("detail", "")})
        elif typ == "meta":
            meta.update({k: v for k, v in e.items() if k not in ("type", "stage", "ts")})
            meta["stage_" + str(e.get("stage"))] = True
        elif typ == "report":
            report.update(e.get("files", {}))
            report["summary"] = e.get("summary", {})
        elif typ == "issue":
            db.add_issue(tid, e)
            db.add_log(tid, "warn", f"[Scan Issue] {e.get('host','')} · {e.get('detail','')}")
        elif typ == "error":
            db.add_log(tid, "error", e.get("message", "Stage script error"))


MANAGER = ScanManager()
