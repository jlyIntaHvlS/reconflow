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
    {"key": "subdomain", "label": "子域名枚举", "script": "01_subdomain.py", "timeout": 300,
     "desc": "被动情报 / 证书透明 / DNS 爆破 / 泛解析检测",
     "actions": [("被动子域枚举", "subfinder"), ("被动枚举补充", "amass"),
                 ("证书透明日志", "crt.sh"), ("被动情报源", "HackerTarget"),
                 ("被动情报源", "RapidDNS"), ("被动情报源", "AnubisDB"),
                 ("泛解析检测", "内置解析器"), ("DNS 字典爆破", "内置解析器")]},
    {"key": "dns", "label": "DNS 归一与 C 段聚合", "script": "02_dns.py", "timeout": 300,
     "desc": "A/CNAME/NS/MX/TXT/AXFR、CDN 与 C 段统计",
     "actions": [("NS/MX/TXT 解析", "dig"), ("域传送检测", "dig"),
                 ("A/CNAME 解析", "内置解析器"), ("C 段聚合", "内置聚合"),
                 ("CDN 识别", "内置规则")]},
    {"key": "alive", "label": "存活探测与 Web 指纹", "script": "03_alive.py", "timeout": 420,
     "desc": "HTTP 状态码 / 标题 / 组件指纹 / TLS 核查",
     "actions": [("HTTP 存活探测", "httpx"), ("存活探测兜底", "内置 HTTP 客户端"),
                 ("Web 指纹识别", "内置指纹库"), ("TLS 证书核查", "内置 TLS 检测"),
                 ("favicon 指纹", "内置哈希")]},
    {"key": "ports", "label": "端口与服务识别", "script": "04_ports.py", "timeout": 600,
     "desc": "TCP 端口 / banner / 高危端口暴露面",
     "actions": [("端口扫描", "nmap"), ("端口扫描", "naabu"),
                 ("TCP 连接探测", "内置探测"), ("服务与 banner 识别", "内置规则")]},
    {"key": "paths", "label": "敏感路径探测", "script": "05_paths.py", "timeout": 600,
     "desc": "配置文件 / 未授权端点 / 管理后台 / 备份",
     "actions": [("路径探测", "ffuf"), ("路径探测兜底", "内置 HTTP 客户端"),
                 ("软 404 基线过滤", "内置过滤"), ("敏感路径规则匹配", "内置规则")]},
    {"key": "vulns", "label": "漏洞检测与风险评级", "script": "06_vulns.py", "timeout": 600,
     "desc": "内置规则引擎 + 可选 nuclei 模板",
     "actions": [("漏洞规则引擎", "内置规则"), ("模板化漏洞检测", "nuclei")]},
    {"key": "pentest", "label": "渗透测试（SQLi / XSS / 验证码）", "script": "09_pentest.py", "timeout": 420,
     "desc": "基于扫描结果的主动验证：SQL 注入、反射型 XSS、验证码 AI 评估",
     "actions": [("SQL 注入检测", "Python asyncio"), ("反射型 XSS 检测", "Python asyncio"),
                 ("验证码 AI 评估", "AI")]},
    {"key": "yakit", "label": "Yakit 原生能力增强", "script": "08_yakit.py", "timeout": 240,
     "desc": "调用 Yak 原生风险脚本，桥接进平台事件流与报告",
     "actions": [("原生风险脚本", "Yak")]},
    {"key": "report", "label": "报告生成", "script": "07_report.py", "timeout": 120,
     "desc": "HTML / Markdown / JSON 交付物",
     "actions": [("HTML / Markdown / JSON 报告", "内置报告引擎")]},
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
        """创建任务并后台启动扫描。"""
        if profile == "hw":
            profile = "standard"
        if profile not in ("quick", "standard", "deep"):
            profile = "standard"
        if not project.get("authorized"):
            raise ValueError("未确认授权，拒绝启动扫描")
        domain = normalize_domain(project["domain"])
        if not valid_domain(domain):
            raise ValueError("目标域名不合法")
        workdir = OUTPUT / f"p{project['id']}-t{int(time.time() * 1000) % 100000000}"
        workdir.mkdir(parents=True, exist_ok=True)
        tid = db.create_task(project["id"], profile, str(workdir))
        with self._lock:
            self._cancel[tid] = threading.Event()
        for s in STAGES:
            db.set_stage(tid, s["key"], s["label"], "pending")
        db.add_log(tid, "info", f"任务 #{tid} 已创建｜项目：{project['name']}｜目标：{domain}｜档位：{profile}")
        t = threading.Thread(target=self._run, args=(tid, project, domain, profile, workdir), daemon=True)
        t.start()
        return tid

    def cancel(self, tid: int) -> bool:
        with self._lock:
            ev = self._cancel.get(int(tid))
        if ev and not ev.is_set():
            ev.set()
            db.add_log(int(tid), "warn", "收到取消指令，正在停止当前阶段脚本…")
            return True
        return False

    def is_running(self, tid: int) -> bool:
        t = db.get_task(int(tid))
        return bool(t and t["status"] in ("queued", "running"))

    # ------------------------------------------------------------ 主流程
    def _run(self, tid, project, domain, profile, workdir):
        ev = self._cancel[tid]
        stats, meta, report = {}, {}, {}
        db.update_task(tid, status="running", stage="授权与范围校验")
        db.set_stage(tid, "scope", "授权与范围校验", "running")
        db.add_log(tid, "ok", f"授权确认：项目「{project['name']}」已声明对 {domain} 拥有书面授权")
        db.add_log(tid, "info", f"范围锁定：仅允许 {domain} 及其子域；默认拒绝内网/回环地址与无关域名")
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
        db.add_log(tid, "info", "可用外部工具：" + (", ".join(k for k, v in tools.items() if v) or "无（内置引擎兜底）"))
        db.set_stage(tid, "scope", "授权与范围校验", "done", 100, {"tools": sum(tools.values())})
        db.add_stage_action(tid, {"stage": "scope", "name": "授权与范围校验", "tool": "内置校验", "status": "done"})

        total = len(STAGES)
        for i, s in enumerate(STAGES):
            if ev.is_set():
                db.set_stage(tid, s["key"], s["label"], "skipped")
                continue
            db.update_task(tid, stage=s["label"], progress=round(100 * i / total, 1))
            db.set_stage(tid, s["key"], s["label"], "running")
            db.add_log(tid, "info", f"▶ 阶段 {i+1}/{total}：{s['label']} — {s['desc']}")
            stage_stats, ok = self._exec_stage(tid, s, domain, profile, workdir, ev, stats, meta, report)
            stats.update(stage_stats)
            aborted = ev.is_set()
            final_status = "skipped" if aborted else ("done" if ok else "failed")
            db.set_stage(tid, s["key"], s["label"], final_status, 100 if ok and not aborted else 0, stage_stats)
            db.update_task(tid, progress=round(100 * (i + 1) / total, 1), stats=json.dumps(stats, ensure_ascii=False),
                           meta=json.dumps(meta, ensure_ascii=False), report=json.dumps(report, ensure_ascii=False))
            db.add_log(tid, "warn" if (aborted or not ok) else "ok",
                       ("■ 阶段中断（用户取消）" if aborted else ("✔" if ok else "⚠")) + f" 阶段 {i+1}/{total} {s['label']} 结束")

        if ev.is_set():
            db.update_task(tid, status="cancelled", finished_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                           stage="已取消", error="用户取消")
            db.add_log(tid, "warn", "任务已取消（已保留已发现的结果）")
        else:
            # 汇总来自报告阶段的结构化摘要
            try:
                summary = db.get_stage_data(workdir.name, "summary.json", {})
                stats["summary"] = summary
            except Exception:
                pass
            db.update_task(tid, status="completed", progress=100, stage="已完成",
                           finished_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                           stats=json.dumps(stats, ensure_ascii=False),
                           meta=json.dumps(meta, ensure_ascii=False),
                           report=json.dumps(report, ensure_ascii=False))
            n = db.counts(tid)
            db.add_log(tid, "ok", f"✔ 扫描完成：{n['subdomains']} 个子域名、{n['alive']} 个存活资产、"
                                  f"{n['ports']} 个开放端口、{n['vulns']} 项风险，报告已生成")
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
            db.add_log(tid, "error", f"阶段脚本启动失败：{e}")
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
            """独立看门狗：阶段脚本长时间无输出时仍能按超时/取消终止进程。"""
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
                    db.add_log(tid, "warn", f"阶段脚本退出码 {p.returncode}")
        except Exception as ex:
            ok = False
            db.add_log(tid, "error", f"阶段执行异常：{str(ex)[:200]}")
            try:
                p.kill()
            except Exception:
                pass
        if state["reason"] == "cancelled":
            db.add_log(tid, "warn", "取消指令生效，已终止阶段进程")
        elif state["reason"] == "timeout":
            ok = False
            db.add_log(tid, "warn", f"阶段超时（{s['timeout']}s），终止进程并继续下一阶段")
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
            db.add_log(tid, "warn", f"[扫描问题] {e.get('host','')} · {e.get('detail','')}")
        elif typ == "error":
            db.add_log(tid, "error", e.get("message", "阶段脚本报错"))


MANAGER = ScanManager()
