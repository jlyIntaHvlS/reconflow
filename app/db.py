#!/usr/bin/env python3
"""ReconFlow 平台数据层：SQLite 持久化（项目 / 任务 / 资产 / 端口 / 漏洞 / 日志 / 阶段）。"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DB_PATH = Path(os.environ.get("RECONFLOW_DATA_DIR") or (ROOT / "data")).resolve() / "reconflow.db"
_lock = threading.Lock()


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def conn():
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(str(DB_PATH), timeout=15)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA busy_timeout=8000")
    return c


SCHEMA = """
CREATE TABLE IF NOT EXISTS projects (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, domain TEXT NOT NULL,
  description TEXT DEFAULT '', profile TEXT DEFAULT 'standard', authorized INTEGER DEFAULT 1,
  company_id INTEGER DEFAULT 0, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS tasks (
  id INTEGER PRIMARY KEY AUTOINCREMENT, project_id INTEGER NOT NULL, status TEXT DEFAULT 'queued',
  stage TEXT DEFAULT '', progress REAL DEFAULT 0, profile TEXT DEFAULT 'standard',
  started_at TEXT, finished_at TEXT, stats TEXT DEFAULT '{}', meta TEXT DEFAULT '{}',
  report TEXT DEFAULT '{}', workdir TEXT DEFAULT '', error TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS assets (
  id INTEGER PRIMARY KEY AUTOINCREMENT, task_id INTEGER NOT NULL, kind TEXT, value TEXT,
  ip TEXT DEFAULT '', status INTEGER DEFAULT 0, title TEXT DEFAULT '', tech TEXT DEFAULT '',
  server TEXT DEFAULT '', cdn TEXT DEFAULT '', cname TEXT DEFAULT '', cclass TEXT DEFAULT '',
  source TEXT DEFAULT '', ts TEXT, UNIQUE(task_id, kind, value));
CREATE TABLE IF NOT EXISTS ports (
  id INTEGER PRIMARY KEY AUTOINCREMENT, task_id INTEGER NOT NULL, host TEXT, port INTEGER,
  service TEXT, banner TEXT, source TEXT, ts TEXT, UNIQUE(task_id, host, port));
CREATE TABLE IF NOT EXISTS vulns (
  id INTEGER PRIMARY KEY AUTOINCREMENT, task_id INTEGER NOT NULL, rule TEXT, title TEXT,
  severity TEXT, category TEXT, asset TEXT, url TEXT, description TEXT, evidence TEXT,
  remediation TEXT, confidence TEXT, cwe TEXT, owasp TEXT, cve TEXT, cvss REAL, source TEXT, ts TEXT,
  UNIQUE(task_id, rule, asset, url));
CREATE TABLE IF NOT EXISTS logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, task_id INTEGER, ts TEXT, level TEXT, message TEXT);
CREATE TABLE IF NOT EXISTS stage_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, task_id INTEGER, stage TEXT, label TEXT,
  status TEXT DEFAULT 'pending', progress REAL DEFAULT 0, started_at TEXT, finished_at TEXT,
  counts TEXT DEFAULT '{}');
CREATE TABLE IF NOT EXISTS companies (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, profile TEXT DEFAULT 'standard',
  interval_hours INTEGER DEFAULT 0, authorized INTEGER DEFAULT 1, created_at TEXT NOT NULL,
  last_scan_at TEXT DEFAULT '', last_scan_id INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS company_domains (
  id INTEGER PRIMARY KEY AUTOINCREMENT, company_id INTEGER NOT NULL, domain TEXT NOT NULL,
  created_at TEXT, UNIQUE(company_id, domain));
CREATE TABLE IF NOT EXISTS company_scans (
  id INTEGER PRIMARY KEY AUTOINCREMENT, company_id INTEGER NOT NULL, status TEXT DEFAULT 'running',
  started_at TEXT, finished_at TEXT, added INTEGER DEFAULT 0, removed INTEGER DEFAULT 0,
  task_ids TEXT DEFAULT '[]');
CREATE TABLE IF NOT EXISTS company_assets (
  id INTEGER PRIMARY KEY AUTOINCREMENT, company_id INTEGER NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL,
  state TEXT DEFAULT 'active', first_seen TEXT, last_seen TEXT, gone_at TEXT DEFAULT '',
  UNIQUE(company_id, kind, value));
CREATE TABLE IF NOT EXISTS company_changes (
  id INTEGER PRIMARY KEY AUTOINCREMENT, company_id INTEGER NOT NULL, scan_id INTEGER NOT NULL,
  change TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL, ts TEXT);
CREATE INDEX IF NOT EXISTS idx_assets_task ON assets(task_id);
CREATE INDEX IF NOT EXISTS idx_vulns_task ON vulns(task_id);
CREATE INDEX IF NOT EXISTS idx_logs_task ON logs(task_id);
CREATE INDEX IF NOT EXISTS idx_ports_task ON ports(task_id);
"""


def init():
    with conn() as c:
        c.executescript(SCHEMA)
        # 迁移：v2 的档位名 hw → standard；旧库补 company_id 列
        cols = [r["name"] for r in c.execute("PRAGMA table_info(projects)")]
        if "company_id" not in cols:
            c.execute("ALTER TABLE projects ADD COLUMN company_id INTEGER DEFAULT 0")
        c.execute("UPDATE projects SET profile='standard' WHERE profile='hw'")
        c.execute("UPDATE tasks SET profile='standard' WHERE profile='hw'")


# ---------------------------------------------------------------- 项目 / 任务
def create_project(name, domain, description="", profile="standard", authorized=1, company_id=0):
    with _lock, conn() as c:
        cur = c.execute("INSERT INTO projects(name,domain,description,profile,authorized,company_id,created_at) VALUES(?,?,?,?,?,?,?)",
                        (name, domain, description, profile, authorized, int(company_id or 0), now()))
        return cur.lastrowid


def get_projects():
    with conn() as c:
        rows = c.execute("""SELECT p.*, (SELECT COUNT(*) FROM tasks t WHERE t.project_id=p.id) AS task_count,
                            (SELECT MAX(t.id) FROM tasks t WHERE t.project_id=p.id) AS last_task
                            FROM projects p ORDER BY p.id DESC""").fetchall()
        return [dict(r) for r in rows]


def get_project(pid):
    with conn() as c:
        r = c.execute("SELECT * FROM projects WHERE id=?", (pid,)).fetchone()
        return dict(r) if r else None


def create_task(project_id, profile, workdir):
    with _lock, conn() as c:
        cur = c.execute("INSERT INTO tasks(project_id,status,stage,progress,profile,started_at,workdir) VALUES(?,?,?,?,?,?,?)",
                        (project_id, "queued", "准备中", 0, profile, now(), workdir))
        tid = cur.lastrowid
        c.execute("DELETE FROM stage_runs WHERE task_id=?", (tid,))
        return tid


def get_task(tid):
    with conn() as c:
        r = c.execute("""SELECT t.*, p.name AS project, p.domain AS domain, p.description AS description
                         FROM tasks t JOIN projects p ON p.id=t.project_id WHERE t.id=?""", (tid,)).fetchone()
        return dict(r) if r else None


def get_tasks(project_id=None, limit=30):
    with conn() as c:
        q = """SELECT t.*, p.name AS project, p.domain AS domain FROM tasks t
               JOIN projects p ON p.id=t.project_id"""
        args = []
        if project_id:
            q += " WHERE t.project_id=?"
            args.append(project_id)
        q += " ORDER BY t.id DESC LIMIT ?"
        args.append(limit)
        return [dict(r) for r in c.execute(q, args).fetchall()]


def update_task(tid, **kw):
    if not kw:
        return
    with _lock, conn() as c:
        sets = ",".join(f"{k}=?" for k in kw)
        c.execute(f"UPDATE tasks SET {sets} WHERE id=?", (*kw.values(), tid))


def get_task_json(tid, field):
    t = get_task(tid)
    try:
        return json.loads(t.get(field) or "{}")
    except Exception:
        return {}


def set_stage(tid, stage, label, status, progress=0, counts=None):
    with _lock, conn() as c:
        r = c.execute("SELECT id FROM stage_runs WHERE task_id=? AND stage=?", (tid, stage)).fetchone()
        if r:
            c.execute("UPDATE stage_runs SET status=?,progress=?,counts=?,finished_at=CASE WHEN ? IN ('done','failed','skipped') THEN ? ELSE finished_at END WHERE id=?",
                      (status, progress, json.dumps(counts or {}), status, now() if status in ("done", "failed", "skipped") else "", r["id"]))
        else:
            c.execute("INSERT INTO stage_runs(task_id,stage,label,status,progress,started_at,counts) VALUES(?,?,?,?,?,?,?)",
                      (tid, stage, label, status, progress, now(), json.dumps(counts or {})))


def get_stages(tid):
    with conn() as c:
        return [dict(r) for r in c.execute("SELECT * FROM stage_runs WHERE task_id=? ORDER BY id", (tid,)).fetchall()]


# ---------------------------------------------------------------- 结果落库
def add_log(tid, level, message):
    with _lock, conn() as c:
        c.execute("INSERT INTO logs(task_id,ts,level,message) VALUES(?,?,?,?)", (tid, now(), level, str(message)[:1000]))
        c.execute("DELETE FROM logs WHERE task_id=? AND id < (SELECT MAX(id)-1500 FROM logs WHERE task_id=?)", (tid, tid))


def get_logs(tid, since=0, limit=400):
    with conn() as c:
        return [dict(r) for r in c.execute("SELECT * FROM logs WHERE task_id=? AND id>? ORDER BY id DESC LIMIT ?",
                                           (tid, since, limit)).fetchall()[::-1]]


def add_asset(tid, d):
    with _lock, conn() as c:
        c.execute("""INSERT OR IGNORE INTO assets(task_id,kind,value,ip,status,title,tech,server,cdn,cname,cclass,source,ts)
                     VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                  (tid, d.get("kind", ""), d.get("value", ""), d.get("ip", ""), d.get("status", 0),
                   d.get("title", ""), d.get("tech", ""), d.get("server", ""), d.get("cdn", ""),
                   d.get("cname", ""), d.get("cclass", ""), d.get("source", ""), now()))


def add_port(tid, d):
    with _lock, conn() as c:
        c.execute("INSERT OR IGNORE INTO ports(task_id,host,port,service,banner,source,ts) VALUES(?,?,?,?,?,?,?)",
                  (tid, d.get("host", ""), int(d.get("port", 0)), d.get("service", ""),
                   (d.get("banner") or "")[:400], d.get("source", ""), now()))


def add_vuln(tid, v):
    with _lock, conn() as c:
        c.execute("""INSERT OR IGNORE INTO vulns(task_id,rule,title,severity,category,asset,url,description,
                     evidence,remediation,confidence,cwe,owasp,cve,cvss,source,ts)
                     VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                  (tid, v.get("rule", ""), v.get("title", ""), v.get("severity", "信息"),
                   v.get("category", ""), v.get("asset", ""), v.get("url", ""),
                   v.get("description", ""), (v.get("evidence") or "")[:1200], v.get("remediation", ""),
                   v.get("confidence", "疑似"), v.get("cwe", ""), v.get("owasp", ""), v.get("cve", ""),
                   float(v.get("cvss") or 0), v.get("source", ""), now()))


def get_assets(tid, kind=None, q="", limit=800):
    with conn() as c:
        sql, args = "SELECT * FROM assets WHERE task_id=?", [tid]
        if kind:
            sql += " AND kind=?"
            args.append(kind)
        if q:
            sql += " AND (value LIKE ? OR title LIKE ? OR ip LIKE ?)"
            args += [f"%{q}%"] * 3
        sql += " ORDER BY id LIMIT ?"
        args.append(limit)
        return [dict(r) for r in c.execute(sql, args).fetchall()]


def get_ports(tid, limit=800):
    with conn() as c:
        return [dict(r) for r in c.execute("SELECT * FROM ports WHERE task_id=? ORDER BY host,port LIMIT ?",
                                           (tid, limit)).fetchall()]


def get_vulns(tid, severity="", q="", limit=800):
    with conn() as c:
        sql, args = "SELECT * FROM vulns WHERE task_id=?", [tid]
        if severity:
            sql += " AND severity=?"
            args.append(severity)
        if q:
            sql += " AND (title LIKE ? OR asset LIKE ? OR url LIKE ? OR rule LIKE ?)"
            args += [f"%{q}%"] * 4
        sql += " ORDER BY CASE severity WHEN '严重' THEN 4 WHEN '高危' THEN 3 WHEN '中危' THEN 2 WHEN '低危' THEN 1 ELSE 0 END DESC, id LIMIT ?"
        args.append(limit)
        return [dict(r) for r in c.execute(sql, args).fetchall()]


def counts(tid):
    with conn() as c:
        g = lambda sql: c.execute(sql, (tid,)).fetchone()[0]
        return {
            "subdomains": g("SELECT COUNT(*) FROM assets WHERE task_id=? AND kind='subdomain'"),
            "hosts": g("SELECT COUNT(*) FROM assets WHERE task_id=? AND kind='host'"),
            "alive": g("SELECT COUNT(*) FROM assets WHERE task_id=? AND kind='url'"),
            "paths": g("SELECT COUNT(*) FROM assets WHERE task_id=? AND kind='path'"),
            "ports": g("SELECT COUNT(*) FROM ports WHERE task_id=?"),
            "vulns": g("SELECT COUNT(*) FROM vulns WHERE task_id=?"),
            "severity": {r["severity"]: r["n"] for r in c.execute(
                "SELECT severity,COUNT(*) n FROM vulns WHERE task_id=? GROUP BY severity", (tid,))},
        }


def delete_task(tid):
    with _lock, conn() as c:
        for t in ("assets", "ports", "vulns", "logs", "stage_runs"):
            c.execute(f"DELETE FROM {t} WHERE task_id=?", (tid,))
        c.execute("DELETE FROM tasks WHERE id=?", (tid,))


def delete_project(pid):
    with _lock, conn() as c:
        ids = [r[0] for r in c.execute("SELECT id FROM tasks WHERE project_id=?", (pid,))]
        for t in ("assets", "ports", "vulns", "logs", "stage_runs"):
            c.execute(f"DELETE FROM {t} WHERE task_id IN (SELECT id FROM tasks WHERE project_id=?)", (pid,))
        c.execute("DELETE FROM tasks WHERE project_id=?", (pid,))
        c.execute("DELETE FROM projects WHERE id=?", (pid,))
        return ids
