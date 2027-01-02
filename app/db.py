#!/usr/bin/env python3
"""ReconFlow platform data layer: SQLite persistence (projects / tasks / assets / ports / vulnerabilities / logs / stages)."""
from __future__ import annotations

import json
import os
import shutil
import sqlite3
import threading
from contextlib import contextmanager
import time
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DB_PATH = Path(os.environ.get("RECONFLOW_DATA_DIR") or (ROOT / "data")).resolve() / "reconflow.db"
_lock = threading.Lock()


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


@contextmanager
def conn():
    """One connection per request/operation, closed after transaction commit or rollback to avoid connection leaks."""
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(str(DB_PATH), timeout=15)
    c.row_factory = sqlite3.Row
    try:
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA busy_timeout=8000")
        yield c
        c.commit()
    except Exception:
        c.rollback()
        raise
    finally:
        c.close()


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
CREATE TABLE IF NOT EXISTS stage_actions (
  id INTEGER PRIMARY KEY AUTOINCREMENT, task_id INTEGER NOT NULL, stage TEXT, seq INTEGER DEFAULT 0,
  name TEXT, tool TEXT, status TEXT DEFAULT 'done', detail TEXT DEFAULT '', ts TEXT,
  UNIQUE(task_id, stage, seq));
CREATE TABLE IF NOT EXISTS company_changes (
  id INTEGER PRIMARY KEY AUTOINCREMENT, company_id INTEGER NOT NULL, scan_id INTEGER NOT NULL,
  change TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL, ts TEXT);
CREATE TABLE IF NOT EXISTS issues (
  id INTEGER PRIMARY KEY AUTOINCREMENT, task_id INTEGER NOT NULL, kind TEXT, host TEXT,
  detail TEXT DEFAULT '', evidence TEXT DEFAULT '', source TEXT DEFAULT '', ts TEXT,
  UNIQUE(task_id, kind, host));
CREATE TABLE IF NOT EXISTS stage_data (
  k TEXT PRIMARY KEY, v TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY, value TEXT DEFAULT '');
CREATE TABLE IF NOT EXISTS ai_reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT, company_id INTEGER NOT NULL, created_at TEXT,
  provider TEXT DEFAULT '', model TEXT DEFAULT '', trigger TEXT DEFAULT 'manual', content TEXT DEFAULT '');
CREATE INDEX IF NOT EXISTS idx_assets_task ON assets(task_id);
CREATE INDEX IF NOT EXISTS idx_vulns_task ON vulns(task_id);
CREATE INDEX IF NOT EXISTS idx_logs_task ON logs(task_id);
CREATE INDEX IF NOT EXISTS idx_ports_task ON ports(task_id);
CREATE INDEX IF NOT EXISTS idx_stage_actions_task ON stage_actions(task_id);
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
        vcols = [r["name"] for r in c.execute("PRAGMA table_info(vulns)")]
        if "remediation_en" not in vcols:
            c.execute("ALTER TABLE vulns ADD COLUMN remediation_en TEXT DEFAULT ''")
        ccols = [r["name"] for r in c.execute("PRAGMA table_info(companies)")]
        for col, ddl in (("ai_enabled", "INTEGER DEFAULT 0"), ("ai_interval_hours", "INTEGER DEFAULT 0"),
                         ("ai_last_run", "TEXT DEFAULT ''")):
            if col not in ccols:
                c.execute(f"ALTER TABLE companies ADD COLUMN {col} {ddl}")


# ---------------------------------------------------------------- 项目 / 任务
def create_project(name, domain, description="", profile="standard", authorized=1, company_id=0):
    with _lock, conn() as c:
        cur = c.execute("INSERT INTO projects(name,domain,description,profile,authorized,company_id,created_at) VALUES(?,?,?,?,?,?,?)",
                        (name, domain, description, profile, authorized, int(company_id or 0), now()))
        return cur.lastrowid


def get_projects(include_company=False):
    with conn() as c:
        where = "" if include_company else " WHERE p.company_id=0"
        rows = c.execute(f"""SELECT p.*, (SELECT COUNT(*) FROM tasks t WHERE t.project_id=p.id) AS task_count,
                            (SELECT MAX(t.id) FROM tasks t WHERE t.project_id=p.id) AS last_task
                            FROM projects p{where} ORDER BY p.id DESC""").fetchall()
        return [dict(r) for r in rows]


def get_project(pid):
    with conn() as c:
        r = c.execute("SELECT * FROM projects WHERE id=?", (pid,)).fetchone()
        return dict(r) if r else None


def create_task(project_id, profile, workdir):
    with _lock, conn() as c:
        cur = c.execute("INSERT INTO tasks(project_id,status,stage,progress,profile,started_at,workdir) VALUES(?,?,?,?,?,?,?)",
                        (project_id, "queued", "Preparing", 0, profile, now(), workdir))
        tid = cur.lastrowid
        c.execute("DELETE FROM stage_runs WHERE task_id=?", (tid,))
        return tid


def get_task(tid):
    with conn() as c:
        r = c.execute("""SELECT t.*, p.name AS project, p.domain AS domain, p.description AS description
                         FROM tasks t JOIN projects p ON p.id=t.project_id WHERE t.id=?""", (tid,)).fetchone()
        return dict(r) if r else None


def get_tasks(project_id=None, limit=30, include_company=False):
    with conn() as c:
        q = """SELECT t.*, p.name AS project, p.domain AS domain FROM tasks t
               JOIN projects p ON p.id=t.project_id"""
        args = []
        if project_id:
            q += " WHERE t.project_id=?"
            args.append(project_id)
        elif not include_company:
            q += " WHERE p.company_id=0"
        q += " ORDER BY t.id DESC LIMIT ?"
        args.append(limit)
        return [dict(r) for r in c.execute(q, args).fetchall()]


TASK_COLUMNS = {"project_id", "status", "stage", "progress", "profile", "started_at",
                "finished_at", "stats", "meta", "report", "workdir", "error"}


def update_task(tid, **kw):
    if not kw:
        return
    bad = [k for k in kw if k not in TASK_COLUMNS]
    if bad:
        raise ValueError(f"unknown tasks column: {', '.join(sorted(bad))}")
    with _lock, conn() as c:
        sets = ",".join(f"{k}=?" for k in kw)
        c.execute(f"UPDATE tasks SET {sets} WHERE id=?", (*kw.values(), tid))


def get_task_json(tid, field):
    t = get_task(tid)
    if not t:
        return {}
    try:
        return json.loads(t.get(field) or "{}")
    except (TypeError, ValueError):
        return {}


def set_stage(tid, stage, label, status, progress=0, counts=None):
    with _lock, conn() as c:
        r = c.execute("SELECT id FROM stage_runs WHERE task_id=? AND stage=?", (tid, stage)).fetchone()
        if r:
            c.execute("UPDATE stage_runs SET label=CASE WHEN ?<>'' THEN ? ELSE label END,status=?,progress=?,counts=?,finished_at=CASE WHEN ? IN ('done','failed','skipped') THEN ? ELSE finished_at END WHERE id=?",
                      (label, label, status, progress, json.dumps(counts or {}), status,
                       now() if status in ("done", "failed", "skipped") else "", r["id"]))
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
        c.execute("""INSERT INTO assets(task_id,kind,value,ip,status,title,tech,server,cdn,cname,cclass,source,ts)
                     VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
                     ON CONFLICT(task_id,kind,value) DO UPDATE SET
                       ip=COALESCE(NULLIF(excluded.ip,''),assets.ip),
                       status=CASE WHEN excluded.status<>0 THEN excluded.status ELSE assets.status END,
                       title=COALESCE(NULLIF(excluded.title,''),assets.title),
                       tech=COALESCE(NULLIF(excluded.tech,''),assets.tech),
                       server=COALESCE(NULLIF(excluded.server,''),assets.server),
                       cdn=COALESCE(NULLIF(excluded.cdn,''),assets.cdn),
                       cname=COALESCE(NULLIF(excluded.cname,''),assets.cname),
                       cclass=COALESCE(NULLIF(excluded.cclass,''),assets.cclass),
                       source=COALESCE(NULLIF(excluded.source,''),assets.source),
                       ts=excluded.ts""",
                  (tid, d.get("kind", ""), d.get("value", ""), d.get("ip", ""), d.get("status", 0),
                   d.get("title", ""), d.get("tech", ""), d.get("server", ""), d.get("cdn", ""),
                   d.get("cname", ""), d.get("cclass", ""), d.get("source", ""), now()))


def add_port(tid, d):
    try:
        port = int(d.get("port", 0))
    except (TypeError, ValueError):
        return
    if not 0 < port < 65536:
        return
    with _lock, conn() as c:
        c.execute("""INSERT INTO ports(task_id,host,port,service,banner,source,ts) VALUES(?,?,?,?,?,?,?)
                     ON CONFLICT(task_id,host,port) DO UPDATE SET
                       service=COALESCE(NULLIF(excluded.service,''),ports.service),
                       banner=COALESCE(NULLIF(excluded.banner,''),ports.banner),
                       source=COALESCE(NULLIF(excluded.source,''),ports.source),
                       ts=excluded.ts""",
                  (tid, d.get("host", ""), port, d.get("service", ""),
                   (d.get("banner") or "")[:400], d.get("source", ""), now()))


def add_vuln(tid, v):
    try:
        cvss = float(v.get("cvss") or 0)
    except (TypeError, ValueError):
        cvss = 0.0
    with _lock, conn() as c:
        c.execute("""INSERT INTO vulns(task_id,rule,title,severity,category,asset,url,description,
                     evidence,remediation,remediation_en,confidence,cwe,owasp,cve,cvss,source,ts)
                     VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                     ON CONFLICT(task_id,rule,asset,url) DO UPDATE SET
                       title=excluded.title,severity=excluded.severity,category=excluded.category,
                       description=excluded.description,evidence=excluded.evidence,
                       remediation=excluded.remediation,remediation_en=excluded.remediation_en,
                       confidence=excluded.confidence,
                       cwe=excluded.cwe,owasp=excluded.owasp,cve=excluded.cve,cvss=excluded.cvss,
                       source=excluded.source,ts=excluded.ts""",
                  (tid, v.get("rule", ""), v.get("title", ""), v.get("severity", "信息"),
                   v.get("category", ""), v.get("asset", ""), v.get("url", ""),
                   v.get("description", ""), (v.get("evidence") or "")[:1200], v.get("remediation", ""),
                   v.get("remediation_en", ""),
                   v.get("confidence", "疑似"), v.get("cwe", ""), v.get("owasp", ""), v.get("cve", ""),
                   cvss, v.get("source", ""), now()))


def _like(q: str) -> str:
    return "%" + str(q).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def get_assets(tid, kind=None, q="", limit=800):
    with conn() as c:
        sql, args = "SELECT * FROM assets WHERE task_id=?", [tid]
        if kind:
            sql += " AND kind=?"
            args.append(kind)
        if q:
            sql += " AND (value LIKE ? ESCAPE '\\' OR title LIKE ? ESCAPE '\\' OR ip LIKE ? ESCAPE '\\')"
            args += [_like(q)] * 3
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
            sql += " AND (title LIKE ? ESCAPE '\\' OR asset LIKE ? ESCAPE '\\' OR url LIKE ? ESCAPE '\\' OR rule LIKE ? ESCAPE '\\')"
            args += [_like(q)] * 4
        sql += " ORDER BY CASE severity WHEN '严重' THEN 4 WHEN '高危' THEN 3 WHEN '中危' THEN 2 WHEN '低危' THEN 1 ELSE 0 END DESC, id LIMIT ?"
        args.append(limit)
        return [dict(r) for r in c.execute(sql, args).fetchall()]


def add_stage_action(tid, d):
    stage = str(d.get("stage", ""))[:40]
    name = str(d.get("name", ""))[:160]
    if not stage or not name:
        return
    with _lock, conn() as c:
        row = c.execute("SELECT COALESCE(MAX(seq), -1) FROM stage_actions WHERE task_id=? AND stage=?",
                        (tid, stage)).fetchone()
        seq = int(row[0]) + 1
        c.execute("INSERT OR REPLACE INTO stage_actions(task_id,stage,seq,name,tool,status,detail,ts) VALUES(?,?,?,?,?,?,?,?)",
                  (tid, stage, seq, name, str(d.get("tool", ""))[:120], str(d.get("status", "done"))[:20],
                   str(d.get("detail", ""))[:300], now()))


def get_stage_actions(tid):
    with conn() as c:
        return [dict(r) for r in c.execute("SELECT * FROM stage_actions WHERE task_id=? ORDER BY id", (tid,)).fetchall()]


def counts(tid):
    with conn() as c:
        row = c.execute("""SELECT
            SUM(CASE WHEN kind='subdomain' THEN 1 ELSE 0 END) AS subdomains,
            SUM(CASE WHEN kind='host' THEN 1 ELSE 0 END) AS hosts,
            SUM(CASE WHEN kind='url' THEN 1 ELSE 0 END) AS alive,
            SUM(CASE WHEN kind='path' THEN 1 ELSE 0 END) AS paths
            FROM assets WHERE task_id=?""", (tid,)).fetchone()
        ports = c.execute("SELECT COUNT(*) FROM ports WHERE task_id=?", (tid,)).fetchone()[0]
        vulns = c.execute("SELECT COUNT(*) FROM vulns WHERE task_id=?", (tid,)).fetchone()[0]
        sev = {r["severity"]: r["n"] for r in c.execute(
            "SELECT severity,COUNT(*) n FROM vulns WHERE task_id=? GROUP BY severity", (tid,))}
        return {"subdomains": row["subdomains"] or 0, "hosts": row["hosts"] or 0,
                "alive": row["alive"] or 0, "paths": row["paths"] or 0,
                "ports": ports, "vulns": vulns, "severity": sev}


_OUTPUT_ROOT = (ROOT / "output").resolve()


def _rm_workdir(workdir):
    """Only clean up the task's own temporary directory under output/ to avoid accidentally deleting arbitrary paths."""
    if not workdir:
        return
    try:
        p = Path(workdir).resolve()
        if p == _OUTPUT_ROOT or not p.is_relative_to(_OUTPUT_ROOT):
            return
        if p.is_dir():
            shutil.rmtree(p, ignore_errors=True)
    except (OSError, ValueError):
        pass


def delete_task(tid):
    workdir = ""
    with _lock, conn() as c:
        r = c.execute("SELECT workdir FROM tasks WHERE id=?", (tid,)).fetchone()
        workdir = r["workdir"] if r else ""
        for t in ("assets", "ports", "vulns", "logs", "stage_runs", "stage_actions"):
            c.execute(f"DELETE FROM {t} WHERE task_id=?", (tid,))
        c.execute("DELETE FROM tasks WHERE id=?", (tid,))
    _rm_workdir(workdir)


def delete_project(pid):
    with _lock, conn() as c:
        rows = c.execute("SELECT id,workdir FROM tasks WHERE project_id=?", (pid,)).fetchall()
        ids = [r["id"] for r in rows]
        workdirs = [r["workdir"] for r in rows]
        for t in ("assets", "ports", "vulns", "logs", "stage_runs", "stage_actions"):
            c.execute(f"DELETE FROM {t} WHERE task_id IN (SELECT id FROM tasks WHERE project_id=?)", (pid,))
        c.execute("DELETE FROM tasks WHERE project_id=?", (pid,))
        c.execute("DELETE FROM projects WHERE id=?", (pid,))
    for wd in workdirs:
        _rm_workdir(wd)
    return ids


# ---------------------------------------------------------------- 设置 / AI
def get_setting(key, default=""):
    with conn() as c:
        r = c.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
        return r["value"] if r else default


def set_setting(key, value):
    with _lock, conn() as c:
        c.execute("INSERT INTO settings(key,value) VALUES(?,?) "
                  "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, str(value)))


FEATURE_DEFAULTS = {"sub_passive": 1, "sub_brute": 1, "ports": 1, "paths": 1,
                    "vulns": 1, "nuclei": 1, "yakit": 1, "py_engine": 1, "creds": 0,
                    "pentest": 1, "captcha_ai": 1, "discovery": 1}


def get_features():
    """Feature switches for the scan pipeline (default: everything on)."""
    try:
        raw = json.loads(get_setting("features", "{}") or "{}")
    except Exception:
        raw = {}
    return {k: int(bool(raw.get(k, v))) for k, v in FEATURE_DEFAULTS.items()}


def set_features(feats):
    merged = get_features()
    for k in FEATURE_DEFAULTS:
        if k in (feats or {}):
            merged[k] = 1 if feats.get(k) else 0
    set_setting("features", json.dumps(merged))
    return merged


def recover_orphans():
    """Tasks left queued/running by a previous server process can never finish — close them."""
    with _lock, conn() as c:
        c.execute("UPDATE tasks SET status='failed', error='server restarted — task interrupted', finished_at=? "
                  "WHERE status IN ('queued','running')", (now(),))
        c.execute("UPDATE stage_runs SET status='failed', finished_at=? WHERE status='running'", (now(),))
        c.execute("UPDATE company_scans SET status='cancelled', finished_at=? WHERE status='running'", (now(),))


def get_stage_data(work_key, name, default=None):
    """Read stage data written by engine/common.save_data (SQLite-backed)."""
    try:
        with conn() as c:
            r = c.execute("SELECT v FROM stage_data WHERE k=?", (f"{work_key}:{name}",)).fetchone()
        return json.loads(r["v"]) if r else (default if default is not None else [])
    except Exception:
        return default if default is not None else []


def set_stage_data(work_key, name, obj):
    with _lock, conn() as c:
        c.execute("INSERT INTO stage_data(k,v) VALUES(?,?) "
                  "ON CONFLICT(k) DO UPDATE SET v=excluded.v",
                  (f"{work_key}:{name}", json.dumps(obj, ensure_ascii=False)))


def add_issue(tid, d):
    """Record a scan problem seen during scanning: WAF/firewall fingerprint, IP blocked, filtered ports..."""
    with _lock, conn() as c:
        c.execute("""INSERT INTO issues(task_id,kind,host,detail,evidence,source,ts) VALUES(?,?,?,?,?,?,?)
                     ON CONFLICT(task_id,kind,host) DO UPDATE SET detail=excluded.detail,
                       evidence=excluded.evidence, ts=excluded.ts""",
                  (tid, d.get("kind", ""), d.get("host", ""), str(d.get("detail", ""))[:600],
                   str(d.get("evidence", ""))[:800], d.get("source", ""), now()))


def get_issues(tid):
    with conn() as c:
        return [dict(r) for r in c.execute("SELECT * FROM issues WHERE task_id=? ORDER BY id", (tid,)).fetchall()]


def backup_db(keep: int = 15) -> str:
    """Online backup of the SQLite database to data/backups/ (sqlite3 backup API), keeping only the most recent keep copies."""
    try:
        bdir = DB_PATH.parent / "backups"
        bdir.mkdir(parents=True, exist_ok=True)
        dst = bdir / f"reconflow-{datetime.now().strftime('%Y%m%d-%H%M%S')}.db"
        with sqlite3.connect(str(DB_PATH), timeout=15) as src, sqlite3.connect(str(dst)) as out:
            src.backup(out)
        olds = sorted(bdir.glob("reconflow-*.db"))
        for f in olds[:-keep]:
            try:
                f.unlink()
            except OSError:
                pass
        return str(dst)
    except Exception as e:  # 备份失败不能影响主流程
        try:
            print("[backup_db] failed:", e)
        except Exception:
            pass
        return ""
