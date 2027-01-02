#!/usr/bin/env python3
"""Company asset inventory: multiple domains per company, periodic scans, added / removed diff.

A company owns a list of root domains. Each scan creates one assessment task per domain
(reusing a hidden project per domain), then merges every discovered asset into the company
inventory and records what appeared (+) and what disappeared (−) compared with the previous scan.
"""
from __future__ import annotations

import json
import threading
import time
from datetime import datetime, timedelta

import db
from common import PROFILES, normalize_domain, valid_domain

INVENTORY_KINDS = ("subdomain", "host", "url", "path", "email")
_sched_guard = threading.Lock()
_sched_started = False


def normalize_profile(p) -> str:
    p = (p or "").strip().lower()
    if p == "hw":
        p = "standard"
    return p if p in PROFILES else "standard"


def parse_domains(raw) -> list:
    """Accept a newline/comma/space separated string or a list; return unique valid root domains."""
    if isinstance(raw, str):
        text = raw.replace(",", "\n").replace(";", "\n").replace(" ", "\n")
        parts = text.splitlines()
    else:
        parts = list(raw or [])
    out = []
    for part in parts:
        d = normalize_domain(str(part).strip())
        if d and valid_domain(d) and d not in out:
            out.append(d)
    return out


def _interval(v):
    try:
        v = int(v or 0)
    except (TypeError, ValueError):
        v = 0
    return max(0, min(v, 24 * 30))


# ---------------------------------------------------------------- CRUD
def create_company(name, domains, profile="standard", interval_hours=0, authorized=False):
    name = (name or "").strip()
    doms = parse_domains(domains)
    if not name:
        raise ValueError("Please enter a company name")
    if not doms:
        raise ValueError("Enter at least one valid domain (e.g. example.com)")
    with db._lock, db.conn() as c:
        cur = c.execute("INSERT INTO companies(name,profile,interval_hours,authorized,created_at) VALUES(?,?,?,?,?)",
                        (name, normalize_profile(profile), _interval(interval_hours), 1 if authorized else 0, db.now()))
        cid = cur.lastrowid
        for d in doms:
            c.execute("INSERT OR IGNORE INTO company_domains(company_id,domain,created_at) VALUES(?,?,?)",
                      (cid, d, db.now()))
    return cid


def get_company(cid):
    with db.conn() as c:
        r = c.execute("SELECT * FROM companies WHERE id=?", (int(cid),)).fetchone()
        return dict(r) if r else None


def get_domains(cid):
    with db.conn() as c:
        return [r["domain"] for r in c.execute("SELECT domain FROM company_domains WHERE company_id=? ORDER BY id",
                                               (int(cid),)).fetchall()]


def update_company(cid, name=None, domains=None, profile=None, interval_hours=None, authorized=None):
    co = get_company(cid)
    if not co:
        raise ValueError("Company does not exist")
    sets, args = [], []
    if name is not None and str(name).strip():
        sets.append("name=?")
        args.append(str(name).strip())
    if profile is not None:
        sets.append("profile=?")
        args.append(normalize_profile(profile))
    if interval_hours is not None:
        sets.append("interval_hours=?")
        args.append(_interval(interval_hours))
    if authorized is not None:
        sets.append("authorized=?")
        args.append(1 if authorized else 0)
    with db._lock, db.conn() as c:
        if sets:
            c.execute(f"UPDATE companies SET {','.join(sets)} WHERE id=?", (*args, int(cid)))
        if domains is not None:
            doms = parse_domains(domains)
            if not doms:
                raise ValueError("Keep at least one valid domain")
            c.execute("DELETE FROM company_domains WHERE company_id=?", (int(cid),))
            for d in doms:
                c.execute("INSERT OR IGNORE INTO company_domains(company_id,domain,created_at) VALUES(?,?,?)",
                          (int(cid), d, db.now()))
    return get_company(cid)


def set_ai(cid, enabled, interval_hours=0):
    """Enable/disable the AI periodic inspection for a company."""
    co = get_company(cid)
    if not co:
        raise ValueError("Company does not exist")
    try:
        hours = int(interval_hours or 0)
    except (TypeError, ValueError):
        hours = 0
    hours = max(1, min(hours, 24 * 30)) if enabled else 0
    if enabled and not hours:
        hours = 24
    with db._lock, db.conn() as c:
        c.execute("UPDATE companies SET ai_enabled=?, ai_interval_hours=? WHERE id=?",
                  (1 if enabled else 0, hours, int(cid)))
    return get_company(cid)


def delete_company(cid):
    with db._lock, db.conn() as c:
        for t in ("company_changes", "company_assets", "company_scans", "company_domains"):
            c.execute(f"DELETE FROM {t} WHERE company_id=?", (int(cid),))
        c.execute("UPDATE projects SET company_id=0 WHERE company_id=?", (int(cid),))
        c.execute("DELETE FROM companies WHERE id=?", (int(cid),))


def list_companies():
    with db.conn() as c:
        out = []
        for r in c.execute("SELECT * FROM companies ORDER BY id DESC").fetchall():
            co = dict(r)
            co["domains"] = [x["domain"] for x in c.execute(
                "SELECT domain FROM company_domains WHERE company_id=? ORDER BY id", (co["id"],))]
            co["active_assets"] = c.execute(
                "SELECT COUNT(*) FROM company_assets WHERE company_id=? AND state='active'", (co["id"],)).fetchone()[0]
            co["removed_assets"] = c.execute(
                "SELECT COUNT(*) FROM company_assets WHERE company_id=? AND state='removed'", (co["id"],)).fetchone()[0]
            last = c.execute("SELECT * FROM company_scans WHERE company_id=? ORDER BY id DESC LIMIT 1",
                             (co["id"],)).fetchone()
            co["last_scan"] = dict(last) if last else None
            out.append(co)
        return out


def detail(cid):
    with db.conn() as c:
        r = c.execute("SELECT * FROM companies WHERE id=?", (int(cid),)).fetchone()
        if not r:
            return None
        co = dict(r)
        co["domains"] = [x["domain"] for x in c.execute(
            "SELECT domain FROM company_domains WHERE company_id=? ORDER BY id", (co["id"],))]
        scans = [dict(x) for x in c.execute(
            "SELECT id,status,started_at,finished_at,added,removed,task_ids FROM company_scans "
            "WHERE company_id=? ORDER BY id DESC LIMIT 30", (co["id"],))]
        for s in scans:
            try:
                s["task_ids"] = json.loads(s.get("task_ids") or "[]")
            except Exception:
                s["task_ids"] = []
        latest = scans[0] if scans else None
        added, removed = [], []
        if latest:
            for ch in c.execute("SELECT change,kind,value FROM company_changes WHERE scan_id=? ORDER BY id",
                                (latest["id"],)):
                item = {"kind": ch["kind"], "value": ch["value"]}
                (added if ch["change"] == "added" else removed).append(item)
        added_set = {(a["kind"], a["value"]) for a in added}
        assets = []
        for a in c.execute("SELECT kind,value,state,first_seen,last_seen,gone_at FROM company_assets "
                           "WHERE company_id=? ORDER BY id", (co["id"],)):
            d = dict(a)
            d["is_new"] = (d["kind"], d["value"]) in added_set
            assets.append(d)
        return {
            "company": co, "domains": co["domains"], "scans": scans,
            "latest_changes": {"added": added, "removed": removed},
            "assets": assets,
            "ai_reports": _ai_reports(int(cid)),
            "issues": _issues(scans[0].get("task_ids") if scans else []),
        }


def _issues(task_ids):
    out = []
    for tid in (task_ids or []):
        try:
            out += db.get_issues(int(tid))
        except Exception:
            pass
    return out


def _ai_reports(cid, limit=5):
    try:
        with db.conn() as c:
            return [dict(r) for r in c.execute(
                "SELECT id,created_at,provider,model,trigger,content FROM ai_reports "
                "WHERE company_id=? ORDER BY id DESC LIMIT ?", (int(cid), int(limit))).fetchall()]
    except Exception:
        return []


# ---------------------------------------------------------------- scan
def _ensure_project(cid, company_name, domain, profile):
    with db.conn() as c:
        r = c.execute("SELECT id FROM projects WHERE company_id=? AND domain=? ORDER BY id LIMIT 1",
                      (int(cid), domain)).fetchone()
    if r:
        return r["id"]
    return db.create_project(company_name, domain, "company asset scan", profile, 1, int(cid))


def start_scan(cid, profile=None):
    from orchestrator import MANAGER  # 延迟导入，避免循环依赖
    co = get_company(cid)
    if not co:
        raise ValueError("Company does not exist")
    if not co.get("authorized"):
        raise ValueError("Please first confirm that you have written authorization for the company's domains")
    doms = get_domains(cid)
    if not doms:
        raise ValueError("The company has no domains yet, please add one first")
    with db.conn() as c:
        running = c.execute("SELECT id FROM company_scans WHERE company_id=? AND status='running' LIMIT 1",
                            (int(cid),)).fetchone()
    if running:
        raise ValueError("A scan is already in progress for this company, please wait for it to finish")
    prof = normalize_profile(profile or co.get("profile"))
    tids = []
    for d in doms:
        try:
            pid = _ensure_project(cid, co["name"], d, prof)
            project = db.get_project(pid)
            if not project:
                continue
            project["authorized"] = 1
            tids.append(MANAGER.start(project, prof))
        except Exception:
            continue
    with db._lock, db.conn() as c:
        cur = c.execute("INSERT INTO company_scans(company_id,status,started_at,task_ids) VALUES(?,?,?,?)",
                        (int(cid), "running" if tids else "failed", db.now(), json.dumps(tids)))
        sid = cur.lastrowid
    return {"scan_id": sid, "task_ids": tids}


def _inventory(tids):
    if not tids:
        return set()
    q = ",".join("?" * len(tids))
    inv = set()
    with db.conn() as c:
        for r in c.execute(f"SELECT kind,value FROM assets WHERE task_id IN ({q})", tids):
            if r["kind"] in INVENTORY_KINDS:
                inv.add((r["kind"], r["value"]))
        for r in c.execute(f"SELECT host,port FROM ports WHERE task_id IN ({q})", tids):
            inv.add(("port", f"{r['host']}:{r['port']}"))
    return inv


def finalize_scan(scan_id):
    """Compute the diff of one company scan once all its tasks are finished."""
    with db.conn() as c:
        row = c.execute("SELECT * FROM company_scans WHERE id=?", (int(scan_id),)).fetchone()
        if not row or row["status"] != "running":
            return False
        s = dict(row)
        tids = json.loads(s.get("task_ids") or "[]")
        cid = s["company_id"]
        partial = False
        if tids:
            q = ",".join("?" * len(tids))
            statuses = [r["status"] for r in c.execute(f"SELECT status FROM tasks WHERE id IN ({q})", tids)]
            if any(st in ("queued", "running") for st in statuses):
                return False
            # 有任何任务失败/取消 → 覆盖不完整，不算“消失”
            if any(st != "completed" for st in statuses):
                partial = True
            # 扫描中命中 WAF / 被限流拦截 → 很可能只是被挡了，不能据此判定资产消失
            try:
                ik = [r["kind"] for r in c.execute(f"SELECT DISTINCT kind FROM issues WHERE task_id IN ({q})", tids)]
                if any(k in ("blocked", "waf", "firewall") for k in ik):
                    partial = True
            except Exception:
                pass
            if not any(st == "completed" for st in statuses):
                # 全部取消/失败：不做差异（否则会把已有资产误判为消失）
                with db._lock, db.conn() as c2:
                    c2.execute("UPDATE company_scans SET status='cancelled', finished_at=? WHERE id=?",
                               (db.now(), int(scan_id)))
                return False
        inv = _inventory(tids)
    now = db.now()
    if not partial:
        # 覆盖度骤降也视为不完整扫描（比如功能开关全关导致只扫到零星资产）
        with db.conn() as c3:
            _prev_n = c3.execute("SELECT COUNT(*) FROM company_assets WHERE company_id=? AND state='active'",
                                 (int(cid),)).fetchone()[0]
        if _prev_n >= 10 and len(inv) < _prev_n * 0.5:
            partial = True
    with db._lock, db.conn() as c:
        prev = {  # kind,value → id
            (r["kind"], r["value"]): r["id"]
            for r in c.execute("SELECT id,kind,value FROM company_assets WHERE company_id=? AND state='active'", (cid,))
        }
        added, removed = [], []
        for k in sorted(inv):
            if k in prev:
                c.execute("UPDATE company_assets SET last_seen=? WHERE id=?", (now, prev[k]))
                continue
            old = c.execute("SELECT id FROM company_assets WHERE company_id=? AND kind=? AND value=?",
                            (cid, k[0], k[1])).fetchone()
            if old:  # 曾经消失过，又回来了：当作新增
                c.execute("UPDATE company_assets SET state='active', last_seen=?, gone_at='' WHERE id=?",
                          (now, old["id"]))
            else:
                c.execute("INSERT INTO company_assets(company_id,kind,value,state,first_seen,last_seen,gone_at) "
                          "VALUES(?,?,?,?,?,?,?)", (cid, k[0], k[1], "active", now, now, ""))
            added.append(k)
        for k, aid in prev.items():
            if k not in inv and not partial:
                c.execute("UPDATE company_assets SET state='removed', gone_at=? WHERE id=?", (now, aid))
                removed.append(k)
        for change, k in [("added", k) for k in added] + [("removed", k) for k in removed]:
            c.execute("INSERT INTO company_changes(company_id,scan_id,change,kind,value,ts) VALUES(?,?,?,?,?,?)",
                      (cid, int(scan_id), change, k[0], k[1], now))
        c.execute("UPDATE company_scans SET status='done', finished_at=?, added=?, removed=? WHERE id=?",
                  (now, len(added), len(removed), int(scan_id)))
        if partial and removed:
            removed = []
        c.execute("UPDATE companies SET last_scan_at=?, last_scan_id=? WHERE id=?", (now, int(scan_id), cid))
    return True


def sync_single_scan(tid):
    """单次扫描（项目 company_id=0）的域名若属于某家公司的域名清单，把这次结果并入公司资产。

    这样「在单次扫描里扫公司资产的域名」后，公司资产页也能看到这些资产与新增变化。
    """
    try:
        with db.conn() as c:
            t = c.execute("SELECT t.id, t.status, p.domain, p.company_id FROM tasks t "
                          "JOIN projects p ON p.id=t.project_id WHERE t.id=?", (int(tid),)).fetchone()
        if not t or t["status"] != "completed" or int(t["company_id"] or 0) != 0:
            return 0
        dom = (t["domain"] or "").strip().lower()
        if not dom:
            return 0
        with db.conn() as c:
            cids = [r["company_id"] for r in c.execute(
                "SELECT company_id FROM company_domains WHERE lower(domain)=?", (dom,)).fetchall()]
        if not cids:
            return 0
        inv = _inventory([int(tid)])
        if not inv:
            return 0
        now = db.now()
        total_added = 0
        for cid in cids:
            with db._lock, db.conn() as c:
                last = c.execute("SELECT id FROM company_scans WHERE company_id=? ORDER BY id DESC LIMIT 1",
                                 (int(cid),)).fetchone()
                scan_key = int(last["id"]) if last else 0
                prev = {(r["kind"], r["value"]): (r["id"], r["state"]) for r in c.execute(
                    "SELECT id,kind,value,state FROM company_assets WHERE company_id=?", (int(cid),))}
                for k in sorted(inv):
                    if k in prev:
                        aid, st = prev[k]
                        if st == "active":
                            c.execute("UPDATE company_assets SET last_seen=? WHERE id=?", (now, aid))
                            continue
                        c.execute("UPDATE company_assets SET state='active', last_seen=?, gone_at='' WHERE id=?",
                                  (now, aid))
                    else:
                        c.execute("INSERT INTO company_assets(company_id,kind,value,state,first_seen,last_seen,gone_at) "
                                  "VALUES(?,?,?,?,?,?,?)", (int(cid), k[0], k[1], "active", now, now, ""))
                    c.execute("INSERT INTO company_changes(company_id,scan_id,change,kind,value,ts) VALUES(?,?,?,?,?,?)",
                              (int(cid), scan_key, "added", k[0], k[1], now))
                    total_added += 1
        return total_added
    except Exception:
        return 0


def on_task_finished(tid):
    """Called by the orchestrator whenever an assessment task reaches a final state."""
    try:
        with db.conn() as c:
            rows = c.execute("SELECT id,task_ids FROM company_scans WHERE status='running'").fetchall()
        for r in rows:
            try:
                tids = json.loads(dict(r).get("task_ids") or "[]")
            except Exception:
                continue
            if int(tid) in tids:
                finalize_scan(r["id"])
    except Exception:
        pass


# ---------------------------------------------------------------- scheduler
def _due(co):
    last = (co.get("last_scan") or {})
    if last.get("status") == "running":
        return False
    stamp = last.get("finished_at") or last.get("started_at") or co.get("last_scan_at") or ""
    if not stamp:
        return True
    try:
        delta = datetime.now() - datetime.strptime(stamp, "%Y-%m-%d %H:%M:%S")
    except Exception:
        return True
    return delta >= timedelta(hours=int(co.get("interval_hours") or 0))


def _ai_due(co):
    if not co.get("ai_enabled") or not co.get("ai_interval_hours"):
        return False
    stamp = co.get("ai_last_run") or ""
    if not stamp:
        return True
    try:
        delta = datetime.now() - datetime.strptime(stamp, "%Y-%m-%d %H:%M:%S")
    except Exception:
        return True
    return delta >= timedelta(hours=int(co.get("ai_interval_hours") or 0))


def tick():
    for co in list_companies():
        if co.get("interval_hours") and co.get("authorized") and _due(co):
            try:
                start_scan(co["id"])
            except Exception:
                pass
        if _ai_due(co):
            try:
                import ai
                if ai.public_config().get("configured"):
                    ai.run_company_report(co["id"], "schedule")
            except Exception:
                pass


def start_scheduler():
    global _sched_started
    with _sched_guard:
        if _sched_started:
            return
        _sched_started = True

    def loop():
        while True:
            try:
                tick()
            except Exception:
                pass
            time.sleep(60)

    threading.Thread(target=loop, daemon=True, name="company-scheduler").start()
