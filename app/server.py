#!/usr/bin/env python3
"""ReconFlow 平台服务：零第三方依赖的 HTTP API + 静态 UI（stdlib ThreadingHTTPServer）。

默认只监听 127.0.0.1:8848，双击启动脚本后自动打开浏览器。
"""
from __future__ import annotations

import json
import mimetypes
import os
import sys
import threading
import urllib.parse
import webbrowser
import socketserver
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "app"))
sys.path.insert(0, str(ROOT / "engine"))

import db  # noqa: E402
import company  # noqa: E402
import ai  # noqa: E402
from orchestrator import MANAGER, STAGES  # noqa: E402
from common import PROFILES, normalize_domain, tools_report, valid_domain  # noqa: E402

# Windows consoles / redirected pipes default to a legacy code page (cp1252) and would
# crash on the Chinese log lines printed at startup — force UTF-8 on both streams.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

STATIC = ROOT / "app" / "static"
VERSION = "3.2.2"


class ReconServer(ThreadingHTTPServer):
    """ThreadingHTTPServer without the reverse-DNS lookup in server_bind().

    HTTPServer.server_bind() calls socket.getfqdn(host); on CI runners (and any host
    without working reverse DNS) that call can block for tens of seconds before the
    server even starts listening. We bind the socket directly instead.
    """
    daemon_threads = True
    allow_reuse_address = True

    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = host
        self.server_port = port


class Handler(BaseHTTPRequestHandler):
    server_version = "ReconFlow/" + VERSION

    def log_message(self, fmt, *args):
        if "/api/state" not in (self.path or ""):
            pass  # 静默，日志由平台自身管理

    # ------------------------------------------------------------ 工具
    def _send(self, code, body, ctype="application/json; charset=utf-8", extra=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False, default=str)
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                         "img-src 'self' data:; connect-src 'self'; frame-ancestors 'self'; base-uri 'none'; form-action 'self'")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _json(self, obj, code=200):
        self._send(code, obj)

    def _err(self, msg, code=400):
        self._json({"error": str(msg)}, code)

    def _body(self):
        try:
            n = int(self.headers.get("Content-Length", 0))
            if n <= 0 or n > 1_000_000:
                return {}
            return json.loads(self.rfile.read(n).decode("utf-8"))
        except Exception:
            return {}

    def _static(self, rel):
        p = (STATIC / rel).resolve()
        try:
            inside = p.is_relative_to(STATIC.resolve())
        except AttributeError:
            inside = str(p).startswith(str(STATIC.resolve()) + os.sep)
        if not inside or not p.is_file():
            return self._err("not found", 404)
        ctype = mimetypes.guess_type(str(p))[0] or "application/octet-stream"
        if p.suffix in (".html", ".css", ".js"):
            ctype += "; charset=utf-8"
        return self._send(200, p.read_bytes(), ctype)

    # ------------------------------------------------------------ GET
    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        path, qs = u.path, urllib.parse.parse_qs(u.query)
        one = lambda k, d="": (qs.get(k, [d])[0])

        if path in ("/", "/index.html"):
            return self._static("index.html")
        if path in ("/app.js", "/style.css", "/favicon.svg"):
            return self._static(path.lstrip("/"))
        if path == "/api/health":
            return self._json({"ok": True, "version": VERSION})
        if path == "/api/state":
            return self._json({
                "version": VERSION, "projects": db.get_projects(), "tasks": db.get_tasks(),
                "tools": tools_report(), "profiles": {k: v["label"] for k, v in PROFILES.items()},
                "stages": [{"key": s["key"], "label": s["label"], "desc": s["desc"],
                             "actions": s.get("actions", [])} for s in STAGES],
                "active": [t["id"] for t in db.get_tasks() if t["status"] in ("queued", "running")],
            })
        if path == "/api/settings":
            cfg = ai.public_config()
            providers = cfg.pop("providers", [])
            return self._json({"ai": cfg, "providers": providers, "features": db.get_features()})
        if path == "/api/companies":
            return self._json({"companies": company.list_companies()})
        if path.startswith("/api/companies/"):
            parts = path.strip("/").split("/")
            try:
                cid = int(parts[2])
            except Exception:
                return self._err("bad company id")
            d = company.detail(cid)
            if not d:
                return self._err("company not found", 404)
            return self._json(d)
        if path.startswith("/api/tasks/"):
            rest = path[len("/api/tasks/"):]
            parts = rest.split("/")
            try:
                tid = int(parts[0])
            except ValueError:
                return self._err("bad task id")
            sub = parts[1] if len(parts) > 1 else ""
            t = db.get_task(tid)
            if not t:
                return self._err("task not found", 404)
            if not sub:
                d = dict(t)
                d["stages"] = db.get_stages(tid)
                d["stage_actions"] = db.get_stage_actions(tid)
                d["counts"] = db.counts(tid)
                d["issues"] = db.get_issues(tid)
                for f in ("stats", "meta", "report"):
                    try:
                        d[f] = json.loads(d.get(f) or "{}")
                    except Exception:
                        d[f] = {}
                return self._json(d)
            if sub == "assets":
                return self._json({"rows": db.get_assets(tid, one("kind") or None, one("q"))})
            if sub == "ports":
                return self._json({"rows": db.get_ports(tid)})
            if sub == "vulns":
                return self._json({"rows": db.get_vulns(tid, one("severity"), one("q"))})
            if sub == "issues":
                return self._json({"rows": db.get_issues(tid)})
            if sub == "logs":
                try:
                    since = max(0, int(one("since", "0") or 0))
                    limit = min(2000, max(1, int(one("limit", "400") or 400)))
                except (TypeError, ValueError):
                    return self._err("Invalid since/limit parameter", 400)
                return self._json({"rows": db.get_logs(tid, since, limit)})
            if sub == "report":
                fmt = one("format", "html")
                files = {"html": "report.html", "md": "report.md", "json": "report.json"}
                if fmt not in files:
                    return self._err("Unsupported report format (options: html / md / json)", 400)
                f = Path(t["workdir"]) / files[fmt]
                if not f.is_file():
                    return self._err("Report not generated yet (available after task completion)", 404)
                ctype = {"html": "text/html; charset=utf-8", "md": "text/markdown; charset=utf-8",
                         "json": "application/json; charset=utf-8"}[fmt]
                extra = {}
                if fmt != "html":
                    extra["Content-Disposition"] = f'attachment; filename="reconflow-{t["domain"]}-report.{fmt}"'
                return self._send(200, f.read_bytes(), ctype, extra)
        return self._err("not found", 404)

    # ------------------------------------------------------------ POST / DELETE
    def do_POST(self):
        u = urllib.parse.urlparse(self.path)
        path = u.path
        # 本地服务的 CSRF / DNS rebinding 防护：
        # 浏览器跨站 POST 只能发 text/plain 等简单请求，借此把外站伪造请求挡在门外。
        origin = (self.headers.get("Origin") or "").strip()
        if origin:
            oh = (urllib.parse.urlparse(origin).hostname or "").lower()
            if oh not in ("127.0.0.1", "localhost", "::1"):
                return self._err("forbidden origin", 403)
        if not path.endswith("/cancel"):
            ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
            if ctype != "application/json":
                return self._err("Content-Type must be application/json", 415)
        b = self._body()
        if path == "/api/companies":
            name = (b.get("name") or "").strip()
            if not b.get("authorized"):
                return self._err("You must confirm written authorization for this company's domain has been obtained", 403)
            try:
                cid = company.create_company(name, b.get("domains") or "", b.get("profile", "standard"),
                                             b.get("interval_hours", 0), True)
            except Exception as e:
                return self._err(str(e))
            res = {"company_id": cid}
            if b.get("scan_now", True):
                try:
                    res.update(company.start_scan(cid))
                except Exception as e:
                    res["scan_error"] = str(e)
            return self._json(res, 201)
        if path == "/api/settings":
            try:
                if "features" in b and b.get("features") is not None:
                    db.set_features(b.get("features") or {})
                if b.get("provider"):
                    cfg = ai.save_config(b.get("provider", ""), b.get("base_url", ""), b.get("model", ""),
                                         b.get("api_key"))
                else:
                    cfg = ai.public_config()
            except Exception as e:
                return self._err(str(e), 400)
            return self._json({"ai": cfg, "features": db.get_features(), "ok": True})
        if path == "/api/settings/test":
            try:
                return self._json({"ok": True, "reply": ai.test_connection()})
            except Exception as e:
                return self._err(str(e), 400)
        if path == "/api/settings/clear-key":
            ai.clear_key()
            return self._json({"ok": True})
        if path.startswith("/api/companies/"):
            parts = path.strip("/").split("/")
            try:
                cid = int(parts[2])
            except Exception:
                return self._err("bad company id")
            action = parts[3] if len(parts) > 3 else ""
            if not company.get_company(cid):
                return self._err("company not found", 404)
            if action == "scan":
                try:
                    return self._json(company.start_scan(cid, b.get("profile")), 201)
                except Exception as e:
                    return self._err(str(e), 400)
            if action == "config":
                try:
                    company.update_company(cid, name=b.get("name"),
                                           domains=b.get("domains") if "domains" in b else None,
                                           profile=b.get("profile") if b.get("profile") is not None else None,
                                           interval_hours=b.get("interval_hours") if "interval_hours" in b else None)
                except Exception as e:
                    return self._err(str(e), 400)
                return self._json(company.detail(cid))
            if action == "ai" and len(parts) > 4 and parts[4] == "run":
                try:
                    if not ai.public_config().get("configured"):
                        return self._err("Please configure an AI model in settings first", 400)
                    rep = ai.run_company_report(cid, "manual", lang=b.get("lang") or "en")
                    return self._json({"report": rep, "detail": company.detail(cid)})
                except Exception as e:
                    return self._err(str(e), 400)
            if action == "ai":
                try:
                    company.set_ai(cid, bool(b.get("enabled")), b.get("interval_hours", 0))
                except Exception as e:
                    return self._err(str(e), 400)
                return self._json(company.detail(cid))
            return self._err("not found", 404)
        if path == "/api/projects":
            name = (b.get("name") or "").strip()
            domain = normalize_domain(b.get("domain", ""))
            profile = b.get("profile", "standard")
            authorized = bool(b.get("authorized"))
            if not name:
                return self._err("Please enter a project name")
            if not valid_domain(domain):
                return self._err("Please enter a valid root domain (e.g. example.com)")
            if not authorized:
                return self._err("You must confirm target authorization before starting the scan", 403)
            if profile == "hw":
                profile = "standard"
            if profile not in PROFILES:
                profile = "standard"
            pid = db.create_project(name, domain, b.get("description", ""), profile, 1)
            project = db.get_project(pid)
            try:
                tid = MANAGER.start(project, profile)
            except Exception as e:
                return self._err(str(e), 400)
            return self._json({"project_id": pid, "task_id": tid, "message": "Scan started"}, 201)
        if path == "/api/tasks":
            try:
                pid = int(b.get("project_id") or 0)
            except (TypeError, ValueError):
                return self._err("Invalid project ID")
            project = db.get_project(pid)
            if not project:
                return self._err("Project not found", 404)
            # 授权必须由调用方显式传入 true，服务端不复用上一次的授权标记
            if b.get("authorized") is not True:
                return self._err("Authorization confirmation required", 403)
            profile = b.get("profile", project.get("profile", "standard"))
            if profile == "hw":
                profile = "standard"
            if profile not in PROFILES:
                return self._err("Unsupported scan profile", 400)
            try:
                tid = MANAGER.start(project, profile)
            except Exception as e:
                return self._err(str(e), 400)
            return self._json({"task_id": tid, "message": "Scan started"}, 201)
        if path.startswith("/api/tasks/") and path.endswith("/cancel"):
            try:
                tid = int(path.split("/")[3])
            except Exception:
                return self._err("bad id")
            return self._json({"ok": MANAGER.cancel(tid), "message": "Cancel requested"})
        return self._err("not found", 404)

    def do_PATCH(self):
        u = urllib.parse.urlparse(self.path)
        path = u.path
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            return self._err("Content-Type must be application/json", 415)
        b = self._body()
        if path.startswith("/api/projects/"):
            try:
                pid = int(path.strip("/").split("/")[2])
            except Exception:
                return self._err("bad id")
            name = (b.get("name") or "").strip()
            if not name:
                return self._err("name is required")
            if len(name) > 80:
                return self._err("name too long")
            if not db.get_project(pid):
                return self._err("project not found", 404)
            with db._lock, db.conn() as c:
                c.execute("UPDATE projects SET name=? WHERE id=?", (name, pid))
            return self._json({"ok": True, "project": db.get_project(pid)})
        return self._err("not found", 404)

    def do_DELETE(self):
        u = urllib.parse.urlparse(self.path)
        path = u.path
        if path.startswith("/api/companies/"):
            try:
                cid = int(path.strip("/").split("/")[2])
            except Exception:
                return self._err("bad company id")
            company.delete_company(cid)
            return self._json({"ok": True})
        if path.startswith("/api/tasks/"):
            try:
                tid = int(path.split("/")[3])
            except Exception:
                return self._err("bad id")
            if MANAGER.is_running(tid):
                return self._err("Please cancel the running task before deleting", 409)
            db.delete_task(tid)
            return self._json({"ok": True})
        if path.startswith("/api/projects/"):
            try:
                pid = int(path.split("/")[3])
            except Exception:
                return self._err("bad id")
            running = [t for t in db.get_tasks(pid) if t["status"] in ("queued", "running")]
            if running:
                return self._err("This project has a running task", 409)
            db.delete_project(pid)
            return self._json({"ok": True})
        return self._err("not found", 404)


def find_port(start=8848):
    import socket
    for p in range(start, start + 20):
        try:
            with socket.socket() as s:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                s.bind(("127.0.0.1", p))
                return p
        except OSError:
            continue
    return start


def main():
    db.init()
    db.recover_orphans()
    # 启动时与每 6 小时在线备份一次数据库，避免状态被异常进程覆盖后无法恢复
    try:
        import threading as _th, time as _tm
        db.backup_db()

        def _bk_loop():
            while True:
                _tm.sleep(6 * 3600)
                db.backup_db()
        _th.Thread(target=_bk_loop, daemon=True).start()
    except Exception:
        pass
    company.start_scheduler()
    port = find_port(int(sys.argv[1]) if len(sys.argv) > 1 else 8848)
    url = f"http://127.0.0.1:{port}/"
    srv = ReconServer(("127.0.0.1", port), Handler)
    print(f"ReconFlow platform started: {url}")
    print(f"Engine: Python {sys.version.split()[0]} | Database: {db.DB_PATH}")
    print("Press Ctrl+C to stop the service")
    threading.Timer(0.8, lambda: (not os.environ.get("RECONFLOW_NO_BROWSER")) and webbrowser.open(url)).start()
    try:
        srv.serve_forever(poll_interval=0.3)
    except KeyboardInterrupt:
        print("\nPlatform stopped")
        srv.shutdown()


if __name__ == "__main__":
    main()
