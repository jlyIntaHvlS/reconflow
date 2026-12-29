#!/usr/bin/env python3
"""reconflow 本地控制台：浏览器填域名 → 起 run.sh → 看日志和报告。只用标准库。"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
JOBS: dict[str, dict] = {}
LOCK = threading.Lock()
DOMAIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")


def start_scan(payload: dict) -> dict:
    domain = str(payload.get("domain", "")).strip().lower()
    if not DOMAIN_RE.match(domain) or ".." in domain:
        return {"ok": False, "error": "域名不合法"}
    jid = uuid.uuid4().hex[:8]
    outdir = ROOT / "output"
    outdir.mkdir(exist_ok=True)
    logpath = outdir / f"{jid}.log"
    args = ["./run.sh", "-d", domain, "-o", str(outdir)]
    if payload.get("skip_assets"):
        args.append("--skip-assets")
    if payload.get("skip_subdomain"):
        args.append("--skip-subdomain")
    ports = str(payload.get("ports") or "").strip()
    if ports and re.fullmatch(r"[0-9,]{1,80}", ports):
        args += ["--ports", ports]
    env = os.environ.copy()
    env["PATH"] = f"{Path.home() / '.local/bin'}:{env.get('PATH', '')}"
    if payload.get("max_subs"):
        env["MAX_SUBS"] = str(int(payload["max_subs"]))
    wl = str(payload.get("wordlist") or "").strip()
    if wl:
        env["PATHDICT"] = wl
    logf = open(logpath, "w")
    proc = subprocess.Popen(args, cwd=ROOT, stdout=logf, stderr=subprocess.STDOUT, env=env)
    job = {"id": jid, "domain": domain, "status": "running", "started": time.time(),
           "log": str(logpath), "workdir": str(outdir / domain), "pid": proc.pid}
    with LOCK:
        JOBS[jid] = job

    def wait():
        code = proc.wait()
        logf.close()
        with LOCK:
            job["status"] = "done" if code == 0 else "failed"
            job["exit"] = code
            job["ended"] = time.time()
    threading.Thread(target=wait, daemon=True).start()
    return {"ok": True, "job": jid}


def job_view(job: dict, log_lines: int = 60) -> dict:
    view = dict(job)
    try:
        lines = Path(job["log"]).read_text(errors="replace").splitlines()
        view["log_tail"] = lines[-log_lines:]
        view["progress"] = next((l for l in reversed(lines) if l.startswith("====")), "")
    except OSError:
        view["log_tail"], view["progress"] = [], ""
    rp = Path(job["workdir"]) / "report.md"
    view["has_report"] = rp.exists()
    return view


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code: int, body: bytes, ctype: str = "application/json; charset=utf-8"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            return self._send(200, (Path(__file__).parent / "index.html").read_bytes(), "text/html; charset=utf-8")
        if self.path == "/api/jobs":
            with LOCK:
                jobs = [job_view(j) for j in sorted(JOBS.values(), key=lambda j: -j["started"])]
            return self._send(200, json.dumps({"ok": True, "jobs": jobs}, ensure_ascii=False).encode())
        m = re.match(r"^/api/jobs/([0-9a-f]{8})/report$", self.path)
        if m:
            with LOCK:
                job = JOBS.get(m.group(1))
            if not job:
                return self._send(404, b'{"ok":false}')
            rp = Path(job["workdir"]) / "report.md"
            if not rp.exists():
                return self._send(404, json.dumps({"ok": False, "error": "report.md 还没生成"}).encode())
            return self._send(200, json.dumps({"ok": True, "report": rp.read_text(errors="replace")}, ensure_ascii=False).encode())
        return self._send(404, b'{"ok":false,"error":"not found"}')

    def do_POST(self):
        if self.path != "/api/scan":
            return self._send(404, b'{"ok":false}')
        n = int(self.headers.get("Content-Length") or 0)
        try:
            payload = json.loads(self.rfile.read(min(n, 20000)) or b"{}")
        except ValueError:
            payload = {}
        result = start_scan(payload)
        return self._send(200 if result.get("ok") else 400, json.dumps(result, ensure_ascii=False).encode())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8899)
    a = ap.parse_args()
    srv = ThreadingHTTPServer((a.host, a.port), Handler)
    print(f"reconflow 控制台: http://{a.host}:{a.port}")
    srv.serve_forever()


if __name__ == "__main__":
    main()
