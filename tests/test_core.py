#!/usr/bin/env python3
"""ReconFlow 单元与接口回归测试（仅标准库 unittest）。

运行：python3 -m unittest discover -s tests -v
"""
from __future__ import annotations

import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

# CI runners (macOS/Windows) can carry a system proxy; urllib would then route
# requests for 127.0.0.1 through it and time out. Always talk to localhost directly.
_LOCAL_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def _local_open(req, timeout=5):
    if isinstance(req, str):
        req = urllib.request.Request(req)
    return _LOCAL_OPENER.open(req, timeout=timeout)

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "engine"))
sys.path.insert(0, str(ROOT / "app"))

import common  # noqa: E402
from fingerprint import detect, favicon_hash, version_hits  # noqa: E402


class TestScope(unittest.TestCase):
    def test_domain_validation(self):
        self.assertTrue(common.valid_domain("example.com"))
        self.assertTrue(common.valid_domain("sub.example.co.uk"))
        self.assertFalse(common.valid_domain("localhost"))
        self.assertFalse(common.valid_domain("example.com; rm -rf"))
        self.assertEqual(common.normalize_domain(" HTTPS://Example.COM/path "), "example.com")

    def test_scope_lock(self):
        self.assertTrue(common.in_scope("a.example.com", "example.com"))
        self.assertTrue(common.in_scope("example.com", "example.com"))
        self.assertFalse(common.in_scope("notexample.com", "example.com"))
        self.assertFalse(common.in_scope("evil-example.com", "example.com"))

    def test_private_ip_rejected(self):
        self.assertFalse(common.is_public_ip("127.0.0.1"))
        self.assertFalse(common.is_public_ip("10.0.0.1"))
        self.assertFalse(common.is_public_ip("192.168.1.1"))
        self.assertFalse(common.is_public_ip("169.254.169.254"))
        self.assertTrue(common.is_public_ip("8.8.8.8"))

    def test_parse_ports(self):
        self.assertEqual(common.parse_ports("80,443,8000-8002"), [80, 443, 8000, 8001, 8002])
        self.assertEqual(common.parse_ports("bad"), [])

    def test_parse_ports_large_range_not_truncated(self):
        ports = common.parse_ports("1-600")
        self.assertEqual(len(ports), 600)
        self.assertEqual(ports[0], 1)
        self.assertEqual(ports[-1], 600)
        self.assertEqual(common.parse_ports("700-600"), [])
        self.assertEqual(common.parse_ports("0,70000,80"), [80])

    def test_scope_private_ip_opt_in(self):
        self.assertFalse(common.in_scope("10.0.0.5", "example.com"))
        self.assertTrue(common.in_scope("10.0.0.5", "example.com", allow_private=True))
        self.assertTrue(common.in_scope("10.0.0.5", "10.0.0.5", allow_private=True))
        self.assertFalse(common.in_scope("10.0.0.5", "10.0.0.5"))

    def test_action_event_shape(self):
        seen = []
        old = common.emit
        common.emit = lambda e: seen.append(e)
        try:
            common.action("端口扫描", "nmap", "done", "x" * 500)
        finally:
            common.emit = old
        self.assertEqual(seen[0]["type"], "action")
        self.assertEqual(seen[0]["name"], "端口扫描")
        self.assertEqual(seen[0]["tool"], "nmap")
        self.assertEqual(seen[0]["status"], "done")
        self.assertLessEqual(len(seen[0]["detail"]), 300)


class TestFingerprint(unittest.TestCase):
    def test_favicon_hash_matches_shodan_algorithm(self):
        data = bytes(range(256)) * 4
        self.assertEqual(favicon_hash(data), 282689441)
        self.assertEqual(favicon_hash(b""), -1)

    def test_version_hits_prefix_boundary_and_missing_name(self):
        hits = version_hits([{"name": "PHP", "version": "7.4.33"},
                             {"name": "PHP", "version": "7.40"},
                             {"version": "1.0"}])
        php = [h for h in hits if h["component"] == "PHP"]
        self.assertTrue(any(h["version"] == "7.4.33" and h["confirmed_by_version"] for h in php))
        self.assertTrue(all(not h["confirmed_by_version"] for h in php if h["version"] == "7.40"))

    def test_tech_detect(self):
        fps = detect({"headers": {"server": "nginx/1.24.0"}, "body": "<html>wp-content</html>",
                      "title": "x"})
        names = {f["name"] for f in fps}
        self.assertIn("nginx", names)
        self.assertIn("WordPress", names)


class TestServerAPI(unittest.TestCase):
    """启动真实 HTTP 服务做安全与接口回归；不触发实际扫描。"""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            cls.port = s.getsockname()[1]
        env = dict(os.environ, RECONFLOW_NO_BROWSER="1", RECONFLOW_DATA_DIR=cls.tmp.name,
                   PYTHONUNBUFFERED="1")
        # keep the server output so a startup failure shows up in the test report (CI-friendly)
        cls._log_path = Path(cls.tmp.name) / "server-test.log"
        logf = open(cls._log_path, "w", encoding="utf-8", errors="replace")
        cls.proc = subprocess.Popen([sys.executable, str(ROOT / "app" / "server.py"), str(cls.port)],
                                    cwd=str(ROOT), env=env, stdout=logf, stderr=subprocess.STDOUT)
        logf.close()
        healthy = False
        deadline = time.time() + 20
        while time.time() < deadline:
            try:
                _local_open(f"http://127.0.0.1:{cls.port}/api/health", timeout=1)
                healthy = True
                break
            except Exception:
                if cls.proc.poll() is not None:
                    break
                time.sleep(0.1)
        if not healthy:
            out = cls._log_path.read_text(encoding="utf-8", errors="replace")[-2000:]
            cls.proc.terminate()
            raise RuntimeError(f"test server did not start on port {cls.port} "
                               f"(exit={cls.proc.poll()}):\n{out}")
        # 直接写入一条项目记录，避免通过 API 触发真实扫描
        dbp = Path(cls.tmp.name) / "reconflow.db"
        cls.dbp = dbp
        con = sqlite3.connect(dbp)
        con.execute("INSERT INTO projects(name,domain,description,profile,authorized,created_at) "
                    "VALUES(?,?,?,?,?,?)", ("demo", "example.com", "", "standard", 1, "2026-01-01 00:00:00"))
        con.commit()
        con.close()

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(timeout=5)
        cls.tmp.cleanup()

    def _req(self, path, data=None, headers=None, method=None):
        body = None if data is None else json.dumps(data).encode()
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", data=body,
                                     headers=headers or {}, method=method)
        try:
            with _local_open(req, timeout=5) as r:
                return r.status, dict(r.headers), r.read()
        except urllib.error.HTTPError as e:
            with e:
                return e.code, dict(e.headers), e.read()

    def test_state_and_headers(self):
        code, hdrs, raw = self._req("/api/state")
        self.assertEqual(code, 200)
        self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")
        obj = json.loads(raw)
        self.assertEqual(len(obj["stages"]), 9)  # 9 个扫描阶段（含渗透测试与 Yakit 增强；授权门禁在编排器前置）
        self.assertEqual(set(obj["profiles"]), {"quick", "standard", "deep"})
        self.assertEqual(code, 200)

    def test_companies_empty(self):
        code, _, raw = self._req("/api/companies")
        self.assertEqual(code, 200)
        self.assertEqual(json.loads(raw)["companies"], [])

    def test_static_served(self):
        code, _, raw = self._req("/")
        self.assertEqual(code, 200)
        self.assertIn(b"ReconFlow", raw)
        self.assertIn(b'id="stageActions"', raw)

    def test_stage_actions_endpoint(self):
        con = sqlite3.connect(self.dbp)
        cur = con.execute("INSERT INTO tasks(project_id,status,profile,started_at,finished_at) VALUES(1,'completed','standard','2026-01-01','2026-01-01')")
        tid = cur.lastrowid
        con.execute("INSERT INTO stage_actions(task_id,stage,seq,name,tool,status,detail,ts) VALUES(?,?,?,?,?,?,?,?)",
                    (tid, "subdomain", 0, "被动子域枚举", "subfinder", "done", "12", "2026-01-01 00:00:01"))
        con.execute("INSERT INTO stage_actions(task_id,stage,seq,name,tool,status,detail,ts) VALUES(?,?,?,?,?,?,?,?)",
                    (tid, "paths", 0, "路径探测", "ffuf", "skipped", "no tool", "2026-01-01 00:00:02"))
        con.commit()
        con.close()
        code, _, raw = self._req(f"/api/tasks/{tid}")
        self.assertEqual(code, 200)
        obj = json.loads(raw)
        self.assertTrue(all(a["name"] and a["tool"] for a in obj["stage_actions"]))
        self.assertEqual([(a["stage"], a["status"]) for a in obj["stage_actions"]],
                         [("subdomain", "done"), ("paths", "skipped")])

    def test_content_type_guard(self):
        code, _, _ = self._req("/api/projects", {"name": "x", "domain": "example.com", "authorized": True},
                               headers={"Content-Type": "text/plain"})
        self.assertEqual(code, 415)

    def test_origin_guard(self):
        code, _, _ = self._req("/api/projects", {"name": "x", "domain": "example.com", "authorized": True},
                               headers={"Content-Type": "application/json", "Origin": "https://evil.example"})
        self.assertEqual(code, 403)

    def test_authorization_required(self):
        code, _, _ = self._req("/api/projects", {"name": "x", "domain": "example.com", "authorized": False},
                               headers={"Content-Type": "application/json"})
        self.assertEqual(code, 403)

    def test_task_start_requires_explicit_authorized(self):
        code, _, raw = self._req("/api/tasks", {"project_id": 1},
                                 headers={"Content-Type": "application/json"})
        self.assertEqual(code, 403)
        _err = json.loads(raw)["error"]; self.assertTrue("授权" in _err or "uthorization" in _err, _err)


if __name__ == "__main__":
    unittest.main()
