#!/usr/bin/env python3
"""ReconFlow 本地靶场（仅监听 127.0.0.1:8080，只用于练手/自测，禁止对外提供）

刻意做出一堆「典型暴露面」问题，用来验证扫描引擎每一类规则都能命中：
  缺少安全响应头 / 明文 HTTP / .git 泄露 / .env 凭据 / 备份文件 / 目录列举 /
  phpinfo / WEB-INF / Tomcat manager / actuator / heapdump / server-status /
  TRACE 方法 / CORS 任意来源+凭据 / 开放重定向 / 后台默认口令 admin/admin
启动： python3 lab/vuln_lab.py [--port 8080]
"""
import argparse
import json
import urllib.parse
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SESSION = "lab-session-ok"


class Lab(BaseHTTPRequestHandler):
    server_version = "Lab/1.0"
    sys_version = ""

    def log_message(self, format, *args):  # noqa: A002
        pass

    def _send(self, code, body, ctype="text/html; charset=utf-8", extra=None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        # 故意不设置任何安全响应头（CSP / HSTS / X-Frame-Options / nosniff / Referrer-Policy）
        origin = self.headers.get("Origin")
        if origin:  # 故意反射任意 Origin 且允许凭据 -> CORS 配置错误
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    # ------------------------------------------------------------------ POST
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("utf-8", "replace")
        if self.path.startswith("/admin/login"):
            form = urllib.parse.parse_qs(raw)
            user = (form.get("username") or [""])[0]
            pwd = (form.get("password") or [""])[0]
            if user == "admin" and pwd == "admin":
                self._send(200, "<html><body><h1>Welcome admin</h1><p>dashboard</p></body></html>",
                           extra={"Set-Cookie": f"SESSION={SESSION}; Path=/; HttpOnly"})
            else:
                self._send(200, "<html><body>Incorrect username or password</body></html>")
            return
        if self.path.startswith("/feedback"):
            self._send(200, "<html><body>Thanks for your feedback</body></html>")
            return
        self._send(404, "Not Found", "text/plain")

    # ------------------------------------------------------------------ TRACE
    def do_TRACE(self):
        self._send(200, f"TRACE {self.path} (echo)", "text/plain")

    def do_OPTIONS(self):
        self._send(200, "", "text/plain", extra={"Allow": "GET, POST, HEAD, OPTIONS, TRACE, PUT, DELETE"})

    # ------------------------------------------------------------------ GET
    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        p = u.path
        q = urllib.parse.parse_qs(u.query)
        if p == "/":
            for key in ("next", "redirect", "url"):
                v = (q.get(key) or [""])[0]
                if v.startswith(("http://", "https://")):
                    self._send(302, "", extra={"Location": v})  # 开放重定向
                    return
            self._send(200, "<html><head><title>Vuln Lab</title></head><body>"
                            "<h1>Internal Portal</h1><p><a href='/admin/login'>Admin</a></p>"
                            "<p><a href='/search?q=hello'>Search</a></p>"
                            "<p><a href='/waf-search?q=hello'>Protected Search (WAF demo)</a></p>"
                            "<p><a href='/page?file=about.txt'>Page</a> <a href='/fetch?url=https://example.com'>Fetch</a> <a href='/feedback'>Feedback</a></p>"
                            "<script src='/static/app.js'></script>"
                            "<p>contact: admin@lvh.me (plain HTTP)</p></body></html>")
            return
        if p == "/.git/HEAD":
            self._send(200, "ref: refs/heads/main\n", "text/plain")
            return
        if p == "/.env":
            self._send(200, "APP_ENV=production\nDB_PASSWORD=LabPassw0rd!\nSECRET_KEY=labsecret\n", "text/plain")
            return
        if p == "/backup.zip":
            self._send(200, "PK\x03\x04 fake backup archive for lab", "application/zip")
            return
        if p == "/phpinfo.php":
            self._send(200, "<html><head><title>phpinfo()</title></head><body>PHP Version 7.4.3</body></html>")
            return
        if p == "/WEB-INF/web.xml":
            self._send(200, "<web-app><display-name>lab</display-name></web-app>", "application/xml")
            return
        if p == "/manager/html":
            self._send(200, "<html><head><title>Tomcat Web Application Manager</title></head>"
                            "<body>Tomcat Manager</body></html>")
            return
        if p in ("/actuator", "/actuator/env"):
            self._send(200, json.dumps({"activeProfiles": ["prod"], "db.url": "jdbc:mysql://10.0.0.5/app"}),
                       "application/json")
            return
        if p == "/actuator/heapdump":
            self._send(200, "JAVA PROFILE 1.0.3 heap dump (lab)", "application/octet-stream")
            return
        if p == "/server-status":
            self._send(200, "<html><head><title>Apache Server Status</title></head><body>Server Status</body></html>")
            return
        if p == "/uploads/":
            self._send(200, "<html><head><title>Index of /uploads</title></head><body>Index of /uploads</body></html>")
            return
        if p == "/admin/login":
            self._send(200, "<html><head><title>Admin Login</title></head><body>"
                            "<form method='post'><input name='username'><input name='password' type='password'>"
                            "<label>验证码</label><img src='/captcha.png' alt='captcha'>"
                            "<input name='captcha' placeholder='请输入验证码'>"
                            "<button>Login</button></form></body></html>")
            return
        if p == "/page":
            f = (q.get("file") or [""])[0]
            if ".." in f or "passwd" in f:
                self._send(200, "root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin", "text/plain")
            else:
                self._send(200, "<html><body>Page: " + f.replace("<", "&lt;") + "</body></html>")
            return
        if p == "/fetch":
            furl = (q.get("url") or [""])[0]
            if "169.254.169.254" in furl:
                self._send(200, "ami-id: i-0abc123\ninstance-id: i-0abc123\nplacement/availability-zone: cn-north-1a", "text/plain")
            else:
                self._send(200, "<html><body>Fetched: " + furl.replace("<", "&lt;") + "</body></html>")
            return
        if p == "/feedback":
            self._send(200, "<html><head><title>Feedback</title></head><body><h1>Feedback</h1>"
                            "<form method='post' action='/feedback'><textarea name='msg'></textarea>"
                            "<button>Send</button></form></body></html>")
            return
        if p == "/waf-search":
            # 模拟带 WAF 的搜索接口：解码后的值含单引号 → 403 拦截页；应用做二次解码后拼 SQL → 报错
            raw = (q.get("q") or [""])[0]
            trusted = (self.headers.get("X-Forwarded-For") or "").strip() == "127.0.0.1"
            if "'" in raw and not trusted:
                self._send(403, "<html><body><h1>Request blocked</h1><p>Blocked by WAF: SQL injection detected</p></body></html>")
                return
            q2 = raw
            for _ in range(2):
                q2 = urllib.parse.unquote(q2)
            if "'" in q2:
                self._send(200, "<html><body><h1>Database error</h1>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near line 1</body></html>")
                return
            self._send(200, "<html><head><title>Protected Search</title></head><body><h1>Results for: " + raw.replace("<", "&lt;") + "</h1></body></html>")
            return
        if p == "/search":
            q = (q.get("q") or [""])[0]
            if "'" in q or '"' in q:  # 模拟 SQL 报错（教学用）
                self._send(200, "<html><body><h1>Database error</h1>You have an error in your SQL syntax; "
                                "check the manual that corresponds to your MySQL server version for the right syntax to use near line 1</body></html>")
            else:  # 原样回显（反射型 XSS + 普通搜索）
                self._send(200, f"<html><head><title>Search</title></head><body><h1>Results for: {q}</h1></body></html>")
            return
        if p == "/static/app.js":
            self._send(200, 'var cfg = { api_key: "AKIAIOSFODNN7EXAMPLE", endpoint: "/api/user?id=1" };'
                            'function load(){ fetch("/api/user?id=" + 1); }', "application/javascript")
            return
        if p == "/api/user":
            self._send(200, json.dumps({"id": (q.get("id") or [""])[0], "name": "lab user"}), "application/json")
            return
        if p == "/captcha.png":
            self._send(200, b"\x89PNG\r\n\x1a\n fake captcha image", "image/png")
            return
        if p == "/admin":
            self._send(200, "<html><head><title>Admin Console</title></head><body>Admin Console</body></html>")
            return
        if p == "/api/cors":
            self._send(200, json.dumps({"ok": True}), "application/json")
            return
        if p == "/robots.txt":
            self._send(200, "User-agent: *\nDisallow: /admin\nDisallow: /search?q=test\nDisallow: /waf-search?q=test\nDisallow: /page?file=test\nDisallow: /fetch?url=test\n", "text/plain")
            return
        self._send(404, "Not Found", "text/plain")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--host", default="127.0.0.1")
    a = ap.parse_args()
    if a.host not in ("127.0.0.1", "localhost"):
        raise SystemExit("这个靶场只允许绑定 127.0.0.1（本地练手用）")
    srv = ThreadingHTTPServer((a.host, a.port), Lab)
    print(f"[vuln-lab] http://{a.host}:{a.port}  已启动（仅本机，Ctrl+C 停止）")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
