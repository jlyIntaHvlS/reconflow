#!/usr/bin/env python3
"""漏洞检测规则库（ReconFlow 内置检测引擎）。

覆盖范围：互联网暴露面 / 未授权访问 / 敏感信息泄露 / 安全配置缺陷 /
已知高危组件漏洞（Nday）/ 弱口令与高危端口入口 / 传输与证书安全 / 子域接管线索。
规则只做「无害探测 + 特征匹配」，不执行任何利用、爆破或破坏性载荷。
严重性：严重 > 高危 > 中危 > 低危 > 信息；confidence=疑似 的条目需人工复核。
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

from fingerprint import version_hits
from fix_en import fix_en

SEV_ORDER = {"严重": 4, "高危": 3, "中危": 2, "低危": 1, "信息": 0}
SEV_CVSS = {"严重": 9.5, "高危": 7.8, "中危": 5.5, "低危": 3.1, "信息": 0.0}

CATEGORIES = ["互联网暴露面", "未授权访问", "敏感信息泄露", "安全配置缺陷", "已知高危漏洞",
              "弱口令/管理入口", "传输与证书", "域名与解析", "子域接管"]


def vuln(rule, title, severity, category, asset, url, description, evidence,
         remediation, confidence="疑似", cwe="", owasp="", cve="", source="ReconFlow built-in rules"):
    return {
        "rule": rule, "title": title, "severity": severity, "category": category,
        "asset": asset, "url": url, "description": description,
        "evidence": str(evidence)[:1200], "remediation": remediation,
        "remediation_en": fix_en(remediation),
        "confidence": confidence, "cwe": cwe, "owasp": owasp, "cve": cve,
        "cvss": SEV_CVSS.get(severity, 0.0), "source": source,
    }


def _host(url: str) -> str:
    try:
        return (urlparse(url).hostname or url).lower()
    except Exception:
        return url


def _hdr(resp: dict, key: str) -> str:
    return (resp.get("headers", {}) or {}).get(key.lower(), "") or ""


def _body(resp: dict) -> str:
    return resp.get("body", "") or ""


# =========================================================================== 响应头 / 配置
SECURITY_HEADERS = [
    ("strict-transport-security", "HSTS missing (HTTPS not enforced)", "低危", "CWE-319",
     "A05 Security Misconfiguration", "Strict-Transport-Security not detected; risk of SSL Strip downgrade and plaintext transmission.",
     "Enable HTTPS site-wide and configure Strict-Transport-Security: max-age=31536000; includeSubDomains."),
    ("content-security-policy", "Missing Content Security Policy (CSP)", "低危", "CWE-1021",
     "A05 Security Misconfiguration", "No Content-Security-Policy detected; XSS and data injection are significantly easier to exploit.",
     "Configure CSP, disable unsafe-inline/unsafe-eval, and gradually enable report-only to observe."),
    ("x-frame-options", "Missing X-Frame-Options (clickjacking)", "低危", "CWE-1021",
     "A05 Security Misconfiguration", "No X-Frame-Options/CSP frame-ancestors detected; the page can be framed for clickjacking.",
     "Set X-Frame-Options: DENY or CSP frame-ancestors 'none'."),
    ("x-content-type-options", "Missing X-Content-Type-Options (MIME sniffing)", "低危", "CWE-430",
     "A05 Security Misconfiguration", "nosniff not detected; browsers may misinterpret the response MIME type, leading to script execution.",
     "Set X-Content-Type-Options: nosniff."),
    ("referrer-policy", "Missing Referrer-Policy (referrer leakage)", "信息", "CWE-200",
     "A01 Broken Access Control", "No referrer policy is set; sensitive URL parameters may leak to third parties via Referer.",
     "Set Referrer-Policy: strict-origin-when-cross-origin."),
]


def rule_security_headers(ctx):
    for r in ctx["alive"]:
        if r.get("status", 0) < 200 or r.get("status", 0) >= 500:
            continue
        url, host = r.get("url", ""), _host(r.get("url", ""))
        for h, title, sev, cwe, owasp, desc, fix in SECURITY_HEADERS:
            if h == "x-frame-options" and _hdr(r, "content-security-policy"):
                continue
            if not _hdr(r, h):
                yield vuln("RF-HDR-" + h.upper(), title, sev, "安全配置缺陷", host, url, desc,
                           f"Missing {h} in response headers", fix, "确认", cwe, owasp)


def rule_cors(ctx):
    for r in ctx["alive"]:
        h = r.get("headers", {}) or {}
        acao = h.get("access-control-allow-origin", "")
        acac = h.get("access-control-allow-credentials", "")
        if acao and (acao.strip() == "*" or "null" in acao.lower()):
            sev = "高危" if acac.lower() == "true" else "中危"
            yield vuln("RF-CORS-01", "CORS policy is overly permissive", sev, "安全配置缺陷",
                       _host(r.get("url", "")), r.get("url", ""),
                       "Access-Control-Allow-Origin configured as wildcard/null" + ("and allows credentials to be included, enabling cross-origin reading of sensitive data by any site." if acac.lower() == "true" else ", creating a cross-origin data read risk."),
                       f"ACAO: {acao} | ACAC: {acac or '-'}",
                       "Use a strict origin whitelist; disallow * and null; do not use wildcards when credentials are allowed.", "确认", "CWE-942", "A05 Security Misconfiguration")


def rule_version_disclosure(ctx):
    for r in ctx["alive"]:
        server = _hdr(r, "server")
        xpb = _hdr(r, "x-powered-by")
        leaks = [f"Server: {server}"] if re.search(r"/[\d.]+", server) else []
        if xpb:
            leaks.append(f"X-Powered-By: {xpb}")
        if leaks:
            yield vuln("RF-INFO-01", "Middleware/framework version information leak", "低危", "敏感信息泄露",
                       _host(r.get("url", "")), r.get("url", ""),
                       "Response headers directly expose components and versions, helping attackers precisely match Nday vulnerabilities.",
                       " | ".join(leaks),
                       "Hide version numbers (server_tokens off / remove X-Powered-By) and keep components updated promptly.",
                       "确认", "CWE-200", "A05 Security Misconfiguration")


def rule_cookie_flags(ctx):
    for r in ctx["alive"]:
        sc = _hdr(r, "set-cookie")
        if not sc or ("session" not in sc.lower() and "token" not in sc.lower() and "auth" not in sc.lower()):
            continue
        if "httponly" not in sc.lower() or "secure" not in sc.lower() or "samesite" not in sc.lower():
            missing = [f for f in ("HttpOnly", "Secure", "SameSite") if f.lower() not in sc.lower()]
            yield vuln("RF-COOKIE-01", "Session cookie security attributes missing", "中危", "安全配置缺陷",
                       _host(r.get("url", "")), r.get("url", ""),
                       "Session cookie missing" + "、".join(missing) + ", increasing session hijacking and CSRF risks.",
                       f"Set-Cookie: {sc[:220]}",
                       "Add HttpOnly, Secure, and SameSite=Lax/Strict to session cookies.",
                       "确认", "CWE-614", "A05 Security Misconfiguration")


# =========================================================================== 响应内容
BODY_PATTERNS = [
    ("RF-LEAK-01", "Directory listing enabled", "中危", "敏感信息泄露", r"Index of /|Directory listing for|<title>.*Directory of|Parent Directory",
     "Directory indexing is enabled on the web server, allowing direct enumeration of site files and backups.", "Disable autoindex / directory browsing and place a default index page.", "CWE-548", "A01 Broken Access Control"),
    ("RF-LEAK-02", "Application errors/stack traces exposed", "中危", "敏感信息泄露",
     r"(Traceback \(most recent call last\)|java\.lang\.(Exception|RuntimeException)|Stack Trace:|at [\w.$]+\([\w.]+\.java:\d+\)|Warning: mysql_|SQL syntax.*near|Fatal error:|Unhandled Exception|System\.Web\.HttpException)",
     "Responses return exception stacks or database errors, leaking framework, paths, and SQL structure, often used to craft further attacks.",
     "Use unified error pages, disable debug/detailed errors, and log on the server.", "CWE-209", "A05 Security Misconfiguration"),
    ("RF-LEAK-03", "Page appears to leak keys/credentials", "严重", "敏感信息泄露",
     r"(AKIA[0-9A-Z]{16}|-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----|password\s*[:=]\s*['\"][^'\"\s]{4,}|secret[_-]?key\s*[:=]\s*['\"][^'\"\s]{6,}|jdbc:[a-z]+://[^\s\"']+:[^\s\"']+@)",
     "Suspected cloud AccessKey, private key, or hardcoded database credential matched in response content; this is a high-priority remediation item.",
     "Immediately rotate leaked credentials, remove sensitive information from pages/repositories, and integrate a secrets management service and scanning gates.", "CWE-798", "A07 Identification and Authentication Failures"),
    ("RF-LEAK-04", "phpinfo / debug probe page", "中危", "敏感信息泄露",
     r"(phpinfo\(\)|PHP Version \d|allow_url_include|<title>phpinfo\(\)|Server API|Loaded Configuration File)",
     "Detected a phpinfo-like debug page exposing environment configuration, extensions, and absolute paths.",
     "Remove debug probes and prohibit diagnostic pages in production.", "CWE-200", "A05 Security Misconfiguration"),
    ("RF-LEAK-05", "Test/legacy system indicators", "中危", "互联网暴露面",
     r"(<title>.*(test environment|Test Environment|UAT|staging|demo|pre-release|development environment)|Welcome to (nginx|Apache|Tomcat)|It works!|Whitelabel Error Page|Welcome to JBoss|default page)",
     "Found test/legacy/default page assets; shadow assets are prime entry points for external attackers.",
     "Decommission or reduce unnecessary systems, add them to the asset inventory, and enforce access control.", "CWE-1188", "A05 Security Misconfiguration"),
]


def rule_body_patterns(ctx):
    for r in ctx["alive"] + ctx["paths"]:
        body = _body(r)
        if not body:
            continue
        for rid, title, sev, cat, pat, desc, fix, cwe, owasp in BODY_PATTERNS:
            m = re.search(pat, body, re.I)
            if m:
                yield vuln(rid, title, sev, cat, _host(r.get("url", "")), r.get("url", ""), desc,
                           "Matched indicators:" + re.sub(r"\s+", " ", body[max(0, m.start() - 60):m.end() + 120])[:260],
                           fix, "疑似" if rid != "RF-LEAK-01" else "确认", cwe, owasp)


# =========================================================================== 敏感路径 / 未授权入口
SENSITIVE_PATHS = [
    (".git/config", "Git repository configuration leak", "高危", "未授权访问", r"\[core\]|repositoryformatversion", "Source code and commit history can be recovered, leaking configuration and credentials.", "Delete the .git directory and block access to dotfiles in the web root.", "CWE-538", "A05"),
    (".env", "Environment variable/configuration file leak", "严重", "敏感信息泄露", r"(APP_KEY|DB_PASSWORD|DB_HOST|AWS_|SECRET|PASSWORD|TOKEN|DATABASE_URL)", "Configuration files often contain database passwords, cloud keys, and signing keys, which can directly lead to compromise.", "Rotate credentials immediately, keep configuration files out of the web root, and add access rules.", "CWE-538", "A05"),
    (".git/HEAD", "Git repository files exposed", "高危", "敏感信息泄露", r"^ref:|refs/heads", "Repository objects can be fetched further to reconstruct source code.", "Remove .git or configure static resource deny rules.", "CWE-538", "A05"),
    ("actuator/env", "Spring Boot Actuator env endpoint exposed", "高危", "未授权访问", r"(activeProfiles|propertySources|java.version|systemProperties)", "Can read environment variables, configuration properties, and unmasked sensitive configuration.", "Expose only health/info and enable Spring Security to protect actuator.", "CWE-200", "A01"),
    ("actuator/heapdump", "Actuator HeapDump is downloadable", "严重", "未授权访问", "", "Heap dumps contain plaintext sessions, passwords, and keys, making them a common high-priority entry point.", "Disable the heapdump endpoint and restrict actuator access sources.", "CWE-200", "A01"),
    ("actuator", "Spring Boot Actuator endpoints exposed", "中危", "未授权访问", r"_links|self|health", "Exposes a list of internal application endpoints, providing an entry map for subsequent exploitation.", "Expose endpoints only as needed and add authentication.", "CWE-200", "A05"),
    ("swagger-ui/index.html", "Swagger API documentation exposed", "中危", "互联网暴露面", r"swagger|Swagger UI", "Exposed API documentation allows direct enumeration of APIs and parameters, facilitating unauthorized calls.", "Disable documentation in production or add authentication and origin restrictions.", "CWE-200", "A05"),
    ("v2/api-docs", "Swagger API definition exposed", "中危", "互联网暴露面", r"swagger|paths|definitions", "Full API definition leaked.", "Disable in production or require authentication.", "CWE-200", "A05"),
    ("druid/index.html", "Unauthenticated access to Druid monitoring page", "高危", "未授权访问", r"Druid|Data source|SQL", "Leaks data sources, SQL, and session information.", "Disable the monitoring page or add authentication and a source IP whitelist.", "CWE-306", "A01"),
    ("nacos/", "Nacos console exposed", "高危", "未授权访问", r"nacos|Nacos", "Can read configuration and add users (CVE-2021-29441-like).", "Enable authentication, replace default keys, and restrict sources.", "CWE-306", "A07"),
    ("jenkins/", "Jenkins console exposed", "高危", "弱口令/管理入口", r"Jenkins|Dashboard|hudson", "Unauthorized script console can directly grant server access; weak passwords are a common primary entry point.", "Enable authentication and authorization policies and restrict access to the internal network.", "CWE-306", "A07"),
    ("manager/html", "Tomcat Manager admin interface exposed", "高危", "弱口令/管理入口", r"Tomcat|Manager App|Applications", "After logging in with a weak password, a WAR package can be deployed to getshell.", "Remove the manager application or restrict origins, enable strong passwords, and lockout policies.", "CWE-306", "A07"),
    ("console", "WebLogic console exposed", "高危", "弱口令/管理入口", r"WebLogic|Oracle|console", "Historical deserialization vulnerabilities plus weak passwords allow direct compromise.", "Restrict console access by source, install the latest PSU, and disable T3.", "CWE-306", "A07"),
    ("phpmyadmin/", "phpMyAdmin exposed", "高危", "弱口令/管理入口", r"phpMyAdmin|pma_", "Database admin interface exposed; weak passwords can lead to direct database control.", "Restrict sources, rename, upgrade, and prohibit remote root login.", "CWE-306", "A07"),
    ("adminer.php", "Adminer database management exposed", "高危", "弱口令/管理入口", r"Adminer|SQL", "Single-file database admin interface exposed.", "Remove or restrict sources and add authentication.", "CWE-306", "A07"),
    ("solr/", "Solr admin interface exposed", "高危", "未授权访问", r"Solr|Dashboard", "Core configuration is readable, and there is a historical unauthenticated RCE chain.", "Enable authentication and restrict origins.", "CWE-306", "A01"),
    ("_cat/indices", "Elasticsearch unauthorized access", "严重", "未授权访问", r"index|docs\.count|health", "Read/write access to all index data; historical versions have RCE.", "Enable xpack authentication and block public exposure of port 9200.", "CWE-306", "A01"),
    ("kibana", "Kibana console exposed", "中危", "互联网暴露面", r"kibana|Kibana|elastic", "Logs and monitoring data may contain sensitive information.", "Enable authentication and origin restrictions.", "CWE-306", "A01"),
    ("minio", "MinIO object storage console is exposed", "中危", "弱口令/管理入口", r"MinIO|minio", "Object storage endpoint is exposed; weak credentials or legacy vulnerabilities can lead to data leakage.", "Restrict entry points, change default credentials, and upgrade.", "CWE-306", "A07"),
    ("grafana", "Grafana console exposed", "中危", "弱口令/管理入口", r"grafana|Grafana", "Default credentials and a legacy arbitrary file read vulnerability exist.", "Change default passwords, upgrade, and restrict origins.", "CWE-306", "A07"),
    ("backup.zip", "Backup archive is downloadable", "高危", "敏感信息泄露", "", "Backup files often contain source code and configuration, potentially leaking credentials directly.", "Move outside the web root and audit access.", "CWE-538", "A05"),
    ("backup.sql", "Database backup is downloadable", "严重", "敏感信息泄露", "", "Full leakage of database schema and other users' data.", "Immediately delete online backup files and investigate whether they have leaked.", "CWE-538", "A05"),
    ("www.zip", "Site source code archive is downloadable", "高危", "敏感信息泄露", "", "Source code leaks facilitate auditing for more vulnerabilities.", "Move it out of the web root directory.", "CWE-538", "A05"),
    ("web.config", "Web.config configuration leak", "高危", "敏感信息泄露", r"configuration|connectionStrings|appSettings", "Often contains database connection strings and keys.", "Disable configuration file reading and rotate credentials.", "CWE-538", "A05"),
    ("WEB-INF/web.xml", "Java Web deployment descriptor leaked", "中危", "敏感信息泄露", r"web-app|servlet", "Leaks internal routes and component configuration.", "Deny access to WEB-INF.", "CWE-538", "A05"),
    (".DS_Store", ".DS_Store file leak", "低危", "敏感信息泄露", "", "Filenames in the directory can be enumerated.", "Delete and block access to dotfiles.", "CWE-538", "A05"),
]


def rule_sensitive_paths(ctx):
    for p in ctx["paths"]:
        url, status = p.get("url", ""), p.get("status", 0)
        if status not in (200, 206, 301, 302, 401, 403) or status in (401, 403):
            continue
        path = urlparse(url).path.lower().lstrip("/")
        body = _body(p)
        for key, title, sev, cat, pat, desc, fix, cwe, owasp in SENSITIVE_PATHS:
            if key.lower() not in path and not path.endswith(key.lower()):
                continue
            if pat and status == 200 and not re.search(pat, body + (p.get("title", "") or ""), re.I):
                continue
            if status in (301, 302, 403):
                sev = "低危"
                title = title + "(Present but restricted)"
                confidence = "疑似"
            else:
                confidence = "确认" if (not pat or re.search(pat, body, re.I)) else "疑似"
            yield vuln("RF-PATH-" + key.replace("/", "-").replace(".", "").upper(), title, sev, cat,
                       _host(url), url, desc, f"HTTP {status} | Content-Length: {p.get('length', 0)} | path signature: {key}",
                       fix, confidence, cwe, owasp)


def rule_admin_entries(ctx):
    """Admin panel exposed (weak-password check entry; alerts only, no brute force)."""
    pats = [("/admin", "Admin Console"), ("/login", "Login entry"), ("/console", "Management console"),
            ("/wp-login.php", "WordPress login"), ("/administrator", "Admin Console"),
            ("/user/login", "User login"), ("/auth/login", "Authentication entry point"), ("/vpn", "VPN entry point")]
    for p in ctx["paths"]:
        if p.get("status", 0) != 200:
            continue
        path = urlparse(p.get("url", "")).path.lower()
        for key, name in pats:
            if path.rstrip("/") == key and re.search(r"(password|passwd|login|username|user[name]?\s*=|type=[\"']?password)", _body(p), re.I):
                yield vuln("RF-ADMIN-01", f"{name} is exposed to the internet", "中危", "弱口令/管理入口",
                           _host(p.get("url", "")), p.get("url", ""),
                           "Admin/login entry points are directly exposed to the public internet, making them key targets for password/account review and attack-path assessment.",
                           f"HTTP 200 | page contains password input form | {key}",
                           "Restrict source IPs, enable CAPTCHA/lockout/MFA, and check for weak passwords and test accounts.",
                           "疑似", "CWE-307", "A07 Identification and Authentication Failures")
                break


# =========================================================================== 端口暴露面
def rule_high_risk_ports(ctx):
    from common import HIGH_RISK_PORTS
    for p in ctx["ports"]:
        port = int(p.get("port", 0))
        if port in HIGH_RISK_PORTS:
            host = p.get("host", "")
            yield vuln(f"RF-PORT-{port}", f"High-risk port exposed: {port} ({p.get('service','')})",
                       "严重" if port in (2375, 6379, 9200, 27017, 445, 2181, 11211) else "高危",
                       "互联网暴露面", host, f"{host}:{port}",
                       HIGH_RISK_PORTS[port] + "Per exposure surface reduction requirements, non-essential ports should be closed or restricted to a source whitelist.",
                       f"TCP {port} open | Banner: {(p.get('banner') or '-')[:160]}",
                       "Disable non-essential services; for those that must be exposed, apply ACL whitelists, strong passwords/authentication, patches, and log auditing; never expose databases/caches to the public internet.",
                       "确认", "CWE-1188", "A05 Security Misconfiguration")


def rule_service_banner(ctx):
    for p in ctx["ports"]:
        b = (p.get("banner") or "").lower()
        if not b:
            continue
        if "ssh-" in b and re.search(r"openssh[_-]?([0-7]\.|[0-9]\.[0-9]p?[1-9]?)", b):
            pass
        if re.search(r"(redis_version|elasticsearch|mongodb|memcached|docker|zookeeper|nacos)", b):
            yield vuln("RF-SVC-01", "Service fingerprinting identifies components at risk of unauthorized access.", "高危", "未授权访问",
                       p.get("host", ""), f"{p.get('host','')}:{p.get('port','')}",
                       "Banner explicitly exposes cache/search/container/config center components, which have historically been widely exploited via unauthorized access.",
                       f"Banner: {b[:200]}", "Enable authentication, bind to the internal network, restrict origins, and upgrade to a secure version.",
                       "疑似", "CWE-306", "A01 Broken Access Control")


# =========================================================================== 组件 CVE
def rule_component_cves(ctx):
    for r in ctx["alive"]:
        host = _host(r.get("url", ""))
        for hit in version_hits(r.get("tech", []) or []):
            cve, ver = hit["cve"], hit["version"]
            if hit["confirmed_by_version"]:
                sev, conf = hit["severity"], "确认"
                ev = f"Fingerprint: {hit['component']} {ver}, version falls within affected range ({hit['affected']})"
            else:
                sev = "中危" if hit["severity"] in ("严重", "高危") else "低危"
                conf = "疑似"
                ev = f"指纹识别 {hit['component']} {ver or '(版本未暴露)'}；{hit['affected']} 需人工/模板验证"
            yield vuln("RF-CVE-" + re.sub(r"[^A-Za-z0-9]", "", cve)[:24],
                       f"{cve} {hit['component']} known high-risk vulnerability" + ("" if conf == "确认" else "(requires verification)"),
                       sev, "已知高危漏洞", host, r.get("url", ""), hit["description"], ev,
                       hit["remediation"], conf, "", "A06 Inherent Defects and Outdated Components", cve,
                       "ReconFlow fingerprint version comparison")


# =========================================================================== 传输与证书
def rule_tls(ctx):
    for t in ctx["tls"]:
        host, dl = t.get("host", ""), t.get("days_left")
        if dl is not None and dl < 0:
            yield vuln("RF-TLS-01", "HTTPS certificate expired", "中危", "传输与证书", host, f"https://{host}",
                       "Expired certificates cause client warnings, downgrade and MITM risks; this is a basic compliance issue.",
                       f"Certificate expiry {t.get('not_after')}, expired {-dl} days ago",
                       "Replace with a valid certificate and configure auto-renewal and expiration alerts.", "确认", "CWE-295", "A02 Cryptographic Failures")
        elif dl is not None and dl < 30:
            yield vuln("RF-TLS-02", "HTTPS certificate expiring soon", "低危", "传输与证书", host, f"https://{host}",
                       "Certificate has less than 30 days remaining.", f"{dl} days remaining; expires {t.get('not_after')}",
                       "Renew as soon as possible and enable auto-renewal.", "确认", "CWE-295", "A02 Cryptographic Failures")
        if t.get("self_signed"):
            yield vuln("RF-TLS-03", "Self-signed certificate", "中危", "传输与证书", host, f"https://{host}",
                       "Self-signed certificate in use; clients cannot verify server identity, posing a man-in-the-middle risk.",
                       f"Subject: {t.get('cert_subject')} | Issuer: {t.get('cert_issuer')}",
                       "Use certificates issued by a trusted CA.", "确认", "CWE-295", "A02 Cryptographic Failures")
        if t.get("tls_version") in ("TLSv1", "TLSv1.1", "SSLv2", "SSLv3"):
            yield vuln("RF-TLS-04", "Deprecated TLS protocols enabled", "高危", "传输与证书", host, f"https://{host}",
                       "Negotiates to protocols deemed insecure, such as TLS 1.0/1.1 or SSL, posing POODLE/BEAST downgrade attack risks.",
                       f"Negotiated version: {t.get('tls_version')}", "Disable TLS 1.1 and below; keep only TLS 1.2/1.3.",
                       "确认", "CWE-327", "A02 Cryptographic Failures")


def rule_http_only(ctx):
    for r in ctx["alive"]:
        u = r.get("url", "")
        if u.startswith("http://") and r.get("status", 0) < 400:
            yield vuln("RF-TLS-05", "The site is still accessible over plaintext HTTP", "中危", "传输与证书",
                       _host(u), u, "Login credentials and business data may be transmitted in plaintext, which is a high-risk item.",
                       f"HTTP {r.get('status')} accessible, no forced HTTPS redirect",
                       "Redirect the entire site to HTTPS with 301 and enable HSTS.", "确认", "CWE-319", "A02 Cryptographic Failures")


def rule_methods(ctx):
    for r in ctx["alive"]:
        allow = _hdr(r, "allow") or ""
        if r.get("methods_allow"):
            allow = r["methods_allow"]
        if not allow:
            continue
        dangerous = [m for m in ("PUT", "DELETE", "TRACE", "PATCH") if m in allow.upper()]
        if dangerous:
            yield vuln("RF-METHOD-01", "Dangerous HTTP methods are available", "高危" if ("PUT" in dangerous or "DELETE" in dangerous) else "中危",
                       "安全配置缺陷", _host(r.get("url", "")), r.get("url", ""),
                       "Allowing PUT/DELETE may enable direct Webshell upload or resource deletion; TRACE can lead to Cross-Site Tracing (XST).",
                       f"Allow: {allow[:200]}", "Disable unnecessary HTTP methods; turn off WebDAV and TRACE entirely.",
                       "疑似", "CWE-650", "A05 Security Misconfiguration")


# =========================================================================== 域名 / 解析
TAKEOVER = {
    "github.io": "GitHub Pages", "herokuapp.com": "Heroku", "s3.amazonaws.com": "AWS S3",
    "azurewebsites.net": "Azure App Service", "cloudfront.net": "CloudFront",
    "fastly.net": "Fastly", "pantheonsite.io": "Pantheon", "ghost.io": "Ghost",
    "helpscoutdocs.com": "Help Scout", "readme.io": "Readme.io", "zendesk.com": "Zendesk",
}


def rule_takeover(ctx):
    for d in ctx["dns"]:
        cname = (d.get("cname") or "").lower()
        for suffix, provider in TAKEOVER.items():
            if cname.endswith(suffix) and not d.get("ips"):
                yield vuln("RF-DNS-01", f"Suspected subdomain takeover ({provider})", "高危", "子域接管",
                           d.get("host", ""), f"https://{d.get('host','')}",
                           f"CNAME points to {provider} but currently no A record resolves; an attacker may register a same-name service to take over the subdomain.",
                           f"CNAME: {cname} | A: none",
                           "Clean up stale DNS records or reclaim the corresponding cloud service resources, and establish subdomain lifecycle management.",
                           "疑似", "CWE-350", "A05 Security Misconfiguration")
                break


def rule_wildcard(ctx):
    if ctx.get("wildcard"):
        yield vuln("RF-DNS-02", "DNS wildcard resolution enabled", "低危", "域名与解析", ctx["root"], ctx["root"],
                   "Wildcard DNS amplifies false positives in subdomain enumeration and is often used for phishing subdomains and bypassing domain whitelists.",
                   "Random subdomains resolve normally", "Limit wildcard DNS scope, use exact records for critical services, and monitor them.",
                   "确认", "CWE-350", "A05 Security Misconfiguration")


def rule_axfr(ctx):
    if ctx.get("axfr"):
        yield vuln("RF-DNS-03", "Unrestricted DNS zone transfer (AXFR)", "高危", "域名与解析", ctx["root"], ctx["root"],
                   "The DNS server allows zone transfers from any source, exposing all subdomains and internal hostnames at once.",
                   f"AXFR succeeded, NS: {ctx.get('axfr')}",
                   "Restrict allow-transfer to designated secondary servers and disable public AXFR.", "确认", "CWE-200", "A05 Security Misconfiguration")


# =========================================================================== 汇总
def evaluate(ctx: dict) -> list:
    """Run all rules and return the deduplicated vulnerability list."""
    ctx.setdefault("alive", [])
    ctx.setdefault("paths", [])
    ctx.setdefault("ports", [])
    ctx.setdefault("tls", [])
    ctx.setdefault("dns", [])
    ctx.setdefault("root", "")
    g = globals()
    out, seen = [], set()
    # 配置基线类问题按「资产」去重（同一个站点的 http/https 只报一条），
    # 具体暴露点/漏洞仍按 URL 逐条留证。
    asset_level = ("RF-HDR-", "RF-CORS-", "RF-INFO-", "RF-COOKIE-", "RF-TLS-05",
                   "RF-METHOD-", "RF-LEAK-05", "RF-ADMIN-01")
    for name in sorted(k for k in g if k.startswith("rule_") and callable(g[k])):
        try:
            for v in g[name](ctx):
                key = (v["rule"], v["asset"]) if v["rule"].startswith(asset_level) else (v["rule"], v["asset"], v["url"])
                if key not in seen:
                    seen.add(key)
                    out.append(v)
        except Exception as e:
            out.append(vuln("RF-ENGINE-ERR", f"Rule {name} execution error", "信息", "安全配置缺陷",
                            ctx["root"], "", str(e), "", "Check engine logs", "疑似"))
    out.sort(key=lambda x: (-SEV_ORDER.get(x["severity"], 0), x["rule"]))
    return out


def summarize(vulns: list) -> dict:
    s = {k: 0 for k in SEV_ORDER}
    for v in vulns:
        s[v["severity"]] = s.get(v["severity"], 0) + 1
    return s
