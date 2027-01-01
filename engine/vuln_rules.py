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
         remediation, confidence="疑似", cwe="", owasp="", cve="", source="ReconFlow 内置规则"):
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
    ("strict-transport-security", "HSTS 缺失（未强制 HTTPS）", "低危", "CWE-319",
     "A05 安全配置错误", "未检测到 Strict-Transport-Security，存在 SSL Strip 降级与明文传输风险。",
     "全站启用 HTTPS 并配置 Strict-Transport-Security: max-age=31536000; includeSubDomains。"),
    ("content-security-policy", "CSP 内容安全策略缺失", "低危", "CWE-1021",
     "A05 安全配置错误", "未检测到 Content-Security-Policy，XSS 与数据注入的利用难度显著降低。",
     "配置 CSP 并禁用 unsafe-inline/unsafe-eval，逐步启用 report-only 观察。"),
    ("x-frame-options", "X-Frame-Options 缺失（点击劫持）", "低危", "CWE-1021",
     "A05 安全配置错误", "未检测到 X-Frame-Options/CSP frame-ancestors，页面可被嵌套实施点击劫持。",
     "设置 X-Frame-Options: DENY 或 CSP frame-ancestors 'none'。"),
    ("x-content-type-options", "X-Content-Type-Options 缺失（MIME 嗅探）", "低危", "CWE-430",
     "A05 安全配置错误", "未检测到 nosniff，浏览器可能按错误 MIME 解析响应导致脚本执行。",
     "设置 X-Content-Type-Options: nosniff。"),
    ("referrer-policy", "Referrer-Policy 缺失（来源泄露）", "信息", "CWE-200",
     "A01 失效的访问控制", "未设置来源策略，URL 中的敏感参数可能通过 Referer 泄露给第三方。",
     "设置 Referrer-Policy: strict-origin-when-cross-origin。"),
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
                           f"响应头中缺少 {h}", fix, "确认", cwe, owasp)


def rule_cors(ctx):
    for r in ctx["alive"]:
        h = r.get("headers", {}) or {}
        acao = h.get("access-control-allow-origin", "")
        acac = h.get("access-control-allow-credentials", "")
        if acao and (acao.strip() == "*" or "null" in acao.lower()):
            sev = "高危" if acac.lower() == "true" else "中危"
            yield vuln("RF-CORS-01", "CORS 跨源策略过于宽松", sev, "安全配置缺陷",
                       _host(r.get("url", "")), r.get("url", ""),
                       "Access-Control-Allow-Origin 配置为通配符/null" + (" 且允许携带凭据，可被任意站点跨域读取敏感数据。" if acac.lower() == "true" else "，存在跨域数据读取风险。"),
                       f"ACAO: {acao} | ACAC: {acac or '-'}",
                       "使用严格的源白名单，禁止 * 与 null；允许凭据时不得使用通配符。", "确认", "CWE-942", "A05 安全配置错误")


def rule_version_disclosure(ctx):
    for r in ctx["alive"]:
        server = _hdr(r, "server")
        xpb = _hdr(r, "x-powered-by")
        leaks = [f"Server: {server}"] if re.search(r"/[\d.]+", server) else []
        if xpb:
            leaks.append(f"X-Powered-By: {xpb}")
        if leaks:
            yield vuln("RF-INFO-01", "中间件/框架版本信息泄露", "低危", "敏感信息泄露",
                       _host(r.get("url", "")), r.get("url", ""),
                       "响应头直接暴露组件及版本，便于攻击者精准匹配 Nday 漏洞。",
                       " | ".join(leaks),
                       "隐藏版本号（server_tokens off / 移除 X-Powered-By），并保持组件及时更新。",
                       "确认", "CWE-200", "A05 安全配置错误")


def rule_cookie_flags(ctx):
    for r in ctx["alive"]:
        sc = _hdr(r, "set-cookie")
        if not sc or ("session" not in sc.lower() and "token" not in sc.lower() and "auth" not in sc.lower()):
            continue
        if "httponly" not in sc.lower() or "secure" not in sc.lower() or "samesite" not in sc.lower():
            missing = [f for f in ("HttpOnly", "Secure", "SameSite") if f.lower() not in sc.lower()]
            yield vuln("RF-COOKIE-01", "会话 Cookie 安全属性缺失", "中危", "安全配置缺陷",
                       _host(r.get("url", "")), r.get("url", ""),
                       "会话 Cookie 缺少 " + "、".join(missing) + "，增大会话劫持与 CSRF 风险。",
                       f"Set-Cookie: {sc[:220]}",
                       "为会话 Cookie 添加 HttpOnly、Secure、SameSite=Lax/Strict。",
                       "确认", "CWE-614", "A05 安全配置错误")


# =========================================================================== 响应内容
BODY_PATTERNS = [
    ("RF-LEAK-01", "目录列表开启", "中危", "敏感信息泄露", r"Index of /|Directory listing for|<title>.*Directory of|Parent Directory",
     "Web 服务器开启了目录索引，可直接枚举站点文件与备份。", "关闭 autoindex / 目录浏览，放置默认首页。", "CWE-548", "A01 失效的访问控制"),
    ("RF-LEAK-02", "应用报错/堆栈信息泄露", "中危", "敏感信息泄露",
     r"(Traceback \(most recent call last\)|java\.lang\.(Exception|RuntimeException)|Stack Trace:|at [\w.$]+\([\w.]+\.java:\d+\)|Warning: mysql_|SQL syntax.*near|Fatal error:|Unhandled Exception|System\.Web\.HttpException)",
     "响应中返回异常堆栈或数据库报错，泄露框架、路径与 SQL 结构，常被用于构造进一步攻击。",
     "统一错误页，关闭 debug/详细错误，日志落服务端。", "CWE-209", "A05 安全配置错误"),
    ("RF-LEAK-03", "页面疑似泄露密钥/凭据", "严重", "敏感信息泄露",
     r"(AKIA[0-9A-Z]{16}|-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----|password\s*[:=]\s*['\"][^'\"\s]{4,}|secret[_-]?key\s*[:=]\s*['\"][^'\"\s]{6,}|jdbc:[a-z]+://[^\s\"']+:[^\s\"']+@)",
     "响应内容中匹配到疑似云 AccessKey、私钥或硬编码数据库凭据，属高优先级整改项。",
     "立即轮换泄露凭据，清理页面/仓库中的敏感信息，接入密钥管理服务与扫描门禁。", "CWE-798", "A07 身份识别与认证失效"),
    ("RF-LEAK-04", "phpinfo / 调试探针页面", "中危", "敏感信息泄露",
     r"(phpinfo\(\)|PHP Version \d|allow_url_include|<title>phpinfo\(\)|Server API|Loaded Configuration File)",
     "探测到 phpinfo 类调试页面，泄露环境配置、扩展与绝对路径。",
     "删除调试探针，禁止生产环境暴露诊断页面。", "CWE-200", "A05 安全配置错误"),
    ("RF-LEAK-05", "测试/遗留系统特征", "中危", "互联网暴露面",
     r"(<title>.*(测试环境|Test Environment|UAT|staging|demo|预发布|开发环境)|Welcome to (nginx|Apache|Tomcat)|It works!|Whitelabel Error Page|Welcome to JBoss|默认页面)",
     "发现测试/遗留/默认页面资产，影子资产是外部攻击者优先突破的入口。",
     "下线或收敛非必要系统，纳入资产台账并做访问控制。", "CWE-1188", "A05 安全配置错误"),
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
                           "命中特征: " + re.sub(r"\s+", " ", body[max(0, m.start() - 60):m.end() + 120])[:260],
                           fix, "疑似" if rid != "RF-LEAK-01" else "确认", cwe, owasp)


# =========================================================================== 敏感路径 / 未授权入口
SENSITIVE_PATHS = [
    (".git/config", "Git 仓库配置泄露", "高危", "未授权访问", r"\[core\]|repositoryformatversion", "可被还原源码与历史提交，泄露配置与凭据。", "删除 .git 目录，禁止 Web 根目录访问点文件。", "CWE-538", "A05"),
    (".env", "环境变量/配置文件泄露", "严重", "敏感信息泄露", r"(APP_KEY|DB_PASSWORD|DB_HOST|AWS_|SECRET|PASSWORD|TOKEN|DATABASE_URL)", "配置文件常含数据库口令、云密钥与签名密钥，可直接导致失陷。", "立即轮换凭据，禁止配置文件放在 Web 根，加访问规则。", "CWE-538", "A05"),
    (".git/HEAD", "Git 仓库文件暴露", "高危", "敏感信息泄露", r"^ref:|refs/heads", "可进一步拉取仓库对象还原源码。", "删除 .git 或配置静态资源拒绝规则。", "CWE-538", "A05"),
    ("actuator/env", "Spring Boot Actuator 环境端点暴露", "高危", "未授权访问", r"(activeProfiles|propertySources|java.version|systemProperties)", "可读取环境变量、配置属性与脱敏前的敏感配置。", "只暴露 health/info，启用 Spring Security 保护 actuator。", "CWE-200", "A01"),
    ("actuator/heapdump", "Actuator HeapDump 可下载", "严重", "未授权访问", "", "堆转储包含会话、口令与密钥明文，是常见高优先级打点项。", "禁用 heapdump 端点，限制 actuator 访问来源。", "CWE-200", "A01"),
    ("actuator", "Spring Boot Actuator 端点暴露", "中危", "未授权访问", r"_links|self|health", "暴露应用内部端点清单，为后续利用提供入口地图。", "按需暴露端点并加鉴权。", "CWE-200", "A05"),
    ("swagger-ui/index.html", "Swagger API 文档暴露", "中危", "互联网暴露面", r"swagger|Swagger UI", "接口文档暴露可直接枚举 API 与参数，便于未授权调用。", "生产环境关闭文档或加认证与来源限制。", "CWE-200", "A05"),
    ("v2/api-docs", "Swagger API 定义暴露", "中危", "互联网暴露面", r"swagger|paths|definitions", "完整接口定义泄露。", "生产环境关闭或鉴权。", "CWE-200", "A05"),
    ("druid/index.html", "Druid 监控页未授权访问", "高危", "未授权访问", r"Druid|数据源|SQL", "泄露数据源、SQL 与会话信息。", "关闭监控页或添加认证与来源 IP 白名单。", "CWE-306", "A01"),
    ("nacos/", "Nacos 控制台暴露", "高危", "未授权访问", r"nacos|Nacos", "可读取配置、添加用户（CVE-2021-29441 类）。", "开启鉴权、更换默认密钥、限制来源。", "CWE-306", "A07"),
    ("jenkins/", "Jenkins 控制台暴露", "高危", "弱口令/管理入口", r"Jenkins|Dashboard|hudson", "未授权脚本控制台可直接拿服务器权限，弱口令是常见主要突破口。", "启用认证与授权策略，收敛至内网。", "CWE-306", "A07"),
    ("manager/html", "Tomcat Manager 后台暴露", "高危", "弱口令/管理入口", r"Tomcat|Manager App|Applications", "弱口令登录后可部署 WAR 包 getshell。", "删除 manager 应用或限制来源、启用强口令与锁定策略。", "CWE-306", "A07"),
    ("console", "WebLogic 控制台暴露", "高危", "弱口令/管理入口", r"WebLogic|Oracle|console", "结合历史反序列化漏洞与弱口令可直接失陷。", "限制 console 访问来源、安装最新 PSU、禁用 T3。", "CWE-306", "A07"),
    ("phpmyadmin/", "phpMyAdmin 暴露", "高危", "弱口令/管理入口", r"phpMyAdmin|pma_", "数据库管理入口暴露，弱口令可直接控制数据库。", "限制来源、改名、升级，禁止 root 远程登录。", "CWE-306", "A07"),
    ("adminer.php", "Adminer 数据库管理暴露", "高危", "弱口令/管理入口", r"Adminer|SQL", "单文件数据库管理入口暴露。", "移除或限制来源，加认证。", "CWE-306", "A07"),
    ("solr/", "Solr 管理界面暴露", "高危", "未授权访问", r"Solr|Dashboard", "可读取核心配置，历史存在未授权 RCE 链。", "开启认证并限制来源。", "CWE-306", "A01"),
    ("_cat/indices", "Elasticsearch 未授权访问", "严重", "未授权访问", r"index|docs\.count|health", "可读写全部索引数据，历史版本存在 RCE。", "开启 xpack 认证，禁止 9200 公网暴露。", "CWE-306", "A01"),
    ("kibana", "Kibana 控制台暴露", "中危", "互联网暴露面", r"kibana|Kibana|elastic", "日志与监控数据可能含敏感信息。", "开启认证与来源限制。", "CWE-306", "A01"),
    ("minio", "MinIO 对象存储控制台暴露", "中危", "弱口令/管理入口", r"MinIO|minio", "对象存储入口暴露，弱口令或历史漏洞可致数据泄露。", "收敛入口、更换默认凭据、升级。", "CWE-306", "A07"),
    ("grafana", "Grafana 控制台暴露", "中危", "弱口令/管理入口", r"grafana|Grafana", "存在默认口令与历史任意文件读取漏洞。", "修改默认口令、升级、限制来源。", "CWE-306", "A07"),
    ("backup.zip", "备份压缩包可下载", "高危", "敏感信息泄露", "", "备份文件常含源码与配置，可能直接泄露凭据。", "移出 Web 根目录并做访问审计。", "CWE-538", "A05"),
    ("backup.sql", "数据库备份可下载", "严重", "敏感信息泄露", "", "数据库结构与其他用户数据整体泄露。", "立即删除线上备份文件并排查是否已泄露。", "CWE-538", "A05"),
    ("www.zip", "站点源码压缩包可下载", "高危", "敏感信息泄露", "", "源码泄露便于审计出更多漏洞。", "移出 Web 根目录。", "CWE-538", "A05"),
    ("web.config", "Web.config 配置泄露", "高危", "敏感信息泄露", r"configuration|connectionStrings|appSettings", "常含数据库连接串与密钥。", "禁止配置文件读取，轮换凭据。", "CWE-538", "A05"),
    ("WEB-INF/web.xml", "Java Web 部署描述文件泄露", "中危", "敏感信息泄露", r"web-app|servlet", "泄露内部路由与组件配置。", "禁止 WEB-INF 访问。", "CWE-538", "A05"),
    (".DS_Store", ".DS_Store 文件泄露", "低危", "敏感信息泄露", "", "可枚举目录中的文件名。", "删除并禁止点文件访问。", "CWE-538", "A05"),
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
                title = title + "（存在但受限）"
                confidence = "疑似"
            else:
                confidence = "确认" if (not pat or re.search(pat, body, re.I)) else "疑似"
            yield vuln("RF-PATH-" + key.replace("/", "-").replace(".", "").upper(), title, sev, cat,
                       _host(url), url, desc, f"HTTP {status} | Content-Length: {p.get('length', 0)} | 路径特征: {key}",
                       fix, confidence, cwe, owasp)


def rule_admin_entries(ctx):
    """管理后台暴露（弱口令排查入口，只提示不做爆破）。"""
    pats = [("/admin", "管理后台"), ("/login", "登录入口"), ("/console", "管理控制台"),
            ("/wp-login.php", "WordPress 登录"), ("/administrator", "管理后台"),
            ("/user/login", "用户登录"), ("/auth/login", "认证入口"), ("/vpn", "VPN 入口")]
    for p in ctx["paths"]:
        if p.get("status", 0) != 200:
            continue
        path = urlparse(p.get("url", "")).path.lower()
        for key, name in pats:
            if path.rstrip("/") == key and re.search(r"(password|passwd|登录|username|user[name]?\s*=|type=[\"']?password)", _body(p), re.I):
                yield vuln("RF-ADMIN-01", f"{name}暴露于互联网", "中危", "弱口令/管理入口",
                           _host(p.get("url", "")), p.get("url", ""),
                           "管理/登录入口直接暴露在公网，属于口令账号排查与攻击路径预判的重点对象。",
                           f"HTTP 200 | 页面含口令输入表单 | {key}",
                           "限制来源 IP、启用验证码/失败锁定/MFA，排查弱口令与测试账号。",
                           "疑似", "CWE-307", "A07 身份识别与认证失效")
                break


# =========================================================================== 端口暴露面
def rule_high_risk_ports(ctx):
    from common import HIGH_RISK_PORTS
    for p in ctx["ports"]:
        port = int(p.get("port", 0))
        if port in HIGH_RISK_PORTS:
            host = p.get("host", "")
            yield vuln(f"RF-PORT-{port}", f"高危端口暴露：{port} ({p.get('service','')})",
                       "严重" if port in (2375, 6379, 9200, 27017, 445, 2181, 11211) else "高危",
                       "互联网暴露面", host, f"{host}:{port}",
                       HIGH_RISK_PORTS[port] + "。按暴露面收敛要求，非必要端口应关闭或做来源白名单。",
                       f"TCP {port} 开放 | Banner: {(p.get('banner') or '-')[:160]}",
                       "关闭非必要服务；必须开放的做 ACL 白名单、强口令/认证、补丁与日志审计；数据库/缓存类禁止公网暴露。",
                       "确认", "CWE-1188", "A05 安全配置错误")


def rule_service_banner(ctx):
    for p in ctx["ports"]:
        b = (p.get("banner") or "").lower()
        if not b:
            continue
        if "ssh-" in b and re.search(r"openssh[_-]?([0-7]\.|[0-9]\.[0-9]p?[1-9]?)", b):
            pass
        if re.search(r"(redis_version|elasticsearch|mongodb|memcached|docker|zookeeper|nacos)", b):
            yield vuln("RF-SVC-01", "服务指纹确认未授权访问风险组件", "高危", "未授权访问",
                       p.get("host", ""), f"{p.get('host','')}:{p.get('port','')}",
                       "Banner 明确暴露为缓存/搜索/容器/配置中心类组件，此类组件历史上因未授权访问被大量利用。",
                       f"Banner: {b[:200]}", "开启认证、绑定内网、限制来源并升级至安全版本。",
                       "疑似", "CWE-306", "A01 失效的访问控制")


# =========================================================================== 组件 CVE
def rule_component_cves(ctx):
    for r in ctx["alive"]:
        host = _host(r.get("url", ""))
        for hit in version_hits(r.get("tech", []) or []):
            cve, ver = hit["cve"], hit["version"]
            if hit["confirmed_by_version"]:
                sev, conf = hit["severity"], "确认"
                ev = f"指纹识别 {hit['component']} {ver}，版本命中受影响范围（{hit['affected']}）"
            else:
                sev = "中危" if hit["severity"] in ("严重", "高危") else "低危"
                conf = "疑似"
                ev = f"指纹识别 {hit['component']} {ver or '(版本未暴露)'}；{hit['affected']} 需人工/模板验证"
            yield vuln("RF-CVE-" + re.sub(r"[^A-Za-z0-9]", "", cve)[:24],
                       f"{cve} {hit['component']} 已知高危漏洞" + ("" if conf == "确认" else "（需验证）"),
                       sev, "已知高危漏洞", host, r.get("url", ""), hit["description"], ev,
                       hit["remediation"], conf, "", "A06 自带缺陷和过时的组件", cve,
                       "ReconFlow 指纹版本比对")


# =========================================================================== 传输与证书
def rule_tls(ctx):
    for t in ctx["tls"]:
        host, dl = t.get("host", ""), t.get("days_left")
        if dl is not None and dl < 0:
            yield vuln("RF-TLS-01", "HTTPS 证书已过期", "中危", "传输与证书", host, f"https://{host}",
                       "证书过期会导致客户端告警、降级与中间人风险，属于基础合规问题。",
                       f"证书到期时间 {t.get('not_after')}，已过期 {-dl} 天",
                       "更换有效证书并配置自动续期与到期告警。", "确认", "CWE-295", "A02 加密机制失效")
        elif dl is not None and dl < 30:
            yield vuln("RF-TLS-02", "HTTPS 证书即将过期", "低危", "传输与证书", host, f"https://{host}",
                       "证书剩余有效期不足 30 天。", f"剩余 {dl} 天，到期 {t.get('not_after')}",
                       "尽快续期并开启自动续期。", "确认", "CWE-295", "A02 加密机制失效")
        if t.get("self_signed"):
            yield vuln("RF-TLS-03", "自签名证书", "中危", "传输与证书", host, f"https://{host}",
                       "使用自签名证书，客户端无法验证服务端身份，存在中间人风险。",
                       f"Subject: {t.get('cert_subject')} | Issuer: {t.get('cert_issuer')}",
                       "改用受信任 CA 签发证书。", "确认", "CWE-295", "A02 加密机制失效")
        if t.get("tls_version") in ("TLSv1", "TLSv1.1", "SSLv2", "SSLv3"):
            yield vuln("RF-TLS-04", "启用已废弃的 TLS 协议", "高危", "传输与证书", host, f"https://{host}",
                       "协商到 TLS 1.0/1.1 或 SSL 等已被判定不安全的协议，存在 POODLE/BEAST 类降级攻击风险。",
                       f"协商版本: {t.get('tls_version')}", "禁用 TLS 1.1 及以下，仅保留 TLS 1.2/1.3。",
                       "确认", "CWE-327", "A02 加密机制失效")


def rule_http_only(ctx):
    for r in ctx["alive"]:
        u = r.get("url", "")
        if u.startswith("http://") and r.get("status", 0) < 400:
            yield vuln("RF-TLS-05", "站点仍可通过明文 HTTP 访问", "中危", "传输与证书",
                       _host(u), u, "登录凭据与业务数据可能以明文传输，属于高风险项。",
                       f"HTTP {r.get('status')} 可访问，未强制跳转 HTTPS",
                       "全站 301 跳转 HTTPS 并开启 HSTS。", "确认", "CWE-319", "A02 加密机制失效")


def rule_methods(ctx):
    for r in ctx["alive"]:
        allow = _hdr(r, "allow") or ""
        if r.get("methods_allow"):
            allow = r["methods_allow"]
        if not allow:
            continue
        dangerous = [m for m in ("PUT", "DELETE", "TRACE", "PATCH") if m in allow.upper()]
        if dangerous:
            yield vuln("RF-METHOD-01", "危险 HTTP 方法可用", "高危" if ("PUT" in dangerous or "DELETE" in dangerous) else "中危",
                       "安全配置缺陷", _host(r.get("url", "")), r.get("url", ""),
                       "允许 PUT/DELETE 可能直接上传 Webshell 或删除资源；TRACE 可导致跨站跟踪（XST）。",
                       f"Allow: {allow[:200]}", "禁用不必要的 HTTP 方法，WebDAV 与 TRACE 一律关闭。",
                       "疑似", "CWE-650", "A05 安全配置错误")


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
                yield vuln("RF-DNS-01", f"疑似子域接管（{provider}）", "高危", "子域接管",
                           d.get("host", ""), f"https://{d.get('host','')}",
                           f"CNAME 指向 {provider} 但当前无 A 记录解析，攻击者可能注册同名服务接管该子域。",
                           f"CNAME: {cname} | A: 无",
                           "清理失效 DNS 记录或回收对应云服务资源，建立子域生命周期管理。",
                           "疑似", "CWE-350", "A05 安全配置错误")
                break


def rule_wildcard(ctx):
    if ctx.get("wildcard"):
        yield vuln("RF-DNS-02", "DNS 泛解析开启", "低危", "域名与解析", ctx["root"], ctx["root"],
                   "泛解析会放大子域枚举误报，也常被用于钓鱼子域与绕过域名白名单。",
                   "随机子域可正常解析", "收敛泛解析范围，对关键业务使用精确记录并做监控。",
                   "确认", "CWE-350", "A05 安全配置错误")


def rule_axfr(ctx):
    if ctx.get("axfr"):
        yield vuln("RF-DNS-03", "DNS 域传送（AXFR）未限制", "高危", "域名与解析", ctx["root"], ctx["root"],
                   "DNS 服务器允许任意来源执行域传送，可一次性获取全部子域与内部主机名。",
                   f"AXFR 成功，NS: {ctx.get('axfr')}",
                   "限制 allow-transfer 到指定从服务器，禁用公网 AXFR。", "确认", "CWE-200", "A05 安全配置错误")


# =========================================================================== 汇总
def evaluate(ctx: dict) -> list:
    """执行全部规则，返回去重后的漏洞列表。"""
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
            out.append(vuln("RF-ENGINE-ERR", f"规则 {name} 执行异常", "信息", "安全配置缺陷",
                            ctx["root"], "", str(e), "", "检查引擎日志", "疑似"))
    out.sort(key=lambda x: (-SEV_ORDER.get(x["severity"], 0), x["rule"]))
    return out


def summarize(vulns: list) -> dict:
    s = {k: 0 for k in SEV_ORDER}
    for v in vulns:
        s[v["severity"]] = s.get(v["severity"], 0) + 1
    return s
