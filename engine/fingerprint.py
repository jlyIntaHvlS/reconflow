#!/usr/bin/env python3
"""Web 指纹识别与组件→已知漏洞（CVE）映射。

指纹来源：常见响应头 / Cookie / HTML 特征 / 特定路径回显（Wappalyzer 思路的轻量实现）。
CVE 映射只做「版本疑似」提示，必须人工/模板验证后才算确认漏洞。
"""
from __future__ import annotations

import base64
import re

from fix_en import fix_en

# (组件, 分类, 匹配位置, 正则, 版本捕获组序号或 None)
FP = [
    ("nginx", "Web server", "server", r"nginx/?([\d.]+)?", 1),
    ("Apache HTTP Server", "Web server", "server", r"Apache/?([\d.]+)?", 1),
    ("Microsoft-IIS", "Web server", "server", r"Microsoft-IIS/([\d.]+)", 1),
    ("OpenResty", "Web server", "server", r"openresty/?([\d.]+)?", 1),
    ("Tomcat", "Middleware", "server", r"Apache-Coyote|Apache Tomcat/?([\d.]+)?", 1),
    ("Jetty", "Middleware", "server", r"Jetty/?\(?([\d.]+)?", 1),
    ("WebLogic", "Middleware", "server", r"WebLogic|Oracle-Application-Server", None),
    ("JBoss/WildFly", "Middleware", "server", r"JBoss|WildFly|Undertow", None),
    ("IIS ASP.NET", "Development framework", "x-powered-by", r"ASP\.NET", None),
    ("PHP", "Development language", "x-powered-by", r"PHP/?([\d.]+)?", 1),
    ("Express/Node.js", "Development framework", "x-powered-by", r"Express", None),
    ("ThinkPHP", "Development framework", "x-powered-by", r"ThinkPHP", None),
    ("Spring Boot", "Development framework", "body", r"Whitelabel Error Page|spring\.boot|SpringBoot", None),
    ("Joomla", "CMS", "body", r"/media/jui/js/|Joomla!", None),
    ("WordPress", "CMS", "body", r"wp-content|wp-includes|wordpress", None),
    ("Drupal", "CMS", "body", r"Drupal\.settings|sites/all/themes|/core/misc/drupal\.js", None),
    ("Discuz!", "CMS", "body", r"discuz|Powered by Discuz", None),
    ("Dedecms", "CMS", "body", r"DedeCMS|/dede/", None),
    ("Jenkins", "CI/CD", "body", r"Jenkins|/jenkins/|hudson", None),
    ("GitLab", "Code hosting", "body", r"GitLab|/assets/gitlab", None),
    ("Grafana", "Monitoring", "body", r"grafana|Grafana", None),
    ("Kibana", "Monitoring", "body", r"kibana|Kibana", None),
    ("Swagger UI", "API documentation", "body", r"swagger-ui|Swagger UI|swagger\.json", None),
    ("phpMyAdmin", "Database management", "body", r"phpMyAdmin|pma_|PMA_", None),
    ("Spring Cloud Gateway", "Gateway", "server", r"spring|gateway", None),
    ("Vue.js", "Frontend framework", "body", r"vue\.js|vue\.runtime|__NUXT__|id=\"app\"", None),
    ("React", "Frontend framework", "body", r"react\.production|react-dom|__REACT", None),
    ("jQuery", "Frontend framework", "body", r"jquery[.-]?(\d+\.[\d.]+)?", 1),
    ("Bootstrap", "Frontend framework", "body", r"bootstrap[.-]?([\d.]+)?", 1),
    ("Cloudflare", "CDN/WAF", "server", r"cloudflare", None),
    ("Akamai", "CDN/WAF", "server", r"AkamaiGHost", None),
    ("Alibaba Cloud CDN", "CDN/WAF", "server", r"Tengine|AliyunOSS", None),
    ("Tencent Cloud CDN", "CDN/WAF", "server", r"CDN|tencent", None),
    ("F5 BIG-IP", "Load Balancer", "cookie", r"BIGipServer|F5", None),
    ("Shiro", "Authentication Framework", "cookie", r"rememberMe=deleteMe", None),
    ("Laravel", "Development framework", "cookie", r"laravel_session|XSRF-TOKEN", None),
    ("Django", "Development framework", "cookie", r"csrftoken|django", None),
    ("Struts2", "Development framework", "body", r"struts|Struts2|\.action\b", None),
    ("Confluence", "Collaboration Platform", "body", r"Confluence|atlassian", None),
    ("Exchange/OWA", "Email System", "body", r"Outlook Web App|/owa/|Exchange", None),
    ("Weaver OA", "OA System", "body", r"weaver|泛微|e-cology", None),
    ("Seeyon OA", "OA System", "body", r"seeyon|致远|/seeyon/", None),
    ("Yonyou NC/U8", "ERP", "body", r"yonyou|用友|/nc/", None),
    ("Nacos", "Configuration Center", "body", r"Nacos|nacos", None),
    ("Druid", "Connection Pool Monitoring", "body", r"Druid Stat Index|druid/index", None),
    ("Solr", "Search Engine", "body", r"Apache Solr|solr/", None),
    ("Elasticsearch", "Search Engine", "body", r"elasticsearch|\"cluster_name\"", None),
    ("MinIO", "Object Storage", "body", r"MinIO|minio", None),
    ("Tomcat Manager", "Admin Console", "body", r"Tomcat Manager|/manager/html", None),
]

CDN_HINTS = ["cloudflare", "akamai", "fastly", "cdn", "tengine", "incapsula", "sucuri",
             "alibaba", "tencent", "qingcloud", "wangsu", "chinacache", "awscloudfront"]


def detect(resp: dict) -> list:
    """Identify fingerprints from a single HTTP response and return [{name, version, category}]."""
    headers = resp.get("headers", {}) or {}
    body = (resp.get("body", "") or "")[:120000]
    title = resp.get("title", "") or ""
    text = body + " " + title
    server = headers.get("server", "")
    xpb = headers.get("x-powered-by", "")
    cookie = headers.get("set-cookie", "")
    where = {"server": server, "x-powered-by": xpb, "cookie": cookie, "body": text,
             "title": title, "headers": " ".join(f"{k}:{v}" for k, v in headers.items())}
    found, seen = [], set()
    for name, category, loc, pattern, vgroup in FP:
        try:
            m = re.search(pattern, where.get(loc, ""), re.I)
        except re.error:
            continue
        if not m or name in seen:
            continue
        seen.add(name)
        version = ""
        if vgroup and m.lastindex and m.lastindex >= vgroup:
            try:
                version = (m.group(vgroup) or "").strip(" ./")
            except Exception:
                pass
        found.append({"name": name, "version": version, "category": category})
    return found


# 组件版本→已知高危漏洞（重点关注的 Nday / 1day）
# 结构: 组件名: [(cve, 标题, 严重性, 受影响版本判断函数说明, 描述, 修复建议)]
COMPONENT_CVES = [
    ("Apache HTTP Server", "CVE-2021-41773", "严重", "2.4.49/2.4.50",
     "Apache HTTP Server 2.4.49/2.4.50 has path traversal and CGI remote code execution vulnerabilities and is a common high-frequency initial access target.",
     "Upgrade to 2.4.51 or later, disable unnecessary CGI modules, and check the require all denied configuration.",
     {"2.4.49", "2.4.50"}),
    ("nginx", "CVE-2019-20372", "高危", "Multiple versions below 1.17.x",
     "Certain nginx versions have HTTP/2 or resolver-related vulnerabilities and known parsing flaws; confirm based on the version.",
     "Upgrade to the latest stable release and hide the version number (server_tokens off).", set()),
    ("Microsoft-IIS", "CVE-2021-31166", "严重", "Certain IIS 10.0 versions",
     "HTTP protocol stack RCE vulnerability; unpatched Windows Server can be directly compromised.",
     "Install the corresponding Microsoft monthly security updates and limit external exposure.", set()),
    ("PHP", "PHP End of Life", "高危", "5.x / 7.0-7.4 are EOL",
     "Detected a PHP version no longer receiving security maintenance, with many unpatched known vulnerabilities.",
     "Upgrade to a supported PHP 8.1+ branch and update dependent components accordingly.",
     {"5.2", "5.3", "5.4", "5.5", "5.6", "7.0", "7.1", "7.2", "7.3", "7.4"}),
    ("Spring Boot", "CVE-2022-22965 (Spring4Shell)", "严重", "Spring Framework 5.3.x/5.2.x",
     "Spring4Shell / Spring Cloud Function SpEL RCE must be verified against JDK9+ and the specific version.",
     "Upgrade Spring Framework to 5.3.18+/5.2.20+ and check actuator exposure.", set()),
    ("Struts2", "CVE-2017-5638 / S2-045 series", "严重", "Struts 2.3.x / 2.5.x",
     "Struts2 OGNL expression injection has repeatedly led to remote code execution and is a common high-frequency exploitation point.",
     "Upgrade to the latest secure Struts 2.5.x release and deploy WAF virtual patches.", set()),
    ("ThinkPHP", "ThinkPHP 5.x RCE series", "严重", "5.0.x / 5.1.x",
     "ThinkPHP 5.x has multiple invokefunction remote code execution exploit chains.",
     "Upgrade to the official secure version, disable dangerous method calls, and add WAF rules.", set()),
    ("WebLogic", "CVE-2020-14882 / T3 deserialization series", "严重", "10.3.6 / 12.x",
     "WebLogic console unauthenticated bypass + T3/IIOP deserialization RCE; a key target.",
     "Install the latest PSU patch, disable the T3 protocol or restrict access sources, and reduce console exposure.", set()),
    ("JBoss/WildFly", "CVE-2017-12149 deserialization", "严重", "JBoss AS 5.x/6.x",
     "JBoss HttpInvoker deserialization leads to remote code execution.",
     "Remove http-invoker.sar and upgrade to a supported version.", set()),
    ("Jenkins", "CVE-2024-23897 arbitrary file read", "高危", "Jenkins < 2.442 / LTS < 2.426.3",
     "Jenkins CLI arbitrary file read can lead to credential leakage and an RCE chain.",
     "Upgrade Jenkins to a fixed version and disable CLI and anonymous access.", set()),
    ("Jenkins", "Unauthorized access / Script Console", "严重", "All versions (configuration issue)",
     "When authentication is not enabled, Jenkins allows direct execution of Groovy scripts to gain server access.",
     "Enable security realms and authorization policies, prohibit anonymous access, and restrict to the internal network.", set()),
    ("Confluence", "CVE-2022-26134 OGNL RCE", "严重", "Specific Confluence Server/DC versions",
     "OGNL injection remote code execution, a common 0day exploitation point.",
     "Upgrade to the official fixed version and restrict access to the / path.", set()),
    ("Exchange/OWA", "CVE-2021-26855 ProxyLogon series", "严重", "Exchange 2013/2016/2019",
     "ProxyLogon SSRF + arbitrary file write can lead to full compromise of the mail server.",
     "Install Microsoft emergency patches, check for IOCs, and limit external exposure of OWA.", set()),
    ("Weaver OA", "Weaver E-Cology historical RCE/SQL injection series", "高危", "Multiple versions",
     "Weaver OA has multiple historical high-risk vulnerabilities and unauthorized access to default interfaces; it is a key inspection target.",
     "Upgrade to the latest official patch version and restrict /weaver-related interfaces.", set()),
    ("Seeyon OA", "Seeyon OA arbitrary file upload / deserialization", "高危", "Multiple versions",
     "Seeyon OA historically has unauthorized file upload and deserialization exploitation chains.",
     "Install official security patches and restrict access sources to the admin backend and /seeyon interfaces.", set()),
    ("Yonyou NC/U8", "Yonyou NC deserialization / SQL injection", "高危", "NC 6.x, etc.",
     "Yonyou NC historically has deserialization and arbitrary file read vulnerabilities.",
     "Apply patches, disable direct external access, and implement interface authentication.", set()),
    ("phpMyAdmin", "phpMyAdmin historical vulnerabilities and weak passwords", "高危", "Old versions",
     "When phpMyAdmin is exposed to the public internet, weak passwords or historical vulnerabilities can directly lead to database compromise.",
     "Restrict source IPs, rename to hide the entry point, upgrade the version, and prohibit remote root login.", set()),
    ("Elasticsearch", "Unauthorized access / historical RCE", "严重", "1.x/6.x, etc.",
     "Unauthorized Elasticsearch access allows reading and writing all index data; old versions have Groovy/MVEL RCE.",
     "Enable xpack authentication and network isolation, and prohibit public exposure of port 9200.", set()),
    ("Redis", "Redis unauthorized access", "严重", "All versions (configuration issue)",
     "Unauthorized Redis access can write SSH public keys, scheduled tasks, or use master-slave replication to get a shell.",
     "Set requirepass, bind to the internal network, use rename-command to disable CONFIG, and prohibit public exposure.", set()),
    ("GitLab", "CVE-2021-22205 ExifTool RCE", "严重", "11.9 - 13.x",
     "Unauthorized image upload in GitLab triggers ExifTool command execution.",
     "Upgrade to a fixed version and restrict registration and uploads.", set()),
    ("Shiro", "CVE-2016-4437 Shiro deserialization", "严重", "Shiro <= 1.2.4",
     "Hardcoded rememberMe key leads to deserialization RCE.",
     "Upgrade Shiro to 1.2.5+ and replace it with a random key.", set()),
    ("Tomcat", "CVE-2017-12615 / PUT upload", "高危", "Tomcat 7.0.0-7.0.79",
     "When readonly=false, JSP can be uploaded via PUT to get a shell; weak manager credentials are also a common entry point.",
     "Upgrade, set readonly=true, and remove or restrict the manager app.", set()),
    ("Nacos", "CVE-2021-29441 unauthorized access", "高危", "Nacos <= 2.0.0-ALPHA.1",
     "Unauthorized Nacos access can read configs and add users, leading to credential leakage.",
     "Enable authentication (nacos.core.auth.enabled=true), replace the default key, and restrict ports.", set()),
]


def favicon_hash(data: bytes) -> int:
    """Shodan 兼容 favicon hash：murmur3_32_signed(base64(icon))。

    用于把不同站点按 favicon 归并（同一套系统/SaaS 常复用相同图标），
    也可与公开的 Shodan favicon hash 情报比对。失败回退 -1。
    """
    if not data:
        return -1
    b64 = base64.b64encode(data)
    c1, c2, h1 = 0xCC9E2D51, 0x1B873593, 0
    length = len(b64)
    rounded = length & 0xFFFFFFFC
    for i in range(0, rounded, 4):
        k1 = b64[i] | (b64[i + 1] << 8) | (b64[i + 2] << 16) | (b64[i + 3] << 24)
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xE6546B64) & 0xFFFFFFFF
    k1 = 0
    tail = length & 3
    if tail == 3:
        k1 ^= b64[rounded + 2] << 16
    if tail >= 2:
        k1 ^= b64[rounded + 1] << 8
    if tail >= 1:
        k1 ^= b64[rounded]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85EBCA6B) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xC2B2AE35) & 0xFFFFFFFF
    h1 ^= h1 >> 16
    return h1 if h1 < 0x80000000 else h1 - 0x100000000


def version_hits(fps: list) -> list:
    """Give a 'suspected' CVE hint based on the fingerprint version."""
    out = []
    def _has_prefix(value, prefix):
        # 2.1 只匹配 2.1 或 2.1.x，不能误命中 2.10
        return value == prefix or value.startswith(prefix + ".")

    for fp in fps:
        name, ver = fp.get("name", ""), (fp.get("version") or "")
        for comp, cve, sev, affected, desc, fix, vset in COMPONENT_CVES:
            if comp != name:
                continue
            hit = bool(vset) and any(_has_prefix(ver, v) for v in vset) if ver else False
            out.append({
                "component": name, "version": ver, "cve": cve, "severity": sev,
                "affected": affected, "description": desc, "remediation": fix,
                "remediation_en": fix_en(fix),
                "confirmed_by_version": hit,
            })
    return out
