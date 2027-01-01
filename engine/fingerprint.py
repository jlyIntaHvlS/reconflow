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
    ("nginx", "Web服务器", "server", r"nginx/?([\d.]+)?", 1),
    ("Apache HTTP Server", "Web服务器", "server", r"Apache/?([\d.]+)?", 1),
    ("Microsoft-IIS", "Web服务器", "server", r"Microsoft-IIS/([\d.]+)", 1),
    ("OpenResty", "Web服务器", "server", r"openresty/?([\d.]+)?", 1),
    ("Tomcat", "中间件", "server", r"Apache-Coyote|Apache Tomcat/?([\d.]+)?", 1),
    ("Jetty", "中间件", "server", r"Jetty/?\(?([\d.]+)?", 1),
    ("WebLogic", "中间件", "server", r"WebLogic|Oracle-Application-Server", None),
    ("JBoss/WildFly", "中间件", "server", r"JBoss|WildFly|Undertow", None),
    ("IIS ASP.NET", "开发框架", "x-powered-by", r"ASP\.NET", None),
    ("PHP", "开发语言", "x-powered-by", r"PHP/?([\d.]+)?", 1),
    ("Express/Node.js", "开发框架", "x-powered-by", r"Express", None),
    ("ThinkPHP", "开发框架", "x-powered-by", r"ThinkPHP", None),
    ("Spring Boot", "开发框架", "body", r"Whitelabel Error Page|spring\.boot|SpringBoot", None),
    ("Joomla", "CMS", "body", r"/media/jui/js/|Joomla!", None),
    ("WordPress", "CMS", "body", r"wp-content|wp-includes|wordpress", None),
    ("Drupal", "CMS", "body", r"Drupal\.settings|sites/all/themes|/core/misc/drupal\.js", None),
    ("Discuz!", "CMS", "body", r"discuz|Powered by Discuz", None),
    ("Dedecms", "CMS", "body", r"DedeCMS|/dede/", None),
    ("Jenkins", "CI/CD", "body", r"Jenkins|/jenkins/|hudson", None),
    ("GitLab", "代码托管", "body", r"GitLab|/assets/gitlab", None),
    ("Grafana", "监控", "body", r"grafana|Grafana", None),
    ("Kibana", "监控", "body", r"kibana|Kibana", None),
    ("Swagger UI", "API文档", "body", r"swagger-ui|Swagger UI|swagger\.json", None),
    ("phpMyAdmin", "数据库管理", "body", r"phpMyAdmin|pma_|PMA_", None),
    ("Spring Cloud Gateway", "网关", "server", r"spring|gateway", None),
    ("Vue.js", "前端框架", "body", r"vue\.js|vue\.runtime|__NUXT__|id=\"app\"", None),
    ("React", "前端框架", "body", r"react\.production|react-dom|__REACT", None),
    ("jQuery", "前端框架", "body", r"jquery[.-]?(\d+\.[\d.]+)?", 1),
    ("Bootstrap", "前端框架", "body", r"bootstrap[.-]?([\d.]+)?", 1),
    ("Cloudflare", "CDN/WAF", "server", r"cloudflare", None),
    ("Akamai", "CDN/WAF", "server", r"AkamaiGHost", None),
    ("阿里云 CDN", "CDN/WAF", "server", r"Tengine|AliyunOSS", None),
    ("腾讯云 CDN", "CDN/WAF", "server", r"CDN|tencent", None),
    ("F5 BIG-IP", "负载均衡", "cookie", r"BIGipServer|F5", None),
    ("Shiro", "认证框架", "cookie", r"rememberMe=deleteMe", None),
    ("Laravel", "开发框架", "cookie", r"laravel_session|XSRF-TOKEN", None),
    ("Django", "开发框架", "cookie", r"csrftoken|django", None),
    ("Struts2", "开发框架", "body", r"struts|Struts2|\.action\b", None),
    ("Confluence", "协作平台", "body", r"Confluence|atlassian", None),
    ("Exchange/OWA", "邮件系统", "body", r"Outlook Web App|/owa/|Exchange", None),
    ("泛微 OA", "OA 系统", "body", r"weaver|泛微|e-cology", None),
    ("致远 OA", "OA 系统", "body", r"seeyon|致远|/seeyon/", None),
    ("用友 NC/U8", "ERP", "body", r"yonyou|用友|/nc/", None),
    ("Nacos", "配置中心", "body", r"Nacos|nacos", None),
    ("Druid", "连接池监控", "body", r"Druid Stat Index|druid/index", None),
    ("Solr", "搜索引擎", "body", r"Apache Solr|solr/", None),
    ("Elasticsearch", "搜索引擎", "body", r"elasticsearch|\"cluster_name\"", None),
    ("MinIO", "对象存储", "body", r"MinIO|minio", None),
    ("Tomcat Manager", "管理后台", "body", r"Tomcat Manager|/manager/html", None),
]

CDN_HINTS = ["cloudflare", "akamai", "fastly", "cdn", "tengine", "incapsula", "sucuri",
             "alibaba", "tencent", "qingcloud", "wangsu", "chinacache", "awscloudfront"]


def detect(resp: dict) -> list:
    """从一次 HTTP 响应中识别指纹，返回 [{name, version, category}]。"""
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
     "Apache HTTP Server 2.4.49/2.4.50 存在路径穿越与 CGI 远程代码执行，是常见高频打点目标。",
     "升级至 2.4.51 及以上，关闭不必要 CGI 模块，检查 require all denied 配置。",
     {"2.4.49", "2.4.50"}),
    ("nginx", "CVE-2019-20372", "高危", "1.17.x 以下多版本",
     "nginx 特定版本存在 HTTP/2 或 resolver 相关漏洞及已知解析缺陷，需结合版本确认。",
     "升级到最新稳定版，隐藏版本号（server_tokens off）。", set()),
    ("Microsoft-IIS", "CVE-2021-31166", "严重", "IIS 10.0 特定版本",
     "HTTP 协议栈远程代码执行漏洞，未打补丁的 Windows Server 可被直接打穿。",
     "安装微软对应月度安全更新，限制对外暴露面。", set()),
    ("PHP", "PHP 生命周期终止", "高危", "5.x / 7.0-7.4 已 EOL",
     "识别到已停止安全维护的 PHP 版本，存在大量未修复已知漏洞。",
     "升级至受支持的 PHP 8.1+ 分支，并同步升级依赖组件。",
     {"5.2", "5.3", "5.4", "5.5", "5.6", "7.0", "7.1", "7.2", "7.3", "7.4"}),
    ("Spring Boot", "CVE-2022-22965 (Spring4Shell)", "严重", "Spring Framework 5.3.x/5.2.x",
     "Spring4Shell / Spring Cloud Function SpEL RCE 需结合 JDK9+ 与具体版本验证。",
     "升级 Spring Framework 5.3.18+/5.2.20+，检查 actuator 暴露情况。", set()),
    ("Struts2", "CVE-2017-5638 / S2-045 系列", "严重", "Struts 2.3.x / 2.5.x",
     "Struts2 OGNL 表达式注入历史上多次出现远程代码执行，是常见高频利用点。",
     "升级至最新 Struts 2.5.x 安全版本，部署 WAF 虚拟补丁。", set()),
    ("ThinkPHP", "ThinkPHP 5.x RCE 系列", "严重", "5.0.x / 5.1.x",
     "ThinkPHP 5.x 存在多处 invokefunction 远程代码执行利用链。",
     "升级至官方安全版本，禁用危险方法调用，增加 WAF 规则。", set()),
    ("WebLogic", "CVE-2020-14882 / T3 反序列化系列", "严重", "10.3.6 / 12.x",
     "WebLogic 控制台未授权绕过 + T3/IIOP 反序列化 RCE，是重点目标。",
     "安装最新 PSU 补丁，禁用 T3 协议或限制访问来源，收敛 console 暴露。", set()),
    ("JBoss/WildFly", "CVE-2017-12149 反序列化", "严重", "JBoss AS 5.x/6.x",
     "JBoss HttpInvoker 反序列化导致远程代码执行。",
     "删除 http-invoker.sar，升级至受支持版本。", set()),
    ("Jenkins", "CVE-2024-23897 任意文件读取", "高危", "Jenkins < 2.442 / LTS < 2.426.3",
     "Jenkins CLI 任意文件读取可导致凭据泄露与 RCE 链。",
     "升级 Jenkins 至修复版本，禁用 CLI 与匿名访问。", set()),
    ("Jenkins", "未授权访问 / 脚本控制台", "严重", "全版本（配置问题）",
     "Jenkins 未开启认证时可直接执行 Groovy 脚本获取服务器权限。",
     "启用安全域与授权策略，禁止匿名访问，收敛到内网。", set()),
    ("Confluence", "CVE-2022-26134 OGNL RCE", "严重", "Confluence Server/DC 特定版本",
     "OGNL 注入远程代码执行，是常见 0day 利用点。",
     "升级至官方修复版本，限制 / 路径访问。", set()),
    ("Exchange/OWA", "CVE-2021-26855 ProxyLogon 系列", "严重", "Exchange 2013/2016/2019",
     "ProxyLogon SSRF + 任意文件写入可导致邮件服务器完全失陷。",
     "安装微软应急补丁，排查 IOC，限制 OWA 对外暴露。", set()),
    ("泛微 OA", "泛微 E-Cology 历史 RCE/SQL 注入系列", "高危", "多个版本",
     "泛微 OA 存在多个历史高危漏洞与默认接口未授权访问，是重点排查对象。",
     "升级至官方最新补丁版本，收敛 /weaver 相关接口。", set()),
    ("致远 OA", "致远 OA 任意文件上传 / 反序列化", "高危", "多个版本",
     "致远 OA 历史存在未授权文件上传与反序列化利用链。",
     "安装官方安全补丁，限制后台与 /seeyon 接口访问来源。", set()),
    ("用友 NC/U8", "用友 NC 反序列化 / SQL 注入", "高危", "NC 6.x 等",
     "用友 NC 历史存在反序列化与任意文件读取漏洞。",
     "升级补丁，关闭外网直接访问，做接口鉴权。", set()),
    ("phpMyAdmin", "phpMyAdmin 历史漏洞与弱口令", "高危", "旧版本",
     "phpMyAdmin 暴露在公网时，弱口令或历史漏洞可直接导致数据库失陷。",
     "限制来源 IP、改名隐藏入口、升级版本，禁止 root 远程登录。", set()),
    ("Elasticsearch", "未授权访问 / 历史 RCE", "严重", "1.x/6.x 等",
     "Elasticsearch 未授权可读写全量索引数据，旧版本存在 Groovy/MVEL RCE。",
     "开启 xpack 认证与网络隔离，禁止公网 9200 暴露。", set()),
    ("Redis", "Redis 未授权访问", "严重", "全版本（配置问题）",
     "Redis 未授权可写入 SSH 公钥、计划任务或主从复制 getshell。",
     "设置 requirepass、bind 内网、rename-command 禁用 CONFIG，禁止公网暴露。", set()),
    ("GitLab", "CVE-2021-22205 ExifTool RCE", "严重", "11.9 - 13.x",
     "GitLab 未授权上传图片触发 ExifTool 命令执行。",
     "升级至修复版本，限制注册与上传。", set()),
    ("Shiro", "CVE-2016-4437 Shiro 反序列化", "严重", "Shiro <= 1.2.4",
     "rememberMe 硬编码密钥导致反序列化远程代码执行。",
     "升级 Shiro 1.2.5+ 并更换随机密钥。", set()),
    ("Tomcat", "CVE-2017-12615 / PUT 上传", "高危", "Tomcat 7.0.0-7.0.79",
     "readonly=false 时可通过 PUT 上传 JSP getshell；manager 后台弱口令亦为高频入口。",
     "升级版本、设置 readonly=true、删除或限制 manager 应用。", set()),
    ("Nacos", "CVE-2021-29441 未授权", "高危", "Nacos <= 2.0.0-ALPHA.1",
     "Nacos 未授权可读取配置、添加用户，导致凭据泄露。",
     "开启鉴权（nacos.core.auth.enabled=true），更换默认密钥，收敛端口。", set()),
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
    """根据指纹版本给出「疑似」CVE 提示。"""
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
