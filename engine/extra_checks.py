#!/usr/bin/env python3
"""Extra pure-Python security checks: CORS misconfiguration, open redirect, opt-in default-credential probe.

All checks are polite: small target lists, few requests each, rate limited through common.RateLimiter.
"""
from __future__ import annotations

import urllib.parse

try:
    from common import RateLimiter, http_fetch, parallel
except Exception:  # tests path
    from engine.common import RateLimiter, http_fetch, parallel


def _headers(resp):
    h = resp.get("headers") or {}
    if isinstance(h, dict):
        return {str(k).lower(): str(v) for k, v in h.items()}
    return {}


def check_cors(urls, timeout=6, rps=6):
    """Origin reflection with credentials / wildcard + credentials -> CORS misconfiguration."""
    url = urls[:8]
    if not url:
        return []
    lim = RateLimiter(rps)
    out = []

    def job(u):
        return http_fetch(u, timeout=timeout, headers={"Origin": "https://evil.example"}, follow=False)

    for u, r in parallel(job, url, workers=4, limiter=lim):
        if not isinstance(r, dict) or r.get("error"):
            continue
        h = _headers(r)
        acao = h.get("access-control-allow-origin", "").strip().lower()
        cred = h.get("access-control-allow-credentials", "").strip().lower() == "true"
        if acao == "https://evil.example" or (acao == "*" and cred):
            out.append({
                "rule": "RF-CORS-01", "title": "CORS 配置允许任意来源" + ("且带凭据" if cred else ""),
                "severity": "中危", "category": "Web 配置缺陷",
                "asset": urllib.parse.urlparse(u).hostname or u, "url": u,
                "description": "响应把请求的任意 Origin 原样写回 Access-Control-Allow-Origin"
                               + ("，同时允许携带凭据，任意站点可读取登录态响应。" if cred else "，可被第三方站点跨域读取。"),
                "evidence": f"Origin: https://evil.example -> ACAO={acao}; ACAC={h.get('access-control-allow-credentials','')}",
                "remediation": "使用严格的源白名单，禁止 * 与任意反射；允许凭据时不得使用通配符。",
                "remediation_en": "Use a strict origin allowlist; never allow * or reflect arbitrary origins, and never combine wildcards with credentials.",
                "confidence": "确认", "cwe": "CWE-942", "owasp": "A05 安全配置错误",
                "cve": "", "cvss": 5.3, "source": "Python 内置检查",
            })
    return out


def check_open_redirect(urls, timeout=6, rps=4):
    """Append common redirect parameters pointing to an external host and see if Location follows."""
    url = urls[:4]
    if not url:
        return []
    lim = RateLimiter(rps)
    out = []
    marker = "https://evil.example"

    def job(u):
        q = urllib.parse.urlencode({"next": marker, "redirect": marker, "url": marker})
        sep = "&" if "?" in u else "?"
        return http_fetch(f"{u}{sep}{q}", timeout=timeout, follow=False)

    for u, r in parallel(job, url, workers=3, limiter=lim):
        if not isinstance(r, dict) or r.get("error"):
            continue
        h = _headers(r)
        loc = h.get("location", "")
        if int(r.get("status", 0) or 0) in (301, 302, 303, 307, 308) and "evil.example" in loc:
            out.append({
                "rule": "RF-OR-01", "title": "开放重定向（Open Redirect）", "severity": "低危",
                "category": "Web 配置缺陷",
                "asset": urllib.parse.urlparse(u).hostname or u, "url": u,
                "description": "next/redirect/url 参数可把用户跳转到任意外部站点，常被钓鱼与 OAuth 跳板利用。",
                "evidence": f"GET next/redirect/url=https://evil.example -> {r.get('status')} Location: {loc}",
                "remediation": "跳转目标只允许站内相对路径或严格白名单域名。",
                "remediation_en": "Only allow relative paths or a strict allowlist of hosts as redirect targets.",
                "confidence": "确认", "cwe": "CWE-601", "owasp": "A01 失效的访问控制",
                "cve": "", "cvss": 4.3, "source": "Python 内置检查",
            })
    return out


def check_default_creds(bases, timeout=6):
    """Opt-in default credential probe (feature switch `creds`). Uses async_scan.default_cred_probe (<=1 rps)."""
    bases = bases[:4]
    if not bases:
        return []
    try:
        import asyncio
        import async_scan
        hits = asyncio.run(async_scan.default_cred_probe(bases, timeout=timeout))
    except Exception:
        return []
    out = []
    for h in hits:
        out.append({
            "rule": "RF-CRED-01", "title": f"后台存在默认口令（{h.get('username')} / {h.get('password')}）",
            "severity": "严重", "category": "弱口令",
            "asset": urllib.parse.urlparse(h["url"]).hostname or h["url"], "url": h["url"],
            "description": "常见后台入口可使用默认弱口令直接登录，攻击者可直接接管管理功能。",
            "evidence": f"POST {h['url']} username={h.get('username')} password={h.get('password')} -> {h.get('note','')}",
            "remediation": "立即修改默认口令并启用强口令与失败锁定/MFA，限制后台来源 IP。",
            "remediation_en": "Change the default password now; enforce strong passwords, lockout/MFA and restrict admin sources.",
            "confidence": "确认", "cwe": "CWE-1392", "owasp": "A07 身份识别和认证失败",
            "cve": "", "cvss": 9.0, "source": "Python 内置检查（默认口令探测，限速 1req/s）",
        })
    return out


def check_cookie_flags(urls, timeout=6, rps=6):
    """ZAP passive-rule idea: Set-Cookie without HttpOnly / Secure (on https) / SameSite.  Low severity."""
    url = urls[:6]
    if not url:
        return []
    lim = RateLimiter(rps)
    out = []

    def job(u):
        return http_fetch(u, timeout=timeout, follow=False)

    seen_hosts = set()
    for u, r in parallel(job, url, workers=4, limiter=lim):
        if not isinstance(r, dict) or r.get("error"):
            continue
        h = _headers(r)
        raw = h.get("set-cookie", "")
        if not raw:
            continue
        host = urllib.parse.urlsplit(u).hostname or u
        if host in seen_hosts:
            continue
        lc = raw.lower()
        missing = []
        if "httponly" not in lc:
            missing.append("HttpOnly")
        if u.startswith("https://") and "; secure" not in lc and not lc.startswith("secure"):
            missing.append("Secure")
        if "samesite" not in lc:
            missing.append("SameSite")
        if not missing:
            continue
        seen_hosts.add(host)
        cname = raw.split("=", 1)[0].strip()[:40]
        out.append({
            "rule": "RF-COOKIE-01", "title": f"Cookie 缺少安全属性：{', '.join(missing)}", "severity": "低危",
            "category": "Cookie 安全配置", "asset": host, "url": u,
            "description": f"响应下发的 Cookie（{cname}）缺少 {', '.join(missing)} 属性，可能被脚本读取、明文传输或跨站发送。",
            "evidence": f"Set-Cookie: {cname}=*** (missing {', '.join(missing)})",
            "remediation": "为会话 Cookie 加上 HttpOnly、Secure 与 SameSite=Lax/Strict，并避免在 Cookie 中存放敏感信息。",
            "remediation_en": "Set HttpOnly, Secure and SameSite=Lax/Strict on session cookies; do not store sensitive data in cookies.",
            "confidence": "确认", "cwe": "CWE-614", "owasp": "A05 安全配置错误",
            "cve": "", "cvss": 3.1, "source": "Python 扩展检查（ZAP 被动规则思路）",
        })
    return out
