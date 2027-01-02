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
                "rule": "RF-CORS-01", "title": "CORS configuration allows any origin" + ("and with credentials" if cred else ""),
                "severity": "中危", "category": "Web configuration flaw",
                "asset": urllib.parse.urlparse(u).hostname or u, "url": u,
                "description": "The response echoes any request Origin verbatim into Access-Control-Allow-Origin"
                               + (", while allowing credentials, so any site can read authenticated responses." if cred else ", can be read cross-origin by third-party sites."),
                "evidence": f"Origin: https://evil.example -> ACAO={acao}; ACAC={h.get('access-control-allow-credentials','')}",
                "remediation": "Use a strict origin whitelist; disallow * and arbitrary reflection; never use wildcards when credentials are allowed.",
                "remediation_en": "Use a strict origin allowlist; never allow * or reflect arbitrary origins, and never combine wildcards with credentials.",
                "confidence": "确认", "cwe": "CWE-942", "owasp": "A05 Security Misconfiguration",
                "cve": "", "cvss": 5.3, "source": "Python built-in check",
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
                "rule": "RF-OR-01", "title": "Open Redirect", "severity": "低危",
                "category": "Web configuration flaw",
                "asset": urllib.parse.urlparse(u).hostname or u, "url": u,
                "description": "next/redirect/url parameters can redirect users to any external site, often abused for phishing and OAuth redirects.",
                "evidence": f"GET next/redirect/url=https://evil.example -> {r.get('status')} Location: {loc}",
                "remediation": "Redirect targets should only allow in-site relative paths or a strict whitelist of domains.",
                "remediation_en": "Only allow relative paths or a strict allowlist of hosts as redirect targets.",
                "confidence": "确认", "cwe": "CWE-601", "owasp": "A01 Broken Access Control",
                "cve": "", "cvss": 4.3, "source": "Python built-in check",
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
            "rule": "RF-CRED-01", "title": f"Default credentials exist in the admin panel ({h.get('username')} / {h.get('password')})",
            "severity": "严重", "category": "Weak password",
            "asset": urllib.parse.urlparse(h["url"]).hostname or h["url"], "url": h["url"],
            "description": "Common admin entry points allow direct login with default weak passwords, letting attackers take over management functions.",
            "evidence": f"POST {h['url']} username={h.get('username')} password={h.get('password')} -> {h.get('note','')}",
            "remediation": "Immediately change default passwords and enable strong passwords with lockout/MFA; restrict admin source IPs.",
            "remediation_en": "Change the default password now; enforce strong passwords, lockout/MFA and restrict admin sources.",
            "confidence": "确认", "cwe": "CWE-1392", "owasp": "A07 Identification and Authentication Failures",
            "cve": "", "cvss": 9.0, "source": "Python built-in check (default password probing, rate-limited to 1req/s)",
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
            "rule": "RF-COOKIE-01", "title": f"Cookie missing security attributes: {', '.join(missing)}", "severity": "低危",
            "category": "Cookie security configuration", "asset": host, "url": u,
            "description": f"Response cookie ({cname}) is missing {', '.join(missing)} attribute(s); it may be readable by scripts, sent in plaintext, or sent cross-site.",
            "evidence": f"Set-Cookie: {cname}=*** (missing {', '.join(missing)})",
            "remediation": "Set HttpOnly, Secure, and SameSite=Lax/Strict on session cookies, and avoid storing sensitive information in cookies.",
            "remediation_en": "Set HttpOnly, Secure and SameSite=Lax/Strict on session cookies; do not store sensitive data in cookies.",
            "confidence": "确认", "cwe": "CWE-614", "owasp": "A05 Security Misconfiguration",
            "cve": "", "cvss": 3.1, "source": "Python extended check (ZAP passive-rule approach)",
        })
    return out
