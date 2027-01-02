#!/usr/bin/env python3
"""Discovery helpers inspired by popular open-source recon tools (pure Python, polite):

* wayback_urls()        — gau-style historical URLs from the Wayback CDX API (1 request per domain)
* js_findings()         — LinkFinder / subjs style JS crawling + secret & endpoint extraction (gitleaks/trufflehog-style regexes)
* discover_params()     — arjun-lite: probe common query parameter names and keep the reflected ones
"""
from __future__ import annotations

import asyncio
import json
import re
import urllib.parse
import urllib.request

from async_scan import AsyncRateLimiter
from common import http_fetch

CDX_URL = ("https://web.archive.org/cdx/search/cdx?url=*.{domain}/*&output=json&fl=original"
           "&collapse=urlkey&filter=statuscode:200&limit={limit}")

SECRET_PATTERNS = [
    ("Private Key Block", r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----", "严重", 9.8, "CWE-798"),
    ("AWS Access Key", r"AKIA[0-9A-Z]{16}", "严重", 8.5, "CWE-798"),
    ("OpenAI/LLM API Key", r"\bsk-(?:proj-)?[A-Za-z0-9_\-]{24,}\b", "严重", 8.0, "CWE-798"),
    ("GitHub Token", r"\bgh[pousr]_[A-Za-z0-9]{36,}\b", "严重", 8.0, "CWE-798"),
    ("Google API Key", r"AIza[0-9A-Za-z\-_]{35}", "高危", 6.5, "CWE-798"),
    ("Alibaba AccessKey", r"\bLTAI[0-9A-Za-z]{12,20}\b", "高危", 7.0, "CWE-798"),
    ("Tencent SecretId", r"\bAKID[0-9A-Za-z]{32}\b", "高危", 7.0, "CWE-798"),
    ("Stripe Live Key", r"\bsk_live_[0-9a-zA-Z]{24,}\b", "高危", 7.0, "CWE-798"),
    ("Slack Token", r"\bxox[baprs]-[0-9A-Za-z\-]{10,}\b", "高危", 6.5, "CWE-798"),
    ("JSON Web Token", r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{6,}\b", "中危", 5.5, "CWE-522"),
    ("Hardcoded password", r"(?:password|passwd|pwd)\s*[:=]\s*['\"][^'\"\s]{4,40}['\"]", "中危", 5.0, "CWE-798"),
    ("API key / token", r"(?:api[_-]?key|apikey|access[_-]?token|secret[_-]?key|client[_-]?secret)"
                        r"\s*[:=]\s*['\"][A-Za-z0-9_\-]{12,}['\"]", "中危", 5.0, "CWE-798"),
]
_SECRET_COMPILED = [(n, re.compile(p), sev, cvss, cwe) for n, p, sev, cvss, cwe in SECRET_PATTERNS]
# LinkFinder (GerbenJavado/LinkFinder) 的 regex_str，原样移植（re.VERBOSE）；group(1) 为链接
_LINKFINDER_RE = re.compile(r"""
  (?:"|')
  (
    ((?:[a-zA-Z]{1,10}://|//)[^"'/]{1,}\. [a-zA-Z]{2,}[^"']{0,})
    |((?:/|\.\./|\./)[^"'><,;| *()(%%$^/\\\[\]][^"'><,;|()]{1,})
    |([a-zA-Z0-9_\-/]{1,}/[a-zA-Z0-9_\-/.]{1,}\.(?:[a-zA-Z]{1,4}|action)(?:[\?|#][^"|']{0,}|))
    |([a-zA-Z0-9_\-/]{1,}/[a-zA-Z0-9_\-/]{3,}(?:[\?|#][^"|']{0,}|))
    |([a-zA-Z0-9_\-]{1,}\.(?:php|asp|aspx|jsp|json|action|html|js|txt|xml)(?:[\?|#][^"|']{0,}|))
  )
  (?:"|')
""", re.VERBOSE)
# getJS (003random/getJS) 的 ExtractionPoints: script 标签取 src 与 data-src（懒加载脚本）
_JS_SRC_RE = re.compile(r"""<script[^>]+(?:src|data-src)=["']([^"']+)["']""", re.I)
# hakrawler 思路：除了 <a href> 与 <script src>，也抽取 <form action>
_FORM_RE = re.compile(r"""<form[^>]+action=["']([^"']+)["']""", re.I)
_SKIP_EXT = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".map", ".mp4", ".webp")
_FORM_BLOCK_RE = re.compile(r"<form\b[^>]*>.*?</form>", re.I | re.S)
_FORM_METHOD_RE = re.compile(r"""method\s*=\s*["']?(\w+)""", re.I)
_FORM_ACTION_RE = re.compile(r"""action\s*=\s*["']([^"']*)["']""", re.I)
_CSRF_TOKEN_RE = re.compile(r"""name\s*=\s*["'][^"']*(?:csrf|token|nonce|authenticity|xsrf)""", re.I)

COMMON_PARAMS = ["id", "page", "q", "search", "query", "url", "next", "redirect", "file", "path",
                 "view", "lang", "cat", "action", "name", "keyword", "callback", "uid", "type", "no"] + ["token", "user", "username", "email", "password", "sort", "order", "filter", "limit", "offset",
          "start", "end", "from", "to", "format", "debug"]  # + 16 常见参数名（参考 SecLists burp-parameter-names.txt 的高频项）


def wayback_urls(domain: str, limit: int = 300, timeout: int = 25):
    """Return historical URLs for the domain from the Wayback CDX API (single request)."""
    url = CDX_URL.format(domain=urllib.parse.quote(domain), limit=int(limit))
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "ReconFlow/3.0"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read().decode("utf-8", "replace")
        rows = json.loads(raw)
        out = []
        for row in rows[1:] if rows and isinstance(rows[0], list) else []:
            if row and isinstance(row[0], str):
                out.append(row[0])
        return out
    except Exception:
        return []


def _mask_secret(v: str) -> str:
    v = v.strip()
    if len(v) <= 10:
        return v[:2] + "***"
    return v[:6] + "…" + v[-3:]


async def js_findings(bases, rps: float = 5.0, timeout: float = 8.0, max_js: int = 4):
    """Fetch pages, follow <script src> JS files, extract endpoints and hard-coded secrets."""
    lim = AsyncRateLimiter(rps)
    js_urls, endpoints = [], set()
    secrets, checked, emails = [], 0, set()
    _mail_re = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
    for b in bases[:3]:
        await lim.acquire()
        r = await asyncio.to_thread(http_fetch, b.rstrip("/") + "/", timeout, "GET", None, 120000, False)
        html = (r or {}).get("body", "") if isinstance(r, dict) else ""
        base = b.rstrip("/") + "/"
        for m in _JS_SRC_RE.finditer(html or ""):
            full = urllib.parse.urljoin(base, m.group(1))
            if full not in js_urls and len(js_urls) < max_js * 2:
                js_urls.append(full)
        for em in _mail_re.findall(html or ""):
            if not em.lower().endswith((".png", ".jpg", ".gif", ".svg", ".webp")):
                emails.add(em.lower())
        for m in _FORM_RE.finditer(html or ""):
            act = m.group(1).strip()
            if act and not act.startswith(("javascript:", "#", "mailto:")):
                full = urllib.parse.urljoin(base, act)
                if urllib.parse.urlparse(full).hostname == urllib.parse.urlparse(base).hostname:
                    endpoints.add(full)
    for jurl in js_urls:
        if checked >= max_js:
            break
        checked += 1
        await lim.acquire()
        r = await asyncio.to_thread(http_fetch, jurl, timeout, "GET", None, 250000, False)
        if not isinstance(r, dict) or not r.get("ok") or not r.get("body"):
            continue
        body = r["body"]
        for name, pat, sev, cvss, cwe in _SECRET_COMPILED:
            m = pat.search(body)
            if m:
                secrets.append({"name": name, "masked": _mask_secret(m.group(0)), "severity": sev,
                                "cvss": cvss, "cwe": cwe, "url": jurl, "match": m.group(0)[:120]})
        for em in _mail_re.findall(body):
            if len(emails) < 20:
                emails.add(em.lower())
        for m in _LINKFINDER_RE.finditer(body):
            ep = m.group(1)
            if len(endpoints) >= 60:
                break
            if ep.lower().split("?")[0].endswith(_SKIP_EXT):
                continue
            if ep.startswith(("//", "/static/", "/assets/", "/cdn")):
                continue
            endpoints.add(ep)
    return {"secrets": secrets, "endpoints": sorted(endpoints), "js_files": js_urls[:max_js],
            "emails": sorted(emails)[:20]}


async def discover_params(bases, rps: float = 4.0, timeout: float = 6.0, marker: str = "rfprm77"):
    """arjun-lite: probe common parameter names on each base; return [(url, param)] that reflect the marker."""
    lim = AsyncRateLimiter(rps)
    found = []
    for b in bases[:2]:
        base = b.rstrip("/") + "/"
        await lim.acquire()
        r0 = await asyncio.to_thread(http_fetch, base, timeout, "GET", None, 40000, False)
        base_len = int((r0 or {}).get("length", 0) or 0) if isinstance(r0, dict) else 0
        for p in COMMON_PARAMS:
            await lim.acquire()
            u = f"{base}?{p}={marker}"
            r = await asyncio.to_thread(http_fetch, u, timeout, "GET", None, 60000, False)
            if not isinstance(r, dict) or not r.get("ok"):
                continue
            body = r.get("body", "") or ""
            if marker in body and (int(r.get("length", 0) or 0) != base_len):
                found.append((base, p))
    return found


def _norm_url(u: str) -> str:
    p = urllib.parse.urlsplit(u)
    return urllib.parse.urlunsplit((p.scheme, p.netloc.lower(), p.path or "/", p.query, ""))


def _same_scope(host, root_hosts) -> bool:
    h = (host or "").lower()
    return any(h == r or h.endswith("." + r) for r in root_hosts)


async def crawl(bases, root: str, rps: float = 4.0, max_pages: int = 8, max_depth: int = 2, timeout: float = 6.0):
    """katana-style mini crawler: in-scope only, depth-limited, URL-hash deduplicated, rate limited.

    Returns [{"url", "depth", "links": [...], "scripts": [...], "forms": [...]}].
    """
    import hashlib
    lim = AsyncRateLimiter(rps)
    root_hosts = {(urllib.parse.urlsplit(b).hostname or "").lower() for b in bases} | {root.lower()}
    seen, out, queue = set(), [], []
    for b in bases[:3]:
        queue.append((_norm_url(b.rstrip("/") + "/"), 0))
    while queue and len(out) < max_pages:
        url, depth = queue.pop(0)
        h = hashlib.md5(url.encode("utf-8")).hexdigest()
        if h in seen:
            continue
        seen.add(h)
        await lim.acquire()
        r = await asyncio.to_thread(http_fetch, url, timeout, "GET", None, 150000, False)
        if not isinstance(r, dict) or not r.get("ok"):
            continue
        body = r.get("body", "") or ""
        links = [urllib.parse.urljoin(url, m.group(1)) for m in re.finditer(r"""href=["']([^"'#]+)["']""", body)]
        links = [l for l in links if l.startswith(("http://", "https://"))
                 and _same_scope(urllib.parse.urlsplit(l).hostname, root_hosts)]
        scripts = [urllib.parse.urljoin(url, m.group(1)) for m in _JS_SRC_RE.finditer(body)]
        forms = [urllib.parse.urljoin(url, m.group(1)) for m in _FORM_RE.finditer(body)]
        post_forms = []
        for fm in _FORM_BLOCK_RE.finditer(body):
            block = fm.group(0)
            mm = _FORM_METHOD_RE.search(block[:200])
            method = (mm.group(1) if mm else "get").lower()
            am = _FORM_ACTION_RE.search(block[:400])
            post_forms.append({"action": urllib.parse.urljoin(url, am.group(1)) if am else url,
                               "method": method, "has_token": bool(_CSRF_TOKEN_RE.search(block))})
        out.append({"url": url, "depth": depth, "links": sorted(set(links)),
                    "scripts": sorted(set(scripts)), "forms": sorted(set(forms)), "post_forms": post_forms})
        if depth < max_depth:
            for l in links:
                if "?" not in l and len(queue) < max_pages * 4:
                    queue.append((_norm_url(l), depth + 1))
    return out
