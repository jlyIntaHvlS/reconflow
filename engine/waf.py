#!/usr/bin/env python3
"""WAF / firewall fingerprinting and 'am I being blocked?' heuristics (pure Python, no dependencies).

detect(headers, body, status) -> waf name or None
blocked(status, headers, body) -> reason string or None  (429 / WAF challenge page / JS challenge)

The signature table (178 WAF/CDN products: 130 header rules, 56 cookie rules, 304 body rules) is generated
from the open-source wafw00f plugin set (enableSecurity/wafw00f, BSD-3) into data/waf_signatures.json;
a small hand-written list of Chinese WAFs (SafeLine / 360 / Tencent) is checked first.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

# 手工补充（wafw00f 规则里没有或不够准的国内 WAF / 挑战页特征）
MANUAL_SIGNS = [
    ("Chaitin SafeLine / SafeLine", [("body", "safeline"), ("body", "SafeLine")]),
    ("360 WAF / Wangfang G01", [("header:x-waf-nids", ""), ("body", "360wzws"), ("body", "/wafv2/")]),
    ("Tencent Cloud WAF", [("body", "waf.tencentcloudapi.com"), ("body", "Tencent Cloud Web Application Firewall")]),
    ("Alibaba Cloud Shield / Alibaba Cloud WAF", [("body", "aliyun_waf"), ("body", "errors.aliyun.com"), ("body", "Your access has been blocked")]),
    ("DataDome", [("header:x-datadome", ""), ("body", "datadome")]),
    ("Wallarm", [("header:x-wallarm", "")]),
]

BLOCK_BODY_WORDS = ("access denied", "request blocked", "Access denied", "Access blocked", "Your access has been intercepted",
                    "forbidden bywaf", "blocked by waf", "request unsuccessful", "just a moment...",
                    "attention required", "checking your browser", "captcha", "Human verification")

_RULES = []
try:
    _raw = json.loads((Path(__file__).resolve().parent / "data" / "waf_signatures.json").read_text(encoding="utf-8"))
    for _row in _raw:
        _h, _c, _b = [], [], []
        for k, v in _row.get("headers", []):
            try:
                _h.append((str(k).lower(), re.compile(v, re.I)))
            except re.error:
                pass
        for v in _row.get("cookies", []):
            try:
                _c.append(re.compile(v, re.I))
            except re.error:
                pass
        for v in _row.get("body", []):
            try:
                _b.append(re.compile(v, re.I))
            except re.error:
                pass
        if _h or _c or _b:
            _RULES.append((_row.get("name", "?").split(" (")[0], _h, _c, _b))
except Exception:  # 指纹库缺失时退化为仅手工规则
    _RULES = []


def detect(headers, body, status=0) -> str | None:
    h = {str(k).lower(): str(v) for k, v in (headers or {}).items()}
    cookie = h.get("cookie", "")
    b = (body or "")[:20000]
    bl = b.lower()
    # 1) 手工规则（优先，名字更贴近国内产品）
    for name, signs in MANUAL_SIGNS:
        for kind, val in signs:
            if kind.startswith("header:"):
                key = kind.split(":", 1)[1]
                if key in h and (not val or val in h[key].lower()):
                    return name
            elif val and val in bl:
                return name
    # 2) 指纹库：头部 / Cookie 规则（强信号）
    for name, hdr, ck, _bd in _RULES:
        for k, rx in hdr:
            if k in h and rx.search(h[k]):
                return name
        if cookie:
            for rx in ck:
                if rx.search(cookie):
                    return name
    # 3) 指纹库：响应体规则（弱信号，仅在有 body 时匹配，标「疑似」由调用方处理）
    if b:
        for name, _h, _c, bd in _RULES:
            for rx in bd:
                if rx.search(b):
                    return name
    return None


def blocked(status, headers, body) -> str | None:
    if int(status or 0) == 429:
        return "HTTP 429 Too Many Requests (rate-limited/throttled)"
    if int(status or 0) in (403, 406, 503):
        name = detect(headers, body, status)
        b = (body or "").lower()
        if name or any(w in b for w in BLOCK_BODY_WORDS):
            return f"HTTP {status} block page" + (f"（{name}）" if name else "")
    if int(status or 0) == 200 and "just a moment" in (body or "").lower():
        return "JS challenge page (suspected WAF human verification)"
    return None
