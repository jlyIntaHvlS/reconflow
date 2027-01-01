#!/usr/bin/env python3
"""WAF / firewall fingerprinting and 'am I being blocked?' heuristics (pure Python, no dependencies).

detect(headers, body, status) -> waf name or None
blocked(status, headers, body) -> reason string or None  (429 / WAF challenge page / JS challenge)
"""
from __future__ import annotations

WAF_SIGNS = [
    ("Cloudflare", [("header:server", "cloudflare"), ("header:cf-ray", ""), ("header:cf-mitigated", ""),
                    ("body", "attention required! | cloudflare"), ("body", "cf-chl"), ("body", "cloudflare ray id")]),
    ("AWS WAF", [("header:x-amzn-requestid", ""), ("header:x-amzn-errortype", ""), ("body", "awswaf")]),
    ("Akamai", [("header:akamai-ghost-ip", ""), ("header:x-akamai-transformed", ""), ("body", "akamai reference")]),
    ("阿里云盾 / Alibaba Cloud WAF", [("header:x-ali-swift-global-savetime", ""), ("body", "aliyun_waf"),
                                      ("body", "errors.aliyun.com"), ("body", "您的访问被阻断")]),
    ("腾讯云 WAF / Tencent Cloud WAF", [("header:x-waf-nids", ""), ("body", "waf.tencentcloudapi.com"),
                                        ("body", "腾讯云 Web 应用防火墙")]),
    ("长亭雷池 / SafeLine", [("body", "safeline"), ("body", "雷池")]),
    ("360 WAF / 网防G01", [("body", "/wafv2/"), ("header:x-waf-nids", ""), ("body", "360wzws")]),
    ("百度云加速 / Yunjiasu", [("header:yunjiasu", ""), ("body", "yunjiasu")]),
    ("Imperva / Incapsula", [("header:x-iinfo", ""), ("body", "incapsula incident id")]),
    ("F5 BIG-IP ASM", [("header:x-wa-info", ""), ("body", "the requested url was rejected")]),
    ("ModSecurity", [("body", "mod_security"), ("body", "not acceptable!</address>")]),
    ("Sucuri", [("header:x-sucuri-id", ""), ("body", "sucuri website firewall")]),
    ("FortiWeb", [("body", "fortiweb"), ("header:x-waf-nids", "")]),
    ("Wallarm", [("header:x-wallarm", "")]),
    ("DataDome", [("header:x-datadome", ""), ("body", "datadome")]),
    ("Azure Front Door / App Gateway", [("header:x-azure-ref", ""), ("body", "azure waf")]),
]

BLOCK_BODY_WORDS = ("access denied", "request blocked", "访问被拒绝", "访问被阻断", "您的访问被拦截",
                    "forbidden bywaf", "blocked by waf", "request unsuccessful", "just a moment...",
                    "attention required", "checking your browser", "captcha", "人机验证")


def detect(headers, body, status=0) -> str | None:
    h = {str(k).lower(): str(v).lower() for k, v in (headers or {}).items()}
    b = (body or "").lower()[:4000]
    for name, signs in WAF_SIGNS:
        for kind, val in signs:
            if kind.startswith("header:"):
                key = kind.split(":", 1)[1]
                if key in h and (not val or val in h[key]):
                    return name
            elif val and val in b:
                return name
    return None


def blocked(status, headers, body) -> str | None:
    if int(status or 0) == 429:
        return "HTTP 429 请求过多（被限流/限速）"
    if int(status or 0) in (403, 406, 503):
        name = detect(headers, body, status)
        b = (body or "").lower()
        if name or any(w in b for w in BLOCK_BODY_WORDS):
            return f"HTTP {status} 拦截页" + (f"（{name}）" if name else "")
    if int(status or 0) == 200 and "just a moment" in (body or "").lower():
        return "JS 挑战页（疑似 WAF 人机验证）"
    return None
