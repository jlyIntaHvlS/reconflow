#!/usr/bin/env python3
"""Anti-block / evasion helpers (pure Python, stdlib only), distilled from:
* sqlmap tamper scripts (space2comment / randomcase / charencode)
* XSStrike encoders & polyglot idea
* 0xInfection/Awesome-WAF "Evasion Techniques" (encoding, comments, case)
* ffuf `-rate` / `-p` random delay, auto-calibration

Nothing here bypasses authorisation: 只对用户在平台声明的授权目标使用，且保持低速率。
"""
from __future__ import annotations

import os
import random
import time
import urllib.parse

# 常见浏览器 UA 池（覆盖 Win/Mac，轮换使用降低「固定 UA 被 WAF 拉黑」的概率）
UA_POOL = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_6) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:132.0) Gecko/20100101 Firefox/132.0",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/129.0.0.0 Safari/537.36",
]


def pick_ua() -> str:
    return random.choice(UA_POOL)


def proxies() -> list:
    """RECONFLOW_PROXY / RECONFLOW_PROXIES (comma-separated) → proxy URL list; empty if none."""
    raw = os.environ.get("RECONFLOW_PROXY") or os.environ.get("RECONFLOW_PROXIES") or ""
    return [p.strip() for p in raw.split(",") if p.strip()]


def spoof_xff() -> dict:
    """Optional: when RECONFLOW_SPOOF_XFF=1, append random private X-Forwarded-For (effective against some IP rate-limiting WAFs)."""
    if os.environ.get("RECONFLOW_SPOOF_XFF") != "1":
        return {}
    ip = ".".join(str(random.choice([10, 172, 192])) if i == 0 else str(random.randint(1, 254)) for i in range(4))
    return {"X-Forwarded-For": ip, "X-Real-IP": ip}


# ---------------------------------------------------------------- tamper 编码（sqlmap tamper 思路）
def t_space2comment(p: str) -> str:
    """space2comment: space → /**/ (MySQL/PG/MSSQL/SQLite compatible)"""
    return p.replace(" ", "/**/")


def t_randomcase(p: str) -> str:
    """randomcase: randomize keyword case (AND → AnD) to bypass simple regex rules."""
    return "".join(c.upper() if c.isalpha() and random.random() < 0.5 else c.lower() if c.isalpha() else c for c in p)


def t_charencode(p: str) -> str:
    """charencode：全字符 URL 编码（SELECT → %53%45%4C...）。"""
    return "".join("%{:02X}".format(b) for b in p.encode("utf-8"))


def t_double_urlencode(p: str) -> str:
    """double encode: double URL encoding (%27 → %2527) to hit weak WAFs that only decode once."""
    return urllib.parse.quote(urllib.parse.quote(p, safe=""), safe="")


TAMPERS = [
    ("space2comment", t_space2comment),
    ("randomcase", t_randomcase),
    ("charencode", t_charencode),
    ("double_urlencode", t_double_urlencode),
]


def tamper_variants(payload: str):
    """Returns [(name, tampered)], sorted from mild to aggressive."""
    out = []
    for name, fn in TAMPERS:
        try:
            v = fn(payload)
            if v and v != payload:
                out.append((name, v))
        except Exception:
            continue
    return out


def t_space2tab(p: str) -> str:
    """space2randomblank: space → random tab / newline (breaks space-based rules)."""
    return "".join(random.choice(["\t", "\n", "\r", "/**/"]) if c == " " else c for c in p)


TAMPERS.append(("space2blank", t_space2tab))


def bypass_header_sets(path: str = "/", host: str = ""):
    """遇到 WAF 拦截时依次尝试的“绕过型请求头”（参考 Awesome-WAF/WhatWaf/nowafpls 的常见手法）。

    * X-Forwarded-For / X-Real-IP / Client-IP / X-Originating-IP = 127.0.0.1 —— 许多 WAF 会信任来自“内网/本机”的请求
    * X-Original-URL / X-Rewrite-URL —— 部分 IIS/反向代理框架按头部重写路由，WAF 看的是原始 PATH
    * Referer 同源 —— 少数规则按 Referer 放行站内请求
    """
    sets = [
        ("XFF 127.0.0.1", {"X-Forwarded-For": "127.0.0.1", "X-Real-IP": "127.0.0.1"}),
        ("X-Originating-IP 127.0.0.1", {"X-Originating-IP": "127.0.0.1", "Client-IP": "127.0.0.1"}),
    ]
    if path and path != "/":
        sets.append(("X-Original-URL", {"X-Original-URL": path, "X-Rewrite-URL": path}))
    if host:
        sets.append(("Referer same-origin", {"Referer": f"http://{host}/"}))
    return sets


# ---------------------------------------------------------------- 请求头
def stealth_headers(headers: dict | None = None) -> dict:
    h = {"User-Agent": pick_ua(), "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
         "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8", "Connection": "close"}
    h.update(spoof_xff())
    if headers:
        h.update(headers)
    return h


# ---------------------------------------------------------------- 自适应退避（ffuf -p 随机延迟 思路）
class Backoff:
    """Simple backoff: on 429 / block → exponential cooldown; gradually recover after consecutive normal responses. For sync/threaded scenarios."""

    def __init__(self, base: float = 0.2, cap: float = 15.0):
        self.base = base
        self.cap = cap
        self.strikes = 0

    def delay(self) -> float:
        if not self.strikes:
            return 0.0
        d = min(self.cap, self.base * (2 ** (self.strikes - 1)))
        return d * (0.8 + 0.4 * random.random())

    def on_block(self):
        self.strikes = min(6, self.strikes + 1)
        time.sleep(self.delay())

    def on_ok(self):
        if self.strikes:
            self.strikes -= 1
