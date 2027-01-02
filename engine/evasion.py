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
    """RECONFLOW_PROXY / RECONFLOW_PROXIES（逗号分隔）→ 代理 URL 列表；没有则空。"""
    raw = os.environ.get("RECONFLOW_PROXY") or os.environ.get("RECONFLOW_PROXIES") or ""
    return [p.strip() for p in raw.split(",") if p.strip()]


def spoof_xff() -> dict:
    """可选：RECONFLOW_SPOOF_XFF=1 时附加随机内网 X-Forwarded-For（对部分按 IP 限流的 WAF 有效）。"""
    if os.environ.get("RECONFLOW_SPOOF_XFF") != "1":
        return {}
    ip = ".".join(str(random.choice([10, 172, 192])) if i == 0 else str(random.randint(1, 254)) for i in range(4))
    return {"X-Forwarded-For": ip, "X-Real-IP": ip}


# ---------------------------------------------------------------- tamper 编码（sqlmap tamper 思路）
def t_space2comment(p: str) -> str:
    """space2comment：空格 → /**/ （MySQL/PG/MSSQL/SQLite 通用）"""
    return p.replace(" ", "/**/")


def t_randomcase(p: str) -> str:
    """randomcase：关键字大小写随机化（AND → AnD），绕过简单正则规则。"""
    return "".join(c.upper() if c.isalpha() and random.random() < 0.5 else c.lower() if c.isalpha() else c for c in p)


def t_charencode(p: str) -> str:
    """charencode：全字符 URL 编码（SELECT → %53%45%4C...）。"""
    return "".join("%{:02X}".format(b) for b in p.encode("utf-8"))


def t_double_urlencode(p: str) -> str:
    """double encode：双重 URL 编码（%27 → %2527），打「只解码一次」的弱 WAF。"""
    return urllib.parse.quote(urllib.parse.quote(p, safe=""), safe="")


TAMPERS = [
    ("space2comment", t_space2comment),
    ("randomcase", t_randomcase),
    ("charencode", t_charencode),
    ("double_urlencode", t_double_urlencode),
]


def tamper_variants(payload: str):
    """返回 [(name, tampered)]，按从温和到激进排序。"""
    out = []
    for name, fn in TAMPERS:
        try:
            v = fn(payload)
            if v and v != payload:
                out.append((name, v))
        except Exception:
            continue
    return out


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
    """简单退避器：命中 429 / 拦截 → 指数冷却；连续正常后逐步恢复。用于同步/线程场景。"""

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
