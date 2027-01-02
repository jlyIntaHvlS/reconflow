#!/usr/bin/env python3
"""子域名接管（Subdomain Takeover）检测 —— 指纹数据来自 EdOverflow/can-i-take-over-xyz。

思路：CNAME 指向某个第三方托管服务的悬空域名时，如果访问返回该服务「未注册/不存在」的
特征响应（或 NXDOMAIN），说明子域名可能被他人接管。只做被动只读判断，不尝试注册任何资源。
"""
from __future__ import annotations

import json
import re
import socket
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import http_fetch  # noqa: E402

DATA = json.loads((Path(__file__).resolve().parent / "data" / "takeover.json").read_text(encoding="utf-8"))


def _fp_regex(fp: str):
    fp = fp.strip()
    if fp == "NXDOMAIN" or fp.startswith("HTTP_STATUS"):
        return None
    # 把 ``` 分隔的多个指纹当成 OR；.* 保留为通配；其余转义
    parts = [p.strip() for p in fp.split("|") if p.strip()]
    if not parts:
        return None
    pats = []
    for p in parts:
        p = p.strip("` ")
        if "." in p and "*" in p:
            pats.append(".*".join(re.escape(x) for x in p.split("*")))
        else:
            pats.append(re.escape(p))
    return re.compile("|".join(pats), re.I)


def match_fp(row: dict, body: str, status: int = 200) -> bool:
    fp = row.get("fp", "")
    if fp == "NXDOMAIN":
        return False
    m = re.match(r"HTTP_STATUS=(\d+)", fp)
    if m:
        return int(status) == int(m.group(1)) and False  # 纯状态码不足以定性，避免误报
    rx = _fp_regex(fp)
    return bool(rx and rx.search(body or ""))


def check(hosts, timeout: float = 6.0, max_hosts: int = 12):
    """hosts: rows of hosts.json [{host, cname, ...}]; returns a vuln list."""
    cands = []
    for h in hosts or []:
        host = (h.get("host") or "").strip()
        cn = (h.get("cname") or "").strip().lower().rstrip(".")
        if not host or not cn or cn == host.lower():
            continue
        for row in DATA:
            if any(cn == d or cn.endswith("." + d) for d in row["domains"]):
                cands.append((host, cn, row))
                break
    out = []
    for host, cn, row in cands[:max_hosts]:
        hit = None
        if row["fp"] == "NXDOMAIN":
            try:
                socket.getaddrinfo(host, None)
            except Exception:
                hit = "NXDOMAIN (dangling record, cannot resolve)"
        else:
            for scheme in ("https", "http"):
                r = http_fetch(f"{scheme}://{host}/", timeout=timeout)
                if isinstance(r, dict) and r.get("ok"):
                    if match_fp(row, r.get("body", ""), int(r.get("status", 200) or 200)):
                        hit = f"{scheme}://{host}/ matched fingerprint: {row['fp'][:60]}"
                    break
        if not hit:
            continue
        out.append({
            "rule": "RF-TAKEOVER", "title": f"Suspected subdomain takeover: {host} → {row['engine']} ({cn})",
            "severity": "高危", "category": "Subdomain takeover", "asset": host, "url": f"http://{host}/",
            "description": f"{host}'s CNAME points to third-party service {cn} ({row['engine']}), but the resource does not exist/is not registered on that platform,"
                           f"Anyone could register and take over this subdomain.",
            "evidence": f"CNAME {host} → {cn}；{hit}",
            "remediation": "Remove CNAME records pointing to decommissioned resources; if the service is still needed, reclaim and pin the resource on the platform; establish a subdomain decommissioning process and regular takeover checks.",
            "remediation_en": "Remove the dangling CNAME record; re-claim the resource on the provider if still needed; "
                              "add a decommission checklist and periodic takeover monitoring.",
            "confidence": "疑似", "cwe": "CWE-661", "owasp": "A05 Security Misconfiguration", "cve": "", "cvss": 8.1,
            "source": "Python takeover detection (can-i-take-over-xyz fingerprints)",
        })
    return out
