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
    """hosts: hosts.json 的行 [{host, cname, ...}]；返回 vuln 列表。"""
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
                hit = "NXDOMAIN（记录悬空，无法解析）"
        else:
            for scheme in ("https", "http"):
                r = http_fetch(f"{scheme}://{host}/", timeout=timeout)
                if isinstance(r, dict) and r.get("ok"):
                    if match_fp(row, r.get("body", ""), int(r.get("status", 200) or 200)):
                        hit = f"{scheme}://{host}/ 命中特征: {row['fp'][:60]}"
                    break
        if not hit:
            continue
        out.append({
            "rule": "RF-TAKEOVER", "title": f"疑似子域名接管：{host} → {row['engine']}（{cn}）",
            "severity": "高危", "category": "子域名接管", "asset": host, "url": f"http://{host}/",
            "description": f"{host} 的 CNAME 指向第三方服务 {cn}（{row['engine']}），但该资源在对方平台上不存在/未注册，"
                           f"任何人都可能注册并接管这个子域名。",
            "evidence": f"CNAME {host} → {cn}；{hit}",
            "remediation": "删除指向已下线资源的 CNAME 记录；若仍需使用该服务，在平台上重新认领并固定资源；建立子域下线流程与定期接管巡检。",
            "remediation_en": "Remove the dangling CNAME record; re-claim the resource on the provider if still needed; "
                              "add a decommission checklist and periodic takeover monitoring.",
            "confidence": "疑似", "cwe": "CWE-661", "owasp": "A05 安全配置错误", "cve": "", "cvss": 8.1,
            "source": "Python 接管检测（can-i-take-over-xyz 指纹）",
        })
    return out
