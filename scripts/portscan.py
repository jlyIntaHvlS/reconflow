#!/usr/bin/env python3
"""TCP 连接扫描兜底（nmap 没装时用）。输出 NDJSON：{"host": "...", "ports": "80,443"}"""
import argparse, json, socket
from concurrent.futures import ThreadPoolExecutor

def probe(host, port, timeout):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return port
    except OSError:
        return None

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--hosts", required=True)
    ap.add_argument("--ports", required=True, help="逗号分隔端口")
    ap.add_argument("--out", required=True)
    ap.add_argument("--timeout", type=float, default=1.5)
    ap.add_argument("--workers", type=int, default=200)
    a = ap.parse_args()
    hosts = [h.strip() for h in open(a.hosts) if h.strip()]
    ports = [int(p) for p in a.ports.split(",") if p.strip().isdigit()]
    jobs = [(h, p) for h in hosts for p in ports]
    found = {}
    with ThreadPoolExecutor(a.workers) as ex:
        for (h, p), r in zip(jobs, ex.map(lambda hp: probe(hp[0], hp[1], a.timeout), jobs)):
            if r:
                found.setdefault(h, []).append(r)
    with open(a.out, "w") as f:
        for h in hosts:
            if h in found:
                f.write(json.dumps({"host": h, "ports": ",".join(str(p) for p in sorted(found[h]))}) + "\n")

if __name__ == "__main__":
    main()
