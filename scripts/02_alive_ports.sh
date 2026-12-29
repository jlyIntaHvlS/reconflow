#!/usr/bin/env bash
# 02 存活与端口：httpx 探存活（协议/状态码/标题）→ nmap 扫端口，写 $WORK/alive.json $WORK/ports.json
set -uo pipefail
export PATH="$HOME/.local/bin:$PATH"
DOMAIN="${1:?domain}"; WORK="${2:?workdir}"; PORTS="${3:-80,443}"
SUBS="$WORK/subdomains.txt"
[[ -s "$SUBS" ]] || SUBS="<(echo $DOMAIN)"

if ! command -v httpx >/dev/null || ! httpx -version 2>&1 | grep -qi projectdiscovery; then
  echo "[!] 缺少 httpx（ProjectDiscovery 版）: go install github.com/projectdiscovery/httpx/cmd/httpx@latest"
  exit 1
fi
MAX_SUBS="${MAX_SUBS:-1500}"
head -n "$MAX_SUBS" "$WORK/subdomains.txt" > "$WORK/.subs.cap"
echo "[*] httpx 探存活（前 $MAX_SUBS 条，共 $(wc -l < "$WORK/subdomains.txt" | tr -d ' ')）"
timeout 240 httpx -l "$WORK/.subs.cap" -silent -json -status-code -title -tech-detect -o "$WORK/httpx.jsonl" 2>/dev/null \
  | jq -c '{input: .input, url: .url, status: .status_code, title: .title, tech: .tech}' > "$WORK/alive.json" || true
echo "[+] 存活 $(wc -l < "$WORK/alive.json" | tr -d ' ') 个"

: > "$WORK/ports.json"
jq -r '.url // .input // empty' "$WORK/alive.json" 2>/dev/null | sed -E 's#^https?://##; s#/.*##' | sort -u > "$WORK/.hosts"
[[ -s "$WORK/.hosts" ]] || echo "$DOMAIN" > "$WORK/.hosts"

if command -v nmap >/dev/null && nmap --version >/dev/null 2>&1; then
  echo "[*] nmap ports $PORTS"
  nmap -iL "$WORK/.hosts" -p "$PORTS" -T4 --open -oG - 2>/dev/null | awk '/Ports:/{h=$2; sub(/\(.*/,"",h); p=$0; sub(/.*Ports: /,"",p); print h"\t"p}' > "$WORK/.nmap.tsv" || true
  jq -R -s 'split("\n") | map(select(length>0)) | map(split("\t") | if length>=2 then {host:.[0], ports:.[1]} else empty end) | .[]' -c < "$WORK/.nmap.tsv" > "$WORK/ports.json" 2>/dev/null || true
else
  echo "[*] 未装 nmap，用内置 TCP 连接扫描兜底"
  python3 "$(dirname "$0")/portscan.py" --hosts "$WORK/.hosts" --ports "$PORTS" --out "$WORK/ports.json" || true
fi
echo "[+] 端口结果 $(wc -l < "$WORK/ports.json" | tr -d ' ') 条"
