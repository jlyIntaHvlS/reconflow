#!/usr/bin/env bash
# 02 存活与端口：httpx 探存活（协议/状态码/标题）→ nmap 扫端口，写 $WORK/alive.json $WORK/ports.json
set -uo pipefail
DOMAIN="${1:?domain}"; WORK="${2:?workdir}"; PORTS="${3:-80,443}"
SUBS="$WORK/subdomains.txt"
[[ -s "$SUBS" ]] || SUBS="<(echo $DOMAIN)"

if ! command -v httpx >/dev/null || ! httpx -version 2>&1 | grep -qi projectdiscovery; then
  echo "[!] 缺少 httpx（ProjectDiscovery 版）: go install github.com/projectdiscovery/httpx/cmd/httpx@latest"
  exit 1
fi
if ! command -v nmap >/dev/null; then
  echo "[!] 缺少 nmap：brew install nmap（将跳过端口扫描）"
fi

echo "[*] httpx 探存活"
httpx -l "$WORK/subdomains.txt" -silent -json -status-code -title -tech-detect -o "$WORK/httpx.jsonl" 2>/dev/null \
  | jq -c '{input: .input, url: .url, status: .status_code, title: .title, tech: .tech}' > "$WORK/alive.json" || true
echo "[+] 存活 $(wc -l < "$WORK/alive.json" | tr -d ' ') 个"

: > "$WORK/ports.json"
if command -v nmap >/dev/null; then
  echo "[*] nmap ports $PORTS"
  jq -r '.url // empty' "$WORK/alive.json" 2>/dev/null | sed -E 's#^https?://##; s#/.*##' | sort -u > "$WORK/.hosts"
  [[ -s "$WORK/.hosts" ]] || echo "$DOMAIN" > "$WORK/.hosts"
  nmap -iL "$WORK/.hosts" -p "$PORTS" -T4 --open -oG - 2>/dev/null | awk '/Ports:/{h=$2; sub(/\(.*/,"",h); p=$0; sub(/.*Ports: /,"",p); print h"\t"p}' > "$WORK/.nmap.tsv" || true
  jq -R -s 'split("\n") | map(select(length>0)) | map(split("\t") | if length>=2 then {host:.[0], ports:.[1]} else empty end) | .[]' -c < "$WORK/.nmap.tsv" > "$WORK/ports.json" 2>/dev/null || true
  echo "[+] 端口结果 $(wc -l < "$WORK/ports.json" | tr -d ' ') 条"
fi
