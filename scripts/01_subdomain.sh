#!/usr/bin/env bash
# 01 子域名枚举：优先 subfinder，其次 amass；结果写 $WORK/subdomains.json
set -uo pipefail
DOMAIN="${1:?domain}"; WORK="${2:?workdir}"
OUT="$WORK/subdomains.json"; : > "$WORK/subdomains.txt"

run_subfinder(){
  command -v subfinder >/dev/null || return 1
  echo "[*] subfinder -d $DOMAIN (silent)"
  subfinder -d "$DOMAIN" -silent -o "$WORK/.subfinder.txt" >/dev/null 2>&1 || return 1
  cat "$WORK/.subfinder.txt" >> "$WORK/subdomains.txt"
}

run_amass(){
  command -v amass >/dev/null || return 1
  echo "[*] amass enum -passive -d $DOMAIN"
  amass enum -passive -d "$DOMAIN" -o "$WORK/.amass.txt" >/dev/null 2>&1 || return 1
  cat "$WORK/.amass.txt" >> "$WORK/subdomains.txt"
}

ok=0
run_subfinder && ok=1 || true
run_amass && ok=1 || true

if [[ $ok -eq 0 ]]; then
  echo "[!] 缺少 subfinder / amass：请先 brew install subfinder amass"
  echo "{\"domain\":\"$DOMAIN\",\"error\":\"tools missing\"}" > "$OUT"
  exit 1
fi

# 去重 + 补主域，转 JSON 行
{ echo "$DOMAIN"; cat "$WORK/subdomains.txt"; } | sed 's/\r//' | awk 'NF' | sort -u > "$WORK/.subs.uniq"
jq -R -s --arg d "$DOMAIN" 'split("\n") | map(select(length>0)) | map({domain: ., root: $d}) | .[]' -c < "$WORK/.subs.uniq" > "$OUT"
echo "[+] 子域名 $(wc -l < "$WORK/.subs.uniq" | tr -d ' ') 个 -> $OUT"
