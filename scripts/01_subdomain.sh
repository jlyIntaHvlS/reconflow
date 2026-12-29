#!/usr/bin/env bash
# 01 子域名枚举：优先 subfinder，其次 amass；结果写 $WORK/subdomains.json
set -uo pipefail
export PATH="$HOME/.local/bin:$PATH"
DOMAIN="${1:?domain}"; WORK="${2:?workdir}"
OUT="$WORK/subdomains.json"; : > "$WORK/subdomains.txt"

run_subfinder(){
  command -v subfinder >/dev/null || return 1
  echo "[*] subfinder -d $DOMAIN (silent)"
  timeout 300 subfinder -d "$DOMAIN" -silent -o "$WORK/.subfinder.txt" >/dev/null 2>&1 || return 1
  cat "$WORK/.subfinder.txt" >> "$WORK/subdomains.txt"
}

run_amass(){
  [[ "${USE_AMASS:-0}" == "1" ]] || return 1   # amass 慢，默认不跑；USE_AMASS=1 才启用
  command -v amass >/dev/null || return 1
  echo "[*] amass enum -d $DOMAIN"
  # amass v4: -o FILE ；amass v5: -oA PREFIX（生成 .txt/.json）
  if amass enum -h 2>&1 | grep -q '\-oA'; then
    timeout 120 amass enum -d "$DOMAIN" -silent -timeout 2 -oA "$WORK/.amass" >/dev/null 2>&1 || true
    [[ -f "$WORK/.amass.txt" ]] && cat "$WORK/.amass.txt" >> "$WORK/subdomains.txt"
  else
    timeout 120 amass enum -passive -d "$DOMAIN" -o "$WORK/.amass.txt" >/dev/null 2>&1 || true
    [[ -f "$WORK/.amass.txt" ]] && cat "$WORK/.amass.txt" >> "$WORK/subdomains.txt"
  fi
  [[ -s "$WORK/subdomains.txt" ]]
}

ok=0
run_subfinder && ok=1 || true
run_amass && ok=1 || true

if [[ $ok -eq 0 ]]; then
  echo "[!] 缺少 subfinder / amass：请先 brew install subfinder amass"
  echo "{\"domain\":\"$DOMAIN\",\"error\":\"tools missing\"}" > "$OUT"
  exit 1
fi

# 去重 + 主域排第一（httpx 限流截断时先保主域），转 JSON 行
{ cat "$WORK/subdomains.txt"; echo "$DOMAIN"; } | sed 's/\r//' | awk 'NF' | sort -u | grep -vxF "$DOMAIN" > "$WORK/.subs.rest"
{ echo "$DOMAIN"; cat "$WORK/.subs.rest"; } > "$WORK/.subs.uniq"
cp "$WORK/.subs.uniq" "$WORK/subdomains.txt"   # 主域排第一，02 截断时先探主域
jq -R -s --arg d "$DOMAIN" 'split("\n") | map(select(length>0)) | map({domain: ., root: $d}) | .[]' -c < "$WORK/.subs.uniq" > "$OUT"
echo "[+] 子域名 $(wc -l < "$WORK/.subs.uniq" | tr -d ' ') 个 -> $OUT"
