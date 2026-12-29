#!/usr/bin/env bash
# 03 敏感资产：ffuf 目录爆破（用路径字典）+ 从 JS 里提取接口，写 $WORK/assets.json
set -uo pipefail
export PATH="$HOME/.local/bin:$PATH"
DOMAIN="${1:?domain}"; WORK="${2:?workdir}"
DICT="${PATHDICT:-wordlists/pathdict.txt}"
[[ -f "$DICT" ]] || DICT="wordlists/pathdict.txt"

if ! command -v ffuf >/dev/null; then
  echo "[!] 缺少 ffuf：brew install ffuf"
  echo "[]" > "$WORK/assets.json"; exit 1
fi
[[ -f "$DICT" ]] || { echo "[!] 字典不存在: $DICT"; echo "[]" > "$WORK/assets.json"; exit 1; }

: > "$WORK/.assets.raw"
if [[ -s "$WORK/alive.json" ]]; then
  jq -r '.url // empty' "$WORK/alive.json" 2>/dev/null | head -5 | while read -r url; do
    [[ -n "$url" ]] || continue
    echo "[*] ffuf $url/FUZZ"
    ffuf -u "${url%/}/FUZZ" -w "$DICT" -mc 200,204,301,302,401,403 -t 40 -of json -o "$WORK/.ffuf.json" >/dev/null 2>&1 || true
    jq -r '.results[]? | "\(.url)\t\(.status)"' "$WORK/.ffuf.json" 2>/dev/null >> "$WORK/.assets.raw" || true
  done
fi
jq -R -s 'split("\n") | map(select(length>0) | split("\t") | {url:.[0], status:(.[1]//"")})' < "$WORK/.assets.raw" > "$WORK/assets.json"
echo "[+] 敏感资产 $(jq length "$WORK/assets.json" 2>/dev/null || echo 0) 条"
