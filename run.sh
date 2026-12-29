#!/usr/bin/env bash
# 自动化扫描系统主入口
# 用法: ./run.sh -d <domain> [-o outdir] [--ports 80,443] [--skip-subdomain] [--skip-alive] [--skip-assets] [-h]
set -uo pipefail
cd "$(dirname "$0")"
export PATH="$HOME/.local/bin:$PATH"

DOMAIN=""; OUTDIR="output"; PORTS=""; SKIP_SUB=0; SKIP_ALIVE=0; SKIP_ASSETS=0
usage(){ sed -n '3p' "$0" | sed 's/^# \{0,1\}//'; }

while [[ $# -gt 0 ]]; do
  case "$1" in
    -d|--domain) DOMAIN="${2:-}"; shift 2;;
    -o|--outdir) OUTDIR="${2:-output}"; shift 2;;
    -p|--ports)  PORTS="${2:-}"; shift 2;;
    --skip-subdomain) SKIP_SUB=1; shift;;
    --skip-alive)     SKIP_ALIVE=1; shift;;
    --skip-assets)    SKIP_ASSETS=1; shift;;
    -h|--help) usage; exit 0;;
    *) echo "[!] 未知参数: $1" >&2; usage; exit 2;;
  esac
done

[[ -z "$DOMAIN" ]] && { echo "[!] 必须传 -d <domain>"; usage; exit 2; }
[[ -f config.sh ]] && . ./config.sh
PORTS="${PORTS:-80,443,8000,8080,8443}"

WORK="$OUTDIR/$DOMAIN"
mkdir -p "$WORK"
echo "[*] 目标: $DOMAIN  输出: $WORK"

step(){ echo; echo "==== $1 ===="; }

if [[ $SKIP_SUB -eq 0 ]]; then
  step "1/4 子域名枚举"
  bash scripts/01_subdomain.sh "$DOMAIN" "$WORK" || echo "[!] 子域名枚举步骤失败，继续"
fi

if [[ $SKIP_ALIVE -eq 0 ]]; then
  step "2/4 存活与端口"
  bash scripts/02_alive_ports.sh "$DOMAIN" "$WORK" "$PORTS" || echo "[!] 存活/端口步骤失败，继续"
fi

if [[ $SKIP_ASSETS -eq 0 ]]; then
  step "3/4 敏感资产"
  bash scripts/03_sensitive_assets.sh "$DOMAIN" "$WORK" || echo "[!] 敏感资产步骤失败，继续"
fi

step "4/4 结果汇总"
bash scripts/04_merge_report.sh "$DOMAIN" "$WORK"
echo "[+] 完成，看 $WORK/report.md"
