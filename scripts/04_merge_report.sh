#!/usr/bin/env bash
# 04 合并去重成资产清单 report.md：三栏（子域名 / 接口 / 端口）
set -uo pipefail
DOMAIN="${1:?domain}"; WORK="${2:?workdir}"
R="$WORK/report.md"
{
  echo "# 资产汇总：$DOMAIN"
  echo
  echo "生成时间：$(date '+%F %T')"
  echo
  echo "## 子域名（$(jq length "$WORK/subdomains.json" 2>/dev/null || echo 0)）"
  echo '```'
  jq -r '.domain' "$WORK/subdomains.json" 2>/dev/null | sort -u | head -200 || true
  echo '```'
  echo
  echo "## 存活"
  jq -r '"[\(.status // "-")] \(.url // .input // "")  \(.title // "")"' "$WORK/alive.json" 2>/dev/null | head -100 || true
  echo
  echo "## 端口"
  jq -r '"\(.host): \(.ports)"' "$WORK/ports.json" 2>/dev/null | head -100 || true
  echo
  echo "## 接口/敏感路径"
  jq -r '"\(.status) \(.url)"' "$WORK/assets.json" 2>/dev/null | head -100 || true
} > "$R"
echo "[+] report 已写: $R"
