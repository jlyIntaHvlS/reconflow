#!/usr/bin/env bash
# 启动 reconflow 本地控制台
set -euo pipefail
cd "$(dirname "$0")"
exec python3 webui/server.py --host 127.0.0.1 --port "${PORT:-8899}"
