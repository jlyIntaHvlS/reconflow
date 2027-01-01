#!/bin/bash
# ReconFlow 本地启动器：双击运行，自动打开浏览器
# ReconFlow launcher: double-click to start the local platform and open it in the browser.
cd "$(dirname "$0")" || exit 1
PORT=8848
URL="http://127.0.0.1:$PORT"

if curl -s -m 2 --noproxy '*' "$URL/api/health" >/dev/null 2>&1; then
  echo "ReconFlow 已在运行 / already running: $URL"
  open "$URL"
  sleep 1
  exit 0
fi

PY="$(command -v python3)"
if [ -z "$PY" ]; then
  echo "未找到 Python 3 / Python 3 not found — install Python 3.10+ first"
  read -r -p "按回车退出… / press Enter to exit"
  exit 1
fi

echo "ReconFlow · local assessment platform · $URL"
echo "关闭本窗口即停止服务 / close this window to stop the server"
exec "$PY" app/server.py "$PORT"
