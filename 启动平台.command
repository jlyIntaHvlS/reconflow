#!/bin/bash
# ReconFlow 平台启动器：双击运行，自动打开浏览器
cd "$(dirname "$0")" || exit 1
PY="/Users/jiaming/.workbuddy/binaries/python/versions/3.13.12/bin/python3"
if [ ! -x "$PY" ]; then PY="$(command -v python3)"; fi
if [ -z "$PY" ]; then echo "未找到 Python 3，请先安装 Python 3.10+"; read -r -p "按回车退出…"; exit 1; fi
echo "==============================================="
echo "  ReconFlow · HW 标准自动化渗透测试平台"
echo "  浏览器将自动打开；关闭本窗口即停止服务"
echo "==============================================="
exec "$PY" app/server.py 8848
