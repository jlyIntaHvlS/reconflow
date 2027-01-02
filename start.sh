#!/usr/bin/env bash
# ReconFlow quick start (macOS / Linux): double-click or `bash start.sh`
cd "$(dirname "$0")" || exit 1
PY=$(command -v python3 || command -v python)
if [ -z "$PY" ]; then echo "Python 3.9+ is required"; exit 1; fi
echo "Starting ReconFlow on http://127.0.0.1:8848/ ..."
"$PY" app/server.py 8848
