#!/usr/bin/env bash
# ReconFlow control for Linux: open | start | stop | restart | status | logs
# Installed by platforms/linux/install.sh (which replaces __ROOT__ with the repo path).
ROOT="__ROOT__"
PORT=8848
URL="http://127.0.0.1:$PORT"
LOG="${XDG_STATE_HOME:-$HOME/.local/state}/reconflow/service.log"
PY="$(command -v python3 || true)"

health() { curl -fsS -m 2 --noproxy '*' "$URL/api/health" >/dev/null 2>&1; }

start() {
  if health; then return 0; fi
  if [ -z "$PY" ]; then echo "python3 not found — install Python 3.10+" >&2; return 1; fi
  mkdir -p "$(dirname "$LOG")"
  cd "$ROOT" || return 1
  RECONFLOW_NO_BROWSER=1 PYTHONUNBUFFERED=1 nohup "$PY" "$ROOT/app/server.py" "$PORT" >> "$LOG" 2>&1 &
  disown 2>/dev/null || true
  for _ in $(seq 1 40); do health && return 0; sleep 0.25; done
  echo "service did not come up — see $LOG" >&2
  return 1
}

stop() {
  if pkill -f "app/server.py $PORT" 2>/dev/null; then echo "ReconFlow stopped"; else echo "ReconFlow was not running"; fi
}

case "${1:-open}" in
  open)
    start || exit 1
    if command -v xdg-open >/dev/null 2>&1; then xdg-open "$URL" >/dev/null 2>&1 &
    else echo "$URL"; fi ;;
  start)   start && echo "ReconFlow running at $URL" ;;
  stop)    stop ;;
  restart) stop >/dev/null; sleep 0.8; start && echo "ReconFlow restarted at $URL" ;;
  status)  if health; then echo "running  $URL"; else echo "not running"; fi ;;
  logs)    tail -n 200 -f "$LOG" ;;
  *)       echo "usage: reconflow open|start|stop|restart|status|logs" ;;
esac
