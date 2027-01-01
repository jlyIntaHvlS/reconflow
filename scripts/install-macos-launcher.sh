#!/bin/bash
# Install the macOS launcher for ReconFlow:
#   1. ~/Applications/ReconFlow.app  — double-click (or Spotlight "ReconFlow") opens the platform
#   2. launchd user agent com.reconflow.platform — starts at login, restarts on crash, no terminal window
#      (program = the app bundle's own executable in --serve mode, so macOS attributes the
#       Documents-folder permission prompt to "ReconFlow")
#   3. ~/.local/bin/reconflow CLI — reconflow open|start|stop|restart|status|logs
# Usage: bash scripts/install-macos-launcher.sh
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# Prefer a full python3 build (it shows the macOS folder-access prompt); fall back to system python
PY=""
for c in "/Users/jiaming/.hermes/tools"/python-3.*/bin/python3 /opt/homebrew/bin/python3 /usr/local/bin/python3; do
  [ -x "$c" ] && PY="$c" && break
done
[ -n "$PY" ] || PY="/usr/bin/python3"
[ -x "$PY" ] || PY="$(command -v python3)"
PORT=8848
URL="http://127.0.0.1:$PORT"
LABEL="com.reconflow.platform"
APP="$HOME/Applications/ReconFlow.app"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
LOGDIR="$HOME/Library/Logs/ReconFlow"
UID_NUM="$(id -u)"

mkdir -p "$HOME/Applications" "$HOME/Library/LaunchAgents" "$HOME/.local/bin" "$LOGDIR"

# 1) app bundle -------------------------------------------------------------
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cat > "$APP/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>ReconFlow</string>
  <key>CFBundleDisplayName</key><string>ReconFlow</string>
  <key>CFBundleIdentifier</key><string>com.reconflow.launcher</string>
  <key>CFBundleVersion</key><string>3.0.0</string>
  <key>CFBundleShortVersionString</key><string>3.0.0</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleExecutable</key><string>launcher</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>LSUIElement</key><true/>
  <key>NSHighResolutionCapable</key><true/>
</dict>
</plist>
EOF
cat > "$APP/Contents/MacOS/launcher" <<EOF
#!/bin/bash
# ReconFlow launcher.
#   --serve : foreground server (used by the launchd agent)
#   no args : make sure the service is up, then open it in the browser
URL="$URL"
LABEL="$LABEL"
REPO="$ROOT"
PLIST="\$HOME/Library/LaunchAgents/\$LABEL.plist"
UID_NUM="\$(id -u)"
LOG="\$HOME/Library/Logs/ReconFlow/service.log"

if [ "\$1" = "--serve" ]; then
  mkdir -p "\$HOME/Library/Logs/ReconFlow"
  cd "\$REPO" || exit 1
  export RECONFLOW_NO_BROWSER=1 PYTHONUNBUFFERED=1
  exec "$PY" "\$REPO/app/server.py" $PORT >> "\$LOG" 2>&1
fi

if ! curl -s -m 2 --noproxy '*' "\$URL/api/health" >/dev/null 2>&1; then
  launchctl kickstart -k "gui/\$UID_NUM/\$LABEL" >/dev/null 2>&1 \\
    || launchctl bootstrap "gui/\$UID_NUM" "\$PLIST" >/dev/null 2>&1
  for i in \$(seq 1 120); do
    curl -s -m 1 --noproxy '*' "\$URL/api/health" >/dev/null 2>&1 && break
    sleep 0.25
  done
fi
open "\$URL"
EOF
chmod +x "$APP/Contents/MacOS/launcher"

# icon: render favicon.svg → iconset → AppIcon.icns
TMP="$(mktemp -d)"
if qlmanage -t -s 1024 -o "$TMP" "$ROOT/app/static/favicon.svg" >/dev/null 2>&1 && [ -f "$TMP/favicon.svg.png" ]; then
  ICONSET="$TMP/AppIcon.iconset"
  mkdir -p "$ICONSET"
  for s in 16 32 128 256 512; do
    sips -z $s $s "$TMP/favicon.svg.png" --out "$ICONSET/icon_${s}x${s}.png" >/dev/null
    d=$((s * 2))
    sips -z $d $d "$TMP/favicon.svg.png" --out "$ICONSET/icon_${s}x${s}@2x.png" >/dev/null
  done
  iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/AppIcon.icns" 2>/dev/null || true
fi
rm -rf "$TMP"
codesign --force --deep -s - "$APP" >/dev/null 2>&1 || true

# 2) launchd agent ----------------------------------------------------------
cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key>
  <array>
    <string>$APP/Contents/MacOS/launcher</string>
    <string>--serve</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>5</integer>
</dict>
</plist>
EOF
chmod 644 "$PLIST"
launchctl bootout "gui/$UID_NUM/$LABEL" 2>/dev/null || true
sleep 1
launchctl bootstrap "gui/$UID_NUM" "$PLIST" 2>/dev/null || true
launchctl enable "gui/$UID_NUM/$LABEL" 2>/dev/null || true

# 3) CLI --------------------------------------------------------------------
cat > "$HOME/.local/bin/reconflow" <<EOF
#!/bin/bash
# ReconFlow control: open | start | stop | restart | status | logs
URL="$URL"
LABEL="$LABEL"
UID_NUM="\$(id -u)"
PLIST="\$HOME/Library/LaunchAgents/\$LABEL.plist"
case "\${1:-open}" in
  open)    "\$HOME/Applications/ReconFlow.app/Contents/MacOS/launcher" ;;
  start)   launchctl bootstrap "gui/\$UID_NUM" "\$PLIST" 2>/dev/null || launchctl kickstart "gui/\$UID_NUM/\$LABEL" ;;
  stop)    launchctl bootout "gui/\$UID_NUM/\$LABEL" 2>/dev/null && echo "ReconFlow stopped" ;;
  restart) launchctl kickstart -k "gui/\$UID_NUM/\$LABEL" && echo "ReconFlow restarted" ;;
  status)  if curl -s -m 2 --noproxy '*' "\$URL/api/health" >/dev/null 2>&1; then
             echo "running  \$URL"
           else echo "not running (macOS may be waiting for the folder-access prompt)"; fi ;;
  logs)    tail -f "\$HOME/Library/Logs/ReconFlow/service.log" ;;
  *)       echo "usage: reconflow open|start|stop|restart|status|logs" ;;
esac
EOF
chmod +x "$HOME/.local/bin/reconflow"

# wait for the service
for i in $(seq 1 40); do
  curl -s -m 1 --noproxy '*' "$URL/api/health" >/dev/null 2>&1 && break
  sleep 0.25
done
if curl -s -m 2 --noproxy '*' "$URL/api/health" >/dev/null 2>&1; then
  echo "ReconFlow ready: $URL  ·  app: $APP  ·  CLI: reconflow open|status|restart|stop"
else
  echo "ReconFlow installed, but the service has not answered yet."
  echo "macOS is probably showing a permission prompt: click Allow, or add"
  echo "  $APP"
  echo "to System Settings → Privacy & Security → Full Disk Access, then run: reconflow start"
fi
