#!/bin/bash
# Build and install ReconFlow.app — the native macOS menu-bar app (Swift/AppKit).
#   · menu-bar item shows service state (radar / dashed circle)
#   · menu: Open platform · Start / Stop / Restart service · Open project · Logs · Launch at login
#   · URL scheme: reconflow://open
# Usage: bash platforms/macos/build-app.sh
set -e
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
APP="$HOME/Applications/ReconFlow.app"
SRC="$ROOT/platforms/macos/ReconFlowBar.swift"
TMP="$(mktemp -d)"

mkdir -p "$HOME/Applications"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"

echo "compilinging menu bar app…"
swiftc -O -swift-version 5 -framework AppKit -framework ServiceManagement \
  -o "$APP/Contents/MacOS/ReconFlow" "$SRC"

cat > "$APP/Contents/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>ReconFlow</string>
  <key>CFBundleDisplayName</key><string>ReconFlow</string>
  <key>CFBundleIdentifier</key><string>com.reconflow.menubar</string>
  <key>CFBundleVersion</key><string>3.1.0</string>
  <key>CFBundleShortVersionString</key><string>3.1.0</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleExecutable</key><string>ReconFlow</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>LSUIElement</key><true/>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSDocumentsFolderUsageDescription</key><string>ReconFlow runs its local assessment platform from the project folder in your Documents folder.</string>
  <key>NSDesktopFolderUsageDescription</key><string>ReconFlow may read report files you keep on the Desktop.</string>
  <key>NSDownloadsFolderUsageDescription</key><string>ReconFlow may read exported reports in Downloads.</string>
  <key>CFBundleURLTypes</key>
  <array>
    <dict>
      <key>CFBundleURLName</key><string>ReconFlow</string>
      <key>CFBundleURLSchemes</key>
      <array><string>reconflow</string></array>
    </dict>
  </array>
</dict>
</plist>
EOF

# icon: favicon.svg → icns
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
# refresh LaunchServices registration so `open reconflow://` and Spotlight know the app
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$APP" >/dev/null 2>&1 || true
# reconflow CLI (drives the menu-bar app through its URL scheme)
cat > "$HOME/.local/bin/reconflow" <<'EOF'
#!/bin/bash
# ReconFlow control: open | start | stop | restart | status | logs
case "${1:-open}" in
  open)    open "reconflow://open" ;;
  start)   open "reconflow://start" ;;
  stop)    open "reconflow://stop" ;;
  restart) open "reconflow://restart" ;;
  status)  if curl -s -m 2 --noproxy '*' http://127.0.0.1:8848/api/health >/dev/null 2>&1; then echo "running  http://127.0.0.1:8848"; else echo "not running"; fi ;;
  logs)    tail -f "$HOME/Library/Logs/ReconFlow/service.log" ;;
  *)       echo "usage: reconflow open|start|stop|restart|status|logs" ;;
esac
EOF
chmod +x "$HOME/.local/bin/reconflow"
echo "installed: $APP  ·  CLI: reconflow open|status|restart|stop"
