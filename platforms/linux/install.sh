#!/usr/bin/env bash
# Install the ReconFlow launcher on Linux:
#   · ~/.local/bin/reconflow                      CLI: open|start|stop|restart|status|logs
#   · ~/.local/share/applications/reconflow.desktop   app-menu entry (icon + "Open ReconFlow")
#   · ~/.local/share/icons/hicolor/scalable/apps/reconflow.svg
#   · optional --autostart: ~/.config/autostart/reconflow.desktop (start the service at login)
# Usage: bash platforms/linux/install.sh [--autostart]
set -e
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="$HOME/.local/bin"
APPS="$HOME/.local/share/applications"
ICONS="$HOME/.local/share/icons/hicolor/scalable/apps"
AUTOSTART="$HOME/.config/autostart"
mkdir -p "$BIN" "$APPS" "$ICONS"

# CLI: bake the repo path in (escape & and | for sed)
ESC_ROOT="$(printf '%s' "$ROOT" | sed -e 's/[&|]/\\&/g')"
sed "s|__ROOT__|$ESC_ROOT|g" "$ROOT/platforms/linux/reconflow.sh" > "$BIN/reconflow"
chmod +x "$BIN/reconflow"

cp "$ROOT/app/static/favicon.svg" "$ICONS/reconflow.svg"

cat > "$APPS/reconflow.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=ReconFlow
Comment=Local exposure assessment platform
Exec=$BIN/reconflow open
Icon=reconflow
Terminal=false
Categories=Network;Security;
StartupNotify=false
EOF

if [ "$1" = "--autostart" ]; then
  mkdir -p "$AUTOSTART"
  cat > "$AUTOSTART/reconflow.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=ReconFlow service
Exec=$BIN/reconflow start
Icon=reconflow
Terminal=false
X-GNOME-Autostart-enabled=true
EOF
fi

command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$APPS" >/dev/null 2>&1 || true
command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -q "$HOME/.local/share/icons/hicolor" >/dev/null 2>&1 || true

echo "installed: $BIN/reconflow  ·  menu entry: ReconFlow  ·  repo: $ROOT"
echo "run: reconflow open    (ensure ~/.local/bin is in PATH)"
