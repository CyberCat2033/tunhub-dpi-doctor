#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_DIR="${HOME:?}/.local/bin"
APP_DIR="${HOME:?}/.local/share/applications"
GC_DIR="${HOME:?}/.config/user-hygiene-gc/rules.d"
BIN_PATH="${BIN_DIR}/tunhub-dpi-doctor"
DESKTOP_PATH="${APP_DIR}/tunhub-dpi-doctor.desktop"
GC_RULE_PATH="${GC_DIR}/tunhub-dpi-doctor.json"

mkdir -p "$BIN_DIR" "$APP_DIR"

echo "==> Building tunhub-dpi-doctor..."
(cd "$ROOT_DIR" && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o "${BIN_PATH}.tmp" ./cmd/tunhub-dpi-doctor)
chmod 0755 "${BIN_PATH}.tmp"
mv -f "${BIN_PATH}.tmp" "$BIN_PATH"

echo "==> Registering TunHub Tier-2 plugin manifest..."
"$BIN_PATH" --install-tunhub-plugin

echo "==> Installing desktop entry..."
cat > "$DESKTOP_PATH" <<EOF
[Desktop Entry]
Type=Application
Name=TunHub DPI Doctor
Comment=Live ISP, DPI, TSPU, GFW, and QUIC/UDP diagnostics for TunHub
Exec=${BIN_PATH} --app
Icon=network-wired
Terminal=false
Categories=Network;Monitor;
EOF
if command -v desktop-file-validate >/dev/null; then desktop-file-validate "$DESKTOP_PATH"; fi

if command -v user-hygiene-gc >/dev/null; then
mkdir -p "$GC_DIR"
echo "==> Installing user-hygiene-gc rule..."
cat > "$GC_RULE_PATH" <<'EOF'
{
  "rules": [
    {
      "id": "tunhub-dpi-doctor-reports",
      "kind": "max_age",
      "base": "~/.cache/tunhub-dpi-doctor",
      "globs": ["reports/*.json"],
      "days": 30
    }
  ]
}
EOF
user-hygiene-gc --validate
fi

echo "==> Installed successfully:"
echo "  Binary:   $BIN_PATH"
echo "  Desktop:  $DESKTOP_PATH"
