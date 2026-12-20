#!/usr/bin/env bash
# One-line install:
#   curl -fsSL https://raw.githubusercontent.com/KavyaBSreplaice/agent-firewall/main/install.sh | bash
set -euo pipefail

DIR="$HOME/.agent-firewall"
REPO="https://github.com/KavyaBSreplaice/agent-firewall"
CORE_URL="https://github.com/KavyaBSreplaice/rattle-build/releases/latest/download/agent-firewall-core-linux-x86_64"

command -v node >/dev/null || { echo "agent-firewall needs Node 18+ (https://nodejs.org)"; exit 1; }
command -v git  >/dev/null || { echo "agent-firewall needs git"; exit 1; }

echo "🛡️  Installing agent-firewall into $DIR"
if [ -d "$DIR/.git" ]; then git -C "$DIR" pull -q; else git clone -q "$REPO" "$DIR"; fi

mkdir -p "$DIR/bin"
if curl -fsSL -o "$DIR/bin/agent-firewall-core-linux-x86_64" "$CORE_URL"; then
  chmod +x "$DIR/bin/agent-firewall-core-linux-x86_64"
  echo "✔ Downloaded the proof-checked Rattle core"
  if [ "$(uname -s)-$(uname -m)" != "Linux-x86_64" ]; then
    if command -v docker >/dev/null; then
      echo "  (not x86_64 Linux: the core runs in Docker)"
      docker pull -q --platform linux/amd64 busybox >/dev/null || true
    else
      rm -f "$DIR/bin/agent-firewall-core-linux-x86_64"
      echo "  ! Docker not found: using the JavaScript rules only (still blocks the same attacks, but not proven)"
    fi
  fi
else
  echo "  ! Rattle core not available yet: using the JavaScript rules only"
fi

node "$DIR/install.js"
echo
echo "Done. Restart Claude Code. Uninstall any time: node $DIR/install.js --uninstall"
