#!/usr/bin/env bash
set -Eeuo pipefail
REPO_RAW_URL="https://raw.githubusercontent.com/tuyenht/csf-da-hardener/main"
SCRIPT_NAME="csf-da-hardener.sh"
DEST="/usr/local/sbin/${SCRIPT_NAME}"
curl -fsSL "$REPO_RAW_URL/$SCRIPT_NAME" -o "$DEST"
chmod +x "$DEST"
exec "$DEST" "$@"
