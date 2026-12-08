#!/bin/sh
# Linux / macOS launcher. Needs Python 3.8+ (no pip packages) and the xray binary next to this file.
# Optional: PANEL_USER, PANEL_PASS (login), PORT (default 8765), BIND (default 127.0.0.1 without a password), DATA_DIR.
cd "$(dirname "$0")" || exit 1
PY=$(command -v python3 || command -v python) || { echo "Python 3 is required"; exit 1; }
[ -x ./xray ] || chmod +x ./xray 2>/dev/null
if [ -z "$PANEL_PASS" ]; then
  BIND=${BIND:-127.0.0.1}
  echo "No PANEL_PASS set: panel has no login and listens on $BIND only. Set PANEL_PASS to protect it / use BIND=0.0.0.0."
fi
export BIND
# the panel's "restart" button exits with code 0; Ctrl-C / errors leave the loop
while true; do
  "$PY" -u app/server.py
  [ $? -eq 0 ] || break
  sleep 1
done
