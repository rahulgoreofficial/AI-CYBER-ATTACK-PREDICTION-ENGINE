#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
PYTHON_BIN="${PYTHON_BIN:-python3}"
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  PYTHON_BIN="python"
fi
echo "Starting CyberShield AI Monitored Endpoint (pass --engine http://<MAIN_PC_IP>:8000)..."
exec "$PYTHON_BIN" target.py "$@"
