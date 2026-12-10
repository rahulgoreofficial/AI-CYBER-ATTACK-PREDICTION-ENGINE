#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
PYTHON_BIN="${PYTHON_BIN:-python3}"
if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  PYTHON_BIN="python"
fi
echo "Starting CyberShield AI Synthetic Telemetry Generator (default --engine http://127.0.0.1:8000)..."
exec "$PYTHON_BIN" attacker.py "$@"
