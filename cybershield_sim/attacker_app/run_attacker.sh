#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

if [[ -x "../../venv/bin/python" ]]; then
  PYTHON_BIN="../../venv/bin/python"
elif [[ -n "${PYTHON_BIN:-}" ]]; then
  PYTHON_BIN="$PYTHON_BIN"
elif command -v python3 >/dev/null 2>&1; then
  PYTHON_BIN="python3"
else
  PYTHON_BIN="python"
fi

if [[ $# -eq 0 && -z "${CYBERSHIELD_ENGINE_URL:-}" && ! -f ".attacker_settings.json" && -t 0 ]]; then
  read -r -p "Enter Main Engine URL [http://127.0.0.1:8000]: " ENG_URL
  ENG_URL="${ENG_URL:-http://127.0.0.1:8000}"
  echo "Starting CyberShield AI Synthetic Telemetry Generator (--engine $ENG_URL)..."
  exec "$PYTHON_BIN" attacker.py --engine "$ENG_URL" --save-engine
fi

echo "Starting CyberShield AI Synthetic Telemetry Generator..."
exec "$PYTHON_BIN" attacker.py "$@"
