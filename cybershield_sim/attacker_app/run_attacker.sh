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

if [[ $# -gt 0 ]]; then
  exec "$PYTHON_BIN" attacker.py "$@"
elif [[ -n "${CYBERSHIELD_ENGINE_URL:-}" || -f ".attacker_settings.json" ]]; then
  exec "$PYTHON_BIN" attacker.py --open
else
  exec "$PYTHON_BIN" attacker.py --engine "http://127.0.0.1:8000" --victim "http://127.0.0.1:9001" --open
fi
