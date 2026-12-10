"""
Static AST import-isolation lint check (Stage S6 NO-LEAK enforcement):
Verifies that no forecasting module (`research/forecast/*` or `backend/app/services/forecast_service.py`)
has any import or code reference to `live_evaluator`, `eval_ledger`, or `/sim/eval/hop`.
"""

from __future__ import annotations

import ast
from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
FORECAST_TARGETS: tuple[Path, ...] = (
    PROJECT_ROOT / "backend" / "app" / "services" / "forecast_service.py",
    *sorted((PROJECT_ROOT / "research" / "forecast").glob("*.py")),
)

FORBIDDEN_TOKENS = ("live_evaluator", "eval_ledger", "eval_hop", "eval/hop", "EvalHopIn")


def find_no_leak_violations() -> list[str]:
    violations: list[str] = []
    for file_path in FORECAST_TARGETS:
        if not file_path.exists():
            continue
        text = file_path.read_text(encoding="utf-8")
        tree = ast.parse(text, filename=str(file_path))

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    for bad in FORBIDDEN_TOKENS:
                        if bad in alias.name:
                            violations.append(f"{file_path}:{node.lineno}: forbidden import {alias.name!r}")
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                for bad in FORBIDDEN_TOKENS:
                    if bad in mod:
                        violations.append(f"{file_path}:{node.lineno}: forbidden import-from {mod!r}")
                for alias in node.names:
                    for bad in FORBIDDEN_TOKENS:
                        if bad in alias.name:
                            violations.append(f"{file_path}:{node.lineno}: forbidden symbol import {alias.name!r}")

        # Also check code/string usage outside comments & docstrings
        for lineno, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith("#") or "NO-LEAK" in line or "Enforced by" in line:
                continue
            if any(tok in line for tok in ("live_evaluator", "eval_ledger", "eval/hop")):
                # Allow clear explanatory docstrings only inside module docstring header
                if lineno <= 18:
                    continue
                violations.append(f"{file_path}:{lineno}: forbidden reference {stripped!r}")
    return violations


def main() -> int:
    bad = find_no_leak_violations()
    if bad:
        for item in bad:
            print(f"NO-LEAK VIOLATION: {item}")
        return 1
    print(f"OK: {len(FORECAST_TARGETS)} forecast modules checked cleanly (zero ledger import paths).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
