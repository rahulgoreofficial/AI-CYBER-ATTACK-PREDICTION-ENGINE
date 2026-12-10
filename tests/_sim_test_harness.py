"""Shared runtime helpers exclusively for new `tests/test_sim_*.py` suites."""

from __future__ import annotations

import os
from pathlib import Path
import socket
import subprocess
import time
from typing import Any, Callable, Optional
import requests

PROJECT_ROOT = Path(__file__).resolve().parent.parent
VENV_PYTHON = str(PROJECT_ROOT / "venv" / "Scripts" / "python.exe")
TARGET_SCRIPT = str(PROJECT_ROOT / "cybershield_sim" / "target_app" / "target.py")
ATTACKER_SCRIPT = str(PROJECT_ROOT / "cybershield_sim" / "attacker_app" / "attacker.py")
LOGS_DIR = PROJECT_ROOT / "tests" / "logs"
SCREENSHOTS_DIR = PROJECT_ROOT / "tests" / "screenshots"


def free_port() -> int:
    """Bind an ephemeral loopback socket briefly to allocate a free TCP port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def http_req(
    method: str,
    url: str,
    timeout: float = 5.0,
    **kwargs: Any,
) -> requests.Response:
    """Execute direct localhost/LAN HTTP request bypassing sandbox env proxies."""
    with requests.Session() as sess:
        sess.trust_env = False
        return sess.request(method, url, timeout=timeout, **kwargs)


def wait_until(
    predicate: Callable[[], Any],
    timeout_s: float = 15.0,
    interval_s: float = 0.15,
    description: str = "condition",
) -> Any:
    """Poll predicate until truthy or raise AssertionError on timeout."""
    deadline = time.monotonic() + timeout_s
    last_exc: Optional[Exception] = None
    while time.monotonic() < deadline:
        try:
            res = predicate()
            if res:
                return res
        except Exception as exc:  # noqa: BLE001
            last_exc = exc
        time.sleep(interval_s)
    detail = f" (last error: {last_exc!r})" if last_exc is not None else ""
    raise AssertionError(f"Timed out after {timeout_s:.1f}s waiting for {description}{detail}")


class ManagedProcess:
    """Lifecycle wrapper for subprocesses with stdin=DEVNULL and log capture."""

    def __init__(
        self,
        cmd: list[str],
        log_path: Path,
        cwd: Optional[Path] = None,
        extra_env: Optional[dict[str, str]] = None,
    ) -> None:
        self.cmd = cmd
        self.log_path = log_path
        self.cwd = cwd or PROJECT_ROOT
        self.extra_env = extra_env or {}
        self.proc: Optional[subprocess.Popen[str]] = None
        self._log_file: Optional[Any] = None

    def start(self) -> "ManagedProcess":
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        self._log_file = open(self.log_path, "w", encoding="utf-8", errors="replace")
        env = os.environ.copy()
        env.update(self.extra_env)
        self.proc = subprocess.Popen(
            self.cmd,
            cwd=str(self.cwd),
            stdin=subprocess.DEVNULL,
            stdout=self._log_file,
            stderr=subprocess.STDOUT,
            env=env,
            text=True,
        )
        return self

    def stop(self) -> None:
        if self.proc is not None and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=3.0)
        self.proc = None
        if self._log_file is not None:
            try:
                self._log_file.flush()
                self._log_file.close()
            except Exception:
                pass
            self._log_file = None


def spawn_backend(port: int, db_path: Path, log_path: Path) -> ManagedProcess:
    """Start main FastAPI backend on `port` with isolated SQLite DB."""
    proc = ManagedProcess(
        cmd=[
            VENV_PYTHON,
            "-m",
            "uvicorn",
            "backend.app.main:app",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
        ],
        log_path=log_path,
        extra_env={
            "CYBERSHIELD_SIM_AUDIT_DB": str(db_path),
            "PYTHONUNBUFFERED": "1",
        },
    ).start()
    wait_until(
        lambda: _health_ok(f"http://127.0.0.1:{port}"),
        timeout_s=25.0,
        interval_s=0.25,
        description=f"backend /health on port {port}",
    )
    return proc


def _health_ok(base_url: str) -> bool:
    resp = http_req("GET", f"{base_url}/health", timeout=2.0)
    return resp.status_code == 200 and resp.json().get("status") == "healthy"
