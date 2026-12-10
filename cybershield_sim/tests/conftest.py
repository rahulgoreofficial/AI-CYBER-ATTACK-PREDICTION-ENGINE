"""Shared pytest helpers for spawning CyberShield simulation services on free ports."""

from __future__ import annotations

import os
from pathlib import Path
import socket
import subprocess
import sys
import time
from typing import Any

import requests


ROOT_DIR = Path(__file__).resolve().parent.parent
MOCK_ENGINE_PY = ROOT_DIR / "mock_engine" / "mock_engine.py"
TARGET_PY = ROOT_DIR / "target_app" / "target.py"
ATTACKER_PY = ROOT_DIR / "attacker_app" / "attacker.py"

http = requests.Session()
http.trust_env = False


def get_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def wait_http_ready(url: str, timeout: float = 12.0) -> None:
    deadline = time.monotonic() + timeout
    last_err: Any = None
    while time.monotonic() < deadline:
        try:
            r = http.get(url, timeout=1.0)
            if r.status_code < 500:
                return
        except Exception as exc:
            last_err = exc
        time.sleep(0.15)
    raise RuntimeError(f"Service at {url} did not become ready in {timeout}s: {last_err}")


def spawn_service(cmd: list[str], cwd: Path) -> subprocess.Popen[str]:
    env = os.environ.copy()
    env["PYTHONUNBUFFERED"] = "1"
    return subprocess.Popen(
        cmd,
        cwd=str(cwd),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        text=True,
    )


def terminate_process(proc: subprocess.Popen[str]) -> None:
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=4)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=3)
