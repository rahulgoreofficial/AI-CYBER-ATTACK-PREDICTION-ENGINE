"""
CyberShield AI — Single-Click Desktop Launcher
==============================================
Starts BOTH the FastAPI Backend (:8000) and React/Vite Frontend (:5173) cleanly
in one click, monitors health readiness, auto-opens the browser, exposes LAN
URLs for multi-device lab demos, and terminates the full process tree on exit.
"""

from __future__ import annotations

import argparse
from collections import deque
import ctypes
from ctypes import wintypes
from datetime import datetime
import os
from pathlib import Path
import queue
import shutil
import socket
import subprocess
import sys
import threading
import time
import tkinter as tk
from tkinter import messagebox, ttk
from typing import Any, Callable, Optional
import webbrowser

import requests


PROJECT_ROOT = Path(__file__).resolve().parent
FRONTEND_DIR = PROJECT_ROOT / "frontend"
VENV_PYTHON = PROJECT_ROOT / "venv" / "Scripts" / "python.exe"
VITE_BIN_JS = FRONTEND_DIR / "node_modules" / "vite" / "bin" / "vite.js"
TARGET_SCRIPT = PROJECT_ROOT / "cybershield_sim" / "target_app" / "target.py"
ATTACKER_SCRIPT = PROJECT_ROOT / "cybershield_sim" / "attacker_app" / "attacker.py"

LOG_MAX_LINES = 1000


def detect_lan_ip() -> str:
    """Return local LAN IPv4 address (no outbound packets), fallback 127.0.0.1."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(0.4)
        sock.connect(("8.8.8.8", 80))
        return sock.getsockname()[0] or "127.0.0.1"
    except Exception:
        return "127.0.0.1"
    finally:
        try:
            sock.close()
        except Exception:
            pass


def is_port_in_use(port: int, host: str = "127.0.0.1") -> bool:
    """Check whether TCP `port` is already accepting connections locally."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.35)
        return s.connect_ex((host, port)) == 0


def probe_http(url: str, timeout: float = 1.2) -> tuple[bool, Optional[dict[str, Any]]]:
    """Probe local URL bypassing system HTTP proxy settings."""
    try:
        with requests.Session() as sess:
            sess.trust_env = False
            resp = sess.get(url, timeout=timeout)
            if resp.status_code != 200:
                return False, None
            ctype = resp.headers.get("content-type", "")
            if "application/json" in ctype:
                return True, resp.json()
            return True, None
    except Exception:
        return False, None


class _WinBasicLimitInfo(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class _WinIoCounters(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint64) for name in (
        "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
        "ReadTransferCount", "WriteTransferCount", "OtherTransferCount",
    )]


class _WinExtendedLimitInfo(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _WinBasicLimitInfo),
        ("IoInfo", _WinIoCounters),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class _WinJobObject:
    """Best-effort Win32 Job Object with KILL_ON_JOB_CLOSE so children never orphan."""

    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
    JOB_OBJECT_EXTENDED_LIMIT_INFO = 9

    def __init__(self) -> None:
        self.handle = None
        if os.name != "nt":
            return
        try:
            k32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            handle = k32.CreateJobObjectW(None, None)
            if not handle:
                return
            info = _WinExtendedLimitInfo()
            info.BasicLimitInformation.LimitFlags = self.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            ok = k32.SetInformationJobObject(
                handle,
                self.JOB_OBJECT_EXTENDED_LIMIT_INFO,
                ctypes.byref(info),
                ctypes.sizeof(info),
            )
            if ok:
                self.handle = handle
            else:
                k32.CloseHandle(handle)
        except Exception:
            self.handle = None

    def assign(self, proc: subprocess.Popen[Any]) -> None:
        if os.name != "nt" or not self.handle or proc.poll() is not None:
            return
        try:
            k32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            k32.AssignProcessToJobObject(self.handle, int(proc._handle))  # type: ignore[attr-defined]
        except Exception:
            pass

    def close(self) -> None:
        if os.name != "nt" or not self.handle:
            return
        try:
            ctypes.windll.kernel32.CloseHandle(self.handle)  # type: ignore[attr-defined]
        except Exception:
            pass
        self.handle = None


class LauncherController:
    """Framework-agnostic lifecycle orchestrator for Backend, Frontend, and optional Lab apps."""

    def __init__(
        self,
        backend_port: int = 8000,
        frontend_port: int = 5173,
        target_port: int = 9001,
        attacker_port: int = 9002,
        frontend_mode: str = "dev",
    ) -> None:
        self.backend_port = backend_port
        self.frontend_port = frontend_port
        self.target_port = target_port
        self.attacker_port = attacker_port
        self.frontend_mode = frontend_mode
        self.lan_ip = detect_lan_ip()

        self._lock = threading.RLock()
        self._procs: dict[str, Optional[subprocess.Popen[str]]] = {
            "backend": None,
            "frontend": None,
            "target": None,
            "attacker": None,
        }
        self._external: dict[str, bool] = {
            "backend": False,
            "frontend": False,
            "target": False,
            "attacker": False,
        }
        self._status: dict[str, str] = {
            "backend": "stopped",
            "frontend": "stopped",
            "target": "stopped",
            "attacker": "stopped",
        }
        self._log_queue: queue.Queue[tuple[str, str]] = queue.Queue()
        self._stop_monitors = threading.Event()
        self._job = _WinJobObject()

    @property
    def python_exe(self) -> str:
        return str(VENV_PYTHON) if VENV_PYTHON.exists() else sys.executable

    def resolve_frontend_command(self) -> tuple[list[str], Path]:
        node_bin = shutil.which("node") or "node"
        if VITE_BIN_JS.exists():
            subcmd = ["preview"] if self.frontend_mode == "preview" else []
            return (
                [node_bin, str(VITE_BIN_JS), *subcmd, "--host", "0.0.0.0", "--port", str(self.frontend_port), "--strictPort"],
                FRONTEND_DIR,
            )
        npm_bin = shutil.which("npm.cmd") or shutil.which("npm") or "npm.cmd"
        script_name = "preview" if self.frontend_mode == "preview" else "dev"
        return (
            [npm_bin, "run", script_name, "--", "--host", "0.0.0.0", "--port", str(self.frontend_port), "--strictPort"],
            FRONTEND_DIR,
        )

    def _emit_log(self, channel: str, line: str) -> None:
        stamp = datetime.now().strftime("%H:%M:%S")
        self._log_queue.put((channel, f"[{stamp}] {line.rstrip()}"))

    def drain_logs(self) -> list[tuple[str, str]]:
        out: list[tuple[str, str]] = []
        while True:
            try:
                out.append(self._log_queue.get_nowait())
            except queue.Empty:
                break
        return out

    def get_statuses(self) -> dict[str, str]:
        with self._lock:
            return dict(self._status)

    def _spawn_process(
        self,
        name: str,
        cmd: list[str],
        cwd: Path,
        extra_env: Optional[dict[str, str]] = None,
    ) -> Optional[subprocess.Popen[str]]:
        env = os.environ.copy()
        env["PYTHONUNBUFFERED"] = "1"
        if extra_env:
            env.update(extra_env)

        creation_flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
        try:
            proc = subprocess.Popen(
                cmd,
                cwd=str(cwd),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                env=env,
                text=True,
                encoding="utf-8",
                errors="replace",
                creationflags=creation_flags,
            )
        except Exception as exc:
            with self._lock:
                self._status[name] = "error"
            self._emit_log("system", f"ERROR starting {name}: {exc}")
            return None

        self._job.assign(proc)
        with self._lock:
            self._procs[name] = proc
            self._external[name] = False
            self._status[name] = "starting"

        def _reader() -> None:
            stream = proc.stdout
            if stream is None:
                return
            try:
                for raw in iter(stream.readline, ""):
                    if raw:
                        self._emit_log(name, raw)
            except Exception:
                pass
            finally:
                try:
                    stream.close()
                except Exception:
                    pass
                rc = proc.poll()
                with self._lock:
                    if self._procs.get(name) is proc and not self._stop_monitors.is_set():
                        if rc is not None and rc != 0 and self._status.get(name) != "stopping":
                            self._status[name] = "error"
                            self._emit_log("system", f"{name} exited unexpectedly (code {rc}).")
                        elif self._status.get(name) != "stopping":
                            self._status[name] = "stopped"

        threading.Thread(target=_reader, name=f"log-{name}", daemon=True).start()
        return proc

    def _monitor_readiness(self, name: str, url: str, check_json_healthy: bool = False) -> None:
        def _poll() -> None:
            while not self._stop_monitors.is_set():
                with self._lock:
                    proc = self._procs.get(name)
                    ext = self._external.get(name, False)
                    st = self._status.get(name)
                if st in ("stopped", "stopping", "error"):
                    return
                if proc is not None and proc.poll() is not None and not ext:
                    return
                ok, payload = probe_http(url, timeout=1.0)
                if ok and (not check_json_healthy or (isinstance(payload, dict) and payload.get("status") == "healthy")):
                    with self._lock:
                        if self._status.get(name) == "starting":
                            self._status[name] = "online"
                            self._emit_log("system", f"{name.capitalize()} is ONLINE at {url}")
                    return
                time.sleep(0.35)

        threading.Thread(target=_poll, name=f"ready-{name}", daemon=True).start()

    def start_backend(self) -> None:
        with self._lock:
            if self._status["backend"] in ("starting", "online"):
                return
        url = f"http://127.0.0.1:{self.backend_port}/health"
        if is_port_in_use(self.backend_port):
            ok, data = probe_http(url, timeout=1.0)
            if ok and isinstance(data, dict) and data.get("status") == "healthy":
                with self._lock:
                    self._external["backend"] = True
                    self._status["backend"] = "online"
                self._emit_log("system", f"Attached to already-running healthy backend on :{self.backend_port}.")
                return
            with self._lock:
                self._status["backend"] = "error"
            self._emit_log("system", f"Port {self.backend_port} is already occupied by another process.")
            return

        if not VENV_PYTHON.exists():
            self._emit_log("system", f"venv Python not found at {VENV_PYTHON}; falling back to {sys.executable}.")
        cmd = [
            self.python_exe,
            "-m",
            "uvicorn",
            "backend.app.main:app",
            "--host",
            "0.0.0.0",
            "--port",
            str(self.backend_port),
        ]
        self._emit_log("system", f"Starting Backend on 0.0.0.0:{self.backend_port} ...")
        if os.name == "nt" and VENV_PYTHON.exists():
            self._emit_log(
                "system",
                f"LAN/Mobile Tip: if other devices time out on :{self.target_port}/:{self.backend_port}, allow TCP 8000,5173,9001,9002 in Windows Firewall ('Copy Firewall Rule').",
            )
        if self._spawn_process("backend", cmd, PROJECT_ROOT):
            self._monitor_readiness("backend", url, check_json_healthy=True)

    def start_frontend(self) -> None:
        with self._lock:
            if self._status["frontend"] in ("starting", "online"):
                return
        url = f"http://127.0.0.1:{self.frontend_port}"
        if not FRONTEND_DIR.exists():
            with self._lock:
                self._status["frontend"] = "error"
            self._emit_log("system", f"Frontend directory missing: {FRONTEND_DIR}")
            return
        if is_port_in_use(self.frontend_port):
            ok, _ = probe_http(url, timeout=1.0)
            if ok:
                with self._lock:
                    self._external["frontend"] = True
                    self._status["frontend"] = "online"
                self._emit_log("system", f"Attached to already-running frontend on :{self.frontend_port}.")
                return
            with self._lock:
                self._status["frontend"] = "error"
            self._emit_log("system", f"Port {self.frontend_port} is already occupied by another process.")
            return

        cmd, cwd = self.resolve_frontend_command()
        extra_env = {"VITE_API_BASE": f"http://{self.lan_ip}:{self.backend_port}"} if self.backend_port != 8000 else None
        self._emit_log("system", f"Starting Frontend on 0.0.0.0:{self.frontend_port} ...")
        if self._spawn_process("frontend", cmd, cwd, extra_env=extra_env):
            self._monitor_readiness("frontend", url, check_json_healthy=False)

    def start_stack(self) -> None:
        """Start Backend + Frontend concurrently."""
        self._stop_monitors.clear()
        self.start_backend()
        self.start_frontend()

    def start_full_lab(self) -> None:
        """Start Backend + Frontend + Endpoint (:9001) + Generator (:9002) in one click."""
        self.start_stack()
        for kind in ("target", "attacker"):
            with self._lock:
                cur = self._status.get(kind)
            if cur not in ("starting", "online"):
                self.toggle_sim_companion(kind)

    def toggle_sim_companion(self, kind: str) -> None:
        """Start or stop optional local demo endpoint (:9001) or generator (:9002)."""
        if kind not in ("target", "attacker"):
            return
        with self._lock:
            cur = self._status.get(kind)
        if cur in ("starting", "online"):
            self.stop_service(kind)
            return
        if kind == "target":
            if not TARGET_SCRIPT.exists():
                self._emit_log("system", f"Missing {TARGET_SCRIPT}")
                return
            url = f"http://127.0.0.1:{self.target_port}/status"
            if is_port_in_use(self.target_port):
                ok, _ = probe_http(url, timeout=1.0)
                if ok:
                    with self._lock:
                        self._external["target"] = True
                        self._status["target"] = "online"
                    self._emit_log("system", f"Attached to already-running Endpoint on :{self.target_port}.")
                    return
                with self._lock:
                    self._status["target"] = "error"
                self._emit_log("system", f"Port {self.target_port} is already occupied by another process.")
                return
            # Leave --id/--name unset so target.py auto-identifies host or mobile LAN viewers dynamically.
            cmd = [
                self.python_exe,
                str(TARGET_SCRIPT),
                "--engine",
                f"http://{self.lan_ip}:{self.backend_port}",
                "--host",
                "0.0.0.0",
                "--port",
                str(self.target_port),
            ]
            self._emit_log(
                "system",
                f"Starting Demo Endpoint on :{self.target_port} (Mobile/LAN URL: http://{self.lan_ip}:{self.target_port}) ...",
            )
            if self._spawn_process("target", cmd, PROJECT_ROOT):
                self._monitor_readiness("target", url, check_json_healthy=False)
        else:
            if not ATTACKER_SCRIPT.exists():
                self._emit_log("system", f"Missing {ATTACKER_SCRIPT}")
                return
            url = f"http://127.0.0.1:{self.attacker_port}/api/state"
            if is_port_in_use(self.attacker_port):
                ok, _ = probe_http(url, timeout=1.0)
                if ok:
                    with self._lock:
                        self._external["attacker"] = True
                        self._status["attacker"] = "online"
                    self._emit_log("system", f"Attached to already-running Generator on :{self.attacker_port}.")
                    return
                with self._lock:
                    self._status["attacker"] = "error"
                self._emit_log("system", f"Port {self.attacker_port} is already occupied by another process.")
                return
            cmd = [
                self.python_exe,
                str(ATTACKER_SCRIPT),
                "--engine",
                f"http://{self.lan_ip}:{self.backend_port}",
                "--victim",
                f"http://{self.lan_ip}:{self.target_port}",
                "--host",
                "0.0.0.0",
                "--port",
                str(self.attacker_port),
            ]
            self._emit_log("system", f"Starting Demo Generator on :{self.attacker_port} ...")
            if self._spawn_process("attacker", cmd, PROJECT_ROOT):
                self._monitor_readiness("attacker", url, check_json_healthy=False)

    def stop_service(self, name: str) -> None:
        with self._lock:
            proc = self._procs.get(name)
            self._procs[name] = None
            self._external[name] = False
            self._status[name] = "stopping" if proc else "stopped"
        if proc is not None:
            if proc.poll() is None:
                self._emit_log("system", f"Stopping {name} (PID {proc.pid}) ...")
                try:
                    proc.terminate()
                    proc.wait(timeout=4.0)
                except Exception:
                    try:
                        proc.kill()
                        proc.wait(timeout=2.0)
                    except Exception:
                        pass
            if proc.stdout is not None:
                try:
                    proc.stdout.close()
                except Exception:
                    pass
        with self._lock:
            self._status[name] = "stopped"

    def stop_all(self) -> None:
        """Stop all child processes launched by this controller."""
        self._stop_monitors.set()
        for name in ("attacker", "target", "frontend", "backend"):
            self.stop_service(name)
        self._emit_log("system", "All managed CyberShield services stopped.")

    def shutdown(self) -> None:
        self.stop_all()
        self._job.close()


class LauncherApp:
    """Dark SOC-styled Tkinter GUI around LauncherController."""

    BG = "#0b0b14"
    CARD = "#131324"
    CARD_ALT = "#191930"
    BORDER = "#2a2a44"
    TEXT = "#e8e8f0"
    MUTED = "#94a3b8"
    PURPLE = "#9b5cff"
    GREEN = "#2ecc71"
    AMBER = "#ffb020"
    RED = "#ff4d5a"
    BLUE = "#6c8cff"

    def __init__(
        self,
        controller: LauncherController,
        auto_start: bool = True,
        auto_open_browser: bool = True,
        with_lab: bool = False,
    ) -> None:
        self.ctrl = controller
        self.auto_open_browser = auto_open_browser
        self.with_lab = with_lab
        self._browser_opened_this_run = False
        self._closing = False
        self._log_buffers: dict[str, deque[str]] = {
            "backend": deque(maxlen=LOG_MAX_LINES),
            "frontend": deque(maxlen=LOG_MAX_LINES),
            "target": deque(maxlen=LOG_MAX_LINES),
            "attacker": deque(maxlen=LOG_MAX_LINES),
            "system": deque(maxlen=LOG_MAX_LINES),
        }

        self.root = tk.Tk()
        self.root.title("CyberShield AI — Unified Stack Launcher")
        self.root.geometry("980x660")
        self.root.minsize(820, 540)
        self.root.configure(bg=self.BG)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

        self.auto_open_var = tk.BooleanVar(value=auto_open_browser)
        self._active_tab = "backend"

        self._build_ui()
        self._poll_loop()

        if auto_start:
            self.root.after(120, self._handle_start_full_lab if with_lab else self._handle_start)

    def _build_ui(self) -> None:
        pad = {"padx": 16, "pady": 8}

        # Header
        hdr = tk.Frame(self.root, bg=self.CARD, highlightbackground=self.BORDER, highlightthickness=1)
        hdr.pack(fill="x", padx=16, pady=(14, 8))

        left = tk.Frame(hdr, bg=self.CARD)
        left.pack(side="left", padx=14, pady=12)
        tk.Label(
            left, text="CYBERSHIELD AI — STACK LAUNCHER", bg=self.CARD, fg="#ffffff",
            font=("Segoe UI", 13, "bold"),
        ).pack(anchor="w")
        tk.Label(
            left,
            text=f"Single-Click Backend (FastAPI :{self.ctrl.backend_port}) + Frontend (Vite :{self.ctrl.frontend_port}) · LAN IP {self.ctrl.lan_ip}",
            bg=self.CARD, fg=self.MUTED, font=("Segoe UI", 9),
        ).pack(anchor="w", pady=(2, 0))

        right = tk.Frame(hdr, bg=self.CARD)
        right.pack(side="right", padx=14, pady=12)
        tk.Button(
            right, text="Copy LAN Engine URL", bg=self.CARD_ALT, fg=self.TEXT,
            activebackground="#262646", activeforeground="#ffffff", relief="flat",
            padx=10, pady=5, font=("Segoe UI", 9, "bold"), cursor="hand2",
            command=lambda: self._copy_text(f"http://{self.ctrl.lan_ip}:{self.ctrl.backend_port}", "Engine URL"),
        ).pack(side="left", padx=4)
        tk.Button(
            right, text="Create Desktop Shortcut", bg=self.CARD_ALT, fg="#d8c3ff",
            activebackground="#262646", activeforeground="#ffffff", relief="flat",
            padx=10, pady=5, font=("Segoe UI", 9, "bold"), cursor="hand2",
            command=self._create_desktop_shortcut,
        ).pack(side="left", padx=4)

        # Service Cards Row
        cards = tk.Frame(self.root, bg=self.BG)
        cards.pack(fill="x", padx=16, pady=6)
        cards.columnconfigure(0, weight=1)
        cards.columnconfigure(1, weight=1)

        self._be_dot, self._be_lbl = self._make_service_card(
            cards, col=0, title=f"Backend API (Uvicorn :{self.ctrl.backend_port})",
            subtitle=f"http://localhost:{self.ctrl.backend_port}/docs  ·  http://{self.ctrl.lan_ip}:{self.ctrl.backend_port}",
        )
        self._fe_dot, self._fe_lbl = self._make_service_card(
            cards, col=1, title=f"Frontend SOC UI (Vite :{self.ctrl.frontend_port})",
            subtitle=f"http://localhost:{self.ctrl.frontend_port}  ·  http://{self.ctrl.lan_ip}:{self.ctrl.frontend_port}",
        )

        # Controls Row
        ctrl_bar = tk.Frame(self.root, bg=self.CARD, highlightbackground=self.BORDER, highlightthickness=1)
        ctrl_bar.pack(fill="x", padx=16, pady=6)

        btn_row = tk.Frame(ctrl_bar, bg=self.CARD)
        btn_row.pack(fill="x", padx=12, pady=10)

        self._start_btn = self._make_btn(btn_row, "▶ Start Backend + Frontend", self.PURPLE, self._handle_start)
        self._start_btn.pack(side="left", padx=(0, 8))

        self._full_lab_btn = self._make_btn(btn_row, "⚡ Start All 4 (Demo Lab)", self.AMBER, self._handle_start_full_lab)
        self._full_lab_btn.pack(side="left", padx=(0, 8))

        self._open_btn = self._make_btn(btn_row, "🌐 Open Dashboard", self.GREEN, self._open_dashboard)
        self._open_btn.pack(side="left", padx=(0, 8))

        self._restart_btn = self._make_btn(btn_row, "↺ Restart", self.BLUE, self._handle_restart)
        self._restart_btn.pack(side="left", padx=(0, 8))

        self._stop_btn = self._make_btn(btn_row, "■ Stop All", self.RED, self._handle_stop)
        self._stop_btn.pack(side="left", padx=(0, 8))

        tk.Checkbutton(
            btn_row, text="Auto-open browser when ready", variable=self.auto_open_var,
            bg=self.CARD, fg=self.TEXT, selectcolor=self.CARD_ALT,
            activebackground=self.CARD, activeforeground=self.TEXT, font=("Segoe UI", 9),
        ).pack(side="right", padx=6)

        # Optional 3-Device Demo Lab Companion Strip
        sim_bar = tk.Frame(ctrl_bar, bg=self.CARD)
        sim_bar.pack(fill="x", padx=12, pady=(0, 10))
        tk.Label(
            sim_bar, text="3-DEVICE LAB:", bg=self.CARD, fg=self.MUTED,
            font=("Segoe UI", 8, "bold"),
        ).pack(side="left", padx=(0, 8))
        self._tgt_btn = self._make_btn(
            sim_bar, f"Start Endpoint (:{self.ctrl.target_port})", self.CARD_ALT,
            lambda: self.ctrl.toggle_sim_companion("target"),
        )
        self._tgt_btn.pack(side="left", padx=(0, 4))
        self._make_btn(
            sim_bar, f"Open :{self.ctrl.target_port}", self.CARD_ALT,
            self._open_target_ui,
        ).pack(side="left", padx=(0, 4))
        self._make_btn(
            sim_bar, "Copy Mobile URL", self.CARD_ALT,
            lambda: self._copy_text(f"http://{self.ctrl.lan_ip}:{self.ctrl.target_port}", "Mobile Target URL"),
        ).pack(side="left", padx=(0, 8))
        self._atk_btn = self._make_btn(
            sim_bar, f"Start Generator (:{self.ctrl.attacker_port})", self.CARD_ALT,
            lambda: self.ctrl.toggle_sim_companion("attacker"),
        )
        self._atk_btn.pack(side="left", padx=(0, 4))
        self._make_btn(
            sim_bar, f"Open :{self.ctrl.attacker_port}", self.CARD_ALT,
            self._open_attacker_ui,
        ).pack(side="left", padx=(0, 6))
        if os.name == "nt":
            fw_cmd = (
                "New-NetFirewallRule -DisplayName 'CyberShield AI Lab' -Direction Inbound "
                "-Protocol TCP -LocalPort 8000,5173,9001,9002 -Action Allow -Profile Any"
            )
            self._make_btn(
                sim_bar, "Copy Firewall Rule", self.CARD_ALT,
                lambda: self._copy_text(fw_cmd, "Windows Firewall command (run in Admin PowerShell)"),
            ).pack(side="right", padx=(6, 0))

        # Log Console Area
        log_frame = tk.Frame(self.root, bg=self.CARD, highlightbackground=self.BORDER, highlightthickness=1)
        log_frame.pack(fill="both", expand=True, padx=16, pady=(6, 14))

        tab_hdr = tk.Frame(log_frame, bg=self.CARD)
        tab_hdr.pack(fill="x", padx=10, pady=(8, 4))

        self._tab_btns: dict[str, tk.Button] = {}
        for key, label in (
            ("backend", "Backend Logs"),
            ("frontend", "Frontend Logs"),
            ("target", "Endpoint (:9001)"),
            ("attacker", "Generator (:9002)"),
            ("system", "Launcher Events"),
        ):
            b = tk.Button(
                tab_hdr, text=label, relief="flat", padx=10, pady=4,
                font=("Segoe UI", 9, "bold"), cursor="hand2",
                command=lambda k=key: self._switch_tab(k),
            )
            b.pack(side="left", padx=(0, 6))
            self._tab_btns[key] = b

        tk.Button(
            tab_hdr, text="Clear Logs", bg=self.CARD_ALT, fg=self.MUTED, relief="flat",
            padx=9, pady=4, font=("Segoe UI", 8), cursor="hand2", command=self._clear_current_tab,
        ).pack(side="right")

        txt_wrap = tk.Frame(log_frame, bg="#080810")
        txt_wrap.pack(fill="both", expand=True, padx=10, pady=(2, 10))
        self._log_text = tk.Text(
            txt_wrap, bg="#080810", fg="#d8def0", insertbackground="#ffffff",
            font=("Consolas", 9), relief="flat", wrap="word", state="disabled",
        )
        scroll = ttk.Scrollbar(txt_wrap, orient="vertical", command=self._log_text.yview)
        self._log_text.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self._log_text.pack(side="left", fill="both", expand=True)

        self._switch_tab("backend")
        del pad  # Keep local helpers crisp

    def _make_service_card(self, parent: tk.Frame, col: int, title: str, subtitle: str) -> tuple[tk.Canvas, tk.Label]:
        card = tk.Frame(parent, bg=self.CARD, highlightbackground=self.BORDER, highlightthickness=1)
        card.grid(row=0, column=col, sticky="ew", padx=(0 if col == 0 else 6, 6 if col == 0 else 0))

        top = tk.Frame(card, bg=self.CARD)
        top.pack(fill="x", padx=12, pady=(10, 4))
        tk.Label(top, text=title, bg=self.CARD, fg="#ffffff", font=("Segoe UI", 10, "bold")).pack(side="left")

        status_wrap = tk.Frame(top, bg=self.CARD)
        status_wrap.pack(side="right")
        dot = tk.Canvas(status_wrap, width=10, height=10, bg=self.CARD, highlightthickness=0)
        dot.create_oval(1, 1, 9, 9, fill=self.MUTED, outline="", tags="dot")
        dot.pack(side="left", padx=(0, 5))
        lbl = tk.Label(status_wrap, text="STOPPED", bg=self.CARD, fg=self.MUTED, font=("Consolas", 9, "bold"))
        lbl.pack(side="left")

        tk.Label(card, text=subtitle, bg=self.CARD, fg=self.MUTED, font=("Consolas", 8)).pack(anchor="w", padx=12, pady=(0, 10))
        return dot, lbl

    def _make_btn(self, parent: tk.Frame, label: str, bg_color: str, cmd: Callable[[], None]) -> tk.Button:
        fg = "#0b0b14" if bg_color in (self.GREEN, self.AMBER) else "#ffffff"
        return tk.Button(
            parent, text=label, bg=bg_color, fg=fg, activebackground=bg_color, activeforeground=fg,
            relief="flat", padx=12, pady=6, font=("Segoe UI", 9, "bold"), cursor="hand2", command=cmd,
        )

    def _switch_tab(self, tab: str) -> None:
        self._active_tab = tab
        for k, btn in self._tab_btns.items():
            if k == tab:
                btn.configure(bg=self.PURPLE, fg="#ffffff")
            else:
                btn.configure(bg=self.CARD_ALT, fg=self.MUTED)
        self._log_text.configure(state="normal")
        self._log_text.delete("1.0", "end")
        buf = self._log_buffers.get(tab, deque())
        if buf:
            self._log_text.insert("end", "\n".join(buf) + "\n")
            self._log_text.see("end")
        self._log_text.configure(state="disabled")

    def _clear_current_tab(self) -> None:
        self._log_buffers[self._active_tab].clear()
        self._switch_tab(self._active_tab)

    def _copy_text(self, value: str, label: str) -> None:
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(value)
            self.ctrl._emit_log("system", f"Copied {label} to clipboard: {value}")
        except Exception:
            pass

    def _create_desktop_shortcut(self) -> None:
        bat_path = PROJECT_ROOT / "Launch CyberShield AI.bat"
        desktop = Path(os.path.join(os.path.expanduser("~"), "Desktop"))
        lnk_path = desktop / "CyberShield AI.lnk"
        if os.name != "nt" or not desktop.exists():
            messagebox.showinfo("Shortcut", f"Use launcher script directly:\n{bat_path}")
            return
        ps_script = (
            "$W = New-Object -ComObject WScript.Shell; "
            f"$S = $W.CreateShortcut('{str(lnk_path).replace(chr(39), chr(39)*2)}'); "
            f"$S.TargetPath = '{str(bat_path).replace(chr(39), chr(39)*2)}'; "
            f"$S.WorkingDirectory = '{str(PROJECT_ROOT).replace(chr(39), chr(39)*2)}'; "
            "$S.WindowStyle = 7; "
            "$S.Description = 'Launch CyberShield AI Backend & Frontend'; "
            "$S.Save()"
        )
        try:
            res = subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_script],
                capture_output=True,
                text=True,
                timeout=8.0,
                stdin=subprocess.DEVNULL,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0,
            )
            if res.returncode == 0 and lnk_path.exists():
                self.ctrl._emit_log("system", f"Created Desktop shortcut: {lnk_path}")
                messagebox.showinfo("Shortcut Created", f"Desktop shortcut created at:\n{lnk_path}")
            else:
                messagebox.showerror("Shortcut Error", res.stderr or "Failed to create shortcut")
        except Exception as exc:
            messagebox.showerror("Shortcut Error", str(exc))

    def _handle_start(self) -> None:
        self._browser_opened_this_run = False
        self.ctrl.start_stack()

    def _handle_start_full_lab(self) -> None:
        self._browser_opened_this_run = False
        self.ctrl.start_full_lab()

    def _handle_stop(self) -> None:
        self._browser_opened_this_run = False
        threading.Thread(target=self.ctrl.stop_all, daemon=True).start()

    def _handle_restart(self) -> None:
        def _worker() -> None:
            self._browser_opened_this_run = False
            self.ctrl.stop_all()
            time.sleep(0.3)
            if self.with_lab:
                self.ctrl.start_full_lab()
            else:
                self.ctrl.start_stack()

        threading.Thread(target=_worker, daemon=True).start()

    def _open_dashboard(self) -> None:
        webbrowser.open(f"http://localhost:{self.ctrl.frontend_port}")

    def _open_target_ui(self) -> None:
        webbrowser.open(f"http://{self.ctrl.lan_ip}:{self.ctrl.target_port}")

    def _open_attacker_ui(self) -> None:
        webbrowser.open(f"http://{self.ctrl.lan_ip}:{self.ctrl.attacker_port}")

    def _update_badge(self, dot: tk.Canvas, lbl: tk.Label, state: str, port: int) -> None:
        colors = {
            "stopped": (self.MUTED, "STOPPED"),
            "stopping": (self.AMBER, "STOPPING..."),
            "starting": (self.AMBER, f"STARTING :{port}"),
            "online": (self.GREEN, f"ONLINE :{port}"),
            "error": (self.RED, "ERROR"),
        }
        col, txt = colors.get(state, (self.MUTED, state.upper()))
        dot.itemconfigure("dot", fill=col)
        lbl.configure(text=txt, fg=col)

    def _poll_loop(self) -> None:
        if self._closing:
            return
        # Drain log lines onto buffers + active view
        new_lines = self.ctrl.drain_logs()
        if new_lines:
            append_active: list[str] = []
            for chan, line in new_lines:
                buf = self._log_buffers.get(chan)
                if buf is not None:
                    buf.append(line)
                if chan == self._active_tab:
                    append_active.append(line)
            if append_active:
                self._log_text.configure(state="normal")
                self._log_text.insert("end", "\n".join(append_active) + "\n")
                # Keep displayed text trimmed
                line_count = int(float(self._log_text.index("end-1c")))
                if line_count > LOG_MAX_LINES:
                    self._log_text.delete("1.0", f"{line_count - LOG_MAX_LINES}.0")
                self._log_text.see("end")
                self._log_text.configure(state="disabled")

        st = self.ctrl.get_statuses()
        self._update_badge(self._be_dot, self._be_lbl, st["backend"], self.ctrl.backend_port)
        self._update_badge(self._fe_dot, self._fe_lbl, st["frontend"], self.ctrl.frontend_port)

        self._tgt_btn.configure(
            text=f"{'Stop' if st['target'] in ('starting', 'online') else 'Start'} Endpoint (:{self.ctrl.target_port})",
            bg=self.BLUE if st["target"] == "online" else self.CARD_ALT,
        )
        self._atk_btn.configure(
            text=f"{'Stop' if st['attacker'] in ('starting', 'online') else 'Start'} Generator (:{self.ctrl.attacker_port})",
            bg=self.AMBER if st["attacker"] == "online" else self.CARD_ALT,
            fg="#0b0b14" if st["attacker"] == "online" else "#ffffff",
        )

        if (
            self.auto_open_var.get()
            and not self._browser_opened_this_run
            and st["backend"] == "online"
            and st["frontend"] == "online"
        ):
            self._browser_opened_this_run = True
            self.ctrl._emit_log("system", f"Opening dashboard: http://localhost:{self.ctrl.frontend_port}")
            self._open_dashboard()

        self.root.after(120, self._poll_loop)

    def _on_close(self) -> None:
        self._closing = True
        try:
            self.ctrl.shutdown()
        finally:
            self.root.destroy()

    def run(self) -> None:
        self.root.mainloop()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="CyberShield AI — Unified Stack Launcher")
    parser.add_argument("--backend-port", type=int, default=8000, help="Backend port (default 8000)")
    parser.add_argument("--frontend-port", type=int, default=5173, help="Frontend port (default 5173)")
    parser.add_argument("--no-autostart", action="store_true", help="Open launcher without auto-starting stack")
    parser.add_argument("--with-lab", action="store_true", help="Auto-start full 4-app lab stack (Engine, UI, Endpoint, Generator)")
    parser.add_argument("--no-browser", action="store_true", help="Do not auto-open browser window when ready")
    parser.add_argument("--preview", action="store_true", help="Serve built frontend/dist via Vite preview instead of dev")
    parser.add_argument("--ui-smoke", action="store_true", help="Initialize GUI, verify widgets briefly, and exit")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    ctrl = LauncherController(
        backend_port=args.backend_port,
        frontend_port=args.frontend_port,
        frontend_mode="preview" if args.preview else "dev",
    )
    if args.ui_smoke:
        ui = LauncherApp(ctrl, auto_start=False, auto_open_browser=False)
        ui.root.after(300, ui._on_close)
        ui.run()
        print("LAUNCHER_UI_SMOKE_OK")
        return

    ui = LauncherApp(
        ctrl,
        auto_start=not args.no_autostart,
        auto_open_browser=not args.no_browser,
        with_lab=bool(args.with_lab),
    )
    ui.run()


if __name__ == "__main__":
    main()
