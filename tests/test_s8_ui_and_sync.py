"""
Stage S8 UI Quality, Mocked-Socket State Mapping & Live Multi-Screen Sync Tests
==============================================================================
Validates:
  1. WCAG >= 4.5:1 text contrast (--text-muted, --text-secondary), reduced-motion
     media queries, and zero external CDN/font requests across built bundle & companions.
  2. Mocked-socket state-to-UI mapping in real Chromium (via clean subprocess runner).
  3. Live 3-screen Chromium integration run (< 1s agreement across Dashboard,
     Mobile Endpoint 390x844, Generator 1366x768) + real screenshot captures.
"""

from __future__ import annotations

from pathlib import Path
import re
import subprocess
import sys

PROJECT_ROOT = Path(__file__).resolve().parent.parent
FRONTEND_DIR = PROJECT_ROOT / "frontend"
DIST_DIR = FRONTEND_DIR / "dist"
SCREENSHOTS_DIR = PROJECT_ROOT / "tests" / "screenshots"
RUNNER = PROJECT_ROOT / "tools" / "s8_playwright_runner.py"


def _srgb_luminance(hex_color: str) -> float:
    h = hex_color.lstrip("#")
    r, g, b = (int(h[i : i + 2], 16) / 255.0 for i in (0, 2, 4))

    def _lin(c: float) -> float:
        return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4

    return 0.2126 * _lin(r) + 0.7152 * _lin(g) + 0.0722 * _lin(b)


def _contrast_ratio(fg: str, bg: str) -> float:
    l1, l2 = sorted([_srgb_luminance(fg), _srgb_luminance(bg)], reverse=True)
    return (l1 + 0.05) / (l2 + 0.05)


def test_s8_static_quality_contrast_reduced_motion_and_zero_external() -> None:
    css_text = (FRONTEND_DIR / "src" / "index.css").read_text(encoding="utf-8")
    m_bg = re.search(r"--bg-primary:\s*(#[0-9a-fA-F]{6})", css_text)
    m_muted = re.search(r"--text-muted:\s*(#[0-9a-fA-F]{6})", css_text)
    m_sec = re.search(r"--text-secondary:\s*(#[0-9a-fA-F]{6})", css_text)
    assert m_bg and m_muted and m_sec
    assert _contrast_ratio(m_muted.group(1), m_bg.group(1)) >= 4.5
    assert _contrast_ratio(m_sec.group(1), "#101018") >= 4.5
    assert "@media (prefers-reduced-motion: reduce)" in css_text

    assert (DIST_DIR / "index.html").exists(), "Run frontend Vite build before S8 tests"
    dist_html = (DIST_DIR / "index.html").read_text(encoding="utf-8")
    atk_html = (PROJECT_ROOT / "cybershield_sim" / "attacker_app" / "static" / "index.html").read_text(encoding="utf-8")
    tgt_html = (PROJECT_ROOT / "cybershield_sim" / "target_app" / "static" / "index.html").read_text(encoding="utf-8")
    for text in (dist_html, atk_html, tgt_html):
        assert not re.search(r"https?://(?:fonts\.|cdn\.|unpkg\.|cdnjs\.)", text)
    assert "prefers-reduced-motion" in atk_html and "prefers-reduced-motion" in tgt_html


def test_s8_mocked_socket_state_to_ui_mapping() -> None:
    res = subprocess.run(
        [sys.executable, str(RUNNER), "--mode", "mocked"],
        cwd=str(PROJECT_ROOT),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=90,
    )
    assert res.returncode == 0, f"Mocked UI runner failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
    assert "MOCKED_SOCKET_UI_OK" in res.stdout


def test_s8_live_3screen_sync_within_1s_and_screenshots() -> None:
    res = subprocess.run(
        [sys.executable, str(RUNNER), "--mode", "live"],
        cwd=str(PROJECT_ROOT),
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert res.returncode == 0, f"Live 3-screen UI runner failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
    assert "LIVE_3SCREEN_SYNC_OK" in res.stdout
    for fname in (
        "s8_dashboard_1920x1080.png",
        "s8_endpoint_mobile_390x844.png",
        "s8_generator_1366x768.png",
        "s8_live_incident_1366x768.png",
    ):
        fpath = SCREENSHOTS_DIR / fname
        assert fpath.exists() and fpath.stat().st_size > 5_000, f"Missing/empty screenshot {fpath}"
