@echo off
setlocal
cd /d "%~dp0"
set "PY_CMD=python"
python --version >nul 2>&1
if errorlevel 1 (
    if exist "%LOCALAPPDATA%\Python\bin\python.exe" (
        set "PY_CMD="%LOCALAPPDATA%\Python\bin\python.exe""
    ) else (
        py -3 --version >nul 2>&1
        if not errorlevel 1 set "PY_CMD=py -3"
    )
)
echo Starting CyberShield AI Synthetic Telemetry Generator (default --engine http://127.0.0.1:8000)...
%PY_CMD% attacker.py %*
pause
