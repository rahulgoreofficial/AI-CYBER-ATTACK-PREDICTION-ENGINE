@echo off
setlocal
cd /d "%~dp0"

set "PY_CMD="
if exist "..\..\venv\Scripts\python.exe" (
    set PY_CMD="..\..\venv\Scripts\python.exe"
) else if exist "%LOCALAPPDATA%\Python\bin\python.exe" (
    set PY_CMD="%LOCALAPPDATA%\Python\bin\python.exe"
) else (
    python -c "import sys" >nul 2>&1
    if not errorlevel 1 (
        set PY_CMD=python
    ) else (
        py -3 -c "import sys" >nul 2>&1
        if not errorlevel 1 set PY_CMD=py -3
    )
)

if not defined PY_CMD (
    echo [attacker] ERROR: Could not find Python 3.10+ interpreter.
    pause
    exit /b 1
)

if not "%~1"=="" (
    echo Starting CyberShield AI Attacker UI ^(http://127.0.0.1:9002^)...
    %PY_CMD% attacker.py %*
    goto end
)

%PY_CMD% -c "import socket,sys; s=socket.socket(); s.settimeout(0.3); sys.exit(0 if s.connect_ex(('127.0.0.1',9002))==0 else 1)" >nul 2>&1
if not errorlevel 1 (
    echo CyberShield AI Attacker App is already running at http://127.0.0.1:9002
    start "" "http://127.0.0.1:9002"
    goto end
)

echo Starting CyberShield AI Attacker UI at http://127.0.0.1:9002 ...
if defined CYBERSHIELD_ENGINE_URL (
    %PY_CMD% attacker.py --open
) else if exist ".attacker_settings.json" (
    %PY_CMD% attacker.py --open
) else (
    %PY_CMD% attacker.py --engine "http://127.0.0.1:8000" --victim "http://127.0.0.1:9001" --open
)

:end
pause
