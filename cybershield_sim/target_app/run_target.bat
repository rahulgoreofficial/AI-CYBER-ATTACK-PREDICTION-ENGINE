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
    echo [target] ERROR: Could not find Python 3.10+ interpreter.
    pause
    exit /b 1
)

if not "%~1"=="" (
    echo Starting CyberShield AI Target UI ^(http://127.0.0.1:9001^)...
    %PY_CMD% target.py %*
    goto end
)

%PY_CMD% -c "import socket,sys; s=socket.socket(); s.settimeout(0.3); sys.exit(0 if s.connect_ex(('127.0.0.1',9001))==0 else 1)" >nul 2>&1
if not errorlevel 1 (
    echo CyberShield AI Target App is already running at http://127.0.0.1:9001
    start "" "http://127.0.0.1:9001"
    goto end
)

echo Starting CyberShield AI Target UI at http://127.0.0.1:9001 ...
if defined CYBERSHIELD_ENGINE_URL (
    %PY_CMD% target.py --open
) else if exist ".target_settings.json" (
    %PY_CMD% target.py --open
) else (
    %PY_CMD% target.py --engine "http://127.0.0.1:8000" --open
)

:end
pause
