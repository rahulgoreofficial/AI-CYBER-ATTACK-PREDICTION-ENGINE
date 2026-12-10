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

if not "%~1"=="" goto run_with_args
if defined CYBERSHIELD_ENGINE_URL goto run_with_args
if exist ".attacker_settings.json" goto run_with_args

echo ====================================================================
echo CyberShield AI - Synthetic Telemetry Generator
echo ====================================================================
set "ENG_URL="
set /p "ENG_URL=Enter Main Engine URL [Press Enter for http://127.0.0.1:8000]: "
if not defined ENG_URL set "ENG_URL=http://127.0.0.1:8000"
echo Starting with --engine %ENG_URL% ^(saving in .attacker_settings.json^)...
%PY_CMD% attacker.py --engine "%ENG_URL%" --save-engine
goto end

:run_with_args
echo Starting CyberShield AI Synthetic Telemetry Generator...
%PY_CMD% attacker.py %*

:end
pause
