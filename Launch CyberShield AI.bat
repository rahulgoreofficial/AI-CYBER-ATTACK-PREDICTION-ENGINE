@echo off
setlocal
cd /d "%~dp0"

set "PYW=%~dp0venv\Scripts\pythonw.exe"
set "PY=%~dp0venv\Scripts\python.exe"

if exist "%PYW%" (
    start "" "%PYW%" "%~dp0launcher.py" %*
    exit /b 0
)

if exist "%PY%" (
    start "" "%PY%" "%~dp0launcher.py" %*
    exit /b 0
)

where pythonw >nul 2>&1
if %ERRORLEVEL%==0 (
    start "" pythonw "%~dp0launcher.py" %*
    exit /b 0
)

if exist "%LOCALAPPDATA%\Python\bin\pythonw.exe" (
    start "" "%LOCALAPPDATA%\Python\bin\pythonw.exe" "%~dp0launcher.py" %*
    exit /b 0
)

if exist "%LOCALAPPDATA%\Python\bin\python.exe" (
    start "" "%LOCALAPPDATA%\Python\bin\python.exe" "%~dp0launcher.py" %*
    exit /b 0
)

echo [CyberShield AI] Could not locate Python virtual environment at "%PY%".
echo Please create venv and install requirements first.
pause
exit /b 1
