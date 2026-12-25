@echo off
setlocal
cd /d "%~dp0"
title SkillLux Local Server

rem Prefer "python", fallback to Windows Python launcher "py"
set "PY_CMD="
where python >nul 2>&1 && set "PY_CMD=python"
if not defined PY_CMD (
    where py >nul 2>&1 && set "PY_CMD=py -3"
)

if not defined PY_CMD (
    echo [SkillLux] Python 3.10+ was not found in PATH.
    echo Please install Python from https://www.python.org/downloads/
    echo Check "Add python.exe to PATH" during installation.
    echo.
    pause
    exit /b 1
)

rem If SkillLux is already running on port 8765, just open the browser
%PY_CMD% -c "import socket,sys; s=socket.socket(); s.settimeout(0.3); r=s.connect_ex(('127.0.0.1',8765)); s.close(); sys.exit(0 if r==0 else 1)" >nul 2>&1
if %ERRORLEVEL% EQU 0 (
    echo [SkillLux] Already running at http://127.0.0.1:8765
    start "" "http://127.0.0.1:8765"
    timeout /t 2 >nul
    exit /b 0
)

echo [SkillLux] Starting local-only server at http://127.0.0.1:8765 ...
echo [SkillLux] Keep this window open while scanning. Close it to stop.
echo.
%PY_CMD% run_skilllux.py --port 8765 --open
if %ERRORLEVEL% NEQ 0 (
    echo.
    echo [SkillLux] Server stopped unexpectedly. Press any key to exit.
    pause
)
