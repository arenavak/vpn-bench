@echo off
rem Windows launcher. Needs Python 3.8+ (python.org, no pip packages) and xray.exe next to this file.
rem Optional env: PANEL_USER, PANEL_PASS (login), PORT (default 8765), BIND (default 127.0.0.1 without a password), DATA_DIR.
cd /d "%~dp0"
where python >nul 2>nul || (echo Python 3 is required: https://www.python.org/downloads/ & pause & exit /b 1)
if "%PANEL_PASS%"=="" (
  if "%BIND%"=="" set BIND=127.0.0.1
  echo No PANEL_PASS set: the panel has no login and listens on %BIND% only.
)
:loop
python -u app\server.py
rem the panel's "restart" button exits with code 0; anything else stops
if %errorlevel%==0 (timeout /t 1 >nul & goto loop)
pause
