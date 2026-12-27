@echo off
setlocal
set "HOST=127.0.0.1"
set "PUBLIC_HOST=127.0.0.1"
set "HTTP_PORT=8787"
set "WS_PORT=0"
set "DATA_DIR=%LOCALAPPDATA%\ExamProctor\local-demo"
cd /d "%~dp0" || exit /b 1
"%~dp0exam-server-rs.exe"
if errorlevel 1 pause
