@echo off
chcp 65001 >nul
cd /d "%~dp0"
set ALERT_HOST=127.0.0.1
set ALERT_PORT=
set ALERT_PASSWORD=
set ALERT_OPEN_BROWSER=1
python app.py
echo.
echo 程序已停止，到价提醒也不会再发。
pause
