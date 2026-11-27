@echo off
cd /d "%~dp0"
echo dpi-steam is running. Open Steam now.
echo Close this window to stop it - your normal settings are put back.
echo.
dpi.exe -sysproxy
pause
