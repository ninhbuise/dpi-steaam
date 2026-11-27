@echo off
cd /d "%~dp0"
echo Checking how Steam is blocked on this network. This takes about a minute...
echo.
dpi.exe -probe
echo.
pause
