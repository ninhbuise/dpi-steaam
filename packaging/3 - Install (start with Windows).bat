@echo off
cd /d "%~dp0"
dpi.exe -install
echo.
echo Done. dpi-steam now runs in the background and starts every time you log in.
echo Restart Steam if it is open.
echo.
pause
