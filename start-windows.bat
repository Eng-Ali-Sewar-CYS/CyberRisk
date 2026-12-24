@echo off
cd /d "%~dp0"
where py >nul 2>&1
if errorlevel 1 (
    echo Install Python 3.10 or later, then run this file again.
    pause
    exit /b 1
)
if not exist data\cyberrisk.db (
    py -3 -m cyberrisk init --username admin
    if errorlevel 1 (
        pause
        exit /b 1
    )
)
echo Open http://127.0.0.1:8090 in your browser.
py -3 -m cyberrisk serve
pause
