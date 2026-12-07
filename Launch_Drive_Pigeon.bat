@echo off
setlocal
cd /d "%~dp0"
where py.exe >nul 2>&1
if not errorlevel 1 (
    py -3 drive_pigeon.py
) else (
    python drive_pigeon.py
)
if errorlevel 1 (
    echo(
    echo Drive Pigeon needs Python 3.10 or newer with Tkinter.
    pause
)
