@echo off
setlocal EnableExtensions
cd /d "%~dp0"

set "PY="
where py >nul 2>&1
if not errorlevel 1 set "PY=py -3"
if not defined PY (
  where python >nul 2>&1
  if not errorlevel 1 set "PY=python"
)
if not defined PY (
  echo.
  echo Python 3 was not found on PATH.
  echo Install Python 3.10+ from https://www.python.org/downloads/ and re-run this file.
  echo.
  pause
  exit /b 1
)

%PY% -c "import sys; sys.exit(0 if sys.version_info[0] >= 3 else 1)" >nul 2>&1
if errorlevel 1 (
  echo Python 3.10+ is required.
  pause
  exit /b 1
)

%PY% -c "import numpy" >nul 2>&1
if errorlevel 1 (
  echo NumPy is missing; installing it for the current user...
  %PY% -m pip install --user numpy
  if errorlevel 1 (
    echo Could not install NumPy. Run "%PY% -m pip install numpy" manually.
    pause
    exit /b 1
  )
)

echo.
echo Starting GateZero Lite (Free Edition) offline app.
echo It opens on 127.0.0.1 only. Press Ctrl+C in this window to stop.
echo.
%PY% cyber_shield\app.py
echo.
pause
