@echo off
pushd "%~dp0"
if /I "%~1"=="--no-open" (
    python -B -S sp110.py demo
) else (
    python -B -S sp110.py demo --open
)
set "SP110_STATUS=%ERRORLEVEL%"
if /I not "%~1"=="--no-open" if not "%SP110_STATUS%"=="0" pause
popd
exit /b %SP110_STATUS%
