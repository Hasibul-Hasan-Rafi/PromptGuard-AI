@echo off
setlocal
cd /d "%~dp0"

set "PY_EXE=python"
if exist ".venv\Scripts\python.exe" (
    set "PY_EXE=.venv\Scripts\python.exe"
)

"%PY_EXE%" scripts\sync_github.py %*
set "EXIT_CODE=%ERRORLEVEL%"

echo.
if "%EXIT_CODE%"=="0" (
    echo [PromptGuard-AI] GitHub sync workflow finished cleanly.
) else (
    echo [PromptGuard-AI] Sync halted with exit code %EXIT_CODE%. Review messages above.
)

if not defined PROMPTGUARD_NO_PAUSE pause
exit /b %EXIT_CODE%
