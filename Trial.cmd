@echo off
rem Tries this version beside the installed one. Double-click this file.
rem Windows asks once for administrator rights, for Python. See tools\trial.py.
rem   Trial.cmd --stop     stop it and show what was measured
setlocal
if not exist "%~dp0.venv\Scripts\python.exe" (
    echo The project's Python environment is missing. See CONTRIBUTING.md.
    pause
    exit /b 1
)
"%~dp0.venv\Scripts\python.exe" "%~dp0tools\trial.py" %*
set RESULT=%ERRORLEVEL%
pause
exit /b %RESULT%
