@echo off
setlocal
set "PSModulePath=%SystemRoot%\System32\WindowsPowerShell\v1.0\Modules"
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0Acceptance.ps1"
set "ANC_RESULT=%ERRORLEVEL%"
pause
exit /b %ANC_RESULT%
