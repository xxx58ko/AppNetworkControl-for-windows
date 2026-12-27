@echo off
setlocal
set "ANC_SETUP=%~dp0Install-AppNetworkControl.exe"
if not exist "%ANC_SETUP%" set "ANC_SETUP=%~dp0..\build\Install-AppNetworkControl.exe"
if not exist "%ANC_SETUP%" (
  echo Install-AppNetworkControl.exe was not found. Build the project first.
  pause
  exit /b 2
)
start "" "%ANC_SETUP%"
