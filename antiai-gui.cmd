@echo off
setlocal EnableExtensions

set "PROJECT_DIR=%~dp0"
set "BUNDLED_PYTHONW=%USERPROFILE%\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\pythonw.exe"

if exist "%BUNDLED_PYTHONW%" (
  start "" "%BUNDLED_PYTHONW%" "%PROJECT_DIR%antiai.py" gui
  exit /b 0
)

where pythonw >nul 2>nul
if %ERRORLEVEL% EQU 0 (
  start "" pythonw "%PROJECT_DIR%antiai.py" gui
  exit /b 0
)

echo Python con Tk non trovato.
echo Installa Python 3 e riprova.
exit /b 1
