@echo off
rem VulnDetection - complete uninstall for Windows.
rem Double-click this file. It removes, after asking: any lab containers the app
rem launched, the desktop app, and the app's data folder (generated packs,
rem captures, saved key). Shared Docker images (python, gcc) are left in place.
setlocal enabledelayedexpansion
set "NAME=VulnDetection"
set "DATA=%APPDATA%\%NAME%"

echo.
echo %NAME% - uninstall
echo.

rem 1. Lab containers the app launched (compose projects named dc-*).
where docker >nul 2>&1
if %ERRORLEVEL%==0 (
  set "labs="
  for /f "delims=" %%p in ('docker ps -a --format "{{.Label \"com.docker.compose.project\"}}" 2^>nul ^| findstr /b "dc-" ^| sort') do set "labs=1"
  if defined labs (
    set /p ANS="Stop and remove the lab containers the app started? [y/N] "
    if /i "!ANS!"=="y" (
      for /f "delims=" %%p in ('docker ps -a --format "{{.Label \"com.docker.compose.project\"}}" 2^>nul ^| findstr /b "dc-" ^| sort') do (
        docker compose -p %%p down -v --remove-orphans
      )
      echo Lab containers removed.
    )
  )
) else (
  echo Docker was not found: no lab containers to remove.
)

rem 2. The desktop app, via its registered uninstaller (per-user NSIS install).
set "UNINST="
for /f "tokens=2,*" %%a in ('reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall" /s /f "%NAME%" 2^>nul ^| findstr /i "QuietUninstallString UninstallString"') do set "UNINST=%%b"
if defined UNINST (
  echo Launching the app uninstaller...
  %UNINST%
) else (
  echo Could not find the app uninstaller. Remove it from Settings ^> Apps if it is still installed.
)

rem 3. The app's data folder.
if exist "%DATA%" (
  set /p ANS="Delete the app's data folder (%DATA%)? This erases generated packs, captures and the saved key. [y/N] "
  if /i "!ANS!"=="y" (
    rmdir /s /q "%DATA%"
    echo Data removed.
  ) else (
    echo Data kept in %DATA%.
  )
)

echo.
echo Done.
pause
