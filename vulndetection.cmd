@echo off
rem VulnDetection command line for Windows: runs vulndetection.ps1 even when
rem the PowerShell execution policy blocks scripts.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0vulndetection.ps1" %*
exit /b %ERRORLEVEL%
