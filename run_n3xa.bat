@echo off
setlocal
title N3XA Autonomous Cybersecurity Mesh - Launcher
color 0A

echo.
echo  =============================================
echo       N3XA AUTONOMOUS CYBERSECURITY MESH
echo       Real-Time Threat Detection & Defense
echo  =============================================
echo.

call "%~dp0n3xa.bat" start %*

if %ERRORLEVEL% neq 0 (
    echo.
    echo  [!] Startup exited with error code %ERRORLEVEL%.
    pause
)
