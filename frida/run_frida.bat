@echo off
title Frida TikTok Bypass
cd /d "%~dp0"
echo Starting Frida...
frida -U -n TikTok -l bypass.js
echo.
echo Frida exited with code %ERRORLEVEL%
pause
