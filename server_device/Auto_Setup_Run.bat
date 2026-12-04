@echo off
chcp 65001 >nul
title TikTok LDPlayer Device Server - Auto Setup & Launcher
cd /d "%~dp0"

echo ======================================================================
echo   TIKTOK LDPLAYER DEVICE SERVER - AUTO SETUP VA KHOI CHAY
echo ======================================================================

if not exist "bin" mkdir "bin"
if not exist "apks" mkdir "apks"
if not exist "logs" mkdir "logs"
if not exist "cache" mkdir "cache"
if not exist "config" mkdir "config"

if exist "ServerDevice_LDPlayer.exe" (
    echo [+] Dang khoi chay ServerDevice_LDPlayer.exe ...
    start "" "ServerDevice_LDPlayer.exe"
    exit /b 0
)

echo [*] Dang kiem tra thu vien Python (frida, frida-tools, requests)...
python -c "import frida" >nul 2>&1
if errorlevel 1 (
    echo [*] Dang tu dong cai dat frida va frida-tools...
    pip install frida frida-tools requests pyinstaller
)

echo [+] Dang mo giao dien Server Device LDPlayer...
python server_device_app.py
pause

