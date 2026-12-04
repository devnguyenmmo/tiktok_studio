#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Đóng gói `server_device_app.py` thành file thực thi độc lập `ServerDevice_LDPlayer.exe`
đặt trực tiếp tại `server_device/ServerDevice_LDPlayer.exe`.
"""

import pathlib
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent


def build():
    dist_dir = HERE
    work_dir = HERE / "build_tmp"
    spec_dir = HERE / "build_tmp"
    work_dir.mkdir(parents=True, exist_ok=True)

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--onefile",
        "--windowed",
        "--name",
        "ServerDevice_LDPlayer",
        "--distpath",
        str(dist_dir),
        "--workpath",
        str(work_dir),
        "--specpath",
        str(spec_dir),
        "--add-data",
        f"{HERE / 'bin' / 'adb.exe'};bin",
        "--add-data",
        f"{HERE / 'bin' / 'AdbWinApi.dll'};bin",
        "--add-data",
        f"{HERE / 'bin' / 'AdbWinUsbApi.dll'};bin",
        "--add-data",
        f"{HERE / 'bin' / 'java_bridge.js'};bin",
        "--add-data",
        f"{HERE / 'bin' / 'bypass.js'};bin",
        "--hidden-import",
        "frida",
        str(HERE / "server_device_app.py"),
    ]
    print("[*] Đang đóng gói ServerDevice_LDPlayer.exe ...")
    subprocess.run(cmd, check=True)
    shutil.rmtree(work_dir, ignore_errors=True)
    exe_file = dist_dir / "ServerDevice_LDPlayer.exe"
    print(f"[+] Đã tạo thành công: {exe_file} ({exe_file.stat().st_size:,} bytes)")


if __name__ == "__main__":
    build()

