#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
TikTok LDPlayer Device Server & Auto-Setup GUI (`server_device_app.py`)
=======================================================================
Chạy độc lập trên bất kỳ PC nào có cài LDPlayer (dạng .exe hoặc .py):
1. Tự động khởi tạo cấu trúc thư mục (`bin/`, `apks/`, `logs/`, `cache/`, `config/`).
2. Tự động dò tìm thư mục LDPlayer & thư mục máy ảo (`vms`) hoặc chọn trực tiếp trên GUI.
3. Auto Setting 100% cho máy ảo được chọn:
   - Tự bật Root (`rootMode=true`) & ADB Debug (`adbDebug=1`) trong config LDPlayer.
   - Tự khởi động máy ảo LDPlayer & kết nối ADB (`emulator-5554` / `127.0.0.1:5555`...).
   - Tự đẩy & khởi chạy `frida-server` (`/data/local/tmp/frida -D`) khớp kiến trúc Android.
   - Tự cài đặt APK TikTok (`com.ss.android.ugc.trill`) nếu đặt trong `apks/` hoặc chọn file.
   - Tự nạp thông số Phần cứng Máy Thật (`resetprop` Samsung/Xiaomi/Pixel/OnePlus/OPPO).
   - Tự mở app TikTok, nạp Frida Signer (`X-Argus`, `X-Ladon`, `X-Gorgon`, `X-Khronos`) và lấy `device_id`, `iid`, `device_token`, `odin_tt`.
4. Mở Server HTTP (`0.0.0.0:8765`) & TCP Signer (`0.0.0.0:27043`) để PC chính kết nối qua LAN / VPN / Localhost.
"""

from __future__ import annotations

import argparse
import base64
import json
import lzma
import os
import pathlib
import random
import re
import shutil
import socket
import socketserver
import subprocess
import sys
import threading
import time
import traceback
import urllib.request
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    import frida
    HAS_FRIDA = True
    FRIDA_VERSION = getattr(frida, "__version__", "17.15.5")
except Exception:
    frida = None
    HAS_FRIDA = False
    FRIDA_VERSION = "17.15.5"

# ---------------------------------------------------------------------------
# 1. ĐƯỜNG DẪN GỐC & TỰ ĐỘNG TẠO THƯ MỤC CẦN THIẾT
# ---------------------------------------------------------------------------
if getattr(sys, "frozen", False):
    BASE_DIR = pathlib.Path(sys.executable).resolve().parent
    BUNDLE_DIR = pathlib.Path(getattr(sys, "_MEIPASS", BASE_DIR)).resolve()
else:
    BASE_DIR = pathlib.Path(__file__).resolve().parent
    BUNDLE_DIR = BASE_DIR

BIN_DIR = BASE_DIR / "bin"
APKS_DIR = BASE_DIR / "apks"
LOGS_DIR = BASE_DIR / "logs"
CACHE_DIR = BASE_DIR / "cache"
CONFIG_DIR = BASE_DIR / "config"
CONFIG_FILE = CONFIG_DIR / "server_config.json"
LOG_FILE = LOGS_DIR / "server_device.log"


def ensure_server_directories() -> None:
    """Tự động tạo đầy đủ các thư mục cần thiết và giải nén công cụ đi kèm khi chạy .exe."""
    for folder in (BIN_DIR, APKS_DIR, LOGS_DIR, CACHE_DIR, CONFIG_DIR):
        folder.mkdir(parents=True, exist_ok=True)

    # Nếu chạy từ bản đóng gói PyInstaller (_MEIPASS), tự copy bin/ ra thư mục cạnh file .exe
    bundled_bin = BUNDLE_DIR / "bin"
    if bundled_bin.exists() and bundled_bin.resolve() != BIN_DIR.resolve():
        for item in bundled_bin.iterdir():
            target = BIN_DIR / item.name
            if item.is_file() and not target.exists():
                try:
                    shutil.copy2(item, target)
                except Exception:
                    pass

    # Tự động giải nén các file .xz trong bin/ (ví dụ frida-server-x86_64.xz)
    for xz_file in BIN_DIR.glob("*.xz"):
        raw_target = BIN_DIR / xz_file.stem
        if not raw_target.exists():
            try:
                raw_target.write_bytes(lzma.decompress(xz_file.read_bytes()))
            except Exception:
                pass


ensure_server_directories()

# ---------------------------------------------------------------------------
# 2. DANH SÁCH THÔNG SỐ MÁY THẬT (REAL HARDWARE PROFILES)
# ---------------------------------------------------------------------------
DEVICE_PROFILES = [
    {
        "brand": "samsung", "manufacturer": "samsung", "marketing_name": "Galaxy S23 Ultra",
        "model": "SM-S918B", "device": "dm3q", "product": "dm3qxxx", "board": "kalama", "hardware": "qcom",
        "platform": "kalama", "soc_model": "SM8550-AC", "bootloader": "S918BXXU3AWGJ",
        "os_ver": "13", "os_api": "33", "build": "TP1A.220624.014", "incremental": "S918BXXU3AWGJ",
        "security_patch": "2023-08-01",
        "fingerprint": "samsung/dm3qxxx/dm3q:13/TP1A.220624.014/S918BXXU3AWGJ:user/release-keys",
        "description": "dm3qxxx-user 13 TP1A.220624.014 S918BXXU3AWGJ release-keys",
        "res": "1080*2340", "dpi": "450", "gpu_renderer": "Adreno (TM) 740",
    },
    {
        "brand": "POCO", "manufacturer": "Xiaomi", "marketing_name": "POCO F5 5G",
        "model": "23049PCD8G", "device": "marble", "product": "marble_global", "board": "marble", "hardware": "qcom",
        "platform": "taro", "soc_model": "SM7475-AB", "bootloader": "unknown",
        "os_ver": "13", "os_api": "33", "build": "TKQ1.221114.001", "incremental": "V14.0.7.0.TMRMIXM",
        "security_patch": "2023-09-01",
        "fingerprint": "POCO/marble_global/marble:13/TKQ1.221114.001/V14.0.7.0.TMRMIXM:user/release-keys",
        "description": "marble_global-user 13 TKQ1.221114.001 V14.0.7.0.TMRMIXM release-keys",
        "res": "1080*2400", "dpi": "440", "gpu_renderer": "Adreno (TM) 725",
    },
    {
        "brand": "Xiaomi", "manufacturer": "Xiaomi", "marketing_name": "Xiaomi 13 Pro",
        "model": "2210132G", "device": "nuwa", "product": "nuwa_global", "board": "kalama", "hardware": "qcom",
        "platform": "kalama", "soc_model": "SM8550-AB", "bootloader": "unknown",
        "os_ver": "13", "os_api": "33", "build": "TKQ1.220829.002", "incremental": "V14.0.19.0.TMCMIXM",
        "security_patch": "2023-10-01",
        "fingerprint": "Xiaomi/nuwa_global/nuwa:13/TKQ1.220829.002/V14.0.19.0.TMCMIXM:user/release-keys",
        "description": "nuwa_global-user 13 TKQ1.220829.002 V14.0.19.0.TMCMIXM release-keys",
        "res": "1080*2400", "dpi": "440", "gpu_renderer": "Adreno (TM) 740",
    },
    {
        "brand": "OnePlus", "manufacturer": "OnePlus", "marketing_name": "OnePlus 11 5G",
        "model": "CPH2449", "device": "OP594DL1", "product": "CPH2449", "board": "kalama", "hardware": "qcom",
        "platform": "kalama", "soc_model": "SM8550-AB", "bootloader": "unknown",
        "os_ver": "13", "os_api": "33", "build": "TP1A.220905.001", "incremental": "U.11302e1-1",
        "security_patch": "2023-08-05",
        "fingerprint": "OnePlus/CPH2449/OP594DL1:13/TP1A.220905.001/U.11302e1-1:user/release-keys",
        "description": "CPH2449-user 13 TP1A.220905.001 U.11302e1-1 release-keys",
        "res": "1080*2412", "dpi": "480", "gpu_renderer": "Adreno (TM) 740",
    },
    {
        "brand": "google", "manufacturer": "Google", "marketing_name": "Pixel 8 Pro",
        "model": "Pixel 8 Pro", "device": "husky", "product": "husky", "board": "husky", "hardware": "husky",
        "platform": "zuma", "soc_model": "Tensor G3", "bootloader": "ripcurrent-14.0-10817255",
        "os_ver": "14", "os_api": "34", "build": "UD1A.230803.041", "incremental": "10808477",
        "security_patch": "2023-10-05",
        "fingerprint": "google/husky/husky:14/UD1A.230803.041/10808477:user/release-keys",
        "description": "husky-user 14 UD1A.230803.041 10808477 release-keys",
        "res": "1080*2400", "dpi": "420", "gpu_renderer": "Mali-G715",
    },
]

# ---------------------------------------------------------------------------
# 3. FRIDA JAVASCRIPT SIGNER HOOK CHO TIKTOK (PORT 27044 INTERNAL + RPC)
# ---------------------------------------------------------------------------
FRIDA_METASEC_HOOK_JS = """
var cachedG2 = null;
var cachedSecInst = null;
var lastDid = "";
var lastIid = "";

function doSign(url, headersObj, did, iid, brand, model, osVer, hw) {
    var res = {};
    hw = hw || {};
    Java.performNow(function() {
        var ArrayList = Java.use("java.util.ArrayList");
        var HashMap = Java.use("java.util.HashMap");
        var Str = Java.use("java.lang.String");
        var MapEntry = Java.use("java.util.Map$Entry");

        try {
            var Build = Java.use("android.os.Build");
            var BuildVer = Java.use("android.os.Build$VERSION");
            if (model) Build.MODEL.value = model;
            if (brand) {
                Build.BRAND.value = brand;
                Build.MANUFACTURER.value = hw.manufacturer || brand;
            }
            if (hw.device) Build.DEVICE.value = hw.device;
            if (hw.product) Build.PRODUCT.value = hw.product;
            if (hw.board) Build.BOARD.value = hw.board;
            if (hw.hardware) Build.HARDWARE.value = hw.hardware;
            if (hw.bootloader) Build.BOOTLOADER.value = hw.bootloader;
            if (hw.buildId) {
                Build.ID.value = hw.buildId;
                Build.DISPLAY.value = hw.incremental ? (hw.buildId + "." + hw.incremental) : hw.buildId;
            }
            if (hw.fingerprint) Build.FINGERPRINT.value = hw.fingerprint;
            Build.TAGS.value = "release-keys";
            Build.TYPE.value = "user";
            if (osVer) BuildVer.RELEASE.value = osVer;
            if (hw.incremental) BuildVer.INCREMENTAL.value = hw.incremental;
            if (hw.secPatch) BuildVer.SECURITY_PATCH.value = hw.secPatch;
        } catch (e) {}

        if (!cachedG2) {
            var H2 = Java.use("ms.bd.o.h2");
            var g2 = H2.LIZ("1180");
            if (g2) {
                cachedG2 = Java.retain(g2);
            }
        }
        if (cachedG2 && did && iid && (did !== lastDid || iid !== lastIid)) {
            try {
                cachedG2.setDeviceID(did);
                cachedG2.setInstallID(iid);
                lastDid = did;
                lastIid = iid;
            } catch (e) {}
        }

        if (!cachedSecInst && cachedG2) {
            var N2 = Java.use("ms.bd.o.n2");
            var N2A = Java.use("ms.bd.o.n2$a");
            var n2 = N2.$new();
            n2.LIZ.value = cachedG2._LIZ.value;
            cachedSecInst = Java.retain(N2A.$new(n2));
        }
        var hMap = HashMap.$new();
        for (var k2 in headersObj) {
            var list = ArrayList.$new();
            list.add(Str.$new(String(headersObj[k2])));
            hMap.put(Str.$new(String(k2)), list);
            res[k2] = headersObj[k2];
        }
        if (cachedSecInst) {
            var out = cachedSecInst.onCallToAddSecurityFactor(url, hMap);
            if (out) {
                var it = out.entrySet().iterator();
                while (it.hasNext()) {
                    var e2 = Java.cast(it.next(), MapEntry);
                    res[e2.getKey().toString()] = e2.getValue().toString();
                }
            }
        }
    });
    return res;
}

var globalListener = null;
Socket.listen({ family: "ipv4", host: "127.0.0.1", port: 27043 }).then(function(listener) {
    globalListener = listener;
    function acceptNext() {
        listener.accept().then(function(conn) {
            acceptNext();
            conn.input.read(65536).then(function(buf) {
                try {
                    var str = String.fromCharCode.apply(null, new Uint8Array(buf));
                    var nl = str.indexOf("\\n");
                    if (nl !== -1) str = str.substring(0, nl);
                    var req = JSON.parse(str);
                    var signed = doSign(req.url, req.headers, req.did, req.iid, req.brand, req.model, req.osVer, req);
                    var outStr = JSON.stringify(signed) + "\\n";
                    var outArr = [];
                    for (var i = 0; i < outStr.length; i++) outArr.push(outStr.charCodeAt(i) & 0xff);
                    conn.output.writeAll(outArr).then(function() { conn.close(); });
                } catch (e) {
                    conn.close();
                }
            });
        });
    }
    acceptNext();
}).catch(function(e) {});

rpc.exports = {
    sign: function(url, headersObj, did, iid, brand, model, osVer, hw) {
        return doSign(url, headersObj, did, iid, brand, model, osVer, hw);
    }
};
"""


# ---------------------------------------------------------------------------
# 4. QUẢN LÝ CẤU HÌNH & DÒ TÌM THƯ MỤC LDPLAYER / MÁY ẢO
# ---------------------------------------------------------------------------
DEFAULT_CONFIG = {
    "ldplayer_dir": "",
    "vms_dir": "",
    "selected_vm_index": 0,
    "selected_vm_name": "leidian0",
    "http_port": 8765,
    "tcp_signer_port": 27043,
    "auto_setup_on_start": True,
    "auto_enable_root_adb": True,
    "auto_launch_vm": True,
    "auto_install_frida": True,
    "auto_spoof_hardware": True,
    "auto_start_tiktok": True,
    "auto_open_firewall": True,
    "region": "VN",
}


def load_config() -> dict:
    cfg = dict(DEFAULT_CONFIG)
    if CONFIG_FILE.exists():
        try:
            loaded = json.loads(CONFIG_FILE.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                cfg.update(loaded)
        except Exception:
            pass
    if not cfg.get("ldplayer_dir") or not pathlib.Path(cfg["ldplayer_dir"]).exists():
        detected = detect_ldplayer_dir()
        if detected:
            cfg["ldplayer_dir"] = str(detected)
            cfg["vms_dir"] = str(detected / "vms")
    return cfg


def save_config(cfg: dict) -> None:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    CONFIG_FILE.write_text(json.dumps(cfg, ensure_ascii=False, indent=2), encoding="utf-8")


def normalize_selected_folder(chosen_path: str) -> tuple[str, str, int | None]:
    """
    Cho phép người dùng chọn:
    - Thư mục gốc LDPlayer (VD: `D:\\LDV` hoặc `C:\\LDPlayer\\LDPlayer9`)
    - Thư mục `vms` (VD: `D:\\LDV\\vms`)
    - Hoặc chọn thẳng thư mục 1 máy ảo cụ thể (VD: `D:\\LDV\\vms\\leidian0` hoặc `D:\\LDV\\vms\\leidian1`)
    Trả về: `(ldplayer_dir, vms_dir, detected_vm_index)`.
    """
    p = pathlib.Path(chosen_path).resolve()
    if not p.exists():
        return (chosen_path, "", None)

    m_vm = re.match(r"^leidian(\d+)$", p.name, re.I)
    if m_vm and p.parent.name.lower() == "vms":
        idx = int(m_vm.group(1))
        vms_dir = p.parent
        ld_dir = vms_dir.parent
        return (str(ld_dir), str(vms_dir), idx)

    if p.name.lower() == "vms":
        return (str(p.parent), str(p), None)

    if p.name.lower() == "config" and p.parent.name.lower() == "vms":
        return (str(p.parent.parent), str(p.parent), None)

    if (p / "vms").is_dir():
        return (str(p), str(p / "vms"), None)

    # Nếu chọn thư mục con bất kỳ bên trong LDPlayer
    for parent in p.parents:
        if (parent / "dnplayer.exe").exists() or (parent / "ldconsole.exe").exists() or (parent / "vms").is_dir():
            return (str(parent), str(parent / "vms"), None)

    return (str(p), str(p / "vms") if (p / "vms").exists() else str(p), None)


def detect_ldplayer_dir() -> pathlib.Path | None:
    """Tự động tìm thư mục cài đặt LDPlayer trên máy PC."""
    candidates = [
        pathlib.Path(r"C:\LDPlayer\LDPlayer9"),
        pathlib.Path(r"D:\LDPlayer\LDPlayer9"),
        pathlib.Path(r"E:\LDPlayer\LDPlayer9"),
        pathlib.Path(r"F:\LDPlayer\LDPlayer9"),
        pathlib.Path(r"C:\LDPlayer\LDPlayer4.0"),
        pathlib.Path(r"D:\LDPlayer\LDPlayer4.0"),
        pathlib.Path(r"C:\Program Files\LDPlayer9"),
        pathlib.Path(r"C:\ChangZhi\dnplayer2"),
    ]
    for c in candidates:
        if c.exists() and ((c / "dnplayer.exe").exists() or (c / "ldconsole.exe").exists() or (c / "vms").is_dir()):
            return c

    # Kiểm tra qua Windows Registry
    if os.name == "nt":
        try:
            import winreg
            for reg_path in (
                r"Software\leidian\ldplayer9",
                r"Software\leidian\ldplayer",
                r"Software\ChangZhi2\dnplayer",
            ):
                try:
                    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, reg_path) as key:
                        install_dir, _ = winreg.QueryValueEx(key, "InstallDir")
                        if install_dir and pathlib.Path(install_dir).exists():
                            return pathlib.Path(install_dir)
                except Exception:
                    pass
        except Exception:
            pass
    return None


def get_lan_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"


# ---------------------------------------------------------------------------
# 5. LÕI ĐIỀU KHIỂN LDPLAYER, ADB, FRIDA & AUTO-SETUP ENGINE
# ---------------------------------------------------------------------------
class LDPlayerServerEngine:
    def __init__(self, log_callback=None):
        self.cfg = load_config()
        self.log_callback = log_callback
        self._lock = threading.RLock()
        self._frida_session = None
        self._frida_script = None
        self.current_serial = ""
        self.tiktok_pid = 0
        self.frida_ready = False
        self.adb_ready = False
        self.device_summary = {}
        self.guard_state = {}
        self.current_profile = dict(DEVICE_PROFILES[1])
        self.device_id = ""
        self.iid = ""
        self.openudid = ""
        self.cdid = ""
        self.odin_tt = ""
        self.store_cc = "vn"
        self.last_install_time = str(int(time.time()) - 86400)

    def log(self, msg: str) -> None:
        ts = time.strftime("%H:%M:%S")
        line = f"[{ts}] {msg}"
        print(line, flush=True)
        try:
            with open(LOG_FILE, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except Exception:
            pass
        if self.log_callback:
            try:
                self.log_callback(line)
            except Exception:
                pass

    def get_adb_exe(self) -> str:
        ld_dir = pathlib.Path(self.cfg.get("ldplayer_dir") or "")
        for p in [
            ld_dir / "adb.exe" if ld_dir else None,
            BIN_DIR / "adb.exe",
            pathlib.Path(r"C:\sdk\platform-tools\adb.exe"),
        ]:
            if p and p.is_file():
                return str(p)
        return shutil.which("adb") or str(BIN_DIR / "adb.exe")

    def get_ldconsole_exe(self) -> str:
        ld_dir = pathlib.Path(self.cfg.get("ldplayer_dir") or "")
        for p in [
            ld_dir / "ldconsole.exe" if ld_dir else None,
            ld_dir / "dnconsole.exe" if ld_dir else None,
            BIN_DIR / "ldconsole.exe",
            BIN_DIR / "dnconsole.exe",
        ]:
            if p and p.is_file():
                return str(p)
        return ""

    def get_dnplayer_exe(self) -> str:
        ld_dir = pathlib.Path(self.cfg.get("ldplayer_dir") or "")
        if ld_dir and (ld_dir / "dnplayer.exe").is_file():
            return str(ld_dir / "dnplayer.exe")
        return ""

    def get_vms_dir(self) -> pathlib.Path:
        vms_custom = self.cfg.get("vms_dir") or ""
        if vms_custom and pathlib.Path(vms_custom).exists():
            return pathlib.Path(vms_custom)
        ld_dir = pathlib.Path(self.cfg.get("ldplayer_dir") or "")
        return ld_dir / "vms"

    def scan_vms(self) -> list[dict]:
        """Quét toàn bộ danh sách máy ảo trong thư mục `vms` và trạng thái `ldconsole list2`."""
        vms_dir = self.get_vms_dir()
        cfg_dir = vms_dir / "config"
        ldconsole = self.get_ldconsole_exe()
        list2_map = {}

        if ldconsole and pathlib.Path(ldconsole).is_file():
            try:
                r = subprocess.run(
                    [ldconsole, "list2"],
                    cwd=str(pathlib.Path(ldconsole).parent),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    timeout=8,
                )
                for line in (r.stdout or "").splitlines():
                    parts = [p.strip() for p in line.split(",")]
                    if len(parts) >= 7:
                        try:
                            idx = int(parts[0])
                            list2_map[idx] = {
                                "index": idx,
                                "name": parts[1],
                                "android_started": int(parts[4]) > 0,
                                "pid_vbox": int(parts[5]),
                            }
                        except ValueError:
                            pass
            except Exception:
                pass

        found_indices = set(list2_map.keys())
        if vms_dir.exists():
            for d in vms_dir.glob("leidian*"):
                m = re.match(r"^leidian(\d+)$", d.name, re.I)
                if m and d.is_dir():
                    found_indices.add(int(m.group(1)))
        if cfg_dir.exists():
            for c in cfg_dir.glob("leidian*.config"):
                m = re.match(r"^leidian(\d+)\.config$", c.name, re.I)
                if m:
                    found_indices.add(int(m.group(1)))

        vms = []
        for idx in sorted(found_indices):
            cfg_file = cfg_dir / f"leidian{idx}.config"
            vm_folder = vms_dir / f"leidian{idx}"
            cfg_data = {}
            if cfg_file.is_file():
                try:
                    cfg_data = json.loads(cfg_file.read_text(encoding="utf-8"))
                except Exception:
                    pass
            l2 = list2_map.get(idx, {})
            name = (
                l2.get("name")
                or cfg_data.get("statusSettings.playerName")
                or ("LDPlayer" if idx == 0 else f"LDPlayer-{idx}")
            )
            running = bool(l2.get("android_started"))
            root_on = bool(cfg_data.get("basicSettings.rootMode"))
            adb_on = int(cfg_data.get("basicSettings.adbDebug") or 0) == 1
            model = f"{cfg_data.get('propertySettings.phoneManufacturer', '')} {cfg_data.get('propertySettings.phoneModel', '')}".strip() or "Mặc định"
            adb_port = 5555 + idx * 2
            emu_serial = f"emulator-{5554 + idx * 2}"
            vms.append({
                "index": idx,
                "folder_name": f"leidian{idx}",
                "vm_path": str(vm_folder),
                "config_path": str(cfg_file),
                "name": name,
                "running": running,
                "root_enabled": root_on,
                "adb_enabled": adb_on,
                "model": model,
                "adb_port": adb_port,
                "tcp_serial": f"127.0.0.1:{adb_port}",
                "emu_serial": emu_serial,
            })
        return vms

    def auto_configure_vm_files(self, index: int) -> bool:
        """Tự động bật Root (`rootMode=true`), ADB (`adbDebug=1`) trong config của máy ảo."""
        vms_dir = self.get_vms_dir()
        cfg_dir = vms_dir / "config"
        cfg_dir.mkdir(parents=True, exist_ok=True)
        cfg_file = cfg_dir / f"leidian{index}.config"
        leidians_file = cfg_dir / "leidians.config"

        cfg = {}
        if cfg_file.exists():
            try:
                cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
            except Exception:
                cfg = {}

        changed = False
        if cfg.get("basicSettings.adbDebug") != 1:
            cfg["basicSettings.adbDebug"] = 1
            changed = True
        if cfg.get("basicSettings.rootMode") is not True:
            cfg["basicSettings.rootMode"] = True
            changed = True
        if "basicSettings.standaloneSysVmdk" not in cfg:
            cfg["basicSettings.standaloneSysVmdk"] = True
            changed = True

        try:
            cfg_file.write_text(json.dumps(cfg, ensure_ascii=False, indent=4), encoding="utf-8")
        except Exception as e:
            self.log(f"[!] Không thể ghi {cfg_file}: {e}")

        if leidians_file.exists():
            try:
                l_cfg = json.loads(leidians_file.read_text(encoding="utf-8"))
                if isinstance(l_cfg, dict):
                    l_cfg["openRoot"] = True
                    leidians_file.write_text(json.dumps(l_cfg, ensure_ascii=False, indent=4), encoding="utf-8")
            except Exception:
                pass

        ldconsole = self.get_ldconsole_exe()
        if ldconsole and pathlib.Path(ldconsole).exists():
            try:
                subprocess.run(
                    [ldconsole, "modify", "--index", str(index), "--root", "1"],
                    cwd=str(pathlib.Path(ldconsole).parent),
                    capture_output=True,
                    timeout=10,
                )
            except Exception:
                pass

        self.log(f"[+] Đã Auto-Setting config cho leidian{index}: RootMode=True, AdbDebug=1 (đã lưu vào {cfg_file.name}).")
        return changed

    def ensure_firewall_rules(self) -> None:
        """Tự động mở cổng Firewall trên Windows cho HTTP Server & TCP Signer."""
        if os.name != "nt" or not self.cfg.get("auto_open_firewall", True):
            return
        http_port = int(self.cfg.get("http_port") or 8765)
        tcp_port = int(self.cfg.get("tcp_signer_port") or 27043)
        for port, label in [(http_port, "TikTok_Device_Server_HTTP"), (tcp_port, "TikTok_Device_Server_Signer")]:
            try:
                subprocess.run(
                    [
                        "netsh", "advfirewall", "firewall", "add", "rule",
                        f"name={label}_{port}", "dir=in", "action=allow",
                        "protocol=TCP", f"localport={port}",
                    ],
                    capture_output=True,
                    timeout=5,
                )
            except Exception:
                pass

    def is_vm_process_running(self, index: int) -> bool:
        for vm in self.scan_vms():
            if vm["index"] == index and vm["running"]:
                return True
        if os.name == "nt":
            try:
                r = subprocess.run(
                    [
                        "powershell", "-NoProfile", "-Command",
                        f"Get-CimInstance Win32_Process -Filter \"Name='Ld9BoxHeadless.exe' OR Name='dnplayer.exe'\" | "
                        f"Where-Object {{ $_.CommandLine -match 'leidian{index}\\b|index={index}\\b' }} | "
                        f"Select-Object -ExpandProperty ProcessId",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=8,
                )
                if (r.stdout or "").strip():
                    return True
            except Exception:
                pass
        return False

    def launch_vm_and_wait_adb(self, index: int, timeout: int = 120) -> str:
        """Tự động bật máy ảo `leidian{index}` nếu chưa chạy và đợi kết nối ADB."""
        adb = self.get_adb_exe()
        emu_serial = f"emulator-{5554 + index * 2}"
        tcp_port = 5555 + index * 2
        tcp_serial = f"127.0.0.1:{tcp_port}"

        try:
            subprocess.run([adb, "start-server"], capture_output=True, timeout=8)
        except Exception:
            pass

        # Kiểm tra xem ADB đã kết nối sẵn chưa
        serial = self._probe_adb_serial(index)
        if serial:
            self.current_serial = serial
            self.adb_ready = True
            return serial

        if self.cfg.get("auto_launch_vm", True) and not self.is_vm_process_running(index):
            dnplayer = self.get_dnplayer_exe()
            ldconsole = self.get_ldconsole_exe()
            self.log(f"[*] Máy ảo leidian{index} chưa mở -> Đang tự động khởi động LDPlayer (index={index})...")
            if dnplayer and pathlib.Path(dnplayer).exists():
                try:
                    subprocess.Popen(
                        [dnplayer, f"index={index}"],
                        cwd=str(pathlib.Path(dnplayer).parent),
                    )
                except Exception as e:
                    self.log(f"[!] Lỗi gọi dnplayer.exe: {e}")
            elif ldconsole and pathlib.Path(ldconsole).exists():
                try:
                    subprocess.run(
                        [ldconsole, "launch", "--index", str(index)],
                        cwd=str(pathlib.Path(ldconsole).parent),
                        capture_output=True,
                        timeout=10,
                    )
                except Exception as e:
                    self.log(f"[!] Lỗi gọi ldconsole launch: {e}")

        self.log(f"[*] Đang đợi ADB máy ảo leidian{index} ({emu_serial} / {tcp_serial}) khởi động hoàn tất...")
        start_t = time.time()
        while time.time() - start_t < timeout:
            serial = self._probe_adb_serial(index)
            if serial:
                self.current_serial = serial
                self.adb_ready = True
                self.log(f"[+] Đã kết nối ADB thành công với máy ảo leidian{index} -> Serial: {serial}")
                return serial
            time.sleep(2.0)

        self.adb_ready = False
        return ""

    def _probe_adb_serial(self, index: int) -> str:
        adb = self.get_adb_exe()
        if not adb or not pathlib.Path(adb).exists():
            return ""
        emu_serial = f"emulator-{5554 + index * 2}"
        tcp_port = 5555 + index * 2
        tcp_serial = f"127.0.0.1:{tcp_port}"

        try:
            subprocess.run([adb, "connect", tcp_serial], capture_output=True, timeout=4)
        except Exception:
            pass

        try:
            devs_out = subprocess.check_output([adb, "devices"], timeout=5, text=True, errors="ignore")
        except Exception:
            return ""

        online_serials = [
            line.split()[0]
            for line in devs_out.splitlines()[1:]
            if len(line.split()) >= 2 and line.split()[1] == "device"
        ]
        candidates = []
        for s in (emu_serial, tcp_serial):
            if s in online_serials:
                candidates.append(s)
        for s in online_serials:
            if s not in candidates:
                candidates.append(s)

        for cand in candidates:
            try:
                r = subprocess.run(
                    [adb, "-s", cand, "shell", "getprop sys.boot_completed"],
                    capture_output=True,
                    text=True,
                    timeout=4,
                )
                if r.returncode == 0 and (r.stdout or "").strip() == "1":
                    return cand
            except Exception:
                pass
        return ""

    def ensure_frida_on_android(self, serial: str) -> bool:
        """Tự động kiểm tra, đẩy `frida-server` vào `/data/local/tmp/frida` và khởi chạy dưới quyền Root."""
        adb = self.get_adb_exe()
        if not serial:
            return False

        # Mở forward port 27042 (Frida) & 27044 (nội bộ)
        for p_local, p_remote in [(27042, 27042), (27044, 27043)]:
            try:
                subprocess.run(
                    [adb, "-s", serial, "forward", f"tcp:{p_local}", f"tcp:{p_remote}"],
                    capture_output=True,
                    timeout=5,
                )
            except Exception:
                pass

        # Kiểm tra xem /data/local/tmp/frida đã tồn tại trên máy ảo chưa
        check_out = subprocess.run(
            [adb, "-s", serial, "shell", "su", "-c", "ls -l /data/local/tmp/frida 2>/dev/null"],
            capture_output=True,
            text=True,
            timeout=6,
        ).stdout.strip()

        if not check_out or "No such file" in check_out:
            abi = subprocess.run(
                [adb, "-s", serial, "shell", "getprop ro.product.cpu.abi"],
                capture_output=True,
                text=True,
                timeout=5,
            ).stdout.strip() or "x86_64"
            if "arm64" in abi:
                frida_arch = "arm64"
            elif "armeabi" in abi or "arm" in abi:
                frida_arch = "arm"
            elif "x86_64" in abi:
                frida_arch = "x86_64"
            else:
                frida_arch = "x86"

            local_frida = BIN_DIR / f"frida-server-{frida_arch}"
            if not local_frida.exists() and (BIN_DIR / "frida-server-x86_64").exists() and frida_arch in ("x86_64", "arm64"):
                local_frida = BIN_DIR / "frida-server-x86_64"

            if not local_frida.exists():
                url = f"https://github.com/frida/frida/releases/download/{FRIDA_VERSION}/frida-server-{FRIDA_VERSION}-android-{frida_arch}.xz"
                self.log(f"[*] Đang tự động tải frida-server ({frida_arch}) từ GitHub: {url} ...")
                try:
                    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
                    xz_bytes = urllib.request.urlopen(req, timeout=45).read()
                    raw_bin = lzma.decompress(xz_bytes)
                    local_frida.write_bytes(raw_bin)
                    self.log(f"[+] Đã tải & giải nén thành công {local_frida.name} ({len(raw_bin):,} bytes).")
                except Exception as e:
                    self.log(f"[!] Lỗi tải frida-server: {e}")
                    return False

            self.log(f"[*] Đang đẩy {local_frida.name} vào /data/local/tmp/frida trên máy ảo ({serial})...")
            subprocess.run(
                [adb, "-s", serial, "push", str(local_frida), "/data/local/tmp/frida"],
                capture_output=True,
                timeout=35,
            )
            subprocess.run(
                [adb, "-s", serial, "shell", "su"],
                input="chmod 755 /data/local/tmp/frida\nchown root:root /data/local/tmp/frida\nexit\n",
                text=True,
                capture_output=True,
                timeout=8,
            )

        # Kiểm tra tiến trình frida đang chạy chưa
        ps_out = subprocess.run(
            [adb, "-s", serial, "shell", "ps -A | grep frida"],
            capture_output=True,
            text=True,
            timeout=5,
        ).stdout.strip()
        if "frida" not in ps_out:
            self.log("[*] Đang khởi chạy daemon `/data/local/tmp/frida -D` dưới quyền Root...")
            subprocess.run(
                [adb, "-s", serial, "shell", "su"],
                input="killall -9 frida 2>/dev/null\n/data/local/tmp/frida -D >/dev/null 2>&1 &\nexit\n",
                text=True,
                capture_output=True,
                timeout=6,
            )
            time.sleep(1.2)

        ps_after = subprocess.run(
            [adb, "-s", serial, "shell", "ps -A | grep frida"],
            capture_output=True,
            text=True,
            timeout=5,
        ).stdout.strip()
        ok = "frida" in ps_after
        if ok:
            self.log("[+] Daemon `frida-server` đang chạy ổn định trên máy ảo.")
        else:
            self.log("[!] Chưa thấy `frida-server` chạy — hãy kiểm tra quyền Root của LDPlayer.")
        return ok

    def ensure_tiktok_installed(self, serial: str, custom_apk_path: str = "") -> bool:
        """Kiểm tra gói `com.ss.android.ugc.trill` và tự động cài APK nếu có trong thư mục `apks/`."""
        adb = self.get_adb_exe()
        if custom_apk_path and pathlib.Path(custom_apk_path).is_file():
            self.log(f"[*] Đang cài đặt APK TikTok từ: {custom_apk_path} ...")
            r = subprocess.run(
                [adb, "-s", serial, "install", "-r", custom_apk_path],
                capture_output=True,
                text=True,
                timeout=120,
            )
            self.log(f"[+] Kết quả cài APK: {(r.stdout or '').strip()} {(r.stderr or '').strip()}")

        pm_out = subprocess.run(
            [adb, "-s", serial, "shell", "pm path com.ss.android.ugc.trill"],
            capture_output=True,
            text=True,
            timeout=6,
        ).stdout.strip()
        if "package:" in pm_out:
            return True

        # Tìm file APK trong thư mục apks/
        apk_files = sorted(APKS_DIR.glob("*.apk"))
        if apk_files:
            apk = apk_files[0]
            self.log(f"[*] Phát hiện gói cài đặt trong apks/{apk.name} -> Đang tự động cài TikTok...")
            r = subprocess.run(
                [adb, "-s", serial, "install", "-r", str(apk)],
                capture_output=True,
                text=True,
                timeout=120,
            )
            if "Success" in (r.stdout or ""):
                self.log(f"[+] Đã tự động cài đặt thành công {apk.name}!")
                return True
        self.log("[!] Máy ảo chưa cài sẵn app TikTok (`com.ss.android.ugc.trill`). Bạn có thể bỏ file .apk vào thư mục `apks/` hoặc bấm nút '📦 Cài APK TikTok'.")
        return False

    def apply_real_hardware_to_android(self, serial: str, profile: dict = None) -> bool:
        """Ghi đè toàn bộ thông số phần cứng Máy Thật qua `resetprop`."""
        adb = self.get_adb_exe()
        if not serial:
            return False
        prof = dict(profile or self.current_profile or DEVICE_PROFILES[1])
        self.current_profile = prof
        cc = (self.cfg.get("region") or "VN").strip().upper()
        mcc_mnc = "45201" if cc == "VN" else "310260"
        carrier_name = "Viettel" if cc == "VN" else "T-Mobile"
        serial_no = "".join(random.choice("0123456789ABCDEF") for _ in range(11))
        aid = self.openudid or "".join(random.choice("0123456789abcdef") for _ in range(16))
        self.openudid = aid

        prop_pairs = [
            ("ro.product.brand", prof["brand"]),
            ("ro.product.manufacturer", prof["manufacturer"]),
            ("ro.product.model", prof["model"]),
            ("ro.product.device", prof["device"]),
            ("ro.product.name", prof["product"]),
            ("ro.product.board", prof["board"]),
            ("ro.product.vendor.brand", prof["brand"]),
            ("ro.product.vendor.manufacturer", prof["manufacturer"]),
            ("ro.product.vendor.model", prof["model"]),
            ("ro.product.vendor.device", prof["device"]),
            ("ro.product.vendor.name", prof["product"]),
            ("ro.build.id", prof["build"]),
            ("ro.build.display.id", f"{prof['build']}.{prof['incremental']}"),
            ("ro.build.fingerprint", prof["fingerprint"]),
            ("ro.bootimage.build.fingerprint", prof["fingerprint"]),
            ("ro.vendor.build.fingerprint", prof["fingerprint"]),
            ("ro.build.description", prof["description"]),
            ("ro.build.product", prof["device"]),
            ("ro.build.flavor", f"{prof['product']}-user"),
            ("ro.build.tags", "release-keys"),
            ("ro.build.type", "user"),
            ("ro.build.characteristics", "nosdcard"),
            ("ro.build.version.incremental", prof["incremental"]),
            ("ro.build.version.security_patch", prof["security_patch"]),
            ("ro.hardware", prof["hardware"]),
            ("ro.boot.hardware", prof["hardware"]),
            ("ro.board.platform", prof["platform"]),
            ("ro.soc.model", prof["soc_model"]),
            ("ro.bootloader", prof["bootloader"]),
            ("ro.boot.serialno", serial_no),
            ("ro.serialno", serial_no),
            ("ro.bootmode", "normal"),
            ("ro.boot.selinux", "enforcing"),
            ("ro.boot.verifiedbootstate", "green"),
            ("ro.boot.flash.locked", "1"),
            ("ro.boot.vbmeta.device_state", "locked"),
            ("gsm.operator.alpha", carrier_name),
            ("gsm.sim.operator.alpha", carrier_name),
            ("ro.gsm.home.operator.alpha", carrier_name),
            ("gsm.operator.numeric", mcc_mnc),
            ("gsm.sim.operator.numeric", mcc_mnc),
            ("ro.gsm.home.operator.numeric", mcc_mnc),
            ("gsm.operator.iso-country", cc.lower()),
            ("gsm.sim.operator.iso-country", cc.lower()),
        ]
        script_lines = ["RP=$(which resetprop || echo /sbin/resetprop)"]
        for dp in ("ro.boottime.ldinit", "ro.boottime.su_daemon", "ro.kernel.qemu"):
            script_lines.append(f"$RP --delete {dp} >/dev/null 2>&1")
        for k, v in prop_pairs:
            safe_v = str(v).replace("'", "")
            script_lines.append(f"$RP '{k}' '{safe_v}' >/dev/null 2>&1")
        script_lines.append(f"settings put secure android_id {aid} >/dev/null 2>&1")
        script_lines.append("exit\n")
        try:
            subprocess.run(
                [adb, "-s", serial, "shell", "su"],
                input="\n".join(script_lines),
                text=True,
                timeout=10,
                capture_output=True,
            )
            self.log(f"[+] Đã nạp phần cứng Máy Thật: {prof['marketing_name']} ({prof['brand']} {prof['model']} • Build {prof['build']}).")
            return True
        except Exception as e:
            self.log(f"[!] Lỗi ghi resetprop: {e}")
            return False

    def ensure_tiktok_running_and_attach_frida(self, serial: str) -> bool:
        """Mở ứng dụng TikTok trên máy ảo, đợi `libmetasec_ov.so` nạp xong và inject Frida Signer."""
        adb = self.get_adb_exe()
        if not serial:
            return False

        # Kiểm tra PID TikTok hiện tại
        ps_out = subprocess.run(
            [adb, "-s", serial, "shell", "pidof com.ss.android.ugc.trill"],
            capture_output=True,
            text=True,
            timeout=5,
        ).stdout.strip()
        pid = int(ps_out.split()[-1]) if ps_out and ps_out.split()[-1].isdigit() else 0

        if not pid:
            self.log("[*] Đang khởi chạy ứng dụng TikTok (`com.ss.android.ugc.trill`) trên máy ảo...")
            subprocess.run(
                [
                    adb, "-s", serial, "shell", "su", "-c",
                    "settings put global force_resizable_activities 1 >/dev/null 2>&1; "
                    "am start --windowingMode 1 -n com.ss.android.ugc.trill/com.ss.android.ugc.aweme.splash.SplashActivity >/dev/null 2>&1",
                ],
                capture_output=True,
                timeout=8,
            )
            for _ in range(18):
                time.sleep(1.0)
                ps_out = subprocess.run(
                    [adb, "-s", serial, "shell", "pidof com.ss.android.ugc.trill"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                ).stdout.strip()
                if ps_out and ps_out.split()[-1].isdigit():
                    cand_pid = int(ps_out.split()[-1])
                    maps_out = subprocess.run(
                        [adb, "-s", serial, "shell", "su"],
                        input=f"grep -m1 libmetasec_ov.so /proc/{cand_pid}/maps\nexit\n",
                        capture_output=True,
                        text=True,
                        timeout=5,
                    ).stdout.strip()
                    if maps_out:
                        time.sleep(3.0)
                        pid = cand_pid
                        break

        self.tiktok_pid = pid
        if not pid:
            self.log("[!] Không lấy được PID của TikTok (`com.ss.android.ugc.trill`).")
            return False

        if not HAS_FRIDA:
            self.log("[!] Thư viện Python `frida` chưa được cài đặt.")
            return False

        # Đọc java_bridge.js từ thư mục bin/ hoặc từ gói frida_tools
        bridge_path = BIN_DIR / "java_bridge.js"
        if not bridge_path.exists():
            try:
                import frida_tools
                bridge_path = pathlib.Path(frida_tools.__file__).parent / "bridges" / "java.js"
            except Exception:
                pass

        if bridge_path and bridge_path.exists():
            bridge_js = bridge_path.read_text(encoding="utf-8")
            full_js = bridge_js + "\nvar Java = bridge;\n" + FRIDA_METASEC_HOOK_JS
        else:
            full_js = FRIDA_METASEC_HOOK_JS

        try:
            subprocess.run([adb, "-s", serial, "forward", "tcp:27042", "tcp:27042"], capture_output=True, timeout=5)
            subprocess.run([adb, "-s", serial, "forward", "tcp:27044", "tcp:27043"], capture_output=True, timeout=5)
            session = None
            for target in (pid, "TikTok", "com.ss.android.ugc.trill"):
                try:
                    session = frida.get_remote_device().attach(target)
                    break
                except Exception:
                    pass
            if session is None:
                session = frida.get_usb_device(timeout=5).attach(pid)
            script = session.create_script(full_js)
            script.load()
            self._frida_session = session
            self._frida_script = script
            self.frida_ready = True
            self.log(f"[+] Đã Hook Frida Signer thành công vào TikTok (PID={pid})!")
            return True
        except Exception as e:
            self.frida_ready = False
            self.log(f"[!] Lỗi Hook Frida vào TikTok (PID={pid}): {e}")
            return False

    def sync_device_from_android(self, serial: str = "") -> dict:
        """Đọc `device_id`, `iid`, `openudid`, `cdid`, `odin_tt` và `TicketGuard` (`device_token`) từ máy ảo."""
        with self._lock:
            adb = self.get_adb_exe()
            serial = serial or self.current_serial
            if not serial:
                idx = int(self.cfg.get("selected_vm_index") or 0)
                serial = self._probe_adb_serial(idx)
            if not serial:
                return self.get_status_dict()

            self.apply_real_hardware_to_android(serial)
            cmds = (
                "cat /data/data/com.ss.android.ugc.trill/shared_prefs/applog_stats.xml 2>/dev/null\n"
                "echo '===SEP==='\n"
                "strings /data/data/com.ss.android.ugc.trill/files/keva/repo/ug_install_settings_pref/ug_install_settings_pref.blk 2>/dev/null\n"
                "echo '===SEP==='\n"
                "strings /data/data/com.ss.android.ugc.trill/files/keva/repo/sp_TicketGuardHelper/sp_TicketGuardHelper.blk 2>/dev/null\n"
                "echo '===SEP==='\n"
                "cat /data/data/com.ss.android.ugc.trill/shared_prefs/ttnetCookieStore.xml 2>/dev/null\n"
                "exit\n"
            )
            try:
                out = subprocess.run(
                    [adb, "-s", serial, "shell", "su"],
                    input=cmds,
                    text=True,
                    timeout=10,
                    capture_output=True,
                ).stdout
                parts = out.split("===SEP===")
                if len(parts) >= 4:
                    applog_xml, ug_str, tg_str, cookie_xml = parts[0], parts[1], parts[2], parts[3]
                    m_did = re.search(r'name="device_id">(\d+)<', applog_xml)
                    m_iid = re.search(r'name="install_id">(\d+)<', applog_xml)
                    if m_did:
                        self.device_id = m_did.group(1)
                    if m_iid:
                        self.iid = m_iid.group(1)

                    m_openudids = re.findall(r"\b([0-9a-f]{16})\b", ug_str)
                    m_cdids = re.findall(r"\b([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b", ug_str)
                    if m_openudids:
                        self.openudid = m_openudids[-1]
                    if m_cdids:
                        self.cdid = m_cdids[-1]

                    m_dtokens = re.findall(r'(\{"device_token":"1\|.*?"dtoken_sign":"ts\.1\.[^"]+"\})', ug_str)
                    m_privs = re.findall(r"\b([0-9A-F]{64})\b", tg_str)
                    m_pubs = re.findall(r"\b(04[0-9A-F]{128})\b", tg_str)
                    if m_dtokens and m_privs and m_pubs:
                        dt_obj = json.loads(m_dtokens[-1])
                        device_token = dt_obj["device_token"]
                        dtoken_sign = dt_obj["dtoken_sign"]
                        m_fit = re.search(r'"fit":"(\d+)"', device_token)
                        if m_fit:
                            self.last_install_time = m_fit.group(1)
                        pub_b64 = base64.b64encode(bytes.fromhex(m_pubs[-1])).decode("ascii")
                        self.guard_state = {
                            "priv_hex": m_privs[-1],
                            "pub_b64": pub_b64,
                            "device_token": device_token,
                            "dtoken_sign": dtoken_sign,
                        }

                    m_odin = re.search(r"6F64696E5F74747400A0([0-9A-F]{320})", cookie_xml)
                    if m_odin:
                        cand_odin = bytes.fromhex(m_odin.group(1)).decode("ascii", errors="ignore")
                        if len(cand_odin) == 160:
                            self.odin_tt = cand_odin

                self.log(
                    f"[+] Đồng bộ Device thành công: did={self.device_id or '-'} | iid={self.iid or '-'} | "
                    f"device_token={'CÓ' if self.guard_state.get('device_token') else 'CHƯA'}"
                )
            except Exception as e:
                self.log(f"[!] Lỗi đọc thông tin thiết bị từ Android: {e}")

            return self.get_status_dict()

    def rotate_device_on_android(self) -> dict:
        """Đổi sang một Máy Thật mới hoàn toàn, xóa dữ liệu TikTok và đăng ký `device_id`/`iid` mới."""
        with self._lock:
            adb = self.get_adb_exe()
            idx = int(self.cfg.get("selected_vm_index") or 0)
            serial = self.current_serial or self._probe_adb_serial(idx)
            if not serial:
                return {"ok": False, "error": "Chưa kết nối được ADB máy ảo"}

            new_prof = random.choice(DEVICE_PROFILES)
            self.current_profile = dict(new_prof)
            self.openudid = "".join(random.choice("0123456789abcdef") for _ in range(16))
            self.cdid = str(uuid.uuid4())
            self.guard_state = {}
            self.apply_real_hardware_to_android(serial, profile=new_prof)

            new_gaid = str(uuid.uuid4())
            new_imei = "35" + "".join(str(random.randint(0, 9)) for _ in range(13))
            new_imsi = "45201" + "".join(str(random.randint(0, 9)) for _ in range(10))
            new_sim = "898401" + "".join(str(random.randint(0, 9)) for _ in range(14))
            adid_xml = (
                "<?xml version='1.0' encoding='utf-8' standalone='yes' ?>\n"
                "<map>\n"
                '    <boolean name="enable_debug_logging" value="false" />\n'
                '    <boolean name="using_cert" value="false" />\n'
                f'    <string name="adid_key">{new_gaid}</string>\n'
                '    <string name="fake_adid_key"></string>\n'
                '    <int name="adid_reset_count" value="1" />\n'
                '    <boolean name="enable_limit_ad_tracking" value="false" />\n'
                "</map>\n"
            )
            adid_b64 = base64.b64encode(adid_xml.encode("utf-8")).decode("ascii")
            cmds = (
                "settings put global force_resizable_activities 1 >/dev/null 2>&1\n"
                "am force-stop com.ss.android.ugc.trill 2>/dev/null\n"
                "killall -9 com.ss.android.ugc.trill 2>/dev/null\n"
                "rm -rf /data/data/com.ss.android.ugc.trill/shared_prefs/* /data/data/com.ss.android.ugc.trill/files/* "
                "/data/data/com.ss.android.ugc.trill/databases/* /data/data/com.ss.android.ugc.trill/cache/* "
                "/data/data/com.ss.android.ugc.trill/app_webview/*\n"
                f"echo '{adid_b64}' | base64 -d > /data/data/com.google.android.gms/shared_prefs/adid_settings.xml\n"
                "killall -9 com.google.android.gms com.google.android.gms.persistent 2>/dev/null\n"
                f"setprop phone.androidid {self.openudid}\n"
                f"setprop phone.imei {new_imei}\n"
                f"setprop phone.imsi {new_imsi}\n"
                f"setprop phone.simserial {new_sim}\n"
                f"settings put secure android_id {self.openudid}\n"
                "/data/local/tmp/frida -D >/dev/null 2>&1 &\n"
                "am start --windowingMode 1 -n com.ss.android.ugc.trill/com.ss.android.ugc.aweme.splash.SplashActivity >/dev/null 2>&1\n"
                "exit\n"
            )
            self.log(f"[*] Đang Rotate sang Máy Thật mới ({new_prof['marketing_name']}) & đăng ký DID/IID mới...")
            subprocess.run([adb, "-s", serial, "shell", "su"], input=cmds, text=True, timeout=12, capture_output=True)
            for _ in range(16):
                time.sleep(1.0)
                st = self.sync_device_from_android(serial)
                if st.get("device_id") and self.guard_state.get("device_token"):
                    break
            self.ensure_tiktok_running_and_attach_frida(serial)
            return self.get_status_dict()

    def sign_request(self, req_data: dict) -> dict:
        """Ký `X-Argus`, `X-Ladon`, `X-Gorgon`, `X-Khronos` qua Frida RPC hoặc cổng nội bộ 27044."""
        url = req_data.get("url") or ""
        headers = req_data.get("headers") or {}
        did = str(req_data.get("did") or self.device_id or "")
        iid = str(req_data.get("iid") or self.iid or "")
        brand = str(req_data.get("brand") or self.current_profile.get("brand") or "samsung")
        model = str(req_data.get("model") or self.current_profile.get("model") or "SM-S918B")
        os_ver = str(req_data.get("osVer") or self.current_profile.get("os_ver") or "13")

        # Ưu tiên gọi qua cổng forward 127.0.0.1:27044 (nối vào 27043 bên trong Android)
        try:
            raw_line = (json.dumps(req_data) + "\n").encode("utf-8")
            with socket.create_connection(("127.0.0.1", 27044), timeout=3.0) as s:
                s.sendall(raw_line)
                chunks = []
                while True:
                    d = s.recv(65536)
                    if not d:
                        break
                    chunks.append(d)
                    if b"\n" in d:
                        break
                resp_txt = b"".join(chunks).decode("utf-8", errors="ignore").strip()
                if resp_txt:
                    parsed = json.loads(resp_txt)
                    if any(k.lower() == "x-argus" for k in parsed):
                        return parsed
        except Exception:
            pass

        # Fallback gọi qua Frida RPC exports.sign
        if self._frida_script is not None:
            try:
                signed = self._frida_script.exports_sync.sign(
                    url, headers, did, iid, brand, model, os_ver, req_data
                )
                if isinstance(signed, dict) and signed:
                    return signed
            except Exception:
                pass

        # Tự động kết nối lại Frida nếu bị ngắt
        if self.current_serial:
            self.ensure_tiktok_running_and_attach_frida(self.current_serial)
            if self._frida_script is not None:
                try:
                    return self._frida_script.exports_sync.sign(
                        url, headers, did, iid, brand, model, os_ver, req_data
                    )
                except Exception:
                    pass
        return {}

    def run_full_auto_setup(self) -> dict:
        """Chuỗi Auto-Setting toàn bộ từ A-Z khi bấm nút hoặc khi khởi chạy .exe."""
        with self._lock:
            ensure_server_directories()
            self.ensure_firewall_rules()
            idx = int(self.cfg.get("selected_vm_index") or 0)
            self.log("=" * 68)
            self.log(f"[*] BẮT ĐẦU AUTO-SETTING TOÀN BỘ CHO MÁY ẢO leidian{idx}")
            self.log(f"    • Thư mục LDPlayer : {self.cfg.get('ldplayer_dir')}")
            self.log(f"    • Thư mục VMs      : {self.get_vms_dir()}")

            if self.cfg.get("auto_enable_root_adb", True):
                self.auto_configure_vm_files(idx)

            serial = self.launch_vm_and_wait_adb(idx, timeout=120)
            if not serial:
                self.log("[!] Chưa kết nối được ADB tới máy ảo. Hãy đảm bảo LDPlayer đã cài đặt đúng thư mục.")
                return self.get_status_dict()

            if self.cfg.get("auto_install_frida", True):
                self.ensure_frida_on_android(serial)

            self.ensure_tiktok_installed(serial)

            if self.cfg.get("auto_spoof_hardware", True):
                self.apply_real_hardware_to_android(serial)

            if self.cfg.get("auto_start_tiktok", True):
                self.ensure_tiktok_running_and_attach_frida(serial)
                self.sync_device_from_android(serial)

            lan_ip = get_lan_ip()
            http_p = int(self.cfg.get("http_port") or 8765)
            tcp_p = int(self.cfg.get("tcp_signer_port") or 27043)
            self.log(f"[+] HOÀN TẤT AUTO-SETTING! Server sẵn sàng tại:")
            self.log(f"    • HTTP Device Server : http://{lan_ip}:{http_p} (Local: http://127.0.0.1:{http_p})")
            self.log(f"    • TCP Signer Port    : {lan_ip}:{tcp_p} (Local: 127.0.0.1:{tcp_p})")
            self.log("=" * 68)
            return self.get_status_dict()

    def get_status_dict(self) -> dict:
        prof = self.current_profile or DEVICE_PROFILES[1]
        lan_ip = get_lan_ip()
        http_p = int(self.cfg.get("http_port") or 8765)
        tcp_p = int(self.cfg.get("tcp_signer_port") or 27043)
        return {
            "ok": True,
            "server_version": "2.0.0",
            "lan_ip": lan_ip,
            "http_url": f"http://{lan_ip}:{http_p}",
            "tcp_signer": f"{lan_ip}:{tcp_p}",
            "ldplayer_dir": self.cfg.get("ldplayer_dir") or "",
            "vms_dir": str(self.get_vms_dir()),
            "selected_vm_index": int(self.cfg.get("selected_vm_index") or 0),
            "adb_serial": self.current_serial,
            "adb_online": bool(self.current_serial),
            "frida_online": bool(self.frida_ready),
            "tiktok_pid": self.tiktok_pid,
            "device_mode": "REAL_HARDWARE_DEVICE",
            "marketing_name": prof["marketing_name"],
            "device_brand": prof["brand"],
            "device_manufacturer": prof["manufacturer"],
            "device_type": prof["model"],
            "device_codename": prof["device"],
            "product_name": prof["product"],
            "board": prof["board"],
            "hardware": prof["hardware"],
            "soc_model": prof["soc_model"],
            "bootloader": prof["bootloader"],
            "os_version": prof["os_ver"],
            "os_api": prof["os_api"],
            "build_id": prof["build"],
            "incremental": prof["incremental"],
            "security_patch": prof["security_patch"],
            "fingerprint": prof["fingerprint"],
            "build_description": prof["description"],
            "resolution": prof["res"],
            "dpi": prof["dpi"],
            "gpu_renderer": prof["gpu_renderer"],
            "device_id": self.device_id,
            "iid": self.iid,
            "openudid": self.openudid,
            "cdid": self.cdid,
            "odin_tt": self.odin_tt,
            "store_cc": self.store_cc,
            "last_install_time": self.last_install_time,
            "guard_state": self.guard_state,
            "has_device_token": bool(self.guard_state.get("device_token")),
            "has_ecdsa_key": bool(self.guard_state.get("priv_hex")),
            "pub_b64": self.guard_state.get("pub_b64", ""),
        }


# ---------------------------------------------------------------------------
# 6. HTTP REST SERVER (:8765) & TCP SIGNER SERVER (:27043)
# ---------------------------------------------------------------------------
GLOBAL_ENGINE = LDPlayerServerEngine()


class DeviceHTTPRequestHandler(BaseHTTPRequestHandler):
    def log_message(self, format_str, *args):
        pass

    def _send_json(self, data: dict, status: int = 200):
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_OPTIONS(self):
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()

    def do_GET(self):
        if self.path.startswith("/status") or self.path == "/":
            self._send_json(GLOBAL_ENGINE.get_status_dict())
        elif self.path.startswith("/vms"):
            self._send_json({"ok": True, "vms": GLOBAL_ENGINE.scan_vms()})
        else:
            self._send_json({"ok": False, "error": f"Unknown path {self.path}"}, status=404)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("utf-8", errors="replace") if length > 0 else "{}"
        try:
            payload = json.loads(body) if body.strip() else {}
        except Exception:
            payload = {}

        if self.path.startswith("/sign"):
            signed = GLOBAL_ENGINE.sign_request(payload)
            self._send_json({"ok": bool(signed), "headers": signed, **signed})
        elif self.path.startswith("/sync_device"):
            res = GLOBAL_ENGINE.sync_device_from_android()
            self._send_json(res)
        elif self.path.startswith("/rotate_device"):
            res = GLOBAL_ENGINE.rotate_device_on_android()
            self._send_json(res)
        elif self.path.startswith("/auto_setup"):
            res = GLOBAL_ENGINE.run_full_auto_setup()
            self._send_json(res)
        else:
            self._send_json({"ok": False, "error": f"Unknown endpoint {self.path}"}, status=404)


class ThreadedTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True


class TCPSignerHandler(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            self.request.settimeout(5.0)
            chunks = []
            while True:
                data = self.request.recv(65536)
                if not data:
                    break
                chunks.append(data)
                if b"\n" in data:
                    break
            raw = b"".join(chunks).decode("utf-8", errors="ignore").strip()
            if not raw:
                return
            req_obj = json.loads(raw)
            signed = GLOBAL_ENGINE.sign_request(req_obj)
            out_bytes = (json.dumps(signed) + "\n").encode("utf-8")
            self.request.sendall(out_bytes)
        except Exception:
            pass


def start_background_servers(http_port: int = 8765, tcp_port: int = 27043) -> tuple[bool, bool]:
    http_ok = False
    tcp_ok = False
    try:
        httpd = ThreadingHTTPServer(("0.0.0.0", http_port), DeviceHTTPRequestHandler)
        t_http = threading.Thread(target=httpd.serve_forever, daemon=True)
        t_http.start()
        http_ok = True
        GLOBAL_ENGINE.log(f"[+] Đã mở HTTP Device Server tại 0.0.0.0:{http_port}")
    except Exception as e:
        GLOBAL_ENGINE.log(f"[!] Không thể mở cổng HTTP {http_port}: {e}")

    try:
        tcpd = ThreadedTCPServer(("0.0.0.0", tcp_port), TCPSignerHandler)
        t_tcp = threading.Thread(target=tcpd.serve_forever, daemon=True)
        t_tcp.start()
        tcp_ok = True
        GLOBAL_ENGINE.log(f"[+] Đã mở TCP Signer Server tại 0.0.0.0:{tcp_port}")
    except Exception as e:
        GLOBAL_ENGINE.log(f"[!] Cổng TCP Signer {tcp_port} đã được sử dụng hoặc ADB forward đang giữ ({e}).")

    return (http_ok, tcp_ok)


# ---------------------------------------------------------------------------
# 7. GIAO DIỆN ĐỒ HỌA TKINTER (CHỌN THƯ MỤC MÁY ẢO + AUTO SETTING 100%)
# ---------------------------------------------------------------------------
def launch_gui() -> None:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    root = tk.Tk()
    root.title("TikTok LDPlayer Device Server - Auto Setup & Remote Signer v2.0")
    root.geometry("980x700")
    root.minsize(880, 620)
    root.configure(bg="#0f172a")

    style = ttk.Style()
    try:
        style.theme_use("clam")
    except Exception:
        pass
    style.configure("TFrame", background="#0f172a")
    style.configure("Card.TFrame", background="#1e293b")
    style.configure("TLabel", background="#1e293b", foreground="#e2e8f0", font=("Segoe UI", 10))
    style.configure("Header.TLabel", background="#0f172a", foreground="#38bdf8", font=("Segoe UI", 14, "bold"))
    style.configure("Sub.TLabel", background="#0f172a", foreground="#94a3b8", font=("Segoe UI", 9))
    style.configure("TCheckbutton", background="#1e293b", foreground="#e2e8f0", font=("Segoe UI", 9))
    style.configure("Treeview", background="#0f172a", fieldbackground="#0f172a", foreground="#e2e8f0", rowheight=26, font=("Segoe UI", 9))
    style.configure("Treeview.Heading", background="#334155", foreground="#38bdf8", font=("Segoe UI", 9, "bold"))

    # Header
    hdr_frame = ttk.Frame(root)
    hdr_frame.pack(fill="x", padx=14, pady=(10, 4))
    ttk.Label(
        hdr_frame,
        text="⚡ SERVER DEVICE LDPLAYER — TỰ ĐỘNG CẤU HÌNH MÁY ẢO & KÝ BẢO MẬT TIKTOK",
        style="Header.TLabel",
    ).pack(anchor="w")
    lan_ip = get_lan_ip()
    http_port = int(GLOBAL_ENGINE.cfg.get("http_port") or 8765)
    tcp_port = int(GLOBAL_ENGINE.cfg.get("tcp_signer_port") or 27043)
    server_info_var = tk.StringVar(
        value=f"🌐 Địa chỉ kết nối cho PC Chính:  http://{lan_ip}:{http_port}   |   TCP Signer: {lan_ip}:{tcp_port}   |   Thư mục App: {BASE_DIR}"
    )
    ttk.Label(hdr_frame, textvariable=server_info_var, style="Sub.TLabel").pack(anchor="w", pady=(2, 0))

    # Card 1: Chọn thư mục LDPlayer / Máy ảo
    card_path = ttk.Frame(root, style="Card.TFrame", padding=12)
    card_path.pack(fill="x", padx=14, pady=6)

    row1 = ttk.Frame(card_path, style="Card.TFrame")
    row1.pack(fill="x", pady=2)
    ttk.Label(row1, text="📁 Thư mục LDPlayer / Máy ảo (vms):", width=30).pack(side="left")
    ld_dir_var = tk.StringVar(value=GLOBAL_ENGINE.cfg.get("ldplayer_dir") or "")
    ent_ld = tk.Entry(row1, textvariable=ld_dir_var, bg="#0f172a", fg="#38bdf8", insertbackground="#fff", font=("Consolas", 10), relief="flat")
    ent_ld.pack(side="left", fill="x", expand=True, padx=6, ipady=4)

    vms_dir_var = tk.StringVar(value=str(GLOBAL_ENGINE.get_vms_dir()))

    def on_browse_folder():
        init_dir = ld_dir_var.get() or "C:\\"
        chosen = filedialog.askdirectory(
            title="Chọn thư mục cài đặt LDPlayer hoặc thư mục chứa máy ảo (vms / leidian0)",
            initialdir=init_dir if pathlib.Path(init_dir).exists() else "C:\\",
        )
        if not chosen:
            return
        ld_root, vms_root, det_idx = normalize_selected_folder(chosen)
        ld_dir_var.set(ld_root)
        vms_dir_var.set(vms_root)
        GLOBAL_ENGINE.cfg["ldplayer_dir"] = ld_root
        GLOBAL_ENGINE.cfg["vms_dir"] = vms_root
        if det_idx is not None:
            GLOBAL_ENGINE.cfg["selected_vm_index"] = det_idx
            GLOBAL_ENGINE.cfg["selected_vm_name"] = f"leidian{det_idx}"
        save_config(GLOBAL_ENGINE.cfg)
        GLOBAL_ENGINE.log(f"[+] Đã chọn thư mục LDPlayer: {ld_root} (Thư mục máy ảo: {vms_root})")
        refresh_vm_table()

    def on_auto_detect():
        det = detect_ldplayer_dir()
        if det:
            ld_dir_var.set(str(det))
            vms_dir_var.set(str(det / "vms"))
            GLOBAL_ENGINE.cfg["ldplayer_dir"] = str(det)
            GLOBAL_ENGINE.cfg["vms_dir"] = str(det / "vms")
            save_config(GLOBAL_ENGINE.cfg)
            GLOBAL_ENGINE.log(f"[+] Tự động phát hiện LDPlayer tại: {det}")
            refresh_vm_table()
        else:
            messagebox.showwarning("Không tìm thấy", "Không tự tìm thấy thư mục mặc định. Hãy bấm 'Chọn Thư Mục Máy Ảo' để trỏ tới nơi cài LDPlayer!")

    tk.Button(
        row1, text="📂 Chọn Thư Mục Máy Ảo", command=on_browse_folder,
        bg="#0284c7", fg="#ffffff", font=("Segoe UI", 9, "bold"), relief="flat", padx=10, pady=4, cursor="hand2"
    ).pack(side="left", padx=3)
    tk.Button(
        row1, text="🔍 Tự Dò LDPlayer", command=on_auto_detect,
        bg="#334155", fg="#e2e8f0", font=("Segoe UI", 9), relief="flat", padx=10, pady=4, cursor="hand2"
    ).pack(side="left", padx=3)

    # Row 2: Tuỳ chọn Auto-Setting checkboxes
    row_opts = ttk.Frame(card_path, style="Card.TFrame")
    row_opts.pack(fill="x", pady=(8, 2))
    chk_auto_start = tk.BooleanVar(value=bool(GLOBAL_ENGINE.cfg.get("auto_setup_on_start", True)))
    chk_root_adb = tk.BooleanVar(value=bool(GLOBAL_ENGINE.cfg.get("auto_enable_root_adb", True)))
    chk_launch_vm = tk.BooleanVar(value=bool(GLOBAL_ENGINE.cfg.get("auto_launch_vm", True)))
    chk_frida = tk.BooleanVar(value=bool(GLOBAL_ENGINE.cfg.get("auto_install_frida", True)))
    chk_hw = tk.BooleanVar(value=bool(GLOBAL_ENGINE.cfg.get("auto_spoof_hardware", True)))
    chk_tt = tk.BooleanVar(value=bool(GLOBAL_ENGINE.cfg.get("auto_start_tiktok", True)))

    def sync_checkbox_cfg():
        GLOBAL_ENGINE.cfg["auto_setup_on_start"] = chk_auto_start.get()
        GLOBAL_ENGINE.cfg["auto_enable_root_adb"] = chk_root_adb.get()
        GLOBAL_ENGINE.cfg["auto_launch_vm"] = chk_launch_vm.get()
        GLOBAL_ENGINE.cfg["auto_install_frida"] = chk_frida.get()
        GLOBAL_ENGINE.cfg["auto_spoof_hardware"] = chk_hw.get()
        GLOBAL_ENGINE.cfg["auto_start_tiktok"] = chk_tt.get()
        save_config(GLOBAL_ENGINE.cfg)

    for text_lbl, var in [
        ("⚡ Tự chạy Auto-Setting khi mở .exe", chk_auto_start),
        ("🔓 Tự bật Root & ADB", chk_root_adb),
        ("🖥️ Tự bật Máy Ảo", chk_launch_vm),
        ("🛡️ Tự cài & chạy Frida Server", chk_frida),
        ("📱 Tự giả lập Phần Cứng Máy Thật", chk_hw),
        ("🎵 Tự mở TikTok & Hook Signer", chk_tt),
    ]:
        ttk.Checkbutton(row_opts, text=text_lbl, variable=var, command=sync_checkbox_cfg).pack(side="left", padx=(0, 12))

    # Card 2: Danh sách máy ảo trong thư mục vms/
    card_vms = ttk.Frame(root, style="Card.TFrame", padding=10)
    card_vms.pack(fill="x", padx=14, pady=4)

    vms_top = ttk.Frame(card_vms, style="Card.TFrame")
    vms_top.pack(fill="x", pady=(0, 6))
    selected_vm_lbl = tk.StringVar(value=f"🎯 Máy ảo đang chọn: leidian{GLOBAL_ENGINE.cfg.get('selected_vm_index', 0)}")
    ttk.Label(vms_top, textvariable=selected_vm_lbl, font=("Segoe UI", 10, "bold")).pack(side="left")

    cols = ("index", "folder", "name", "status", "root_adb", "adb_serial", "model", "path")
    tree = ttk.Treeview(card_vms, columns=cols, show="headings", height=4)
    for cid, title, w in [
        ("index", "Index", 55),
        ("folder", "Thư mục VM", 90),
        ("name", "Tên Máy Ảo", 130),
        ("status", "Trạng thái", 100),
        ("root_adb", "Root & ADB", 120),
        ("adb_serial", "Cổng ADB", 130),
        ("model", "Model hiện tại", 130),
        ("path", "Đường dẫn máy ảo", 200),
    ]:
        tree.heading(cid, text=title)
        tree.column(cid, width=w, anchor="w")
    tree.pack(fill="x")

    def refresh_vm_table():
        for item in tree.get_children():
            tree.delete(item)
        GLOBAL_ENGINE.cfg["ldplayer_dir"] = ld_dir_var.get().strip()
        vms = GLOBAL_ENGINE.scan_vms()
        sel_idx = int(GLOBAL_ENGINE.cfg.get("selected_vm_index") or 0)
        for vm in vms:
            st_txt = "🟢 Đang chạy" if vm["running"] else "⚪ Đang tắt"
            ra_txt = f"Root:{'BẬT' if vm['root_enabled'] else 'TẮT'} | ADB:{'BẬT' if vm['adb_enabled'] else 'TẮT'}"
            iid_row = tree.insert(
                "", "end",
                values=(
                    vm["index"],
                    vm["folder_name"],
                    vm["name"],
                    st_txt,
                    ra_txt,
                    f"{vm['emu_serial']} ({vm['adb_port']})",
                    vm["model"],
                    vm["vm_path"],
                ),
            )
            if vm["index"] == sel_idx:
                tree.selection_set(iid_row)
                selected_vm_lbl.set(f"🎯 Máy ảo đang chọn: {vm['folder_name']} ({vm['name']}) — {vm['vm_path']}")

    def on_select_vm(event=None):
        sel = tree.selection()
        if not sel:
            return
        vals = tree.item(sel[0], "values")
        if vals:
            idx = int(vals[0])
            GLOBAL_ENGINE.cfg["selected_vm_index"] = idx
            GLOBAL_ENGINE.cfg["selected_vm_name"] = f"leidian{idx}"
            save_config(GLOBAL_ENGINE.cfg)
            selected_vm_lbl.set(f"🎯 Máy ảo đang chọn: leidian{idx} ({vals[2]}) — {vals[7]}")

    tree.bind("<<TreeviewSelect>>", on_select_vm)

    # Card 3: Hàng nút điều khiển chính
    btn_frame = ttk.Frame(root)
    btn_frame.pack(fill="x", padx=14, pady=6)

    def run_async(fn):
        threading.Thread(target=fn, daemon=True).start()

    def on_click_auto_setup():
        save_config(GLOBAL_ENGINE.cfg)
        def _task():
            GLOBAL_ENGINE.run_full_auto_setup()
            root.after(0, refresh_vm_table)
            root.after(0, update_status_bar)
        run_async(_task)

    def on_click_sync():
        def _task():
            GLOBAL_ENGINE.sync_device_from_android()
            root.after(0, update_status_bar)
        run_async(_task)

    def on_click_rotate():
        def _task():
            GLOBAL_ENGINE.rotate_device_on_android()
            root.after(0, update_status_bar)
        run_async(_task)

    def on_click_install_apk():
        apk_path = filedialog.askopenfilename(
            title="Chọn file APK TikTok (com.ss.android.ugc.trill)",
            filetypes=[("Android APK", "*.apk"), ("All files", "*.*")],
        )
        if not apk_path:
            return
        def _task():
            idx = int(GLOBAL_ENGINE.cfg.get("selected_vm_index") or 0)
            serial = GLOBAL_ENGINE.current_serial or GLOBAL_ENGINE.launch_vm_and_wait_adb(idx)
            if serial:
                GLOBAL_ENGINE.ensure_tiktok_installed(serial, custom_apk_path=apk_path)
        run_async(_task)

    def on_copy_server_url():
        url = f"http://{get_lan_ip()}:{int(GLOBAL_ENGINE.cfg.get('http_port') or 8765)}"
        root.clipboard_clear()
        root.clipboard_append(url)
        GLOBAL_ENGINE.log(f"[+] Đã copy địa chỉ Device Server vào Clipboard: {url}")

    for text_btn, cmd, bg_col in [
        ("🚀 AUTO SETTING & BẬT SERVER NGAY", on_click_auto_setup, "#16a34a"),
        ("🔄 Đồng Bộ DID / IID / Token", on_click_sync, "#0284c7"),
        ("🎲 Đổi Máy Thật Mới (Rotate Device)", on_click_rotate, "#7c3aed"),
        ("📦 Cài APK TikTok", on_click_install_apk, "#d97706"),
        ("🔃 Quét Lại Máy Ảo", refresh_vm_table, "#334155"),
        ("📋 Copy URL Server", on_copy_server_url, "#475569"),
    ]:
        tk.Button(
            btn_frame, text=text_btn, command=cmd,
            bg=bg_col, fg="#ffffff", font=("Segoe UI", 9, "bold"), relief="flat", padx=11, pady=6, cursor="hand2"
        ).pack(side="left", padx=4)

    # Status badges
    status_var = tk.StringVar(value="Trạng thái: Đang khởi tạo...")
    lbl_status = tk.Label(
        root, textvariable=status_var, bg="#1e293b", fg="#4ade80",
        font=("Consolas", 10, "bold"), anchor="w", padx=12, pady=6
    )
    lbl_status.pack(fill="x", padx=14, pady=(2, 4))

    def update_status_bar():
        st = GLOBAL_ENGINE.get_status_dict()
        status_var.set(
            f"ADB: {'ONLINE (' + st['adb_serial'] + ')' if st['adb_online'] else 'OFFLINE'}  |  "
            f"Frida Signer: {'ONLINE (PID=' + str(st['tiktok_pid']) + ')' if st['frida_online'] else 'WAITING'}  |  "
            f"Máy Thật: {st['marketing_name']} ({st['device_type']})  |  "
            f"DID: {st['device_id'] or '-'}  |  IID: {st['iid'] or '-'}  |  "
            f"DeviceToken: {'OK' if st['has_device_token'] else 'CHƯA'}"
        )

    # Console Log
    log_frame = ttk.Frame(root, style="Card.TFrame", padding=8)
    log_frame.pack(fill="both", expand=True, padx=14, pady=(2, 12))
    txt_log = tk.Text(
        log_frame, bg="#090d16", fg="#38bdf8", font=("Consolas", 9),
        relief="flat", wrap="word"
    )
    txt_log.pack(fill="both", expand=True)

    def append_gui_log(line: str):
        def _append():
            txt_log.insert("end", line + "\n")
            txt_log.see("end")
        root.after(0, _append)

    GLOBAL_ENGINE.log_callback = append_gui_log

    # Khởi tạo bảng VM và tự động chạy Server + Auto-Setting nếu được bật
    refresh_vm_table()
    start_background_servers(http_port=http_port, tcp_port=tcp_port)
    update_status_bar()

    if GLOBAL_ENGINE.cfg.get("auto_setup_on_start", True):
        root.after(600, on_click_auto_setup)

    root.mainloop()


# ---------------------------------------------------------------------------
# 8. ENTRY POINT (HỖ TRỢ CẢ GUI, HEADLESS SERVER & SELF-TEST)
# ---------------------------------------------------------------------------
def main():
    parser = argparse.ArgumentParser(description="TikTok LDPlayer Device Server & Auto-Setup")
    parser.add_argument("--ld-dir", default="", help="Đường dẫn thư mục cài LDPlayer hoặc thư mục vms")
    parser.add_argument("--vm-index", type=int, default=None, help="Index máy ảo (0 = leidian0, 1 = leidian1...)")
    parser.add_argument("--http-port", type=int, default=8765, help="Cổng HTTP Server (mặc định: 8765)")
    parser.add_argument("--tcp-port", type=int, default=27043, help="Cổng TCP Signer (mặc định: 27043)")
    parser.add_argument("--headless", action="store_true", help="Chạy chế độ Server ngầm không mở cửa sổ GUI")
    parser.add_argument("--self-test", action="store_true", help="Kiểm tra tự động tạo thư mục, quét VM, auto-config và thoát")
    args = parser.parse_args()

    ensure_server_directories()
    if args.ld_dir:
        ld_root, vms_root, det_idx = normalize_selected_folder(args.ld_dir)
        GLOBAL_ENGINE.cfg["ldplayer_dir"] = ld_root
        GLOBAL_ENGINE.cfg["vms_dir"] = vms_root
        if det_idx is not None:
            GLOBAL_ENGINE.cfg["selected_vm_index"] = det_idx
    if args.vm_index is not None:
        GLOBAL_ENGINE.cfg["selected_vm_index"] = args.vm_index
    if args.http_port:
        GLOBAL_ENGINE.cfg["http_port"] = args.http_port
    if args.tcp_port:
        GLOBAL_ENGINE.cfg["tcp_signer_port"] = args.tcp_port
    save_config(GLOBAL_ENGINE.cfg)

    if args.self_test:
        vms = GLOBAL_ENGINE.scan_vms()
        idx = int(GLOBAL_ENGINE.cfg.get("selected_vm_index") or 0)
        GLOBAL_ENGINE.auto_configure_vm_files(idx)
        print(json.dumps({
            "ok": True,
            "base_dir": str(BASE_DIR),
            "ldplayer_dir": GLOBAL_ENGINE.cfg.get("ldplayer_dir"),
            "vms_dir": str(GLOBAL_ENGINE.get_vms_dir()),
            "vms_found": vms,
            "adb_exe": GLOBAL_ENGINE.get_adb_exe(),
            "ldconsole_exe": GLOBAL_ENGINE.get_ldconsole_exe(),
        }, ensure_ascii=False, indent=2))
        return

    if args.headless:
        start_background_servers(
            http_port=int(GLOBAL_ENGINE.cfg.get("http_port") or 8765),
            tcp_port=int(GLOBAL_ENGINE.cfg.get("tcp_signer_port") or 27043),
        )
        GLOBAL_ENGINE.run_full_auto_setup()
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            return
    else:
        launch_gui()


if __name__ == "__main__":
    main()

