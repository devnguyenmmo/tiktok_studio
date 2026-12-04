import hashlib
import io
import json
import pathlib
import random
import re
import socket
import sqlite3
import sys
import threading
import time
import traceback
import urllib.parse
import webbrowser
from contextlib import redirect_stdout, redirect_stderr
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from tiktok_flow import (
    DEFAULT_SMAIL1S_ACCOUNT,
    DEFAULT_SOCKSNODE_API_KEY,
    DeviceAccountDB,
    GeneratorEmailClient,
    Smail1sClient,
    TikTokPassportFlow,
    fetch_country_proxy,
    fetch_nordvpn_country_proxy,
    fetch_socksnode_country_proxy,
    is_valid_country_proxy,
    load_proxy_config,
    resolve_nordvpn_credentials,
    save_proxy_config,
    test_proxy_connection,
    xor_encrypt,
)

DEFAULT_PROXY = ""
DB_PATH = pathlib.Path(__file__).resolve().parent / "tiktok_accounts.db"


def ensure_extra_columns(db: DeviceAccountDB) -> None:
    return None


def check_tcp_port(host: str, port: int, timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def get_mail_client_for_account(rec: dict, fallback_line: str = "", provider: str = "smail1s"):
    rec_line = ((rec or {}).get("account_line") or "").strip()
    fb_line = (fallback_line or "").strip()
    if rec_line and (not fb_line or fb_line.count("|") < rec_line.count("|")):
        acc_line = rec_line
    else:
        acc_line = fb_line or rec_line
    email = ((rec or {}).get("email") or "").strip()
    prov = (provider or (rec or {}).get("mail_provider") or "smail1s").strip().lower()

    if prov == "generator":
        return GeneratorEmailClient()

    if not acc_line:
        if email and email.lower() == DEFAULT_SMAIL1S_ACCOUNT.split("|", 1)[0].strip().lower():
            acc_line = DEFAULT_SMAIL1S_ACCOUNT
        elif email:
            pwd = (rec or {}).get("password") or ""
            acc_line = f"{email}|{pwd}"
        else:
            acc_line = DEFAULT_SMAIL1S_ACCOUNT

    mode = "oauth" if acc_line.count("|") >= 3 else "Auto"
    return Smail1sClient(acc_line, mode=mode)


def handle_system_status(payload: dict) -> dict:
    db = DeviceAccountDB(DB_PATH)
    ensure_extra_columns(db)
    accounts = db.list_accounts()
    active_sessions = sum(1 for a in accounts if a.get("session_key"))
    adb_ok = check_tcp_port("127.0.0.1", 5555)
    frida_ok = check_tcp_port("127.0.0.1", 27043)
    return {
        "ok": True,
        "adb_online": adb_ok,
        "frida_online": frida_ok,
        "total_accounts": len(accounts),
        "active_sessions": active_sessions,
        "db_path": str(DB_PATH),
        "sessions_dir": str(TikTokPassportFlow.SESSIONS_DIR),
    }


def handle_db_list(payload: dict) -> dict:
    db = DeviceAccountDB(DB_PATH)
    ensure_extra_columns(db)
    rows = db.list_accounts()
    prof_map = {p["model"].lower(): p for p in TikTokPassportFlow.DEVICE_PROFILES}
    default_prof = TikTokPassportFlow.DEVICE_PROFILES[1]
    for r in rows:
        em = r.get("email") or ""
        if em and not r.get("session_cache_path"):
            r["session_cache_path"] = str(TikTokPassportFlow.get_session_cache_file(em))
        if not r.get("region"):
            r["region"] = (r.get("device_info") or {}).get("region") or "VN"
        dinfo = r.get("device_info") if isinstance(r.get("device_info"), dict) else {}
        model_key = str(r.get("device_type") or dinfo.get("device_type") or "").strip().lower()
        prof = prof_map.get(model_key, default_prof)
        dinfo.setdefault("marketing_name", prof["marketing_name"])
        dinfo.setdefault("device_codename", prof["device"])
        dinfo.setdefault("board", prof["board"])
        dinfo.setdefault("hardware", prof["hardware"])
        dinfo.setdefault("soc_model", prof["soc_model"])
        dinfo.setdefault("bootloader", prof["bootloader"])
        dinfo.setdefault("build_id", prof["build"])
        dinfo.setdefault("incremental", prof["incremental"])
        dinfo.setdefault("security_patch", prof["security_patch"])
        dinfo.setdefault("fingerprint", prof["fingerprint"])
        dinfo.setdefault("cpu_abi", "arm64-v8a")
        dinfo.setdefault("gpu_renderer", prof["gpu_renderer"])
        dinfo.setdefault("is_real_device", True)
        r["device_info"] = dinfo
        r["marketing_name"] = dinfo.get("marketing_name") or prof["marketing_name"]
        r["soc_model"] = dinfo.get("soc_model") or prof["soc_model"]
        r["fingerprint"] = dinfo.get("fingerprint") or prof["fingerprint"]
        r["cpu_abi"] = dinfo.get("cpu_abi") or "arm64-v8a"
    return {
        "ok": True,
        "count": len(rows),
        "accounts": rows,
    }


def handle_db_add_bulk(payload: dict) -> dict:
    db = DeviceAccountDB(DB_PATH)
    ensure_extra_columns(db)
    raw_lines = payload.get("lines") or ""
    raw_proxy = (payload.get("proxy") or "").strip()
    mail_provider = (payload.get("mail_provider") or "smail1s").strip().lower()
    region = (payload.get("region") or "VN").strip().upper()
    api_key = (payload.get("socksnode_api_key") or DEFAULT_SOCKSNODE_API_KEY).strip()
    proxy_provider = (payload.get("proxy_provider") or "").strip().lower()
    nordvpn_auth = (payload.get("nordvpn_auth") or "").strip()
    nordvpn_protocol = (payload.get("nordvpn_protocol") or "").strip().lower()

    if isinstance(raw_lines, list):
        lines = [str(x).strip() for x in raw_lines if str(x).strip()]
    else:
        lines = [line.strip() for line in str(raw_lines).splitlines() if line.strip()]

    added = []
    client = TikTokPassportFlow(region=region)
    try:
        for line in lines:
            parts = [p.strip() for p in line.split("|")]
            email = parts[0].lower()
            if not email or "@" not in email:
                continue
            pwd = parts[1] if len(parts) > 1 else ""
            proxy = fetch_country_proxy(
                country=region,
                proxy_provider=proxy_provider,
                api_key=api_key,
                nordvpn_auth=nordvpn_auth,
                nordvpn_protocol=nordvpn_protocol,
                account_seed=email,
                existing_proxy=raw_proxy,
                force_new=True,
            )
            rec = client.bind_email_device(
                email=email,
                password=pwd or client.random_password(),
                proxy=proxy,
                region=region,
                force_new_device=False,
                account_line=line,
                mail_provider=mail_provider,
            )
            per_file = str(client.get_session_cache_file(email))
            added.append(rec)
            print(
                f"[+] Đã gắn Thiết bị Thật [{region}] & Proxy riêng ({proxy}) cho {email}: "
                f"{rec.get('device_brand')} {rec.get('device_type')} (device_id={rec.get('device_id')}, session_file={per_file})"
            )
    finally:
        client.close()

    return {
        "ok": True,
        "added_count": len(added),
        "accounts": db.list_accounts(),
    }


def handle_db_randomize(payload: dict) -> dict:
    db = DeviceAccountDB(DB_PATH)
    ensure_extra_columns(db)
    email = (payload.get("email") or "").strip().lower()
    if not email:
        return {"ok": False, "error": "Thiếu email cần random thiết bị"}
    existing = db.get_account(email=email) or {}
    proxy = (payload.get("proxy") or existing.get("proxy") or DEFAULT_PROXY).strip()
    region = (payload.get("region") or existing.get("region") or "VN").strip().upper()

    client = TikTokPassportFlow(proxy=proxy, email=email, region=region)
    try:
        rec = client.bind_email_device(email=email, proxy=proxy, region=region, force_new_device=True)
        print(
            f"[+] Đã random thiết bị mới [{region}] cho {email}: {rec.get('device_brand')} {rec.get('device_type')} "
            f"(Android {rec.get('os_version')}, device_id={rec.get('device_id')})"
        )
        return {"ok": True, "account": rec}
    finally:
        client.close()


def handle_db_delete(payload: dict) -> dict:
    db = DeviceAccountDB(DB_PATH)
    ensure_extra_columns(db)
    email = (payload.get("email") or "").strip().lower()
    if not email:
        return {"ok": False, "error": "Thiếu email cần xóa"}
    with sqlite3.connect(str(db.db_path), timeout=10) as conn:
        conn.execute("DELETE FROM account_devices WHERE email = ?", (email,))
        conn.commit()
    print(f"[+] Đã xóa tài khoản {email} khỏi tiktok_accounts.db")
    return {"ok": True, "email": email, "accounts": db.list_accounts()}


def handle_db_update(payload: dict) -> dict:
    db = DeviceAccountDB(DB_PATH)
    email = (payload.get("email") or "").strip().lower()
    if not email:
        return {"ok": False, "error": "Thiếu email cần cập nhật"}
    updates = []
    params = []
    for col, val, upper in (
        ("proxy", payload.get("proxy"), False),
        ("password", payload.get("password"), False),
        ("account_line", payload.get("account_line"), False),
        ("region", payload.get("region"), True),
    ):
        if val is not None:
            s_val = str(val).strip()
            updates.append(f"{col} = ?")
            params.append(s_val.upper() if upper else s_val)
    if updates:
        params.append(email)
        with sqlite3.connect(str(db.db_path), timeout=10) as conn:
            conn.execute(
                f"UPDATE account_devices SET {', '.join(updates)} WHERE email = ?",
                tuple(params),
            )
            conn.commit()
    return {"ok": True, "account": db.get_account(email=email)}


def handle_check_session(payload: dict) -> dict:
    db = DeviceAccountDB(DB_PATH)
    ensure_extra_columns(db)
    emails = payload.get("emails") or []
    if isinstance(emails, str):
        emails = [emails]
    single_email = (payload.get("email") or "").strip().lower()
    if single_email and single_email not in emails:
        emails = [single_email] + list(emails)
    if not emails:
        return {"ok": False, "error": "Thiếu email tài khoản cần kiểm tra"}

    results = []
    for em in emails:
        email = str(em or "").strip().lower()
        rec = db.get_account(email=email)
        if not rec:
            results.append({"email": email, "valid": False, "error": f"Không tìm thấy {email} trong DB"})
            continue
        proxy = (payload.get("proxy") or rec.get("proxy") or DEFAULT_PROXY).strip()
        client = TikTokPassportFlow(proxy=proxy, email=email)
        try:
            cached = client.load_cached_session(email)
            data = cached.get("data") or {}
            skey = data.get("session_key") or rec.get("session_key") or ""
            uid = data.get("user_id_str") or rec.get("user_id") or ""
            chk = client.check_session_valid() if (skey and uid) else {"valid": False}
            valid = bool(chk.get("valid"))
            session_file = str(client.get_session_cache_file(email))
            print(
                f"[+] Kiểm tra phiên {email} (uid={uid}, file={session_file}): "
                f"{'CÒN HẠN (VALID)' if valid else 'HẾT HẠN / CHƯA LOGIN'}"
            )
            results.append({
                "ok": True,
                "email": email,
                "user_id": uid,
                "username": rec.get("username"),
                "region": rec.get("region") or "VN",
                "session_cache_path": session_file,
                "session_valid": valid,
                "valid": valid,
            })
        finally:
            client.close()

    if len(results) == 1 and single_email:
        return {**results[0], "results": results}
    return {"ok": True, "results": results}


def handle_proxy_config(payload: dict) -> dict:
    if payload.get("save"):
        updates = {}
        for k in ("proxy_provider", "socksnode_api_key", "nordvpn_protocol", "nordvpn_auth"):
            if k in payload and payload[k] is not None:
                updates[k] = str(payload[k]).strip()
        cfg = save_proxy_config(updates)
        if cfg.get("nordvpn_auth"):
            u_res, p_res = resolve_nordvpn_credentials(nordvpn_auth=cfg["nordvpn_auth"])
            cfg = load_proxy_config()
            if u_res and p_res:
                print(f"[+] Đã xác thực NordVPN Service Credentials: user={u_res}")
    else:
        cfg = load_proxy_config()
    return {
        "ok": True,
        "config": cfg,
    }


def handle_fetch_country_proxy(payload: dict) -> dict:
    db = DeviceAccountDB(DB_PATH)
    email = (payload.get("email") or "").strip().lower()
    rec = db.get_account(email=email) if email else None
    raw_region = (payload.get("region") or "").strip().upper()
    use_acc_region = bool(payload.get("use_account_region")) or raw_region in ("", "AUTO")
    if use_acc_region and rec and rec.get("region"):
        region = str(rec.get("region")).strip().upper()
    else:
        region = raw_region if raw_region and raw_region != "AUTO" else str((rec or {}).get("region") or "VN").strip().upper()

    api_key = (payload.get("api_key") or DEFAULT_SOCKSNODE_API_KEY).strip()
    proxy_provider = (payload.get("proxy_provider") or "").strip().lower()
    nordvpn_auth = (payload.get("nordvpn_auth") or "").strip()
    nordvpn_protocol = (payload.get("nordvpn_protocol") or "").strip().lower()
    proxy = fetch_country_proxy(
        country=region,
        proxy_provider=proxy_provider,
        api_key=api_key,
        nordvpn_auth=nordvpn_auth,
        nordvpn_protocol=nordvpn_protocol,
        account_seed=email,
        force_new=True,
    )
    cfg = load_proxy_config()
    used_prov = (proxy_provider or cfg.get("proxy_provider") or "socksnode").upper()
    print(f"[+] Đã lấy Proxy {used_prov} riêng cho [{region}] ({email or 'tài khoản hiện tại'}): {proxy}")
    if email:
        with sqlite3.connect(str(db.db_path), timeout=10) as conn:
            if payload.get("update_account_region", not use_acc_region):
                conn.execute(
                    "UPDATE account_devices SET proxy = ?, region = ? WHERE email = ?",
                    (proxy, region, email),
                )
            else:
                conn.execute(
                    "UPDATE account_devices SET proxy = ? WHERE email = ?",
                    (proxy, email),
                )
            conn.commit()

    conn_check = None
    if payload.get("check_connection"):
        conn_check = test_proxy_connection(
            proxy_raw=proxy,
            expected_country=region,
            email=email,
            provider_label=used_prov,
        )

    return {
        "ok": True,
        "region": region,
        "account_region": (rec or {}).get("region") or region,
        "proxy_provider": used_prov.lower(),
        "proxy": proxy,
        "email": email,
        "conn_check": conn_check,
    }


def handle_check_proxy_connection(payload: dict) -> dict:
    db = DeviceAccountDB(DB_PATH)
    email = (payload.get("email") or "").strip().lower()
    rec = db.get_account(email=email) if email else None
    raw_region = (payload.get("region") or "").strip().upper()
    use_acc_region = bool(payload.get("use_account_region", True)) or raw_region in ("", "AUTO")
    if use_acc_region and rec and rec.get("region"):
        region = str(rec.get("region")).strip().upper()
    else:
        region = raw_region if raw_region and raw_region != "AUTO" else str((rec or {}).get("region") or "VN").strip().upper()

    proxy_provider = (payload.get("proxy_provider") or "").strip().lower()
    nordvpn_auth = (payload.get("nordvpn_auth") or "").strip()
    nordvpn_protocol = (payload.get("nordvpn_protocol") or "").strip().lower()
    raw_proxy = (payload.get("proxy") or "").strip()

    if nordvpn_auth:
        save_proxy_config({
            "nordvpn_auth": nordvpn_auth,
            **({"nordvpn_protocol": nordvpn_protocol} if nordvpn_protocol else {}),
        })

    # Resolve proxy matching the account's country and selected provider
    if proxy_provider in ("nordvpn", "socksnode") or not raw_proxy or not is_valid_country_proxy(raw_proxy, region, provider=proxy_provider):
        proxy = fetch_country_proxy(
            country=region,
            proxy_provider=proxy_provider,
            nordvpn_auth=nordvpn_auth,
            nordvpn_protocol=nordvpn_protocol,
            account_seed=email,
            existing_proxy=raw_proxy or (rec or {}).get("proxy") or "",
            force_new=bool(payload.get("force_new", False)),
        )
    else:
        proxy = raw_proxy

    cfg = load_proxy_config()
    used_prov = (proxy_provider or cfg.get("proxy_provider") or "socksnode").upper()
    res = test_proxy_connection(
        proxy_raw=proxy,
        expected_country=region,
        email=email,
        provider_label=used_prov,
    )
    res["region"] = region
    res["account_region"] = (rec or {}).get("region") or region
    res["proxy_provider"] = used_prov.lower()
    return res


def resolve_action_nordvpn_proxy(rec: dict, payload: dict = None) -> str:
    """
    For all post-auth actions (Upload, Search, Seeding, Warmup, Profile, Stats, Delete):
    Resolve a country-matched NordVPN proxy for the account (falling back to SocksNode only if NordVPN credentials are not set).
    """
    pl = payload or {}
    rec_d = rec or {}
    email = (pl.get("email") or rec_d.get("email") or "").strip().lower()
    region = (pl.get("region") or rec_d.get("region") or "VN").strip().upper()
    cfg = load_proxy_config()
    nv_auth = (pl.get("nordvpn_auth") or cfg.get("nordvpn_auth") or "").strip()
    nv_proto = (pl.get("nordvpn_protocol") or cfg.get("nordvpn_protocol") or "https").strip().lower()
    nv_proxy = fetch_nordvpn_country_proxy(
        country=region,
        nordvpn_auth=nv_auth,
        protocol=nv_proto,
        account_seed=email,
        force_new=False,
    )
    if nv_proxy and "NORDVPN_SERVICE_USER" not in nv_proxy:
        print(f"[+] [THAO TÁC -> NORDVPN] Proxy NordVPN [{region}] cho {email}: {nv_proxy}")
        return nv_proxy
    fallback = (pl.get("proxy") or rec_d.get("proxy") or DEFAULT_PROXY).strip()
    print(
        f"[*] [THAO TÁC -> NORDVPN] Chưa nhập NordVPN Service Credentials (định dạng mẫu: {nv_proxy}), "
        f"tạm dùng Proxy lưu sẵn [{region}]: {fallback}"
    )
    return fallback


def handle_login(payload: dict) -> dict:
    db = DeviceAccountDB(DB_PATH)
    account_line = (payload.get("account_line") or "").strip()
    email = (payload.get("email") or "").strip().lower()
    if account_line and not email:
        email = account_line.split("|", 1)[0].strip().lower()

    if payload.get("nordvpn_auth"):
        save_proxy_config({
            "nordvpn_auth": str(payload["nordvpn_auth"]).strip(),
            "nordvpn_protocol": str(payload.get("nordvpn_protocol") or "https").strip().lower(),
        })

    rec = db.get_account(email=email) if email else None
    region = (payload.get("region") or (rec or {}).get("region") or "VN").strip().upper()
    raw_proxy = (payload.get("proxy") or (rec or {}).get("proxy") or "").strip()
    api_key = (payload.get("socksnode_api_key") or DEFAULT_SOCKSNODE_API_KEY).strip()
    # Login ALWAYS uses SocksNode Residential Sticky Proxy
    proxy = fetch_socksnode_country_proxy(
        country=region,
        api_key=api_key,
        sticky_minutes=120,
        existing_proxy=raw_proxy,
        force_new=not is_valid_country_proxy(raw_proxy, region, provider="socksnode"),
    )
    print(f"[+] [ĐĂNG NHẬP -> SOCKSNODE] Proxy Dân cư [{region}] cho {email}: {proxy}")

    force_login = bool(payload.get("force_login", False))
    custom_pwd = (payload.get("password") or "").strip()
    provider = (payload.get("mail_provider") or (rec or {}).get("mail_provider") or "smail1s").strip().lower()

    mail_client = get_mail_client_for_account(rec, fallback_line=account_line, provider=provider)
    email = getattr(mail_client, "email", email).strip().lower()

    client = TikTokPassportFlow(proxy=proxy, email=email, region=region)
    try:
        session_file = str(client.get_session_cache_file(email))
        client.bind_email_device(
            email=email,
            password=custom_pwd or (rec or {}).get("password") or "",
            proxy=proxy,
            region=region,
            account_line=account_line,
            mail_provider=provider,
        )

        hw_sum = client.get_real_device_summary()
        print(
            f"[+] Đăng nhập {email} [Quốc gia: {region}] trên Thiết bị Thật "
            f"{hw_sum.get('marketing_name') or client.device_info['device_type']} "
            f"({client.device_info['device_brand']} {client.device_info['device_type']})..."
        )
        uid, session_key, login_data = client.authenticate_session(
            mail_client=mail_client,
            force_login=force_login,
            verify_online=True,
            password=custom_pwd,
        )
        updated = db.get_account(email=email)
        return {
            "ok": bool(uid and session_key),
            "user_id": uid,
            "session_key": session_key,
            "username": (login_data or {}).get("username") or (updated or {}).get("username"),
            "email": email,
            "password": (updated or {}).get("password") or client.password,
            "region": region,
            "proxy": proxy,
            "session_cache_path": session_file,
            "account": updated,
        }
    finally:
        client.close()


def handle_register(payload: dict) -> dict:
    db = DeviceAccountDB(DB_PATH)
    account_line = (payload.get("account_line") or "").strip()
    email = (payload.get("email") or "").strip().lower()
    if account_line and not email:
        email = account_line.split("|", 1)[0].strip().lower()

    if payload.get("nordvpn_auth"):
        save_proxy_config({
            "nordvpn_auth": str(payload["nordvpn_auth"]).strip(),
            "nordvpn_protocol": str(payload.get("nordvpn_protocol") or "https").strip().lower(),
        })

    rec = db.get_account(email=email) if email else None
    region = (payload.get("region") or (rec or {}).get("region") or "VN").strip().upper()
    raw_proxy = (payload.get("proxy") or (rec or {}).get("proxy") or "").strip()
    api_key = (payload.get("socksnode_api_key") or DEFAULT_SOCKSNODE_API_KEY).strip()
    # Registration ALWAYS uses a fresh SocksNode Residential Sticky Proxy
    proxy = fetch_socksnode_country_proxy(
        country=region,
        api_key=api_key,
        sticky_minutes=120,
        existing_proxy=raw_proxy,
        force_new=True,
    )
    print(f"[+] [ĐĂNG KÝ -> SOCKSNODE] Proxy Dân cư mới [{region}] cho {email}: {proxy}")

    custom_pwd = (payload.get("password") or "").strip()
    rotate_emu = bool(payload.get("rotate_emulator", False))
    provider = (payload.get("mail_provider") or (rec or {}).get("mail_provider") or "smail1s").strip().lower()

    mail_client = get_mail_client_for_account(rec, fallback_line=account_line, provider=provider)
    email_raw = getattr(mail_client, "email", email).strip().lower()

    client = TikTokPassportFlow(proxy=proxy, email=email_raw, region=region)
    try:
        if rotate_emu:
            print("[*] Đang xoay thiết bị giả lập (rotate_emulator_device)...")
            client.rotate_emulator_device(clear_app_data=True)

        tiktok_pwd = (
            custom_pwd
            or client.password
            or getattr(mail_client, "password", "")
            or client.random_password()
        )
        client.bind_email_device(
            email_raw,
            password=tiktok_pwd,
            proxy=proxy,
            region=region,
            account_line=account_line,
            mail_provider=provider,
        )
        session_file = str(client.get_session_cache_file(email_raw))

        print(
            f"[+] Quốc gia tạo tài khoản: {region} (locale={client.device_info['locale']}, "
            f"tz={client.device_info['timezone_name']}, mcc_mnc={client.device_info['mcc_mnc']})"
        )
        print(
            f"[+] Thiết bị gắn cho {email_raw}: {client.device_info['device_brand']} {client.device_info['device_type']} "
            f"(device_id={client.device_info['device_id']}, iid={client.device_info['iid']})"
        )
        print(f"[+] Thư mục lưu session riêng: {session_file}")
        print(f"[+] Email: {email_raw} ({xor_encrypt(email_raw)}) | Password: {tiktok_pwd}")

        hashed_email = hashlib.sha256(email_raw.encode("utf-8")).hexdigest()
        r_region = client.check_region(hashed_email, id_type=2)
        print("[+] Step 1 - Region Check:", r_region)

        known_uids = mail_client.snapshot_uids()
        r_code = client.send_email_code(email_raw)
        print("[+] Step 2 - Send Email Code:", r_code)

        email_ticket = r_code.get("data", {}).get("email_ticket", "")
        reach_max = bool(r_code.get("data", {}).get("reach_max_try"))
        r_reg_acc = None
        if r_code.get("message") == "success" or r_code.get("data", {}).get("error_code") == 7:
            print("[*] Đang chờ mã OTP từ hộp thư...")
            otp_code = mail_client.wait_for_tiktok_otp(
                known_uids=known_uids,
                timeout_sec=18 if reach_max else 32,
            )
            if otp_code:
                bday = client.random_birthday()
                print(
                    f"[+] Nhận được OTP={otp_code}, birthday={bday}, region={region}. Đang gửi lệnh đăng ký..."
                )
                r_reg_acc = client.register_email_account(
                    email=email_raw,
                    code=otp_code,
                    email_ticket=email_ticket,
                    birthday=bday,
                    password=tiktok_pwd,
                )
                r_data = (r_reg_acc or {}).get("data") or {}
                print(
                    f"[+] Step 3 - Register Response: message={(r_reg_acc or {}).get('message')}, "
                    f"user_id={r_data.get('user_id_str') or r_data.get('user_id')}, "
                    f"username={r_data.get('username') or r_data.get('name')}, "
                    f"error_code={r_data.get('error_code')}, desc={r_data.get('description')}"
                )
            else:
                print("[!] Không nhận được mã OTP mới từ hộp thư trong thời gian chờ.")

        if not r_reg_acc or r_reg_acc.get("message") != "success":
            cached = client.load_cached_session(email_raw)
            if cached.get("message") == "success":
                print(f"[*] Tài khoản đã đăng ký từ trước, nạp phiên từ {session_file}")
                r_reg_acc = cached

        reg_data = (r_reg_acc or {}).get("data", {})
        ok = bool(r_reg_acc and r_reg_acc.get("message") == "success")
        if ok:
            reg_data["password"] = reg_data.get("password") or tiktok_pwd
            client._save_session_cache(reg_data, email_raw=email_raw)
        updated = db.get_account(email=email_raw)
        return {
            "ok": ok,
            "email": email_raw,
            "password": tiktok_pwd,
            "region": region,
            "proxy": proxy,
            "session_cache_path": session_file,
            "user_id": reg_data.get("user_id_str") or (updated or {}).get("user_id"),
            "username": reg_data.get("username") or reg_data.get("name") or (updated or {}).get("username"),
            "session_key": reg_data.get("session_key") or (updated or {}).get("session_key"),
            "response": r_reg_acc,
            "account": updated,
        }
    finally:
        client.close()


def handle_upload_video(payload: dict) -> dict:
    db = DeviceAccountDB(DB_PATH)
    ensure_extra_columns(db)
    email = (payload.get("email") or "").strip().lower()
    rec = db.get_account(email=email)
    if not rec:
        return {"ok": False, "error": "Vui lòng chọn một tài khoản trong DB"}

    acc_region = str(rec.get("region") or "VN").strip().upper()
    video_path = (payload.get("video_path") or "").strip()
    caption = (payload.get("caption") or "").strip()
    is_affiliate = bool(payload.get("is_affiliate", False))
    if is_affiliate and acc_region != "VN":
        err_msg = (
            f"Chỉ tài khoản khu vực Việt Nam [VN] mới được phép đăng video gắn giỏ hàng Affiliate! "
            f"(Tài khoản {email} hiện thuộc khu vực [{acc_region}] — chỉ được đăng video thường)."
        )
        print(f"[!] Chặn đăng Affiliate: {err_msg}")
        return {
            "ok": False,
            "error": err_msg,
            "result": {
                "message": "error",
                "step": "check_affiliate_region",
                "error": err_msg,
                "region": acc_region,
            },
        }

    product_id = (payload.get("product_id") or "").strip()
    product_title = (payload.get("product_title") or "").strip()
    product_url = (payload.get("product_url") or "").strip()
    rotate_upload_ip = bool(payload.get("rotate_upload_ip", True))
    uniquify_video = bool(payload.get("uniquify_video", True))
    pre_upload_warmup = bool(payload.get("pre_upload_warmup", True))
    proxy = resolve_action_nordvpn_proxy(rec, payload)

    mail_client = get_mail_client_for_account(rec)
    client = TikTokPassportFlow(proxy=proxy, email=email, region=acc_region)
    client.action_proxy_raw = proxy
    try:
        uid, session_key, _ = client.authenticate_session(mail_client)
        if not (uid and session_key):
            return {"ok": False, "error": f"Không thể xác thực phiên cho {email}"}

        if is_affiliate:
            print(f"[+] Đang đăng video kèm giỏ hàng Affiliate VN [Region={acc_region}] (product={product_id})...")
            res = client.upload_video_affiliate(
                video_path=video_path,
                text=caption,
                product_id=product_id,
                product_title=product_title or "San pham TikTok Shop Viet Nam",
                product_url=product_url,
                user_id=uid,
                session_key=session_key,
                rotate_upload_ip=rotate_upload_ip,
                uniquify_video=uniquify_video,
                pre_upload_warmup=pre_upload_warmup,
            )
        else:
            print(f"[+] Đang đăng video thường [Region={acc_region}] ({video_path})...")
            res = client.upload_video(
                video_path=video_path,
                text=caption,
                user_id=uid,
                session_key=session_key,
                rotate_upload_ip=rotate_upload_ip,
                uniquify_video=uniquify_video,
                pre_upload_warmup=pre_upload_warmup,
            )
        print("[+] Kết quả đăng video:", res)
        return {
            "ok": res.get("message") == "success",
            "error": res.get("error") or "",
            "result": res,
        }
    finally:
        client.close()


def handle_search_products(payload: dict) -> dict:
    db = DeviceAccountDB(DB_PATH)
    ensure_extra_columns(db)
    email = (payload.get("email") or "").strip().lower()
    keyword = (payload.get("keyword") or "tai nghe").strip()
    rec = db.get_account(email=email)
    proxy = resolve_action_nordvpn_proxy(rec, {"region": "VN", **(payload or {})})

    client = TikTokPassportFlow(proxy=proxy, email=email, region="VN")
    client.action_proxy_raw = proxy
    try:
        uid = (rec or {}).get("user_id") or ""
        skey = (rec or {}).get("session_key") or ""
        products = client.search_affiliate_products(
            keyword=keyword,
            user_id=uid,
            session_key=skey,
        )
        return {"ok": True, "products": products}
    finally:
        client.close()


def handle_run_actions(payload: dict) -> dict:
    db = DeviceAccountDB(DB_PATH)
    ensure_extra_columns(db)
    target_input = (payload.get("target") or "").strip()
    if not target_input:
        return {"ok": False, "error": "Thiếu link video hoặc @username mục tiêu"}

    emails = payload.get("emails") or []
    if isinstance(emails, str):
        emails = [emails]
    if not emails:
        all_rows = db.list_accounts()
        if all_rows:
            m_tgt = re.search(r"(?:tiktok\.com/@|^@)([^/?#\s]+)", target_input, flags=re.I)
            tgt_u = m_tgt.group(1).strip().lower() if m_tgt else ""
            non_self_rows = [
                r for r in all_rows if str(r.get("username") or "").strip().lstrip("@").lower() != tgt_u
            ]
            chosen_row = non_self_rows[0] if non_self_rows else all_rows[0]
            emails = [chosen_row["email"]]

    do_view = bool(payload.get("do_view", False))
    view_count = int(payload.get("view_count") or 1)
    do_like = bool(payload.get("do_like", False))
    do_follow = bool(payload.get("do_follow", False))
    do_favorite = bool(payload.get("do_favorite", False))
    do_repost = bool(payload.get("do_repost", False))
    do_share = bool(payload.get("do_share", False))
    do_comment = bool(payload.get("do_comment", False))
    do_like_comment = bool(payload.get("do_like_comment", False))
    reply_to_cid = (payload.get("reply_to_cid") or "").strip()
    raw_comments = payload.get("comments") or ""
    if isinstance(raw_comments, list):
        comment_list = [str(c).strip() for c in raw_comments if str(c).strip()]
    else:
        comment_list = [c.strip() for c in str(raw_comments).splitlines() if c.strip()]

    results = []
    for email in emails:
        email_key = str(email).strip().lower()
        rec = db.get_account(email=email_key)
        if not rec:
            continue
        proxy = resolve_action_nordvpn_proxy(rec, payload)
        mail_client = get_mail_client_for_account(rec)
        client = TikTokPassportFlow(proxy=proxy, email=email_key)
        client.action_proxy_raw = proxy
        acc_res = {"email": email_key, "actions": {}}
        try:
            uid, session_key, _ = client.authenticate_session(mail_client)
            if not (uid and session_key):
                acc_res["error"] = "Phiên đăng nhập không hợp lệ"
                results.append(acc_res)
                continue

            target_info = client.resolve_target(target_input)
            aweme_id = target_info.get("aweme_id") or ""
            target_uid = target_info.get("user_id") or ""
            sec_uid = target_info.get("sec_user_id") or ""
            acc_uname = str(rec.get("username") or getattr(client, "username", "") or "").strip().lstrip("@").lower()
            tgt_uname = str(target_info.get("username") or "").strip().lstrip("@").lower()
            is_self_target = bool(
                (target_uid and uid and str(target_uid) == str(uid))
                or (acc_uname and tgt_uname and acc_uname == tgt_uname)
            )
            acc_res["target"] = target_info
            print(
                f"\n[+] [{email_key}] Mục tiêu: @{target_info.get('username')} | "
                f"aweme_id={aweme_id} | user_id={target_uid}"
                + (" (Chính chủ kênh)" if is_self_target else "")
            )

            # Luôn mô phỏng mở & xem video trước khi tương tác nếu có aweme_id
            if aweme_id and (do_view or do_like or do_favorite or do_repost or do_share or do_comment):
                r_view = client.view_post(
                    aweme_id=aweme_id,
                    play_delta=1,
                    count=max(1, view_count) if do_view else 1,
                    user_id=uid,
                    session_key=session_key,
                )
                acc_res["actions"]["view"] = r_view
                print(f"  -> View ({max(1, view_count) if do_view else 1}x):", r_view.get("message"))

            if do_follow:
                if is_self_target:
                    acc_res["actions"]["follow"] = {
                        "message": "skipped_self",
                        "status_code": 0,
                        "target_user_id": str(target_uid),
                        "sec_user_id": sec_uid,
                        "follow_status": 0,
                        "verified_follow_status": 0,
                        "visibility": "Bỏ qua (tài khoản chính chủ không tự follow chính mình)",
                    }
                    print(f"  -> Follow: Bỏ qua (Chính chủ @{acc_uname or tgt_uname} — không tự follow chính mình)")
                elif target_uid or sec_uid:
                    r_follow = client.follow_user(
                        target_user_id=target_uid,
                        sec_user_id=sec_uid,
                        follow_type=1,
                        user_id=uid,
                        session_key=session_key,
                    )
                    acc_res["actions"]["follow"] = r_follow
                    print("  -> Follow:", r_follow.get("message"), "follow_status=", r_follow.get("follow_status"))
                else:
                    print("  -> Follow: Không tìm thấy user_id/sec_uid của mục tiêu")

            if do_like and aweme_id:
                r_like = client.like_post(
                    aweme_id=aweme_id,
                    digg_type=1,
                    user_id=uid,
                    session_key=session_key,
                )
                acc_res["actions"]["like"] = r_like
                print("  -> Like Video:", r_like.get("message"))

            if do_favorite and aweme_id:
                r_fav = client.collect_post(
                    aweme_id=aweme_id,
                    action=1,
                    user_id=uid,
                    session_key=session_key,
                )
                acc_res["actions"]["favorite"] = r_fav
                print("  -> Favorite:", r_fav.get("message"))

            if do_repost and aweme_id:
                r_rep = client.repost_post(
                    aweme_id=aweme_id,
                    action=1,
                    user_id=uid,
                    session_key=session_key,
                )
                acc_res["actions"]["repost"] = r_rep
                print("  -> Repost:", r_rep.get("message"))

            if do_share and aweme_id:
                r_sh = client.share_post(
                    aweme_id=aweme_id,
                    share_channel="copy",
                    user_id=uid,
                    session_key=session_key,
                )
                acc_res["actions"]["share"] = r_sh
                print("  -> Share:", r_sh.get("message"))

            if do_comment and aweme_id:
                chosen_text = random.choice(comment_list) if comment_list else "San pham tuyet voi qua! 🔥"
                r_cmt = client.comment_post(
                    aweme_id=aweme_id,
                    text=chosen_text,
                    reply_id=reply_to_cid,
                    user_id=uid,
                    session_key=session_key,
                )
                acc_res["actions"]["comment"] = r_cmt
                print(
                    f"  -> Comment: cid={r_cmt.get('cid')} | status={r_cmt.get('comment_status')} "
                    f"({r_cmt.get('visibility')})"
                )
                cid = r_cmt.get("cid") or ""
                if do_like_comment and cid:
                    r_lcmt = client.like_comment(
                        cid=cid,
                        aweme_id=aweme_id,
                        digg_type=1,
                        user_id=uid,
                        session_key=session_key,
                    )
                    acc_res["actions"]["like_comment"] = r_lcmt
                    print(f"  -> Like Comment ({cid}):", r_lcmt.get("message"))
            elif do_like_comment and reply_to_cid and aweme_id:
                r_lcmt = client.like_comment(
                    cid=reply_to_cid,
                    aweme_id=aweme_id,
                    digg_type=1,
                    user_id=uid,
                    session_key=session_key,
                )
                acc_res["actions"]["like_comment"] = r_lcmt
                print(f"  -> Like Comment ({reply_to_cid}):", r_lcmt.get("message"))

            results.append(acc_res)
        finally:
            client.close()

    return {"ok": True, "results": results}


def handle_warmup_account(payload: dict) -> dict:
    db = DeviceAccountDB(DB_PATH)
    ensure_extra_columns(db)
    emails = payload.get("emails") or []
    if isinstance(emails, str):
        emails = [emails]
    if not emails:
        all_rows = db.list_accounts()
        if all_rows:
            emails = [all_rows[0]["email"]]

    video_count = max(1, int(payload.get("video_count") or 6))
    like_prob = float(payload.get("like_prob") if payload.get("like_prob") is not None else 0.5)
    if like_prob > 1.0:
        like_prob = like_prob / 100.0
    collect_prob = float(payload.get("collect_prob") if payload.get("collect_prob") is not None else 0.25)
    if collect_prob > 1.0:
        collect_prob = collect_prob / 100.0
    min_watch_sec = float(payload.get("min_watch_sec") or 2.0)
    max_watch_sec = float(payload.get("max_watch_sec") or 4.5)

    results = []
    for email in emails:
        email_key = str(email).strip().lower()
        rec = db.get_account(email=email_key)
        if not rec:
            continue
        proxy = resolve_action_nordvpn_proxy(rec, payload)
        mail_client = get_mail_client_for_account(rec)
        client = TikTokPassportFlow(proxy=proxy, email=email_key)
        client.action_proxy_raw = proxy
        try:
            uid, session_key, _ = client.authenticate_session(mail_client)
            if not (uid and session_key):
                results.append({"email": email_key, "ok": False, "error": "Phiên đăng nhập không hợp lệ"})
                continue

            print(
                f"\n[+] [{email_key}] Bắt đầu Nuôi Tài Khoản: Lướt Feed {video_count} video | "
                f"Xác suất Tim: {int(like_prob * 100)}% | Xem: {min_watch_sec}s - {max_watch_sec}s"
            )
            w_res = client.warmup_account(
                video_count=video_count,
                like_prob=like_prob,
                collect_prob=collect_prob,
                min_watch_sec=min_watch_sec,
                max_watch_sec=max_watch_sec,
                user_id=uid,
                session_key=session_key,
            )
            results.append({
                "email": email_key,
                "ok": w_res.get("message") == "success",
                "warmup": w_res,
            })
        finally:
            client.close()

    return {"ok": True, "results": results}


def handle_profile_update(payload: dict) -> dict:
    db = DeviceAccountDB(DB_PATH)
    ensure_extra_columns(db)
    email = (payload.get("email") or "").strip().lower()
    rec = db.get_account(email=email)
    if not rec:
        return {"ok": False, "error": "Không tìm thấy tài khoản trong DB"}

    nickname = str(payload.get("nickname") or "").strip()
    signature = str(payload.get("signature") or "").strip()
    unique_id = str(payload.get("unique_id") or "").strip().lstrip("@")
    avatar_path = str(payload.get("avatar_path") or "").strip()

    if not any([avatar_path, nickname, signature, unique_id]):
        return {
            "ok": False,
            "error": "Vui lòng nhập ít nhất 1 mục cần thay đổi (Avatar, Nickname, Username hoặc Tiểu sử). Các mục để trống sẽ được giữ nguyên.",
        }

    proxy = resolve_action_nordvpn_proxy(rec, payload)

    mail_client = get_mail_client_for_account(rec)
    client = TikTokPassportFlow(proxy=proxy, email=email)
    client.action_proxy_raw = proxy
    out = {"ok": True, "email": email}
    try:
        uid, session_key, _ = client.authenticate_session(mail_client)
        if not (uid and session_key):
            return {"ok": False, "error": "Phiên đăng nhập không hợp lệ"}

        if avatar_path:
            print(f"[+] Đang tải lên Avatar mới từ: {avatar_path}")
            r_av = client.upload_avatar(
                image_path=avatar_path,
                user_id=uid,
                session_key=session_key,
            )
            out["avatar_result"] = r_av
            print("  -> Avatar Response:", r_av)
            if r_av.get("message") != "success":
                out["ok"] = False
                out["error"] = f"Tải lên Avatar thất bại (status_code={r_av.get('status_code')})"

        if any([nickname, signature, unique_id]):
            changed_parts = []
            if nickname:
                changed_parts.append(f"nickname={nickname!r}")
            if signature:
                changed_parts.append(f"signature={signature!r}")
            if unique_id:
                changed_parts.append(f"unique_id={unique_id!r}")
            print(
                f"[+] Đang cập nhật hồ sơ ({', '.join(changed_parts)} — các mục để trống giữ nguyên)..."
            )
            r_prof = client.update_profile(
                nickname=nickname or None,
                signature=signature or None,
                unique_id=unique_id or None,
                user_id=uid,
                session_key=session_key,
            )
            out["profile_result"] = r_prof
            print("  -> Profile Response:", r_prof)
            if r_prof.get("message") != "success":
                out["ok"] = False
                out["error"] = f"Cập nhật hồ sơ thất bại (status_code={r_prof.get('status_code')})"

        out["account"] = db.get_account(email=email)
        return out
    finally:
        client.close()


def handle_user_videos(payload: dict) -> dict:
    db = DeviceAccountDB(DB_PATH)
    email = (payload.get("email") or "").strip().lower()
    target_username = (payload.get("username") or "").strip()
    limit = int(payload.get("count") or 10)
    rec = db.get_account(email=email)
    if not rec:
        return {"ok": False, "error": "Vui lòng chọn tài khoản trong DB"}

    proxy = resolve_action_nordvpn_proxy(rec, payload)
    mail_client = get_mail_client_for_account(rec)
    client = TikTokPassportFlow(proxy=proxy, email=email)
    client.action_proxy_raw = proxy
    try:
        uid, session_key, _ = client.authenticate_session(mail_client)
        if not (uid and session_key):
            return {"ok": False, "error": "Phiên đăng nhập không hợp lệ"}

        stats = client.get_user_stats(
            target=target_username,
            video_limit=limit,
            user_id=uid,
            session_key=session_key,
        )
        posts = list(stats.get("recent_videos") or [])
        owner_uname = stats.get("username") or rec.get("username") or ""
        for p in posts:
            p["owner_email"] = email if not target_username else ""
            p["owner_username"] = owner_uname

        if not target_username and not posts:
            all_accs = db.list_accounts() or []
            agg_posts = []
            agg_views = []
            agg_channels = []
            for other in all_accs:
                other_email = (other.get("email") or "").strip().lower()
                other_uid = str(other.get("user_id") or "").strip()
                other_uname = (other.get("username") or "").strip()
                if not other_uid or other_uid == str(uid):
                    continue
                p_res = client.get_user_posts(
                    target_user_id=other_uid,
                    count=limit,
                    user_id=uid,
                    session_key=session_key,
                )
                other_list = p_res.get("posts") or []
                if other_list:
                    agg_channels.append(f"@{other_uname or other_uid} ({len(other_list)} video)")
                    for p in other_list:
                        v_cnt = int(p.get("play_count") or 0)
                        agg_views.append(v_cnt)
                        anchors = p.get("anchors") or []
                        agg_posts.append({
                            "index": len(agg_posts) + 1,
                            "aweme_id": p.get("aweme_id") or "",
                            "play_count": v_cnt,
                            "digg_count": int(p.get("digg_count") or 0),
                            "comment_count": int(p.get("comment_count") or 0),
                            "share_count": int(p.get("share_count") or 0),
                            "collect_count": int(p.get("collect_count") or 0),
                            "create_time": p.get("create_time"),
                            "desc": (p.get("desc") or "")[:80],
                            "anchors": anchors,
                            "has_shop_anchor": bool(anchors),
                            "owner_email": other_email,
                            "owner_username": other_uname,
                        })
            if agg_posts:
                posts = agg_posts
                stats["other_channels_note"] = (
                    f"Kênh @{owner_uname or uid} hiện chưa đăng video (0 video). "
                    f"Đã tự động tải {len(agg_posts)} video từ các kênh khác trong DB: {', '.join(agg_channels)}"
                )
                stats["recent_views"] = agg_views
                stats["recent_video_count"] = len(agg_posts)
                stats["total_recent_views"] = sum(agg_views)
                print(f"[*] {stats['other_channels_note']}")

        print(
            f"[+] Thống kê kênh @{stats.get('username') or uid}: "
            f"Follow={stats.get('follower_count', 0):,} | "
            f"Tim={stats.get('total_favorited', 0):,} | "
            f"Video={stats.get('aweme_count', 0):,} | "
            f"View {stats.get('recent_video_count', 0)} video gần nhất={stats.get('recent_views')}"
        )
        return {
            "ok": True,
            "stats": stats,
            "user_info": stats,
            "posts": posts,
        }
    finally:
        client.close()


def handle_delete_video(payload: dict) -> dict:
    db = DeviceAccountDB(DB_PATH)
    ensure_extra_columns(db)
    email = (payload.get("email") or "").strip().lower()
    aweme_id = (payload.get("aweme_id") or "").strip()
    if not email or not aweme_id:
        return {"ok": False, "error": "Thiếu email hoặc aweme_id cần xóa"}

    rec = db.get_account(email=email)
    if not rec:
        return {"ok": False, "error": "Không tìm thấy tài khoản trong DB"}

    proxy = resolve_action_nordvpn_proxy(rec, payload)
    mail_client = get_mail_client_for_account(rec)
    client = TikTokPassportFlow(proxy=proxy, email=email)
    client.action_proxy_raw = proxy
    try:
        uid, session_key, _ = client.authenticate_session(mail_client)
        r_del = client.delete_video(
            aweme_id=aweme_id,
            user_id=uid,
            session_key=session_key,
        )
        print(f"[+] Xóa video {aweme_id}:", r_del)
        return {
            "ok": r_del.get("message") == "success",
            "result": r_del,
        }
    finally:
        client.close()


def handle_sync_emulator(payload: dict) -> dict:
    db = DeviceAccountDB(DB_PATH)
    ensure_extra_columns(db)
    email = (payload.get("email") or "").strip().lower()
    rotate = bool(payload.get("rotate", False))
    rec = db.get_account(email=email) if email else None
    proxy = (payload.get("proxy") or (rec or {}).get("proxy") or DEFAULT_PROXY).strip()

    client = TikTokPassportFlow(proxy=proxy, email=email)
    try:
        if rotate:
            info = client.rotate_emulator_device(clear_app_data=True)
        else:
            info = client.sync_emulator_device(sync_hardware_profile=False, force=True)
        return {
            "ok": bool(info),
            "emulator_info": info or client.get_real_device_summary(),
            "status": handle_system_status({}),
        }
    finally:
        client.close()


def handle_pick_video_file(payload: dict) -> dict:
    try:
        import webview
        if webview.windows:
            res = webview.windows[0].create_file_dialog(
                webview.OPEN_DIALOG,
                allow_multiple=False,
                file_types=("MP4 Video (*.mp4;*.mov;*.mkv)", "All files (*.*)"),
            )
            if res and len(res) > 0:
                return {"ok": True, "path": str(res[0])}
            return {"ok": False, "cancelled": True}
    except Exception:
        pass
    try:
        import tkinter as tk
        from tkinter import filedialog
        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        path = filedialog.askopenfilename(
            title="Chọn file Video đăng TikTok",
            filetypes=[("MP4 Video", "*.mp4 *.mov *.mkv"), ("All files", "*.*")],
        )
        root.destroy()
        if path:
            return {"ok": True, "path": path}
    except Exception:
        pass
    return {"ok": False, "cancelled": True}


def handle_pick_image_file(payload: dict) -> dict:
    try:
        import webview
        if webview.windows:
            res = webview.windows[0].create_file_dialog(
                webview.OPEN_DIALOG,
                allow_multiple=False,
                file_types=("Image Files (*.jpg;*.jpeg;*.png;*.webp)", "All files (*.*)"),
            )
            if res and len(res) > 0:
                return {"ok": True, "path": str(res[0])}
            return {"ok": False, "cancelled": True}
    except Exception:
        pass
    try:
        import tkinter as tk
        from tkinter import filedialog
        root = tk.Tk()
        root.withdraw()
        root.attributes("-topmost", True)
        path = filedialog.askopenfilename(
            title="Chọn ảnh Avatar TikTok",
            filetypes=[("Image Files", "*.jpg *.jpeg *.png *.webp"), ("All files", "*.*")],
        )
        root.destroy()
        if path:
            return {"ok": True, "path": path}
    except Exception:
        pass
    return {"ok": False, "cancelled": True}


def _parse_verification_text(raw_text: str) -> dict:
    import html as html_mod
    import re

    text = html_mod.unescape(str(raw_text or "")).strip()
    out = {
        "verify_url": "",
        "verify_uuid": "",
        "otp_code": "",
        "email": "",
        "username": "",
        "aid": "",
        "type_code": "",
        "locale": "",
        "mail_time": "",
        "location": "",
        "device_requested": "",
        "app_deeplink": "",
    }
    if not text:
        return out

    m_url = re.search(
        r"(https?://[^\s\)\"'>\]]*deeplink/email_verification[^\s\)\"'>\]]*)",
        text,
        re.I,
    )
    if m_url:
        clean_url = m_url.group(1).strip().rstrip(").,]\"'")
        out["verify_url"] = clean_url
        try:
            parsed_u = urllib.parse.urlparse(clean_url)
            qs = urllib.parse.parse_qs(parsed_u.query)
            if qs.get("code"):
                out["verify_uuid"] = str(qs["code"][0]).strip()
            if qs.get("email"):
                out["email"] = urllib.parse.unquote(str(qs["email"][0])).strip().lower()
            if qs.get("aid"):
                out["aid"] = str(qs["aid"][0]).strip()
            if qs.get("type"):
                out["type_code"] = str(qs["type"][0]).strip()
            if qs.get("locale"):
                out["locale"] = str(qs["locale"][0]).strip()
        except Exception:
            pass

    if not out["verify_uuid"]:
        m_uuid = re.search(
            r"\b([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})\b",
            text,
        )
        if m_uuid:
            out["verify_uuid"] = m_uuid.group(1).strip()

    import html as html_lib

    plain_text = re.sub(r"<br\s*/?>|</p>|</div>|</tr>|</li>", "\n", text, flags=re.I)
    plain_text = re.sub(r"<[^>]+>", " ", plain_text)
    plain_text = html_lib.unescape(plain_text).replace("\xa0", " ")
    plain_text = re.sub(r"[ \t]+", " ", plain_text)

    if not out["email"]:
        m_em = re.search(r"([a-zA-Z0-9_.+-]+@[a-zA-Z0-9-]+\.[a-zA-Z0-9-.]+)", plain_text)
        if m_em and "*" not in m_em.group(1):
            out["email"] = m_em.group(1).strip().lower()

    m_user = re.search(
        r"(?:Xin chào|Hello|Hi|Email này được tạo cho)\s+@?([a-zA-Z0-9_.-]{3,32})",
        plain_text,
        re.I,
    )
    if m_user:
        out["username"] = m_user.group(1).strip().rstrip(",.")

    m_time = re.search(
        r"(?:Thời gian|Time)\s*:\s*([^\n\r]+)",
        plain_text,
        re.I,
    )
    if m_time:
        val_t = re.split(r"(?:Vị trí|Location|Loại thiết bị|Device)\s*:", m_time.group(1), maxsplit=1, flags=re.I)[0]
        out["mail_time"] = val_t.strip()

    m_loc = re.search(
        r"(?:Vị trí|Location)\s*:\s*([^\n\r]+)",
        plain_text,
        re.I,
    )
    if m_loc:
        val_l = re.split(r"(?:Loại thiết bị|Device|Chỉ nhập|Only enter)\s*:?", m_loc.group(1), maxsplit=1, flags=re.I)[0]
        out["location"] = val_l.strip()

    m_dev = re.search(
        r"(?:Loại thiết bị|Device(?:\s*type)?)\s*:\s*([^\n\r]+)",
        plain_text,
        re.I,
    )
    if m_dev:
        val_d = re.split(r"(?:Chỉ nhập|Nếu bạn|Only enter|If you)", m_dev.group(1), maxsplit=1, flags=re.I)[0]
        out["device_requested"] = val_d.strip()

    stripped_no_url = re.sub(r"https?://\S+", " ", plain_text)
    for m_otp in re.finditer(r"\b(\d{6})\b", stripped_no_url):
        cand = m_otp.group(1)
        if cand not in ("90230", "470503", "000000"):
            out["otp_code"] = cand
            break

    if out["verify_uuid"] and out["email"]:
        aid_scheme = out["aid"] or "1180"
        qs_dl = urllib.parse.urlencode({
            "aid": aid_scheme,
            "code": out["verify_uuid"],
            "email": out["email"],
            "type": out["type_code"] or "13",
        })
        out["app_deeplink"] = f"snssdk{aid_scheme}://email_verification?{qs_dl}"

    return out


def handle_verify_email_login(payload: dict) -> dict:
    import re
    import requests as req_lib
    from tiktok_flow import xor_encrypt

    db = DeviceAccountDB(DB_PATH)
    ensure_extra_columns(db)

    raw_input = str(payload.get("raw_input") or "").strip()
    email = str(payload.get("email") or "").strip().lower()
    account_line = str(payload.get("account_line") or "").strip()
    provider = str(payload.get("mail_provider") or "").strip().lower()
    trigger_url = bool(payload.get("trigger_url", False))
    poll_mailbox = bool(payload.get("poll_mailbox", not bool(raw_input)))

    parsed = _parse_verification_text(raw_input) if raw_input else _parse_verification_text("")
    if parsed.get("email") and not email:
        email = parsed["email"]
    if account_line and not email:
        email = account_line.split("|", 1)[0].strip().lower()

    rec = db.get_account(email=email) if email else None
    if not rec and parsed.get("username"):
        uname_target = parsed["username"].lower()
        for row in db.list_accounts():
            if str(row.get("username") or "").strip().lower() == uname_target:
                rec = row
                email = str(row.get("email") or "").strip().lower()
                break

    if rec and not email:
        email = str(rec.get("email") or "").strip().lower()

    messages_checked = 0
    mail_subject = ""
    mail_date = ""
    raw_mail_preview = ""

    if poll_mailbox and (rec or account_line or email):
        prov = provider or (rec or {}).get("mail_provider") or "smail1s"
        mail_client = get_mail_client_for_account(rec, fallback_line=account_line, provider=prov)
        print(f"[*] Đang đọc hộp thư ({prov}) của {email or getattr(mail_client, 'email', '')}...")
        try:
            if hasattr(mail_client, "get_messages"):
                msgs = mail_client.get_messages() or []
                messages_checked = len(msgs)
                for msg in msgs:
                    if not isinstance(msg, dict):
                        continue
                    subj = str(msg.get("subject") or "").strip()
                    sender = str(msg.get("from") or "").strip()
                    body_html = str(msg.get("message") or "")
                    combined = f"{subj}\n{body_html}"
                    if (
                        "tiktok" not in sender.lower()
                        and "tiktok" not in subj.lower()
                        and "deeplink/email_verification" not in body_html.lower()
                    ):
                        continue
                    cand = _parse_verification_text(combined)
                    msg_code = str(msg.get("code") or "").strip()
                    if re.fullmatch(r"\d{6}", msg_code) and not cand.get("otp_code"):
                        cand["otp_code"] = msg_code
                    if cand.get("verify_url") or cand.get("verify_uuid") or cand.get("otp_code"):
                        for k, v in cand.items():
                            if v and not parsed.get(k):
                                parsed[k] = v
                        mail_subject = subj
                        mail_date = str(msg.get("date") or "").strip()
                        clean_txt = re.sub(r"<[^>]+>", " ", body_html)
                        clean_txt = re.sub(r"\s+", " ", clean_txt).strip()
                        raw_mail_preview = clean_txt[:400]
                        break
            elif isinstance(mail_client, GeneratorEmailClient) and email:
                otp = mail_client.wait_for_tiktok_otp(email=email, timeout_sec=8, poll_interval=2.0)
                messages_checked = 1
                if otp:
                    parsed["otp_code"] = otp
        except Exception as exc:
            print(f"[!] Lỗi khi đọc hộp thư {email}: {exc}")

    if email and not parsed.get("email"):
        parsed["email"] = email
    if rec and not parsed.get("username") and rec.get("username"):
        parsed["username"] = rec.get("username")

    verify_url = parsed.get("verify_url") or ""
    if not verify_url and parsed.get("verify_uuid") and parsed.get("email"):
        qs_rebuilt = urllib.parse.urlencode({
            "SHORTCUT_NEED_LOGIN": "SHORTCUT_NEED_LOGIN_NO",
            "aid": parsed.get("aid") or "1180",
            "code": parsed["verify_uuid"],
            "email": parsed["email"],
            "language": "vi",
            "locale": parsed.get("locale") or "vi-VN",
            "type": parsed.get("type_code") or "13",
        })
        verify_url = f"https://www.tiktok.com/ucenter_web/deeplink/email_verification?{qs_rebuilt}"
        parsed["verify_url"] = verify_url

    universal_open_url = ""
    if verify_url:
        universal_open_url = verify_url.replace("https://www.tiktok.com/", "https://tiktok.com/")
        if "open_from=" not in universal_open_url:
            sep = "&" if "?" in universal_open_url else "?"
            universal_open_url = f"{universal_open_url}{sep}open_from=web"

    http_trigger_result = {}
    if trigger_url and (verify_url or parsed.get("verify_uuid") or parsed.get("otp_code")):
        em_target = parsed.get("email") or email
        code_uuid = parsed.get("verify_uuid") or ""
        type_str = parsed.get("type_code") or "13"
        aid_str = parsed.get("aid") or "1180"
        region = ((rec or {}).get("region") or "VN").strip().upper()
        raw_proxy = ((rec or {}).get("proxy") or "").strip()

        if code_uuid and em_target:
            print(f"[*] Đang gọi API Passport xác thực liên kết Email (/passport/email/authentication/verify_email/) cho {em_target} (code={code_uuid}, type={type_str})...")
            client = TikTokPassportFlow(proxy=raw_proxy, email=em_target, region=region)
            try:
                api_url = "https://api16-normal-c-alisg.tiktokv.com/passport/email/authentication/verify_email/"
                api_params = {
                    **client.device_info,
                    "aid": aid_str,
                    "passport-sdk-version": "1",
                    "mix_mode": "1",
                }
                api_body = urllib.parse.urlencode({
                    "code": xor_encrypt(code_uuid),
                    "email": xor_encrypt(em_target),
                    "type": xor_encrypt(type_str),
                    "mix_mode": "1",
                })
                api_res = client._post(api_url, params=api_params, body=api_body, retries=2, rotate_device_on_limit=False)
                err_code = (api_res.get("data") or {}).get("error_code")
                desc = (api_res.get("data") or {}).get("description") or ""
                if api_res.get("message") == "success":
                    http_trigger_result = {
                        "ok": True,
                        "status_code": 200,
                        "api_message": "success",
                        "description": "Đã xác thực liên kết Email thành công trên máy chủ TikTok",
                    }
                    print(f"[+] Xác thực API thành công cho {em_target}: {api_res}")
                else:
                    http_trigger_result = {
                        "ok": False,
                        "status_code": 400,
                        "error_code": err_code,
                        "description": desc or f"Mã lỗi {err_code}",
                    }
                    print(f"[!] Máy chủ TikTok từ chối liên kết (error_code={err_code}: {desc}).")
                    if parsed.get("device_requested"):
                        print(
                            f"    👉 Lưu ý: Liên kết này được yêu cầu từ thiết bị '{parsed.get('device_requested')}'. "
                            f"Theo cơ chế bảo mật của TikTok, Magic Link đăng nhập phải được mở trực tiếp trên đúng thiết bị đó (quét mã QR hoặc mở App DeepLink snssdk{aid_str}://), "
                            f"hoặc bấm '📨 Gửi Mã/Link mới về Email' để nhận mã OTP 6 số!"
                        )
            except Exception as exc:
                http_trigger_result = {"ok": False, "error": str(exc)}
                print(f"[!] Lỗi khi gọi API xác thực Email: {exc}")
            finally:
                client.close()
        elif parsed.get("otp_code") and em_target:
            otp_val = parsed["otp_code"]
            print(f"[*] Đã lấy được mã OTP 6 số ({otp_val}) cho {em_target}. Bạn có thể nhập mã này trực tiếp lên điện thoại hoặc Tab 2!")
            http_trigger_result = {
                "ok": True,
                "status_code": 200,
                "description": f"Đã lấy mã OTP 6 số: {otp_val}",
            }

    has_result = bool(parsed.get("verify_url") or parsed.get("verify_uuid") or parsed.get("otp_code"))
    if has_result:
        print(
            f"[+] Kết quả Xác thực Email cho {parsed.get('email') or email} (@{parsed.get('username') or '-'}):\n"
            f"    • Mã Code / UUID : {parsed.get('otp_code') or parsed.get('verify_uuid')}\n"
            f"    • Thiết bị yêu cầu: {parsed.get('device_requested') or '-'}\n"
            f"    • Vị trí / Thời gian: {parsed.get('location') or '-'} ({parsed.get('mail_time') or mail_date or '-'})\n"
            f"    • Link Đăng nhập : {parsed.get('verify_url') or '-'}\n"
            f"    • App DeepLink   : {parsed.get('app_deeplink') or '-'}"
        )
    else:
        print(f"[!] Chưa tìm thấy email/liên kết xác thực mới cho {email or 'tài khoản đã chọn'}.")

    return {
        "ok": has_result,
        "email": parsed.get("email") or email,
        "username": parsed.get("username") or (rec or {}).get("username") or "",
        "verify_url": parsed.get("verify_url") or "",
        "universal_open_url": universal_open_url,
        "verify_uuid": parsed.get("verify_uuid") or "",
        "otp_code": parsed.get("otp_code") or "",
        "app_deeplink": parsed.get("app_deeplink") or "",
        "device_requested": parsed.get("device_requested") or "",
        "location": parsed.get("location") or "",
        "mail_time": parsed.get("mail_time") or mail_date,
        "mail_subject": mail_subject,
        "raw_mail_preview": raw_mail_preview,
        "messages_checked": messages_checked,
        "http_trigger": http_trigger_result,
    }


def handle_send_login_code(payload: dict) -> dict:
    db = DeviceAccountDB(DB_PATH)
    ensure_extra_columns(db)
    email = str(payload.get("email") or "").strip().lower()
    if not email:
        return {"ok": False, "error": "Vui lòng chọn email tài khoản cần gửi mã"}
    rec = db.get_account(email=email) or {}
    region = (payload.get("region") or rec.get("region") or "VN").strip().upper()
    raw_proxy = (payload.get("proxy") or rec.get("proxy") or "").strip()
    proxy = fetch_socksnode_country_proxy(
        country=region,
        existing_proxy=raw_proxy,
        force_new=not is_valid_country_proxy(raw_proxy, region, provider="socksnode"),
    )
    client = TikTokPassportFlow(proxy=proxy, email=email, region=region)
    try:
        r_code = client.send_email_code(email)
        ok = r_code.get("message") == "success" or (r_code.get("data") or {}).get("error_code") == 7
        print(f"[+] Đã gửi yêu cầu nhận mã OTP đăng nhập về {email}: {r_code}")
        return {
            "ok": ok,
            "email": email,
            "email_ticket": (r_code.get("data") or {}).get("email_ticket") or "",
            "response": r_code,
        }
    finally:
        client.close()


def handle_resolve_shop_product(payload: dict) -> dict:
    product_id = str(payload.get("product_id") or "").strip()
    product_title = str(payload.get("product_title") or "").strip()
    product_url = str(payload.get("product_url") or "").strip()
    client = TikTokPassportFlow(region="VN")
    try:
        info = client.resolve_shop_product(
            product_input=product_id,
            product_title=product_title,
            product_url=product_url,
        )
        return {"ok": True, **info}
    finally:
        client.close()


def handle_check_shop_cart(payload: dict) -> dict:
    db = DeviceAccountDB(DB_PATH)
    ensure_extra_columns(db)
    email = (payload.get("email") or "").strip().lower()
    target = (payload.get("target") or "").strip()
    if not email:
        rows = db.list_accounts()
        if rows:
            email = rows[0]["email"]
    rec = db.get_account(email=email)
    if not rec:
        return {"ok": False, "error": "Không tìm thấy tài khoản trong DB"}

    proxy = resolve_action_nordvpn_proxy(rec, payload)
    mail_client = get_mail_client_for_account(rec)
    client = TikTokPassportFlow(proxy=proxy, email=email)
    client.action_proxy_raw = proxy
    try:
        uid, session_key, _ = client.authenticate_session(mail_client)
        if not (uid and session_key):
            return {"ok": False, "error": "Phiên đăng nhập không hợp lệ"}

        res = client.check_shop_cart(
            target=target,
            user_id=uid,
            session_key=session_key,
        )
        print(
            f"\n[+] [CHECK GIỎ HÀNG] Tài khoản {email} (@{res.get('username')} | Khu vực: {res.get('region')}):\n"
            f"    • Trạng thái Giỏ hàng : {res.get('status_summary')}\n"
            f"    • Tab Trưng bày Hồ sơ : {'✅ ĐÃ MỞ (with_commerce_entry=True)' if res.get('with_commerce_entry') else '❌ CHƯA MỞ (with_commerce_entry=False)'}\n"
            f"    • Quyền Giỏ hàng Video: {'✅ CHÍNH THỨC (with_item_commerce_entry=True)' if res.get('with_item_commerce_entry') else '⚡ ĐANG BẬT CHẾ ĐỘ BYPASS ANCHOR SHOP VN'}\n"
            f"    • Giỏ hàng Livestream : {'✅ ĐÃ MỞ' if res.get('live_commerce') else '❌ CHƯA MỞ'} | Tab TikTok Shop Mall: {'✅ BẬT' if res.get('ttmall_tab_display') else '❌ TẮT'}\n"
            f"    • Điều kiện Creator   : {res.get('follower_count', 0):,}/{res.get('follower_required_for_creator', 1000):,} Followers ({res.get('follower_progress_pct')}%)\n"
            f"    • Video đã gắn SP     : {res.get('affiliate_video_count', 0)}/{res.get('checked_video_count', 0)} video gần nhất"
        )
        return {"ok": True, **res, "email": email, "cart": res}
    finally:
        client.close()


def handle_enable_shop_cart(payload: dict) -> dict:
    db = DeviceAccountDB(DB_PATH)
    ensure_extra_columns(db)
    email = (payload.get("email") or "").strip().lower()
    if not email:
        rows = db.list_accounts()
        if rows:
            email = rows[0]["email"]
    rec = db.get_account(email=email)
    if not rec:
        return {"ok": False, "error": "Không tìm thấy tài khoản trong DB"}

    # Khi bật giỏ hàng, luôn đồng bộ sang khu vực VN để được phép gắn sản phẩm Affiliate VN
    payload_vn = dict(payload or {}, region="VN")
    proxy = resolve_action_nordvpn_proxy(dict(rec, region="VN"), payload_vn)
    mail_client = get_mail_client_for_account(rec)
    client = TikTokPassportFlow(proxy=proxy, email=email, region="VN")
    client.action_proxy_raw = proxy
    try:
        uid, session_key, _ = client.authenticate_session(mail_client)
        if not (uid and session_key):
            return {"ok": False, "error": "Phiên đăng nhập không hợp lệ"}

        res = client.enable_shop_cart(
            user_id=uid,
            session_key=session_key,
        )
        print(
            f"\n[+] [BẬT GIỎ HÀNG SHOP VN] Đã kích hoạt chế độ Giỏ hàng cho {email} (@{res.get('username')}):\n"
            f"    • Khu vực tài khoản   : [VN] (store-country-code=vn, store-idc=alisg)\n"
            f"    • Chế độ Giỏ hàng     : {res.get('status_summary')}\n"
            f"    • Bypass Anchor Video : {'✅ ĐÃ BẬT SẴN SÀNG' if res.get('bypass_cart_ready') else '❌ CHƯA BẬT'}\n"
            f"    • Hướng dẫn mở Tab Trưng bày (Showcase) trên Hồ sơ: {res.get('how_to_open_profile_showcase')}"
        )
        return {"ok": True, **res, "email": email, "cart": res}
    finally:
        client.close()


HANDLERS = {
    "system_status": handle_system_status,
    "db_list": handle_db_list,
    "db_add_bulk": handle_db_add_bulk,
    "db_randomize": handle_db_randomize,
    "db_delete": handle_db_delete,
    "db_delete_fast": handle_db_delete,
    "db_update": handle_db_update,
    "proxy_config": handle_proxy_config,
    "fetch_country_proxy": handle_fetch_country_proxy,
    "check_proxy_connection": handle_check_proxy_connection,
    "check_session": handle_check_session,
    "verify_email_login": handle_verify_email_login,
    "send_login_code": handle_send_login_code,
    "login": handle_login,
    "register": handle_register,
    "upload_video": handle_upload_video,
    "search_products": handle_search_products,
    "resolve_shop_product": handle_resolve_shop_product,
    "check_shop_cart": handle_check_shop_cart,
    "enable_shop_cart": handle_enable_shop_cart,
    "run_actions": handle_run_actions,
    "warmup_account": handle_warmup_account,
    "profile_update": handle_profile_update,
    "user_videos": handle_user_videos,
    "delete_video": handle_delete_video,
    "sync_emulator": handle_sync_emulator,
    "pick_video_file": handle_pick_video_file,
    "pick_image_file": handle_pick_image_file,
}


_ACTION_LOCK = threading.Lock()
_LOCK_FREE_ACTIONS = {"system_status", "db_list", "resolve_shop_product", "check_proxy_connection"}
WEB_GUI_PORT = 9002
_FLOW_FILE = pathlib.Path(__file__).resolve().parent / "tiktok_flow.py"
_BRIDGE_FILE = pathlib.Path(__file__).resolve()
_LAST_FLOW_MTIME = _FLOW_FILE.stat().st_mtime if _FLOW_FILE.is_file() else 0.0
_LAST_BRIDGE_MTIME = _BRIDGE_FILE.stat().st_mtime if _BRIDGE_FILE.is_file() else 0.0


def _maybe_hot_reload_flow() -> None:
    global _LAST_FLOW_MTIME, _LAST_BRIDGE_MTIME, TikTokPassportFlow, DeviceAccountDB, Smail1sClient, GeneratorEmailClient
    global fetch_country_proxy, fetch_nordvpn_country_proxy, fetch_socksnode_country_proxy
    global is_valid_country_proxy, load_proxy_config, save_proxy_config, resolve_nordvpn_credentials, test_proxy_connection, xor_encrypt
    try:
        if _FLOW_FILE.is_file():
            cur_mtime = _FLOW_FILE.stat().st_mtime
            if cur_mtime > _LAST_FLOW_MTIME:
                import importlib
                import tiktok_flow as tf_mod

                importlib.reload(tf_mod)
                TikTokPassportFlow = tf_mod.TikTokPassportFlow
                DeviceAccountDB = tf_mod.DeviceAccountDB
                Smail1sClient = tf_mod.Smail1sClient
                GeneratorEmailClient = tf_mod.GeneratorEmailClient
                fetch_country_proxy = tf_mod.fetch_country_proxy
                fetch_nordvpn_country_proxy = tf_mod.fetch_nordvpn_country_proxy
                fetch_socksnode_country_proxy = tf_mod.fetch_socksnode_country_proxy
                is_valid_country_proxy = tf_mod.is_valid_country_proxy
                load_proxy_config = tf_mod.load_proxy_config
                save_proxy_config = tf_mod.save_proxy_config
                resolve_nordvpn_credentials = tf_mod.resolve_nordvpn_credentials
                test_proxy_connection = tf_mod.test_proxy_connection
                xor_encrypt = tf_mod.xor_encrypt
                _LAST_FLOW_MTIME = cur_mtime
        if _BRIDGE_FILE.is_file():
            b_mtime = _BRIDGE_FILE.stat().st_mtime
            if b_mtime > _LAST_BRIDGE_MTIME:
                saved_lock = _ACTION_LOCK
                saved_flow_mtime = _LAST_FLOW_MTIME
                exec(compile(_BRIDGE_FILE.read_text(encoding="utf-8"), str(_BRIDGE_FILE), "exec"), globals())
                globals()["_ACTION_LOCK"] = saved_lock
                globals()["_LAST_FLOW_MTIME"] = saved_flow_mtime
                globals()["_LAST_BRIDGE_MTIME"] = b_mtime
    except Exception:
        pass


def execute_action(action: str, payload: dict) -> dict:
    log_buf = io.StringIO()
    t0 = time.time()
    try:
        _maybe_hot_reload_flow()
        handler = HANDLERS.get(action)
        if not handler:
            raise ValueError(f"Action không hợp lệ: {action}")
        if action in _LOCK_FREE_ACTIONS:
            res = handler(payload or {})
        else:
            with _ACTION_LOCK:
                with redirect_stdout(log_buf), redirect_stderr(log_buf):
                    res = handler(payload or {})
        res["logs"] = log_buf.getvalue()
        res["elapsed_ms"] = int((time.time() - t0) * 1000)
        return res
    except Exception as exc:
        return {
            "ok": False,
            "error": str(exc),
            "traceback": traceback.format_exc(),
            "logs": log_buf.getvalue(),
            "elapsed_ms": int((time.time() - t0) * 1000),
        }


def build_combined_web_html() -> bytes:
    ui_dir = pathlib.Path(__file__).resolve().parent / "tiktok_gui" / "src" / "ui"
    html_raw = (ui_dir / "index.html").read_text(encoding="utf-8")
    css_raw = (ui_dir / "style.css").read_text(encoding="utf-8")
    js_raw = (ui_dir / "app.js").read_text(encoding="utf-8")
    combined = html_raw.replace("/*__INLINE_CSS__*/", css_raw).replace("//__INLINE_JS__", js_raw)
    return combined.encode("utf-8")


class TikTokWebGUIHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt: str, *args) -> None:
        return

    def _send_bytes(self, status: int, content_type: str, body: bytes) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _send_json(self, status: int, data: dict) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self._send_bytes(status, "application/json; charset=utf-8", raw)

    def do_OPTIONS(self) -> None:
        self._send_bytes(204, "text/plain; charset=utf-8", b"")

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path or "/"
        ui_dir = pathlib.Path(__file__).resolve().parent / "tiktok_gui" / "src" / "ui"

        if path in ("/", "/index.html"):
            self._send_bytes(200, "text/html; charset=utf-8", build_combined_web_html())
            return

        if path == "/style.css":
            css_bytes = (ui_dir / "style.css").read_bytes()
            self._send_bytes(200, "text/css; charset=utf-8", css_bytes)
            return

        if path == "/app.js":
            js_bytes = (ui_dir / "app.js").read_bytes()
            self._send_bytes(200, "application/javascript; charset=utf-8", js_bytes)
            return

        if path == "/favicon.ico":
            self._send_bytes(204, "image/x-icon", b"")
            return

        if path.startswith("/api/"):
            action = urllib.parse.unquote(path[len("/api/") :]).strip("/")
            qs = urllib.parse.parse_qs(parsed.query)
            payload = {k: (v[0] if len(v) == 1 else v) for k, v in qs.items()}
            res = execute_action(action, payload)
            self._send_json(200, res)
            return

        self._send_json(404, {"ok": False, "error": f"Not found: {path}"})

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path or "/"
        length = int(self.headers.get("Content-Length", "0") or "0")
        raw_body = self.rfile.read(length) if length > 0 else b"{}"
        try:
            payload = json.loads(raw_body.decode("utf-8", errors="replace")) if raw_body else {}
            if not isinstance(payload, dict):
                payload = {}
        except Exception:
            payload = {}

        action = ""
        if path.startswith("/api/"):
            action = urllib.parse.unquote(path[len("/api/") :]).strip("/")
        elif path == "/api":
            action = str(payload.get("action") or payload.get("cmd") or "").strip()
            if isinstance(payload.get("payload"), dict):
                payload = payload["payload"]

        if not action:
            self._send_json(400, {"ok": False, "error": "Thiếu tên action API"})
            return

        res = execute_action(action, payload)
        self._send_json(200, res)


class ReusableThreadingHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def launch_web_gui(host: str = "0.0.0.0", port: int = WEB_GUI_PORT, open_browser: bool = True) -> None:
    server = ReusableThreadingHTTPServer((host, port), TikTokWebGUIHandler)
    local_url = f"http://127.0.0.1:{port}"
    print("=" * 68)
    print(f"[+] TikTok Android Mobile API Suite — Web GUI Server đang chạy!")
    print(f"    • Địa chỉ truy cập trên máy này : {local_url}")
    print(f"    • Địa chỉ lắng nghe mạng (LAN)  : http://{host}:{port}")
    print(f"    • Cơ sở dữ liệu SQLite          : {DB_PATH}")
    print("    • Nhấn Ctrl+C để dừng Web Server.")
    print("=" * 68)

    if open_browser:
        threading.Timer(0.4, lambda: webbrowser.open(local_url)).start()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[!] Đang đóng Web GUI Server...")
    finally:
        server.server_close()


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    if hasattr(sys.stderr, "reconfigure"):
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")

    args = sys.argv[1:]
    if not args or args[0] in ("--web", "--serve", "-w") or args[0].startswith("--port") or args[0] == "--no-browser":
        port = WEB_GUI_PORT
        host = "0.0.0.0"
        open_browser = "--no-browser" not in args
        for i, arg in enumerate(args):
            if arg == "--port" and i + 1 < len(args):
                try:
                    port = int(args[i + 1])
                except ValueError:
                    pass
            elif arg.startswith("--port="):
                try:
                    port = int(arg.split("=", 1)[1])
                except ValueError:
                    pass
            elif arg == "--host" and i + 1 < len(args):
                host = args[i + 1]
        launch_web_gui(host=host, port=port, open_browser=open_browser)
        return

    action = args[0].strip()
    raw_payload = args[1] if len(args) > 1 else "{}"
    if raw_payload == "--stdin":
        raw_payload = sys.stdin.read()

    try:
        payload = json.loads(raw_payload) if raw_payload else {}
    except Exception:
        payload = {}

    res = execute_action(action, payload)
    sys.stdout.write("__GUI_JSON__:" + json.dumps(res, ensure_ascii=False) + "\n")
    sys.stdout.flush()


if __name__ == "__main__":
    main()
