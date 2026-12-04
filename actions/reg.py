import os
import pathlib
import sys

PROJECT_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
import hashlib
import sys
from tiktok_flow import (
    DEFAULT_SMAIL1S_ACCOUNT,
    Smail1sClient,
    TikTokPassportFlow,
    xor_encrypt,
)

# Điền chuỗi tài khoản mail 1 dòng (email|pass|refresh_token|client_id) cần đăng ký TikTok vào đây:
ACCOUNT_LINE = DEFAULT_SMAIL1S_ACCOUNT
# Chọn quốc gia tạo tài khoản TikTok (VN, US, GB, TH, ID, MY, PH, SG, JP, KR, TW, DE, FR, BR):
COUNTRY = "VN"
TIKTOK_PASSWORD = ""  # Để trống sẽ lấy mật khẩu của mail hoặc tự random mật khẩu TikTok hợp lệ


if __name__ == "__main__":
    proxy_raw = ""
    acc_input = sys.argv[1] if len(sys.argv) > 1 else ACCOUNT_LINE
    country_arg = (sys.argv[2] if len(sys.argv) > 2 else COUNTRY).strip().upper()
    custom_pwd = sys.argv[3] if len(sys.argv) > 3 else TIKTOK_PASSWORD

    mail_client = Smail1sClient(acc_input, mode="oauth")
    email_raw = mail_client.email.strip().lower()

    client = TikTokPassportFlow(proxy=proxy_raw, email=email_raw, region=country_arg)
    try:
        tiktok_pwd = (
            custom_pwd
            or client.password
            or mail_client.password
            or client.random_password()
        )
        client.bind_email_device(email_raw, password=tiktok_pwd, region=country_arg)
        session_file = client.get_session_cache_file(email_raw)

        print(f"[+] Using Proxy: {proxy_raw}")
        print(
            f"[+] Country / Region: {country_arg} ({client.device_info['locale']}, "
            f"tz={client.device_info['timezone_name']}, mcc_mnc={client.device_info['mcc_mnc']})"
        )
        print(
            f"[+] Bound Device in DB ({client.DB_FILE.name}) for {email_raw}: "
            f"{client.device_info['device_brand']} {client.device_info['device_type']} "
            f"(Android {client.device_info['os_version']}/API {client.device_info['os_api']}, {client.device_info['resolution']}) | "
            f"device_id={client.device_info['device_id']} | iid={client.device_info['iid']} | cdid={client.device_info['cdid']}"
        )
        print(f"[+] Session Cache Folder/File: {session_file}")
        print(f"[+] User-Agent: {client.user_agent}")
        print(
            f"[+] Email: {email_raw} -> {xor_encrypt(email_raw)} | TikTok Password: {tiktok_pwd}"
        )

        print("\n[+] Step 1 - Region Check:")
        hashed_email = hashlib.sha256(email_raw.encode("utf-8")).hexdigest()
        r_region = client.check_region(hashed_email, id_type=2)
        print("  Response:", r_region)

        known_uids = mail_client.snapshot_uids()
        print("\n[+] Step 2 - Send Email Code:")
        r_code = client.send_email_code(email_raw)
        print("  Response:", r_code)

        email_ticket = r_code.get("data", {}).get("email_ticket", "")
        reach_max = bool(r_code.get("data", {}).get("reach_max_try"))
        r_reg_acc = None
        if r_code.get("message") == "success" or r_code.get("data", {}).get("error_code") == 7:
            print("\n[*] Đang tự động đọc email lấy mã OTP qua smail1s.com...")
            otp_code = mail_client.wait_for_tiktok_otp(
                known_uids=known_uids,
                timeout_sec=15 if reach_max else 25,
            )
            if otp_code:
                print(f"[+] Tự động lấy được OTP từ Hotmail: {otp_code}")
                bday = client.random_birthday()
                print(
                    f"\n[+] Step 3 - Register Email Account (country={country_arg}, otp={otp_code}, birthday={bday}, password={tiktok_pwd}):"
                )
                r_reg_acc = client.register_email_account(
                    email=email_raw,
                    code=otp_code,
                    email_ticket=email_ticket,
                    birthday=bday,
                    password=tiktok_pwd,
                )

        if not r_reg_acc or r_reg_acc.get("message") != "success":
            cached = client.load_cached_session(email_raw)
            if cached.get("message") == "success":
                print(
                    f"\n[*] Tài khoản đã được đăng ký trước đó, nạp thông tin từ {session_file}:"
                )
                r_reg_acc = cached
                r_reg_acc["data"]["new_user"] = 0

        reg_data = (r_reg_acc or {}).get("data", {})
        if r_reg_acc and r_reg_acc.get("message") == "success":
            reg_data["password"] = reg_data.get("password") or tiktok_pwd
            client._save_session_cache(reg_data, email_raw=email_raw)
            print(
                "  Response: {'message': 'success', "
                f"'user_id': {reg_data.get('user_id_str')!r}, "
                f"'username': {reg_data.get('username') or reg_data.get('name')!r}, "
                f"'email': {email_raw!r}, "
                f"'password': {reg_data.get('password')!r}, "
                f"'region': {country_arg!r}, "
                f"'session_cache_path': {str(session_file)!r}, "
                f"'session_key': {reg_data.get('session_key')!r}, "
                f"'new_user': {reg_data.get('new_user')!r}}}"
            )
        else:
            print("  Response:", r_reg_acc)
    finally:
        client.close()
