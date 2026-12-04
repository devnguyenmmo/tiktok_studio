import os
import pathlib
import sys

PROJECT_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
from tiktok_flow import (
    DEFAULT_SMAIL1S_ACCOUNT,
    Smail1sClient,
    TikTokPassportFlow,
)

# Điền chuỗi tài khoản mail 1 dòng (email|pass|refresh_token|client_id) vào đây:
ACCOUNT_LINE = DEFAULT_SMAIL1S_ACCOUNT
FORCE_NEW_LOGIN = False  # Đặt True nếu muốn bắt buộc gửi mã OTP đăng nhập lại dù phiên cũ còn hạn


if __name__ == "__main__":
    proxy_raw = ""
    acc_input = (
        sys.argv[1]
        if len(sys.argv) > 1 and not sys.argv[1].startswith("--")
        else ACCOUNT_LINE
    )
    force_login = FORCE_NEW_LOGIN or ("--force" in sys.argv)

    mail_client = Smail1sClient(acc_input, mode="oauth")
    client = TikTokPassportFlow(proxy=proxy_raw, email=mail_client.email)
    try:
        print(f"[+] Using Proxy: {proxy_raw}")
        print(
            f"[+] Device (DB): {client.device_info['device_brand']} {client.device_info['device_type']} "
            f"(Android {client.device_info['os_version']}/API {client.device_info['os_api']}, {client.device_info['resolution']}) | "
            f"device_id={client.device_info['device_id']} | iid={client.device_info['iid']}"
        )
        print(f"[+] User-Agent: {client.user_agent}")

        uid, session_key, login_data = client.authenticate_session(
            mail_client=mail_client,
            force_login=force_login,
        )
        if uid and session_key:
            print(
                "\n[+] Đăng nhập thành công & đã lưu thiết bị/phiên vào tiktok_accounts.db:"
            )
            print(
                {
                    "message": "success",
                    "user_id": uid,
                    "username": login_data.get("username") or login_data.get("name"),
                    "email": mail_client.email,
                    "password": login_data.get("password") or client.password,
                    "session_key": session_key,
                    "device_brand": client.device_info["device_brand"],
                    "device_type": client.device_info["device_type"],
                    "device_id": client.device_info["device_id"],
                    "iid": client.device_info["iid"],
                }
            )
    finally:
        client.close()

