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

# Điền trực tiếp đường dẫn ảnh trên máy hoặc link URL ảnh vào đây:
AVATAR_PATH = os.environ.get("TIKTOK_AVATAR_PATH", str(PROJECT_ROOT / "avatar.jpg"))


if __name__ == "__main__":
    proxy_raw = ""
    avatar_file = sys.argv[1] if len(sys.argv) > 1 else AVATAR_PATH
    print(f"[+] Ảnh sử dụng: {avatar_file}")
    mail_client = Smail1sClient(DEFAULT_SMAIL1S_ACCOUNT, mode="oauth")

    client = TikTokPassportFlow(proxy=proxy_raw)
    try:
        print(f"[+] Using Proxy: {proxy_raw}")
        print(
            f"[+] Device: {client.device_info['device_brand']} {client.device_info['device_type']} "
            f"(Android {client.device_info['os_version']}/API {client.device_info['os_api']}, {client.device_info['resolution']}) | "
            f"device_id={client.device_info['device_id']} | iid={client.device_info['iid']}"
        )
        print(f"[+] User-Agent: {client.user_agent}")

        uid, session_key, _ = client.authenticate_session(mail_client)
        if uid and session_key:
            print(f"\n[+] Test Upload Avatar ({avatar_file}):")
            r_avatar = client.upload_avatar(
                image_path=avatar_file,
                user_id=uid,
                session_key=session_key,
            )
            print("  Response:", r_avatar)
    finally:
        client.close()
