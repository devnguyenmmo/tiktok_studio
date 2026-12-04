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

# Điền trực tiếp đường link video cần Thả Tim vào đây:
TARGET_URL = "https://www.tiktok.com/@aaronwftb94/video/7703374985552760085"
DIGG_TYPE = 1  # 1 = Thả tim, 0 = Bỏ tim


if __name__ == "__main__":
    proxy_raw = ""
    target_input = sys.argv[1] if len(sys.argv) > 1 else TARGET_URL
    digg_type = int(sys.argv[2]) if len(sys.argv) > 2 else DIGG_TYPE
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
            target_info = client.resolve_target(target_input)
            action_label = "Like (Tim)" if digg_type == 1 else "Unlike (Bo Tim)"
            print(
                f"\n[+] Test {action_label} Post (aweme_id={target_info['aweme_id']} | @{target_info['username']}):"
            )
            r_like = client.like_post(
                aweme_id=target_info["aweme_id"],
                digg_type=digg_type,
                user_id=uid,
                session_key=session_key,
            )
            print("  Response:", r_like)
    finally:
        client.close()
