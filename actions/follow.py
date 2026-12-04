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

# Điền trực tiếp đường link kênh hoặc bài đăng người cần Follow vào đây:
TARGET_URL = "https://www.tiktok.com/@duyanh.0503"
FOLLOW_TYPE = 1  # 1 = Follow, 0 = Unfollow


if __name__ == "__main__":
    proxy_raw = ""
    target_input = sys.argv[1] if len(sys.argv) > 1 else TARGET_URL
    follow_type = int(sys.argv[2]) if len(sys.argv) > 2 else FOLLOW_TYPE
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
            action_label = "Follow" if follow_type == 1 else "Unfollow"
            print(
                f"\n[+] Test {action_label} User (@{target_info['username']} | user_id={target_info['user_id']}):"
            )
            r_follow = client.follow_user(
                target_user_id=target_info["user_id"],
                sec_user_id=target_info["sec_user_id"],
                follow_type=follow_type,
                user_id=uid,
                session_key=session_key,
            )
            print("  Response:", r_follow)
    finally:
        client.close()
