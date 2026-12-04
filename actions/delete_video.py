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


if __name__ == "__main__":
    proxy_raw = ""
    aweme_id_arg = sys.argv[1] if len(sys.argv) > 1 else ""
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

        uid, session_key, login_data = client.authenticate_session(mail_client)
        if uid and session_key:
            target_aweme_id = aweme_id_arg.strip()
            if not target_aweme_id:
                own_uname = login_data.get("username") or login_data.get("name") or "aaronwftb94"
                own_info = client.resolve_target(f"@{own_uname}")
                posts_res = client.get_user_posts(
                    sec_user_id=own_info["sec_user_id"],
                    count=5,
                    user_id=uid,
                    session_key=session_key,
                )
                posts = posts_res.get("posts") or []
                if posts:
                    target_aweme_id = posts[-1]["aweme_id"]
            if target_aweme_id:
                print(f"\n[+] Test Delete Video (aweme_id={target_aweme_id}):")
                r_del = client.delete_video(
                    aweme_id=target_aweme_id,
                    user_id=uid,
                    session_key=session_key,
                )
                print("  Response:", r_del)
            else:
                print("\n[!] Không tìm thấy video nào trên kênh để xóa.")
    finally:
        client.close()

