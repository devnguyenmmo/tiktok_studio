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

# Điền trực tiếp đường link bài đăng hoặc @username người khác vào đây:
TARGET_URL = "https://www.tiktok.com/@tiktok/video/7702947070604332319"
COMMENT_TEXT = "Awesome video! 🔥"


if __name__ == "__main__":
    proxy_raw = ""
    target_input = sys.argv[1] if len(sys.argv) > 1 else TARGET_URL
    comment_text = sys.argv[2] if len(sys.argv) > 2 else COMMENT_TEXT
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
            print(
                f"\n[+] Target Post/User: @{target_info['username']} | "
                f"user_id={target_info['user_id']} | aweme_id={target_info['aweme_id']} | url={target_info['url']}"
            )

            print(f"\n[+] Test View Post (aweme_id={target_info['aweme_id']}):")
            r_view = client.view_post(
                aweme_id=target_info["aweme_id"],
                play_delta=1,
                user_id=uid,
                session_key=session_key,
            )
            print("  Response:", r_view)

            print(f"\n[+] Test Follow User (@{target_info['username']}):")
            r_follow = client.follow_user(
                target_user_id=target_info["user_id"],
                sec_user_id=target_info["sec_user_id"],
                follow_type=1,
                user_id=uid,
                session_key=session_key,
            )
            print("  Response:", r_follow)

            print(f"\n[+] Test Like (Tim) Post (aweme_id={target_info['aweme_id']}):")
            r_like = client.like_post(
                aweme_id=target_info["aweme_id"],
                digg_type=1,
                user_id=uid,
                session_key=session_key,
            )
            print("  Response:", r_like)

            print(f"\n[+] Test Favorite (Luu) Post (aweme_id={target_info['aweme_id']}):")
            r_fav = client.collect_post(
                aweme_id=target_info["aweme_id"],
                action=1,
                user_id=uid,
                session_key=session_key,
            )
            print("  Response:", r_fav)

            print(f"\n[+] Test Comment Post (aweme_id={target_info['aweme_id']}):")
            r_cmt = client.comment_post(
                aweme_id=target_info["aweme_id"],
                text=comment_text,
                user_id=uid,
                session_key=session_key,
            )
            print("  Response:", r_cmt)

            cid = r_cmt.get("cid", "")
            if cid:
                print(f"\n[+] Test Like Comment (cid={cid}):")
                r_cdigg = client.like_comment(
                    cid=cid,
                    aweme_id=target_info["aweme_id"],
                    digg_type=1,
                    user_id=uid,
                    session_key=session_key,
                )
                print("  Response:", r_cdigg)

            print(f"\n[+] Test Repost Post (aweme_id={target_info['aweme_id']}):")
            r_repost = client.repost_post(
                aweme_id=target_info["aweme_id"],
                action=1,
                user_id=uid,
                session_key=session_key,
            )
            print("  Response:", r_repost)

            print(f"\n[+] Test Share Post (aweme_id={target_info['aweme_id']}):")
            r_share = client.share_post(
                aweme_id=target_info["aweme_id"],
                share_channel="copy",
                user_id=uid,
                session_key=session_key,
            )
            print("  Response:", r_share)
    finally:
        client.close()
