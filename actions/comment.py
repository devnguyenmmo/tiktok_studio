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

# Điền trực tiếp đường link video và nội dung bình luận vào đây:
TARGET_URL = "https://www.tiktok.com/@aaronwftb94/video/7703397779590122773"
COMMENT_TEXT = "San pham dinh qua shop oi! 🔥"
REPLY_TO_CID = ""  # Điền cid nếu muốn trả lời (reply) một bình luận cụ thể


if __name__ == "__main__":
    proxy_raw = ""
    target_input = sys.argv[1] if len(sys.argv) > 1 else TARGET_URL
    comment_text = sys.argv[2] if len(sys.argv) > 2 else COMMENT_TEXT
    reply_cid = sys.argv[3] if len(sys.argv) > 3 else REPLY_TO_CID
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
                f"\n[+] Test Comment Post (aweme_id={target_info['aweme_id']} | text={comment_text!r}):"
            )
            r_cmt = client.comment_post(
                aweme_id=target_info["aweme_id"],
                text=comment_text,
                reply_id=reply_cid,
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
    finally:
        client.close()
