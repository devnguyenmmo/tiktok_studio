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

# Điền trực tiếp đường dẫn video trên máy hoặc link URL video vào đây:
VIDEO_PATH = os.environ.get("TIKTOK_VIDEO_PATH", str(PROJECT_ROOT / "video.mp4"))
CAPTION_TEXT = "Hello TikTok #fyp #viral"


if __name__ == "__main__":
    proxy_raw = ""
    video_file = sys.argv[1] if len(sys.argv) > 1 else VIDEO_PATH
    caption_text = sys.argv[2] if len(sys.argv) > 2 else CAPTION_TEXT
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
            print(f"\n[+] Test Upload Video ({video_file}):")
            r_video = client.upload_video(
                video_path=video_file,
                text=caption_text,
                user_id=uid,
                session_key=session_key,
            )
            print("  Response:", r_video)
    finally:
        client.close()
