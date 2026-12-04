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

# Điền trực tiếp đường dẫn video và link/ID sản phẩm TikTok Shop Việt Nam vào đây:
VIDEO_PATH = os.environ.get("TIKTOK_VIDEO_PATH", str(PROJECT_ROOT / "video.mp4"))
# Sản phẩm thực tế tại TikTok Shop Việt Nam:
# 1) 1735043319230858288 -> https://shop.tiktok.com/vn/pdp/1735043319230858288
# 2) 1734174857766667724 -> https://shop.tiktok.com/vn/pdp/1734174857766667724
PRODUCT_ID = "1735043319230858288"
PRODUCT_TITLE = "Tai nghe Bluetooth khong day TWS am thanh HiFi chong on"
PRODUCT_URL = "https://shop.tiktok.com/vn/pdp/1735043319230858288"
CAPTION_TEXT = "Tai nghe Bluetooth TWS am thanh cuc dinh #tiktokshop #xuhuong #review"


if __name__ == "__main__":
    proxy_raw = ""
    video_file = sys.argv[1] if len(sys.argv) > 1 else VIDEO_PATH
    product_id = sys.argv[2] if len(sys.argv) > 2 else PRODUCT_ID
    product_title = sys.argv[3] if len(sys.argv) > 3 else PRODUCT_TITLE
    caption_text = sys.argv[4] if len(sys.argv) > 4 else CAPTION_TEXT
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
            print(f"\n[+] Test Upload Video Affiliate (video={video_file}, product_id={product_id}):")
            r_video_aff = client.upload_video_affiliate(
                video_path=video_file,
                text=caption_text,
                product_id=product_id,
                product_title=product_title,
                product_url=PRODUCT_URL,
                user_id=uid,
                session_key=session_key,
            )
            print("  Response:", r_video_aff)
    finally:
        client.close()
