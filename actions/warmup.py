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

# Cấu hình mặc định khi chạy Nuôi Tài Khoản (Warm-up: Lướt Feed + Tim ngẫu nhiên):
VIDEO_COUNT = 6        # Số lượng video lướt xem mỗi phiên
LIKE_PROB = 0.5        # Xác suất thả tim ngẫu nhiên (0.5 = 50% cơ hội tim mỗi video)
COLLECT_PROB = 0.25    # Xác suất lưu yêu thích ngẫu nhiên (0.25 = 25%)
MIN_WATCH_SEC = 2.0    # Thời gian xem tối thiểu mỗi video (giây)
MAX_WATCH_SEC = 4.5    # Thời gian xem tối đa mỗi video (giây)


if __name__ == "__main__":
    proxy_raw = ""
    video_count = int(sys.argv[1]) if len(sys.argv) > 1 else VIDEO_COUNT
    like_prob = float(sys.argv[2]) if len(sys.argv) > 2 else LIKE_PROB

    mail_client = Smail1sClient(DEFAULT_SMAIL1S_ACCOUNT, mode="oauth")
    client = TikTokPassportFlow(proxy=proxy_raw)
    try:
        print(f"[+] Using Proxy: {proxy_raw}")
        uid, session_key, _ = client.authenticate_session(mail_client)
        if uid and session_key:
            print(
                f"\n[+] Bắt đầu Nuôi Tài Khoản (Lướt Feed {video_count} video | "
                f"Tỷ lệ Tim ngẫu nhiên: {int(like_prob * 100)}% | "
                f"Thời gian xem: {MIN_WATCH_SEC}s - {MAX_WATCH_SEC}s):"
            )
            r_warmup = client.warmup_account(
                video_count=video_count,
                like_prob=like_prob,
                collect_prob=COLLECT_PROB,
                min_watch_sec=MIN_WATCH_SEC,
                max_watch_sec=MAX_WATCH_SEC,
                user_id=uid,
                session_key=session_key,
            )
            print("\n[+] Tổng kết phiên Nuôi Tài Khoản:")
            print(
                f"  -> Đã xem: {r_warmup['watched_count']}/{r_warmup['requested_videos']} video | "
                f"Đã thả tim: {r_warmup['liked_count']} ❤️ | "
                f"Đã lưu: {r_warmup['collected_count']} ⭐"
            )
            print("  Response:", r_warmup)
    finally:
        client.close()

