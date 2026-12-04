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

# Điền trực tiếp đường link kênh hoặc @username cần xem thống kê (để "" nếu muốn xem chính acc đang đăng nhập):
TARGET_URL = "https://www.tiktok.com/@duyanh.0503"
VIDEO_LIMIT = 10


if __name__ == "__main__":
    proxy_raw = ""
    target_input = sys.argv[1] if len(sys.argv) > 1 else TARGET_URL
    mail_client = Smail1sClient(DEFAULT_SMAIL1S_ACCOUNT, mode="oauth")

    client = TikTokPassportFlow(proxy=proxy_raw)
    try:
        print(f"[+] Using Proxy: {proxy_raw}")
        uid, session_key, _ = client.authenticate_session(mail_client)
        if uid and session_key:
            stats = client.get_user_stats(
                target=target_input,
                video_limit=VIDEO_LIMIT,
                user_id=uid,
                session_key=session_key,
            )
            print(f"\n[+] Thống Kê Kênh TikTok (@{stats['username']} | user_id={stats['user_id']}):")
            print(f"  - Tên hiển thị (Nickname) : {stats['nickname']}")
            print(f"  - Người theo dõi (Follow) : {stats['follower_count']:,}")
            print(f"  - Đang theo dõi           : {stats['following_count']:,}")
            print(f"  - Tổng số lượng Tim ( ❤️ ) : {stats['total_favorited']:,}")
            print(f"  - Tổng số Video đã đăng   : {stats['aweme_count']:,}")
            print(
                f"  - View {stats['recent_video_count']} video gần nhất     : "
                f"{stats['recent_views']} (Tổng: {stats['total_recent_views']:,} views)"
            )
            if stats["recent_videos"]:
                print(f"\n[+] Chi tiết {len(stats['recent_videos'])} Video gần nhất:")
                for v in stats["recent_videos"]:
                    print(
                        f"  [{v['index']:02d}] aweme_id={v['aweme_id']} | "
                        f"👁️ View: {v['play_count']:,} | "
                        f"❤️ Tim: {v['digg_count']:,} | "
                        f"💬 Cmt: {v['comment_count']:,} | "
                        f"🔗 Share: {v['share_count']:,} | "
                        f"Mô tả: {v['desc']}"
                    )
            print("\n  Raw JSON:", stats)
    finally:
        client.close()
