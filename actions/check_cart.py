import os
import pathlib
import sys

PROJECT_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
from tiktok_flow import (
    DEFAULT_SMAIL1S_ACCOUNT,
    DeviceAccountDB,
    Smail1sClient,
    TikTokPassportFlow,
)

# Điền email tài khoản trong DB (hoặc để "" để lấy tài khoản đầu tiên trong tiktok_accounts.db)
TARGET_EMAIL = ""
# Đặt True nếu muốn Bật / Kích hoạt chế độ Giỏ hàng TikTok Shop VN cho tài khoản
ENABLE_CART = "--enable" in sys.argv or "-e" in sys.argv


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")

    db = DeviceAccountDB("tiktok_accounts.db")
    cli_args = [a for a in sys.argv[1:] if not a.startswith("-")]
    email = (cli_args[0] if cli_args else TARGET_EMAIL).strip().lower()
    if not email:
        rows = db.list_accounts()
        email = rows[0]["email"] if rows else DEFAULT_SMAIL1S_ACCOUNT.split("|", 1)[0].strip().lower()

    rec = db.get_account(email=email) or {}
    acct_line = rec.get("account_line") or DEFAULT_SMAIL1S_ACCOUNT
    mail_client = Smail1sClient(acct_line, mode="oauth")
    client = TikTokPassportFlow(email=email)
    try:
        uid, session_key, _ = client.authenticate_session(mail_client)
        if not (uid and session_key):
            print(f"[!] Không thể xác thực phiên cho {email}")
            sys.exit(1)

        if ENABLE_CART:
            print(f"\n[*] Đang BẬT chế độ Giỏ hàng TikTok Shop VN cho {email}...")
            res = client.enable_shop_cart(user_id=uid, session_key=session_key)
        else:
            print(f"\n[*] Đang KIỂM TRA trạng thái Giỏ hàng của {email}...")
            res = client.check_shop_cart(user_id=uid, session_key=session_key)

        print(f"\n[+] Kết quả Giỏ Hàng TikTok (@{res.get('username')} | uid={res.get('user_id')} | Khu vực={res.get('region')}):")
        print(f"  - Chế độ hiện tại          : {res.get('cart_mode')}")
        print(f"  - Tóm tắt trạng thái       : {res.get('status_summary')}")
        print(f"  - Tab Trưng bày (Showcase) : {'✅ ĐÃ MỞ (with_commerce_entry=True)' if res.get('with_commerce_entry') else '❌ CHƯA MỞ (with_commerce_entry=False)'}")
        print(f"  - Quyền Giỏ hàng Video     : {'✅ CHÍNH THỨC (with_item_commerce_entry=True)' if res.get('with_item_commerce_entry') else '⚡ ĐANG BẬT BYPASS ANCHOR SHOP VN'}")
        print(f"  - Giỏ hàng Livestream      : {'✅ ĐÃ MỞ' if res.get('live_commerce') else '❌ CHƯA MỞ'}")
        print(f"  - Tab TikTok Shop Mall     : {'✅ ĐANG HIỂN THỊ' if res.get('ttmall_tab_display') else '❌ TẮT'}")
        print(f"  - Tiến độ 1.000 Follow     : {res.get('follower_count', 0):,}/{res.get('follower_required_for_creator', 1000):,} ({res.get('follower_progress_pct')}%)")
        print(f"  - Video đã gắn sản phẩm    : {res.get('affiliate_video_count', 0)}/{res.get('checked_video_count', 0)} video gần nhất")
        if res.get("how_to_open_profile_showcase"):
            print(f"  - Hướng dẫn mở Showcase    : {res['how_to_open_profile_showcase']}")
    finally:
        client.close()

