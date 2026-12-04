import os
import pathlib
import sys

PROJECT_ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))
from tiktok_flow import (
    DEFAULT_SMAIL1S_ACCOUNT,
    DeviceAccountDB,
    TikTokPassportFlow,
)


def print_account_row(idx: int, rec: dict) -> None:
    email = rec.get("email") or ""
    session_file = rec.get("session_cache_path") or str(TikTokPassportFlow.get_session_cache_file(email))
    print(f"\n[{idx}] Email       : {email}")
    print(f"    Password    : {rec.get('password')}")
    print(f"    Country     : {rec.get('region') or rec.get('device_info', {}).get('region') or 'VN'}")
    print(f"    User ID     : {rec.get('user_id')} (@{rec.get('username')})")
    print(
        f"    Device      : {rec.get('device_brand')} {rec.get('device_type')} "
        f"(Android {rec.get('os_version')}/API {rec.get('os_api')}, Build/{rec.get('build_id')}, "
        f"{rec.get('resolution')}, {rec.get('dpi')}dpi)"
    )
    print(
        f"    IDs         : device_id={rec.get('device_id')} | iid={rec.get('iid')} | "
        f"openudid={rec.get('openudid')} | cdid={rec.get('cdid')}"
    )
    print(f"    Network     : mcc_mnc={rec.get('mcc_mnc')} | ac2={rec.get('ac2')} | proxy={rec.get('proxy')}")
    print(f"    User-Agent  : {rec.get('user_agent')}")
    print(f"    Session Key : {rec.get('session_key')}")
    print(f"    Session File: {session_file}")


if __name__ == "__main__":
    proxy_raw = ""
    cmd = sys.argv[1].lower() if len(sys.argv) > 1 else "list"
    target_email = (
        sys.argv[2].strip().lower()
        if len(sys.argv) > 2
        else DEFAULT_SMAIL1S_ACCOUNT.split("|", 1)[0].strip().lower()
    )
    target_region = sys.argv[3].strip().upper() if len(sys.argv) > 3 else ""

    client = TikTokPassportFlow(proxy=proxy_raw, email=target_email, region=target_region)
    try:
        if cmd in ("randomize", "rerandom", "new"):
            rec = client.bind_email_device(target_email, force_new_device=True, region=target_region)
            print(f"[+] Đã random thiết bị mới và gắn cố định vào DB cho email: {target_email}")
            print_account_row(1, rec)
        elif cmd == "bind":
            rec = client.bind_email_device(target_email, force_new_device=False, region=target_region)
            print(f"[+] Thiết bị gắn cố định trong DB cho email: {target_email}")
            print_account_row(1, rec)
        else:
            db = DeviceAccountDB()
            rows = db.list_accounts()
            for r in rows:
                em = r.get("email") or ""
                if em:
                    c2 = TikTokPassportFlow(proxy=r.get("proxy") or proxy_raw, email=em)
                    c2.load_cached_session(em)
                    c2.close()
            rows = db.list_accounts()
            print(f"[+] Tổng số tài khoản/thiết bị trong {db.db_path.name}: {len(rows)}")
            for i, r in enumerate(rows, 1):
                print_account_row(i, r)
    finally:
        client.close()
