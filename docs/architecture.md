# Kiến trúc hệ thống — TikTok Studio

Tài liệu này mô tả kiến trúc lai **Rust (WebView2) + Python (Engine & HTTP/IPC Bridge) + LDPlayer Remote Device Server**, giao thức truyền thông nội bộ, lược đồ cơ sở dữ liệu SQLite và nhóm lệnh tự động hóa.

---

## 1. Phân tách tầng (Layered Architecture)

| Tầng | Đường dẫn | Trách nhiệm |
| --- | --- | --- |
| **Native Desktop Shell (Rust)** | `tiktok_gui/src/main.rs`, `tiktok_gui/src/db.rs` | Nhúng giao diện HTML/CSS/JS vào cửa sổ WebView2 (`tao` + `wry`), truy vấn nhanh SQLite bằng `rusqlite` và điều phối IPC tới tiến trình Python. |
| **Shared Frontend UI** | `tiktok_gui/src/ui/` (`index.html`, `app.js`, `style.css`) | Một bộ giao diện duy nhất phục vụ đồng thời cả ứng dụng desktop Rust WebView2 (compile-time `include_str!`) và chế độ Web GUI cục bộ (`web_gui.py`). |
| **IPC & HTTP Bridge (Python)** | `gui_bridge.py`, `web_gui.py` | Triển khai `ReusableThreadingHTTPServer` (cổng `9002`) và giao diện dòng lệnh `--stdin` (xuất `__GUI_JSON__:<payload>`), định tuyến 29 lệnh điều khiển. |
| **Core Automation Engine** | `tiktok_flow.py` | Quản lý vòng đời thiết bị/phiên (`DeviceAccountDB`, `TikTokPassportFlow`), đọc OTP email (`Smail1sClient`, `GeneratorEmailClient`), xoay proxy theo quốc gia và ký request. |
| **Workflow CLI Actions** | `actions/` (19 modules) | Các tác vụ chạy độc lập qua CLI (đăng ký, đăng nhập, upload video/affiliate, tương tác, warmup, quản lý DB) tái sử dụng chung `tiktok_flow.py`. |
| **LDPlayer Device Server** | `server_device/` | Dịch vụ chạy trên máy chứa giả lập LDPlayer: GUI Tkinter + HTTP Server (`:8765`) + TCP Signer (`:27043`) + tự động cấu hình ADB/Frida. |
| **Frida Instrumentation** | `frida/`, `server_device/bin/` | Script runtime hook (`bypass.js`, `java_bridge.js`) hỗ trợ tương tác thiết bị Android qua Frida. |

---

## 2. Giao thức truyền thông (IPC & Remote Signing)

### 2.1 Rust Desktop <-> Python Bridge (`tiktok_gui/src/main.rs` -> `gui_bridge.py`)

1. Giao diện trong WebView2 gửi `IpcMessage { id, cmd, payload }` tới tiến trình Rust.
2. Các lệnh đọc/xóa SQLite nhanh được xử lý trực tiếp bằng `rusqlite` (`list_accounts_native`, `delete_account_native`).
3. Các lệnh nghiệp vụ được thực thi qua `Command::new("python").arg("gui_bridge.py").arg(cmd).arg("--stdin")`, truyền JSON qua `stdin` và phân tích dòng cuối bắt đầu bằng `__GUI_JSON__:`.

### 2.2 Web GUI Mode (`web_gui.py` -> `gui_bridge.py`)

- `launch_web_gui()` khởi chạy `ReusableThreadingHTTPServer` trên cổng `9002` (mặc định), phục vụ trực tiếp tài nguyên tĩnh từ `tiktok_gui/src/ui/` và ánh xạ cùng 29 hàm `handle_*` qua HTTP API.

### 2.3 Danh mục 29 lệnh Bridge (`gui_bridge.py`)

| Nhóm | Các lệnh `handle_*` |
| --- | --- |
| **Hệ thống & DB** | `status`, `system_status`, `db_list`, `db_add_bulk`, `db_randomize`, `db_delete`, `db_delete_fast`, `db_update` |
| **Mạng & Proxy** | `proxy_config`, `fetch_country_proxy`, `check_proxy_connection` |
| **Xác thực & Phiên** | `check_session`, `verify_email_login`, `send_login_code`, `login`, `register` |
| **Nội dung & Shop** | `upload_video`, `search_products`, `resolve_shop_product`, `check_shop_cart`, `enable_shop_cart`, `user_videos`, `delete_video`, `profile_update` |
| **Tương tác & Thiết bị** | `run_actions`, `warmup_account`, `sync_emulator`, `pick_video_file`, `pick_image_file` |

### 2.4 Remote Device Server (`server_device/server_device_app.py`)

- **HTTP Device Server (`:8765`)**: Quản lý trạng thái giả lập LDPlayer, kích hoạt Root/ADB, đẩy và chạy `frida-server`, đồng bộ thông số phần cứng thiết bị.
- **TCP Signer Server (`:27043`)**: `ThreadedTCPServer` tiếp nhận yêu cầu ký request song song từ PC điều khiển qua LAN.

---

## 3. Lược đồ SQLite (`account_devices`)

Bảng `account_devices` (định nghĩa đồng bộ tại `tiktok_gui/src/db.rs` và `DeviceAccountDB` trong `tiktok_flow.py`) gắn cố định 1-1 mỗi `email` với một bộ thông số thiết bị và phiên độc lập:

- **Định danh tài khoản**: `email` (PRIMARY KEY), `password`, `user_id`, `username`, `account_line`, `mail_provider`, `region`, `proxy`.
- **Dấu vân tay thiết bị**: `device_brand`, `device_type`, `os_version`, `os_api`, `build_id`, `resolution`, `dpi`, `device_id`, `iid`, `openudid`, `cdid`, `mcc_mnc`, `ac2`, `user_agent`, `device_info_json`, `guard_state_json`.
- **Trạng thái phiên**: `session_key`, `tt_token`, `ts_sign`, `cookies_json`, `session_cache_path`, `created_at`, `updated_at`.

---

## 4. Nguyên tắc tách biệt dữ liệu & công cụ nhị phân

- Cơ sở dữ liệu `tiktok_accounts.db`, thư mục phiên `sessions/`, cấu hình proxy thực tế `proxy_config.json`, tệp capture `*.har`, log và tệp nhị phân đóng gói (`*.exe`, `*.dll`, `*.xz`, `*.apk`) được loại khỏi Git qua `.gitignore`.
- Đường dẫn media cục bộ và cấu hình máy chủ được tách sang [`.env.example`](../.env.example), [`config/proxy_config.example.json`](../config/proxy_config.example.json) và [`server_device/config/server_config.example.json`](../server_device/config/server_config.example.json).
