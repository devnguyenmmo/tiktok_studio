# TikTok Studio — Hybrid Rust/Python Mobile Automation & Device Orchestration Suite

Bộ công cụ quản trị hồ sơ, điều phối giả lập Android (LDPlayer) và tự động hóa quy trình làm việc di động theo kiến trúc lai **Rust (WebView2 + Rusqlite)**, **Python (Core Engine + Multi-threaded HTTP/IPC Bridge)** và **Frida Remote Device Server**.

![Giao diện quản lý hồ sơ TikTok Studio](docs/assets/ui-preview.png)

---

## Điểm nhấn kỹ thuật (Engineering Highlights)

- **Kiến trúc UI dùng chung cho Native Desktop & Local Web**:
  - Một bộ giao diện duy nhất tại [`tiktok_gui/src/ui/`](tiktok_gui/src/ui/) (`index.html`, `app.js`, `style.css`) được nhúng trực tiếp vào ứng dụng desktop **Rust** (`tao` + `wry` WebView2) bằng `include_str!` và đồng thời phục vụ ở chế độ Web cục bộ qua `ReusableThreadingHTTPServer` ([`web_gui.py`](web_gui.py) trên cổng `9002`).
- **Tầng giao tiếp Rust <-> Python tốc độ cao**:
  - Các tác vụ đọc/xóa bảng `account_devices` trên SQLite được thực thi native trong Rust qua `rusqlite` ([`tiktok_gui/src/db.rs`](tiktok_gui/src/db.rs)).
  - 29 lệnh điều phối nghiệp vụ (`login`, `register`, `upload_video`, `search_products`, `warmup_account`, `sync_emulator`, ...) đi qua giao thức JSON-over-stdio chuẩn hóa tại [`gui_bridge.py`](gui_bridge.py).
- **Mô hình gắn thiết bị 1-1 trên SQLite (`DeviceAccountDB`)**:
  - Mỗi tài khoản được ràng buộc cố định với hồ sơ phần cứng Android (`device_id`, `iid`, `openudid`, `cdid`, `device_brand`, `build_id`, `user_agent`) và thư mục cache phiên riêng biệt (`sessions/<email>/session_cache.json`).
- **Remote LDPlayer Device Server & TCP Signer (`server_device/`)**:
  - Ứng dụng Tkinter độc lập cho phép triển khai trên máy chạy LDPlayer tách biệt qua LAN, tự động cấu hình Root/ADB/Frida và mở song song **HTTP Device Server (`:8765`)** + **Threaded TCP Signer (`:27043`)**, có sẵn script đóng gói PyInstaller ([`server_device/build_exe.py`](server_device/build_exe.py)).
- **19 Module CLI độc lập (`actions/`)**:
  - Tách gọn toàn bộ kịch bản tác vụ (đăng ký, đăng nhập OTP, tải video chuẩn/affiliate, chỉnh sửa hồ sơ, kiểm tra giỏ hàng, warmup, tương tác) kế thừa chung lõi [`tiktok_flow.py`](tiktok_flow.py).

---

## Kiến trúc tổng quan

```mermaid
flowchart TB
    Operator["Người vận hành"]

    subgraph Frontend["Shared Frontend UI (tiktok_gui/src/ui/)"]
        RustApp["Native Desktop App<br/>Rust (tao + wry WebView2 + rusqlite)"]
        WebApp["Local Web GUI<br/>web_gui.py (:9002)"]
    end

    subgraph ControlPlane["Python Control Plane"]
        Bridge["IPC & HTTP Bridge<br/>gui_bridge.py (29 commands)"]
        Engine["Core Engine<br/>tiktok_flow.py (DeviceAccountDB · PassportFlow · Proxy)"]
        Actions["19 CLI Workflow Scripts<br/>actions/"]
        DB[("SQLite DB<br/>tiktok_accounts.db")]
    end

    subgraph DeviceNode["LDPlayer Host (Local / LAN)"]
        DevSrv["LDPlayer Server Device<br/>server_device/server_device_app.py<br/>HTTP :8765 · TCP Signer :27043"]
        Frida["Frida Hooks<br/>frida/ · server_device/bin/"]
        LDPlayer["Android VM (LDPlayer + ADB)"]
    end

    Operator --> RustApp
    Operator --> WebApp
    Operator --> Actions

    RustApp -->|Direct SQLite| DB
    RustApp -->|JSON-over-stdio IPC| Bridge
    WebApp --> Bridge
    Bridge --> Engine
    Actions --> Engine
    Engine --> DB
    Engine -->|HTTP / TCP Signer| DevSrv
    DevSrv --> Frida
    Frida --> LDPlayer
```

Chi tiết giao thức IPC, 29 lệnh điều khiển và lược đồ bảng `account_devices` xem tại [`docs/architecture.md`](docs/architecture.md).

---

## Cấu trúc thư mục

```text
tiktok_studio/
├── README.md                      # Tổng quan kỹ thuật, kiến trúc và hướng dẫn chạy
├── .gitignore                     # Loại trừ DB, sessions, HAR/logs, binaries (.exe/.dll/.xz)
├── .env.example                   # Mẫu biến môi trường cho media, cổng Web GUI & Device Server
├── requirements.txt               # Danh sách thư viện Python lõi
├── web_gui.py                     # Entrypoint khởi chạy giao diện Web cục bộ (:9002)
├── gui_bridge.py                  # Tầng cầu nối HTTP & JSON-stdio IPC (29 lệnh)
├── tiktok_flow.py                 # Lõi xử lý phiên, gắn thiết bị SQLite, OTP & proxy
│
├── actions/                       # 19 script CLI tác vụ độc lập (tái sử dụng tiktok_flow)
│   ├── action.py                  # Chuỗi tác vụ tổng hợp
│   ├── check_cart.py              # Kiểm tra trạng thái giỏ hàng
│   ├── comment.py / like.py / follow.py / favorite.py / share.py / repost.py / view.py
│   ├── delete_video.py            # Xóa video theo aweme_id
│   ├── device_db.py               # Quản trị danh sách tài khoản/thiết bị qua CLI
│   ├── login.py / reg.py          # Đăng nhập OTP & đăng ký tài khoản
│   ├── profile_edit.py / tiktok_avatar.py
│   ├── upvideo.py / upvideo_aff.py
│   ├── user_info.py / warmup.py
│
├── tiktok_gui/                    # Ứng dụng Desktop Windows viết bằng Rust
│   ├── Cargo.toml                 # Khai báo crate (tao, wry, serde, rusqlite, rfd)
│   └── src/
│       ├── main.rs                # Cửa sổ WebView2 và bộ điều phối IPC Python
│       ├── db.rs                  # Truy vấn SQLite native trên bảng account_devices
│       └── ui/                    # Giao diện HTML/CSS/JS dùng chung
│
├── server_device/                 # Dịch vụ điều phối máy ảo LDPlayer & Frida Signer
│   ├── server_device_app.py       # Tkinter GUI + HTTP Server (:8765) + TCP Signer (:27043)
│   ├── build_exe.py               # Script đóng gói độc lập bằng PyInstaller
│   ├── Auto_Setup_Run.bat         # Trình khởi chạy nhanh trên Windows
│   ├── README.md                  # Hướng dẫn cài đặt nhị phân ADB/Frida và triển khai
│   ├── bin/                       # Script hook Frida (bypass.js, java_bridge.js)
│   └── config/server_config.example.json
│
├── frida/                         # Script Frida độc lập và launcher theo đường dẫn tương đối
│   ├── bypass.js
│   └── run_frida.bat
│
├── config/                        # Mẫu cấu hình proxy không chứa thông tin nhạy cảm
│   └── proxy_config.example.json
│
└── docs/                          # Tài liệu kiến trúc & ảnh minh họa giao diện
    ├── architecture.md
    └── assets/ui-preview.png
```

---

## Công nghệ sử dụng

| Nhóm | Công nghệ |
| --- | --- |
| **Desktop Native (Rust)** | Rust 2021, `tao` (Windowing), `wry` (WebView2), `rusqlite` (bundled SQLite), `serde` / `serde_json`, `rfd` |
| **Backend & Automation (Python)** | Python 3.10+, `http.server` (`ThreadingHTTPServer`), `socketserver`, `sqlite3`, `requests`, `cryptography`, `tkinter` |
| **Frontend (Shared UI)** | Vanilla JavaScript, HTML5, CSS3 |
| **Android Instrumentation** | Frida (`frida`, `frida-tools`), ADB, LDPlayer CLI (`ldconsole`) |

---

## Hướng dẫn cài đặt & kiểm tra

### 1. Môi trường Python

```bash
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
cp .env.example .env
cp config/proxy_config.example.json proxy_config.json
```

### 2. Khởi chạy

- **Chế độ Web GUI cục bộ (`http://127.0.0.1:9002`)**:
  ```bash
  python web_gui.py
  ```
- **Chế độ Desktop Native Rust (WebView2)**:
  ```bash
  cargo run --manifest-path tiktok_gui/Cargo.toml
  ```
- **Dịch vụ LDPlayer Device Server** (xem thêm [`server_device/README.md`](server_device/README.md)):
  ```bash
  python server_device/server_device_app.py
  ```
- **Chạy tác vụ CLI đơn lẻ**:
  ```bash
  python actions/device_db.py list
  ```

### 3. Kiểm tra nhanh không cần kết nối thiết bị

```bash
# Kiểm tra manifest crate Rust (offline)
cargo metadata --offline --no-deps --format-version 1 --manifest-path tiktok_gui/Cargo.toml

# Kiểm tra cú pháp toàn bộ module Python
python -m compileall -q .
```

---

## Bảo mật & quản lý tệp nhị phân

- Không lưu cơ sở dữ liệu tài khoản (`tiktok_accounts.db`), cache phiên (`sessions/`), khóa proxy (`proxy_config.json`), bản ghi mạng (`*.har`) hay nhật ký chạy (`*.log`) trong Git.
- Không đưa tệp nhị phân biên dịch sẵn (`*.exe`, `*.dll`, `*.xz`, `*.zip`) vào kho mã nguồn; hướng dẫn chuẩn bị công cụ cục bộ và đóng gói lại nằm tại [`server_device/README.md`](server_device/README.md).
