# Server Device — LDPlayer Auto-Setup & Remote Frida Signer

Dịch vụ triển khai trên máy chạy giả lập **LDPlayer**, cung cấp giao diện Tkinter điều phối máy ảo, tự động cấu hình ADB/Frida và mở hai cổng mạng phục vụ ứng dụng chính qua LAN/localhost.

## Thành phần mã nguồn

- `server_device_app.py`: Ứng dụng Tkinter GUI + `LDPlayerServerEngine` + `DeviceHTTPRequestHandler` (HTTP API `:8765`) + `ThreadedTCPServer` / `TCPSignerHandler` (TCP Signer `:27043`).
- `build_exe.py`: Script đóng gói độc lập `ServerDevice_LDPlayer.exe` bằng PyInstaller.
- `Auto_Setup_Run.bat`: Trình khởi chạy nhanh trên Windows.
- `bin/bypass.js`, `bin/java_bridge.js`: Script Frida runtime hook.
- `config/server_config.example.json`: Mẫu cấu hình thư mục LDPlayer và cờ tự động thiết lập.

## Chuẩn bị công cụ nhị phân cục bộ

Các tệp nhị phân bên thứ ba không được lưu trong kho mã nguồn. Trước khi chạy hoặc đóng gói `.exe`, đặt các công cụ sau vào `server_device/bin/`:

- `adb.exe`, `AdbWinApi.dll`, `AdbWinUsbApi.dll` (Android SDK Platform-Tools)
- `ldconsole.exe`, `dnconsole.exe` (từ thư mục cài đặt LDPlayer)
- `frida-server-x86_64.xz` (từ bản phát hành chính thức của Frida tương ứng phiên bản `frida` trong `requirements.txt`)
- `7za.exe` (7-Zip CLI, tùy chọn để giải nén gói tài nguyên)

## Khởi chạy & đóng gói

```bash
# Chạy trực tiếp bằng Python
python server_device/server_device_app.py

# Đóng gói tệp thực thi độc lập (cần cài pyinstaller)
python server_device/build_exe.py
```

Khi dịch vụ hoạt động, kết nối từ ứng dụng chính bằng cách trỏ `device_server_url` về `http://<LAN_IP>:8765` (hoặc cấu hình trên tab **Hệ Thống & Thiết Bị**).
