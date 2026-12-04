#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod db;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::Write;
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;
use tao::{
    dpi::LogicalSize,
    event::{Event, WindowEvent},
    event_loop::{ControlFlow, EventLoopBuilder},
    window::WindowBuilder,
};
use wry::WebViewBuilder;

#[derive(Debug, Clone)]
enum UserEvent {
    IpcResponse {
        req_id: String,
        cmd: String,
        result: Value,
    },
    LogLine(String),
}

#[derive(Debug, Deserialize)]
struct IpcMessage {
    id: String,
    cmd: String,
    #[serde(default)]
    payload: Value,
}

#[derive(Debug, Serialize)]
struct SystemStatus {
    ok: bool,
    adb_online: bool,
    frida_online: bool,
    total_accounts: usize,
    active_sessions: usize,
    db_path: String,
}

fn find_workspace_root() -> PathBuf {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    if cwd.join("tiktok_flow.py").exists() {
        return cwd;
    }
    if let Some(parent) = cwd.parent() {
        if parent.join("tiktok_flow.py").exists() {
            return parent.to_path_buf();
        }
    }
    cwd
}

fn check_tcp(host: &str, port: u16) -> bool {
    let addr: SocketAddr = match format!("{}:{}", host, port).parse() {
        Ok(a) => a,
        Err(_) => return false,
    };
    TcpStream::connect_timeout(&addr, Duration::from_millis(600)).is_ok()
}

fn build_combined_html() -> String {
    let html = include_str!("ui/index.html");
    let css = include_str!("ui/style.css");
    let js = include_str!("ui/app.js");

    html.replace("/*__INLINE_CSS__*/", css)
        .replace("//__INLINE_JS__", js)
}

fn run_python_bridge(workspace: &Path, cmd: &str, payload: &Value) -> Value {
    let bridge_script = workspace.join("gui_bridge.py");
    let payload_str = serde_json::to_string(payload).unwrap_or_else(|_| "{}".to_string());

    let mut child = match Command::new("python")
        .current_dir(workspace)
        .arg(&bridge_script)
        .arg(cmd)
        .arg("--stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            return json!({
                "ok": false,
                "error": format!("Không thể khởi chạy python gui_bridge.py: {}", e)
            });
        }
    };

    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(payload_str.as_bytes());
    }

    match child.wait_with_output() {
        Ok(output) => {
            let stdout_str = String::from_utf8_lossy(&output.stdout).to_string();
            let stderr_str = String::from_utf8_lossy(&output.stderr).to_string();

            for line in stdout_str.lines().rev() {
                if let Some(json_part) = line.strip_prefix("__GUI_JSON__:") {
                    if let Ok(parsed) = serde_json::from_str::<Value>(json_part) {
                        return parsed;
                    }
                }
            }

            json!({
                "ok": output.status.success(),
                "logs": format!("{}\n{}", stdout_str, stderr_str),
                "error": if output.status.success() { Value::Null } else { json!(stderr_str) }
            })
        }
        Err(e) => json!({
            "ok": false,
            "error": format!("Lỗi khi chờ kết quả từ Python bridge: {}", e)
        }),
    }
}

fn main() -> wry::Result<()> {
    let workspace = find_workspace_root();
    let db_path = workspace.join("tiktok_accounts.db");
    let _ = db::init_db(&db_path);

    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();

    let window = WindowBuilder::new()
        .with_title("TikTok Android API & Affiliate Suite — Rust WebView2")
        .with_inner_size(LogicalSize::new(1360.0, 860.0))
        .with_min_inner_size(LogicalSize::new(1080.0, 700.0))
        .build(&event_loop)
        .unwrap();

    let html_content = build_combined_html();
    let workspace_for_ipc = workspace.clone();
    let proxy_for_ipc = proxy.clone();

    let webview = WebViewBuilder::new()
        .with_html(html_content)
        .with_ipc_handler(move |req| {
            let body = req.body();
            let parsed: IpcMessage = match serde_json::from_str(body) {
                Ok(m) => m,
                Err(e) => {
                    let _ = proxy_for_ipc.send_event(UserEvent::LogLine(format!(
                        "[IPC Error] Invalid JSON: {}",
                        e
                    )));
                    return;
                }
            };

            let req_id = parsed.id.clone();
            let cmd = parsed.cmd.clone();
            let payload = parsed.payload.clone();
            let ws = workspace_for_ipc.clone();
            let db_file = ws.join("tiktok_accounts.db");
            let evt_proxy = proxy_for_ipc.clone();

            thread::spawn(move || {
                let result = match cmd.as_str() {
                    "system_status" => {
                        let rows = db::list_accounts_native(&db_file).unwrap_or_default();
                        let active = rows.iter().filter(|r| !r.session_key.is_empty()).count();
                        let st = SystemStatus {
                            ok: true,
                            adb_online: check_tcp("127.0.0.1", 5555),
                            frida_online: check_tcp("127.0.0.1", 27043),
                            total_accounts: rows.len(),
                            active_sessions: active,
                            db_path: db_file.to_string_lossy().to_string(),
                        };
                        serde_json::to_value(st).unwrap_or_else(|_| json!({"ok": false}))
                    }
                    "db_list" => match db::list_accounts_native(&db_file) {
                        Ok(rows) => json!({
                            "ok": true,
                            "count": rows.len(),
                            "accounts": rows
                        }),
                        Err(e) => json!({
                            "ok": false,
                            "error": format!("Lỗi đọc SQLite: {}", e)
                        }),
                    },
                    "db_delete_fast" => {
                        let email = payload
                            .get("email")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        match db::delete_account_native(&db_file, email) {
                            Ok(_) => {
                                let rows = db::list_accounts_native(&db_file).unwrap_or_default();
                                json!({
                                    "ok": true,
                                    "email": email,
                                    "accounts": rows,
                                    "logs": format!("[+] Đã xóa tài khoản {} khỏi tiktok_accounts.db", email)
                                })
                            }
                            Err(e) => json!({"ok": false, "error": e.to_string()}),
                        }
                    }
                    "pick_video_file" => {
                        let picked = rfd::FileDialog::new()
                            .add_filter("MP4 Video", &["mp4", "mov", "mkv"])
                            .set_title("Chọn file Video đăng TikTok")
                            .pick_file();
                        match picked {
                            Some(p) => json!({"ok": true, "path": p.to_string_lossy().to_string()}),
                            None => json!({"ok": false, "cancelled": true}),
                        }
                    }
                    "pick_image_file" => {
                        let picked = rfd::FileDialog::new()
                            .add_filter("Image Files", &["jpg", "jpeg", "png", "webp"])
                            .set_title("Chọn ảnh Avatar TikTok")
                            .pick_file();
                        match picked {
                            Some(p) => json!({"ok": true, "path": p.to_string_lossy().to_string()}),
                            None => json!({"ok": false, "cancelled": true}),
                        }
                    }
                    _ => run_python_bridge(&ws, &cmd, &payload),
                };

                let _ = evt_proxy.send_event(UserEvent::IpcResponse {
                    req_id,
                    cmd,
                    result,
                });
            });
        })
        .build(&window)?;

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;

        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => *control_flow = ControlFlow::Exit,

            Event::UserEvent(UserEvent::IpcResponse {
                req_id,
                cmd,
                result,
            }) => {
                let msg = json!({
                    "id": req_id,
                    "cmd": cmd,
                    "result": result,
                });
                if let Ok(serialized) = serde_json::to_string(&msg) {
                    let js = format!("window.__onRustIpcResponse({});", serialized);
                    let _ = webview.evaluate_script(&js);
                }
            }

            Event::UserEvent(UserEvent::LogLine(line)) => {
                if let Ok(serialized) = serde_json::to_string(&line) {
                    let js = format!("window.appendConsoleLog({});", serialized);
                    let _ = webview.evaluate_script(&js);
                }
            }
            _ => (),
        }
    });
}

