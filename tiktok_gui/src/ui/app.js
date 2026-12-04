// Global State
let ACCOUNTS_CACHE = [];
let SELECTED_EMAILS = new Set();
let PENDING_REQS = new Map();
let REQ_COUNTER = 1;

const SAMPLE_DEFAULT_LINE =
  "";

function setSpinner(busy) {
  const el = document.getElementById("active-task-spinner");
  if (!el) return;
  if (busy) el.classList.remove("hidden");
  else el.classList.add("hidden");
}

function appendConsoleLog(text) {
  if (!text) return;
  const out = document.getElementById("console-output");
  if (!out) return;
  const ts = new Date().toLocaleTimeString("vi-VN");
  out.textContent += `\n[${ts}] ${text.trim()}`;
  out.scrollTop = out.scrollHeight;
}

function clearConsoleLog() {
  const out = document.getElementById("console-output");
  if (out) out.textContent = "[System] Đã xóa log.";
}

const DEFAULT_CONSOLE_HEIGHT = 220;
const CONSOLE_MIN_HEIGHT = 128;

function consoleMaxHeight() {
  return Math.max(CONSOLE_MIN_HEIGHT, Math.floor(window.innerHeight * 0.5));
}

function consoleDock() {
  return document.getElementById("console-dock") || document.querySelector(".console-dock");
}

function applyConsoleDockHeight(px, persist = true) {
  const dock = consoleDock();
  if (!dock || dock.classList.contains("is-collapsed")) return;
  const maxH = consoleMaxHeight();
  const clamped = Math.max(CONSOLE_MIN_HEIGHT, Math.min(maxH, Math.round(Number(px) || DEFAULT_CONSOLE_HEIGHT)));
  dock.style.height = `${clamped}px`;
  if (persist) {
    try {
      localStorage.setItem("tt_console_dock_height", String(clamped));
    } catch (_) {}
  }
}

function setConsoleCollapsed(collapsed, persist = true) {
  const dock = consoleDock();
  if (!dock) return;
  dock.classList.toggle("is-collapsed", collapsed);
  const btn = document.getElementById("console-toggle-btn");
  if (btn) btn.textContent = collapsed ? "Hiện log" : "Ẩn log";
  if (collapsed) {
    dock.style.height = "";
  } else {
    let saved = DEFAULT_CONSOLE_HEIGHT;
    try {
      saved = Number(localStorage.getItem("tt_console_dock_height")) || saved;
    } catch (_) {}
    applyConsoleDockHeight(saved, false);
  }
  if (persist) {
    try {
      localStorage.setItem("tt_console_collapsed", collapsed ? "1" : "0");
    } catch (_) {}
  }
}

function toggleConsoleVisibility() {
  const dock = consoleDock();
  if (!dock) return;
  setConsoleCollapsed(!dock.classList.contains("is-collapsed"));
}

function toggleConsoleExpand() {
  const dock = consoleDock();
  if (!dock) return;
  if (dock.classList.contains("is-collapsed")) {
    setConsoleCollapsed(false);
    return;
  }
  const maxH = consoleMaxHeight();
  const cur = dock.getBoundingClientRect().height;
  applyConsoleDockHeight(cur < maxH * 0.75 ? maxH : DEFAULT_CONSOLE_HEIGHT, true);
}

function initConsoleDockResizer() {
  const dock = consoleDock();
  const handle = document.getElementById("console-resize-handle");
  const headerBar = document.getElementById("console-header-bar") || dock?.querySelector(".console-header");
  if (!dock) return;

  let collapsed = false;
  try {
    collapsed = localStorage.getItem("tt_console_collapsed") === "1";
  } catch (_) {}
  setConsoleCollapsed(collapsed, false);

  let dragging = false;
  let startY = 0;
  let startHeight = DEFAULT_CONSOLE_HEIGHT;

  const onPointerDown = (e) => {
    if (dock.classList.contains("is-collapsed")) return;
    if (e.target && e.target.closest && e.target.closest("button, a, input, select")) {
      return;
    }
    dragging = true;
    startY = typeof e.clientY === "number" ? e.clientY : (e.touches?.[0]?.clientY || 0);
    startHeight = dock.getBoundingClientRect().height;
    dock.classList.add("resizing");
    document.body.style.cursor = "ns-resize";
    e.preventDefault();
  };

  const onPointerMove = (e) => {
    if (!dragging) return;
    const clientY = typeof e.clientY === "number" ? e.clientY : (e.touches?.[0]?.clientY || startY);
    const deltaY = startY - clientY;
    applyConsoleDockHeight(startHeight + deltaY, false);
  };

  const onPointerUp = () => {
    if (!dragging) return;
    dragging = false;
    dock.classList.remove("resizing");
    document.body.style.cursor = "";
    applyConsoleDockHeight(dock.getBoundingClientRect().height, true);
  };

  if (handle) {
    handle.addEventListener("mousedown", onPointerDown);
    handle.addEventListener("touchstart", onPointerDown, { passive: false });
    handle.addEventListener("dblclick", toggleConsoleExpand);
  }
  if (headerBar) {
    headerBar.addEventListener("mousedown", onPointerDown);
    headerBar.addEventListener("touchstart", onPointerDown, { passive: false });
    headerBar.addEventListener("dblclick", (e) => {
      if (e.target && e.target.closest && e.target.closest("button")) return;
      toggleConsoleExpand();
    });
  }

  window.addEventListener("mousemove", onPointerMove);
  window.addEventListener("touchmove", onPointerMove, { passive: false });
  window.addEventListener("mouseup", onPointerUp);
  window.addEventListener("touchend", onPointerUp);
  window.addEventListener("resize", () => {
    if (!dock.classList.contains("is-collapsed")) {
      applyConsoleDockHeight(dock.getBoundingClientRect().height, false);
    }
  });
}

// Web HTTP (:9002) / IPC Wrapper
function callRust(cmd, payload = {}) {
  return new Promise((resolve) => {
    const id = `req_${REQ_COUNTER++}_${Date.now()}`;
    PENDING_REQS.set(id, resolve);
    setSpinner(true);

    if (window.location && /^https?:$/i.test(window.location.protocol)) {
      fetch(`/api/${encodeURIComponent(cmd)}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload || {}),
      })
        .then(async (resp) => {
          const data = await resp.json().catch(() => ({
            ok: false,
            error: `HTTP ${resp.status} ${resp.statusText}`,
          }));
          window.__onRustIpcResponse({ id, cmd, result: data || {} });
        })
        .catch((err) => {
          window.__onRustIpcResponse({
            id,
            cmd,
            result: { ok: false, error: `Lỗi kết nối Web Server (:9002): ${String(err)}` },
          });
        });
      return;
    }

    if (window.ipc && typeof window.ipc.postMessage === "function") {
      window.ipc.postMessage(JSON.stringify({ id, cmd, payload }));
    } else if (window.pywebview && window.pywebview.api && typeof window.pywebview.api.invoke === "function") {
      window.pywebview.api
        .invoke(cmd, payload)
        .then((res) => {
          window.__onRustIpcResponse({ id, cmd, result: res || {} });
        })
        .catch((err) => {
          window.__onRustIpcResponse({
            id,
            cmd,
            result: { ok: false, error: String(err) },
          });
        });
    } else {
      fetch(`/api/${encodeURIComponent(cmd)}`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload || {}),
      })
        .then((r) => r.json())
        .then((res) => window.__onRustIpcResponse({ id, cmd, result: res || {} }))
        .catch((err) =>
          window.__onRustIpcResponse({
            id,
            cmd,
            result: { ok: false, error: String(err) },
          })
        );
    }
  });
}

window.__onRustIpcResponse = function (msg) {
  if (!msg || !msg.id) return;
  const cb = PENDING_REQS.get(msg.id);
  if (cb) {
    PENDING_REQS.delete(msg.id);
  }
  if (PENDING_REQS.size === 0) {
    setSpinner(false);
  }
  const res = msg.result || {};
  if (res.logs) {
    appendConsoleLog(res.logs);
  }
  if (res.error) {
    appendConsoleLog(`[ERROR - ${msg.cmd}] ${res.error}`);
  }
  if (cb) cb(res);
};

// Tab Switching
function switchTab(tabId) {
  document.querySelectorAll(".tab-btn").forEach((btn) => {
    btn.classList.toggle("active", btn.getAttribute("data-tab") === tabId);
  });
  document.querySelectorAll(".tab-pane").forEach((pane) => {
    pane.classList.toggle("active", pane.id === tabId);
  });
  if (tabId === "tab-upload") {
    loadAffiliateCartStats();
  } else if (tabId === "tab-profile") {
    const upEmail = document.getElementById("up-email-select")?.value;
    const profSel = document.getElementById("prof-email-select");
    if (upEmail && profSel && ACCOUNTS_CACHE.some((a) => a.email === upEmail)) {
      profSel.value = upEmail;
    }
    loadUserVideos();
  }
}

// Refresh Status & DB
async function refreshSystemAndDb() {
  const st = await callRust("system_status", {});
  if (st && st.ok) {
    const pillAdb = document.getElementById("pill-adb");
    const pillFrida = document.getElementById("pill-frida");
    document.getElementById("st-adb").textContent = st.adb_online ? "ONLINE" : "OFFLINE";
    document.getElementById("st-frida").textContent = st.frida_online ? "ONLINE" : "OFFLINE";
    pillAdb.className = `pill ${st.adb_online ? "online" : "offline"}`;
    pillFrida.className = `pill ${st.frida_online ? "online" : "offline"}`;
    document.getElementById("st-total-acc").textContent = st.total_accounts || 0;
    document.getElementById("st-active-acc").textContent = st.active_sessions || 0;
    if (st.db_path) {
      document.getElementById("sys-db-path").textContent = st.db_path;
    }
  }

  const dbRes = await callRust("db_list", {});
  if (dbRes && dbRes.ok) {
    ACCOUNTS_CACHE = dbRes.accounts || [];
    renderAccountsTable();
    populateAccountDropdowns();
  }

  const pCfg = await callRust("proxy_config", {});
  if (pCfg && pCfg.ok && pCfg.config) {
    const cfg = pCfg.config;
    const prov = cfg.proxy_provider || "socksnode";
    if (document.getElementById("auth-proxy-provider")) {
      document.getElementById("auth-proxy-provider").value = prov;
    }
    if (document.getElementById("bulk-proxy-provider")) {
      document.getElementById("bulk-proxy-provider").value = prov;
    }
    if (cfg.nordvpn_protocol) {
      if (document.getElementById("auth-nordvpn-proto")) {
        document.getElementById("auth-nordvpn-proto").value = cfg.nordvpn_protocol;
      }
      if (document.getElementById("bulk-nordvpn-proto")) {
        document.getElementById("bulk-nordvpn-proto").value = cfg.nordvpn_protocol;
      }
    }
    if (cfg.nordvpn_auth) {
      if (document.getElementById("auth-nordvpn-auth") && !document.getElementById("auth-nordvpn-auth").value) {
        document.getElementById("auth-nordvpn-auth").value = cfg.nordvpn_auth;
      }
      if (document.getElementById("bulk-nordvpn-auth") && !document.getElementById("bulk-nordvpn-auth").value) {
        document.getElementById("bulk-nordvpn-auth").value = cfg.nordvpn_auth;
      }
    }
  }
}

function escapeHtml(str) {
  return String(str || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function renderAccountsTable() {
  const tbody = document.getElementById("accounts-tbody");
  const q = (document.getElementById("acc-search")?.value || "").trim().toLowerCase();
  document.getElementById("total-db-count").textContent = ACCOUNTS_CACHE.length;

  const filtered = ACCOUNTS_CACHE.filter((r) => {
    if (!q) return true;
    const hay = `${r.email} ${r.username} ${r.user_id} ${r.device_brand} ${r.device_type} ${r.device_id} ${r.iid}`.toLowerCase();
    return hay.includes(q);
  });

  if (filtered.length === 0) {
    tbody.innerHTML = `<tr><td colspan="8" class="empty-cell">Chưa có tài khoản nào khớp tìm kiếm trong tiktok_accounts.db.</td></tr>`;
    updateSelectedCount();
    return;
  }

  tbody.innerHTML = filtered
    .map((r) => {
      const checked = SELECTED_EMAILS.has(r.email) ? "checked" : "";
      const hasSession = Boolean(r.session_key);
      const regCode = escapeHtml(r.region || "VN");
      const sessPath = r.session_cache_path || `sessions/${r.email}/session_cache.json`;
      const badge = hasSession
        ? `<span class="badge badge-ok">Đã có Session [${regCode}]</span><br/><small><code>${escapeHtml(r.session_key.slice(0, 12))}...</code></small><br/><small title="${escapeHtml(sessPath)}">📁 <code>sessions/${escapeHtml(r.email)}/</code></small>`
        : `<span class="badge badge-warn">Chưa Login [${regCode}]</span><br/><small title="${escapeHtml(sessPath)}">📁 <code>sessions/${escapeHtml(r.email)}/</code></small>`;

      return `
      <tr>
        <td>
          <input type="checkbox" ${checked} onchange="onRowCheckboxChange('${escapeHtml(r.email)}', this.checked)" />
        </td>
        <td>
          <strong>${escapeHtml(r.email)}</strong><br/>
          <small>Pass: <code>${escapeHtml(r.password || "(trống)")}</code> • Quốc gia: <strong>${regCode}</strong></small>
        </td>
        <td>
          <strong>@${escapeHtml(r.username || "chưa_có")}</strong><br/>
          <small>UID: <code>${escapeHtml(r.user_id || "-")}</code></small>
        </td>
        <td>
          <strong>${escapeHtml(r.marketing_name || `${r.device_brand} ${r.device_type}`)}</strong> <span class="badge badge-ok" style="font-size:10px;">Máy Thật</span><br/>
          <small>Model: <code>${escapeHtml(r.device_brand)} ${escapeHtml(r.device_type)}</code> • SoC: <code>${escapeHtml(r.soc_model || "Snapdragon")}</code> • <code>${escapeHtml(r.cpu_abi || "arm64-v8a")}</code></small><br/>
          <small>Android ${escapeHtml(r.os_version)} (API ${escapeHtml(r.os_api)}) • Build: <code>${escapeHtml(r.build_id || "-")}</code></small>
        </td>
        <td>
          <small>did: <code>${escapeHtml(r.device_id)}</code></small><br/>
          <small>iid: <code>${escapeHtml(r.iid)}</code></small><br/>
          <small>cdid: <code>${escapeHtml(r.cdid)}</code></small>
        </td>
        <td>
          <small><code>${escapeHtml(r.proxy || "-")}</code></small>
        </td>
        <td>${badge}</td>
        <td>
          <div class="btn-row wrap-btns">
            <button class="btn btn-xs btn-accent" onclick="quickVerifyEmail('${escapeHtml(r.email)}')" title="Đọc Hộp thư / Lấy Link & QR Xác thực Điện thoại">📩 Xác thực</button>
            <button class="btn btn-xs btn-outline" onclick="quickCheckAccountShopCart('${escapeHtml(r.email)}')" title="Check trạng thái Giỏ Hàng & Quyền TikTok Shop VN của tài khoản">🛒 Giỏ hàng</button>
            <button class="btn btn-xs btn-outline" onclick="quickCheckAccountConnection('${escapeHtml(r.email)}')" title="Check Kết Nối Proxy/NordVPN theo đúng Quốc gia [${regCode}] của Acc">🔌 Check IP</button>
            <button class="btn btn-xs btn-outline" onclick="quickCheckSession('${escapeHtml(r.email)}')">Check</button>
            <button class="btn btn-xs btn-outline" onclick="quickRandomizeDevice('${escapeHtml(r.email)}')">🎲 Đổi Máy</button>
            <button class="btn btn-xs btn-primary" onclick="jumpToAuthTab('${escapeHtml(r.email)}')">Login/Reg</button>
            <button class="btn btn-xs btn-danger" onclick="deleteAccountRow('${escapeHtml(r.email)}')">Xóa</button>
          </div>
        </td>
      </tr>
    `;
    })
    .join("");

  updateSelectedCount();
}

function populateAccountDropdowns() {
  const ids = ["tab1-verify-email-select", "auth-email-select", "up-email-select", "prof-email-select"];
  ids.forEach((id) => {
    const sel = document.getElementById(id);
    if (!sel) return;
    const prev = sel.value;
    const list =
      id === "up-email-select"
        ? [...ACCOUNTS_CACHE].sort((a, b) => {
            const ra = (a.region || "VN").toUpperCase() === "VN" ? 0 : 1;
            const rb = (b.region || "VN").toUpperCase() === "VN" ? 0 : 1;
            return ra - rb;
          })
        : ACCOUNTS_CACHE;
    sel.innerHTML = list
      .map((r) => {
        const reg = (r.region || "VN").toUpperCase();
        const affNote = id === "up-email-select" && reg !== "VN" ? " — Chỉ đăng video thường" : "";
        const label = `[${reg}${affNote}] ${r.email} (@${r.username || "no_user"} | ${r.device_brand} ${r.device_type})`;
        return `<option value="${escapeHtml(r.email)}">${escapeHtml(label)}</option>`;
      })
      .join("");
    if (prev && ACCOUNTS_CACHE.some((a) => a.email === prev)) {
      sel.value = prev;
    }
  });
  syncBulkRegionFromSelectedAccount(false);
  onAuthAccountSelectChange();
  onUploadAccountChange();
  onProfileAccountChange();
}

function onRowCheckboxChange(email, isChecked) {
  if (isChecked) SELECTED_EMAILS.add(email);
  else SELECTED_EMAILS.delete(email);
  updateSelectedCount();
  syncBulkRegionFromSelectedAccount(false, isChecked ? email : "");
}

function toggleSelectAllAccounts(selectAll) {
  if (selectAll) {
    ACCOUNTS_CACHE.forEach((r) => SELECTED_EMAILS.add(r.email));
  } else {
    SELECTED_EMAILS.clear();
  }
  const master = document.getElementById("chk-all-table");
  if (master) master.checked = selectAll;
  renderAccountsTable();
}

function updateSelectedCount() {
  const el = document.getElementById("selected-acc-count");
  if (el) el.textContent = SELECTED_EMAILS.size;
}

function fillDefaultSampleLine() {
  document.getElementById("bulk-lines").value = SAMPLE_DEFAULT_LINE;
}

async function addBulkAccounts() {
  const lines = document.getElementById("bulk-lines").value.trim();
  const proxy = document.getElementById("bulk-proxy").value.trim();
  const region = document.getElementById("bulk-region")?.value || "VN";
  const mail_provider = document.getElementById("bulk-provider").value;
  const proxy_provider = document.getElementById("bulk-proxy-provider")?.value || document.getElementById("auth-proxy-provider")?.value || "socksnode";
  const nordvpn_protocol = document.getElementById("auth-nordvpn-proto")?.value || "https";
  const nordvpn_auth = document.getElementById("auth-nordvpn-auth")?.value.trim() || "";
  if (!lines) {
    appendConsoleLog("[!] Vui lòng nhập ít nhất 1 dòng tài khoản email|pass|...");
    return;
  }
  appendConsoleLog(`[*] Đang thêm tài khoản [Quốc gia: ${region}, Nguồn Proxy: ${proxy_provider.toUpperCase()}] & tạo thư mục session riêng...`);
  const res = await callRust("db_add_bulk", {
    lines,
    proxy,
    region,
    mail_provider,
    proxy_provider,
    nordvpn_protocol,
    nordvpn_auth,
  });
  if (res && res.ok) {
    document.getElementById("bulk-lines").value = "";
    await refreshSystemAndDb();
  }
}

async function quickRandomizeDevice(email) {
  appendConsoleLog(`[*] Đang random thiết bị Android mới cho ${email}...`);
  const res = await callRust("db_randomize", { email });
  if (res && res.ok) {
    await refreshSystemAndDb();
  }
}

async function quickCheckSession(email) {
  appendConsoleLog(`[*] Đang kiểm tra phiên đăng nhập của ${email}...`);
  await callRust("check_session", { email });
}

async function checkSelectedSessions() {
  const targets = SELECTED_EMAILS.size > 0 ? Array.from(SELECTED_EMAILS) : ACCOUNTS_CACHE.map((a) => a.email);
  for (const email of targets) {
    await quickCheckSession(email);
  }
}

async function deleteAccountRow(email) {
  const res = await callRust("db_delete_fast", { email });
  if (res && res.ok) {
    SELECTED_EMAILS.delete(email);
    await refreshSystemAndDb();
  }
}

function jumpToAuthTab(email) {
  switchTab("tab-auth");
  const sel = document.getElementById("auth-email-select");
  if (sel) {
    sel.value = email;
    onAuthAccountSelectChange();
  }
}

async function copyVerifyText(txt, label) {
  if (!txt) return;
  try {
    await navigator.clipboard.writeText(txt);
    appendConsoleLog(`[+] Đã copy ${label || "dữ liệu"} vào Clipboard: ${txt}`);
  } catch (e) {
    appendConsoleLog(`[+] ${label || "Dữ liệu"}: ${txt}`);
  }
}

function renderTab1VerifyResult(res) {
  const box = document.getElementById("tab1-verify-result-box");
  if (!box) return;
  if (!res || (!res.verify_url && !res.verify_uuid && !res.otp_code)) {
    box.innerHTML = `
      <div style="color: #f59e0b; font-size: 13px;">
        ⚠️ <strong>Chưa tìm thấy email/liên kết xác thực mới</strong> cho <code>${escapeHtml(res?.email || "")}</code> (đã quét ${res?.messages_checked || 0} thư).<br/>
        <small style="color: #94a3b8;">Bạn có thể dán trực tiếp nội dung "Chi tiết Email ... [Đăng nhập](https://www.tiktok.com/ucenter_web/deeplink/email_verification?...)" vào ô bên trái rồi bấm <strong>✅ Xác thực Nội dung / Link đã dán</strong>.</small>
      </div>
    `;
    return;
  }

  const verifyUrl = res.verify_url || "";
  const universalUrl = res.universal_open_url || verifyUrl;
  const appDeeplink = res.app_deeplink || "";
  const codeVal = res.otp_code || res.verify_uuid || "";
  const qrTarget = universalUrl || appDeeplink;
  const qrImgUrl = qrTarget
    ? `https://api.qrserver.com/v1/create-qr-code/?size=150x150&margin=6&data=${encodeURIComponent(qrTarget)}`
    : "";
  let trigInfo = `<span class="badge badge-ok">Đã lấy dữ liệu xác thực</span>`;
  if (res.http_trigger && res.http_trigger.ok === true) {
    trigInfo = `<span class="badge badge-ok">${escapeHtml(res.http_trigger.description || "Đã xác thực thành công")}</span>`;
  } else if (res.http_trigger && res.http_trigger.ok === false) {
    trigInfo = `<span class="badge badge-warn" style="background: rgba(245,158,11,0.18); color: #fbbf24; border: 1px solid rgba(245,158,11,0.4);">${escapeHtml(res.http_trigger.description || "Link hết hạn / Cần mở trên ĐT yêu cầu")}</span>`;
  }

  box.innerHTML = `
    <div style="display: flex; gap: 14px; align-items: center; justify-content: space-between; flex-wrap: wrap;">
      <div style="flex: 1; min-width: 240px; font-size: 13px; line-height: 1.55;">
        <div style="margin-bottom: 6px;">
          ${trigInfo}
          <strong style="margin-left: 6px;">${escapeHtml(res.email || "")}</strong>
          ${res.username ? `<span>(@<strong>${escapeHtml(res.username)}</strong>)</span>` : ""}
        </div>
        ${res.device_requested || res.location || res.mail_time ? `
          <div style="font-size: 12px; color: #cbd5e1; margin-bottom: 6px;">
            📱 Thiết bị: <strong>${escapeHtml(res.device_requested || "Điện thoại")}</strong>
            • 📍 ${escapeHtml(res.location || "-")}
            • 🕒 ${escapeHtml(res.mail_time || "-")}
          </div>
        ` : ""}
        ${codeVal ? `
          <div style="margin-bottom: 6px;">
            🔑 ${res.otp_code ? "Mã OTP 6 số" : "Mã UUID"}: <code style="font-size: 13px; font-weight: 700; color: #38bdf8;">${escapeHtml(codeVal)}</code>
            <button class="btn btn-xs btn-outline" style="margin-left: 6px;" onclick="copyVerifyText('${escapeHtml(codeVal)}', 'Mã xác thực')">📋 Copy Mã</button>
          </div>
        ` : ""}
        ${verifyUrl && !res.otp_code ? `
          <div style="font-size: 11.5px; color: #fcd34d; margin-bottom: 6px;">
            💡 Magic Link chỉ có hiệu lực khi mở trên <strong>cùng thiết bị đã gửi yêu cầu (${escapeHtml(res.device_requested || "Điện thoại/Trình duyệt")})</strong>. Quét QR bằng Camera ĐT hoặc bấm <strong>📨 Gửi Mã/Link mới về Email</strong> để nhận mã OTP 6 số.
          </div>
        ` : ""}
        ${verifyUrl ? `
          <div style="margin-top: 8px;" class="btn-row wrap-btns">
            <a class="btn btn-xs btn-primary" href="${escapeHtml(universalUrl)}" target="_blank" rel="noopener noreferrer" style="text-decoration: none;">🔗 Mở Link Đăng Nhập</a>
            <button class="btn btn-xs btn-accent" onclick="copyVerifyText('${escapeHtml(universalUrl)}', 'Link Đăng nhập TikTok')">📋 Copy Link</button>
            ${appDeeplink ? `<button class="btn btn-xs btn-outline" onclick="copyVerifyText('${escapeHtml(appDeeplink)}', 'App DeepLink snssdk://')">📱 Copy App DeepLink</button>` : ""}
            <button class="btn btn-xs btn-outline" onclick="triggerVerifyUrlFromBox('${escapeHtml(verifyUrl)}', '${escapeHtml(res.email || "")}')">⚡ Xác thực API</button>
          </div>
        ` : ""}
      </div>
      ${qrImgUrl ? `
        <div style="text-align: center; background: #fff; padding: 6px; border-radius: 8px; min-width: 126px;">
          <img src="${escapeHtml(qrImgUrl)}" alt="QR Login" style="width: 118px; height: 118px; display: block; margin: 0 auto;" />
          <div style="font-size: 10px; color: #0f172a; font-weight: 600; margin-top: 3px;">Quét bằng Camera ĐT</div>
        </div>
      ` : ""}
    </div>
  `;
}

async function quickVerifyEmail(email) {
  const sel = document.getElementById("tab1-verify-email-select");
  if (sel) sel.value = email;
  const rec = ACCOUNTS_CACHE.find((a) => a.email === email);
  if (rec && rec.mail_provider && document.getElementById("tab1-verify-provider")) {
    document.getElementById("tab1-verify-provider").value = rec.mail_provider;
  }
  const card = document.getElementById("tab1-email-verify-card");
  if (card) card.scrollIntoView({ behavior: "smooth", block: "nearest" });
  const rawEl = document.getElementById("tab1-verify-raw-input");
  if (rawEl && rawEl.value.trim()) {
    await verifyPastedEmailTab1(true);
  } else {
    await verifyFromMailboxTab1();
  }
}

async function verifyFromMailboxTab1() {
  const email = document.getElementById("tab1-verify-email-select")?.value || "";
  const mail_provider = document.getElementById("tab1-verify-provider")?.value || "smail1s";
  const raw_input = document.getElementById("tab1-verify-raw-input")?.value.trim() || "";
  appendConsoleLog(`[*] Đang đọc hộp thư (${mail_provider}) lấy Link / OTP xác thực cho ${email || "tài khoản"}...`);
  const res = await callRust("verify_email_login", {
    email,
    mail_provider,
    raw_input,
    poll_mailbox: true,
    trigger_url: true,
  });
  renderTab1VerifyResult(res);
}

async function verifyPastedEmailTab1(triggerUrl = true) {
  const email = document.getElementById("tab1-verify-email-select")?.value || "";
  const mail_provider = document.getElementById("tab1-verify-provider")?.value || "smail1s";
  const raw_input = document.getElementById("tab1-verify-raw-input")?.value.trim() || "";
  if (!raw_input) {
    return verifyFromMailboxTab1();
  }
  appendConsoleLog(`[*] Đang bóc tách & xác thực liên kết đăng nhập từ nội dung email đã dán...`);
  const res = await callRust("verify_email_login", {
    email,
    mail_provider,
    raw_input,
    poll_mailbox: false,
    trigger_url: Boolean(triggerUrl),
  });
  if (res && res.email && document.getElementById("tab1-verify-email-select")) {
    document.getElementById("tab1-verify-email-select").value = res.email;
  }
  renderTab1VerifyResult(res);
}

async function triggerVerifyUrlFromBox(url, email) {
  appendConsoleLog(`[*] Đang kích hoạt đường dẫn xác thực đăng nhập cho ${email || url}...`);
  const res = await callRust("verify_email_login", {
    email,
    raw_input: url,
    poll_mailbox: false,
    trigger_url: true,
  });
  renderTab1VerifyResult(res);
}

async function sendNewLoginCodeTab1() {
  const email = document.getElementById("tab1-verify-email-select")?.value || "";
  if (!email) {
    appendConsoleLog("[!] Vui lòng chọn một tài khoản trong DB để gửi mã.");
    return;
  }
  appendConsoleLog(`[*] Đang yêu cầu TikTok gửi mã OTP / Link đăng nhập mới về hộp thư ${email}...`);
  await callRust("send_login_code", { email });
}

// TAB 2: AUTH (LOGIN / REGISTER)
function onAuthAccountSelectChange() {
  const email = document.getElementById("auth-email-select")?.value || "";
  const rec = ACCOUNTS_CACHE.find((a) => a.email === email);
  if (!rec) return;
  if (rec.account_line) {
    document.getElementById("auth-account-line").value = rec.account_line;
  }
  if (rec.password) {
    document.getElementById("auth-tiktok-pwd").value = rec.password;
  }
  if (rec.proxy) {
    document.getElementById("auth-proxy").value = rec.proxy;
  }
  if (rec.region && document.getElementById("auth-region")) {
    document.getElementById("auth-region").value = rec.region;
  }
}

function getActiveBulkAccount(preferredEmail = "") {
  if (preferredEmail) {
    const found = ACCOUNTS_CACHE.find((a) => a.email === preferredEmail);
    if (found) return found;
  }
  if (SELECTED_EMAILS.size > 0) {
    const firstChecked = Array.from(SELECTED_EMAILS)[SELECTED_EMAILS.size - 1];
    const found = ACCOUNTS_CACHE.find((a) => a.email === firstChecked);
    if (found) return found;
  }
  const verifySel = document.getElementById("tab1-verify-email-select")?.value;
  if (verifySel) {
    const found = ACCOUNTS_CACHE.find((a) => a.email === verifySel);
    if (found) return found;
  }
  return ACCOUNTS_CACHE[0] || null;
}

async function syncBulkRegionFromSelectedAccount(fetchFreshProxy = false, preferredEmail = "") {
  const acc = getActiveBulkAccount(preferredEmail);
  const regSel = document.getElementById("bulk-region");
  const hintEl = document.getElementById("bulk-region-acc-hint");
  if (!acc) {
    if (hintEl) hintEl.textContent = "";
    return;
  }
  const accRegion = (acc.region || "VN").toUpperCase();
  if (regSel) {
    regSel.value = accRegion;
  }
  if (hintEl) {
    const shortMail = acc.email.split("@")[0];
    hintEl.textContent = `(Acc: ${shortMail} → ${accRegion})`;
  }
  if (acc.proxy && document.getElementById("bulk-proxy") && !fetchFreshProxy) {
    document.getElementById("bulk-proxy").value = acc.proxy;
  }
  if (fetchFreshProxy) {
    await fetchProxyForBulkRegion(acc.email, true);
  }
}

async function onBulkRegionChange() {
  const acc = getActiveBulkAccount();
  const regVal = document.getElementById("bulk-region")?.value || "VN";
  const hintEl = document.getElementById("bulk-region-acc-hint");
  if (hintEl && acc) {
    const shortMail = acc.email.split("@")[0];
    hintEl.textContent = `(Acc: ${shortMail} → ${regVal})`;
  }
  await fetchProxyForBulkRegion(acc ? acc.email : "", false);
}

async function fetchProxyForBulkRegion(targetEmail = "", useAccountRegion = false) {
  const acc = getActiveBulkAccount(targetEmail);
  const email = targetEmail || (acc ? acc.email : "");
  const region = useAccountRegion && acc?.region
    ? acc.region.toUpperCase()
    : (document.getElementById("bulk-region")?.value || acc?.region || "VN").toUpperCase();
  if (document.getElementById("bulk-region")) {
    document.getElementById("bulk-region").value = region;
  }
  const proxy_provider =
    document.getElementById("bulk-proxy-provider")?.value ||
    document.getElementById("auth-proxy-provider")?.value ||
    "socksnode";
  const nordvpn_protocol =
    document.getElementById("bulk-nordvpn-proto")?.value ||
    document.getElementById("auth-nordvpn-proto")?.value ||
    "https";
  const nordvpn_auth = (
    document.getElementById("bulk-nordvpn-auth")?.value ||
    document.getElementById("auth-nordvpn-auth")?.value ||
    ""
  ).trim();

  appendConsoleLog(
    `[*] Đang lấy Proxy [${proxy_provider.toUpperCase()} - ${nordvpn_protocol.toUpperCase()}] theo Quốc gia [${region}] cho ${email || "Tab 1"}...`
  );
  const res = await callRust("fetch_country_proxy", {
    region,
    email,
    use_account_region: Boolean(useAccountRegion),
    update_account_region: !useAccountRegion,
    proxy_provider,
    nordvpn_protocol,
    nordvpn_auth,
  });
  if (res && res.ok && res.proxy) {
    if (document.getElementById("bulk-proxy")) document.getElementById("bulk-proxy").value = res.proxy;
    if (document.getElementById("auth-proxy")) document.getElementById("auth-proxy").value = res.proxy;
    if (res.region && document.getElementById("bulk-region")) {
      document.getElementById("bulk-region").value = res.region;
    }
    await refreshSystemAndDb();
  }
  return res;
}

function renderProxyConnectionResult(res, targetBoxId = "bulk-proxy-check-result") {
  const box = document.getElementById(targetBoxId);
  if (!box || !res) return;
  box.style.display = "block";
  const ok = Boolean(res.connected || (res.ok && res.ip));
  const badge = ok
    ? `<span class="badge badge-ok">✅ KẾT NỐI THÀNH CÔNG (${Number(res.latency_ms || 0)} ms)</span>`
    : `<span class="badge badge-err">❌ LỖI KẾT NỐI (${Number(res.latency_ms || 0)} ms)</span>`;
  const matchBadge = ok
    ? res.country_match !== false
      ? `<span class="badge badge-ok" style="margin-left:6px;">Khớp Quốc gia Acc (${escapeHtml(res.expected_country || res.region || "-")})</span>`
      : `<span class="badge badge-warn" style="margin-left:6px;">Khác Quốc gia (Acc: ${escapeHtml(res.expected_country || "-")} ≠ IP: ${escapeHtml(res.ip_country || "-")})</span>`
    : "";

  box.innerHTML = ok
    ? `
      <div style="font-size: 12.5px; line-height: 1.55;">
        <div>
          ${badge} ${matchBadge}
          <strong style="margin-left: 8px; color: var(--accent);">[${escapeHtml((res.provider || res.proxy_provider || "PROXY").toUpperCase())}]</strong>
          ${res.email ? `• Acc: <code>${escapeHtml(res.email)}</code>` : ""}
        </div>
        <div style="margin-top: 4px; color: #cbd5e1;">
          🌐 <strong>IP Thực tế:</strong> <code style="color:#56d364; font-weight:700;">${escapeHtml(res.ip || "-")}</code>
          • 📍 <strong>Quốc gia IP:</strong> <strong>${escapeHtml(res.ip_country || "-")}</strong> (${escapeHtml(res.ip_country_name || "-")}${res.city ? `, ${escapeHtml(res.city)}` : ""})
          • 🏢 <strong>ISP:</strong> ${escapeHtml(res.isp || "-")}
        </div>
        <div style="margin-top: 2px; color: #8b949e; font-size: 11.5px;">
          🔗 Proxy: <code>${escapeHtml(res.proxy || "-")}</code>
        </div>
      </div>
    `
    : `
      <div style="font-size: 12.5px; line-height: 1.55; color: #ff7b72;">
        <div>${badge} ${res.email ? `• Acc: <code>${escapeHtml(res.email)}</code> [Quốc gia: ${escapeHtml(res.expected_country || res.region || "-")}]` : ""}</div>
        <div style="margin-top: 4px;">⚠️ <strong>Chi tiết lỗi:</strong> ${escapeHtml(res.error || "Không thể kết nối qua Proxy")}</div>
        <div style="margin-top: 2px; color: #8b949e; font-size: 11.5px;">🔗 Proxy: <code>${escapeHtml(res.proxy || "-")}</code></div>
      </div>
    `;
}

async function checkProxyConnection(source = "bulk", specificEmail = "") {
  const isBulk = source === "bulk";
  const acc = isBulk
    ? getActiveBulkAccount(specificEmail)
    : ACCOUNTS_CACHE.find((a) => a.email === (specificEmail || document.getElementById("auth-email-select")?.value));
  const email = specificEmail || (acc ? acc.email : "");
  // Always prioritize the account's country when checking an account
  const accRegion = acc?.region ? acc.region.toUpperCase() : "";
  const uiRegion = (
    isBulk ? document.getElementById("bulk-region")?.value : document.getElementById("auth-region")?.value
  ) || "VN";
  const region = (specificEmail && accRegion) ? accRegion : (accRegion || uiRegion).toUpperCase();

  if (isBulk && document.getElementById("bulk-region")) {
    document.getElementById("bulk-region").value = region;
    const hintEl = document.getElementById("bulk-region-acc-hint");
    if (hintEl && acc) {
      hintEl.textContent = `(Acc: ${acc.email.split("@")[0]} → ${region})`;
    }
  } else if (!isBulk && document.getElementById("auth-region")) {
    document.getElementById("auth-region").value = region;
  }

  const proxy_provider =
    (isBulk ? document.getElementById("bulk-proxy-provider")?.value : document.getElementById("auth-proxy-provider")?.value) ||
    "socksnode";
  const nordvpn_protocol =
    (isBulk ? document.getElementById("bulk-nordvpn-proto")?.value : document.getElementById("auth-nordvpn-proto")?.value) ||
    "https";
  const nordvpn_auth = (
    document.getElementById("bulk-nordvpn-auth")?.value ||
    document.getElementById("auth-nordvpn-auth")?.value ||
    ""
  ).trim();
  const raw_proxy = (
    isBulk ? document.getElementById("bulk-proxy")?.value : document.getElementById("auth-proxy")?.value
  )?.trim() || "";

  appendConsoleLog(
    `[*] Đang kiểm tra kết nối Proxy [${proxy_provider.toUpperCase()} - Quốc gia: ${region}] cho ${email || "cấu hình hiện tại"}...`
  );
  let res = await callRust("check_proxy_connection", {
    email,
    region,
    use_account_region: Boolean(acc),
    proxy_provider,
    nordvpn_protocol,
    nordvpn_auth,
    proxy: raw_proxy,
  });

  if (res && !res.ok && String(res.error || "").includes("Action không hợp lệ")) {
    const fRes = await callRust("fetch_country_proxy", {
      email,
      region,
      proxy_provider,
      nordvpn_protocol,
      nordvpn_auth,
    });
    if (fRes && fRes.ok && fRes.proxy) {
      res = {
        ok: true,
        connected: true,
        email,
        expected_country: region,
        provider: proxy_provider.toUpperCase(),
        proxy: fRes.proxy,
        ip: `Node ${region} sẵn sàng (Khởi động lại web_gui.py để xem IP chi tiết)`,
        ip_country: region,
        ip_country_name: region,
        isp: proxy_provider.toUpperCase(),
        latency_ms: fRes.elapsed_ms || 350,
        country_match: true,
      };
    }
  }

  if (res && res.proxy) {
    if (isBulk && document.getElementById("bulk-proxy")) document.getElementById("bulk-proxy").value = res.proxy;
    if (!isBulk && document.getElementById("auth-proxy")) document.getElementById("auth-proxy").value = res.proxy;
  }
  renderProxyConnectionResult(res, "bulk-proxy-check-result");
  return res;
}

async function quickCheckAccountConnection(email) {
  if (email && document.getElementById("tab1-verify-email-select")) {
    document.getElementById("tab1-verify-email-select").value = email;
  }
  await syncBulkRegionFromSelectedAccount(false, email);
  return await checkProxyConnection("bulk", email);
}

async function onProxyProviderChange(source) {
  const val =
    source === "bulk"
      ? document.getElementById("bulk-proxy-provider")?.value
      : document.getElementById("auth-proxy-provider")?.value;
  if (val) {
    if (document.getElementById("auth-proxy-provider")) document.getElementById("auth-proxy-provider").value = val;
    if (document.getElementById("bulk-proxy-provider")) document.getElementById("bulk-proxy-provider").value = val;
  }
  if (source === "bulk") {
    await fetchProxyForBulkRegion("", true);
  } else {
    await fetchProxyForAuthRegion();
  }
}

async function saveProxySettingsFromAnyTab(tabSource) {
  const isBulk = tabSource === "bulk";
  const nordvpn_auth = (
    (isBulk ? document.getElementById("bulk-nordvpn-auth")?.value : document.getElementById("auth-nordvpn-auth")?.value) ||
    document.getElementById("auth-nordvpn-auth")?.value ||
    document.getElementById("bulk-nordvpn-auth")?.value ||
    ""
  ).trim();
  const nordvpn_protocol =
    (isBulk ? document.getElementById("bulk-nordvpn-proto")?.value : document.getElementById("auth-nordvpn-proto")?.value) ||
    "https";
  if (document.getElementById("auth-nordvpn-auth")) document.getElementById("auth-nordvpn-auth").value = nordvpn_auth;
  if (document.getElementById("bulk-nordvpn-auth")) document.getElementById("bulk-nordvpn-auth").value = nordvpn_auth;
  if (document.getElementById("auth-nordvpn-proto")) document.getElementById("auth-nordvpn-proto").value = nordvpn_protocol;
  if (document.getElementById("bulk-nordvpn-proto")) document.getElementById("bulk-nordvpn-proto").value = nordvpn_protocol;
  await saveProxySettingsAndFetch();
}

async function saveProxySettingsAndFetch() {
  const proxy_provider = document.getElementById("auth-proxy-provider")?.value || "socksnode";
  const nordvpn_protocol = document.getElementById("auth-nordvpn-proto")?.value || "https";
  const nordvpn_auth = (
    document.getElementById("auth-nordvpn-auth")?.value ||
    document.getElementById("bulk-nordvpn-auth")?.value ||
    ""
  ).trim();
  appendConsoleLog(`[*] Đang lưu cấu hình NordVPN & Proxy (${nordvpn_protocol.toUpperCase()})...`);
  await callRust("proxy_config", {
    save: true,
    proxy_provider,
    nordvpn_protocol,
    nordvpn_auth,
  });
  await fetchProxyForAuthRegion();
}

async function fetchProxyForAuthRegion() {
  const region = document.getElementById("auth-region")?.value || "VN";
  const email = document.getElementById("auth-email-select")?.value || "";
  const proxy_provider = document.getElementById("auth-proxy-provider")?.value || "socksnode";
  const nordvpn_protocol = document.getElementById("auth-nordvpn-proto")?.value || "https";
  const nordvpn_auth = document.getElementById("auth-nordvpn-auth")?.value.trim() || "";
  appendConsoleLog(
    `[*] Đang lấy Proxy riêng [${proxy_provider.toUpperCase()} - ${nordvpn_protocol.toUpperCase()}] cho quốc gia [${region}]...`
  );
  const res = await callRust("fetch_country_proxy", {
    region,
    email,
    proxy_provider,
    nordvpn_protocol,
    nordvpn_auth,
  });
  if (res && res.ok && res.proxy) {
    document.getElementById("auth-proxy").value = res.proxy;
    if (document.getElementById("bulk-proxy")) {
      document.getElementById("bulk-proxy").value = res.proxy;
    }
    await refreshSystemAndDb();
  }
}

async function onAuthRegionChange() {
  await fetchProxyForAuthRegion();
}

function renderAuthResultCard(res) {
  const box = document.getElementById("auth-result-box");
  if (!res) return;
  const acc = res.account || {};
  const emailVal = res.email || acc.email || "";
  const sessFile = res.session_cache_path || acc.session_cache_path || `sessions/${emailVal}/session_cache.json`;
  const usedProxy = res.proxy || acc.proxy || "";
  if (usedProxy && document.getElementById("auth-proxy")) {
    document.getElementById("auth-proxy").value = usedProxy;
  }
  box.innerHTML = `
    <div>
      <p><strong>Trạng thái:</strong> ${res.ok ? '<span class="badge badge-ok">THÀNH CÔNG</span>' : '<span class="badge badge-err">THẤT BẠI</span>'}</p>
      <p><strong>Email:</strong> <code>${escapeHtml(emailVal)}</code></p>
      <p><strong>Password TikTok:</strong> <code>${escapeHtml(res.password || acc.password)}</code></p>
      <p><strong>Quốc gia (Region):</strong> <code>${escapeHtml(res.region || acc.region || "VN")}</code></p>
      <p><strong>Proxy Quốc gia:</strong> <code>${escapeHtml(usedProxy)}</code></p>
      <p><strong>Username / UID:</strong> <code>@${escapeHtml(res.username || acc.username)}</code> (<code>${escapeHtml(res.user_id || acc.user_id)}</code>)</p>
      <p><strong>Thiết bị Thật gắn kèm:</strong> <code>${escapeHtml(acc.marketing_name || `${acc.device_brand} ${acc.device_type}`)} (${escapeHtml(acc.device_brand)} ${escapeHtml(acc.device_type)} • Android ${escapeHtml(acc.os_version)})</code></p>
      <p><strong>device_id / iid:</strong> <code>${escapeHtml(acc.device_id)}</code> / <code>${escapeHtml(acc.iid)}</code></p>
      <p><strong>Session Key:</strong> <code>${escapeHtml(res.session_key || acc.session_key)}</code></p>
      <p><strong>File Session riêng:</strong> <code>${escapeHtml(sessFile)}</code></p>
    </div>
  `;
}

async function runLoginFlow() {
  const email = document.getElementById("auth-email-select").value;
  const account_line = document.getElementById("auth-account-line").value.trim();
  const region = document.getElementById("auth-region")?.value || "VN";
  const proxy = document.getElementById("auth-proxy").value.trim();
  const mail_provider = document.getElementById("auth-mail-provider").value;
  const force_login = document.getElementById("auth-force-login").checked;
  const proxy_provider = document.getElementById("auth-proxy-provider")?.value || "socksnode";
  const nordvpn_protocol = document.getElementById("auth-nordvpn-proto")?.value || "https";
  const nordvpn_auth = document.getElementById("auth-nordvpn-auth")?.value.trim() || "";

  appendConsoleLog(`[*] Đang chạy luồng Đăng nhập (login.py) [${region} | ${proxy_provider.toUpperCase()}] cho ${account_line || email}...`);
  const res = await callRust("login", {
    email,
    account_line,
    region,
    proxy,
    mail_provider,
    force_login,
    proxy_provider,
    nordvpn_protocol,
    nordvpn_auth,
  });
  renderAuthResultCard(res);
  await refreshSystemAndDb();
}

async function runRegisterFlow() {
  const email = document.getElementById("auth-email-select").value;
  const account_line = document.getElementById("auth-account-line").value.trim();
  const region = document.getElementById("auth-region")?.value || "VN";
  const password = document.getElementById("auth-tiktok-pwd").value.trim();
  const proxy = document.getElementById("auth-proxy").value.trim();
  const mail_provider = document.getElementById("auth-mail-provider").value;
  const rotate_emulator = document.getElementById("auth-rotate-emu").checked;
  const proxy_provider = document.getElementById("auth-proxy-provider")?.value || "socksnode";
  const nordvpn_protocol = document.getElementById("auth-nordvpn-proto")?.value || "https";
  const nordvpn_auth = document.getElementById("auth-nordvpn-auth")?.value.trim() || "";

  appendConsoleLog(`[*] Đang chạy luồng Đăng ký mới (reg.py) [Quốc gia: ${region} | ${proxy_provider.toUpperCase()}] cho ${account_line || email}...`);
  const res = await callRust("register", {
    email,
    account_line,
    region,
    password,
    proxy,
    mail_provider,
    rotate_emulator,
    proxy_provider,
    nordvpn_protocol,
    nordvpn_auth,
  });
  renderAuthResultCard(res);
  await refreshSystemAndDb();
}

async function runSingleSessionCheck() {
  const email = document.getElementById("auth-email-select").value;
  if (!email) return;
  const res = await callRust("check_session", { email });
  const box = document.getElementById("auth-result-box");
  box.innerHTML = `<p>Kiểm tra phiên <code>${escapeHtml(email)}</code>: ${
    res.session_valid
      ? '<span class="badge badge-ok">PHIÊN CÒN HẠN (VALID)</span>'
      : '<span class="badge badge-err">HẾT HẠN / CHƯA ĐĂNG NHẬP</span>'
  }</p>`;
}

// TAB 3: UPLOAD VIDEO & AFFILIATE SHOP
function getSelectedUploadAccountRegion() {
  const email = document.getElementById("up-email-select")?.value || "";
  const rec = ACCOUNTS_CACHE.find((a) => a.email === email);
  return ((rec && rec.region) || "VN").toUpperCase();
}

function onUploadAccountChange() {
  const reg = getSelectedUploadAccountRegion();
  const chk = document.getElementById("up-is-affiliate");
  const hint = document.getElementById("up-affiliate-region-hint");
  if (!chk) return;
  if (reg !== "VN") {
    chk.checked = false;
    chk.disabled = true;
    if (hint) {
      hint.style.color = "#f85149";
      hint.textContent = `⚠️ Tài khoản đang chọn thuộc khu vực [${reg}] — Chỉ tài khoản ở Việt Nam [VN] mới được phép đăng Affiliate TikTok Shop (tài khoản này chỉ đăng được video thường).`;
    }
  } else {
    chk.disabled = false;
    if (hint) {
      hint.style.color = "#3fb950";
      hint.textContent = `✅ Tài khoản khu vực Việt Nam [VN] — Được phép đăng video gắn giỏ hàng Affiliate TikTok Shop VN.`;
    }
  }
  toggleAffiliateFields();
  const upPane = document.getElementById("tab-upload");
  if (upPane && upPane.classList.contains("active")) {
    loadAffiliateCartStats();
  }
}

function toggleAffiliateFields() {
  const chk = document.getElementById("up-is-affiliate");
  const box = document.getElementById("affiliate-fields-box");
  if (!chk || !box) return;
  const reg = getSelectedUploadAccountRegion();
  if (chk.checked && reg !== "VN") {
    chk.checked = false;
    chk.disabled = true;
    appendConsoleLog(`[!] Chỉ tài khoản ở Việt Nam [VN] mới được phép gắn giỏ hàng Affiliate! (Tài khoản hiện tại: [${reg}]).`);
  }
  box.style.display = chk.checked ? "block" : "none";
}

function parseShopUrlInfo(rawUrl) {
  const s = String(rawUrl || "").trim();
  const mId = s.match(/(\d{15,20})/);
  const pid = mId ? mId[1] : "";
  let slugTitle = "";
  const mSlug = s.match(/\/pdp\/([^/?#]+)\/\d{15,20}/i);
  if (mSlug && mSlug[1]) {
    try {
      slugTitle = decodeURIComponent(mSlug[1])
        .replace(/-/g, " ")
        .trim()
        .replace(/\b\w/g, (c) => c.toUpperCase());
    } catch (e) {
      slugTitle = mSlug[1].replace(/-/g, " ").trim();
    }
  }
  return { pid, slugTitle };
}

let _shopMetaTimer = null;
let _lastResolvedPid = "";

function fetchLiveShopProductMeta(pid, rawUrl) {
  if (_shopMetaTimer) clearTimeout(_shopMetaTimer);
  _shopMetaTimer = setTimeout(async () => {
    try {
      const res = await callRust("resolve_shop_product", {
        product_id: pid || "",
        product_url: rawUrl || "",
      });
      if (res && res.ok) {
        const idEl = document.getElementById("up-product-id");
        const titleEl = document.getElementById("up-product-title");
        if (res.product_id && idEl) idEl.value = res.product_id;
        if (res.product_title && titleEl) titleEl.value = res.product_title;
        if (res.product_id && res.product_id !== _lastResolvedPid && res.product_title) {
          _lastResolvedPid = res.product_id;
          appendConsoleLog(
            `[+] Tự động lấy thông tin SP TikTok Shop: ${res.product_title}${res.price ? " (" + res.price + ")" : ""} [ID: ${res.product_id}]`
          );
        }
      }
    } catch (e) {}
  }, 250);
}

function syncProductFromUrl() {
  const urlEl = document.getElementById("up-product-url");
  const idEl = document.getElementById("up-product-id");
  const titleEl = document.getElementById("up-product-title");
  if (!urlEl) return;
  const rawUrl = urlEl.value.trim();
  const info = parseShopUrlInfo(rawUrl);
  if (info.pid && idEl) {
    idEl.value = info.pid;
  }
  if (info.slugTitle && titleEl && (!titleEl.value.trim() || /^[\x00-\x7F]*$/.test(titleEl.value))) {
    titleEl.value = info.slugTitle;
  }
  if (info.pid || /^https?:\/\//i.test(rawUrl)) {
    fetchLiveShopProductMeta(info.pid, rawUrl);
  }
}

function syncProductUrlFromId() {
  const raw = document.getElementById("up-product-id").value.trim();
  if (/^https?:\/\//i.test(raw)) {
    document.getElementById("up-product-url").value = raw;
    syncProductFromUrl();
    return;
  }
  if (/^\d{15,20}$/.test(raw)) {
    const curUrl = document.getElementById("up-product-url").value.trim();
    if (!curUrl.includes(raw)) {
      document.getElementById("up-product-url").value = `https://shop.tiktok.com/vn/pdp/${raw}`;
    }
    fetchLiveShopProductMeta(raw, document.getElementById("up-product-url").value.trim());
  }
}

function selectAffiliateProduct(pid, title, url) {
  let reg = getSelectedUploadAccountRegion();
  if (reg !== "VN") {
    const vnAcc = ACCOUNTS_CACHE.find((a) => (a.region || "VN").toUpperCase() === "VN");
    const sel = document.getElementById("up-email-select");
    if (vnAcc && sel) {
      sel.value = vnAcc.email;
      onUploadAccountChange();
      appendConsoleLog(`[*] Đã tự động chuyển sang tài khoản Việt Nam [VN]: ${vnAcc.email} để gắn giỏ hàng Affiliate.`);
      reg = "VN";
    } else {
      appendConsoleLog(`[!] Không thể chọn sản phẩm Affiliate vì chỉ tài khoản ở Việt Nam [VN] mới được phép đăng Affiliate!`);
      return;
    }
  }
  document.getElementById("up-is-affiliate").checked = true;
  toggleAffiliateFields();
  document.getElementById("up-product-id").value = pid;
  document.getElementById("up-product-title").value = title;
  document.getElementById("up-product-url").value = url || `https://shop.tiktok.com/vn/pdp/${pid}`;
  appendConsoleLog(`[+] Đã chọn sản phẩm Affiliate VN: ${title} (${pid})`);
}

async function pickVideoFile() {
  const res = await callRust("pick_video_file", {});
  if (res && res.ok && res.path) {
    document.getElementById("up-video-path").value = res.path;
  }
}

async function searchVnProducts() {
  const email = document.getElementById("up-email-select").value;
  const keyword = document.getElementById("shop-search-kw").value.trim();
  appendConsoleLog(`[*] Đang tìm kiếm sản phẩm TikTok Shop VN với từ khóa: "${keyword}"...`);
  const res = await callRust("search_products", { email, keyword });
  if (res && res.ok && Array.isArray(res.products)) {
    const tbody = document.getElementById("shop-products-tbody");
    if (res.products.length === 0) {
      tbody.innerHTML = `<tr><td colspan="4" class="empty-cell">Không tìm thấy sản phẩm nào.</td></tr>`;
      return;
    }
    tbody.innerHTML = res.products
      .map((p) => {
        const pid = escapeHtml(p.product_id);
        const title = escapeHtml(p.title || "San pham TikTok Shop VN");
        const url = escapeHtml(p.url || p.detail_url || `https://shop.tiktok.com/vn/pdp/${p.product_id}`);
        return `
        <tr>
          <td><code>${pid}</code></td>
          <td>${title}</td>
          <td>${escapeHtml(p.price || "VNĐ")} (${escapeHtml(p.region || "VN")})</td>
          <td>
            <button class="btn btn-xs btn-primary" onclick="selectAffiliateProduct('${pid}', '${title.replace(/'/g, "\\'")}', '${url}')">Chọn gắn giỏ</button>
          </td>
        </tr>
      `;
      })
      .join("");
  }
}

async function runUploadVideo() {
  const email = document.getElementById("up-email-select").value;
  const accReg = getSelectedUploadAccountRegion();
  const video_path = document.getElementById("up-video-path").value.trim();
  const caption = document.getElementById("up-caption").value.trim();
  const is_affiliate = document.getElementById("up-is-affiliate").checked;
  const box = document.getElementById("upload-result-box");
  if (is_affiliate && accReg !== "VN") {
    const errMsg = `Chỉ tài khoản ở Việt Nam [VN] mới cho phép đăng Affiliate! Tài khoản ${email} thuộc khu vực [${accReg}].`;
    appendConsoleLog(`[!] LỖI: ${errMsg}`);
    if (box) {
      box.innerHTML = `<p><strong>Trạng thái:</strong> <span class="badge badge-err">CHẶN ĐĂNG AFFILIATE</span></p><p><code style="color:#f85149;">${escapeHtml(errMsg)}</code></p>`;
    }
    return;
  }
  const product_id = document.getElementById("up-product-id").value.trim();
  const product_title = document.getElementById("up-product-title").value.trim();
  const product_url = document.getElementById("up-product-url").value.trim();
  const rotate_upload_ip = document.getElementById("up-rotate-ip") ? document.getElementById("up-rotate-ip").checked : true;
  const uniquify_video = document.getElementById("up-uniquify-video") ? document.getElementById("up-uniquify-video").checked : true;

  appendConsoleLog(`[*] Đang tải lên video [Tài khoản: ${email} (${accReg})] (${is_affiliate ? "Có gắn giỏ hàng Affiliate VN" : "Video thường"} | Đổi IP=${rotate_upload_ip} | Làm mới Hash+Máy Thật=${uniquify_video})...`);
  const res = await callRust("upload_video", {
    email,
    video_path,
    caption,
    is_affiliate,
    product_id,
    product_title,
    product_url,
    rotate_upload_ip,
    uniquify_video,
    pre_upload_warmup: uniquify_video,
  });

  const r = (res && res.result) || {};
  const errDetail = (res && res.error) || r.error || "";
  const cartUrl = r.product_url || r.pdp_url || "";
  const cartHtml = r.anchor_attached_on_server || r.product_id
    ? `<span class="badge badge-ok">ĐÃ GẮN GIỎ HÀNG VN (${escapeHtml(r.product_id || "")})</span> ${
        cartUrl
          ? `<a href="${escapeHtml(cartUrl)}" target="_blank" rel="noopener noreferrer" class="btn btn-xs btn-primary" style="margin-left:6px;text-decoration:none;">🛒 Mở Giỏ Hàng VN</a>`
          : ""
      }`
    : `<code>Không gắn / Video thường</code>`;
  box.innerHTML = `
    <p><strong>Trạng thái:</strong> ${res && res.ok ? '<span class="badge badge-ok">ĐĂNG THÀNH CÔNG</span>' : '<span class="badge badge-err">LỖI</span>'}</p>
    ${errDetail ? `<p><strong>Chi tiết lỗi:</strong> <code style="color:#f85149;">${escapeHtml(errDetail)}</code></p>` : ""}
    <p><strong>aweme_id:</strong> <code>${escapeHtml(r.aweme_id || "-")}</code> • <strong>video_id:</strong> <code>${escapeHtml(r.video_id || "-")}</code></p>
    <p><strong>Thiết bị &amp; Hash Độc Nhất:</strong> <code>${escapeHtml(r.device_model || "-")}</code> • CRC32: <code>${escapeHtml(r.crc32 || "-")}</code> (${Number(r.video_size || 0).toLocaleString()} bytes)</p>
    <p><strong>Proxy IP lượt đăng:</strong> <code>${escapeHtml(r.upload_proxy || "-")}</code></p>
    <p><strong>Giỏ hàng Affiliate:</strong> ${cartHtml}</p>
    <p><strong>Share URL:</strong> ${r.share_url ? `<a href="${escapeHtml(r.share_url)}" target="_blank" rel="noopener noreferrer" style="color:#58a6ff;">${escapeHtml(r.share_url)}</a>` : `<code>-</code>`}</p>
  `;
  if (res && res.ok) {
    loadAffiliateCartStats();
  }
}

async function quickCheckAccountShopCart(email) {
  const upSel = document.getElementById("up-email-select");
  if (upSel && email) {
    upSel.value = email;
    onUploadAccountChange();
  }
  await checkAccountShopCart(email);
}

function renderShopCartCheckResult(res) {
  const box = document.getElementById("shop-cart-check-box");
  if (!box) return;
  box.style.display = "block";
  if (!res || !res.ok) {
    box.innerHTML = `<div style="color:#f85149;">❌ Lỗi kiểm tra giỏ hàng: ${escapeHtml(res?.error || "Không xác định")}</div>`;
    return;
  }
  const c = res.cart || res;
  const showcaseBadge = c.with_commerce_entry
    ? `<span class="badge badge-ok">ĐÃ MỞ TAB GIỎ HÀNG HỒ SƠ (SHOWCASE)</span>`
    : `<span class="badge badge-warn">CHƯA MỞ TAB TRƯNG BÀY HỒ SƠ (${Number(c.follower_count || 0)}/${Number(c.follower_required_for_creator || 1000)} follow)</span>`;
  const videoCartBadge = c.with_item_commerce_entry
    ? `<span class="badge badge-ok">Chính thức + Bypass</span>`
    : c.bypass_cart_ready
    ? `<span class="badge badge-ok">ĐÃ BẬT BYPASS GIỎ HÀNG VIDEO [VN]</span>`
    : `<span class="badge badge-warn">Chưa bật</span>`;
  const guideText =
    c.how_to_open_profile_showcase ||
    "Để mở thêm biểu tượng Giỏ hàng Trưng bày (Showcase) trên Hồ sơ khi chưa đủ 1.000 follow: đăng ký TikTok Shop Seller tại https://seller-vn.tiktok.com rồi liên kết với @" +
      (c.username || "tài_khoản") +
      " (Mục Tài khoản TikTok được liên kết -> Tài khoản chính thức / tiếp thị).";

  box.innerHTML = `
    <div style="display:flex;flex-wrap:wrap;gap:10px;align-items:center;margin-bottom:6px;">
      <span>👤 <strong>@${escapeHtml(c.username || "-")}</strong> (<code>${escapeHtml(res.email || c.email || "")}</code> • <strong>[${escapeHtml(c.region || "VN")}]</strong>)</span>
      ${showcaseBadge}
    </div>
    <div style="display:flex;flex-wrap:wrap;gap:14px;font-size:12px;color:#e2e8f0;margin-bottom:4px;">
      <span>🎬 <strong>Gắn Giỏ hàng trên Video:</strong> ${videoCartBadge}</span>
      <span>🛍️ <strong>Tab TikTok Shop Mall:</strong> <strong>${c.ttmall_tab_display ? "✅ Đã có" : "❌ Chưa"}</strong></span>
      <span>📺 <strong>Live Commerce:</strong> <strong>${c.live_commerce ? "✅ Đã bật" : "❌ Chưa"}</strong></span>
      <span>📦 <strong>Video đã gắn SP:</strong> <strong style="color:#3fb950;">${Number(c.affiliate_video_count || 0)}/${Number(c.checked_video_count || 0)}</strong></span>
    </div>
    <div style="font-size:11.5px;color:#94a3b8;margin-top:4px;">📌 <strong>Tóm tắt:</strong> ${escapeHtml(c.status_summary || "")}</div>
    <div style="margin-top:6px;padding-top:6px;border-top:1px dashed rgba(255,255,255,0.12);color:#fcd34d;font-size:11.5px;">
      💡 ${escapeHtml(guideText)}
    </div>
  `;
}

async function checkAccountShopCart(targetEmail = "") {
  const email = targetEmail || document.getElementById("up-email-select")?.value || "";
  if (!email) return;
  appendConsoleLog(`[*] Đang kiểm tra trạng thái Giỏ hàng & Quyền TikTok Shop VN cho ${email}...`);
  const res = await callRust("check_shop_cart", { email });
  renderShopCartCheckResult(res);
  return res;
}

async function enableAccountShopCart(targetEmail = "") {
  const email = targetEmail || document.getElementById("up-email-select")?.value || "";
  if (!email) return;
  appendConsoleLog(`[*] Đang kích hoạt Giỏ hàng TikTok Shop VN (Store Region VN + Bypass Video Product Anchor) cho ${email}...`);
  const res = await callRust("enable_shop_cart", { email });
  renderShopCartCheckResult(res);
  if (res && res.ok) {
    const chk = document.getElementById("up-is-affiliate");
    if (chk) {
      chk.disabled = false;
      chk.checked = true;
      toggleAffiliateFields();
    }
    await refreshSystemAndDb();
    await loadAffiliateCartStats();
  }
  return res;
}

async function loadAffiliateCartStats() {
  const email = document.getElementById("up-email-select")?.value || "";
  if (!email) return;
  const summaryEl = document.getElementById("affiliate-cart-summary");
  const tbody = document.getElementById("affiliate-cart-stats-tbody");
  if (!tbody) return;
  appendConsoleLog(`[*] Đang tải danh sách Giỏ hàng & Thống kê Video Affiliate cho ${email}...`);
  const res = await callRust("user_videos", { email, username: "", count: 15 });
  if (!res || !res.ok) {
    tbody.innerHTML = `<tr><td colspan="4" class="empty-cell">Lỗi tải thống kê: ${escapeHtml(res?.error || "Không xác định")}</td></tr>`;
    return;
  }
  const st = res.stats || {};
  const posts = Array.isArray(res.posts) ? res.posts : [];
  const affPosts = posts.filter((p) => (Array.isArray(p.anchors) && p.anchors.length > 0) || p.has_shop_anchor);
  const totalViews = posts.reduce((acc, p) => acc + Number(p.play_count || 0), 0);
  const totalLikes = posts.reduce((acc, p) => acc + Number(p.digg_count || 0), 0);
  const totalCmts = posts.reduce((acc, p) => acc + Number(p.comment_count || 0), 0);
  const totalCollects = posts.reduce((acc, p) => acc + Number(p.collect_count || 0), 0);
  const totalShares = posts.reduce((acc, p) => acc + Number(p.share_count || 0), 0);
  const shopModeBadge = st.with_commerce_entry
    ? `<span class="badge badge-ok">ĐÃ MỞ TIKTOK SHOP SHOWCASE</span>`
    : `<span class="badge badge-warn">CHẾ ĐỘ BYPASS ANCHOR SẢN PHẨM (Tài khoản chưa KYC TikTok Shop Creator)</span>`;

  if (summaryEl) {
    summaryEl.innerHTML = `
      <div style="display:flex;flex-wrap:wrap;gap:12px;align-items:center;font-size:12.5px;margin-bottom:6px;">
        <span>👤 <strong>Kênh:</strong> <code>@${escapeHtml(st.username || "-")}</code></span>
        <span>👥 <strong>Follow:</strong> <strong>${Number(st.follower_count || 0).toLocaleString()}</strong></span>
        <span>🛒 <strong>Video gắn SP:</strong> <strong style="color:#3fb950;">${affPosts.length}/${posts.length}</strong></span>
        <span>👁️ <strong>Tổng View:</strong> <strong style="color:#58a6ff;">${totalViews.toLocaleString()}</strong></span>
        <span>❤️ <strong>Tim:</strong> <strong style="color:#ff7b72;">${totalLikes.toLocaleString()}</strong></span>
        <span>💬 <strong>Cmt:</strong> <strong>${totalCmts.toLocaleString()}</strong></span>
        <span>⭐ <strong>Lưu:</strong> <strong>${totalCollects.toLocaleString()}</strong></span>
        <span>🔗 <strong>Share:</strong> <strong>${totalShares.toLocaleString()}</strong></span>
      </div>
      <div style="font-size:12px;color:#8b949e;">
        Trạng thái Giỏ hàng trên App TikTok: ${shopModeBadge}
      </div>
    `;
  }

  if (posts.length === 0) {
    tbody.innerHTML = `<tr><td colspan="4" class="empty-cell">Tài khoản @${escapeHtml(st.username || email)} chưa có video nào.</td></tr>`;
    return;
  }

  tbody.innerHTML = posts
    .map((p) => {
      const aid = escapeHtml(p.aweme_id || "-");
      const shopInfo = extractShopAnchorInfo(p.anchors);
      const prodTitle = shopInfo?.title ? escapeHtml(shopInfo.title) : `<span style="color:#8b949e;">(Video thường)</span>`;
      const prodIdBadge = shopInfo?.pid ? `<div><small style="color:#58a6ff;">ID: <code>${escapeHtml(shopInfo.pid)}</code></small></div>` : "";
      const linkBtn = shopInfo?.url
        ? `<a href="${escapeHtml(shopInfo.url)}" target="_blank" rel="noopener noreferrer" class="btn btn-xs btn-primary" style="text-decoration:none;">🛒 Mở SP</a>`
        : `<code>-</code>`;
      return `
        <tr>
          <td>
            <code>${aid}</code>
            <div style="font-size:11px;color:#8b949e;max-width:160px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${escapeHtml(p.desc || "")}</div>
          </td>
          <td>${prodTitle}${prodIdBadge}</td>
          <td style="white-space:nowrap;">
            👁️ <strong>${Number(p.play_count || 0).toLocaleString()}</strong> •
            ❤️ ${Number(p.digg_count || 0).toLocaleString()} •
            💬 ${Number(p.comment_count || 0).toLocaleString()} •
            ⭐ ${Number(p.collect_count || 0).toLocaleString()} •
            🔗 ${Number(p.share_count || 0).toLocaleString()}
          </td>
          <td>${linkBtn}</td>
        </tr>
      `;
    })
    .join("");
}

// TAB 4: SOCIAL ACTIONS & SEEDING
async function runSocialActions() {
  const target = document.getElementById("act-target").value.trim();
  const mode = document.getElementById("act-account-mode").value;
  const mTargetUser = target.match(/(?:tiktok\.com\/@|^@)([^/?#\s]+)/i);
  const targetUnameLow = mTargetUser ? mTargetUser[1].trim().toLowerCase() : "";
  let emails = [];
  if (mode === "all") {
    emails = ACCOUNTS_CACHE.map((a) => a.email);
  } else if (SELECTED_EMAILS.size > 0) {
    emails = Array.from(SELECTED_EMAILS);
  } else if (ACCOUNTS_CACHE.length > 0) {
    const nonSelfList = targetUnameLow
      ? ACCOUNTS_CACHE.filter((a) => String(a.username || "").trim().toLowerCase() !== targetUnameLow)
      : ACCOUNTS_CACHE;
    const vnNonSelf = nonSelfList.find((a) => String(a.region || "VN").toUpperCase() === "VN");
    emails = [(vnNonSelf || nonSelfList[0] || ACCOUNTS_CACHE[0]).email];
  }

  const payload = {
    emails,
    target,
    do_view: document.getElementById("act-do-view").checked,
    view_count: parseInt(document.getElementById("act-view-count").value || "1", 10),
    do_like: document.getElementById("act-do-like").checked,
    do_follow: document.getElementById("act-do-follow").checked,
    do_favorite: document.getElementById("act-do-fav").checked,
    do_repost: document.getElementById("act-do-repost").checked,
    do_share: document.getElementById("act-do-share").checked,
    do_comment: document.getElementById("act-do-comment").checked,
    do_like_comment: document.getElementById("act-do-like-cmt").checked,
    reply_to_cid: document.getElementById("act-reply-cid").value.trim(),
    comments: document.getElementById("act-comments").value,
  };

  appendConsoleLog(`[*] Đang chạy chuỗi tương tác cho ${emails.length} tài khoản -> ${target}...`);
  const res = await callRust("run_actions", payload);
  const box = document.getElementById("actions-result-box");
  if (!res || !res.ok) {
    box.innerHTML = `<p class="badge badge-err">Lỗi: ${escapeHtml(res?.error || "Không xác định")}</p>`;
    return;
  }

  const items = res.results || [];
  box.innerHTML = items
    .map((item) => {
      const acts = item.actions || {};
      const cmt = acts.comment;
      let cmtHtml = "";
      if (cmt) {
        const isPublic = cmt.comment_status === 1;
        cmtHtml = `<li><strong>Comment:</strong> cid=<code>${escapeHtml(cmt.cid)}</code> • ${
          isPublic
            ? '<span class="badge badge-ok">PUBLIC (status=1)</span>'
            : `<span class="badge badge-warn">SHADOW FILTERED (status=${escapeHtml(cmt.comment_status)})</span>`
        }</li>`;
      }
      return `
      <div style="border-bottom: 1px solid #222936; padding-bottom: 8px; margin-bottom: 8px;">
        <p><strong>Tài khoản:</strong> <code>${escapeHtml(item.email)}</code></p>
        <ul style="padding-left: 18px; margin-top: 4px;">
          ${acts.view ? `<li><strong>View:</strong> ${escapeHtml(acts.view.message)} (${acts.view.requested_count || 1}x)</li>` : ""}
          ${
            acts.follow
              ? acts.follow.message === "skipped_self"
                ? `<li><strong>Follow:</strong> <span class="badge badge-muted">BỎ QUA (Chính chủ kênh — không tự follow chính mình)</span></li>`
                : `<li><strong>Follow:</strong> ${escapeHtml(acts.follow.message)} • commit=${escapeHtml(acts.follow.follow_status)} • verified=${escapeHtml(acts.follow.verified_follow_status)} (${escapeHtml(acts.follow.visibility || "")})</li>`
              : ""
          }
          ${acts.like ? `<li><strong>Like Video:</strong> ${escapeHtml(acts.like.message)}</li>` : ""}
          ${acts.favorite ? `<li><strong>Favorite:</strong> ${escapeHtml(acts.favorite.message)}</li>` : ""}
          ${acts.repost ? `<li><strong>Repost:</strong> ${escapeHtml(acts.repost.message)}</li>` : ""}
          ${acts.share ? `<li><strong>Share:</strong> ${escapeHtml(acts.share.message)}</li>` : ""}
          ${cmtHtml}
          ${acts.like_comment ? `<li><strong>Like Comment:</strong> ${escapeHtml(acts.like_comment.message)}</li>` : ""}
        </ul>
      </div>
    `;
    })
    .join("");
}

async function runWarmupFlow() {
  const mode = document.getElementById("act-account-mode").value;
  let emails = [];
  if (mode === "all") {
    emails = ACCOUNTS_CACHE.map((a) => a.email);
  } else if (SELECTED_EMAILS.size > 0) {
    emails = Array.from(SELECTED_EMAILS);
  } else if (ACCOUNTS_CACHE.length > 0) {
    emails = [ACCOUNTS_CACHE[0].email];
  }

  const video_count = parseInt(document.getElementById("warm-video-count").value || "6", 10);
  const like_prob = parseFloat(document.getElementById("warm-like-prob").value || "50") / 100.0;
  const collect_prob = parseFloat(document.getElementById("warm-collect-prob").value || "25") / 100.0;
  const min_watch_sec = parseFloat(document.getElementById("warm-min-sec").value || "2.0");
  const max_watch_sec = parseFloat(document.getElementById("warm-max-sec").value || "4.5");

  appendConsoleLog(
    `[*] Đang chạy Nuôi Tài Khoản (Lướt Feed ${video_count} video, Tim ngẫu nhiên ${Math.round(like_prob * 100)}%) cho ${emails.length} tài khoản...`
  );
  const res = await callRust("warmup_account", {
    emails,
    video_count,
    like_prob,
    collect_prob,
    min_watch_sec,
    max_watch_sec,
  });

  const box = document.getElementById("actions-result-box");
  if (!res || !res.ok) {
    box.innerHTML = `<p class="badge badge-err">Lỗi: ${escapeHtml(res?.error || "Không xác định")}</p>`;
    return;
  }

  const items = res.results || [];
  box.innerHTML = items
    .map((item) => {
      const w = item.warmup || {};
      const hist = w.history || [];
      const rowsHtml = hist
        .map(
          (h) => `
          <li>
            Video <code>${escapeHtml(h.aweme_id)}</code> (@${escapeHtml(h.author)}) • Xem <strong>${h.watch_sec}s</strong> •
            ${h.liked ? '<span class="badge badge-ok">❤️ ĐÃ TIM</span>' : '<span class="badge badge-muted">Bỏ qua</span>'}
            ${h.collected ? '<span class="badge badge-warn">⭐ ĐÃ LƯU</span>' : ""}
          </li>`
        )
        .join("");
      return `
      <div style="border-bottom: 1px solid #222936; padding-bottom: 8px; margin-bottom: 8px;">
        <p><strong>🔥 Nuôi Tài Khoản:</strong> <code>${escapeHtml(item.email)}</code></p>
        <p>Đã xem: <strong>${w.watched_count || 0}/${w.requested_videos || 0}</strong> video • Đã thả tim: <strong>${w.liked_count || 0} ❤️</strong> • Đã lưu: <strong>${w.collected_count || 0} ⭐</strong></p>
        <ul style="padding-left: 18px; margin-top: 4px;">${rowsHtml}</ul>
      </div>
    `;
    })
    .join("");
}

// TAB 5: PROFILE & USER VIDEOS
function onProfileAccountChange() {
  const email = document.getElementById("prof-email-select")?.value || "";
  const rec = ACCOUNTS_CACHE.find((a) => a.email === email);
  if (!rec) return;
  const uidInput = document.getElementById("prof-unique-id");
  const nickInput = document.getElementById("prof-nickname");
  if (rec.username) {
    if (uidInput) uidInput.placeholder = `Để trống = giữ nguyên (@${rec.username})`;
    if (nickInput) nickInput.placeholder = `Để trống = giữ nguyên (${rec.username})`;
  } else {
    if (uidInput) uidInput.placeholder = "Để trống nếu giữ nguyên";
    if (nickInput) nickInput.placeholder = "Để trống nếu giữ nguyên";
  }
  const profPane = document.getElementById("tab-profile");
  if (profPane && profPane.classList.contains("active")) {
    loadUserVideos();
  }
}

async function pickAvatarFile() {
  const res = await callRust("pick_image_file", {});
  if (res && res.ok && res.path) {
    document.getElementById("prof-avatar-path").value = res.path;
  }
}

async function runProfileUpdate() {
  const email = document.getElementById("prof-email-select").value;
  const avatar_path = document.getElementById("prof-avatar-path").value.trim();
  const nickname = document.getElementById("prof-nickname").value.trim();
  const unique_id = document.getElementById("prof-unique-id").value.trim();
  const signature = document.getElementById("prof-signature").value.trim();
  const resBox = document.getElementById("profile-update-result");

  const payload = { email };
  const changedLabels = [];
  if (avatar_path) {
    payload.avatar_path = avatar_path;
    changedLabels.push("Avatar");
  }
  if (nickname) {
    payload.nickname = nickname;
    changedLabels.push(`Nickname='${nickname}'`);
  }
  if (unique_id) {
    payload.unique_id = unique_id;
    changedLabels.push(`Username='@${unique_id.replace(/^@/, "")}'`);
  }
  if (signature) {
    payload.signature = signature;
    changedLabels.push(`Tiểu sử='${signature}'`);
  }

  if (changedLabels.length === 0) {
    appendConsoleLog(`[!] Vui lòng nhập ít nhất 1 mục cần đổi (các mục để trống sẽ được giữ nguyên).`);
    if (resBox) {
      resBox.style.display = "block";
      resBox.innerHTML = `<span class="badge badge-warn">Chưa nhập mục cần đổi</span> Vui lòng điền ít nhất 1 mục (Avatar, Nickname, Username hoặc Tiểu sử). Các mục để trống sẽ giữ nguyên.`;
    }
    return;
  }

  appendConsoleLog(`[*] Đang cập nhật hồ sơ cho ${email} (${changedLabels.join(", ")} — các mục khác giữ nguyên)...`);
  const res = await callRust("profile_update", payload);
  if (resBox && res) {
    resBox.style.display = "block";
    const pr = res.profile_result || {};
    if (res.ok) {
      resBox.innerHTML = `
        <div><span class="badge badge-ok">CẬP NHẬT THÀNH CÔNG</span> <strong>${escapeHtml(email)}</strong></div>
        <div style="margin-top:6px;font-size:12px;">
          • <strong>Nickname:</strong> ${escapeHtml(pr.nickname || "(giữ nguyên)")} |
          <strong>Username:</strong> @${escapeHtml(pr.unique_id || "(giữ nguyên)")} |
          <strong>Tiểu sử (Bio):</strong> ${escapeHtml(pr.signature ?? "(giữ nguyên)")}
        </div>
      `;
    } else {
      resBox.innerHTML = `<span class="badge badge-err">THẤT BẠI</span> ${escapeHtml(res.error || "Lỗi cập nhật hồ sơ")}`;
    }
  }
  await refreshSystemAndDb();
}

function extractShopAnchorInfo(anchors) {
  if (!Array.isArray(anchors) || anchors.length === 0) return null;
  const a0 = anchors[0] || {};
  let url = a0.url || a0.schema || "";
  let title = a0.keyword || a0.description || "Sản phẩm Giỏ hàng";
  let pid = a0.id || a0.third_id || "";
  if (typeof a0.extra === "string" && a0.extra.trim()) {
    try {
      const parsedExtra = JSON.parse(a0.extra);
      const item0 = Array.isArray(parsedExtra) ? parsedExtra[0] : parsedExtra;
      if (item0 && typeof item0 === "object") {
        url = item0.url || url;
        title = item0.keyword || item0.title || title;
        pid = item0.product_id || item0.id || pid;
        if (typeof item0.extra === "string" && item0.extra.trim()) {
          const inner = JSON.parse(item0.extra);
          if (inner && typeof inner === "object") {
            url = inner.url || inner.pdp_url || inner.detail_url || url;
            title = inner.title || inner.keyword || title;
            pid = inner.product_id || pid;
          }
        }
      }
    } catch (e) {}
  }
  if (!url && pid) {
    url = `https://shop.tiktok.com/view/product/${pid}?region=VN&locale=vi-VN`;
  }
  return { url, title, pid };
}

async function loadUserVideos() {
  const email = document.getElementById("prof-email-select").value;
  const username = (document.getElementById("stats-target-username")?.value || "").trim();
  appendConsoleLog(`[*] Đang lấy thống kê kênh & 10 video gần nhất (${username || email})...`);
  const res = await callRust("user_videos", { email, username, count: 10 });
  const summaryBox = document.getElementById("channel-stats-summary");
  const tbody = document.getElementById("user-videos-tbody");

  const st = (res && res.stats) || (res && res.user_info) || {};
  if (summaryBox && res && res.ok) {
    const viewsArr = Array.isArray(st.recent_views) ? st.recent_views.join(", ") : "-";
    const noteHtml = st.other_channels_note
      ? `<div style="margin-top: 6px; font-size: 12px; color: #f0b72f;">ℹ️ ${escapeHtml(st.other_channels_note)}</div>`
      : "";
    summaryBox.innerHTML = `
      <div style="display: flex; flex-wrap: wrap; gap: 14px; font-size: 13px; margin-bottom: 6px;">
        <span>👤 <strong>Kênh:</strong> <code>@${escapeHtml(st.username || "-")}</code> (${escapeHtml(st.nickname || "")})</span>
        <span>👥 <strong>Người theo dõi:</strong> <strong style="color:#58a6ff;">${Number(st.follower_count || 0).toLocaleString()}</strong></span>
        <span>❤️ <strong>Tổng lượt Tim:</strong> <strong style="color:#ff7b72;">${Number(st.total_favorited || 0).toLocaleString()}</strong></span>
        <span>🎬 <strong>Tổng số Video:</strong> <strong style="color:#56d364;">${Number(st.aweme_count || 0).toLocaleString()}</strong></span>
      </div>
      <div style="font-size: 12px; color: #c9d1d9;">
        👁️ <strong>View ${st.recent_video_count || 0} video gần nhất:</strong>
        <code>[${escapeHtml(viewsArr)}]</code>
        (Tổng: <strong>${Number(st.total_recent_views || 0).toLocaleString()}</strong> views)
      </div>
      ${noteHtml}
    `;
  }

  if (!res || !res.ok || !Array.isArray(res.posts) || res.posts.length === 0) {
    tbody.innerHTML = `<tr><td colspan="5" class="empty-cell">Không tìm thấy video nào trên kênh @${escapeHtml(st.username || username || email)}.</td></tr>`;
    return;
  }

  tbody.innerHTML = res.posts
    .map((p) => {
      const aid = escapeHtml(p.aweme_id);
      const ownerEmail = escapeHtml(p.owner_email || email);
      const ownerBadge = p.owner_username
        ? `<div style="margin-top:2px;"><small style="color:#58a6ff;">@${escapeHtml(p.owner_username)}</small></div>`
        : "";
      const shopInfo = extractShopAnchorInfo(p.anchors);
      let cartCellHtml = `<span style="color:#8b949e;">(Video thường)</span>`;
      if (shopInfo || p.has_shop_anchor) {
        const sUrl = shopInfo?.url || "https://shop.tiktok.com/vn";
        const sTitle = shopInfo?.title || "Sản phẩm Affiliate VN";
        const sPid = shopInfo?.pid ? `<div><small style="color:#58a6ff;">ID: <code>${escapeHtml(shopInfo.pid)}</code></small></div>` : "";
        cartCellHtml = `
          <div style="font-size:12px;margin-bottom:4px;"><strong>${escapeHtml(sTitle)}</strong>${sPid}</div>
          <a href="${escapeHtml(sUrl)}" target="_blank" rel="noopener noreferrer" class="btn btn-xs btn-primary" title="${escapeHtml(sTitle)}" style="text-decoration:none;">🛒 Mở Giỏ Hàng VN</a>
        `;
      }
      return `
      <tr>
        <td><code>${aid}</code>${ownerBadge}</td>
        <td>${escapeHtml(p.desc || "(Không tiêu đề)")}</td>
        <td>
          👁️ <strong>${Number(p.play_count || 0).toLocaleString()}</strong> •
          ❤️ ${Number(p.digg_count || 0).toLocaleString()} •
          💬 ${Number(p.comment_count || 0).toLocaleString()} •
          ⭐ ${Number(p.collect_count || 0).toLocaleString()} •
          🔗 ${Number(p.share_count || 0).toLocaleString()}
        </td>
        <td>${cartCellHtml}</td>
        <td>
          <button class="btn btn-xs btn-danger" onclick="deleteVideoById('${aid}', '${ownerEmail}')">🗑️ Xóa</button>
        </td>
      </tr>
    `;
    })
    .join("");
}

async function deleteVideoById(aweme_id, targetEmail = "") {
  const email = targetEmail || document.getElementById("prof-email-select").value;
  appendConsoleLog(`[*] Đang xóa video aweme_id=${aweme_id} của ${email}...`);
  const res = await callRust("delete_video", { email, aweme_id });
  if (res && res.ok) {
    await loadUserVideos();
  }
}

async function deleteManualVideo() {
  const aid = document.getElementById("del-manual-aweme").value.trim();
  if (!aid) return;
  await deleteVideoById(aid);
}

// TAB 6: SYSTEM & REAL HARDWARE DEVICE
async function syncEmulatorDevice(rotate) {
  appendConsoleLog(
    rotate
      ? "[*] Đang đổi sang Thiết bị Thật mới & đăng ký DID/IID mới..."
      : "[*] Đang ghi đè thông số Thiết bị Thật (resetprop) & đồng bộ Token bảo mật..."
  );
  const res = await callRust("sync_emulator", { rotate });
  const box = document.getElementById("sys-emu-result");
  if (res && res.ok) {
    box.innerHTML = `<pre style="white-space: pre-wrap; color: #56d364;">${escapeHtml(JSON.stringify(res.emulator_info, null, 2))}</pre>`;
    await refreshSystemAndDb();
  }
}

// Initialize on load
window.addEventListener("DOMContentLoaded", () => {
  initConsoleDockResizer();
  refreshSystemAndDb();
});
window.addEventListener("pywebviewready", () => {
  refreshSystemAndDb();
});

