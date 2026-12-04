use rusqlite::{params, Connection, Result};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountDeviceRow {
    pub email: String,
    pub password: String,
    pub user_id: String,
    pub username: String,
    pub proxy: String,
    pub region: String,
    pub session_cache_path: String,
    pub device_brand: String,
    pub device_type: String,
    pub os_version: String,
    pub os_api: String,
    pub build_id: String,
    pub resolution: String,
    pub dpi: String,
    pub device_id: String,
    pub iid: String,
    pub openudid: String,
    pub cdid: String,
    pub mcc_mnc: String,
    pub ac2: String,
    pub user_agent: String,
    pub session_key: String,
    pub tt_token: String,
    pub ts_sign: String,
    pub account_line: String,
    pub mail_provider: String,
    pub created_at: i64,
    pub updated_at: i64,
}

pub fn init_db(db_path: &Path) -> Result<()> {
    let conn = Connection::open(db_path)?;
    conn.execute(
        "CREATE TABLE IF NOT EXISTS account_devices (
            email TEXT PRIMARY KEY,
            password TEXT DEFAULT '',
            user_id TEXT DEFAULT '',
            username TEXT DEFAULT '',
            proxy TEXT DEFAULT '',
            region TEXT DEFAULT 'VN',
            session_cache_path TEXT DEFAULT '',
            device_brand TEXT DEFAULT '',
            device_type TEXT DEFAULT '',
            os_version TEXT DEFAULT '',
            os_api TEXT DEFAULT '',
            build_id TEXT DEFAULT '',
            resolution TEXT DEFAULT '',
            dpi TEXT DEFAULT '',
            device_id TEXT DEFAULT '',
            iid TEXT DEFAULT '',
            openudid TEXT DEFAULT '',
            cdid TEXT DEFAULT '',
            mcc_mnc TEXT DEFAULT '',
            ac2 TEXT DEFAULT '',
            user_agent TEXT DEFAULT '',
            device_info_json TEXT DEFAULT '{}',
            guard_state_json TEXT DEFAULT '{}',
            session_key TEXT DEFAULT '',
            tt_token TEXT DEFAULT '',
            ts_sign TEXT DEFAULT '',
            cookies_json TEXT DEFAULT '{}',
            created_at INTEGER DEFAULT 0,
            updated_at INTEGER DEFAULT 0,
            account_line TEXT DEFAULT '',
            mail_provider TEXT DEFAULT 'smail1s'
        )",
        [],
    )?;
    let _ = conn.execute("ALTER TABLE account_devices ADD COLUMN password TEXT DEFAULT ''", []);
    let _ = conn.execute("ALTER TABLE account_devices ADD COLUMN region TEXT DEFAULT 'VN'", []);
    let _ = conn.execute("ALTER TABLE account_devices ADD COLUMN session_cache_path TEXT DEFAULT ''", []);
    let _ = conn.execute("ALTER TABLE account_devices ADD COLUMN account_line TEXT DEFAULT ''", []);
    let _ = conn.execute("ALTER TABLE account_devices ADD COLUMN mail_provider TEXT DEFAULT 'smail1s'", []);
    Ok(())
}

pub fn list_accounts_native(db_path: &Path) -> Result<Vec<AccountDeviceRow>> {
    init_db(db_path)?;
    let conn = Connection::open(db_path)?;
    let mut stmt = conn.prepare(
        "SELECT
            COALESCE(email, ''),
            COALESCE(password, ''),
            COALESCE(user_id, ''),
            COALESCE(username, ''),
            COALESCE(proxy, ''),
            COALESCE(region, 'VN'),
            COALESCE(session_cache_path, ''),
            COALESCE(device_brand, ''),
            COALESCE(device_type, ''),
            COALESCE(os_version, ''),
            COALESCE(os_api, ''),
            COALESCE(build_id, ''),
            COALESCE(resolution, ''),
            COALESCE(dpi, ''),
            COALESCE(device_id, ''),
            COALESCE(iid, ''),
            COALESCE(openudid, ''),
            COALESCE(cdid, ''),
            COALESCE(mcc_mnc, ''),
            COALESCE(ac2, ''),
            COALESCE(user_agent, ''),
            COALESCE(session_key, ''),
            COALESCE(tt_token, ''),
            COALESCE(ts_sign, ''),
            COALESCE(account_line, ''),
            COALESCE(mail_provider, 'smail1s'),
            COALESCE(created_at, 0),
            COALESCE(updated_at, 0)
        FROM account_devices
        ORDER BY updated_at DESC",
    )?;

    let rows = stmt
        .query_map([], |row| {
            Ok(AccountDeviceRow {
                email: row.get(0)?,
                password: row.get(1)?,
                user_id: row.get(2)?,
                username: row.get(3)?,
                proxy: row.get(4)?,
                region: row.get(5)?,
                session_cache_path: row.get(6)?,
                device_brand: row.get(7)?,
                device_type: row.get(8)?,
                os_version: row.get(9)?,
                os_api: row.get(10)?,
                build_id: row.get(11)?,
                resolution: row.get(12)?,
                dpi: row.get(13)?,
                device_id: row.get(14)?,
                iid: row.get(15)?,
                openudid: row.get(16)?,
                cdid: row.get(17)?,
                mcc_mnc: row.get(18)?,
                ac2: row.get(19)?,
                user_agent: row.get(20)?,
                session_key: row.get(21)?,
                tt_token: row.get(22)?,
                ts_sign: row.get(23)?,
                account_line: row.get(24)?,
                mail_provider: row.get(25)?,
                created_at: row.get(26)?,
                updated_at: row.get(27)?,
            })
        })?
        .collect::<Result<Vec<_>>>()?;

    Ok(rows)
}

pub fn delete_account_native(db_path: &Path, email: &str) -> Result<()> {
    let conn = Connection::open(db_path)?;
    conn.execute(
        "DELETE FROM account_devices WHERE email = ?",
        params![email.trim().to_lowercase()],
    )?;
    Ok(())
}
