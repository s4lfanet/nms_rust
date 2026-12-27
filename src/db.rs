//! Akses database NMS (SQLite) untuk rute yang sudah dipindah.

use crate::web::{hex, Client};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{path::Path, time::Duration};
use time::OffsetDateTime;

pub fn open(db: &Path) -> rusqlite::Result<Connection> {
    let conn = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    conn.busy_timeout(Duration::from_secs(30))?;
    Ok(conn)
}

fn or_default(v: Option<String>, default: &str) -> String {
    v.filter(|s| !s.is_empty())
        .unwrap_or_else(|| default.into())
}

fn system_config(conn: &Connection, key: &str, default: &str) -> rusqlite::Result<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT value FROM system_config WHERE key = ?1",
            [key],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()?
        .unwrap_or_else(|| Some(default.to_string())))
}

/// Isi `user` pada /api/auth/me.
pub fn user_json(conn: &Connection, user_id: i64) -> rusqlite::Result<Option<Value>> {
    let name = system_config(conn, "nms_name", "Salfanet NMS")?;
    let logo = system_config(conn, "nms_logo_url", "")?.filter(|s| !s.is_empty());
    conn.query_row(
        "SELECT u.id, u.full_name, u.username, r.name, r.permissions, u.is_super_admin,
                u.must_change_password, u.theme, u.language, u.phone
         FROM users u LEFT JOIN roles r ON r.id = u.role_id WHERE u.id = ?1",
        [user_id],
        |r| {
            let role: Option<String> = r.get(3)?;
            let permissions: Vec<String> = match &role {
                Some(_) => r
                    .get::<_, String>(4)?
                    .split(',')
                    .map(String::from)
                    .collect(),
                None => Vec::new(),
            };
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "full_name": r.get::<_, String>(1)?,
                "username": r.get::<_, String>(2)?,
                "role": role.unwrap_or_else(|| "User".into()),
                "permissions": permissions,
                "sidebar_name": name,
                "logo_url": logo,
                "is_super_admin": r.get::<_, Option<bool>>(5)?,
                "must_change_password": r.get::<_, Option<bool>>(6)?.unwrap_or(false),
                "theme": or_default(r.get(7)?, "system"),
                "language": or_default(r.get(8)?, "id"),
                "phone": r.get::<_, Option<String>>(9)?.unwrap_or_default(),
            }))
        },
    )
    .optional()
}

pub struct Login {
    pub id: i64,
    pub username: String,
    pub password_hash: String,
    pub must_change_password: bool,
}

pub fn find_login(conn: &Connection, username: &str) -> rusqlite::Result<Option<Login>> {
    conn.query_row(
        "SELECT id, username, password_hash, must_change_password FROM users WHERE username = ?1",
        [username],
        |r| {
            Ok(Login {
                id: r.get(0)?,
                username: r.get(1)?,
                password_hash: r.get(2)?,
                must_change_password: r.get::<_, Option<bool>>(3)?.unwrap_or(false),
            })
        },
    )
    .optional()
}

pub fn require_password_change(conn: &Connection, user_id: i64) -> rusqlite::Result<()> {
    conn.execute(
        "UPDATE users SET must_change_password = 1 WHERE id = ?1",
        [user_id],
    )?;
    Ok(())
}

pub struct Entry<'a> {
    /// Pengguna yang sedang login saat peristiwa terjadi: (id, username).
    pub actor: Option<(i64, &'a str)>,
    pub username: Option<&'a str>,
    pub action: &'a str,
    pub category: &'a str,
    pub target: &'a str,
    pub detail: &'a str,
}

fn cut(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

/// (bentuk yang disimpan SQLAlchemy, bentuk isoformat() yang di-hash)
pub fn timestamps(t: OffsetDateTime) -> (String, String) {
    let day = format!("{:04}-{:02}-{:02}", t.year(), u8::from(t.month()), t.day());
    let clock = format!("{:02}:{:02}:{:02}", t.hour(), t.minute(), t.second());
    let micro = t.microsecond();
    let stored = format!("{day} {clock}.{micro:06}");
    let iso = match micro {
        0 => format!("{day}T{clock}"),
        _ => format!("{day}T{clock}.{micro:06}"),
    };
    (stored, iso)
}

/// Waktu UTC sekarang dalam bentuk yang disimpan SQLAlchemy.
pub fn now_stored() -> String {
    timestamps(OffsetDateTime::now_utc()).0
}

/// helpers.log_action + audit_chain.compute_log_hash. Kunci tulis diambil di
/// awal supaya rantai hash tidak bercabang dengan penulisan dari Python.
pub fn log_action(conn: &mut Connection, client: &Client, e: &Entry) -> rusqlite::Result<()> {
    let user_id = e.actor.map(|(id, _)| id);
    let username = cut(e.username.or(e.actor.map(|(_, n)| n)).unwrap_or(""), 80);
    let target = cut(e.target, 200);
    let detail = cut(e.detail, 2000);
    let (stored, iso) = timestamps(OffsetDateTime::now_utc());

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute(
        "INSERT INTO action_logs (user_id, username, action, category, target, detail,
                                  ip_address, ip_country, user_agent, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        rusqlite::params![
            user_id,
            username,
            e.action,
            e.category,
            target,
            detail,
            client.ip,
            client.country,
            client.user_agent,
            stored
        ],
    )?;
    let id = tx.last_insert_rowid();
    let prev = tx
        .query_row(
            "SELECT hash FROM action_logs WHERE id < ?1 ORDER BY id DESC LIMIT 1",
            [id],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()?
        .flatten()
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "GENESIS".into());
    let user_id_text = user_id
        .filter(|v| *v != 0)
        .map_or(String::new(), |v| v.to_string());
    let payload = [
        id.to_string().as_str(),
        &user_id_text,
        &username,
        e.action,
        e.category,
        &target,
        &detail,
        &client.ip,
        &iso,
        &prev,
    ]
    .join("|");
    tx.execute(
        "UPDATE action_logs SET prev_hash = ?1, hash = ?2 WHERE id = ?3",
        rusqlite::params![prev, hex(&Sha256::digest(payload.as_bytes())), id],
    )?;
    tx.commit()
}
