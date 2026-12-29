//! Tambah/ubah/hapus perangkat MikroTik (routes_mikrotik.py).
//! Isian bertipe tak lazim atau yang ditolak diserahkan ke Python.

use super::Row;
use crate::{
    admin::{self, Note, Reply},
    config::Config,
    misc, olt,
};
use rusqlite::{params, types::Value as Sqlv, Connection, Result as Sql};
use serde_json::{json, Value};

fn plain(text: &str) -> bool {
    !text.chars().any(|c| c < ' ' || c == '\u{7f}')
}

/// Kolom yang diisi dari body. None = serahkan ke Python.
fn fields(cfg: &Config, data: &Row) -> Option<Vec<(&'static str, Sqlv)>> {
    let mut out = Vec::new();
    for key in ["name", "host", "api_user"] {
        if let Some(value) = data.get(key) {
            let text = value.as_str()?;
            if !plain(text) {
                return None;
            }
            out.push((key, Sqlv::Text(text.trim().to_string())));
        }
    }
    if let Some(value) = data.get("api_mode") {
        let mode = value
            .as_str()
            .filter(|m| !m.is_empty() && m.bytes().all(|b| b.is_ascii_alphabetic()))?;
        out.push(("api_mode", Sqlv::Text(mode.to_ascii_lowercase())));
    }
    for (key, top) in [("api_port", 65535), ("ping_batch", 100_000)] {
        if let Some(value) = data.get(key) {
            let number = value.as_i64().filter(|n| (1..=top).contains(n))?;
            out.push((key, Sqlv::Integer(number)));
        }
    }
    for key in ["api_ssl", "enabled", "ping_enabled"] {
        if let Some(value) = data.get(key) {
            out.push((key, Sqlv::Integer(value.as_bool()?.into())));
        }
    }
    if let Some(value) = data.get("ping_source") {
        let source = if value.as_str()? == "vps" {
            "vps"
        } else {
            "mikrotik"
        };
        out.push(("ping_source", Sqlv::Text(source.into())));
    }
    if let Some(value) = data.get("api_password") {
        let password = value.as_str()?;
        // Kosong = biarkan yang tersimpan.
        if !password.is_empty() {
            out.push(("api_password", Sqlv::Text(olt::encrypt(cfg, password)?)));
        }
    }
    Some(out)
}

fn note(action: &'static str, target: String, detail: String) -> Note {
    Note {
        action,
        category: "settings",
        target,
        detail,
    }
}

fn set(conn: &Connection, id: i64, values: Vec<(&'static str, Sqlv)>) -> Sql<()> {
    for (column, value) in values {
        conn.execute(
            &format!("UPDATE mikrotik_devices SET {column} = ?1 WHERE id = ?2"),
            params![value, id],
        )?;
    }
    Ok(())
}

fn text(device: &Value, key: &str) -> String {
    device[key].as_str().unwrap_or_default().to_string()
}

fn answer(device: Value, note: Note) -> Option<Reply> {
    admin::saved(json!({"success": true, "device": device}), note)
}

pub(super) fn create(conn: &Connection, cfg: &Config, data: &Row) -> Sql<Option<Reply>> {
    let Some(values) = fields(cfg, data) else {
        return Ok(None);
    };
    let filled = |key: &str| {
        values
            .iter()
            .any(|(k, v)| *k == key && matches!(v, Sqlv::Text(t) if !t.is_empty()))
    };
    if !filled("name") || !filled("host") {
        return Ok(None);
    }
    conn.execute(
        "INSERT INTO mikrotik_devices (tenant_id, name, host, api_mode, api_port, api_ssl, api_user,
             api_password, enabled, ping_enabled, ping_batch, ping_source, ros_uptime, ros_version,
             board, cpu_high_cycles, last_ok, last_error)
         VALUES (0, '', '', 'api', 8728, 0, '', '', 1, 1, 25, 'mikrotik', '', '', '', 0, 0, '')",
        [],
    )?;
    let id = conn.last_insert_rowid();
    set(conn, id, values)?;
    let Some(device) = misc::mikrotik_device(conn, cfg, id)? else {
        return Ok(None);
    };
    let detail = format!(
        "{}:{} mode={}",
        text(&device, "host"),
        device["api_port"],
        text(&device, "api_mode")
    );
    let entry = note("mikrotik_add", text(&device, "name"), detail);
    Ok(answer(device, entry))
}

pub(super) fn update(conn: &Connection, cfg: &Config, id: i64, data: &Row) -> Sql<Option<Reply>> {
    let Some(values) = fields(cfg, data) else {
        return Ok(None);
    };
    set(conn, id, values)?;
    let Some(device) = misc::mikrotik_device(conn, cfg, id)? else {
        return Ok(None);
    };
    let entry = note(
        "mikrotik_update",
        text(&device, "name"),
        text(&device, "host"),
    );
    Ok(answer(device, entry))
}

pub(super) fn delete(conn: &Connection, cfg: &Config, id: i64) -> Sql<Option<Reply>> {
    let Some(device) = misc::mikrotik_device(conn, cfg, id)? else {
        return Ok(None);
    };
    for table in ["onu_link_states", "pppoe_session_events"] {
        conn.execute(
            &format!("UPDATE {table} SET mikrotik_id = NULL WHERE mikrotik_id = ?1"),
            [id],
        )?;
    }
    conn.execute("DELETE FROM mikrotik_devices WHERE id = ?1", [id])?;
    Ok(admin::saved(
        json!({"success": true}),
        note("mikrotik_delete", text(&device, "name"), String::new()),
    ))
}
