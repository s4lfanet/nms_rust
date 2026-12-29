//! Pengaturan Keamanan MikroTik (mikrotik_security.get_settings/save_settings)
//! dan baca pengaturan kecil lain. Isian tak lazim diserahkan ke Python.

use super::Row;
use crate::{
    admin::{self, Note, Reply},
    extras,
};
use rusqlite::{Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};
use std::net::Ipv4Addr;

/// (kunci, bawaan, minimum, maksimum), urut seperti DEFAULTS Python.
const LIMITS: [(&str, i64, i64, i64); 15] = [
    ("mt_sec_enabled", 1, 0, 1),
    ("mt_sec_interval", 60, 30, 900),
    ("mt_sec_bf_threshold", 5, 2, 100),
    ("mt_sec_bf_minutes", 10, 1, 240),
    ("mt_sec_dist_threshold", 20, 5, 1000),
    ("mt_sec_quiet_minutes", 30, 5, 720),
    ("mt_sec_alert_success", 1, 0, 1),
    ("mt_sec_alert_new_ip", 1, 0, 1),
    ("mt_sec_alert_user_change", 1, 0, 1),
    ("mt_sec_ai_analysis", 1, 0, 1),
    ("mt_sec_retention_days", 30, 1, 365),
    ("mt_sec_alert_fw", 1, 0, 1),
    ("mt_sec_fw_digest_minutes", 60, 5, 1440),
    ("mt_sec_alert_audit", 1, 0, 1),
    ("mt_audit_hours", 24, 0, 168),
];
const FW_KEY: &str = "mt_sec_fw_lists";
const FW_DEFAULT: &str = "nms-portscan\nnms-portscan-lan\nnms-synflood\nnms-bruteforce";
const WHITELIST_KEY: &str = "mt_sec_whitelist";

fn stored(conn: &Connection, key: &str) -> Sql<Option<Option<String>>> {
    conn.query_row(
        "SELECT value FROM system_config WHERE key = ?1",
        [key],
        |r| r.get(0),
    )
    .optional()
}

/// None = nilai tersimpan tak lazim (biar Python yang menafsirkan).
fn current(conn: &Connection) -> Sql<Option<Map<String, Value>>> {
    let mut out = Map::new();
    for (key, default, low, high) in LIMITS {
        let value = match stored(conn, key)?.flatten().filter(|v| !v.is_empty()) {
            None => default,
            Some(text) => match text.parse::<i64>() {
                Ok(n) => n,
                Err(_) => return Ok(None),
            },
        };
        out.insert(key.into(), json!(value.clamp(low, high)));
    }
    let white = stored(conn, WHITELIST_KEY)?.flatten().unwrap_or_default();
    out.insert(WHITELIST_KEY.into(), json!(white));
    let lists = stored(conn, FW_KEY)?.flatten();
    out.insert(
        FW_KEY.into(),
        json!(lists.unwrap_or_else(|| FW_DEFAULT.into())),
    );
    Ok(Some(out))
}

pub(crate) fn settings_page(conn: &Connection) -> Sql<Option<Value>> {
    let Some(settings) = current(conn)? else {
        return Ok(None);
    };
    let limits: Map<String, Value> = LIMITS
        .iter()
        .map(|(key, _, low, high)| ((*key).into(), json!([low, high])))
        .collect();
    let ai = stored(conn, "ai_enabled")?.flatten();
    Ok(Some(json!({
        "success": true, "settings": settings, "limits": limits,
        "ai_enabled": ai.as_deref() == Some("1"),
    })))
}

fn tokens(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| c.is_ascii_whitespace() || c == ',' || c == ';' || c == '\u{b}')
        .filter(|t| !t.is_empty())
}

fn unique(mut items: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    items.retain(|i| seen.insert(i.clone()));
    items
}

/// str(ip_network(token, strict=False)) untuk IPv4; bentuk lain → None.
fn network(token: &str) -> Option<String> {
    let (address, bits) = token.split_once('/').unwrap_or((token, "32"));
    if bits.is_empty() || bits.len() > 2 || !bits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let bits: u32 = bits.parse().ok().filter(|b| *b <= 32)?;
    let address = u32::from(address.parse::<Ipv4Addr>().ok()?);
    let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
    Some(format!("{}/{bits}", Ipv4Addr::from(address & mask)))
}

/// Teks daftar dari body; hanya ASCII tanpa karakter kontrol aneh.
fn list_text(value: &Value, max: usize) -> Option<&str> {
    let text = match value {
        Value::Null => "",
        Value::String(s) => s,
        _ => return None,
    };
    let plain = text
        .bytes()
        .all(|b| (32..127).contains(&b) || b"\t\r\n".contains(&b));
    plain.then(|| &text[..text.len().min(max)])
}

pub(super) fn save(conn: &Connection, data: &Row) -> Sql<Option<Reply>> {
    // Semua isian disiapkan dulu supaya tidak ada yang tersimpan sebagian.
    let mut values: Vec<(&str, String)> = Vec::new();
    for (key, _, low, high) in LIMITS {
        let Some(value) = data.get(key) else {
            continue;
        };
        let number = value.as_i64().or_else(|| value.as_bool().map(i64::from));
        let Some(number) = number else {
            return Ok(None);
        };
        values.push((key, number.clamp(low, high).to_string()));
    }
    if let Some(value) = data.get(FW_KEY) {
        let Some(text) = list_text(value, 2000) else {
            return Ok(None);
        };
        let valid = |t: &&str| {
            t.len() <= 63
                && t.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
        };
        let mut names = unique(tokens(text).filter(valid).map(String::from).collect());
        names.truncate(20);
        values.push((FW_KEY, names.join("\n")));
    }
    if let Some(value) = data.get(WHITELIST_KEY) {
        let Some(text) = list_text(value, 4000) else {
            return Ok(None);
        };
        let Some(nets) = tokens(text).map(network).collect::<Option<Vec<_>>>() else {
            return Ok(None);
        };
        values.push((WHITELIST_KEY, unique(nets).join("\n")));
    }
    let mut changed = Vec::new();
    for (key, value) in values {
        if stored(conn, key)? != Some(Some(value.clone())) {
            extras::set_config(conn, key, &value)?;
            changed.push(key);
        }
    }
    let Some(settings) = current(conn)? else {
        return Ok(None);
    };
    let body = json!({"success": true, "changed": changed, "invalid": [], "settings": settings});
    Ok(if changed.is_empty() {
        admin::ok(body)
    } else {
        let detail: String = changed.join(", ").chars().take(300).collect();
        admin::saved(
            body,
            Note {
                action: "mikrotik_security_settings",
                category: "settings",
                target: "Keamanan MikroTik".into(),
                detail,
            },
        )
    })
}
