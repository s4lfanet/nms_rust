//! Simpan pengaturan: ambang server, penyedia info IP, dan konfigurasi bot.
//! Masukan bertipe tak lazim atau yang ditolak diserahkan ke Python.

use crate::{
    admin::{self, Me, Note, Reply},
    config::Config,
    db, extras, olt,
};
use axum::http::Method;
use rusqlite::{params, Connection, OptionalExtension, Result as Sql, TransactionBehavior};
use serde_json::{json, Map, Value};

type Row = Map<String, Value>;

#[derive(Clone, PartialEq, Debug)]
pub enum SettingsWrite {
    Thresholds,
    IpLookup,
    Bot(String),
}

pub fn route(method: &Method, path: &str) -> Option<SettingsWrite> {
    let parts: Vec<&str> = path.strip_prefix("/api/")?.split('/').collect();
    Some(match (method.as_str(), parts.as_slice()) {
        ("PUT", ["system", "server-thresholds"]) => SettingsWrite::Thresholds,
        ("PUT", ["ip-lookup", "settings"]) => SettingsWrite::IpLookup,
        ("PUT", ["bot-config", kind])
            if !kind.is_empty()
                && kind.len() <= 20
                && kind.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') =>
        {
            SettingsWrite::Bot((*kind).to_string())
        }
        _ => return None,
    })
}

fn config_value(conn: &Connection, key: &str) -> Sql<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT value FROM system_config WHERE key = ?1 LIMIT 1",
            [key],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()?
        .flatten())
}

// ─── Ambang kesehatan server ───

/// (kunci, bawaan, minimum, maksimum)
const LIMITS: [(&str, f64, f64, f64); 10] = [
    ("srv_cpu_warn", 80.0, 10.0, 100.0),
    ("srv_cpu_crit", 95.0, 10.0, 100.0),
    ("srv_mem_warn", 85.0, 10.0, 100.0),
    ("srv_mem_crit", 95.0, 10.0, 100.0),
    ("srv_disk_warn", 85.0, 10.0, 100.0),
    ("srv_disk_crit", 95.0, 10.0, 100.0),
    ("srv_load_warn", 1.5, 0.1, 20.0),
    ("srv_load_crit", 3.0, 0.1, 20.0),
    ("srv_alert_enabled", 1.0, 0.0, 1.0),
    ("srv_cycles", 3.0, 1.0, 20.0),
];

/// str() Python untuk angka JSON biasa.
fn python_number(value: &Value) -> Option<String> {
    let number = value.as_number()?;
    if let Some(i) = number.as_i64() {
        return Some(i.to_string());
    }
    let f = number.as_f64()?;
    if f != 0.0 && !(1e-4..1e15).contains(&f.abs()) {
        return None;
    }
    Some(if f.fract() == 0.0 {
        format!("{f:.1}")
    } else {
        f.to_string()
    })
}

fn thresholds(conn: &Connection, data: &Row) -> Sql<Option<Reply>> {
    let mut current = Vec::new();
    for (key, default, low, high) in LIMITS {
        let stored = config_value(conn, key)?.filter(|v| !v.is_empty());
        let value = match stored {
            // float() Python lebih longgar; teks tak lazim → Python.
            Some(text) => match text.parse::<f64>() {
                Ok(v) if v.is_finite() => v,
                _ => return Ok(None),
            },
            None => default,
        };
        current.push(value.clamp(low, high));
    }
    let mut next = current.clone();
    let mut shown = Vec::new();
    for (key, value) in data {
        let Some(at) = LIMITS.iter().position(|l| l.0 == key) else {
            continue;
        };
        let (Some(number), Some(repr)) = (value.as_f64(), python_number(value)) else {
            return Ok(None);
        };
        if !(LIMITS[at].2..=LIMITS[at].3).contains(&number) {
            return Ok(None);
        }
        next[at] = number;
        shown.push(format!("'{key}': {repr}"));
    }
    // Pasangan peringatan/kritis: indeks 0..8 berurutan.
    if (0..4).any(|i| next[2 * i] >= next[2 * i + 1]) {
        return Ok(None);
    }
    let mut out = Row::new();
    for (at, (key, ..)) in LIMITS.iter().enumerate() {
        let value = next[at];
        let number = if value.fract() == 0.0 {
            json!(value as i64)
        } else {
            json!(value)
        };
        if value != current[at] || data.contains_key(*key) {
            extras::set_config(conn, key, &number.to_string())?;
        }
        out.insert((*key).into(), number);
    }
    Ok(admin::saved(
        json!({"success": true, "thresholds": out}),
        Note {
            action: "server_thresholds",
            category: "system",
            target: "server".into(),
            detail: format!("{{{}}}", shown.join(", ")),
        },
    ))
}

// ─── Penyedia info IP ───

fn ip_lookup(conn: &Connection, cfg: &Config, data: &Row) -> Sql<Option<Reply>> {
    const PROVIDERS: [&str; 3] = ["off", "ipinfo", "ip-api"];
    match data.get("provider") {
        None | Some(Value::Null) => {}
        Some(Value::String(p)) => {
            if PROVIDERS.contains(&p.as_str()) {
                extras::set_config(conn, "ip_lookup_provider", p)?;
            }
        }
        Some(_) => return Ok(None),
    }
    let token_sent = data.contains_key("token");
    if token_sent {
        let token = match &data["token"] {
            Value::Null => "",
            Value::String(s) => s.trim(),
            _ => return Ok(None),
        };
        let token: String = token.chars().take(100).collect();
        let Some(sealed) = olt::encrypt(cfg, &token) else {
            return Ok(None);
        };
        extras::set_config(conn, "ip_lookup_token", &sealed)?;
    }
    conn.execute("DELETE FROM ip_info WHERE error != ''", [])?;
    let token = olt::decrypt(
        cfg,
        &config_value(conn, "ip_lookup_token")?.unwrap_or_default(),
    );
    let has_token = !token.is_empty();
    let mut provider = config_value(conn, "ip_lookup_provider")?.unwrap_or_default();
    if provider.is_empty() {
        provider = if has_token { "ipinfo" } else { "off" }.into();
    }
    if !PROVIDERS.contains(&provider.as_str()) {
        provider = "off".into();
    }
    let note = Note {
        action: "ip_lookup_settings",
        category: "system",
        target: provider.clone(),
        detail: format!(
            "Penyedia info IP diubah{}",
            if token_sent {
                " (token diperbarui)"
            } else {
                ""
            }
        ),
    };
    Ok(admin::saved(
        json!({"success": true, "provider": provider, "has_token": has_token}),
        note,
    ))
}

// ─── Konfigurasi bot ───

fn bot(conn: &Connection, cfg: &Config, kind: &str, data: &Row) -> Sql<Option<Reply>> {
    const FIELDS: [&str; 6] = [
        "enabled",
        "bot_token",
        "chat_id",
        "api_url",
        "api_key",
        "phone_number",
    ];
    // Tipe harus sesuai kolom; selain itu Python yang menentukan.
    let well_typed = data.iter().all(|(key, value)| match key.as_str() {
        "enabled" => value.is_boolean(),
        "bot_token" | "chat_id" | "api_url" | "api_key" | "phone_number" | "provider"
        | "sender" => value.is_string(),
        _ => true,
    });
    if !well_typed {
        return Ok(None);
    }
    let found: Option<i64> = conn
        .query_row(
            "SELECT id FROM bot_config WHERE bot_type = ?1 LIMIT 1",
            [kind],
            |r| r.get(0),
        )
        .optional()?;
    let id = match found {
        Some(id) => id,
        None => {
            conn.execute(
                "INSERT INTO bot_config (bot_type, enabled, bot_token, chat_id, api_url, api_key,
                                         phone_number, created_at)
                 VALUES (?1, 0, '', '', '', '', '', ?2)",
                params![kind, db::now_stored()],
            )?;
            conn.last_insert_rowid()
        }
    };
    // `column` selalu konstanta dari FIELDS.
    let set = |column: &str, value: &dyn rusqlite::ToSql| {
        conn.execute(
            &format!("UPDATE bot_config SET {column} = ?1 WHERE id = ?2"),
            params![value, id],
        )
    };
    let store = |column: &str, text: &str| -> Sql<bool> {
        if column == "bot_token" || column == "api_key" {
            let Some(sealed) = olt::encrypt(cfg, text) else {
                return Ok(false);
            };
            set(column, &sealed)?;
        } else {
            set(column, &text)?;
        }
        Ok(true)
    };
    let text = |key: &str| data.get(key).and_then(Value::as_str);
    let whatsapp = kind == "whatsapp";
    if whatsapp {
        if let Some(provider) = text("provider") {
            if !store("bot_token", provider.trim())? {
                return Ok(None);
            }
        }
        if let Some(sender) = text("sender").filter(|_| !data.contains_key("chat_id")) {
            store("chat_id", sender.trim())?;
        }
    }
    for field in FIELDS {
        let Some(value) = data.get(field) else {
            continue;
        };
        if whatsapp && field == "bot_token" && data.contains_key("provider") {
            continue;
        }
        if let Some(on) = value.as_bool() {
            set(field, &on)?;
            continue;
        }
        let value = value.as_str().unwrap_or("");
        let secret = field == "bot_token" || field == "api_key";
        // Nilai tersamar dari halaman tidak menimpa rahasia.
        if secret && (value.contains("...") || value == "***") {
            continue;
        }
        if !store(field, value)? {
            return Ok(None);
        }
    }
    if data.get("enabled") == Some(&Value::Bool(true)) {
        let flag = match kind {
            "telegram" => Some("notify_telegram"),
            "whatsapp" => Some("notify_whatsapp"),
            "whatsapp_native" => Some("notify_whatsapp_native"),
            _ => None,
        };
        if let Some(flag) = flag {
            conn.execute(&format!("UPDATE alert_rules SET {flag} = 1"), [])?;
        }
    }
    Ok(admin::ok(json!({"success": true})))
}

pub fn run(
    conn: &mut Connection,
    cfg: &Config,
    me: &Me,
    write: SettingsWrite,
    data: &Row,
) -> Sql<Option<Reply>> {
    let allowed = match write {
        SettingsWrite::Bot(_) => me.has("customization"),
        _ => me.super_admin,
    };
    if !allowed {
        return Ok(None);
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let reply = match &write {
        SettingsWrite::Thresholds => thresholds(&tx, data)?,
        SettingsWrite::IpLookup => ip_lookup(&tx, cfg, data)?,
        SettingsWrite::Bot(kind) => bot(&tx, cfg, kind, data)?,
    };
    if reply.is_some() {
        tx.commit()?;
    }
    Ok(reply)
}
