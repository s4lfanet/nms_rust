//! Simpan pengaturan: ambang server, penyedia info IP, dan konfigurasi bot.
//! Masukan bertipe tak lazim atau yang ditolak diserahkan ke Python.

use crate::{
    admin::{self, Me, Note, Reply},
    config::Config,
    db, extras, olt, settings_read,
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
    Ai,
    AcsLabel(i64),
    AcsCr(i64),
    AcsCrDelete(i64),
    Trap,
    Flow,
    Syslog,
    MikrotikAdd,
    Mikrotik(i64),
    MikrotikDelete(i64),
    MikrotikSecurity,
    Snmp,
}

mod collectors;
mod mikrotik;
pub(crate) mod security;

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
        ("POST", ["ai", "settings"]) => SettingsWrite::Ai,
        ("PUT", ["acs", "devices", id, "label"]) => SettingsWrite::AcsLabel(number(id)?),
        ("PUT", ["acs", "devices", id, "cr"]) => SettingsWrite::AcsCr(number(id)?),
        ("DELETE", ["acs", "devices", id, "cr"]) => SettingsWrite::AcsCrDelete(number(id)?),
        ("PUT", ["snmp", "settings"]) => SettingsWrite::Snmp,
        ("PUT", ["traps", "settings"]) => SettingsWrite::Trap,
        ("PUT", ["flow", "settings"]) => SettingsWrite::Flow,
        ("POST", ["syslog", "settings"]) => SettingsWrite::Syslog,
        ("POST", ["mikrotik"]) => SettingsWrite::MikrotikAdd,
        ("PUT", ["mikrotik", id]) => SettingsWrite::Mikrotik(number(id)?),
        ("DELETE", ["mikrotik", id]) => SettingsWrite::MikrotikDelete(number(id)?),
        ("PUT", ["mikrotik", "security", "settings"]) => SettingsWrite::MikrotikSecurity,
        _ => return None,
    })
}

fn number(text: &str) -> Option<i64> {
    if text.is_empty() || text.len() > 9 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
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

// ─── Pengaturan AI ───

fn ai_settings(conn: &Connection, cfg: &Config, data: &Row) -> Sql<Option<Reply>> {
    const KEYS: [&str; 10] = [
        "ai_enabled",
        "ai_provider",
        "ai_base_url",
        "ai_model",
        "ai_max_tokens",
        "ai_allowed_senders",
        "ai_channel_whatsapp",
        "ai_channel_telegram",
        "ai_stt_base_url",
        "ai_stt_model",
    ];
    // str() Python hanya ditiru untuk teks, boolean, dan bilangan bulat.
    let shown = |value: Option<&Value>| match value {
        None => Some("None".to_string()),
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Bool(b)) => Some(if *b { "True" } else { "False" }.into()),
        Some(Value::Number(n)) => n.as_i64().map(|i| i.to_string()),
        Some(_) => None,
    };
    match data.get("ai_provider") {
        None => {}
        Some(Value::String(p)) if ["", "anthropic", "openai"].contains(&p.as_str()) => {}
        Some(_) => return Ok(None),
    }
    for key in KEYS {
        let Some(value) = data.get(key) else {
            continue;
        };
        let text = match value {
            Value::Bool(b) => (if *b { "1" } else { "0" }).to_string(),
            Value::String(_) | Value::Number(_) => match shown(Some(value)) {
                Some(text) => text,
                None => return Ok(None),
            },
            _ => return Ok(None),
        };
        let text: String = text.trim().chars().take(2000).collect();
        extras::set_config(conn, key, &text)?;
    }
    for (field, clear, key) in [
        ("api_key", "clear_api_key", "ai_api_key_enc"),
        ("stt_api_key", "clear_stt_api_key", "ai_stt_key_enc"),
    ] {
        match data.get(field) {
            None | Some(Value::Null) => {}
            Some(Value::String(s)) => {
                if !s.is_empty() {
                    let Some(sealed) = olt::encrypt(cfg, s.trim()) else {
                        return Ok(None);
                    };
                    extras::set_config(conn, key, &sealed)?;
                }
            }
            Some(_) => return Ok(None),
        }
        match data.get(clear) {
            None | Some(Value::Null | Value::Bool(false)) => {}
            Some(Value::Bool(true)) => extras::set_config(conn, key, "")?,
            Some(_) => return Ok(None),
        }
    }
    let (Some(provider), Some(enabled)) = (
        shown(data.get("ai_provider")),
        shown(data.get("ai_enabled")),
    ) else {
        return Ok(None);
    };
    let Some(mut current) = settings_read::ai(conn, cfg)? else {
        return Ok(None);
    };
    Ok(admin::saved(
        json!({"success": true, "config": current["config"].take()}),
        Note {
            action: "ai_settings",
            category: "settings",
            target: String::new(),
            detail: format!("provider={provider} enabled={enabled}"),
        },
    ))
}

// ─── Label & kredensial CR modem ───

fn device_exists(conn: &Connection, id: i64) -> Sql<bool> {
    Ok(conn
        .query_row("SELECT 1 FROM acs_devices WHERE id = ?1", [id], |_| Ok(()))
        .optional()?
        .is_some())
}

/// str(nilai or '') untuk teks/null saja.
fn optional_text<'a>(data: &'a Row, key: &str) -> Option<&'a str> {
    match data.get(key) {
        None | Some(Value::Null) => Some(""),
        Some(Value::String(s)) => Some(s),
        Some(_) => None,
    }
}

fn acs_note(action: &'static str, id: i64, detail: String) -> Note {
    Note {
        action,
        category: "acs",
        target: id.to_string(),
        detail,
    }
}

fn label(conn: &Connection, me: &Me, id: i64, data: &Row) -> Sql<Option<Reply>> {
    let Some(label) = optional_text(data, "label").map(str::trim) else {
        return Ok(None);
    };
    if !device_exists(conn, id)? || label.chars().count() > 100 || label.chars().any(|c| c < ' ') {
        return Ok(None);
    }
    if label.is_empty() {
        conn.execute("DELETE FROM acs_device_label WHERE device_id = ?1", [id])?;
    } else {
        let changed = conn.execute(
            "UPDATE acs_device_label SET label = ?1, updated_by = ?2, updated_at = ?3
             WHERE device_id = ?4",
            params![label, me.username, db::now_stored(), id],
        )?;
        if changed == 0 {
            conn.execute(
                "INSERT INTO acs_device_label (device_id, label, updated_by, updated_at)
                 VALUES (?1, ?2, ?3, ?4)",
                params![id, label, me.username, db::now_stored()],
            )?;
        }
    }
    Ok(admin::saved(
        json!({"success": true, "label": (!label.is_empty()).then_some(label)}),
        acs_note("acs_label", id, label.to_string()),
    ))
}

fn cr_text_ok(text: &str) -> bool {
    text.chars().count() <= 128 && !text.chars().any(|c| c < ' ' || c == '"' || c == '\\')
}

fn cr_set(conn: &Connection, cfg: &Config, me: &Me, id: i64, data: &Row) -> Sql<Option<Reply>> {
    let Some(user) = optional_text(data, "username").map(str::trim) else {
        return Ok(None);
    };
    let password = match data.get("password") {
        None | Some(Value::Null) => "",
        Some(Value::String(s)) => s,
        Some(_) => return Ok(None),
    };
    if !device_exists(conn, id)? || user.is_empty() || !cr_text_ok(user) || !cr_text_ok(password) {
        return Ok(None);
    }
    let found: Option<String> = conn
        .query_row(
            "SELECT password_enc FROM acs_device_cr WHERE device_id = ?1",
            [id],
            |r| r.get(0),
        )
        .optional()?;
    let sealed = if password.is_empty() {
        None
    } else {
        match olt::encrypt(cfg, password) {
            Some(sealed) => Some(sealed),
            None => return Ok(None),
        }
    };
    let has_password = match (&found, &sealed) {
        (None, None) => return Ok(None),
        (None, Some(sealed)) => {
            conn.execute(
                "INSERT INTO acs_device_cr (device_id, username, password_enc, updated_at, updated_by)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![id, user, sealed, db::now_stored(), me.username],
            )?;
            true
        }
        (Some(old), sealed) => {
            let stored = sealed.as_ref().unwrap_or(old);
            conn.execute(
                "UPDATE acs_device_cr SET username = ?1, password_enc = ?2, updated_at = ?3,
                        updated_by = ?4 WHERE device_id = ?5",
                params![user, stored, db::now_stored(), me.username, id],
            )?;
            !stored.is_empty()
        }
    };
    Ok(admin::saved(
        json!({"success": true, "username": user, "has_password": has_password}),
        acs_note(
            "acs_cr_set",
            id,
            "kredensial Connection Request modem diperbarui".into(),
        ),
    ))
}

fn cr_delete(conn: &Connection, id: i64) -> Sql<Option<Reply>> {
    if !device_exists(conn, id)? {
        return Ok(None);
    }
    conn.execute("DELETE FROM acs_device_cr WHERE device_id = ?1", [id])?;
    Ok(admin::saved(
        json!({"success": true, "username": "", "has_password": false}),
        acs_note("acs_cr_delete", id, String::new()),
    ))
}

pub fn run(
    conn: &mut Connection,
    cfg: &Config,
    me: &Me,
    write: SettingsWrite,
    data: &Row,
) -> Sql<Option<Reply>> {
    let cr = || me.has("view_onus") && me.has("genieacs_manage") && me.has("configure_onu");
    let allowed = match write {
        SettingsWrite::Bot(_) => me.has("customization"),
        SettingsWrite::AcsLabel(_) => me.has("genieacs_manage"),
        SettingsWrite::AcsCr(_) | SettingsWrite::AcsCrDelete(_) => cr(),
        SettingsWrite::Trap | SettingsWrite::Flow | SettingsWrite::Syslog => {
            me.has("settings_ip_olts")
        }
        SettingsWrite::MikrotikAdd
        | SettingsWrite::Mikrotik(_)
        | SettingsWrite::MikrotikDelete(_)
        | SettingsWrite::MikrotikSecurity
        | SettingsWrite::Snmp => me.has("settings_ip_olts"),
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
        SettingsWrite::Ai => ai_settings(&tx, cfg, data)?,
        SettingsWrite::AcsLabel(id) => label(&tx, me, *id, data)?,
        SettingsWrite::AcsCr(id) => cr_set(&tx, cfg, me, *id, data)?,
        SettingsWrite::AcsCrDelete(id) => cr_delete(&tx, *id)?,
        SettingsWrite::Trap => collectors::trap(&tx, cfg, data)?,
        SettingsWrite::Flow => collectors::flow(&tx, data)?,
        SettingsWrite::Syslog => collectors::syslog(&tx, data)?,
        SettingsWrite::MikrotikAdd => mikrotik::create(&tx, cfg, data)?,
        SettingsWrite::Mikrotik(id) => mikrotik::update(&tx, cfg, *id, data)?,
        SettingsWrite::MikrotikDelete(id) => mikrotik::delete(&tx, cfg, *id)?,
        SettingsWrite::MikrotikSecurity => security::save(&tx, data)?,
        SettingsWrite::Snmp => crate::snmp_settings::save(&tx, cfg, data)?,
    };
    if reply.is_some() {
        tx.commit()?;
    }
    Ok(reply)
}
