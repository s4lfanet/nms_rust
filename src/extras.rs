//! Simpan/ubah/hapus lanjutan: kustomisasi tampilan, pengaturan sistem & ZTP,
//! jalur fiber, port OTB, kunci pin peta, catatan insiden, langganan push.
//!
//! Sama seperti writes.rs: hanya jalur sukses yang lazim; selain itu Python.

use crate::{
    admin::{self, saved, Me, Note, Reply},
    db, field, olt, web,
};
use axum::http::Method;
use axum::http::StatusCode;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use rusqlite::{params, Connection, OptionalExtension, Result as Sql, TransactionBehavior};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

type Data = Map<String, Value>;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Extra {
    ResetColumns,
    SaveColumns,
    SignalFilter,
    RxColors,
    SystemConfig,
    Ztp,
    CreatePath,
    UpdatePath(i64),
    DeletePath(i64),
    DeletePon(i64),
    OtbPort(i64),
    MapLock(i64),
    IncidentNote(i64),
    IncidentStatus(i64),
    PushSubscribe,
    PushUnsubscribe,
    DeleteBackup(i64, i64),
    DnsDomain(i64),
    CreateToken,
    RevokeToken(i64),
    AutoBackup(i64),
    BackupAuto,
    MapsLink,
}

fn number(text: &str) -> Option<i64> {
    if text.is_empty() || text.len() > 18 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

pub fn route(method: &Method, path: &str) -> Option<Extra> {
    use Extra::*;
    let parts: Vec<&str> = path.strip_prefix("/api/")?.split('/').collect();
    Some(match (method.as_str(), parts.as_slice()) {
        ("POST", ["customization", "reset"]) => ResetColumns,
        ("POST", ["customization", "column"]) => SaveColumns,
        ("POST", ["customization", "signal-filter"]) => SignalFilter,
        ("POST", ["customization", "rx-colors"]) => RxColors,
        ("PUT", ["system-config"]) => SystemConfig,
        ("POST", ["ztp-config"]) => Ztp,
        ("POST", ["ftth", "paths"]) => CreatePath,
        ("PUT", ["ftth", "paths", id]) => UpdatePath(number(id)?),
        ("DELETE", ["ftth", "paths", id]) => DeletePath(number(id)?),
        ("DELETE", ["ftth", "pon", id]) => DeletePon(number(id)?),
        ("PUT", ["ftth", "otb-port", id]) => OtbPort(number(id)?),
        ("POST", ["onu", id, "map-lock"]) => MapLock(number(id)?),
        ("POST", ["incidents", id, "notes"]) => IncidentNote(number(id)?),
        ("POST", ["incidents", id, "status"]) => IncidentStatus(number(id)?),
        ("POST", ["push", "subscribe"]) => PushSubscribe,
        ("POST", ["push", "unsubscribe"]) => PushUnsubscribe,
        ("PUT", ["olt", olt, "auto-backup"]) => AutoBackup(number(olt)?),
        ("PUT", ["system", "backup-auto"]) => BackupAuto,
        ("POST", ["ftth", "parse-maps-link"]) => MapsLink,
        ("DELETE", ["olt", olt, "backup", id]) => DeleteBackup(number(olt)?, number(id)?),
        ("PUT", ["dnsmon", "domains", id]) => DnsDomain(number(id)?),
        ("POST", ["v1", "tokens"]) => CreateToken,
        ("POST", ["v1", "tokens", id, "revoke"]) => RevokeToken(number(id)?),
        _ => return None,
    })
}

/// Ambil koordinat dari tautan Google Maps atau teks "lat,lng".
fn maps_link(data: &Data) -> Option<Reply> {
    const PATTERNS: [&str; 5] = [
        r"@(-?[0-9]+\.?[0-9]*),(-?[0-9]+\.?[0-9]*)",
        r"q=(-?[0-9]+\.?[0-9]*),(-?[0-9]+\.?[0-9]*)",
        r"ll=(-?[0-9]+\.?[0-9]*),(-?[0-9]+\.?[0-9]*)",
        r"center=(-?[0-9]+\.?[0-9]*),(-?[0-9]+\.?[0-9]*)",
        r"(-?[0-9]{1,3}\.[0-9]+)\s*,\s*(-?[0-9]{1,3}\.[0-9]+)",
    ];
    let text = string(data, "text", "")?;
    let text = text.trim();
    // \d Python juga mencakup angka non-ASCII.
    if text.chars().any(|c| !c.is_ascii() && c.is_numeric()) {
        return None;
    }
    if text.is_empty() {
        return admin::status(
            StatusCode::BAD_REQUEST,
            json!({"success": false, "message": "No text provided"}),
        );
    }
    for pattern in PATTERNS {
        let Some(found) = regex::Regex::new(pattern).ok()?.captures(text) else {
            continue;
        };
        let lat: f64 = found[1].parse().ok()?;
        let lng: f64 = found[2].parse().ok()?;
        if (-90.0..=90.0).contains(&lat) && (-180.0..=180.0).contains(&lng) {
            return admin::ok(json!({"success": true, "lat": lat, "lng": lng}));
        }
    }
    admin::ok(json!({"success": false,
        "message": "Tidak dapat menemukan koordinat. Format: lat,lng atau URL Google Maps."}))
}

/// int(str) Python untuk bentuk yang lazim saja.
fn hhmm(text: &str) -> Option<String> {
    let Some((hour, rest)) = text.split_once(':') else {
        return Some(String::new());
    };
    let minute = rest.split(':').next().unwrap_or("");
    let plain = |p: &str| !p.is_empty() && p.len() <= 4 && p.bytes().all(|b| b.is_ascii_digit());
    if !plain(hour) || !plain(minute) {
        return None;
    }
    let (h, m): (u32, u32) = (hour.parse().ok()?, minute.parse().ok()?);
    Some(if h <= 23 && m <= 59 {
        format!("{h:02}:{m:02}")
    } else {
        String::new()
    })
}

fn auto_backup(conn: &mut Connection, id: i64, data: &Data) -> Sql<Option<Reply>> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let found: Option<String> = tx
        .query_row("SELECT name FROM olts WHERE id = ?1", [id], |r| r.get(0))
        .optional()?;
    let Some(name) = found else {
        return Ok(None);
    };
    let set = |column: &str, value: rusqlite::types::Value| {
        // `column` konstanta dari fungsi ini.
        let sql = format!("UPDATE olts SET {column} = ?1 WHERE id = ?2");
        tx.execute(&sql, params![value, id]).map(|_| ())
    };
    if let Some(v) = data.get("enabled") {
        let Some(v) = v.as_bool() else {
            return Ok(None);
        };
        set("auto_backup_enabled", i64::from(v).into())?;
    }
    if let Some(v) = data.get("interval") {
        let Some(v) = v.as_i64() else {
            return Ok(None);
        };
        set("auto_backup_interval", v.max(1).into())?;
    }
    if let Some(v) = data.get("unit") {
        let unit = match v.as_str() {
            Some("days") => "days",
            _ => "hours",
        };
        set("auto_backup_unit", unit.to_string().into())?;
    }
    if let Some(v) = data.get("time") {
        let Some(time) = v.as_str().and_then(|s| hhmm(s.trim())) else {
            return Ok(None);
        };
        set("auto_backup_time", time.into())?;
    }
    let (enabled, interval, unit, at): (Option<i64>, Option<i64>, Option<String>, Option<String>) =
        tx.query_row(
            "SELECT auto_backup_enabled, auto_backup_interval, auto_backup_unit,
                    auto_backup_time FROM olts WHERE id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )?;
    // Nilai kosong di database membuat Python menjawab lain.
    let (Some(interval), Some(unit)) = (interval, unit.filter(|u| !u.is_empty())) else {
        return Ok(None);
    };
    tx.commit()?;
    let word = if enabled.unwrap_or(0) != 0 {
        "enabled"
    } else {
        "disabled"
    };
    let mut detail = format!(
        "Auto-backup {word}, interval={interval}{}",
        unit.chars().take(1).collect::<String>()
    );
    if let Some(at) = at.as_deref().filter(|a| !a.is_empty()) {
        detail += &format!(", time={at}");
    }
    let body = json!({"success": true, "message": format!("Auto-backup {word}"),
        "auto_backup_enabled": enabled.map(|v| v != 0), "auto_backup_interval": interval,
        "auto_backup_unit": unit, "auto_backup_time": at});
    Ok(admin::saved(
        body,
        note("toggle_auto_backup", "olt", &name, detail),
    ))
}

/// json.dumps Python (pemisah bawaan, ensure_ascii). None = bentuk yang
/// tidak bisa ditiru persis.
pub(crate) fn dumps(value: &Value) -> Option<String> {
    Some(match value {
        Value::Null => "null".into(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => match n.as_i64() {
            Some(i) => i.to_string(),
            None => float(n.as_f64().filter(|_| n.is_f64())?)?,
        },
        Value::String(s) => quote(s)?,
        Value::Array(list) => {
            let parts: Option<Vec<String>> = list.iter().map(dumps).collect();
            format!("[{}]", parts?.join(", "))
        }
        Value::Object(map) => {
            let parts: Option<Vec<String>> = map
                .iter()
                .map(|(k, v)| Some(format!("{}: {}", quote(k)?, dumps(v)?)))
                .collect();
            format!("{{{}}}", parts?.join(", "))
        }
    })
}

/// repr(float) Python untuk rentang tanpa notasi ilmiah.
fn float(value: f64) -> Option<String> {
    (value == 0.0 || (1e-4..1e16).contains(&value.abs())).then(|| format!("{value:?}"))
}

fn quote(text: &str) -> Option<String> {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c < ' ' || c == '\u{7f}' => return None,
            c if c.is_ascii() => out.push(c),
            c => {
                for unit in c.encode_utf16(&mut [0; 2]) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
    Some(out)
}

/// Python menolak karakter kontrol pada jalur yang menuju CLI OLT.
fn clean(value: &Value) -> bool {
    match value {
        Value::String(s) => !s.chars().any(|c| c < ' ' || c == '\u{7f}'),
        Value::Array(list) => list.iter().all(clean),
        Value::Object(map) => map.values().all(clean),
        _ => true,
    }
}

fn done() -> Option<Reply> {
    admin::ok(json!({"success": true}))
}

fn note(action: &'static str, category: &'static str, target: &str, detail: String) -> Note {
    Note {
        action,
        category,
        target: target.into(),
        detail,
    }
}

pub(crate) fn set_config(conn: &Connection, key: &str, value: &str) -> Sql<()> {
    let changed = conn.execute(
        "UPDATE system_config SET value = ?1 WHERE key = ?2",
        params![value, key],
    )?;
    if changed == 0 {
        conn.execute(
            "INSERT INTO system_config (key, value, updated_at) VALUES (?1, ?2, ?3)",
            params![key, value, db::now_stored()],
        )?;
    }
    Ok(())
}

fn exists(conn: &Connection, sql: &str, id: i64) -> Sql<bool> {
    Ok(conn.query_row(sql, [id], |_| Ok(())).optional()?.is_some())
}

/// Teks opsional: tidak dikirim → bawaan; bukan teks → None.
fn string<'a>(data: &'a Data, key: &str, default: &'a str) -> Option<&'a str> {
    data.get(key).map_or(Some(default), Value::as_str)
}

struct Column<'a> {
    name: &'a str,
    key: &'a str,
    desktop: bool,
    mobile: bool,
}

fn columns(data: &Data) -> Option<Vec<Column<'_>>> {
    let list = match data.get("columns") {
        None => return Some(Vec::new()),
        Some(value) => value.as_array()?,
    };
    list.iter()
        .map(|item| {
            let item = item.as_object()?;
            let flag = |key: &str, default| item.get(key).map_or(Some(default), Value::as_bool);
            Some(Column {
                name: item.get("name")?.as_str()?,
                key: item.get("key")?.as_str()?,
                desktop: flag("desktop", true)?,
                mobile: flag("mobile", false)?,
            })
        })
        .collect()
}

fn replace_columns(conn: &Connection, list: &[Column]) -> Sql<()> {
    conn.execute("DELETE FROM onu_custom_columns", [])?;
    for (i, column) in list.iter().enumerate() {
        conn.execute(
            "INSERT INTO onu_custom_columns
                 (column_key, column_name, visible_desktop, visible_mobile, sort_order)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                column.key,
                column.name,
                column.desktop,
                column.mobile,
                i as i64
            ],
        )?;
    }
    Ok(())
}

const DEFAULT_COLUMNS: [(&str, &str); 11] = [
    ("OLT", "olt"),
    ("Name", "name"),
    ("Description", "description"),
    ("PPPoE", "pppoe"),
    ("ONU ID", "onu_id_str"),
    ("Status", "status"),
    ("RX OLT", "rx_power"),
    ("RX ONU", "onu_rx_power"),
    ("SN / MAC", "serial_number"),
    ("Actual Type", "actual_type"),
    ("Action", "action"),
];

const OPEN_KEYS: [&str; 8] = [
    "alert_check_interval",
    "timezone",
    "odp_outage_threshold",
    "outage_correlation_enabled",
    "outage_ratio_threshold",
    "escalation_enabled",
    "escalation_ack_minutes",
    "escalation_ttr_hours",
];

fn system_config(conn: &mut Connection, me: &Me, data: &Data) -> Sql<Option<Reply>> {
    if !me.super_admin
        && (!me.has("customization") || data.keys().any(|k| !OPEN_KEYS.contains(&k.as_str())))
    {
        return Ok(None);
    }
    // str(value) Python hanya ditiru untuk teks, bilangan bulat, dan boolean.
    let values: Option<Vec<(&String, String)>> = data
        .iter()
        .map(|(key, value)| {
            let text = match value {
                Value::String(s) => s.clone(),
                Value::Bool(true) => "True".into(),
                Value::Bool(false) => "False".into(),
                Value::Number(n) => n.as_i64()?.to_string(),
                _ => return None,
            };
            Some((key, text))
        })
        .collect();
    let Some(values) = values else {
        return Ok(None);
    };
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    for (key, value) in values {
        set_config(&tx, key, &value)?;
    }
    tx.commit()?;
    Ok(done())
}

fn ztp(conn: &mut Connection, data: &Data) -> Sql<Option<Reply>> {
    let ids = |key: &str| -> Option<String> {
        let list = match data.get(key) {
            None => return Some(String::new()),
            Some(value) => value.as_array()?,
        };
        let numbers: Option<Vec<String>> = list
            .iter()
            .map(|v| v.as_i64().map(|i| i.to_string()))
            .collect();
        Some(numbers?.join(","))
    };
    let enabled = data.get("ztp_enabled").map_or(Some(false), Value::as_bool);
    let (Some(enabled), Some(vlans), Some(allowed), Some(profile), Some(traffic), Some(sla)) = (
        enabled,
        ids("ztp_vlans"),
        ids("ztp_allowed_olts"),
        string(data, "ztp_profile", ""),
        string(data, "ztp_traffic_profile", ""),
        string(data, "ztp_epon_sla", ""),
    ) else {
        return Ok(None);
    };
    let mode = match data.get("ztp_vlan_mode").and_then(Value::as_str) {
        Some("untag") => "untag",
        _ => "tag",
    };
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    for (key, value) in [
        ("ztp_enabled", if enabled { "true" } else { "false" }),
        ("ztp_vlans", vlans.as_str()),
        ("ztp_vlan_mode", mode),
        ("ztp_profile", profile),
        ("ztp_traffic_profile", traffic),
        ("ztp_epon_sla", sla),
        ("ztp_allowed_olts", allowed.as_str()),
    ] {
        set_config(&tx, key, value)?;
    }
    tx.commit()?;
    Ok(admin::ok(
        json!({"success": true, "message": "Pengaturan ZTP disimpan"}),
    ))
}

fn signal_filter(conn: &mut Connection, data: &Data) -> Sql<Option<Reply>> {
    let level = |key: &str, default: f64| data.get(key).map_or(Some(default), Value::as_f64);
    let (Some(critical), Some(good)) = (
        level("critical_threshold", -28.0),
        level("good_threshold", -26.0),
    ) else {
        return Ok(None);
    };
    if critical >= good || critical < -40.0 || good > -10.0 {
        return Ok(None);
    }
    let change: f64 = format!("{:.1}", good - critical).parse().unwrap_or(0.0);
    let (Some(shown_critical), Some(shown_good)) = (float(critical), float(good)) else {
        return Ok(None);
    };
    let changed = conn.execute(
        "UPDATE alert_rules SET rx_threshold = ?1, rx_change_threshold = ?2
         WHERE id = (SELECT id FROM alert_rules LIMIT 1)",
        params![critical, change],
    )?;
    if changed == 0 {
        return Ok(None);
    }
    Ok(saved(
        json!({"success": true}),
        note(
            "customization_save",
            "general",
            "signal-filter",
            format!("Critical={shown_critical} Good={shown_good}"),
        ),
    ))
}

fn rx_colors(conn: &mut Connection, data: &Data) -> Sql<Option<Reply>> {
    let Some(ranges) = data.get("ranges").and_then(Value::as_array) else {
        return Ok(None);
    };
    let complete = |r: &Value| {
        r.as_object()
            .is_some_and(|r| ["min", "max", "color"].iter().all(|k| r.contains_key(*k)))
    };
    if ranges.is_empty() || !ranges.iter().all(complete) {
        return Ok(None);
    }
    let Some(text) = dumps(&Value::Array(ranges.clone())) else {
        return Ok(None);
    };
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    set_config(&tx, "rx_color_ranges", &text)?;
    tx.commit()?;
    Ok(saved(
        json!({"success": true}),
        note(
            "customization_save",
            "general",
            "rx-colors",
            format!("Saved {} color ranges", ranges.len()),
        ),
    ))
}

fn create_path(conn: &Connection, data: &Data) -> Sql<Option<Reply>> {
    let text = |key: &str| data.get(key).and_then(Value::as_str);
    let int = |key: &str| data.get(key).and_then(Value::as_i64);
    let coordinates = data.get("coordinates").map_or(Some("[]".into()), dumps);
    let (Some(from), Some(from_id), Some(to), Some(to_id), Some(coordinates), Some(kind)) = (
        text("from_type"),
        int("from_id"),
        text("to_type"),
        int("to_id"),
        coordinates,
        string(data, "path_type", "manual"),
    ) else {
        return Ok(None);
    };
    conn.execute(
        "INSERT INTO ftth_fiber_path
             (from_type, from_id, to_type, to_id, coordinates, path_type, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7)",
        params![
            from,
            from_id,
            to,
            to_id,
            coordinates,
            kind,
            db::now_stored()
        ],
    )?;
    Ok(admin::ok(
        json!({"success": true, "id": conn.last_insert_rowid()}),
    ))
}

fn update_path(conn: &mut Connection, id: i64, data: &Data) -> Sql<Option<Reply>> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if !exists(&tx, "SELECT 1 FROM ftth_fiber_path WHERE id = ?1", id)? {
        return Ok(None);
    }
    let mut changes = Vec::new();
    if let Some(value) = data.get("coordinates") {
        let Some(text) = dumps(value) else {
            return Ok(None);
        };
        changes.push(("coordinates", text));
    }
    if let Some(value) = data.get("path_type") {
        let Some(text) = value.as_str() else {
            return Ok(None);
        };
        changes.push(("path_type", text.to_string()));
    }
    for (column, value) in changes {
        // updated_at hanya berubah bila isinya memang berubah (onupdate).
        tx.execute(
            &format!(
                "UPDATE ftth_fiber_path SET {column} = ?1, updated_at = ?2
                 WHERE id = ?3 AND {column} IS NOT ?1"
            ),
            params![value, db::now_stored(), id],
        )?;
    }
    tx.commit()?;
    Ok(done())
}

fn otb_port(conn: &mut Connection, id: i64, data: &Data) -> Sql<Option<Reply>> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if !exists(&tx, "SELECT 1 FROM ftth_otb_port WHERE id = ?1", id)? {
        return Ok(None);
    }
    for column in ["label", "description"] {
        if let Some(value) = data.get(column) {
            let Some(text) = value.as_str() else {
                return Ok(None);
            };
            tx.execute(
                &format!("UPDATE ftth_otb_port SET {column} = ?1 WHERE id = ?2"),
                params![text, id],
            )?;
        }
    }
    let port = olt::rows(
        &tx,
        "SELECT p.id AS id, p.otb_id AS otb_id, p.port_number AS port_number,
                COALESCE(p.label, '') AS label, COALESCE(p.description, '') AS description,
                CASE WHEN c.id IS NULL THEN 'available' ELSE 'used' END AS status,
                c.id AS odc_id, CASE WHEN c.id IS NULL THEN '' ELSE c.name END AS odc_name
         FROM ftth_otb_port p LEFT JOIN ftth_odc c
              ON c.id = (SELECT id FROM ftth_odc WHERE otb_id = p.otb_id
                         AND otb_core_number = p.port_number LIMIT 1)
         WHERE p.id = ?1",
        [id],
    )?;
    tx.commit()?;
    Ok(admin::ok(
        json!({"success": true, "port": port.into_iter().next()}),
    ))
}

fn incident_note(conn: &mut Connection, me: &Me, id: i64, data: &Data) -> Sql<Option<Reply>> {
    if !(me.has("receive_alerts") || me.has("manage_users")) {
        return Ok(None);
    }
    let Some(text) = data.get("note").and_then(Value::as_str) else {
        return Ok(None);
    };
    let text: String = text.trim().chars().take(2000).collect();
    if text.is_empty() {
        return Ok(None);
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if !exists(&tx, "SELECT 1 FROM incidents WHERE id = ?1", id)? {
        return Ok(None);
    }
    tx.execute(
        "INSERT INTO incident_logs
             (incident_id, created_at, username, action, status, note, photo)
         SELECT ?1, ?2, COALESCE(NULLIF(full_name, ''), username), 'note', '', ?3, ''
         FROM users WHERE id = ?4",
        params![id, db::now_stored(), text, me.id],
    )?;
    tx.commit()?;
    Ok(done())
}

/// Urutan status insiden (incidents.STATUS_ORDER) dan kolom waktunya.
const STAGES: [(&str, &str); 4] = [
    ("acknowledged", "acknowledged_at"),
    ("en_route", "en_route_at"),
    ("on_site", "on_site_at"),
    ("resolved", "resolved_at"),
];

/// Semua penolakan dijawab Python (pesan galatnya).
fn incident_status(conn: &mut Connection, me: &Me, id: i64, data: &Data) -> Sql<Option<Reply>> {
    if !(me.has("receive_alerts") || me.has("manage_users")) {
        return Ok(None);
    }
    let Some(new) = data.get("status").and_then(Value::as_str) else {
        return Ok(None);
    };
    let note = match data.get("note") {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.trim().chars().take(2000).collect(),
        _ => return Ok(None),
    };
    let Some(step) = STAGES.iter().position(|s| s.0 == new) else {
        return Ok(None);
    };
    let resolved = new == "resolved";
    if resolved && note.chars().count() < 3 {
        return Ok(None);
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let current: Option<String> = tx
        .query_row(
            "SELECT COALESCE(status, '') FROM incidents WHERE id = ?1",
            [id],
            |r| r.get(0),
        )
        .optional()?;
    // Tingkat status sekarang: open = 0; status tertutup ditolak.
    let level = match current.as_deref() {
        Some("open") => Some(0),
        Some(c) => STAGES[..3].iter().position(|s| s.0 == c).map(|i| i + 1),
        None => None,
    };
    if level.is_none_or(|level| step < level) {
        return Ok(None);
    }
    let who: String = tx.query_row(
        "SELECT COALESCE(NULLIF(full_name, ''), username) FROM users WHERE id = ?1",
        [me.id],
        |r| r.get(0),
    )?;
    let now = db::now_stored();
    for (_, column) in &STAGES[..=step] {
        // Nama kolom konstanta.
        tx.execute(
            &format!("UPDATE incidents SET {column} = COALESCE({column}, ?1) WHERE id = ?2"),
            params![now, id],
        )?;
    }
    tx.execute(
        "UPDATE incidents SET status = ?1,
                acknowledged_by = COALESCE(NULLIF(acknowledged_by, ''), ?2)
         WHERE id = ?3",
        params![new, who, id],
    )?;
    if resolved {
        tx.execute(
            "UPDATE incidents SET resolved_by = ?1, resolution_note = ?2 WHERE id = ?3",
            params![who, note, id],
        )?;
    }
    tx.execute(
        "INSERT INTO incident_logs
             (incident_id, created_at, username, action, status, note, photo)
         VALUES (?1, ?2, ?3, 'status', ?4, ?5, '')",
        params![id, now, who, new, note],
    )?;
    let sql = format!("SELECT {} FROM incidents WHERE id = ?1", field::COLUMNS);
    let Some(mut row) = olt::rows(&tx, &sql, [id])?.into_iter().next() else {
        return Ok(None);
    };
    field::summary(&tx, &mut row)?;
    tx.commit()?;
    let detail = format!("{new}: {}", note.chars().take(200).collect::<String>());
    Ok(admin::saved(
        json!({"success": true, "incident": row}),
        Note {
            action: "incident_status",
            category: "alerts",
            target: format!("incident #{id}"),
            detail,
        },
    ))
}

fn subscribe(conn: &mut Connection, me: &Me, data: &Data, agent: &str) -> Sql<Option<Reply>> {
    let endpoint = data.get("endpoint").and_then(Value::as_str).map(str::trim);
    let key = |name: &str| {
        data.get("keys")
            .and_then(|k| k.get(name))
            .and_then(Value::as_str)
            .filter(|v| !v.is_empty())
    };
    let (Some(endpoint), Some(p256dh), Some(auth)) = (endpoint, key("p256dh"), key("auth")) else {
        return Ok(None);
    };
    if !endpoint.starts_with("https://") {
        return Ok(None);
    }
    let cut = |s: &str, n: usize| s.chars().take(n).collect::<String>();
    let (p256dh, auth, agent) = (cut(p256dh, 200), cut(auth, 100), cut(agent, 300));
    let now = db::now_stored();
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let changed = tx.execute(
        "UPDATE push_subscriptions SET user_id = ?1, p256dh = ?2, auth = ?3, user_agent = ?4,
                last_seen_at = ?5 WHERE endpoint = ?6",
        params![me.id, p256dh, auth, agent, now, endpoint],
    )?;
    if changed == 0 {
        tx.execute(
            "INSERT INTO push_subscriptions
                 (user_id, endpoint, p256dh, auth, user_agent, created_at, last_seen_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6)",
            params![me.id, endpoint, p256dh, auth, agent, now],
        )?;
    }
    tx.commit()?;
    Ok(done())
}

/// routes_api_v1.create_token; token asli hanya dikembalikan sekali.
fn create_token(conn: &mut Connection, me: &Me, data: &Data) -> Sql<Option<Reply>> {
    let name = data.get("name").and_then(Value::as_str).map(str::trim);
    let days = match data.get("expires_days") {
        None | Some(Value::Null) => Some(0),
        Some(value) => value.as_i64().filter(|d| (0..=36_500).contains(d)),
    };
    let (Some(name), Some(abilities), Some(days)) = (name, string(data, "abilities", "*"), days)
    else {
        return Ok(None);
    };
    if name.is_empty() {
        return Ok(None);
    }
    let mut bytes = [0u8; 32];
    if getrandom::getrandom(&mut bytes).is_err() {
        return Ok(None);
    }
    let raw = format!("snms_{}", URL_SAFE_NO_PAD.encode(bytes));
    let now = OffsetDateTime::now_utc();
    let expires = (days > 0).then(|| db::timestamps(now + time::Duration::days(days)).0);
    conn.execute(
        "INSERT INTO api_tokens
             (name, token_hash, prefix, user_id, abilities, expires_at, last_used_ip,
              created_at, revoked)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, '', ?7, 0)",
        params![
            name,
            web::hex(&Sha256::digest(raw.as_bytes())),
            &raw[..12],
            me.id,
            abilities,
            expires,
            db::timestamps(now).0
        ],
    )?;
    let shown = expires.map(|s| {
        let s = s.replacen(' ', "T", 1);
        format!("{}Z", s.strip_suffix(".000000").unwrap_or(&s))
    });
    Ok(saved(
        json!({"success": true, "error": null, "meta": {},
               "data": {"token": raw, "id": conn.last_insert_rowid(), "name": name,
                        "abilities": abilities, "expires_at": shown}}),
        note(
            "api_token_create",
            "settings",
            "",
            format!("name={name} abilities={abilities}"),
        ),
    ))
}

pub fn run(
    conn: &mut Connection,
    me: &Me,
    extra: Extra,
    data: &Data,
    agent: &str,
) -> Sql<Option<Reply>> {
    use Extra::*;
    let permission = match extra {
        ResetColumns | SaveColumns | SignalFilter | RxColors => Some("customization"),
        Ztp | CreatePath | UpdatePath(_) | DeletePath(_) | DeletePon(_) | OtbPort(_)
        | DeleteBackup(..) | DnsDomain(_) | AutoBackup(_) => Some("settings_ip_olts"),
        MapLock(_) => Some("configure_onu"),
        CreateToken | RevokeToken(_) => Some("manage_api_tokens"),
        MapsLink | BackupAuto | SystemConfig | IncidentNote(_) | IncidentStatus(_)
        | PushSubscribe | PushUnsubscribe => None,
    };
    if permission.is_some_and(|p| !me.has(p)) || (extra == BackupAuto && !me.super_admin) {
        return Ok(None);
    }
    if matches!(extra, Ztp | MapLock(_) | DeleteBackup(..)) && !data.values().all(clean) {
        return Ok(None);
    }
    Ok(match extra {
        SystemConfig => system_config(conn, me, data)?,
        AutoBackup(id) => auto_backup(conn, id, data)?,
        MapsLink => maps_link(data),
        BackupAuto => {
            let Some(enabled) = data.get("enabled").and_then(Value::as_bool) else {
                return Ok(None);
            };
            set_config(conn, "db_backup_auto", if enabled { "1" } else { "0" })?;
            admin::ok(json!({"success": true, "auto_enabled": enabled}))
        }
        Ztp => ztp(conn, data)?,
        SignalFilter => signal_filter(conn, data)?,
        RxColors => rx_colors(conn, data)?,
        CreatePath => create_path(conn, data)?,
        UpdatePath(id) => update_path(conn, id, data)?,
        OtbPort(id) => otb_port(conn, id, data)?,
        IncidentNote(id) => incident_note(conn, me, id, data)?,
        IncidentStatus(id) => incident_status(conn, me, id, data)?,
        PushSubscribe => subscribe(conn, me, data, agent)?,
        PushUnsubscribe => {
            let Some(endpoint) = string(data, "endpoint", "") else {
                return Ok(None);
            };
            if !endpoint.trim().is_empty() {
                conn.execute(
                    "DELETE FROM push_subscriptions WHERE endpoint = ?1 AND user_id = ?2",
                    params![endpoint.trim(), me.id],
                )?;
            }
            done()
        }
        ResetColumns => {
            let list: Vec<Column> = DEFAULT_COLUMNS
                .iter()
                .map(|(name, key)| Column {
                    name,
                    key,
                    desktop: true,
                    mobile: false,
                })
                .collect();
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            replace_columns(&tx, &list)?;
            tx.commit()?;
            saved(
                json!({"success": true}),
                note(
                    "customization_reset",
                    "general",
                    "columns",
                    "Reset to default columns".into(),
                ),
            )
        }
        SaveColumns => {
            let Some(list) = columns(data) else {
                return Ok(None);
            };
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            replace_columns(&tx, &list)?;
            tx.commit()?;
            saved(
                json!({"success": true}),
                note(
                    "customization_save",
                    "general",
                    "columns",
                    format!("Saved {} custom columns", list.len()),
                ),
            )
        }
        DeletePath(id) => match conn.execute("DELETE FROM ftth_fiber_path WHERE id = ?1", [id])? {
            0 => None,
            _ => done(),
        },
        DeletePon(id) => {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if !exists(&tx, "SELECT 1 FROM ftth_pon_port WHERE id = ?1", id)? {
                return Ok(None);
            }
            tx.execute(
                "UPDATE ftth_jc SET parent_type = NULL, parent_id = NULL
                 WHERE parent_type = 'pon' AND parent_id = ?1",
                [id],
            )?;
            tx.execute("DELETE FROM ftth_pon_port WHERE id = ?1", [id])?;
            tx.commit()?;
            done()
        }
        MapLock(id) => {
            let Some(locked) = data.get("locked").map_or(Some(true), Value::as_bool) else {
                return Ok(None);
            };
            let changed = conn.execute(
                "UPDATE onus SET map_locked = ?1 WHERE id = ?2",
                params![locked, id],
            )?;
            if changed == 0 {
                return Ok(None);
            }
            let shown = if locked { "True" } else { "False" };
            saved(
                json!({"success": true, "map_locked": locked}),
                note(
                    if locked { "map_lock" } else { "map_unlock" },
                    "onu",
                    &id.to_string(),
                    format!("locked={shown}"),
                ),
            )
        }
        DeleteBackup(olt, id) => {
            let changed = conn.execute(
                "DELETE FROM olt_config_backups WHERE id = ?1 AND olt_id = ?2",
                params![id, olt],
            )?;
            match changed {
                0 => None,
                _ => admin::ok(json!({"success": true, "message": "Backup deleted"})),
            }
        }
        CreateToken => create_token(conn, me, data)?,
        RevokeToken(id) => {
            let name: Option<String> = conn
                .query_row("SELECT name FROM api_tokens WHERE id = ?1", [id], |r| {
                    r.get(0)
                })
                .optional()?;
            let Some(name) = name else {
                return Ok(None);
            };
            conn.execute("UPDATE api_tokens SET revoked = 1 WHERE id = ?1", [id])?;
            saved(
                json!({"success": true, "data": {"id": id, "revoked": true},
                       "error": null, "meta": {}}),
                note("api_token_revoke", "settings", "", format!("name={name}")),
            )
        }
        DnsDomain(id) => {
            let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if !exists(&tx, "SELECT 1 FROM dns_domains WHERE id = ?1", id)? {
                return Ok(None);
            }
            if let Some(value) = data.get("enabled") {
                let Some(enabled) = value.as_bool() else {
                    return Ok(None);
                };
                tx.execute(
                    "UPDATE dns_domains SET enabled = ?1 WHERE id = ?2",
                    params![enabled, id],
                )?;
            }
            tx.commit()?;
            done()
        }
    })
}
