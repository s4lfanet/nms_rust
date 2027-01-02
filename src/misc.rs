//! Halaman baca lain: pengaturan sistem, log aktivitas (verifikasi), MikroTik,
//! status link ONU, daftar backup OLT, dan data peta.

use crate::{
    config::Config,
    olt::{self, fallback, rows, text, utc},
};
use axum::http::StatusCode;
use rusqlite::{Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

type Row = Map<String, Value>;

#[derive(Clone, PartialEq, Debug)]
pub enum MiscPage {
    /// Daftar modem Native ACS (query string mentah).
    AcsDevices(String),
    AcsDevice(i64),
    AcsConfig(i64),
    AcsOnu(i64),
    SystemConfig,
    VerifyLogs,
    Mikrotik,
    LinkStates,
    LinkState(i64),
    PppoeEvents(i64, i64),
    Backups(i64),
    MapConfig,
    OnuPins,
    ZtpLogs,
    IpLookup,
    OltModels,
    MtSecSettings,
    MtBlocked,
    MacMatch(Option<String>),
    Diagnosis(i64),
    Chassis(i64),
    RunningConfig(i64),
    OnuHistory(i64),
    OnuLive(i64),
    OltCli(i64, crate::onu_cli::OltRead),
    Syslog(String),
    Rack(i64),
    LiveDetail(i64),
    WaRead(&'static str),
    GenieFaults,
    GenieTasks(i64),
    GenieParams(i64),
    SnmpLive(i64),
    AcsRemote(crate::acs_remote::AcsRead),
    MtSecurity(Option<String>),
    GenieStale(Option<i64>),
    SyncLogs(i64, usize),
}

fn number(text: &str) -> Option<i64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

pub fn page(path: &str, query: Option<&str>) -> Option<MiscPage> {
    let parts: Vec<&str> = path.strip_prefix("/api/")?.split('/').collect();
    Some(match parts.as_slice() {
        ["system-config"] => MiscPage::SystemConfig,
        ["action-logs", "verify"] => MiscPage::VerifyLogs,
        ["mikrotik"] => MiscPage::Mikrotik,
        ["mikrotik", "link-state"] => MiscPage::LinkStates,
        ["genieacs", "stale"] => {
            let found =
                form_urlencoded::parse(query.unwrap_or("").as_bytes()).find(|(k, _)| k == "hours");
            MiscPage::GenieStale(match found {
                Some((_, v)) => Some(number(&v)?.min(1_000_000)),
                None => None,
            })
        }
        ["genieacs", "faults"] => MiscPage::GenieFaults,
        ["onu", id, "tr069", "tasks"] => MiscPage::GenieTasks(number(id)?),
        ["onu", id, "tr069"] => MiscPage::GenieParams(number(id)?),
        ["bot-config", "whatsapp-native", "status"] => MiscPage::WaRead("/status"),
        ["bot-config", "whatsapp-native", "qr"] => MiscPage::WaRead("/qr"),
        ["onu", id, "running-config"] => MiscPage::RunningConfig(number(id)?),
        ["onu", id, "history"] => MiscPage::OnuHistory(number(id)?),
        ["onu", id, "live-info"] => MiscPage::OnuLive(number(id)?),
        ["syslog", "search"] => MiscPage::Syslog(query.unwrap_or("").to_string()),
        ["olt", id, "onu-types"] => {
            MiscPage::OltCli(number(id)?, crate::onu_cli::OltRead::OnuTypes(false))
        }
        ["olt", id, "vlans"] => MiscPage::OltCli(number(id)?, crate::onu_cli::OltRead::Vlans),
        ["olt", id, "pon-ports"] => {
            MiscPage::OltCli(number(id)?, crate::onu_cli::OltRead::PonPorts)
        }
        ["onu-types"] => {
            let found =
                form_urlencoded::parse(query.unwrap_or("").as_bytes()).find(|(k, _)| k == "olt_id");
            let olt = match found {
                Some((_, v)) if !v.is_empty() => number(&v).filter(|id| *id > 0)?,
                _ => 0,
            };
            MiscPage::OltCli(olt, crate::onu_cli::OltRead::OnuTypes(true))
        }
        ["olt", id, "cli-users"] => MiscPage::OltCli(number(id)?, crate::onu_cli::OltRead::Users),
        ["olt", id, "snmp-communities"] => {
            MiscPage::OltCli(number(id)?, crate::onu_cli::OltRead::Communities)
        }
        ["olt", id, "olt-logs"] => MiscPage::OltCli(number(id)?, crate::onu_cli::logs(query)?),
        ["olt", id, "fan-config"] => MiscPage::OltCli(number(id)?, crate::onu_cli::OltRead::Fan),
        ["olt", id, "uplinks", "live-traffic"] => {
            MiscPage::OltCli(number(id)?, crate::onu_cli::OltRead::LiveTraffic)
        }
        ["olt", id, "pon-port", port, "optical"] => {
            MiscPage::OltCli(number(id)?, crate::onu_cli::OltRead::Optical(number(port)?))
        }
        ["olt", id, "pon-stats", slot] => MiscPage::OltCli(
            number(id)?,
            crate::onu_cli::OltRead::PonStats(number(slot)?),
        ),
        ["olt", id, "rack"] => MiscPage::Rack(number(id)?),
        ["olt", id, "chassis"] => MiscPage::Chassis(number(id)?),
        ["onu", id, "live-detail"] => MiscPage::LiveDetail(number(id)?),
        ["onu", id, "diagnosis"] => MiscPage::Diagnosis(number(id)?),
        ["onu", id, "link-state"] => MiscPage::LinkState(number(id)?),
        ["onu", id, "pppoe-events"] => {
            let found =
                form_urlencoded::parse(query.unwrap_or("").as_bytes()).find(|(k, _)| k == "days");
            let days = found.map_or(Some(7), |(_, v)| number(&v))?;
            MiscPage::PppoeEvents(number(id)?, days.clamp(1, 30))
        }
        ["olt", id, "backups"] => MiscPage::Backups(number(id)?),
        ["ftth", "map-config"] => MiscPage::MapConfig,
        ["ztp-logs"] => MiscPage::ZtpLogs,
        ["mikrotik", "security", "blocked"] => MiscPage::MtBlocked,
        ["onu", id, "acs"] => MiscPage::AcsOnu(number(id)?),
        ["acs", "devices"] => MiscPage::AcsDevices(query.unwrap_or("").to_string()),
        ["acs", "devices", id]
            if !id.is_empty() && id.len() <= 9 && id.bytes().all(|b| b.is_ascii_digit()) =>
        {
            MiscPage::AcsDevice(id.parse().ok()?)
        }
        ["acs", "devices", id, "config"]
            if !id.is_empty() && id.len() <= 9 && id.bytes().all(|b| b.is_ascii_digit()) =>
        {
            MiscPage::AcsConfig(id.parse().ok()?)
        }
        ["acs", "remote"] => MiscPage::AcsRemote(crate::acs_remote::AcsRead::Remote),
        ["acs", "overview"] => MiscPage::AcsRemote(crate::acs_remote::AcsRead::Overview),
        ["acs", "settings"] => MiscPage::AcsRemote(crate::acs_remote::AcsRead::Settings),
        ["snmp", "ports", id, "live"]
            if !id.is_empty() && id.len() <= 9 && id.bytes().all(|b| b.is_ascii_digit()) =>
        {
            MiscPage::SnmpLive(id.parse().ok()?)
        }
        ["acs", "enrolment"] => MiscPage::AcsRemote(crate::acs_remote::AcsRead::Enrolment),
        ["acs", "devices", id, "cr"]
            if !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()) =>
        {
            MiscPage::AcsRemote(crate::acs_remote::AcsRead::Cr(id.parse().ok()?))
        }
        ["mikrotik", "security"] => MiscPage::MtSecurity(query.map(String::from)),
        ["mikrotik", "mac-match"] => MiscPage::MacMatch(query.map(String::from)),
        ["ip-lookup", "settings"] => MiscPage::IpLookup,
        ["olt-models"] => MiscPage::OltModels,
        ["mikrotik", "security", "settings"] => MiscPage::MtSecSettings,
        ["olt", id, "sync-logs"] => {
            let found =
                form_urlencoded::parse(query.unwrap_or("").as_bytes()).find(|(k, _)| k == "lines");
            let lines = found.map_or(Some(200), |(_, v)| number(&v))?;
            MiscPage::SyncLogs(number(id)?, usize::try_from(lines.min(2000)).ok()?)
        }
        ["ftth", "map", "onu-pins"] => MiscPage::OnuPins,
        _ => return None,
    })
}

fn flag(row: &mut Row, keys: &[&str]) {
    for key in keys {
        let value = row[*key].as_i64().is_some_and(|v| v != 0);
        row.insert((*key).to_string(), json!(value));
    }
}

/// (super admin, punya izin)
pub fn access(conn: &Connection, user: i64, permission: &str) -> Sql<(bool, bool)> {
    conn.query_row(
        "SELECT COALESCE(u.is_super_admin, 0), COALESCE(r.permissions, '')
         FROM users u LEFT JOIN roles r ON r.id = u.role_id WHERE u.id = ?1",
        [user],
        |r| {
            let admin: bool = r.get(0)?;
            let permissions: String = r.get(1)?;
            let listed = permissions
                .split(',')
                .any(|p| p.trim() == "all_olt" || p.trim() == permission);
            Ok((admin, admin || listed))
        },
    )
}

fn secret_key(name: &str) -> bool {
    let name = name.to_lowercase();
    let name = name.strip_suffix('\n').unwrap_or(&name);
    name.ends_with("_enc")
        || [
            "password",
            "passwd",
            "secret",
            "token",
            "api_key",
            "private",
            "community",
        ]
        .iter()
        .any(|word| name.contains(word))
}

fn system_config(conn: &Connection, admin: bool) -> Sql<Value> {
    let mut config = Row::new();
    for row in rows(conn, "SELECT key, value FROM system_config", [])? {
        let key = text(&row["key"]).to_string();
        let mut value = row["value"].clone();
        if !admin && (key == "bot_token" || key == "wa_api_key" || secret_key(&key)) {
            value = json!(if text(&value).is_empty() { "" } else { "***" });
        }
        config.insert(key, value);
    }
    for (key, value) in [
        ("timezone", "Asia/Jakarta"),
        ("alert_check_interval", "60"),
        ("nms_name", "Salfanet NMS"),
        ("base_url", "https://salfanet.id"),
        ("admin_service_phone", "6285121111220"),
    ] {
        config.entry(key).or_insert_with(|| json!(value));
    }
    Ok(json!({"success": true, "config": config}))
}

/// audit_chain.verify_chain.
fn verify_logs(conn: &Connection) -> Sql<Value> {
    let tip: Option<String> = conn
        .query_row(
            "SELECT value FROM system_config WHERE key = 'action_log_archive_tip'",
            [],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    let archived = tip.as_deref().is_some_and(|t| !t.is_empty());
    let report = |checked: u64, bad: Option<i64>, detail: String| {
        json!({"verified": bad.is_none(), "checked": checked, "first_bad_id": bad,
               "archived": archived, "detail": detail})
    };
    let mut statement = conn.prepare(
        "SELECT id, user_id, username, action, category, target, detail, ip_address, created_at,
                prev_hash, hash FROM action_logs ORDER BY id",
    )?;
    let mut found = statement.query([])?;
    let (mut checked, mut previous) = (0u64, None::<String>);
    while let Some(row) = found.next()? {
        let id: i64 = row.get(0)?;
        let part =
            |i: usize| -> Sql<String> { Ok(row.get::<_, Option<String>>(i)?.unwrap_or_default()) };
        let stored_previous = part(9)?;
        match &previous {
            None => {
                let expected = tip.as_deref().filter(|_| archived).unwrap_or("GENESIS");
                if stored_previous != expected
                    && !(stored_previous.is_empty() && expected == "GENESIS")
                {
                    let from = if archived { "archive tip" } else { "GENESIS" };
                    let message = format!("First row does not anchor to {from}");
                    return Ok(report(checked, Some(id), message));
                }
            }
            Some(previous) if *previous != stored_previous => {
                let message = format!("Broken link before row {id}");
                return Ok(report(checked, Some(id), message));
            }
            Some(_) => {}
        }
        let user = row.get::<_, Option<i64>>(1)?.filter(|v| *v != 0);
        let created = part(8)?.replacen(' ', "T", 1);
        let payload = [
            id.to_string(),
            user.map_or(String::new(), |v| v.to_string()),
            part(2)?,
            part(3)?,
            part(4)?,
            part(5)?,
            part(6)?,
            part(7)?,
            created
                .strip_suffix(".000000")
                .unwrap_or(&created)
                .to_string(),
            stored_previous,
        ]
        .join("|");
        let hash = part(10)?;
        if hash.is_empty() || hash != crate::web::hex(&Sha256::digest(payload.as_bytes())) {
            let message = format!("Hash mismatch at row {id} — record was modified");
            return Ok(report(checked, Some(id), message));
        }
        previous = Some(hash);
        checked += 1;
    }
    let message = format!("Chain intact across {checked} record(s)");
    Ok(report(checked, None, message))
}

fn mikrotik(conn: &Connection, cfg: &Config) -> Sql<Value> {
    Ok(json!({"success": true, "devices": mikrotik_rows(conn, cfg, None)?}))
}

pub fn mikrotik_device(conn: &Connection, cfg: &Config, id: i64) -> Sql<Option<Value>> {
    Ok(mikrotik_rows(conn, cfg, Some(id))?.pop().map(Value::Object))
}

fn mikrotik_rows(conn: &Connection, cfg: &Config, id: Option<i64>) -> Sql<Vec<Row>> {
    let mut list = rows(
        conn,
        "SELECT id, name, host, api_mode, api_port, api_ssl, api_user, api_password, enabled,
                ping_enabled, ping_batch, ping_source, cpu_load, mem_used_pct, temperature,
                ros_uptime, ros_version, board, health_at, last_ok, last_error, last_polled_at
         FROM mikrotik_devices WHERE ?1 IS NULL OR id = ?1 ORDER BY name",
        [id],
    )?;
    for row in &mut list {
        let password = row.remove("api_password").unwrap_or_default();
        let stored = !olt::decrypt(cfg, text(&password)).is_empty();
        row.insert("has_password".into(), json!(stored));
        flag(row, &["api_ssl", "enabled", "ping_enabled", "last_ok"]);
        fallback(row, &["ping_source"], json!("mikrotik"));
        fallback(
            row,
            &["ros_uptime", "ros_version", "board", "last_error"],
            json!(""),
        );
        utc(row, "health_at", "Z");
        utc(row, "last_polled_at", "Z");
    }
    Ok(list)
}

fn ip_lookup(conn: &Connection, cfg: &Config) -> Sql<Value> {
    let get = |key: &str| -> Sql<String> {
        let found = rows(
            conn,
            "SELECT value FROM system_config WHERE key = ?1",
            [key],
        )?;
        Ok(found
            .first()
            .map(|row| text(&row["value"]).to_string())
            .unwrap_or_default())
    };
    let stored = get("ip_lookup_token")?;
    let token = !stored.is_empty() && !olt::decrypt(cfg, &stored).is_empty();
    let mut provider = get("ip_lookup_provider")?;
    if provider.is_empty() {
        provider = if token { "ipinfo" } else { "off" }.into();
    }
    if !["off", "ipinfo", "ip-api"].contains(&provider.as_str()) {
        provider = "off".into();
    }
    Ok(json!({"success": true, "provider": provider, "has_token": token}))
}

/// olt_images._slug untuk teks ASCII.
fn slug(text: &str) -> String {
    let mut out = String::new();
    for c in text.to_ascii_lowercase().chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c);
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    trimmed[..trimmed.len().min(60)].to_string()
}

/// Kunci foto model: `[a-z0-9-]{1,60}--[a-z0-9-]{1,60}`.
fn model_key_valid(key: &str) -> bool {
    let part = |p: &str| {
        (1..=60).contains(&p.len())
            && p.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    key.match_indices("--")
        .any(|(i, _)| part(&key[..i]) && part(&key[i + 2..]))
}

/// GET /api/olt-models. None = ada teks non-ASCII atau berkas tak terbaca.
fn olt_models(conn: &Connection, cfg: &Config) -> Sql<Option<Value>> {
    let mut stored = std::collections::BTreeMap::new();
    let folder = cfg.instance.join("olt_model_images");
    if folder.is_dir() {
        let Ok(entries) = std::fs::read_dir(&folder) else {
            return Ok(None);
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Some((stem, ext)) = name.rsplit_once('.') else {
                continue;
            };
            if !["png", "jpg", "webp"].contains(&ext) || !model_key_valid(stem) {
                continue;
            }
            let modified = entry.path().metadata().and_then(|m| m.modified()).ok();
            let Some(since) = modified.and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
            else {
                return Ok(None);
            };
            // Dua format untuk satu model: urutan listdir Python tidak pasti.
            if stored.insert(stem.to_string(), since.as_secs()).is_some() {
                return Ok(None);
            }
        }
    }
    struct Model {
        key: String,
        vendor: String,
        model: Value,
        count: i64,
    }
    let mut models: Vec<Model> = Vec::new();
    for row in rows(conn, "SELECT vendor, model FROM olts ORDER BY id", [])? {
        let vendor = text(&row["vendor"]);
        let vendor = if vendor.is_empty() { "zte" } else { vendor };
        let model = text(&row["model"]);
        if !vendor.is_ascii() || !model.is_ascii() {
            return Ok(None);
        }
        let (v, m) = (slug(vendor), slug(model));
        if v.is_empty() || m.is_empty() {
            continue;
        }
        let key = format!("{v}--{m}");
        match models.iter_mut().find(|x| x.key == key) {
            Some(found) => found.count += 1,
            None => models.push(Model {
                key,
                vendor: vendor.to_string(),
                model: row["model"].clone(),
                count: 1,
            }),
        }
    }
    for key in stored.keys() {
        if !models.iter().any(|x| &x.key == key) {
            let (vendor, model) = key.split_once("--").unwrap_or((key, ""));
            models.push(Model {
                key: key.clone(),
                vendor: vendor.to_string(),
                model: json!(model.to_ascii_uppercase()),
                count: 0,
            });
        }
    }
    models.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.vendor.cmp(&b.vendor))
            .then_with(|| text(&a.model).cmp(text(&b.model)))
    });
    let list: Vec<Value> = models
        .into_iter()
        .map(|m| {
            let url = stored
                .get(&m.key)
                .map(|at| format!("/api/olt-models/{}/image?v={at}", m.key));
            json!({"key": m.key, "vendor": m.vendor, "model": m.model,
                   "olt_count": m.count, "image_url": url})
        })
        .collect();
    Ok(Some(json!({"success": true, "models": list})))
}

pub(crate) const LINK: &str =
    "SELECT onu_id, link_state, pppoe_user, pppoe_ip, session_up, session_uptime,
    rtt_ms, loss_pct, checked_at, ping_checked_at FROM onu_link_states";

pub(crate) fn link(mut row: Row) -> (String, Row) {
    let onu = row.remove("onu_id").unwrap_or_default().to_string();
    flag(&mut row, &["session_up"]);
    utc(&mut row, "checked_at", "Z");
    utc(&mut row, "ping_checked_at", "Z");
    (onu, row)
}

fn pppoe_events(conn: &Connection, onu: i64, since: &str) -> Sql<Value> {
    let mut list = rows(
        conn,
        "SELECT event, at, ip, prev_uptime, pppoe_user FROM pppoe_session_events
         WHERE onu_id = ?1 AND at >= ?2 ORDER BY at DESC LIMIT 100",
        rusqlite::params![onu, since],
    )?;
    for row in &mut list {
        utc(row, "at", "Z");
    }
    Ok(json!({"success": true, "events": list}))
}

fn backups(conn: &Connection, olt: i64) -> Sql<(StatusCode, Value)> {
    let found = rows(
        conn,
        "SELECT auto_backup_enabled, auto_backup_interval, auto_backup_unit, auto_backup_time,
                last_backup_at FROM olts WHERE id = ?1",
        [olt],
    )?;
    let Some(mut body) = found.into_iter().next() else {
        return Ok((
            StatusCode::NOT_FOUND,
            json!({"success": false, "message": "OLT not found"}),
        ));
    };
    let enabled = body["auto_backup_enabled"].as_i64().map(|v| v != 0);
    body.insert("auto_backup_enabled".into(), json!(enabled));
    utc(&mut body, "last_backup_at", "+00:00");
    let mut list = rows(
        conn,
        "SELECT id, backup_type, status, config_size, error_message, created_at
         FROM olt_config_backups WHERE olt_id = ?1 ORDER BY created_at DESC LIMIT 50",
        [olt],
    )?;
    for row in &mut list {
        utc(row, "created_at", "+00:00");
    }
    body.insert("success".into(), json!(true));
    body.insert("backups".into(), json!(list));
    Ok((StatusCode::OK, Value::Object(body)))
}

fn map_config(conn: &Connection, cfg: &Config) -> Sql<Value> {
    let stored: Option<String> = conn
        .query_row(
            "SELECT value FROM system_config WHERE key = 'gmaps_api_key_enc'",
            [],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    let key = olt::decrypt(cfg, &stored.unwrap_or_default());
    Ok(json!({"success": true, "google": !key.is_empty(), "google_key": key}))
}

fn onu_pins(conn: &Connection) -> Sql<Value> {
    let mut list = rows(
        conn,
        "SELECT id, latitude AS lat, longitude AS lng, status,
                COALESCE(NULLIF(name, ''), NULLIF(serial_number, ''),
                         COALESCE(frame, 'None') || '/' || COALESCE(slot, 'None') || '/'
                         || COALESCE(port, 'None') || ':' || COALESCE(onu_id, 'None')) AS name,
                map_locked
         FROM onus WHERE latitude IS NOT NULL AND longitude IS NOT NULL",
        [],
    )?;
    for row in &mut list {
        flag(row, &["map_locked"]);
    }
    Ok(json!({"success": true, "pins": list}))
}

/// None = pengguna tidak berizin; Python yang membuat pesan penolakannya.
pub fn render(
    conn: &Connection,
    cfg: &Config,
    page: &MiscPage,
    user: i64,
    now: time::OffsetDateTime,
) -> Sql<Option<(StatusCode, Value)>> {
    let permission = match page {
        MiscPage::OltCli(
            _,
            crate::onu_cli::OltRead::Users
            | crate::onu_cli::OltRead::Communities
            | crate::onu_cli::OltRead::Fan,
        ) => "settings_ip_olts",
        MiscPage::VerifyLogs => "manage_users",
        MiscPage::LiveDetail(_) => "view_onus",
        MiscPage::AcsRemote(
            crate::acs_remote::AcsRead::Enrolment | crate::acs_remote::AcsRead::Remote,
        ) => "genieacs_manage",
        MiscPage::AcsRemote(_)
        | MiscPage::AcsDevices(_)
        | MiscPage::AcsDevice(_)
        | MiscPage::AcsConfig(_)
        | MiscPage::AcsOnu(_) => "view_onus",
        MiscPage::Mikrotik
        | MiscPage::ZtpLogs
        | MiscPage::MtSecSettings
        | MiscPage::MtBlocked
        | MiscPage::MtSecurity(_)
        | MiscPage::Syslog(_)
        | MiscPage::Rack(_)
        | MiscPage::MacMatch(_) => "settings_ip_olts",
        _ => "",
    };
    let (admin, allowed) = access(conn, user, permission)?;
    if !permission.is_empty() && !allowed {
        return Ok(None);
    }
    let body = match page {
        MiscPage::SystemConfig => system_config(conn, admin)?,
        MiscPage::VerifyLogs => verify_logs(conn)?,
        MiscPage::Mikrotik => mikrotik(conn, cfg)?,
        MiscPage::LinkStates => {
            let states: Row = rows(conn, LINK, [])?
                .into_iter()
                .map(link)
                .map(|(onu, state)| (onu, Value::Object(state)))
                .collect();
            json!({"success": true, "states": states})
        }
        MiscPage::LinkState(onu) => {
            let found = rows(conn, &format!("{LINK} WHERE onu_id = ?1 LIMIT 1"), [onu])?;
            let state = found.into_iter().next().map(|row| link(row).1);
            json!({"success": true, "state": state})
        }
        MiscPage::PppoeEvents(onu, days) => {
            let since = crate::db::timestamps(now - time::Duration::days(*days)).0;
            pppoe_events(conn, *onu, &since)?
        }
        MiscPage::Backups(olt) => return backups(conn, *olt).map(Some),
        MiscPage::MapConfig => map_config(conn, cfg)?,
        MiscPage::OnuPins => onu_pins(conn)?,
        MiscPage::IpLookup if !admin => return Ok(None),
        MiscPage::IpLookup => ip_lookup(conn, cfg)?,
        MiscPage::OltModels => match olt_models(conn, cfg)? {
            Some(body) => body,
            None => return Ok(None),
        },
        MiscPage::MtSecSettings => match crate::settings_write::security::settings_page(conn)? {
            Some(body) => body,
            None => return Ok(None),
        },
        MiscPage::MacMatch(query) => {
            match crate::router_ops::mac_preview(conn, cfg, query.as_deref())? {
                Some(body) => body,
                None => return Ok(None),
            }
        }
        MiscPage::GenieStale(hours) => crate::genieacs::stale(conn, *hours, now)?,
        MiscPage::GenieFaults => match crate::genieacs::faults(conn, cfg)? {
            Some(body) => body,
            None => return Ok(None),
        },
        MiscPage::GenieTasks(onu) => match crate::genieacs::tasks(conn, cfg, *onu)? {
            Some(body) => body,
            None => return Ok(None),
        },
        MiscPage::GenieParams(onu) => {
            return crate::genieacs::params::detail(conn, cfg, *onu);
        }
        MiscPage::MtSecurity(query) => {
            match crate::mt_security::summary(conn, cfg, query.as_deref(), now)? {
                Some(body) => body,
                None => return Ok(None),
            }
        }
        MiscPage::AcsDevices(query) => return crate::acs_devices::list(conn, cfg, query, now),
        MiscPage::AcsDevice(id) => return crate::acs_devices::detail(conn, cfg, *id, now),
        MiscPage::AcsOnu(id) => return crate::acs_devices::onu(conn, cfg, *id, now),
        MiscPage::AcsConfig(id) => {
            let model: Option<Option<String>> = conn
                .query_row(
                    "SELECT data_model FROM acs_devices WHERE id = ?1",
                    [*id],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(model) = model else {
                return Ok(None);
            };
            let model = model.unwrap_or_default();
            let (sections, hosts) = crate::acs_config::view(conn, *id, &model)?;
            serde_json::json!({"success": true, "sections": sections, "hosts": hosts,
                "can_edit": access(conn, user, "configure_onu")?.1})
        }
        MiscPage::AcsRemote(page) => {
            return crate::acs_remote::read(conn, cfg, *page, now);
        }
        MiscPage::SnmpLive(id) => {
            return crate::snmp_live::live(conn, cfg, *id);
        }
        MiscPage::WaRead(path) => match crate::wa::read(path) {
            Some(body) => body,
            None => return Ok(None),
        },
        MiscPage::RunningConfig(onu) => match crate::onu_cli::running_config(conn, cfg, *onu)? {
            Some(body) => body,
            None => return Ok(None),
        },
        MiscPage::OnuLive(onu) => match crate::onu_live::live_info(conn, cfg, *onu)? {
            Some(value) => value,
            None => return Ok(None),
        },
        MiscPage::OnuHistory(onu) => match crate::onu_cli::history(conn, cfg, *onu)? {
            Some(body) => body,
            None => return Ok(None),
        },
        MiscPage::Syslog(query) => match crate::syslog::search(conn, cfg, Some(query))? {
            Some(body) => body,
            None => return Ok(None),
        },
        MiscPage::OltCli(olt, what) => match crate::onu_cli::olt_read(conn, cfg, *olt, what)? {
            Some(body) => body,
            None => return Ok(None),
        },
        MiscPage::LiveDetail(onu) => {
            let secrets = access(conn, user, "configure_onu")?.1;
            match crate::live_detail::page(conn, cfg, *onu, secrets)? {
                Some(body) => body,
                None => return Ok(None),
            }
        }
        MiscPage::Rack(olt) => match crate::rack::page(conn, cfg, *olt)? {
            Some(body) => body,
            None => return Ok(None),
        },
        MiscPage::Chassis(olt) => match crate::chassis::page(conn, *olt)? {
            Some(body) => body,
            None => return Ok(None),
        },
        MiscPage::Diagnosis(onu) => match crate::diagnosis::onu(conn, *onu, now)? {
            Some(body) => body,
            None => return Ok(None),
        },
        MiscPage::MtBlocked => match crate::router_ops::blocked(conn, cfg)? {
            Some(body) => body,
            None => return Ok(None),
        },
        MiscPage::ZtpLogs => return Ok(crate::files::ztp_logs(cfg)),
        MiscPage::SyncLogs(olt, lines) => return crate::files::sync_logs(conn, cfg, *olt, *lines),
    };
    Ok(Some((StatusCode::OK, body)))
}
