//! Halaman ACS yang memanggil server Native ACS terpisah (`acs_client.py`,
//! sebagian `routes_acs_admin.py`). Gagal tersambung → `None` (Python);
//! perintah yang sudah terkirim tidak pernah diulang.

use crate::{
    admin::{self, Me, Note, Reply},
    config::Config,
    db,
    extras::set_config,
    notify_test::{exchange, Request, Sent},
    olt::{self, rows},
};
use axum::http::StatusCode;
use rusqlite::{Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};
use time::{Duration, OffsetDateTime};

const DEFAULT_URL: &str = "http://127.0.0.1:7549";
const STATUSES: [&str; 7] = [
    "queued",
    "running",
    "completed",
    "failed",
    "unknown",
    "expired",
    "cancelled",
];

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum AcsRead {
    Overview,
    Settings,
    Enrolment,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum AcsOp {
    Settings,
    Approve,
    Dismiss,
}

pub fn route(method: &str, path: &str) -> Option<AcsOp> {
    match (method, path) {
        ("PUT", "/api/acs/settings") => Some(AcsOp::Settings),
        ("POST", "/api/acs/enrolment/approve") => Some(AcsOp::Approve),
        ("POST", "/api/acs/enrolment/dismiss") => Some(AcsOp::Dismiss),
        _ => None,
    }
}

fn setting(conn: &Connection, key: &str) -> Sql<String> {
    let found: Option<Option<String>> = conn
        .query_row(
            "SELECT value FROM system_config WHERE key = ?1",
            [key],
            |r| r.get(0),
        )
        .optional()?;
    Ok(found.flatten().unwrap_or_default())
}

/// (url, token): environment, lalu pengaturan web. Token kosong = belum diatur.
fn target(conn: &Connection, cfg: &Config) -> Sql<(String, String)> {
    if let Some((url, token)) = &cfg.acs_env {
        let url = if url.is_empty() { DEFAULT_URL } else { url };
        return Ok((url.trim_end_matches('/').into(), token.clone()));
    }
    let url = setting(conn, "acs_remote_url")?;
    let token = olt::decrypt(cfg, &setting(conn, "acs_remote_token")?);
    Ok(if url.is_empty() || token.is_empty() {
        (DEFAULT_URL.into(), String::new())
    } else {
        (url, token)
    })
}

enum Answer {
    /// Belum ada yang dikirim, atau jawaban yang tidak bisa ditiru.
    Delegate,
    /// Terkirim tetapi tidak terjawab.
    Lost,
    Data(Map<String, Value>),
    /// (status untuk klien, pesan)
    Failed(u16, String),
}

fn call(base: &str, token: &str, method: &'static str, path: &str, body: Option<Value>) -> Answer {
    let mut headers = vec![("Authorization", format!("Bearer {token}"))];
    if body.is_some() {
        headers.push(("Content-Type", "application/json".into()));
    }
    let request = Request {
        method,
        url: format!("{base}{path}"),
        headers,
        body: body.map_or_else(Vec::new, |v| v.to_string().into_bytes()),
    };
    let (status, text) = match exchange(&request, &mut None) {
        Sent::Never => return Answer::Delegate,
        Sent::Failed(_) => return Answer::Lost,
        Sent::Done(status, _, text) => (status, text),
    };
    let parsed = serde_json::from_str::<Value>(&text).ok();
    let data = match parsed {
        Some(Value::Object(map)) => map,
        // Bukan JSON pada galat: Python memakai teksnya.
        None if status >= 400 => {
            let short: String = text.chars().take(200).collect();
            Map::from_iter([("error".to_string(), json!(short))])
        }
        _ => return Answer::Delegate,
    };
    let reason = data
        .get("error")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(String::from);
    match status {
        401 | 500.. => Answer::Failed(
            503,
            reason.unwrap_or_else(|| format!("layanan Native ACS galat (HTTP {status})")),
        ),
        400.. => Answer::Failed(
            status,
            reason.unwrap_or_else(|| format!("ditolak (HTTP {status})")),
        ),
        300.. => Answer::Delegate,
        _ => Answer::Data(data),
    }
}

/// `_service()`
fn service(base: &str, token: &str) -> Option<Value> {
    if token.is_empty() {
        return Some(json!({"configured": false, "reachable": false}));
    }
    match call(base, token, "GET", "/api/v1/status", None) {
        Answer::Data(status) => {
            Some(json!({"configured": true, "reachable": true, "status": status}))
        }
        Answer::Failed(_, why) => {
            Some(json!({"configured": true, "reachable": false, "error": why}))
        }
        Answer::Delegate | Answer::Lost => None,
    }
}

fn needs_migration(conn: &Connection, token: &str) -> Sql<bool> {
    Ok(token.is_empty()
        && conn
            .query_row("SELECT 1 FROM acs_devices LIMIT 1", [], |_| Ok(()))
            .optional()?
            .is_some())
}

fn map_minutes(conn: &Connection) -> Sql<Option<i64>> {
    let text = setting(conn, "acs_map_minutes")?;
    if text.is_empty() {
        return Ok(Some(10));
    }
    // Bentuk angka yang tidak polos diserahkan ke Python.
    let plain = text.len() <= 9 && text.bytes().all(|b| b.is_ascii_digit());
    Ok(plain
        .then(|| text.parse::<i64>().ok())
        .flatten()
        .map(|v| v.clamp(0, 1440)))
}

fn count(conn: &Connection, sql: &str, params: impl rusqlite::Params) -> Sql<i64> {
    conn.query_row(sql, params, |r| r.get(0))
}

fn overview(conn: &Connection, cfg: &Config, now: OffsetDateTime) -> Sql<Option<Value>> {
    let (base, token) = target(conn, cfg)?;
    let Some(service) = service(&base, &token) else {
        return Ok(None);
    };
    let ago = |hours| db::timestamps(now - Duration::hours(hours)).0;
    let since = |hours| {
        count(
            conn,
            "SELECT COUNT(id) FROM acs_devices WHERE last_inform_at >= ?1",
            [ago(hours)],
        )
    };
    let total = count(conn, "SELECT COUNT(id) FROM acs_devices", [])?;
    let (hour, day) = (since(1)?, since(24)?);
    let mapped = count(conn, "SELECT COUNT(id) FROM acs_device_map", [])?;
    let stale = count(
        conn,
        "SELECT COUNT(id) FROM acs_device_map WHERE stale IS 1",
        [],
    )?;
    let mut profiles = rows(
        conn,
        "SELECT profile_key AS key, profile_status AS status, COUNT(id) AS count
         FROM acs_devices GROUP BY profile_key, profile_status ORDER BY COUNT(id) DESC",
        [],
    )?;
    for p in &mut profiles {
        if p["key"].as_str() == Some("") {
            p.insert("key".into(), Value::Null);
        }
    }
    let models = rows(
        conn,
        "SELECT manufacturer, product_class, COUNT(id) AS count FROM acs_devices
         GROUP BY manufacturer, product_class ORDER BY COUNT(id) DESC LIMIT 10",
        [],
    )?;
    let mut tasks = Map::new();
    for status in STATUSES {
        let n = count(
            conn,
            "SELECT COUNT(id) FROM acs_tasks WHERE status = ?1 AND created_at >= ?2",
            [status.to_string(), ago(24)],
        )?;
        tasks.insert(status.into(), json!(n));
    }
    let mut faults = rows(
        conn,
        "SELECT id, device_key, rpc, status, attempts, fault_code, fault_string, created_by,
                created_at, finished_at
         FROM acs_tasks WHERE status IN ('failed', 'unknown') AND created_at >= ?1
         ORDER BY id DESC LIMIT 10",
        [ago(24 * 7)],
    )?;
    for f in &mut faults {
        olt::utc(f, "created_at", "+00:00");
        olt::utc(f, "finished_at", "+00:00");
        f.insert("onu".into(), Value::Null);
    }
    let pending = count(
        conn,
        "SELECT COUNT(id) FROM acs_config_change WHERE status = 'pending'",
        [],
    )?;
    Ok(Some(json!({
        "success": true, "service": service,
        "needs_migration": needs_migration(conn, &token)?,
        "devices": {"total": total, "inform_1h": hour, "inform_24h": day,
            "silent_24h": total - day, "mapped": mapped, "unmapped": total - mapped,
            "stale_map": stale},
        "profiles": profiles, "models": models, "tasks_24h": tasks,
        "recent_faults": faults, "pending_changes": pending,
    })))
}

/// GET: (status, body) atau `None` (Python).
pub fn read(
    conn: &Connection,
    cfg: &Config,
    page: AcsRead,
    now: OffsetDateTime,
) -> Sql<Option<(StatusCode, Value)>> {
    let ok = |body| Some((StatusCode::OK, body));
    match page {
        AcsRead::Overview => Ok(overview(conn, cfg, now)?.and_then(ok)),
        AcsRead::Settings => {
            let (base, token) = target(conn, cfg)?;
            let (Some(service), Some(minutes)) = (service(&base, &token), map_minutes(conn)?)
            else {
                return Ok(None);
            };
            Ok(ok(json!({"success": true, "service": service,
                "needs_migration": needs_migration(conn, &token)?, "map_minutes": minutes,
                "internal_url": base})))
        }
        AcsRead::Enrolment => {
            let (base, token) = target(conn, cfg)?;
            if token.is_empty() {
                return Ok(ok(json!({"success": true, "policy": null, "pending": []})));
            }
            Ok(
                match call(&base, &token, "GET", "/api/v1/enrolment", None) {
                    Answer::Data(data) => {
                        let pending = data
                            .get("pending")
                            .filter(|v| v.as_array().is_some_and(|a| !a.is_empty()))
                            .cloned()
                            .unwrap_or_else(|| json!([]));
                        ok(json!({"success": true, "policy": data.get("policy"),
                        "pending": pending}))
                    }
                    Answer::Failed(_, why) => Some((
                        StatusCode::SERVICE_UNAVAILABLE,
                        json!({"success": false, "message": why}),
                    )),
                    Answer::Delegate | Answer::Lost => None,
                },
            )
        }
    }
}

pub fn run(
    conn: &Connection,
    cfg: &Config,
    me: &Me,
    op: AcsOp,
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    if op == AcsOp::Settings {
        if !me.super_admin {
            return Ok(None);
        }
        let value = match data.get("map_minutes") {
            Some(Value::Number(n)) => n.as_i64(),
            Some(Value::String(s)) if s.len() <= 9 && s.bytes().all(|b| b.is_ascii_digit()) => {
                s.parse().ok()
            }
            _ => None,
        };
        let Some(value) = value.map(|v| v.clamp(0, 1440)) else {
            return Ok(None);
        };
        set_config(conn, "acs_map_minutes", &value.to_string())?;
        return Ok(admin::saved(
            json!({"success": true, "map_minutes": value}),
            Note {
                action: "acs_settings",
                category: "acs",
                target: "Native ACS".into(),
                detail: format!("acs_map_minutes={value}"),
            },
        ));
    }
    if !me.has("genieacs_manage") {
        return Ok(None);
    }
    let Some(key) = data
        .get("device_key")
        .and_then(Value::as_str)
        .map(str::trim)
    else {
        return Ok(None);
    };
    if key.is_empty() || key.chars().count() > 200 {
        return Ok(None);
    }
    let (base, token) = target(conn, cfg)?;
    if token.is_empty() {
        return Ok(None);
    }
    let (path, action, body) = if op == AcsOp::Approve {
        let by: String = me.username.chars().take(100).collect();
        let mut body = json!({"device_key": key});
        if !by.is_empty() {
            body["by"] = json!(by);
        }
        ("/api/v1/enrolment/approve", "acs_enrolment_approve", body)
    } else {
        (
            "/api/v1/enrolment/dismiss",
            "acs_enrolment_dismiss",
            json!({"device_key": key}),
        )
    };
    let failed = |status: u16, why: String| {
        admin::status(
            StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY),
            json!({"success": false, "message": why}),
        )
    };
    Ok(match call(&base, &token, "POST", path, Some(body)) {
        Answer::Data(_) => admin::saved(
            json!({"success": true}),
            Note {
                action,
                category: "acs",
                target: key.into(),
                detail: String::new(),
            },
        ),
        Answer::Failed(status, why) => failed(status, why),
        Answer::Lost => failed(
            503,
            "layanan Native ACS tidak menjawab; periksa daftar sebelum mengulang".into(),
        ),
        Answer::Delegate => None,
    })
}
