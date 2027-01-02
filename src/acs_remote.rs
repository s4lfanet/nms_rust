//! Halaman ACS yang memanggil server Native ACS terpisah (`acs_client.py`,
//! sebagian `routes_acs_admin.py`). Gagal tersambung → `None` (Python);
//! perintah yang sudah terkirim tidak pernah diulang.

use crate::{
    acs_action::{self, Target as Command},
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
    /// Server ACS terpisah (`_remote_payload`).
    Remote,
    /// Kredensial Connection Request satu modem.
    Cr(i64),
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum AcsOp {
    Settings,
    Approve,
    Dismiss,
    TagsPut(i64),
    TagsBulk,
    /// Uji koneksi tanpa menyimpan.
    Probe,
    /// Perintah ke modem.
    Action(Command),
    /// Batalkan tugas.
    Cancel(Command, i64),
    /// POST /api/acs/devices/<id>/config
    Config(i64),
    /// POST /api/onu/<id>/acs/config
    OnuConfig(i64),
}

pub fn route(method: &str, path: &str) -> Option<AcsOp> {
    match (method, path) {
        ("PUT", "/api/acs/settings") => Some(AcsOp::Settings),
        ("POST", "/api/acs/remote/test") => Some(AcsOp::Probe),
        ("POST", "/api/acs/enrolment/approve") => Some(AcsOp::Approve),
        ("POST", "/api/acs/enrolment/dismiss") => Some(AcsOp::Dismiss),
        ("POST", "/api/acs/tags/bulk") => Some(AcsOp::TagsBulk),
        ("PUT", _) => {
            let id = path
                .strip_prefix("/api/acs/devices/")?
                .strip_suffix("/tags")?;
            let digits = !id.is_empty() && id.len() <= 9 && id.bytes().all(|b| b.is_ascii_digit());
            digits
                .then(|| id.parse().ok())
                .flatten()
                .map(AcsOp::TagsPut)
        }
        ("POST", _) => command(path),
        _ => None,
    }
}

/// `/api/{acs/devices|onu}/<id>/[acs/]action` atau `.../tasks/<id>/cancel`.
fn command(path: &str) -> Option<AcsOp> {
    let id = |t: &str| {
        (!t.is_empty() && t.len() <= 9 && t.bytes().all(|b| b.is_ascii_digit()))
            .then(|| t.parse::<i64>().ok())
            .flatten()
    };
    let parts: Vec<&str> = path.strip_prefix("/api/")?.split('/').collect();
    let (target, tail) = match parts.as_slice() {
        ["acs", "devices", n, tail @ ..] => (Command::Device(id(n)?), tail),
        ["onu", n, "acs", tail @ ..] => (Command::Onu(id(n)?), tail),
        _ => return None,
    };
    match tail {
        ["config"] => match target {
            Command::Device(id) => Some(AcsOp::Config(id)),
            Command::Onu(onu) => Some(AcsOp::OnuConfig(onu)),
        },
        ["action"] => Some(AcsOp::Action(target)),
        ["tasks", task, "cancel"] => Some(AcsOp::Cancel(target, id(task)?)),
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
pub(crate) fn target(conn: &Connection, cfg: &Config) -> Sql<(String, String)> {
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

pub(crate) enum Answer {
    /// Belum ada yang dikirim, atau jawaban yang tidak bisa ditiru.
    Delegate,
    /// Terkirim tetapi tidak terjawab.
    Lost,
    Data(Map<String, Value>),
    /// (status untuk klien, pesan)
    Failed(u16, String),
}

pub(crate) fn call(
    base: &str,
    token: &str,
    method: &'static str,
    path: &str,
    body: Option<Value>,
) -> Answer {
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

fn saved_remote(conn: &Connection, cfg: &Config) -> Sql<(String, String)> {
    let token = setting(conn, "acs_remote_token")?;
    let token = if token.is_empty() {
        token
    } else {
        olt::decrypt(cfg, &token)
    };
    Ok((setting(conn, "acs_remote_url")?, token))
}

pub(crate) fn token(conn: &Connection, cfg: &Config) -> Sql<String> {
    Ok(target(conn, cfg)?.1)
}

/// `acs_sync.status()` bila mode remote aktif, selain itu null.
pub(crate) fn sync_status(conn: &Connection, cfg: &Config) -> Sql<Value> {
    let (url, token) = saved_remote(conn, cfg)?;
    if cfg.acs_env.is_some() || url.is_empty() || token.is_empty() {
        return Ok(Value::Null);
    }
    Ok(serde_json::from_str(&setting(conn, "acs_sync_status")?).unwrap_or_else(|_| json!({})))
}

/// `normalize_url` untuk bentuk polos `http(s)://host[:port]`; selain itu Python.
fn normalize_url(raw: &str) -> Option<&str> {
    let url = raw.trim().trim_end_matches('/');
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))?;
    let (host, port) = rest.split_once(':').unwrap_or((rest, "80"));
    let plain = !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
        && port.parse::<u16>().is_ok();
    plain.then_some(url)
}

/// `acs_client.probe`: GET saja, jadi aman diulang Python bila gagal tersambung.
fn probe(conn: &Connection, cfg: &Config, data: &Map<String, Value>) -> Sql<Option<Reply>> {
    let text = |key: &str| match data.get(key) {
        None | Some(Value::Null) => Some(""),
        Some(Value::String(s)) => Some(s.as_str()),
        _ => None,
    };
    let (Some(url), Some(token)) = (text("url"), text("token")) else {
        return Ok(None);
    };
    let (saved_url, saved_token) = saved_remote(conn, cfg)?;
    let Some(url) = normalize_url(if url.is_empty() { &saved_url } else { url }) else {
        return Ok(None);
    };
    let token = match token.trim() {
        "" => saved_token.as_str(),
        given => given,
    };
    if token.is_empty() || !token.bytes().all(|b| b.is_ascii_graphic()) {
        return Ok(None);
    }
    let request = Request {
        method: "GET",
        url: format!("{url}/api/v1/status"),
        headers: vec![("Authorization", format!("Bearer {token}"))],
        body: Vec::new(),
    };
    let Sent::Done(status, _, body) = exchange(&request, &mut None) else {
        return Ok(None);
    };
    let failed = |why: String| json!({"success": false, "error": why});
    let reply = match status {
        401 => failed("token ditolak oleh ACS (periksa ACS_INTERNAL_TOKEN di server ACS)".into()),
        400.. => failed(format!("ACS menjawab HTTP {status}")),
        300.. => return Ok(None),
        _ => match serde_json::from_str::<Value>(&body) {
            Ok(info) => json!({"success": true, "info": info}),
            Err(_) => failed(
                "jawaban bukan JSON; pastikan alamat mengarah ke port API internal ACS".into(),
            ),
        },
    };
    Ok(admin::status(StatusCode::OK, reply))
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
        AcsRead::Cr(id) => {
            let known = count(conn, "SELECT COUNT(*) FROM acs_devices WHERE id = ?1", [id])?;
            if known == 0 {
                return Ok(None);
            }
            let found: Option<(Option<String>, Option<String>)> = conn
                .query_row(
                    "SELECT username, password_enc FROM acs_device_cr WHERE device_id = ?1",
                    [id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let (user, secret) = match found {
                Some((u, p)) => (json!(u), p.is_some_and(|p| !p.is_empty())),
                None => (json!(""), false),
            };
            Ok(ok(
                json!({"success": true, "username": user, "has_password": secret}),
            ))
        }
        AcsRead::Remote => {
            let (url, token) = saved_remote(conn, cfg)?;
            let env = cfg.acs_env.is_some();
            let sync = serde_json::from_str::<Value>(&setting(conn, "acs_sync_status")?)
                .unwrap_or_else(|_| json!({}));
            Ok(ok(
                json!({"success": true, "url": url, "token_set": !token.is_empty(),
                "env_override": env, "active": !url.is_empty() && !token.is_empty() && !env,
                "sync": sync}),
            ))
        }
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
    match op {
        AcsOp::Action(target) => return acs_action::action(conn, cfg, me, target, data),
        AcsOp::Cancel(target, task) => return acs_action::cancel(conn, cfg, me, target, task),
        AcsOp::Config(id) => return crate::acs_apply::run(conn, cfg, me, id, data),
        AcsOp::OnuConfig(onu) => return crate::acs_onu_apply::run(conn, cfg, me, onu, data),
        _ => {}
    }
    if op == AcsOp::Probe {
        return probe(conn, cfg, data);
    }
    if matches!(op, AcsOp::TagsPut(_) | AcsOp::TagsBulk) {
        return tags(conn, cfg, me, op, data);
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

const MAX_TAGS: usize = 20;

/// `_norm_tags`; `None` = ditolak (Python yang menyusun pesannya).
fn clean(value: Option<&Value>) -> Option<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for raw in value?.as_array()? {
        let words: Vec<&str> = raw.as_str()?.split_whitespace().collect();
        let tag = words.join(" ").to_lowercase();
        if tag.is_empty() {
            continue;
        }
        let first = tag.as_bytes()[0];
        let fine = tag.len() <= 32
            && (first.is_ascii_lowercase() || first.is_ascii_digit())
            && tag
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b" ._-".contains(&b));
        if !fine {
            return None;
        }
        if !out.contains(&tag) {
            out.push(tag);
        }
    }
    (out.len() <= MAX_TAGS).then_some(out)
}

/// Daftar seperti `repr()` Python untuk tag (tanpa tanda kutip di dalamnya).
fn listed(tags: &[String]) -> String {
    let quoted: Vec<String> = tags.iter().map(|t| format!("'{t}'")).collect();
    format!("[{}]", quoted.join(", "))
}

fn tags(
    conn: &Connection,
    cfg: &Config,
    me: &Me,
    op: AcsOp,
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    // Mode remote: tag harus dikirim ke ACS di bawah kunci sinkronisasi Python.
    let (_, token) = target(conn, cfg)?;
    if cfg.acs_env.is_none() && !token.is_empty() {
        return Ok(None);
    }
    let now = db::timestamps(OffsetDateTime::now_utc()).0;
    let known = |id: i64| {
        count(conn, "SELECT COUNT(*) FROM acs_devices WHERE id = ?1", [id]).map(|n| n > 0)
    };
    let add_tag = |id: i64, tag: &str| {
        conn.execute(
            "INSERT INTO acs_device_tag (device_id, tag, created_at, created_by)
             VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![id, tag, now, me.username],
        )
    };
    let tx = rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
    let (body, action, target_name, detail) = if let AcsOp::TagsPut(id) = op {
        let (true, Some(list)) = (known(id)?, clean(data.get("tags"))) else {
            return Ok(None);
        };
        conn.execute("DELETE FROM acs_device_tag WHERE device_id = ?1", [id])?;
        for tag in &list {
            add_tag(id, tag)?;
        }
        let mut detail: String = list.join(", ").chars().take(200).collect();
        if detail.is_empty() {
            detail = "-".into();
        }
        (
            json!({"success": true, "tags": list}),
            "acs_tags",
            id.to_string(),
            detail,
        )
    } else {
        let ids: Option<Vec<i64>> = data
            .get("device_ids")
            .and_then(Value::as_array)
            .filter(|a| !a.is_empty() && a.len() <= 500)
            .and_then(|a| a.iter().map(Value::as_i64).collect());
        let empty = json!([]);
        let pick = |key| clean(data.get(key).filter(|v| !v.is_null()).or(Some(&empty)));
        let (Some(ids), Some(add), Some(remove)) = (ids, pick("add"), pick("remove")) else {
            return Ok(None);
        };
        if add.is_empty() && remove.is_empty() {
            return Ok(None);
        }
        let mut valid = std::collections::BTreeSet::new();
        for id in ids {
            if known(id)? {
                valid.insert(id);
            }
        }
        let (mut added, mut removed, mut skipped) = (0, 0, 0);
        for &id in &valid {
            let mut have: std::collections::HashSet<String> = rows(
                conn,
                "SELECT tag FROM acs_device_tag WHERE device_id = ?1",
                [id],
            )?
            .iter()
            .map(|r| olt::text(&r["tag"]).to_string())
            .collect();
            for tag in &add {
                if have.contains(tag) {
                    continue;
                }
                if have.len() >= MAX_TAGS {
                    skipped += 1;
                    continue;
                }
                add_tag(id, tag)?;
                have.insert(tag.clone());
                added += 1;
            }
            for tag in &remove {
                if have.remove(tag) {
                    conn.execute(
                        "DELETE FROM acs_device_tag WHERE device_id = ?1 AND tag = ?2",
                        rusqlite::params![id, tag],
                    )?;
                    removed += 1;
                }
            }
        }
        let detail = format!(
            "+{} -{} pada {} modem",
            listed(&add),
            listed(&remove),
            valid.len()
        );
        (
            json!({"success": true, "devices": valid.len(), "added": added,
                "removed": removed, "skipped": skipped}),
            "acs_tags_bulk",
            String::new(),
            detail.chars().take(200).collect(),
        )
    };
    tx.commit()?;
    Ok(admin::saved(
        body,
        Note {
            action,
            category: "acs",
            target: target_name,
            detail,
        },
    ))
}
