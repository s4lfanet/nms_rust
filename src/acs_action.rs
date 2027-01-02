//! Perintah ke modem & pembatalan tugas (`routes_acs.py`) lewat server Native ACS.
//! Perintah yang sudah terkirim tidak pernah diulang lewat Python.

use crate::{
    acs_remote::{self, call, Answer},
    admin::{self, Me, Note, Reply},
    config::Config,
    olt,
};
use axum::http::StatusCode;
use rusqlite::{
    params_from_iter, types::Value as Sqlv, Connection, OptionalExtension, Result as Sql,
};
use serde_json::{json, Map, Value};
use time::{
    format_description::FormatItem, macros::format_description, OffsetDateTime, PrimitiveDateTime,
};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Target {
    Device(i64),
    Onu(i64),
}

pub(crate) struct Device {
    pub(crate) id: i64,
    pub(crate) key: String,
    pub(crate) model: String,
    pub(crate) profile: String,
}

pub(crate) fn device(conn: &Connection, id: i64) -> Sql<Option<Device>> {
    conn.query_row(
        "SELECT id, device_key, data_model, profile_key FROM acs_devices WHERE id = ?1",
        [id],
        |r| {
            Ok(Device {
                id: r.get(0)?,
                key: r.get(1)?,
                model: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                profile: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
            })
        },
    )
    .optional()
}

/// (onu, basi) tautan menurut perangkat atau ONU.
fn link(conn: &Connection, target: Target) -> Sql<Option<(i64, i64, bool)>> {
    let (column, id) = match target {
        Target::Device(id) => ("device_id", id),
        Target::Onu(id) => ("onu_id", id),
    };
    conn.query_row(
        &format!("SELECT onu_id, device_id, stale FROM acs_device_map WHERE {column} = ?1"),
        [id],
        |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get::<_, Option<bool>>(2)?.unwrap_or(false),
            ))
        },
    )
    .optional()
}

/// Ada kunci konfigurasi atau perubahan tertunda: penyelesaiannya dikerjakan Python.
pub(crate) fn busy(conn: &Connection, onu: i64) -> Sql<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM onu_config_lock WHERE onu_id = ?1)
             OR EXISTS(SELECT 1 FROM acs_config_change WHERE onu_id = ?1 AND status = 'pending')",
        [onu],
        |r| r.get(0),
    )
}

pub(crate) fn failed(status: u16, why: String) -> Option<Reply> {
    admin::status(
        StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY),
        json!({"success": false, "message": why}),
    )
}

pub(crate) const LOST: &str =
    "layanan Native ACS tidak menjawab; periksa daftar tugas sebelum mengulang";

const STAMP: &[FormatItem<'static>] =
    format_description!("[year]-[month]-[day] [hour]:[minute]:[second]");

/// `_convert`: nilai API → nilai tersimpan menurut tipe kolom. `None` = galat (batalkan salinan).
fn convert(kind: &str, value: &Value) -> Option<Sqlv> {
    let kind = kind.to_ascii_uppercase();
    Some(match value {
        Value::Null => Sqlv::Null,
        _ if kind.contains("DATETIME") => {
            let text = match value {
                Value::String(s) => s.get(..19).unwrap_or(s).to_string(),
                _ => return None,
            };
            PrimitiveDateTime::parse(&text, STAMP).ok()?;
            Sqlv::Text(format!("{text}.000000"))
        }
        Value::Bool(b) => Sqlv::Integer((*b).into()),
        Value::Number(n) if kind.contains("BOOL") => Sqlv::Integer((n.as_f64()? != 0.0).into()),
        Value::Number(n) => n
            .as_i64()
            .map(Sqlv::Integer)
            .or_else(|| n.as_f64().map(Sqlv::Real))?,
        Value::String(s) => Sqlv::Text(s.clone()),
        _ => return None,
    })
}

/// `upsert_rows('tasks', …)` dalam satu transaksi.
fn store(conn: &Connection, rows: &[Value]) -> Sql<()> {
    let columns: Vec<(String, String)> = olt::rows(conn, "PRAGMA table_info(acs_tasks)", [])?
        .into_iter()
        .filter_map(|c| Some((c["name"].as_str()?.into(), c["type"].as_str()?.into())))
        .collect();
    let tx = conn.unchecked_transaction()?;
    for row in rows {
        let Some(id) = row.get("id").and_then(Value::as_i64) else {
            continue;
        };
        let mut names = Vec::new();
        let mut values = Vec::new();
        for (name, kind) in &columns {
            let Some(raw) = row.get(name) else { continue };
            let Some(value) = convert(kind, raw) else {
                return Ok(());
            };
            names.push(name.as_str());
            values.push(value);
        }
        // `idempotency_key` unik: baris lama pemegang kunci yang sama dibuang.
        if let Some(key) = row.get("idempotency_key").and_then(Value::as_str) {
            tx.execute(
                "DELETE FROM acs_tasks WHERE idempotency_key = ?1 AND id <> ?2",
                rusqlite::params![key, id],
            )?;
        }
        let known: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM acs_tasks WHERE id = ?1)",
            [id],
            |r| r.get(0),
        )?;
        if known {
            let set: Vec<String> = names.iter().map(|n| format!("{n} = ?")).collect();
            values.push(Sqlv::Integer(id));
            tx.execute(
                &format!("UPDATE acs_tasks SET {} WHERE id = ?", set.join(", ")),
                params_from_iter(&values),
            )?;
        } else {
            let marks = vec!["?"; names.len()].join(", ");
            tx.execute(
                &format!(
                    "INSERT INTO acs_tasks ({}) VALUES ({marks})",
                    names.join(", ")
                ),
                params_from_iter(&values),
            )?;
        }
    }
    tx.commit()
}

/// `refresh_tasks()`: salin tugas berjalan/dibatalkan. Gagal = menunggu siklus Python.
pub(crate) fn refresh(conn: &Connection, cfg: &Config, base: &str, token: &str) -> Sql<()> {
    if acs_remote::sync_status(conn, cfg)?.is_null() {
        return Ok(());
    }
    let stored: String = conn
        .query_row(
            "SELECT value FROM system_config WHERE key = 'acs_sync_cursor'",
            [],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()?
        .flatten()
        .unwrap_or_default();
    let cursors: Value = serde_json::from_str(&stored).unwrap_or_default();
    let since = cursors["tasks"]["since"].as_str().unwrap_or_default();
    let mut found = Vec::new();
    for page in 0..200 {
        let mut query = form_urlencoded::Serializer::new(String::new());
        query
            .append_pair("limit", "1000")
            .append_pair("offset", &(page * 1000).to_string())
            .append_pair("after_id", "0");
        if !since.is_empty() {
            query.append_pair("since", since);
        }
        let path = format!("/api/v1/sync/tasks?{}", query.finish());
        let Answer::Data(mut data) = call(base, token, "GET", &path, None) else {
            return Ok(());
        };
        let rows = match data.remove("rows") {
            Some(Value::Array(rows)) => rows,
            _ => Vec::new(),
        };
        let full = rows.len() >= 1000;
        found.extend(rows.into_iter().filter(|r| {
            matches!(
                r.get("status").and_then(Value::as_str),
                Some("queued" | "running" | "cancelled")
            )
        }));
        if !full {
            break;
        }
    }
    // Baris yang tidak bisa disimpan tidak menggagalkan jawaban: perintah sudah terkirim.
    let _ = store(conn, &found);
    Ok(())
}

/// `_kick`: Connection Request setelah tugas dibuat (best-effort).
pub(crate) fn kick(
    conn: &Connection,
    cfg: &Config,
    base: &str,
    token: &str,
    id: i64,
    user: &str,
) -> Sql<(&'static str, Value)> {
    let cr: Option<(String, String)> = conn
        .query_row(
            "SELECT username, password_enc FROM acs_device_cr WHERE device_id = ?1",
            [id],
            |r| {
                Ok((
                    r.get::<_, Option<String>>(0)?.unwrap_or_default(),
                    r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                ))
            },
        )
        .optional()?;
    let mut body = Map::new();
    body.insert(
        "by".into(),
        json!(user.chars().take(100).collect::<String>()),
    );
    if let Some((name, secret)) = cr.filter(|c| !c.0.is_empty()) {
        body.insert(
            "credentials".into(),
            json!([{"username": name, "password": olt::decrypt(cfg, &secret)}]),
        );
    }
    let path = format!("/api/v1/devices/{id}/connection-request");
    let unavailable = |why: String| {
        (
            "next_inform",
            json!({"status": "unavailable", "detail": why}),
        )
    };
    Ok(
        match call(base, token, "POST", &path, Some(Value::Object(body))) {
            Answer::Data(data) => {
                let delivery = if data.get("status") == Some(&json!("sent")) {
                    "connection_request"
                } else {
                    "next_inform"
                };
                (
                    delivery,
                    json!({"status": data.get("status"), "detail": data.get("detail")}),
                )
            }
            Answer::Failed(_, why) => unavailable(why),
            Answer::Delegate | Answer::Lost => unavailable(LOST.into()),
        },
    )
}

/// Nama parameter akar untuk "Ambil parameter"; `None` = serahkan ke Python.
pub(crate) fn roots(base: &str, token: &str, profile: &str, root: &str) -> Option<Vec<String>> {
    let plain = !profile.is_empty()
        && profile.len() <= 64
        && profile
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    let mut out: Vec<String> = Vec::new();
    if plain {
        let path = format!("/api/v1/profiles/{profile}");
        match call(base, token, "GET", &path, None) {
            Answer::Data(data) => {
                out = data
                    .get("refresh")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .filter(|r| r.starts_with(root))
                    .take(16)
                    .map(String::from)
                    .collect();
            }
            Answer::Failed(404, _) => {}
            _ => return None,
        }
    }
    if out.is_empty() {
        out.push(root.into());
    }
    Some(out)
}

pub fn action(
    conn: &Connection,
    cfg: &Config,
    me: &Me,
    target: Target,
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    let (action, log): (_, &'static str) = match data.get("action").and_then(Value::as_str) {
        Some("refresh") => ("refresh", "acs_refresh"),
        Some("reboot") => ("reboot", "acs_reboot"),
        Some("factory_reset") => ("factory_reset", "acs_factory_reset"),
        _ => return Ok(None),
    };
    if action == "factory_reset" && data.get("confirm") != Some(&json!("FACTORY RESET")) {
        return Ok(None);
    }
    let found = link(conn, target)?;
    let id = match (target, found) {
        (_, Some((_, _, true))) | (Target::Onu(_), None) => return Ok(None),
        (Target::Device(id), _) => id,
        (Target::Onu(_), Some((_, device, _))) => device,
    };
    let Some(d) = device(conn, id)? else {
        return Ok(None);
    };
    if let Some((onu, _, _)) = found {
        if action != "refresh" && busy(conn, onu)? {
            return Ok(None);
        }
    }
    let (base, token) = acs_remote::target(conn, cfg)?;
    if token.is_empty() {
        return Ok(None);
    }
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let request = match action {
        "refresh" => {
            let root = match d.model.as_str() {
                "tr098" => "InternetGatewayDevice.",
                "tr181" => "Device.",
                _ => return Ok(None),
            };
            let Some(names) = roots(&base, &token, &d.profile, root) else {
                return Ok(None);
            };
            json!({"rpc": "GetParameterValues", "names": names})
        }
        "reboot" => json!({"rpc": "Reboot", "command_key": format!("nms-{now}")}),
        _ => json!({"rpc": "FactoryReset"}),
    };
    let (scope, label) = match target {
        Target::Device(id) => (format!("dev{id}"), format!("ACS {}", d.key)),
        Target::Onu(onu) => {
            let name: Option<Option<String>> = conn
                .query_row("SELECT name FROM onus WHERE id = ?1", [onu], |r| r.get(0))
                .optional()?;
            let name = name.map_or_else(|| "-".into(), |n| n.unwrap_or_else(|| "None".into()));
            (format!("onu{onu}"), format!("ONU {onu} ({name})"))
        }
    };
    let user = if me.username.is_empty() {
        "nms"
    } else {
        &me.username
    };
    let body = json!({"device_key": d.key, "request": request, "priority": 0,
        "created_by": user.chars().take(100).collect::<String>(),
        "idempotency_key": format!("{scope}-{action}-{}", now / 60).chars().take(100).collect::<String>()});
    let task = match call(&base, &token, "POST", "/api/v1/tasks", Some(body)) {
        Answer::Data(task) => task,
        Answer::Failed(status, why) => {
            return Ok(failed(if status == 503 { 503 } else { 400 }, why))
        }
        Answer::Lost => return Ok(failed(503, LOST.into())),
        Answer::Delegate => return Ok(None),
    };
    refresh(conn, cfg, &base, &token)?;
    let number = task
        .get("id")
        .map_or_else(|| "None".into(), Value::to_string);
    let (delivery, info) = kick(conn, cfg, &base, &token, d.id, user)?;
    Ok(admin::saved(
        json!({"success": true, "task": task, "delivery": delivery, "connection_request": info}),
        Note {
            action: log,
            category: "acs",
            target: label,
            detail: format!("{} tugas #{number}", d.key),
        },
    ))
}

pub fn cancel(
    conn: &Connection,
    cfg: &Config,
    me: &Me,
    target: Target,
    task: i64,
) -> Sql<Option<Reply>> {
    let id = match (target, link(conn, target)?) {
        (Target::Device(id), _) => id,
        (Target::Onu(_), Some((_, device, false))) => device,
        _ => return Ok(None),
    };
    let Some(d) = device(conn, id)? else {
        return Ok(None);
    };
    let owner: Option<String> = conn
        .query_row(
            "SELECT device_key FROM acs_tasks WHERE id = ?1",
            [task],
            |r| r.get(0),
        )
        .optional()?;
    if owner.as_deref() != Some(d.key.as_str()) {
        return Ok(None);
    }
    let (base, token) = acs_remote::target(conn, cfg)?;
    if token.is_empty() {
        return Ok(None);
    }
    let body = if me.username.is_empty() {
        json!({})
    } else {
        json!({"by": me.username})
    };
    let path = format!("/api/v1/tasks/{task}/cancel");
    let done = match call(&base, &token, "POST", &path, Some(body)) {
        Answer::Data(done) => done,
        Answer::Failed(status, why) => {
            let status = match status {
                503 => 503,
                409 => 409,
                _ => 400,
            };
            return Ok(failed(status, why));
        }
        Answer::Lost => return Ok(failed(503, LOST.into())),
        Answer::Delegate => return Ok(None),
    };
    refresh(conn, cfg, &base, &token)?;
    let label = match target {
        Target::Device(_) => format!("ACS {}", d.key),
        Target::Onu(onu) => format!("ONU {onu}"),
    };
    Ok(admin::saved(
        json!({"success": true, "task": done}),
        Note {
            action: "acs_task_cancel",
            category: "acs",
            target: label,
            detail: format!("tugas #{task}"),
        },
    ))
}
