//! Integrasi ACS yang hanya membaca/menulis database NMS (routes_acs.py,
//! routes_acs_admin.py, routes_genieacs.py). Panggilan ke server GenieACS atau
//! Native ACS masih di Python.

use crate::{
    acs_map::{self, MapOp},
    admin::{saved, Me, Note, Reply},
    config::Config,
    db,
    extras::{dumps, set_config},
    misc, olt,
};
use axum::http::{Method, StatusCode};
use rusqlite::{params, params_from_iter, Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use time::OffsetDateTime;

type Row = Map<String, Value>;

const TASK_STATUSES: [&str; 7] = [
    "queued",
    "running",
    "completed",
    "failed",
    "unknown",
    "expired",
    "cancelled",
];
const PINS_KEY: &str = "acs_pinned_params";
const MAX_PINS: usize = 20;

#[derive(Clone, PartialEq, Debug)]
pub enum AcsPage {
    Settings,
    Status,
    Provider,
    Pins,
    MapHistory {
        onu: Option<i64>,
        device: Option<String>,
    },
    Tags,
    Silent,
    Tasks {
        status: String,
        rpc: String,
        page: i64,
        per_page: i64,
    },
    Faults {
        acked: bool,
        code: Option<i64>,
        page: i64,
        per_page: i64,
    },
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum AcsWrite {
    Provider,
    Settings,
    Pins,
    FaultAck,
    Map(acs_map::MapOp),
}

fn number(text: &str) -> Option<i64> {
    if text.is_empty() || text.len() > 9 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

pub fn page(path: &str, query: Option<&str>) -> Option<AcsPage> {
    use AcsPage::*;
    // Python memakai nilai pertama bila parameter berulang.
    let arg = |name: &str| {
        form_urlencoded::parse(query.unwrap_or("").as_bytes())
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.into_owned())
    };
    let paging = || {
        let page = arg("page").map_or(Some(1), |v| number(&v))?;
        let per_page = arg("per_page").map_or(Some(50), |v| number(&v))?;
        Some((page.max(1), per_page.clamp(1, 200)))
    };
    Some(match path {
        "/api/genieacs/settings" => Settings,
        "/api/genieacs/status" => Status,
        "/api/acs/provider" => Provider,
        "/api/acs/pins" => Pins,
        "/api/acs/map-history" => MapHistory {
            onu: arg("onu_id").and_then(|v| number(&v)),
            device: arg("device_key").filter(|v| !v.is_empty()),
        },
        "/api/acs/tags" => Tags,
        "/api/acs/silent" => Silent,
        "/api/acs/tasks" => {
            let status = arg("status").unwrap_or_default();
            if !status.is_empty() && !TASK_STATUSES.contains(&status.as_str()) {
                return None;
            }
            let (page, per_page) = paging()?;
            Tasks {
                status,
                rpc: arg("rpc").unwrap_or_default().chars().take(40).collect(),
                page,
                per_page,
            }
        }
        "/api/acs/faults" => {
            let (page, per_page) = paging()?;
            let code = match arg("code").filter(|v| !v.is_empty()) {
                None => None,
                Some(v) => Some(number(&v)?),
            };
            Faults {
                acked: arg("acked").as_deref() == Some("1"),
                code,
                page,
                per_page,
            }
        }
        _ => return None,
    })
}

pub fn route(method: &Method, path: &str) -> Option<AcsWrite> {
    Some(match (method.as_str(), path) {
        ("POST", "/api/acs/provider") => AcsWrite::Provider,
        ("POST", "/api/genieacs/settings") => AcsWrite::Settings,
        ("PUT", "/api/acs/pins") => AcsWrite::Pins,
        ("POST", "/api/acs/faults/ack") => AcsWrite::FaultAck,
        ("POST", "/api/acs/map") => AcsWrite::Map(MapOp::Link),
        ("POST", "/api/acs/reconcile") => AcsWrite::Map(MapOp::Reconcile),
        ("DELETE", _) => {
            let onu = number(path.strip_prefix("/api/acs/map/")?)?;
            AcsWrite::Map(MapOp::Unlink(onu))
        }
        _ => return None,
    })
}

fn config(conn: &Connection, key: &str) -> Sql<String> {
    Ok(conn
        .query_row(
            "SELECT value FROM system_config WHERE key = ?1",
            [key],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()?
        .flatten()
        .unwrap_or_default())
}

/// acs_provider.current(). None = bergantung token Native ACS (Python).
pub(crate) fn provider(conn: &Connection) -> Sql<Option<String>> {
    let chosen = config(conn, "acs_provider")?;
    if chosen == "genieacs" || chosen == "native" {
        return Ok(Some(chosen));
    }
    Ok(config(conn, "genieacs_nbi_url")?
        .is_empty()
        .then(|| "native".to_string()))
}

pub(crate) fn pinned(conn: &Connection) -> Sql<Vec<String>> {
    let stored = config(conn, PINS_KEY)?;
    let list: Vec<Value> = serde_json::from_str(&stored).unwrap_or_default();
    Ok(list
        .iter()
        .filter_map(Value::as_str)
        .take(MAX_PINS)
        .map(String::from)
        .collect())
}

fn scalar(conn: &Connection, sql: &str, args: &[rusqlite::types::Value]) -> Sql<i64> {
    conn.query_row(sql, params_from_iter(args), |r| {
        Ok(r.get::<_, Option<i64>>(0)?.unwrap_or(0))
    })
}

fn silent(conn: &Connection, now: OffsetDateTime) -> Sql<Value> {
    let never = scalar(
        conn,
        "SELECT COUNT(*) FROM acs_devices WHERE last_inform_at IS NULL",
        &[],
    )?;
    let total = scalar(conn, "SELECT COUNT(*) FROM acs_devices", &[])?;
    let mut buckets = Vec::new();
    for days in [1, 3, 7, 30] {
        let cut = db::timestamps(now - time::Duration::days(days)).0;
        let count = scalar(
            conn,
            "SELECT COUNT(*) FROM acs_devices WHERE last_inform_at < ?1",
            &[cut.into()],
        )?;
        buckets.push(json!({"days": days, "count": count + never}));
    }
    Ok(json!({"success": true, "total": total, "never": never, "buckets": buckets}))
}

const TASK: &str =
    "SELECT id, device_key, rpc, status, attempts, fault_code, fault_string, created_by,
            created_at, finished_at FROM acs_tasks";

fn task_times(row: &mut Row) {
    olt::utc(row, "created_at", "+00:00");
    olt::utc(row, "finished_at", "+00:00");
}

fn marks(from: usize, count: usize) -> String {
    let list: Vec<String> = (from..from + count).map(|i| format!("?{i}")).collect();
    list.join(", ")
}

/// Keterangan perangkat per device_key untuk baris tugas.
fn devices(conn: &Connection, rows: &[Row], sql: &str) -> Sql<HashMap<String, Row>> {
    let keys: Vec<&str> = rows
        .iter()
        .filter_map(|r| r["device_key"].as_str())
        .collect();
    let mut out = HashMap::new();
    if keys.is_empty() {
        return Ok(out);
    }
    let sql = sql.replace("{keys}", &marks(1, keys.len()));
    for mut row in olt::rows(conn, &sql, params_from_iter(&keys))? {
        if let Some(Value::String(key)) = row.shift_remove("device_key") {
            out.insert(key, row);
        }
    }
    Ok(out)
}

fn tasks(conn: &Connection, status: &str, rpc: &str, page: i64, per_page: i64) -> Sql<Value> {
    let mut clauses = Vec::new();
    let mut args: Vec<rusqlite::types::Value> = Vec::new();
    for (column, value) in [("status", status), ("rpc", rpc)] {
        if !value.is_empty() {
            args.push(value.to_string().into());
            clauses.push(format!("{column} = ?{}", args.len()));
        }
    }
    let filter = if clauses.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", clauses.join(" AND "))
    };
    let total = scalar(
        conn,
        &format!("SELECT COUNT(*) FROM acs_tasks{filter}"),
        &args,
    )?;
    args.push(per_page.into());
    args.push(((page - 1) * per_page).into());
    let sql = format!(
        "{TASK}{filter} ORDER BY id DESC LIMIT ?{} OFFSET ?{}",
        args.len() - 1,
        args.len()
    );
    let mut list = olt::rows(conn, &sql, params_from_iter(&args))?;
    let names = devices(
        conn,
        &list,
        "SELECT d.device_key, o.id, o.name FROM acs_devices d
         JOIN acs_device_map m ON m.device_id = d.id JOIN onus o ON o.id = m.onu_id
         WHERE d.device_key IN ({keys})",
    )?;
    for row in &mut list {
        task_times(row);
        let onu = row["device_key"].as_str().and_then(|k| names.get(k));
        row.insert("onu".into(), json!(onu));
    }
    Ok(json!({"success": true, "total": total, "page": page, "per_page": per_page, "tasks": list}))
}

fn faults(
    conn: &Connection,
    acked: bool,
    code: Option<i64>,
    page: i64,
    per_page: i64,
) -> Sql<Value> {
    let not = if acked { "" } else { "NOT " };
    let mut filter =
        format!(" WHERE status = 'failed' AND id {not}IN (SELECT task_id FROM acs_fault_ack)");
    let mut args: Vec<rusqlite::types::Value> = Vec::new();
    if let Some(code) = code {
        args.push(code.into());
        filter.push_str(" AND fault_code = ?1");
    }
    let total = scalar(
        conn,
        &format!("SELECT COUNT(*) FROM acs_tasks{filter}"),
        &args,
    )?;
    let groups = olt::rows(
        conn,
        &format!(
            "SELECT fault_code, MAX(fault_string) AS fault_string, COUNT(id) AS count
             FROM acs_tasks{filter} GROUP BY fault_code ORDER BY COUNT(id) DESC LIMIT 20"
        ),
        params_from_iter(&args),
    )?;
    args.push(per_page.into());
    args.push(((page - 1) * per_page).into());
    let sql = format!(
        "{TASK}{filter} ORDER BY id DESC LIMIT ?{} OFFSET ?{}",
        args.len() - 1,
        args.len()
    );
    let mut list = olt::rows(conn, &sql, params_from_iter(&args))?;
    let info = devices(
        conn,
        &list,
        "SELECT d.device_key, d.id AS device_id, d.serial_number AS serial,
                d.model_name AS model, COALESCE(NULLIF(o.name, ''), l.label) AS name
         FROM acs_devices d
         LEFT JOIN acs_device_map m ON m.device_id = d.id
         LEFT JOIN onus o ON o.id = m.onu_id
         LEFT JOIN acs_device_label l ON l.device_id = d.id
         WHERE d.device_key IN ({keys})",
    )?;
    for row in &mut list {
        task_times(row);
        row.insert("onu".into(), Value::Null);
        let extra = row["device_key"]
            .as_str()
            .and_then(|k| info.get(k))
            .cloned();
        row.extend(extra.unwrap_or_default());
    }
    Ok(
        json!({"success": true, "total": total, "page": page, "per_page": per_page,
              "groups": groups, "faults": list}),
    )
}

/// `user` sudah dipastikan boleh membaca (lihat pages::handle).
pub fn render(
    conn: &Connection,
    page: &AcsPage,
    user: i64,
    now: OffsetDateTime,
) -> Sql<Option<(StatusCode, Value)>> {
    use AcsPage::*;
    let open = matches!(page, Settings | Status | Provider);
    if !open && !misc::access(conn, user, "view_onus")?.1 {
        return Ok(None);
    }
    let body = match page {
        Settings => json!({
            "nbi_url": config(conn, "genieacs_nbi_url")?,
            "nbi_user": config(conn, "genieacs_nbi_user")?,
            "has_password": !config(conn, "genieacs_nbi_password")?.is_empty(),
        }),
        Status => {
            let Some(provider) = provider(conn)? else {
                return Ok(None);
            };
            let url = config(conn, "genieacs_nbi_url")?;
            let configured = provider == "genieacs" && !url.trim_end_matches('/').is_empty();
            json!({"success": true, "configured": configured})
        }
        Provider => {
            let Some(provider) = provider(conn)? else {
                return Ok(None);
            };
            json!({"success": true, "provider": provider})
        }
        Pins => json!({"success": true, "pins": pinned(conn)?, "max": MAX_PINS}),
        MapHistory { onu, device } => {
            let mut list = olt::rows(
                conn,
                "SELECT onu_id, device_key, action, confidence, by_user, note, at
                 FROM acs_map_history
                 WHERE (?1 IS NULL OR onu_id = ?1) AND (?2 IS NULL OR device_key = ?2)
                 ORDER BY id DESC LIMIT 200",
                params![onu, device],
            )?;
            for row in &mut list {
                olt::utc(row, "at", "+00:00");
            }
            json!({"success": true, "history": list})
        }
        Tags => json!({"success": true, "tags": olt::rows(
            conn,
            "SELECT tag, COUNT(id) AS count FROM acs_device_tag GROUP BY tag ORDER BY tag",
            [],
        )?}),
        Silent => silent(conn, now)?,
        Tasks {
            status,
            rpc,
            page,
            per_page,
        } => tasks(conn, status, rpc, *page, *per_page)?,
        Faults {
            acked,
            code,
            page,
            per_page,
        } => faults(conn, *acked, *code, *page, *per_page)?,
    };
    Ok(Some((StatusCode::OK, body)))
}

// ─── Simpan ───

fn note(action: &'static str, category: &'static str, detail: String) -> Note {
    Note {
        action,
        category,
        target: String::new(),
        detail,
    }
}

/// acs_config.is_secret
fn secret(path: &str) -> bool {
    let leaf = path.rsplit('.').next().unwrap_or(path).to_lowercase();
    [
        "password",
        "passphrase",
        "presharedkey",
        "pwd",
        "token",
        "community",
    ]
    .iter()
    .any(|word| leaf.contains(word))
        || leaf.starts_with("wepkey")
        || leaf.ends_with("secret")
}

fn save_pins(conn: &Connection, data: &Row) -> Sql<Option<Reply>> {
    let Some(raw) = data.get("pins").and_then(Value::as_array) else {
        return Ok(None);
    };
    let mut pins: Vec<String> = Vec::new();
    for entry in raw {
        let text = match entry {
            Value::Null => "",
            Value::String(s) => s.trim(),
            _ => return Ok(None),
        };
        if text.is_empty() {
            continue;
        }
        let shaped = (3..=256).contains(&text.len())
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.{}-".contains(&b));
        if !shaped || text.ends_with('.') || secret(text) {
            return Ok(None);
        }
        if !pins.iter().any(|p| p == text) {
            pins.push(text.to_string());
        }
    }
    if pins.len() > MAX_PINS {
        return Ok(None);
    }
    let Some(stored) = dumps(&json!(pins)) else {
        return Ok(None);
    };
    set_config(conn, PINS_KEY, &stored)?;
    let detail = format!("{} parameter", pins.len());
    Ok(saved(
        json!({"success": true, "pins": pins}),
        note("acs_pins", "acs", detail),
    ))
}

fn save_settings(conn: &Connection, cfg: &Config, data: &Row) -> Sql<Option<Reply>> {
    let mut plain = Vec::new();
    for (key, field) in [
        ("genieacs_nbi_url", "nbi_url"),
        ("genieacs_nbi_user", "nbi_user"),
    ] {
        match data.get(field) {
            None => plain.push((key, "")),
            Some(Value::String(s)) => plain.push((key, s.as_str())),
            Some(_) => return Ok(None),
        }
    }
    let password = match data.get("nbi_password") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.is_empty() => None,
        Some(Value::String(s)) => match olt::encrypt(cfg, s) {
            Some(v) => Some(v),
            None => return Ok(None),
        },
        Some(_) => return Ok(None),
    };
    for (key, value) in plain {
        set_config(conn, key, value)?;
    }
    if let Some(value) = password {
        set_config(conn, "genieacs_nbi_password", &value)?;
    }
    Ok(saved(
        json!({"success": true}),
        note(
            "genieacs_settings",
            "settings",
            "Updated GenieACS NBI settings".into(),
        ),
    ))
}

fn fault_ack(conn: &Connection, me: &Me, data: &Row) -> Sql<Option<Reply>> {
    let mut sql = "SELECT id FROM acs_tasks WHERE status = 'failed'
                   AND id NOT IN (SELECT task_id FROM acs_fault_ack)"
        .to_string();
    let mut args: Vec<i64> = Vec::new();
    if data.get("all") == Some(&Value::Bool(true)) {
        match data.get("code") {
            None | Some(Value::Null) => {}
            Some(Value::String(s)) if s.is_empty() => {}
            Some(v) => {
                let Some(code) = v.as_i64() else {
                    return Ok(None);
                };
                args.push(code);
                sql.push_str(" AND fault_code = ?1");
            }
        }
    } else {
        let ids: Option<Vec<i64>> = data
            .get("task_ids")
            .and_then(Value::as_array)
            .and_then(|list| list.iter().map(Value::as_i64).collect());
        let Some(ids) = ids.filter(|l| !l.is_empty() && l.len() <= 500) else {
            return Ok(None);
        };
        sql.push_str(&format!(" AND id IN ({})", marks(1, ids.len())));
        args = ids;
    }
    sql.push_str(" LIMIT 5000");
    let mut stmt = conn.prepare(&sql)?;
    let ids: Vec<i64> = stmt
        .query_map(params_from_iter(&args), |r| r.get(0))?
        .collect::<Sql<_>>()?;
    for id in &ids {
        conn.execute(
            "INSERT INTO acs_fault_ack (task_id, acked_at, acked_by) VALUES (?1, ?2, ?3)",
            params![id, db::now_stored(), me.username],
        )?;
    }
    let detail = format!("{} fault ditandai ditangani", ids.len());
    Ok(saved(
        json!({"success": true, "acked": ids.len()}),
        note("acs_fault_ack", "acs", detail),
    ))
}

pub fn run(
    conn: &mut Connection,
    cfg: &Config,
    me: &Me,
    write: AcsWrite,
    data: &Row,
) -> Sql<Option<Reply>> {
    if !me.has("genieacs_manage") {
        return Ok(None);
    }
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let reply = match write {
        AcsWrite::Provider => match data.get("provider").and_then(Value::as_str) {
            Some(choice @ ("genieacs" | "native")) => {
                set_config(&tx, "acs_provider", choice)?;
                let detail = format!("Integrasi ACS: {choice}");
                saved(
                    json!({"success": true, "provider": choice}),
                    note("acs_provider", "settings", detail),
                )
            }
            _ => None,
        },
        AcsWrite::Settings => save_settings(&tx, cfg, data)?,
        AcsWrite::Pins => save_pins(&tx, data)?,
        AcsWrite::FaultAck => fault_ack(&tx, me, data)?,
        AcsWrite::Map(op) => acs_map::run(&tx, me, op, data)?,
    };
    if reply.is_some() {
        tx.commit()?;
    }
    Ok(reply)
}
