//! Riwayat alert, aturan alert, dan jadwal pemeliharaan (routes_notifications.py).

use crate::olt::{fallback, rows, text, utc};
use rusqlite::{Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[derive(Clone, PartialEq, Debug)]
pub enum AlertPage {
    History {
        page: i64,
        per_page: i64,
        kind: String,
        olt: i64,
    },
    Rules,
    Maintenance,
}

pub fn page(path: &str, query: Option<&str>) -> Option<AlertPage> {
    match path {
        "/api/alert-rules" => Some(AlertPage::Rules),
        "/api/maintenance" => Some(AlertPage::Maintenance),
        "/api/alerts/history" => {
            let mut args = BTreeMap::new();
            for (k, v) in form_urlencoded::parse(query.unwrap_or("").as_bytes()) {
                args.entry(k.into_owned()).or_insert_with(|| v.into_owned());
            }
            let number = |name: &str, default: i64| -> Option<i64> {
                match args.get(name) {
                    None => Some(default),
                    Some(v) if !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) => {
                        v.parse().ok()
                    }
                    Some(_) => None,
                }
            };
            let (page, per_page) = (number("page", 1)?, number("per_page", 30)?);
            // Nilai di luar batas diatur ulang oleh paginate(); biarkan Python.
            if !(1..=1_000_000).contains(&page) || !(1..=100).contains(&per_page) {
                return None;
            }
            Some(AlertPage::History {
                page,
                per_page,
                kind: args.get("type").map_or("", |v| v.trim()).to_string(),
                olt: number("olt_id", 0)?,
            })
        }
        _ => None,
    }
}

fn history(conn: &Connection, page: i64, per_page: i64, kind: &str, olt: i64) -> Sql<Value> {
    const FILTER: &str = "(?1 = '' OR alert_type = ?1) AND (?2 = 0 OR olt_id = ?2)";
    let total: i64 = conn.query_row(
        &format!("SELECT COUNT(*) FROM alert_history WHERE {FILTER}"),
        rusqlite::params![kind, olt],
        |r| r.get(0),
    )?;
    let mut list = rows(
        conn,
        &format!(
            "SELECT id, alert_type, last_value, last_alert_at, olt_id, onu_id FROM alert_history
             WHERE {FILTER} ORDER BY last_alert_at DESC LIMIT ?3 OFFSET ?4"
        ),
        rusqlite::params![kind, olt, per_page, (page - 1) * per_page],
    )?;
    for row in &mut list {
        utc(row, "last_alert_at", "+00:00");
        let onu = row["onu_id"].as_i64().filter(|id| *id != 0);
        let onu = match onu {
            Some(id) => rows(
                conn,
                "SELECT name, serial_number, olt_id,
                        COALESCE(frame, 'None') || '/' || COALESCE(slot, 'None') || '/'
                        || COALESCE(port, 'None') || ':' || COALESCE(onu_id, 'None') AS onu_id_str
                 FROM onus WHERE id = ?1",
                [id],
            )?
            .into_iter()
            .next(),
            None => None,
        };
        let info = onu.as_ref().map_or("", |o| {
            ["name", "serial_number", "onu_id_str"]
                .iter()
                .map(|k| text(&o[*k]))
                .find(|v| !v.is_empty())
                .unwrap_or("")
        });
        row.insert("onu_info".into(), json!(info));
        if row["olt_id"].as_i64().unwrap_or(0) == 0 {
            let from_onu = onu.as_ref().map_or(Value::Null, |o| o["olt_id"].clone());
            row.insert("olt_id".into(), from_onu);
        }
        let name: Option<String> = match row["olt_id"].as_i64().filter(|id| *id != 0) {
            Some(id) => conn
                .query_row("SELECT name FROM olts WHERE id = ?1", [id], |r| r.get(0))
                .optional()?,
            None => None,
        };
        row.insert("olt_name".into(), json!(name.unwrap_or_default()));
    }
    let pages = (total + per_page - 1) / per_page;
    Ok(json!({"history": list, "total": total, "pages": pages, "page": page}))
}

fn boolean(value: &Value) -> Value {
    json!(value.as_i64().map(|v| v != 0))
}

fn rules(conn: &Connection) -> Sql<Value> {
    let mut list = rows(
        conn,
        "SELECT id, name, enabled, check_offline, check_dyinggasp, check_los, check_rx_power,
                rx_threshold, rx_change_threshold, check_olt_offline, check_olt_cpu,
                check_olt_memory, check_olt_temperature, olt_cpu_threshold, olt_memory_threshold,
                olt_temp_threshold, notify_bell, notify_telegram, notify_whatsapp,
                notify_whatsapp_native, notify_push, target_roles
         FROM alert_rules",
        [],
    )?;
    for row in &mut list {
        for (key, value) in row.iter_mut() {
            if key == "enabled" || key.starts_with("check_") || key.starts_with("notify_") {
                *value = boolean(value);
            }
        }
        fallback(row, &["target_roles"], json!(""));
    }
    Ok(json!({ "rules": list }))
}

fn maintenance(conn: &Connection, now: &str) -> Sql<Value> {
    let mut list = rows(
        conn,
        "SELECT w.id AS id, w.olt_id AS olt_id, t.name AS olt_name, w.node_type AS node_type,
                w.node_id AS node_id, w.start_time AS start_time, w.end_time AS end_time,
                w.reason AS reason, w.created_by AS created_by
         FROM maintenance_windows w LEFT JOIN olts t ON t.id = w.olt_id
         ORDER BY w.start_time DESC LIMIT 50",
        [],
    )?;
    for row in &mut list {
        if row["olt_name"].is_null() {
            row.insert("olt_name".into(), json!("All OLTs"));
        }
        fallback(row, &["node_type"], json!(""));
        let kind = text(&row["node_type"]).to_string();
        let node = row["node_id"].as_i64().filter(|id| *id != 0);
        let name = if kind.is_empty() {
            json!("")
        } else {
            let found: Option<String> = match (kind.as_str(), node) {
                ("otb" | "jc" | "odc" | "odp", Some(id)) => conn
                    .query_row(
                        &format!("SELECT name FROM ftth_{kind} WHERE id = ?1"),
                        [id],
                        |r| r.get(0),
                    )
                    .optional()?,
                _ => None,
            };
            let missing = node.map_or_else(|| "#None".to_string(), |id| format!("#{id}"));
            json!(found.unwrap_or(missing))
        };
        row.insert("node_name".into(), name);
        // Teks waktu SQLite berformat tetap, jadi urutan teks = urutan waktu.
        let active = text(&row["start_time"]) <= now && now <= text(&row["end_time"]);
        row.insert("is_active".into(), json!(active));
        utc(row, "start_time", "+00:00");
        utc(row, "end_time", "+00:00");
    }
    Ok(json!({ "windows": list }))
}

pub fn render(conn: &Connection, page: &AlertPage, now: &str) -> Sql<Value> {
    match page {
        AlertPage::History {
            page,
            per_page,
            kind,
            olt,
        } => history(conn, *page, *per_page, kind, *olt),
        AlertPage::Rules => rules(conn),
        AlertPage::Maintenance => maintenance(conn, now),
    }
}
