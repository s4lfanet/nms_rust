//! Halaman ONU yang hanya membaca database: detail, riwayat redaman, ONU per
//! port PON, dan warna redaman (routes_onu.py, routes_olt_spa_data.py, routes_system.py).

use crate::{
    db,
    olt::{fallback, rows, text, utc},
};
use axum::http::StatusCode;
use rusqlite::{Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Value};
use time::OffsetDateTime;

#[derive(Clone, PartialEq, Debug)]
pub enum OnuPage {
    Detail(i64),
    RxHistory(i64, String),
    Lookup {
        olt: i64,
        frame: i64,
        port: i64,
        onu: i64,
    },
    PortOnus(i64, i64),
    PortOnusByName(i64, String),
    SignalFilter,
    RxColors,
}

fn number(text: &str) -> Option<i64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

pub fn page(path: &str, query: Option<&str>) -> Option<OnuPage> {
    match path {
        "/api/customization/signal-filter" => return Some(OnuPage::SignalFilter),
        "/api/customization/rx-colors" => return Some(OnuPage::RxColors),
        _ => {}
    }
    if let Some(rest) = path.strip_prefix("/api/onu/") {
        let parts: Vec<&str> = rest.split('/').collect();
        return match parts.as_slice() {
            ["lookup", olt, frame, port, onu] => Some(OnuPage::Lookup {
                olt: number(olt)?,
                frame: number(frame)?,
                port: number(port)?,
                onu: number(onu)?,
            }),
            [id, "detail"] => Some(OnuPage::Detail(number(id)?)),
            [id, "rx-history"] => {
                let range = form_urlencoded::parse(query.unwrap_or("").as_bytes())
                    .find(|(k, _)| k == "range")
                    .map_or_else(String::new, |(_, v)| v.to_lowercase());
                let range = if range.is_empty() {
                    "24h".into()
                } else {
                    range
                };
                Some(OnuPage::RxHistory(number(id)?, range))
            }
            _ => None,
        };
    }
    let (olt, rest) = path.strip_prefix("/api/olt/")?.split_once('/')?;
    let olt = number(olt)?;
    if let Some(name) = rest.strip_prefix("pon-port-by-name/") {
        let name = name.strip_suffix("/onus").filter(|n| !n.is_empty())?;
        return Some(OnuPage::PortOnusByName(olt, name.to_string()));
    }
    let port = rest.strip_prefix("pon-port/")?.strip_suffix("/onus")?;
    Some(OnuPage::PortOnus(olt, number(port)?))
}

fn not_found(message: &str) -> (StatusCode, Value) {
    (
        StatusCode::NOT_FOUND,
        json!({"success": false, "message": message}),
    )
}

fn can(conn: &Connection, user: i64, permission: &str) -> Sql<bool> {
    conn.query_row(
        "SELECT COALESCE(u.is_super_admin, 0), COALESCE(r.permissions, '')
         FROM users u LEFT JOIN roles r ON r.id = u.role_id WHERE u.id = ?1",
        [user],
        |r| {
            let permissions: String = r.get(1)?;
            Ok(r.get::<_, bool>(0)?
                || permissions
                    .split(',')
                    .any(|p| p.trim() == "all_olt" || p.trim() == permission))
        },
    )
}

/// None = perlu penyamaran rahasia di dalam JSON (Python).
fn detail(conn: &Connection, id: i64, user: i64) -> Sql<Option<(StatusCode, Value)>> {
    let found = rows(
        conn,
        "SELECT o.id AS id, o.olt_id AS olt_id, COALESCE(t.name, '') AS olt_name,
                lower(COALESCE(t.vendor, '')) AS olt_vendor, o.name AS name,
                o.description AS description, o.pppoe AS pppoe, o.status AS status,
                o.rx_power AS rx_power, o.onu_rx_power AS onu_rx_power, o.tx_power AS tx_power,
                o.serial_number AS serial_number, o.actual_type AS actual_type,
                o.onu_type AS onu_type, o.frame AS frame, o.slot AS slot, o.port AS port,
                o.onu_id AS onu_id, o.card AS card, o.distance AS distance,
                o.latitude AS latitude, o.longitude AS longitude, o.map_locked AS map_locked,
                o.last_seen AS last_seen, o.last_online AS last_online,
                o.last_offline AS last_offline, o.wifi_config AS wifi_config,
                COALESCE(o.frame, 'None') || '/' || COALESCE(o.slot, 'None') || '/'
                || COALESCE(o.port, 'None') || ':' || COALESCE(o.onu_id, 'None') AS onu_id_str
         FROM onus o LEFT JOIN olts t ON t.id = o.olt_id WHERE o.id = ?1",
        [id],
    )?;
    let Some(mut onu) = found.into_iter().next() else {
        return Ok(Some(not_found("ONU not found")));
    };
    fallback(&mut onu, &["card", "wifi_config"], json!(""));
    if !text(&onu["wifi_config"]).is_empty() && !can(conn, user, "configure_onu")? {
        return Ok(None);
    }
    let locked = onu["map_locked"].as_i64().unwrap_or(0) != 0;
    onu.insert("map_locked".into(), json!(locked));
    for key in ["last_seen", "last_online", "last_offline"] {
        utc(&mut onu, key, "+00:00");
    }
    let mut anomalies = rows(
        conn,
        "SELECT baseline, current, delta, metric, detected_at FROM onu_anomaly
         WHERE resolved_at IS NULL AND onu_id = ?1",
        [id],
    )?;
    let anomaly = anomalies.pop().map(|mut a| {
        utc(&mut a, "detected_at", "Z");
        a
    });
    onu.insert("rx_anomaly".into(), json!(anomaly));
    let body = json!({
        "onu": onu, "live_detail": null, "history": [], "wan_services_json": "{}",
    });
    Ok(Some((StatusCode::OK, body)))
}

fn rx_history(
    conn: &Connection,
    id: i64,
    range: &str,
    now: OffsetDateTime,
) -> Sql<(StatusCode, Value)> {
    let exists = conn
        .query_row("SELECT 1 FROM onus WHERE id = ?1", [id], |_| Ok(()))
        .optional()?;
    if exists.is_none() {
        return Ok(not_found("ONU not found"));
    }
    let hours: i64 = match range {
        "24h" => 24,
        "7d" => 7 * 24,
        "30d" => 30 * 24,
        _ => 90 * 24,
    };
    let cutoff = db::timestamps(now - time::Duration::hours(hours)).0;
    let sql = if range == "24h" {
        "SELECT polled_at AS t, rx_dbm AS rx, tx_dbm AS tx, onu_rx_dbm AS onu_rx
         FROM onu_rx_samples WHERE onu_id = ?1 AND polled_at >= ?2 ORDER BY polled_at"
    } else {
        "SELECT hour AS t, rx_min, rx_avg, rx_max, tx_avg, onu_rx_avg, samples
         FROM onu_rx_hourly WHERE onu_id = ?1 AND hour >= ?2 ORDER BY hour"
    };
    let mut points = rows(conn, sql, rusqlite::params![id, cutoff])?;
    for point in &mut points {
        utc(point, "t", "+00:00");
    }
    Ok((
        StatusCode::OK,
        json!({"success": true, "range": range, "points": points}),
    ))
}

fn lookup(
    conn: &Connection,
    olt: i64,
    frame: i64,
    port: i64,
    onu: i64,
) -> Sql<(StatusCode, Value)> {
    // Cocokkan port dulu; slot = port untuk tautan lama.
    for column in ["port", "slot"] {
        let sql = format!(
            "SELECT id FROM onus WHERE olt_id = ?1 AND frame = ?2 AND {column} = ?3
             AND onu_id = ?4 LIMIT 1"
        );
        let id: Option<i64> = conn
            .query_row(&sql, [olt, frame, port, onu], |r| r.get(0))
            .optional()?;
        if let Some(id) = id {
            return Ok((StatusCode::OK, json!({"success": true, "id": id})));
        }
    }
    Ok(not_found("ONU not found"))
}

/// None = nama port yang hanya int() Python pahami atau tolak.
fn port_onus(conn: &Connection, olt: i64, name: &str) -> Sql<Option<Value>> {
    let mut clean = name.to_string();
    for prefix in ["gpon-olt_", "gpon-onu_", "epon-olt_", "epon-onu_"] {
        clean = clean.replace(prefix, "");
    }
    let parts: Vec<&str> = clean.split('/').collect();
    let mut list = Vec::new();
    if parts.len() >= 3 {
        let (Some(frame), Some(slot), Some(port)) =
            (number(parts[0]), number(parts[1]), number(parts[2]))
        else {
            return Ok(None);
        };
        list = rows(
            conn,
            "SELECT id, onu_id, serial_number, name, status, rx_power, onu_rx_power, onu_type,
                    distance, slot, port, frame FROM onus
             WHERE olt_id = ?1 AND frame = ?2 AND slot = ?3 AND port = ?4 ORDER BY onu_id",
            [olt, frame, slot, port],
        )?;
    }
    for onu in &mut list {
        fallback(
            onu,
            &["serial_number", "name", "onu_type", "distance"],
            json!(""),
        );
        fallback(onu, &["status"], json!("offline"));
        let id_str = format!(
            "{}/{}/{}:{}",
            onu["frame"], onu["slot"], onu["port"], onu["onu_id"]
        )
        .replace("null", "None");
        onu.insert("onu_id_str".into(), json!(id_str));
    }
    Ok(Some(json!({"success": true, "onus": list})))
}

fn signal_filter(conn: &Connection) -> Sql<Option<Value>> {
    let rule: Option<(Option<f64>, Option<f64>)> = conn
        .query_row(
            "SELECT rx_threshold, rx_change_threshold FROM alert_rules LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let (critical, good) = match rule {
        None => (-28.0, -26.0),
        Some((Some(threshold), Some(change))) => (threshold, threshold + change),
        Some(_) => return Ok(None),
    };
    Ok(Some(
        json!({"critical_threshold": critical, "good_threshold": good}),
    ))
}

fn rx_colors(conn: &Connection) -> Sql<Option<Value>> {
    let stored: Option<String> = conn
        .query_row(
            "SELECT value FROM system_config WHERE key = 'rx_color_ranges' LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    let ranges = match stored.filter(|v| !v.is_empty()) {
        Some(value) => match serde_json::from_str::<Value>(&value) {
            Ok(ranges) => ranges,
            Err(_) => return Ok(None),
        },
        None => json!([
            {"min": -25, "max": 0, "color": "green", "label": "Good"},
            {"min": -28, "max": -25, "color": "yellow", "label": "Warning"},
            {"min": -99, "max": -28, "color": "red", "label": "Critical"},
        ]),
    };
    Ok(Some(json!({ "ranges": ranges })))
}

pub fn render(
    conn: &Connection,
    page: &OnuPage,
    user: i64,
    now: OffsetDateTime,
) -> Sql<Option<(StatusCode, Value)>> {
    let ok = |body: Option<Value>| body.map(|b| (StatusCode::OK, b));
    Ok(match page {
        OnuPage::Detail(id) => detail(conn, *id, user)?,
        OnuPage::RxHistory(id, range) => Some(rx_history(conn, *id, range, now)?),
        OnuPage::Lookup {
            olt,
            frame,
            port,
            onu,
        } => Some(lookup(conn, *olt, *frame, *port, *onu)?),
        OnuPage::PortOnus(olt, port) => {
            let found: Option<(Option<i64>, Option<String>)> = conn
                .query_row(
                    "SELECT olt_id, port_name FROM olt_pon_ports WHERE id = ?1",
                    [port],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            match found {
                Some((Some(owner), Some(name))) if owner == *olt => {
                    ok(port_onus(conn, *olt, &name)?)
                }
                Some((Some(owner), None)) if owner == *olt => None,
                _ => Some(not_found("Port not found")),
            }
        }
        OnuPage::PortOnusByName(olt, name) => ok(port_onus(conn, *olt, name)?),
        OnuPage::SignalFilter => ok(signal_filter(conn)?),
        OnuPage::RxColors => ok(rx_colors(conn)?),
    })
}
