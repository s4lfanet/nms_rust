//! Halaman pemantauan SNMP yang hanya membaca database (routes_snmp.py).

use crate::{
    config::Config,
    olt::{self, fallback, rows, text, utc},
};
use axum::http::StatusCode;
use rusqlite::{Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

type Row = Map<String, Value>;

mod search;
mod tables;
mod topology;
pub mod write;

#[derive(Clone, PartialEq, Debug)]
pub enum SnmpPage {
    Devices,
    Device(i64),
    Metrics(i64),
    Rules(i64),
    /// Saring menurut perangkat; 0 = semua.
    Maintenance(i64),
    Summary,
    OltLinks,
    /// Saring menurut jalur perangkat.
    Topology(Option<i64>),
    Tables(i64),
    Port(i64),
    Search(String),
}

fn number(text: &str) -> Option<i64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

pub fn page(path: &str, query: Option<&str>) -> Option<SnmpPage> {
    let parts: Vec<&str> = path.strip_prefix("/api/snmp/")?.split('/').collect();
    Some(match parts.as_slice() {
        ["devices"] => SnmpPage::Devices,
        ["summary"] => SnmpPage::Summary,
        ["olt-links"] => SnmpPage::OltLinks,
        ["topology"] => {
            let found = form_urlencoded::parse(query.unwrap_or("").as_bytes())
                .find(|(k, _)| k == "device_id");
            SnmpPage::Topology(match found {
                Some((_, v)) => Some(number(&v)?),
                None => None,
            })
        }
        ["search"] => {
            let found =
                form_urlencoded::parse(query.unwrap_or("").as_bytes()).find(|(k, _)| k == "q");
            SnmpPage::Search(found.map_or_else(String::new, |(_, v)| v.into_owned()))
        }
        ["devices", id, "tables"] => SnmpPage::Tables(number(id)?),
        ["ports", id] => SnmpPage::Port(number(id)?),
        ["devices", id] => SnmpPage::Device(number(id)?),
        ["devices", id, "metrics"] => SnmpPage::Metrics(number(id)?),
        ["devices", id, "rules"] => SnmpPage::Rules(number(id)?),
        ["maintenance"] => {
            let found = form_urlencoded::parse(query.unwrap_or("").as_bytes())
                .find(|(k, _)| k == "device_id");
            SnmpPage::Maintenance(found.map_or(Some(0), |(_, v)| number(&v))?)
        }
        _ => return None,
    })
}

fn flag(row: &mut Row, keys: &[&str]) {
    for key in keys {
        let value = row[*key].as_i64().map(|v| v != 0);
        row.insert((*key).to_string(), json!(value));
    }
}

fn truthy(value: &Value) -> bool {
    value.as_i64().is_some_and(|v| v != 0)
}

fn not_found() -> (StatusCode, Value) {
    (
        StatusCode::NOT_FOUND,
        json!({"success": false, "message": "Perangkat tidak ditemukan"}),
    )
}

fn exists(conn: &Connection, id: i64) -> Sql<bool> {
    Ok(conn
        .query_row("SELECT 1 FROM snmp_devices WHERE id = ?1", [id], |_| Ok(()))
        .optional()?
        .is_some())
}

const DEVICE: &str = "SELECT id, name, host, port, snmp_version, v3_user, v3_level, v3_auth_proto,
    v3_priv_proto, community, v3_auth_pass, v3_priv_pass, enabled, location, group_name, notes,
    flow_ip, sys_name, sys_descr, sys_location, sys_contact, vendor, os_name, hardware,
    os_version, serial, discovered_at, status, status_reason, status_changed_at, last_poll_at,
    last_ok_at, poll_ms, uptime_s, cpu_pct, mem_pct, temperature, parent_id FROM snmp_devices";

/// _device_dict; `ports` = port perangkat ini yang belum dihapus.
fn device(cfg: &Config, row: &mut Row, ports: &[&Row], manage: bool) {
    let active: Vec<_> = ports
        .iter()
        .filter(|p| !truthy(&p["ignored"]) && p["admin_status"] == "up")
        .collect();
    let up = active.iter().filter(|p| p["oper_status"] == "up").count();
    let secret = |row: &mut Row, column: &str| {
        let stored = row.remove(column).unwrap_or_default();
        text(&stored).to_string()
    };
    let community = secret(row, "community");
    let auth = secret(row, "v3_auth_pass");
    let private = secret(row, "v3_priv_pass");
    row.insert("has_community".into(), json!(!community.is_empty()));
    row.insert("has_auth_pass".into(), json!(!auth.is_empty()));
    row.insert("has_priv_pass".into(), json!(!private.is_empty()));
    let community = if manage {
        olt::decrypt(cfg, &community)
    } else {
        String::new()
    };
    row.insert("community".into(), json!(community));
    let group = row.remove("group_name").unwrap_or_default();
    row.insert("group".into(), group);
    fallback(
        row,
        &[
            "v3_user",
            "location",
            "group",
            "notes",
            "flow_ip",
            "sys_name",
            "sys_descr",
            "sys_location",
            "sys_contact",
            "vendor",
            "os_name",
            "hardware",
            "os_version",
            "serial",
            "status_reason",
        ],
        json!(""),
    );
    fallback(row, &["status"], json!("unknown"));
    flag(row, &["enabled"]);
    for key in [
        "discovered_at",
        "status_changed_at",
        "last_poll_at",
        "last_ok_at",
    ] {
        utc(row, key, "+00:00");
    }
    row.insert("ports_total".into(), json!(active.len()));
    row.insert("ports_up".into(), json!(up));
    row.insert("ports_down".into(), json!(active.len() - up));
}

fn devices(conn: &Connection, cfg: &Config, manage: bool, now: &str) -> Sql<Value> {
    let ports = rows(
        conn,
        "SELECT device_id, ignored, admin_status, oper_status FROM snmp_ports WHERE deleted = 0",
        [],
    )?;
    let mut by_device: BTreeMap<i64, Vec<&Row>> = BTreeMap::new();
    for port in &ports {
        by_device
            .entry(port["device_id"].as_i64().unwrap_or(0))
            .or_default()
            .push(port);
    }
    let mut list = rows(conn, &format!("{DEVICE} ORDER BY name"), [])?;
    // Induk dan pemeliharaan (snmp_depend.Scope), dibaca sebelum baris diubah.
    let by_id: BTreeMap<i64, Row> = list
        .iter()
        .map(|d| (d["id"].as_i64().unwrap_or(0), d.clone()))
        .collect();
    let windows = rows(
        conn,
        "SELECT device_id FROM snmp_maintenance WHERE start_time <= ?1 AND end_time >= ?1",
        [now],
    )?;
    let everyone = windows.iter().any(|w| w["device_id"].is_null());
    let held: BTreeSet<i64> = windows
        .iter()
        .filter_map(|w| w["device_id"].as_i64())
        .collect();
    for row in &mut list {
        let id = row["id"].as_i64().unwrap_or(0);
        let mut seen = BTreeSet::from([id]);
        let mut next = row["parent_id"].as_i64();
        let mut parent_down = json!("");
        for _ in 0..10 {
            let Some(parent) = next
                .filter(|p| !seen.contains(p))
                .and_then(|p| by_id.get(&p))
            else {
                break;
            };
            if truthy(&parent["enabled"]) && parent["status"] == "down" {
                parent_down = parent["name"].clone();
                break;
            }
            seen.insert(parent["id"].as_i64().unwrap_or(0));
            next = parent["parent_id"].as_i64();
        }
        device(
            cfg,
            row,
            by_device.get(&id).map_or(&[][..], Vec::as_slice),
            manage,
        );
        row.insert(
            "in_maintenance".into(),
            json!(everyone || held.contains(&id)),
        );
        row.insert("parent_down".into(), parent_down);
    }
    let enabled = || list.iter().filter(|d| d["enabled"] == true);
    let mut summary = Row::new();
    for status in ["up", "down", "warn", "unknown"] {
        let count = enabled().filter(|d| d["status"] == status).count();
        summary.insert(status.into(), json!(count));
    }
    let down: u64 = enabled().filter_map(|d| d["ports_down"].as_u64()).sum();
    summary.insert("ports_down".into(), json!(down));
    Ok(json!({"success": true, "devices": list, "summary": summary}))
}

/// _port_dict. None = sfp_info rusak (Python).
fn port(mut row: Row) -> Option<Row> {
    let renamed = row.remove("dom_rx_dbm").unwrap_or_default();
    row.insert("rx_dbm".into(), renamed);
    let renamed = row.remove("dom_tx_dbm").unwrap_or_default();
    row.insert("tx_dbm".into(), renamed);
    let renamed = row.remove("dom_rx_loss").unwrap_or_default();
    row.insert("rx_loss".into(), renamed);
    let info = row.remove("sfp_info").unwrap_or_default();
    let mut kind = Value::Null;
    if !text(&info).is_empty() {
        let parsed: Value = serde_json::from_str(text(&info)).ok()?;
        let found = parsed.as_object()?.get("type").cloned().unwrap_or_default();
        let empty = found == "" || found == 0 || found == false;
        if !empty {
            kind = found;
        }
    }
    row.insert("sfp_type".into(), kind);
    flag(&mut row, &["ignored", "rx_loss"]);
    let watched = truthy(&row["watched"]);
    row.insert("watched".into(), json!(watched));
    fallback(&mut row, &["customer"], json!(""));
    let counted = row.remove("counter_at").is_some_and(|v| !v.is_null());
    row.insert("has_counters".into(), json!(counted));
    let speed = row["speed_mbps"].as_f64().filter(|s| *s != 0.0);
    let usage = speed.map(|speed| {
        let rate = |key: &str| row[key].as_f64().unwrap_or(0.0);
        let value = rate("in_bps").max(rate("out_bps")) / (speed * 1e6) * 100.0;
        format!("{value:.1}").parse::<f64>().unwrap_or(0.0)
    });
    row.insert("util_pct".into(), json!(usage));
    utc(&mut row, "status_changed_at", "+00:00");
    Some(row)
}

fn neighbors(conn: &Connection, id: i64) -> Sql<Vec<Row>> {
    let mut list = rows(
        conn,
        "SELECT n.id AS id, n.protocol AS protocol, COALESCE(l.name, '') AS local_port,
                n.port_id AS local_port_id, n.remote_name AS remote_name,
                n.remote_ip AS remote_ip, n.remote_chassis AS remote_chassis,
                CASE WHEN r.id IS NOT NULL THEN r.name
                     ELSE COALESCE(NULLIF(n.remote_port, ''), n.remote_port_descr) END
                     AS remote_port,
                n.remote_platform AS remote_platform, n.remote_device_id AS remote_device_id,
                COALESCE(d.name, '') AS remote_device_name, n.last_seen AS last_seen
         FROM snmp_neighbors n
         LEFT JOIN snmp_ports l ON l.id = n.port_id AND l.deleted = 0
         LEFT JOIN snmp_ports r ON r.id = n.remote_port_id AND r.deleted = 0
         LEFT JOIN snmp_devices d ON d.id = n.remote_device_id
         WHERE n.device_id = ?1 ORDER BY n.local_if_index",
        [id],
    )?;
    for row in &mut list {
        utc(row, "last_seen", "+00:00");
    }
    Ok(list)
}

fn detail(
    conn: &Connection,
    cfg: &Config,
    id: i64,
    manage: bool,
) -> Sql<Option<(StatusCode, Value)>> {
    let found = rows(conn, &format!("{DEVICE} WHERE id = ?1"), [id])?;
    let Some(mut row) = found.into_iter().next() else {
        return Ok(Some(not_found()));
    };
    let ports = rows(
        conn,
        "SELECT id, if_index, name, descr, alias, if_type, speed_mbps, mac, admin_status,
                oper_status, status_changed_at, ignored, watched, in_bps, out_bps, customer,
                commit_mbps, overage_rate, in_err_rate, out_err_rate, in_errors, out_errors,
                in_pps, out_pps, dom_rx_dbm, dom_tx_dbm, dom_rx_loss, sfp_info, counter_at
         FROM snmp_ports WHERE device_id = ?1 AND deleted = 0 ORDER BY if_index",
        [id],
    )?;
    device(cfg, &mut row, &ports.iter().collect::<Vec<_>>(), manage);
    let Some(ports) = ports.into_iter().map(port).collect::<Option<Vec<_>>>() else {
        return Ok(None);
    };
    let mut sensors = rows(
        conn,
        "SELECT id, kind, name, value, unit, updated_at FROM snmp_sensors WHERE device_id = ?1
         ORDER BY kind, name",
        [id],
    )?;
    for sensor in &mut sensors {
        utc(sensor, "updated_at", "+00:00");
    }
    let mut events = rows(
        conn,
        "SELECT id, kind, severity, message, port_id, created_at FROM snmp_events
         WHERE device_id = ?1 ORDER BY created_at DESC LIMIT 100",
        [id],
    )?;
    for event in &mut events {
        utc(event, "created_at", "+00:00");
    }
    let body = json!({
        "success": true, "device": row, "ports": ports, "sensors": sensors, "events": events,
        "neighbors": neighbors(conn, id)?,
    });
    Ok(Some((StatusCode::OK, body)))
}

fn metrics(conn: &Connection, id: i64) -> Sql<Value> {
    let mut list = rows(
        conn,
        "SELECT DISTINCT metric FROM snmp_samples_hourly WHERE device_id = ?1 AND port_id IS NULL",
        [id],
    )?;
    let names: BTreeMap<String, Value> = rows(
        conn,
        "SELECT kind || ':' || key AS metric, name FROM snmp_sensors WHERE device_id = ?1",
        [id],
    )?
    .into_iter()
    .map(|r| (text(&r["metric"]).to_string(), r["name"].clone()))
    .collect();
    for row in &mut list {
        let name = names
            .get(text(&row["metric"]))
            .cloned()
            .unwrap_or_else(|| row["metric"].clone());
        row.insert("name".into(), name);
    }
    Ok(json!({"success": true, "metrics": list}))
}

fn rules(conn: &Connection, id: i64) -> Sql<(StatusCode, Value)> {
    if !exists(conn, id)? {
        return Ok(not_found());
    }
    let mut list = rows(
        conn,
        "SELECT id, device_id, port_id, metric, name, op, warn, crit, minutes, enabled, status,
                last_value, status_since
         FROM snmp_sensor_rules WHERE device_id = ?1 ORDER BY id",
        [id],
    )?;
    for row in &mut list {
        let enabled = truthy(&row["enabled"]);
        row.insert("enabled".into(), json!(enabled));
        if !enabled {
            row.insert("status".into(), json!("unknown"));
        }
        utc(row, "status_since", "Z");
    }
    let sensors = rows(
        conn,
        "SELECT kind || ':' || key AS metric, COALESCE(NULLIF(name, ''), key) AS name, kind, unit
         FROM snmp_sensors WHERE device_id = ?1",
        [id],
    )?;
    Ok((
        StatusCode::OK,
        json!({"success": true, "rules": list, "sensors": sensors}),
    ))
}

/// `now` dan `yesterday` berformat sama dengan kolom waktu.
fn maintenance(conn: &Connection, device: i64, now: &str, yesterday: &str) -> Sql<Value> {
    let mut list = rows(
        conn,
        "SELECT m.id AS id, m.device_id AS device_id, d.name AS device_name,
                m.start_time AS start, m.end_time AS end, m.reason AS reason,
                m.created_by AS created_by
         FROM snmp_maintenance m LEFT JOIN snmp_devices d ON d.id = m.device_id
         WHERE m.end_time >= ?1 AND (?2 = 0 OR m.device_id = ?2 OR m.device_id IS NULL)
         ORDER BY m.start_time LIMIT 200",
        rusqlite::params![yesterday, device],
    )?;
    for row in &mut list {
        if !truthy(&row["device_id"]) || row["device_name"].is_null() {
            row.insert("device_name".into(), json!("Semua perangkat SNMP"));
        }
        fallback(row, &["reason", "created_by"], json!(""));
        let active = text(&row["start"]) <= now && now <= text(&row["end"]);
        row.insert("active".into(), json!(active));
        utc(row, "start", "+00:00");
        utc(row, "end", "+00:00");
    }
    Ok(json!({"success": true, "items": list}))
}

pub fn render(
    conn: &Connection,
    cfg: &Config,
    page: &SnmpPage,
    manage: bool,
    now: &str,
    yesterday: &str,
) -> Sql<Option<(StatusCode, Value)>> {
    let ok = |body| Some((StatusCode::OK, body));
    Ok(match page {
        SnmpPage::Devices => ok(devices(conn, cfg, manage, now)?),
        SnmpPage::Summary => ok(tables::summary(conn)?),
        SnmpPage::Search(q) => search::search(conn, q)?.and_then(ok),
        SnmpPage::OltLinks => ok(tables::olt_links(conn)?),
        SnmpPage::Topology(id) => ok(topology::build(conn, *id, now)?),
        SnmpPage::Tables(id) => tables::tables(conn, *id)?.and_then(ok),
        SnmpPage::Port(id) => tables::port_detail(conn, *id)?.and_then(ok),
        SnmpPage::Device(id) => detail(conn, cfg, *id, manage)?,
        SnmpPage::Metrics(id) => ok(metrics(conn, *id)?),
        SnmpPage::Rules(id) => Some(rules(conn, *id)?),
        SnmpPage::Maintenance(device) => ok(maintenance(conn, *device, now, yesterday)?),
    })
}
