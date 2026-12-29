//! Simpan data SNMP yang hanya menyentuh database (routes_snmp.py): jendela
//! pemeliharaan, penautan OLT, sensor kustom, dan pengaturan port.
//!
//! Penolakan dan bentuk masukan tak lazim dijawab Python.

use super::port;
use crate::{
    admin::{self, saved, Me, Note, Reply},
    db,
    olt::{fallback, rows, text, utc},
};
use axum::http::Method;
use rusqlite::{
    params, types::Value as Cell, Connection, OptionalExtension, Result as Sql, TransactionBehavior,
};
use serde_json::{json, Map, Value};
use time::{Date, Duration, Month, OffsetDateTime, PrimitiveDateTime, Time, UtcOffset};

type Data = Map<String, Value>;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum SnmpWrite {
    AddWindow,
    DeleteWindow(i64),
    AddLink,
    DeleteLink(i64),
    AddRule(i64),
    UpdateRule(i64),
    DeleteRule(i64),
    Port(i64),
    DeleteDevice(i64),
}

fn number(text: &str) -> Option<i64> {
    if text.is_empty() || text.len() > 12 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

pub fn route(method: &Method, path: &str) -> Option<SnmpWrite> {
    use SnmpWrite::*;
    let parts: Vec<&str> = path.strip_prefix("/api/snmp/")?.split('/').collect();
    Some(match (method.as_str(), parts.as_slice()) {
        ("POST", ["maintenance"]) => AddWindow,
        ("DELETE", ["maintenance", id]) => DeleteWindow(number(id)?),
        ("POST", ["olt-links"]) => AddLink,
        ("DELETE", ["olt-links", id]) => DeleteLink(number(id)?),
        ("POST", ["devices", id, "rules"]) => AddRule(number(id)?),
        ("PUT", ["rules", id]) => UpdateRule(number(id)?),
        ("DELETE", ["rules", id]) => DeleteRule(number(id)?),
        ("PUT", ["ports", id]) => Port(number(id)?),
        ("DELETE", ["devices", id]) => DeleteDevice(number(id)?),
        _ => return None,
    })
}

fn monitoring(action: &'static str, target: String, detail: String) -> Note {
    Note {
        action,
        category: "monitoring",
        target,
        detail,
    }
}

/// Tabel anak perangkat SNMP; dihapus eksplisit seperti di Python.
const CHILDREN: [&str; 14] = [
    "snmp_ports",
    "snmp_sensors",
    "snmp_events",
    "snmp_samples",
    "snmp_samples_hourly",
    "snmp_neighbors",
    "snmp_arp",
    "snmp_fdb",
    "snmp_vlans",
    "snmp_wifi_radios",
    "snmp_wifi_clients",
    "snmp_maintenance",
    "snmp_sensor_rules",
    "snmp_olt_links",
];

fn delete_device(conn: &Connection, id: i64) -> Sql<Option<Reply>> {
    let found: Option<(String, String)> = conn
        .query_row(
            "SELECT name, host FROM snmp_devices WHERE id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((name, host)) = found else {
        return Ok(None);
    };
    for table in CHILDREN {
        // `table` konstanta di atas.
        conn.execute(&format!("DELETE FROM {table} WHERE device_id = ?1"), [id])?;
    }
    conn.execute(
        "UPDATE snmp_neighbors SET remote_device_id = NULL, remote_port_id = NULL
         WHERE remote_device_id = ?1",
        [id],
    )?;
    conn.execute(
        "UPDATE snmp_devices SET parent_id = NULL WHERE parent_id = ?1",
        [id],
    )?;
    conn.execute(
        "UPDATE notifications SET resolved = 1, is_read = 1
         WHERE target_type = 'snmp' AND target_id = ?1 AND resolved = 0",
        [id],
    )?;
    conn.execute("DELETE FROM snmp_devices WHERE id = ?1", [id])?;
    Ok(admin::saved(
        json!({"success": true}),
        monitoring(
            "snmp_device_delete",
            format!("{name} ({host})"),
            String::new(),
        ),
    ))
}

fn exists(conn: &Connection, sql: &str, id: i64) -> Sql<bool> {
    Ok(conn.query_row(sql, [id], |_| Ok(())).optional()?.is_some())
}

/// Angka bulat dari JSON atau teks digit (int() Python untuk isian form).
fn integer(value: &Value) -> Option<i64> {
    match value {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => number(s),
        _ => None,
    }
}

/// Port pilihan: Some(None) = tanpa port; None = tak lazim.
fn chosen_port(value: Option<&Value>) -> Option<Option<i64>> {
    match value {
        None | Some(Value::Null) => Some(None),
        Some(v) if *v == json!("") || *v == json!(0) || *v == json!("0") => Some(None),
        Some(v) => integer(v).filter(|n| *n != 0).map(Some),
    }
}

/// Teks opsional yang dipangkas dan dipotong; None = bukan teks.
fn short(value: Option<&Value>, limit: usize) -> Option<String> {
    match value {
        None | Some(Value::Null) => Some(String::new()),
        Some(Value::String(s)) => Some(s.trim().chars().take(limit).collect()),
        _ => None,
    }
}

fn digits(part: &str, length: usize) -> Option<u32> {
    if part.len() != length || !part.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    part.parse().ok()
}

/// parse_when untuk bentuk lazim "YYYY-MM-DDTHH:MM[:SS[.f]][Z|±HH:MM]" → UTC.
fn when(value: &str) -> Option<OffsetDateTime> {
    let s = value.trim();
    if !s.is_ascii() || s.len() < 16 {
        return None;
    }
    let (date, rest) = s.split_at(10);
    let rest = rest.strip_prefix('T').or_else(|| rest.strip_prefix(' '))?;
    let date: Vec<&str> = date.split('-').collect();
    let [year, month, day] = date.as_slice() else {
        return None;
    };
    let date = Date::from_calendar_date(
        i32::try_from(digits(year, 4)?).ok()?,
        Month::try_from(u8::try_from(digits(month, 2)?).ok()?).ok()?,
        u8::try_from(digits(day, 2)?).ok()?,
    )
    .ok()?;
    let (clock, offset) = match rest.strip_suffix('Z') {
        Some(clock) => (clock, UtcOffset::UTC),
        None => match rest.find(['+', '-']) {
            Some(at) => {
                let (clock, zone) = rest.split_at(at);
                let sign: i8 = if zone.starts_with('-') { -1 } else { 1 };
                let (h, m) = zone[1..].split_once(':')?;
                let h = i8::try_from(digits(h, 2)?).ok()?;
                let m = i8::try_from(digits(m, 2)?).ok()?;
                (clock, UtcOffset::from_hms(sign * h, sign * m, 0).ok()?)
            }
            None => (rest, UtcOffset::UTC),
        },
    };
    let (clock, micro) = match clock.split_once('.') {
        Some((clock, f)) if clock.len() == 8 && !f.is_empty() && f.len() <= 6 => {
            (clock, digits(f, f.len())? * 10u32.pow(6 - f.len() as u32))
        }
        Some(_) => return None,
        None => (clock, 0),
    };
    let parts: Vec<&str> = clock.split(':').collect();
    let (h, m, second) = match parts.as_slice() {
        [h, m] => (h, m, 0),
        [h, m, s] => (h, m, digits(s, 2)?),
        _ => return None,
    };
    let time = Time::from_hms_micro(
        u8::try_from(digits(h, 2)?).ok()?,
        u8::try_from(digits(m, 2)?).ok()?,
        u8::try_from(second).ok()?,
        micro,
    )
    .ok()?;
    PrimitiveDateTime::new(date, time)
        .assume_offset(offset)
        .checked_to_offset(UtcOffset::UTC)
}

fn add_window(conn: &Connection, me: &Me, data: &Data) -> Sql<Option<Reply>> {
    let now = OffsetDateTime::now_utc();
    let given = |key: &str| data.get(key).and_then(Value::as_str).and_then(when);
    let start = match data.get("start") {
        None | Some(Value::Null) => Some(now),
        Some(v) if v == "" => Some(now),
        _ => given("start"),
    };
    let (Some(start), Some(end)) = (start, given("end")) else {
        return Ok(None);
    };
    if end <= start || end - start > Duration::days(30) {
        return Ok(None);
    }
    let device = match data.get("device_id") {
        None | Some(Value::Null) => None,
        Some(v) if *v == json!("") || *v == json!(0) => None,
        Some(v) => match integer(v) {
            Some(id) if exists(conn, "SELECT 1 FROM snmp_devices WHERE id = ?1", id)? => Some(id),
            _ => return Ok(None),
        },
    };
    let Some(reason) = short(data.get("reason"), 300) else {
        return Ok(None);
    };
    let (start, end) = (db::timestamps(start).0, db::timestamps(end).0);
    let now = db::timestamps(now).0;
    conn.execute(
        "INSERT INTO snmp_maintenance
             (device_id, start_time, end_time, reason, created_by, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![device, start, end, reason, me.username, now],
    )?;
    let id = conn.last_insert_rowid();
    let name: Option<String> = match device {
        Some(device) => conn
            .query_row(
                "SELECT name FROM snmp_devices WHERE id = ?1",
                [device],
                |r| r.get(0),
            )
            .optional()?,
        None => None,
    };
    let mut item = Data::new();
    item.insert("start".into(), json!(start));
    item.insert("end".into(), json!(end));
    utc(&mut item, "start", "+00:00");
    utc(&mut item, "end", "+00:00");
    item.insert("id".into(), json!(id));
    item.insert("device_id".into(), json!(device));
    item.insert(
        "device_name".into(),
        json!(name.unwrap_or_else(|| "Semua perangkat SNMP".into())),
    );
    item.insert("reason".into(), json!(reason));
    item.insert("created_by".into(), json!(me.username));
    item.insert("active".into(), json!(start <= now && now <= end));
    let target = device.map_or_else(|| "semua".into(), |d| d.to_string());
    Ok(saved(
        json!({"success": true, "item": item}),
        monitoring("snmp_maintenance_add", target, reason),
    ))
}

fn delete_window(conn: &Connection, id: i64) -> Sql<Option<Reply>> {
    let device: Option<Option<i64>> = conn
        .query_row(
            "SELECT device_id FROM snmp_maintenance WHERE id = ?1",
            [id],
            |r| r.get(0),
        )
        .optional()?;
    let Some(device) = device else {
        return Ok(None);
    };
    conn.execute("DELETE FROM snmp_maintenance WHERE id = ?1", [id])?;
    let target = device
        .filter(|d| *d != 0)
        .map_or_else(|| "semua".into(), |d| d.to_string());
    Ok(saved(
        json!({"success": true}),
        monitoring("snmp_maintenance_delete", target, String::new()),
    ))
}

fn name_of(conn: &Connection, sql: &str, id: i64) -> Sql<Option<String>> {
    conn.query_row(sql, [id], |r| r.get(0)).optional()
}

fn port_belongs(conn: &Connection, port: i64, device: i64) -> Sql<bool> {
    Ok(conn
        .query_row(
            "SELECT 1 FROM snmp_ports WHERE id = ?1 AND device_id = ?2",
            [port, device],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

fn add_link(conn: &Connection, me: &Me, data: &Data) -> Sql<Option<Reply>> {
    let olt = data.get("olt_id").and_then(integer);
    let device = data.get("device_id").and_then(integer);
    let (Some(olt), Some(device), Some(port)) = (olt, device, chosen_port(data.get("port_id")))
    else {
        return Ok(None);
    };
    let olt_name = name_of(conn, "SELECT name FROM olts WHERE id = ?1", olt)?;
    let device_name = name_of(conn, "SELECT name FROM snmp_devices WHERE id = ?1", device)?;
    let (Some(olt_name), Some(device_name)) = (olt_name, device_name) else {
        return Ok(None);
    };
    if let Some(port) = port {
        if !port_belongs(conn, port, device)? {
            return Ok(None);
        }
    }
    let taken = conn
        .query_row(
            "SELECT 1 FROM snmp_olt_links
             WHERE olt_id = ?1 AND device_id = ?2 AND port_id IS ?3",
            params![olt, device, port],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    let count: i64 = conn.query_row("SELECT COUNT(*) FROM snmp_olt_links", [], |r| r.get(0))?;
    if taken || count >= 200 {
        return Ok(None);
    }
    conn.execute(
        "INSERT INTO snmp_olt_links (olt_id, device_id, port_id, created_by, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![olt, device, port, me.username, db::now_stored()],
    )?;
    Ok(saved(
        json!({"success": true}),
        monitoring(
            "snmp_olt_link_add",
            format!("{olt_name} ↔ {device_name}"),
            String::new(),
        ),
    ))
}

fn delete_link(conn: &Connection, id: i64) -> Sql<Option<Reply>> {
    if conn.execute("DELETE FROM snmp_olt_links WHERE id = ?1", [id])? == 0 {
        return Ok(None);
    }
    Ok(saved(
        json!({"success": true}),
        monitoring("snmp_olt_link_del", format!("#{id}"), String::new()),
    ))
}

const RULE: &str = "SELECT id, device_id, port_id, metric, name, op, warn, crit, minutes, enabled,
    status, last_value, status_since FROM snmp_sensor_rules WHERE id = ?1";

fn rule_row(conn: &Connection, id: i64) -> Sql<Option<Data>> {
    Ok(rows(conn, RULE, [id])?.into_iter().next())
}

struct Rule {
    port: Option<i64>,
    metric: String,
    name: String,
    op: String,
    warn: Option<f64>,
    crit: Option<f64>,
    minutes: i64,
    enabled: Option<bool>,
}

/// snmp_rules.validate; None = ditolak atau tak lazim.
fn validate(conn: &Connection, device: i64, data: &Data, old: Option<&Data>) -> Sql<Option<Rule>> {
    let kept = |key: &str| old.map(|r| r[key].clone());
    let pick = |key: &str| data.get(key).cloned().or_else(|| kept(key));
    let Some(metric) = short(pick("metric").as_ref(), usize::MAX) else {
        return Ok(None);
    };
    let Some(port) = chosen_port(pick("port_id").as_ref()) else {
        return Ok(None);
    };
    match port {
        Some(port) => {
            if !port_belongs(conn, port, device)?
                || !["in", "out", "in_err", "out_err"].contains(&metric.as_str())
            {
                return Ok(None);
            }
        }
        None => {
            let known = conn
                .query_row(
                    "SELECT 1 FROM snmp_sensors WHERE device_id = ?1 AND kind || ':' || key = ?2",
                    params![device, metric],
                    |_| Ok(()),
                )
                .optional()?
                .is_some();
            if !known {
                return Ok(None);
            }
        }
    }
    let op = pick("op").unwrap_or_else(|| json!("gt"));
    let Some(op) = op.as_str().filter(|o| ["gt", "lt"].contains(o)) else {
        return Ok(None);
    };
    let level = |key: &str| match pick(key) {
        None | Some(Value::Null) => Some(None),
        Some(v) if v == "" => Some(None),
        Some(v) => v.as_f64().map(Some),
    };
    let (Some(warn), Some(crit)) = (level("warn"), level("crit")) else {
        return Ok(None);
    };
    let Some(minutes) = pick("minutes").unwrap_or_else(|| json!(10)).as_i64() else {
        return Ok(None);
    };
    if warn.is_none() && crit.is_none() {
        return Ok(None);
    }
    if let (Some(warn), Some(crit)) = (warn, crit) {
        if (op == "gt" && crit < warn) || (op == "lt" && crit > warn) {
            return Ok(None);
        }
    }
    if !(1..=1440).contains(&minutes) {
        return Ok(None);
    }
    let Some(name) = short(pick("name").as_ref(), 120) else {
        return Ok(None);
    };
    let enabled = match data.get("enabled") {
        None => None,
        Some(Value::Bool(b)) => Some(*b),
        _ => return Ok(None),
    };
    Ok(Some(Rule {
        port,
        name: if name.is_empty() {
            metric.clone()
        } else {
            name
        },
        metric,
        op: op.to_string(),
        warn,
        crit,
        minutes,
        enabled,
    }))
}

/// rule_dict
fn rule_reply(conn: &Connection, id: i64, action: &'static str, device: i64) -> Sql<Option<Reply>> {
    let Some(mut row) = rule_row(conn, id)? else {
        return Ok(None);
    };
    let enabled = row["enabled"].as_i64().unwrap_or(0) != 0;
    row.insert("enabled".into(), json!(enabled));
    if !enabled {
        row.insert("status".into(), json!("unknown"));
    }
    utc(&mut row, "status_since", "Z");
    let name = text(&row["name"]).to_string();
    Ok(saved(
        json!({"success": true, "rule": row}),
        monitoring(action, device.to_string(), name),
    ))
}

fn add_rule(conn: &Connection, me: &Me, device: i64, data: &Data) -> Sql<Option<Reply>> {
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM snmp_sensor_rules WHERE device_id = ?1",
        [device],
        |r| r.get(0),
    )?;
    if count >= 50 || !exists(conn, "SELECT 1 FROM snmp_devices WHERE id = ?1", device)? {
        return Ok(None);
    }
    let Some(rule) = validate(conn, device, data, None)? else {
        return Ok(None);
    };
    conn.execute(
        "INSERT INTO snmp_sensor_rules
             (device_id, port_id, metric, name, op, warn, crit, minutes, enabled, status,
              created_by, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'unknown', ?10, ?11)",
        params![
            device,
            rule.port,
            rule.metric,
            rule.name,
            rule.op,
            rule.warn,
            rule.crit,
            rule.minutes,
            rule.enabled.unwrap_or(true),
            me.username,
            db::now_stored()
        ],
    )?;
    let id = conn.last_insert_rowid();
    rule_reply(conn, id, "snmp_rule_add", device)
}

fn update_rule(conn: &Connection, id: i64, data: &Data) -> Sql<Option<Reply>> {
    let Some(old) = rule_row(conn, id)? else {
        return Ok(None);
    };
    let Some(device) = old["device_id"].as_i64() else {
        return Ok(None);
    };
    let Some(rule) = validate(conn, device, data, Some(&old))? else {
        return Ok(None);
    };
    conn.execute(
        "UPDATE snmp_sensor_rules SET port_id = ?1, metric = ?2, name = ?3, op = ?4, warn = ?5,
                crit = ?6, minutes = ?7, enabled = COALESCE(?8, enabled), status = 'unknown',
                status_since = NULL
         WHERE id = ?9",
        params![
            rule.port,
            rule.metric,
            rule.name,
            rule.op,
            rule.warn,
            rule.crit,
            rule.minutes,
            rule.enabled,
            id
        ],
    )?;
    rule_reply(conn, id, "snmp_rule_edit", device)
}

fn delete_rule(conn: &Connection, id: i64) -> Sql<Option<Reply>> {
    let Some(mut row) = rule_row(conn, id)? else {
        return Ok(None);
    };
    fallback(&mut row, &["name"], json!(""));
    let device = row["device_id"].as_i64().unwrap_or(0);
    let name = text(&row["name"]).to_string();
    conn.execute("DELETE FROM snmp_sensor_rules WHERE id = ?1", [id])?;
    Ok(saved(
        json!({"success": true}),
        monitoring("snmp_rule_delete", device.to_string(), name),
    ))
}

fn update_port(conn: &Connection, id: i64, data: &Data) -> Sql<Option<Reply>> {
    if !exists(conn, "SELECT 1 FROM snmp_ports WHERE id = ?1", id)? {
        return Ok(None);
    }
    let mut changes: Vec<(&str, Cell)> = Vec::new();
    for key in ["ignored", "watched"] {
        match data.get(key) {
            None => {}
            Some(Value::Bool(b)) => changes.push((key, Cell::Integer(i64::from(*b)))),
            _ => return Ok(None),
        }
    }
    if let Some(value) = data.get("customer") {
        let Some(customer) = short(Some(value), 150) else {
            return Ok(None);
        };
        changes.push(("customer", Cell::Text(customer)));
    }
    for key in ["commit_mbps", "overage_rate"] {
        match data.get(key) {
            None => {}
            Some(Value::Null) => changes.push((key, Cell::Null)),
            Some(v) if v == "" => changes.push((key, Cell::Null)),
            Some(v) => match v.as_f64() {
                Some(n) => changes.push((key, Cell::Real(n.max(0.0)))),
                None => return Ok(None),
            },
        }
    }
    for (column, value) in changes {
        // Nama kolom konstanta.
        conn.execute(
            &format!("UPDATE snmp_ports SET {column} = ?1 WHERE id = ?2"),
            params![value, id],
        )?;
    }
    let found = rows(
        conn,
        "SELECT id, if_index, name, descr, alias, if_type, speed_mbps, mac, admin_status,
                oper_status, status_changed_at, ignored, watched, in_bps, out_bps, customer,
                commit_mbps, overage_rate, in_err_rate, out_err_rate, in_errors, out_errors,
                in_pps, out_pps, dom_rx_dbm, dom_tx_dbm, dom_rx_loss, sfp_info, counter_at
         FROM snmp_ports WHERE id = ?1",
        [id],
    )?;
    let Some(found) = found.into_iter().next().and_then(port) else {
        return Ok(None);
    };
    Ok(admin::ok(json!({"success": true, "port": found})))
}

pub fn run(conn: &mut Connection, me: &Me, write: SnmpWrite, data: &Data) -> Sql<Option<Reply>> {
    use SnmpWrite::*;
    if !me.has("settings_ip_olts") {
        return Ok(None);
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let reply = match write {
        AddWindow => add_window(&tx, me, data)?,
        DeleteWindow(id) => delete_window(&tx, id)?,
        AddLink => add_link(&tx, me, data)?,
        DeleteLink(id) => delete_link(&tx, id)?,
        AddRule(device) => add_rule(&tx, me, device, data)?,
        UpdateRule(id) => update_rule(&tx, id, data)?,
        DeleteRule(id) => delete_rule(&tx, id)?,
        Port(id) => update_port(&tx, id, data)?,
        DeleteDevice(id) => delete_device(&tx, id)?,
    };
    // Tanpa jawaban = dibatalkan (drop), Python yang mengerjakan.
    if reply.is_some() {
        tx.commit()?;
    }
    Ok(reply)
}
