//! Daftar & detail modem Native ACS (`routes_acs.py`), baca dari salinan database.

use crate::{
    acs, acs_map, acs_remote,
    config::Config,
    db,
    olt::{self, rows},
};
use axum::http::StatusCode;
use rusqlite::{
    params_from_iter, types::Value as Sqlv, Connection, OptionalExtension, Result as Sql,
};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use time::{
    format_description::FormatItem, macros::format_description, OffsetDateTime, PrimitiveDateTime,
};

type Row = Map<String, Value>;
const ONLINE_WINDOW_S: i64 = 7200;
const STAMP: &[FormatItem<'static>] =
    format_description!("[year]-[month]-[day] [hour]:[minute]:[second]");
const DOMAINS: [&str; 14] = [
    "optical.rx_power",
    "optical.tx_power",
    "optical.temperature",
    "wan.status",
    "wan.ip",
    "wan.pppoe_username",
    "wifi.ssid_24",
    "wifi.enabled_24",
    "wifi.clients_24",
    "wifi.ssid_5",
    "wifi.enabled_5",
    "wifi.clients_5",
    "lan.hosts",
    "device.uptime",
];
const DEVICE: &str = "SELECT id, device_key, manufacturer, oui, product_class, serial_number,
    mac_address, model_name, software_version, hardware_version, data_model, last_ip, inform_count,
    first_seen_at, last_inform_at, last_boot_at, profile_key, profile_version, profile_status
    FROM acs_devices";

/// Umur (detik) dari waktu tersimpan (UTC tanpa zona).
fn age(stored: &str, now: OffsetDateTime) -> Option<i64> {
    let head = stored.get(..19)?.replace('T', " ");
    let at = PrimitiveDateTime::parse(&head, STAMP).ok()?.assume_utc();
    Some((now - at).whole_seconds())
}

fn window(interval: Option<i64>) -> i64 {
    interval.map_or(ONLINE_WINDOW_S, |v| (2 * v + 60).clamp(180, 172_800))
}

pub(crate) fn intervals(conn: &Connection) -> Sql<HashMap<i64, i64>> {
    let mut stmt = conn.prepare(
        "SELECT device_id, value FROM acs_parameters
         WHERE path LIKE '%ManagementServer.PeriodicInformInterval'",
    )?;
    let mut found = stmt.query([])?;
    let mut out = HashMap::new();
    while let Some(r) = found.next()? {
        let text: String = r.get::<_, Option<String>>(1)?.unwrap_or_default();
        if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
            if let Some(v) = text
                .parse::<i64>()
                .ok()
                .filter(|v| (1..=1_000_000_000).contains(v))
            {
                out.insert(r.get(0)?, v);
            }
        }
    }
    Ok(out)
}

fn online(last: Option<&str>, interval: Option<i64>, now: OffsetDateTime) -> bool {
    last.and_then(|s| age(s, now))
        .is_some_and(|a| a <= window(interval))
}

fn flag(row: &mut Row, key: &str) {
    let on = row
        .get(key)
        .is_some_and(|v| v.as_i64().is_some_and(|v| v != 0) || *v == json!(true));
    row.insert(key.into(), json!(on));
}

/// `_device_dict` + `_map_dict`.
fn device_dict(mut d: Row, map: Option<Row>) -> Row {
    for key in ["first_seen_at", "last_inform_at", "last_boot_at"] {
        olt::utc(&mut d, key, "+00:00");
    }
    let key = d.shift_remove("profile_key").unwrap_or(Value::Null);
    let version = d.shift_remove("profile_version").unwrap_or(Value::Null);
    let status = d.shift_remove("profile_status").unwrap_or(Value::Null);
    let profile = key
        .as_str()
        .is_some_and(|k| !k.is_empty())
        .then(|| json!({"key": key, "version": version, "status": status}));
    d.insert("profile".into(), json!(profile));
    let map = map.map(|mut m| {
        flag(&mut m, "pinned");
        flag(&mut m, "stale");
        olt::utc(&mut m, "linked_at", "+00:00");
        olt::utc(&mut m, "checked_at", "+00:00");
        m
    });
    d.insert("map".into(), json!(map));
    d
}

fn map_of(conn: &Connection, device: i64) -> Sql<Option<Row>> {
    Ok(rows(
        conn,
        "SELECT m.onu_id, o.name AS onu_name, o.serial_number AS onu_serial, m.confidence, m.reason,
                m.pinned, m.stale, m.linked_at, m.linked_by, m.checked_at
         FROM acs_device_map m LEFT JOIN onus o ON o.id = m.onu_id WHERE m.device_id = ?1",
        [device],
    )?
    .pop())
}

/// `_num`; `Err` = bentuk yang tidak bisa ditiru.
fn number(value: &Value) -> Result<Value, ()> {
    let Some(text) = value.as_str() else {
        return Ok(Value::Null);
    };
    let Some(word) = text.split_whitespace().next() else {
        return Ok(Value::Null);
    };
    if word.contains('_') {
        return Err(());
    }
    match word.parse::<f64>() {
        Ok(v) if v.is_finite() => Ok(json!(v)),
        Ok(_) => Err(()),
        Err(_) => Ok(Value::Null),
    }
}

fn summary(conn: &Connection, device: i64) -> Sql<Option<Row>> {
    let found = rows(
        conn,
        "SELECT domain, value FROM acs_device_state WHERE device_id = ?1 AND valid IS 1",
        [device],
    )?;
    let mut out = Row::new();
    for r in found {
        let (key, numeric) = match r["domain"].as_str().unwrap_or_default() {
            "optical.rx_power" => ("rx_dbm", true),
            "optical.tx_power" => ("tx_dbm", true),
            "optical.temperature" => ("temp_c", true),
            "device.uptime" => ("uptime_s", true),
            "wifi.clients_24" => ("clients_24", true),
            "wifi.clients_5" => ("clients_5", true),
            "lan.hosts" => ("lan_hosts", true),
            "wan.ip" => ("wan_ip", false),
            "wan.status" => ("wan_status", false),
            "wifi.ssid_24" => ("ssid_24", false),
            "wifi.ssid_5" => ("ssid_5", false),
            "wan.pppoe_username" => ("pppoe_user", false),
            _ => continue,
        };
        let value = if numeric {
            match number(&r["value"]) {
                Ok(v) => v,
                Err(()) => return Ok(None),
            }
        } else {
            r["value"].clone()
        };
        out.insert(key.into(), value);
    }
    Ok(Some(out))
}

fn label(conn: &Connection, device: i64) -> Sql<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT label FROM acs_device_label WHERE device_id = ?1",
            [device],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()?
        .flatten())
}

fn tags(conn: &Connection, device: i64) -> Sql<Vec<String>> {
    let mut stmt =
        conn.prepare("SELECT tag FROM acs_device_tag WHERE device_id = ?1 ORDER BY tag")?;
    let list = stmt.query_map([device], |r| r.get(0))?.collect();
    list
}

/// Satu kartu perangkat; `None` = diserahkan ke Python.
fn card(
    conn: &Connection,
    device: Row,
    map: Option<Row>,
    interval: Option<i64>,
    now: OffsetDateTime,
) -> Sql<Option<Row>> {
    let id = device["id"].as_i64().unwrap_or_default();
    let is_online = online(device["last_inform_at"].as_str(), interval, now);
    let Some(summary) = summary(conn, id)? else {
        return Ok(None);
    };
    let mut item = device_dict(device, map);
    item.insert("tags".into(), json!(tags(conn, id)?));
    item.insert("online".into(), json!(is_online));
    item.insert("summary".into(), Value::Object(summary));
    item.insert("label".into(), json!(label(conn, id)?));
    Ok(Some(item))
}

pub fn list(
    conn: &Connection,
    cfg: &Config,
    query: &str,
    now: OffsetDateTime,
) -> Sql<Option<(StatusCode, Value)>> {
    // Python memakai nilai pertama bila parameter berulang.
    let arg = |name: &str| {
        form_urlencoded::parse(query.as_bytes())
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.into_owned())
    };
    let plain = |name: &str, default: i64| match arg(name) {
        None => Some(default),
        Some(v) if !v.is_empty() && v.len() <= 9 && v.bytes().all(|b| b.is_ascii_digit()) => {
            v.parse().ok()
        }
        _ => None,
    };
    let filter = arg("filter").unwrap_or_else(|| "all".into());
    let (Some(page), Some(per_page)) = (plain("page", 1), plain("per_page", 50)) else {
        return Ok(None);
    };
    let (page, per_page) = (page.max(1), per_page.clamp(1, 200));
    let seen = intervals(conn)?;
    let mut clauses: Vec<String> = Vec::new();
    let mut args: Vec<Sqlv> = Vec::new();
    match filter.as_str() {
        "all" => {}
        "mapped" => clauses.push("m.id IS NOT NULL".into()),
        "unmapped" => clauses.push("m.id IS NULL".into()),
        "stale" => clauses.push("m.stale IS 1".into()),
        "manual" => clauses.push("m.pinned IS 1".into()),
        "silent" => {
            let Some(days) = plain("days", 7) else {
                return Ok(None);
            };
            args.push(
                db::timestamps(now - time::Duration::days(days.clamp(1, 365)))
                    .0
                    .into(),
            );
            clauses.push("(d.last_inform_at IS NULL OR d.last_inform_at < ?)".into());
        }
        "online" | "offline" => {
            let mut stmt = conn.prepare("SELECT id, last_inform_at FROM acs_devices")?;
            let mut found = stmt.query([])?;
            let mut ids = Vec::new();
            while let Some(r) = found.next()? {
                let id: i64 = r.get(0)?;
                let last: Option<String> = r.get(1)?;
                if online(last.as_deref(), seen.get(&id).copied(), now) {
                    ids.push(id.to_string());
                }
            }
            let not = if filter == "online" { "" } else { "NOT " };
            clauses.push(format!("d.id {not}IN ({})", ids.join(", ")));
        }
        _ => return Ok(None),
    }
    let tag = arg("tag").unwrap_or_default().trim().to_lowercase();
    if !tag.is_empty() {
        args.push(tag.into());
        clauses.push("d.id IN (SELECT device_id FROM acs_device_tag WHERE tag = ?)".into());
    }
    let term = arg("q").unwrap_or_default();
    let term = term.trim();
    if !term.is_empty() {
        let mut any: Vec<String> = Vec::new();
        if term
            .bytes()
            .all(|b| b.is_ascii_hexdigit() || b":.- ".contains(&b))
        {
            let hex: String = term
                .chars()
                .filter(char::is_ascii_hexdigit)
                .collect::<String>()
                .to_ascii_lowercase();
            if hex.len() >= 4 {
                args.push(format!("%{hex}%").into());
                any.push("replace(lower(d.mac_address), ':', '') LIKE ?".into());
            }
        }
        let like = format!("%{term}%");
        for column in [
            "d.serial_number",
            "d.device_key",
            "d.manufacturer",
            "d.model_name",
            "d.last_ip",
            "o.name",
        ] {
            args.push(like.clone().into());
            any.push(format!("lower({column}) LIKE lower(?)"));
        }
        args.push(like.into());
        any.push(
            "d.id IN (SELECT device_id FROM acs_device_label WHERE lower(label) LIKE lower(?))"
                .into(),
        );
        clauses.push(format!("({})", any.join(" OR ")));
    }
    let condition = if clauses.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", clauses.join(" AND "))
    };
    let from = format!(
        "FROM acs_devices d LEFT JOIN acs_device_map m ON m.device_id = d.id
         LEFT JOIN onus o ON o.id = m.onu_id{condition}"
    );
    let total: i64 = conn.query_row(
        &format!("SELECT COUNT(*) {from}"),
        params_from_iter(&args),
        |r| r.get(0),
    )?;
    let order = match arg("sort").unwrap_or_default().as_str() {
        "model" => "d.model_name ASC, d.serial_number ASC",
        "serial" => "d.serial_number ASC",
        "vendor" => "d.manufacturer ASC, d.model_name ASC",
        _ => "d.last_inform_at DESC",
    };
    args.push(per_page.into());
    args.push(((page - 1) * per_page).into());
    let mut stmt = conn.prepare(&format!(
        "SELECT d.id {from} ORDER BY {order} LIMIT ? OFFSET ?"
    ))?;
    let ids: Vec<i64> = stmt
        .query_map(params_from_iter(&args), |r| r.get(0))?
        .collect::<Sql<_>>()?;
    let mut items = Vec::new();
    let mut unmapped = Vec::new();
    for id in ids {
        let Some(device) = rows(conn, &format!("{DEVICE} WHERE id = ?1"), [id])?.pop() else {
            continue;
        };
        let map = map_of(conn, id)?;
        if map.is_none() {
            unmapped.push(id);
        }
        let Some(item) = card(conn, device, map, seen.get(&id).copied(), now)? else {
            return Ok(None);
        };
        items.push(item);
    }
    if !unmapped.is_empty() {
        let found = acs_map::classify(conn, &unmapped)?;
        for item in &mut items {
            let id = item["id"].as_i64().unwrap_or_default();
            if let Some((class, cands)) = found.get(&id) {
                item.insert("classification".into(), json!(class));
                item.insert("candidates".into(), json!(cands));
            }
        }
    }
    let sync = acs_remote::sync_status(conn, cfg)?;
    Ok(Some((
        StatusCode::OK,
        json!({"success": true, "total": total, "page": page, "per_page": per_page,
               "devices": items, "sync": sync}),
    )))
}

fn task(mut row: Row) -> Option<Value> {
    for key in ["created_at", "claimed_at", "finished_at"] {
        olt::utc(&mut row, key, "+00:00");
    }
    let parsed = row["result"]
        .as_str()
        .filter(|s| !s.is_empty())
        .and_then(|s| serde_json::from_str::<Value>(s).ok());
    let result = match parsed {
        Some(Value::Object(mut map)) => {
            if let Some(params) = map.shift_remove("params") {
                let count = match &params {
                    Value::Array(a) => a.len(),
                    Value::Null => 0,
                    _ => return None,
                };
                map.entry("count").or_insert(json!(count));
            }
            Value::Object(map)
        }
        _ => Value::Null,
    };
    row.insert("result".into(), result);
    Some(Value::Object(row))
}

/// `acs_state.device_state`
fn state(conn: &Connection, device: i64, now: OffsetDateTime) -> Sql<Value> {
    let interval: Option<i64> = conn
        .query_row(
            "SELECT value FROM acs_parameters WHERE device_id = ?1
             AND path LIKE '%ManagementServer.PeriodicInformInterval' LIMIT 1",
            [device],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()?
        .flatten()
        .and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|v| (1..=1_000_000_000).contains(v));
    let limit = (2 * interval.unwrap_or(3600)).max(600);
    let mut list = rows(
        conn,
        "SELECT domain, value, unit, valid, note, raw_value, raw_path, encoding, profile_key,
                profile_version, updated_at FROM acs_device_state WHERE device_id = ?1",
        [device],
    )?;
    list.sort_by_cached_key(|r| {
        let domain = r["domain"].as_str().unwrap_or_default().to_string();
        let rank = DOMAINS
            .iter()
            .position(|d| *d == domain)
            .unwrap_or(DOMAINS.len());
        (rank, domain)
    });
    for row in &mut list {
        let old = row["updated_at"]
            .as_str()
            .and_then(|s| age(s, now))
            .map(|a| a.max(0));
        flag(row, "valid");
        olt::utc(row, "updated_at", "+00:00");
        row.insert("age_seconds".into(), json!(old));
        row.insert("stale".into(), json!(old.is_some_and(|a| a > limit)));
    }
    Ok(json!({"items": list, "inform_interval": interval, "stale_after_seconds": limit}))
}

fn pinned(conn: &Connection, device: i64) -> Sql<Vec<Value>> {
    let mut out = Vec::new();
    for path in acs::pinned(conn)? {
        let found = rows(
            conn,
            "SELECT value, secret, updated_at FROM acs_parameters WHERE device_id = ?1 AND path = ?2",
            rusqlite::params![device, path],
        )?
        .pop();
        out.push(match found {
            None => json!({"path": path, "value": null, "secret": false, "known": false,
                           "updated_at": null}),
            Some(mut p) => {
                flag(&mut p, "secret");
                olt::utc(&mut p, "updated_at", "+00:00");
                let secret = p["secret"] == json!(true);
                let value = if secret {
                    Value::Null
                } else {
                    p["value"].clone()
                };
                json!({"path": path, "value": value, "secret": secret, "known": true,
                       "updated_at": p["updated_at"]})
            }
        });
    }
    Ok(out)
}

type Extras = (Vec<Row>, Vec<Row>, Vec<Value>);

/// Parameter, peristiwa, dan tugas satu perangkat (`_device_extras`).
fn extras(conn: &Connection, id: i64, key: &str) -> Sql<Option<Extras>> {
    let mut params = rows(
        conn,
        "SELECT path, value, xsd_type AS type, secret, updated_at FROM acs_parameters
         WHERE device_id = ?1 ORDER BY path LIMIT 2000",
        [id],
    )?;
    for p in &mut params {
        flag(p, "secret");
        if p["secret"] == json!(true) {
            p.insert("value".into(), json!("***"));
        }
        olt::utc(p, "updated_at", "+00:00");
    }
    let mut events = rows(
        conn,
        "SELECT code, command_key, detail, at FROM acs_device_events WHERE device_id = ?1
         ORDER BY id DESC LIMIT 20",
        [id],
    )?;
    for e in &mut events {
        olt::utc(e, "at", "+00:00");
    }
    let found = rows(
        conn,
        "SELECT id, rpc, status, attempts, max_attempts, created_at, claimed_at, finished_at,
                fault_code, fault_string, created_by, result
         FROM acs_tasks WHERE device_key = ?1 ORDER BY id DESC LIMIT 20",
        [key],
    )?;
    let Some(tasks) = found.into_iter().map(task).collect::<Option<Vec<_>>>() else {
        return Ok(None);
    };
    Ok(Some((params, events, tasks)))
}

/// GET /api/onu/<id>/acs. ONU dengan kunci atau perubahan tertunda → Python.
pub fn onu(
    conn: &Connection,
    cfg: &Config,
    onu: i64,
    now: OffsetDateTime,
) -> Sql<Option<(StatusCode, Value)>> {
    let Some(mut olt_side) = rows(
        conn,
        "SELECT onu_rx_power, status, last_seen FROM onus WHERE id = ?1",
        [onu],
    )?
    .pop() else {
        return Ok(None);
    };
    let configured = !acs_remote::token(conn, cfg)?.is_empty();
    let provider = crate::acs::provider(conn)?
        .unwrap_or_else(|| if configured { "native" } else { "genieacs" }.into());
    let any: bool = conn.query_row("SELECT EXISTS(SELECT 1 FROM acs_devices)", [], |r| r.get(0))?;
    let enabled = provider == "native" && any;
    let mut out = json!({"success": true, "enabled": enabled, "service_configured": configured,
        "device": null, "candidates": [], "params": [], "events": [], "tasks": []});
    if !enabled {
        return Ok(Some((StatusCode::OK, out)));
    }
    let mapped: Option<i64> = conn
        .query_row(
            "SELECT device_id FROM acs_device_map WHERE onu_id = ?1 LIMIT 1",
            [onu],
            |r| r.get(0),
        )
        .optional()?;
    let Some(id) = mapped else {
        out["candidates"] = json!(acs_map::candidates_for_onu(conn, onu)?);
        return Ok(Some((StatusCode::OK, out)));
    };
    if crate::acs_action::busy(conn, onu)? {
        return Ok(None);
    }
    let Some(device) = rows(conn, &format!("{DEVICE} WHERE id = ?1"), [id])?.pop() else {
        return Ok(None);
    };
    let key = device["device_key"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let device = device_dict(device, map_of(conn, id)?);
    let Some((params, events, tasks)) = extras(conn, id, &key)? else {
        return Ok(None);
    };
    let Some(config) = crate::onu_config::view(conn, onu, id)? else {
        return Ok(None);
    };
    if olt_side["status"] != json!("online") {
        olt_side.insert("onu_rx_power".into(), Value::Null);
    }
    olt::utc(&mut olt_side, "last_seen", "+00:00");
    out["device"] = Value::Object(device);
    out["params_truncated"] = json!(params.len() >= 2000);
    out["params"] = json!(params);
    out["events"] = json!(events);
    out["tasks"] = json!(tasks);
    out["state"] = state(conn, id, now)?;
    out["config"] = config;
    out["olt"] = Value::Object(olt_side);
    Ok(Some((StatusCode::OK, out)))
}

pub fn detail(
    conn: &Connection,
    cfg: &Config,
    id: i64,
    now: OffsetDateTime,
) -> Sql<Option<(StatusCode, Value)>> {
    let Some(device) = rows(conn, &format!("{DEVICE} WHERE id = ?1"), [id])?.pop() else {
        return Ok(None);
    };
    let key = device["device_key"].clone();
    // Tautan ke ONU yang sudah dihapus diperlakukan sebagai belum tertaut.
    let onu = rows(
        conn,
        "SELECT o.onu_rx_power, o.status, o.last_seen FROM acs_device_map m
         JOIN onus o ON o.id = m.onu_id WHERE m.device_id = ?1",
        [id],
    )?
    .pop();
    let map = if onu.is_some() {
        map_of(conn, id)?
    } else {
        None
    };
    let interval = intervals(conn)?.get(&id).copied();
    let Some(device) = card(conn, device, map, interval, now)? else {
        return Ok(None);
    };
    let Some((params, events, tasks)) = extras(conn, id, key.as_str().unwrap_or_default())? else {
        return Ok(None);
    };
    let configured = !acs_remote::token(conn, cfg)?.is_empty();
    let truncated = params.len() >= 2000;
    let mut out = json!({"success": true, "service_configured": configured, "device": device,
        "candidates": [], "params": params, "params_truncated": truncated, "events": events,
        "tasks": tasks, "state": state(conn, id, now)?, "pinned": pinned(conn, id)?});
    match onu {
        Some(mut onu) if !out["device"]["map"].is_null() => {
            if onu["status"] != json!("online") {
                onu.insert("onu_rx_power".into(), Value::Null);
            }
            olt::utc(&mut onu, "last_seen", "+00:00");
            out["olt"] = Value::Object(onu);
        }
        _ => {
            let (class, cands) = acs_map::classify(conn, &[id])?
                .remove(&id)
                .unwrap_or(("unmapped", Vec::new()));
            out["classification"] = json!(class);
            out["onu_candidates"] = json!(cands);
        }
    }
    Ok(Some((StatusCode::OK, out)))
}
