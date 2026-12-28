//! Down Detector dan DNS Monitor bagian database (routes_downdetector.py).
//! Probe dan "cek sekarang" tetap di Python.

use crate::{
    admin::{self, saved, Me, Note, Reply},
    db,
    extras::set_config,
    misc, olt,
};
use axum::http::{Method, StatusCode};
use rusqlite::{params, Connection, OptionalExtension, Result as Sql, TransactionBehavior};
use serde_json::{json, Map, Value};
use std::{collections::HashMap, net::Ipv4Addr};
use time::OffsetDateTime;

type Row = Map<String, Value>;

const MAX_TARGETS: i64 = 60;
const MAX_DOMAINS: i64 = 40;
const MAX_RESOLVERS: i64 = 12;
const CATEGORIES: [&str; 8] = [
    "social",
    "video",
    "messaging",
    "search",
    "game",
    "cloud",
    "shop",
    "custom",
];
/// Data bawaan (downdetector.py). Bila ada yang belum tersimpan, Python yang
/// menambahkannya.
const SEED_TARGETS: [&str; 14] = [
    "facebook",
    "instagram",
    "whatsapp",
    "x",
    "tiktok",
    "telegram",
    "youtube",
    "netflix",
    "spotify",
    "google",
    "cloudflare",
    "shopee",
    "tokopedia",
    "steam",
];
const SEED_DOMAINS: [&str; 10] = [
    "facebook.com",
    "instagram.com",
    "whatsapp.com",
    "x.com",
    "tiktok.com",
    "youtube.com",
    "google.com",
    "netflix.com",
    "shopee.co.id",
    "detik.com",
];
const SEED_RESOLVERS: [&str; 3] = ["8.8.8.8", "1.1.1.1", "9.9.9.9"];
/// (nama di API, kunci system_config, bawaan, minimum, maksimum)
const SETTINGS: [(&str, &str, i64, i64, i64); 6] = [
    ("enabled", "dd_enabled", 1, 0, 1),
    ("interval", "dd_interval", 30, 10, 300),
    ("fail_threshold", "dd_fail_threshold", 3, 1, 20),
    ("slow_ms", "dd_slow_ms", 1500, 100, 30000),
    ("dns_slow_ms", "dns_slow_ms", 300, 20, 10000),
    ("retention_hours", "dd_retention_hours", 48, 1, 720),
];

#[derive(Clone, PartialEq, Debug)]
pub enum DdPage {
    Overview,
    History(i64, i64),
    Dns,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum DdWrite {
    AddTarget,
    EditTarget(i64),
    DeleteTarget(i64),
    Settings,
    AddResolver,
    EditResolver(i64),
    DeleteResolver(i64),
    AddDomain,
    DeleteDomain(i64),
}

fn number(text: &str) -> Option<i64> {
    if text.is_empty() || text.len() > 9 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

pub fn page(path: &str, query: Option<&str>) -> Option<DdPage> {
    let parts: Vec<&str> = path.strip_prefix("/api/")?.split('/').collect();
    Some(match parts.as_slice() {
        ["downdetector", "overview"] => DdPage::Overview,
        ["dnsmon", "overview"] => DdPage::Dns,
        ["downdetector", "targets", id, "history"] => {
            let hours = form_urlencoded::parse(query.unwrap_or("").as_bytes())
                .find(|(k, _)| k == "hours")
                .map_or(Some(1), |(_, v)| number(&v))?;
            let hours = if hours == 0 { 1 } else { hours.min(48) };
            DdPage::History(number(id)?, hours)
        }
        _ => return None,
    })
}

pub fn route(method: &Method, path: &str) -> Option<DdWrite> {
    use DdWrite::*;
    let parts: Vec<&str> = path.strip_prefix("/api/")?.split('/').collect();
    Some(match (method.as_str(), parts.as_slice()) {
        ("POST", ["downdetector", "targets"]) => AddTarget,
        ("PUT", ["downdetector", "targets", id]) => EditTarget(number(id)?),
        ("DELETE", ["downdetector", "targets", id]) => DeleteTarget(number(id)?),
        ("PUT", ["downdetector", "settings"]) => Settings,
        ("POST", ["dnsmon", "resolvers"]) => AddResolver,
        ("PUT", ["dnsmon", "resolvers", id]) => EditResolver(number(id)?),
        ("DELETE", ["dnsmon", "resolvers", id]) => DeleteResolver(number(id)?),
        ("POST", ["dnsmon", "domains"]) => AddDomain,
        ("DELETE", ["dnsmon", "domains", id]) => DeleteDomain(number(id)?),
        _ => return None,
    })
}

// ─── Pengaturan & validasi ───

/// cfg_int. None = isi yang hanya Python tahu cara membacanya.
fn setting(conn: &Connection, key: &str, default: i64, low: i64, high: i64) -> Sql<Option<i64>> {
    let stored: Option<String> = conn
        .query_row(
            "SELECT value FROM system_config WHERE key = ?1",
            [key],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()?
        .flatten();
    let value = match stored.as_deref() {
        None | Some("") => default,
        Some(text) if text.contains('_') => return Ok(None),
        Some(text) => match text.trim().parse::<f64>() {
            Ok(v) if v.is_finite() => v.trunc() as i64,
            Ok(_) => return Ok(None),
            Err(_) => default,
        },
    };
    Ok(Some(value.clamp(low, high)))
}

fn settings(conn: &Connection) -> Sql<Option<Row>> {
    let mut out = Row::new();
    for (name, key, default, low, high) in SETTINGS {
        let Some(value) = setting(conn, key, default, low, high)? else {
            return Ok(None);
        };
        let value = if name == "enabled" {
            json!(value == 1)
        } else {
            json!(value)
        };
        out.insert(name.into(), value);
    }
    Ok(Some(out))
}

/// valid_host
fn host(text: &str) -> Option<String> {
    if !text.is_ascii() {
        return None;
    }
    let lower = text.trim().to_ascii_lowercase();
    let h = lower.trim_end_matches('.');
    let labels: Vec<&str> = h.split('.').collect();
    let (top, rest) = labels.split_last()?;
    let label = |l: &&str| {
        (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    let valid = h.len() <= 253
        && !rest.is_empty()
        && rest.iter().all(label)
        && (2..=63).contains(&top.len())
        && top.bytes().all(|b| b.is_ascii_lowercase());
    let private = [
        ".local",
        ".localhost",
        ".internal",
        ".lan",
        ".home",
        ".corp",
    ];
    (valid && !private.iter().any(|end| h.ends_with(end))).then(|| h.to_string())
}

/// valid_resolver_ip
fn resolver_ip(text: &str) -> Option<String> {
    let ip: Ipv4Addr = text.trim().parse().ok()?;
    let reserved = ip.octets()[0] >= 240;
    (!(ip.is_loopback()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_unspecified()
        || reserved))
        .then(|| ip.to_string())
}

// ─── Baca ───

/// `datetime.now().isoformat() + 'Z'` dan batas waktu dalam bentuk tersimpan.
fn server_time(now: OffsetDateTime) -> Value {
    let mut row = Row::new();
    row.insert("t".into(), json!(db::timestamps(now).0));
    olt::utc(&mut row, "t", "Z");
    row["t"].take()
}

fn yes(row: &Row, key: &str) -> bool {
    row[key].as_i64().is_some_and(|v| v != 0)
}

fn text<'a>(row: &'a Row, key: &str) -> &'a str {
    row[key].as_str().unwrap_or("")
}

fn or_blank(row: &Row, key: &str) -> Value {
    json!(text(row, key))
}

fn stamp(row: &Row, key: &str) -> Value {
    let mut copy = row.clone();
    olt::utc(&mut copy, key, "Z");
    copy[key].take()
}

fn spark(rows: &[Row], last: usize) -> Vec<Value> {
    rows[rows.len().saturating_sub(last)..]
        .iter()
        .map(|r| {
            if yes(r, "ok") {
                r["latency_ms"].clone()
            } else {
                Value::Null
            }
        })
        .collect()
}

fn sources(conn: &Connection) -> Sql<Vec<(String, String)>> {
    let mut list = vec![("nms".to_string(), "Server NMS".to_string())];
    for row in olt::rows(
        conn,
        "SELECT id, name FROM mikrotik_devices WHERE enabled = 1 ORDER BY name",
        [],
    )? {
        list.push((format!("mt:{}", row["id"]), text(&row, "name").to_string()));
    }
    Ok(list)
}

fn source_list(sources: &[(String, String)]) -> Value {
    sources
        .iter()
        .map(|(source, name)| json!({"source": source, "name": name}))
        .collect()
}

fn verdict(states: &[&str]) -> &'static str {
    // (sumber sudah disaring oleh pemanggil: "nms:" menandai server NMS)
    let known: Vec<(bool, &str)> = states
        .iter()
        .map(|s| match s.strip_prefix("nms:") {
            Some(rest) => (true, rest),
            None => (false, *s),
        })
        .filter(|(_, s)| *s != "unknown")
        .collect();
    if known.is_empty() {
        return "unknown";
    }
    let up = known.iter().any(|(_, s)| matches!(*s, "up" | "slow"));
    let down: Vec<bool> = known
        .iter()
        .filter(|(_, s)| *s == "down")
        .map(|(nms, _)| *nms)
        .collect();
    if !down.is_empty() {
        if !up {
            return "down";
        }
        return if down == [true] {
            "nms_issue"
        } else {
            "isp_issue"
        };
    }
    if known.iter().any(|(_, s)| *s == "degraded") {
        "degraded"
    } else if known.iter().any(|(_, s)| *s == "slow") {
        "slow"
    } else {
        "ok"
    }
}

fn seeded(conn: &Connection) -> Sql<bool> {
    for (sql, list) in [
        ("SELECT 1 FROM dd_targets WHERE key = ?1", &SEED_TARGETS[..]),
        (
            "SELECT 1 FROM dns_domains WHERE domain = ?1",
            &SEED_DOMAINS[..],
        ),
        (
            "SELECT 1 FROM dns_resolvers WHERE ip = ?1",
            &SEED_RESOLVERS[..],
        ),
    ] {
        for value in list {
            if conn
                .query_row(sql, [value], |_| Ok(()))
                .optional()?
                .is_none()
            {
                return Ok(false);
            }
        }
    }
    Ok(true)
}

fn overview(conn: &Connection, now: OffsetDateTime) -> Sql<Option<Value>> {
    let Some(settings) = settings(conn)? else {
        return Ok(None);
    };
    let sources = sources(conn)?;
    let mut states = HashMap::new();
    for row in olt::rows(
        conn,
        "SELECT target_id, source, status, latency_ms, detail, since FROM dd_state",
        [],
    )? {
        let key = (
            row["target_id"].as_i64().unwrap_or(0),
            text(&row, "source").to_string(),
        );
        states.insert(key, row);
    }
    let since = db::timestamps(now - time::Duration::minutes(30)).0;
    let mut recent: HashMap<(i64, String), Vec<Row>> = HashMap::new();
    for row in olt::rows(
        conn,
        "SELECT target_id, source, ok, latency_ms FROM dd_checks WHERE ts >= ?1 ORDER BY ts",
        [since],
    )? {
        let key = (
            row["target_id"].as_i64().unwrap_or(0),
            text(&row, "source").to_string(),
        );
        recent.entry(key).or_default().push(row);
    }
    let mut targets = Vec::new();
    let (mut total, mut down, mut isp, mut slow, mut fine) = (0, 0, 0, 0, 0);
    for t in olt::rows(conn, "SELECT * FROM dd_targets ORDER BY sort, id", [])? {
        let id = t["id"].as_i64().unwrap_or(0);
        let mut per = Row::new();
        let mut seen = Vec::new();
        for (source, _) in &sources {
            let key = (id, source.clone());
            let Some(state) = states.get(&key) else {
                continue;
            };
            let status = text(state, "status");
            seen.push(if source == "nms" {
                format!("nms:{status}")
            } else {
                status.to_string()
            });
            let checks = recent.get(&key).map(Vec::as_slice).unwrap_or_default();
            per.insert(
                source.clone(),
                json!({"status": state["status"], "latency_ms": state["latency_ms"],
                       "detail": or_blank(state, "detail"), "since": stamp(state, "since"),
                       "spark": spark(checks, 40)}),
            );
        }
        let seen: Vec<&str> = seen.iter().map(String::as_str).collect();
        let verdict = if yes(&t, "enabled") {
            total += 1;
            let v = verdict(&seen);
            match v {
                "down" => down += 1,
                "isp_issue" => isp += 1,
                "slow" | "degraded" => slow += 1,
                "ok" => fine += 1,
                _ => {}
            }
            v
        } else {
            "off"
        };
        targets.push(json!({
            "id": id, "key": t["key"], "name": t["name"], "host": t["host"],
            "category": t["category"], "enabled": yes(&t, "enabled"),
            "builtin": yes(&t, "builtin"), "check_http": yes(&t, "check_http"),
            "check_icmp": yes(&t, "check_icmp"), "verdict": verdict, "sources": per,
        }));
    }
    Ok(Some(json!({
        "success": true, "settings": settings, "sources": source_list(&sources),
        "targets": targets,
        "summary": {"total": total, "down": down, "isp_issue": isp, "slow": slow, "ok": fine},
        "server_time": server_time(now),
    })))
}

fn history(conn: &Connection, id: i64, hours: i64, now: OffsetDateTime) -> Sql<Option<Value>> {
    let Some(target) = olt::rows(
        conn,
        "SELECT id, name, host FROM dd_targets WHERE id = ?1",
        [id],
    )?
    .into_iter()
    .next() else {
        return Ok(None);
    };
    let since = db::timestamps(now - time::Duration::hours(hours)).0;
    let mut series: Map<String, Value> = Map::new();
    for row in olt::rows(
        conn,
        "SELECT source, ts, ok, latency_ms, detail FROM dd_checks
         WHERE target_id = ?1 AND ts >= ?2 ORDER BY ts LIMIT 5000",
        params![id, since],
    )? {
        let point = json!({"ts": stamp(&row, "ts"), "ok": yes(&row, "ok"),
                           "ms": row["latency_ms"], "detail": or_blank(&row, "detail")});
        if let Some(list) = series
            .entry(text(&row, "source").to_string())
            .or_insert_with(|| json!([]))
            .as_array_mut()
        {
            list.push(point);
        }
    }
    Ok(Some(json!({
        "success": true, "target": target, "sources": source_list(&sources(conn)?),
        "series": series,
    })))
}

fn dns(conn: &Connection, now: OffsetDateTime) -> Sql<Option<Value>> {
    let Some(settings) = settings(conn)? else {
        return Ok(None);
    };
    let slow_ms = settings["dns_slow_ms"].as_i64().unwrap_or(0) as f64;
    let mut resolvers = Vec::new();
    let mut ips = Vec::new();
    for r in olt::rows(conn, "SELECT * FROM dns_resolvers ORDER BY id", [])? {
        ips.push(text(&r, "ip").to_string());
        resolvers.push(
            json!({"id": r["id"], "name": r["name"], "ip": r["ip"], "kind": r["kind"],
                              "enabled": yes(&r, "enabled"), "builtin": yes(&r, "builtin")}),
        );
    }
    for d in olt::rows(
        conn,
        "SELECT name, host FROM mikrotik_devices WHERE enabled = 1 ORDER BY name",
        [],
    )? {
        let ip = text(&d, "host");
        if resolver_ip(ip).is_some() {
            ips.push(ip.to_string());
            let name = format!("{} (MikroTik)", text(&d, "name"));
            resolvers.push(json!({"id": null, "name": name, "ip": ip, "kind": "router",
                                  "enabled": true, "builtin": true}));
        }
    }
    let domains: Vec<Value> = olt::rows(conn, "SELECT * FROM dns_domains ORDER BY id", [])?
        .iter()
        .map(|x| {
            json!({"id": x["id"], "domain": x["domain"], "enabled": yes(x, "enabled"),
                   "builtin": yes(x, "builtin")})
        })
        .collect();
    let since = db::timestamps(now - time::Duration::minutes(30)).0;
    // Urutan kemunculan pertama dipertahankan (penjumlahan rata-rata).
    let mut order: Vec<(String, String)> = Vec::new();
    let mut recent: HashMap<(String, String), Vec<Row>> = HashMap::new();
    for row in olt::rows(
        conn,
        "SELECT resolver, domain, ts, ok, latency_ms, rcode, answers, flag, detail
         FROM dns_checks WHERE ts >= ?1 ORDER BY ts",
        [since],
    )? {
        let key = (
            text(&row, "resolver").to_string(),
            text(&row, "domain").to_string(),
        );
        if !recent.contains_key(&key) {
            order.push(key.clone());
        }
        recent.entry(key).or_default().push(row);
    }
    let mut cells = Row::new();
    for key in &order {
        let Some(rows) = recent.get(key) else {
            continue;
        };
        let Some(last) = rows.last() else {
            continue;
        };
        let ok = yes(last, "ok");
        let slow = ok && last["latency_ms"].as_f64().is_some_and(|ms| ms > slow_ms);
        cells.insert(
            format!("{}|{}", key.0, key.1),
            json!({"ok": ok, "ms": last["latency_ms"], "rcode": last["rcode"],
                   "answers": last["answers"], "flag": last["flag"],
                   "detail": or_blank(last, "detail"), "ts": stamp(last, "ts"), "slow": slow,
                   "spark": spark(rows, 30)}),
        );
    }
    let mut stats = Row::new();
    for ip in &ips {
        let prefix = format!("{ip}|");
        let mine: Vec<&Value> = cells
            .iter()
            .filter(|(k, _)| k.starts_with(&prefix))
            .map(|(_, v)| v)
            .collect();
        let latencies: Vec<f64> = mine
            .iter()
            .filter(|c| c["ok"] == true)
            .filter_map(|c| c["ms"].as_f64())
            .collect();
        let average = (!latencies.is_empty()).then(|| {
            let mean = latencies.iter().sum::<f64>() / latencies.len() as f64;
            format!("{mean:.1}").parse::<f64>().unwrap_or(mean)
        });
        let failed = mine.iter().filter(|c| c["ok"] != true).count();
        let suspect = mine
            .iter()
            .filter(|c| c["flag"].as_str().is_some_and(|f| !f.is_empty()))
            .count();
        stats.insert(
            ip.clone(),
            json!({"checked": mine.len(), "failed": failed, "suspect": suspect,
                   "avg_ms": average}),
        );
    }
    Ok(Some(json!({
        "success": true, "settings": settings, "resolvers": resolvers, "domains": domains,
        "cells": cells, "resolver_stats": stats, "server_time": server_time(now),
    })))
}

/// `user` sudah dipastikan boleh membaca (lihat pages::handle).
pub fn render(
    conn: &Connection,
    page: &DdPage,
    user: i64,
    now: OffsetDateTime,
) -> Sql<Option<(StatusCode, Value)>> {
    if !misc::access(conn, user, "view_dashboard")?.1 {
        return Ok(None);
    }
    let body = match page {
        DdPage::History(id, hours) => history(conn, *id, *hours, now)?,
        DdPage::Overview if seeded(conn)? => overview(conn, now)?,
        DdPage::Dns if seeded(conn)? => dns(conn, now)?,
        _ => None,
    };
    Ok(body.map(|b| (StatusCode::OK, b)))
}

// ─── Simpan ───

fn done() -> Option<Reply> {
    admin::ok(json!({"success": true}))
}

fn logged(action: &'static str, target: String, body: Value) -> Option<Reply> {
    saved(
        body,
        Note {
            action,
            category: "downdetector",
            target,
            detail: String::new(),
        },
    )
}

fn count(conn: &Connection, table: &str) -> Sql<i64> {
    // `table` selalu konstanta dari kode ini.
    conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
}

fn exists(conn: &Connection, sql: &str, value: &str) -> Sql<bool> {
    Ok(conn
        .query_row(sql, [value], |_| Ok(()))
        .optional()?
        .is_some())
}

/// `str(d.get(k) or '').strip()` untuk teks/null/tidak ada.
fn field(data: &Row, key: &str) -> Option<String> {
    match data.get(key) {
        None | Some(Value::Null) => Some(String::new()),
        Some(Value::String(s)) => Some(s.trim().to_string()),
        _ => None,
    }
}

/// _target_fields
fn target_fields(data: &Row, new: bool) -> Option<Vec<(&'static str, rusqlite::types::Value)>> {
    let mut out: Vec<(&'static str, rusqlite::types::Value)> = Vec::new();
    if new || data.contains_key("name") {
        let name = field(data, "name")?;
        if !(1..=80).contains(&name.chars().count()) {
            return None;
        }
        out.push(("name", name.into()));
    }
    if new || data.contains_key("host") {
        out.push(("host", host(&field(data, "host")?)?.into()));
    }
    if let Some(value) = data.get("category") {
        let category = value.as_str().filter(|c| CATEGORIES.contains(c))?;
        out.push(("category", category.to_string().into()));
    }
    for key in ["check_http", "check_icmp", "enabled"] {
        if let Some(value) = data.get(key) {
            out.push((key, value.as_bool()?.into()));
        }
    }
    Some(out)
}

fn add_target(conn: &Connection, data: &Row) -> Sql<Option<Reply>> {
    if target_fields(data, true).is_none() {
        return Ok(None);
    }
    if count(conn, "dd_targets")? >= MAX_TARGETS {
        return Ok(None);
    }
    let Some(name) = host(&field(data, "host").unwrap_or_default()) else {
        return Ok(None);
    };
    if exists(conn, "SELECT 1 FROM dd_targets WHERE host = ?1", &name)? {
        return Ok(None);
    }
    let n: i64 = conn.query_row("SELECT COALESCE(MAX(id), 0) + 1 FROM dd_targets", [], |r| {
        r.get(0)
    })?;
    let flag = |key: &str| data.get(key).and_then(Value::as_bool).unwrap_or(true);
    let category = data
        .get("category")
        .and_then(Value::as_str)
        .unwrap_or("custom");
    let title = field(data, "name").unwrap_or_default();
    conn.execute(
        "INSERT INTO dd_targets
             (key, name, host, category, check_http, check_icmp, enabled, builtin, sort)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 0, ?8)",
        params![
            format!("custom-{n}"),
            title,
            name,
            category,
            flag("check_http"),
            flag("check_icmp"),
            flag("enabled"),
            500 + n
        ],
    )?;
    let id = conn.last_insert_rowid();
    Ok(logged(
        "dd_target_add",
        name,
        json!({"success": true, "id": id}),
    ))
}

struct Target {
    host: String,
    builtin: bool,
}

fn target(conn: &Connection, id: i64) -> Sql<Option<Target>> {
    conn.query_row(
        "SELECT host, builtin FROM dd_targets WHERE id = ?1",
        [id],
        |r| {
            Ok(Target {
                host: r.get(0)?,
                builtin: r.get::<_, Option<bool>>(1)?.unwrap_or(false),
            })
        },
    )
    .optional()
}

fn edit_target(conn: &Connection, id: i64, data: &Row) -> Sql<Option<Reply>> {
    let Some(old) = target(conn, id)? else {
        return Ok(None);
    };
    let Some(mut fields) = target_fields(data, false) else {
        return Ok(None);
    };
    if old.builtin {
        fields.retain(|(k, _)| *k != "host");
    }
    for (column, value) in &fields {
        if let ("host", rusqlite::types::Value::Text(new)) = (*column, value) {
            if *new != old.host && exists(conn, "SELECT 1 FROM dd_targets WHERE host = ?1", new)? {
                return Ok(None);
            }
        }
    }
    for (column, value) in &fields {
        conn.execute(
            &format!("UPDATE dd_targets SET {column} = ?1 WHERE id = ?2"),
            params![value, id],
        )?;
    }
    Ok(done())
}

fn delete_target(conn: &Connection, id: i64) -> Sql<Option<Reply>> {
    let Some(old) = target(conn, id)?.filter(|t| !t.builtin) else {
        return Ok(None);
    };
    for sql in [
        "DELETE FROM dd_checks WHERE target_id = ?1",
        "DELETE FROM dd_state WHERE target_id = ?1",
        "DELETE FROM dd_targets WHERE id = ?1",
    ] {
        conn.execute(sql, [id])?;
    }
    Ok(logged(
        "dd_target_delete",
        old.host,
        json!({"success": true}),
    ))
}

fn save_settings(conn: &Connection, data: &Row) -> Sql<Option<Reply>> {
    for (name, key, _, low, high) in SETTINGS {
        let Some(value) = data.get(name) else {
            continue;
        };
        let number = match value {
            Value::Bool(b) => Some(i64::from(*b)),
            _ => value.as_i64(),
        };
        let Some(number) = number.filter(|n| (low..=high).contains(n)) else {
            return Ok(None);
        };
        set_config(conn, key, &number.to_string())?;
    }
    Ok(settings(conn)?.and_then(|s| admin::ok(json!({"success": true, "settings": s}))))
}

fn add_resolver(conn: &Connection, data: &Row) -> Sql<Option<Reply>> {
    let (Some(ip), Some(name)) = (field(data, "ip"), field(data, "name")) else {
        return Ok(None);
    };
    let Some(ip) = resolver_ip(&ip) else {
        return Ok(None);
    };
    let kind = data
        .get("kind")
        .and_then(Value::as_str)
        .filter(|k| ["public", "isp", "custom"].contains(k))
        .unwrap_or("custom");
    if !(1..=80).contains(&name.chars().count())
        || count(conn, "dns_resolvers")? >= MAX_RESOLVERS
        || exists(conn, "SELECT 1 FROM dns_resolvers WHERE ip = ?1", &ip)?
    {
        return Ok(None);
    }
    conn.execute(
        "INSERT INTO dns_resolvers (name, ip, kind, enabled, builtin) VALUES (?1, ?2, ?3, 1, 0)",
        params![name, ip, kind],
    )?;
    Ok(logged("dns_resolver_add", ip, json!({"success": true})))
}

/// (ip atau domain, bawaan)
fn entry(conn: &Connection, sql: &str, id: i64) -> Sql<Option<(String, bool)>> {
    conn.query_row(sql, [id], |r| {
        Ok((r.get(0)?, r.get::<_, Option<bool>>(1)?.unwrap_or(false)))
    })
    .optional()
}

fn edit_resolver(conn: &Connection, id: i64, data: &Row) -> Sql<Option<Reply>> {
    let found = entry(
        conn,
        "SELECT ip, builtin FROM dns_resolvers WHERE id = ?1",
        id,
    )?;
    if found.is_none() {
        return Ok(None);
    }
    if let Some(value) = data.get("enabled") {
        let Some(enabled) = value.as_bool() else {
            return Ok(None);
        };
        conn.execute(
            "UPDATE dns_resolvers SET enabled = ?1 WHERE id = ?2",
            params![enabled, id],
        )?;
    }
    Ok(done())
}

fn delete_resolver(conn: &Connection, id: i64) -> Sql<Option<Reply>> {
    let found = entry(
        conn,
        "SELECT ip, builtin FROM dns_resolvers WHERE id = ?1",
        id,
    )?;
    let Some((ip, false)) = found else {
        return Ok(None);
    };
    conn.execute("DELETE FROM dns_checks WHERE resolver = ?1", [ip])?;
    conn.execute("DELETE FROM dns_resolvers WHERE id = ?1", [id])?;
    Ok(done())
}

fn add_domain(conn: &Connection, data: &Row) -> Sql<Option<Reply>> {
    let Some(domain) = field(data, "domain").and_then(|d| host(&d)) else {
        return Ok(None);
    };
    if count(conn, "dns_domains")? >= MAX_DOMAINS
        || exists(conn, "SELECT 1 FROM dns_domains WHERE domain = ?1", &domain)?
    {
        return Ok(None);
    }
    conn.execute(
        "INSERT INTO dns_domains (domain, enabled, builtin) VALUES (?1, 1, 0)",
        [domain],
    )?;
    Ok(done())
}

fn delete_domain(conn: &Connection, id: i64) -> Sql<Option<Reply>> {
    let found = entry(
        conn,
        "SELECT domain, builtin FROM dns_domains WHERE id = ?1",
        id,
    )?;
    let Some((domain, false)) = found else {
        return Ok(None);
    };
    conn.execute("DELETE FROM dns_checks WHERE domain = ?1", [domain])?;
    conn.execute("DELETE FROM dns_domains WHERE id = ?1", [id])?;
    Ok(done())
}

pub fn run(conn: &mut Connection, me: &Me, write: DdWrite, data: &Row) -> Sql<Option<Reply>> {
    use DdWrite::*;
    if !me.has("settings_ip_olts") {
        return Ok(None);
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let reply = match write {
        AddTarget => add_target(&tx, data)?,
        EditTarget(id) => edit_target(&tx, id, data)?,
        DeleteTarget(id) => delete_target(&tx, id)?,
        Settings => save_settings(&tx, data)?,
        AddResolver => add_resolver(&tx, data)?,
        EditResolver(id) => edit_resolver(&tx, id, data)?,
        DeleteResolver(id) => delete_resolver(&tx, id)?,
        AddDomain => add_domain(&tx, data)?,
        DeleteDomain(id) => delete_domain(&tx, id)?,
    };
    if reply.is_some() {
        tx.commit()?;
    }
    Ok(reply)
}
