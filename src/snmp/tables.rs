//! Halaman baca SNMP dari database (routes_snmp.py): ringkasan, penautan OLT,
//! tabel ARP/MAC perangkat, dan rincian port.

use super::port;
use crate::olt::{rows, text, utc};
use rusqlite::{params_from_iter, types::Value as Cell, Connection, Result as Sql};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};

type Row = Map<String, Value>;

const TABLE_LIMIT: usize = 5000;

const CATEGORIES: &str = "'snmp_down', 'snmp_port_down', 'snmp_port_flap', 'snmp_port_util',
    'snmp_port_err', 'snmp_cpu', 'snmp_temp', 'snmp_optical', 'snmp_rule', 'flow_anomaly',
    'snmp_status', 'snmp_routing', 'snmp_wifi'";

const PORT: &str =
    "SELECT id, if_index, name, descr, alias, if_type, speed_mbps, mac, admin_status,
    oper_status, status_changed_at, ignored, watched, in_bps, out_bps, customer, commit_mbps,
    overage_rate, in_err_rate, out_err_rate, in_errors, out_errors, in_pps, out_pps, dom_rx_dbm,
    dom_tx_dbm, dom_rx_loss, sfp_info, counter_at FROM snmp_ports WHERE id = ?1";

pub(super) fn int(row: &Row, key: &str) -> i64 {
    row.get(key).and_then(Value::as_i64).unwrap_or(0)
}

fn float(row: &Row, key: &str) -> f64 {
    row.get(key).and_then(Value::as_f64).unwrap_or(0.0)
}

pub(super) fn word<'a>(row: &'a Row, key: &str) -> &'a str {
    row.get(key).map_or("", text)
}

pub(super) fn iso(value: &Value) -> Value {
    let mut row = Row::new();
    row.insert("at".into(), value.clone());
    utc(&mut row, "at", "+00:00");
    row.remove("at").unwrap_or_default()
}

pub(super) fn rounded(value: f64, places: usize) -> f64 {
    format!("{value:.places$}").parse().unwrap_or(0.0)
}

// ─── Ringkasan ───

fn brief(port: &Row, device: &Row) -> Value {
    let speed = float(port, "speed_mbps");
    let busiest = float(port, "in_bps").max(float(port, "out_bps"));
    let usage = (speed != 0.0).then(|| rounded(busiest / (speed * 1e6) * 100.0, 1));
    json!({
        "port_id": port["id"], "device_id": device["id"], "device_name": device["name"],
        "name": port["name"], "alias": word(port, "alias"), "speed_mbps": port["speed_mbps"],
        "oper_status": port["oper_status"], "in_bps": port["in_bps"],
        "out_bps": port["out_bps"], "util_pct": usage, "watched": int(port, "watched") != 0,
        "err_rate": rounded(float(port, "in_err_rate") + float(port, "out_err_rate"), 3),
    })
}

pub fn summary(conn: &Connection) -> Sql<Value> {
    let devices = rows(
        conn,
        "SELECT id, name, enabled, status, status_reason, status_changed_at FROM snmp_devices",
        [],
    )?;
    let by_id: HashMap<i64, &Row> = devices.iter().map(|d| (int(d, "id"), d)).collect();
    let mut counts = [0i64; 5];
    const KEYS: [&str; 5] = ["up", "warn", "down", "unknown", "disabled"];
    for device in &devices {
        let slot = if int(device, "enabled") == 0 {
            4
        } else {
            let status = word(device, "status");
            KEYS.iter().position(|k| *k == status).unwrap_or(3)
        };
        counts[slot] += 1;
    }
    let ports = rows(
        conn,
        "SELECT p.id AS id, p.device_id AS device_id, p.if_index AS if_index, p.name AS name,
                p.alias AS alias, p.speed_mbps AS speed_mbps, p.oper_status AS oper_status,
                p.in_bps AS in_bps, p.out_bps AS out_bps, p.watched AS watched,
                p.in_err_rate AS in_err_rate, p.out_err_rate AS out_err_rate
         FROM snmp_ports p
         WHERE p.device_id IN (SELECT id FROM snmp_devices WHERE enabled = 1)
           AND p.deleted IS 0 AND p.ignored IS 0",
        [],
    )?;
    let port_by_id: HashMap<i64, &Row> = ports.iter().map(|p| (int(p, "id"), p)).collect();

    let alerts = rows(
        conn,
        &format!(
            "SELECT category, severity, title, target_type, target_id, created_at
             FROM notifications WHERE category IN ({CATEGORIES}) AND resolved IS 0
             ORDER BY created_at DESC LIMIT 200"
        ),
        [],
    )?;
    let mut problems: Vec<Value> = Vec::new();
    let mut seen = HashSet::new();
    for alert in &alerts {
        let target = int(alert, "target_id");
        let (device, port) = match word(alert, "target_type") {
            "snmp" => (by_id.get(&target), None),
            "snmp_port" => {
                let port = port_by_id.get(&target);
                (port.and_then(|p| by_id.get(&int(p, "device_id"))), port)
            }
            _ => continue,
        };
        let Some(device) = device.filter(|d| int(d, "enabled") != 0) else {
            continue;
        };
        if alert["category"] == "snmp_down" {
            seen.insert(int(device, "id"));
        }
        problems.push(json!({
            "category": alert["category"], "severity": alert["severity"],
            "title": alert["title"], "device_id": device["id"],
            "device_name": device["name"],
            "port_id": port.map_or(Value::Null, |p| p["id"].clone()),
            "since": iso(&alert["created_at"]),
        }));
    }
    for device in &devices {
        let status = word(device, "status");
        if int(device, "enabled") != 0
            && ["down", "warn"].contains(&status)
            && !seen.contains(&int(device, "id"))
        {
            let reason = word(device, "status_reason");
            problems.push(json!({
                "category": format!("device_{status}"),
                "severity": if status == "down" { "critical" } else { "warning" },
                "title": if reason.is_empty() { status } else { reason },
                "device_id": device["id"], "device_name": device["name"], "port_id": null,
                "since": iso(&device["status_changed_at"]),
            }));
        }
    }
    problems.sort_by_key(|p| match p["severity"].as_str() {
        Some("critical") => 0,
        Some("warning") => 1,
        _ => 2,
    });
    problems.truncate(50);

    let owner = |p: &Row| by_id.get(&int(p, "device_id")).copied();
    let mut top: Vec<&Row> = ports
        .iter()
        .filter(|p| owner(p).is_some_and(|d| word(d, "status") == "up"))
        .filter(|p| float(p, "in_bps") + float(p, "out_bps") > 0.0)
        .collect();
    let busiest = |p: &Row| float(p, "in_bps").max(float(p, "out_bps"));
    top.sort_by(|a, b| busiest(b).total_cmp(&busiest(a)));
    top.truncate(10);
    let mut watched: Vec<&Row> = ports.iter().filter(|p| int(p, "watched") != 0).collect();
    watched.sort_by_key(|p| {
        let name = owner(p).map_or("", |d| word(d, "name"));
        (name.to_string(), int(p, "if_index"))
    });
    let list = |items: Vec<&Row>| -> Vec<Value> {
        items
            .into_iter()
            .filter_map(|p| owner(p).map(|d| brief(p, d)))
            .collect()
    };
    Ok(json!({
        "success": true,
        "counts": {"total": devices.len(), "up": counts[0], "warn": counts[1],
                   "down": counts[2], "unknown": counts[3], "disabled": counts[4]},
        "problems": problems, "top_ports": list(top), "watched_ports": list(watched),
    }))
}

// ─── Penautan OLT ───

pub(super) struct Link {
    pub(super) id: Value,
    pub(super) olt: i64,
    pub(super) device: Value,
    pub(super) port: Value,
    pub(super) source: &'static str,
}

pub(super) fn normal(text: &str) -> String {
    text.trim().to_lowercase()
}

/// snmp_topology.olt_links: manual dulu; OLT tanpa penautan dicari otomatis.
pub(super) fn links(conn: &Connection, olts: &[Row]) -> Sql<Vec<Link>> {
    let mut out = Vec::new();
    if olts.is_empty() {
        return Ok(out);
    }
    let mut manual = HashSet::new();
    let stored = rows(
        conn,
        "SELECT id, olt_id, device_id, port_id FROM snmp_olt_links",
        [],
    )?;
    for link in &stored {
        let olt = int(link, "olt_id");
        manual.insert(olt);
        if olts.iter().any(|o| int(o, "id") == olt) {
            out.push(Link {
                id: link["id"].clone(),
                olt,
                device: link["device_id"].clone(),
                port: link["port_id"].clone(),
                source: "manual",
            });
        }
    }
    let neighbors = rows(
        conn,
        "SELECT device_id, port_id, remote_ip, remote_name, remote_device_id FROM snmp_neighbors",
        [],
    )?;
    let trunk: HashSet<(i64, i64)> = neighbors
        .iter()
        .filter(|n| int(n, "remote_device_id") != 0 && int(n, "port_id") != 0)
        .map(|n| (int(n, "device_id"), int(n, "port_id")))
        .collect();
    for olt in olts {
        let id = int(olt, "id");
        if manual.contains(&id) {
            continue;
        }
        let (ip, name) = (word(olt, "ip").trim(), normal(word(olt, "name")));
        // Urutan temuan dipertahankan; temuan ulang hanya menimpa sumbernya.
        let mut found: Vec<(Value, Value, &'static str)> = Vec::new();
        let mut add = |device: &Value, port: &Value, source| {
            if !found.iter().any(|f| f.0 == *device && f.1 == *port) {
                found.push((device.clone(), port.clone(), source));
            }
        };
        let mut seen = false;
        for n in &neighbors {
            if (!ip.is_empty() && word(n, "remote_ip") == ip)
                || (!name.is_empty() && normal(word(n, "remote_name")) == name)
            {
                add(&n["device_id"], &n["port_id"], "lldp");
                seen = true;
            }
        }
        if !seen && !ip.is_empty() {
            let macs: Vec<Cell> = rows(
                conn,
                "SELECT DISTINCT mac FROM snmp_arp WHERE ip = ?1 AND mac != ''",
                [ip],
            )?
            .iter()
            .map(|a| Cell::Text(word(a, "mac").to_lowercase()))
            .collect();
            if !macs.is_empty() {
                let marks = vec!["?"; macs.len()].join(", ");
                let sql = format!("SELECT device_id, port_id FROM snmp_fdb WHERE mac IN ({marks})");
                for f in rows(conn, &sql, params_from_iter(&macs))? {
                    let pair = (int(&f, "device_id"), int(&f, "port_id"));
                    if pair.1 != 0 && !trunk.contains(&pair) {
                        add(&f["device_id"], &f["port_id"], "arp");
                    }
                }
            }
        }
        out.extend(found.into_iter().map(|(device, port, source)| Link {
            id: Value::Null,
            olt: id,
            device,
            port,
            source,
        }));
    }
    Ok(out)
}

pub fn olt_links(conn: &Connection) -> Sql<Value> {
    let olts = rows(
        conn,
        "SELECT id, name, ip_address AS ip FROM olts ORDER BY name",
        [],
    )?;
    // OLT.query.all() tanpa urutan: temuan otomatis mengikuti urutan itu.
    let natural = rows(conn, "SELECT id, name, ip_address AS ip FROM olts", [])?;
    let devices = rows(conn, "SELECT id, name FROM snmp_devices ORDER BY name", [])?;
    let ports = rows(
        conn,
        "SELECT id, device_id, name, alias FROM snmp_ports WHERE deleted = 0 ORDER BY if_index",
        [],
    )?;
    let mut by_device: BTreeMap<i64, Vec<Value>> = BTreeMap::new();
    let mut port_names: HashMap<i64, Value> = HashMap::new();
    for p in &ports {
        by_device
            .entry(int(p, "device_id"))
            .or_default()
            .push(json!({"id": p["id"], "name": p["name"], "alias": word(p, "alias")}));
        port_names.insert(int(p, "id"), p["name"].clone());
    }
    let device_names: HashMap<i64, &Value> =
        devices.iter().map(|d| (int(d, "id"), &d["name"])).collect();
    let items: Vec<Value> = links(conn, &natural)?
        .into_iter()
        .map(|link| {
            let olt_name = natural
                .iter()
                .find(|o| int(o, "id") == link.olt)
                .map_or(Value::Null, |o| o["name"].clone());
            let device = link.device.as_i64().and_then(|d| device_names.get(&d));
            let port = link.port.as_i64().and_then(|p| port_names.get(&p));
            json!({
                "id": link.id, "olt_id": link.olt, "olt_name": olt_name,
                "device_id": link.device,
                "device_name": device.map_or_else(|| json!(""), |d| (*d).clone()),
                "port_id": link.port, "port": port.cloned().unwrap_or_else(|| json!("")),
                "source": link.source,
            })
        })
        .collect();
    let devices: Vec<Value> = devices
        .iter()
        .map(|d| {
            json!({"id": d["id"], "name": d["name"],
                   "ports": by_device.get(&int(d, "id")).cloned().unwrap_or_default()})
        })
        .collect();
    Ok(json!({"success": true, "links": items, "olts": olts, "devices": devices}))
}

// ─── Tabel ARP / MAC ───

/// _seen: masih ada di pembacaan terakhir perangkat.
fn active(row: &Row, tables_at: &str) -> bool {
    let last = word(row, "last_seen");
    !tables_at.is_empty() && !last.is_empty() && last >= tables_at
}

/// None = terlalu banyak MAC tanpa IP (Python memilih sebagian).
pub fn tables(conn: &Connection, id: i64) -> Sql<Option<Value>> {
    let device = rows(
        conn,
        "SELECT tables_at, tables_note FROM snmp_devices WHERE id = ?1",
        [id],
    )?;
    let Some(device) = device.into_iter().next() else {
        return Ok(None);
    };
    let at = word(&device, "tables_at");
    let ports: HashMap<i64, Row> = rows(
        conn,
        "SELECT id, name, alias FROM snmp_ports WHERE device_id = ?1",
        [id],
    )?
    .into_iter()
    .map(|p| (int(&p, "id"), p))
    .collect();
    let arp = rows(
        conn,
        "SELECT ip, mac, port_id, first_seen, last_seen FROM snmp_arp WHERE device_id = ?1
         ORDER BY last_seen DESC, ip LIMIT 5000",
        [id],
    )?;
    let fdb = rows(
        conn,
        "SELECT mac, vlan, port_id, if_index, first_seen, last_seen FROM snmp_fdb
         WHERE device_id = ?1 ORDER BY last_seen DESC, mac LIMIT 5000",
        [id],
    )?;
    let mut ip_of: HashMap<String, Value> = HashMap::new();
    for r in &arp {
        ip_of
            .entry(word(r, "mac").to_string())
            .or_insert_with(|| r["ip"].clone());
    }
    let mut missing: Vec<&str> = fdb
        .iter()
        .map(|r| word(r, "mac"))
        .filter(|m| !ip_of.contains_key(*m))
        .collect();
    missing.sort_unstable();
    missing.dedup();
    if missing.len() > 2000 {
        return Ok(None);
    }
    if !missing.is_empty() {
        let marks = vec!["?"; missing.len()].join(", ");
        let sql = format!("SELECT mac, ip FROM snmp_arp WHERE mac IN ({marks}) ORDER BY last_seen");
        for a in rows(conn, &sql, params_from_iter(&missing))? {
            ip_of.insert(word(&a, "mac").to_string(), a["ip"].clone());
        }
    }
    let port_of = |r: &Row| r["port_id"].as_i64().and_then(|p| ports.get(&p));
    let alias = |p: Option<&Row>| p.map_or("", |p| word(p, "alias")).to_string();
    let arp_list: Vec<Value> = arp
        .iter()
        .map(|r| {
            let p = port_of(r);
            json!({"ip": r["ip"], "mac": r["mac"], "port_id": r["port_id"],
                   "port": p.map_or_else(|| json!(""), |p| p["name"].clone()),
                   "port_alias": alias(p), "first_seen": iso(&r["first_seen"]),
                   "last_seen": iso(&r["last_seen"]), "active": active(r, at)})
        })
        .collect();
    let fdb_list: Vec<Value> = fdb
        .iter()
        .map(|r| {
            let p = port_of(r);
            let fallback = match int(r, "if_index") {
                0 => String::new(),
                i => format!("#{i}"),
            };
            json!({"mac": r["mac"], "vlan": r["vlan"], "port_id": r["port_id"],
                   "port": p.map_or_else(|| json!(fallback), |p| p["name"].clone()),
                   "port_alias": alias(p), "first_seen": iso(&r["first_seen"]),
                   "last_seen": iso(&r["last_seen"]), "active": active(r, at),
                   "ip": ip_of.get(word(r, "mac")).cloned().unwrap_or_else(|| json!(""))})
        })
        .collect();
    let truncated = arp.len() >= TABLE_LIMIT || fdb.len() >= TABLE_LIMIT;
    Ok(Some(json!({
        "success": true, "tables_at": iso(&device["tables_at"]),
        "note": word(&device, "tables_note"), "arp": arp_list, "fdb": fdb_list,
        "truncated": truncated,
    })))
}

// ─── Rincian port ───

/// _port_macs
fn macs(conn: &Connection, port: i64, at: &str) -> Sql<Vec<Value>> {
    let learned = rows(
        conn,
        "SELECT mac, vlan, last_seen FROM snmp_fdb WHERE port_id = ?1
         ORDER BY last_seen DESC LIMIT 100",
        [port],
    )?;
    let arp = rows(
        conn,
        "SELECT mac, ip, last_seen FROM snmp_arp WHERE port_id = ?1
         ORDER BY last_seen DESC LIMIT 100",
        [port],
    )?;
    let known: HashSet<&str> = learned.iter().map(|r| word(r, "mac")).collect();
    let mut ip_of: HashMap<String, Value> = HashMap::new();
    if !known.is_empty() {
        let list: Vec<&str> = known.iter().copied().collect();
        let marks = vec!["?"; list.len()].join(", ");
        let sql = format!("SELECT mac, ip FROM snmp_arp WHERE mac IN ({marks})");
        for a in rows(conn, &sql, params_from_iter(&list))? {
            ip_of
                .entry(word(&a, "mac").to_string())
                .or_insert_with(|| a["ip"].clone());
        }
    }
    let mut out: Vec<Value> = learned
        .iter()
        .map(|r| {
            json!({"mac": r["mac"], "vlan": r["vlan"], "source": "fdb",
                   "ip": ip_of.get(word(r, "mac")).cloned().unwrap_or_else(|| json!("")),
                   "last_seen": iso(&r["last_seen"]), "active": active(r, at)})
        })
        .collect();
    out.extend(
        arp.iter()
            .filter(|a| !known.contains(word(a, "mac")))
            .map(|a| {
                json!({"mac": a["mac"], "vlan": null, "ip": a["ip"], "source": "arp",
               "last_seen": iso(&a["last_seen"]), "active": active(a, at)})
            }),
    );
    Ok(out)
}

/// None = port tidak ada, sudah dihapus, atau JSON tersimpan rusak (Python).
pub fn port_detail(conn: &Connection, id: i64) -> Sql<Option<Value>> {
    let extra = rows(
        conn,
        "SELECT p.mtu AS mtu, p.duplex AS duplex, p.ip_addrs AS ip_addrs, p.sfp_info AS sfp,
                p.ext_stats AS stats, p.ext_at AS stats_at, p.dom_at AS at,
                p.dom_rx_dbm AS rx_dbm, p.dom_tx_dbm AS tx_dbm, p.dom_temp_c AS temp_c,
                p.dom_volt AS volt, p.dom_bias_ma AS bias_ma, p.dom_rx_loss AS rx_loss,
                p.dom_tx_fault AS tx_fault, d.tables_at AS tables_at
         FROM snmp_ports p LEFT JOIN snmp_devices d ON d.id = p.device_id
         WHERE p.id = ?1 AND COALESCE(p.deleted, 0) = 0",
        [id],
    )?;
    let Some(mut extra) = extra.into_iter().next() else {
        return Ok(None);
    };
    let found = rows(conn, PORT, [id])?;
    let Some(found) = found.into_iter().next().and_then(port) else {
        return Ok(None);
    };
    let mut json_of = |key: &str| -> Option<Value> {
        match extra.remove(key).unwrap_or_default() {
            Value::String(s) if !s.is_empty() => serde_json::from_str(&s).ok(),
            _ => Some(Value::Null),
        }
    };
    let (Some(addresses), Some(sfp), Some(stats)) =
        (json_of("ip_addrs"), json_of("sfp"), json_of("stats"))
    else {
        return Ok(None);
    };
    let empty = |v: &Value| match v {
        Value::Null => true,
        Value::Bool(b) => !b,
        Value::Number(n) => n.as_f64() == Some(0.0),
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
    };
    let optical = if extra["at"].is_null() {
        Value::Null
    } else {
        let flag = |key: &str| extra[key].as_i64().map(|v| v != 0);
        let mut at = Row::new();
        at.insert("at".into(), extra["at"].clone());
        utc(&mut at, "at", "Z");
        json!({"rx_dbm": extra["rx_dbm"], "tx_dbm": extra["tx_dbm"], "temp_c": extra["temp_c"],
               "volt": extra["volt"], "bias_ma": extra["bias_ma"], "rx_loss": flag("rx_loss"),
               "tx_fault": flag("tx_fault"), "at": at["at"]})
    };
    let mut stats_at = Row::new();
    stats_at.insert("at".into(), extra["stats_at"].clone());
    utc(&mut stats_at, "at", "Z");
    let detail = json!({
        "mtu": extra["mtu"], "duplex": word(&extra, "duplex"),
        "ip_addrs": if empty(&addresses) { json!([]) } else { addresses },
        "sfp": sfp, "optical": optical,
        "stats": if empty(&stats) { json!({}) } else { stats },
        "stats_at": stats_at["at"],
    });
    let macs = macs(conn, id, word(&extra, "tables_at"))?;
    Ok(Some(
        json!({"success": true, "port": found, "detail": detail, "macs": macs}),
    ))
}
