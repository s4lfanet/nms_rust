//! Baca SNMP tambahan: VLAN, wireless, dan grafik mini 24 jam (routes_snmp.py).

use crate::{db, olt::rows, pages::micros};
use rusqlite::{params, Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use time::OffsetDateTime;

type Row = Map<String, Value>;

const POINTS: usize = 48;
const STEP_MICROS: i128 = 1_800_000_000;

fn known(conn: &Connection, id: i64) -> Sql<bool> {
    Ok(conn
        .query_row("SELECT 1 FROM snmp_devices WHERE id = ?1", [id], |_| Ok(()))
        .optional()?
        .is_some())
}

fn text(value: &Value) -> String {
    value.as_str().unwrap_or("").to_string()
}

fn interface(names: &HashMap<i64, Value>, index: &Value) -> Value {
    match index.as_i64().and_then(|i| names.get(&i)) {
        Some(name) => name.clone(),
        None => json!(format!("#{}", index.as_i64().unwrap_or(0))),
    }
}

fn indexes(value: &Value) -> Option<Vec<i64>> {
    let raw = value.as_str().filter(|s| !s.is_empty()).unwrap_or("[]");
    serde_json::from_str(raw).ok()
}

/// None = perangkat tidak ada atau data tak lazim (Python).
pub fn vlans(conn: &Connection, device: i64) -> Sql<Option<Value>> {
    if !known(conn, device)? {
        return Ok(None);
    }
    let ports = rows(
        conn,
        "SELECT id, if_index, name, COALESCE(alias, '') AS alias, pvid FROM snmp_ports
         WHERE device_id = ?1 AND deleted = 0",
        [device],
    )?;
    let mut names = HashMap::new();
    let mut ids = HashMap::new();
    for port in &ports {
        let Some(index) = port["if_index"].as_i64() else {
            return Ok(None);
        };
        names.insert(index, port["name"].clone());
        ids.insert(index, port["id"].as_i64().unwrap_or(0));
    }
    let mut list = Vec::new();
    let mut members: HashMap<i64, Vec<Value>> = HashMap::new();
    for row in rows(
        conn,
        "SELECT vlan, COALESCE(name, '') AS name, egress, untagged FROM snmp_vlans
         WHERE device_id = ?1 ORDER BY vlan",
        [device],
    )? {
        let (Some(egress), Some(untagged)) = (indexes(&row["egress"]), indexes(&row["untagged"]))
        else {
            return Ok(None);
        };
        let untagged: HashSet<i64> = untagged.into_iter().collect();
        let named = |tagged: bool| -> Vec<Value> {
            egress
                .iter()
                .filter(|i| untagged.contains(i) != tagged)
                .map(|i| interface(&names, &json!(i)))
                .collect()
        };
        list.push(json!({
            "vlan": row["vlan"], "name": row["name"],
            "untagged": named(false), "tagged": named(true),
        }));
        for index in &egress {
            if let Some(port) = ids.get(index) {
                members
                    .entry(*port)
                    .or_default()
                    .push(json!({"vlan": row["vlan"], "tagged": !untagged.contains(index)}));
            }
        }
    }
    let mut seen: HashMap<i64, BTreeSet<i64>> = HashMap::new();
    for row in rows(
        conn,
        "SELECT DISTINCT port_id, vlan FROM snmp_fdb
         WHERE device_id = ?1 AND vlan IS NOT NULL AND port_id IS NOT NULL",
        [device],
    )? {
        if let (Some(port), Some(vlan)) = (row["port_id"].as_i64(), row["vlan"].as_i64()) {
            seen.entry(port).or_default().insert(vlan);
        }
    }
    let mut out: Vec<(i64, Value)> = Vec::new();
    for port in &ports {
        let id = port["id"].as_i64().unwrap_or(0);
        let member = members.remove(&id).unwrap_or_default();
        let vlans = seen.remove(&id).unwrap_or_default();
        let pvid = port["pvid"].as_i64().is_some_and(|v| v != 0);
        if member.is_empty() && !pvid && vlans.is_empty() {
            continue;
        }
        let index = port["if_index"].as_i64().unwrap_or(0);
        out.push((
            index,
            json!({
                "if_index": index, "port_id": id, "port": port["name"], "alias": port["alias"],
                "pvid": port["pvid"], "member": member, "seen": vlans,
            }),
        ));
    }
    out.sort_by_key(|(index, _)| *index);
    let ports: Vec<Value> = out.into_iter().map(|(_, v)| v).collect();
    Ok(Some(
        json!({"success": true, "vlans": list, "ports": ports}),
    ))
}

/// MAC pelanggan dari sesi PPPoE (caller-id).
fn customers(conn: &Connection, macs: &BTreeSet<String>) -> Sql<HashMap<String, String>> {
    let mut out = HashMap::new();
    if macs.is_empty() {
        return Ok(out);
    }
    let wanted: Vec<String> = macs.iter().map(|m| m.to_lowercase()).collect();
    for row in rows(
        conn,
        "SELECT s.caller_id AS mac, COALESCE(o.name, '') AS name
         FROM onu_link_states s JOIN onus o ON s.onu_id = o.id
         WHERE lower(s.caller_id) IN (SELECT value FROM json_each(?1)) LIMIT 200",
        [json!(wanted).to_string()],
    )? {
        let mac = text(&row["mac"]).to_lowercase();
        if !mac.is_empty() {
            out.entry(mac).or_insert_with(|| text(&row["name"]));
        }
    }
    Ok(out)
}

pub fn wireless(conn: &Connection, device: i64) -> Sql<Option<Value>> {
    if !known(conn, device)? {
        return Ok(None);
    }
    let mut names = HashMap::new();
    for port in rows(
        conn,
        "SELECT if_index, name FROM snmp_ports WHERE device_id = ?1",
        [device],
    )? {
        if let Some(index) = port["if_index"].as_i64() {
            names.insert(index, port["name"].clone());
        }
    }
    let clients = rows(
        conn,
        "SELECT mac, if_index, signal, snr, tx_bps, rx_bps, uptime_s FROM snmp_wifi_clients
         WHERE device_id = ?1 ORDER BY signal ASC",
        [device],
    )?;
    let macs: BTreeSet<String> = clients.iter().map(|c| text(&c["mac"])).collect();
    let who = customers(conn, &macs)?;
    let clients: Vec<Row> = clients
        .into_iter()
        .map(|c| {
            let customer = who
                .get(&text(&c["mac"]).to_lowercase())
                .cloned()
                .unwrap_or_default();
            let mut out = Row::new();
            out.insert("mac".into(), c["mac"].clone());
            out.insert("iface".into(), interface(&names, &c["if_index"]));
            for key in ["signal", "snr", "tx_bps", "rx_bps", "uptime_s"] {
                out.insert(key.into(), c[key].clone());
            }
            out.insert("customer".into(), json!(customer));
            out
        })
        .collect();
    let radios: Vec<Value> = rows(
        conn,
        "SELECT if_index, COALESCE(ssid, '') AS ssid, freq, clients, noise, ccq
         FROM snmp_wifi_radios WHERE device_id = ?1 ORDER BY if_index",
        [device],
    )?
    .into_iter()
    .map(|r| {
        let name = interface(&names, &r["if_index"]);
        let count = if r["clients"].is_null() {
            json!(clients.iter().filter(|c| c["iface"] == name).count())
        } else {
            r["clients"].clone()
        };
        json!({
            "if_index": r["if_index"], "name": name, "ssid": r["ssid"], "freq": r["freq"],
            "clients": count, "noise": r["noise"], "ccq": r["ccq"],
        })
    })
    .collect();
    Ok(Some(
        json!({"success": true, "radios": radios, "clients": clients}),
    ))
}

pub fn sparks(conn: &Connection, device: i64, now: OffsetDateTime) -> Sql<Value> {
    let start = now - time::Duration::hours(24);
    let stamp = db::timestamps(start).0;
    let origin = micros(&stamp).unwrap_or(0);
    let mut sums: BTreeMap<i64, [[(f64, u32); POINTS]; 2]> = BTreeMap::new();
    let mut stmt = conn.prepare(
        "SELECT port_id, metric, ts, value FROM snmp_samples
         WHERE device_id = ?1 AND port_id IS NOT NULL AND metric IN ('in', 'out') AND ts >= ?2",
    )?;
    let mut found = stmt.query(params![device, stamp])?;
    while let Some(row) = found.next()? {
        let port: i64 = row.get(0)?;
        let metric: String = row.get(1)?;
        let ts: String = row.get(2)?;
        let value: f64 = row.get(3)?;
        let Some(at) = micros(&ts) else {
            continue;
        };
        let bucket = ((at - origin) / STEP_MICROS).clamp(0, POINTS as i128 - 1) as usize;
        let series = sums.entry(port).or_insert([[(0.0, 0); POINTS]; 2]);
        let cell = &mut series[usize::from(metric == "out")][bucket];
        cell.0 += value;
        cell.1 += 1;
    }
    let mean = |series: &[(f64, u32); POINTS]| -> Vec<Option<f64>> {
        series
            .iter()
            .map(|(total, n)| {
                (*n > 0).then(|| {
                    format!("{:.1}", total / f64::from(*n))
                        .parse()
                        .unwrap_or(0.0)
                })
            })
            .collect()
    };
    let ports: Map<String, Value> = sums
        .iter()
        .map(|(port, series)| {
            (
                port.to_string(),
                json!({"in": mean(&series[0]), "out": mean(&series[1])}),
            )
        })
        .collect();
    Ok(json!({"success": true, "points": POINTS, "step_s": 1800, "ports": ports}))
}
