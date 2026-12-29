//! Data rak/chassis OLT dari database (GET /api/olt/<id>/chassis). Baca-saja;
//! bentuk data yang tidak lazim → `None` (Python).

use crate::olt::rows;
use rusqlite::{Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};
use std::collections::{BTreeSet, HashMap};

type Row = Map<String, Value>;

/// Nilai "kosong" menurut Python (`x or bawaan`).
fn or(row: &Row, key: &str, fallback: Value) -> Value {
    let value = row.get(key).cloned().unwrap_or(Value::Null);
    let empty = match &value {
        Value::Null => true,
        Value::String(s) => s.is_empty(),
        Value::Number(n) => n.as_f64() == Some(0.0),
        _ => false,
    };
    if empty {
        fallback
    } else {
        value
    }
}

fn raw(row: &Row, key: &str) -> Value {
    row.get(key).cloned().unwrap_or(Value::Null)
}

fn text<'a>(row: &'a Row, key: &str) -> &'a str {
    row.get(key).and_then(Value::as_str).unwrap_or("")
}

fn int(row: &Row, key: &str) -> Option<i64> {
    row.get(key).and_then(Value::as_i64)
}

/// 'gpon' | 'epon' dari awalan tipe kartu (profil zte_c300_*.yaml).
fn kind(card: &str) -> Option<&'static str> {
    if card.starts_with("GTG") || card.starts_with("GTC") {
        Some("gpon")
    } else {
        card.starts_with("ETG").then_some("epon")
    }
}

fn slot_type(card: &str) -> &'static str {
    if kind(card).is_some() {
        "service"
    } else if card.starts_with("SMXA")
        || matches!(card, "GICF" | "GISF")
        || card.starts_with("SCX")
        || card.starts_with("HUVQ")
    {
        "uplink"
    } else if card.starts_with("MCUD") || card.starts_with("PRWH") {
        "mcud"
    } else {
        "service"
    }
}

/// sum() Python 3.12+ (penjumlahan terkompensasi).
fn sum(values: &[f64]) -> f64 {
    let (mut total, mut error) = (0.0_f64, 0.0_f64);
    for &value in values {
        let next = total + value;
        error += if total.abs() >= value.abs() {
            (total - next) + value
        } else {
            (value - next) + total
        };
        total = next;
    }
    total + error
}

#[derive(Default)]
struct Stats {
    total: i64,
    online: i64,
    los: i64,
    dyinggasp: i64,
    rx: Vec<f64>,
}

fn entry(slot: i64, kind: &str, card: Option<&Row>, ports: Vec<Value>) -> (i64, Value) {
    let empty = Row::new();
    let row = card.unwrap_or(&empty);
    let value = json!({
        "index": slot, "label": slot.to_string(), "type": kind,
        "present": card.is_some(),
        "cardType": card.map_or(json!(""), |r| raw(r, "card_type")),
        "cardStatus": card.map_or(json!(""), |r| raw(r, "status")),
        "portCount": ports.len(), "ports": ports,
        "temperature": raw(row, "temperature"),
        "cpuUsage": or(row, "cpu_usage", json!(0)),
        "memoryUsage": or(row, "memory_usage", json!(0)),
    });
    (slot, value)
}

fn uplink(row: &Row, port: i64) -> Value {
    let name = text(row, "port_name");
    let admin = text(row, "admin_status").to_lowercase();
    let link = text(row, "oper_status").to_lowercase();
    let s = |key| or(row, key, json!(""));
    json!({
        "id": raw(row, "id"), "port": port, "iface": name,
        "onuCount": 0, "onlineCount": 0, "hasOnus": false,
        "adminStatus": raw(row, "admin_status"), "linkStatus": raw(row, "oper_status"),
        "speed": raw(row, "speed"), "duplex": raw(row, "duplex"), "medium": raw(row, "medium"),
        "description": s("description"),
        "physicalType": if name.starts_with("xgei") { "xge" } else { "ge" },
        "isEnabled": admin == "up", "isLinked": link == "up",
        "vlansTagged": s("vlans_tagged"),
        "inputRate": or(row, "input_rate", json!("0 Bps")),
        "outputRate": or(row, "output_rate", json!("0 Bps")),
        "inputUtil": or(row, "input_utilization", json!("0%")),
        "outputUtil": or(row, "output_utilization", json!("0%")),
        "inputBytes": or(row, "input_bytes", json!(0)),
        "outputBytes": or(row, "output_bytes", json!(0)),
        "sfpVendor": s("sfp_vendor"), "sfpType": s("sfp_type"),
        "sfpRxPower": s("sfp_rx_power"), "sfpTxPower": s("sfp_tx_power"),
        "sfpTemp": s("sfp_temperature"), "sfpWavelength": s("sfp_wavelength"),
    })
}

pub fn page(conn: &Connection, olt: i64) -> Sql<Option<Value>> {
    let known = conn
        .query_row("SELECT 1 FROM olts WHERE id = ?1", [olt], |_| Ok(()))
        .optional()?;
    if known.is_none() {
        return Ok(None);
    }
    let all = |table: &str| {
        let sql = format!("SELECT * FROM {table} WHERE olt_id = ?1 ORDER BY id");
        rows(conn, &sql, [olt])
    };

    let mut stats: HashMap<(i64, i64), Stats> = HashMap::new();
    for onu in all("onus")? {
        let (Some(slot), Some(port)) = (int(&onu, "slot"), int(&onu, "port")) else {
            return Ok(None);
        };
        let s = stats.entry((slot, port)).or_default();
        s.total += 1;
        match text(&onu, "status").to_lowercase().as_str() {
            "online" => s.online += 1,
            "los" => s.los += 1,
            "dyinggasp" => s.dyinggasp += 1,
            _ => {}
        }
        if let Some(rx) = onu.get("rx_power").and_then(Value::as_f64) {
            s.rx.push(rx);
        }
    }

    let mut pon: HashMap<(i64, i64), Row> = HashMap::new();
    for port in all("olt_pon_ports")? {
        let name = text(&port, "port_name").replace("gpon-olt_", "");
        let parts: Vec<&str> = name.split('/').collect();
        let parsed = (parts.len() >= 3)
            .then(|| Some((parts[1].parse().ok()?, parts[2].parse().ok()?)))
            .flatten();
        let Some(key) = parsed.or_else(|| Some((0, int(&port, "port_number")?))) else {
            return Ok(None);
        };
        pon.insert(key, port);
    }

    let mut uplinks: HashMap<i64, Vec<(i64, Value)>> = HashMap::new();
    for row in all("olt_uplinks")? {
        let name = text(&row, "port_name")
            .replace("xgei_1/", "")
            .replace("gei_1/", "");
        let parts: Vec<&str> = name.split('/').collect();
        if parts.len() < 2 {
            continue;
        }
        if let (Ok(slot), Ok(port)) = (parts[0].parse(), parts[1].parse()) {
            uplinks
                .entry(slot)
                .or_default()
                .push((port, uplink(&row, port)));
        }
    }

    let mut chassis: Vec<(i64, Value)> = Vec::new();
    for card in all("olt_cards")? {
        let Some(slot) = int(&card, "slot") else {
            return Ok(None);
        };
        let card_type = text(&card, "card_type").to_uppercase();
        let group = slot_type(&card_type);
        let ports = match group {
            "service" => {
                let count = or(&card, "total_ports", json!(16)).as_i64().unwrap_or(16);
                if !(0..=256).contains(&count) {
                    return Ok(None);
                }
                let prefix = if kind(&card_type) == Some("epon") {
                    "epon-olt"
                } else {
                    "gpon-olt"
                };
                let mut numbers: BTreeSet<i64> = pon
                    .keys()
                    .chain(stats.keys())
                    .filter(|k| k.0 == slot && k.1 != 0)
                    .map(|k| k.1)
                    .collect();
                numbers.extend(1..=count);
                let mut ports = Vec::new();
                for number in numbers {
                    let found = stats.get(&(slot, number));
                    let meta = pon.get(&(slot, number));
                    let stored = |key| meta.map_or(json!(0), |m| raw(m, key));
                    let total = found.map_or_else(|| stored("onu_count"), |s| json!(s.total));
                    let Some(has) = total.as_i64().map(|t| t > 0) else {
                        return Ok(None);
                    };
                    let rx = found.map_or(&[][..], |s| &s.rx);
                    let average = (!rx.is_empty()).then(|| {
                        let mean = sum(rx) / rx.len() as f64;
                        format!("{mean:.1}").parse::<f64>().unwrap_or(0.0)
                    });
                    ports.push(json!({
                        "port": number,
                        "portId": meta.map(|m| raw(m, "id")),
                        "portName": meta.map_or_else(
                            || json!(format!("{prefix}_1/{slot}/{number}")),
                            |m| raw(m, "port_name")),
                        "name": meta.map_or(json!(""), |m| or(m, "name", json!(""))),
                        "description": meta.map_or(json!(""), |m| or(m, "description", json!(""))),
                        "adminStatus": meta.map_or(json!("up"), |m| or(m, "admin_status", json!("up"))),
                        "iface": null,
                        "onuCount": total,
                        "onlineCount": found.map_or_else(|| stored("onu_online"), |s| json!(s.online)),
                        "losCount": found.map_or(0, |s| s.los),
                        "dyingGaspCount": found.map_or(0, |s| s.dyinggasp),
                        "unregisteredCount": 0,
                        "hasOnus": has,
                        "avgRxPower": average,
                    }));
                }
                ports
            }
            "uplink" => {
                let mut list = uplinks.get(&slot).cloned().unwrap_or_default();
                list.sort_by_key(|p| p.0);
                list.into_iter().map(|p| p.1).collect()
            }
            _ => Vec::new(),
        };
        chassis.push(entry(slot, group, Some(&card), ports));
    }
    for slot in 1..5 {
        if !chassis.iter().any(|c| c.0 == slot) {
            let group = if slot >= 3 { "uplink" } else { "service" };
            chassis.push(entry(slot, group, None, Vec::new()));
        }
    }
    chassis.sort_by_key(|c| c.0);

    let fans = all("fans")?;
    let online = fans
        .iter()
        .filter(|f| {
            let status = text(f, "status").to_lowercase();
            matches!(status.as_str(), "online" | "normal" | "running")
        })
        .count();
    let list: Vec<Value> = fans
        .iter()
        .map(|f| json!({"number": raw(f, "fan_number"), "status": raw(f, "status"), "rpm": raw(f, "rpm")}))
        .collect();
    Ok(Some(json!({
        "success": true,
        "chassis": chassis.into_iter().map(|c| c.1).collect::<Vec<_>>(),
        "fans": list,
        "fanSummary": format!("{online}/{}", fans.len()),
    })))
}
