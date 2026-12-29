//! Diagram rak OLT ZTE (GET /api/olt/<id>/rack). Vendor lain, data yang tidak
//! lazim, atau uptime tak terbaca → `None` (Python).

use crate::{
    config::Config,
    olt::{self, rows},
    snmp_get,
};
use rusqlite::{Connection, Result as Sql};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

type Row = Map<String, Value>;

fn raw(row: &Row, key: &str) -> Value {
    row.get(key).cloned().unwrap_or(Value::Null)
}

fn text<'a>(row: &'a Row, key: &str) -> &'a str {
    row.get(key).and_then(Value::as_str).unwrap_or("")
}

fn int(row: &Row, key: &str) -> Option<i64> {
    row.get(key).and_then(Value::as_i64)
}

/// `x or None`.
fn filled(row: &Row, key: &str) -> Value {
    match raw(row, key) {
        Value::String(s) if s.is_empty() => Value::Null,
        Value::Number(n) if n.as_f64() == Some(0.0) => Value::Null,
        other => other,
    }
}

fn lower_or(row: &Row, key: &str, fallback: &str) -> String {
    let value = text(row, key);
    if value.is_empty() { fallback } else { value }.to_lowercase()
}

/// Teks angka → pecahan; `signed` juga menerima tanda minus.
/// Gagal (Python akan galat) → `None`.
fn decimal(row: &Row, key: &str, signed: bool) -> Option<Value> {
    let value = match raw(row, key) {
        Value::Null => return Some(Value::Null),
        Value::String(s) => s,
        Value::Number(n) if n.as_f64() == Some(0.0) => return Some(Value::Null),
        _ => return None,
    };
    let digits: String = value
        .chars()
        .filter(|c| *c != '.' && !(signed && *c == '-'))
        .collect();
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Some(Value::Null);
    }
    value.parse::<f64>().ok().map(|n| json!(n))
}

/// Port kosong; kolom diisi pemanggil.
fn port(number: i64, uplink: bool, source: &str) -> Row {
    let mut port = Map::new();
    port.insert("portIndex".into(), number.into());
    port.insert("isUplink".into(), uplink.into());
    for key in ["adminUp", "operUp", "description"] {
        port.insert(key.into(), Value::Null);
    }
    for key in [
        "total",
        "online",
        "offline",
        "los",
        "dyinggasp",
        "unconfigCount",
        "authfail",
    ] {
        port.insert(key.into(), 0.into());
    }
    for key in [
        "sfpTxPower",
        "sfpRxPower",
        "sfpBiasCurrent",
        "sfpVoltage",
        "sfpTemperature",
        "sfpWavelength",
        "sfpVendor",
        "sfpModel",
        "inOctets",
        "outOctets",
        "portId",
        "uplinkId",
    ] {
        port.insert(key.into(), Value::Null);
    }
    port.insert("source".into(), source.into());
    port
}

fn optics(port: &mut Row, row: &Row) -> Option<()> {
    for (name, column, signed) in [
        ("sfpTxPower", "sfp_tx_power", true),
        ("sfpRxPower", "sfp_rx_power", true),
        ("sfpBiasCurrent", "sfp_bias_current", false),
        ("sfpVoltage", "sfp_voltage", false),
        ("sfpTemperature", "sfp_temperature", true),
        ("sfpWavelength", "sfp_wavelength", false),
    ] {
        port.insert(name.into(), decimal(row, column, signed)?);
    }
    port.insert("sfpVendor".into(), filled(row, "sfp_vendor"));
    port.insert("sfpModel".into(), filled(row, "sfp_type"));
    Some(())
}

#[derive(Default, Clone, Copy)]
struct Count {
    total: i64,
    online: i64,
    los: i64,
    gasp: i64,
}

fn pon_ports(
    card: &Row,
    slot: i64,
    stats: &BTreeMap<(i64, i64), Count>,
    known: &BTreeMap<(i64, i64), Row>,
) -> Option<Vec<Value>> {
    let total = int(card, "total_ports").unwrap_or(0);
    if text(card, "status").to_uppercase().contains("OFFLINE") && total == 0 {
        return Some(Vec::new());
    }
    let span = (slot, i64::MIN)..=(slot, i64::MAX);
    let mut numbers: BTreeSet<i64> = known.range(span.clone()).map(|(k, _)| k.1).collect();
    numbers.extend(stats.range(span).map(|(k, _)| k.1));
    numbers.remove(&0);
    if numbers.is_empty() {
        let count = if total == 0 { 16 } else { total };
        numbers.extend(1..=count.min(64));
    }
    let mut ports = Vec::new();
    for number in numbers {
        let meta = known.get(&(slot, number));
        let count = stats.get(&(slot, number));
        let mut out = port(number, false, "onu-data");
        let admin = meta.map_or_else(|| "up".into(), |m| lower_or(m, "admin_status", "up"));
        out.insert("adminUp".into(), (admin == "up").into());
        out.insert("operUp".into(), count.is_some_and(|c| c.total > 0).into());
        let stored = |key: &str| meta.map_or(json!(0), |m| raw(m, key));
        out.insert(
            "total".into(),
            count.map_or_else(|| stored("onu_count"), |c| c.total.into()),
        );
        out.insert(
            "online".into(),
            count.map_or_else(|| stored("onu_online"), |c| c.online.into()),
        );
        let count = count.copied().unwrap_or_default();
        out.insert("offline".into(), (count.total - count.online).into());
        out.insert("los".into(), count.los.into());
        out.insert("dyinggasp".into(), count.gasp.into());
        if let Some(meta) = meta {
            out.insert("description".into(), raw(meta, "name"));
            out.insert("portId".into(), raw(meta, "id"));
            optics(&mut out, meta)?;
        }
        ports.push(Value::Object(out));
    }
    Some(ports)
}

fn uplink_ports(card: &Row, found: Option<&Vec<(i64, Row)>>) -> Option<Vec<Value>> {
    let mut ports = Vec::new();
    let mut sorted: Vec<&(i64, Row)> = found.into_iter().flatten().collect();
    sorted.sort_by_key(|u| u.0);
    for (number, row) in sorted {
        let mut out = port(*number, true, "ifmib");
        let admin = lower_or(row, "admin_status", "up") == "up";
        out.insert("adminUp".into(), admin.into());
        let oper = lower_or(row, "oper_status", "down") == "up";
        out.insert("operUp".into(), oper.into());
        out.insert("description".into(), filled(row, "description"));
        out.insert("uplinkId".into(), raw(row, "id"));
        optics(&mut out, row)?;
        ports.push(Value::Object(out));
    }
    if ports.is_empty() {
        let total = int(card, "total_ports").filter(|n| *n != 0).unwrap_or(4);
        for number in 1..=total.min(64) {
            ports.push(Value::Object(port(number, true, "card-status")));
        }
    }
    Some(ports)
}

pub fn page(conn: &Connection, cfg: &Config, id: i64) -> Sql<Option<Value>> {
    let table = |sql: &str| rows(conn, sql, [id]);
    let Some(olt) = table(
        "SELECT vendor, model, ip_address, snmp_community, snmp_port FROM olts WHERE id = ?1",
    )?
    .pop() else {
        return Ok(None);
    };
    if lower_or(&olt, "vendor", "zte") != "zte" {
        return Ok(None);
    }

    let mut stats: BTreeMap<(i64, i64), Count> = BTreeMap::new();
    for onu in table("SELECT slot, port, status FROM onus WHERE olt_id = ?1")? {
        let (Some(slot), Some(number)) = (int(&onu, "slot"), int(&onu, "port")) else {
            return Ok(None);
        };
        let count = stats.entry((slot, number)).or_default();
        count.total += 1;
        match text(&onu, "status").to_lowercase().as_str() {
            "online" => count.online += 1,
            "los" => count.los += 1,
            "dyinggasp" => count.gasp += 1,
            _ => {}
        }
    }

    let mut known: BTreeMap<(i64, i64), Row> = BTreeMap::new();
    for row in table("SELECT * FROM olt_pon_ports WHERE olt_id = ?1")? {
        let name = text(&row, "port_name").replace("gpon-olt_", "");
        let parts: Vec<&str> = name.split('/').collect();
        let parsed = (parts.len() >= 3)
            .then(|| Some((parts[1].trim().parse().ok()?, parts[2].trim().parse().ok()?)))
            .flatten();
        let key = match parsed {
            Some(key) => key,
            None => match int(&row, "port_number") {
                Some(number) => (0, number),
                None => return Ok(None),
            },
        };
        known.insert(key, row);
    }

    let mut uplinks: BTreeMap<i64, Vec<(i64, Row)>> = BTreeMap::new();
    for row in table("SELECT * FROM olt_uplinks WHERE olt_id = ?1")? {
        let name = text(&row, "port_name")
            .replace("xgei_1/", "")
            .replace("gei_1/", "");
        let mut parts = name.split('/').map(|p| p.trim().parse::<i64>().ok());
        if let (Some(Some(slot)), Some(Some(number))) = (parts.next(), parts.next()) {
            uplinks.entry(slot).or_default().push((number, row));
        }
    }

    let mut slots: Vec<(i64, Value)> = Vec::new();
    let (mut pon_count, mut uplink_count) = (0, 0);
    for card in table("SELECT * FROM olt_cards WHERE olt_id = ?1")? {
        let Some(slot) = int(&card, "slot") else {
            return Ok(None);
        };
        let kind = text(&card, "card_type").to_uppercase();
        let status = text(&card, "status");
        let service = ["GTG", "GTC", "ETG"].iter().any(|p| kind.starts_with(p));
        let uplink = kind.starts_with("SMXA")
            || matches!(
                kind.as_str(),
                "GICF" | "GISF" | "SCXN" | "SCXM" | "SCXO" | "HUVQ"
            );
        let ports = if service {
            let Some(ports) = pon_ports(&card, slot, &stats, &known) else {
                return Ok(None);
            };
            pon_count += ports.len();
            ports
        } else if uplink {
            let Some(ports) = uplink_ports(&card, uplinks.get(&slot)) else {
                return Ok(None);
            };
            uplink_count += ports.len();
            ports
        } else {
            Vec::new()
        };
        let shown = if status.is_empty() {
            "empty".into()
        } else {
            status.to_lowercase().replace("hwoffline", "fault")
        };
        let card_type = text(&card, "card_type");
        slots.push((
            slot,
            json!({
                "slotIndex": slot,
                "cardType": if card_type.is_empty() { "EMPTY" } else { card_type },
                "isPresent": true,
                "cardStatus": shown,
                "cardRole": null,
                "operStatus": if status.to_uppercase() == "INSERVICE" { "up" } else { "down" },
                "cpuUsage": filled(&card, "cpu_usage"),
                "memoryUsage": filled(&card, "memory_usage"),
                "temperature": raw(&card, "temperature"),
                "currentMa": null,
                "voltageMv": null,
                "ports": ports,
            }),
        ));
    }
    slots.sort_by_key(|s| s.0);

    let fans: Vec<Value> = table("SELECT * FROM fans WHERE olt_id = ?1")?
        .iter()
        .map(|fan| {
            let state = text(fan, "status").to_lowercase();
            let active = matches!(state.as_str(), "online" | "normal" | "running");
            json!({
                "index": raw(fan, "fan_number"),
                "status": if active { "active" } else { "inactive" },
                "speedLevel": null,
                "rpm": raw(fan, "rpm"),
            })
        })
        .collect();

    let community = olt::decrypt(cfg, text(&olt, "snmp_community"));
    let community = if community.is_empty() {
        "public"
    } else {
        &community
    };
    let port = int(&olt, "snmp_port").filter(|p| *p != 0).unwrap_or(161);
    let Some(ticks) = u16::try_from(port)
        .ok()
        .and_then(|p| snmp_get::uptime(text(&olt, "ip_address"), p, community))
    else {
        return Ok(None);
    };
    let seconds = ticks / 100;
    let uptime = (ticks != 0).then(|| {
        format!(
            "{} days {} hours {} minutes",
            seconds / 86400,
            seconds % 86400 / 3600,
            seconds % 3600 / 60
        )
    });
    let model = match text(&olt, "model") {
        "" => "C320",
        model => model,
    };
    Ok(Some(json!({
        "brand": "ZTE",
        "model": model,
        "supported": true,
        "standalone": model.to_uppercase().contains("MINI"),
        "chassisTemp": null,
        "uptime": uptime,
        "ponPortCount": pon_count,
        "uplinkPortCount": uplink_count,
        "slots": slots.into_iter().map(|s| s.1).collect::<Vec<_>>(),
        "fans": fans,
        "psus": [],
    })))
}
