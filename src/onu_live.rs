//! GET /api/onu/<id>/live-info: detail-info, equip, dan running-config satu ONU.
//! Hanya perintah `show`; gagal di mana pun → `None` (dijawab Python).

use crate::{
    config::Config,
    onu_cli::{target, Target},
    telnet::Telnet,
};
use regex::Regex;
use rusqlite::{Connection, Result as Sql};
use serde_json::{json, Map, Value};

type Fields = Map<String, Value>;

/// `Nama kolom: nilai` → kunci snake_case.
fn field(fields: &mut Fields, line: &str) {
    if let Some((key, value)) = line.split_once(':') {
        let key = key.trim().to_lowercase().replace(' ', "_");
        fields.insert(key, json!(value.trim()));
    }
}

fn detail(output: &str) -> Option<Fields> {
    let date = Regex::new(r"^\d{4}-\d{2}-\d{2}").ok()?;
    let (mut fields, mut history, mut table) = (Fields::new(), Vec::new(), false);
    for line in output.split('\n').map(str::trim) {
        if line.contains("------") {
            table = true;
        } else if table {
            let parts: Vec<&str> = line.split_whitespace().collect();
            let Some(index) = parts.first().and_then(|p| p.parse::<u64>().ok()) else {
                continue;
            };
            if parts.len() < 3 || !date.is_match(parts[1]) {
                continue;
            }
            let auth = format!("{} {}", parts[1], parts[2]);
            let (mut offline, mut cause) = (String::new(), "");
            if parts.len() >= 5 && date.is_match(parts[3]) {
                offline = format!("{} {}", parts[3], parts[4]);
                cause = parts.get(5).copied().unwrap_or("");
            }
            if offline.contains("0000-00-00") {
                offline.clear();
            }
            if !auth.contains("0000-00-00") {
                history.push(json!({
                    "idx": index, "auth_time": auth, "offline_time": offline, "cause": cause,
                }));
            }
        } else {
            field(&mut fields, line);
        }
    }
    fields.insert("history".into(), Value::Array(history));
    Some(fields)
}

fn equip(output: &str) -> Fields {
    let mut fields = Fields::new();
    if !output.contains("%Error") && !output.contains("Invalid") {
        output.split('\n').for_each(|line| field(&mut fields, line));
    }
    fields
}

fn service_port(parts: &[&str]) -> Value {
    let after = |i: usize| parts.get(i + 1).copied();
    let (mut vport, mut user_vlan, mut vlan) = ("", "", "");
    for (i, word) in parts.iter().enumerate() {
        let Some(next) = after(i) else { continue };
        match *word {
            "vport" => vport = next,
            "user-vlan" => user_vlan = next,
            "vlan" if i == 0 || parts[i - 1] != "user-vlan" => vlan = next,
            _ => {}
        }
    }
    json!({"id": after(0).unwrap_or(""), "vport": vport, "user_vlan": user_vlan, "vlan": vlan})
}

fn config(output: &str, epon: bool) -> Value {
    let (mut tconts, mut gemports, mut services) = (Vec::new(), Vec::new(), Vec::new());
    for line in output.split('\n').map(str::trim) {
        let parts: Vec<&str> = line.split_whitespace().collect();
        let part = |i: usize, missing: &'static str| parts.get(i).copied().unwrap_or(missing);
        if line.starts_with("service-port ") {
            services.push(service_port(&parts));
        } else if !epon && line.starts_with("tcont ") {
            tconts.push(json!({"id": part(1, "?"), "profile": part(3, "")}));
        } else if !epon && line.starts_with("gemport ") {
            gemports.push(json!({"id": part(1, "?"), "tcont": part(3, "")}));
        }
    }
    json!({"tconts": tconts, "gemports": gemports, "service_ports": services})
}

/// Redaman EPON berupa angka.
fn optical(output: &str) -> Option<Fields> {
    let rx = Regex::new(r"Rx\s*:\s*(-?\d+\.?\d*)").ok()?;
    let tx = Regex::new(r"Tx\s*:\s*(-?\d+\.?\d*)").ok()?;
    let mut found = Fields::new();
    if output.is_empty() || output.contains("Error") || output.contains("Incomplete") {
        return Some(found);
    }
    for line in output.split('\n').map(str::trim) {
        let lower = line.to_lowercase();
        let names = if lower.starts_with("up") {
            ["olt_rx", "onu_tx"]
        } else if lower.starts_with("down") {
            ["onu_rx", "olt_tx"]
        } else {
            continue;
        };
        for (pattern, name) in [&rx, &tx].into_iter().zip(names) {
            if let Some(m) = pattern.captures(line) {
                found.insert(name.into(), json!(m[1].parse::<f64>().ok()?));
            }
        }
    }
    Some(found)
}

fn read(tn: &mut Telnet, t: &Target) -> Option<Value> {
    let kind = if t.epon { "epon-onu" } else { "gpon-onu" };
    let iface = format!("{kind}_{}:{}", t.place, t.id);
    let running = format!("show running-config interface {iface}");
    let (fields, equipment, raw) = if t.epon {
        let raw = tn.command(&running, 12)?;
        let power = tn.command(&format!("show pon power attenuation {iface}"), 10)?;
        let mut fields = Fields::new();
        let values = optical(&power)?;
        if !values.is_empty() {
            fields.insert("optical".into(), Value::Object(values));
        }
        (fields, Fields::new(), raw)
    } else {
        let fields = detail(&tn.command(&format!("show gpon onu detail-info {iface}"), 10)?)?;
        let equipment = equip(&tn.command(&format!("show gpon remote-onu equip {iface}"), 12)?);
        (fields, equipment, tn.command(&running, 12)?)
    };
    Some(json!({
        "detail": fields, "equip": equipment, "running_config": config(&raw, t.epon),
        "raw_config": raw.trim(), "error": null,
    }))
}

pub fn live_info(conn: &Connection, cfg: &Config, onu: i64) -> Sql<Option<Value>> {
    if !cfg.telnet {
        return Ok(None);
    }
    let Some(t) = target(conn, cfg, onu)? else {
        return Ok(None);
    };
    let found = Telnet::login(&t.host, t.port, &t.user, &t.password).and_then(|mut tn| {
        let data = read(&mut tn, &t)?;
        let _ = tn.write("exit");
        Some(data)
    });
    Ok(found.map(|data| json!({"success": true, "data": data})))
}
