//! ONU EPON untuk light sync (`telnet_client.py: _collect_epon_onus_fast`)
//! dan full sync (`_collect_epon_onus`).
//! ONU EPON tak terlihat lewat SNMP. Hanya perintah `show`.

use regex::Regex;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

/// `send(perintah, batas_detik)`; `None` = sambungan putus.
pub fn collect(mut send: impl FnMut(&str, u64) -> Option<String>) -> Vec<Value> {
    let Some(mut onus) = states(&mut send) else {
        return Vec::new();
    };
    // Daya optik ONU online, satu perintah per ONU.
    for onu in &mut onus {
        if onu["status"] != "online" {
            continue;
        }
        let command = format!("show pon power attenuation {}", interface(onu));
        let Some(text) = send(&command, 8) else {
            continue;
        };
        if !text.contains("%Error") && !text.contains("Invalid") {
            apply_power(onu, &text);
        }
    }
    onus
}

fn interface(onu: &Value) -> String {
    format!(
        "epon-onu_{}/{}/{}:{}",
        onu["frame"], onu["slot"], onu["port"], onu["onu_id"]
    )
}

static RX: LazyLock<Regex> = LazyLock::new(|| re(r"Rx\s*:\s*(-?\d+\.?\d*)"));
static TX: LazyLock<Regex> = LazyLock::new(|| re(r"Tx\s*:\s*(-?\d+\.?\d*)"));
static OLT_RX: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)epon-onu_\S+\s+(-?\d+\.?\d*)\s*\(dbm\)"));
static ROUND_TRIP: LazyLock<Regex> = LazyLock::new(|| re(r"RoundTripTime:.*?\(([\d.]+)\s*km\)"));
static TYPE: LazyLock<Regex> = LazyLock::new(|| re(r"^onu\s+(\d+)\s+type\s+(\S+)\s+mac\s+(\S+)"));
static VLAN: LazyLock<Regex> = LazyLock::new(|| re(r"vlan\s+(\d+)"));

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("pola tetap")
}

/// Baris `up` / `down` dari `show pon power attenuation` (GPON dan EPON sama).
pub(super) fn apply_power(onu: &mut Value, text: &str) {
    for line in text.split('\n').map(str::trim) {
        let low = line.to_lowercase();
        let read = |p: &Regex| p.captures(line).and_then(|c| c[1].parse::<f64>().ok());
        if low.starts_with("up") {
            if let Some(v) = read(&RX) {
                onu["rx_power"] = json!(v);
            }
            if let Some(v) = read(&TX) {
                onu["tx_power"] = json!(v);
            }
        } else if low.starts_with("down") {
            if let Some(v) = read(&RX) {
                onu["onu_rx_power"] = json!(v);
            }
        }
    }
}

/// OUI MAC ONU EPON buatan ZTE.
const ZTE_OUI: [&str; 18] = [
    "543E64", "002FD9", "EC6CB5", "001141", "00D48F", "B03055", "688B0F", "6CD2B2", "442295",
    "74B57E", "802278", "28BF89", "1C784E", "A09B12", "B05365", "FC8E5B", "B0B194", "6458AD",
];

/// Nama, deskripsi, dan VLAN dari running-config satu ONU.
fn apply_onu_config(onu: &mut Value, config: &str) {
    for line in config.split('\n').map(str::trim) {
        let rest = || line.split_once(' ').map_or("", |p| p.1.trim());
        if line.starts_with("property description") {
            let raw = line.split_once("description").map_or("", |p| p.1.trim());
            let mut parts = raw.split("$$").map(str::trim).filter(|p| !p.is_empty());
            if let Some(name) = parts.next() {
                onu["name"] = json!(name);
            }
            if let Some(description) = parts.next() {
                onu["description"] = json!(description);
            }
        } else if line.starts_with("name ") && onu["name"] == "" {
            onu["name"] = json!(rest());
        } else if line.starts_with("description ") && onu["description"] == "" {
            onu["description"] = json!(rest());
        } else if line.starts_with("service-port") && onu["vlan"].as_i64().unwrap_or(0) == 0 {
            if let Some(vlan) = VLAN.captures(line).and_then(|c| c[1].parse::<i64>().ok()) {
                onu["vlan"] = json!(vlan);
            }
        }
    }
}

/// ONU EPON untuk full sync (`_collect_epon_onus`). `cards`: (frame, slot, port).
pub(super) fn collect_full(
    cards: &[(i64, i64, i64)],
    send: &mut impl FnMut(&str, u64) -> Option<String>,
) -> Vec<Value> {
    let mut outputs = Vec::new();
    for &(frame, slot, ports) in cards {
        for port in 1..=ports {
            let command = format!("show epon onu state epon-olt_{frame}/{slot}/{port}");
            outputs.extend(send(&command, 20).filter(|o| o.contains("epon-onu_")));
        }
    }
    if outputs.is_empty() {
        outputs.extend(send("show epon onu state", 20));
    }
    let mut seen = HashSet::new();
    let mut onus = parse(&outputs.join("\n")).unwrap_or_default();
    onus.retain(|o| seen.insert(interface(o)));

    // Tipe ONU dari running-config port PON, sekali per port.
    let mut types = HashMap::new();
    let mut ports = HashSet::new();
    for onu in &onus {
        let port = format!("epon-olt_{}/{}/{}", onu["frame"], onu["slot"], onu["port"]);
        if !ports.insert(port.clone()) {
            continue;
        }
        let command = format!("show running-config interface {port}");
        let Some(config) = send(&command, 8).filter(|c| !c.contains("%Error")) else {
            continue;
        };
        for found in config.split('\n').filter_map(|l| TYPE.captures(l.trim())) {
            if let Ok(id) = found[1].parse::<i64>() {
                let key = (onu["slot"].as_i64(), onu["port"].as_i64(), id);
                types.insert(key, found[2].to_string());
            }
        }
    }
    for onu in &mut onus {
        let (slot, port) = (onu["slot"].as_i64(), onu["port"].as_i64());
        let id = onu["onu_id"].as_i64().unwrap_or(0);
        if let Some(kind) = types.get(&(slot, port, id)) {
            onu["onu_type"] = json!(kind);
        }
    }
    for onu in &mut onus {
        let command = format!("show running-config interface {}", interface(onu));
        if let Some(config) = send(&command, 8).filter(|c| !c.contains("%Error")) {
            apply_onu_config(onu, &config);
        }
        let oui = onu["serial_number"].as_str().and_then(|s| s.get(..6));
        if oui.is_some_and(|o| ZTE_OUI.contains(&o)) {
            onu["actual_type"] = json!("ZTE");
        }
    }
    for onu in &mut onus {
        if onu["status"] != "online" {
            continue;
        }
        let name = interface(onu);
        let usable = |o: &String| !o.contains("%Error") && !o.contains("Invalid");
        if let Some(text) = send(&format!("show pon power attenuation {name}"), 8).filter(usable) {
            apply_power(onu, &text);
        }
        // Sebagian ONU menjawab "no signal"; C300 punya perintah cadangan.
        if onu["rx_power"].is_null() {
            let text = send(&format!("show pon power olt-rx {name}"), 8).filter(usable);
            let value = text.and_then(|t| OLT_RX.captures(&t)?[1].parse::<f64>().ok());
            if let Some(value) = value {
                onu["rx_power"] = json!(value);
            }
        }
        let text = send(&format!("show onu mpcpinfo {name}"), 8);
        let km = text.and_then(|t| ROUND_TRIP.captures(&t)?[1].parse::<f64>().ok());
        if let Some(km) = km {
            onu["distance"] = json!((km * 1000.0).round_ties_even() as i64);
        }
    }
    onus
}

fn digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())
}

/// C300 hanya menerima perintah per port; C320 menerima bentuk global.
fn states(send: &mut impl FnMut(&str, u64) -> Option<String>) -> Option<Vec<Value>> {
    let mut outputs = Vec::new();
    for line in send("show card", 15)?.split('\n') {
        let p: Vec<&str> = line.split_whitespace().collect();
        if p.len() < 6
            || !digits(p[0])
            || !digits(p[2])
            || !p[3].to_uppercase().starts_with("ETG")
            || line.to_uppercase().contains("OFFLINE")
        {
            continue;
        }
        let ports = p[5]
            .parse::<u32>()
            .ok()
            .filter(|_| digits(p[5]))
            .unwrap_or(8);
        for port in 1..=ports.min(64) {
            let command = format!("show epon onu state epon-olt_{}/{}/{port}", p[0], p[2]);
            let output = send(&command, 20)?;
            if output.contains("epon-onu_") {
                outputs.push(output);
            }
        }
    }
    if outputs.is_empty() {
        outputs.push(send("show epon onu state", 20)?);
    }
    parse(&outputs.join("\n"))
}

fn parse(text: &str) -> Option<Vec<Value>> {
    let row = Regex::new(r"^epon-onu_(\d+)/(\d+)/(\d+):(\d+)\s+(Power\s+Off|\S+)\s+(\S+)\s+(\S+)")
        .ok()?;
    let mac = Regex::new(r"^[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}$").ok()?;
    text.split('\n')
        .filter_map(|line| row.captures(line.trim()))
        .map(|m| {
            let number = |i: usize| m[i].parse::<i64>().ok();
            let (frame, slot, port, id) = (number(1)?, number(2)?, number(3)?, number(4)?);
            let state = m[5].to_lowercase();
            let status = if state.contains("online") {
                "online"
            } else if state.contains("power") || state.contains("off") {
                "offline"
            } else if state.contains("los") {
                "los"
            } else if state.contains("dying") {
                "dyinggasp"
            } else {
                "offline"
            };
            let serial = if mac.is_match(&m[7]) && &m[7] != "0000.0000.0000" {
                m[7].replace('.', "").to_uppercase()
            } else {
                String::new()
            };
            Some(json!({
                "frame": frame, "slot": slot, "port": port, "onu_id": id,
                "onu_index": super::zte_light::onu_index(frame, slot, port, id),
                "serial_number": serial, "name": "", "description": "", "pppoe": "",
                "status": status, "actual_type": "", "rx_power": null, "tx_power": null,
                "distance": null, "last_dereg_reason": "", "oper_state": 0, "reg_status": 0,
                "card_type": "epon",
            }))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fixture dan jawabannya dibuat `tools/golden_epon.py` dari kode Python.
    #[test]
    fn sama_dengan_python() {
        let cases: Value =
            serde_json::from_str(include_str!("../../tests/golden/epon_light.json")).unwrap();
        for case in cases.as_array().unwrap() {
            let mut asked = Vec::new();
            let onus = collect(|command, seconds| {
                asked.push(json!([command, seconds]));
                Some(case["outputs"][command].as_str().unwrap_or("").to_string())
            });
            assert_eq!(Value::Array(onus), case["onus"], "kasus {}", case["name"]);
            assert_eq!(
                Value::Array(asked),
                case["asked"],
                "perintah {}",
                case["name"]
            );
        }
    }

    #[test]
    fn sambungan_putus() {
        assert!(collect(|_, _| None).is_empty());
    }
}
