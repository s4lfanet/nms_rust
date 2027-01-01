//! ONU EPON untuk light sync (`telnet_client.py: _collect_epon_onus_fast`).
//! ONU EPON tak terlihat lewat SNMP. Hanya perintah `show`.

use regex::Regex;
use serde_json::{json, Value};

/// `send(perintah, batas_detik)`; `None` = sambungan putus.
pub fn collect(mut send: impl FnMut(&str, u64) -> Option<String>) -> Vec<Value> {
    let Some(mut onus) = states(&mut send) else {
        return Vec::new();
    };
    // Daya optik ONU online, satu perintah per ONU.
    let (Ok(rx), Ok(tx)) = (
        Regex::new(r"Rx\s*:\s*(-?\d+\.?\d*)"),
        Regex::new(r"Tx\s*:\s*(-?\d+\.?\d*)"),
    ) else {
        return onus;
    };
    for onu in &mut onus {
        if onu["status"] != "online" {
            continue;
        }
        let command = format!(
            "show pon power attenuation epon-onu_{}/{}/{}:{}",
            onu["frame"], onu["slot"], onu["port"], onu["onu_id"]
        );
        let Some(text) = send(&command, 8) else {
            continue;
        };
        if text.contains("%Error") || text.contains("Invalid") {
            continue;
        }
        for line in text.split('\n') {
            let line = line.trim();
            let low = line.to_lowercase();
            let read = |p: &Regex| p.captures(line).and_then(|c| c[1].parse::<f64>().ok());
            if low.starts_with("up") {
                if let Some(v) = read(&rx) {
                    onu["rx_power"] = json!(v);
                }
                if let Some(v) = read(&tx) {
                    onu["tx_power"] = json!(v);
                }
            } else if low.starts_with("down") {
                if let Some(v) = read(&rx) {
                    onu["onu_rx_power"] = json!(v);
                }
            }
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
