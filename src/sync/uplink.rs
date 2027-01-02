//! Port uplink untuk full sync (`telnet_client.py::collect_uplinks`).
//! Hanya perintah `show`. `send` sama seperti di `config`.

use regex::Regex;
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::sync::LazyLock;

const CARDS: [&str; 7] = ["SMXA", "SCXN", "SCXM", "SCXO", "HUVQ", "GICF", "GISF"];

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("pola tetap")
}

static SPEED: LazyLock<Regex> =
    LazyLock::new(|| re(r"(?i)(?:speed|port rate)\s*[:\s]\s*(\d+)\s*(mbps)?"));
static DUPLEX: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)duplex\s*[:\s]\s*(\w+)"));
static RATE: LazyLock<Regex> = LazyLock::new(|| re(r":\s+(\d+)\s+(Bps|Kbps|Mbps|Gbps)"));
static UTIL_IN: LazyLock<Regex> = LazyLock::new(|| re(r"input\s+([\d.]+)%"));
static UTIL_OUT: LazyLock<Regex> = LazyLock::new(|| re(r"output\s+([\d.]+)%"));
static PACKETS: LazyLock<Regex> = LazyLock::new(|| re(r"Packets\s*:\s*(\d+)"));
static BYTES: LazyLock<Regex> = LazyLock::new(|| re(r"Bytes\s*:\s*(\d+)"));
static CRC: LazyLock<Regex> = LazyLock::new(|| re(r"CRC-ERROR\s*:\s*(\d+)"));
static DROPPED: LazyLock<Regex> = LazyLock::new(|| re(r"Dropped\w*\s*:\s*(\d+)"));
static PAIR: LazyLock<Regex> = LazyLock::new(|| re(r"(\S+(?:-\S+)*)\s*:\s*(.+?)(?:\s{2,}|\s*$)"));
static LAST_PARENS: LazyLock<Regex> = LazyLock::new(|| re(r"\s*\([^)]*\)\s*$"));
static UNITS: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)\((?:dbm|km|v|ma|c|nm)\)"));

/// (slot, jumlah port) kartu uplink dari `show card`.
fn uplink_cards(output: &str) -> Vec<(i64, i64)> {
    output
        .split('\n')
        .map(str::trim)
        .filter(|l| !(l.starts_with('-') || l.starts_with("Rack") || l.starts_with("Slot")))
        .filter_map(|line| {
            let p: Vec<&str> = line.split_whitespace().collect();
            if p.len() < 4 {
                return None;
            }
            let slot = p[2].parse().ok()?;
            let real = p.get(4).filter(|t| t.chars().all(char::is_alphabetic));
            let kind = real.unwrap_or(&p[3]).to_uppercase();
            let ports = p.get(5).and_then(|n| n.parse().ok()).unwrap_or(4);
            // Kartu ZTE paling banyak puluhan port; menahan keluaran rusak.
            CARDS
                .iter()
                .any(|c| kind.contains(c))
                .then_some((slot, ports.min(64)))
        })
        .collect()
}

fn blank(port: &str) -> Value {
    json!({
        "port_name": port, "admin_status": "up", "speed": "", "duplex": "full", "medium": "",
        "description": "", "negotiation": "disable", "flowcontrol": "disable",
        "switchport_mode": "trunk", "vlans_tagged": "", "oper_status": "down",
        "line_protocol": "down", "phy_attribute": "", "linktrap": "enable",
        "port_protect": "disable", "uplink_isolate": "disable", "port_type": "",
        "input_rate": "0 Bps", "output_rate": "0 Bps", "input_utilization": "0%",
        "output_utilization": "0%", "input_packets": 0, "output_packets": 0, "input_bytes": 0,
        "output_bytes": 0, "crc_errors": 0, "dropped": 0, "ip_vlan_id": 0, "ip_address": "",
        "ip_mask": "", "ip_gateway": "",
    })
}

fn speed_label(speed: &str) -> &str {
    match speed {
        "10000" => "10G",
        "1000" => "1G",
        "100" => "100M",
        other => other,
    }
}

/// Isi dari `show running-config interface`; hasilnya daftar VLAN.
fn apply_config(info: &mut Value, config: &str) -> Vec<String> {
    let mut vlans = Vec::new();
    for line in config.split('\n').map(str::trim) {
        let word = |i: usize, other: &str| {
            line.split_whitespace()
                .nth(i)
                .map_or_else(|| other.to_string(), str::to_string)
        };
        if line == "shutdown" {
            info["admin_status"] = json!("down");
        } else if line == "no shutdown" {
            info["admin_status"] = json!("up");
        } else if line.starts_with("speed ") {
            info["speed"] = json!(speed_label(&word(1, "")));
        } else if line.starts_with("duplex ") {
            info["duplex"] = json!(word(1, "full"));
        } else if let Some(text) = line.strip_prefix("description ") {
            info["description"] = json!(text);
        } else if line.starts_with("hybrid-attribute ") {
            info["medium"] = json!(word(1, ""));
        } else if line.starts_with("negotiation ") {
            info["negotiation"] = json!(word(1, "disable"));
        } else if line.starts_with("flowcontrol ") {
            info["flowcontrol"] = json!(word(1, "disable"));
        } else if line.starts_with("switchport mode ") {
            info["switchport_mode"] = json!(word(2, "trunk"));
        } else if line.starts_with("switchport vlan ") {
            let rest = line.split_once("vlan ").map_or("", |p| p.1);
            let rest = rest.replace(" tag", "").trim().to_string();
            if !rest.is_empty() {
                vlans.push(rest);
            }
        } else if line.starts_with("phy-attribute ") {
            info["phy_attribute"] = json!(word(1, ""));
        } else if line.starts_with("linktrap ") {
            info["linktrap"] = json!(word(1, "enable"));
        } else if line.starts_with("port-protect ") {
            info["port_protect"] = json!(word(1, "disable"));
        } else if line.starts_with("uplink-isolate ") {
            info["uplink_isolate"] = json!(word(1, "disable"));
        }
    }
    info["vlans_tagged"] = json!(vlans.join(","));
    vlans
}

fn captured<'a>(pattern: &Regex, line: &'a str) -> Option<&'a str> {
    pattern
        .captures(line)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str())
}

/// Status dan penghitung dari `show interface`.
fn apply_status(info: &mut Value, output: &str) {
    let first = output
        .split('\n')
        .next()
        .unwrap_or("")
        .trim()
        .to_lowercase();
    let state = |up: bool| json!(if up { "up" } else { "down" });
    info["oper_status"] = state(first.contains("is up"));
    info["line_protocol"] = state(first.contains("line protocol is up"));
    let all = output.to_lowercase();
    if all.contains("the port is optical") {
        info["port_type"] = json!("optical");
    } else if all.contains("the port is electric") {
        info["port_type"] = json!("electrical");
    }
    let number = |text: &str| text.parse::<u64>().ok();
    for line in output.split('\n').map(str::trim) {
        let low = line.to_lowercase();
        if info["speed"] == "" {
            if let Some(speed) = captured(&SPEED, line).and_then(number) {
                info["speed"] = match speed {
                    10000.. => json!("10G"),
                    1000.. => json!("1G"),
                    100.. => json!("100M"),
                    other => json!(other.to_string()),
                };
            }
        }
        if info["duplex"] == "" || info["duplex"] == "full" {
            if let Some(duplex) = captured(&DUPLEX, line) {
                info["duplex"] = json!(duplex.to_lowercase());
            }
        }
        if info["medium"] == "" && low.contains("port") {
            if low.contains("optical") {
                info["medium"] = json!("fiber");
            } else if low.contains("electric") {
                info["medium"] = json!("copper");
            }
        }
        let timed = low.contains("seconds");
        if timed && (low.contains("input rate") || low.contains("output rate")) {
            let key = if low.contains("input rate") {
                "input_rate"
            } else {
                "output_rate"
            };
            if let Some(c) = RATE.captures(line) {
                info[key] = json!(format!("{} {}", &c[1], &c[2]));
            }
        } else if low.contains("input") && low.contains("utilization") {
            for (pattern, key) in [
                (&UTIL_IN, "input_utilization"),
                (&UTIL_OUT, "output_utilization"),
            ] {
                if let Some(value) = captured(pattern, line) {
                    info[key] = json!(format!("{value}%"));
                }
            }
        } else if line.starts_with("Packets") && line.contains("Bytes") {
            if let Some(n) = captured(&PACKETS, line).and_then(number) {
                info["input_packets"] = json!(n);
            }
            if let Some(n) = captured(&BYTES, line).and_then(number) {
                info["input_bytes"] = json!(n);
            }
        } else if line.contains("CRC-ERROR") {
            if let Some(n) = captured(&CRC, line).and_then(number) {
                info["crc_errors"] = json!(n);
            }
        } else if line.contains("Dropped") {
            if let Some(n) = captured(&DROPPED, line).and_then(number) {
                info["dropped"] = json!(n);
            }
        }
    }
}

/// Data SFP dari `show interface optical-module-info`. Seperti Python, hanya
/// port uplink yang melewati baris garis dan memakai `Module-Type`.
pub(super) fn apply_optics(info: &mut Map<String, Value>, output: &str, uplink: bool) {
    for line in output.split('\n').map(str::trim) {
        if uplink && line.contains("---") {
            continue;
        }
        for pair in PAIR.captures_iter(line) {
            let key = pair[1].to_lowercase();
            let value = LAST_PARENS.replace(pair[2].trim(), "");
            let value = UNITS.replace_all(value.trim(), "").trim().to_string();
            if value.is_empty() || value == "N/A" {
                continue;
            }
            let has = |part: &str| key.contains(part);
            let limit = has("upper") || has("lower");
            let field = if has("vendor-name") {
                "sfp_vendor"
            } else if has("vendor-pn") {
                "sfp_type"
            } else if has("vendor-sn") {
                "sfp_serial"
            } else if uplink && has("module-type") && !info.contains_key("sfp_type") {
                "sfp_type"
            } else if has("wavelength") {
                "sfp_wavelength"
            } else if has("connector") {
                "sfp_connector"
            } else if has("trans-distance") {
                "sfp_distance"
            } else if has("rxpower") && !limit {
                "sfp_rx_power"
            } else if has("txpower") && !limit {
                "sfp_tx_power"
            } else if has("txbias") {
                "sfp_bias_current"
            } else if has("temperature") && !limit {
                "sfp_temperature"
            } else if has("supply-vol") {
                "sfp_voltage"
            } else {
                continue;
            };
            info.insert(field.to_string(), json!(value));
        }
    }
}

pub fn uplinks(mut send: impl FnMut(&str, u64) -> Option<String>) -> Vec<Value> {
    let Some(cards) = send("show card", 20) else {
        return Vec::new();
    };
    let mut addresses: HashMap<i64, (String, String)> = HashMap::new();
    let mut gateway = String::new();
    if let Some(brief) = send("show ip interface brief", 10) {
        for line in brief.split('\n').map(str::trim) {
            if !line.starts_with("vlan") || line.contains("unassigned") {
                continue;
            }
            let p: Vec<&str> = line.split_whitespace().collect();
            if p.len() >= 4 {
                if let Ok(id) = p[0].replace("vlan", "").parse() {
                    addresses.insert(id, (p[1].to_string(), p[2].to_string()));
                }
            }
        }
        if let Some(routes) = send("show ip route", 10) {
            gateway = routes
                .split('\n')
                .map(|l| l.split_whitespace().collect::<Vec<_>>())
                .find(|p| p.len() >= 4 && p[0] == "0.0.0.0" && p[1] == "0.0.0.0")
                .map_or_else(String::new, |p| p[2].to_string());
        }
    }
    let usable = |out: &String| !out.contains("%Error") && out.trim().chars().count() >= 20;
    let mut result = Vec::new();
    for (slot, ports) in uplink_cards(&cards) {
        for number in 1..=ports {
            for kind in ["gei", "xgei"] {
                let port = format!("{kind}_1/{slot}/{number}");
                let command = format!("show running-config interface {port}");
                let Some(config) = send(&command, 10).filter(usable) else {
                    continue;
                };
                let mut info = blank(&port);
                let vlans = apply_config(&mut info, &config);
                for ids in &vlans {
                    let found = ids.split(',').find_map(|v| {
                        let id: i64 = v.trim().parse().ok()?;
                        addresses.get(&id).map(|a| (id, a))
                    });
                    if let Some((id, (ip, mask))) = found {
                        info["ip_vlan_id"] = json!(id);
                        info["ip_address"] = json!(ip);
                        info["ip_mask"] = json!(mask);
                        info["ip_gateway"] = json!(gateway);
                    }
                }
                let status = send(&format!("show interface {port}"), 10)
                    .filter(|o| !o.contains("%Error") && o.trim().chars().count() > 20);
                if let Some(status) = status {
                    apply_status(&mut info, &status);
                }
                let optics = send(&format!("show interface optical-module-info {port}"), 10)
                    .filter(|o| {
                        !o.contains("%Error")
                            && !o.contains("%Invalid")
                            && o.contains("Optical module")
                    });
                if let (Some(optics), Some(map)) = (optics, info.as_object_mut()) {
                    apply_optics(map, &optics, true);
                }
                result.push(info);
            }
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fixture dan jawabannya dibuat `tools/golden_uplink.py` dari kode Python.
    #[test]
    fn sama_dengan_python() {
        let cases: Value =
            serde_json::from_str(include_str!("../../tests/golden/uplinks.json")).unwrap();
        for case in cases.as_array().unwrap() {
            let got = uplinks(|command, _| {
                Some(case["outputs"][command].as_str().unwrap_or("").to_string())
            });
            assert_eq!(Value::from(got), case["want"], "kasus {}", case["name"]);
        }
    }

    #[test]
    fn sambungan_putus() {
        assert!(uplinks(|_, _| None).is_empty());
    }
}
