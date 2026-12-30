//! POST /api/olt/<id>/uplink/refresh: baca ulang port uplink dari OLT lewat
//! Telnet (parsing sama dengan telnet_client.collect_uplinks). Perintah baca
//! saja; bila tidak ada hasil, diteruskan ke Python.

use crate::admin::{self, Reply};
use crate::config::Config;
use crate::telnet::Telnet;
use regex::Regex;
use rusqlite::{params_from_iter, types::Value as Cell, Connection, Result as Sql};
use serde_json::json;
use std::collections::HashMap;

const TEXT: [(&str, &str); 35] = [
    ("port_name", ""),
    ("speed", ""),
    ("duplex", "full"),
    ("medium", ""),
    ("admin_status", "up"),
    ("oper_status", "down"),
    ("line_protocol", "down"),
    ("description", ""),
    ("negotiation", "disable"),
    ("flowcontrol", "disable"),
    ("switchport_mode", "trunk"),
    ("vlans_tagged", ""),
    ("input_rate", "0 Bps"),
    ("output_rate", "0 Bps"),
    ("input_utilization", "0%"),
    ("output_utilization", "0%"),
    ("sfp_vendor", ""),
    ("sfp_serial", ""),
    ("sfp_type", ""),
    ("sfp_wavelength", ""),
    ("sfp_connector", ""),
    ("sfp_distance", ""),
    ("sfp_rx_power", ""),
    ("sfp_tx_power", ""),
    ("sfp_temperature", ""),
    ("sfp_voltage", ""),
    ("sfp_bias_current", ""),
    ("phy_attribute", ""),
    ("linktrap", "enable"),
    ("port_protect", "disable"),
    ("uplink_isolate", "disable"),
    ("port_type", ""),
    ("ip_address", ""),
    ("ip_mask", ""),
    ("ip_gateway", ""),
];
const NUMBERS: [&str; 7] = [
    "input_packets",
    "output_packets",
    "input_bytes",
    "output_bytes",
    "crc_errors",
    "dropped",
    "ip_vlan_id",
];

#[derive(Default)]
struct Port {
    text: HashMap<&'static str, String>,
    number: HashMap<&'static str, i64>,
}

impl Port {
    fn new(name: &str) -> Port {
        let mut port = Port::default();
        for (key, fallback) in TEXT {
            port.text.insert(key, fallback.to_string());
        }
        port.set("port_name", name);
        port
    }

    fn set(&mut self, key: &'static str, value: impl Into<String>) {
        self.text.insert(key, value.into());
    }

    fn get(&self, key: &str) -> &str {
        self.text.get(key).map_or("", String::as_str)
    }
}

/// Slot kartu uplink dari `show card`: (slot, jumlah port).
fn uplink_slots(output: &str) -> Vec<(i64, i64)> {
    let kinds = ["SMXA", "SCXN", "SCXM", "SCXO", "HUVQ", "GICF", "GISF"];
    output
        .lines()
        .map(str::trim)
        .filter(|l| !["-", "Rack", "Slot"].iter().any(|p| l.starts_with(p)))
        .filter_map(|line| {
            let parts: Vec<&str> = line.split_whitespace().collect();
            let slot = parts.get(2)?.parse().ok()?;
            let configured = parts.get(3)?.to_uppercase();
            let real = parts
                .get(4)
                .filter(|p| p.chars().all(char::is_alphabetic))
                .map(|p| p.to_uppercase());
            let card = real.unwrap_or(configured);
            kinds.iter().any(|k| card.contains(k)).then(|| {
                let ports = parts.get(5).and_then(|p| p.parse().ok()).unwrap_or(4);
                (slot, ports.min(48))
            })
        })
        .collect()
}

fn second(line: &str, fallback: &str) -> String {
    line.split_whitespace()
        .nth(1)
        .unwrap_or(fallback)
        .to_string()
}

fn running_config(port: &mut Port, output: &str) -> Vec<String> {
    let mut vlans = Vec::new();
    for line in output.lines().map(str::trim) {
        if line == "shutdown" {
            port.set("admin_status", "down");
        } else if line == "no shutdown" {
            port.set("admin_status", "up");
        } else if line.starts_with("speed ") {
            let speed = match second(line, "").as_str() {
                "10000" => "10G".to_string(),
                "1000" => "1G".to_string(),
                "100" => "100M".to_string(),
                other => other.to_string(),
            };
            port.set("speed", speed);
        } else if line.starts_with("duplex ") {
            port.set("duplex", second(line, "full"));
        } else if let Some(text) = line.strip_prefix("description ") {
            port.set("description", text);
        } else if line.starts_with("hybrid-attribute ") {
            port.set("medium", second(line, ""));
        } else if line.starts_with("negotiation ") {
            port.set("negotiation", second(line, "disable"));
        } else if line.starts_with("flowcontrol ") {
            port.set("flowcontrol", second(line, "disable"));
        } else if line.starts_with("switchport mode ") {
            let mode = line.split_whitespace().nth(2).unwrap_or("trunk");
            port.set("switchport_mode", mode);
        } else if line.starts_with("switchport vlan ") {
            let list = line
                .split_once("vlan ")
                .map_or("", |p| p.1)
                .replace(" tag", "");
            if !list.trim().is_empty() {
                vlans.push(list.trim().to_string());
            }
        } else if line.starts_with("phy-attribute ") {
            port.set("phy_attribute", second(line, ""));
        } else if line.starts_with("linktrap ") {
            port.set("linktrap", second(line, "enable"));
        } else if line.starts_with("port-protect ") {
            port.set("port_protect", second(line, "disable"));
        } else if line.starts_with("uplink-isolate ") {
            port.set("uplink_isolate", second(line, "disable"));
        }
    }
    port.set("vlans_tagged", vlans.join(","));
    vlans
}

fn first_group(pattern: &str, text: &str) -> Option<String> {
    Some(Regex::new(pattern).ok()?.captures(text)?[1].to_string())
}

fn status(port: &mut Port, output: &str) {
    let first = output.lines().next().unwrap_or("").trim().to_lowercase();
    let state = |up: bool| if up { "up" } else { "down" };
    port.set("oper_status", state(first.contains("is up")));
    port.set(
        "line_protocol",
        state(first.contains("line protocol is up")),
    );
    let whole = output.to_lowercase();
    if whole.contains("the port is optical") {
        port.set("port_type", "optical");
    } else if whole.contains("the port is electric") {
        port.set("port_type", "electrical");
    }
    let Ok(rate_pattern) = Regex::new(r":\s+(\d+)\s+(Bps|Kbps|Mbps|Gbps)") else {
        return;
    };
    for line in output.lines().map(str::trim) {
        let low = line.to_lowercase();
        if port.get("speed").is_empty() {
            let found = first_group(r"(?i)(?:speed|port rate)\s*[:\s]\s*(\d+)\s*(mbps)?", line)
                .and_then(|v| v.parse::<i64>().ok());
            if let Some(speed) = found {
                port.set(
                    "speed",
                    match speed {
                        s if s >= 10000 => "10G".to_string(),
                        s if s >= 1000 => "1G".to_string(),
                        s if s >= 100 => "100M".to_string(),
                        s => s.to_string(),
                    },
                );
            }
        }
        if ["", "full"].contains(&port.get("duplex")) {
            if let Some(duplex) = first_group(r"(?i)duplex\s*[:\s]\s*(\w+)", line) {
                port.set("duplex", duplex.to_lowercase());
            }
        }
        if port.get("medium").is_empty() && low.contains("port") {
            if low.contains("optical") {
                port.set("medium", "fiber");
            } else if low.contains("electric") {
                port.set("medium", "copper");
            }
        }
        let rate = || {
            let found = rate_pattern.captures(line)?;
            Some(format!("{} {}", &found[1], &found[2]))
        };
        let count = |pattern: &str| first_group(pattern, line).and_then(|v| v.parse::<i64>().ok());
        if low.contains("input rate") && low.contains("seconds") {
            if let Some(rate) = rate() {
                port.set("input_rate", rate);
            }
        } else if low.contains("output rate") && low.contains("seconds") {
            if let Some(rate) = rate() {
                port.set("output_rate", rate);
            }
        } else if low.contains("input") && low.contains("utilization") {
            for (pattern, key) in [
                (r"input\s+([\d.]+)%", "input_utilization"),
                (r"output\s+([\d.]+)%", "output_utilization"),
            ] {
                if let Some(value) = first_group(pattern, line) {
                    port.set(key, format!("{value}%"));
                }
            }
        } else if line.starts_with("Packets") && line.contains("Bytes") {
            if let Some(n) = count(r"Packets\s*:\s*(\d+)") {
                port.number.insert("input_packets", n);
            }
            if let Some(n) = count(r"Bytes\s*:\s*(\d+)") {
                port.number.insert("input_bytes", n);
            }
        } else if line.contains("CRC-ERROR") {
            if let Some(n) = count(r"CRC-ERROR\s*:\s*(\d+)") {
                port.number.insert("crc_errors", n);
            }
        } else if line.contains("Dropped") {
            if let Some(n) = count(r"Dropped\w*\s*:\s*(\d+)") {
                port.number.insert("dropped", n);
            }
        }
    }
}

/// Modul SFP dari `show interface optical-module-info`.
fn optics(port: &mut Port, output: &str) {
    if ["%Error", "%Invalid"].iter().any(|m| output.contains(m))
        || !output.contains("Optical module")
    {
        return;
    }
    let (Ok(pair), Ok(tail), Ok(unit)) = (
        Regex::new(r"(\S+(?:-\S+)*)\s*:\s*(.+?)(?:\s{2,}|\s*$)"),
        Regex::new(r"\s*\([^)]*\)\s*$"),
        Regex::new(r"(?i)\((dbm|km|v|ma|c|nm)\)"),
    ) else {
        return;
    };
    for line in output.lines().map(str::trim) {
        if line.is_empty() || line.contains("---") {
            continue;
        }
        for found in pair.captures_iter(line) {
            let key = found[1].trim().to_lowercase();
            let value = tail.replace(found[2].trim(), "");
            let value = unit.replace_all(value.trim(), "").trim().to_string();
            if value.is_empty() || value == "N/A" {
                continue;
            }
            let limit = key.contains("upper") || key.contains("lower");
            let field = if key.contains("vendor-name") {
                "sfp_vendor"
            } else if key.contains("vendor-pn") {
                "sfp_type"
            } else if key.contains("vendor-sn") {
                "sfp_serial"
            } else if key.contains("module-type") && port.get("sfp_type").is_empty() {
                "sfp_type"
            } else if key.contains("wavelength") {
                "sfp_wavelength"
            } else if key.contains("connector") {
                "sfp_connector"
            } else if key.contains("trans-distance") {
                "sfp_distance"
            } else if key.contains("rxpower") && !limit {
                "sfp_rx_power"
            } else if key.contains("txpower") && !limit {
                "sfp_tx_power"
            } else if key.contains("txbias") {
                "sfp_bias_current"
            } else if key.contains("temperature") && !limit {
                "sfp_temperature"
            } else if key.contains("supply-vol") {
                "sfp_voltage"
            } else {
                continue;
            };
            port.set(field, value);
        }
    }
}

/// None = OLT tidak menjawab.
fn collect(tn: &mut Telnet) -> Option<Vec<Port>> {
    let slots = uplink_slots(&tn.command("show card", 20)?);
    let mut addresses: HashMap<i64, (String, String)> = HashMap::new();
    for line in tn.command("show ip interface brief", 10)?.lines() {
        let line = line.trim();
        if !line.starts_with("vlan") || line.contains("unassigned") {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 4 {
            if let Ok(vlan) = parts[0].replace("vlan", "").parse() {
                addresses.insert(vlan, (parts[1].into(), parts[2].into()));
            }
        }
    }
    let gateway = tn
        .command("show ip route", 10)?
        .lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>())
        .find(|p| p.len() >= 4 && p[0] == "0.0.0.0" && p[1] == "0.0.0.0")
        .map(|p| p[2].to_string())
        .unwrap_or_default();
    let mut ports = Vec::new();
    for (slot, count) in slots {
        for number in 1..=count {
            for kind in ["gei", "xgei"] {
                let name = format!("{kind}_1/{slot}/{number}");
                let config = tn.command(&format!("show running-config interface {name}"), 10)?;
                if config.contains("%Error") || config.trim().len() < 20 {
                    continue;
                }
                let mut port = Port::new(&name);
                for list in running_config(&mut port, &config) {
                    for vlan in list.split(',').filter_map(|v| v.trim().parse::<i64>().ok()) {
                        if let Some((ip, mask)) = addresses.get(&vlan) {
                            port.number.insert("ip_vlan_id", vlan);
                            port.set("ip_address", ip.clone());
                            port.set("ip_mask", mask.clone());
                            port.set("ip_gateway", gateway.clone());
                            break;
                        }
                    }
                }
                let output = tn.command(&format!("show interface {name}"), 10)?;
                if !output.contains("%Error") && output.trim().len() > 20 {
                    status(&mut port, &output);
                }
                let command = format!("show interface optical-module-info {name}");
                optics(&mut port, &tn.command(&command, 10)?);
                ports.push(port);
            }
        }
    }
    let _ = tn.write("exit");
    Some(ports)
}

/// Alamat IP tersimpan dipakai lagi bila OLT tidak melaporkannya.
fn store(conn: &Connection, olt: i64, mut ports: Vec<Port>) -> Sql<usize> {
    let tx = conn.unchecked_transaction()?;
    let saved: HashMap<String, (i64, [String; 3])> = tx
        .prepare(
            "SELECT port_name, ip_vlan_id, ip_address, ip_mask, ip_gateway
             FROM olt_uplinks WHERE olt_id = ?1 AND COALESCE(ip_address, '') != ''",
        )?
        .query_map([olt], |r| {
            let text = |i| r.get::<_, Option<String>>(i).map(Option::unwrap_or_default);
            Ok((
                text(0)?,
                (
                    r.get::<_, Option<i64>>(1)?.unwrap_or(0),
                    [text(2)?, text(3)?, text(4)?],
                ),
            ))
        })?
        .collect::<Sql<_>>()?;
    tx.execute("DELETE FROM olt_uplinks WHERE olt_id = ?1", [olt])?;
    let count = ports.len();
    let names: Vec<&str> = TEXT.iter().map(|(key, _)| *key).chain(NUMBERS).collect();
    let marks: Vec<String> = (1..=names.len() + 2).map(|i| format!("?{i}")).collect();
    let sql = format!(
        "INSERT INTO olt_uplinks (olt_id, port_number, {}) VALUES ({})",
        names.join(", "),
        marks.join(", ")
    );
    for (at, port) in ports.iter_mut().enumerate() {
        if port.get("ip_address").is_empty() {
            if let Some((vlan, [ip, mask, gateway])) = saved.get(port.get("port_name")) {
                port.number.insert("ip_vlan_id", *vlan);
                port.set("ip_address", ip.clone());
                port.set("ip_mask", mask.clone());
                port.set("ip_gateway", gateway.clone());
            }
        }
        let mut row = vec![Cell::from(olt), Cell::from(at as i64 + 1)];
        for name in &names {
            row.push(if NUMBERS.contains(name) {
                Cell::from(port.number.get(name).copied().unwrap_or(0))
            } else {
                Cell::from(port.get(name).to_string())
            });
        }
        tx.execute(&sql, params_from_iter(row))?;
    }
    tx.commit()?;
    Ok(count)
}

pub fn refresh(conn: &Connection, cfg: &Config, olt: i64) -> Sql<Option<Reply>> {
    if !cfg.telnet {
        return Ok(None);
    }
    let Some(cli) = crate::onu_cli::olt_cli(conn, cfg, olt)? else {
        return Ok(None);
    };
    let Some(ports) = cli.login().and_then(|mut tn| collect(&mut tn)) else {
        return Ok(None);
    };
    if ports.is_empty() {
        return Ok(None);
    }
    let count = store(conn, olt, ports)?;
    Ok(admin::ok(json!({"success": true, "count": count})))
}
