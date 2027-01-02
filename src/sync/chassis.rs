//! Info chassis dan port PON untuk full sync (`telnet_client.py`:
//! `collect_chassis_info`, `collect_pon_port_stats`). Hanya perintah `show`.
//! `send` sama seperti di `config`.

use super::uplink::apply_optics;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::LazyLock;

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("pola tetap")
}

static ENVIRONMENT: LazyLock<Regex> = LazyLock::new(|| re(r"Environment Temperature\s*:\s*(\d+)"));
static DEGREES: LazyLock<Regex> = LazyLock::new(|| re(r"(\d+)\s*\x{b0}?C"));
static GPON_ONU: LazyLock<Regex> = LazyLock::new(|| re(r"^\d+/\d+/\d+:\d+$"));
static EPON_ONU: LazyLock<Regex> = LazyLock::new(|| re(r"^epon-onu_\d+/\d+/\d+:\d+$"));

fn words(line: &str) -> Vec<&str> {
    line.split_whitespace().collect()
}

fn digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())
}

fn show_card(output: &str) -> Vec<Value> {
    output
        .split('\n')
        .map(str::trim)
        .filter(|l| !(l.starts_with('-') || l.starts_with("Rack") || l.starts_with("Slot")))
        .filter_map(|line| {
            let p = words(line);
            if p.len() < 4 {
                return None;
            }
            let number = |i: usize| p[i].parse::<i64>().ok();
            let (rack, shelf, slot) = (number(0)?, number(1)?, number(2)?);
            let real = p
                .get(4)
                .filter(|t| t.chars().all(char::is_alphabetic))
                .copied()
                .unwrap_or("");
            let ports: i64 = p.get(5).and_then(|n| n.parse().ok()).unwrap_or(0);
            let status = p[p.len() - 1].to_uppercase();
            Some(json!({
                "slot": slot, "rack": rack, "shelf": shelf,
                "type": if real.is_empty() { p[3] } else { real },
                "cfg_type": p[3], "real_type": real, "status": status, "port_count": ports,
            }))
        })
        .collect()
}

/// slot -> (CPU 1 menit, memori %, memori fisik MB).
fn show_process(output: &str) -> HashMap<i64, (i64, i64, i64)> {
    output
        .split('\n')
        .filter_map(|line| {
            let p = words(line);
            if p.len() < 8 || !digits(p[0]) {
                return None;
            }
            let percent = |i: usize| p[i].trim_end_matches('%').parse::<i64>().ok();
            let (_, cpu, _) = (percent(3)?, percent(4)?, percent(5)?);
            Some((p[2].parse().ok()?, (cpu, percent(7)?, p[6].parse().ok()?)))
        })
        .collect()
}

fn show_fan(output: &str) -> Vec<Value> {
    let mut fans = Vec::new();
    let mut inside = false;
    for line in output.split('\n').map(str::trim) {
        if line.contains("FanUnitId") && line.contains("ActualSpeed") {
            inside = true;
            continue;
        }
        if !inside || line.is_empty() || line.starts_with("---") {
            continue;
        }
        let p = words(line);
        if p.len() >= 3 {
            match (p[0].parse::<i64>(), p[2].parse::<i64>()) {
                (Ok(number), Ok(rpm)) => fans.push(json!({
                    "number": number, "status": if rpm > 0 { "online" } else { "offline" },
                    "rpm": rpm, "speed_level": format!("Standard ({})", p[1]),
                })),
                _ => inside = false,
            }
        } else if !line.starts_with(|c: char| c.is_ascii_digit()) {
            inside = false;
        }
    }
    fans
}

pub fn chassis(mut send: impl FnMut(&str, u64) -> Option<String>) -> Value {
    let mut info = json!({ "temperature": null, "fans": [], "cards": [] });
    let Some(output) = send("show card", 15) else {
        return info;
    };
    let mut cards = show_card(&output);
    info["cards"] = json!(cards);
    let Some(fan) = send("show fan", 15) else {
        return info;
    };
    info["fans"] = json!(show_fan(&fan));
    let degrees = |pattern: &Regex, text: &str| {
        pattern
            .captures(text)
            .and_then(|c| c[1].parse::<i64>().ok())
    };
    if let Some(value) = degrees(&ENVIRONMENT, &fan) {
        info["temperature"] = json!(value);
    }
    if info["temperature"].as_i64().unwrap_or(0) == 0 {
        if let Some(value) = degrees(&DEGREES, &output) {
            info["temperature"] = json!(value);
        }
    }
    let Some(process) = send("show process", 15) else {
        return info;
    };
    let stats = show_process(&process);
    for card in &mut cards {
        if let Some((cpu, memory, total)) = card["slot"].as_i64().and_then(|s| stats.get(&s)) {
            card["cpu"] = json!(cpu);
            card["memory"] = json!(memory);
            card["memory_total"] = json!(total);
        }
    }
    info["cards"] = json!(cards);
    info
}

/// (total, online, offline) dari keluaran `show ... onu state`.
fn onu_counts(output: &str, epon: bool) -> (u32, u32, u32) {
    let (mut total, mut online) = (0, 0);
    for line in output.split('\n').map(str::trim) {
        if line.contains("---") || line.starts_with("OnuIndex") || line.starts_with("ONU") {
            continue;
        }
        let p = words(line);
        let pattern = if epon { &EPON_ONU } else { &GPON_ONU };
        if p.len() < 4 || !pattern.is_match(p[0]) {
            continue;
        }
        total += 1;
        let up = if epon {
            p[1].to_lowercase().contains("online")
        } else {
            p[3].to_lowercase().contains("working")
        };
        online += u32::from(up);
    }
    (total, online, total - online)
}

/// Nama dan status admin dari `show running-config interface`.
fn apply_port_config(info: &mut Value, output: &str) {
    for line in output.split('\n').map(str::trim) {
        if line == "shutdown" {
            info["admin_status"] = json!("down");
        } else if line == "no shutdown" {
            info["admin_status"] = json!("up");
        } else if line.starts_with("name ") && !line.starts_with("name onu") {
            info["name"] = json!(&line[5..]);
        } else if let Some(text) = line.strip_prefix("description ") {
            info["description"] = json!(text);
        } else if line.starts_with("linktrap enable") {
            info["linktrap"] = json!("enable");
        } else if line.starts_with("linktrap disable") {
            info["linktrap"] = json!("disable");
        }
    }
}

pub fn pon_ports(slot: i64, mut send: impl FnMut(&str, u64) -> Option<String>) -> Vec<Value> {
    let Some(cards) = send("show card", 10) else {
        return Vec::new();
    };
    let (mut ports, mut epon) = (16, false);
    for line in cards.split('\n') {
        let p = words(line);
        if p.len() >= 6 && p[2].parse() == Ok(slot) {
            // Kartu PON paling banyak 16 port; batas ini menahan keluaran rusak.
            ports = p[5].parse::<i64>().map_or(ports, |n| n.min(64));
            epon |= p[3].to_uppercase().starts_with("ETG");
        }
    }
    let (prefix, state) = if epon {
        ("epon-olt", "show epon onu state")
    } else {
        ("gpon-olt", "show gpon onu state")
    };
    let mut result = Vec::new();
    for number in 1..=ports {
        let port = format!("{prefix}_1/{slot}/{number}");
        let mut info = json!({
            "port_number": number, "port_name": port, "admin_status": "up", "name": "",
            "description": "", "linktrap": "disable", "onu_count": 0, "onu_online": 0,
            "onu_offline": 0,
        });
        if let Some(output) = send(&format!("{state} {port}"), 10) {
            let (total, online, offline) = onu_counts(&output, epon);
            info["onu_count"] = json!(total);
            info["onu_online"] = json!(online);
            info["onu_offline"] = json!(offline);
        }
        let config = send(&format!("show running-config interface {port}"), 10)
            .filter(|o| !o.contains("%Error") && o.trim().chars().count() > 20);
        if let Some(config) = config {
            apply_port_config(&mut info, &config);
        }
        let optics = send(&format!("show interface optical-module-info {port}"), 10)
            .filter(|o| !o.contains("%Error") && o.contains("Optical module"));
        if let (Some(optics), Some(map)) = (optics, info.as_object_mut()) {
            apply_optics(map, &optics, false);
        }
        result.push(info);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fixture dan jawabannya dibuat `tools/golden_chassis.py` dari kode Python.
    #[test]
    fn sama_dengan_python() {
        let cases: Value =
            serde_json::from_str(include_str!("../../tests/golden/chassis_pon.json")).unwrap();
        for case in cases.as_array().unwrap() {
            let send = |command: &str, _| {
                Some(case["outputs"][command].as_str().unwrap_or("").to_string())
            };
            let name = &case["name"];
            assert_eq!(chassis(send), case["chassis"], "chassis, kasus {name}");
            for (slot, want) in case["pon"].as_object().unwrap() {
                let got = pon_ports(slot.parse().unwrap(), send);
                assert_eq!(&Value::from(got), want, "slot {slot}, kasus {name}");
            }
        }
    }

    #[test]
    fn sambungan_putus() {
        let dead = |_: &str, _: u64| None;
        assert_eq!(chassis(dead)["cards"], json!([]));
        assert!(pon_ports(1, dead).is_empty());
    }
}
