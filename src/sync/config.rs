//! Parser konfigurasi OLT untuk full sync (`telnet_client.py`: `collect_vlans`,
//! `collect_onu_types`, `collect_speed_profiles`, `collect_wan_ip_profiles`).
//! Hanya perintah `show`.
//!
//! `send(perintah, batas_detik)`; batas 0 berarti keluaran panjang yang dibaca
//! sampai sambungan diam. `None` = sambungan putus.

use regex::Regex;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

const RUNNING: &str = "show running-config";
const PROFILE_VLAN: &str = "onu profile vlan ";

fn digits(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())
}

/// Nilai sesudah kata kunci; kemunculan terakhir menang.
fn after<'a>(parts: &[&'a str], key: &str) -> &'a str {
    parts
        .windows(2)
        .filter(|w| w[0] == key)
        .map(|w| w[1])
        .next_back()
        .unwrap_or("")
}

fn vlan_ids(summary: &str) -> Vec<i64> {
    let mut ids = Vec::new();
    for line in summary.split('\n') {
        let line = line.trim();
        let packed = line.replace(' ', "");
        if !(line.contains(',') || digits(&packed)) {
            continue;
        }
        for part in packed.split(',').map(str::trim) {
            if digits(part) {
                ids.extend(part.parse::<i64>().ok());
            } else if let Some((low, high)) = part.split_once('-') {
                if let (Ok(low), Ok(high)) = (low.trim().parse::<i64>(), high.trim().parse()) {
                    // VLAN paling banyak 4096; batas ini menahan keluaran rusak.
                    ids.extend((low..=high).take(8192));
                }
            }
        }
    }
    ids
}

pub fn vlans(mut send: impl FnMut(&str, u64) -> Option<String>) -> Vec<Value> {
    let Some(summary) = send("show vlan summary", 20) else {
        return Vec::new();
    };
    let mut ids = vlan_ids(&summary);
    ids.sort_unstable();
    let Some(config) = send(RUNNING, 0) else {
        return Vec::new();
    };
    let mut names: HashMap<i64, &str> = HashMap::new();
    let mut routed = HashSet::new();
    let mut profiles: Vec<(&str, i64)> = Vec::new();
    let (mut inside, mut current) = (false, 0);
    for line in config.split('\n') {
        let line = line.trim();
        if line == "vlan database" {
            inside = true;
            continue;
        }
        if inside {
            let single = line.strip_prefix("vlan ");
            if single.is_some() && line.contains(',') {
                continue;
            } else if let Some(id) = single.filter(|v| digits(v)) {
                current = id.parse().unwrap_or(0);
            } else if line.starts_with("name ") && current != 0 {
                if let Some((_, name)) = line.split_once(' ') {
                    names.insert(current, name.trim());
                }
            } else if !line.is_empty()
                && !line.starts_with("name")
                && !line.starts_with("vlan")
                && !line.starts_with('!')
            {
                inside = false;
                current = 0;
            }
        }
        if line.starts_with("interface vlan ") {
            routed.extend(
                line.split_whitespace()
                    .last()
                    .and_then(|v| v.parse::<i64>().ok()),
            );
        }
        if line.starts_with(PROFILE_VLAN) {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 8 {
                if let Ok(id) = after(&parts, "cvlan").parse() {
                    profiles.push((parts[3], id));
                }
            }
        }
    }
    ids.into_iter()
        .map(|id| {
            let name = names
                .get(&id)
                .map_or_else(|| format!("VLAN-{id}"), |n| (*n).to_string());
            let used: Vec<&str> = profiles.iter().filter(|p| p.1 == id).map(|p| p.0).collect();
            json!({
                "vlan_id": id, "name": name, "vlan_name": name,
                "vlan_type": if routed.contains(&id) { "L3 (SVI)" } else { "L2" },
                "onu_profiles": used.join(", "),
            })
        })
        .collect()
}

pub fn onu_types(mut send: impl FnMut(&str, u64) -> Option<String>) -> Vec<Value> {
    let Some(output) = send("show onu-type", 30) else {
        return Vec::new();
    };
    let named = |v: &Value| v["type_name"].as_str().is_some_and(|n| !n.is_empty());
    let mut out = Vec::new();
    let mut current = json!({});
    for line in output.split('\n') {
        let line = line.trim();
        if line.is_empty() {
            if named(&current) {
                out.push(std::mem::replace(&mut current, json!({})));
            }
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        let number = value.parse::<i64>().unwrap_or(0);
        match key.trim() {
            "ONU type name" => {
                if named(&current) {
                    out.push(current.clone());
                }
                current = json!({
                    "type_name": value, "pon_type": "", "description": "", "max_tcont": 0,
                    "max_gem": 0, "max_switch": 0, "max_ip_host": 0, "max_veip": 0,
                });
            }
            "PON type" => current["pon_type"] = json!(value),
            "Description" => current["description"] = json!(value),
            "Max T-CONT" => current["max_tcont"] = json!(number),
            "Max GEM port" => current["max_gem"] = json!(number),
            "Max switch per slot" => current["max_switch"] = json!(number),
            "Max IP host" => current["max_ip_host"] = json!(number),
            "Max VEIP" => {
                let first: String = value
                    .chars()
                    .skip_while(|c| !c.is_ascii_digit())
                    .take_while(char::is_ascii_digit)
                    .collect();
                current["max_veip"] = json!(first.parse::<i64>().unwrap_or(0));
            }
            _ => {}
        }
    }
    if named(&current) {
        out.push(current);
    }
    out
}

/// Baris data tiap blok `Profile name :x`, tanpa baris judul.
fn profile_rows<'a>(output: &'a str, headers: &[&str]) -> Vec<(&'a str, Vec<&'a str>)> {
    let mut name = "";
    let mut rows = Vec::new();
    for line in output.split('\n').map(str::trim) {
        if line.is_empty() {
            continue;
        }
        if line.to_lowercase().starts_with("profile name") {
            name = line.split_once(':').map_or("", |p| p.1.trim());
            continue;
        }
        let upper = line.to_uppercase();
        if headers.iter().any(|h| upper.contains(h)) || name.is_empty() {
            continue;
        }
        rows.push((name, line.split_whitespace().collect()));
    }
    rows
}

pub fn speed_profiles(mut send: impl FnMut(&str, u64) -> Option<String>) -> Value {
    let (mut tcont, mut traffic) = (Vec::new(), Vec::new());
    if let Some(output) = send("show gpon profile tcont", 20) {
        let headers = ["TYPE", "FBW", "ABW", "MBW", "PRIORITY", "WEIGHT", "---"];
        for (name, p) in profile_rows(&output, &headers) {
            if p.len() >= 4 {
                tcont.push(json!({
                    "name": name, "type": p[0], "fixed_bandwidth": p[1],
                    "assured_bandwidth": p[2], "max_bandwidth": p[3],
                }));
            }
        }
        if let Some(output) = send("show gpon profile traffic", 20) {
            for (name, p) in profile_rows(&output, &["SIR", "PIR", "CBS", "PBS", "---"]) {
                if p.len() >= 2 {
                    traffic.push(json!({ "name": name, "sir": p[0], "pir": p[1] }));
                }
            }
        }
    }
    json!({ "tcont": tcont, "traffic": traffic })
}

/// Firmware tanpa `show gpon profile wan-ip`: ambil profil VLAN ONU.
fn wan_from_config(config: &str) -> Vec<Value> {
    config
        .split('\n')
        .map(str::trim)
        .filter(|l| l.starts_with(PROFILE_VLAN))
        .filter_map(|line| {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 7 {
                return None;
            }
            let tagged = |key: &str, label: &str| match after(&parts, key) {
                "" => "-".to_string(),
                value => format!("{label}:{value}"),
            };
            Some(json!({
                "name": parts[3], "ip_address": "dhcp", "netmask": "-", "gateway": "-",
                "dns1": tagged("cvlan", "cvlan"), "dns2": tagged("pri", "pri"),
            }))
        })
        .collect()
}

pub fn wan_ip_profiles(mut send: impl FnMut(&str, u64) -> Option<String>) -> Vec<Value> {
    let Some(output) = send("show gpon profile wan-ip", 20) else {
        return Vec::new();
    };
    if output.contains("%Error") || output.contains("%Code") {
        return send(RUNNING, 0).map_or_else(Vec::new, |c| wan_from_config(&c));
    }
    let Ok(skip) = Regex::new("IP Address|Netmask|Gateway|DNS") else {
        return Vec::new();
    };
    let mut name = "";
    let mut out = Vec::new();
    for line in output.split('\n').map(str::trim) {
        if line.is_empty() || line.contains("---") || line.starts_with("Total") {
            continue;
        }
        if line.to_lowercase().starts_with("profile name") {
            name = line.split_once(':').map_or("", |p| p.1.trim());
            continue;
        }
        if skip.is_match(line) || name.is_empty() {
            continue;
        }
        let p: Vec<&str> = line.split_whitespace().collect();
        let at = |i: usize| p.get(i).copied().unwrap_or("");
        if at(0).contains('.') || at(0) == "-" {
            out.push(json!({
                "name": name, "ip_address": at(0), "netmask": at(1), "gateway": at(2),
                "dns1": at(3), "dns2": at(4),
            }));
            name = "";
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fixture dan jawabannya dibuat `tools/golden_config.py` dari kode Python.
    #[test]
    fn sama_dengan_python() {
        let cases: Value =
            serde_json::from_str(include_str!("../../tests/golden/olt_config.json")).unwrap();
        for case in cases.as_array().unwrap() {
            let send = |command: &str, _| {
                Some(case["outputs"][command].as_str().unwrap_or("").to_string())
            };
            let got = json!({
                "vlans": vlans(send),
                "onu_types": onu_types(send),
                "speed": speed_profiles(send),
                "wan": wan_ip_profiles(send),
            });
            for (key, value) in got.as_object().unwrap() {
                assert_eq!(value, &case["want"][key], "{key}, kasus {}", case["name"]);
            }
        }
    }

    #[test]
    fn sambungan_putus() {
        let dead = |_: &str, _: u64| None;
        assert!(vlans(dead).is_empty() && onu_types(dead).is_empty());
        assert!(wan_ip_profiles(dead).is_empty());
        assert_eq!(speed_profiles(dead), json!({ "tcont": [], "traffic": [] }));
    }
}
