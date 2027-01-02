//! Semua ONU lewat CLI untuk full sync (`telnet_client.py::collect_all_onus`).
//! Hanya perintah `show`. `send` sama seperti di `config`.

use super::epon::{apply_power, collect_full};
use super::zte_light::onu_index;
use crate::onu_scan::vendor;
use regex::Regex;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::LazyLock;

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("pola tetap")
}

static BASE: LazyLock<Regex> = LazyLock::new(|| re(r"gpon-onu_\d+/\d+/(\d+):(\d+)"));
static SERIAL: LazyLock<Regex> = LazyLock::new(|| re(r"SN:([A-Za-z0-9]+)"));
static NUMBER: LazyLock<Regex> = LazyLock::new(|| re(r"(\d+)"));
static MNG: LazyLock<Regex> =
    LazyLock::new(|| re(r"^pon-onu-mng gpon-onu_(\d+)/(\d+)/(\d+):(\d+)"));
// Password ikut dicocokkan agar sama dengan Python, tetapi tidak pernah diambil.
static PPPOE: LazyLock<Regex> =
    LazyLock::new(|| re(r"^pppoe\s+\d+\s+nat\s+\S+\s+user\s+(\S+)\s+password\s+\S+"));

/// Nilai "Equipment ID" yang bukan nama model.
const NOT_MODEL: [&str; 18] = [
    "",
    "n/a",
    "none",
    "unknown",
    "null",
    "-",
    "not set",
    "all",
    "czte",
    "zte",
    "huawei",
    "fiberhome",
    "alcatel-lucent",
    "eci",
    "hsgq",
    "raisecom",
    "bdcom",
    "c-data",
];
const NOT_MODEL_MORE: [&str; 2] = ["vsol", "dasan"];

/// (frame, slot, jumlah port)
type Cards = Vec<(i64, i64, i64)>;

fn cards(output: &str) -> (Cards, Cards) {
    let (mut gpon, mut epon) = (Vec::new(), Vec::new());
    for line in output.split('\n').map(str::trim) {
        let p: Vec<&str> = line.split_whitespace().collect();
        if p.len() < 6 || line.starts_with('-') {
            continue;
        }
        let number = |i: usize| p[i].parse::<i64>().ok();
        let (Some(frame), Some(_), Some(slot)) = (number(0), number(1), number(2)) else {
            continue;
        };
        // Paling banyak puluhan port per kartu; menahan keluaran rusak.
        let card = (frame, slot, number(5).unwrap_or(16).min(64));
        let kind = p[3].to_uppercase();
        if kind.starts_with("GTG") {
            gpon.push(card);
        } else if kind.starts_with("ETG") && !line.to_uppercase().contains("OFFLINE") {
            epon.push(card);
        }
    }
    (gpon, epon)
}

fn state(phase: &str) -> &'static str {
    if ["working", "logging", "active"]
        .iter()
        .any(|w| phase.contains(w))
    {
        "online"
    } else if phase.contains("dyinggasp") {
        "dyinggasp"
    } else if phase.contains("los") {
        "los"
    } else {
        "offline"
    }
}

fn states(output: &str) -> HashMap<i64, &'static str> {
    output
        .split('\n')
        .map(str::trim)
        .filter(|l| !(l.contains("---") || l.starts_with("OnuIndex") || l.starts_with("ONU")))
        .filter_map(|line| {
            let p: Vec<&str> = line.split_whitespace().collect();
            if p.len() < 4 || !p[0].contains('/') {
                return None;
            }
            let id = p[0].rsplit_once(':')?.1.parse().ok()?;
            Some((id, state(&p[3].to_lowercase())))
        })
        .collect()
}

fn apply_detail(onu: &mut Value, output: &str) {
    for line in output.split('\n').map(str::trim) {
        let value = || line.split_once(':').map_or("", |p| p.1.trim());
        let field = [
            ("Name:", "name"),
            ("Description:", "description"),
            ("Serial number:", "serial_number"),
        ]
        .into_iter()
        .find(|(label, key)| line.starts_with(label) && onu[*key] == "");
        if let Some((_, key)) = field {
            onu[key] = json!(value());
        } else if line.contains("ONU Distance:") {
            if let Some(metres) = NUMBER.captures(line).and_then(|c| c[1].parse::<i64>().ok()) {
                onu["distance"] = json!(metres);
            }
        }
    }
}

fn model(output: &str) -> Option<&str> {
    output
        .split('\n')
        .map(str::trim)
        .filter(|l| l.starts_with("Equipment ID:") || l.starts_with("Model:"))
        .filter_map(|l| Some(l.split_once(':')?.1.trim()))
        .find(|value| {
            let low = value.to_lowercase();
            !NOT_MODEL.contains(&low.as_str()) && !NOT_MODEL_MORE.contains(&low.as_str())
        })
}

/// Username PPPoE per ONU dari blok `pon-onu-mng` running-config global.
fn apply_pppoe(onus: &mut [Value], config: &str) {
    let mut current: Option<[i64; 4]> = None;
    for line in config.split('\n').map(str::trim) {
        if line.starts_with("pon-onu-mng gpon-onu_") {
            current = MNG.captures(line).and_then(|c| {
                let n = |i: usize| c[i].parse::<i64>().ok();
                Some([n(1)?, n(2)?, n(3)?, n(4)?])
            });
        } else if line == "!" || line.starts_with("interface ") || line.starts_with("pon-onu-mng ")
        {
            current = None;
        } else if let (Some(id), Some(found)) = (current, PPPOE.captures(line)) {
            let keys = ["frame", "slot", "port", "onu_id"];
            let onu = onus
                .iter_mut()
                .find(|o| keys.iter().zip(id).all(|(k, v)| o[*k] == v));
            if let Some(onu) = onu {
                onu["pppoe"] = json!(&found[1]);
            }
        }
    }
}

pub fn onus(mut send: impl FnMut(&str, u64) -> Option<String>) -> Vec<Value> {
    let Some(card_list) = send("show card", 15) else {
        return Vec::new();
    };
    let (gpon, epon) = cards(&card_list);
    let ports: Vec<(i64, i64, i64)> = gpon
        .iter()
        .flat_map(|&(frame, slot, count)| (1..=count).map(move |port| (frame, slot, port)))
        .collect();

    let mut onus = Vec::new();
    for &(frame, slot, port) in &ports {
        let command = format!("show gpon onu baseinfo gpon-olt_{frame}/{slot}/{port}");
        let Some(output) = send(&command, 15) else {
            continue;
        };
        for line in output.split('\n').map(str::trim) {
            let Some(id) = BASE.captures(line).and_then(|c| c[2].parse::<i64>().ok()) else {
                continue;
            };
            let serial = SERIAL
                .captures(line)
                .map_or("", |c| c.get(1).map_or("", |m| m.as_str()));
            onus.push(json!({
                "frame": frame, "slot": slot, "port": port, "onu_id": id,
                "onu_index": onu_index(frame, slot, port, id), "serial_number": serial,
                "name": "", "description": "", "pppoe": "", "status": "offline",
                "actual_type": "", "rx_power": null, "tx_power": null, "distance": null,
                "last_dereg_reason": "", "oper_state": 0, "reg_status": 0,
            }));
        }
    }

    for &(frame, slot, port) in &ports {
        let command = format!("show gpon onu state gpon-olt_{frame}/{slot}/{port}");
        let Some(output) = send(&command, 15) else {
            continue;
        };
        let found = states(&output);
        for onu in &mut onus {
            if onu["slot"] == slot && onu["port"] == port {
                if let Some(status) = onu["onu_id"].as_i64().and_then(|id| found.get(&id)) {
                    onu["status"] = json!(status);
                }
            }
        }
    }

    // (posisi di `onus`, nama antarmuka), paling banyak 128 ONU per port.
    let mut per_port: HashMap<String, usize> = HashMap::new();
    let targets: Vec<(usize, String)> = onus
        .iter()
        .enumerate()
        .filter_map(|(at, o)| {
            let port = format!("gpon-onu_{}/{}/{}", o["frame"], o["slot"], o["port"]);
            let count = per_port.entry(port.clone()).or_default();
            *count += 1;
            (*count <= 128).then(|| (at, format!("{port}:{}", o["onu_id"])))
        })
        .collect();

    for (at, name) in &targets {
        if let Some(output) = send(&format!("show gpon onu detail-info {name}"), 8) {
            apply_detail(&mut onus[*at], &output);
        }
    }
    for (at, name) in &targets {
        let output = send(&format!("show gpon remote-onu equip {name}"), 10)
            .filter(|o| !o.contains("%Error") && !o.contains("Invalid"));
        if let Some(value) = output.as_deref().and_then(model) {
            onus[*at]["actual_type"] = json!(value);
        }
    }
    for (at, name) in &targets {
        let output = send(&format!("show pon power attenuation {name}"), 8).filter(|o| {
            !o.contains("%Error") && !o.contains("Invalid") && !o.contains("Incomplete")
        });
        if let Some(output) = output {
            apply_power(&mut onus[*at], &output);
        }
    }
    if let Some(config) = send("show running-config", 0).filter(|c| !c.contains("%Error")) {
        apply_pppoe(&mut onus, &config);
    }

    // Model masih kosong: pakai nama vendor dari awalan serial.
    for onu in &mut onus {
        let serial = onu["serial_number"].as_str().unwrap_or("");
        if onu["actual_type"] == "" && !serial.is_empty() {
            let name = vendor(serial);
            if name != "Unknown" {
                onu["actual_type"] = json!(name);
            }
        }
    }

    if !epon.is_empty() {
        onus.extend(collect_full(&epon, &mut send));
    }
    onus
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fixture, jawaban, dan urutan perintah dibuat `tools/golden_cli.py`.
    #[test]
    fn sama_dengan_python() {
        let cases: Value =
            serde_json::from_str(include_str!("../../tests/golden/cli_onus.json")).unwrap();
        for case in cases.as_array().unwrap() {
            let mut asked = Vec::new();
            let got = onus(|command, seconds| {
                asked.push(json!([command, seconds]));
                Some(case["outputs"][command].as_str().unwrap_or("").to_string())
            });
            assert_eq!(Value::from(got), case["onus"], "kasus {}", case["name"]);
            assert_eq!(
                Value::from(asked),
                case["asked"],
                "perintah {}",
                case["name"]
            );
        }
    }

    #[test]
    fn sambungan_putus() {
        assert!(onus(|_, _| None).is_empty());
    }
}
