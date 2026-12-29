//! Tombol "Get Status" ONU (POST /api/onu/<id>/get-status). Hanya perintah `show`,
//! lalu nilai redaman disimpan. Bila CLI tidak memberi nilai lengkap (Python
//! melengkapinya lewat SNMP) → `None`, belum ada yang diubah.

use crate::{
    admin::{self, Me, Reply},
    config::Config,
    onu_cli::{target, Target},
    telnet::Telnet,
};
use regex::Regex;
use rusqlite::{params, Connection, Result as Sql};
use serde_json::{json, Map, Value};

type Fields = Map<String, Value>;

#[derive(Default)]
struct Optical {
    up: Fields,
    down: Fields,
}

fn attenuation(output: &str) -> Option<Optical> {
    let rx = Regex::new(r"Rx\s*:\s*(-?\d+\.?\d*)").ok()?;
    let tx = Regex::new(r"Tx\s*:\s*(-?\d+\.?\d*)").ok()?;
    let db = Regex::new(r"(-?\d+\.?\d*)\s*\(dB\)").ok()?;
    let mut found = Optical::default();
    if output.is_empty() || output.contains("Error") || output.contains("Incomplete") {
        return Some(found);
    }
    for line in output.split('\n').map(str::trim) {
        let lower = line.to_lowercase();
        if lower.contains("---") || lower.starts_with("olt") || lower.contains("attenuation") {
            continue;
        }
        let up = lower.starts_with("up");
        if !up && !lower.starts_with("down") {
            continue;
        }
        let value = |pattern: &Regex| {
            let m = pattern.captures(line)?;
            Some(format!("{:.3} dBm", m[1].parse::<f64>().ok()?))
        };
        let (side, names) = if up {
            (&mut found.up, ["olt_rx", "onu_tx"])
        } else {
            (&mut found.down, ["onu_rx", "olt_tx"])
        };
        if let Some(v) = value(&rx) {
            side.insert("rx".into(), json!(v));
            side.insert(names[0].into(), json!(v));
        }
        if let Some(v) = value(&tx) {
            side.insert("tx".into(), json!(v));
            side.insert(names[1].into(), json!(v));
        }
        if let Some(m) = db.captures_iter(line).last() {
            let v: f64 = m[1].parse().ok()?;
            side.insert("attenuation".into(), json!(format!("{v:.3} dB")));
        }
    }
    Some(found)
}

fn number(side: &Fields, key: &str) -> Option<f64> {
    let text = side.get(key)?.as_str()?;
    text.split_whitespace().next()?.parse().ok()
}

fn pair(line: &str) -> Option<(&str, &str)> {
    line.split_once(':').map(|(k, v)| (k.trim(), v.trim()))
}

fn detail(output: &str) -> Option<(Fields, Vec<Value>)> {
    let row = Regex::new(
        r"^\s*\d+\s+(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s*(.*)",
    )
    .ok()?;
    let (mut info, mut history, mut table) = (Fields::new(), Vec::new(), false);
    for line in output.split('\n').map(str::trim) {
        if line.contains("------") {
            table = true;
        } else if table {
            if let Some(m) = row.captures(line) {
                history.push(json!({
                    "authpass_time": m[1].trim(), "offline_time": m[2].trim(), "cause": m[3].trim(),
                }));
            }
        } else if let Some((key, value)) = pair(line) {
            info.insert(key.into(), json!(value));
        }
    }
    Some((info, history))
}

fn module(output: &str) -> Fields {
    let mut found = Fields::new();
    if output.is_empty() || output.contains("Error") || output.contains("Incomplete") {
        return found;
    }
    for (key, value) in output.split('\n').filter_map(|l| pair(l.trim())) {
        let key = key.to_lowercase();
        let has = |text: &str| key.contains(text);
        let name = if has("temperature") {
            "temperature"
        } else if has("voltage") || has("supply") {
            "voltage"
        } else if has("bias") || has("current") {
            "bias_current"
        } else if has("txpower") || has("tx power") {
            "tx_power"
        } else if has("rxpower") || has("rx power") || has("rxoptical") {
            "rx_power"
        } else if has("wavelength") {
            "wavelength"
        } else if has("vendor") {
            "vendor"
        } else if has("type") && has("module") {
            "module_type"
        } else {
            continue;
        };
        found.insert(name.into(), json!(value));
    }
    found
}

fn macs(output: &str) -> Option<Vec<Value>> {
    let mac = Regex::new(r"^[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}$").ok()?;
    if ["Error", "Invalid", "Incomplete"]
        .iter()
        .any(|w| output.contains(w))
    {
        return Some(Vec::new());
    }
    Some(
        output
            .split('\n')
            .filter_map(|line| {
                let parts: Vec<&str> = line.split_whitespace().collect();
                let lower = line.trim().to_lowercase();
                let data = parts.len() >= 4
                    && !lower.contains("---")
                    && !lower.starts_with("total")
                    && mac.is_match(&parts[0].to_lowercase());
                data.then(|| {
                    json!({
                        "mac": parts[0], "vlan": parts[1], "type": parts[2], "port": parts[3],
                        "vport": parts.get(4).copied().unwrap_or(""),
                    })
                })
            })
            .collect(),
    )
}

/// name/description dari running-config EPON.
fn epon_info(config: &str) -> Fields {
    let mut info = Fields::new();
    for line in config.split('\n').map(str::trim) {
        if line.starts_with("property description") {
            let raw = line.split_once("description").map_or("", |p| p.1).trim();
            let parts: Vec<&str> = raw
                .split("$$")
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .collect();
            for (key, value) in ["Name", "Description"].iter().zip(parts) {
                info.insert((*key).into(), json!(value));
            }
        } else if line.starts_with("name ") {
            info.insert(
                "Name".into(),
                json!(line.split_once(' ').map_or("", |p| p.1)),
            );
        }
    }
    info
}

fn read(tn: &mut Telnet, t: &Target) -> Option<(Value, Optical)> {
    let kind = if t.epon { "epon-onu" } else { "gpon-onu" };
    let iface = format!("{kind}_{}:{}", t.place, t.id);
    let power = format!("show pon power attenuation {iface}");
    let (info, history, optical, module_info, table) = if t.epon {
        let config = tn.command(&format!("show running-config interface {iface}"), 12)?;
        let optical = attenuation(&tn.command(&power, 10)?)?;
        (
            epon_info(&config),
            Vec::new(),
            optical,
            Fields::new(),
            Vec::new(),
        )
    } else {
        let raw = tn.command(&format!("show gpon onu detail-info {iface}"), 15)?;
        let (info, history) = detail(&raw)?;
        let optical = attenuation(&tn.command(&power, 10)?)?;
        // Ada nilai yang kosong: Python mengisinya lewat SNMP.
        let up = ["rx", "attenuation"]
            .iter()
            .all(|k| optical.up.contains_key(*k));
        let down = ["tx", "rx", "attenuation"]
            .iter()
            .all(|k| optical.down.contains_key(*k));
        if !(up && down) {
            return None;
        }
        let found = module(&tn.command(&format!("show gpon remote-onu interface {iface}"), 10)?);
        let table = macs(&tn.command(&format!("show mac gpon-onu {iface}"), 10)?)?;
        (info, history, optical, found, table)
    };
    let mut values = json!({"up": optical.up, "down": optical.down});
    if !module_info.is_empty() {
        values["onu_module"] = Value::Object(module_info);
    }
    let status = json!({
        "interface": info, "optical": values, "history": history, "macs": table,
    });
    Some((status, optical))
}

pub fn get_status(conn: &Connection, cfg: &Config, me: &Me, onu: i64) -> Sql<Option<Reply>> {
    // Tanpa izin konfigurasi, Python yang menyamarkan kata sandi.
    if !cfg.telnet || !me.has("view_onus") || !me.has("configure_onu") {
        return Ok(None);
    }
    let Some(t) = target(conn, cfg, onu)? else {
        return Ok(None);
    };
    let done = Telnet::login(&t.host, t.port, &t.user, &t.password).and_then(|mut tn| {
        let found = read(&mut tn, &t)?;
        let _ = tn.write("exit");
        Some(found)
    });
    let Some((status, optical)) = done else {
        return Ok(None);
    };
    conn.execute(
        "UPDATE onus SET rx_power = COALESCE(?1, rx_power),
             onu_rx_power = COALESCE(?2, onu_rx_power), tx_power = COALESCE(?3, tx_power)
         WHERE id = ?4",
        params![
            number(&optical.up, "olt_rx"),
            number(&optical.down, "onu_rx"),
            number(&optical.up, "onu_tx"),
            onu
        ],
    )?;
    Ok(admin::ok(json!({"success": true, "status": status})))
}
