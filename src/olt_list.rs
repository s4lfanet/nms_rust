//! Daftar yang dibaca dari OLT: tipe ONU, VLAN, dan port PON beserta modul SFP.
//! Hasil kosong atau pembacaan gagal → `None`, agar Python memakai cadangan
//! SNMP/database miliknya.

use crate::onu_cli::Cli;
use regex::Regex;
use rusqlite::{Connection, Result as Sql};
use serde_json::{json, Map, Value};
use std::collections::HashMap;

/// (nama, jenis PON) dari `show onu-type`, menurut urutan OLT.
pub(crate) fn types_in_order(output: &str) -> Vec<(String, String)> {
    let mut found = Vec::new();
    let mut current: Option<(String, String)> = None;
    for line in output.split('\n').map(str::trim) {
        if line.is_empty() {
            found.extend(current.take());
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        match (key.trim(), current.as_mut()) {
            ("ONU type name", _) => {
                found.extend(current.take());
                current = Some((value.trim().to_string(), String::new()));
            }
            ("PON type", Some(entry)) => entry.1 = value.trim().to_string(),
            _ => {}
        }
    }
    found.extend(current);
    found.retain(|(name, _)| !name.is_empty());
    found
}

fn parse_types(output: &str) -> Vec<(String, String)> {
    let mut found = types_in_order(output);
    found.sort_by(|a, b| a.0.cmp(&b.0));
    found
}

/// `names` untuk `/api/onu-types` (hanya nama).
pub fn onu_types(cli: &Cli, names: bool) -> Option<Value> {
    let mut tn = cli.login()?;
    let types = parse_types(&tn.long_command("show onu-type")?);
    let _ = tn.write("exit");
    if types.is_empty() {
        return None;
    }
    Some(if names {
        let list: Vec<&str> = types.iter().map(|t| t.0.as_str()).collect();
        json!({"success": true, "types": list})
    } else {
        let list: Vec<Value> = types
            .iter()
            .map(|(name, pon)| json!({"type_name": name, "pon_type": pon}))
            .collect();
        json!({"success": true, "types": list, "source": "cli"})
    })
}

fn summary_ids(output: &str) -> Vec<u32> {
    let mut ids = Vec::new();
    for line in output.split('\n').map(str::trim) {
        let packed = line.replace(' ', "");
        let numeric = !packed.is_empty() && packed.bytes().all(|b| b.is_ascii_digit());
        if !line.contains(',') && !numeric {
            continue;
        }
        for part in packed.split(',') {
            if let Ok(id) = part.parse::<u32>() {
                ids.push(id);
            } else if let Some((low, high)) = part.split_once('-') {
                if let (Ok(low), Ok(high)) = (low.parse::<u32>(), high.parse::<u32>()) {
                    ids.extend(low..=high.min(4094));
                }
            }
        }
    }
    ids
}

fn parse_vlans(summary: &str, config: &str) -> Vec<Value> {
    let mut ids = summary_ids(summary);
    ids.sort_unstable();
    let mut names = HashMap::new();
    let mut routed = Vec::new();
    let mut profiles: Vec<(&str, u32)> = Vec::new();
    let (mut database, mut current) = (false, None::<u32>);
    for line in config.split('\n').map(str::trim) {
        if line == "vlan database" {
            database = true;
            continue;
        }
        if database {
            let declared = line.strip_prefix("vlan ");
            if declared.is_some() && line.contains(',') {
                continue;
            }
            if let Some(id) = declared.and_then(|d| d.parse().ok()) {
                current = Some(id);
            } else if let (Some(name), Some(id)) =
                (line.strip_prefix("name "), current.filter(|id| *id != 0))
            {
                names.insert(id, name.trim().to_string());
            } else if !line.is_empty()
                && !line.starts_with("name")
                && !line.starts_with("vlan")
                && !line.starts_with('!')
            {
                database = false;
                current = None;
            }
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        if line.starts_with("interface vlan ") {
            routed.extend(words.last().and_then(|w| w.parse::<u32>().ok()));
        }
        if line.starts_with("onu profile vlan ") && words.len() >= 8 {
            let vlan = words
                .windows(2)
                .rev()
                .find(|w| w[0] == "cvlan")
                .and_then(|w| w[1].parse().ok());
            profiles.extend(vlan.map(|v| (words[3], v)));
        }
    }
    ids.iter()
        .map(|id| {
            let name = names
                .get(id)
                .cloned()
                .unwrap_or_else(|| format!("VLAN-{id}"));
            let using: Vec<&str> = profiles
                .iter()
                .filter(|p| p.1 == *id)
                .map(|p| p.0)
                .collect();
            let kind = if routed.contains(id) {
                "L3 (SVI)"
            } else {
                "L2"
            };
            json!({"vlan_id": id, "name": name, "vlan_name": name,
                "vlan_type": kind, "onu_profiles": using.join(", ")})
        })
        .collect()
}

pub fn vlans(cli: &Cli) -> Option<Value> {
    let mut tn = cli.login()?;
    let summary = tn.command("show vlan summary", 20)?;
    let config = tn.long_command("show running-config")?;
    let _ = tn.write("exit");
    let list = parse_vlans(&summary, &config);
    (!list.is_empty()).then(|| json!({"success": true, "vlans": list, "source": "telnet"}))
}

/// Nilai modul SFP dari `show interface optical-module-info`.
fn module(output: &str) -> Option<Map<String, Value>> {
    let pairs = Regex::new(r"(\S+(?:-\S+)*)\s*:\s*(.+?)(?:\s{2,}|\s*$)").ok()?;
    let unit = Regex::new(r"\s*\([^)]*\)\s*").ok()?;
    let mut found = Map::new();
    if output.contains("%Error") || !output.contains("Optical module") {
        return Some(found);
    }
    for line in output.split('\n').map(str::trim) {
        for pair in pairs.captures_iter(line) {
            let key = pair[1].trim().to_lowercase();
            let value = unit.replace_all(pair[2].trim(), "").trim().to_string();
            if value.is_empty() || value == "N/A" {
                continue;
            }
            let limit = key.contains("upper") || key.contains("lower");
            let field = [
                ("vendor-name", "vendor", false),
                ("vendor-pn", "type", false),
                ("vendor-sn", "serial", false),
                ("wavelength", "wavelength", false),
                ("connector", "connector", false),
                ("trans-distance", "distance", false),
                ("rxpower", "rx_power", true),
                ("txpower", "tx_power", true),
                ("txbias", "bias_current", false),
                ("temperature", "temperature", true),
                ("supply-vol", "voltage", false),
            ]
            .iter()
            .find(|(mark, _, plain)| key.contains(mark) && !(*plain && limit));
            if let Some((_, name, _)) = field {
                found.insert(name.to_string(), Value::String(value));
            }
        }
    }
    Some(found)
}

/// (total, online, offline) dari `show gpon|epon onu state`.
fn counts(output: &str, epon: bool) -> Option<(i64, i64, i64)> {
    let pattern = if epon {
        r"^epon-onu_\d+/\d+/\d+:\d+$"
    } else {
        r"^\d+/\d+/\d+:\d+$"
    };
    let index = Regex::new(pattern).ok()?;
    let (mut total, mut online) = (0, 0);
    for line in output.split('\n') {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 || !index.is_match(parts[0]) {
            continue;
        }
        total += 1;
        let (column, word) = if epon { (1, "online") } else { (3, "working") };
        if parts[column].to_lowercase().contains(word) {
            online += 1;
        }
    }
    Some((total, online, total - online))
}

/// (jumlah port, kartu EPON) untuk slot dari `show card`.
fn card(output: &str, slot: i64) -> (i64, bool) {
    let (mut ports, mut epon) = (16, false);
    for line in output.split('\n') {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 6 || parts[2].parse::<i64>() != Ok(slot) {
            continue;
        }
        ports = parts[5].parse().unwrap_or(ports);
        epon |= parts[3].to_uppercase().starts_with("ETG");
    }
    (ports, epon)
}

/// Pengaturan port PON dari running-config-nya.
fn settings(output: &str, port: &mut Map<String, Value>) {
    if output.contains("%Error") || output.trim().chars().count() <= 20 {
        return;
    }
    for line in output.split('\n').map(str::trim) {
        let value = line.split_once(' ').map_or("", |(_, rest)| rest);
        let (key, value) = match line {
            "shutdown" => ("admin_status", "down"),
            "no shutdown" => ("admin_status", "up"),
            _ if line.starts_with("name ") && !line.starts_with("name onu") => ("name", value),
            _ if line.starts_with("description ") => ("description", value),
            _ if line.starts_with("linktrap enable") => ("linktrap", "enable"),
            _ if line.starts_with("linktrap disable") => ("linktrap", "disable"),
            _ => continue,
        };
        port.insert(key.into(), Value::from(value));
    }
}

/// GET /api/olt/<id>/pon-stats/<slot>: jumlah ONU, konfigurasi, dan SFP per port.
pub fn pon_stats(cli: &Cli, slot: i64) -> Option<Value> {
    let mut tn = cli.login()?;
    let (count, epon) = card(&tn.command("show card", 10)?, slot);
    if count > 64 {
        return None;
    }
    let (prefix, tech) = if epon {
        ("epon-olt", "epon")
    } else {
        ("gpon-olt", "gpon")
    };
    let mut ports = Vec::new();
    for number in 1..=count {
        let name = format!("{prefix}_1/{slot}/{number}");
        let state = tn.command(&format!("show {tech} onu state {name}"), 10)?;
        let (total, online, offline) = counts(&state, epon)?;
        let entry = json!({"port_number": number, "port_name": name, "admin_status": "up",
            "name": "", "description": "", "linktrap": "disable",
            "onu_count": total, "onu_online": online, "onu_offline": offline});
        let Value::Object(mut port) = entry else {
            return None;
        };
        let config = tn.command(&format!("show running-config interface {name}"), 10)?;
        settings(&config, &mut port);
        let optical = tn.command(&format!("show interface optical-module-info {name}"), 10)?;
        for (field, value) in module(&optical)? {
            port.insert(format!("sfp_{field}"), value);
        }
        ports.push(Value::Object(port));
    }
    let _ = tn.write("exit");
    Some(json!({"success": true, "ports": ports}))
}

pub fn pon_ports(conn: &Connection, cli: &Cli, olt: i64) -> Sql<Option<Value>> {
    let mut ports: Vec<Map<String, Value>> = Vec::new();
    let mut query = conn.prepare(
        "SELECT id, port_number, port_name, admin_status, name, description, linktrap,
                onu_count, onu_online, onu_offline
         FROM olt_pon_ports WHERE olt_id = ?1 ORDER BY port_number",
    )?;
    let mut rows = query.query([olt])?;
    while let Some(row) = rows.next()? {
        let text = |i| row.get::<_, Option<String>>(i);
        let number = |i| row.get::<_, Option<i64>>(i);
        let entry = json!({"id": number(0)?, "port_number": number(1)?, "port_name": text(2)?,
            "admin_status": text(3)?, "name": text(4)?, "description": text(5)?,
            "linktrap": text(6)?, "onu_count": number(7)?, "onu_online": number(8)?,
            "onu_offline": number(9)?, "card_type": "", "is_placeholder": false});
        let Value::Object(entry) = entry else {
            return Ok(None);
        };
        ports.push(entry);
    }
    // Port kosong pada kartu layanan yang belum punya baris di database.
    let mut cards = conn.prepare(
        "SELECT card_type, slot, total_ports FROM olt_cards WHERE olt_id = ?1
         ORDER BY slot, id",
    )?;
    let mut rows = cards.query([olt])?;
    let mut extra: Vec<(Map<String, Value>, String)> = Vec::new();
    while let Some(row) = rows.next()? {
        let card: String = row.get::<_, Option<String>>(0)?.unwrap_or_default();
        let upper = card.to_uppercase();
        let prefix = if upper.starts_with("GTG") || upper.starts_with("GTC") {
            "gpon-olt"
        } else if upper.starts_with("ETG") {
            "epon-olt"
        } else {
            continue;
        };
        let Some(slot) = row.get::<_, Option<i64>>(1)? else {
            return Ok(None);
        };
        let total = row
            .get::<_, Option<i64>>(2)?
            .filter(|t| *t != 0)
            .unwrap_or(16);
        for number in 1..=total.min(64) {
            let name = format!("{prefix}_1/{slot}/{number}");
            if ports.iter().any(|p| p["port_name"] == name.as_str()) {
                continue;
            }
            let entry = json!({"id": null, "port_number": number, "port_name": name,
                "admin_status": "up", "name": "", "description": "", "linktrap": "disable",
                "onu_count": 0, "onu_online": 0, "onu_offline": 0, "card_type": card,
                "card_slot": slot, "is_placeholder": true});
            let Value::Object(entry) = entry else {
                return Ok(None);
            };
            extra.push((entry, name));
        }
    }
    let read = move || {
        let mut tn = cli.login()?;
        for port in &mut ports {
            let name = port["port_name"].as_str()?.to_string();
            if name.chars().any(char::is_control) {
                return None;
            }
            let command = format!("show interface optical-module-info {name}");
            port.extend(module(&tn.command(&command, 10)?)?);
        }
        for (port, name) in &mut extra {
            let command = format!("show interface optical-module-info {name}");
            port.extend(module(&tn.command(&command, 10)?)?);
            let epon = name.starts_with("epon-olt");
            let kind = if epon { "epon" } else { "gpon" };
            let output = tn.command(&format!("show {kind} onu state {name}"), 10)?;
            let (total, online, offline) = counts(&output, epon)?;
            port.insert("onu_count".into(), total.into());
            port.insert("onu_online".into(), online.into());
            port.insert("onu_offline".into(), offline.into());
        }
        let _ = tn.write("exit");
        ports.extend(extra.into_iter().map(|(port, _)| port));
        Some(json!({"success": true, "ports": ports}))
    };
    Ok(read())
}
