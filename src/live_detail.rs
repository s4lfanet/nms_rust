//! Detail ONU langsung dari OLT (GET /api/onu/<id>/live-detail), meniru
//! `collect_onu_detail` di Python. ONU EPON, redaman yang tak terbaca lewat
//! Telnet (Python mencoba SNMP), atau pembacaan gagal → `None` (Python).

use crate::{
    admin::{self, Me, Note, Reply},
    config::Config,
    onu_cli::{target, Target},
    snmp_get,
    telnet::Telnet,
};
use regex::{Captures, Regex};
use rusqlite::{params, Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

type Obj = Map<String, Value>;

fn caps<'a>(pattern: &str, text: &'a str) -> Option<Captures<'a>> {
    Regex::new(pattern).ok()?.captures(text)
}

/// `kunci : nilai`.
fn pair(line: &str) -> Option<(&str, &str)> {
    line.split_once(':').map(|(k, v)| (k.trim(), v.trim()))
}

fn good(output: &str) -> bool {
    !output.contains("Error") && !output.contains("Invalid")
}

fn related(output: &str) -> bool {
    !output.trim().is_empty() && good(output) && !output.contains("No relate")
}

/// Sambung baris konfigurasi yang terpotong lebar terminal.
pub(crate) fn join_wrapped(text: &str) -> String {
    const STARTS: [&str; 28] = [
        "vlan port ",
        "interface eth ",
        "tr069-mgmt",
        "pppoe ",
        "wan-ip ",
        "service ",
        "service-port ",
        "name ",
        "description ",
        "switchport ",
        "wifi ",
        "security-mgmt",
        "reboot",
        "restore",
        "firewall",
        "igmp",
        "pon-onu-mng ",
        "interface ",
        "!",
        "end",
        "ZXAN",
        "#",
        "ssid ctrl ",
        "ssid auth ",
        "interface wifi ",
        "wan ",
        "tcont ",
        "gemport ",
    ];
    let mut lines: Vec<String> = Vec::new();
    for line in text.split('\n') {
        let stripped = line.trim();
        match lines.last_mut() {
            Some(last)
                if !stripped.is_empty() && !STARTS.iter().any(|k| stripped.starts_with(k)) =>
            {
                last.truncate(last.trim_end().len());
                last.push_str(stripped);
            }
            _ => lines.push(line.to_string()),
        }
    }
    lines.join("\n")
}

fn detail_info(output: &str, out: &mut Obj) -> Option<()> {
    let row = Regex::new(
        r"^\s*\d+\s+(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s+(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})\s*(.*)",
    )
    .ok()?;
    let digits = Regex::new(r"\d+").ok()?;
    let signal = Regex::new(r"-?[\d.]+").ok()?;
    let (mut table, mut history) = (false, Vec::new());
    for line in output.split('\n').map(str::trim) {
        if line.contains("------") {
            table = true;
            continue;
        }
        if table {
            if let Some(found) = row.captures(line) {
                let offline = found[2].trim();
                let cause = match found[3].trim() {
                    "" => "Online",
                    cause => cause,
                };
                history.push(if offline.contains("0000-00-00") {
                    json!({"timestamp": found[1].trim(), "status": "-"})
                } else {
                    json!({"timestamp": offline, "status": cause})
                });
            }
            continue;
        }
        let Some((key, value)) = pair(line) else {
            continue;
        };
        let name = match key {
            "Name" => "name",
            "Type" => "onu_type",
            "State" => "state",
            "Admin state" => "admin_state",
            "Phase state" => "phase_state",
            "Config state" => "config_state",
            "Authentication mode" => "auth_mode",
            "Serial number" => "serial",
            "Description" => "description",
            "Online Duration" => "online_duration",
            "FEC" => "fec",
            "DBA Mode" => "dba_mode",
            "ONU Distance" => {
                let meters: i64 = match digits.find(value) {
                    Some(found) => found.as_str().parse().ok()?,
                    None => 0,
                };
                out.insert("distance_m".into(), meters.into());
                continue;
            }
            "RX Power" | "Rx Power" | "TX Power" | "Tx Power" => {
                if let Some(found) = signal.find(value) {
                    let number: f64 = found.as_str().parse().ok()?;
                    let name = if key.starts_with(['R', 'r']) {
                        "rx_power"
                    } else {
                        "tx_power"
                    };
                    out.insert(name.into(), json!(number));
                }
                continue;
            }
            _ => continue,
        };
        out.insert(name.into(), value.into());
    }
    if !history.is_empty() {
        out.insert("history_raw".into(), history.into());
    }
    Some(())
}

fn attenuation(output: &str, out: &mut Obj) -> Option<()> {
    if output.is_empty() || output.contains("Error") || output.contains("Incomplete") {
        return Some(());
    }
    let rx = Regex::new(r"Rx\s*:\s*(-?\d+\.?\d*)").ok()?;
    let tx = Regex::new(r"Tx\s*:\s*(-?\d+\.?\d*)").ok()?;
    let number = |re: &Regex, line: &str| re.captures(line)?[1].parse::<f64>().ok();
    for line in output.split('\n').map(str::trim) {
        let lower = line.to_lowercase();
        if lower.starts_with("up") {
            if let Some(value) = number(&rx, line) {
                out.insert("rx_power".into(), json!(value));
            }
            if let Some(value) = number(&tx, line) {
                out.insert("tx_power".into(), json!(value));
            }
        } else if lower.starts_with("down") {
            if let Some(value) = number(&rx, line) {
                out.insert("onu_rx_power".into(), json!(value));
            }
        }
    }
    Some(())
}

/// Nilai setelah kata kunci pada baris `service-port`.
fn service_port(line: &str) -> Obj {
    let parts: Vec<&str> = line.split_whitespace().collect();
    let mut service = Map::new();
    for pair in parts.windows(2) {
        let name = match pair[0] {
            "vport" => "vport",
            "user-vlan" => "user_vlan",
            "vlan" => "vlan",
            "gemport" => "gemport",
            _ => continue,
        };
        service.insert(name.into(), pair[1].into());
    }
    service
}

fn text<'a>(object: &'a Obj, key: &str) -> &'a str {
    object.get(key).and_then(Value::as_str).unwrap_or("")
}

#[derive(Default)]
struct Mng {
    veip: Vec<Obj>,
    tr069: Vec<Obj>,
    wifi: Vec<Obj>,
    wan_ip: BTreeMap<String, Obj>,
    pppoe: BTreeMap<String, Obj>,
    eth: BTreeMap<u64, Obj>,
    locked: BTreeSet<u64>,
    tr069_state: Obj,
    services: Vec<Value>,
}

fn object(value: Value) -> Obj {
    match value {
        Value::Object(map) => map,
        _ => Map::new(),
    }
}

fn wifi<'a>(list: &'a mut [Obj], number: &str) -> Option<&'a mut Obj> {
    list.iter_mut().find(|w| text(w, "wifi_num") == number)
}

fn new_wifi(number: &str, name: String, mode: &str, vlan: &str) -> Obj {
    object(
        json!({"wifi_num": number, "ssid_name": name, "status": "up", "mode": mode,
                  "vlan": vlan, "priority": "0"}),
    )
}

impl Mng {
    fn line(&mut self, line: &str) -> Option<()> {
        if line.starts_with("vlan port veip") {
            if let Some(m) = caps(r"^vlan port veip_(\d+)\s+mode\s+(\S+)", line) {
                let mode = capitalize(&m[2]);
                self.veip.push(object(
                    json!({"veip_id": &m[1], "status": "UP", "mode": mode,
                        "vlan": "", "priority": "0", "iana": "N/A"}),
                ));
            }
        } else if line.starts_with("vlan port eth_") {
            let pattern = r"^vlan port eth_0/(\d+)\s+mode\s+(\S+)(?:\s+vlan\s+(\S+))?";
            if let Some(m) = caps(pattern, line) {
                let mode = match &m[2] {
                    "tag" => "Access".to_string(),
                    other => capitalize(other),
                };
                let vlan = m.get(3).map_or("--", |v| v.as_str());
                self.eth.insert(
                    m[1].parse().ok()?,
                    object(json!({"gemport": &m[1], "status": "up", "mode": mode,
                        "access_vlan": vlan, "dhcp_mode": "Auto", "changes": "0"})),
                );
            }
        } else if line.starts_with("interface eth eth_0/") && line.contains("state lock") {
            if let Some(m) = caps(r"^interface eth eth_0/(\d+)\s+state\s+lock", line) {
                self.locked.insert(m[1].parse().ok()?);
            }
        } else if line.starts_with("ssid ctrl wifi_") {
            if let Some(m) = caps(r"^ssid ctrl wifi_0/(\d+)\s+name\s+(.+)", line) {
                let name = m[2].trim().to_string();
                match wifi(&mut self.wifi, &m[1]) {
                    Some(entry) => {
                        entry.insert("ssid_name".into(), name.into());
                    }
                    None => self.wifi.push(new_wifi(&m[1], name, "DHCP From Onu", "")),
                }
            }
        } else if line.starts_with("vlan port wifi_") {
            let pattern = r"^vlan port wifi_0/(\d+)\s+mode\s+(\S+)(?:\s+vlan\s+(\S+))?";
            if let Some(m) = caps(pattern, line) {
                let mode = if matches!(&m[2], "tag" | "tagged") {
                    "Access"
                } else {
                    "DHCP From Onu"
                };
                let vlan = m.get(3).map_or("", |v| v.as_str());
                match wifi(&mut self.wifi, &m[1]) {
                    Some(entry) => {
                        entry.insert("mode".into(), mode.into());
                        if !vlan.is_empty() {
                            entry.insert("vlan".into(), vlan.into());
                        }
                    }
                    None => {
                        let name = format!("Wifi {}", &m[1]);
                        self.wifi.push(new_wifi(&m[1], name, mode, vlan));
                    }
                }
            }
        } else if line.starts_with("ssid auth ") && line.contains("wifi_") {
            self.auth(line);
        } else if line.starts_with("tr069-mgmt") && line.contains("state") && !line.contains("acs")
        {
            if let Some(m) = caps(r"^tr069-mgmt\s+(\d+)\s+state\s+(\S+)", line) {
                self.tr069_state.insert(m[1].to_string(), m[2].into());
            }
        } else if line.starts_with("tr069-mgmt") && line.contains("acs") {
            let pattern = r"^tr069-mgmt\s+(\d+)\s+acs\s+(\S+)\s+validate\s+\S+\s+username\s+(\S+)\s+password\s+(.+)";
            if let Some(m) = caps(pattern, line) {
                let state = self
                    .tr069_state
                    .get(&m[1])
                    .cloned()
                    .unwrap_or_else(|| "unlock".into());
                self.tr069
                    .push(object(json!({"veip_id": &m[1], "acs_url": &m[2],
                    "username": &m[3], "password": m[4].trim(), "vlan": "untag",
                    "admin_status": state})));
            }
        } else if line.starts_with("service ") && line.contains("gemport") {
            if let Some(m) = caps(r"^service\s+(\S+)\s+gemport\s+(\d+)", line) {
                self.services
                    .push(json!({"service_number": &m[1], "gem_port": &m[2]}));
            }
        } else if line.starts_with("wan-ip ") {
            if let Some(m) = caps(r"^wan-ip\s+(\d+)\s+mode\s+(\S+)", line) {
                let mut entry = object(json!({"svc_num": &m[1], "mode": &m[2]}));
                if let Some(v) = caps(r"vlan-profile\s+(\S+)", line) {
                    entry.insert("vlan_profile".into(), v[1].into());
                }
                if let Some(v) = caps(r"host\s+(\S+)", line) {
                    entry.insert("host".into(), v[1].into());
                }
                self.wan_ip.insert(m[1].to_string(), entry);
            }
        } else if line.starts_with("pppoe ") {
            let pattern = r"^pppoe\s+(\d+)\s+nat\s+(\S+)\s+user\s+(\S+)\s+password\s+(\S+)";
            if let Some(m) = caps(pattern, line) {
                self.pppoe.insert(
                    m[1].to_string(),
                    object(json!({"host_id": &m[1], "nat": &m[2], "username": &m[3],
                        "password": &m[4]})),
                );
            }
        }
        Some(())
    }

    fn auth(&mut self, line: &str) {
        let Some(m) = caps(r"^ssid auth (\w+) wifi_0/(\d+)\s+(.*)", line) else {
            return;
        };
        let (proto, rest) = (&m[1], m[3].trim());
        let Some(entry) = wifi(&mut self.wifi, &m[2]) else {
            return;
        };
        let first = rest.split_whitespace().next().unwrap_or("");
        match first {
            "wpa2-psk" | "wpa-psk" | "wpa-wpa2-psk" => {
                entry.insert("ssid_auth_type".into(), first.into());
            }
            "no-auth" | "open" | "open-system" => {
                entry.insert("ssid_auth_type".into(), "open".into());
            }
            "encrypt" | "key" | "" => {
                if proto == "wpa" {
                    entry
                        .entry("ssid_auth_type")
                        .or_insert_with(|| "wpa2-psk".into());
                } else if proto == "wep" {
                    entry.insert("ssid_auth_type".into(), "open".into());
                }
            }
            _ => {}
        }
        let key = caps(r"^encrypt\s+\S+\s+key\s+(.+)", rest).or_else(|| caps(r"^key\s+(.+)", rest));
        if let Some(key) = key {
            entry.insert("ssid_password".into(), key[1].trim().into());
        }
    }
}

fn capitalize(word: &str) -> String {
    let mut chars = word.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().collect::<String>() + &chars.as_str().to_lowercase()
    })
}

fn veip_status(output: &str, veip: &mut Vec<Obj>) {
    if !related(output) {
        return;
    }
    let (mut admin, mut iana) = ("unlock", "N/A");
    for (key, value) in output.split('\n').map(str::trim).filter_map(pair) {
        if key == "Admin status" {
            admin = value;
        } else if key == "IANA assigned port"
            && !value.is_empty()
            && !value.eq_ignore_ascii_case("none")
        {
            iana = value;
        }
    }
    let status = if admin == "unlock" { "UP" } else { "DOWN" };
    match veip.first_mut() {
        Some(first) => {
            first.insert("status".into(), status.into());
            first.insert("iana".into(), iana.into());
        }
        None => veip.push(object(
            json!({"veip_id": "1", "status": status, "mode": "N/A",
            "vlan": "", "priority": "0", "iana": iana}),
        )),
    }
}

fn tr069_status(output: &str, entries: &mut Vec<Obj>) -> Option<()> {
    if output.trim().is_empty() || !good(output) {
        return Some(());
    }
    let mut found = Map::new();
    let vlan_re = Regex::new(r"(?i)vlan\s*:\s*(\d+)").ok()?;
    let priority_re = Regex::new(r"(?i)priority\s*:\s*(\d+)").ok()?;
    for (key, value) in output.split('\n').map(str::trim).filter_map(pair) {
        let name = match key {
            "Admin status" => "admin_status",
            "ACS" => "acs_url",
            "Username" => "username",
            "Password" => "password",
            "Tag" => {
                let lower = value.to_lowercase();
                let both = lower.contains("vlan") && lower.contains("priority");
                let pick = |re: &Regex, fallback: &str| {
                    both.then(|| re.captures(value).map(|m| m[1].to_string()))
                        .flatten()
                        .unwrap_or_else(|| fallback.to_string())
                };
                found.insert("vlan".into(), pick(&vlan_re, "untag").into());
                found.insert("priority".into(), pick(&priority_re, "0").into());
                continue;
            }
            _ => continue,
        };
        found.insert(name.into(), value.into());
    }
    let or = |key: &str, fallback: &str| match text(&found, key) {
        "" => fallback.to_string(),
        value => value.to_string(),
    };
    let present =
        |key: &str, fallback: &str| found.get(key).cloned().unwrap_or_else(|| fallback.into());
    match entries.first_mut() {
        Some(first) => {
            for (key, fallback) in [
                ("admin_status", "unlock"),
                ("vlan", "untag"),
                ("priority", "0"),
            ] {
                first.insert(key.into(), present(key, fallback));
            }
            for key in ["acs_url", "username", "password"] {
                if !text(&found, key).is_empty() {
                    first.insert(key.into(), text(&found, key).into());
                }
            }
        }
        None => entries.push(object(json!({"veip_id": "1", "acs_url": or("acs_url", ""),
            "username": or("username", ""), "password": or("password", ""),
            "vlan": or("vlan", "untag"), "priority": or("priority", "0"),
            "admin_status": or("admin_status", "unlock")}))),
    }
    Some(())
}

/// Lengkapi tiap WAN service dari tcont/gemport dan pon-onu-mng.
fn wan_services(services: &mut [Obj], interface: &str, ponmng: &str, mng: &Mng) -> Option<()> {
    let named = Regex::new(r"^tcont\s+(\d+)\s+name\s+(\S+)\s+profile\s+(\S+)").ok()?;
    let plain = Regex::new(r"^tcont\s+(\d+)\s+profile\s+(\S+)").ok()?;
    let gem = Regex::new(r"^gemport\s+(\d+)(?:\s+name\s+\S+)?\s+tcont\s+(\d+)").ok()?;
    let limit = Regex::new(r"^gemport\s+(\d+)\s+traffic-limit\s+downstream\s+(\S+)").ok()?;
    let (mut tcont, mut gem_tcont, mut down) = (BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
    for line in interface.split('\n').map(str::trim) {
        if let Some(m) = named.captures(line) {
            tcont.insert(m[1].to_string(), m[3].to_string());
        } else if let Some(m) = plain.captures(line) {
            tcont.insert(m[1].to_string(), m[2].to_string());
        } else if let Some(m) = gem.captures(line) {
            gem_tcont.insert(m[1].to_string(), m[2].to_string());
        } else if let Some(m) = limit.captures(line) {
            down.insert(m[1].to_string(), m[2].to_string());
        }
    }
    let service = Regex::new(r"^service\s+(\S+)\s+gemport\s+(\d+)(?:\s+.*?vlan\s+(\d+))?").ok()?;
    let ordered: Vec<(String, String)> = ponmng
        .split('\n')
        .filter_map(|l| {
            let m = service.captures(l.trim())?;
            let vlan = m.get(3).map_or("", |v| v.as_str());
            Some((m[1].to_string(), vlan.to_string()))
        })
        .collect();
    for (index, svc) in services.iter_mut().enumerate() {
        if svc.is_empty() {
            continue;
        }
        let number = (index + 1).to_string();
        let gem_id = ["gemport", "vport"]
            .iter()
            .map(|k| text(svc, k))
            .find(|v| !v.is_empty())
            .unwrap_or(&number)
            .to_string();
        let upload = gem_tcont
            .get(&gem_id)
            .and_then(|t| tcont.get(t))
            .map_or("-", String::as_str);
        svc.insert("upload_profile".into(), upload.into());
        let download = down.get(&gem_id).map_or("default", String::as_str);
        svc.insert("download_profile".into(), download.into());
        match ordered.get(index) {
            Some((name, vlan)) => {
                svc.insert("service_name".into(), name.as_str().into());
                if text(svc, "vlan").is_empty() && !vlan.is_empty() {
                    svc.insert("vlan".into(), vlan.as_str().into());
                }
            }
            None => {
                svc.insert("service_name".into(), format!("service{number}").into());
            }
        }
        if let Some(ip) = mng.wan_ip.get(&number) {
            let mode = format!("Wan-IP - {}", text(ip, "mode").to_uppercase());
            svc.insert("mode".into(), mode.into());
            svc.insert("wan_ip_profile".into(), text(ip, "vlan_profile").into());
            svc.insert("wan_ip_host".into(), text(ip, "host").into());
        } else if let Some(ppp) = mng.pppoe.get(&number) {
            let nat = text(ppp, "nat");
            let mode = if nat == "enable" {
                "PPPoE NAT"
            } else {
                "PPPoE"
            };
            svc.insert("mode".into(), mode.into());
            svc.insert("pppoe_username".into(), text(ppp, "username").into());
            svc.insert("pppoe_password".into(), text(ppp, "password").into());
            svc.insert("pppoe_nat".into(), nat.into());
            svc.insert("pppoe_host".into(), text(ppp, "host_id").into());
        } else {
            svc.insert("mode".into(), "Bridge / ONU Webpage".into());
        }
    }
    Some(())
}

fn usable(ip: &str) -> bool {
    !ip.is_empty() && ip != "0.0.0.0" && ip.contains('.')
}

/// IP WAN aktual per host dari `show gpon remote-onu ip-host`.
fn addresses(output: &str, services: &mut [Obj]) {
    if !related(output) {
        return;
    }
    let mut hosts: Vec<(String, String)> = Vec::new();
    let mut current = "";
    for (key, value) in output.split('\n').map(str::trim).filter_map(pair) {
        if key == "Host ID" {
            current = value;
        } else if key == "Current IP address" && !current.is_empty() && usable(value) {
            match hosts.iter_mut().find(|h| h.0 == current) {
                Some(host) => host.1 = value.to_string(),
                None => hosts.push((current.to_string(), value.to_string())),
            }
        }
    }
    let single = hosts.len() == 1;
    for (host, ip) in hosts {
        let exact = services
            .iter_mut()
            .find(|s| !s.is_empty() && text(s, "wan_ip_host") == host);
        if let Some(svc) = exact {
            svc.insert("ip".into(), ip.into());
        } else if single {
            let free = services
                .iter_mut()
                .find(|s| text(s, "mode").starts_with("Wan-IP") && text(s, "ip").is_empty());
            if let Some(svc) = free {
                svc.insert("ip".into(), ip.into());
            }
        }
    }
}

fn remote_access(output: &str) -> Vec<Value> {
    let mut list = Vec::new();
    if !related(output) {
        return list;
    }
    let mut entry = Obj::new();
    let keep = |entry: &mut Obj, list: &mut Vec<Value>| {
        if !text(entry, "acl_id").is_empty() {
            list.push(Value::Object(std::mem::take(entry)));
        }
    };
    for (key, value) in output.split('\n').map(str::trim).filter_map(pair) {
        let (name, value) = match key {
            "Service control index" => {
                keep(&mut entry, &mut list);
                entry = Obj::new();
                ("acl_id", value.to_string())
            }
            "Status" => ("state", value.to_string()),
            "Control mode" => {
                let allow = matches!(value, "permit" | "forward");
                ("mode", if allow { "forward" } else { "block" }.to_string())
            }
            "Service list" => ("service_list", value.to_string()),
            "Ingress type" => ("ingress_type", value.to_uppercase()),
            "Start source IP" => ("start_ip", value.to_string()),
            "End source IP" => ("end_ip", value.to_string()),
            _ => continue,
        };
        entry.insert(name.into(), value.into());
    }
    keep(&mut entry, &mut list);
    list
}

fn closed_port(gem: &str) -> Obj {
    object(
        json!({"gemport": gem, "status": "down", "mode": "N/A", "access_vlan": "--",
                  "dhcp_mode": "Auto", "changes": "0"}),
    )
}

fn ethernet(mng: &mut Mng, gemports: &[String], services: &[String], ponmng: &str) -> Vec<Obj> {
    let mut list = Vec::new();
    if !mng.eth.is_empty() {
        for port in &mng.locked {
            mng.eth
                .entry(*port)
                .or_insert_with(|| closed_port(&port.to_string()))
                .insert("status".into(), "down".into());
        }
        list = std::mem::take(&mut mng.eth).into_values().collect();
    }
    if list.is_empty() && !gemports.is_empty() {
        let routed: BTreeSet<String> = ponmng
            .split('\n')
            .map(str::trim)
            .filter(|l| l.starts_with("service ") && l.contains(" iphost "))
            .filter_map(|l| {
                let m = caps(r"^service\s+\S+\s+gemport\s+(\d+)\s+iphost\s+\d+", l)?;
                Some(m[1].to_string())
            })
            .collect();
        let mut vlans = BTreeMap::new();
        for line in services {
            let parts: Vec<&str> = line.split_whitespace().collect();
            let (mut vport, mut vlan) = (None, None);
            for i in 0..parts.len().saturating_sub(1) {
                if parts[i] == "vport" {
                    vport = Some(parts[i + 1]);
                } else if parts[i] == "vlan" && i > 0 && parts[i - 1] != "user-vlan" {
                    vlan = Some(parts[i + 1]);
                }
            }
            if let (Some(vport), Some(vlan)) = (vport, vlan) {
                vlans.insert(vport.to_string(), vlan.to_string());
            }
        }
        let mut seen = BTreeSet::new();
        for line in gemports {
            let Some(gem) = line.split_whitespace().nth(1) else {
                continue;
            };
            let in_range = gem.parse::<u32>().is_ok_and(|n| (1..=4).contains(&n));
            if !in_range || !seen.insert(gem) {
                continue;
            }
            let mut entry = closed_port(gem);
            if let Some(vlan) = vlans.get(gem).filter(|_| !routed.contains(gem)) {
                entry.insert("status".into(), "up".into());
                entry.insert("mode".into(), "Access".into());
                entry.insert("access_vlan".into(), vlan.as_str().into());
            }
            list.push(entry);
        }
    }
    let present: BTreeSet<String> = list.iter().map(|e| text(e, "gemport").into()).collect();
    for number in 1..=4 {
        let gem = number.to_string();
        if !present.contains(&gem) {
            list.push(closed_port(&gem));
        }
    }
    list
}

fn wifi_defaults(list: &mut Vec<Obj>) {
    let fallback = |n: &str| new_wifi(n, format!("Wifi {n}"), "DHCP From Onu", "");
    let named = list
        .iter()
        .any(|w| !text(w, "ssid_name").starts_with("Wifi "));
    if list.is_empty() {
        *list = vec![fallback("1"), fallback("2")];
    } else if !named && list.len() == 1 {
        let other = if text(&list[0], "wifi_num") == "1" {
            "2"
        } else {
            "1"
        };
        list.push(fallback(other));
    }
    list.sort_by_key(|w| text(w, "wifi_num").parse::<u64>().unwrap_or(1));
    for entry in list {
        if text(entry, "ssid_auth_type").is_empty() {
            entry.insert("ssid_auth_type".into(), "open".into());
        }
    }
}

/// Susunan untuk tombol "Show Config".
fn show_config(iface: &str, olt: (&str, &str), id: i64, interface: &str, ponmng: &str) -> String {
    let mut parts = Vec::new();
    let needle = format!("onu {id}");
    let (olt_iface, olt_config) = olt;
    if let Some(line) = olt_config
        .split('\n')
        .map(str::trim)
        .find(|l| l.contains(&needle))
    {
        parts.push(format!("interface {olt_iface}\n  {line}\n!"));
    }
    for (header, skip, body) in [
        ("interface", "interface gpon-onu", interface),
        ("pon-onu-mng", "pon-onu-mng", ponmng),
    ] {
        let lines: Vec<String> = body
            .split('\n')
            .map(str::trim)
            .filter(|l| !l.is_empty() && *l != "!" && !l.starts_with(skip))
            .map(|l| format!("  {l}"))
            .collect();
        if !lines.is_empty() {
            parts.push(format!("{header} {iface}\n{}\n!", lines.join("\n")));
        }
    }
    if parts.is_empty() {
        format!("(no running config for {iface})")
    } else {
        parts.join("\n")
    }
}

fn traffic(output: &str, out: &mut Obj) {
    let (mut input, mut sent) = (false, false);
    for line in output.split('\n').map(str::trim) {
        if line.contains("Input:") && !line.contains("Total") {
            (input, sent) = (true, false);
        } else if line.contains("Output:") {
            (input, sent) = (false, true);
        } else if let Some(rest) = line.strip_prefix("Bytes:") {
            let Some(value) = rest
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<i64>().ok())
            else {
                continue;
            };
            if input {
                out.insert("input_bytes".into(), value.into());
            } else if sent {
                out.insert("output_bytes".into(), value.into());
            }
        }
    }
}

/// Blok `pon-onu-mng <iface>` dari running-config penuh.
fn section(config: &str, iface: &str) -> String {
    let header = format!("pon-onu-mng {iface}");
    let (mut found, mut inside) = (String::new(), false);
    for line in config.split('\n') {
        let stripped = line.trim();
        if stripped == header {
            inside = true;
        } else if inside
            && (stripped.starts_with("pon-onu-mng ") || stripped == "!" || stripped == "end")
        {
            if stripped == "!" {
                found.push_str(line);
                found.push('\n');
            }
            inside = false;
            continue;
        }
        if inside {
            found.push_str(line);
            found.push('\n');
        }
    }
    found
}

/// Cadangan SNMP (community `public`) seperti Python; gagal → dibiarkan kosong.
fn signal_from_snmp(host: &str, place: &str, id: i64, out: &mut Obj) {
    let pon: Option<i64> = place.rsplit('/').next().and_then(|p| p.parse().ok());
    let Some(pon) = pon else {
        return;
    };
    let index = 268_500_992 + pon * 256;
    let read = |column: u8| {
        let oid = format!("1.3.6.1.4.1.3902.1012.3.50.12.1.1.{column}.{index}.{id}.1");
        snmp_get::integer(host, 161, "public", &oid)
    };
    let Some((onu_rx, tx, olt_rx)) = (|| Some((read(10)?, read(11)?, read(18)?)))() else {
        return;
    };
    for (key, raw) in [
        ("rx_power", olt_rx),
        ("onu_rx_power", onu_rx),
        ("tx_power", tx),
    ] {
        if raw != 0 && raw != 65535 && !out.contains_key(key) {
            let value = ((raw as f64 / 500.0 - 30.0) * 100.0).round() / 100.0;
            out.insert(key.into(), json!(value));
        }
    }
}

fn epon_state(output: &str, id: i64) -> Option<String> {
    let pattern = Regex::new(r"^epon-onu_\d+/\d+/\d+:\d+\s+(\S+)").ok()?;
    let status = output
        .split('\n')
        .map(str::trim)
        .filter(|l| l.contains(&id.to_string()))
        .find_map(|l| Some(pattern.captures(l)?[1].to_lowercase()))?;
    let has = |word: &str| status.contains(word);
    Some(if has("online") {
        "ready".into()
    } else if has("power") || has("off") {
        "offline".into()
    } else if has("los") {
        "los".into()
    } else if has("dying") {
        "dyinggasp".into()
    } else {
        status
    })
}

fn epon_traffic(output: &str, out: &mut Obj) -> Option<()> {
    if output.is_empty() || output.contains("Error") {
        return Some(());
    }
    let rate = Regex::new(r"(\d+)\s*Bps").ok()?;
    let (mut input, mut sent) = (false, false);
    for line in output.split('\n').map(str::trim) {
        let lower = line.to_lowercase();
        if lower == "input:" {
            (input, sent) = (true, false);
        } else if lower == "output:" {
            (input, sent) = (false, true);
        } else if line.starts_with("Bytes") && line.contains(':') {
            let value = line
                .split_once(':')
                .and_then(|(_, v)| v.split_whitespace().next()?.parse::<i64>().ok());
            if let Some(value) = value {
                if input {
                    out.insert("input_bytes".into(), value.into());
                } else if sent {
                    out.insert("output_bytes".into(), value.into());
                }
            }
        } else if line.contains(':') {
            let key = if lower.contains("input rate") {
                "input_rate_bps"
            } else if lower.contains("output rate") {
                "output_rate_bps"
            } else {
                continue;
            };
            if let Some(found) = rate.captures(line) {
                out.insert(key.into(), found[1].parse::<i64>().ok()?.into());
            }
        }
    }
    Some(())
}

/// ONU EPON: running-config, redaman, statistik interface, dan status.
fn collect_epon(tn: &mut Telnet, place: &str, id: i64) -> Option<Obj> {
    let iface = format!("epon-onu_{place}:{id}");
    let mut out = Obj::new();
    let command = format!("show running-config interface {iface}");
    let config = tn.command(&command, 12)?;
    out.insert("raw_config".into(), config.trim().into());
    out.insert("running_config_raw".into(), config.trim().into());

    let command = format!("show running-config interface epon-olt_{place}");
    let olt_config = tn.command(&command, 8)?;
    if !olt_config.contains("%Error") {
        let pattern = Regex::new(r"^onu\s+(\d+)\s+type\s+(\S+)\s+mac\s+(\S+)").ok()?;
        let kind = olt_config.split('\n').map(str::trim).find_map(|line| {
            let m = pattern.captures(line)?;
            (m[1].parse() == Ok(id)).then(|| m[2].to_string())
        });
        if let Some(kind) = kind {
            out.insert("onu_type".into(), kind.into());
        }
    }

    let mut services = Vec::new();
    let mut wan: Vec<Obj> = Vec::new();
    for line in config.split('\n').map(str::trim) {
        if line.starts_with("property description") {
            let raw = line.split_once("description").map_or("", |p| p.1);
            let parts: Vec<&str> = raw
                .split("$$")
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .collect();
            if let Some(name) = parts.first() {
                out.insert("name".into(), (*name).into());
            }
            if let Some(description) = parts.get(1) {
                out.insert("description".into(), (*description).into());
            }
        } else if line.starts_with("name ") && text(&out, "name").is_empty() {
            out.insert("name".into(), line[5..].trim().into());
        } else if line.starts_with("description ") && text(&out, "description").is_empty() {
            out.insert("description".into(), line[12..].trim().into());
        } else if line.starts_with("service-port ") {
            services.push(line.to_string());
            if wan.len() < 4 {
                let parts: Vec<&str> = line.split_whitespace().collect();
                let mut service = Obj::new();
                for i in 0..parts.len().saturating_sub(1) {
                    let name = match parts[i] {
                        "vport" => "vport",
                        "user-vlan" => "user_vlan",
                        "vlan" if i == 0 || parts[i - 1] != "user-vlan" => "vlan",
                        _ => continue,
                    };
                    service.insert(name.into(), parts[i + 1].into());
                }
                wan.push(service);
            }
        }
    }
    wan.resize_with(4, Obj::new);

    let command = format!("show pon power attenuation {iface}");
    attenuation(&tn.command(&command, 10)?, &mut out)?;
    epon_traffic(
        &tn.command(&format!("show interface {iface}"), 10)?,
        &mut out,
    )?;
    if let Some(state) = epon_state(&tn.command("show epon onu state", 15)?, id) {
        out.insert("state".into(), state.into());
    }
    let _ = tn.write("exit");

    let numbered: Obj = wan
        .into_iter()
        .enumerate()
        .map(|(i, s)| (format!("service{}", i + 1), Value::Object(s)))
        .collect();
    out.insert("services".into(), services.into());
    out.insert("wan_services".into(), numbered.into());
    for key in [
        "tcont_profiles",
        "gemports",
        "wifi_entries",
        "eth_entries",
        "veip_entries",
        "tr069_entries",
        "remote_access",
    ] {
        out.insert(key.into(), json!([]));
    }
    Some(out)
}

fn collect(tn: &mut Telnet, host: &str, place: &str, id: i64) -> Option<Obj> {
    let iface = format!("gpon-onu_{place}:{id}");
    let olt_iface = format!("gpon-olt_{place}");
    let mut out = Obj::new();
    detail_info(
        &tn.command(&format!("show gpon onu detail-info {iface}"), 15)?,
        &mut out,
    )?;

    let equip = tn.command(&format!("show gpon remote-onu equip {iface}"), 10)?;
    if good(&equip) {
        for (key, value) in equip.split('\n').map(str::trim).filter_map(pair) {
            let name = match key {
                "Equipment ID" => "actual_type",
                "Vendor ID" => "vendor_id",
                "Model" => "model",
                _ => continue,
            };
            out.insert(name.into(), value.into());
        }
    }

    let missing = |out: &Obj| !out.contains_key("rx_power") || !out.contains_key("onu_rx_power");
    if missing(&out) {
        let output = tn.command(&format!("show pon power attenuation {iface}"), 10)?;
        attenuation(&output, &mut out)?;
    }
    if missing(&out) {
        signal_from_snmp(host, place, id, &mut out);
    }

    let command = format!("show running-config interface {iface}");
    let interface = join_wrapped(&tn.command(&command, 15)?);
    let command = format!("show running-config pon-onu-mng {iface}");
    let mut ponmng = tn.command(&command, 15)?;
    if ponmng.contains("%Error") || ponmng.contains("Invalid") {
        ponmng = section(&tn.long_command("show running-config")?, &iface);
    }
    out.insert("ponmng_config_raw".into(), ponmng.trim().into());

    let mut services = Vec::new();
    let (mut lines, mut tconts, mut gemports) = (Vec::new(), Vec::new(), Vec::new());
    for line in interface.split('\n').map(str::trim) {
        if line.starts_with("service-port ") {
            lines.push(line.to_string());
            if services.len() < 4 {
                services.push(service_port(line));
            }
        } else if line.starts_with("tcont ") {
            tconts.push(line.to_string());
        } else if line.starts_with("gemport ") {
            gemports.push(line.to_string());
        }
    }
    services.resize_with(4, Obj::new);

    let mut mng = Mng::default();
    for line in join_wrapped(&ponmng).split('\n').map(str::trim) {
        if line.is_empty() || line.starts_with('!') || line.starts_with("pon-onu-mng") {
            continue;
        }
        mng.line(line)?;
    }
    let remote = |tn: &mut Telnet, what: &str, seconds| {
        tn.command(&format!("show gpon remote-onu {what} {iface}"), seconds)
    };
    veip_status(&remote(tn, "veip", 10)?, &mut mng.veip);
    tr069_status(&remote(tn, "tr069", 10)?, &mut mng.tr069)?;
    wan_services(&mut services, &interface, &ponmng, &mng)?;
    addresses(&remote(tn, "ip-host", 15)?, &mut services);
    if services.iter().all(|s| text(s, "ip").is_empty()) {
        let output = remote(tn, "ip-host", 15)?;
        if !output.trim().is_empty() && !output.contains("Error") {
            let found = output
                .split('\n')
                .map(str::trim)
                .filter_map(pair)
                .find(|(k, v)| *k == "Current IP address" && usable(v));
            if let Some((_, ip)) = found {
                let free = services
                    .iter_mut()
                    .find(|s| !text(s, "vlan").is_empty() && text(s, "ip").is_empty());
                if let Some(svc) = free {
                    svc.insert("ip".into(), ip.into());
                }
            }
        }
    }
    let access = remote_access(&remote(tn, "security-mgmt", 10)?);
    let eth = ethernet(&mut mng, &gemports, &lines, &ponmng);
    wifi_defaults(&mut mng.wifi);

    let command = format!("show running-config interface {olt_iface}");
    let olt_config = tn.command(&command, 10)?;
    let full = show_config(&iface, (&olt_iface, &olt_config), id, &interface, &ponmng);
    traffic(
        &tn.command(&format!("show interface {iface}"), 10)?,
        &mut out,
    );
    let _ = tn.write("exit");

    let numbered: Obj = services
        .into_iter()
        .enumerate()
        .map(|(i, s)| (format!("service{}", i + 1), Value::Object(s)))
        .collect();
    out.insert("running_config_raw".into(), full.into());
    out.insert("services".into(), lines.into());
    out.insert("tcont_profiles".into(), tconts.into());
    out.insert("gemports".into(), gemports.into());
    out.insert("wan_services".into(), numbered.into());
    out.insert("veip_entries".into(), mng.veip.into());
    out.insert("tr069_entries".into(), mng.tr069.into());
    out.insert("wifi_entries".into(), mng.wifi.into());
    out.insert("eth_entries".into(), eth.into());
    out.insert("remote_access".into(), access.into());
    if !mng.tr069_state.is_empty() {
        out.insert("_tr069_state".into(), mng.tr069_state.into());
    }
    if !mng.services.is_empty() {
        out.insert("ponmng_services".into(), mng.services.into());
    }
    Some(out)
}

/// Model yang sebenarnya cuma nama vendor atau kosong.
const BAD_MODELS: [&str; 18] = [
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

/// Gabungkan SSID hasil baca dengan yang tersimpan (sandi tidak ikut terbaca).
fn wifi_config(stored: &str, entries: &[Value]) -> Option<String> {
    let mut known: Vec<(i64, Obj)> = Vec::new();
    if let Ok(previous) = serde_json::from_str::<Value>(stored) {
        for ssid in previous["ssids"].as_array().into_iter().flatten() {
            let entry = ssid.as_object()?.clone();
            let number = match entry.get("ssid_num") {
                Some(Value::String(s)) => s.parse().ok()?,
                Some(value) => value.as_i64()?,
                None => 0,
            };
            match known.iter_mut().find(|k| k.0 == number) {
                Some(found) => found.1 = entry,
                None => known.push((number, entry)),
            }
        }
    }
    let mut ssids = Vec::new();
    let mut seen = BTreeSet::new();
    for entry in entries.iter().filter_map(Value::as_object) {
        let number: i64 = text(entry, "wifi_num").parse().ok()?;
        seen.insert(number);
        let read = text(entry, "ssid_password");
        let password = if read.is_empty() || read == "--" {
            known
                .iter()
                .find(|k| k.0 == number)
                .and_then(|k| k.1.get("ssid_password").cloned())
                .unwrap_or_else(|| "".into())
        } else {
            read.into()
        };
        ssids.push(json!({
            "ssid_num": number,
            "ssid_name": text(entry, "ssid_name"),
            "ssid_auth_type": text(entry, "ssid_auth_type"),
            "ssid_password": password,
            "wifi_mode": text(entry, "mode"),
            "wifi_status": text(entry, "status"),
            "vlan": text(entry, "vlan"),
        }));
    }
    ssids.extend(
        known
            .into_iter()
            .filter(|k| !seen.contains(&k.0))
            .map(|k| Value::Object(k.1)),
    );
    Some(json!({ "ssids": ssids }).to_string())
}

fn save(conn: &Connection, onu: i64, detail: &Obj) -> Sql<()> {
    let tx = conn.unchecked_transaction()?;
    let number = |key: &str| detail.get(key).and_then(Value::as_f64);
    for column in ["rx_power", "onu_rx_power", "tx_power"] {
        if let Some(value) = number(column) {
            tx.execute(
                &format!("UPDATE onus SET {column} = ?1 WHERE id = ?2"),
                params![value, onu],
            )?;
        }
    }
    let kind = text(detail, "onu_type");
    if !kind.is_empty() {
        tx.execute(
            "UPDATE onus SET onu_type = ?1 WHERE id = ?2 AND COALESCE(onu_type, '') = ''",
            params![kind, onu],
        )?;
    }
    let model = ["actual_type", "model"]
        .iter()
        .map(|k| text(detail, k))
        .find(|v| !v.is_empty())
        .unwrap_or("")
        .trim();
    let lower = model.to_lowercase();
    if !BAD_MODELS.contains(&lower.as_str()) && !matches!(lower.as_str(), "vsol" | "dasan") {
        let short: String = model.chars().take(100).collect();
        tx.execute(
            "UPDATE onus SET actual_type = ?1 WHERE id = ?2",
            params![short, onu],
        )?;
    }
    save_wifi(&tx, onu, detail)?;
    tx.commit()
}

fn save_wifi(tx: &Connection, onu: i64, detail: &Obj) -> Sql<()> {
    let found = detail.get("wifi_entries").and_then(Value::as_array);
    if let Some(entries) = found.filter(|e| !e.is_empty()) {
        let stored: Option<String> = tx
            .query_row("SELECT wifi_config FROM onus WHERE id = ?1", [onu], |r| {
                r.get(0)
            })
            .optional()?
            .flatten();
        if let Some(config) = wifi_config(&stored.unwrap_or_default(), entries) {
            tx.execute(
                "UPDATE onus SET wifi_config = ?1 WHERE id = ?2",
                params![config, onu],
            )?;
        }
    }
    Ok(())
}

/// Ganti nilai kunci password/psk/secret dengan `***`.
fn mask(value: &mut Value) {
    match value {
        Value::Object(map) => {
            for (key, item) in map.iter_mut() {
                let key = key.to_lowercase();
                let secret = ["pass", "psk", "secret", "wpakey", "wpa_key"]
                    .iter()
                    .any(|k| key.contains(k));
                if secret && item.as_str().is_some_and(|s| !s.is_empty()) {
                    *item = "***".into();
                } else {
                    mask(item);
                }
            }
        }
        Value::Array(list) => list.iter_mut().for_each(mask),
        _ => {}
    }
}

/// Baca detail satu ONU; gating Telnet/vendor atau pembacaan gagal → `None`.
fn fetch(conn: &Connection, cfg: &Config, onu: i64) -> Sql<Option<Obj>> {
    if !cfg.telnet {
        return Ok(None);
    }
    let Some(Target {
        host,
        port,
        user,
        password,
        place,
        id,
        epon,
    }) = target(conn, cfg, onu)?
    else {
        return Ok(None);
    };
    if user.is_empty() {
        return Ok(None);
    }
    Ok(
        Telnet::login(&host, port, &user, &password).and_then(|mut tn| {
            if epon {
                collect_epon(&mut tn, &place, id)
            } else {
                collect(&mut tn, &host, &place, id)
            }
        }),
    )
}

pub fn page(conn: &Connection, cfg: &Config, onu: i64, secrets: bool) -> Sql<Option<Value>> {
    let Some(detail) = fetch(conn, cfg, onu)? else {
        return Ok(None);
    };
    save(conn, onu, &detail)?;
    let history = detail
        .get("history_raw")
        .cloned()
        .unwrap_or_else(|| json!([]));
    let mut detail = Value::Object(detail);
    if !secrets {
        mask(&mut detail);
    }
    let wan = detail["wan_services"].to_string();
    Ok(Some(json!({
        "success": true,
        "live_detail": detail,
        "live_detail_error": null,
        "history": history,
        "wan_services_json": wan,
    })))
}

/// Tombol refresh status, resync config, dan aksi `resync`.
#[derive(Clone, Copy, PartialEq)]
pub enum Sync {
    Refresh,
    Config,
    Action,
}

fn store(conn: &Connection, onu: i64, detail: &Obj, sync: Sync) -> Sql<()> {
    let tx = conn.unchecked_transaction()?;
    let set = |column: &str, value: &dyn rusqlite::ToSql| {
        tx.execute(
            &format!("UPDATE onus SET {column} = ?1 WHERE id = ?2"),
            params![value, onu],
        )
    };
    if sync != Sync::Refresh {
        for column in ["name", "description"] {
            if !text(detail, column).is_empty() {
                tx.execute(
                    &format!(
                        "UPDATE onus SET {column} = ?1 WHERE id = ?2 AND COALESCE({column}, '') = ''"
                    ),
                    params![text(detail, column), onu],
                )?;
            }
        }
        if !text(detail, "serial").is_empty() {
            set("serial_number", &text(detail, "serial"))?;
        }
    }
    if let Some(meters) = detail.get("distance_m").and_then(Value::as_i64) {
        set("distance", &meters)?;
    }
    let state = text(detail, "state").to_lowercase();
    let status = match state.as_str() {
        "" => None,
        "ready" => Some("online"),
        "online" => Some("online"),
        "offline" | "los" | "dyinggasp" => Some(state.as_str()),
        other => (sync != Sync::Refresh).then_some(other),
    };
    if let Some(status) = status {
        set("status", &status)?;
    }
    if sync != Sync::Config {
        for column in ["rx_power", "onu_rx_power", "tx_power"] {
            if let Some(value) = detail.get(column).and_then(Value::as_f64) {
                set(column, &value)?;
            }
        }
    } else {
        save_wifi(&tx, onu, detail)?;
    }
    tx.commit()
}

pub fn sync(
    conn: &Connection,
    cfg: &Config,
    me: &Me,
    onu: i64,
    sync: Sync,
    target: (&str, &str, &str),
) -> Sql<Option<Reply>> {
    let permission = match sync {
        Sync::Refresh => "view_onus",
        Sync::Config => "configure_onu",
        Sync::Action => "",
    };
    if !permission.is_empty() && !me.has(permission) {
        return Ok(None);
    }
    let Some(detail) = fetch(conn, cfg, onu)? else {
        return Ok(None);
    };
    store(conn, onu, &detail, sync)?;
    let message = "Config resynced from OLT";
    Ok(match sync {
        Sync::Refresh => {
            let mut data = Value::Object(detail);
            // Python mengirim sandi apa adanya; di sini disamarkan.
            if !me.has("configure_onu") {
                mask(&mut data);
            }
            admin::ok(json!({"success": true, "data": data}))
        }
        Sync::Config => admin::ok(json!({"success": true, "message": message})),
        Sync::Action => {
            let (label, name, serial) = target;
            admin::saved(
                json!({"success": true, "message": message}),
                Note {
                    action: "onu_resync",
                    category: "onu",
                    detail: format!("resync on {name} ({serial}) — {message}"),
                    target: label.into(),
                },
            )
        }
    })
}
