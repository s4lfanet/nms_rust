//! GET /api/onu/<id>/tr069: parameter modem dari GenieACS untuk panel ViewOnu.
//! Nilai yang tidak bisa ditiru persis → `None` (Python).

use super::{mapped, nbi, query, Nbi, Server};
use crate::config::Config;
use axum::http::StatusCode;
use regex::Regex;
use rusqlite::{Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;

const IGD: &str = "InternetGatewayDevice";

fn truthy(value: &Value) -> bool {
    !super::blank(value)
}

/// `str(value)`; pecahan dan struktur tidak ditiru.
fn py(value: &Value) -> Option<String> {
    match value {
        Value::Null => Some("None".into()),
        Value::Bool(b) => Some(if *b { "True" } else { "False" }.into()),
        Value::Number(n) if n.is_i64() || n.is_u64() => Some(n.to_string()),
        Value::String(s) => Some(s.clone()),
        _ => None,
    }
}

/// `str(value or '')`
fn or_empty(value: Option<&Value>) -> Option<String> {
    match value {
        Some(v) if truthy(v) => py(v),
        _ => Some(String::new()),
    }
}

fn node<'a>(tree: &'a Value, path: &str) -> Option<&'a Value> {
    let mut at = tree;
    for part in path.split('.') {
        at = at.as_object()?.get(part)?;
    }
    Some(at)
}

/// `_param`: `_value` sebuah node, atau nilainya sendiri.
fn param<'a>(tree: &'a Value, path: &str) -> Option<&'a Value> {
    match node(tree, path)? {
        Value::Object(o) => o.get("_value"),
        other => Some(other),
    }
    .filter(|v| !v.is_null())
}

fn object<'a>(tree: &'a Value, path: &str) -> Option<&'a Map<String, Value>> {
    node(tree, path)?.as_object()
}

fn digits(key: &str) -> Option<u64> {
    (!key.is_empty() && key.len() <= 9 && key.bytes().all(|b| b.is_ascii_digit()))
        .then(|| key.parse().ok())
        .flatten()
}

fn numbered(map: Option<&Map<String, Value>>) -> impl Iterator<Item = (u64, &str, &Value)> {
    map.into_iter()
        .flatten()
        .filter(|(_, v)| v.is_object())
        .filter_map(|(k, v)| Some((digits(k)?, k.as_str(), v)))
}

fn collect<'a>(tree: &'a Value, path: &str, out: &mut Vec<(String, &'a Value)>) {
    let Some(map) = tree.as_object() else {
        return;
    };
    if let Some(value) = map.get("_value") {
        out.push((path.into(), value));
        return;
    }
    for (key, child) in map {
        if !key.starts_with('_') && child.is_object() {
            let next = if path.is_empty() {
                key.clone()
            } else {
                format!("{path}.{key}")
            };
            collect(child, &next, out);
        }
    }
}

fn dbm(value: &Value) -> Option<f64> {
    let x = match value {
        Value::Number(n) => n.as_f64()?,
        Value::Bool(b) => f64::from(u8::from(*b)),
        Value::String(s) => s.trim().parse().ok()?,
        _ => return None,
    };
    [1.0, 10.0, 100.0, 1000.0]
        .iter()
        .map(|d| x / d)
        .find(|y| (-50.0..=10.0).contains(y))
        .and_then(|y| format!("{y:.2}").parse().ok())
}

fn optical(leaves: &[(String, &Value)]) -> Option<f64> {
    const ENDINGS: [&str; 5] = [
        "RXPower",
        "RxPower",
        "RXOpticalPower",
        "RxOpticalPower",
        "OpticalSignalLevel",
    ];
    leaves
        .iter()
        .filter(|(p, _)| {
            ENDINGS.iter().any(|e| p.ends_with(e))
                && (p.contains("WANDevice")
                    || p.contains("Optical")
                    || p.to_uppercase().contains("PON"))
        })
        .find_map(|(_, v)| dbm(v))
}

fn count_hosts(map: Option<&Map<String, Value>>) -> Option<usize> {
    let all: Vec<&Value> = numbered(map).map(|(_, _, v)| v).collect();
    if !all.iter().any(|h| h.get("Active").is_some()) {
        return Some(all.len());
    }
    let mut active = 0;
    for host in all {
        let text = param(host, "Active")
            .map_or(Some("None".into()), py)?
            .to_lowercase();
        active += usize::from(text == "true" || text == "1");
    }
    Some(active)
}

fn hosts(map: Option<&Map<String, Value>>, tr181: bool) -> Option<Vec<Value>> {
    static WIFI: OnceLock<Regex> = OnceLock::new();
    let wifi = WIFI.get_or_init(|| Regex::new(r"(?i)wi-?fi|wlan|802\.11").expect("pola tetap"));
    let mut found: Vec<(u64, &str, &Value)> = numbered(map).collect();
    found.sort_by_key(|h| h.0);
    let mut out = Vec::new();
    for (_, _, host) in found.into_iter().take(30) {
        let first = if tr181 {
            "Layer1Interface"
        } else {
            "InterfaceType"
        };
        let iface = param(host, first)
            .filter(|v| truthy(v))
            .or_else(|| param(host, "Layer2Interface"));
        let iface = or_empty(iface)?;
        let active = match param(host, "Active") {
            None => Value::Null,
            Some(v) => {
                let text = py(v)?.to_lowercase();
                json!(text == "true" || text == "1")
            }
        };
        let mac = if tr181 { "PhysAddress" } else { "MACAddress" };
        let via = if wifi.is_match(&iface) {
            "wifi"
        } else if iface.is_empty() {
            ""
        } else {
            "lan"
        };
        out.push(json!({"name": or_empty(param(host, "HostName"))?,
            "ip": or_empty(param(host, "IPAddress"))?, "mac": or_empty(param(host, mac))?,
            "via": via, "active": active}));
    }
    Some(out)
}

fn first_ssid(list: &[Value], band: &str) -> Value {
    list.iter()
        .find(|s| s["band"] == band)
        .map_or_else(|| json!(""), |s| s["ssid"].clone())
}

/// Vendor dan model dari `_id` (OUI-ProductClass-…) bila parameternya kosong.
fn identity(device: &str, doc: &Value, root: &str) -> Option<(String, String)> {
    let parts: Vec<&str> = device.split('-').collect();
    let pick = |name: &str, fallback: Option<&&str>| match param(
        doc,
        &format!("{root}.DeviceInfo.{name}"),
    )
    .filter(|v| truthy(v))
    {
        Some(v) => py(v),
        None => Some(fallback.map_or(String::new(), |s| (*s).to_string())),
    };
    Some((
        pick("ModelName", parts.get(1))?,
        pick("Manufacturer", parts.first())?,
    ))
}

fn tr098(device: &str, doc: &Value) -> Option<Value> {
    let (model, vendor) = identity(device, doc, IGD)?;
    let info = |name: &str| or_empty(param(doc, &format!("{IGD}.DeviceInfo.{name}")));
    let mut leaves = Vec::new();
    collect(doc, "", &mut leaves);
    let first = |pattern: &str| -> Option<String> {
        let pattern = Regex::new(pattern).ok()?;
        leaves
            .iter()
            .find(|(p, v)| pattern.is_match(p) && !v.is_null() && v.as_str() != Some(""))
            .map_or(Some(String::new()), |(_, v)| py(v))
    };
    let mut wan_ip = first(r"WANIPConnection\.\d+\.ExternalIPAddress$")?;
    if wan_ip.is_empty() {
        wan_ip = first(r"WANPPPConnection\.\d+\.ExternalIPAddress$")?;
    }
    let pppoe = first(r"WANPPPConnection\.\d+\.Username$")?;
    let connection = Regex::new(r"(WAN(?:PPP|IP)Connection)\.(\d+)\.(\w+)$").ok()?;
    let mut connections: BTreeMap<String, (u64, bool, HashMap<String, &Value>)> = BTreeMap::new();
    for (path, value) in &leaves {
        let Some(found) = connection.captures(path) else {
            continue;
        };
        let (kind, index, leaf) = (&found[1], &found[2], &found[3]);
        connections
            .entry(format!("{kind}.{index}"))
            .or_insert((digits(index)?, kind.contains("PPP"), HashMap::new()))
            .2
            .insert(leaf.to_lowercase(), value);
    }
    let mut wan = Vec::new();
    for (key, (index, ppp, fields)) in &connections {
        let get = |name: &str| or_empty(fields.get(name).copied());
        wan.push(
            json!({"key": key, "index": index, "type": if *ppp { "pppoe" } else { "ip" },
            "username": get("username")?, "ip": get("externalipaddress")?,
            "status": get("connectionstatus")?,
            "enabled": fields.get("enable").map(|v| truthy(v)),
            "service": get("servicelist")?}),
        );
    }
    let wlan = object(doc, &format!("{IGD}.LANDevice.1.WLANConfiguration"));
    let mut radios: Vec<(u64, &str, &Value)> = numbered(wlan).collect();
    radios.sort_by(|a, b| a.1.cmp(b.1));
    let mut ssids = Vec::new();
    for (index, _, radio) in radios {
        let Some(ssid) = param(radio, "SSID").filter(|v| truthy(v)) else {
            continue;
        };
        let active = param(radio, "Enable").is_some_and(truthy)
            && param(radio, "SSIDAdvertisementEnabled").is_some_and(truthy);
        ssids.push(
            json!({"ssid": py(ssid)?, "band": if index > 1 { "5g" } else { "2.4g" },
            "active": active, "index": index, "channel": param(radio, "Channel")}),
        );
    }
    let inform = doc
        .get("_lastInform")
        .filter(|v| truthy(v))
        .or_else(|| param(doc, "LastInform"));
    let host_map = object(doc, &format!("{IGD}.LANDevice.1.Hosts.Host"));
    Some(json!({
        "_id": device,
        "last_inform": or_empty(inform)?,
        "software_version": info("SoftwareVersion")?,
        "hardware_version": info("HardwareVersion")?,
        "uptime": info("UpTime")?,
        "model": model, "vendor": vendor,
        "wifi_clients": count_hosts(host_map)?,
        "wan_ip": wan_ip, "pppoe_username": pppoe,
        "ssid_24g": first_ssid(&ssids, "2.4g"), "ssid_5g": first_ssid(&ssids, "5g"),
        "ssids": ssids, "wan_conns": wan,
        "data_model": "tr098",
        "optical_rx_dbm": optical(&leaves),
        "hosts": hosts(host_map, false)?,
    }))
}

fn tr181(device: &str, doc: &Value) -> Option<Value> {
    let (model, vendor) = identity(device, doc, "Device")?;
    let info = |name: &str| or_empty(param(doc, &format!("Device.DeviceInfo.{name}")));
    let mut ppp: Vec<(u64, &str, &Value)> = numbered(object(doc, "Device.PPP.Interface")).collect();
    ppp.sort_by(|a, b| a.1.cmp(b.1));
    let mut wan = Vec::new();
    for (index, key, c) in ppp {
        wan.push(
            json!({"key": format!("PPP.Interface.{key}"), "index": index, "type": "pppoe",
            "username": or_empty(param(c, "Username"))?,
            "ip": or_empty(param(c, "IPCP.LocalIPAddress"))?,
            "status": or_empty(param(c, "ConnectionStatus"))?,
            "enabled": param(c, "Enable").map(truthy), "service": ""}),
        );
    }
    let word = |list: &[Value], name: &str| {
        list.iter()
            .filter_map(|w| w[name].as_str())
            .find(|s| !s.is_empty())
            .unwrap_or("")
            .to_string()
    };
    let mut wan_ip = word(&wan, "ip");
    if wan_ip.is_empty() {
        'interfaces: for c in object(doc, "Device.IP.Interface").into_iter().flatten() {
            for address in object(c.1, "IPv4Address").into_iter().flatten() {
                if !address.1.is_object() {
                    continue;
                }
                let ip = or_empty(param(address.1, "IPAddress"))?;
                let local = ["127.", "192.168.", "169.254."];
                if !ip.is_empty() && !local.iter().any(|p| ip.starts_with(p)) {
                    wan_ip = ip;
                    break 'interfaces;
                }
            }
        }
    }
    let mut radios: HashMap<u64, (&str, Option<&Value>)> = HashMap::new();
    let mut by_key: HashMap<&str, u64> = HashMap::new();
    for (index, key, r) in numbered(object(doc, "Device.WiFi.Radio")) {
        let band = or_empty(param(r, "OperatingFrequencyBand"))?;
        let band = if band.contains('5') { "5g" } else { "2.4g" };
        radios.insert(index, (band, param(r, "Channel")));
        by_key.insert(key, index);
    }
    let mut advertised: HashMap<&str, bool> = HashMap::new();
    for (_, key, a) in numbered(object(doc, "Device.WiFi.AccessPoint")) {
        advertised.insert(key, param(a, "SSIDAdvertisementEnabled").is_none_or(truthy));
    }
    let layer = Regex::new(r"Radio\.(\d+)").ok()?;
    let mut list: Vec<(u64, &str, &Value)> = numbered(object(doc, "Device.WiFi.SSID")).collect();
    list.sort_by_key(|s| s.0);
    let mut ssids = Vec::new();
    for (index, key, c) in list {
        let Some(ssid) = param(c, "SSID").filter(|v| truthy(v)) else {
            continue;
        };
        let lower = or_empty(param(c, "LowerLayers"))?;
        let radio = layer.captures(&lower).map(|m| {
            by_key
                .get(m.get(1).map_or("", |g| g.as_str()))
                .and_then(|i| radios.get(i))
        });
        let (band, channel) = match radio {
            Some(found) => (found.map_or("2.4g", |r| r.0), found.and_then(|r| r.1)),
            None => (if index == 1 { "2.4g" } else { "5g" }, None),
        };
        let active =
            param(c, "Enable").is_some_and(truthy) && advertised.get(key).copied().unwrap_or(true);
        ssids.push(
            json!({"ssid": py(ssid)?, "band": band, "index": index, "active": active,
            "channel": channel}),
        );
    }
    let mut leaves = Vec::new();
    collect(doc, "", &mut leaves);
    let host_map = object(doc, "Device.Hosts.Host");
    Some(json!({
        "_id": device,
        "last_inform": or_empty(doc.get("_lastInform"))?,
        "software_version": info("SoftwareVersion")?,
        "hardware_version": info("HardwareVersion")?,
        "uptime": info("UpTime")?,
        "model": model, "vendor": vendor,
        "wifi_clients": count_hosts(host_map)?,
        "wan_ip": wan_ip,
        "pppoe_username": word(&wan, "username"),
        "ssid_24g": first_ssid(&ssids, "2.4g"), "ssid_5g": first_ssid(&ssids, "5g"),
        "ssids": ssids, "wan_conns": wan,
        "data_model": "tr181",
        "optical_rx_dbm": optical(&leaves),
        "hosts": hosts(host_map, true)?,
    }))
}

fn parse(device: &str, doc: &Value) -> Option<Value> {
    if doc.get("Device").is_some() && doc.get(IGD).is_none() {
        tr181(device, doc)
    } else {
        tr098(device, doc)
    }
}

/// `fetch_faults(device_id, limit=20)`
fn faults(server: &Nbi, device: &str) -> Option<Vec<Value>> {
    let target = format!(
        "/faults?limit=20&query={}",
        query(&json!({"device": device}))
    );
    let (200, Some(Value::Array(rows))) = server.get(&target)? else {
        return None;
    };
    let mut out = Vec::new();
    for fault in &rows {
        let fault = fault.as_object()?;
        let field = |name: &str| fault.get(name).cloned();
        let mut message = field("message").filter(truthy);
        if message.is_none() {
            if let Some(detail) = fault.get("detail").and_then(Value::as_object) {
                message = detail
                    .get("faultString")
                    .filter(|v| truthy(v))
                    .or_else(|| detail.get("message").filter(|v| truthy(v)))
                    .cloned();
            }
        }
        let message: String = or_empty(message.as_ref())?.chars().take(300).collect();
        let text = |name: &str| fault.get(name).map_or(Some(String::new()), py);
        out.push(json!({
            "_id": field("_id").unwrap_or_else(|| json!("")),
            "device": field("device").unwrap_or_else(|| json!("")),
            "channel": field("channel").unwrap_or_else(|| json!("")),
            "code": text("code")?, "message": message,
            "retries": field("retries").unwrap_or_else(|| json!(0)),
            "timestamp": text("timestamp")?,
        }));
    }
    Some(out)
}

pub fn detail(conn: &Connection, cfg: &Config, onu: i64) -> Sql<Option<(StatusCode, Value)>> {
    let known = conn
        .query_row("SELECT 1 FROM onus WHERE id = ?1", [onu], |_| Ok(()))
        .optional()?;
    if known.is_none() {
        return Ok(Some((
            StatusCode::NOT_FOUND,
            json!({"success": false, "message": "ONU not found"}),
        )));
    }
    let Some(device) = mapped(conn, onu)? else {
        return Ok(Some((
            StatusCode::OK,
            json!({"success": true, "connected": false, "params": null}),
        )));
    };
    let (method, pinned, synced): (Option<String>, Option<bool>, Option<String>) = conn.query_row(
        "SELECT match_method, pinned, last_synced_at FROM genieacs_device_map
         WHERE onu_id = ?1 ORDER BY id LIMIT 1",
        [onu],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let (server, params) = match nbi(conn, cfg)? {
        Server::Unsupported => return Ok(None),
        Server::Empty => (None, Value::Null),
        Server::Ready(server) if !device.is_empty() => {
            let target = format!("/devices?query={}", query(&json!({"_id": device})));
            // Gagal bertanya: Python yang mencoba (hanya membaca).
            let Some((200, Some(Value::Array(rows)))) = server.get(&target) else {
                return Ok(None);
            };
            let params = match rows.first() {
                None => Value::Null,
                Some(doc) => match parse(&device, doc) {
                    Some(params) => params,
                    None => return Ok(None),
                },
            };
            (Some(server), params)
        }
        Server::Ready(server) => (Some(server), Value::Null),
    };
    let connected = !params.is_null();
    let faults = match server {
        Some(server) if connected => match faults(&server, &device) {
            Some(faults) => faults,
            None => return Ok(None),
        },
        _ => Vec::new(),
    };
    let synced = synced.filter(|s| !s.is_empty()).map(|s| {
        let s = s.replacen(' ', "T", 1);
        format!("{}+00:00", s.strip_suffix(".000000").unwrap_or(&s))
    });
    Ok(Some((
        StatusCode::OK,
        json!({"success": true, "connected": connected, "match_method": method,
            "pinned": pinned, "last_synced": synced, "params": params, "faults": faults}),
    )))
}
