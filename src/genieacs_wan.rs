//! Tambah WAN dan bind VLAN lewat GenieACS (`genieacs_client.add_wan` dan
//! `bind_wan_vlan`). Setelah ada yang terkirim, tidak pernah jatuh ke Python.

use super::{is_tr181, query, Nbi, Sent, QUEUED, TR181_UNSUPPORTED};
use regex::Regex;
use serde_json::{json, Map, Value};

const WAN: &str = "InternetGatewayDevice.WANDevice.1.WANConnectionDevice";

/// Hasil: (berhasil, pesan atau nomor instance, isi log tanpa `ok=`).
pub(super) type Outcome = (bool, String, String);

fn leaves(node: &Value, path: &str, out: &mut Vec<String>) {
    let Some(map) = node.as_object() else {
        return;
    };
    if map.contains_key("_value") {
        out.push(path.to_string());
        return;
    }
    for (key, child) in map {
        if !key.starts_with('_') && child.is_object() {
            let next = if path.is_empty() {
                key.clone()
            } else {
                format!("{path}.{key}")
            };
            leaves(child, &next, out);
        }
    }
}

/// Daftar leaf dokumen perangkat; `None` bila tidak terbaca, `Some(None)` bila
/// perangkatnya tidak ada.
fn document(server: &Nbi, device: &str) -> Option<Option<Vec<String>>> {
    let target = format!("/devices?query={}", query(&json!({"_id": device})));
    let Some((_, Some(Value::Array(found)))) = server.get(&target) else {
        return None;
    };
    Some(found.first().map(|doc| {
        let mut paths = Vec::new();
        leaves(doc, "", &mut paths);
        paths
    }))
}

/// (objek induk, nama parameter VLAN) yang dipakai perangkat ini.
fn vlan_param(paths: &[String]) -> Option<(String, String)> {
    let pattern = Regex::new(
        r"(?i)(WAN(?:ConnectionDevice|PPPConnection|IPConnection))\.\d+\.([\w-]*VLAN(?:ID)?(?:Mark)?)$",
    )
    .ok()?;
    paths
        .iter()
        .find_map(|p| pattern.captures(p))
        .map(|m| (m[1].to_string(), m[2].to_string()))
}

/// str() Python untuk teks atau bilangan bulat.
fn plain(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => n.as_i64().map(|n| n.to_string()),
        _ => None,
    }
}

fn optional<'a>(data: &'a Map<String, Value>, key: &str, missing: &'a str) -> Option<&'a str> {
    data.get(key).map_or(Some(missing), Value::as_str)
}

fn set(server: &Nbi, device: &str, pairs: &[(String, Value)]) -> (bool, String) {
    let values: Vec<Value> = pairs
        .iter()
        .map(|(path, value)| json!([path, value, "xsd:string"]))
        .collect();
    let body = json!({"name": "setParameterValues", "parameterValues": values});
    let target = format!("/devices/{device}/tasks?connection_request");
    match server.send("POST", &target, Some(&body.to_string())) {
        Sent::Never => (false, "GenieACS tidak bisa dihubungi".into()),
        Sent::Lost(e) => (false, format!("GenieACS tidak menjawab: {e}")),
        Sent::Done(202, _) => (true, QUEUED.into()),
        Sent::Done(200 | 204, _) => (true, String::new()),
        Sent::Done(status, _) => (false, format!("HTTP {status}")),
    }
}

pub(super) fn bind(server: &Nbi, device: &str, data: &Map<String, Value>) -> Option<Outcome> {
    let key = data.get("conn_key")?.as_str()?;
    let vlan = plain(data.get("vlan_id")?)?;
    let (kind, index) = key.rsplit_once('.')?;
    if vlan.is_empty() || vlan == "0" {
        return None;
    }
    let note = format!("{key} vlan={vlan}");
    if is_tr181(server, device)? {
        return Some((false, TR181_UNSUPPORTED.into(), note));
    }
    let Some(paths) = document(server, device)? else {
        return Some((false, "device not found".into(), note));
    };
    let path = match vlan_param(&paths) {
        Some((parent, leaf)) if parent != "WANConnectionDevice" => {
            format!("{WAN}.1.{kind}.{index}.{leaf}")
        }
        Some((_, leaf)) => format!("{WAN}.{index}.{leaf}"),
        None => format!("{WAN}.{index}.VLANID"),
    };
    let target = [(path, json!(vlan))];
    let (ok, message) = set(server, device, &target);
    Some((ok, message, note))
}

/// Nomor instance tertinggi di dokumen (NBI lama tidak mengembalikannya).
fn highest(paths: &[String], leaf: &str) -> Option<u64> {
    let pattern = Regex::new(&format!(r"{leaf}\.(\d+)\.")).ok()?;
    paths
        .iter()
        .filter_map(|p| pattern.captures(p)?[1].parse().ok())
        .max()
}

pub(super) fn add(server: &Nbi, device: &str, data: &Map<String, Value>) -> Option<Outcome> {
    let kind = optional(data, "type", "pppoe")?;
    let vlan = match data.get("vlan_id") {
        None => String::new(),
        Some(value) => plain(value)?,
    };
    let username = optional(data, "username", "")?;
    let password = match data.get("password") {
        None | Some(Value::Null) => "",
        Some(value) => value.as_str()?,
    };
    let service = optional(data, "service", "INTERNET")?;
    let addressing = optional(data, "addressing", "DHCP")?;
    let nat = data.get("nat").map_or(Some(true), Value::as_bool)?;
    let shown = |key: &str| data.get(key).map_or(Some("None".to_string()), plain);
    let note = format!("type={} vlan={}", shown("type")?, shown("vlan_id")?);
    if is_tr181(server, device)? {
        return Some((false, TR181_UNSUPPORTED.into(), note));
    }
    let leaf = if kind == "pppoe" {
        "WANPPPConnection"
    } else {
        "WANIPConnection"
    };
    let parent = format!("{WAN}.1.{leaf}");
    let body = json!({"name": "addObject", "objectName": format!("{parent}.")});
    let target = format!("/devices/{device}/tasks?connection_request");
    let instance = match server.send("POST", &target, Some(&body.to_string())) {
        Sent::Never => return None,
        Sent::Lost(e) => return Some((false, format!("GenieACS tidak menjawab: {e}"), note)),
        Sent::Done(200 | 202 | 204, reply) => serde_json::from_slice::<Value>(&reply)
            .ok()
            .and_then(|r| r.get("instance").and_then(plain))
            .unwrap_or_default(),
        Sent::Done(status, _) => return Some((false, format!("HTTP {status}"), note)),
    };
    let mut instance = instance.trim().to_string();
    if instance.is_empty() || !instance.bytes().all(|b| b.is_ascii_digit()) {
        let found = document(server, device)
            .flatten()
            .and_then(|paths| highest(&paths, leaf));
        instance = found.map_or("1".into(), |n| n.to_string());
    }
    let base = format!("{parent}.{instance}");
    let service = if service.is_empty() {
        "INTERNET"
    } else {
        service
    };
    let mut pairs = vec![
        (format!("{base}.Enable"), json!(true)),
        (format!("{base}.ConnectionType"), json!("IP_Routed")),
        (format!("{base}.ServiceList"), json!(service)),
        (format!("{base}.NATEnabled"), json!(nat)),
    ];
    if kind == "pppoe" {
        for (name, value) in [("Username", username), ("Password", password)] {
            if !value.is_empty() {
                pairs.push((format!("{base}.{name}"), json!(value)));
            }
        }
    } else {
        let addressing = if addressing.is_empty() {
            "DHCP"
        } else {
            addressing
        };
        pairs.push((format!("{base}.AddressingType"), json!(addressing)));
    }
    if !vlan.trim().is_empty() {
        let param = document(server, device)
            .flatten()
            .and_then(|paths| vlan_param(&paths));
        let path = match param {
            Some((parent, name)) if parent != "WANConnectionDevice" => format!("{base}.{name}"),
            Some((_, name)) => format!("{WAN}.1.{name}"),
            None => format!("{WAN}.1.VLANID"),
        };
        pairs.push((path, json!(vlan.trim())));
    }
    let (ok, message) = set(server, device, &pairs);
    Some((ok, if ok { instance } else { message }, note))
}
