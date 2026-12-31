//! Template `zte_multi` (wizard Add ONU): sama dengan `_provision_zte_multi`
//! dan bagian WiFi di `register_vendor_template`. Isian yang hasilnya tidak
//! pasti sama dengan Python membuat `parse` menyerah (None).

use serde_json::{json, Map, Value};

/// `sanitize_cli_dict`, tetapi karakter ganjil dilempar ke Python.
fn clean(value: &Value, key: &str, max: usize) -> Option<Value> {
    let max_of = |name: &str, fallback: usize| match name {
        "name" | "ssid_name" | "ssid1_name" | "ssid2_name" => 32,
        "pass" | "ssid_pass" | "ssid1_pass" | "ssid2_pass" => 63,
        "pppoe_user" | "pppoe_pass" | "username" | "password" | "acs_user" | "acs_pass" => 64,
        "acs_url" => 128,
        _ => fallback,
    };
    Some(match value {
        Value::String(text)
            if ["services", "vlans", "ssids", "lan_vlans", "port_map"].contains(&key) =>
        {
            let parsed: Value = serde_json::from_str(text).ok()?;
            if parsed.is_string() {
                return None;
            }
            clean(&parsed, key, max)?
        }
        Value::String(text) => {
            let text = text.trim();
            let odd = |c: char| c.is_control() || "?!#$%&|;<>`\"'\\".contains(c);
            if text.chars().count() > max || text.chars().any(odd) {
                return None;
            }
            Value::String(text.replace(' ', "_"))
        }
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| Some((k.clone(), clean(v, k, max_of(k, max))?)))
                .collect::<Option<Map<_, _>>>()?,
        ),
        Value::Array(list) => Value::Array(
            list.iter()
                .map(|v| clean(v, "", max))
                .collect::<Option<Vec<_>>>()?,
        ),
        other => other.clone(),
    })
}

pub fn text(map: &Map<String, Value>, key: &str, default: &str) -> Option<String> {
    match map.get(key) {
        None => Some(default.to_string()),
        Some(value) => value.as_str().map(str::to_string),
    }
}

/// Angka VLAN (teks atau angka). Teks kosong = None.
fn vlan_id(value: &Value) -> Option<i64> {
    let number = match value {
        Value::String(s) => s.parse().ok()?,
        other => other.as_i64()?,
    };
    (0..=4094).contains(&number).then_some(number)
}

/// Kebenaran ala Python untuk nilai yang disisipkan ke perintah.
pub fn word(value: Option<&Value>) -> Option<Option<String>> {
    match value {
        None | Some(Value::Null) => Some(None),
        Some(Value::String(s)) => Some((!s.is_empty()).then(|| s.clone())),
        Some(Value::Number(n)) => Some((n.as_i64()? != 0).then(|| n.to_string())),
        _ => None,
    }
}

fn flag(map: &Map<String, Value>, key: &str, default: bool) -> Option<bool> {
    match map.get(key) {
        None => Some(default),
        Some(value) => value.as_bool(),
    }
}

pub struct Service {
    pub kind: String,
    pub vlan_mode: String,
    pub vlan: i64,
    pub cvlan: i64,
    /// Untag tanpa VLAN: port LAN tidak di-tag.
    pub untagged: bool,
    pub mvlan: i64,
    pub wan_mode: String,
    pub wan_ip_mode: String,
    pub vlan_profile: String,
    pub username: String,
    pub password: String,
    pub ip_address: String,
    pub subnet_mask: String,
    pub ip_profile: String,
    pub upload: String,
    pub download: String,
}

pub struct Ssid {
    pub port: String,
    pub name: String,
    pub pass: String,
    pub auth: String,
    pub vlan: Option<String>,
    pub enabled: bool,
    pub hidden: bool,
}

pub struct Tr069 {
    pub url: String,
    pub user: String,
    pub password: String,
    /// Some = bertag VLAN ini.
    pub tag: Option<String>,
}

pub struct Multi {
    pub services: Vec<Service>,
    pub ssids: Vec<Ssid>,
    /// Kosong = tag otomatis dari service.
    pub lan_vlans: Vec<Option<String>>,
    pub tr069: Option<Tr069>,
}

impl Multi {
    /// Nilai rahasia yang tidak boleh ikut di pesan galat.
    pub fn secrets(&self) -> impl Iterator<Item = &str> {
        self.services
            .iter()
            .map(|s| s.password.as_str())
            .chain(self.ssids.iter().map(|s| s.pass.as_str()))
            .chain(self.tr069.iter().map(|t| t.password.as_str()))
            .filter(|s| !s.is_empty())
    }
}

fn service(
    entry: &Map<String, Value>,
    default_vlan: i64,
    upload: &str,
    download: &str,
) -> Option<Service> {
    let kind = text(entry, "service_type", "internet")?;
    let vlan = match entry.get("vlans") {
        None => default_vlan,
        Some(list) => match list.as_array()?.first() {
            None => default_vlan,
            Some(first) => vlan_id(first)?,
        },
    };
    let no_vlans = entry
        .get("vlans")
        .and_then(Value::as_array)
        .is_none_or(Vec::is_empty);
    // Kosong = 0; MVLAN hanya dipakai IPTV.
    let mvlan = match entry.get("mvlan") {
        Some(value) if kind == "iptv" && value.as_str() != Some("") => vlan_id(value)?,
        _ => 0,
    };
    let cvlan = match entry.get("cvlan") {
        Some(value) if value.as_str() != Some("") => vlan_id(value)?,
        _ => 0,
    };
    let or = |key: &str, fallback: &str| {
        let value = text(entry, key, "")?;
        Some(if value.is_empty() {
            fallback.to_string()
        } else {
            value
        })
    };
    let upload = or("profile_upload", upload)?;
    if upload.is_empty() {
        return None;
    }
    Some(Service {
        untagged: no_vlans && text(entry, "vlan_mode", "tag")? == "untag",
        vlan_mode: text(entry, "vlan_mode", "tag")?,
        wan_mode: text(entry, "wan_mode", "webpage")?,
        wan_ip_mode: text(entry, "wan_ip_mode", "PPPoE")?,
        vlan_profile: text(entry, "vlan_profile", "")?,
        username: text(entry, "username", "")?,
        password: text(entry, "password", "")?,
        ip_address: text(entry, "ip_address", "")?,
        subnet_mask: text(entry, "subnet_mask", "")?,
        ip_profile: text(entry, "ip_profile", "")?,
        download: or("profile_download", download)?,
        upload,
        kind,
        vlan,
        cvlan,
        mvlan,
    })
}

fn ssid(entry: &Value) -> Option<Ssid> {
    let entry = entry.as_object()?;
    let port = text(entry, "port", "wifi_0/1")?;
    let known = port
        .strip_prefix("wifi_0/")
        .and_then(|n| n.parse::<u8>().ok())
        .is_some_and(|n| (1..=8).contains(&n));
    known.then_some(())?;
    Some(Ssid {
        name: text(entry, "name", "")?,
        pass: text(entry, "pass", "")?,
        auth: text(entry, "auth", "wpa2")?,
        vlan: word(entry.get("vlan"))?,
        enabled: flag(entry, "enabled", true)?,
        hidden: flag(entry, "hidden", false)?,
        port,
    })
}

/// `extra` sesudah disanitasi, dengan profil traffic dari badan utama.
pub fn extra(data: &Map<String, Value>) -> Option<Map<String, Value>> {
    let mut extra = match data.get("extra") {
        None => Map::new(),
        Some(value) => value.as_object()?.clone(),
    };
    let top_traffic = match data.get("traffic_profile") {
        None | Some(Value::Null) => "",
        Some(value) => value.as_str()?,
    };
    if !top_traffic.is_empty() && !extra.contains_key("traffic_profile") {
        extra.insert("traffic_profile".into(), json!(top_traffic));
    }
    let extra = clean(&Value::Object(extra), "extra", 64)?;
    extra.as_object().cloned()
}

pub fn ssids(extra: &Map<String, Value>) -> Option<Vec<Ssid>> {
    match extra.get("ssids") {
        None | Some(Value::Null) => Some(Vec::new()),
        Some(value) => value.as_array()?.iter().map(ssid).collect(),
    }
}

/// `data` = badan permintaan; `vlan` sudah divalidasi 1..4094.
pub fn parse(data: &Map<String, Value>, vlan: i64) -> Option<Multi> {
    let extra = &extra(data)?;
    let empty = |key: &str| {
        extra.get(key).is_none_or(|v| {
            v.is_null() || v.as_str() == Some("") || v.as_array().is_some_and(Vec::is_empty)
        })
    };
    // Bagian yang tidak dipakai template ini tetapi divalidasi Python.
    if !empty("port_map") || !empty("vlans") {
        return None;
    }
    let password = text(extra, "acs_pass", "")?;
    if password.starts_with("***") {
        return None;
    }
    let tr069_vlan = match word(extra.get("tr069_vlan"))? {
        Some(value) => Some(
            value
                .parse::<i64>()
                .ok()
                .filter(|v| (1..=4094).contains(v))?
                .to_string(),
        ),
        None => None,
    };
    let upload = match data.get("tcont_profile") {
        None => "default".to_string(),
        Some(value) => value.as_str()?.trim().replace(' ', "_"),
    };
    let download = text(extra, "traffic_profile", "")?;
    let entries = match extra.get("services") {
        None => Vec::new(),
        Some(value) => value.as_array()?.clone(),
    };
    let mut services = Vec::new();
    for entry in &entries {
        let entry = entry.as_object()?;
        if flag(entry, "enabled", false)? {
            services.push(service(entry, vlan, &upload, &download)?);
        }
    }
    // TR069 di urutan pertama (tr069-mgmt 1 ↔ wan 1).
    services.sort_by_key(|s| s.kind != "tr069");
    let ssids = ssids(extra)?;
    // Bentuk lama ssid1/ssid2 tetap di Python.
    if ssids.is_empty() && (!empty("ssid1_name") || !empty("ssid2_name")) {
        return None;
    }
    let lan_vlans = match extra.get("lan_vlans") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::String(s)) if s.is_empty() => Vec::new(),
        Some(value) => value
            .as_array()?
            .iter()
            .map(|v| word(Some(v)))
            .collect::<Option<Vec<_>>>()?,
    };
    let tr069 = if extra.get("enable_tr069").and_then(Value::as_str) == Some("true") {
        let or = |value: String, fallback: &str| {
            if value.is_empty() {
                fallback.to_string()
            } else {
                value
            }
        };
        let from_service = entries
            .iter()
            .filter_map(Value::as_object)
            .find(|e| {
                e.get("enabled") == Some(&Value::Bool(true))
                    && e.get("service_type").and_then(Value::as_str) == Some("tr069")
            })
            .and_then(|e| e.get("vlans")?.as_array()?.first().and_then(vlan_id))
            .map(|v| v.to_string());
        let vlan = tr069_vlan.or(word(extra.get("acs_vlan"))?).or(from_service);
        let tagged = text(extra, "tr069_vlan_mode", "tag")? == "tag";
        Some(Tr069 {
            url: or(text(extra, "acs_url", "")?, "http://192.168.54.254:7547"),
            user: or(text(extra, "acs_user", "")?, "acs"),
            password: or(password, "acs"),
            tag: vlan.filter(|_| tagged),
        })
    } else {
        None
    };
    Some(Multi {
        services,
        ssids,
        lan_vlans,
        tr069,
    })
}
