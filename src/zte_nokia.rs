//! Template `nokia` (ONT Nokia di C320): sama dengan `_provision_nokia`.
//! Isian yang hasilnya tidak pasti sama dengan Python membuat `parse`
//! menyerah (None).

use crate::zte_multi::{self, text, word, Ssid};
use serde_json::{Map, Value};

pub struct Row {
    pub vlan: i64,
    pub label: String,
    pub cos: String,
    pub gemport: i64,
}

impl Row {
    pub fn name(&self) -> String {
        if self.label.is_empty() {
            self.vlan.to_string()
        } else {
            self.label.clone()
        }
    }
}

pub struct Nokia {
    pub rows: Vec<Row>,
    /// (port, mode, vlan) yang menghasilkan perintah.
    pub ports: Vec<(String, String, Option<i64>)>,
    pub ssids: Vec<Ssid>,
    pub download: String,
    pub wan_mode: String,
    pub wan_ip_mode: String,
    pub vlan_profile: String,
    pub user: String,
    pub password: String,
    pub ip_address: String,
    pub subnet_mask: String,
    pub ip_profile: String,
    pub acs_url: String,
    pub acs_user: String,
    pub acs_pass: String,
    /// None = untag.
    pub tr069_vlan: Option<i64>,
    pub web_port: Option<String>,
}

impl Nokia {
    /// Indeks (mulai 1) baris internet; dipakai sebagai nomor WAN.
    pub fn internet_index(&self) -> usize {
        let vlan = self.find(&["internet"], 1);
        self.rows.iter().position(|r| r.vlan == vlan).unwrap_or(0) + 1
    }

    fn find(&self, words: &[&str], fallback: usize) -> i64 {
        let labelled = self.rows.iter().find(|row| {
            let label = row.label.to_lowercase();
            words.iter().any(|w| label.contains(w))
        });
        labelled
            .unwrap_or(&self.rows[fallback.min(self.rows.len() - 1)])
            .vlan
    }

    pub fn secrets(&self) -> impl Iterator<Item = &str> {
        [self.password.as_str(), self.acs_pass.as_str()]
            .into_iter()
            .chain(self.ssids.iter().map(|s| s.pass.as_str()))
            .filter(|s| !s.is_empty())
    }
}

/// VLAN 1..4094; None luar = isian tidak lazim, Some(None) = kosong.
fn optional_vlan(value: Option<&Value>) -> Option<Option<i64>> {
    match word(value)? {
        None => Some(None),
        Some(text) => text
            .parse()
            .ok()
            .filter(|v| (1..=4094).contains(v))
            .map(Some),
    }
}

fn rows(extra: &Map<String, Value>) -> Option<Vec<Row>> {
    let list = match extra.get("vlans") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::String(s)) if s.is_empty() => Vec::new(),
        Some(value) => value.as_array()?.clone(),
    };
    let mut out: Vec<Row> = Vec::new();
    for entry in &list {
        let entry = entry.as_object()?;
        let Some(vlan) = optional_vlan(entry.get("vlan"))? else {
            continue;
        };
        if out.iter().any(|r| r.vlan == vlan) {
            continue;
        }
        let gemport = match word(entry.get("gemport"))? {
            None => 1,
            Some(g) => g.parse().ok().filter(|v: &i64| v.to_string() == g)?,
        };
        out.push(Row {
            vlan,
            label: text(entry, "label", "")?,
            cos: word(entry.get("cos"))?.unwrap_or_else(|| "0".into()),
            gemport,
        });
    }
    if out.is_empty() {
        for (key, fallback, label) in [
            ("tr069_vlan", 1010, "ACS"),
            ("internet_vlan", 30, "Internet"),
            ("voip_vlan", 151, "VoIP"),
        ] {
            let vlan = optional_vlan(extra.get(key))?.unwrap_or(fallback);
            if !out.iter().any(|r| r.vlan == vlan) {
                out.push(Row {
                    vlan,
                    label: label.into(),
                    cos: "0".into(),
                    gemport: 1,
                });
            } else {
                // Python tidak membuang duplikat di daftar bawaan.
                return None;
            }
        }
    }
    Some(out)
}

fn ports(extra: &Map<String, Value>) -> Option<Vec<(String, String, Option<i64>)>> {
    let list = match extra.get("port_map") {
        None | Some(Value::Null) => return Some(Vec::new()),
        Some(Value::String(s)) if s.is_empty() => return Some(Vec::new()),
        Some(value) => value.as_array()?,
    };
    let mut out = Vec::new();
    for entry in list {
        let entry = entry.as_object()?;
        let port = text(entry, "port", "")?;
        let known = port == "veip_1"
            || ["eth_0/", "wifi_0/"].iter().any(|prefix| {
                port.strip_prefix(prefix)
                    .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
            });
        known.then_some(())?;
        let mode = text(entry, "mode", "")?.to_lowercase();
        let vlan = match mode.as_str() {
            "tag" | "hybrid" => Some(optional_vlan(entry.get("vlan"))??),
            "untag" | "trunk" => None,
            "skip" => continue,
            _ => return None,
        };
        out.push((port, mode, vlan));
    }
    Some(out)
}

/// `data` = badan permintaan.
pub fn parse(data: &Map<String, Value>) -> Option<Nokia> {
    let extra = zte_multi::extra(data)?;
    let password = text(&extra, "acs_pass", "")?;
    if password.starts_with("***") {
        return None;
    }
    let or = |value: String, fallback: &str| {
        if value.is_empty() {
            fallback.to_string()
        } else {
            value
        }
    };
    let rows = rows(&extra)?;
    let ssids = zte_multi::ssids(&extra)?;
    // Divalidasi Python walau baru dipakai bila daftar VLAN kosong.
    optional_vlan(extra.get("tr069_vlan"))?;
    let web_port = if extra.get("enable_web").and_then(Value::as_str) == Some("") {
        None
    } else {
        Some(word(extra.get("security_web_port"))?.unwrap_or_else(|| "212".into()))
    };
    let mut nokia = Nokia {
        ports: ports(&extra)?,
        ssids,
        download: text(&extra, "traffic_profile", "")?,
        wan_mode: text(&extra, "wan_mode", "bridge")?,
        wan_ip_mode: text(&extra, "wan_ip_mode", "")?,
        vlan_profile: text(&extra, "vlan_profile", "")?,
        user: text(&extra, "pppoe_user", "")?,
        password: text(&extra, "pppoe_pass", "")?,
        ip_address: text(&extra, "ip_address", "")?,
        subnet_mask: text(&extra, "subnet_mask", "")?,
        ip_profile: text(&extra, "ip_profile", "")?,
        acs_url: or(text(&extra, "acs_url", "")?, "http://192.168.54.254:7547"),
        acs_user: or(text(&extra, "acs_user", "")?, "acs"),
        acs_pass: or(password, "acs"),
        tr069_vlan: None,
        web_port,
        rows,
    };
    if text(&extra, "tr069_vlan_mode", "tag")? != "untag" {
        nokia.tr069_vlan = Some(nokia.find(&["acs", "tr069"], 0));
    }
    Some(nokia)
}
