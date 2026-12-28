//! Pengaturan penerima trap, flow, dan syslog. Hanya menulis system_config;
//! layanannya membaca ulang sendiri secara berkala (sama seperti Python).
//!
//! Hanya masukan lazim (angka bulat, alamat IPv4) yang dikerjakan di sini.

use crate::{
    admin::{self, saved, Note, Reply},
    config::Config,
    extras::set_config,
    olt,
};
use rusqlite::{Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};
use std::net::Ipv4Addr;

type Row = Map<String, Value>;
/// (kunci, bawaan, batas bawah, batas atas)
type Limit = (&'static str, i64, i64, i64);

const TRAP: [Limit; 5] = [
    ("trap_enabled", 0, 0, 1),
    ("trap_port", 0, 1, 65535),
    ("trap_resync_seconds", 0, 10, 3600),
    ("trap_rate_limit", 0, 1, 1000),
    ("trap_keep_days", 0, 1, 90),
];

const LOCAL_NETS: &str = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,fc00::/7";

const FLOW: [Limit; 8] = [
    ("flow_enabled", 0, 0, 1),
    ("flow_port", 2055, 1024, 65535),
    ("flow_local_nets", 0, 0, 0),
    ("flow_bucket_days", 3, 1, 14),
    ("flow_hour_days", 60, 7, 365),
    ("flow_client_days", 7, 1, 60),
    ("flow_dns_minutes", 5, 1, 60),
    ("flow_rust_enabled", 0, 0, 1),
];

const SYSLOG: [Limit; 5] = [
    ("logd_enabled", 0, 0, 1),
    ("logd_port", 5514, 1024, 65535),
    ("logd_keep_days", 30, 1, 3650),
    ("logd_max_mb", 5120, 100, 1024 * 1024),
    ("logd_allow", 0, 0, 0),
];

fn digits(text: &str) -> Option<u32> {
    let plain = text == "0" || (!text.starts_with('0') && !text.is_empty());
    if !plain || text.len() > 9 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// ipaddress.ip_network(token, strict=False) untuk bentuk IPv4 lazim.
fn network(token: &str) -> Option<String> {
    let (address, bits) = token.split_once('/').unwrap_or((token, "32"));
    let address: Ipv4Addr = address.parse().ok()?;
    let bits = digits(bits).filter(|b| *b <= 32)?;
    let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
    Some(format!(
        "{}/{bits}",
        Ipv4Addr::from(u32::from(address) & mask)
    ))
}

fn tokens<'a>(text: &'a str, separators: &'a [char]) -> impl Iterator<Item = &'a str> {
    text.split(|c| separators.contains(&c))
        .map(str::trim)
        .filter(|t| !t.is_empty())
}

/// Teks yang repr()-nya di Python pasti '...' apa adanya.
fn simple(text: &str) -> bool {
    text.chars()
        .all(|c| (' '..='~').contains(&c) && c != '\'' && c != '\\')
}

fn stored(conn: &Connection, key: &str) -> Sql<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT value FROM system_config WHERE key = ?1",
            [key],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()?
        .flatten())
}

/// get_settings flow/syslog. None = nilai tersimpan tidak lazim (Python).
fn settings(conn: &Connection, limits: &[Limit]) -> Sql<Option<Row>> {
    let mut out = Row::new();
    for &(key, default, low, high) in limits {
        let value = stored(conn, key)?.filter(|v| !v.is_empty());
        let value = match (key, value) {
            ("flow_local_nets", v) => json!(v.unwrap_or_else(|| LOCAL_NETS.into())),
            ("logd_allow", v) => json!(v.unwrap_or_default()),
            (_, None) => json!(default.clamp(low, high)),
            (_, Some(v)) => match digits(&v) {
                Some(n) => json!(i64::from(n).clamp(low, high)),
                None => return Ok(None),
            },
        };
        out.insert(key.into(), value);
    }
    Ok(Some(out))
}

pub fn trap(conn: &Connection, cfg: &Config, data: &Row) -> Sql<Option<Reply>> {
    let mut writes: Vec<(&str, String)> = Vec::new();
    let mut shown = Vec::new();
    for (key, value) in data {
        let text = if let Some(&(name, _, low, high)) = TRAP.iter().find(|l| l.0 == key) {
            let Some(n) = value.as_i64().filter(|n| (low..=high).contains(n)) else {
                return Ok(None);
            };
            writes.push((name, n.to_string()));
            n.to_string()
        } else if key == "trap_allowed_sources" {
            let Some(raw) = value.as_str().filter(|s| simple(s)) else {
                return Ok(None);
            };
            let list: Vec<&str> = tokens(raw, &[',', ';']).collect();
            if list.iter().any(|t| network(t).is_none()) {
                return Ok(None);
            }
            writes.push(("trap_allowed_sources", list.join(", ")));
            format!("'{raw}'")
        } else if key == "trap_community" {
            let Some(secret) = value.as_str().map(str::trim) else {
                return Ok(None);
            };
            if secret.chars().count() > 64 {
                return Ok(None);
            }
            let sealed = if secret.is_empty() {
                String::new()
            } else {
                match olt::encrypt(cfg, secret) {
                    Some(sealed) => sealed,
                    None => return Ok(None),
                }
            };
            writes.push(("trap_community", sealed));
            "'***'".to_string()
        } else {
            return Ok(None);
        };
        shown.push(format!("'{key}': {text}"));
    }
    for (key, value) in writes {
        set_config(conn, key, &value)?;
    }
    Ok(saved(
        json!({"success": true}),
        Note {
            action: "trap_settings",
            category: "system",
            target: "trap-receiver".into(),
            detail: format!("{{{}}}", shown.join(", ")),
        },
    ))
}

pub fn flow(conn: &Connection, data: &Row) -> Sql<Option<Reply>> {
    let mut changed = Vec::new();
    for &(key, _, low, high) in &FLOW {
        let Some(value) = data.get(key) else {
            continue;
        };
        let text = if key == "flow_local_nets" {
            let Some(raw) = value.as_str() else {
                return Ok(None);
            };
            let nets: Option<Vec<String>> = tokens(raw, &[',', ';', '\n']).map(network).collect();
            match nets.filter(|n| !n.is_empty()) {
                Some(nets) => nets.join(","),
                None => return Ok(None),
            }
        } else {
            match value.as_i64() {
                Some(n) => n.clamp(low, high).to_string(),
                None => return Ok(None),
            }
        };
        if stored(conn, key)?.as_deref() != Some(text.as_str()) {
            set_config(conn, key, &text)?;
            changed.push(key);
        }
    }
    let Some(current) = settings(conn, &FLOW)? else {
        return Ok(None);
    };
    let body = json!({"success": true, "changed": changed, "settings": current});
    Ok(if changed.is_empty() {
        admin::ok(body)
    } else {
        saved(
            body,
            Note {
                action: "flow_settings",
                category: "snmp",
                target: "flow".into(),
                detail: changed.join(","),
            },
        )
    })
}

pub fn syslog(conn: &Connection, data: &Row) -> Sql<Option<Reply>> {
    let mut writes = Vec::new();
    for &(key, _, low, high) in &SYSLOG {
        let Some(value) = data.get(key) else {
            continue;
        };
        let text = if key == "logd_allow" {
            let Some(raw) = value.as_str() else {
                return Ok(None);
            };
            let nets: Option<Vec<String>> = tokens(raw, &[',', ' ', '\n']).map(network).collect();
            match nets {
                // Python tidak memangkas tab dsb.; bentuk begitu biar Python.
                Some(nets) if !raw.contains(['\t', '\r']) => nets.join(","),
                _ => return Ok(None),
            }
        } else {
            match value.as_i64().filter(|n| (low..=high).contains(n)) {
                Some(n) => n.to_string(),
                None => return Ok(None),
            }
        };
        writes.push((key, text));
    }
    for (key, value) in &writes {
        set_config(conn, key, value)?;
    }
    let Some(current) = settings(conn, &SYSLOG)? else {
        return Ok(None);
    };
    let mut changed: Vec<&str> = writes.iter().map(|w| w.0).collect();
    changed.sort_unstable();
    Ok(saved(
        json!({"success": true, "settings": current}),
        Note {
            action: "syslog_settings",
            category: "settings",
            target: "log router".into(),
            detail: changed.join(", "),
        },
    ))
}
