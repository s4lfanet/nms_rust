//! Halaman Pengaturan Monitoring SNMP (routes_snmp.py: snmp_settings_get/put,
//! snmp_alerts.py, snmp_monitor.py, snmp_digest.py, flow_anomaly.py).
//! Masukan tak lazim diserahkan ke Python sebelum ada yang ditulis.

use crate::{
    admin::{self, Note, Reply},
    config::Config,
    extras::{dumps, set_config},
    olt,
};
use rusqlite::{Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

type Row = Map<String, Value>;

/// snmp_alerts: (kunci, bawaan, batas bawah, batas atas)
const ALERTS: [(&str, i64, f64, i64); 12] = [
    ("snmp_down_minutes", 4, 1.0, 120),
    ("snmp_cpu_threshold", 85, 10.0, 100),
    ("snmp_cpu_cycles", 3, 1.0, 20),
    ("snmp_temp_threshold", 70, 30.0, 120),
    ("snmp_util_threshold", 90, 10.0, 100),
    ("snmp_util_cycles", 3, 1.0, 20),
    ("snmp_err_threshold", 1, 0.01, 100_000),
    ("snmp_flap_count", 4, 2.0, 50),
    ("snmp_flap_minutes", 30, 5.0, 240),
    ("snmp_rx_low_dbm", -25, -40.0, 0),
    ("snmp_hold_minutes", 3, 0.0, 60),
    ("snmp_wifi_weak_dbm", -80, -95.0, -50),
];
/// Ambang yang tetap pecahan.
const FRACTION: [&str; 2] = ["snmp_err_threshold", "snmp_rx_low_dbm"];

/// snmp_monitor.GENERAL
const GENERAL: [(&str, i64, i64, i64); 9] = [
    ("snmp_poll_interval", 300, 60, 3600),
    ("snmp_discovery_hours", 6, 1, 168),
    ("snmp_timeout", 3, 1, 15),
    ("snmp_retries", 1, 0, 5),
    ("snmp_raw_hours", 48, 24, 168),
    ("snmp_hourly_days", 400, 30, 1100),
    ("snmp_event_days", 90, 7, 365),
    ("snmp_tables_minutes", 30, 5, 1440),
    ("snmp_tables_keep_hours", 168, 1, 2160),
];
/// snmp_digest: (kunci, bawaan, bawah, atas)
const DIGEST: [(&str, i64, i64, i64); 4] = [
    ("snmp_digest_enabled", 0, 0, 1),
    ("snmp_digest_day", 0, 0, 6),
    ("snmp_digest_hour", 7, 0, 23),
    ("snmp_digest_pdf", 0, 0, 1),
];
/// flow_anomaly: (kunci, bawaan, bawah, atas)
const FLOW: [(&str, f64, f64, f64); 3] = [
    ("flow_anomaly_enabled", 1.0, f64::MIN, f64::MAX),
    ("flow_anomaly_min_gb", 2.0, 0.1, 1000.0),
    ("flow_anomaly_factor", 5.0, 2.0, 1000.0),
];
const OVERRIDES: &str = "snmp_group_overrides";

fn stored(conn: &Connection, key: &str) -> Sql<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT value FROM system_config WHERE key = ?1 LIMIT 1",
            [key],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()?
        .flatten()
        .filter(|v| !v.is_empty()))
}

/// float(teks tersimpan); None = bentuk yang perilakunya di Python beda (nan/inf).
fn parsed(text: Option<String>, default: f64) -> Option<f64> {
    match text {
        None => Some(default),
        Some(t) => match t.trim().parse::<f64>() {
            Ok(v) if v.is_finite() => Some(v),
            Ok(_) => None,
            Err(_) => Some(default),
        },
    }
}

fn alerts(conn: &Connection) -> Sql<Option<Row>> {
    let mut out = Row::new();
    for (key, default, low, high) in ALERTS {
        let Some(v) = parsed(stored(conn, key)?, default as f64) else {
            return Ok(None);
        };
        let v = v.clamp(low, high as f64);
        let value = if FRACTION.contains(&key) {
            json!(v)
        } else {
            json!(v.trunc() as i64)
        };
        out.insert(key.into(), value);
    }
    Ok(Some(out))
}

fn integer(conn: &Connection, key: &str, default: i64, low: i64, high: i64) -> Sql<i64> {
    Ok(stored(conn, key)?
        .and_then(|t| t.trim().parse::<i64>().ok())
        .unwrap_or(default)
        .clamp(low, high))
}

fn general(conn: &Connection) -> Sql<Row> {
    let mut out = Row::new();
    for (key, default, low, high) in GENERAL {
        out.insert(key.into(), json!(integer(conn, key, default, low, high)?));
    }
    Ok(out)
}

fn flow(conn: &Connection) -> Sql<Option<Row>> {
    let mut out = Row::new();
    for (key, default, low, high) in FLOW {
        let Some(v) = parsed(stored(conn, key)?, default) else {
            return Ok(None);
        };
        let v = v.clamp(low, high);
        let value = if key == "flow_anomaly_enabled" {
            json!(v.trunc() as i64)
        } else {
            json!(v)
        };
        out.insert(key.into(), value);
    }
    Ok(Some(out))
}

/// Angka yang float()-nya di Python pasti sama. `Some(None)` = Python
/// melewatinya (null/objek/daftar); `None` = tak lazim, serahkan ke Python.
fn number(value: &Value) -> Option<Option<f64>> {
    match value {
        Value::Number(n) => n.as_f64().filter(|v| v.abs() < 1e12).map(Some),
        Value::String(s) => {
            let plain = !s.is_empty()
                && s.len() <= 12
                && s.strip_prefix('-')
                    .unwrap_or(s)
                    .split('.')
                    .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
                && s.matches('.').count() <= 1;
            plain.then(|| s.parse().ok())
        }
        Value::Bool(_) => None,
        _ => Some(None),
    }
}

/// _clamp Python: di luar batas menjadi nilai batasnya (int tetap int).
fn clamped(at: usize, v: f64) -> Value {
    let (key, _, low, high) = ALERTS[at];
    let fraction = FRACTION.contains(&key);
    if v > high as f64 {
        json!(high)
    } else if v < low {
        // Batas bawah snmp_err_threshold pecahan, yang lain int.
        if low.fract() == 0.0 {
            json!(low as i64)
        } else {
            json!(low)
        }
    } else if fraction {
        json!(v)
    } else {
        json!(v.round_ties_even() as i64)
    }
}

/// clean_overrides. None = ada bentuk yang tidak bisa ditiru persis.
fn clean(data: &Value) -> Option<BTreeMap<String, BTreeMap<String, Value>>> {
    let mut out = BTreeMap::new();
    let Value::Object(groups) = data else {
        return Some(out);
    };
    for (group, values) in groups {
        if group != group.trim() || group.chars().count() > 100 || !group.is_ascii() {
            return None;
        }
        let Value::Object(values) = values else {
            continue;
        };
        if group.is_empty() {
            continue;
        }
        let mut kept = BTreeMap::new();
        for (key, value) in values {
            let Some(at) = ALERTS.iter().position(|l| l.0 == key) else {
                continue;
            };
            if value.as_str() == Some("") {
                continue;
            }
            if let Some(v) = number(value)? {
                kept.insert(key.clone(), clamped(at, v));
            }
        }
        if !kept.is_empty() {
            out.insert(group.clone(), kept);
        }
    }
    Some(out)
}

fn overrides(conn: &Connection) -> Sql<Option<Value>> {
    let Some(text) = stored(conn, OVERRIDES)? else {
        return Ok(Some(json!({})));
    };
    Ok(match serde_json::from_str::<Value>(&text) {
        Ok(value) => clean(&value).map(|c| json!(c)),
        Err(_) => None,
    })
}

/// utc_iso(datetime.fromisoformat(teks)) untuk keluaran isoformat().
fn utc_iso(text: &str) -> Option<String> {
    let b = text.as_bytes();
    if b.len() < 19 || !text.is_ascii() || b[10] != b'T' {
        return None;
    }
    let (base, rest) = text.split_at(19);
    let (fraction, zone) = match rest.strip_prefix('.') {
        Some(r) if r.len() >= 6 && r[..6].bytes().all(|c| c.is_ascii_digit()) => rest.split_at(7),
        Some(_) => return None,
        None => ("", rest),
    };
    match zone {
        "" => Some(format!("{base}{fraction}+00:00")),
        "+00:00" => Some(text.to_string()),
        _ => None,
    }
}

/// GET /api/snmp/settings. None = serahkan ke Python.
pub fn view(conn: &Connection, cfg: &Config, can_edit: bool) -> Sql<Option<Value>> {
    let (Some(settings), Some(flow), Some(group_overrides)) =
        (alerts(conn)?, flow(conn)?, overrides(conn)?)
    else {
        return Ok(None);
    };
    let defaults: Row = ALERTS.iter().map(|l| (l.0.into(), json!(l.1))).collect();
    let general_defaults: Row = GENERAL.iter().map(|l| (l.0.into(), json!(l.1))).collect();
    let limits: Row = GENERAL
        .iter()
        .map(|l| (l.0.into(), json!([l.2, l.3])))
        .collect();
    let groups: BTreeSet<String> = conn
        .prepare("SELECT COALESCE(group_name, '') FROM snmp_devices")?
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<Sql<Vec<_>>>()?
        .iter()
        .map(|g| g.trim().to_string())
        .filter(|g| !g.is_empty())
        .collect();
    let mut digest = Row::new();
    for (key, default, low, high) in DIGEST {
        digest.insert(key.into(), json!(integer(conn, key, default, low, high)?));
    }
    let version = stored(conn, "snmp_default_version")?
        .filter(|v| ["1", "2c", "3"].contains(&v.as_str()))
        .unwrap_or_else(|| "2c".into());
    let community = stored(conn, "snmp_default_community")?;
    let mut new_device = json!({"snmp_version": version, "has_community": community.is_some()});
    if can_edit {
        new_device["community"] = json!(olt::decrypt(cfg, community.as_deref().unwrap_or("")));
    }
    let cycle: Value = stored(conn, "snmp_last_cycle")?
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_else(|| json!({}));
    let Some(cycle) = cycle.as_object() else {
        return Ok(None);
    };
    let at = match cycle.get("at") {
        None | Some(Value::Null) => Value::Null,
        Some(Value::String(s)) if s.is_empty() => Value::Null,
        Some(Value::String(s)) => match utc_iso(s) {
            Some(v) => json!(v),
            None => return Ok(None),
        },
        Some(_) => return Ok(None),
    };
    let count = |key: &str| cycle.get(key).cloned().unwrap_or(json!(0));
    let volume = if can_edit {
        let rows = |table: &str| {
            conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| {
                r.get::<_, i64>(0)
            })
        };
        json!({"raw": rows("snmp_samples")?, "hourly": rows("snmp_samples_hourly")?,
               "events": rows("snmp_events")?, "arp": rows("snmp_arp")?, "fdb": rows("snmp_fdb")?})
    } else {
        Value::Null
    };
    Ok(Some(json!({
        "success": true, "settings": settings, "defaults": defaults,
        "group_overrides": group_overrides, "flow_anomaly": flow, "groups": groups,
        "general": general(conn)?, "digest": digest,
        "general_defaults": general_defaults, "general_limits": limits,
        "new_device": new_device,
        "last_cycle": {"at": at, "secs": cycle.get("secs"), "devices": count("devices"),
                       "failed": count("failed")},
        "volume": volume,
    })))
}

/// Tulis bila berbeda; true = berubah.
fn put(conn: &Connection, key: &str, value: &str) -> Sql<bool> {
    let old: Option<Option<String>> = conn
        .query_row(
            "SELECT value FROM system_config WHERE key = ?1 LIMIT 1",
            [key],
            |r| r.get(0),
        )
        .optional()?;
    if old.flatten().as_deref() == Some(value) {
        return Ok(false);
    }
    set_config(conn, key, value)?;
    Ok(true)
}

enum Change {
    /// Tulis bila berbeda.
    Put(&'static str, String),
    /// Selalu dicatat berubah (ringkasan mingguan).
    Force(&'static str, String),
}

/// Semua masukan diperiksa dulu; None = serahkan ke Python.
fn plan(conn: &Connection, cfg: &Config, data: &Row) -> Sql<Option<Vec<Change>>> {
    let mut out = Vec::new();
    // Baca `data[key]` sebagai angka; keluar ke Python bila tak lazim.
    macro_rules! read {
        ($key:expr) => {
            match data.get($key).map(number) {
                None | Some(Some(None)) => continue,
                Some(Some(Some(v))) => v,
                Some(None) => return Ok(None),
            }
        };
    }
    for (at, (key, ..)) in ALERTS.into_iter().enumerate() {
        let v = read!(key);
        let value = clamped(at, v);
        // str() Python; snmp_err_threshold/rx_low tetap pecahan di dalam batas.
        let Some(text) = dumps(&value) else {
            return Ok(None);
        };
        out.push(Change::Put(key, text));
    }
    for (key, _, low, high) in GENERAL {
        let v = read!(key);
        out.push(Change::Put(
            key,
            (v.round_ties_even() as i64).clamp(low, high).to_string(),
        ));
    }
    match data.get("snmp_default_version") {
        Some(Value::String(v)) if ["1", "2c", "3"].contains(&v.as_str()) => {
            out.push(Change::Put("snmp_default_version", v.clone()));
        }
        _ => {}
    }
    if let Some(value) = data.get("snmp_default_community") {
        let text = match value {
            Value::Null => "",
            Value::String(s) => s.trim(),
            _ => return Ok(None),
        };
        let text: String = text.chars().take(100).collect();
        let current = olt::decrypt(
            cfg,
            stored(conn, "snmp_default_community")?
                .as_deref()
                .unwrap_or(""),
        );
        if text != current {
            let Some(secret) = olt::encrypt(cfg, &text) else {
                return Ok(None);
            };
            out.push(Change::Put("snmp_default_community", secret));
        }
    }
    for (key, _, low, high) in DIGEST {
        let v = match data.get(key) {
            None | Some(Value::Null | Value::Array(_) | Value::Object(_)) => continue,
            Some(Value::Number(n)) => match n.as_f64() {
                Some(v) => v.trunc() as i64,
                None => return Ok(None),
            },
            Some(Value::String(s)) => match s.parse::<i64>() {
                Ok(v) => v,
                Err(_) => return Ok(None),
            },
            Some(Value::Bool(b)) => i64::from(*b),
        };
        out.push(Change::Force(key, v.clamp(low, high).to_string()));
    }
    for (key, _, low, high) in FLOW {
        let v = read!(key);
        let text = if key == "flow_anomaly_enabled" {
            i64::from(v != 0.0).to_string()
        } else {
            // Batas int (1000) tetap int; lainnya round(v, 2) bertipe float.
            let value = if v > high {
                json!(high as i64)
            } else if v < low {
                if key == "flow_anomaly_factor" {
                    json!(low as i64)
                } else {
                    json!(low)
                }
            } else {
                json!(format!("{v:.2}").parse::<f64>().unwrap_or(v))
            };
            let Some(text) = dumps(&value) else {
                return Ok(None);
            };
            text
        };
        out.push(Change::Put(key, text));
    }
    Ok(Some(out))
}

/// PUT /api/snmp/settings.
pub fn save(conn: &Connection, cfg: &Config, data: &Row) -> Sql<Option<Reply>> {
    let Some(changes) = plan(conn, cfg, data)? else {
        return Ok(None);
    };
    let groups = match data.get("group_overrides") {
        None => None,
        Some(value) => match clean(value).and_then(|c| dumps(&json!(c))) {
            Some(text) => Some(text),
            None => return Ok(None),
        },
    };
    let mut changed = Vec::new();
    for change in changes {
        match change {
            Change::Put(key, value) => {
                if put(conn, key, &value)? {
                    changed.push(key);
                }
            }
            Change::Force(key, value) => {
                set_config(conn, key, &value)?;
                changed.push(key);
            }
        }
    }
    if let Some(text) = groups {
        if put(conn, OVERRIDES, &text)? {
            changed.push("group_overrides");
        }
    }
    let (Some(settings), Some(flow), Some(group_overrides)) =
        (alerts(conn)?, flow(conn)?, overrides(conn)?)
    else {
        return Ok(None);
    };
    let body = json!({"success": true, "settings": settings, "group_overrides": group_overrides,
        "flow_anomaly": flow, "general": general(conn)?});
    Ok(if changed.is_empty() {
        admin::ok(body)
    } else {
        admin::saved(
            body,
            Note {
                action: "snmp_settings",
                category: "monitoring",
                target: "SNMP".into(),
                detail: changed.join(", "),
            },
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_like_clamp_and_time() {
        assert_eq!(dumps(&clamped(6, 0.0)).unwrap(), "0.01");
        assert_eq!(dumps(&clamped(9, -50.0)).unwrap(), "-40");
        assert_eq!(dumps(&clamped(9, -25.0)).unwrap(), "-25.0");
        assert_eq!(
            utc_iso("2027-01-02T10:00:00.123456").as_deref(),
            Some("2027-01-02T10:00:00.123456+00:00")
        );
    }
}
