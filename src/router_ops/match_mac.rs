//! Pencocokan MAC sesi PPPoE ↔ ONU (mac_match.py + rute /api/mikrotik/mac-match).

use super::{devices, field, Entry, Me};
use crate::{
    admin::{self, Note, Reply},
    config::Config,
    poll::{
        pppoe::{mac, name_is_usable},
        routeros::Client,
    },
};
use rusqlite::{params, Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::time::Duration;

#[derive(Debug, PartialEq)]
struct Match {
    session: usize,
    onu: usize,
    delta: i64,
    label: String,
    collision: bool,
}

/// match_sessions: `callers` = caller-id tiap sesi, `onus` = MAC ONU (12 heksa).
fn match_sessions(callers: &[&str], onus: &[String], strip: usize, offset: i64) -> Vec<Match> {
    let number = |m: &str| i64::from_str_radix(m, 16).unwrap_or(0);
    let keep = 12 - 2 * strip;
    let mut raw = Vec::new();
    for (session, caller) in callers.iter().enumerate() {
        let caller = mac(caller);
        if caller.is_empty() {
            continue;
        }
        let value = number(&caller);
        let mut ranked: Vec<(i64, &str, usize)> = onus
            .iter()
            .enumerate()
            .filter(|(_, m)| {
                if offset != 0 {
                    m[..6] == caller[..6] && (value - number(m)).abs() <= offset
                } else {
                    m[..keep] == caller[..keep]
                }
            })
            .map(|(i, m)| ((value - number(m)).abs(), m.as_str(), i))
            .collect();
        ranked.sort_by(|a, b| (a.0, a.1).cmp(&(b.0, b.1)));
        let Some(&(best, text, onu)) = ranked.first() else {
            continue;
        };
        let ambiguous = if offset != 0 {
            ranked.get(1).is_some_and(|r| r.0 == best)
        } else {
            ranked.len() > 1
        };
        let delta = value - number(text);
        let label = match (offset, delta, strip) {
            (0, _, 0) | (1.., 0, _) => "exact".to_string(),
            (0, _, _) => format!("partial-{strip}"),
            _ => format!("offset{delta:+}"),
        };
        raw.push(Match {
            session,
            onu,
            delta,
            label,
            collision: ambiguous,
        });
    }
    let mut claims = HashMap::new();
    for m in &raw {
        *claims.entry(m.onu).or_insert(0) += 1;
    }
    for m in &mut raw {
        m.collision |= claims[&m.onu] > 1;
    }
    raw
}

struct Onu {
    id: i64,
    index: Option<i64>,
    name: String,
    serial: String,
    olt: i64,
}

fn onus(conn: &Connection, only_unnamed: bool) -> Sql<Vec<Onu>> {
    let all: Vec<Onu> = conn
        .prepare(
            "SELECT n.id, n.onu_index, n.name, n.serial_number, n.olt_id
             FROM onus n LEFT JOIN olts o ON o.id = n.olt_id
             WHERE coalesce(nullif(o.vendor, ''), 'zte') <> 'zte'
             ORDER BY n.id",
        )?
        .query_map([], |r| {
            Ok(Onu {
                id: r.get(0)?,
                index: r.get(1)?,
                name: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                serial: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                olt: r.get::<_, Option<i64>>(4)?.unwrap_or(0),
            })
        })?
        .collect::<Sql<_>>()?;
    Ok(all
        .into_iter()
        .filter(|o| !mac(&o.serial).is_empty())
        .filter(|o| !only_unnamed || !name_is_usable(&o.name))
        .collect())
}

/// GET. None = parameter tak lazim atau ada router gagal (Python yang menjawab).
pub(super) fn preview(conn: &Connection, cfg: &Config, query: Option<&str>) -> Sql<Option<Value>> {
    let arg = |name: &str| {
        form_urlencoded::parse(query.unwrap_or("").as_bytes())
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.into_owned())
    };
    let int = |name: &str, top: i64| match arg(name).filter(|v| !v.is_empty()) {
        None => Some(0),
        Some(v) => v
            .bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| v.parse::<i64>().ok())
            .flatten()
            .map(|n| n.min(top)),
    };
    let (Some(strip), Some(offset)) = (int("strip", 3), int("offset", 64)) else {
        return Ok(None);
    };
    let only_unnamed = arg("unnamed").is_none_or(|v| v == "1");

    let mut routers = devices(conn, cfg, true)?;
    routers.sort_by_key(|d| d.id);
    let mut sessions: Vec<(Entry, String)> = Vec::new();
    for d in &routers {
        let found = Client::connect(&d.router, Duration::from_secs(15))
            .and_then(|mut c| c.print("ppp/active"));
        let Ok(found) = found else {
            return Ok(None);
        };
        sessions.extend(found.into_iter().map(|s| (s, d.name.clone())));
    }
    let onus = onus(conn, only_unnamed)?;
    let callers: Vec<&str> = sessions
        .iter()
        .map(|(s, _)| field(s, "caller-id"))
        .collect();
    let macs: Vec<String> = onus.iter().map(|o| mac(&o.serial)).collect();
    let strip = usize::try_from(strip).unwrap_or(0);
    let found = match_sessions(&callers, &macs, strip, offset);
    let matches: Vec<Value> = found
        .iter()
        .map(|m| {
            let (session, device) = &sessions[m.session];
            let o = &onus[m.onu];
            json!({
                "onu_id": o.id, "onu_index": o.index, "onu_name": o.name, "serial": o.serial,
                "olt_id": o.olt, "session_name": field(session, "name"),
                "caller_id": field(session, "caller-id"),
                "address": field(session, "address"), "uptime": field(session, "uptime"),
                "device": device, "match": m.label, "delta": m.delta,
                "collision": m.collision,
            })
        })
        .collect();
    Ok(Some(json!({
        "success": true, "matches": matches,
        "collisions": found.iter().filter(|m| m.collision).count(),
        "sessions": sessions.len(), "onus_scanned": onus.len(), "device_errors": [],
    })))
}

/// POST: tulis username sesi ke nama ONU (dan pppoe bila kosong).
pub(super) fn apply(conn: &Connection, me: &Me, data: &Map<String, Value>) -> Sql<Option<Reply>> {
    if !me.has("edit_onu_name") {
        return Ok(None);
    }
    let Some(pairs) = data.get("pairs").and_then(Value::as_array) else {
        return Ok(None);
    };
    if pairs.len() > 500 {
        return Ok(None);
    }
    // Semua isian diperiksa dulu; bentuk tak lazim diserahkan ke Python.
    let mut list = Vec::new();
    for pair in pairs {
        let onu = pair.get("onu_id").and_then(Value::as_i64);
        let name = pair.get("name").and_then(Value::as_str);
        match (onu, name) {
            (Some(onu), Some(name)) if name.is_ascii() => {
                list.push((onu, name.trim().chars().take(120).collect::<String>()));
            }
            _ => return Ok(None),
        }
    }
    let (mut updated, mut errors) = (0, Vec::new());
    for (onu, name) in list {
        let valid = !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_@.-".contains(&b));
        if !valid {
            errors.push(format!("#{onu}: nama tidak valid"));
            continue;
        }
        let found = conn
            .query_row("SELECT 1 FROM onus WHERE id = ?1", [onu], |_| Ok(()))
            .optional()?;
        if found.is_none() {
            errors.push(format!("#{onu}: ONU tidak ditemukan"));
            continue;
        }
        conn.execute(
            "UPDATE onus SET name = ?1,
             pppoe = CASE WHEN pppoe IS NULL OR pppoe = '' THEN ?1 ELSE pppoe END
             WHERE id = ?2",
            params![name, onu],
        )?;
        updated += 1;
    }
    Ok(admin::saved(
        json!({"success": true, "updated": updated, "errors": errors}),
        Note {
            action: "mikrotik_mac_match",
            category: "settings",
            target: "onus".into(),
            detail: format!("applied {updated} names from PPPoE/MAC match"),
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cocok_persis_selisih_dan_bentrok() {
        let onus = vec!["AABBCC000050".to_string(), "AABBCC0000FF".to_string()];
        let found = match_sessions(&["aa:bb:cc:00:00:51", "AA-BB-CC-00-01-00"], &onus, 0, 2);
        let labels: Vec<_> = found
            .iter()
            .map(|m| (m.label.as_str(), m.collision))
            .collect();
        assert_eq!(labels, [("offset+1", false), ("offset+1", false)]);
        let found = match_sessions(&["AA:BB:CC:00:00:11"], &onus, 1, 0);
        assert_eq!(
            (found[0].label.as_str(), found[0].collision),
            ("partial-1", true)
        );
    }
}
