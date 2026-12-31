//! POST /api/olt/<id>/refresh-signal untuk OLT ZTE: walk SNMP lalu perbarui
//! status dan redaman, sama dengan `refresh_onu_signal`. Vendor lain tetap di
//! Python.

use crate::admin::{self, Me, Reply};
use crate::config::Config;
use crate::db;
use crate::olt as olts;
use crate::snmp_get::{walk, Entry};
use rusqlite::{params, Connection, OptionalExtension, Result as Sql};
use serde_json::json;
use std::collections::HashMap;
use time::OffsetDateTime;

const BASE: &str = "1.3.6.1.4.1.3902.1012.3";

type Key = (u64, u64);

fn integers(entries: &[Entry]) -> Option<HashMap<Key, i64>> {
    let mut out = HashMap::new();
    for (suffix, tag, value) in entries {
        if !matches!(tag, 0x02 | 0x41 | 0x42) || value.len() > 8 {
            return None;
        }
        let negative = *tag == 0x02 && value.first().is_some_and(|b| b & 0x80 != 0);
        let number = value
            .iter()
            .fold(if negative { -1 } else { 0 }, |n: i64, b| {
                n << 8 | i64::from(*b)
            });
        if let [a, b, ..] = suffix[..] {
            out.insert((a, b), number);
        }
    }
    Some(out)
}

/// `parse_serial`: 4 byte vendor ASCII, sisanya heksadesimal.
fn serial(raw: &[u8]) -> String {
    if raw.len() < 8 {
        return raw.iter().map(|b| char::from(*b)).collect();
    }
    let vendor: String = raw[..4]
        .iter()
        .map(|b| {
            if b.is_ascii() {
                char::from(*b)
            } else {
                '\u{fffd}'
            }
        })
        .collect();
    let rest: String = raw[4..].iter().map(|b| format!("{b:02X}")).collect();
    vendor + &rest
}

fn power(raw: Option<&i64>) -> Option<f64> {
    let raw = *raw.filter(|v| **v != 0 && **v != 0xffff)?;
    Some(((raw as f64 / 500.0 - 30.0) * 100.0).round() / 100.0)
}

fn reason(value: i64) -> String {
    const NAMES: [&str; 14] = [
        "",
        "Unknown",
        "LOS",
        "LOSi",
        "LOFi",
        "SFi",
        "LOAi",
        "LOAMi",
        "AuthFail",
        "PowerOff",
        "DeactiveSucc",
        "DeactiveFail",
        "Reboot",
        "Shutdown",
    ];
    usize::try_from(value)
        .ok()
        .and_then(|i| NAMES.get(i))
        .map_or_else(|| format!("Unknown({value})"), |n| n.to_string())
}

fn classify(oper: i64, dereg: i64, olt_rx: Option<f64>, onu_rx: Option<f64>) -> &'static str {
    let status = match oper {
        1 => "not_present",
        2 => "inactive",
        3 => "activating",
        4 | 5 => "online",
        6 => "dyinggasp",
        _ => "offline",
    };
    let silent = status == "online" && olt_rx.is_none() && onu_rx.is_none();
    if !silent && status != "inactive" {
        return status;
    }
    match reason(dereg).as_str() {
        r if r.contains("LOS") => "los",
        "PowerOff" => "dyinggasp",
        _ => "offline",
    }
}

struct Signal {
    oper: i64,
    dereg: i64,
    onu_rx: Option<f64>,
    tx: Option<f64>,
    olt_rx: Option<f64>,
}

/// None = SNMP tidak terjawab atau tipe nilainya tidak dikenal.
fn read(host: &str, port: u16, community: &str) -> Option<HashMap<String, Signal>> {
    let columns = [
        "28.1.1.5",
        "50.12.1.1.6",
        "50.12.1.1.7",
        "50.12.1.1.10",
        "50.12.1.1.11",
        "50.12.1.1.18",
    ];
    let tables: Vec<Vec<Entry>> = std::thread::scope(|scope| {
        let jobs: Vec<_> = columns
            .iter()
            .map(|c| scope.spawn(move || walk(host, port, community, &format!("{BASE}.{c}"))))
            .collect();
        jobs.into_iter()
            .map(|job| job.join().ok().flatten())
            .collect::<Option<Vec<_>>>()
    })?;
    let [oper, dereg, rx, tx, olt_rx] = [1, 2, 3, 4, 5].map(|i| integers(&tables[i]));
    let (oper, dereg, rx, tx, olt_rx) = (oper?, dereg?, rx?, tx?, olt_rx?);
    let mut out = HashMap::new();
    for (suffix, _, value) in &tables[0] {
        let [a, b, ..] = suffix[..] else {
            continue;
        };
        let name = serial(value);
        if name.is_empty() {
            continue;
        }
        let key = (a, b);
        out.insert(
            name,
            Signal {
                oper: oper.get(&key).copied().unwrap_or(0),
                dereg: dereg.get(&key).copied().unwrap_or(0),
                onu_rx: power(rx.get(&key)),
                tx: power(tx.get(&key)),
                olt_rx: power(olt_rx.get(&key)),
            },
        );
    }
    Some(out)
}

pub fn run(conn: &mut Connection, cfg: &Config, me: &Me, olt: i64) -> Sql<Option<Reply>> {
    if !me.has("view_onus") {
        return Ok(None);
    }
    let found: Option<(String, String, String, i64)> = conn
        .query_row(
            "SELECT lower(COALESCE(NULLIF(vendor, ''), 'zte')), COALESCE(ip_address, ''),
                    COALESCE(snmp_community, ''), COALESCE(NULLIF(snmp_port, 0), 161)
             FROM olts WHERE id = ?1",
            [olt],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()?;
    let Some((_, host, stored, port)) =
        found.filter(|(vendor, host, ..)| vendor == "zte" && !host.is_empty())
    else {
        return Ok(None);
    };
    let Ok(port) = u16::try_from(port) else {
        return Ok(None);
    };
    let mut community = olts::decrypt(cfg, &stored);
    if community.is_empty() {
        community = "public".into();
    }
    let Some(signals) = read(&host, port, &community) else {
        return Ok(admin::ok(json!({
            "success": false,
            "message": "SNMP OLT tidak menjawab (cek community dan port SNMP)",
        })));
    };
    let now = db::timestamps(OffsetDateTime::now_utc()).0;
    let tx = conn.transaction()?;
    let onus = {
        let mut query = tx.prepare(
            "SELECT id, COALESCE(serial_number, ''), status, COALESCE(name, ''),
                    frame || '/' || slot || '/' || port || ':' || onu_id
             FROM onus WHERE olt_id = ?1",
        )?;
        let rows = query.query_map([olt], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<String>>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
            ))
        })?;
        rows.collect::<Sql<Vec<_>>>()?
    };
    let (mut updated, mut changed) = (0, 0);
    for (id, sn, status, name, place) in &onus {
        let Some(signal) = signals.get(sn) else {
            continue;
        };
        let new = classify(signal.oper, signal.dereg, signal.olt_rx, signal.onu_rx);
        let why = reason(signal.dereg);
        if status.as_deref() != Some(new) {
            tx.execute(
                "INSERT INTO onu_status_history (onu_id, olt_id, onu_name, onu_index,
                     serial_number, old_status, new_status, dereg_reason, rx_power,
                     source, created_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'refresh', ?10)",
                params![
                    id,
                    olt,
                    name,
                    place,
                    sn,
                    status,
                    new,
                    why,
                    signal.olt_rx,
                    now
                ],
            )?;
            tx.execute(
                "UPDATE onus SET status = ?1, oper_state = ?2 WHERE id = ?3",
                params![new, signal.oper, id],
            )?;
            changed += 1;
        }
        if new == "online" {
            tx.execute(
                "UPDATE onus SET rx_power = COALESCE(?1, rx_power),
                     onu_rx_power = COALESCE(?2, onu_rx_power),
                     tx_power = COALESCE(?3, tx_power) WHERE id = ?4",
                params![signal.olt_rx, signal.onu_rx, signal.tx, id],
            )?;
        } else {
            tx.execute(
                "UPDATE onus SET rx_power = NULL, tx_power = NULL, onu_rx_power = NULL
                 WHERE id = ?1",
                [id],
            )?;
        }
        tx.execute(
            "UPDATE onus SET last_dereg_reason = ?1, last_seen = ?2 WHERE id = ?3",
            params![why, now, id],
        )?;
        updated += 1;
    }
    tx.commit()?;
    Ok(admin::ok(json!({
        "success": true, "updated": updated, "total": onus.len(), "status_changed": changed,
    })))
}
