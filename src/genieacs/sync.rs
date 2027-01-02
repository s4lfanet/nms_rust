//! Sinkron tautan ONU ↔ perangkat GenieACS (genieacs_client.sync_device_maps).

use super::{Nbi, Sent};
use crate::admin::{self, Note, Reply};
use rusqlite::{params, Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Value};
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};

const PAGE: usize = 500;
const PROJECTION: &str = "_id,_lastInform,\
    InternetGatewayDevice.DeviceInfo.ModelName,InternetGatewayDevice.DeviceInfo.Manufacturer,\
    Device.DeviceInfo.ModelName,Device.DeviceInfo.Manufacturer";

struct Device {
    id: String,
    serial: String,
    mac: String,
    /// Waktu lapor dalam format kolom DateTime.
    inform: Option<String>,
}

/// `str(props.get(a) or props.get(b) or '')`; None = tipe yang tidak lazim.
fn first(props: &Value, keys: &[&str]) -> Option<String> {
    for key in keys {
        match props.get(key) {
            None | Some(Value::Null) => {}
            Some(Value::String(s)) if s.is_empty() => {}
            Some(Value::String(s)) => return Some(s.clone()),
            Some(_) => return None,
        }
    }
    Some(String::new())
}

/// Segmen serial `_id`: 16 hex = 4 huruf ASCII + 4 byte hex.
fn serial_from_id(id: &str) -> String {
    let segment = id.rsplit('-').next().unwrap_or("");
    if segment.len() != 16 || !segment.bytes().all(|b| b.is_ascii_hexdigit()) {
        return segment.to_string();
    }
    let raw: Vec<u8> = (0..8)
        .filter_map(|i| u8::from_str_radix(&segment[i * 2..i * 2 + 2], 16).ok())
        .collect();
    if raw[..4].iter().all(|b| (32..127).contains(b)) {
        let tail: String = raw[4..].iter().map(|b| format!("{b:02X}")).collect();
        format!("{}{tail}", String::from_utf8_lossy(&raw[..4]))
    } else {
        segment.to_string()
    }
}

/// None = bentuk waktu di luar ISO dengan zona (Python yang mengurai).
fn stored(value: &str) -> Option<Option<String>> {
    if value.is_empty() {
        return Some(None);
    }
    let at = OffsetDateTime::parse(value, &Rfc3339).ok()?;
    Some(Some(crate::db::timestamps(at.to_offset(UtcOffset::UTC)).0))
}

fn device(doc: &Value) -> Option<Device> {
    if !doc.is_object() {
        return None;
    }
    let props = doc.get("_props").unwrap_or(doc);
    if !props.is_object() {
        return None;
    }
    let id = first(doc, &["_id"])?;
    let mut serial = first(props, &["SerialNumber", "X_ZTE_TECOM.SerialNumber"])?;
    if serial.is_empty() && !id.is_empty() {
        serial = serial_from_id(&id);
    }
    let mac = first(
        props,
        &[
            "InternetGatewayDevice.DeviceInfo.ManufacturerCPE.MACAddress",
            "MACAddress",
        ],
    )?;
    let inform = stored(&first(props, &["LastInform", "_lastInform"])?)?;
    Some(Device {
        id,
        serial,
        mac,
        inform,
    })
}

/// None = gagal tersambung atau jawaban tak terbaca (baca saja, aman diulang Python).
fn fetch(server: &Nbi) -> Option<Vec<Device>> {
    let mut docs = Vec::new();
    for page in 0..200 {
        let target = format!(
            "/devices?projection={PROJECTION}&limit={PAGE}&skip={}",
            page * PAGE
        );
        let Sent::Done(status, body) = server.send("GET", &target, None) else {
            return None;
        };
        if status != 200 {
            return Some(Vec::new());
        }
        let Value::Array(list) = serde_json::from_slice(&body).ok()? else {
            break;
        };
        let full = list.len() >= PAGE;
        docs.extend(list);
        if !full {
            break;
        }
    }
    docs.iter().map(device).collect()
}

fn norm_mac(text: &str) -> String {
    let hex: String = text
        .chars()
        .filter(char::is_ascii_hexdigit)
        .collect::<String>()
        .to_ascii_uppercase();
    if hex.len() == 12 {
        hex
    } else {
        String::new()
    }
}

fn matching<'a>(serial: &str, devices: &'a [Device]) -> Option<(&'a Device, &'static str)> {
    let upper = serial.to_uppercase();
    if !upper.is_empty() {
        if let Some(found) = devices.iter().find(|d| d.serial.to_uppercase() == upper) {
            return Some((found, "serial"));
        }
    }
    let mac = norm_mac(serial);
    if mac.is_empty() {
        return None;
    }
    let tail = |m: &str| i32::from_str_radix(&m[10..], 16).unwrap_or(-9);
    devices
        .iter()
        .find(|d| {
            let other = norm_mac(&d.mac);
            !other.is_empty()
                && (other == mac
                    || (other[..10] == mac[..10] && (tail(&other) - tail(&mac)).abs() <= 1))
        })
        .map(|d| (d, "mac"))
}

/// Terapkan hasil ke tabel tautan. → (cocok, jumlah ONU).
fn apply(conn: &Connection, devices: &[Device]) -> Sql<(usize, usize)> {
    let now = crate::db::timestamps(OffsetDateTime::now_utc()).0;
    let tx = conn.unchecked_transaction()?;
    let onus: Vec<(i64, Option<String>)> = {
        let mut query = tx.prepare("SELECT id, serial_number FROM onus")?;
        let rows = query.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        rows.collect::<Sql<_>>()?
    };
    let mut matched = 0;
    for (onu, serial) in &onus {
        let existing: Option<(i64, Option<String>, Option<bool>)> = tx
            .query_row(
                "SELECT id, device_id, pinned FROM genieacs_device_map WHERE onu_id = ?1 LIMIT 1",
                [onu],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        if let Some((row, Some(pinned_to), Some(true))) = &existing {
            // Pin manual: tetap, hanya waktu lapor yang diperbarui.
            if let Some(found) = devices.iter().rev().find(|d| &d.id == pinned_to) {
                tx.execute(
                    "UPDATE genieacs_device_map SET last_inform = ?2 WHERE id = ?1",
                    params![row, found.inform],
                )?;
            }
            continue;
        }
        match matching(serial.as_deref().unwrap_or(""), devices) {
            Some((found, method)) if !found.id.is_empty() => {
                // Waktu lapor mengikuti dokumen terakhir ber-_id sama (dict Python).
                let inform = devices
                    .iter()
                    .rev()
                    .find(|d| d.id == found.id)
                    .and_then(|d| d.inform.clone());
                match &existing {
                    Some((row, ..)) => tx.execute(
                        "UPDATE genieacs_device_map SET device_id = ?2, match_method = ?3,
                         last_synced_at = ?4, last_inform = ?5 WHERE id = ?1",
                        params![row, found.id, method, now, inform],
                    )?,
                    None => tx.execute(
                        "INSERT INTO genieacs_device_map
                         (onu_id, device_id, match_method, pinned, last_synced_at, last_inform)
                         VALUES (?1, ?2, ?3, 0, ?4, ?5)",
                        params![onu, found.id, method, now, inform],
                    )?,
                };
                matched += 1;
            }
            _ => {
                if let Some((row, ..)) = &existing {
                    tx.execute("DELETE FROM genieacs_device_map WHERE id = ?1", [row])?;
                }
            }
        }
    }
    tx.commit()?;
    Ok((matched, onus.len()))
}

/// `server` None = URL NBI belum diisi.
pub(super) fn run(conn: &Connection, server: Option<&Nbi>) -> Sql<Option<Reply>> {
    let devices = match server {
        Some(server) => match fetch(server) {
            Some(devices) => devices,
            None => return Ok(None),
        },
        None => Vec::new(),
    };
    let (matched, total, errors) = if devices.is_empty() {
        (0, 0, vec!["No devices fetched from GenieACS"])
    } else {
        let (matched, total) = apply(conn, &devices)?;
        (matched, total, Vec::new())
    };
    Ok(admin::saved(
        json!({"success": true, "matched": matched, "total": total, "errors": errors}),
        Note {
            action: "genieacs_sync",
            category: "settings",
            target: String::new(),
            detail: format!("matched {matched}/{total}"),
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serial_and_matching() {
        assert_eq!(serial_from_id("00-F670-4857544390D5ADAA"), "HWTC90D5ADAA");
        assert_eq!(serial_from_id("00-F670-ZTEG1234"), "ZTEG1234");
        let devices = [Device {
            id: "a".into(),
            serial: "x".into(),
            mac: "AA:BB:CC:DD:EE:11".into(),
            inform: None,
        }];
        assert_eq!(matching("AABBCCDDEE10", &devices).map(|m| m.1), Some("mac"));
        assert!(matching("AABBCCDDEE13", &devices).is_none());
    }
}
