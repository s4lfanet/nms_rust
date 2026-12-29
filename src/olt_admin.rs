//! Hapus OLT beserta datanya, dan pindah ONU (hanya database). Data tidak ada,
//! isian tidak lazim, atau target penuh → `None` (Python, belum ada yang diubah).

use crate::{
    admin::{self, Me, Note, Reply},
    config::Config,
    files::remove_images,
};
use rusqlite::{params, Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};
use std::collections::HashSet;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum OltOp {
    Delete(i64),
    Move(i64),
}

pub fn route(method: &str, path: &str) -> Option<OltOp> {
    let number = |id: &str| {
        let digits = !id.is_empty() && id.len() <= 9 && id.bytes().all(|b| b.is_ascii_digit());
        digits.then(|| id.parse::<i64>().ok()).flatten()
    };
    match method {
        "DELETE" => number(path.strip_prefix("/api/olt/")?).map(OltOp::Delete),
        "POST" => {
            let id = path.strip_prefix("/api/onu/")?.strip_suffix("/move")?;
            number(id).map(OltOp::Move)
        }
        _ => None,
    }
}

/// Baris yang menempel pada ONU (helpers.delete_onu_dependents).
const ONU_ROWS: [&str; 10] = [
    "onu_link_states",
    "onu_status_history",
    "onu_rx_samples",
    "onu_rx_hourly",
    "onu_anomaly",
    "genieacs_device_map",
    "acs_device_map",
    "onu_config_lock",
    "onu_config_owner",
    "pppoe_session_events",
];

/// Tabel anak OLT yang dihapus (urutan delete_olt Python).
const OLT_ROWS: [&str; 18] = [
    "onus",
    "sync_jobs",
    "traffic_logs",
    "fans",
    "olt_cards",
    "olt_uplinks",
    "olt_pon_ports",
    "onu_vlans",
    "onu_types",
    "speed_profiles",
    "wan_ip_profiles",
    "olt_sync_status",
    "notifications",
    "alert_history",
    "olt_config_backups",
    "traffic_log_hourly",
    "metric_history",
    "maintenance_windows",
];

fn delete(conn: &Connection, cfg: &Config, olt: i64) -> Sql<Option<Reply>> {
    let found: Option<(Option<String>, Option<String>)> = conn
        .query_row(
            "SELECT name, ip_address FROM olts WHERE id = ?1",
            [olt],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((Some(name), Some(ip))) = found else {
        return Ok(None);
    };
    let tx = conn.unchecked_transaction()?;
    let onus = "SELECT id FROM onus WHERE olt_id = ?1";
    tx.execute(
        &format!(
            "UPDATE ftth_odp_port SET onu_id = NULL, status = 'available' WHERE onu_id IN ({onus})"
        ),
        [olt],
    )?;
    for table in ONU_ROWS {
        tx.execute(
            &format!("DELETE FROM {table} WHERE onu_id IN ({onus})"),
            [olt],
        )?;
    }
    for table in OLT_ROWS {
        tx.execute(&format!("DELETE FROM {table} WHERE olt_id = ?1"), [olt])?;
    }
    for (table, column) in [
        ("ftth_otb", "olt_id"),
        ("ftth_pon_port", "olt_id"),
        ("tr069_profiles", "default_olt_id"),
    ] {
        tx.execute(
            &format!("UPDATE {table} SET {column} = NULL WHERE {column} = ?1"),
            [olt],
        )?;
    }
    tx.execute("DELETE FROM olts WHERE id = ?1", [olt])?;
    tx.commit()?;
    // Foto yang gagal dihapus tidak membatalkan penghapusan OLT.
    let _ = remove_images(&cfg.instance.join("olt_images"), &olt.to_string());
    Ok(admin::saved(
        json!({"success": true, "message": format!("OLT \"{name}\" deleted successfully.")}),
        Note {
            action: "olt_delete",
            category: "olt",
            detail: format!("Deleted OLT {name} ({ip})"),
            target: name,
        },
    ))
}

fn move_onu(conn: &Connection, onu: i64, data: &Map<String, Value>) -> Sql<Option<Reply>> {
    type Place = (
        Option<i64>,
        Option<i64>,
        Option<i64>,
        Option<i64>,
        Option<i64>,
    );
    let found: Option<Place> = conn
        .query_row(
            "SELECT olt_id, frame, slot, port, onu_id FROM onus WHERE id = ?1",
            [onu],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?;
    let Some((Some(olt), Some(frame), slot, port, current)) = found else {
        return Ok(None);
    };
    let wanted = |key: &str, fallback: Option<i64>| match data.get(key) {
        None => fallback,
        Some(value) => value.as_i64(),
    };
    let (Some(card), Some(pon)) = (wanted("card", slot), wanted("pon", port)) else {
        return Ok(None);
    };
    let automatic = data
        .get("onu_id_mode")
        .is_none_or(|mode| mode.as_str() == Some("auto"));
    let id = if automatic {
        let used: HashSet<i64> = conn
            .prepare(
                "SELECT onu_id FROM onus WHERE olt_id = ?1 AND frame = ?2 AND slot = ?3
                 AND port = ?4 AND id != ?5 AND onu_id IS NOT NULL",
            )?
            .query_map(params![olt, frame, card, pon, onu], |r| r.get(0))?
            .collect::<Sql<_>>()?;
        (1..129).find(|i| !used.contains(i))
    } else {
        wanted("onu_id_value", current).filter(|i| (1..=128).contains(i))
    };
    let Some(id) = id else {
        return Ok(None);
    };
    conn.execute(
        "UPDATE onus SET slot = ?1, port = ?2, onu_id = ?3 WHERE id = ?4",
        params![card, pon, id, onu],
    )?;
    let place = format!("{frame}/{card}/{pon}:{id}");
    Ok(admin::saved(
        json!({"success": true, "message": format!("ONU moved to {place}")}),
        Note {
            action: "onu_move",
            category: "onu",
            detail: format!("Moved to {place}"),
            target: place,
        },
    ))
}

pub fn run(
    conn: &Connection,
    cfg: &Config,
    me: &Me,
    op: OltOp,
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    match op {
        OltOp::Delete(olt) if me.has("settings_ip_olts") => delete(conn, cfg, olt),
        OltOp::Move(onu) if me.has("configure_onu") => move_onu(conn, onu, data),
        _ => Ok(None),
    }
}
