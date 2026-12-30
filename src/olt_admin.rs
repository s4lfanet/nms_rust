//! Ubah atau hapus OLT, dan pindah ONU (hanya database). Data tidak ada,
//! isian tidak lazim, atau target penuh → `None` (Python, belum ada yang diubah).

use crate::{
    admin::{self, Me, Note, Reply},
    config::Config,
    files::remove_images,
    olt,
};
use rusqlite::{params, types::Value as Sqlite, Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};
use std::collections::HashSet;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum OltOp {
    Create,
    Delete(i64),
    Move(i64),
    Update(i64),
}

pub fn route(method: &str, path: &str) -> Option<OltOp> {
    let number = |id: &str| {
        let digits = !id.is_empty() && id.len() <= 9 && id.bytes().all(|b| b.is_ascii_digit());
        digits.then(|| id.parse::<i64>().ok()).flatten()
    };
    match method {
        "POST" if path == "/api/olt" => Some(OltOp::Create),
        "PUT" => number(path.strip_prefix("/api/olt/")?).map(OltOp::Update),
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

/// Hapus satu ONU beserta barisnya, lalu hitung ulang jumlah ONU pada OLT.
pub(crate) fn delete_onu_row(conn: &Connection, onu: i64, olt: i64) -> Sql<()> {
    let tx = conn.unchecked_transaction()?;
    tx.execute(
        "UPDATE ftth_odp_port SET onu_id = NULL, status = 'available' WHERE onu_id = ?1",
        [onu],
    )?;
    for table in ONU_ROWS {
        tx.execute(&format!("DELETE FROM {table} WHERE onu_id = ?1"), [onu])?;
    }
    tx.execute("DELETE FROM onus WHERE id = ?1", [onu])?;
    let count =
        |status: &str| format!("(SELECT count(*) FROM onus WHERE olt_id = ?1 AND {status})");
    let known = ["online", "los", "dyinggasp", "offline"];
    let mut set = vec![format!("total_onu = {}", count("1"))];
    for status in known {
        set.push(format!(
            "{status}_onu = {}",
            count(&format!("status = '{status}'"))
        ));
    }
    let other = "COALESCE(status, '') NOT IN ('online', 'los', 'dyinggasp', 'offline')";
    set.push(format!("other_onu = {}", count(other)));
    tx.execute(
        &format!("UPDATE olts SET {} WHERE id = ?1", set.join(", ")),
        [olt],
    )?;
    tx.commit()
}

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

/// create_olt. Isian bertipe tidak lazim → `None`. `created` diisi id baru
/// agar pemanggil memicu sync awal di Python.
pub fn create(
    conn: &Connection,
    cfg: &Config,
    me: &Me,
    data: &Map<String, Value>,
    created: &std::sync::OnceLock<i64>,
) -> Sql<Option<Reply>> {
    if !me.has("settings_ip_olts") {
        return Ok(None);
    }
    let text = |key: &str, fallback: &str| match data.get(key) {
        None => Some(fallback.to_string()),
        Some(value) => value.as_str().map(str::to_string),
    };
    let int = |key: &str, fallback: i64| match data.get(key) {
        None => Some(fallback),
        Some(Value::String(s)) => s.parse().ok(),
        Some(value) => value.as_i64(),
    };
    let flag = |key: &str, fallback: bool| match data.get(key) {
        None => Some(fallback),
        Some(value) => value.as_bool(),
    };
    let secret = |key: &str, fallback: &str| olt::encrypt(cfg, &text(key, fallback)?);
    let (
        Some(name),
        Some(ip),
        Some(model),
        Some(vendor),
        Some(community),
        Some(community_write),
        Some(snmp_port),
        Some(telnet_enabled),
        Some(telnet_port),
        Some(web_port),
        Some(ssh_enabled),
        Some(ssh_port),
        Some(user),
        Some(password),
        Some(interval),
    ) = (
        text("name", ""),
        text("ip_address", ""),
        text("model", "C320"),
        text("vendor", "zte"),
        secret("snmp_community", "public"),
        secret("snmp_community_write", ""),
        int("snmp_port", 161),
        flag("telnet_enabled", true),
        int("telnet_port", 23),
        int("web_port", 80),
        flag("ssh_enabled", false),
        int("ssh_port", 22),
        text("cli_username", ""),
        secret("cli_password", ""),
        int("polling_interval", 300),
    )
    else {
        return Ok(None);
    };
    conn.execute(
        "INSERT INTO olts (name, ip_address, model, vendor, snmp_community, snmp_community_write,
            snmp_port, telnet_enabled, telnet_port, web_port, ssh_enabled, ssh_port, cli_username,
            cli_password, polling_interval, firmware_version, snmp_enabled, monitoring_enabled,
            auto_backup_enabled, auto_backup_interval, auto_backup_unit, auto_backup_time,
            is_online, uptime, total_fan, total_onu, online_onu, los_onu, dyinggasp_onu,
            offline_onu, other_onu, connection_status, snmp_status, telnet_status, register_mode,
            created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, '', 1, 1,
            0, 24, 'hours', '', 0, 0, 0, 0, 0, 0, 0, 0, 0, 'disconnected', 'disconnected',
            'disconnected', 'telnet', ?16)",
        params![
            name,
            ip,
            model,
            vendor,
            community,
            community_write,
            snmp_port,
            telnet_enabled,
            telnet_port,
            web_port,
            ssh_enabled,
            ssh_port,
            user,
            password,
            interval,
            crate::db::now_stored()
        ],
    )?;
    let id = conn.last_insert_rowid();
    let _ = created.set(id);
    Ok(admin::saved(
        json!({"success": true, "id": id}),
        Note {
            action: "olt_create",
            category: "olt",
            detail: format!("Created OLT {name} ({ip})"),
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

/// Nilai isian sesuai tipe kolom; tipe lain ditangani Python.
fn column(cfg: &Config, key: &str, value: &Value) -> Option<Option<Sqlite>> {
    let kept = match key {
        "name" | "ip_address" | "model" | "vendor" | "cli_username" => {
            Sqlite::Text(value.as_str()?.to_string())
        }
        "snmp_port" | "telnet_port" | "web_port" | "ssh_port" | "polling_interval" => {
            Sqlite::Integer(value.as_i64()?)
        }
        "telnet_enabled" | "ssh_enabled" | "monitoring_enabled" => {
            Sqlite::Integer(value.as_bool()?.into())
        }
        // Kosong atau masih tersamar (***) berarti tidak diganti.
        "cli_password" | "snmp_community" | "snmp_community_write" => match value {
            Value::Null => return Some(None),
            Value::String(text) if text.is_empty() || text.starts_with("***") => return Some(None),
            _ => Sqlite::Text(olt::encrypt(cfg, value.as_str()?)?),
        },
        _ => return Some(None),
    };
    Some(Some(kept))
}

fn update(
    conn: &Connection,
    cfg: &Config,
    olt: i64,
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    let plain = |key: &String| key.bytes().all(|b| b.is_ascii_lowercase() || b == b'_');
    let found: Option<Option<String>> = conn
        .query_row("SELECT name FROM olts WHERE id = ?1", [olt], |r| r.get(0))
        .optional()?;
    let Some(Some(mut name)) = found else {
        return Ok(None);
    };
    if !data.keys().all(plain) {
        return Ok(None);
    }
    // Semua isian diperiksa dulu, baru ditulis.
    let mut changes = Vec::new();
    for (key, value) in data {
        let Some(change) = column(cfg, key, value) else {
            return Ok(None);
        };
        if let Some(kept) = change {
            if let ("name", Sqlite::Text(text)) = (key.as_str(), &kept) {
                name.clone_from(text);
            }
            changes.push((key, kept));
        }
    }
    let tx = conn.unchecked_transaction()?;
    for (key, value) in changes {
        // `key` hanya nama kolom yang dikenali `column`.
        tx.execute(
            &format!("UPDATE olts SET {key} = ?1 WHERE id = ?2"),
            params![value, olt],
        )?;
    }
    tx.commit()?;
    let fields: Vec<String> = data.keys().map(|k| format!("'{k}'")).collect();
    Ok(admin::saved(
        json!({"success": true, "id": olt}),
        Note {
            action: "olt_update",
            category: "olt",
            detail: format!("Updated OLT {name} — fields: [{}]", fields.join(", ")),
            target: name,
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
        OltOp::Update(olt) if me.has("settings_ip_olts") => update(conn, cfg, olt, data),
        _ => Ok(None),
    }
}
