//! Simpan hasil sync ke database (`sync_helper.py: _save_sync_result`). Satu transaksi; Python commit tiap 100 ONU.
//!
//! Beda yang disengaja: baris ONU usang yang dihapus karena serialnya pindah
//! posisi ikut dibersihkan data turunannya. Python hanya menghapus barisnya dan
//! gagal (IntegrityError) bila ONU itu punya peta GenieACS atau status link.

use rusqlite::{params, Connection, OptionalExtension, Result as Sql};
use serde_json::Value;
use std::collections::{hash_map::Entry, HashMap, HashSet};

use super::save_config;

const VENDORS: [&str; 7] = [
    "zte",
    "huawei",
    "fiberhome",
    "alcatel-lucent",
    "eci",
    "unknown",
    "all",
];

fn text<'a>(item: &'a Value, key: &str) -> &'a str {
    item[key].as_str().unwrap_or("")
}

fn index_of(item: &Value, position: usize) -> i64 {
    item["onu_index"].as_i64().unwrap_or(position as i64)
}

/// Satu serial di dua posisi: simpan yang statusnya paling hidup.
fn dedupe(list: &[Value]) -> Vec<&Value> {
    let rank = |item: &Value| match text(item, "status") {
        "online" => 4,
        "dyinggasp" => 3,
        "los" => 2,
        "offline" => 1,
        _ => 0,
    };
    let mut seen: HashMap<&str, usize> = HashMap::new();
    let mut out: Vec<&Value> = Vec::new();
    for item in list {
        let sn = text(item, "serial_number");
        match seen.get(sn) {
            Some(&at) if !sn.is_empty() => {
                if rank(item) > rank(out[at]) {
                    out[at] = item;
                }
            }
            _ => {
                if !sn.is_empty() {
                    seen.insert(sn, out.len());
                }
                out.push(item);
            }
        }
    }
    out
}

/// `helpers.delete_onu_dependents` + baris ONU-nya.
fn delete_onu(conn: &Connection, id: i64) -> Sql<()> {
    conn.execute(
        "UPDATE ftth_odp_port SET onu_id = NULL, status = 'available' WHERE onu_id = ?1",
        [id],
    )?;
    for table in [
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
    ] {
        conn.execute(&format!("DELETE FROM {table} WHERE onu_id = ?1"), [id])?;
    }
    conn.execute("DELETE FROM onus WHERE id = ?1", [id])?;
    Ok(())
}

#[derive(Clone)]
struct Row {
    id: i64,
    index: i64,
    serial: String,
}

/// Baris yang ada per `onu_index`; kembaran dihapus (yang tertua dipertahankan).
fn existing(conn: &Connection, olt: i64) -> Sql<(HashMap<i64, Row>, HashMap<String, Row>)> {
    let all: Vec<Row> = conn
        .prepare("SELECT id, onu_index, serial_number FROM onus WHERE olt_id = ?1 ORDER BY id")?
        .query_map([olt], |r| {
            Ok(Row {
                id: r.get(0)?,
                index: r.get::<_, Option<i64>>(1)?.unwrap_or(0),
                serial: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
            })
        })?
        .collect::<Sql<_>>()?;
    let mut by_index = HashMap::new();
    let mut by_serial = HashMap::new();
    for row in all {
        if by_index.contains_key(&row.index) {
            delete_onu(conn, row.id)?;
            continue;
        }
        if !row.serial.is_empty() && row.index == 0 {
            by_serial.insert(row.serial.clone(), row.clone());
        }
        by_index.insert(row.index, row);
    }
    Ok((by_index, by_serial))
}

/// Serial yang sama muncul di posisi lain: pindahkan baris, atau hapus yang usang.
fn reconcile(conn: &Connection, rows: &mut HashMap<i64, Row>, list: &[&Value]) -> Sql<()> {
    let mut target = HashMap::new();
    for (i, item) in list.iter().enumerate() {
        let sn = text(item, "serial_number");
        if !sn.is_empty() {
            target.insert(sn, index_of(item, i));
        }
    }
    let mut current: Vec<Row> = rows.values().cloned().collect();
    current.sort_by_key(|r| r.id);
    for mut row in current {
        if row.serial.is_empty() || row.index == 0 {
            continue;
        }
        let Some(&to) = target.get(row.serial.as_str()) else {
            continue;
        };
        if to == row.index {
            continue;
        }
        rows.remove(&row.index);
        if let Entry::Vacant(free) = rows.entry(to) {
            conn.execute("UPDATE onus SET onu_index = ?2 WHERE id = ?1", [row.id, to])?;
            row.index = to;
            free.insert(row);
        } else {
            delete_onu(conn, row.id)?;
        }
    }
    Ok(())
}

fn insert(conn: &Connection, olt: i64, index: i64, now: &str) -> Sql<i64> {
    conn.execute(
        "INSERT INTO onus (olt_id, onu_index, frame, slot, port, onu_id, name, description, pppoe,
                           serial_number, status, oper_state, reg_status, last_dereg_reason,
                           actual_type, onu_type, card, pon, created_at, map_locked, wifi_config)
         VALUES (?1, ?2, 1, 1, 1, 0, 'Unnamed', '', '', '', 'offline', 0, 0, '', '', '', '', '', ?3,
                 0, '')",
        params![olt, index, now],
    )?;
    Ok(conn.last_insert_rowid())
}

/// Terapkan satu ONU hasil poll ke barisnya.
fn apply(conn: &Connection, olt: i64, id: i64, item: &Value, index: i64, now: &str) -> Sql<()> {
    let (name, previous, card, actual, onu_type, last_online, last_offline) = conn.query_row(
        "SELECT name, status, card, actual_type, onu_type, last_online, last_offline
         FROM onus WHERE id = ?1",
        [id],
        |r| {
            let opt = |i| r.get::<_, Option<String>>(i);
            Ok((
                opt(0)?,
                opt(1)?.unwrap_or_default(),
                opt(2)?.unwrap_or_default(),
                opt(3)?.unwrap_or_default(),
                opt(4)?.unwrap_or_default(),
                opt(5)?,
                opt(6)?,
            ))
        },
    )?;
    let number = |key: &str, fallback: i64| item[key].as_i64().unwrap_or(fallback);

    let mut name = name;
    let fresh = Some(text(item, "name"))
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| text(item, "description"));
    if !fresh.is_empty() {
        let current = name.as_deref().unwrap_or("").trim();
        let named = !matches!(current, "" | "Unnamed" | "NA") && !current.starts_with("ONU_");
        if !(fresh == "NA" && named) {
            name = Some(fresh.to_string());
        }
    }

    let incoming = item["status"].as_str().unwrap_or("offline");
    let status = match incoming {
        "unknown" if previous.is_empty() => "offline",
        "unknown" => previous.as_str(),
        other => other,
    };
    let mut actual = actual;
    let kind = text(item, "actual_type");
    if !kind.is_empty() && !VENDORS.contains(&kind.to_lowercase().as_str()) {
        actual = kind.to_string();
    }
    if VENDORS.contains(&actual.to_lowercase().as_str()) {
        actual.clear();
    }
    let onu_type = if onu_type.is_empty() {
        text(item, "onu_type").to_string()
    } else {
        onu_type
    };
    let (mut last_online, mut last_offline) = (last_online, last_offline);
    if status == "online" && previous != "online" {
        last_online = Some(now.to_string());
        last_offline = None;
    } else if status != "online" && previous == "online" {
        last_offline = Some(now.to_string());
    }
    let card = Some(text(item, "card_type"))
        .filter(|c| !c.is_empty())
        .map_or(card, str::to_string);

    let (frame, slot, port) = (number("frame", 1), number("slot", 1), number("port", 1));
    let onu_id = number("onu_id", index);
    conn.execute(
        "UPDATE onus SET frame = ?2, slot = ?3, port = ?4, onu_id = ?5, serial_number = ?6,
             name = ?7, card = ?8, status = ?9, oper_state = ?10, reg_status = ?11,
             last_dereg_reason = ?12, actual_type = ?13, onu_type = ?14, last_seen = ?15,
             last_online = ?16, last_offline = ?17
         WHERE id = ?1",
        params![
            id,
            frame,
            slot,
            port,
            onu_id,
            text(item, "serial_number"),
            name,
            card,
            status,
            number("oper_state", 0),
            number("reg_status", 0),
            text(item, "last_dereg_reason"),
            actual,
            onu_type,
            now,
            last_online,
            last_offline,
        ],
    )?;
    for (column, value) in [
        ("description", text(item, "description")),
        ("pppoe", text(item, "pppoe")),
    ] {
        if !value.is_empty() {
            conn.execute(
                &format!("UPDATE onus SET {column} = ?2 WHERE id = ?1"),
                params![id, value],
            )?;
        }
    }
    if let Some(distance) = item["distance"].as_i64() {
        conn.execute(
            "UPDATE onus SET distance = ?2 WHERE id = ?1",
            [id, distance],
        )?;
    }

    // Riwayat dicatat sebelum sinyal baru dipakai, seperti Python.
    if !previous.is_empty() && previous != status {
        conn.execute(
            "INSERT INTO onu_status_history (onu_id, olt_id, onu_name, onu_index, serial_number,
                 old_status, new_status, dereg_reason, rx_power, distance, source, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 'sync', ?11)",
            params![
                id,
                olt,
                name.as_deref().unwrap_or(""),
                format!("{frame}/{slot}/{port}:{onu_id}"),
                text(item, "serial_number"),
                previous,
                status,
                text(item, "last_dereg_reason"),
                item["rx_power"].as_f64(),
                item["distance"].as_i64(),
                now,
            ],
        )?;
    }

    // Walk tak lengkap: sinyal lama dipertahankan.
    if incoming == "unknown" {
        return Ok(());
    }
    if status != "online" {
        conn.execute(
            "UPDATE onus SET rx_power = NULL, tx_power = NULL, onu_rx_power = NULL WHERE id = ?1",
            [id],
        )?;
        return Ok(());
    }
    let rx = item["rx_power"].as_f64();
    let tx = item["tx_power"].as_f64();
    let onu_rx = item["onu_rx_power"].as_f64();
    if rx.is_some() || item["card_type"].as_str() != Some("epon") {
        conn.execute(
            "UPDATE onus SET rx_power = ?2 WHERE id = ?1",
            params![id, rx],
        )?;
    }
    for (column, value) in [("tx_power", tx), ("onu_rx_power", onu_rx)] {
        if let Some(value) = value {
            conn.execute(
                &format!("UPDATE onus SET {column} = ?2 WHERE id = ?1"),
                params![id, value],
            )?;
        }
    }
    if let Some(rx) = rx.filter(|r| *r != 0.0 && *r > -40.0) {
        conn.execute(
            "INSERT INTO onu_rx_samples (onu_id, olt_id, rx_dbm, tx_dbm, onu_rx_dbm, polled_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                id,
                olt,
                rx,
                tx.filter(|v| *v != 0.0),
                onu_rx.filter(|v| *v != 0.0),
                now
            ],
        )?;
    }
    Ok(())
}

/// Kolom OLT yang berasal dari hasil poll.
fn system(conn: &Connection, olt: i64, result: &Value, full: bool) -> Sql<()> {
    let info = &result["system"];
    let flag = |key: &str| result[key].as_bool().unwrap_or(false);
    conn.execute(
        "UPDATE olts SET uptime = ?2, is_online = 1, connection_status = 'connected',
             snmp_status = ?3 WHERE id = ?1",
        params![
            olt,
            info["uptime"].as_i64().unwrap_or(0),
            if flag("snmp_ok") {
                "connected"
            } else {
                "disconnected"
            }
        ],
    )?;
    // Light sync tidak menurunkan status CLI: CLI tidak selalu dicoba.
    if flag("telnet_ok") {
        conn.execute(
            "UPDATE olts SET telnet_status = 'connected' WHERE id = ?1",
            [olt],
        )?;
    } else if full {
        conn.execute(
            "UPDATE olts SET telnet_status = CASE
                 WHEN (coalesce(telnet_enabled, 0) <> 0 OR coalesce(ssh_enabled, 0) <> 0)
                      AND coalesce(cli_username, '') <> '' THEN 'disconnected'
                 ELSE 'not_configured' END WHERE id = ?1",
            [olt],
        )?;
    }
    let description = text(info, "description");
    if !description.is_empty() {
        let version = regex::Regex::new(r"Version\s+([\w.]+)")
            .ok()
            .and_then(|p| p.captures(description).map(|c| c[1].to_string()))
            .unwrap_or_else(|| description.chars().take(100).collect());
        conn.execute(
            "UPDATE olts SET firmware_version = ?2 WHERE id = ?1",
            params![olt, version],
        )?;
    }
    Ok(())
}

/// Hitungan di baris OLT selalu diambil dari tabel ONU.
fn counters(conn: &Connection, olt: i64, now: &str) -> Sql<()> {
    let count =
        |filter: &str| format!("(SELECT count(*) FROM onus WHERE olt_id = ?1 AND {filter})");
    conn.execute(
        &format!(
            "UPDATE olts SET total_onu = {}, online_onu = {}, los_onu = {}, dyinggasp_onu = {},
                 offline_onu = {}, other_onu = {}, last_sync = ?2 WHERE id = ?1",
            count("1"),
            count("status = 'online'"),
            count("status = 'los'"),
            count("status = 'dyinggasp'"),
            count("status = 'offline'"),
            count("coalesce(status, '') NOT IN ('online', 'los', 'dyinggasp', 'offline')"),
        ),
        params![olt, now],
    )?;
    Ok(())
}

/// Mengembalikan jumlah ONU dari hasil poll. Baris yang tak terlihat tidak
/// dihapus: satu walk SNMP bisa saja terlewat.
pub fn save_light(conn: &Connection, olt: i64, result: &Value, now: &str) -> Sql<usize> {
    save(conn, olt, result, now, false)
}

/// Full sync: konfigurasi ikut ditulis dan ONU yang hilang dihapus, kecuali
/// hasilnya jauh lebih sedikit dari yang dikenal (dianggap walk tak lengkap).
pub fn save_full(conn: &Connection, olt: i64, result: &Value, now: &str) -> Sql<usize> {
    save(conn, olt, result, now, true)
}

fn save(conn: &Connection, olt: i64, result: &Value, now: &str, full: bool) -> Sql<usize> {
    let tx = rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
    if conn
        .query_row("SELECT 1 FROM olts WHERE id = ?1", [olt], |_| Ok(()))
        .optional()?
        .is_none()
    {
        return Ok(0);
    }
    system(conn, olt, result, full)?;
    if full {
        save_config::save(conn, olt, result, now)?;
    }
    let list = dedupe(result["onus"].as_array().map_or(&[][..], Vec::as_slice));
    let (mut rows, by_serial) = existing(conn, olt)?;
    reconcile(conn, &mut rows, &list)?;
    let known = rows.len();
    let mut seen = HashSet::new();
    for (i, item) in list.iter().enumerate() {
        let index = index_of(item, i);
        seen.insert(index);
        let id = match rows.get(&index) {
            Some(row) => row.id,
            None => {
                // ONU pra-provisi (onu_index = 0) dicocokkan lewat serial.
                let sn = text(item, "serial_number");
                let id = match by_serial.get(sn) {
                    Some(row) => {
                        conn.execute(
                            "UPDATE onus SET onu_index = ?2 WHERE id = ?1",
                            [row.id, index],
                        )?;
                        row.id
                    }
                    None => insert(conn, olt, index, now)?,
                };
                rows.insert(
                    index,
                    Row {
                        id,
                        index,
                        serial: sn.to_string(),
                    },
                );
                id
            }
        };
        apply(conn, olt, id, item, index, now)?;
    }
    if full {
        let incomplete = known >= 20 && (list.len() as f64) < known as f64 * 0.9;
        if !incomplete {
            let mut gone: Vec<i64> = rows
                .values()
                .filter(|r| !seen.contains(&r.index))
                .map(|r| r.id)
                .collect();
            gone.sort_unstable();
            for id in gone {
                delete_onu(conn, id)?;
            }
        }
    }
    counters(conn, olt, now)?;
    if full {
        conn.execute(
            "UPDATE olts SET last_full_sync = ?2 WHERE id = ?1",
            params![olt, now],
        )?;
        save_config::pon_counts(conn, olt)?;
    }
    tx.commit()?;
    Ok(list.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::types::ValueRef;
    use serde_json::{json, Map};

    const OLD: &str = "2020-01-01 00:00:00.000000";
    const NOW: &str = "2027-01-01 10:00:00.000000";
    const TIMES: [&str; 7] = [
        "created_at",
        "last_seen",
        "last_online",
        "last_offline",
        "polled_at",
        "last_sync",
        "last_full_sync",
    ];

    fn load(case: &Value) -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.pragma_update(None, "foreign_keys", false).unwrap();
        for sql in case["schema"].as_array().unwrap() {
            conn.execute_batch(sql.as_str().unwrap()).unwrap();
        }
        for (table, rows) in case["before"].as_object().unwrap() {
            for row in rows.as_array().unwrap() {
                let row = row.as_object().unwrap();
                let keys: Vec<String> = row.keys().map(|k| format!("\"{k}\"")).collect();
                let marks = vec!["?"; keys.len()].join(", ");
                let values = row.iter().map(|(k, v)| match v {
                    Value::Null => rusqlite::types::Value::Null,
                    Value::String(s) if s == "lama" && TIMES.contains(&k.as_str()) => {
                        rusqlite::types::Value::Text(OLD.into())
                    }
                    Value::String(s) => rusqlite::types::Value::Text(s.clone()),
                    Value::Number(n) if n.is_i64() => {
                        rusqlite::types::Value::Integer(n.as_i64().unwrap())
                    }
                    other => rusqlite::types::Value::Real(other.as_f64().unwrap()),
                });
                conn.execute(
                    &format!("INSERT INTO {table} ({}) VALUES ({marks})", keys.join(", ")),
                    rusqlite::params_from_iter(values),
                )
                .unwrap();
            }
        }
        conn
    }

    fn dump(conn: &Connection, table: &str) -> Vec<Value> {
        let mut statement = conn
            .prepare(&format!("SELECT * FROM {table} ORDER BY rowid"))
            .unwrap();
        let names: Vec<String> = statement
            .column_names()
            .into_iter()
            .map(String::from)
            .collect();
        let mut rows = statement.query([]).unwrap();
        let mut out = Vec::new();
        while let Some(row) = rows.next().unwrap() {
            let mut item = Map::new();
            for (i, name) in names.iter().enumerate() {
                let value = match row.get_ref(i).unwrap() {
                    ValueRef::Null => Value::Null,
                    ValueRef::Integer(n) => json!(n),
                    ValueRef::Real(n) => json!(n),
                    ValueRef::Text(t) => {
                        let text = String::from_utf8_lossy(t);
                        if TIMES.contains(&name.as_str()) {
                            json!(if text == OLD { "lama" } else { "baru" })
                        } else {
                            json!(text)
                        }
                    }
                    ValueRef::Blob(_) => panic!("blob"),
                };
                item.insert(name.clone(), value);
            }
            out.push(Value::Object(item));
        }
        out
    }

    /// Fixture dan jawabannya dibuat `tools/golden_save.py` dari kode Python.
    #[test]
    fn sama_dengan_python() {
        let cases: Value =
            serde_json::from_str(include_str!("../../tests/golden/save_light.json")).unwrap();
        for case in cases.as_array().unwrap() {
            let conn = load(case);
            let count = save_light(&conn, 1, &case["result"], NOW).unwrap();
            assert_eq!(
                json!(count),
                case["count"],
                "jumlah, kasus {}",
                case["name"]
            );
            for (table, want) in case["after"].as_object().unwrap() {
                let got = dump(&conn, table);
                let want = want.as_array().unwrap();
                assert_eq!(got.len(), want.len(), "{table}, kasus {}", case["name"]);
                for (a, b) in got.iter().zip(want) {
                    assert_eq!(a, b, "{table}, kasus {}", case["name"]);
                }
            }
        }
    }

    #[test]
    fn full_sama_dengan_python() {
        let cases: Value =
            serde_json::from_str(include_str!("../../tests/golden/save_full.json")).unwrap();
        for case in cases.as_array().unwrap() {
            let conn = load(case);
            let count = save_full(&conn, 1, &case["result"], NOW).unwrap();
            assert_eq!(json!(count), case["count"], "kasus {}", case["name"]);
            for (table, want) in case["after"].as_object().unwrap() {
                let got = Value::from(dump(&conn, table));
                assert_eq!(&got, want, "{table}, kasus {}", case["name"]);
            }
        }
    }

    /// Kasus yang di Python gagal: ONU usang punya data turunan.
    #[test]
    fn onu_usang_dengan_turunan_ikut_dibersihkan() {
        let cases: Value =
            serde_json::from_str(include_str!("../../tests/golden/save_light.json")).unwrap();
        let conn = load(&cases[2]);
        conn.execute(
            "INSERT INTO onu_status_history (onu_id, olt_id) VALUES (2, 1)",
            [],
        )
        .unwrap();
        save_light(&conn, 1, &cases[2]["result"], NOW).unwrap();
        let left: i64 = conn
            .query_row(
                "SELECT (SELECT count(*) FROM onus WHERE id = 2)
                      + (SELECT count(*) FROM onu_status_history WHERE onu_id = 2 AND old_status IS NULL)",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(left, 0);
    }
}
