//! Tabel konfigurasi hasil full sync (bagian `not light` pada
//! `sync_helper.py: _save_sync_result`). Dipanggil dari `save` dalam satu transaksi.

use rusqlite::types::Value as Cell;
use rusqlite::{params_from_iter, Connection, Result as Sql};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};

fn cell(value: &Value) -> Cell {
    match value {
        Value::Null => Cell::Null,
        Value::Bool(b) => Cell::Integer(i64::from(*b)),
        Value::Number(n) => n
            .as_i64()
            .map_or_else(|| n.as_f64().map_or(Cell::Null, Cell::Real), Cell::Integer),
        Value::String(s) => Cell::Text(s.clone()),
        other => Cell::Text(other.to_string()),
    }
}

/// Nilai dari hasil poll, atau `fallback` bila kuncinya tak ada.
fn or<'a>(item: &'a Value, key: &str, fallback: &'a Value) -> &'a Value {
    item.get(key).unwrap_or(fallback)
}

fn insert(conn: &Connection, table: &str, row: &[(&str, Cell)]) -> Sql<()> {
    let columns: Vec<&str> = row.iter().map(|r| r.0).collect();
    let marks = vec!["?"; row.len()].join(", ");
    conn.execute(
        &format!(
            "INSERT INTO {table} ({}) VALUES ({marks})",
            columns.join(", ")
        ),
        params_from_iter(row.iter().map(|r| &r.1)),
    )?;
    Ok(())
}

fn clear(conn: &Connection, table: &str, olt: i64) -> Sql<()> {
    conn.execute(&format!("DELETE FROM {table} WHERE olt_id = ?1"), [olt])?;
    Ok(())
}

/// Baris baru dari kolom `(nama, nilai bawaan)` yang kuncinya sama dengan hasil poll.
fn columns(item: &Value, spec: &[(&'static str, Value)]) -> Vec<(&'static str, Cell)> {
    spec.iter()
        .map(|(name, fallback)| (*name, cell(or(item, name, fallback))))
        .collect()
}

fn list(value: &Value) -> &[Value] {
    value.as_array().map_or(&[], Vec::as_slice)
}

fn fans(conn: &Connection, olt: i64, fans: &[Value]) -> Sql<()> {
    if fans.is_empty() {
        return Ok(());
    }
    clear(conn, "fans", olt)?;
    for fan in fans {
        insert(
            conn,
            "fans",
            &[
                ("olt_id", Cell::Integer(olt)),
                ("fan_number", cell(&fan["number"])),
                ("status", cell(&fan["status"])),
                ("rpm", cell(&fan["rpm"])),
                ("speed_level", cell(&fan["speed_level"])),
            ],
        )?;
    }
    conn.execute(
        "UPDATE olts SET total_fan = ?2 WHERE id = ?1",
        [olt, fans.len() as i64],
    )?;
    Ok(())
}

fn cards(conn: &Connection, olt: i64, cards: &[Value]) -> Sql<()> {
    if cards.is_empty() {
        return Ok(());
    }
    clear(conn, "olt_cards", olt)?;
    for card in cards {
        let number = |key: &str| Cell::Integer(card[key].as_i64().unwrap_or(0));
        insert(
            conn,
            "olt_cards",
            &[
                ("olt_id", Cell::Integer(olt)),
                ("slot", number("slot")),
                ("card_type", cell(or(card, "type", &json!("")))),
                ("status", cell(or(card, "status", &json!("")))),
                ("total_ports", number("port_count")),
                ("cpu_usage", number("cpu")),
                ("memory_usage", number("memory")),
                ("memory_total", number("memory_total")),
                ("temperature", cell(&card["temperature"])),
                ("ports_up", Cell::Integer(0)),
                ("ports_down", Cell::Integer(0)),
                ("ports_shutdown", Cell::Integer(0)),
            ],
        )?;
    }
    Ok(())
}

const PORT_TEXT: [(&str, &str); 16] = [
    ("admin_status", "up"),
    ("name", ""),
    ("description", ""),
    ("linktrap", "disable"),
    ("sfp_vendor", ""),
    ("sfp_type", ""),
    ("sfp_serial", ""),
    ("sfp_wavelength", ""),
    ("sfp_connector", ""),
    ("sfp_distance", ""),
    ("sfp_tx_power", ""),
    ("sfp_rx_power", ""),
    ("sfp_temperature", ""),
    ("sfp_voltage", ""),
    ("sfp_bias_current", ""),
    ("port_interface", ""),
];

/// Port PON diperbarui menurut namanya; yang tak terlihat lagi dihapus.
fn pon_ports(conn: &Connection, olt: i64, ports: &[Value], now: &str) -> Sql<()> {
    if ports.is_empty() {
        return Ok(());
    }
    let existing: HashMap<String, i64> = conn
        .prepare("SELECT port_name, id FROM olt_pon_ports WHERE olt_id = ?1 ORDER BY id")?
        .query_map([olt], |r| {
            Ok((
                r.get::<_, Option<String>>(0)?.unwrap_or_default(),
                r.get(1)?,
            ))
        })?
        .collect::<Sql<_>>()?;
    let mut seen = HashSet::new();
    for port in ports {
        let name = port["port_name"].as_str().unwrap_or("");
        seen.insert(name);
        let mut row: Vec<(&str, Cell)> = PORT_TEXT
            .iter()
            .filter(|(column, _)| *column != "port_interface")
            .map(|(column, fallback)| (*column, cell(or(port, column, &json!(fallback)))))
            .collect();
        row.push(("port_number", cell(&port["port_number"])));
        row.push(("port_interface", Cell::Text(name.to_string())));
        for column in ["onu_count", "onu_online", "onu_offline"] {
            row.push((column, cell(or(port, column, &json!(0)))));
        }
        match existing.get(name) {
            Some(&id) => {
                let sets: Vec<String> = row.iter().map(|(c, _)| format!("{c} = ?")).collect();
                let mut values: Vec<Cell> = row.into_iter().map(|r| r.1).collect();
                values.push(Cell::Integer(id));
                conn.execute(
                    &format!("UPDATE olt_pon_ports SET {} WHERE id = ?", sets.join(", ")),
                    params_from_iter(values),
                )?;
            }
            None => {
                row.push(("olt_id", Cell::Integer(olt)));
                row.push(("port_name", Cell::Text(name.to_string())));
                row.push(("created_at", Cell::Text(now.to_string())));
                insert(conn, "olt_pon_ports", &row)?;
            }
        }
    }
    for (name, id) in existing {
        if !seen.contains(name.as_str()) {
            conn.execute("DELETE FROM olt_pon_ports WHERE id = ?1", [id])?;
        }
    }
    Ok(())
}

const IP: [&str; 4] = ["ip_vlan_id", "ip_address", "ip_mask", "ip_gateway"];

/// Uplink ditulis ulang; konfigurasi IP buatan pengguna dipertahankan.
fn uplinks(conn: &Connection, olt: i64, uplinks: &[Value]) -> Sql<()> {
    let mut saved: HashMap<String, [Cell; 4]> = HashMap::new();
    let mut statement = conn.prepare(
        "SELECT port_name, ip_vlan_id, ip_address, ip_mask, ip_gateway FROM olt_uplinks
         WHERE olt_id = ?1 ORDER BY id",
    )?;
    let rows = statement.query_map([olt], |r| {
        let name = r.get::<_, Option<String>>(0)?.unwrap_or_default();
        Ok((name, [r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?]))
    })?;
    for row in rows {
        let (name, values): (String, [Cell; 4]) = row?;
        if values[..2].iter().any(filled) {
            saved.insert(name, values);
        }
    }
    clear(conn, "olt_uplinks", olt)?;
    let text = |value: &str| json!(value);
    for (i, up) in uplinks.iter().enumerate() {
        let name = up["port_name"].as_str().unwrap_or("");
        let mut row = columns(
            up,
            &[
                ("speed", text("")),
                ("duplex", text("full")),
                ("medium", text("")),
                ("admin_status", text("up")),
                ("oper_status", text("down")),
                ("line_protocol", text("down")),
                ("description", text("")),
                ("negotiation", text("disable")),
                ("flowcontrol", text("disable")),
                ("switchport_mode", text("trunk")),
                ("vlans_tagged", text("")),
                ("input_rate", text("0 Bps")),
                ("output_rate", text("0 Bps")),
                ("input_utilization", text("0%")),
                ("output_utilization", text("0%")),
                ("input_packets", json!(0)),
                ("output_packets", json!(0)),
                ("input_bytes", json!(0)),
                ("output_bytes", json!(0)),
                ("crc_errors", json!(0)),
                ("dropped", json!(0)),
                ("sfp_vendor", text("")),
                ("sfp_serial", text("")),
                ("sfp_type", text("")),
                ("sfp_wavelength", text("")),
                ("sfp_connector", text("")),
                ("sfp_distance", text("")),
                ("sfp_rx_power", text("")),
                ("sfp_tx_power", text("")),
                ("sfp_temperature", text("")),
                ("sfp_voltage", text("")),
                ("sfp_bias_current", text("")),
                ("phy_attribute", text("")),
                ("linktrap", text("enable")),
                ("port_protect", text("disable")),
                ("uplink_isolate", text("disable")),
                ("port_type", text("")),
            ],
        );
        for (k, column) in IP.iter().enumerate() {
            let fresh = cell(&up[*column]);
            let value = if filled(&fresh) {
                fresh
            } else {
                saved.get(name).map(|s| s[k].clone()).unwrap_or(Cell::Null)
            };
            let empty = if k == 0 {
                Cell::Integer(0)
            } else {
                Cell::Text(String::new())
            };
            row.push((column, if value == Cell::Null { empty } else { value }));
        }
        row.push(("olt_id", Cell::Integer(olt)));
        row.push(("port_number", Cell::Integer(i as i64 + 1)));
        row.push(("port_name", Cell::Text(name.to_string())));
        insert(conn, "olt_uplinks", &row)?;
    }
    Ok(())
}

/// Nilai yang dianggap benar oleh Python.
fn filled(value: &Cell) -> bool {
    match value {
        Cell::Null => false,
        Cell::Integer(n) => *n != 0,
        Cell::Text(s) => !s.is_empty(),
        _ => true,
    }
}

/// Tambahkan baris profil milik OLT.
fn add_rows(
    conn: &Connection,
    table: &str,
    olt: i64,
    rows: Vec<Vec<(&'static str, Cell)>>,
    now: &str,
) -> Sql<()> {
    for mut row in rows {
        row.push(("olt_id", Cell::Integer(olt)));
        row.push(("created_at", Cell::Text(now.to_string())));
        insert(conn, table, &row)?;
    }
    Ok(())
}

/// Kunci yang tak ada (mis. sync tanpa CLI) mengosongkan VLAN, tipe ONU, profil
/// WAN, dan uplink, sama seperti Python. Profil speed hanya diganti bila ada.
fn profiles(conn: &Connection, olt: i64, result: &Value, now: &str) -> Sql<()> {
    let text = |value: &str| json!(value);

    clear(conn, "onu_vlans", olt)?;
    let rows = list(&result["vlans"]).iter().map(|v| {
        let mut row = columns(
            v,
            &[
                ("vlan_type", text("L2")),
                ("onu_profiles", text("")),
                ("tagged_ports", text("")),
                ("untagged_ports", text("")),
            ],
        );
        row.push(("vlan_id", cell(&v["vlan_id"])));
        row.push(("vlan_name", cell(or(v, "name", &json!("")))));
        row
    });
    add_rows(conn, "onu_vlans", olt, rows.collect(), now)?;

    clear(conn, "onu_types", olt)?;
    let rows = list(&result["onu_types"]).iter().map(|t| {
        let mut row = columns(
            t,
            &[
                ("pon_type", text("gpon")),
                ("description", text("")),
                ("max_tcont", json!(0)),
                ("max_gem", json!(0)),
                ("max_switch", json!(0)),
                ("max_ip_host", json!(0)),
                ("max_veip", json!(0)),
            ],
        );
        row.push(("type_name", cell(&t["type_name"])));
        row.push(("max_flow", Cell::Integer(0)));
        row.push(("interfaces", Cell::Text(String::new())));
        row
    });
    add_rows(conn, "onu_types", olt, rows.collect(), now)?;

    let speed = &result["speed_profiles"];
    if speed.as_object().is_some_and(|s| !s.is_empty()) {
        clear(conn, "speed_profiles", olt)?;
        let tcont = list(&speed["tcont"]).iter().map(|p| {
            let mut row = columns(
                p,
                &[
                    ("fixed_bandwidth", text("0")),
                    ("assured_bandwidth", text("0")),
                    ("max_bandwidth", text("0")),
                ],
            );
            row.push(("profile_type", Cell::Text("tcont".into())));
            row.push(("name", cell(&p["name"])));
            row.push(("type_val", cell(or(p, "type", &json!("")))));
            row.push(("sir", Cell::Text(String::new())));
            row.push(("pir", Cell::Text(String::new())));
            row
        });
        add_rows(conn, "speed_profiles", olt, tcont.collect(), now)?;
        let traffic = list(&speed["traffic"]).iter().map(|p| {
            let mut row = columns(p, &[("sir", text("0")), ("pir", text("0"))]);
            row.push(("profile_type", Cell::Text("traffic".into())));
            row.push(("name", cell(&p["name"])));
            row.push(("type_val", Cell::Text(String::new())));
            for column in ["fixed_bandwidth", "assured_bandwidth", "max_bandwidth"] {
                row.push((column, Cell::Text("0".into())));
            }
            row
        });
        add_rows(conn, "speed_profiles", olt, traffic.collect(), now)?;
    }

    clear(conn, "wan_ip_profiles", olt)?;
    let rows = list(&result["wan_ip_profiles"]).iter().map(|w| {
        let mut row = columns(
            w,
            &[
                ("ip_address", text("")),
                ("netmask", text("")),
                ("gateway", text("")),
                ("dns1", text("")),
                ("dns2", text("")),
            ],
        );
        row.push(("name", cell(&w["name"])));
        row
    });
    add_rows(conn, "wan_ip_profiles", olt, rows.collect(), now)
}

/// Jumlah port naik/turun tiap kartu.
fn card_ports(conn: &Connection, olt: i64) -> Sql<()> {
    let pairs = |sql: &str| -> Sql<Vec<(String, String)>> {
        conn.prepare(sql)?
            .query_map([olt], |r| {
                let text = |i| r.get::<_, Option<String>>(i).map(Option::unwrap_or_default);
                Ok((text(0)?, text(1)?.to_lowercase()))
            })?
            .collect()
    };
    let pon = pairs("SELECT port_name, admin_status FROM olt_pon_ports WHERE olt_id = ?1")?;
    let up = pairs("SELECT port_name, oper_status FROM olt_uplinks WHERE olt_id = ?1")?;
    let cards: Vec<(i64, i64, String)> = conn
        .prepare("SELECT id, slot, card_type FROM olt_cards WHERE olt_id = ?1")?
        .query_map([olt], |r| {
            let kind = r.get::<_, Option<String>>(2)?.unwrap_or_default();
            Ok((r.get(0)?, r.get(1)?, kind.to_uppercase()))
        })?
        .collect::<Sql<_>>()?;
    for (id, slot, kind) in cards {
        let service = ["GTG", "GTC", "ETG"].iter().any(|p| kind.starts_with(p));
        let uplink = kind.starts_with("SMXA") || kind == "GICF" || kind == "GISF";
        let (ports, missing) = match (service, uplink) {
            (true, _) => (&pon, "up"),
            (_, true) => (&up, "down"),
            _ => continue,
        };
        let marker = format!("/{slot}/");
        let (mut ups, mut downs) = (0, 0);
        for (_, status) in ports.iter().filter(|p| p.0.contains(&marker)) {
            let status = if status.is_empty() {
                missing
            } else {
                status.as_str()
            };
            if status == "up" {
                ups += 1;
            } else {
                downs += 1;
            }
        }
        conn.execute(
            "UPDATE olt_cards SET ports_up = ?2, ports_down = ?3 WHERE id = ?1",
            [id, ups, downs],
        )?;
    }
    Ok(())
}

/// Hitungan ONU tiap port PON dari tabel ONU (dipanggil sesudah ONU disimpan).
pub(super) fn pon_counts(conn: &Connection, olt: i64) -> Sql<()> {
    let position = regex::Regex::new(r"(\d+)/(\d+)$").expect("pola tetap");
    let ports: Vec<(i64, i64, String)> = conn
        .prepare("SELECT id, port_number, port_name FROM olt_pon_ports WHERE olt_id = ?1")?
        .query_map([olt], |r| {
            let name = r.get::<_, Option<String>>(2)?.unwrap_or_default();
            Ok((r.get(0)?, r.get(1)?, name))
        })?
        .collect::<Sql<_>>()?;
    for (id, number, name) in ports {
        let found = position.captures(&name).and_then(|c| {
            let n = |i: usize| c[i].parse::<i64>().ok();
            Some((n(1)?, n(2)?))
        });
        let (filter, slot, port) = match found {
            Some((slot, port)) => ("slot = ?3 AND port = ?4", slot, port),
            None => ("?3 = ?3 AND port = ?4", 0, number),
        };
        let count = |extra: &str| {
            format!("(SELECT count(*) FROM onus WHERE olt_id = ?2 AND {filter}{extra})")
        };
        conn.execute(
            &format!(
                "UPDATE olt_pon_ports SET onu_count = {}, onu_online = {}, onu_offline = {}
                 WHERE id = ?1",
                count(""),
                count(" AND status = 'online'"),
                count(" AND coalesce(status, '') <> 'online'"),
            ),
            [id, olt, slot, port],
        )?;
    }
    Ok(())
}

/// Suhu, kipas, kartu, port PON, uplink, dan profil.
pub(super) fn save(conn: &Connection, olt: i64, result: &Value, now: &str) -> Sql<()> {
    let chassis = &result["chassis"];
    if !chassis["temperature"].is_null() {
        conn.execute(
            "UPDATE olts SET temperature = ?2 WHERE id = ?1",
            rusqlite::params![olt, cell(&chassis["temperature"])],
        )?;
    }
    fans(conn, olt, list(&chassis["fans"]))?;
    cards(conn, olt, list(&chassis["cards"]))?;
    pon_ports(conn, olt, list(&result["pon_ports"]), now)?;
    uplinks(conn, olt, list(&result["uplinks"]))?;
    profiles(conn, olt, result, now)?;
    card_ports(conn, olt)
}
