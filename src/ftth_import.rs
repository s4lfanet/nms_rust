//! Import CSV FTTH, sama dengan `ftth_import`. Nilai yang tidak lazim → `None`,
//! transaksi dibatalkan dan Python yang mengerjakan seluruh berkas.

use crate::{
    admin::{self, Reply},
    ftth_write::{insert, node_defaults},
};
use rusqlite::{types::Value as Cell, Connection, Result as Sql, Transaction, TransactionBehavior};
use serde_json::json;
use std::collections::HashMap;

/// `csv.reader` dialek bawaan; baris kosong tetap dihitung sebagai baris.
fn parse(text: &str) -> Option<Vec<Vec<String>>> {
    let mut rows = Vec::new();
    let (mut row, mut field) = (Vec::new(), String::new());
    let (mut quoted, mut started) = (false, false);
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\0' => return None,
            '"' if quoted => {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    field.push('"');
                } else {
                    quoted = false;
                }
            }
            _ if quoted => field.push(c),
            '"' if !started => (quoted, started) = (true, true),
            ',' => {
                row.push(std::mem::take(&mut field));
                started = false;
            }
            '\r' | '\n' => {
                if c == '\r' {
                    // CR tunggal di tengah berkas ditolak Python.
                    if chars.peek().is_some_and(|n| *n != '\n') {
                        return None;
                    }
                    chars.next();
                }
                if started || !row.is_empty() {
                    row.push(std::mem::take(&mut field));
                }
                started = false;
                rows.push(std::mem::take(&mut row));
            }
            _ => {
                field.push(c);
                started = true;
            }
        }
    }
    if quoted {
        return None;
    }
    if started || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    Some(rows)
}

/// `int(x or bawaan)` untuk bentuk yang lazim.
fn int(text: &str, default: i64) -> Option<i64> {
    if text.is_empty() {
        return Some(default);
    }
    let digits = text.strip_prefix('-').unwrap_or(text);
    let plain = (1..=9).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_digit());
    plain.then(|| text.parse().ok()).flatten()
}

fn coordinate(text: &str) -> Option<Cell> {
    if text.is_empty() || text == "None" {
        return Some(Cell::Null);
    }
    if !text
        .bytes()
        .all(|b| b.is_ascii_digit() || b"+-.".contains(&b))
    {
        return None;
    }
    text.parse().ok().map(Cell::Real)
}

fn word(text: &str) -> Cell {
    Cell::Text(text.into())
}

fn link(map: &HashMap<String, i64>, name: &str) -> Cell {
    map.get(name).map_or(Cell::Null, |id| Cell::Integer(*id))
}

fn names(conn: &Connection, table: &str) -> Sql<HashMap<String, i64>> {
    conn.prepare(&format!("SELECT name, id FROM {table}"))?
        .query_map([], |r| {
            Ok((
                r.get::<_, Option<String>>(0)?.unwrap_or_default(),
                r.get(1)?,
            ))
        })?
        .collect()
}

fn add(conn: &Connection, kind: &str, given: Vec<(&'static str, Cell)>) -> Sql<i64> {
    let mut values = node_defaults(kind);
    for (name, value) in given {
        match values.iter_mut().find(|(n, _)| *n == name) {
            Some(slot) => slot.1 = value,
            None => values.push((name, value)),
        }
    }
    insert(conn, &format!("ftth_{kind}"), &values)
}

pub fn run(conn: &Connection, data: &[u8]) -> Sql<Option<Reply>> {
    let Some(rows) = std::str::from_utf8(data).ok().and_then(parse) else {
        return Ok(None);
    };
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate)?;
    let mut otbs = names(&tx, "ftth_otb")?;
    let mut odcs = names(&tx, "ftth_odc")?;
    let mut odps = names(&tx, "ftth_odp")?;
    let mut count = [0u32; 5];
    let mut section = String::new();
    let mut i = 0;
    while i < rows.len() {
        let row = &rows[i];
        if row.is_empty() {
            i += 1;
            continue;
        }
        if row[0].starts_with("===") {
            section = row[0].trim_matches(['=', ' ']).trim().to_string();
            i += 2;
            continue;
        }
        let at = |n: usize| row[n].as_str();
        match section.as_str() {
            "PON PORTS" if row.len() >= 9 => {
                let (Some(frame), Some(slot), Some(port), Some(core)) =
                    (int(at(2), 1), int(at(3), 1), int(at(4), 1), int(at(7), 1))
                else {
                    return Ok(None);
                };
                add(
                    &tx,
                    "pon_port",
                    vec![
                        ("olt_name", word(at(1))),
                        ("frame", Cell::Integer(frame)),
                        ("slot", Cell::Integer(slot)),
                        ("port", Cell::Integer(port)),
                        ("pon_name", word(at(5))),
                        ("otb_id", link(&otbs, at(6))),
                        ("otb_core_number", Cell::Integer(core)),
                        ("description", word(at(8))),
                    ],
                )?;
                count[0] += 1;
            }
            "OTB/ODF" if row.len() >= 9 => {
                let (Some(lat), Some(lng), Some(cores)) =
                    (coordinate(at(5)), coordinate(at(6)), int(at(7), 12))
                else {
                    return Ok(None);
                };
                let kind = if at(2).is_empty() { "otb" } else { at(2) };
                let id = add(
                    &tx,
                    "otb",
                    vec![
                        ("name", word(at(1))),
                        ("type", word(kind)),
                        ("model", word(at(3))),
                        ("location", word(at(4))),
                        ("latitude", lat),
                        ("longitude", lng),
                        ("total_cores", Cell::Integer(cores)),
                        ("description", word(at(8))),
                    ],
                )?;
                otbs.insert(at(1).into(), id);
                count[1] += 1;
            }
            "ODC" if row.len() >= 11 => {
                let (Some(lat), Some(lng), Some(core), Some(cores)) = (
                    coordinate(at(4)),
                    coordinate(at(5)),
                    int(at(7), 1),
                    int(at(8), 8),
                ) else {
                    return Ok(None);
                };
                let id = add(
                    &tx,
                    "odc",
                    vec![
                        ("name", word(at(1))),
                        ("model", word(at(2))),
                        ("location", word(at(3))),
                        ("latitude", lat),
                        ("longitude", lng),
                        ("otb_id", link(&otbs, at(6))),
                        ("otb_core_number", Cell::Integer(core)),
                        ("total_cores", Cell::Integer(cores)),
                        ("splitter_model", word(at(9))),
                        ("description", word(at(10))),
                    ],
                )?;
                odcs.insert(at(1).into(), id);
                count[2] += 1;
            }
            "ODP" if row.len() >= 11 => {
                let (Some(lat), Some(lng), Some(core), Some(ports)) = (
                    coordinate(at(4)),
                    coordinate(at(5)),
                    int(at(7), 1),
                    int(at(8), 8),
                ) else {
                    return Ok(None);
                };
                if ports > 4096 {
                    return Ok(None);
                }
                let id = add(
                    &tx,
                    "odp",
                    vec![
                        ("name", word(at(1))),
                        ("model", word(at(2))),
                        ("location", word(at(3))),
                        ("latitude", lat),
                        ("longitude", lng),
                        ("odc_id", link(&odcs, at(6))),
                        ("odc_core_number", Cell::Integer(core)),
                        ("total_ports", Cell::Integer(ports)),
                        ("splitter_model", word(at(9))),
                        ("description", word(at(10))),
                    ],
                )?;
                odps.insert(at(1).into(), id);
                for number in 1..=ports {
                    add(
                        &tx,
                        "odp_port",
                        vec![
                            ("odp_id", Cell::Integer(id)),
                            ("port_number", Cell::Integer(number)),
                        ],
                    )?;
                }
                count[3] += 1;
            }
            "ODP PORTS" if row.len() >= 9 => {
                let text = at(1);
                if !text.is_ascii() {
                    return Ok(None);
                }
                if !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()) {
                    let (Some(odp), Some(number)) = (int(text, 0), int(at(2), 1)) else {
                        return Ok(None);
                    };
                    if odp != 0 {
                        let status = if at(3).is_empty() { "available" } else { at(3) };
                        add(
                            &tx,
                            "odp_port",
                            vec![
                                ("odp_id", Cell::Integer(odp)),
                                ("port_number", Cell::Integer(number)),
                                ("status", word(status)),
                                ("customer_name", word(at(4))),
                                ("customer_phone", word(at(5))),
                                ("description", word(at(8))),
                            ],
                        )?;
                        count[4] += 1;
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    tx.commit()?;
    Ok(admin::ok(
        json!({"success": true, "imported": {"pon_ports": count[0], "otbs": count[1],
        "odcs": count[2], "odps": count[3], "odp_ports": count[4]}}),
    ))
}

#[cfg(test)]
mod tests {
    use super::parse;

    #[test]
    fn seperti_csv_python() {
        let rows = parse("a,\"b,\"\"c\"\"\r\nd\",e\n\nf,\n").unwrap();
        assert_eq!(rows[0], ["a", "b,\"c\"\r\nd", "e"]);
        assert!(rows[1].is_empty());
        assert_eq!(rows[2], ["f", ""]);
        assert_eq!(parse("\"\"").unwrap(), [[""]]);
        assert!(parse("a\rb").is_none());
    }
}
