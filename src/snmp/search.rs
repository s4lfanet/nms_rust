//! Pencarian MAC / IP di tabel ARP & MAC (routes_snmp.py::search_tables).

use crate::olt::{rows, text, utc};
use rusqlite::{params_from_iter, types::Value as Cell, Connection, Result as Sql};
use serde_json::{json, Map, Value};
use std::collections::{BTreeSet, HashMap};

type Row = Map<String, Value>;

const LIMIT: usize = 200;
const ARP: &str = "SELECT id, device_id, port_id, if_index, ip, mac, first_seen, last_seen \
    FROM snmp_arp";
const FDB: &str = "SELECT id, device_id, port_id, if_index, vlan, mac, first_seen, last_seen \
    FROM snmp_fdb";

/// snmp_tables.norm_query
fn norm(q: &str) -> (&'static str, String) {
    let s = q.trim().to_lowercase();
    let is_hex = |c: char| matches!(c, '0'..='9' | 'a'..='f');
    let hex: String = s.chars().filter(|c| is_hex(*c)).collect();
    let seps: BTreeSet<char> = s.chars().filter(|c| !is_hex(*c)).collect();
    if hex.len() >= 4
        && seps.iter().all(|c| ":-. ".contains(*c))
        && (hex.chars().any(|c| c.is_ascii_alphabetic())
            || seps.contains(&':')
            || seps.contains(&'-'))
    {
        return ("mac", hex);
    }
    if !s.is_empty() && s.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return ("ip", s);
    }
    ("text", s)
}

fn marks(count: usize) -> String {
    vec!["?"; count.max(1)].join(", ")
}

fn int(row: &Row, key: &str) -> Option<i64> {
    row.get(key).and_then(Value::as_i64)
}

/// Baris `sql` yang `column`-nya termasuk `values`.
fn among(
    conn: &Connection,
    sql: &str,
    column: &str,
    values: Vec<Cell>,
    tail: &str,
) -> Sql<Vec<Row>> {
    if values.is_empty() {
        return Ok(Vec::new());
    }
    let sql = format!("{sql} WHERE {column} IN ({}){tail}", marks(values.len()));
    rows(conn, &sql, params_from_iter(values))
}

fn by_id(list: Vec<Row>) -> HashMap<i64, Row> {
    list.into_iter()
        .filter_map(|r| int(&r, "id").map(|id| (id, r)))
        .collect()
}

fn texts(list: &[Row], key: &str) -> BTreeSet<String> {
    list.iter()
        .filter_map(|r| r[key].as_str().map(str::to_string))
        .collect()
}

fn cells<'a>(set: impl IntoIterator<Item = &'a String>) -> Vec<Cell> {
    set.into_iter().map(|s| Cell::Text(s.clone())).collect()
}

/// Pelanggan menurut MAC (caller-id) atau IP sesi. None = dua pelanggan berbagi
/// kunci yang sama, sehingga pilihan Python bergantung urutan barisnya.
fn onu_matches(
    conn: &Connection,
    macs: &BTreeSet<String>,
    ips: &BTreeSet<String>,
) -> Sql<Option<HashMap<String, Value>>> {
    let mut out: HashMap<String, Value> = HashMap::new();
    let mut conds = Vec::new();
    let mut values = Vec::new();
    if !macs.is_empty() {
        conds.push(format!("lower(s.caller_id) IN ({})", marks(macs.len())));
        values.extend(macs.iter().map(|m| Cell::Text(m.to_lowercase())));
    }
    if !ips.is_empty() {
        conds.push(format!("s.pppoe_ip IN ({})", marks(ips.len())));
        values.extend(cells(ips));
    }
    if conds.is_empty() {
        return Ok(Some(out));
    }
    let sql = format!(
        "SELECT s.caller_id, s.pppoe_ip, s.pppoe_user, o.id AS id, o.name, o.pppoe
         FROM onu_link_states s JOIN onus o ON s.onu_id = o.id WHERE {} LIMIT {LIMIT}",
        conds.join(" OR ")
    );
    let found = rows(conn, &sql, params_from_iter(values))?;
    if found.len() >= LIMIT {
        return Ok(None);
    }
    for row in found {
        let pppoe = if text(&row["pppoe_user"]).is_empty() {
            text(&row["pppoe"])
        } else {
            text(&row["pppoe_user"])
        };
        let info = json!({"id": row["id"], "name": text(&row["name"]), "pppoe": pppoe});
        let caller = text(&row["caller_id"]).to_lowercase();
        for key in [caller, text(&row["pppoe_ip"]).to_string()] {
            if key.is_empty() {
                continue;
            }
            if out.entry(key).or_insert_with(|| info.clone()) != &info {
                return Ok(None);
            }
        }
    }
    Ok(Some(out))
}

struct Context {
    devices: HashMap<i64, Row>,
    ports: HashMap<i64, Row>,
}

impl Context {
    fn entry(&self, kind: &str, row: &Row) -> Row {
        let device = int(row, "device_id").and_then(|id| self.devices.get(&id));
        let port = int(row, "port_id").and_then(|id| self.ports.get(&id));
        let name = match port {
            Some(p) => p["name"].clone(),
            None => match int(row, "if_index") {
                Some(index) if kind == "fdb" && index != 0 => json!(format!("#{index}")),
                _ => json!(""),
            },
        };
        let seen = text(&row["last_seen"]);
        let active = device.is_some_and(|d| {
            let at = text(&d["tables_at"]);
            !at.is_empty() && !seen.is_empty() && seen >= at
        });
        let mut out = Row::new();
        out.insert("type".into(), json!(kind));
        out.insert("device_id".into(), row["device_id"].clone());
        out.insert(
            "device".into(),
            device.map_or_else(|| json!("?"), |d| d["name"].clone()),
        );
        if kind == "arp" {
            out.insert("ip".into(), row["ip"].clone());
        }
        out.insert("mac".into(), row["mac"].clone());
        if kind == "fdb" {
            out.insert("vlan".into(), row["vlan"].clone());
        }
        out.insert("port_id".into(), row["port_id"].clone());
        out.insert("port".into(), name);
        out.insert(
            "port_alias".into(),
            json!(port.map_or("", |p| text(&p["alias"]))),
        );
        let mut times = row.clone();
        for key in ["first_seen", "last_seen"] {
            utc(&mut times, key, "+00:00");
            out.insert(key.into(), times[key].clone());
        }
        out.insert("active".into(), json!(active));
        out
    }
}

pub fn search(conn: &Connection, q: &str) -> Sql<Option<Value>> {
    let (kind, value) = norm(q);
    if value.chars().count() < 3 || kind == "text" {
        return Ok(Some(json!({"success": true, "kind": kind, "results": []})));
    }
    let tail = format!(" ORDER BY last_seen DESC LIMIT {LIMIT}");
    let (arp, mut fdb) = if kind == "mac" {
        let like = format!("%{value}%");
        let matching = " WHERE replace(mac, ':', '') LIKE ?1";
        (
            rows(conn, &format!("{ARP}{matching}{tail}"), [&like])?,
            rows(conn, &format!("{FDB}{matching}{tail}"), [&like])?,
        )
    } else {
        let sql = format!("{ARP} WHERE ip = ?1 OR ip LIKE ?2{tail}");
        let found = rows(conn, &sql, [value.clone(), format!("{value}%")])?;
        (found, Vec::new())
    };
    // Pencarian IP juga menampilkan port switch tempat MAC-nya dipelajari.
    if kind == "ip" && !arp.is_empty() {
        let macs = texts(&arp, "mac");
        let macs = cells(macs.iter().filter(|m| !m.is_empty()));
        fdb = among(conn, FDB, "mac", macs, &tail)?;
    }
    let wanted = |key: &str| -> Vec<Cell> {
        let ids: BTreeSet<i64> = arp.iter().chain(&fdb).filter_map(|r| int(r, key)).collect();
        ids.into_iter().map(Cell::Integer).collect()
    };
    let context = Context {
        devices: by_id(among(
            conn,
            "SELECT id, name, tables_at FROM snmp_devices",
            "id",
            wanted("device_id"),
            "",
        )?),
        ports: by_id(among(
            conn,
            "SELECT id, name, alias FROM snmp_ports",
            "id",
            wanted("port_id"),
            "",
        )?),
    };
    let mut ip_of: HashMap<String, String> = HashMap::new();
    let mut learn = |list: &[Row]| {
        for a in list {
            ip_of
                .entry(text(&a["mac"]).to_string())
                .or_insert_with(|| text(&a["ip"]).to_string());
        }
    };
    learn(&arp);
    if !fdb.is_empty() && arp.is_empty() {
        let macs = cells(&texts(&fdb, "mac"));
        learn(&among(conn, ARP, "mac", macs, &format!(" LIMIT {LIMIT}"))?);
    }
    let mut macs = texts(&fdb, "mac");
    macs.extend(texts(&arp, "mac"));
    let mut ips = texts(&arp, "ip");
    ips.extend(ip_of.values().cloned());
    let Some(onus) = onu_matches(conn, &macs, &ips)? else {
        return Ok(None);
    };
    let onu_for = |mac: &str, ip: &str| {
        onus.get(&mac.to_lowercase())
            .or_else(|| (!ip.is_empty()).then(|| onus.get(ip)).flatten())
            .cloned()
            .unwrap_or(Value::Null)
    };

    let mut result = Vec::new();
    let mut in_fdb = Vec::new();
    for r in &fdb {
        let ip = ip_of.get(text(&r["mac"])).cloned().unwrap_or_default();
        let mut row = context.entry("fdb", r);
        row.insert("onu".into(), onu_for(text(&r["mac"]), &ip));
        row.insert("ip".into(), json!(ip));
        result.push(row);
        in_fdb.push((r["device_id"].clone(), r["mac"].clone()));
    }
    for r in &arp {
        // Sudah tampil di baris MAC perangkat yang sama.
        if in_fdb.contains(&(r["device_id"].clone(), r["mac"].clone())) {
            continue;
        }
        let mut row = context.entry("arp", r);
        row.insert("vlan".into(), Value::Null);
        row.insert("onu".into(), onu_for(text(&r["mac"]), text(&r["ip"])));
        result.push(row);
    }
    result.sort_by(|a, b| text(&b["last_seen"]).cmp(text(&a["last_seen"])));
    result.sort_by_key(|r| r["active"] != json!(true));
    result.truncate(LIMIT);
    Ok(Some(
        json!({"success": true, "kind": kind, "results": result}),
    ))
}
