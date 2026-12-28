//! Jalur fisik FTTH (ftth_topology.py, ftth_quality.py, ftth_budget.py):
//! dampak gangguan, jalur ONU + anggaran redaman, dan laporan kualitas data.
//! Data yang kosong/tak lazim (Python akan mencetak "None") diserahkan ke Python.

use crate::{olt, reads};
use axum::http::StatusCode;
use rusqlite::{params, Connection, Result as Sql, ToSql};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};

type Row = Map<String, Value>;

const MAX_DEPTH: u32 = 25;

#[derive(Clone, PartialEq, Debug)]
pub enum TracePage {
    Impact(&'static str, i64),
    Onu(i64),
    Quality,
}

fn number(text: &str) -> Option<i64> {
    if text.is_empty() || text.len() > 12 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

pub fn page(path: &str) -> Option<TracePage> {
    let parts: Vec<&str> = path.strip_prefix("/api/ftth/")?.split('/').collect();
    Some(match parts.as_slice() {
        ["quality"] => TracePage::Quality,
        ["trace", "onu", id] => TracePage::Onu(number(id)?),
        ["impact", kind, id] => {
            let kind = ["otb", "jc", "odc", "odp"]
                .into_iter()
                .find(|k| k == kind)?;
            TracePage::Impact(kind, number(id)?)
        }
        _ => return None,
    })
}

fn all<P: ToSql>(conn: &Connection, sql: &str, args: &[P]) -> Sql<Vec<Row>> {
    olt::rows(conn, sql, rusqlite::params_from_iter(args))
}

fn get(conn: &Connection, table: &str, id: i64) -> Sql<Option<Row>> {
    // `table` selalu konstanta dari kode ini.
    let sql = format!("SELECT * FROM {table} WHERE id = ?1");
    Ok(olt::rows(conn, &sql, [id])?.into_iter().next())
}

fn int(row: &Row, key: &str) -> i64 {
    row.get(key).and_then(Value::as_i64).unwrap_or(0)
}

fn text<'a>(row: &'a Row, key: &str) -> &'a str {
    row.get(key).and_then(Value::as_str).unwrap_or("")
}

fn name_or_serial(onu: &Row) -> &str {
    let name = text(onu, "name");
    if name.is_empty() {
        text(onu, "serial_number")
    } else {
        name
    }
}

/// cable_attenuation_db dari _cable_fields
fn attenuation(row: &Row) -> Option<f64> {
    let per_km = row["cable_attenuation_per_km"].as_f64().unwrap_or(0.35);
    row["cable_length_meters"]
        .as_f64()
        .map(|length| (length / 1000.0) * per_km)
}

// ─── Dampak gangguan ───

struct Walk<'a> {
    conn: &'a Connection,
    seen: HashSet<(String, i64)>,
    onus: Vec<Row>,
}

impl Walk<'_> {
    fn onu_of(&mut self, port: &Row) -> Sql<()> {
        let id = int(port, "onu_id");
        if id != 0 {
            if let Some(onu) = get(self.conn, "onus", id)? {
                self.onus.push(onu);
            }
        }
        Ok(())
    }

    fn children(&mut self, kind: &str, sql: &str, id: i64, depth: u32) -> Sql<()> {
        for child in all(self.conn, sql, &[id])? {
            self.collect(kind, int(&child, "id"), depth + 1)?;
        }
        Ok(())
    }

    fn collect(&mut self, kind: &str, id: i64, depth: u32) -> Sql<()> {
        if depth > MAX_DEPTH || !self.seen.insert((kind.to_string(), id)) {
            return Ok(());
        }
        let d = depth;
        match kind {
            "odp" => {
                let sql = "SELECT * FROM ftth_odp_port WHERE odp_id = ?1";
                for port in all(self.conn, sql, &[id])? {
                    self.onu_of(&port)?;
                }
                let sql = "SELECT ftth_odp.* FROM ftth_odp JOIN ftth_odp_port
                           ON ftth_odp.parent_odp_port_id = ftth_odp_port.id
                           WHERE ftth_odp.feed_source = 'odp' AND ftth_odp_port.odp_id = ?1";
                self.children("odp", sql, id, d)?;
            }
            "odc" => {
                let sql = "SELECT * FROM ftth_odp WHERE feed_source = 'odc' AND odc_id = ?1";
                self.children("odp", sql, id, d)?;
                let sql = "SELECT * FROM ftth_jc WHERE parent_type = 'odc' AND parent_id = ?1";
                self.children("jc", sql, id, d)?;
            }
            "otb" => {
                let sql = "SELECT * FROM ftth_odc WHERE feed_source = 'otb' AND otb_id = ?1";
                self.children("odc", sql, id, d)?;
                let sql = "SELECT * FROM ftth_jc WHERE parent_type = 'otb' AND parent_id = ?1";
                self.children("jc", sql, id, d)?;
            }
            "jc" => {
                for (child, table) in [
                    ("otb", "ftth_otb"),
                    ("odc", "ftth_odc"),
                    ("odp", "ftth_odp"),
                ] {
                    let sql =
                        format!("SELECT * FROM {table} WHERE feed_source = 'jc' AND jc_id = ?1");
                    self.children(child, &sql, id, d)?;
                }
                let sql = "SELECT * FROM ftth_odp_port WHERE feed_source = 'jc' AND jc_id = ?1";
                for port in all(self.conn, sql, &[id])? {
                    self.onu_of(&port)?;
                }
                let sql = "SELECT * FROM ftth_jc WHERE parent_type = 'jc' AND parent_id = ?1";
                self.children("jc", sql, id, d)?;
            }
            _ => {}
        }
        Ok(())
    }
}

fn impact(conn: &Connection, kind: &str, id: i64) -> Sql<Option<Value>> {
    let Some(node) = get(conn, &format!("ftth_{kind}"), id)? else {
        return Ok(None);
    };
    let mut walk = Walk {
        conn,
        seen: HashSet::new(),
        onus: Vec::new(),
    };
    walk.collect(kind, id, 0)?;
    let onus = walk.onus;
    let online = onus
        .iter()
        .filter(|u| text(u, "status").to_lowercase() == "online")
        .count();
    let customers: Vec<Value> = onus
        .iter()
        .take(200)
        .map(|u| {
            json!({"id": u["id"], "name": name_or_serial(u),
                   "serial": text(u, "serial_number"), "status": text(u, "status")})
        })
        .collect();
    Ok(Some(json!({
        "success": true, "name": text(&node, "name"), "total": onus.len(), "online": online,
        "offline": onus.len() - online, "customers": customers,
        "truncated": onus.len() > 200,
    })))
}

// ─── Jalur hulu ───

/// re.search(r'(\d+)/(\d+)/(\d+)')
fn pon_name(value: &str) -> Option<(i64, i64, i64)> {
    let bytes = value.as_bytes();
    let digits = |from: usize| {
        let end = from
            + bytes[from..]
                .iter()
                .take_while(|b| b.is_ascii_digit())
                .count();
        (end > from && end - from <= 9)
            .then(|| value[from..end].parse::<i64>().ok().map(|v| (v, end)))
            .flatten()
    };
    let slash = |at: usize| (bytes.get(at) == Some(&b'/')).then_some(at + 1);
    (0..bytes.len()).find_map(|start| {
        let (a, end) = digits(start)?;
        let (b, end) = digits(slash(end)?)?;
        let (c, _) = digits(slash(end)?)?;
        Some((a, b, c))
    })
}

/// Hop disusun dari bawah (ODP) ke atas, lalu dibalik. None = serahkan ke Python.
struct Climb<'a> {
    conn: &'a Connection,
    hops: Vec<Value>,
}

impl Climb<'_> {
    fn gap(&mut self, message: String) {
        self.hops.push(json!({"type": "gap", "message": message}));
    }

    fn olt_name(&self, id: i64) -> Sql<Option<String>> {
        Ok(get(self.conn, "olts", id)?.map(|o| text(&o, "name").to_string()))
    }

    fn pon(&mut self, pon: &Row) -> Sql<Option<()>> {
        let olt_id = int(pon, "olt_id");
        let olt = if olt_id != 0 {
            self.olt_name(olt_id)?
        } else {
            None
        };
        let name = olt.unwrap_or_else(|| text(pon, "olt_name").to_string());
        let mut detail = text(pon, "pon_name").to_string();
        if detail.is_empty() {
            let part = |k: &str| pon[k].as_i64();
            let (Some(f), Some(s), Some(p)) = (part("frame"), part("slot"), part("port")) else {
                return Ok(None);
            };
            detail = format!("{f}/{s}/{p}");
        }
        self.hops
            .push(json!({"type": "olt", "id": pon["olt_id"], "name": name,
                              "detail": detail, "frame": pon["frame"], "slot": pon["slot"],
                              "port": pon["port"]}));
        Ok(Some(()))
    }

    fn climb(&mut self, kind: &str, id: i64, core: i64, depth: u32) -> Sql<Option<()>> {
        if depth > MAX_DEPTH || kind.is_empty() || id == 0 {
            return Ok(Some(()));
        }
        let core_value = if core == 0 { Value::Null } else { json!(core) };
        match kind {
            "otb" => {
                let Some(otb) = get(self.conn, "ftth_otb", id)? else {
                    return Ok(Some(()));
                };
                self.hops
                    .push(json!({"type": "otb", "id": id, "name": otb["name"],
                                      "core": core_value,
                                      "cable_attenuation_db": attenuation(&otb)}));
                if text(&otb, "feed_source") == "jc" && int(&otb, "jc_id") != 0 {
                    return self.climb(
                        "jc",
                        int(&otb, "jc_id"),
                        int(&otb, "jc_core_number"),
                        depth + 1,
                    );
                }
                let mut pon = Vec::new();
                if core != 0 {
                    pon = all(
                        self.conn,
                        "SELECT * FROM ftth_pon_port WHERE otb_id = ?1 AND otb_core_number = ?2
                         LIMIT 1",
                        &[id, core],
                    )?;
                }
                if pon.is_empty() {
                    let sql = "SELECT * FROM ftth_pon_port WHERE otb_id = ?1 LIMIT 1";
                    pon = all(self.conn, sql, &[id])?;
                }
                if let Some(pon) = pon.first() {
                    return self.pon(pon);
                }
                let olt_id = int(&otb, "olt_id");
                if olt_id != 0 {
                    let parsed = pon_name(text(&otb, "pon_port"));
                    let name = self.olt_name(olt_id)?.unwrap_or_default();
                    self.hops
                        .push(json!({"type": "olt", "id": olt_id, "name": name,
                                          "detail": text(&otb, "pon_port"),
                                          "frame": parsed.map(|p| p.0),
                                          "slot": parsed.map(|p| p.1),
                                          "port": parsed.map(|p| p.2)}));
                }
            }
            "pon" => {
                if let Some(pon) = get(self.conn, "ftth_pon_port", id)? {
                    return self.pon(&pon);
                }
            }
            "odc" => {
                let Some(odc) = get(self.conn, "ftth_odc", id)? else {
                    return Ok(Some(()));
                };
                self.hops
                    .push(json!({"type": "odc", "id": id, "name": odc["name"],
                                      "core": core_value,
                                      "cable_attenuation_db": attenuation(&odc)}));
                let source = text(&odc, "feed_source");
                if source == "otb" && int(&odc, "otb_id") != 0 {
                    let core = int(&odc, "otb_core_number");
                    return self.climb("otb", int(&odc, "otb_id"), core, depth + 1);
                } else if source == "jc" && int(&odc, "jc_id") != 0 {
                    let core = int(&odc, "jc_core_number");
                    return self.climb("jc", int(&odc, "jc_id"), core, depth + 1);
                }
                self.gap(format!(
                    "{} belum tersambung ke OTB/JC manapun",
                    text(&odc, "name")
                ));
            }
            "jc" => {
                let Some(jc) = get(self.conn, "ftth_jc", id)? else {
                    return Ok(Some(()));
                };
                let splice = self.splice(id, core)?;
                let name = text(&jc, "name").to_string();
                self.hops.push(json!({
                    "type": "jc", "id": id, "name": jc["name"], "core_out": core_value,
                    "core_in": splice.as_ref().map(|s| s["core_in"].clone()),
                    "splice_label": splice.as_ref().map_or(json!(""), |s| s["label"].clone()),
                    "cable_attenuation_db": attenuation(&jc),
                }));
                let Some(splice) = splice else {
                    if core == 0 {
                        return Ok(None);
                    }
                    self.gap(format!("{name} tidak punya splice untuk core {core}"));
                    return Ok(Some(()));
                };
                let (kind, parent) = (text(&jc, "parent_type"), int(&jc, "parent_id"));
                if !kind.is_empty() && parent != 0 {
                    return self.climb(kind, parent, int(&splice, "core_in"), depth + 1);
                }
                self.gap(format!("{name} belum ada \"Fed From\" (parent)"));
            }
            "odp" => {
                let Some(odp) = get(self.conn, "ftth_odp", id)? else {
                    return Ok(Some(()));
                };
                // Untuk cabang ini `core` membawa id port ODP induk.
                let port = if core != 0 {
                    get(self.conn, "ftth_odp_port", core)?
                } else {
                    None
                };
                self.hops
                    .push(json!({"type": "odp", "id": id, "name": odp["name"],
                                      "port": port.map(|p| p["port_number"].clone()),
                                      "cable_attenuation_db": attenuation(&odp)}));
                return self.climb_odp(&odp, depth);
            }
            _ => {}
        }
        Ok(Some(()))
    }

    fn splice(&self, jc: i64, core: i64) -> Sql<Option<Row>> {
        if core == 0 {
            return Ok(None);
        }
        let sql = "SELECT * FROM ftth_jc_splice WHERE jc_id = ?1 AND core_out = ?2 LIMIT 1";
        Ok(all(self.conn, sql, &[jc, core])?.into_iter().next())
    }

    fn climb_odp(&mut self, odp: &Row, depth: u32) -> Sql<Option<()>> {
        let source = text(odp, "feed_source");
        let linked = |key: &str| int(odp, key);
        if source == "odc" && linked("odc_id") != 0 {
            self.climb("odc", linked("odc_id"), linked("odc_core_number"), depth)
        } else if source == "jc" && linked("jc_id") != 0 {
            self.climb("jc", linked("jc_id"), linked("jc_core_number"), depth)
        } else if source == "odp" && linked("parent_odp_port_id") != 0 {
            match get(self.conn, "ftth_odp_port", linked("parent_odp_port_id"))? {
                Some(port) => self.climb("odp", int(&port, "odp_id"), int(&port, "id"), depth + 1),
                None => {
                    self.gap(format!(
                        "{} terhubung ke port ODP yang tidak ditemukan",
                        text(odp, "name")
                    ));
                    Ok(Some(()))
                }
            }
        } else {
            self.gap(format!(
                "{} belum tersambung ke ODC/JC/ODP manapun",
                text(odp, "name")
            ));
            Ok(Some(()))
        }
    }
}

/// _trace_upstream_from_odp: urut OLT dulu, ODP terakhir.
fn upstream(conn: &Connection, odp: &Row) -> Sql<Option<Vec<Value>>> {
    let mut climb = Climb {
        conn,
        hops: vec![
            json!({"type": "odp", "id": odp["id"], "name": odp["name"], "port": null,
                          "cable_attenuation_db": attenuation(odp)}),
        ],
    };
    if climb.climb_odp(odp, 0)?.is_none() {
        return Ok(None);
    }
    climb.hops.reverse();
    Ok(Some(climb.hops))
}

// ─── Anggaran redaman ───

/// round(x, n) Python
fn round(value: f64, digits: usize) -> f64 {
    format!("{value:.digits$}").parse().unwrap_or(value)
}

/// sum() Python (penjumlahan terkompensasi).
fn total(values: impl IntoIterator<Item = f64>) -> f64 {
    let (mut sum, mut rest) = (0.0f64, 0.0f64);
    for value in values {
        let next = sum + value;
        rest += if sum.abs() >= value.abs() {
            (sum - next) + value
        } else {
            (value - next) + sum
        };
        sum = next;
    }
    sum + rest
}

/// `1 : 8`, `1x16`, `PLC 1/32` → 8/16/32
fn ratio(model: &str) -> Option<i64> {
    let chars: Vec<char> = model.chars().collect();
    let space = |mut i: usize| {
        while chars.get(i).is_some_and(|c| c.is_whitespace()) {
            i += 1;
        }
        i
    };
    (0..chars.len()).find_map(|start| {
        if chars[start] != '1' {
            return None;
        }
        let at = space(start + 1);
        if !matches!(chars.get(at), Some(':' | 'x' | 'X' | '/' | '×')) {
            return None;
        }
        let digits: String = chars[space(at + 1)..]
            .iter()
            .take(2)
            .take_while(|c| c.is_ascii_digit())
            .collect();
        digits.parse().ok()
    })
}

fn splitter(node: &Row, through: bool) -> Option<(f64, bool, String)> {
    let kind = text(node, "splitter_ratio_type");
    let uneven = kind == "uneven";
    if uneven && through {
        if let Some(loss) = node["splitter_through_loss_db"].as_f64() {
            return Some((loss, false, "through".into()));
        }
    }
    let model = text(node, "splitter_model");
    if let Some(loss) = node["splitter_tap_loss_db"].as_f64() {
        let label = if uneven { "tap" } else { model };
        return Some((loss, false, label.into()));
    }
    let ratio = ratio(model)?;
    let loss = match ratio {
        2 => 3.7,
        4 => 7.3,
        8 => 10.5,
        16 => 13.7,
        32 => 17.1,
        64 => 20.5,
        _ => return None,
    };
    Some((loss, true, format!("1:{ratio}")))
}

/// TX SFP PON dari hasil sync.
fn pon_tx(conn: &Connection, hop: Option<&Value>) -> Sql<Option<f64>> {
    let Some(hop) = hop else {
        return Ok(None);
    };
    let part = |k: &str| hop[k].as_i64().filter(|v| *v != 0);
    let (Some(olt), Some(slot), Some(port)) = (part("id"), part("slot"), part("port")) else {
        return Ok(None);
    };
    let key = format!("{}/{slot}/{port}", part("frame").unwrap_or(1));
    let sql = "SELECT * FROM olt_pon_ports WHERE olt_id = ?1";
    for row in all(conn, sql, &[olt])? {
        if text(&row, "port_name").ends_with(&key) {
            let raw = match &row["sfp_tx_power"] {
                Value::String(s) => s.split_whitespace().next().map(str::to_string),
                Value::Number(n) => Some(n.to_string()),
                _ => None,
            };
            return Ok(raw
                .and_then(|t| t.parse::<f64>().ok())
                .filter(|f| -50.0 < *f && *f < 20.0));
        }
    }
    Ok(None)
}

struct Items {
    list: Vec<Value>,
    db: Vec<f64>,
    assumed: usize,
}

impl Items {
    fn add(&mut self, kind: &str, label: String, value: f64, assumed: bool) {
        let value = round(value, 2);
        self.db.push(value);
        self.assumed += usize::from(assumed);
        self.list
            .push(json!({"kind": kind, "label": label, "db": value, "assumed": assumed}));
    }
}

fn budget(conn: &Connection, hops: &[Value], onu: &Row) -> Sql<Option<Value>> {
    let Some(settings) = reads::budget_settings(conn)? else {
        return Ok(None);
    };
    let setting = |k: &str| settings[k].as_f64();
    let (Some(connector), Some(splice), Some(olt_tx), Some(tolerance)) = (
        setting("ftth_connector_loss_db"),
        setting("ftth_splice_loss_db"),
        setting("ftth_olt_tx_dbm"),
        setting("ftth_budget_tolerance_db"),
    ) else {
        return Ok(None);
    };
    let mut items = Items {
        list: Vec::new(),
        db: Vec::new(),
        assumed: 0,
    };
    let mut missing: Vec<String> = Vec::new();
    let kind = |h: &Value| h["type"].as_str().unwrap_or("").to_string();
    if hops.iter().any(|h| kind(h) == "gap") {
        missing
            .push("Jalur belum lengkap sampai OLT — total redaman di bawah hanya sebagian".into());
    }
    items.add("connector", "Konektor OLT/ODF".into(), connector, true);
    let nodes: Vec<&Value> = hops
        .iter()
        .filter(|h| matches!(kind(h).as_str(), "otb" | "jc" | "odc" | "odp"))
        .collect();
    for (i, hop) in nodes.iter().enumerate() {
        let t = kind(hop);
        let name = hop["name"].as_str().unwrap_or("");
        let upper = t.to_uppercase();
        let label = if name.to_uppercase().contains(&upper) {
            name.to_string()
        } else {
            format!("{upper} {name}").trim().to_string()
        };
        match hop["cable_attenuation_db"].as_f64() {
            Some(loss) => items.add("cable", format!("Kabel masuk {label}"), loss, false),
            None if t != "otb" => {
                missing.push(format!("Panjang kabel masuk {label} belum diisi"));
            }
            None => {}
        }
        if t == "jc" {
            items.add("splice", format!("Splice {label}"), splice, true);
        } else if t == "odc" || t == "odp" {
            items.add("connector", format!("Konektor {label}"), connector, true);
            let id = hop["id"].as_i64().unwrap_or(0);
            let node = get(conn, &format!("ftth_{t}"), id)?;
            // Kaskade: ODP induk dilewati lewat port yang menyuplai ODP anak.
            let through = t == "odp" && nodes[i + 1..].iter().any(|n| kind(n) == "odp");
            match node.and_then(|n| splitter(&n, through)) {
                Some((loss, assumed, note)) => {
                    let mut title = format!("Splitter {label}");
                    if !note.is_empty() {
                        title.push_str(&format!(" ({note})"));
                    }
                    items.add("splitter", title, loss, assumed);
                }
                None => missing.push(format!("Splitter {label} belum diisi (model/rugi)")),
            }
        }
    }
    if let Some(last) = nodes.iter().rev().find(|h| kind(h) == "odp") {
        match last["drop_cable_attenuation_db"].as_f64() {
            Some(loss) => items.add("cable", "Kabel drop ke pelanggan".into(), loss, false),
            None => missing.push("Panjang kabel drop pelanggan belum diisi".into()),
        }
    }
    items.add("connector", "Konektor ONU".into(), connector, true);

    let sum = round(total(items.db.iter().copied()), 2);
    let measured_tx = pon_tx(conn, hops.iter().find(|h| kind(h) == "olt"))?;
    let tx = measured_tx.unwrap_or(olt_tx);
    let expected = round(tx - sum, 2);
    let measured = onu["onu_rx_power"].as_f64();
    let online = text(onu, "status").to_lowercase() == "online";
    let unreliable = missing
        .iter()
        .any(|m| m.starts_with("Splitter") || m.starts_with("Jalur belum"));
    let mut delta = None;
    let mut verdict = "unknown";
    if let Some(rx) = measured.filter(|_| online) {
        let difference = round(expected - rx, 2);
        delta = Some(difference);
        verdict = if unreliable {
            "incomplete"
        } else if difference > tolerance {
            "worse"
        } else if difference < -tolerance {
            "better"
        } else {
            "ok"
        };
    }
    Ok(Some(json!({
        "items": items.list, "total_db": sum, "assumed_count": items.assumed, "missing": missing,
        "olt_tx_dbm": tx, "olt_tx_assumed": measured_tx.is_none(), "expected_rx_dbm": expected,
        "measured_rx_dbm": measured.filter(|_| online), "delta_db": delta,
        "tolerance_db": tolerance, "verdict": verdict,
    })))
}

fn trace_onu(conn: &Connection, id: i64) -> Sql<Option<Value>> {
    let Some(onu) = get(conn, "onus", id)? else {
        return Ok(None);
    };
    let mut ports = all(conn, "SELECT * FROM ftth_odp_port WHERE onu_id = ?1", &[id])?;
    // Lebih dari satu port: pilihan Python tidak pasti.
    if ports.len() > 1 {
        return Ok(None);
    }
    let Some(port) = ports.pop() else {
        return Ok(Some(json!({
            "success": true, "complete": false, "hops": [],
            "message": "ONU ini belum di-assign ke port ODP manapun",
        })));
    };
    let mut hops = match get(conn, "ftth_odp", int(&port, "odp_id"))? {
        Some(odp) => match upstream(conn, &odp)? {
            Some(hops) => hops,
            None => return Ok(None),
        },
        None => vec![json!({"type": "gap", "message": "ODP untuk port ini tidak ditemukan"})],
    };
    if let Some(Value::Object(last)) = hops.last_mut() {
        if last["type"] == "odp" {
            last.insert("port".into(), port["port_number"].clone());
            last.insert(
                "drop_cable_attenuation_db".into(),
                json!(attenuation(&port)),
            );
        }
    }
    if text(&port, "feed_source") == "jc" && int(&port, "jc_id") != 0 {
        match get(conn, "ftth_jc", int(&port, "jc_id"))? {
            Some(jc) => {
                let climb = Climb {
                    conn,
                    hops: Vec::new(),
                };
                let core = int(&port, "jc_core_number");
                let splice = climb.splice(int(&jc, "id"), core)?;
                hops.push(json!({
                    "type": "jc", "id": jc["id"], "name": jc["name"],
                    "core_out": port["jc_core_number"],
                    "core_in": splice.as_ref().map(|s| s["core_in"].clone()),
                    "splice_label": splice.as_ref().map_or(json!(""), |s| s["label"].clone()),
                    "cable_attenuation_db": attenuation(&jc),
                }));
                if splice.is_none() {
                    if port["jc_core_number"].is_null() {
                        return Ok(None);
                    }
                    let message = format!(
                        "{} tidak punya splice untuk core {}",
                        text(&jc, "name"),
                        port["jc_core_number"]
                    );
                    hops.push(json!({"type": "gap", "message": message}));
                }
            }
            None => hops.push(
                json!({"type": "gap", "message": "JC drop cable untuk port ini tidak ditemukan"}),
            ),
        }
    }
    hops.push(
        json!({"type": "onu", "id": onu["id"], "name": name_or_serial(&onu),
                     "serial": text(&onu, "serial_number"), "status": text(&onu, "status")}),
    );
    let complete = !hops.iter().any(|h| h["type"] == "gap");
    let mut segments: Vec<Option<f64>> = Vec::new();
    for hop in &hops {
        let kind = hop["type"].as_str().unwrap_or("");
        if matches!(kind, "otb" | "odc" | "jc" | "odp") {
            segments.push(hop["cable_attenuation_db"].as_f64());
        }
        if kind == "odp" {
            segments.push(hop["drop_cable_attenuation_db"].as_f64());
        }
    }
    let known: Option<Vec<f64>> = segments.iter().copied().collect();
    let attenuation_total = known.filter(|v| !v.is_empty()).map(|v| round(total(v), 3));
    let Some(budget) = budget(conn, &hops, &onu)? else {
        return Ok(None);
    };
    Ok(Some(json!({
        "success": true, "complete": complete, "hops": hops,
        "total_attenuation_db": attenuation_total, "budget": budget,
    })))
}

// ─── Laporan kualitas data ───

fn label(kind: &str) -> &'static str {
    match kind {
        "otb" => "OTB",
        "odc" => "ODC",
        "odp" => "ODP",
        "jc" => "JC",
        "odp_port" => "port ODP",
        _ => "port PON",
    }
}

#[derive(Clone, Copy)]
struct Node<'a> {
    kind: &'static str,
    row: &'a Row,
}

struct Data {
    otbs: Vec<Row>,
    odcs: Vec<Row>,
    odps: Vec<Row>,
    jcs: Vec<Row>,
    pons: Vec<Row>,
    ports: Vec<Row>,
}

fn by_id(rows: &[Row]) -> HashMap<i64, &Row> {
    rows.iter().map(|r| (int(r, "id"), r)).collect()
}

impl Data {
    /// _name
    fn name(&self, node: Node) -> String {
        let row = node.row;
        match node.kind {
            "odp_port" => {
                let odp = self.odps.iter().find(|o| o["id"] == row["odp_id"]);
                let odp = odp.map_or("ODP", |o| text(o, "name"));
                format!("{odp} port {}", row["port_number"])
            }
            "pon" => {
                let given = text(row, "pon_name");
                if !given.is_empty() {
                    return given.to_string();
                }
                let olt = text(row, "olt_name");
                let olt = if olt.is_empty() { "OLT" } else { olt };
                format!("{olt} {}/{}/{}", row["frame"], row["slot"], row["port"])
            }
            _ => {
                let name = text(row, "name");
                if name.is_empty() {
                    format!("#{}", row["id"])
                } else {
                    name.to_string()
                }
            }
        }
    }

    fn issue(&self, node: Node, message: String) -> Value {
        json!({"kind": node.kind, "id": node.row["id"], "name": self.name(node),
               "message": message})
    }
}

/// Klaim core: (jenis pemilik, id, core) → node pemakai, urut kemunculan.
type Claims<'a> = Vec<((&'static str, i64, Option<i64>), Vec<Node<'a>>)>;

fn claim<'a>(claims: &mut Claims<'a>, key: (&'static str, i64, Option<i64>), node: Node<'a>) {
    match claims.iter_mut().find(|(k, _)| *k == key) {
        Some((_, list)) => list.push(node),
        None => claims.push((key, vec![node])),
    }
}

fn quality(conn: &Connection) -> Sql<Option<Value>> {
    let load = |table: &str| all::<i64>(conn, &format!("SELECT * FROM {table}"), &[]);
    let data = Data {
        otbs: load("ftth_otb")?,
        odcs: load("ftth_odc")?,
        odps: load("ftth_odp")?,
        jcs: load("ftth_jc")?,
        pons: load("ftth_pon_port")?,
        ports: load("ftth_odp_port")?,
    };
    let (otbs, odcs, jcs) = (by_id(&data.otbs), by_id(&data.odcs), by_id(&data.jcs));
    let owners = |kind: &str| match kind {
        "otb" => Some(&otbs),
        "odc" => Some(&odcs),
        "jc" => Some(&jcs),
        _ => None,
    };
    let mut issues: HashMap<&str, Vec<Value>> = HashMap::new();
    let mut add = |key: &'static str, value: Value| issues.entry(key).or_default().push(value);

    let mut claims: Claims = Vec::new();
    let mut pon_claims: Claims = Vec::new();
    for (rows, kind, source, owner) in [
        (&data.odcs, "odc", "otb", "otb"),
        (&data.odps, "odp", "odc", "odc"),
    ] {
        for row in rows {
            let id = int(row, &format!("{owner}_id"));
            if text(row, "feed_source") == source && id != 0 {
                let core = row[&format!("{owner}_core_number")].as_i64();
                claim(&mut claims, (source, id, core), Node { kind, row });
            }
        }
    }
    for (kind, rows) in [
        ("otb", &data.otbs),
        ("odc", &data.odcs),
        ("odp", &data.odps),
        ("odp_port", &data.ports),
    ] {
        for row in rows {
            let (jc, core) = (int(row, "jc_id"), int(row, "jc_core_number"));
            if text(row, "feed_source") == "jc" && jc != 0 && core != 0 {
                claim(&mut claims, ("jc", jc, Some(core)), Node { kind, row });
            }
        }
    }
    for row in &data.pons {
        let otb = int(row, "otb_id");
        if otb != 0 {
            let key = ("otb", otb, row["otb_core_number"].as_i64());
            claim(&mut pon_claims, key, Node { kind: "pon", row });
        }
    }
    for ((otype, oid, core), users) in claims.iter().chain(&pon_claims) {
        let Some(owner) = owners(otype).and_then(|m| m.get(oid)) else {
            continue;
        };
        let (Some(core), Some(cores)) = (*core, owner["total_cores"].as_i64()) else {
            return Ok(None);
        };
        let owner_name = text(owner, "name");
        if core < 1 || (cores != 0 && core > cores) {
            for node in users {
                let message = format!(
                    "Memakai core {core} dari {} \"{owner_name}\" yang hanya punya {cores} core",
                    label(otype)
                );
                add("core_out_of_range", data.issue(*node, message));
            }
        }
        if users.len() > 1 {
            let names: Vec<String> = users
                .iter()
                .map(|n| format!("{} \"{}\"", label(n.kind), data.name(*n)))
                .collect();
            let message = format!(
                "Core {core} dipakai {} node: {}",
                users.len(),
                names.join(", ")
            );
            add(
                "core_conflict",
                json!({"kind": otype, "id": oid, "name": owner["name"], "message": message}),
            );
        }
    }

    let sql = "SELECT * FROM ftth_fiber_core WHERE status = 'damaged'";
    for core in all::<i64>(conn, sql, &[])? {
        let kind = text(&core, "owner_type");
        let id = int(&core, "owner_id");
        let Some(owner) = owners(kind).and_then(|m| m.get(&id)) else {
            continue;
        };
        let number = core["core_number"].as_i64();
        let users = [&claims, &pon_claims].into_iter().flat_map(|list| {
            list.iter()
                .filter(|(k, _)| k.0 == kind && k.1 == id && k.2 == number)
                .flat_map(|(_, users)| users)
        });
        for node in users {
            let message = format!(
                "Memakai core {} {} \"{}\" yang ditandai rusak",
                core["core_number"],
                label(kind),
                text(owner, "name")
            );
            add("damaged_in_use", data.issue(*node, message));
        }
    }

    let mut splices: HashSet<(i64, i64)> = HashSet::new();
    for splice in load("ftth_jc_splice")? {
        splices.insert((int(&splice, "jc_id"), int(&splice, "core_out")));
    }
    for ((otype, oid, core), users) in &claims {
        let (Some(core), true) = (*core, *otype == "jc") else {
            continue;
        };
        let Some(jc) = jcs.get(oid) else {
            continue;
        };
        if !splices.contains(&(*oid, core)) {
            for node in users {
                let message = format!(
                    "JC \"{}\" belum punya splice untuk core keluar {core}",
                    text(jc, "name")
                );
                add("missing_splice", data.issue(*node, message));
            }
        }
    }

    let fed: HashSet<i64> = data.pons.iter().map(|p| int(p, "otb_id")).collect();
    let port_ids: HashSet<i64> = data.ports.iter().map(|p| int(p, "id")).collect();
    let linked = |row: &Row, key: &str, map: &HashMap<i64, &Row>| {
        row[key].as_i64().is_some_and(|id| map.contains_key(&id))
    };
    for row in &data.otbs {
        let ok = if text(row, "feed_source") == "jc" {
            linked(row, "jc_id", &jcs)
        } else {
            fed.contains(&int(row, "id")) || int(row, "olt_id") != 0
        };
        if !ok {
            let message = "Belum tersambung ke port PON/OLT atau JC".to_string();
            add("orphan", data.issue(Node { kind: "otb", row }, message));
        }
    }
    for row in &data.odcs {
        let ok = if text(row, "feed_source") == "jc" {
            linked(row, "jc_id", &jcs)
        } else {
            linked(row, "otb_id", &otbs)
        };
        if !ok {
            let message = "Belum tersambung ke OTB atau JC".to_string();
            add("orphan", data.issue(Node { kind: "odc", row }, message));
        }
    }
    for row in &data.odps {
        let ok = match text(row, "feed_source") {
            "odp" => row["parent_odp_port_id"]
                .as_i64()
                .is_some_and(|id| port_ids.contains(&id)),
            "jc" => linked(row, "jc_id", &jcs),
            _ => linked(row, "odc_id", &odcs),
        };
        if !ok {
            let message = "Belum tersambung ke ODC, JC, atau port ODP".to_string();
            add("orphan", data.issue(Node { kind: "odp", row }, message));
        }
    }
    for row in &data.jcs {
        if text(row, "parent_type").is_empty() || int(row, "parent_id") == 0 {
            let message = "Belum ada \"Fed From\" (sumber kabel masuk)".to_string();
            add("orphan", data.issue(Node { kind: "jc", row }, message));
        }
    }
    for (kind, rows) in [
        ("otb", &data.otbs),
        ("odc", &data.odcs),
        ("jc", &data.jcs),
        ("odp", &data.odps),
    ] {
        for row in rows {
            if row["latitude"].is_null() || row["longitude"].is_null() {
                let message = "Belum ada titik koordinat (tidak tampil di peta)".to_string();
                add("no_coordinates", data.issue(Node { kind, row }, message));
            }
        }
    }
    let mut used: HashMap<i64, i64> = HashMap::new();
    for port in &data.ports {
        if text(port, "status") == "used" || int(port, "onu_id") != 0 {
            *used.entry(int(port, "odp_id")).or_default() += 1;
        }
    }
    for row in &data.odps {
        let ports = int(row, "total_ports");
        if ports != 0 && used.get(&int(row, "id")).copied().unwrap_or(0) >= ports {
            let message = format!("Semua {ports} port terpakai");
            add("odp_full", data.issue(Node { kind: "odp", row }, message));
        }
    }

    // ONU terdaftar di PON lain dari jalur ODP-nya.
    let odps = by_id(&data.odps);
    let mut paths: HashMap<i64, Option<Value>> = HashMap::new();
    for port in &data.ports {
        let onu_id = int(port, "onu_id");
        if onu_id == 0 {
            continue;
        }
        let (Some(onu), Some(odp)) = (get(conn, "onus", onu_id)?, odps.get(&int(port, "odp_id")))
        else {
            continue;
        };
        let odp_id = int(odp, "id");
        if let std::collections::hash_map::Entry::Vacant(slot) = paths.entry(odp_id) {
            let Some(hops) = upstream(conn, odp)? else {
                return Ok(None);
            };
            slot.insert(hops.into_iter().find(|h| h["type"] == "olt"));
        }
        let Some(Some(path)) = paths.get(&odp_id) else {
            continue;
        };
        let part = |k: &str| path[k].as_i64().filter(|v| *v != 0);
        let Some(olt_id) = part("id") else {
            continue;
        };
        let place = part("slot").zip(part("port"));
        let onu_place = onu["slot"].as_i64().zip(onu["port"].as_i64());
        if Some(olt_id) == onu["olt_id"].as_i64() && (place.is_none() || place == onu_place) {
            continue;
        }
        let Some((slot, pon)) = onu_place else {
            return Ok(None);
        };
        if name_or_serial(&onu).is_empty() {
            return Ok(None);
        }
        let olt_name = |id: i64| -> Sql<String> {
            Ok(get(conn, "olts", id)?.map_or("OLT".to_string(), |o| text(&o, "name").to_string()))
        };
        let mut place_text = olt_name(olt_id)?;
        if let Some((s, p)) = place {
            place_text.push_str(&format!(" PON {}/{s}/{p}", part("frame").unwrap_or(1)));
        }
        let frame = onu["frame"].as_i64().filter(|v| *v != 0).unwrap_or(1);
        let message = format!(
            "ONU \"{}\" terdaftar di {} PON {frame}/{slot}/{pon}, tetapi jalur ODP \"{}\" mengarah ke {place_text}",
            name_or_serial(&onu),
            olt_name(int(&onu, "olt_id"))?,
            text(odp, "name")
        );
        add(
            "pon_mismatch",
            data.issue(
                Node {
                    kind: "odp_port",
                    row: port,
                },
                message,
            ),
        );
    }

    let onus_total: i64 = conn.query_row("SELECT COUNT(*) FROM onus", params![], |r| r.get(0))?;
    let assigned: HashSet<i64> = data
        .ports
        .iter()
        .map(|p| int(p, "onu_id"))
        .filter(|id| *id != 0)
        .collect();
    let mut counts = Row::new();
    let mut total = 0;
    let mut listed = Row::new();
    for (key, mut list) in issues {
        total += list.len();
        counts.insert(key.into(), json!(list.len()));
        list.truncate(200);
        listed.insert(key.into(), json!(list));
    }
    Ok(Some(json!({
        "success": true, "counts": counts, "total": total, "issues": listed,
        "onus_unassigned": (onus_total - assigned.len() as i64).max(0), "onus_total": onus_total,
    })))
}

pub fn render(conn: &Connection, page: &TracePage) -> Sql<Option<(StatusCode, Value)>> {
    let body = match page {
        TracePage::Impact(kind, id) => impact(conn, kind, *id)?,
        TracePage::Onu(id) => trace_onu(conn, *id)?,
        TracePage::Quality => quality(conn)?,
    };
    Ok(body.map(|b| (StatusCode::OK, b)))
}
