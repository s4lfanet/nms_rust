//! Daftar FTTH yang hanya membaca database (routes_ftth.py).

use crate::olt::{fallback, rows, text, utc};
use axum::http::StatusCode;
use rusqlite::{types::Value as Sqlite, Connection, Result as Sql};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) mod export;
mod map;

type Row = Map<String, Value>;

/// ONU.onu_id_str (properti Python, bukan kolom).
const ONU_ID_STR: &str = "COALESCE(o.frame, 'None') || '/' || COALESCE(o.slot, 'None') || '/' \
    || COALESCE(o.port, 'None') || ':' || COALESCE(o.onu_id, 'None')";

#[derive(Clone, PartialEq, Debug)]
pub enum FtthPage {
    Otb,
    /// Saring menurut induk; 0 = semua.
    Odc(i64),
    Odp(i64),
    OdpPorts(i64),
    Jc,
    Cores(String, i64),
    CoreHistory(i64),
    Paths,
    AvailableOnus(i64),
    Tree,
    Stats,
    Pon,
    Map,
    Export,
    Csv,
    Photos(String, i64),
}

fn number(text: &str) -> Option<i64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// `request.args.get(nama, type=int)`; None = bentuk tidak lazim (Python).
fn optional(query: Option<&str>, name: &str) -> Option<i64> {
    let found = form_urlencoded::parse(query.unwrap_or("").as_bytes()).find(|(k, _)| k == name);
    found.map_or(Some(0), |(_, v)| number(&v))
}

pub fn page(path: &str, query: Option<&str>) -> Option<FtthPage> {
    let parts: Vec<&str> = path.strip_prefix("/api/ftth/")?.split('/').collect();
    Some(match parts.as_slice() {
        ["otb"] => FtthPage::Otb,
        ["odc"] => FtthPage::Odc(optional(query, "otb_id")?),
        ["odp"] => FtthPage::Odp(optional(query, "odc_id")?),
        ["odp", id, "ports"] => FtthPage::OdpPorts(number(id)?),
        ["jc"] => FtthPage::Jc,
        ["cores", id, "history"] => FtthPage::CoreHistory(number(id)?),
        ["cores", owner, id] if !owner.is_empty() => {
            FtthPage::Cores((*owner).to_string(), number(id)?)
        }
        ["paths"] => FtthPage::Paths,
        ["available-onus"] => FtthPage::AvailableOnus(optional(query, "olt_id")?),
        ["tree"] => FtthPage::Tree,
        ["stats"] => FtthPage::Stats,
        ["pon"] => FtthPage::Pon,
        ["map"] => FtthPage::Map,
        ["export.json"] => FtthPage::Export,
        ["export"] => FtthPage::Csv,
        ["photos", kind, id] if !kind.is_empty() => {
            FtthPage::Photos((*kind).to_string(), number(id)?)
        }
        _ => return None,
    })
}

fn count(conn: &Connection, sql: &str, id: &Value) -> Sql<i64> {
    conn.query_row(sql, [id.as_i64()], |r| r.get(0))
}

fn one(conn: &Connection, sql: &str, id: &Value) -> Sql<Option<Row>> {
    let Some(id) = id.as_i64().filter(|id| *id != 0) else {
        return Ok(None);
    };
    Ok(rows(conn, sql, [id])?.into_iter().next())
}

/// Nama baris lain yang dirujuk; "" bila tidak ada.
fn name_of(conn: &Connection, table: &str, id: &Value) -> Sql<Value> {
    let found = one(conn, &format!("SELECT name FROM {table} WHERE id = ?1"), id)?;
    Ok(found.map_or_else(|| json!(""), |mut r| r.remove("name").unwrap_or_default()))
}

/// _cable_fields
fn cable(row: &mut Row) {
    if row["cable_attenuation_per_km"].is_null() {
        row.insert("cable_attenuation_per_km".into(), json!(0.35));
    }
    let per_km = row["cable_attenuation_per_km"].as_f64().unwrap_or(0.35);
    let loss = row["cable_length_meters"]
        .as_f64()
        .map(|length| (length / 1000.0) * per_km);
    row.insert("cable_attenuation_db".into(), json!(loss));
}

/// _field_info_dict
fn field_info(row: &mut Row) {
    fallback(
        row,
        &["cable_label", "cable_type", "cable_route"],
        json!(""),
    );
    fallback(row, &["node_status"], json!("active"));
    if row["installed_at"].as_str() == Some("") {
        row.insert("installed_at".into(), Value::Null);
    }
}

/// used/available/is_active dari jumlah anak.
fn usage(row: &mut Row, total_key: &str, used: i64, used_key: &str, free_key: &str) {
    let total = row[total_key].as_i64().unwrap_or(0);
    row.insert(total_key.into(), json!(total));
    row.insert(used_key.into(), json!(used));
    row.insert(free_key.into(), json!((total - used).max(0)));
    row.insert("is_active".into(), json!(used > 0));
}

const FIELDS: &str = "latitude, longitude, description, cable_length_meters, \
    cable_attenuation_per_km, cable_label, cable_type, cable_cores, cable_route, node_status, \
    installed_at";

fn finish(conn: &Connection, row: &mut Row) -> Sql<()> {
    fallback(row, &["description"], json!(""));
    cable(row);
    field_info(row);
    if row.contains_key("jc_id") {
        let name = name_of(conn, "ftth_jc", &row["jc_id"])?;
        row.insert("jc_name".into(), name);
    }
    Ok(())
}

/// Satu node atau port PON untuk jawaban simpan.
pub(crate) fn item(conn: &Connection, kind: &str, id: i64) -> Sql<Option<Row>> {
    let list = match kind {
        "otb" => otbs(conn)?,
        "odc" => odcs(conn, "id = ?1", id)?,
        "odp" => odps(conn, "id = ?1", id)?,
        "jc" => jcs(conn, "id = ?1", id)?,
        "pon" => pon_list(conn)?,
        _ => return Ok(None),
    };
    Ok(list.into_iter().find(|r| r["id"].as_i64() == Some(id)))
}

pub(crate) fn odp_port(conn: &Connection, odp: i64, id: i64) -> Sql<Option<Row>> {
    let list = odp_ports(conn, odp)?;
    Ok(list.into_iter().find(|r| r["id"].as_i64() == Some(id)))
}

fn otbs(conn: &Connection) -> Sql<Vec<Row>> {
    let sql = format!(
        "SELECT id, name, type, model, location, olt_id, pon_port, total_cores, fibers_per_tube,
                feed_source, jc_id, jc_core_number, {FIELDS} FROM ftth_otb ORDER BY name"
    );
    let mut list = rows(conn, &sql, [])?;
    for row in &mut list {
        let used = count(
            conn,
            "SELECT COUNT(*) FROM ftth_odc WHERE otb_id = ?1",
            &row["id"],
        )?;
        fallback(row, &["fibers_per_tube"], json!(12));
        fallback(row, &["feed_source"], json!("pon"));
        let olt = name_of(conn, "olts", &row["olt_id"])?;
        row.insert("olt_name".into(), olt);
        row.insert("odc_count".into(), json!(used));
        usage(row, "total_cores", used, "used_cores", "available_cores");
        finish(conn, row)?;
    }
    Ok(list)
}

/// `filter` berasal dari kode ini sendiri, nilainya lewat parameter.
fn odcs(conn: &Connection, filter: &str, id: i64) -> Sql<Vec<Row>> {
    let sql = format!(
        "SELECT id, name, model, location, otb_id, otb_core_number, feed_source, jc_id,
                jc_core_number, total_cores, fibers_per_tube, splitter_model, splitter_ratio_type,
                splitter_tap_loss_db, splitter_through_loss_db, {FIELDS}
         FROM ftth_odc WHERE {filter} ORDER BY name"
    );
    let mut list = rows(conn, &sql, [id])?;
    for row in &mut list {
        let used = count(
            conn,
            "SELECT COUNT(*) FROM ftth_odp WHERE odc_id = ?1",
            &row["id"],
        )?;
        fallback(row, &["fibers_per_tube"], json!(12));
        fallback(row, &["feed_source"], json!("otb"));
        fallback(row, &["splitter_ratio_type"], json!("even"));
        let otb = name_of(conn, "ftth_otb", &row["otb_id"])?;
        row.insert("otb_name".into(), otb);
        row.insert("odp_count".into(), json!(used));
        usage(row, "total_cores", used, "used_cores", "available_cores");
        finish(conn, row)?;
    }
    Ok(list)
}

fn odps(conn: &Connection, filter: &str, id: i64) -> Sql<Vec<Row>> {
    let sql = format!(
        "SELECT id, name, model, location, odc_id, odc_core_number, feed_source, jc_id,
                jc_core_number, parent_odp_port_id, total_ports, splitter_model,
                splitter_ratio_type, splitter_tap_loss_db, splitter_through_loss_db, {FIELDS}
         FROM ftth_odp WHERE {filter} ORDER BY name"
    );
    let mut list = rows(conn, &sql, [id])?;
    for row in &mut list {
        let used = count(
            conn,
            "SELECT COUNT(*) FROM ftth_odp_port WHERE odp_id = ?1 AND status = 'used'",
            &row["id"],
        )?;
        fallback(row, &["feed_source"], json!("odc"));
        fallback(row, &["splitter_ratio_type"], json!("even"));
        let odc = name_of(conn, "ftth_odc", &row["odc_id"])?;
        row.insert("odc_name".into(), odc);
        let port = one(
            conn,
            "SELECT odp_id, port_number FROM ftth_odp_port WHERE id = ?1",
            &row["parent_odp_port_id"],
        )?;
        let parent = match &port {
            Some(port) => one(
                conn,
                "SELECT id, name FROM ftth_odp WHERE id = ?1",
                &port["odp_id"],
            )?,
            None => None,
        };
        let (parent_id, parent_name) = parent.map_or((Value::Null, json!("")), |p| {
            (p["id"].clone(), p["name"].clone())
        });
        row.insert("parent_odp_id".into(), parent_id);
        row.insert("parent_odp_name".into(), parent_name);
        row.insert(
            "parent_odp_port_number".into(),
            port.map_or(Value::Null, |p| p["port_number"].clone()),
        );
        usage(row, "total_ports", used, "used_ports", "available_ports");
        finish(conn, row)?;
    }
    Ok(list)
}

/// pon_name, atau frame/slot/port bila kosong.
fn pon_label(conn: &Connection, id: &Value) -> Sql<Value> {
    let found = one(
        conn,
        "SELECT pon_name, frame, slot, port FROM ftth_pon_port WHERE id = ?1",
        id,
    )?;
    Ok(match found {
        Some(p) if !text(&p["pon_name"]).is_empty() => p["pon_name"].clone(),
        Some(p) => json!(format!("{}/{}/{}", p["frame"], p["slot"], p["port"])),
        None => json!(""),
    })
}

fn jc_parent(conn: &Connection, kind: &str, id: &Value) -> Sql<Value> {
    if id.as_i64().unwrap_or(0) == 0 {
        return Ok(json!(""));
    }
    Ok(match kind {
        "pon" => pon_label(conn, id)?,
        "odp_port" => {
            let port = one(
                conn,
                "SELECT o.name AS name, p.port_number AS number FROM ftth_odp_port p
                 JOIN ftth_odp o ON o.id = p.odp_id WHERE p.id = ?1",
                id,
            )?;
            port.map_or_else(
                || json!(""),
                |p| json!(format!("{} Port {}", text(&p["name"]), p["number"])),
            )
        }
        "otb" => name_of(conn, "ftth_otb", id)?,
        "odc" => name_of(conn, "ftth_odc", id)?,
        "jc" => name_of(conn, "ftth_jc", id)?,
        _ => json!(""),
    })
}

fn jcs(conn: &Connection, filter: &str, id: i64) -> Sql<Vec<Row>> {
    let sql = format!(
        "SELECT id, name, closure_type, location, total_cores, fibers_per_tube, parent_type,
                parent_id, {FIELDS} FROM ftth_jc WHERE {filter} ORDER BY name"
    );
    let mut list = rows(conn, &sql, [id])?;
    for row in &mut list {
        fallback(row, &["closure_type"], json!("inline"));
        fallback(row, &["location"], json!(""));
        fallback(row, &["total_cores"], json!(0));
        fallback(row, &["fibers_per_tube"], json!(12));
        let parent = jc_parent(conn, text(&row["parent_type"]), &row["parent_id"])?;
        row.insert("parent_name".into(), parent);
        let mut splices = rows(
            conn,
            "SELECT id, jc_id, core_in, core_out, label, tube_in_label, tube_out_label
             FROM ftth_jc_splice WHERE jc_id = ?1 ORDER BY core_out",
            [row["id"].as_i64()],
        )?;
        for splice in &mut splices {
            fallback(
                splice,
                &["label", "tube_in_label", "tube_out_label"],
                json!(""),
            );
        }
        row.insert("splice_count".into(), json!(splices.len()));
        row.insert("splices".into(), json!(splices));
        finish(conn, row)?;
    }
    Ok(list)
}

fn odp_ports(conn: &Connection, odp: i64) -> Sql<Vec<Row>> {
    port_list(conn, "odp_id = ?1", odp)
}

/// `filter` berasal dari kode ini sendiri.
fn port_list(conn: &Connection, filter: &str, id: i64) -> Sql<Vec<Row>> {
    let sql = format!(
        "SELECT id, odp_id, port_number, onu_id, status, customer_name, customer_phone,
                description, feed_source, jc_id, jc_core_number, cable_length_meters,
                cable_attenuation_per_km
         FROM ftth_odp_port WHERE {filter} ORDER BY port_number"
    );
    let mut list = rows(conn, &sql, [id])?;
    for row in &mut list {
        fallback(row, &["feed_source"], json!("direct"));
        finish_port(conn, row)?;
    }
    Ok(list)
}

fn finish_port(conn: &Connection, row: &mut Row) -> Sql<()> {
    fallback(row, &["description"], json!(""));
    cable(row);
    let jc = name_of(conn, "ftth_jc", &row["jc_id"])?;
    row.insert("jc_name".into(), jc);
    let onu = one(
        conn,
        &format!(
            "SELECT o.name AS name, o.serial_number AS serial_number, o.status AS status,
                    {ONU_ID_STR} AS onu_id_str, o.latitude AS latitude, o.longitude AS longitude
             FROM onus o WHERE o.id = ?1"
        ),
        &row["onu_id"],
    )?;
    for (key, column, missing) in [
        ("onu_name", "name", json!("")),
        ("onu_serial", "serial_number", json!("")),
        ("onu_status", "status", json!("")),
        ("onu_id_str", "onu_id_str", json!("")),
        ("onu_latitude", "latitude", Value::Null),
        ("onu_longitude", "longitude", Value::Null),
    ] {
        let value = onu.as_ref().map_or(missing, |o| o[column].clone());
        row.insert(key.into(), value);
    }
    let fed = one(
        conn,
        "SELECT id, name FROM ftth_odp WHERE feed_source = 'odp' AND parent_odp_port_id = ?1
         LIMIT 1",
        &row["id"],
    )?;
    let (id, name) = fed.map_or((Value::Null, json!("")), |f| {
        (f["id"].clone(), f["name"].clone())
    });
    row.insert("fed_odp_id".into(), id);
    row.insert("fed_odp_name".into(), name);
    Ok(())
}

// Pohon topologi: kedalaman dibatasi sama seperti _build_*_dict_full.

fn odp_tree(conn: &Connection, mut odp: Row, depth: u32) -> Sql<Value> {
    let ports = odp_ports(conn, odp["id"].as_i64().unwrap_or(0))?;
    let mut children = Vec::new();
    if depth <= 20 && !ports.is_empty() {
        let mut found: BTreeMap<(String, i64), Row> = BTreeMap::new();
        for port in &ports {
            let id = port["id"].as_i64().unwrap_or(0);
            for child in odps(conn, "feed_source = 'odp' AND parent_odp_port_id = ?1", id)? {
                let key = (
                    text(&child["name"]).to_string(),
                    child["id"].as_i64().unwrap_or(0),
                );
                found.insert(key, child);
            }
        }
        for child in found.into_values() {
            children.push(odp_tree(conn, child, depth + 1)?);
        }
    }
    odp.insert("ports".into(), json!(ports));
    odp.insert("odps".into(), json!(children));
    Ok(Value::Object(odp))
}

fn odc_tree(conn: &Connection, mut odc: Row, depth: u32) -> Sql<Value> {
    let id = odc["id"].as_i64().unwrap_or(0);
    let mut children = Vec::new();
    for odp in odps(conn, "feed_source = 'odc' AND odc_id = ?1", id)? {
        children.push(odp_tree(conn, odp, 0)?);
    }
    let mut joints = Vec::new();
    if depth < 20 {
        for jc in jcs(conn, "parent_type = 'odc' AND parent_id = ?1", id)? {
            joints.push(jc_tree(conn, jc, depth + 1)?);
        }
    }
    odc.insert("odps".into(), json!(children));
    odc.insert("jcs".into(), json!(joints));
    Ok(Value::Object(odc))
}

fn jc_tree(conn: &Connection, mut jc: Row, depth: u32) -> Sql<Value> {
    let id = jc["id"].as_i64().unwrap_or(0);
    let (mut odc_list, mut odp_list, mut jc_list) = (Vec::new(), Vec::new(), Vec::new());
    if depth <= 20 {
        for odc in odcs(conn, "feed_source = 'jc' AND jc_id = ?1", id)? {
            odc_list.push(odc_tree(conn, odc, depth + 1)?);
        }
        for odp in odps(conn, "feed_source = 'jc' AND jc_id = ?1", id)? {
            odp_list.push(odp_tree(conn, odp, 0)?);
        }
        for child in jcs(conn, "parent_type = 'jc' AND parent_id = ?1", id)? {
            jc_list.push(jc_tree(conn, child, depth + 1)?);
        }
    }
    jc.insert("odcs".into(), json!(odc_list));
    jc.insert("odps".into(), json!(odp_list));
    jc.insert("jcs".into(), json!(jc_list));
    Ok(Value::Object(jc))
}

fn tree(conn: &Connection) -> Sql<Value> {
    let mut result = Vec::new();
    for mut otb in otbs(conn)? {
        let id = otb["id"].as_i64().unwrap_or(0);
        let mut odc_list = Vec::new();
        for odc in odcs(conn, "feed_source = 'otb' AND otb_id = ?1", id)? {
            odc_list.push(odc_tree(conn, odc, 0)?);
        }
        let mut jc_list = Vec::new();
        for jc in jcs(conn, "parent_type = 'otb' AND parent_id = ?1", id)? {
            jc_list.push(jc_tree(conn, jc, 0)?);
        }
        otb.insert("odcs".into(), json!(odc_list));
        otb.insert("jcs".into(), json!(jc_list));
        result.push(Value::Object(otb));
    }
    Ok(json!({"success": true, "tree": result}))
}

/// None = data tidak lazim (Python).
fn paths(conn: &Connection) -> Sql<Option<Value>> {
    let mut list = rows(
        conn,
        "SELECT id, from_type, from_id, to_type, to_id, coordinates, path_type FROM ftth_fiber_path",
        [],
    )?;
    for row in &mut list {
        let stored = text(&row["coordinates"]).to_string();
        let value = if stored.is_empty() {
            json!([])
        } else {
            match serde_json::from_str(&stored) {
                Ok(value) => value,
                Err(_) => return Ok(None),
            }
        };
        row.insert("coordinates".into(), value);
    }
    Ok(Some(json!({"success": true, "paths": list})))
}

fn cores(conn: &Connection, owner: &str, id: i64) -> Sql<(StatusCode, Value)> {
    if !matches!(owner, "otb" | "odc" | "jc") {
        let body = json!({"success": false, "message": "Invalid owner_type"});
        return Ok((StatusCode::BAD_REQUEST, body));
    }
    let mut list = rows(
        conn,
        "SELECT id, owner_type, owner_id, core_number, status, assigned_to_type, assigned_to_id,
                attenuation_db, notes, updated_at
         FROM ftth_fiber_core WHERE owner_type = ?1 AND owner_id = ?2 ORDER BY core_number",
        [Sqlite::Text(owner.into()), Sqlite::Integer(id)],
    )?;
    for row in &mut list {
        fallback(row, &["notes"], json!(""));
        utc(row, "updated_at", "+00:00");
    }
    Ok((StatusCode::OK, json!({"success": true, "cores": list})))
}

fn core_history(conn: &Connection, core: i64) -> Sql<(StatusCode, Value)> {
    let found = rows(conn, "SELECT id FROM ftth_fiber_core WHERE id = ?1", [core])?;
    if found.is_empty() {
        let body = json!({"success": false, "message": "Not found"});
        return Ok((StatusCode::NOT_FOUND, body));
    }
    let mut list = rows(
        conn,
        "SELECT id, action, previous_status, new_status, assigned_to_type, assigned_to_id,
                performed_by, reason, created_at
         FROM ftth_core_assignment_history WHERE core_id = ?1 ORDER BY created_at DESC",
        [core],
    )?;
    for row in &mut list {
        fallback(row, &["performed_by", "reason"], json!(""));
        utc(row, "created_at", "+00:00");
    }
    Ok((StatusCode::OK, json!({"success": true, "history": list})))
}

fn available_onus(conn: &Connection, olt: i64) -> Sql<Value> {
    let list = rows(
        conn,
        &format!("SELECT o.id AS id, o.name AS name, o.serial_number AS serial, {ONU_ID_STR} AS onu_id_str,
                o.olt_id AS olt_id, COALESCE(t.name, '') AS olt_name
         FROM onus o LEFT JOIN olts t ON t.id = o.olt_id
         WHERE o.id NOT IN (SELECT onu_id FROM ftth_odp_port WHERE onu_id IS NOT NULL)
           AND (?1 = 0 OR o.olt_id = ?1)
         ORDER BY o.name LIMIT 200"),
        [olt],
    )?;
    Ok(json!({"success": true, "onus": list}))
}

fn pon_list(conn: &Connection) -> Sql<Vec<Row>> {
    let mut list = rows(
        conn,
        "SELECT id, olt_id, olt_name, frame, slot, port, pon_name, otb_id, otb_core_number,
                description FROM ftth_pon_port ORDER BY pon_name",
        [],
    )?;
    for row in &mut list {
        let (total, online): (i64, i64) = conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(lower(COALESCE(status, '')) = 'online'), 0) FROM onus
             WHERE (?1 IS NULL OR ?1 = 0 OR olt_id = ?1) AND frame IS ?2 AND slot IS ?3
               AND port IS ?4",
            rusqlite::params![
                row["olt_id"].as_i64(),
                row["frame"].as_i64(),
                row["slot"].as_i64(),
                row["port"].as_i64()
            ],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        let otb = name_of(conn, "ftth_otb", &row["otb_id"])?;
        row.insert("otb_name".into(), otb);
        fallback(row, &["description"], json!(""));
        row.insert("total_onu".into(), json!(total));
        row.insert("online_onu".into(), json!(online));
        row.insert("offline_onu".into(), json!(total - online));
    }
    Ok(list)
}

const STATUSES: [&str; 5] = ["online", "offline", "los", "dyinggasp", "unregister"];

fn status_counts<'a>(onus: impl Iterator<Item = &'a Row>) -> (i64, Row) {
    let mut counts = [0i64; 5];
    let mut total = 0;
    for onu in onus {
        let status = text(&onu["status"]).to_lowercase();
        let index = STATUSES.iter().position(|s| *s == status).unwrap_or(1);
        counts[index] += 1;
        total += 1;
    }
    let map = STATUSES
        .iter()
        .zip(counts)
        .map(|(k, v)| ((*k).to_string(), json!(v)))
        .collect();
    (total, map)
}

/// "gpon-olt_1/2/3" → (1,2,3). Err = bentuk yang hanya int() Python pahami.
fn frame_slot_port(name: &str) -> Result<Option<(i64, i64, i64)>, ()> {
    let clean = name.replace("gpon-olt_", "").replace("gpon-onu_", "");
    let parts: Vec<&str> = clean.split('/').collect();
    if parts.len() < 3 {
        return Ok(None);
    }
    let mut numbers = [0i64; 3];
    for (slot, part) in numbers.iter_mut().zip(&parts) {
        match number(part) {
            Some(n) => *slot = n,
            None => {
                let loose = part.trim().trim_start_matches(['+', '-']).replace('_', "");
                return if number(&loose).is_some() {
                    Err(())
                } else {
                    Ok(None)
                };
            }
        }
    }
    Ok(Some((numbers[0], numbers[1], numbers[2])))
}

fn truthy(value: &Value) -> bool {
    value.as_i64().is_some_and(|v| v != 0)
}

/// None = data tidak lazim (Python).
fn stats(conn: &Connection) -> Sql<Option<Value>> {
    let olts = rows(conn, "SELECT id, name, is_online FROM olts", [])?;
    let onus = rows(
        conn,
        "SELECT id, olt_id, status, frame, slot, port, technician_id, latitude, longitude
         FROM onus",
        [],
    )?;
    let (total_onu, mut onu_stats) = status_counts(onus.iter());
    onu_stats.insert("total".into(), json!(total_onu));

    let mut per_olt = Vec::new();
    for olt in &olts {
        let (total, mut entry) = status_counts(onus.iter().filter(|o| o["olt_id"] == olt["id"]));
        entry.insert("olt_id".into(), olt["id"].clone());
        entry.insert("olt_name".into(), olt["name"].clone());
        entry.insert("total".into(), json!(total));
        entry.insert(
            "is_online".into(),
            json!(olt["is_online"].as_i64().map(|v| v != 0)),
        );
        per_olt.push(Value::Object(entry));
    }

    let mut per_pon = Vec::new();
    let pon_ports = rows(
        conn,
        "SELECT id, olt_id, port_name, admin_status FROM olt_pon_ports",
        [],
    )?;
    for port in &pon_ports {
        let name = text(&port["port_name"]);
        let (frame, slot, number) = match frame_slot_port(name) {
            Ok(Some(found)) => found,
            Ok(None) => continue,
            Err(()) => return Ok(None),
        };
        let mine: Vec<&Row> = onus
            .iter()
            .filter(|o| {
                o["olt_id"] == port["olt_id"]
                    && o["frame"].as_i64() == Some(frame)
                    && o["slot"].as_i64() == Some(slot)
                    && o["port"].as_i64() == Some(number)
            })
            .collect();
        let online = mine
            .iter()
            .filter(|o| text(&o["status"]).to_lowercase() == "online")
            .count();
        let olt_name = olts
            .iter()
            .find(|o| o["id"] == port["olt_id"])
            .map_or_else(|| json!(""), |o| o["name"].clone());
        per_pon.push(json!({
            "port_id": port["id"], "port_name": name, "olt_id": port["olt_id"],
            "olt_name": olt_name, "total": mine.len(), "online": online,
            "offline": mine.len() - online, "admin_status": port["admin_status"],
        }));
    }

    let otbs = rows(
        conn,
        "SELECT id, olt_id, feed_source, jc_id FROM ftth_otb",
        [],
    )?;
    let odcs = rows(conn, "SELECT otb_id, feed_source, jc_id FROM ftth_odc", [])?;
    let odps = rows(
        conn,
        "SELECT odc_id, feed_source, jc_id, parent_odp_port_id FROM ftth_odp",
        [],
    )?;
    let ports = rows(conn, "SELECT onu_id, status FROM ftth_odp_port", [])?;
    let pon_otbs: BTreeSet<i64> = rows(
        conn,
        "SELECT otb_id FROM ftth_pon_port WHERE otb_id IS NOT NULL",
        [],
    )?
    .iter()
    .filter_map(|r| r["otb_id"].as_i64())
    .collect();
    let used = ports.iter().filter(|p| p["status"] == "used").count();
    let assigned: BTreeSet<i64> = ports
        .iter()
        .filter_map(|p| p["onu_id"].as_i64().filter(|id| *id != 0))
        .collect();
    let lone_onus = onus
        .iter()
        .filter(|o| o["id"].as_i64().is_some_and(|id| !assigned.contains(&id)))
        .count();
    let lone_odps = odps
        .iter()
        .filter(|o| {
            let parent = match o["feed_source"].as_str() {
                Some("jc") => "jc_id",
                Some("odp") => "parent_odp_port_id",
                _ => "odc_id",
            };
            !truthy(&o[parent])
        })
        .count();
    let lone_odcs = odcs
        .iter()
        .filter(|o| {
            !truthy(
                &o[if o["feed_source"] == "jc" {
                    "jc_id"
                } else {
                    "otb_id"
                }],
            )
        })
        .count();
    let lone_otbs = otbs
        .iter()
        .filter(|o| {
            if o["feed_source"] == "jc" {
                !truthy(&o["jc_id"])
            } else {
                !truthy(&o["olt_id"]) && !o["id"].as_i64().is_some_and(|id| pon_otbs.contains(&id))
            }
        })
        .count();
    let no_technician = onus.iter().filter(|o| !truthy(&o["technician_id"])).count();
    let no_coordinates = onus
        .iter()
        .filter(|o| o["latitude"].is_null() || o["longitude"].is_null())
        .count();
    Ok(Some(json!({
        "success": true,
        "onu_stats": onu_stats,
        "per_olt": per_olt,
        "per_pon": per_pon,
        "infrastructure": {
            "total_otb": otbs.len(), "total_odc": odcs.len(), "total_odp": odps.len(),
            "total_odp_ports": ports.len(), "used_odp_ports": used,
            "available_odp_ports": ports.len() - used,
        },
        "orphans": {
            "total": lone_onus + lone_odps + lone_odcs + lone_otbs,
            "onus_without_odp": lone_onus, "odps_without_odc": lone_odps,
            "odcs_without_otb": lone_odcs, "otbs_without_olt": lone_otbs,
            "onus_without_technician": no_technician,
            "onus_without_coordinates": no_coordinates,
        },
    })))
}

pub fn render(conn: &Connection, page: &FtthPage) -> Sql<Option<(StatusCode, Value)>> {
    let items = |list: Vec<Row>| json!({"success": true, "items": list});
    let body = match page {
        FtthPage::Otb => items(otbs(conn)?),
        FtthPage::Odc(otb) => items(odcs(conn, "?1 = 0 OR otb_id = ?1", *otb)?),
        FtthPage::Odp(odc) => items(odps(conn, "?1 = 0 OR odc_id = ?1", *odc)?),
        FtthPage::Jc => items(jcs(conn, "?1 = 0", 0)?),
        FtthPage::OdpPorts(odp) => json!({"success": true, "ports": odp_ports(conn, *odp)?}),
        FtthPage::Cores(owner, id) => return cores(conn, owner, *id).map(Some),
        FtthPage::CoreHistory(core) => return core_history(conn, *core).map(Some),
        FtthPage::Paths => match paths(conn)? {
            Some(body) => body,
            None => return Ok(None),
        },
        FtthPage::AvailableOnus(olt) => available_onus(conn, *olt)?,
        FtthPage::Tree => tree(conn)?,
        FtthPage::Stats => match stats(conn)? {
            Some(body) => body,
            None => return Ok(None),
        },
        FtthPage::Pon => items(pon_list(conn)?),
        FtthPage::Map => map::map(conn)?,
        // Butuh folder instance; dilayani pages.rs.
        FtthPage::Export | FtthPage::Csv | FtthPage::Photos(..) => return Ok(None),
    };
    Ok(Some((StatusCode::OK, body)))
}
