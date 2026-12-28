//! Cadangan FTTH satu berkas (/api/ftth/export.json).

use super::{jcs, odcs, odps, otbs, pon_list, port_list, Row};
use crate::olt::{fallback, rows, utc};
use rusqlite::{Connection, Result as Sql};
use serde_json::{json, Map, Value};
use std::path::Path;
use std::time::UNIX_EPOCH;

fn by_id(mut list: Vec<Row>) -> Vec<Row> {
    list.sort_by_key(|r| r["id"].as_i64());
    list
}

pub(crate) fn photo_name(name: &str) -> bool {
    name.split_once('.').is_some_and(|(stem, ext)| {
        stem.len() == 16
            && stem.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            && matches!(ext, "jpg" | "png" | "webp")
    })
}

/// ftth_photos.list_photos. None = urutannya bergantung pada listdir (atau
/// folder tak terbaca), serahkan ke Python.
pub(crate) fn photos(instance: &Path, kind: &str, id: i64) -> Option<Vec<Value>> {
    let dir = instance.join("ftth_photos").join(kind).join(id.to_string());
    if !dir.is_dir() {
        return Some(Vec::new());
    }
    let mut list = Vec::new();
    for entry in std::fs::read_dir(dir).ok()? {
        let entry = entry.ok()?;
        let name = entry.file_name().into_string().unwrap_or_default();
        if !photo_name(&name) {
            continue;
        }
        let meta = std::fs::metadata(entry.path()).ok()?;
        let modified = meta.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
        list.push((modified.as_secs(), name, meta.len()));
    }
    list.sort();
    if list.windows(2).any(|w| w[0].0 == w[1].0) {
        return None;
    }
    Some(
        list.into_iter()
            .map(|(mtime, name, size)| {
                let url = format!("/api/ftth/photos/{kind}/{id}/{name}");
                json!({"name": name, "size": size, "mtime": mtime, "url": url})
            })
            .collect(),
    )
}

pub fn export(conn: &Connection, instance: &Path, now: &str) -> Sql<Option<Value>> {
    let mut cores = rows(
        conn,
        "SELECT id, owner_type, owner_id, core_number, status, assigned_to_type, assigned_to_id,
                attenuation_db, notes, updated_at FROM ftth_fiber_core ORDER BY id",
        [],
    )?;
    for row in &mut cores {
        fallback(row, &["notes"], json!(""));
        utc(row, "updated_at", "+00:00");
    }
    let mut all_photos = Map::new();
    for kind in ["otb", "odc", "odp", "jc"] {
        // `kind` konstanta.
        let ids = rows(conn, &format!("SELECT id FROM ftth_{kind} ORDER BY id"), [])?;
        for id in ids.iter().filter_map(|r| r["id"].as_i64()) {
            let Some(list) = photos(instance, kind, id) else {
                return Ok(None);
            };
            if !list.is_empty() {
                all_photos.insert(format!("{kind}:{id}"), Value::Array(list));
            }
        }
    }
    Ok(Some(json!({
        "version": 3,
        "exported_at": format!("{now}+00:00"),
        "pon_ports": by_id(pon_list(conn)?),
        "otbs": by_id(otbs(conn)?),
        "jcs": by_id(jcs(conn, "?1 = 0", 0)?),
        "odcs": by_id(odcs(conn, "?1 = 0", 0)?),
        "odps": by_id(odps(conn, "?1 = 0", 0)?),
        "odp_ports": by_id(port_list(conn, "?1 = 0", 0)?),
        "fiber_cores": cores,
        "photos": all_photos,
    })))
}

/// Satu nilai seperti csv.writer. None = bentuk angkanya beda dengan Python.
fn cell(value: &Value) -> Option<String> {
    let text = match value {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Bool(b) => if *b { "True" } else { "False" }.into(),
        Value::Number(n) => {
            let text = n.to_string();
            if text.contains(['e', 'E']) {
                return None;
            }
            text
        }
        _ => return None,
    };
    Some(if text.contains([',', '"', '\r', '\n']) {
        format!("\"{}\"", text.replace('"', "\"\""))
    } else {
        text
    })
}

pub(crate) struct Csv(pub(crate) String);

impl Csv {
    pub(crate) fn line(&mut self, values: &[Value]) -> Option<()> {
        let cells: Option<Vec<String>> = values.iter().map(cell).collect();
        let joined = cells?.join(",");
        // csv.writer menulis "" untuk baris berisi satu nilai kosong.
        let empty_single = values.len() == 1 && joined.is_empty();
        self.0.push_str(if empty_single { "\"\"" } else { &joined });
        self.0.push_str("\r\n");
        Some(())
    }

    fn section(&mut self, first: bool, title: &str, header: &str) -> Option<()> {
        if !first {
            self.line(&[])?;
        }
        self.line(&[json!(format!("=== {title} ==="))])?;
        let header: Vec<Value> = header.split(' ').map(|h| json!(h)).collect();
        self.line(&header)
    }

    fn table(&mut self, list: &[Row], keys: &str) -> Option<()> {
        for row in list {
            let values: Vec<Value> = keys
                .split(' ')
                .map(|k| row.get(k).cloned().unwrap_or_default())
                .collect();
            self.line(&values)?;
        }
        Some(())
    }
}

const EXTRA: &str = "feed_source jc_name jc_core_number cable_length_meters \
    cable_attenuation_per_km cable_label cable_type cable_cores cable_route node_status \
    installed_at";
const SPLITTER: &str = "splitter_ratio_type splitter_tap_loss_db splitter_through_loss_db";
const CABLE: &str = "cable_length_meters cable_attenuation_per_km cable_label cable_type \
    cable_cores cable_route node_status installed_at";

/// /api/ftth/export (CSV berbagian).
pub fn csv(conn: &Connection) -> Sql<Option<String>> {
    let pon = by_id(pon_list(conn)?);
    let otb = by_id(otbs(conn)?);
    let odc = by_id(odcs(conn, "?1 = 0", 0)?);
    let odp = by_id(odps(conn, "?1 = 0", 0)?);
    let ports = by_id(port_list(conn, "?1 = 0", 0)?);
    // jcs() sudah urut nama.
    let jc = jcs(conn, "?1 = 0", 0)?;
    let splices = rows(
        conn,
        "SELECT j.name AS jc_name, s.core_in, s.core_out, s.tube_in_label, s.tube_out_label,
                s.label
         FROM ftth_jc_splice s LEFT JOIN ftth_jc j ON j.id = s.jc_id
         ORDER BY s.jc_id, s.core_out, s.id",
        [],
    )?;
    let cores = rows(
        conn,
        "SELECT c.owner_type,
                CASE c.owner_type
                  WHEN 'otb' THEN (SELECT name FROM ftth_otb WHERE id = c.owner_id)
                  WHEN 'odc' THEN (SELECT name FROM ftth_odc WHERE id = c.owner_id)
                  WHEN 'jc' THEN (SELECT name FROM ftth_jc WHERE id = c.owner_id)
                END AS owner_name,
                c.core_number, c.status, c.assigned_to_type,
                NULLIF(c.assigned_to_id, 0) AS assigned_to_id, c.attenuation_db, c.notes
         FROM ftth_fiber_core c WHERE c.status != 'available'
         ORDER BY c.owner_type, c.owner_id, c.core_number, c.id",
        [],
    )?;

    Ok((|| {
        let mut out = Csv(String::new());
        out.section(
            true,
            "PON PORTS",
            "id olt_name frame slot port pon_name otb_name otb_core_number description",
        )?;
        out.table(
            &pon,
            "id olt_name frame slot port pon_name otb_name otb_core_number description",
        )?;
        let base = "id name type model location latitude longitude total_cores description";
        out.section(false, "OTB/ODF", &format!("{base} {EXTRA}"))?;
        out.table(&otb, &format!("{base} {EXTRA}"))?;
        let base = "id name model location latitude longitude otb_name otb_core_number \
            total_cores splitter_model description";
        let keys = format!("{base} {EXTRA} {SPLITTER}");
        out.section(false, "ODC", &keys)?;
        out.table(&odc, &keys)?;
        let base = "id name model location latitude longitude odc_name odc_core_number \
            total_ports splitter_model description";
        let keys = format!("{base} {EXTRA} {SPLITTER} parent_odp_port_id");
        out.section(false, "ODP", &keys)?;
        out.table(&odp, &keys)?;
        let keys = "id odp_id port_number status customer_name customer_phone onu_name \
            onu_serial description feed_source jc_name jc_core_number cable_length_meters \
            cable_attenuation_per_km";
        out.section(false, "ODP PORTS", keys)?;
        out.table(&ports, keys)?;
        let keys = format!(
            "id name closure_type location latitude longitude total_cores parent_type \
             parent_name description {CABLE}"
        );
        out.section(false, "JC", &keys)?;
        out.table(&jc, &keys)?;
        let keys = "jc_name core_in core_out tube_in_label tube_out_label label";
        out.section(false, "JC SPLICES", keys)?;
        out.table(&splices, keys)?;
        let keys = "owner_type owner_name core_number status assigned_to_type assigned_to_id \
            attenuation_db notes";
        out.section(false, "FIBER CORES", keys)?;
        out.table(&cores, keys)?;
        Some(out.0)
    })())
}

/// GET /api/ftth/photos/<jenis>/<id>.
pub fn photo_list(instance: &Path, kind: &str, id: i64) -> Option<(bool, Value)> {
    if !matches!(kind, "otb" | "odc" | "odp" | "jc") {
        let body = json!({"success": false, "message": "Jenis node tidak valid"});
        return Some((false, body));
    }
    let list = photos(instance, kind, id)?;
    Some((true, json!({"success": true, "photos": list, "max": 12})))
}
