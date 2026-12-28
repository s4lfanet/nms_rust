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

fn photo_name(name: &str) -> bool {
    name.split_once('.').is_some_and(|(stem, ext)| {
        stem.len() == 16
            && stem.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            && matches!(ext, "jpg" | "png" | "webp")
    })
}

/// ftth_photos.list_photos. None = urutannya bergantung pada listdir (atau
/// folder tak terbaca), serahkan ke Python.
fn photos(instance: &Path, kind: &str, id: i64) -> Option<Vec<Value>> {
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
