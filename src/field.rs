//! Insiden gangguan dan wilayah teknisi (routes_incidents.py, routes_tech_areas.py).

use crate::olt::{fallback, rows, text, utc};
use axum::http::StatusCode;
use rusqlite::{Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};

type Row = Map<String, Value>;

#[derive(Clone, PartialEq, Debug)]
pub enum FieldPage {
    Areas,
    Nodes,
    /// Status saringan dan batas jumlah.
    Incidents(String, i64),
    Incident(i64),
}

const ACTIVE: &str = "('open','acknowledged','en_route','on_site')";
const CLOSED: &str = "('resolved','merged')";
const NODE_TYPES: [&str; 4] = ["otb", "jc", "odc", "odp"];

fn number(text: &str) -> Option<i64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

pub fn page(path: &str, query: Option<&str>) -> Option<FieldPage> {
    match path {
        "/api/technician-areas" => Some(FieldPage::Areas),
        "/api/technician-areas/nodes" => Some(FieldPage::Nodes),
        "/api/incidents" => {
            let args: Vec<_> = form_urlencoded::parse(query.unwrap_or("").as_bytes()).collect();
            let arg = |name: &str| args.iter().find(|(k, _)| k == name).map(|(_, v)| v);
            let status = arg("status").map_or_else(|| "active".into(), |v| v.to_string());
            let limit = match arg("limit") {
                Some(v) => number(v)?.clamp(1, 200),
                None => 100,
            };
            Some(FieldPage::Incidents(status, limit))
        }
        _ => number(path.strip_prefix("/api/incidents/")?).map(FieldPage::Incident),
    }
}

fn first(conn: &Connection, sql: &str, id: i64) -> Sql<Option<Row>> {
    Ok(rows(conn, sql, [id])?.into_iter().next())
}

/// Node FTTH (ftth_topology.get_node): nama dan koordinat.
pub(crate) fn node(conn: &Connection, kind: &str, id: &Value) -> Sql<Option<Row>> {
    let id = id.as_i64().unwrap_or(0);
    if id == 0 || !NODE_TYPES.contains(&kind) {
        return Ok(None);
    }
    let sql = format!("SELECT name, latitude, longitude FROM ftth_{kind} WHERE id = ?1");
    first(conn, &sql, id)
}

fn olt_name(conn: &Connection, id: &Value) -> Sql<Option<String>> {
    conn.query_row("SELECT name FROM olts WHERE id = ?1", [id.as_i64()], |r| {
        r.get(0)
    })
    .optional()
}

pub(crate) fn areas(conn: &Connection) -> Sql<Value> {
    let mut list = rows(
        conn,
        "SELECT a.id AS id, a.user_id AS user_id,
                COALESCE(NULLIF(u.full_name, ''), u.username, '') AS user_name,
                COALESCE(u.phone, '') AS user_phone, a.node_type AS node_type,
                a.node_id AS node_id, a.role AS role
         FROM technician_areas a LEFT JOIN users u ON u.id = a.user_id
         ORDER BY a.node_type, a.node_id",
        [],
    )?;
    for row in &mut list {
        let kind = text(&row["node_type"]).to_string();
        let name = if kind == "olt" {
            olt_name(conn, &row["node_id"])?
        } else {
            node(conn, &kind, &row["node_id"])?.map(|n| text(&n["name"]).to_string())
        };
        let name = name
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| format!("#{}", row["node_id"]));
        row.insert("node_name".into(), json!(name));
    }
    Ok(json!({"success": true, "areas": list}))
}

fn nodes(conn: &Connection) -> Sql<Value> {
    let mut list = Vec::new();
    let tables = [("olt", "olts")].into_iter().chain([
        ("otb", "ftth_otb"),
        ("jc", "ftth_jc"),
        ("odc", "ftth_odc"),
        ("odp", "ftth_odp"),
    ]);
    for (kind, table) in tables {
        let sql = format!("SELECT id, name FROM {table} ORDER BY name");
        for mut row in rows(conn, &sql, [])? {
            row.insert("type".into(), json!(kind));
            list.push(Value::Object(row));
        }
    }
    Ok(json!({"success": true, "nodes": list}))
}

/// _summary; mengisi kolom turunan ke baris insiden.
pub(crate) fn summary(conn: &Connection, row: &mut Row) -> Sql<()> {
    let found = node(conn, text(&row["node_type"]), &row["node_id"])?;
    let coordinate = |key: &str| found.as_ref().map_or(Value::Null, |n| n[key].clone());
    row.insert("lat".into(), coordinate("latitude"));
    row.insert("lng".into(), coordinate("longitude"));
    let olt = olt_name(conn, &row["olt_id"])?.unwrap_or_default();
    row.insert("olt_name".into(), json!(olt));
    fallback(
        row,
        &["affected_count", "peak_affected", "escalation_level"],
        json!(0),
    );
    fallback(
        row,
        &["acknowledged_by", "resolved_by", "resolution_note"],
        json!(""),
    );
    let mut assigned = Vec::new();
    let stored = row.remove("assigned_user_ids").unwrap_or_default();
    for part in text(&stored).split(',') {
        if let Some(id) = number(part.trim()) {
            let name: Option<String> = conn
                .query_row(
                    "SELECT COALESCE(NULLIF(full_name, ''), username) FROM users WHERE id = ?1",
                    [id],
                    |r| r.get(0),
                )
                .optional()?;
            assigned.extend(name);
        }
    }
    row.insert("assigned".into(), json!(assigned));
    for key in [
        "opened_at",
        "acknowledged_at",
        "en_route_at",
        "on_site_at",
        "resolved_at",
        "recovered_at",
    ] {
        utc(row, key, "+00:00");
    }
    Ok(())
}

pub(crate) const COLUMNS: &str =
    "id, title, status, cause, category, node_type, node_id, node_name, olt_id,
    affected_count, peak_affected, assigned_user_ids, acknowledged_by, resolved_by, opened_at,
    acknowledged_at, en_route_at, on_site_at, resolved_at, recovered_at, resolution_note,
    merged_into_id, escalation_level";

fn incidents(conn: &Connection, status: &str, limit: i64) -> Sql<Value> {
    let filter = match status {
        "active" => format!("status IN {ACTIVE}"),
        "closed" => format!("status IN {CLOSED}"),
        _ => "1".to_string(),
    };
    let sql =
        format!("SELECT {COLUMNS} FROM incidents WHERE {filter} ORDER BY opened_at DESC LIMIT ?1");
    let mut list = rows(conn, &sql, [limit])?;
    for row in &mut list {
        summary(conn, row)?;
    }
    let count = |set: &str| -> Sql<i64> {
        let sql = format!("SELECT COUNT(*) FROM incidents WHERE status IN {set}");
        conn.query_row(&sql, [], |r| r.get(0))
    };
    Ok(json!({
        "success": true, "incidents": list,
        "active_count": count(ACTIVE)?, "closed_count": count(CLOSED)?,
    }))
}

/// None = daftar ONU terdampak tidak lazim (Python).
fn incident(conn: &Connection, id: i64, user: i64) -> Sql<Option<(StatusCode, Value)>> {
    let sql = format!("SELECT {COLUMNS}, affected_onu_ids FROM incidents WHERE id = ?1");
    let Some(mut row) = first(conn, &sql, id)? else {
        let body = json!({"success": false, "message": "Insiden tidak ditemukan"});
        return Ok(Some((StatusCode::NOT_FOUND, body)));
    };
    let stored = row.remove("affected_onu_ids").unwrap_or_default();
    let stored = Some(text(&stored))
        .filter(|s| !s.is_empty())
        .unwrap_or("[]");
    let Ok(ids) = serde_json::from_str::<Vec<i64>>(stored) else {
        return Ok(None);
    };
    let mut onus = Vec::new();
    for onu_id in ids.into_iter().take(300) {
        let found = first(
            conn,
            "SELECT o.id AS id, COALESCE(NULLIF(o.name, ''), o.serial_number, '') AS name,
                    COALESCE(o.serial_number, '') AS serial, COALESCE(o.status, '') AS status,
                    COALESCE(p.customer_name, '') AS customer,
                    COALESCE(p.customer_phone, '') AS phone
             FROM onus o LEFT JOIN ftth_odp_port p ON p.onu_id = o.id WHERE o.id = ?1 LIMIT 1",
            onu_id,
        )?;
        onus.extend(found);
    }
    let coordinates = node(conn, text(&row["node_type"]), &row["node_id"])?
        .filter(|n| !n["latitude"].is_null() && !n["longitude"].is_null())
        .map(|n| {
            format!(
                "https://maps.google.com/?q={},{}",
                n["latitude"], n["longitude"]
            )
        });
    summary(conn, &mut row)?;
    let mut logs = rows(
        conn,
        "SELECT id, created_at AS at, username, action, status, note, photo FROM incident_logs
         WHERE incident_id = ?1 ORDER BY created_at",
        [id],
    )?;
    for log in &mut logs {
        utc(log, "at", "+00:00");
    }
    let can_handle: bool = conn.query_row(
        "SELECT COALESCE(u.is_super_admin, 0), COALESCE(r.permissions, '')
         FROM users u LEFT JOIN roles r ON r.id = u.role_id WHERE u.id = ?1",
        [user],
        |r| {
            let permissions: String = r.get(1)?;
            Ok(r.get::<_, bool>(0)?
                || permissions
                    .split(',')
                    .any(|p| matches!(p.trim(), "all_olt" | "receive_alerts" | "manage_users")))
        },
    )?;
    let online = onus.iter().filter(|o| o["status"] == "online").count();
    row.insert("maps_url".into(), json!(coordinates.unwrap_or_default()));
    row.insert("onus".into(), json!(onus));
    row.insert("online_now".into(), json!(online));
    row.insert("logs".into(), json!(logs));
    row.insert("can_handle".into(), json!(can_handle));
    Ok(Some((
        StatusCode::OK,
        json!({"success": true, "incident": row}),
    )))
}

pub fn render(conn: &Connection, page: &FieldPage, user: i64) -> Sql<Option<(StatusCode, Value)>> {
    let body = match page {
        FieldPage::Areas => areas(conn)?,
        FieldPage::Nodes => nodes(conn)?,
        FieldPage::Incidents(status, limit) => incidents(conn, status, *limit)?,
        FieldPage::Incident(id) => return incident(conn, *id, user),
    };
    Ok(Some((StatusCode::OK, body)))
}
