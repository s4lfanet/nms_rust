//! Halaman baca lanjutan: pencarian, riwayat alert, port OTB/PON, riwayat core,
//! status sync, kolom kustom, opsi ZTP, budget redaman, cakupan alert teknisi.

use crate::{
    misc,
    olt::{rows, text, utc},
    snmp_read,
};
use axum::http::StatusCode;
use rusqlite::{params, Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use time::OffsetDateTime;

type Row = Map<String, Value>;

#[derive(Clone, PartialEq, Debug)]
pub enum ReadPage {
    Search(String),
    AlertHistory {
        page: i64,
        per_page: i64,
        kind: String,
        olt: i64,
    },
    OtbPorts(i64),
    PonReal(i64),
    CoreHistory(i64),
    SyncStatus(i64),
    Columns,
    ZtpOptions,
    BudgetSettings,
    AlertScope,
    ApiTokens,
    SnmpVlans(i64),
    SnmpWireless(i64),
    SnmpSparks(i64),
}

fn number(text: &str) -> Option<i64> {
    if text.is_empty() || text.len() > 12 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

pub fn page(path: &str, query: Option<&str>) -> Option<ReadPage> {
    use ReadPage::*;
    let parts: Vec<&str> = path.strip_prefix("/api/")?.split('/').collect();
    let arg = |name: &str| {
        form_urlencoded::parse(query.unwrap_or("").as_bytes())
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.into_owned())
    };
    Some(match parts.as_slice() {
        ["search"] => Search(arg("q").unwrap_or_default().trim().to_string()),
        ["alerts", "history"] => {
            let int = |name: &str, default| arg(name).map_or(Some(default), |v| number(&v));
            let (page, per_page) = (int("page", 1)?, int("per_page", 30)?);
            if page < 1 || per_page < 1 {
                return None;
            }
            AlertHistory {
                page,
                per_page,
                kind: arg("type").unwrap_or_default().trim().to_string(),
                olt: int("olt_id", 0)?,
            }
        }
        ["ftth", "otb", id, "ports"] => OtbPorts(number(id)?),
        ["ftth", "pon", "real", id] => PonReal(number(id)?),
        ["ftth", "cores", id, "history"] => CoreHistory(number(id)?),
        ["olt", id, "sync-status"] => SyncStatus(number(id)?),
        ["customization", "columns"] => Columns,
        ["ztp-options"] => ZtpOptions,
        ["ftth", "budget-settings"] => BudgetSettings,
        ["technician-areas", "scope"] => AlertScope,
        ["v1", "tokens"] => ApiTokens,
        ["snmp", "devices", id, "vlans"] => SnmpVlans(number(id)?),
        ["snmp", "devices", id, "wireless"] => SnmpWireless(number(id)?),
        ["snmp", "devices", id, "sparks"] => SnmpSparks(number(id)?),
        _ => return None,
    })
}

fn boolean(row: &mut Row, key: &str) {
    if let Some(v) = row.get(key).and_then(Value::as_i64) {
        row.insert(key.to_string(), json!(v != 0));
    }
}

/// `x or ''`
fn blank(row: &mut Row, keys: &[&str]) {
    for key in keys {
        if row.get(*key).is_some_and(Value::is_null) {
            row.insert((*key).to_string(), json!(""));
        }
    }
}

fn config(conn: &Connection, key: &str) -> Sql<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT value FROM system_config WHERE key = ?1",
            [key],
            |r| r.get::<_, Option<String>>(0),
        )
        .optional()?
        .flatten())
}

/// ONU.onu_id_str hanya properti di Python, bukan kolom.
const ONU_ID: &str = "(frame || '/' || slot || '/' || port || ':' || onu_id)";

/// Hanya untuk super admin (lihat render).
fn search(conn: &Connection, q: &str) -> Sql<Value> {
    if q.chars().count() < 2 {
        return Ok(json!({"success": true, "results": {}}));
    }
    let like = format!("%{q}%");
    let like_any = |columns: &[&str]| {
        let parts: Vec<String> = columns
            .iter()
            .map(|c| format!("lower({c}) LIKE lower(?1)"))
            .collect();
        format!("({})", parts.join(" OR "))
    };
    let mut results = Row::new();
    let mut add = |key: &str, list: Vec<Row>| {
        if !list.is_empty() {
            results.insert(key.to_string(), json!(list));
        }
    };

    add(
        "olts",
        rows(
            conn,
            &format!(
                "SELECT id, name, ip_address AS ip, COALESCE(vendor, '') AS vendor, 'olt' AS type
                 FROM olts WHERE {} LIMIT 5",
                like_any(&["name", "ip_address", "vendor"])
            ),
            [&like],
        )?,
    );
    add(
        "onus",
        rows(
            conn,
            &format!(
                "SELECT id,
                        COALESCE(NULLIF(name, ''), NULLIF(serial_number, ''), {ONU_ID}) AS name,
                        COALESCE(serial_number, '') AS serial, status,
                        COALESCE((SELECT name FROM olts WHERE olts.id = onus.olt_id), '') AS olt,
                        'onu' AS type
                 FROM onus WHERE {} LIMIT 5",
                like_any(&["name", "serial_number", "pppoe", ONU_ID, "description"])
            ),
            [&like],
        )?,
    );
    for (key, kind) in [("odps", "odp"), ("odcs", "odc"), ("otbs", "otb")] {
        add(
            key,
            rows(
                conn,
                &format!(
                    "SELECT id, name, COALESCE(location, '') AS location, '{kind}' AS type
                     FROM ftth_{kind} WHERE {} LIMIT 5",
                    like_any(&["name", "location"])
                ),
                [&like],
            )?,
        );
    }
    {
        add(
            "users",
            rows(
                conn,
                &format!(
                    "SELECT id, COALESCE(NULLIF(full_name, ''), username) AS name, username,
                            'user' AS type FROM users WHERE {} LIMIT 5",
                    like_any(&["username", "full_name"])
                ),
                [&like],
            )?,
        );
    }
    Ok(json!({"success": true, "results": results}))
}

fn alert_history(conn: &Connection, page: i64, per_page: i64, kind: &str, olt: i64) -> Sql<Value> {
    let filter = "(?1 = '' OR alert_type = ?1) AND (?2 = 0 OR olt_id = ?2)";
    let total: i64 = conn.query_row(
        &format!("SELECT COUNT(*) FROM alert_history WHERE {filter}"),
        params![kind, olt],
        |r| r.get(0),
    )?;
    let mut list = rows(
        conn,
        &format!(
            "SELECT id, alert_type, last_value, last_alert_at, olt_id, onu_id
             FROM alert_history WHERE {filter}
             ORDER BY last_alert_at DESC LIMIT ?3 OFFSET ?4"
        ),
        params![kind, olt, per_page, (page - 1).saturating_mul(per_page)],
    )?;
    for row in &mut list {
        utc(row, "last_alert_at", "+00:00");
        let onu: Option<(String, Option<i64>)> = conn
            .query_row(
                &format!(
                    "SELECT COALESCE(NULLIF(name, ''), NULLIF(serial_number, ''), {ONU_ID}, ''),
                            olt_id FROM onus WHERE id = ?1"
                ),
                [row["onu_id"].as_i64().unwrap_or(0)],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let (info, onu_olt) = onu.unwrap_or_default();
        // h.olt_id or (onu.olt_id if onu else None)
        let resolved = row["olt_id"].as_i64().filter(|v| *v != 0).or(onu_olt);
        let name: Option<String> = match resolved.filter(|v| *v != 0) {
            Some(id) => conn
                .query_row("SELECT name FROM olts WHERE id = ?1", [id], |r| r.get(0))
                .optional()?,
            None => None,
        };
        row.insert("olt_id".into(), json!(resolved));
        row.insert("olt_name".into(), json!(name.unwrap_or_default()));
        row.insert("onu_info".into(), json!(info));
    }
    let pages = (total + per_page - 1) / per_page;
    Ok(json!({"history": list, "total": total, "pages": pages, "page": page}))
}

/// None bila OTB tidak ada atau port belum lengkap (Python yang melengkapi).
fn otb_ports(conn: &Connection, id: i64) -> Sql<Option<Value>> {
    let total: Option<i64> = conn
        .query_row(
            "SELECT COALESCE(total_cores, 0) FROM ftth_otb WHERE id = ?1",
            [id],
            |r| r.get(0),
        )
        .optional()?;
    let Some(total) = total else {
        return Ok(None);
    };
    let ports = rows(
        conn,
        "SELECT p.id AS id, p.otb_id AS otb_id, p.port_number AS port_number,
                COALESCE(p.label, '') AS label, COALESCE(p.description, '') AS description,
                CASE WHEN c.id IS NULL THEN 'available' ELSE 'used' END AS status,
                c.id AS odc_id, CASE WHEN c.id IS NULL THEN '' ELSE c.name END AS odc_name
         FROM ftth_otb_port p LEFT JOIN ftth_odc c
              ON c.id = (SELECT id FROM ftth_odc WHERE otb_id = p.otb_id
                         AND otb_core_number = p.port_number LIMIT 1)
         WHERE p.otb_id = ?1 ORDER BY p.port_number",
        [id],
    )?;
    let existing: HashSet<i64> = ports
        .iter()
        .filter_map(|p| p["port_number"].as_i64())
        .collect();
    if (1..=total.min(10_000)).any(|i| !existing.contains(&i)) {
        return Ok(None);
    }
    Ok(Some(json!({"success": true, "ports": ports})))
}

fn frame_slot_port(name: &str) -> Option<(i64, i64, i64)> {
    let rest = name
        .strip_prefix("gpon-olt_")
        .or_else(|| name.strip_prefix("epon-olt_"))?;
    let take = |text: &str| {
        let end = text
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(text.len());
        Some((text[..end].parse::<i64>().ok()?, text[end..].to_string()))
    };
    let (frame, rest) = take(rest)?;
    let (slot, rest) = take(rest.strip_prefix('/')?)?;
    let (port, _) = take(rest.strip_prefix('/')?)?;
    Some((frame, slot, port))
}

fn pon_real(conn: &Connection, olt: i64) -> Sql<Option<Value>> {
    let name: Option<String> = conn
        .query_row("SELECT name FROM olts WHERE id = ?1", [olt], |r| r.get(0))
        .optional()?;
    let Some(name) = name else {
        return Ok(None);
    };
    let mapped: HashSet<String> = rows(
        conn,
        "SELECT pon_name FROM ftth_pon_port WHERE olt_id = ?1 AND pon_name != ''",
        [olt],
    )?
    .iter()
    .map(|r| text(&r["pon_name"]).to_string())
    .collect();
    let ports = rows(
        conn,
        "SELECT port_name, port_number, onu_count, onu_online FROM olt_pon_ports
         WHERE olt_id = ?1 ORDER BY port_number",
        [olt],
    )?;
    let list: Vec<Value> = ports
        .iter()
        .map(|p| {
            let port_name = text(&p["port_name"]);
            let (frame, slot, port) = match frame_slot_port(port_name) {
                Some((f, s, n)) => (json!(f), json!(s), json!(n)),
                None => (json!(1), json!(1), p["port_number"].clone()),
            };
            let shown = if port_name.is_empty() {
                format!("gpon-olt_{frame}/{slot}/{}", python(&port))
            } else {
                port_name.to_string()
            };
            json!({
                "port_name": shown, "frame": frame, "slot": slot, "port": port,
                "onu_count": p["onu_count"].as_i64().unwrap_or(0),
                "onu_online": p["onu_online"].as_i64().unwrap_or(0),
                "already_mapped": mapped.contains(port_name),
            })
        })
        .collect();
    Ok(Some(
        json!({"success": true, "olt_name": name, "ports": list}),
    ))
}

fn python(value: &Value) -> String {
    match value {
        Value::Null => "None".into(),
        other => other.to_string(),
    }
}

fn sync_status(conn: &Connection, olt: i64) -> Sql<Option<Value>> {
    let found = rows(
        conn,
        "SELECT status, progress, message, onu_count, started_at, completed_at, job_id,
                sync_type, triggered_by, duration_seconds, error_detail
         FROM olt_sync_status WHERE olt_id = ?1 LIMIT 1",
        [olt],
    )?;
    let Some(mut row) = found.into_iter().next() else {
        return Ok(Some(
            json!({"status": "idle", "progress": 0, "message": ""}),
        ));
    };
    // Sync berjalan bisa perlu diperbaiki sendiri (lock ada di proses Python).
    if text(&row["status"]) == "running" {
        return Ok(None);
    }
    utc(&mut row, "started_at", "+00:00");
    utc(&mut row, "completed_at", "+00:00");
    Ok(Some(Value::Object(row)))
}

fn columns(conn: &Connection) -> Sql<Option<Value>> {
    let mut list = rows(
        conn,
        "SELECT id, column_name, column_key, visible_desktop, visible_mobile, sort_order
         FROM onu_custom_columns ORDER BY sort_order",
        [],
    )?;
    // Tabel kosong diisi bawaan oleh Python.
    if list.is_empty() {
        return Ok(None);
    }
    for row in &mut list {
        let id = python(&row["id"]);
        row.insert("id".into(), json!(id));
        boolean(row, "visible_desktop");
        boolean(row, "visible_mobile");
    }
    Ok(Some(json!({"columns": list})))
}

fn ztp_options(conn: &Connection) -> Sql<Option<Value>> {
    let allowed = config(conn, "ztp_allowed_olts")?.unwrap_or_default();
    let ids: Vec<i64> = allowed
        .split(',')
        .filter_map(|x| number(x.trim()))
        .collect();
    let mut vlans: BTreeMap<i64, String> = BTreeMap::new();
    let mut sets: [BTreeSet<String>; 3] = Default::default();
    for id in ids {
        for row in rows(
            conn,
            "SELECT vlan_id, COALESCE(vlan_name, '') AS name FROM onu_vlans
             WHERE olt_id = ?1 ORDER BY vlan_id",
            [id],
        )? {
            let Some(vlan) = row["vlan_id"].as_i64() else {
                return Ok(None);
            };
            vlans
                .entry(vlan)
                .or_insert_with(|| text(&row["name"]).to_string());
        }
        for row in rows(
            conn,
            "SELECT profile_type, name FROM speed_profiles WHERE olt_id = ?1",
            [id],
        )? {
            let slot = match text(&row["profile_type"]) {
                "tcont" => 0,
                "traffic" => 1,
                "sla" => 2,
                _ => continue,
            };
            let Some(name) = row["name"].as_str() else {
                return Ok(None);
            };
            sets[slot].insert(name.to_string());
        }
    }
    let vlans: Vec<Value> = vlans
        .into_iter()
        .map(|(id, name)| json!({"vlan_id": id, "name": name}))
        .collect();
    let [tcont, traffic, sla] = sets;
    Ok(Some(json!({
        "success": true, "vlans": vlans, "tcont_profiles": tcont,
        "traffic_profiles": traffic, "sla_profiles": sla,
    })))
}

pub(crate) fn budget_settings(conn: &Connection) -> Sql<Option<Value>> {
    Ok(budget(conn)?.map(|mut body| body["settings"].take()))
}

fn budget(conn: &Connection) -> Sql<Option<Value>> {
    let mut settings = Row::new();
    let mut defaults = Row::new();
    for (key, default) in [
        ("ftth_connector_loss_db", 0.5),
        ("ftth_splice_loss_db", 0.1),
        ("ftth_olt_tx_dbm", 3.0),
        ("ftth_budget_tolerance_db", 3.0),
    ] {
        let value = match config(conn, key)? {
            Some(stored) if !stored.is_empty() => {
                // float() Python lebih longgar; bentuk tak lazim diserahkan.
                match stored.parse::<f64>() {
                    Ok(v) if v.is_finite() => v,
                    _ => return Ok(None),
                }
            }
            _ => default,
        };
        settings.insert(key.into(), json!(value));
        defaults.insert(key.into(), json!(default));
    }
    Ok(Some(json!({
        "success": true, "settings": settings, "defaults": defaults,
        "splitter_loss": {"2": 3.7, "4": 7.3, "8": 10.5, "16": 13.7, "32": 17.1, "64": 20.5},
    })))
}

fn api_tokens(conn: &Connection) -> Sql<Value> {
    let mut list = rows(
        conn,
        "SELECT id, name, prefix,
                COALESCE((SELECT username FROM users WHERE users.id = api_tokens.user_id), '')
                    AS user,
                abilities, revoked, expires_at, last_used_at,
                COALESCE(last_used_ip, '') AS last_used_ip, created_at
         FROM api_tokens ORDER BY created_at DESC",
        [],
    )?;
    for row in &mut list {
        boolean(row, "revoked");
        for key in ["expires_at", "last_used_at", "created_at"] {
            utc(row, key, "Z");
        }
    }
    Ok(json!({"success": true, "data": list, "error": null, "meta": {}}))
}

/// None = serahkan ke Python.
pub fn render(conn: &Connection, page: &ReadPage, user: i64) -> Sql<Option<(StatusCode, Value)>> {
    use ReadPage::*;
    let body = match page {
        Search(q) => {
            // Untuk yang lain Python memakai kolom olts.technician_id yang tidak ada.
            if q.chars().count() >= 2 && !misc::access(conn, user, "all_olt")?.0 {
                return Ok(None);
            }
            Some(search(conn, q)?)
        }
        AlertHistory {
            page,
            per_page,
            kind,
            olt,
        } => Some(alert_history(conn, *page, *per_page, kind, *olt)?),
        OtbPorts(id) => otb_ports(conn, *id)?,
        PonReal(id) => pon_real(conn, *id)?,
        CoreHistory(id) => {
            let known = conn
                .query_row("SELECT 1 FROM ftth_fiber_core WHERE id = ?1", [id], |_| {
                    Ok(())
                })
                .optional()?;
            match known {
                None => None,
                Some(()) => {
                    let mut list = rows(
                        conn,
                        "SELECT id, action, previous_status, new_status, assigned_to_type,
                                assigned_to_id, performed_by, reason, created_at
                         FROM ftth_core_assignment_history WHERE core_id = ?1
                         ORDER BY created_at DESC",
                        [id],
                    )?;
                    for row in &mut list {
                        blank(row, &["performed_by", "reason"]);
                        utc(row, "created_at", "+00:00");
                    }
                    Some(json!({"success": true, "history": list}))
                }
            }
        }
        SyncStatus(id) => sync_status(conn, *id)?,
        Columns => columns(conn)?,
        ZtpOptions => {
            if !misc::access(conn, user, "settings_ip_olts")?.1 {
                return Ok(None);
            }
            ztp_options(conn)?
        }
        BudgetSettings => budget(conn)?,
        AlertScope => {
            let area = config(conn, "tech_alert_scope")?.as_deref() == Some("area");
            Some(json!({"success": true, "scope": if area { "area" } else { "all" }}))
        }
        ApiTokens => {
            if !misc::access(conn, user, "manage_api_tokens")?.1 {
                return Ok(None);
            }
            Some(api_tokens(conn)?)
        }
        SnmpVlans(id) => snmp_read::vlans(conn, *id)?,
        SnmpWireless(id) => snmp_read::wireless(conn, *id)?,
        SnmpSparks(id) => Some(snmp_read::sparks(conn, *id, OffsetDateTime::now_utc())?),
    };
    Ok(body.map(|body| (StatusCode::OK, body)))
}
