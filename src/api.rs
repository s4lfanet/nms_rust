//! Tanpa sesi: REST API v1 ber-token (baca) dan branding publik.
//! Hanya jalur sukses (dan batas laju); galat lain dijawab Python.

use crate::{
    db,
    olt::{fallback, rows, utc},
    web, App,
};
use axum::{
    body::Body,
    http::{header, HeaderMap, Response, StatusCode},
};
use rusqlite::{params, Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{LazyLock, Mutex},
    time::{Duration, Instant},
};

type Row = Map<String, Value>;

#[derive(Clone, PartialEq, Debug)]
pub struct Onus {
    olt: Option<i64>,
    status: String,
    search: String,
    page: i64,
    per_page: i64,
}

#[derive(Clone, PartialEq, Debug)]
pub enum Api {
    Branding,
    Onus(Onus),
    Onu(i64),
    Olts,
    Olt(i64),
    Alerts(i64),
    LinkStates(Option<i64>),
}

fn number(text: &str) -> Option<i64> {
    if text.is_empty() || text.len() > 12 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

pub fn route(path: &str, query: Option<&str>) -> Option<Api> {
    if path == "/api/public/branding" {
        return Some(Api::Branding);
    }
    let parts: Vec<&str> = path.strip_prefix("/api/v1/")?.split('/').collect();
    let arg = |name: &str| {
        form_urlencoded::parse(query.unwrap_or("").as_bytes())
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.into_owned())
    };
    let int = |name: &str, default: i64| arg(name).map_or(Some(default), |v| number(&v));
    let olt = || match arg("olt_id").filter(|v| !v.is_empty()) {
        None => Some(None),
        Some(v) => number(&v).map(Some),
    };
    Some(match parts.as_slice() {
        ["onus"] => Api::Onus(Onus {
            olt: olt()?,
            status: arg("status").unwrap_or_default(),
            search: arg("search").unwrap_or_default(),
            page: int("page", 1)?.max(1),
            per_page: int("per_page", 50)?.clamp(1, 200),
        }),
        ["onus", id] => Api::Onu(number(id)?),
        ["olts"] => Api::Olts,
        ["olts", id] => Api::Olt(number(id)?),
        ["alerts"] => Api::Alerts(int("limit", 50)?.clamp(1, 200)),
        ["link-states"] => Api::LinkStates(olt()?),
        _ => return None,
    })
}

static BUCKETS: LazyLock<Mutex<HashMap<String, Vec<Instant>>>> = LazyLock::new(Default::default);

/// Jendela geser 100 permintaan per menit per token (routes_api_v1._rate_check).
fn allowed(hash: &str) -> bool {
    let mut buckets = BUCKETS.lock().unwrap_or_else(|e| e.into_inner());
    let bucket = buckets.entry(hash.to_string()).or_default();
    let now = Instant::now();
    bucket.retain(|t| now.duration_since(*t) < Duration::from_secs(60));
    if bucket.len() >= 100 {
        return false;
    }
    bucket.push(now);
    true
}

fn flag(row: &mut Row, key: &str) {
    let value = row[key].as_i64().is_some_and(|v| v != 0);
    row.insert(key.to_string(), json!(value));
}

fn ok(data: Value, meta: Value) -> (StatusCode, Value) {
    (
        StatusCode::OK,
        json!({"success": true, "data": data, "error": null, "meta": meta}),
    )
}

const ONU: &str = "SELECT id, COALESCE(name, '') AS name, COALESCE(serial_number, '') AS serial,
    olt_id, COALESCE((SELECT name FROM olts WHERE olts.id = onus.olt_id), '') AS olt_name,
    status, rx_power, tx_power, onu_rx_power, distance, COALESCE(pppoe, '') AS pppoe,
    COALESCE(actual_type, '') AS actual_type,
    (frame || '/' || slot || '/' || port || ':' || onu_id) AS onu_id_str,
    frame, slot, port, onu_id, last_seen FROM onus";

fn onu_rows(conn: &Connection, sql: &str, args: impl rusqlite::Params) -> Sql<Vec<Row>> {
    let mut list = rows(conn, sql, args)?;
    for row in &mut list {
        utc(row, "last_seen", "Z");
    }
    Ok(list)
}

fn read(conn: &Connection, api: &Api) -> Sql<Option<(StatusCode, Value)>> {
    Ok(Some(match api {
        Api::Branding => return Ok(None),
        Api::Onus(q) => {
            let filter = "(?1 IS NULL OR olt_id = ?1) AND (?2 = '' OR status = ?2)
                 AND (?3 = '' OR lower(name) LIKE lower('%' || ?3 || '%')
                      OR lower(serial_number) LIKE lower('%' || ?3 || '%')
                      OR lower(pppoe) LIKE lower('%' || ?3 || '%'))";
            let total: i64 = conn.query_row(
                &format!("SELECT COUNT(*) FROM onus WHERE {filter}"),
                params![q.olt, q.status, q.search],
                |r| r.get(0),
            )?;
            let list = onu_rows(
                conn,
                &format!("{ONU} WHERE {filter} ORDER BY id LIMIT ?4 OFFSET ?5"),
                params![
                    q.olt,
                    q.status,
                    q.search,
                    q.per_page,
                    (q.page - 1).saturating_mul(q.per_page)
                ],
            )?;
            ok(
                json!(list),
                json!({"page": q.page, "per_page": q.per_page, "total": total}),
            )
        }
        Api::Onu(id) => {
            let list = onu_rows(conn, &format!("{ONU} WHERE id = ?1"), [id])?;
            match list.into_iter().next() {
                Some(row) => ok(Value::Object(row), json!({})),
                None => return Ok(None),
            }
        }
        Api::Olts | Api::Olt(_) => {
            let one = match api {
                Api::Olt(id) => Some(*id),
                _ => None,
            };
            let extra = if one.is_some() {
                ", COALESCE(firmware_version, '') AS firmware_version"
            } else {
                ""
            };
            let mut list = rows(
                conn,
                &format!(
                    "SELECT id, name, ip_address, COALESCE(vendor, '') AS vendor, is_online,
                            monitoring_enabled{extra},
                            (SELECT COUNT(*) FROM onus WHERE olt_id = olts.id) AS onu_count
                     FROM olts WHERE ?1 IS NULL OR id = ?1 ORDER BY id"
                ),
                [one],
            )?;
            for row in &mut list {
                flag(row, "is_online");
                flag(row, "monitoring_enabled");
            }
            if one.is_some() {
                match list.into_iter().next() {
                    Some(row) => ok(Value::Object(row), json!({})),
                    None => return Ok(None),
                }
            } else {
                ok(json!(list), json!({}))
            }
        }
        Api::Alerts(limit) => {
            let mut list = rows(
                conn,
                "SELECT id, alert_type, olt_id, onu_id, last_value, last_alert_at, suppressed_by
                 FROM alert_history ORDER BY last_alert_at DESC LIMIT ?1",
                [limit],
            )?;
            for row in &mut list {
                fallback(row, &["last_value", "suppressed_by"], json!(""));
                utc(row, "last_alert_at", "Z");
            }
            ok(json!(list), json!({}))
        }
        Api::LinkStates(olt) => {
            let mut list = rows(
                conn,
                "SELECT onu_id, COALESCE(NULLIF(link_state, ''), 'unknown') AS link_state,
                        COALESCE(pppoe_ip, '') AS pppoe_ip, rtt_ms, loss_pct,
                        COALESCE(session_uptime, '') AS session_uptime, checked_at
                 FROM onu_link_states
                 WHERE ?1 IS NULL OR onu_id IN (SELECT id FROM onus WHERE olt_id = ?1)",
                [olt],
            )?;
            for row in &mut list {
                utc(row, "checked_at", "Z");
            }
            ok(json!(list), json!({}))
        }
    }))
}

/// Teks SystemConfig; None di dalam = tidak ada. Luar None = bentuk tak lazim.
fn branding(conn: &Connection) -> Sql<Option<(StatusCode, Value)>> {
    let mut config: HashMap<String, Option<String>> = HashMap::new();
    for row in rows(
        conn,
        "SELECT key, value FROM system_config
         WHERE key IN ('nms_name', 'base_url', 'timezone', 'nms_logo_url')",
        [],
    )? {
        config.insert(
            row["key"].as_str().unwrap_or("").to_string(),
            row["value"].as_str().map(String::from),
        );
    }
    let get = |key: &str| config.get(key).cloned().flatten().filter(|v| !v.is_empty());
    let name = match config.get("nms_name") {
        None => "Salfanet NMS".to_string(),
        Some(Some(v)) => v.clone(),
        Some(None) => return Ok(None),
    };
    let url = match config.get("base_url") {
        None => "https://salfanet.id".to_string(),
        Some(Some(v)) => v.clone(),
        Some(None) => return Ok(None),
    };
    let base = url.replace("https://", "").replace("http://", "");
    let base = base.trim_end_matches('/');
    let parts: Vec<&str> = base.split('.').collect();
    let (domain, prefix) = if parts.len() > 2 {
        (parts[1..].join("."), parts[0])
    } else {
        (base.to_string(), "")
    };
    Ok(Some((
        StatusCode::OK,
        json!({
            "nms_name": name, "logo_url": get("nms_logo_url"), "base_domain": domain,
            "nms_prefix": prefix,
            "timezone": get("timezone").unwrap_or_else(|| "Asia/Jakarta".into()),
        }),
    )))
}

fn bearer(conn: &Connection, api: &Api, raw: &str, ip: &str) -> Sql<Option<(StatusCode, Value)>> {
    let hash = web::hex(&Sha256::digest(raw.as_bytes()));
    let now = db::now_stored();
    let found: Option<(i64, String, bool)> = conn
        .query_row(
            "SELECT t.id, COALESCE(t.abilities, ''), COALESCE(u.is_super_admin, 0)
             FROM api_tokens t JOIN users u ON u.id = t.user_id
             WHERE t.token_hash = ?1 AND COALESCE(t.revoked, 0) = 0
                   AND (t.expires_at IS NULL OR t.expires_at > ?2)",
            params![hash, now],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((token, abilities, admin)) = found else {
        return Ok(None);
    };
    // Untuk bukan super admin, Python memakai kolom olts.technician_id yang tidak
    // ada (galat 500). Tidak ditebak di sini: biarkan Python yang menjawab.
    if !admin {
        return Ok(None);
    }
    let ability = match api {
        Api::Onus(_) | Api::Onu(_) | Api::LinkStates(_) => "onus:read",
        Api::Olts | Api::Olt(_) => "olts:read",
        Api::Alerts(_) => "alerts:read",
        Api::Branding => return Ok(None),
    };
    if abilities != "*" && !abilities.split(',').any(|a| a == ability) {
        return Ok(None);
    }
    if !allowed(&hash) {
        return Ok(Some((
            StatusCode::TOO_MANY_REQUESTS,
            json!({"success": false, "error": "Rate limit exceeded (100/min)", "data": null}),
        )));
    }
    conn.execute(
        "UPDATE api_tokens SET last_used_at = ?1, last_used_ip = ?2 WHERE id = ?3",
        params![now, ip, token],
    )?;
    read(conn, api)
}

pub async fn handle(
    app: &App,
    api: Api,
    headers: &HeaderMap,
    peer: IpAddr,
) -> Option<Response<Body>> {
    let path = app.cfg.sqlite.clone()?;
    let token = if api == Api::Branding {
        String::new()
    } else {
        let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
        let raw = value.strip_prefix("Bearer ")?.trim();
        if raw.is_empty() {
            return None;
        }
        raw.to_string()
    };
    let ip = web::client(headers, peer).ip;
    let result = tokio::task::spawn_blocking(move || -> Sql<Option<(StatusCode, Value)>> {
        let conn = db::open(&path)?;
        if api == Api::Branding {
            branding(&conn)
        } else {
            bearer(&conn, &api, &token, &ip)
        }
    })
    .await;
    match result {
        Ok(Ok(body)) => body.map(|(status, body)| web::json(status, &body, headers, None)),
        Ok(Err(e)) => {
            eprintln!("database: {e}");
            None
        }
        Err(e) => {
            eprintln!("database: {e}");
            None
        }
    }
}
