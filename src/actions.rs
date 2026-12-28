//! Aksi notifikasi dan hapus jendela pemeliharaan. Tanpa body; semua
//! penolakan (tanpa izin, header CSRF tidak ada) diteruskan ke Python.

use crate::{db, session, web, App};
use axum::{
    body::Body,
    http::{HeaderMap, Method, Response, StatusCode},
};
use rusqlite::{params, Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Value};
use std::net::IpAddr;

const ALARM: &str = "'offline','dyinggasp','los','olt_offline','signal','signal_drop',
    'offline_batch','dyinggasp_batch','los_batch','signal_drop_batch','olt_cpu_high',
    'olt_mem_high','olt_temp_high','olt_backup_failed','odp_outage','outage','mikrotik_down',
    'mikrotik_cpu','mikrotik_temp','snmp_down','snmp_port_down','snmp_port_flap',
    'snmp_port_util','snmp_port_err','snmp_cpu','snmp_temp','snmp_optical','snmp_rule',
    'flow_anomaly','snmp_status','snmp_routing','snmp_wifi','mt_security','job_stale',
    'sync_partial','rx_anomaly','server_health','acs_service','down_detector'";
const UNREGISTER: &str = "'unconfig','unconfigured'";

#[derive(Clone, PartialEq, Debug)]
pub enum Action {
    Read(i64),
    ReadAll(String),
    Acknowledge(i64),
    AcknowledgeAll(String),
    Delete(i64),
    Clear,
    DeleteWindow(i64),
}

fn number(text: &str) -> Option<i64> {
    if text.is_empty() || text.len() > 18 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

pub fn action(method: &Method, path: &str, query: Option<&str>) -> Option<Action> {
    let kind = || {
        form_urlencoded::parse(query.unwrap_or("").as_bytes())
            .find(|(k, _)| k == "type")
            .map_or(String::new(), |(_, v)| v.into_owned())
    };
    let parts: Vec<&str> = path.strip_prefix("/api/")?.split('/').collect();
    Some(match (method.as_str(), parts.as_slice()) {
        ("POST", ["notifications", "read-all"]) => Action::ReadAll(kind()),
        ("POST", ["notifications", "acknowledge-all"]) => Action::AcknowledgeAll(kind()),
        ("POST", ["notifications", "clear"]) => Action::Clear,
        ("POST", ["notifications", id, "read"]) => Action::Read(number(id)?),
        ("POST", ["notifications", id, "acknowledge"]) => Action::Acknowledge(number(id)?),
        ("DELETE", ["notifications", id]) => Action::Delete(number(id)?),
        ("DELETE", ["maintenance", id]) => Action::DeleteWindow(number(id)?),
        _ => return None,
    })
}

struct User {
    username: String,
    super_admin: bool,
    permissions: String,
}

impl User {
    fn has(&self, permission: &str) -> bool {
        self.super_admin
            || self
                .permissions
                .split(',')
                .any(|p| p.trim() == "all_olt" || p.trim() == permission)
    }
}

/// None = tidak ada pengguna atau wajib ganti password.
fn user(conn: &Connection, id: i64) -> Sql<Option<User>> {
    Ok(conn
        .query_row(
            "SELECT u.username, u.is_super_admin, u.must_change_password, r.permissions
             FROM users u LEFT JOIN roles r ON r.id = u.role_id WHERE u.id = ?1",
            [id],
            |r| {
                let username: String = r.get::<_, Option<String>>(0)?.unwrap_or_default();
                let user = User {
                    username,
                    super_admin: r.get::<_, Option<bool>>(1)?.unwrap_or(false),
                    permissions: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                };
                Ok((!r.get::<_, Option<bool>>(2)?.unwrap_or(false)).then_some(user))
            },
        )
        .optional()?
        .flatten())
}

fn category_filter(kind: &str) -> String {
    match kind {
        "alarm" => format!(" AND category IN ({ALARM})"),
        "unregister" => format!(" AND category IN ({UNREGISTER})"),
        "general" => format!(" AND category NOT IN ({ALARM},{UNREGISTER})"),
        _ => String::new(),
    }
}

fn done(changed: usize) -> (StatusCode, Value) {
    match changed {
        0 => (
            StatusCode::NOT_FOUND,
            json!({"success": false, "message": "Not found"}),
        ),
        _ => (StatusCode::OK, json!({"success": true})),
    }
}

/// (status, body, catatan log aktivitas: (id, judul))
type Outcome = (StatusCode, Value, Option<(i64, String)>);

fn run(conn: &Connection, user: &User, action: &Action) -> Sql<Option<Outcome>> {
    let plain = |(status, body)| Some((status, body, None));
    let success = || plain((StatusCode::OK, json!({"success": true})));
    let manage = user.has("customization");
    Ok(match action {
        Action::Read(id) => plain(done(
            conn.execute("UPDATE notifications SET is_read = 1 WHERE id = ?1", [id])?,
        )),
        Action::ReadAll(kind) => {
            conn.execute(
                &format!(
                    "UPDATE notifications SET is_read = 1 WHERE is_read = 0{}",
                    category_filter(kind)
                ),
                [],
            )?;
            success()
        }
        Action::Acknowledge(id) => {
            if !(manage || user.has("receive_alerts") || user.has("configure_onu")) {
                return Ok(None);
            }
            let title: Option<String> = conn
                .query_row(
                    "UPDATE notifications SET acknowledged = 1, acknowledged_by = ?1,
                     acknowledged_at = ?2, is_read = 1 WHERE id = ?3 RETURNING title",
                    params![user.username, db::now_stored(), id],
                    |r| r.get(0),
                )
                .optional()?;
            match title {
                None => plain(done(0)),
                Some(title) => Some((
                    StatusCode::OK,
                    json!({"success": true, "acknowledged_by": user.username}),
                    Some((*id, title)),
                )),
            }
        }
        _ if !manage => None,
        Action::AcknowledgeAll(kind) => {
            let count = conn.execute(
                &format!(
                    "UPDATE notifications SET acknowledged = 1, acknowledged_by = ?1,
                     acknowledged_at = ?2, is_read = 1 WHERE acknowledged = 0{}",
                    category_filter(kind)
                ),
                params![user.username, db::now_stored()],
            )?;
            plain((StatusCode::OK, json!({"success": true, "count": count})))
        }
        Action::Delete(id) => plain(done(
            conn.execute("DELETE FROM notifications WHERE id = ?1", [id])?,
        )),
        Action::Clear => {
            conn.execute("DELETE FROM notifications WHERE is_read = 1", [])?;
            success()
        }
        Action::DeleteWindow(id) => plain(done(
            conn.execute("DELETE FROM maintenance_windows WHERE id = ?1", [id])?,
        )),
    })
}

pub async fn handle(
    app: &App,
    action: Action,
    headers: &HeaderMap,
    peer: IpAddr,
) -> Option<Response<Body>> {
    if headers.get("x-requested-with").is_none_or(|v| v.is_empty()) {
        return None;
    }
    let secret = app.cfg.secret_key.clone()?;
    let path = app.cfg.sqlite.clone()?;
    let sess = session::verify(&secret, web::session_cookie(headers)?, web::now())?;
    let client = web::client(headers, peer);
    let user_id = sess.user_id;
    let result = tokio::task::spawn_blocking(move || -> Sql<Option<(StatusCode, Value)>> {
        let mut conn = db::open(&path)?;
        let Some(user) = user(&conn, user_id)? else {
            return Ok(None);
        };
        let Some((status, body, note)) = run(&conn, &user, &action)? else {
            return Ok(None);
        };
        // Perubahan sudah tersimpan: galat log tidak boleh membuat Python mengulang.
        if let Some((id, title)) = note {
            let entry = db::Entry {
                actor: Some((user_id, &user.username)),
                username: None,
                action: "acknowledge",
                category: "notification",
                target: &id.to_string(),
                detail: &format!("Acknowledged alert: {title}"),
            };
            if let Err(e) = db::log_action(&mut conn, &client, &entry) {
                eprintln!("log aktivitas: {e}");
            }
        }
        Ok(Some((status, body)))
    })
    .await;
    let (status, body) = match result {
        Ok(Ok(reply)) => reply?,
        Ok(Err(e)) => {
            eprintln!("database: {e}");
            return None;
        }
        Err(e) => {
            eprintln!("database: {e}");
            return None;
        }
    };
    let now = web::now();
    let cookie = web::set_session(&app.cfg, &sess.refreshed(&secret, now), sess.permanent, now);
    Some(web::json(status, &body, headers, Some(cookie)))
}
