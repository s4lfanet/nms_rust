//! GET /api/auth/me (routes_auth.py::api_me).
//!
//! Hanya menjawab bila sesi sah dan pengguna ditemukan. Keadaan lain (belum
//! login, database bukan SQLite, galat baca) dikembalikan None supaya Python
//! yang memutuskan.

use crate::{config::Config, session};
use axum::{
    body::Body,
    http::{header, HeaderMap, HeaderValue, Response},
};
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde_json::{json, Value};
use std::{
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const CSP: &str = "default-src 'self'; \
script-src 'self' https://static.cloudflareinsights.com https://unpkg.com; \
style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://unpkg.com; \
font-src 'self' https://fonts.gstatic.com data:; \
img-src 'self' data: blob: https:; \
connect-src 'self' ws: wss: https:; \
frame-ancestors 'none';";

fn session_cookie(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|c| c.trim().strip_prefix("session="))
}

fn or_default(v: Option<String>, default: &str) -> String {
    v.filter(|s| !s.is_empty())
        .unwrap_or_else(|| default.into())
}

fn load_me(db: &Path, user_id: i64) -> rusqlite::Result<Option<Value>> {
    let conn = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    conn.busy_timeout(Duration::from_secs(5))?;
    conn.execute_batch("PRAGMA query_only = ON")?;
    let config = |key: &str, default: &str| -> rusqlite::Result<Option<String>> {
        Ok(conn
            .query_row(
                "SELECT value FROM system_config WHERE key = ?1",
                [key],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()?
            .unwrap_or_else(|| Some(default.to_string())))
    };
    let name = config("nms_name", "Salfanet NMS")?;
    let logo = config("nms_logo_url", "")?.filter(|s| !s.is_empty());
    conn.query_row(
        "SELECT u.id, u.full_name, u.username, r.name, r.permissions, u.is_super_admin,
                u.must_change_password, u.theme, u.language, u.phone
         FROM users u LEFT JOIN roles r ON r.id = u.role_id WHERE u.id = ?1",
        [user_id],
        |r| {
            let role: Option<String> = r.get(3)?;
            let permissions: Vec<String> = match &role {
                Some(_) => r
                    .get::<_, String>(4)?
                    .split(',')
                    .map(String::from)
                    .collect(),
                None => Vec::new(),
            };
            Ok(json!({"user": {
                "id": r.get::<_, i64>(0)?,
                "full_name": r.get::<_, String>(1)?,
                "username": r.get::<_, String>(2)?,
                "role": role.unwrap_or_else(|| "User".into()),
                "permissions": permissions,
                "sidebar_name": name,
                "logo_url": logo,
                "is_super_admin": r.get::<_, Option<bool>>(5)?,
                "must_change_password": r.get::<_, Option<bool>>(6)?.unwrap_or(false),
                "theme": or_default(r.get(7)?, "system"),
                "language": or_default(r.get(8)?, "id"),
                "phone": r.get::<_, Option<String>>(9)?.unwrap_or_default(),
            }}))
        },
    )
    .optional()
}

pub async fn me(cfg: &Config, headers: &HeaderMap) -> Option<Response<Body>> {
    let secret = cfg.secret_key.as_deref()?;
    let db = cfg.sqlite.clone()?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
    let sess = session::verify(secret, session_cookie(headers)?, now)?;
    let user_id = sess.user_id;
    let body = match tokio::task::spawn_blocking(move || load_me(&db, user_id)).await {
        Ok(Ok(found)) => found?,
        Ok(Err(e)) => {
            eprintln!("/api/auth/me dibaca Python saja: {e}");
            return None;
        }
        Err(_) => return None,
    };

    let mut cookie = format!("session={}", sess.refreshed(secret, now));
    if sess.permanent {
        let until = UNIX_EPOCH + Duration::from_secs(now + session::LIFETIME_SECS);
        cookie.push_str(&format!("; Expires={}", httpdate::fmt_http_date(until)));
    }
    if cfg.cookie_secure {
        cookie.push_str("; Secure");
    }
    cookie.push_str("; HttpOnly; Path=/; SameSite=");
    cookie.push_str(&cfg.cookie_samesite);

    let mut res = Response::builder()
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-frame-options", "DENY")
        .header("x-content-type-options", "nosniff")
        .header("x-xss-protection", "1; mode=block")
        .header("referrer-policy", "strict-origin-when-cross-origin")
        .header(
            "permissions-policy",
            "geolocation=(self), microphone=(self), camera=()",
        )
        .header("content-security-policy", CSP)
        .header("cache-control", "no-cache, no-store, must-revalidate")
        .header("cdn-cache-control", "no-cache, no-store, must-revalidate")
        .header("vary", "Cookie")
        .header("x-nms-engine", "rust")
        .header(header::SET_COOKIE, HeaderValue::from_str(&cookie).ok()?);
    if headers
        .get("x-forwarded-proto")
        .is_some_and(|v| v == "https")
    {
        res = res.header(
            "strict-transport-security",
            "max-age=31536000; includeSubDomains",
        );
    }
    res.body(Body::from(body.to_string())).ok()
}
