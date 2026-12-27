//! /api/auth/me, /api/auth/login, /api/auth/logout (routes_auth.py).

use crate::{db, password, session, web, App};
use axum::{
    body::{to_bytes, Body},
    http::{header, HeaderMap, Method, Request, Response, StatusCode},
};
use serde_json::{json, Value};
use std::{net::IpAddr, path::PathBuf, time::Instant};

const MAX_LOGIN_BODY: usize = 64 * 1024;
const INSTALLER_DEFAULT_PASSWORD: &str = "admin123";

/// Ada sesi sah: (sesi, secret, path database).
fn current(app: &App, headers: &HeaderMap) -> Option<(session::Session, String, PathBuf)> {
    let secret = app.cfg.secret_key.clone()?;
    let path = app.cfg.sqlite.clone()?;
    let sess = session::verify(&secret, web::session_cookie(headers)?, web::now())?;
    Some((sess, secret, path))
}

/// None = bukan sesi sah atau tidak bisa dibaca; Python yang memutuskan.
pub async fn me(app: &App, headers: &HeaderMap) -> Option<Response<Body>> {
    let (sess, secret, path) = current(app, headers)?;
    let user_id = sess.user_id;
    let user = blocking(move || db::user_json(&db::open(&path)?, user_id)).await??;
    let now = web::now();
    let cookie = web::set_session(&app.cfg, &sess.refreshed(&secret, now), sess.permanent, now);
    Some(web::json(
        StatusCode::OK,
        &json!({ "user": user }),
        headers,
        Some(cookie),
    ))
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> rusqlite::Result<T> + Send + 'static,
) -> Option<T> {
    match tokio::task::spawn_blocking(f).await {
        Ok(Ok(v)) => Some(v),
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

pub async fn logout(app: &App, headers: &HeaderMap, peer: IpAddr) -> Option<Response<Body>> {
    // Tanpa header ini Python menolak (CSRF); biarkan Python yang menjawab.
    headers.get("x-requested-with").filter(|v| !v.is_empty())?;
    let (sess, _, path) = current(app, headers)?;
    let client = web::client(headers, peer);
    blocking(move || {
        let mut conn = db::open(&path)?;
        let Some(user) = db::user_json(&conn, sess.user_id)? else {
            return Ok(None);
        };
        let name = user["username"].as_str().unwrap_or_default().to_string();
        let entry = db::Entry {
            actor: Some((sess.user_id, &name)),
            username: None,
            action: "logout",
            category: "auth",
            target: &name,
            detail: &format!("User {name} logged out"),
        };
        if let Err(e) = db::log_action(&mut conn, &client, &entry) {
            eprintln!("log aktivitas: {e}");
        }
        Ok(Some(()))
    })
    .await??;
    Some(web::json(
        StatusCode::OK,
        &json!({ "success": true }),
        headers,
        Some(web::delete_session(&app.cfg)),
    ))
}

/// Login ditangani Rust bila syaratnya lengkap. Sekali ditangani Rust, tidak
/// ada permintaan login yang diteruskan ke Python: hitungan percobaan gagal
/// harus satu tempat.
pub fn native_login(app: &App) -> bool {
    app.cfg.secret_key.is_some() && app.cfg.sqlite.is_some() && !app.cfg.redis
}

fn fail(headers: &HeaderMap, status: StatusCode, message: &str) -> Response<Body> {
    web::json(
        status,
        &json!({ "success": false, "message": message }),
        headers,
        None,
    )
}

fn is_json(headers: &HeaderMap) -> bool {
    let kind = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    kind == "application/json" || (kind.starts_with("application/") && kind.ends_with("+json"))
}

pub async fn login(app: &App, req: Request<Body>, peer: IpAddr) -> Response<Body> {
    debug_assert_eq!(req.method(), Method::POST);
    let (parts, body) = req.into_parts();
    let headers = parts.headers;
    let Ok(raw) = to_bytes(body, MAX_LOGIN_BODY).await else {
        return fail(
            &headers,
            StatusCode::PAYLOAD_TOO_LARGE,
            "Permintaan terlalu besar",
        );
    };
    let data: Option<Value> = is_json(&headers)
        .then(|| serde_json::from_slice(&raw).ok())
        .flatten();
    let field = |name: &str| {
        data.as_ref()
            .and_then(|d| d.get(name))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let (username, pass) = (field("username"), field("password"));

    let (Some(secret), Some(path)) = (app.cfg.secret_key.clone(), app.cfg.sqlite.clone()) else {
        return fail(
            &headers,
            StatusCode::INTERNAL_SERVER_ERROR,
            "Internal server error",
        );
    };
    let client = web::client(&headers, peer);
    let ip = client.ip.clone();
    // Pengguna yang masih login di browser ini ikut tercatat, seperti di Python.
    let existing = current(app, &headers).map(|c| c.0.user_id);

    if let Err(retry) = app.limiter.check(&ip, Instant::now()) {
        let name: String = username.chars().take(80).collect();
        blocking(move || {
            let mut conn = db::open(&path)?;
            let actor = actor_name(&conn, existing)?;
            db::log_action(
                &mut conn,
                &client,
                &db::Entry {
                    actor: actor.as_ref().map(|(i, n)| (*i, n.as_str())),
                    username: Some(&name),
                    action: "login_blocked",
                    category: "auth",
                    target: &name,
                    detail: &format!(
                        "Login diblokir sementara ({retry} dtk) — terlalu banyak percobaan gagal"
                    ),
                },
            )
        })
        .await;
        return web::json(
            StatusCode::TOO_MANY_REQUESTS,
            &json!({
                "success": false,
                "error_code": "rate_limited",
                "retry_after": retry,
                "message": format!("Too many login attempts. Please try again in {retry} seconds."),
            }),
            &headers,
            None,
        );
    }
    if data.is_none() {
        return fail(&headers, StatusCode::BAD_REQUEST, "JSON tidak valid");
    }

    // Penghitung dinaikkan sebelum hash sandi (lambat) dihitung, supaya
    // permintaan serentak tidak bisa melewati batas.
    app.limiter.fail(&ip, Instant::now());
    let attempt = blocking(move || {
        let mut conn = db::open(&path)?;
        let actor = actor_name(&conn, existing)?;
        let actor = actor.as_ref().map(|(i, n)| (*i, n.as_str()));
        let found = db::find_login(&conn, &username)?;
        let valid = match &found {
            Some(u) => password::verify(&u.password_hash, &pass).unwrap_or_else(|| {
                eprintln!("format hash sandi tidak dikenal untuk pengguna id {}", u.id);
                false
            }),
            None => false,
        };
        let known = found.is_some();
        let mut record = |e: db::Entry| {
            if let Err(err) = db::log_action(&mut conn, &client, &e) {
                eprintln!("log aktivitas: {err}");
            }
        };
        let Some(user) = found.filter(|_| valid) else {
            let name: String = username.chars().take(80).collect();
            record(db::Entry {
                actor,
                username: Some(&name),
                action: "login_failed",
                category: "auth",
                target: &name,
                detail: if known {
                    "Password salah"
                } else {
                    "Username tidak dikenal"
                },
            });
            return Ok(None);
        };
        if pass == INSTALLER_DEFAULT_PASSWORD && !user.must_change_password {
            db::require_password_change(&db::open(&path)?, user.id)?;
            record(db::Entry {
                actor,
                username: None,
                action: "default_password_flagged",
                category: "security",
                target: &user.username,
                detail: "Login with installer default password — password change required",
            });
        }
        record(db::Entry {
            actor: Some((user.id, &user.username)),
            username: None,
            action: "login",
            category: "auth",
            target: &user.username,
            detail: &format!("User {} logged in", user.username),
        });
        db::user_json(&db::open(&path)?, user.id)
    })
    .await;

    match attempt {
        Some(Some(mut user)) => {
            app.limiter.clear(&ip);
            let id = user["id"].as_i64().unwrap_or_default();
            if let Some(map) = user.as_object_mut() {
                map.remove("phone");
            }
            let now = web::now();
            let value = session::login(&secret, id, &web::identifier(&headers, peer), now);
            web::json(
                StatusCode::OK,
                &json!({ "success": true, "user": user }),
                &headers,
                Some(web::set_session(&app.cfg, &value, true, now)),
            )
        }
        Some(None) => web::json(
            StatusCode::UNAUTHORIZED,
            &json!({
                "success": false,
                "error_code": "invalid_credentials",
                "message": "Invalid credentials",
            }),
            &headers,
            None,
        ),
        None => fail(
            &headers,
            StatusCode::INTERNAL_SERVER_ERROR,
            "Internal server error",
        ),
    }
}

fn actor_name(
    conn: &rusqlite::Connection,
    id: Option<i64>,
) -> rusqlite::Result<Option<(i64, String)>> {
    let Some(id) = id else { return Ok(None) };
    Ok(db::user_json(conn, id)?.and_then(|u| u["username"].as_str().map(|n| (id, n.to_string()))))
}
