//! Unduhan yang hanya membaca: foto OLT/model/FTTH/insiden, backup konfigurasi
//! OLT, dan token WebSocket. Apa pun yang tidak pasti → `None` (Python).

use crate::{db, files, session, snmp_pdf, snmp_report, web, App};
use axum::{
    body::Body,
    http::{HeaderMap, HeaderValue, Method, Response, StatusCode},
};
use hmac::{Hmac, Mac};
use rusqlite::{Connection, OptionalExtension, Result as Sql};
use serde_json::json;
use sha2::Sha256;
use std::{
    net::IpAddr,
    path::{Path, PathBuf},
};

/// Backup lebih besar dari ini diserahkan ke Python (dikirim bertahap di sana).
const MAX_BACKUP: u64 = 128 << 20;

#[derive(Clone, PartialEq, Debug)]
pub enum Download {
    WsToken,
    Backup(i64, i64),
    OltImage(i64),
    ModelImage(String),
    FtthPhoto(String, i64, String),
    IncidentPhoto(i64, String),
    DbBackup(String),
    Snmp(snmp_report::Kind, String),
    SnmpPdf(String),
}

fn number(text: &str) -> Option<i64> {
    let digits = !text.is_empty() && text.len() <= 9 && text.bytes().all(|b| b.is_ascii_digit());
    digits.then(|| text.parse().ok()).flatten()
}

/// Nama foto acak: 16 heksa kecil + ekstensi (NAME_RE Python).
fn photo_name(name: &str) -> bool {
    name.split_once('.').is_some_and(|(stem, ext)| {
        stem.len() == 16
            && stem.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            && matches!(ext, "jpg" | "png" | "webp")
    })
}

pub fn route(method: &Method, path: &str, query: Option<&str>) -> Option<Download> {
    if method != Method::GET {
        return None;
    }
    let parts: Vec<&str> = path.strip_prefix("/api/")?.split('/').collect();
    Some(match parts.as_slice() {
        ["ws-token"] => Download::WsToken,
        ["snmp", "report.pdf"] => Download::SnmpPdf(query.unwrap_or("").into()),
        ["snmp", page @ ("report" | "billing" | "graph")] => {
            let kind = match *page {
                "report" => snmp_report::Kind::Report,
                "billing" => snmp_report::Kind::Billing,
                _ => snmp_report::Kind::Graph,
            };
            Download::Snmp(kind, query.unwrap_or("").into())
        }
        ["system", "backups", name]
            if files::is_backup(name) && files::plain(name) && name.ends_with(".db") =>
        {
            Download::DbBackup((*name).into())
        }
        ["olt", olt, "backup", id, "download"] => Download::Backup(number(olt)?, number(id)?),
        ["olt", olt, "image"] => Download::OltImage(number(olt)?),
        ["olt-models", key, "image"]
            if key
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
                && key.contains("--") =>
        {
            Download::ModelImage((*key).into())
        }
        ["ftth", "photos", kind, node, name]
            if matches!(*kind, "otb" | "odc" | "odp" | "jc") && photo_name(name) =>
        {
            Download::FtthPhoto((*kind).into(), number(node)?, (*name).into())
        }
        ["incidents", id, "photos", name] if photo_name(name) => {
            Download::IncidentPhoto(number(id)?, (*name).into())
        }
        _ => return None,
    })
}

struct File {
    kind: &'static str,
    disposition: String,
    body: Vec<u8>,
}

/// Cache-Control mengikuti bawaan /api (Python menimpa max-age send_file).
fn image(path: &Path) -> Option<File> {
    let name = path.file_name()?.to_str()?;
    let kind = match path.extension()?.to_str()? {
        "png" => "image/png",
        "jpg" => "image/jpeg",
        "webp" => "image/webp",
        _ => return None,
    };
    Some(File {
        kind,
        disposition: format!("inline; filename={name}"),
        body: std::fs::read(path).ok()?,
    })
}

fn first_image(dir: PathBuf, stem: &str) -> Option<File> {
    let path = ["png", "jpg", "webp"]
        .iter()
        .map(|ext| dir.join(format!("{stem}.{ext}")))
        .find(|p| p.is_file())?;
    image(&path)
}

fn backup(conn: &Connection, olt: i64, id: i64) -> Sql<Option<File>> {
    let found: Option<(Option<String>, Option<String>, Option<String>)> = conn
        .query_row(
            "SELECT o.name, b.created_at, b.config_text FROM olt_config_backups b
             JOIN olts o ON o.id = b.olt_id WHERE b.id = ?1 AND b.olt_id = ?2",
            [id, olt],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((Some(name), Some(created), Some(text))) = found else {
        return Ok(None);
    };
    // "2026-01-02 03:04:05.000000" → "20260102_030405"
    let digits: String = created
        .chars()
        .filter(char::is_ascii_digit)
        .take(14)
        .collect();
    if digits.len() != 14 || !name.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        return Ok(None);
    }
    let (day, clock) = digits.split_at(8);
    Ok(Some(File {
        kind: "text/plain; charset=utf-8",
        disposition: format!("attachment;filename={name}_backup_{day}_{clock}.cfg"),
        body: text.into_bytes(),
    }))
}

fn db_backup(dir: &Path, name: &str) -> Option<File> {
    let path = dir.join(name);
    let meta = std::fs::metadata(&path).ok()?;
    if !meta.is_file() || meta.len() > MAX_BACKUP {
        return None;
    }
    Some(File {
        kind: "application/octet-stream",
        disposition: format!("attachment; filename={name}"),
        body: std::fs::read(path).ok()?,
    })
}

fn token(key: &str, user: i64, now: u64) -> Option<String> {
    let payload = format!("{user}.{}", now + 300);
    let mut mac = Hmac::<Sha256>::new_from_slice(key.as_bytes()).ok()?;
    mac.update(payload.as_bytes());
    let signature: String = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Some(format!("{payload}.{signature}"))
}

enum Found {
    Token(String),
    File(File),
}

pub async fn handle(
    app: &App,
    wanted: Download,
    headers: &HeaderMap,
    peer: IpAddr,
) -> Option<Response<Body>> {
    // Unduhan bersyarat atau sebagian diserahkan ke Python.
    if ["range", "if-none-match", "if-modified-since"]
        .iter()
        .any(|h| headers.contains_key(*h))
    {
        return None;
    }
    let cfg = app.cfg.clone();
    let secret = cfg.secret_key.clone()?;
    let path = cfg.sqlite.clone()?;
    let sess = session::verify(&secret, web::session_cookie(headers)?, web::now())?;
    let user = sess.user_id;
    let client = web::client(headers, peer);
    let result = tokio::task::spawn_blocking(move || -> Sql<Option<Found>> {
        let mut conn = db::open(&path)?;
        let account: Option<(Option<bool>, Option<bool>, Option<String>)> = conn
            .query_row(
                "SELECT u.must_change_password, u.is_super_admin, r.permissions
                 FROM users u LEFT JOIN roles r ON r.id = u.role_id WHERE u.id = ?1",
                [user],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((must_change, super_admin, permissions)) = account else {
            return Ok(None);
        };
        if must_change.unwrap_or(false) {
            return Ok(None);
        }
        let may_configure = super_admin.unwrap_or(false)
            || permissions
                .unwrap_or_default()
                .split(',')
                .any(|p| matches!(p.trim(), "all_olt" | "settings_ip_olts"));
        let file = match wanted {
            Download::Snmp(kind, query) => snmp_report::run(&conn, kind, &query)?.map(|out| File {
                kind: out.kind,
                disposition: out.disposition,
                body: out.body,
            }),
            Download::SnmpPdf(query) if may_configure => {
                match snmp_pdf::days(&query) {
                    Some(days) => snmp_pdf::build(&conn, days, time::OffsetDateTime::now_utc())?
                        .map(|body| File {
                            kind: "application/pdf",
                            disposition: "attachment; filename=\"laporan-snmp.pdf\"".into(),
                            body,
                        }),
                    None => None,
                }
            }
            Download::SnmpPdf(_) => None,
            Download::WsToken => {
                let key = cfg.internal_key.as_deref();
                return Ok(key
                    .and_then(|k| token(k, user, web::now()))
                    .map(Found::Token));
            }
            Download::Backup(olt, id) if may_configure => backup(&conn, olt, id)?,
            Download::Backup(..) => None,
            Download::DbBackup(name) => {
                if !super_admin.unwrap_or(false) {
                    return Ok(None);
                }
                let Some(file) = db_backup(&files::folder(&cfg), &name) else {
                    return Ok(None);
                };
                let username: String = conn.query_row(
                    "SELECT COALESCE(username, '') FROM users WHERE id = ?1",
                    [user],
                    |r| r.get(0),
                )?;
                let entry = db::Entry {
                    actor: Some((user, &username)),
                    username: None,
                    action: "download_db_backup",
                    category: "system",
                    target: "",
                    detail: &name,
                };
                if let Err(e) = db::log_action(&mut conn, &client, &entry) {
                    eprintln!("log aktivitas: {e}");
                }
                Some(file)
            }
            Download::OltImage(olt) => {
                first_image(cfg.instance.join("olt_images"), &olt.to_string())
            }
            Download::ModelImage(key) => first_image(cfg.instance.join("olt_model_images"), &key),
            Download::FtthPhoto(kind, node, name) => {
                let dir = cfg.instance.join("ftth_photos").join(kind);
                image(&dir.join(node.to_string()).join(name))
            }
            Download::IncidentPhoto(incident, name) => {
                let logged = conn
                    .query_row(
                        "SELECT 1 FROM incident_logs WHERE incident_id = ?1 AND photo = ?2",
                        rusqlite::params![incident, name],
                        |_| Ok(()),
                    )
                    .optional()?;
                let dir = cfg
                    .instance
                    .join("incident_photos")
                    .join(incident.to_string());
                logged.and_then(|()| image(&dir.join(name)))
            }
        };
        Ok(file.map(Found::File))
    })
    .await;
    let found = match result {
        Ok(Ok(found)) => found?,
        Ok(Err(e)) => {
            eprintln!("database: {e}");
            return None;
        }
        Err(e) => {
            eprintln!("unduhan: {e}");
            return None;
        }
    };
    let now = web::now();
    let cookie = web::set_session(&app.cfg, &sess.refreshed(&secret, now), sess.permanent, now);
    let body = match &found {
        Found::Token(token) => json!({ "token": token }),
        Found::File(_) => serde_json::Value::Null,
    };
    let mut res = web::json(StatusCode::OK, &body, headers, Some(cookie));
    if let Found::File(file) = found {
        let out = res.headers_mut();
        out.insert("content-type", HeaderValue::from_static(file.kind));
        if !file.disposition.is_empty() {
            out.insert(
                "content-disposition",
                HeaderValue::from_str(&file.disposition).ok()?,
            );
        }
        *res.body_mut() = Body::from(file.body);
    }
    Some(res)
}
