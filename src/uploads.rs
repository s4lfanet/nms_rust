//! Unggah foto node FTTH dan insiden, serta arsip log aktivitas; sama dengan
//! `ftth_photos_upload`, `add_photo`, dan `archive_action_logs`.

use crate::admin::{self, Me, Note, Reply};
use crate::config::Config;
use crate::db;
use crate::ftth::export::photo_name;
use crate::ftth_import;
use crate::olt::{self, rows};
use crate::App;
use axum::{
    body::{Body, Bytes},
    extract::{DefaultBodyLimit, FromRequest, Multipart},
    http::{header, HeaderMap, Method, Request, Response, StatusCode},
};
use rusqlite::{params, Connection, OptionalExtension, Result as Sql, TransactionBehavior};
use serde_json::{json, Map, Value};
use std::io::Write;
use std::net::IpAddr;
use std::path::Path;
use time::OffsetDateTime;

/// Di atas ini diteruskan ke Python tanpa dibaca.
pub const MAX_UPLOAD: u64 = 9 * 1024 * 1024;
const MAX_INCIDENT: usize = 8 * 1024 * 1024;
const MAX_FTTH: usize = 6_000_000;
const MAX_PHOTOS: usize = 12;
const KINDS: [&str; 4] = ["otb", "odc", "odp", "jc"];

#[derive(Clone, PartialEq, Debug)]
pub enum Upload {
    Ftth(&'static str, i64),
    Incident(i64),
    Archive,
    FtthImport,
    Logo,
}

pub fn route(method: &Method, path: &str) -> Option<Upload> {
    if method != Method::POST {
        return None;
    }
    let number = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| s.parse().ok())
            .flatten()
    };
    let parts: Vec<&str> = path.strip_prefix("/api/")?.split('/').collect();
    Some(match parts.as_slice() {
        ["ftth", "photos", kind, id] => {
            Upload::Ftth(KINDS.into_iter().find(|k| k == kind)?, number(id)?)
        }
        ["incidents", id, "photos"] => Upload::Incident(number(id)?),
        ["action-logs", "archive"] => Upload::Archive,
        ["ftth", "import"] => Upload::FtthImport,
        ["profile", "logo"] => Upload::Logo,
        _ => return None,
    })
}

#[derive(Default)]
struct Form {
    /// (nama berkas, isi) dari kolom `photo`.
    photo: Option<(String, Vec<u8>)>,
    /// (nama berkas, isi) dari kolom `logo`.
    logo: Option<(String, Vec<u8>)>,
    /// Isi kolom `file` (import CSV).
    file: Option<Vec<u8>>,
    note: Option<String>,
}

async fn form(headers: &HeaderMap, body: &Bytes) -> Option<Form> {
    let mut request = Request::builder().method(Method::POST);
    request = request.header(header::CONTENT_TYPE, headers.get(header::CONTENT_TYPE)?);
    let mut request = request.body(Body::from(body.clone())).ok()?;
    DefaultBodyLimit::max(MAX_UPLOAD as usize).apply(&mut request);
    let mut parts = Multipart::from_request(request, &()).await.ok()?;
    let mut out = Form::default();
    while let Some(part) = parts.next_field().await.ok()? {
        let name = part.name().unwrap_or("").to_string();
        let file = part.file_name().map(String::from);
        match (name.as_str(), file) {
            ("photo", Some(file)) if !file.is_empty() && out.photo.is_none() => {
                out.photo = Some((file, part.bytes().await.ok()?.to_vec()));
            }
            ("logo", Some(file)) if !file.is_empty() && out.logo.is_none() => {
                out.logo = Some((file, part.bytes().await.ok()?.to_vec()));
            }
            ("file", Some(file)) if !file.is_empty() && out.file.is_none() => {
                out.file = Some(part.bytes().await.ok()?.to_vec());
            }
            ("note", None) if out.note.is_none() => out.note = part.text().await.ok(),
            _ => {}
        }
    }
    Some(out)
}

fn fail(status: StatusCode, message: &str) -> Option<Reply> {
    admin::status(status, json!({"success": false, "message": message}))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn random<const N: usize>() -> Option<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::getrandom(&mut bytes).ok()?;
    Some(bytes)
}

fn store(folder: &Path, name: &str, data: &[u8]) -> bool {
    std::fs::create_dir_all(folder).is_ok() && std::fs::write(folder.join(name), data).is_ok()
}

/// `ftth_photos.list_photos`, diurutkan menurut waktu ubah.
fn list(folder: &Path, kind: &str, id: i64) -> Vec<Value> {
    let mut found: Vec<(i64, String, u64)> = std::fs::read_dir(folder)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let meta = entry.metadata().ok()?;
            let changed = meta.modified().ok()?;
            let at = changed.duration_since(std::time::UNIX_EPOCH).ok()?;
            photo_name(&name).then_some((at.as_secs() as i64, name, meta.len()))
        })
        .collect();
    found.sort();
    found
        .into_iter()
        .map(|(at, name, size)| {
            json!({"name": name, "size": size, "mtime": at,
                   "url": format!("/api/ftth/photos/{kind}/{id}/{name}")})
        })
        .collect()
}

fn detect(data: &[u8]) -> Option<&'static str> {
    if data.starts_with(b"\xff\xd8\xff") {
        Some("jpg")
    } else if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("png")
    } else {
        (data.starts_with(b"RIFF") && data.get(8..12) == Some(b"WEBP")).then_some("webp")
    }
}

fn ftth(conn: &Connection, cfg: &Config, kind: &str, id: i64, form: Form) -> Sql<Option<Reply>> {
    let found = conn
        .query_row(
            &format!("SELECT 1 FROM ftth_{kind} WHERE id = ?1"),
            [id],
            |_| Ok(()),
        )
        .optional()?;
    if found.is_none() {
        return Ok(fail(StatusCode::NOT_FOUND, "Node tidak ditemukan"));
    }
    let data = form.photo.map(|p| p.1).unwrap_or_default();
    let bad = |message| Ok(fail(StatusCode::BAD_REQUEST, message));
    if data.is_empty() {
        return bad("File kosong");
    }
    if data.len() > MAX_FTTH {
        return bad("Foto terlalu besar (maks 6 MB)");
    }
    let Some(ext) = detect(&data) else {
        return bad("Format harus JPG, PNG, atau WEBP");
    };
    let folder = cfg
        .instance
        .join("ftth_photos")
        .join(kind)
        .join(id.to_string());
    if list(&folder, kind, id).len() >= MAX_PHOTOS {
        return bad("Maksimal 12 foto per node — hapus yang lama dulu");
    }
    let Some(seed) = random::<8>() else {
        return Ok(None);
    };
    let name = format!("{}.{ext}", hex(&seed));
    if !store(&folder, &name, &data) {
        return Ok(None);
    }
    Ok(admin::saved(
        json!({"success": true, "photos": list(&folder, kind, id)}),
        Note {
            action: "ftth_photo_upload",
            category: "ftth",
            target: format!("{kind}:{id}"),
            detail: name,
        },
    ))
}

fn incident(conn: &Connection, cfg: &Config, me: &Me, id: i64, form: Form) -> Sql<Option<Reply>> {
    if !me.has("receive_alerts") && !me.has("manage_users") {
        return Ok(fail(
            StatusCode::FORBIDDEN,
            "Tidak punya izin menangani insiden",
        ));
    }
    let found = conn
        .query_row("SELECT 1 FROM incidents WHERE id = ?1", [id], |_| Ok(()))
        .optional()?;
    if found.is_none() {
        return Ok(fail(StatusCode::NOT_FOUND, "Insiden tidak ditemukan"));
    }
    let bad = |message| Ok(fail(StatusCode::BAD_REQUEST, message));
    let Some((file, data)) = form.photo else {
        return bad("Tidak ada foto");
    };
    let ext = file.rsplit_once('.').map(|(_, e)| e.to_lowercase());
    let (ext, magic): (_, &[u8]) = match ext.as_deref() {
        Some("jpg" | "jpeg") => ("jpg", b"\xff\xd8\xff"),
        Some("png") => ("png", b"\x89PNG\r\n\x1a\n"),
        _ => return bad("Format foto harus JPG atau PNG"),
    };
    if data.is_empty() || data.len() > MAX_INCIDENT {
        return bad("Ukuran foto maksimal 8 MB");
    }
    if !data.starts_with(magic) {
        return bad("Isi file bukan gambar yang valid");
    }
    let Some(mut seed) = random::<16>() else {
        return Ok(None);
    };
    seed[6] = seed[6] & 0x0f | 0x40; // uuid4
    seed[8] = seed[8] & 0x3f | 0x80;
    let name = format!("{}.{ext}", hex(&seed));
    let folder = cfg.instance.join("incident_photos").join(id.to_string());
    if !store(&folder, &name, &data) {
        return Ok(None);
    }
    let note: String = form
        .note
        .unwrap_or_default()
        .trim()
        .chars()
        .take(500)
        .collect();
    conn.execute(
        "INSERT INTO incident_logs
             (incident_id, created_at, username, action, status, note, photo)
         SELECT ?1, ?2, COALESCE(NULLIF(full_name, ''), username), 'photo', '', ?3, ?4
         FROM users WHERE id = ?5",
        params![id, db::now_stored(), note, name, me.id],
    )?;
    Ok(admin::ok(json!({"success": true, "photo": name})))
}

/// `int(days)` dengan bawaan 90; None = bentuk tak lazim.
fn days(data: &Map<String, Value>) -> Option<i64> {
    let days = match data.get("days") {
        None | Some(Value::Null) => 90,
        Some(Value::Number(n)) => n.as_f64()? as i64,
        Some(Value::String(s)) => s.trim().parse().unwrap_or(90),
        _ => return None,
    };
    Some(days.clamp(1, 1_000_000))
}

/// Ekspor baris lama ke berkas terkompresi, baru dihapus. Ujung rantai hash
/// dicatat supaya sisa log tetap terverifikasi.
fn archive(
    conn: &mut Connection,
    cfg: &Config,
    me: &Me,
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    if !me.has("manage_users") {
        return Ok(None);
    }
    let Some(days) = days(data) else {
        return Ok(None);
    };
    let now = OffsetDateTime::now_utc();
    let cutoff = db::timestamps(now - time::Duration::days(days)).0;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut old = rows(
        &tx,
        "SELECT id, user_id, username, action, category, target, detail, ip_address,
                created_at, prev_hash, hash
         FROM action_logs WHERE created_at < ?1 ORDER BY id",
        [&cutoff],
    )?;
    let count = old.len();
    let mut file = None;
    let mut detail = "Nothing older than cutoff".to_string();
    let last = old
        .last()
        .map(|row| (row["id"].clone(), row["hash"].clone()));
    if let Some((_, hash)) = last {
        let folder = cfg.instance.join("backups").join("audit-log");
        // Cap waktu UTC (Python memakai waktu lokal server).
        let stamp = format!(
            "{:04}{:02}{:02}-{:02}{:02}{:02}",
            now.year(),
            u8::from(now.month()),
            now.day(),
            now.hour(),
            now.minute(),
            now.second()
        );
        let name = format!("action_logs_{stamp}.jsonl.gz");
        let path = folder.join(&name);
        let ids: Vec<i64> = old.iter().filter_map(|r| r["id"].as_i64()).collect();
        let written = || -> std::io::Result<()> {
            std::fs::create_dir_all(&folder)?;
            let out = std::fs::File::create(&path)?;
            let mut out = flate2::write::GzEncoder::new(out, flate2::Compression::best());
            for row in &mut old {
                olt::utc(row, "created_at", "");
                writeln!(out, "{}", Value::Object(row.clone()))?;
            }
            out.finish()?.sync_all()
        };
        let mut written = written;
        if let Err(e) = written() {
            eprintln!("arsip log: {e}");
            return Ok(None);
        }
        tx.execute(
            "INSERT INTO system_config (key, value, updated_at)
             VALUES ('action_log_archive_tip', ?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = ?1, updated_at = ?2",
            params![hash.as_str(), db::now_stored()],
        )?;
        for id in ids {
            tx.execute("DELETE FROM action_logs WHERE id = ?1", [id])?;
        }
        detail = format!("Archived {count} rows to {name}");
        file = Some(path.display().to_string());
    }
    tx.commit()?;
    let shown = file.clone().unwrap_or_else(|| "None".into());
    Ok(admin::saved(
        json!({"success": true, "archived": count, "file": file, "detail": detail}),
        Note {
            action: "audit_archive",
            category: "user",
            target: "action_logs".into(),
            detail: format!("Archived {count} log(s) older than {days}d -> {shown}"),
        },
    ))
}

pub async fn handle(
    app: &App,
    upload: Upload,
    headers: &HeaderMap,
    body: &Bytes,
    ip: IpAddr,
) -> Option<Response<Body>> {
    let cfg = app.cfg.clone();
    if upload == Upload::Archive {
        return admin::respond(
            app,
            &Method::POST,
            headers,
            body,
            ip,
            move |conn, me, data| match data {
                Some(data) => archive(conn, &cfg, me, data),
                None => Ok(None),
            },
        )
        .await;
    }
    let form = form(headers, body).await?;
    // Metode DELETE: sesi dan header CSRF diperiksa tanpa mengurai JSON.
    admin::respond(
        app,
        &Method::DELETE,
        headers,
        &[],
        ip,
        move |conn, me, _| match upload {
            Upload::Ftth(kind, id) => ftth(conn, &cfg, kind, id, form),
            Upload::Incident(id) => incident(conn, &cfg, me, id, form),
            Upload::Archive => Ok(None),
            Upload::Logo => crate::logo::upload(conn, &cfg, me, form.logo),
            Upload::FtthImport if !me.has("settings_ip_olts") => Ok(None),
            Upload::FtthImport => match form.file {
                Some(data) => ftth_import::run(conn, &data),
                None => Ok(fail(StatusCode::BAD_REQUEST, "No file uploaded")),
            },
        },
    )
    .await
}
