//! Rute yang membaca atau menghapus berkas: log ZTP, log sinkron OLT, dan
//! backup database lokal (backup_health.py). Juga hapus foto OLT/model dan
//! pin/unpin tautan TR-069.

use crate::{
    admin::{self, Me, Note, Reply},
    config::Config,
};
use axum::http::{Method, StatusCode};
use rusqlite::{Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

const SIDE_SUFFIXES: [&str; 3] = ["-journal", "-wal", "-shm"];

#[derive(Clone, PartialEq, Debug)]
pub enum Files {
    DeleteBackup(String),
    Cleanup,
    CreateBackup,
    ResetLogo,
    DeleteOltImage(i64),
    DeleteModelImage(String),
    Pin(i64),
    Unpin(i64),
}

/// Nama yang butuh decoding URL atau aneh lainnya diteruskan ke Python.
pub(crate) fn plain(name: &str) -> bool {
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

pub(crate) fn is_backup(name: &str) -> bool {
    name.starts_with("nms_db_backup_") && !SIDE_SUFFIXES.iter().any(|s| name.ends_with(s))
}

pub fn route(method: &Method, path: &str) -> Option<Files> {
    if path == "/api/profile/logo" {
        return (method == Method::DELETE).then_some(Files::ResetLogo);
    }
    let id = |text: &str| {
        let digits =
            !text.is_empty() && text.len() <= 9 && text.bytes().all(|b| b.is_ascii_digit());
        digits.then(|| text.parse::<i64>().ok()).flatten()
    };
    let parts: Vec<&str> = path.strip_prefix("/api/")?.split('/').collect();
    match (method.as_str(), parts.as_slice()) {
        ("DELETE", ["olt", olt, "image"]) => return id(olt).map(Files::DeleteOltImage),
        // KEY_RE Python lebih longgar untuk huruf; bentuk lain diserahkan ke Python.
        ("DELETE", ["olt-models", key, "image"])
            if key.contains("--")
                && key
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') =>
        {
            return Some(Files::DeleteModelImage((*key).into()))
        }
        ("POST", ["onu", onu, "tr069", "pin"]) => return id(onu).map(Files::Pin),
        ("POST", ["onu", onu, "tr069", "unpin"]) => return id(onu).map(Files::Unpin),
        _ => {}
    }
    if method.as_str() == "POST" && path == "/api/system/backup-db" {
        return Some(Files::CreateBackup);
    }
    let name = path.strip_prefix("/api/system/backups/")?;
    match method.as_str() {
        "POST" if name == "cleanup" => Some(Files::Cleanup),
        "DELETE" if is_backup(name) && plain(name) => Some(Files::DeleteBackup(name.into())),
        _ => None,
    }
}

/// Hapus <nama>.png/jpg/webp. None = ada yang gagal dihapus (Python).
pub(crate) fn remove_images(dir: &Path, stem: &str) -> Option<()> {
    for ext in ["png", "jpg", "webp"] {
        match std::fs::remove_file(dir.join(format!("{stem}.{ext}"))) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return None,
        }
    }
    Some(())
}

fn olt_note(action: &'static str, target: String) -> Note {
    Note {
        action,
        category: "olt",
        target,
        detail: String::new(),
    }
}

fn pin(conn: &Connection, onu: i64, data: &Map<String, Value>) -> Sql<Option<Reply>> {
    let Some(device) = data
        .get("device_id")
        .and_then(Value::as_str)
        .filter(|d| !d.is_empty())
    else {
        return Ok(None);
    };
    let known = conn
        .query_row("SELECT 1 FROM onus WHERE id = ?1", [onu], |_| Ok(()))
        .optional()?;
    if known.is_none() {
        return Ok(None);
    }
    let changed = conn.execute(
        "UPDATE genieacs_device_map SET device_id = ?2, match_method = 'manual', pinned = 1
         WHERE onu_id = ?1",
        rusqlite::params![onu, device],
    )?;
    if changed == 0 {
        conn.execute(
            "INSERT INTO genieacs_device_map (onu_id, device_id, match_method, pinned)
             VALUES (?1, ?2, 'manual', 1)",
            rusqlite::params![onu, device],
        )?;
    }
    Ok(admin::saved(
        json!({"success": true}),
        Note {
            action: "tr069_pin",
            category: "onu",
            target: onu.to_string(),
            detail: format!("device={device}"),
        },
    ))
}

pub(crate) fn folder(cfg: &Config) -> PathBuf {
    cfg.data.join("instance").join("backups")
}

/// Hapus satu backup beserta sisa -journal/-wal/-shm. → byte yang dibebaskan.
fn delete(dir: &Path, name: &str) -> Option<u64> {
    let path = dir.join(name);
    let size = std::fs::metadata(&path).ok().filter(|m| m.is_file())?.len();
    for suffix in [""].iter().chain(&SIDE_SUFFIXES) {
        match std::fs::remove_file(dir.join(format!("{name}{suffix}"))) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return None,
        }
    }
    Some(size)
}

/// Nama backup, terbaru dulu. None bila urutannya tidak pasti.
fn newest_first(dir: &Path) -> Option<Vec<String>> {
    if !dir.is_dir() {
        return Some(Vec::new());
    }
    let mut found = Vec::new();
    for entry in std::fs::read_dir(dir).ok()? {
        let entry = entry.ok()?;
        let name = entry.file_name().into_string().ok()?;
        if is_backup(&name) {
            let modified = std::fs::metadata(entry.path()).ok()?.modified().ok()?;
            found.push((modified.duration_since(UNIX_EPOCH).ok()?, name));
        }
    }
    found.sort_by_key(|f| std::cmp::Reverse(f.0));
    if found.windows(2).any(|w| w[0].0 == w[1].0) {
        return None;
    }
    Some(found.into_iter().map(|f| f.1).collect())
}

fn note(action: &'static str, detail: String) -> Note {
    Note {
        action,
        category: "system",
        target: String::new(),
        detail,
    }
}

/// Hapus berkas logo dan ikon turunannya (gagal hapus diabaikan, sama seperti Python).
pub(crate) fn clear_logo(uploads: &Path) {
    if let Ok(entries) = std::fs::read_dir(uploads) {
        for entry in entries.flatten() {
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with("company-logo.")
            {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
    let _ = std::fs::remove_dir_all(uploads.join("pwa"));
}

pub fn run(
    conn: &Connection,
    cfg: &Config,
    me: &Me,
    files: Files,
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    let allowed = match files {
        Files::DeleteOltImage(_) | Files::DeleteModelImage(_) => me.has("settings_ip_olts"),
        Files::Pin(_) | Files::Unpin(_) => me.has("genieacs_manage"),
        _ => me.super_admin,
    };
    if !allowed {
        return Ok(None);
    }
    let dir = folder(cfg);
    Ok(match files {
        Files::Pin(onu) => return pin(conn, onu, data),
        Files::CreateBackup => return create(conn, cfg),
        Files::Unpin(onu) => {
            conn.execute(
                "UPDATE genieacs_device_map SET pinned = 0 WHERE onu_id = ?1",
                [onu],
            )?;
            admin::ok(json!({"success": true}))
        }
        Files::DeleteOltImage(olt) => {
            remove_images(&cfg.instance.join("olt_images"), &olt.to_string()).and_then(|()| {
                admin::saved(
                    json!({"success": true}),
                    olt_note("olt_image_delete", olt.to_string()),
                )
            })
        }
        Files::DeleteModelImage(key) => remove_images(&cfg.instance.join("olt_model_images"), &key)
            .and_then(|()| {
                admin::saved(
                    json!({"success": true}),
                    olt_note("olt_model_image_delete", key),
                )
            }),
        Files::ResetLogo => {
            clear_logo(&cfg.assets.join("uploads"));
            conn.execute("DELETE FROM system_config WHERE key = 'nms_logo_url'", [])?;
            admin::saved(
                json!({"success": true}),
                Note {
                    action: "logo_reset",
                    category: "general",
                    target: "branding".into(),
                    detail: "Reset to default logo".into(),
                },
            )
        }
        Files::DeleteBackup(name) => delete(&dir, &name).and_then(|freed| {
            admin::saved(
                json!({"success": true, "freed_bytes": freed}),
                note("delete_db_backup", name),
            )
        }),
        Files::Cleanup => {
            let keep = data
                .get("keep")
                .and_then(Value::as_u64)
                .filter(|k| (1..=100).contains(k));
            let (Some(keep), Some(names)) = (keep, newest_first(&dir)) else {
                return Ok(None);
            };
            let (mut deleted, mut freed) = (0, 0);
            for name in names.iter().skip(keep as usize) {
                if let Some(size) = delete(&dir, name) {
                    deleted += 1;
                    freed += size;
                }
            }
            admin::saved(
                json!({"success": true, "deleted": deleted, "freed_bytes": freed}),
                note(
                    "cleanup_db_backups",
                    format!("keep={keep} deleted={deleted} freed={freed}"),
                ),
            )
        }
    })
}

/// Baris seperti readlines() mode teks (\r\n dan \r dianggap \n).
fn lines(path: &Path) -> Option<Vec<String>> {
    let text = String::from_utf8_lossy(&std::fs::read(path).ok()?)
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    Some(text.split_inclusive('\n').map(str::to_string).collect())
}

fn last(lines: &[String], limit: usize) -> &[String] {
    // Python: daftar[-0:] adalah seluruh daftar.
    if limit == 0 || lines.len() <= limit {
        lines
    } else {
        &lines[lines.len() - limit..]
    }
}

pub fn ztp_logs(cfg: &Config) -> Option<(StatusCode, Value)> {
    let path = cfg.instance.join("ztp.log");
    let logs = if path.exists() {
        last(&lines(&path)?, 200).concat()
    } else {
        "Belum ada log auto-provisioning.".into()
    };
    Some((StatusCode::OK, json!({"success": true, "logs": logs})))
}

pub fn sync_logs(
    conn: &Connection,
    cfg: &Config,
    olt: i64,
    limit: usize,
) -> Sql<Option<(StatusCode, Value)>> {
    let found: Option<(String, String)> = conn
        .query_row(
            "SELECT coalesce(name, ''), coalesce(ip_address, '') FROM olts WHERE id = ?1",
            [olt],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let body = match found {
        None => json!({"success": false, "message": "OLT not found"}),
        Some(_) if !cfg.sync_log.exists() => json!({
            "success": true, "lines": [], "total_lines": 0,
            "message": format!("Log file not found: {}", cfg.sync_log.display()),
        }),
        Some((name, ip)) => {
            // Tidak terbaca (izin): Python yang menjawab.
            let Some(all) = lines(&cfg.sync_log) else {
                return Ok(None);
            };
            let mine: Vec<String> = all
                .iter()
                .filter(|l| {
                    l.contains(&name)
                        || l.contains(&ip)
                        || l.contains("Auto-sync")
                        || l.contains("Starting parallel")
                })
                .map(|l| l.trim_end_matches('\n').to_string())
                .collect();
            json!({"success": true, "total_lines": mine.len(), "lines": last(&mine, limit)})
        }
    };
    Ok(Some((StatusCode::OK, body)))
}

const TELEMETRY: [&str; 4] = [
    "flow_buckets",
    "flow_client_hours",
    "snmp_samples",
    "acs_device_events",
];

/// Sisa ruang (byte) di filesystem folder itu.
fn free_space(dir: &Path) -> Option<u64> {
    let out = std::process::Command::new("df")
        .arg("-Pk")
        .arg(dir)
        .output()
        .ok()?;
    let text = String::from_utf8(out.stdout).ok()?;
    let line = text.lines().nth(1)?;
    let blocks: u64 = line.split_whitespace().nth(3)?.parse().ok()?;
    Some(blocks * 1024)
}

/// Salinan ramping yang sudah lolos pemeriksaan. `None` = gagal, berkas dibersihkan.
fn snapshot(conn: &Connection, dest: &Path) -> Option<u64> {
    use std::os::unix::fs::PermissionsExt;
    conn.execute("VACUUM INTO ?1", [dest.to_str()?]).ok()?;
    let copy = Connection::open(dest).ok()?;
    for table in TELEMETRY {
        let there = copy
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1",
                [table],
                |_| Ok(()),
            )
            .optional()
            .ok()?;
        if there.is_some() {
            copy.execute(&format!("DELETE FROM \"{table}\""), []).ok()?;
        }
    }
    copy.execute_batch("VACUUM").ok()?;
    let check: String = copy
        .query_row("PRAGMA integrity_check", [], |r| r.get(0))
        .ok()?;
    drop(copy);
    if check != "ok" {
        return None;
    }
    std::fs::set_permissions(dest, std::fs::Permissions::from_mode(0o600)).ok()?;
    Some(std::fs::metadata(dest).ok()?.len())
}

/// Retensi `prune_old_db_backups`: 12 terbaru, lalu satu per hari untuk 7 hari.
fn prune(conn: &Connection, dir: &Path) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut found = Vec::new();
    for entry in entries.flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let Ok(modified) = std::fs::metadata(entry.path()).and_then(|m| m.modified()) else {
            continue;
        };
        if name.starts_with("nms_db_backup_") && !is_backup(&name) {
            // Sisa backup yang gagal.
            if modified.elapsed().is_ok_and(|age| age.as_secs() > 600) {
                let _ = std::fs::remove_file(entry.path());
            }
        } else if is_backup(&name) {
            let since = modified.duration_since(UNIX_EPOCH).unwrap_or_default();
            found.push((since, entry.path()));
        }
    }
    found.sort_by_key(|f| std::cmp::Reverse(f.0));
    let mut days = std::collections::HashSet::new();
    for (since, path) in found.into_iter().skip(12) {
        let day: Sql<String> = conn.query_row(
            "SELECT date(?1, 'unixepoch', 'localtime')",
            [since.as_secs() as i64],
            |r| r.get(0),
        );
        let Ok(day) = day else {
            return;
        };
        if days.len() < 7 && !days.contains(&day) {
            days.insert(day);
            continue;
        }
        let _ = std::fs::remove_file(path);
    }
}

/// `None` = kondisi yang pesannya disusun Python (belum ada yang ditulis).
fn create(conn: &Connection, cfg: &Config) -> Sql<Option<Reply>> {
    if cfg.backup_remote {
        return Ok(None);
    }
    let Some(database) = cfg.sqlite.as_ref() else {
        return Ok(None);
    };
    let dir = folder(cfg);
    let size = std::fs::metadata(database).map(|m| m.len()).unwrap_or(0);
    let room = std::fs::create_dir_all(&dir)
        .ok()
        .and_then(|()| free_space(&dir));
    if size == 0 || room.is_none_or(|free| free < size + size * 3 / 10) {
        return Ok(None);
    }
    let stamp: String = conn.query_row(
        "SELECT strftime('%Y%m%d_%H%M%S', 'now', 'localtime')",
        [],
        |r| r.get(0),
    )?;
    let name = format!("nms_db_backup_{stamp}.db");
    let dest = dir.join(&name);
    // Backup pada detik yang sama ditimpa, sama seperti Python.
    delete(&dir, &name);
    let Some(bytes) = snapshot(conn, &dest) else {
        delete(&dir, &name);
        return Ok(None);
    };
    prune(conn, &dir);
    Ok(admin::saved(
        json!({"success": true, "filename": name, "size_bytes": bytes,
            "integrity_check": "ok", "remote_uploaded": false, "remote_error": ""}),
        note(
            "backup_database",
            format!("DB backup {name} ({bytes} bytes)"),
        ),
    ))
}
