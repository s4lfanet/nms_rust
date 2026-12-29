//! Rute yang membaca atau menghapus berkas: log ZTP, log sinkron OLT, dan
//! backup database lokal (backup_health.py).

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
    ResetLogo,
}

/// Nama yang butuh decoding URL atau aneh lainnya diteruskan ke Python.
fn plain(name: &str) -> bool {
    name.bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn is_backup(name: &str) -> bool {
    name.starts_with("nms_db_backup_") && !SIDE_SUFFIXES.iter().any(|s| name.ends_with(s))
}

pub fn route(method: &Method, path: &str) -> Option<Files> {
    if path == "/api/profile/logo" {
        return (method == Method::DELETE).then_some(Files::ResetLogo);
    }
    let name = path.strip_prefix("/api/system/backups/")?;
    match method.as_str() {
        "POST" if name == "cleanup" => Some(Files::Cleanup),
        "DELETE" if is_backup(name) && plain(name) => Some(Files::DeleteBackup(name.into())),
        _ => None,
    }
}

fn folder(cfg: &Config) -> PathBuf {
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
fn clear_logo(uploads: &Path) {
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
    if !me.super_admin {
        return Ok(None);
    }
    let dir = folder(cfg);
    Ok(match files {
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
