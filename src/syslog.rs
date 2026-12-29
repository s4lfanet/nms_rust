//! Pencarian dan pembersihan log harian yang ditulis `salfanet-logd`.

use crate::{
    admin::{self, Me, Note, Reply},
    config::Config,
};
use rusqlite::{types::Value as Sqlite, Connection, OpenFlags, Result as Sql};
use serde_json::{json, Map, Value};
use std::{
    collections::HashMap,
    path::PathBuf,
    time::{Duration, Instant},
};

/// `NMS_LOG_DIR`, atau satu-satunya folder `syslog` yang ada. Bila ragu → None.
fn folder(cfg: &Config) -> Option<PathBuf> {
    if let Ok(path) = std::env::var("NMS_LOG_DIR") {
        if !path.is_empty() {
            return Some(path.into());
        }
    }
    let (first, second) = (cfg.instance.join("syslog"), cfg.data.join("syslog"));
    match (first.is_dir(), second.is_dir()) {
        (true, false) => Some(first),
        (false, true) => Some(second),
        _ => None,
    }
}

/// (hari, berkas), terbaru dulu.
fn files(cfg: &Config) -> Option<Vec<(String, PathBuf)>> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(folder(cfg)?).ok()?.flatten() {
        let name = entry.file_name();
        let Some(day) = name
            .to_str()
            .and_then(|n| n.strip_prefix("logs-")?.strip_suffix(".db"))
        else {
            continue;
        };
        let shape = day.len() == 10
            && day.bytes().enumerate().all(|(i, b)| match i {
                4 | 7 => b == b'-',
                _ => b.is_ascii_digit(),
            });
        if shape {
            found.push((day.to_string(), entry.path()));
        }
    }
    found.sort_by(|a, b| b.cmp(a));
    Some(found)
}

fn day_of(timestamp: i64) -> Option<String> {
    let date = time::OffsetDateTime::from_unix_timestamp(timestamp)
        .ok()?
        .date();
    Some(format!(
        "{:04}-{:02}-{:02}",
        date.year(),
        u8::from(date.month()),
        date.day()
    ))
}

/// Tiap kata menjadi frasa FTS5 berawalan.
fn fts(text: &str) -> String {
    let words: Vec<String> = text
        .split_whitespace()
        .filter(|w| w.chars().any(|c| c.is_alphanumeric() || c == '_'))
        .take(10)
        .map(|w| format!("\"{}\"*", w.replace('"', "\"\"")))
        .collect();
    words.join(" ")
}

fn plain(value: Sqlite) -> Value {
    match value {
        Sqlite::Integer(n) => n.into(),
        Sqlite::Real(n) => json!(n),
        Sqlite::Text(t) => t.into(),
        _ => Value::Null,
    }
}

/// IP → nama perangkat yang terdaftar.
fn names(conn: &Connection) -> Sql<HashMap<String, String>> {
    let mut found = HashMap::new();
    for sql in [
        "SELECT host, name FROM snmp_devices",
        "SELECT flow_ip, name FROM snmp_devices",
        "SELECT host, name FROM mikrotik_devices",
    ] {
        let mut query = conn.prepare(sql)?;
        let mut rows = query.query([])?;
        while let Some(row) = rows.next()? {
            let host: Option<String> = row.get(0)?;
            if let Some(host) = host.filter(|h| !h.is_empty()) {
                let name: Option<String> = row.get(1)?;
                found.insert(host.trim().to_string(), name.unwrap_or_default());
            }
        }
    }
    Ok(found)
}

struct Query {
    src: Option<String>,
    severity: Option<i64>,
    words: String,
    since: Option<i64>,
    until: Option<i64>,
    cursor: Option<(String, i64)>,
    limit: usize,
}

fn read(query: Option<&str>) -> Option<Query> {
    let mut args = HashMap::new();
    for (key, value) in form_urlencoded::parse(query.unwrap_or("").as_bytes()) {
        args.entry(key.into_owned())
            .or_insert_with(|| value.into_owned());
    }
    let number = |key: &str| args.get(key).and_then(|v| v.trim().parse::<i64>().ok());
    let text: String = args
        .get("q")
        .map(|q| q.chars().take(200).collect())
        .unwrap_or_default();
    let words = fts(&text);
    // Kata tanpa huruf/angka: Python menjawab kosong; serahkan saja.
    if !text.trim().is_empty() && words.is_empty() {
        return None;
    }
    let cursor = args.get("cursor").and_then(|c| {
        let (day, id) = c.split_once(':')?;
        (day.len() == 10 && !id.is_empty() && id.len() <= 15)
            .then(|| id.parse().ok())
            .flatten()
            .map(|id| (day.to_string(), id))
    });
    Some(Query {
        src: args.get("src").filter(|s| !s.is_empty()).cloned(),
        severity: number("severity").filter(|s| (0..8).contains(s)),
        words,
        since: number("from"),
        until: number("to"),
        cursor,
        limit: number("limit").unwrap_or(100).clamp(1, 500) as usize,
    })
}

/// Baris dari satu berkas harian, terbaru dulu.
fn day_rows(
    path: &PathBuf,
    day: &str,
    query: &Query,
    before: Option<i64>,
    limit: usize,
) -> Sql<Vec<Map<String, Value>>> {
    let columns = "SELECT l.id,l.ts,l.src,l.host,l.severity,l.topics,l.msg FROM";
    let mut wheres = Vec::new();
    let mut args: Vec<Sqlite> = Vec::new();
    let (mut sql, order) = if query.words.is_empty() {
        (format!("{columns} log l"), "l.id")
    } else {
        wheres.push("log_fts MATCH ?");
        args.push(Sqlite::Text(query.words.clone()));
        let sql = format!("{columns} log_fts f CROSS JOIN log l ON l.id=f.rowid");
        (sql, "f.rowid")
    };
    if let Some(src) = &query.src {
        wheres.push("l.src=?");
        args.push(Sqlite::Text(src.clone()));
    }
    for (condition, value) in [
        ("l.severity<=?", query.severity),
        ("l.ts>=?", query.since),
        ("l.ts<=?", query.until),
        ("l.id<?", before),
    ] {
        if let Some(value) = value {
            wheres.push(condition);
            args.push(Sqlite::Integer(value));
        }
    }
    if !wheres.is_empty() {
        sql += &format!(" WHERE {}", wheres.join(" AND "));
    }
    sql += &format!(" ORDER BY {order} DESC LIMIT {limit}");
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let file = Connection::open_with_flags(path, flags)?;
    file.busy_timeout(Duration::from_secs(5))?;
    file.pragma_update(None, "query_only", true)?;
    let mut statement = file.prepare(&sql)?;
    let mut rows = statement.query(rusqlite::params_from_iter(args))?;
    let mut found = Vec::new();
    while let Some(row) = rows.next()? {
        let mut entry = Map::new();
        entry.insert(
            "key".into(),
            format!("{day}:{}", row.get::<_, i64>(0)?).into(),
        );
        for (i, key) in ["ts", "src", "host", "severity", "topics", "msg"]
            .iter()
            .enumerate()
        {
            entry.insert((*key).into(), plain(row.get(i + 1)?));
        }
        found.push(entry);
    }
    Ok(found)
}

pub fn search(conn: &Connection, cfg: &Config, raw: Option<&str>) -> Sql<Option<Value>> {
    let (Some(query), Some(files)) = (read(raw), files(cfg)) else {
        return Ok(None);
    };
    let since = match query.since.filter(|s| *s != 0).map(day_of) {
        Some(None) => return Ok(None),
        other => other.flatten(),
    };
    let until = match query.until.filter(|s| *s != 0).map(day_of) {
        Some(None) => return Ok(None),
        other => other.flatten(),
    };
    let started = Instant::now();
    let mut rows: Vec<Map<String, Value>> = Vec::new();
    let (mut next, mut partial) = (Value::Null, false);
    for (day, path) in &files {
        let cursor_day = query.cursor.as_ref().map(|c| &c.0);
        if cursor_day.is_some_and(|c| day > c) || until.as_ref().is_some_and(|u| day > u) {
            continue;
        }
        if since.as_ref().is_some_and(|s| day < s) {
            break;
        }
        if started.elapsed() > Duration::from_secs(10) {
            partial = true;
            next = rows.last().map_or(Value::Null, |r| r["key"].clone());
            break;
        }
        let before = query.cursor.as_ref().filter(|c| c.0 == *day).map(|c| c.1);
        // Berkas yang rusak atau baru dibuat/dihapus dilewati.
        if let Ok(found) = day_rows(path, day, &query, before, query.limit - rows.len()) {
            rows.extend(found);
        }
        if rows.len() >= query.limit {
            next = rows.last().map_or(Value::Null, |r| r["key"].clone());
            break;
        }
    }
    let names = names(conn)?;
    for row in &mut rows {
        let text = |key: &str| row.get(key).and_then(Value::as_str).unwrap_or("");
        let name = names
            .get(text("src"))
            .filter(|n| !n.is_empty())
            .map_or_else(|| text("host").to_string(), String::clone);
        row.insert("name".into(), name.into());
    }
    Ok(Some(
        json!({"success": true, "rows": rows, "cursor": next, "partial": partial}),
    ))
}

/// Hapus berkas harian; `keep_days` hari terakhir (UTC) disimpan.
pub fn clear(cfg: &Config, me: &Me, data: &Map<String, Value>) -> Sql<Option<Reply>> {
    let keep = data.get("keep_days").and_then(Value::as_i64);
    let (Some(keep), Some(files)) = (keep.filter(|k| (0..=3650).contains(k)), files(cfg)) else {
        return Ok(None);
    };
    if !me.has("settings_ip_olts") {
        return Ok(None);
    }
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let oldest = match keep {
        0 => None,
        days => day_of(now - (days - 1) * 86400),
    };
    let mut removed = 0;
    for (day, path) in files {
        if oldest.as_ref().is_some_and(|o| day >= *o) {
            continue;
        }
        // WAL dulu, berkas utama terakhir.
        for suffix in ["-wal", "-shm", ""] {
            let mut name = path.clone().into_os_string();
            name.push(suffix);
            if let Err(e) = std::fs::remove_file(name) {
                if e.kind() != std::io::ErrorKind::NotFound {
                    return Ok(admin::status(
                        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
                        json!({"success": false, "message": format!("Gagal menghapus log: {e}")}),
                    ));
                }
            }
        }
        removed += 1;
    }
    Ok(admin::saved(
        json!({"success": true, "removed": removed}),
        Note {
            action: "syslog_clear",
            category: "settings",
            detail: format!("{removed} hari dihapus, disimpan {keep} hari terakhir"),
            target: "log router".into(),
        },
    ))
}
