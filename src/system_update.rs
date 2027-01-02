//! Cek versi baru di GitHub (routes_system.py: system_update_check). Memasang
//! update tetap dikerjakan Python.

use crate::admin::{self, Me, Reply};
use rusqlite::Result as Sql;
use serde_json::{json, Value};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const VPS_PATH: &str = "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:/snap/bin:";

struct Output {
    ok: bool,
    out: String,
    err: String,
}

/// None = git tidak bisa dijalankan atau timeout (Python yang menjawab).
fn git(dir: &Path, args: &[&str], limit: u64) -> Option<Output> {
    let path = format!("{VPS_PATH}{}", std::env::var("PATH").unwrap_or_default());
    let mut child = Command::new("git")
        .args(args)
        .current_dir(dir)
        .env("PATH", path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    let deadline = Instant::now() + Duration::from_secs(limit);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            // Keluaran git di sini kecil, jauh di bawah kapasitas pipa.
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let done = child.wait_with_output().ok()?;
    Some(Output {
        ok: done.status.success(),
        out: String::from_utf8_lossy(&done.stdout).trim().to_string(),
        err: String::from_utf8_lossy(&done.stderr).into_owned(),
    })
}

fn report(dir: &Path) -> Option<Value> {
    let fetch = git(dir, &["fetch", "origin", "main"], 30)?;
    if !fetch.ok {
        let head: String = fetch.err.chars().take(200).collect();
        return Some(json!({"success": false, "message": format!("Git fetch failed: {head}")}));
    }
    let local = git(dir, &["rev-parse", "HEAD"], 10)?.out;
    let remote = git(dir, &["rev-parse", "origin/main"], 10)?.out;
    let commits: Vec<String> = if local == remote {
        Vec::new()
    } else {
        git(
            dir,
            &["log", "--oneline", &format!("{local}..{remote}")],
            10,
        )?
        .out
        .split('\n')
        .filter(|line| !line.is_empty())
        .take(20)
        .map(String::from)
        .collect()
    };
    let branch = git(dir, &["rev-parse", "--abbrev-ref", "HEAD"], 10)?.out;
    let short = |sha: &str| sha.chars().take(8).collect::<String>();
    Some(
        json!({"success": true, "up_to_date": local == remote, "local_sha": short(&local),
        "remote_sha": short(&remote), "branch": branch, "commits": commits}),
    )
}

pub fn check(dir: &Path, me: &Me) -> Sql<Option<Reply>> {
    if !me.super_admin {
        return Ok(None);
    }
    Ok(report(dir).and_then(admin::ok))
}
