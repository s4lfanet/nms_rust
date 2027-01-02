//! Cloudflare Tunnel (routes_cloudflare.py). Perintah sistem dan pesannya
//! ditiru dari Python; izin sudo diatur di server, bukan oleh aplikasi.

use crate::admin::{self, Me, Note, Reply};
use axum::http::StatusCode;
use rusqlite::{params, Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const LOCAL: &str = "/usr/local/bin/cloudflared";
const SYSTEM: &str = "/usr/bin/cloudflared";

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum CfOp {
    Status,
    Logs,
    Install,
    Configure,
    Start,
    Stop,
}

pub fn route(method: &str, path: &str) -> Option<CfOp> {
    Some(match (method, path.strip_prefix("/api/cloudflare/")?) {
        ("GET", "status") => CfOp::Status,
        ("GET", "logs") => CfOp::Logs,
        ("POST", "install") => CfOp::Install,
        ("POST", "configure") => CfOp::Configure,
        ("POST", "start") => CfOp::Start,
        ("POST", "stop") => CfOp::Stop,
        _ => return None,
    })
}

struct Output {
    ok: bool,
    out: String,
    err: String,
}

enum Failed {
    Missing,
    Timeout,
}

fn run_command(program: &str, args: &[&str], limit: u64) -> Result<Output, Failed> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| Failed::Missing)?;
    // Pipa dikuras di thread lain agar keluaran besar tidak menggantung proses.
    fn drain(pipe: Option<impl Read + Send + 'static>) -> std::thread::JoinHandle<String> {
        std::thread::spawn(move || {
            let mut text = Vec::new();
            if let Some(mut pipe) = pipe {
                let _ = pipe.read_to_end(&mut text);
            }
            String::from_utf8_lossy(&text).into_owned()
        })
    }
    let out = drain(child.stdout.take());
    let err = drain(child.stderr.take());
    let deadline = Instant::now() + Duration::from_secs(limit);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Failed::Timeout);
            }
        }
    };
    Ok(Output {
        ok: status.success(),
        out: out.join().unwrap_or_default(),
        err: err.join().unwrap_or_default(),
    })
}

fn shell(script: &str, limit: u64) -> Result<Output, Failed> {
    run_command("/bin/bash", &["-c", script], limit)
}

fn first_line(text: &str) -> &str {
    text.trim().split('\n').next().unwrap_or("")
}

fn cut(text: &str, limit: usize) -> String {
    text.chars().take(limit).collect()
}

/// Nilai SystemConfig `cf_<key>`: "" bila barisnya belum ada, null bila kosong.
fn config(conn: &Connection, key: &str) -> Sql<Value> {
    let found: Option<Option<String>> = conn
        .query_row(
            "SELECT value FROM system_config WHERE key = ?1 LIMIT 1",
            [format!("cf_{key}")],
            |r| r.get(0),
        )
        .optional()?;
    Ok(match found {
        None => json!(""),
        Some(value) => json!(value),
    })
}

fn store(conn: &Connection, key: &str, value: &str) -> Sql<()> {
    let key = format!("cf_{key}");
    let changed = conn.execute(
        "UPDATE system_config SET value = ?2 WHERE key = ?1",
        params![key, value],
    )?;
    if changed == 0 {
        conn.execute(
            "INSERT INTO system_config (key, value) VALUES (?1, ?2)",
            params![key, value],
        )?;
    }
    Ok(())
}

fn status(conn: &Connection) -> Sql<Option<Reply>> {
    let (mut installed, mut version) = (false, String::new());
    // Sama seperti Python: /usr/bin hanya dicoba bila yang di /usr/local/bin
    // ada tetapi gagal dijalankan.
    let found = match run_command(LOCAL, &["version"], 5) {
        Ok(first) if first.ok => Some(first),
        Ok(_) => run_command(SYSTEM, &["version"], 5).ok().filter(|o| o.ok),
        Err(_) => None,
    };
    if let Some(output) = found {
        installed = true;
        version = first_line(&output.out).to_string();
    }
    let running = shell("/usr/bin/sudo systemctl is-active cloudflared", 5)
        .is_ok_and(|o| o.out.trim() == "active");
    let (id, name, domain) = (
        config(conn, "tunnel_id")?,
        config(conn, "tunnel_name")?,
        config(conn, "domain")?,
    );
    let set = |v: &Value| v.as_str().is_some_and(|s| !s.is_empty());
    let configured = set(&id) && set(&domain);
    Ok(admin::ok(
        json!({"success": true, "installed": installed, "version": version,
        "tunnel_running": running, "tunnel_id": id, "tunnel_name": name, "domain": domain,
        "configured": configured}),
    ))
}

fn server_error(message: String) -> Option<Reply> {
    admin::status(
        StatusCode::INTERNAL_SERVER_ERROR,
        json!({"success": false, "message": message}),
    )
}

fn install() -> Option<Reply> {
    let executable = |path: &&str| {
        std::fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
    };
    let timeout = || server_error("Install timed out — download took too long. Try again.".into());
    if let Some(path) = [LOCAL, SYSTEM].into_iter().find(executable) {
        return match run_command(path, &["version"], 5) {
            Ok(o) => admin::ok(
                json!({"success": true, "message": "cloudflared already installed",
                "version": if o.ok { first_line(&o.out) } else { "" }}),
            ),
            Err(Failed::Timeout) => timeout(),
            Err(Failed::Missing) => {
                server_error("Install failed: cloudflared tidak bisa dijalankan".into())
            }
        };
    }
    let script = "curl -L --output /tmp/cloudflared.deb https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-amd64.deb && \
                  /usr/bin/sudo dpkg -i /tmp/cloudflared.deb && rm -f /tmp/cloudflared.deb";
    let done = match shell(script, 120) {
        Ok(done) => done,
        Err(Failed::Timeout) => return timeout(),
        Err(Failed::Missing) => return server_error("Install failed: /bin/bash tidak ada".into()),
    };
    if !done.ok {
        let head = if done.err.is_empty() {
            cut(&done.out, 200)
        } else {
            cut(&done.err, 200)
        };
        return server_error(format!("Install failed: {head}"));
    }
    match run_command(SYSTEM, &["version"], 5) {
        Ok(o) if o.ok => admin::ok(json!({"success": true,
            "message": "cloudflared installed successfully", "version": first_line(&o.out)})),
        Ok(_) => admin::ok(json!({"success": false,
            "message": "Installation completed but version check failed"})),
        Err(Failed::Timeout) => timeout(),
        Err(Failed::Missing) => server_error("Install failed: cloudflared tidak ditemukan".into()),
    }
}

/// Berkas sementara 0600 bernama acak (NamedTemporaryFile).
fn temp_unit(content: &str) -> std::io::Result<String> {
    let mut seed = [0u8; 8];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut seed)?;
    let path = format!("/tmp/tmp{:016x}.service", u64::from_le_bytes(seed));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    file.write_all(content.as_bytes())?;
    Ok(path)
}

fn configure(conn: &Connection, data: &Map<String, Value>) -> Sql<Option<Reply>> {
    // None = bukan teks (Python yang menjawab).
    let text = |key: &str| match data.get(key) {
        None => Some(""),
        Some(value) => value.as_str().map(str::trim),
    };
    let (Some(token), Some(domain), Some(name)) =
        (text("tunnel_token"), text("domain"), text("tunnel_name"))
    else {
        return Ok(None);
    };
    let name = if name.is_empty() {
        "salfanet-nms"
    } else {
        name
    };
    let required = |message: &str| {
        Ok(admin::status(
            StatusCode::BAD_REQUEST,
            json!({"success": false, "message": message}),
        ))
    };
    if token.is_empty() {
        return required("Tunnel token is required");
    }
    if domain.is_empty() {
        return required("Domain is required");
    }
    store(conn, "tunnel_token", token)?;
    store(conn, "domain", domain)?;
    store(conn, "tunnel_name", name)?;
    let unit = format!(
        "[Unit]
Description=Cloudflare Tunnel for Salfanet NMS
After=network.target

[Service]
ExecStart=/usr/bin/cloudflared tunnel --no-autoupdate run --token {token}
Restart=on-failure
RestartSec=5
User=root

[Install]
WantedBy=multi-user.target
"
    );
    let failed = |why: &str| {
        Ok(server_error(format!(
            "Configuration failed: {}",
            cut(why, 200)
        )))
    };
    let temp = match temp_unit(&unit) {
        Ok(temp) => temp,
        Err(e) => return failed(&e.to_string()),
    };
    let steps = [
        (
            format!("/usr/bin/sudo mv {temp} /etc/systemd/system/cloudflared.service && /usr/bin/sudo chmod 644 /etc/systemd/system/cloudflared.service"),
            10,
        ),
        ("/usr/bin/sudo systemctl daemon-reload".to_string(), 10),
        ("/usr/bin/sudo systemctl enable cloudflared".to_string(), 10),
    ];
    for (script, limit) in steps {
        if shell(&script, limit).is_err() {
            return failed("perintah sistem timeout");
        }
    }
    let Ok(start) = shell("/usr/bin/sudo systemctl start cloudflared", 15) else {
        return failed("perintah sistem timeout");
    };
    if !start.ok {
        return Ok(server_error(format!(
            "Tunnel service failed to start: {}",
            cut(&start.err, 200)
        )));
    }
    Ok(admin::saved(
        json!({"success": true, "message": format!("Tunnel configured and started for {domain}"),
            "domain": domain, "tunnel_name": name}),
        Note {
            action: "cf_tunnel_configure",
            category: "system",
            target: String::new(),
            detail: format!("Tunnel configured for domain {domain}"),
        },
    ))
}

/// Seperti Python, kode keluar systemctl tidak diperiksa.
fn service(verb: &str, action: &'static str, message: &str) -> Option<Reply> {
    match shell(&format!("/usr/bin/sudo systemctl {verb} cloudflared"), 15) {
        Ok(_) => admin::saved(
            json!({"success": true, "message": message}),
            Note {
                action,
                category: "system",
                target: String::new(),
                detail: String::new(),
            },
        ),
        Err(_) => server_error("perintah sistem timeout".into()),
    }
}

pub fn run(conn: &Connection, me: &Me, op: CfOp, data: &Map<String, Value>) -> Sql<Option<Reply>> {
    if !me.super_admin {
        return Ok(None);
    }
    match op {
        CfOp::Status => status(conn),
        CfOp::Logs => Ok(
            match shell(
                "/usr/bin/sudo journalctl -u cloudflared --no-pager -n 50",
                10,
            ) {
                Ok(o) => admin::ok(json!({"success": true, "logs": o.out})),
                Err(_) => None,
            },
        ),
        CfOp::Install => Ok(install()),
        CfOp::Configure => configure(conn, data),
        CfOp::Start => Ok(service("start", "cf_tunnel_start", "Tunnel started")),
        CfOp::Stop => Ok(service("stop", "cf_tunnel_stop", "Tunnel stopped")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes() {
        assert_eq!(route("GET", "/api/cloudflare/status"), Some(CfOp::Status));
        assert_eq!(route("POST", "/api/cloudflare/stop"), Some(CfOp::Stop));
        assert_eq!(route("GET", "/api/cloudflare/stop"), None);
    }

    #[test]
    fn command_output() {
        let done = shell("echo satu; echo dua >&2", 5).ok().unwrap();
        assert!(done.ok && done.out == "satu\n" && done.err == "dua\n");
        assert!(matches!(shell("sleep 3", 1), Err(Failed::Timeout)));
    }
}
