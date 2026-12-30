//! Tes koneksi OLT (SNMP, Telnet, web). Hanya jalur yang berhasil (atau
//! jawaban HTTP) yang dijawab Rust; kegagalan lain → `None` (Python).

use crate::{
    admin::{self, Me, Reply},
    config::Config,
    olt, snmp_get,
    telnet::Telnet,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use rusqlite::{params, Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

struct Saved {
    ip: String,
    community: String,
    snmp_port: i64,
    telnet_port: i64,
    web_port: i64,
    ssh: bool,
    user: String,
    password: String,
}

impl Saved {
    fn new_olt() -> Self {
        Self {
            ip: String::new(),
            community: "public".into(),
            snmp_port: 161,
            telnet_port: 23,
            web_port: 80,
            ssh: false,
            user: String::new(),
            password: String::new(),
        }
    }

    fn load(conn: &Connection, cfg: &Config, id: i64) -> Sql<Option<Self>> {
        conn.query_row(
            "SELECT ip_address, snmp_community, snmp_port, telnet_port, web_port,
                    ssh_enabled, cli_username, cli_password FROM olts WHERE id = ?1",
            [id],
            |r| {
                let text = |i| {
                    Ok::<_, rusqlite::Error>(r.get::<_, Option<String>>(i)?.unwrap_or_default())
                };
                let port = |i, fallback| {
                    Ok::<i64, rusqlite::Error>(
                        r.get::<_, Option<i64>>(i)?
                            .filter(|p| *p != 0)
                            .unwrap_or(fallback),
                    )
                };
                let community = olt::decrypt(cfg, &text(1)?);
                Ok(Self {
                    ip: text(0)?,
                    community: if community.is_empty() {
                        "public".into()
                    } else {
                        community
                    },
                    snmp_port: r.get::<_, Option<i64>>(2)?.unwrap_or(161),
                    telnet_port: port(3, 23)?,
                    web_port: port(4, 80)?,
                    ssh: r.get::<_, Option<bool>>(5)?.unwrap_or(false),
                    user: text(6)?,
                    password: olt::decrypt(cfg, &text(7)?),
                })
            },
        )
        .optional()
    }
}

fn text(data: &Map<String, Value>, key: &str, fallback: &str) -> Option<String> {
    match data.get(key) {
        None => Some(fallback.into()),
        Some(Value::String(s)) => Some(s.clone()),
        Some(_) => None,
    }
}

fn port(data: &Map<String, Value>, key: &str, fallback: i64) -> Option<u16> {
    let number = match data.get(key) {
        None => fallback,
        Some(Value::String(s)) => s.trim().parse().ok()?,
        Some(value) => value.as_i64()?,
    };
    u16::try_from(number).ok()
}

/// Kode status `GET /` dengan Basic Auth. Pengalihan atau galat → `None`.
fn web_status(host: &str, port: u16, user: &str, password: &str) -> Option<u16> {
    let wait = Duration::from_secs(10);
    let address = (host, port).to_socket_addrs().ok()?.next()?;
    let mut stream = TcpStream::connect_timeout(&address, wait).ok()?;
    stream.set_read_timeout(Some(wait)).ok()?;
    stream.set_write_timeout(Some(wait)).ok()?;
    let credential = STANDARD.encode(format!("{user}:{password}"));
    let request = format!(
        "GET / HTTP/1.1\r\nHost: {host}:{port}\r\nAuthorization: Basic {credential}\r\n\
         User-Agent: Mozilla/5.0\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).ok()?;
    let mut line = String::new();
    BufReader::new(std::io::Read::take(stream, 1024))
        .read_line(&mut line)
        .ok()?;
    let mut parts = line.split_whitespace();
    if !parts.next()?.starts_with("HTTP/") {
        return None;
    }
    let code: u16 = parts.next()?.parse().ok()?;
    (!(300..400).contains(&code)).then_some(code)
}

fn result(ok: impl Into<Value>, message: impl Into<String>) -> Value {
    json!({"ok": ok.into(), "message": message.into()})
}

pub fn run(
    conn: &Connection,
    cfg: &Config,
    me: &Me,
    id: Option<i64>,
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    if !me.has("settings_ip_olts") {
        return Ok(None);
    }
    // Host, community, dsb. tidak boleh menyisipkan baris baru.
    if data
        .values()
        .any(|v| v.as_str().is_some_and(|s| s.contains(['\r', '\n'])))
    {
        return Ok(None);
    }
    let saved = match id {
        Some(id) => match Saved::load(conn, cfg, id)? {
            Some(saved) => saved,
            None => return Ok(None),
        },
        None => Saved::new_olt(),
    };
    let Some(results) = check(cfg, &saved, data) else {
        return Ok(None);
    };
    let (body, firmware, cli_status) = results;
    if let Some(id) = id {
        conn.execute(
            "UPDATE olts SET firmware_version = ?1, snmp_status = 'connected', telnet_status = ?2,
                    is_online = 1, connection_status = 'connected' WHERE id = ?3",
            params![firmware, cli_status, id],
        )?;
    }
    Ok(admin::ok(json!({"success": true, "results": body})))
}

fn check(
    cfg: &Config,
    saved: &Saved,
    data: &Map<String, Value>,
) -> Option<(Value, String, &'static str)> {
    let ip = text(data, "ip_address", &saved.ip)?;
    if ip.is_empty() {
        return None;
    }
    let community = text(data, "snmp_community", &saved.community)?;
    let snmp_port = port(data, "snmp_port", saved.snmp_port)?;
    let user = text(data, "cli_username", &saved.user)?;
    let mut password = text(data, "cli_password", &saved.password)?;
    if password.starts_with("***") {
        password.clone_from(&saved.password);
    }
    let ssh = match data.get("ssh_enabled") {
        None => saved.ssh,
        Some(value) => value.as_bool()?,
    };
    let telnet_port = port(data, "telnet_port", saved.telnet_port)?;
    let web_port = port(data, "web_port", saved.web_port)?;
    let with_cli = !user.is_empty() && !password.is_empty();
    // Cek syarat CLI dulu agar tidak menunggu SNMP lalu tetap ke Python.
    if with_cli && (ssh || !cfg.telnet) {
        return None;
    }

    const SYS_DESCR: &str = "1.3.6.1.2.1.1.1.0";
    let description = snmp_get::string(&ip, snmp_port, &community, SYS_DESCR)?;
    let description = description.trim();
    if description.is_empty() {
        return None;
    }
    let short: String = description.chars().take(60).collect();
    let firmware = regex::Regex::new(r"Version\s+([\w.]+)")
        .ok()?
        .captures(description)
        .map_or_else(
            || description.chars().take(30).collect(),
            |m| m[1].to_string(),
        );

    let (cli, cli_status, web) = if with_cli {
        let mut tn = Telnet::login(&ip, telnet_port, &user, &password)?;
        let _ = tn.write("exit");
        let web = match web_status(&ip, web_port, &user, &password)? {
            200 => result(true, "Connected (HTTP 200)"),
            401 => result(false, "Auth failed (401)"),
            code => result(false, format!("HTTP {code}")),
        };
        (result(true, "Telnet Connected"), "connected", web)
    } else {
        // Tes OLT baru tanpa kredensial: web tidak diuji.
        let web = result(false, "");
        (
            result(Value::Null, "Not configured (SNMP-only)"),
            "not_configured",
            web,
        )
    };
    let body = json!({
        "snmp": result(true, format!("Connected - {short}")),
        "telnet": cli,
        "web": web,
    });
    Some((body, firmware, cli_status))
}
