//! Pemantau PPPoE (link_state_poller.py): sesi aktif tiap MikroTik, kesehatan
//! router, ping klien, dan status jalur tiap ONU. Log keamanan router tetap
//! dibaca Python.

use super::{dd::setting, net, routeros};
use crate::{config::Config, db, olt};
use rusqlite::{params, Connection, OptionalExtension, Result as Sql, TransactionBehavior};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::Path;
use std::process::Command;
use std::time::Duration;
use time::OffsetDateTime;

type Row = HashMap<String, String>;

const VPS_PING_WORKERS: usize = 64;
const VPS_PING_MAX: usize = 3000;

/// Ingatan antar siklus: giliran ping tiap router.
#[derive(Default)]
pub struct State {
    cursor: HashMap<i64, usize>,
}

#[derive(Clone, Copy)]
struct Echo {
    sent: i64,
    received: i64,
    /// Keluaran ping memuat ringkasan paket (perintahnya benar-benar jalan).
    complete: bool,
    loss: f64,
    rtt: Option<f64>,
}

struct Device {
    id: i64,
    router: routeros::Router,
    ping_enabled: bool,
    batch: usize,
    vps: bool,
}

struct Onu {
    id: i64,
    pppoe: String,
    name: String,
    serial: String,
}

fn now() -> String {
    db::timestamps(OffsetDateTime::now_utc()).0
}

fn short(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

pub(crate) fn name_is_usable(name: &str) -> bool {
    const BAD: [&str; 7] = ["", "na", "n/a", "none", "-", "onu", "unknown"];
    !name.is_empty() && !BAD.contains(&name.trim().to_lowercase().as_str())
}

/// Identitas untuk memutuskan 'no_session' atau 'unknown'.
fn identity(onu: &Onu) -> Option<&str> {
    if !onu.pppoe.is_empty() {
        return Some(&onu.pppoe);
    }
    let name = onu.name.trim();
    (name_is_usable(name) && name.contains('@')).then_some(name)
}

/// 12 heksa huruf besar, kosong bila bukan MAC.
pub(crate) fn mac(value: &str) -> String {
    let hex: String = value
        .chars()
        .filter(char::is_ascii_hexdigit)
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if hex.len() == 12 {
        hex
    } else {
        String::new()
    }
}

/// "user@rw03-1" → "user@rw03" (akhiran sesi ganda RouterOS).
fn base_name(name: &str) -> Option<&str> {
    let (base, digits) = name.rsplit_once('-')?;
    (!digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit())).then_some(base)
}

/// "1w2d03:04:05" / "2d3h4m5s" → detik.
fn uptime_seconds(value: &str) -> Option<u64> {
    let value = value.trim();
    if value.is_empty() {
        return None;
    }
    let units = regex::Regex::new(r"([0-9]+)([wdhms])").ok()?;
    let clock = regex::Regex::new(r"([0-9]+):([0-9]+):([0-9]+)").ok()?;
    let number = |text: &str| text.parse::<u64>().unwrap_or(0).min(1 << 32);
    let mut total = 0;
    for c in units.captures_iter(value) {
        let scale = match &c[2] {
            "w" => 604_800,
            "d" => 86_400,
            "h" => 3600,
            "m" => 60,
            _ => 1,
        };
        total += number(&c[1]) * scale;
    }
    let rest = units.replace_all(value, "");
    if let Some(c) = clock.captures(&rest) {
        total += number(&c[1]) * 3600 + number(&c[2]) * 60 + number(&c[3]);
    } else if !units.is_match(value) {
        return None;
    }
    Some(total)
}

/// Keluaran /usr/bin/ping.
fn parse_ping(output: &str, count: i64) -> Echo {
    let (mut sent, mut received, mut rtt, mut complete) = (count, 0, None, false);
    let totals =
        regex::Regex::new(r"([0-9]+) packets transmitted, ([0-9]+)(?:\+[0-9]+ errors)? received");
    if let Some(c) = totals.ok().and_then(|r| r.captures(output)) {
        complete = true;
        sent = c[1].parse().unwrap_or(sent);
        received = c[2].parse().unwrap_or(0);
    }
    let average = regex::Regex::new(r"min/avg/max[^=]*=\s*[0-9.]+/([0-9.]+)/");
    if let Some(c) = average.ok().and_then(|r| r.captures(output)) {
        rtt = c[1].parse().ok();
    }
    let loss = if sent != 0 {
        ((1.0 - received as f64 / sent as f64) * 1000.0).round() / 10.0
    } else {
        100.0
    };
    Echo {
        sent,
        received,
        complete,
        loss,
        rtt,
    }
}

/// Ping dari server NMS. Alamat datang dari router, jadi hanya IP yang diterima.
fn ping_from_vps(address: &str, count: i64, wait: i64) -> Option<Echo> {
    let ip: std::net::IpAddr = address.parse().ok()?;
    let out = Command::new("/usr/bin/ping")
        .args(["-c", &count.to_string(), "-W", &wait.to_string(), "-n"])
        .arg(ip.to_string())
        .output()
        .ok()?;
    Some(parse_ping(&String::from_utf8_lossy(&out.stdout), count))
}

fn classify(fails: i64, ping: Echo, slow_rtt: i64, threshold: i64) -> (&'static str, i64) {
    if ping.loss >= 100.0 {
        let fails = fails + 1;
        return (if fails >= threshold { "down" } else { "slow" }, fails);
    }
    if ping.loss > 0.0 || ping.rtt.is_some_and(|r| r > slow_rtt as f64) {
        return ("slow", 0);
    }
    ("ok", 0)
}

fn devices(conn: &Connection, cfg: &Config) -> Sql<Vec<Device>> {
    conn.prepare(
        "SELECT id, host, api_mode, api_port, api_ssl, api_user, api_password, ping_enabled,
                ping_batch, ping_source
         FROM mikrotik_devices WHERE enabled = 1 ORDER BY id",
    )?
    .query_map([], |r| {
        let text = |i| Ok::<_, rusqlite::Error>(r.get::<_, Option<String>>(i)?.unwrap_or_default());
        let mode = Some(text(2)?)
            .filter(|m| !m.is_empty())
            .unwrap_or_else(|| "api".into())
            .to_lowercase();
        let ssl = r.get::<_, Option<bool>>(4)?.unwrap_or(false);
        let default = match (mode.as_str(), ssl) {
            ("api", _) => 8728,
            (_, true) => 443,
            _ => 80,
        };
        Ok(Device {
            id: r.get(0)?,
            router: routeros::Router {
                host: r.get(1)?,
                mode,
                port: r
                    .get::<_, Option<i64>>(3)?
                    .and_then(|p| u16::try_from(p).ok())
                    .filter(|p| *p != 0)
                    .unwrap_or(default),
                ssl,
                user: text(5)?,
                password: olt::decrypt(cfg, &text(6)?),
            },
            ping_enabled: r.get::<_, Option<bool>>(7)?.unwrap_or(false),
            batch: r
                .get::<_, Option<i64>>(8)?
                .filter(|b| *b != 0)
                .unwrap_or(25)
                .max(1)
                .unsigned_abs() as usize,
            vps: text(9)? == "vps",
        })
    })?
    .collect()
}

fn onus(conn: &Connection) -> Sql<Vec<Onu>> {
    conn.prepare(
        "SELECT id, coalesce(pppoe, ''), coalesce(name, ''), coalesce(serial_number, '')
         FROM onus ORDER BY id",
    )?
    .query_map([], |r| {
        Ok(Onu {
            id: r.get(0)?,
            pppoe: r.get(1)?,
            name: r.get(2)?,
            serial: r.get(3)?,
        })
    })?
    .collect()
}

/// Kolom kesehatan router; gagal membaca tidak menggagalkan siklus.
struct Health {
    cpu: Option<i64>,
    memory: Option<f64>,
    uptime: String,
    version: String,
    board: String,
    temperature: Option<f64>,
}

fn number(value: Option<&String>) -> Option<f64> {
    let text = value?.trim().trim_end_matches(['%', 'C']).trim();
    text.parse().ok().filter(|v: &f64| v.is_finite())
}

fn health(client: &mut routeros::Client) -> Option<Health> {
    let resource = client
        .print("system/resource")
        .ok()?
        .into_iter()
        .next()
        .unwrap_or_default();
    let text = |key: &str, max| short(resource.get(key).map_or("", String::as_str), max);
    let free = number(resource.get("free-memory"));
    let total = number(resource.get("total-memory"));
    // RouterOS v7 membalas baris {name, value}; v6 satu baris berisi semua kolom.
    let mut sensors = Row::new();
    for row in client.print("system/health").unwrap_or_default() {
        match (row.get("name"), row.get("value")) {
            (Some(k), Some(v)) => {
                sensors.insert(k.clone(), v.clone());
            }
            _ => sensors.extend(row.into_iter().filter(|(k, _)| !k.starts_with('.'))),
        }
    }
    Some(Health {
        cpu: number(resource.get("cpu-load")).map(|c| c as i64),
        memory: match (free, total) {
            (Some(f), Some(t)) if t != 0.0 => Some(((1.0 - f / t) * 1000.0).round() / 10.0),
            _ => None,
        },
        uptime: text("uptime", 40),
        version: text("version", 60),
        board: text("board-name", 60),
        temperature: [
            "cpu-temperature",
            "temperature",
            "board-temperature1",
            "sfp-temperature",
        ]
        .iter()
        .find_map(|k| number(sensors.get(*k))),
    })
}

fn failed(conn: &Connection, device: i64, error: &str, at: &str) -> Sql<()> {
    conn.execute(
        "UPDATE mikrotik_devices SET last_ok = 0, last_error = ?2, last_polled_at = ?3 WHERE id = ?1",
        params![device, short(error, 300), at],
    )?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn event(
    conn: &Connection,
    onu: i64,
    device: Option<i64>,
    kind: &str,
    link: &Link,
    ip: &str,
    caller: &str,
    previous: &str,
    at: &str,
) -> Sql<()> {
    conn.execute(
        "INSERT INTO pppoe_session_events
         (onu_id, mikrotik_id, pppoe_user, event, ip, caller_id, prev_uptime, at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        params![onu, device, link.user, kind, ip, caller, previous, at],
    )?;
    Ok(())
}

/// Satu baris onu_link_states.
#[derive(Default)]
struct Link {
    onu: i64,
    device: Option<i64>,
    user: String,
    ip: String,
    up: bool,
    uptime: String,
    caller: String,
    rtt: Option<f64>,
    loss: Option<f64>,
    fails: i64,
    state: String,
    checked: Option<String>,
    pinged: Option<String>,
}

const LINK_COLUMNS: &str = "onu_id, mikrotik_id, pppoe_user, pppoe_ip, session_up, session_uptime,
    caller_id, rtt_ms, loss_pct, fail_count, link_state, checked_at, ping_checked_at";

fn read_link(r: &rusqlite::Row) -> Sql<Link> {
    let text = |i| Ok::<_, rusqlite::Error>(r.get::<_, Option<String>>(i)?.unwrap_or_default());
    Ok(Link {
        onu: r.get(0)?,
        device: r.get(1)?,
        user: text(2)?,
        ip: text(3)?,
        up: r.get::<_, Option<bool>>(4)?.unwrap_or(false),
        uptime: text(5)?,
        caller: text(6)?,
        rtt: r.get(7)?,
        loss: r.get(8)?,
        fails: r.get::<_, Option<i64>>(9)?.unwrap_or(0),
        state: text(10)?,
        checked: r.get(11)?,
        pinged: r.get(12)?,
    })
}

fn find_link(conn: &Connection, onu: i64) -> Sql<Option<Link>> {
    conn.query_row(
        &format!("SELECT {LINK_COLUMNS} FROM onu_link_states WHERE onu_id = ?1"),
        [onu],
        read_link,
    )
    .optional()
}

fn save(conn: &Connection, link: &Link, exists: bool) -> Sql<()> {
    let sql = if exists {
        "UPDATE onu_link_states SET mikrotik_id = ?2, pppoe_user = ?3, pppoe_ip = ?4,
         session_up = ?5, session_uptime = ?6, caller_id = ?7, rtt_ms = ?8, loss_pct = ?9,
         fail_count = ?10, link_state = ?11, checked_at = ?12, ping_checked_at = ?13
         WHERE onu_id = ?1"
            .to_string()
    } else {
        format!(
            "INSERT INTO onu_link_states ({LINK_COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)"
        )
    };
    conn.execute(
        &sql,
        params![
            link.onu,
            link.device,
            link.user,
            link.ip,
            link.up,
            link.uptime,
            link.caller,
            link.rtt,
            link.loss,
            link.fails,
            link.state,
            link.checked,
            link.pinged,
        ],
    )?;
    Ok(())
}

/// Sesi hilang: hanya kolom status yang diubah, sisanya dibiarkan (seperti Python).
fn set_state(conn: &Connection, link: &Link) -> Sql<()> {
    conn.execute(
        "UPDATE onu_link_states SET link_state = ?2, session_up = ?3, checked_at = ?4,
         fail_count = CASE WHEN ?2 = 'no_session' THEN 0 ELSE fail_count END WHERE onu_id = ?1",
        params![link.onu, link.state, link.up, link.checked],
    )?;
    Ok(())
}

/// Kirim perubahan ke peta yang sedang terbuka. Gagal tidak masalah.
fn broadcast(cfg: &Config, changed: &[Link]) {
    let Some(key) = cfg.internal_key.as_deref() else {
        return;
    };
    let timeout = Duration::from_secs(2);
    let (host, port) = match cfg.ws.rsplit_once(':') {
        Some((h, p)) => (h, p.parse().unwrap_or(8765)),
        None => (cfg.ws.as_str(), 8765),
    };
    for link in changed {
        let iso = link.checked.as_ref().map(|c| c.replacen(' ', "T", 1));
        let body = json!({"channel": "dashboard", "event": "onu_link_state", "data": {
            "onu_id": link.onu, "link_state": link.state, "pppoe_ip": link.ip,
            "rtt_ms": link.rtt, "loss_pct": link.loss, "checked_at": iso,
        }})
        .to_string();
        let sent = net::connect(host, port, timeout).and_then(|mut stream| {
            write!(
                stream,
                "POST /broadcast HTTP/1.1\r\nHost: {host}\r\nX-Internal-Key: {key}\r\n\
                 Content-Type: application/json\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{body}",
                body.len()
            )?;
            // Tunggu jawaban supaya permintaan tidak terputus di tengah jalan.
            std::io::Read::read_to_end(&mut std::io::Read::take(&mut stream, 8192), &mut Vec::new())
        });
        // Server WebSocket mati: sisanya tidak perlu dicoba.
        if sent.is_err() {
            break;
        }
    }
}

fn echo_json(ping: Echo) -> Value {
    json!({"sent": ping.sent, "received": ping.received,
           "loss_pct": ping.loss, "avg_rtt_ms": ping.rtt})
}

/// Uji ping dari server. None = ping tidak bisa dijalankan (Python).
pub(crate) fn test_from_vps(address: &str) -> Option<(Value, bool)> {
    let ping = ping_from_vps(address, 3, 1).filter(|p| p.complete)?;
    Some((echo_json(ping), ping.received > 0))
}

/// Ping atas permintaan untuk satu ONU. None = serahkan ke Python.
/// Balasan: (sumber, ip, hasil ping).
pub(crate) fn ping_client(
    conn: &Connection,
    cfg: &Config,
    onu: i64,
) -> Sql<Option<(&'static str, String, Value)>> {
    let Some(mut link) = find_link(conn, onu)? else {
        return Ok(None);
    };
    if link.ip.parse::<std::net::IpAddr>().is_err() {
        return Ok(None);
    }
    let router = devices(conn, cfg)?
        .into_iter()
        .find(|d| Some(d.id) == link.device);
    let (source, ping) = match router {
        Some(d) => {
            let ping = routeros::Client::connect(&d.router, Duration::from_secs(15))
                .and_then(|mut client| client.ping(&link.ip, 4));
            let Ok(p) = ping else {
                return Ok(None);
            };
            let echo = Echo {
                sent: p.sent,
                received: p.received,
                complete: true,
                loss: p.loss_pct,
                rtt: p.avg_rtt_ms,
            };
            ("mikrotik", echo)
        }
        None => match ping_from_vps(&link.ip, 3, 2).filter(|p| p.complete) {
            Some(echo) => ("vps", echo),
            None => return Ok(None),
        },
    };
    let setting = |key: &str, default: i64| -> Sql<i64> {
        let found: Option<Option<String>> = conn
            .query_row(
                "SELECT value FROM system_config WHERE key = ?1",
                [key],
                |r| r.get(0),
            )
            .optional()?;
        Ok(found
            .flatten()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(default))
    };
    let slow = setting("link_slow_rtt_ms", 150)?;
    let threshold = setting("link_fail_threshold", 2)?.clamp(1, 10);
    let (state, fails) = classify(link.fails, ping, slow, threshold);
    let changed = state != link.state;
    link.state = state.into();
    link.fails = fails;
    link.rtt = ping.rtt;
    link.loss = Some(ping.loss);
    link.pinged = Some(now());
    // Hanya kolom hasil ping yang ditulis, seperti Python.
    conn.execute(
        "UPDATE onu_link_states SET link_state = ?2, fail_count = ?3, rtt_ms = ?4,
         loss_pct = ?5, ping_checked_at = ?6 WHERE onu_id = ?1",
        params![
            link.onu,
            link.state,
            link.fails,
            link.rtt,
            link.loss,
            link.pinged
        ],
    )?;
    let ip = link.ip.clone();
    if changed {
        broadcast(cfg, std::slice::from_ref(&link));
    }
    Ok(Some((source, ip, echo_json(ping))))
}

struct Plan<'a> {
    onu: i64,
    user: &'a str,
    session: &'a Row,
}

fn field<'a>(row: &'a Row, key: &str) -> &'a str {
    row.get(key).map_or("", String::as_str)
}

/// Satu siklus satu router. None = gagal dibaca.
fn poll_device(
    conn: &mut Connection,
    cfg: &Config,
    state: &mut State,
    device: &Device,
) -> Sql<Option<HashSet<String>>> {
    let at = now();
    let read =
        routeros::Client::connect(&device.router, Duration::from_secs(10)).and_then(|mut c| {
            let sessions = c.print("ppp/active")?;
            Ok((c, sessions))
        });
    let (mut client, sessions) = match read {
        Ok(v) => v,
        Err(e) => {
            failed(conn, device.id, &e.to_string(), &at)?;
            eprintln!("pppoe: MikroTik {} gagal dibaca: {e}", device.router.host);
            return Ok(None);
        }
    };
    let measured = health(&mut client);
    conn.execute(
        "UPDATE mikrotik_devices SET last_ok = 1, last_error = '', last_polled_at = ?2,
         last_ok_at = ?2 WHERE id = ?1",
        params![device.id, at],
    )?;
    if let Some(h) = measured {
        conn.execute(
            "UPDATE mikrotik_devices SET cpu_load = ?2, mem_used_pct = ?3, ros_uptime = ?4,
             ros_version = ?5, board = ?6, temperature = ?7, health_at = ?8 WHERE id = ?1",
            params![
                device.id,
                h.cpu,
                h.memory,
                h.uptime,
                h.version,
                h.board,
                h.temperature,
                now()
            ],
        )?;
    }

    // Nama sesi → baris; urutan mengikuti kemunculan pertama.
    let mut names: Vec<&str> = Vec::new();
    let mut by_session: HashMap<&str, &Row> = HashMap::new();
    for session in &sessions {
        let name = field(session, "name");
        if !name.is_empty() && by_session.insert(name, session).is_none() {
            names.push(name);
        }
    }
    let onus = onus(conn)?;
    let mut by_pppoe: HashMap<&str, Vec<i64>> = HashMap::new();
    let mut by_name: HashMap<&str, Vec<i64>> = HashMap::new();
    let mut by_mac: HashMap<String, Vec<i64>> = HashMap::new();
    for onu in &onus {
        if !onu.pppoe.is_empty() {
            by_pppoe.entry(&onu.pppoe).or_default().push(onu.id);
        }
        if name_is_usable(&onu.name) {
            by_name.entry(&onu.name).or_default().push(onu.id);
        }
        let address = mac(&onu.serial);
        if !address.is_empty() {
            by_mac.entry(address).or_default().push(onu.id);
        }
    }

    // Cocokkan sesi ke ONU: pppoe, lalu nama ONU, lalu MAC (caller-id).
    let mut plans = Vec::new();
    for user in &names {
        let session = by_session[user];
        let targets = [Some(*user), base_name(user)]
            .into_iter()
            .flatten()
            .find_map(|key| by_pppoe.get(key).or_else(|| by_name.get(key)))
            .or_else(|| by_mac.get(&mac(field(session, "caller-id"))));
        for onu in targets.into_iter().flatten() {
            plans.push(Plan {
                onu: *onu,
                user,
                session,
            });
        }
    }

    // Ping dilakukan di luar transaksi.
    let mut pings: HashMap<i64, Option<Echo>> = HashMap::new();
    if device.ping_enabled && !plans.is_empty() && device.vps {
        drop(client);
        let targets: Vec<(i64, &str)> = plans
            .iter()
            .map(|p| (p.onu, field(p.session, "address")))
            .filter(|(_, ip)| !ip.is_empty())
            .take(VPS_PING_MAX)
            .collect();
        for batch in targets.chunks(VPS_PING_WORKERS) {
            std::thread::scope(|scope| {
                let jobs: Vec<_> = batch
                    .iter()
                    .map(|(onu, ip)| (*onu, scope.spawn(move || ping_from_vps(ip, 2, 1))))
                    .collect();
                for (onu, job) in jobs {
                    pings.insert(onu, job.join().unwrap_or(None));
                }
            });
        }
    } else if device.ping_enabled && !plans.is_empty() {
        let total = plans.len();
        let offset = state.cursor.get(&device.id).copied().unwrap_or(0);
        state
            .cursor
            .insert(device.id, (offset + device.batch) % total);
        for i in 0..device.batch.min(total) {
            let plan = &plans[(offset + i) % total];
            let ip = field(plan.session, "address");
            if ip.is_empty() {
                continue;
            }
            let echo = match client.ping(ip, 3) {
                Ok(p) => Some(Echo {
                    sent: p.sent,
                    received: p.received,
                    complete: true,
                    loss: p.loss_pct,
                    rtt: p.avg_rtt_ms,
                }),
                Err(_) => ping_from_vps(ip, 2, 2),
            };
            pings.insert(plan.onu, echo);
        }
    }

    // Terapkan semuanya dalam satu transaksi pendek.
    let slow_rtt = setting(conn, "link_slow_rtt_ms", 150, 0, i64::MAX)?;
    let threshold = setting(conn, "link_fail_threshold", 2, 1, 10)?;
    let mut changed = Vec::new();
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    for plan in &plans {
        let current: Option<(String, String)> = tx
            .query_row(
                "SELECT coalesce(pppoe, ''), coalesce(name, '') FROM onus WHERE id = ?1",
                [plan.onu],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        // ONU dihapus selagi ping berjalan.
        let Some((pppoe, name)) = current else {
            continue;
        };
        if pppoe.is_empty() {
            tx.execute(
                "UPDATE onus SET pppoe = ?2 WHERE id = ?1",
                params![plan.onu, plan.user],
            )?;
        }
        if !name_is_usable(&name) {
            tx.execute(
                "UPDATE onus SET name = ?2 WHERE id = ?1",
                params![plan.onu, plan.user],
            )?;
        }
        let found = find_link(&tx, plan.onu)?;
        let exists = found.is_some();
        let mut link = found.unwrap_or_else(|| Link {
            onu: plan.onu,
            state: "unknown".into(),
            ..Link::default()
        });
        let old = link.state.clone();
        let (ip, caller) = (
            field(plan.session, "address"),
            field(plan.session, "caller-id"),
        );
        let uptime = field(plan.session, "uptime");
        if exists && !link.up && link.checked.is_some() {
            event(
                &tx,
                plan.onu,
                Some(device.id),
                "up",
                &link,
                ip,
                caller,
                "",
                &at,
            )?;
        } else if link.up && link.user == plan.user {
            let before = uptime_seconds(&link.uptime);
            if before
                .zip(uptime_seconds(uptime))
                .is_some_and(|(a, b)| b < a)
            {
                event(
                    &tx,
                    plan.onu,
                    Some(device.id),
                    "reconnect",
                    &link,
                    ip,
                    caller,
                    &link.uptime,
                    &at,
                )?;
            }
        }
        link.device = Some(device.id);
        link.user = plan.user.into();
        link.ip = ip.into();
        link.up = true;
        link.uptime = uptime.into();
        link.caller = caller.into();
        link.checked = Some(at.clone());
        if old == "no_session" {
            link.state = "unknown".into();
        }
        if let Some(echo) = pings.get(&plan.onu) {
            if let Some(echo) = echo {
                let (next, fails) = classify(link.fails, *echo, slow_rtt, threshold);
                link.state = next.into();
                link.fails = fails;
                link.rtt = echo.rtt;
                link.loss = Some(echo.loss);
            }
            link.pinged = Some(at.clone());
        }
        save(&tx, &link, exists)?;
        if link.state != old {
            changed.push(link);
        }
    }

    // Baris milik router ini yang sesinya hilang.
    let bound: Vec<Link> = tx
        .prepare(&format!(
            "SELECT {LINK_COLUMNS} FROM onu_link_states WHERE mikrotik_id = ?1 ORDER BY id"
        ))?
        .query_map([device.id], read_link)?
        .collect::<Sql<_>>()?;
    for mut link in bound {
        if link.user.is_empty()
            || by_session.contains_key(link.user.as_str())
            || link.state == "no_session"
        {
            continue;
        }
        if link.up {
            event(
                &tx,
                link.onu,
                Some(device.id),
                "down",
                &link,
                &link.ip,
                &link.caller,
                &link.uptime,
                &at,
            )?;
        }
        link.state = "no_session".into();
        link.up = false;
        link.fails = 0;
        link.checked = Some(at.clone());
        set_state(&tx, &link)?;
        changed.push(link);
    }
    tx.commit()?;
    broadcast(cfg, &changed);
    Ok(Some(names.iter().map(ToString::to_string).collect()))
}

/// Setelah semua router: ONU yang usernya tidak aktif di mana pun.
fn reconcile(
    conn: &mut Connection,
    cfg: &Config,
    users: &HashSet<String>,
    reached: &HashSet<i64>,
) -> Sql<()> {
    let at = now();
    let mut changed = Vec::new();
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    for onu in onus(&tx)? {
        if onu.pppoe.is_empty() && onu.name.is_empty() {
            continue;
        }
        if (!onu.pppoe.is_empty() && users.contains(&onu.pppoe))
            || (name_is_usable(&onu.name) && users.contains(&onu.name))
        {
            continue;
        }
        let found = find_link(&tx, onu.id)?;
        if identity(&onu).is_none() {
            // Tidak bisa dikenali di PPPoE: 'unknown' lebih jujur daripada 'no_session'.
            if let Some(mut link) = found.filter(|l| l.state == "no_session") {
                link.state = "unknown".into();
                link.up = false;
                link.checked = Some(at.clone());
                set_state(&tx, &link)?;
                changed.push(link);
            }
            continue;
        }
        let exists = found.is_some();
        let mut link = match found {
            None => Link {
                onu: onu.id,
                user: if onu.pppoe.is_empty() {
                    onu.name.clone()
                } else {
                    onu.pppoe.clone()
                },
                ..Link::default()
            },
            Some(link)
                if link.state != "no_session"
                    && link.device.is_none_or(|d| reached.contains(&d)) =>
            {
                if link.up {
                    event(
                        &tx,
                        onu.id,
                        link.device,
                        "down",
                        &link,
                        &link.ip,
                        &link.caller,
                        &link.uptime,
                        &at,
                    )?;
                }
                link
            }
            Some(_) => continue,
        };
        link.state = "no_session".into();
        link.up = false;
        link.fails = 0;
        link.checked = Some(at.clone());
        if exists {
            set_state(&tx, &link)?;
        } else {
            save(&tx, &link, false)?;
        }
        changed.push(link);
    }
    tx.commit()?;
    broadcast(cfg, &changed);
    Ok(())
}

/// Satu siklus semua router. → (router terbaca, router aktif)
pub fn cycle(path: &Path, cfg: &Config, state: &mut State) -> Sql<(usize, usize)> {
    let mut conn = db::open(path)?;
    // Seperti Python: baris yatim tidak boleh menggagalkan siklus.
    conn.pragma_update(None, "foreign_keys", false)?;
    let devices = devices(&conn, cfg)?;
    let (mut users, mut reached) = (HashSet::new(), HashSet::new());
    for device in &devices {
        match poll_device(&mut conn, cfg, state, device) {
            Ok(Some(active)) => {
                users.extend(active);
                reached.insert(device.id);
            }
            Ok(None) => {}
            Err(e) => eprintln!("pppoe: MikroTik {}: {e}", device.router.host),
        }
    }
    if !devices.is_empty() {
        reconcile(&mut conn, cfg, &users, &reached)?;
    }
    Ok((reached.len(), devices.len()))
}

/// Hapus riwayat sesi yang lewat masa simpan.
pub fn prune(path: &Path) -> Sql<()> {
    let conn = db::open(path)?;
    let days = setting(&conn, "pppoe_event_days", 30, 1, 365)?;
    let cutoff = db::timestamps(OffsetDateTime::now_utc() - time::Duration::days(days)).0;
    conn.execute("DELETE FROM pppoe_session_events WHERE at < ?1", [cutoff])?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uptime_nama_dan_ping() {
        assert_eq!(uptime_seconds("1w2d03:04:05"), Some(788_645));
        assert_eq!(uptime_seconds("2d3h4m5s"), Some(183_845));
        assert_eq!(uptime_seconds("abc"), None);
        assert_eq!(base_name("user@rw03-1"), Some("user@rw03"));
        assert_eq!(base_name("user-a"), None);
        assert_eq!(mac("aa:bb:cc:dd:ee:ff"), "AABBCCDDEEFF");
        let echo = parse_ping(
            "2 packets transmitted, 1 received, 50% loss\nrtt min/avg/max/mdev = 1.0/2.5/4.0/0.1 ms",
            2,
        );
        assert_eq!((echo.loss, echo.rtt), (50.0, Some(2.5)));
        assert!(ping_from_vps("-f", 1, 1).is_none());
    }
}
