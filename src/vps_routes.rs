//! Rute server NMS → jaringan PPPoE (vps_routes.py). Perubahan kernel hanya
//! lewat helper root `salfanet-route`. Isian ditolak → `None` (Python yang
//! menyusun pesannya, belum ada yang dijalankan).

use crate::{
    admin::{self, Me, Note, Reply},
    db, olt,
};
use axum::http::StatusCode;
use rusqlite::{params, Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const HELPER: &str = "/usr/local/sbin/salfanet-route";
const SETUP_CMD: &str = "bash /opt/salfanet-nms/deploy/setup_routes.sh";

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum VpsOp {
    List,
    Add,
    Delete(i64),
    Apply(i64),
}

pub fn route(method: &str, path: &str) -> Option<VpsOp> {
    let number = |id: &str| {
        let digits = !id.is_empty() && id.len() <= 9 && id.bytes().all(|b| b.is_ascii_digit());
        digits.then(|| id.parse::<i64>().ok()).flatten()
    };
    let rest = path.strip_prefix("/api/vps-routes")?;
    match (method, rest) {
        ("GET", "") => Some(VpsOp::List),
        ("POST", "") => Some(VpsOp::Add),
        ("DELETE", _) => number(rest.strip_prefix('/')?).map(VpsOp::Delete),
        ("POST", _) => number(rest.strip_prefix('/')?.strip_suffix("/apply")?).map(VpsOp::Apply),
        _ => None,
    }
}

/// (berhasil, keluaran ≤300 karakter). Tidak pernah gagal.
fn sudo(args: &[&str], limit: u64) -> (bool, String) {
    let child = Command::new("sudo")
        .args(["-n", HELPER])
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let Ok(mut child) = child else {
        return (false, "sudo tidak tersedia".into());
    };
    let deadline = Instant::now() + Duration::from_secs(limit);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return (false, "helper rute timeout".into());
            }
        }
    };
    let read = |pipe: Option<&mut dyn Read>| {
        let mut text = Vec::new();
        if let Some(pipe) = pipe {
            let _ = pipe.read_to_end(&mut text);
        }
        String::from_utf8_lossy(&text).into_owned()
    };
    let out = read(child.stdout.as_mut().map(|p| p as &mut dyn Read));
    let text = match (
        status.success(),
        read(child.stderr.as_mut().map(|p| p as &mut dyn Read)),
    ) {
        (false, err) if !err.is_empty() => err,
        _ => out,
    };
    (status.success(), text.trim().chars().take(300).collect())
}

fn helper_status() -> &'static str {
    if !Path::new(HELPER).exists() {
        "missing"
    } else if sudo(&["check"], 5).0 {
        "ok"
    } else {
        "no_sudo"
    }
}

/// (alamat jaringan, panjang prefix) dari "a.b.c.d" atau "a.b.c.d/n".
fn network(text: &str) -> Option<(u32, u32)> {
    let (ip, len) = match text.split_once('/') {
        Some((ip, len)) => {
            if len.is_empty() || !len.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            (ip, len.parse::<u32>().ok()?)
        }
        None => (text, 32),
    };
    let ip = u32::from(ip.parse::<Ipv4Addr>().ok()?);
    (len <= 32).then(|| (ip & mask(len), len))
}

fn mask(len: u32) -> u32 {
    u32::MAX.checked_shl(32 - len).unwrap_or(0)
}

fn subnet_of(inner: (u32, u32), outer: (u32, u32)) -> bool {
    inner.1 >= outer.1 && inner.0 & mask(outer.1) == outer.0
}

fn private(net: (u32, u32)) -> bool {
    [
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
        "100.64.0.0/10",
    ]
    .iter()
    .filter_map(|a| network(a))
    .any(|a| subnet_of(net, a))
}

/// (cidr normal, gateway). `None` = ditolak.
fn validate(cidr: &str, gateway: &str) -> Option<(String, String)> {
    let net = network(cidr.trim())?;
    let gateway: Ipv4Addr = gateway.trim().parse().ok()?;
    if !(8..=32).contains(&net.1) || !private(net) || subnet_of((u32::from(gateway), 32), net) {
        return None;
    }
    Some((
        format!("{}/{}", Ipv4Addr::from(net.0), net.1),
        gateway.to_string(),
    ))
}

struct Row {
    id: i64,
    cidr: String,
    gateway: String,
}

fn find(conn: &Connection, id: i64) -> Sql<Option<Row>> {
    conn.query_row(
        "SELECT id, cidr, gateway FROM vps_routes WHERE id = ?1",
        [id],
        |r| {
            Ok(Row {
                id: r.get(0)?,
                cidr: r.get(1)?,
                gateway: r.get(2)?,
            })
        },
    )
    .optional()
}

/// route_dict untuk baris yang cocok (`None` = semua, urut CIDR).
fn dicts(conn: &Connection, id: Option<i64>) -> Sql<Vec<Map<String, Value>>> {
    conn.prepare(
        "SELECT id, cidr, gateway, mikrotik_id, note, enabled, status, last_error, applied_at
         FROM vps_routes WHERE ?1 IS NULL OR id = ?1 ORDER BY cidr",
    )?
    .query_map([id], |r| {
        let mut row = Map::new();
        row.insert("id".into(), json!(r.get::<_, i64>(0)?));
        row.insert("cidr".into(), json!(r.get::<_, String>(1)?));
        row.insert("gateway".into(), json!(r.get::<_, String>(2)?));
        row.insert("mikrotik_id".into(), json!(r.get::<_, Option<i64>>(3)?));
        row.insert("note".into(), json!(r.get::<_, Option<String>>(4)?));
        row.insert(
            "enabled".into(),
            json!(r.get::<_, Option<bool>>(5)?.unwrap_or(false)),
        );
        row.insert("status".into(), json!(r.get::<_, Option<String>>(6)?));
        row.insert("last_error".into(), json!(r.get::<_, Option<String>>(7)?));
        row.insert("applied_at".into(), json!(r.get::<_, Option<String>>(8)?));
        olt::utc(&mut row, "applied_at", "Z");
        Ok(row)
    })?
    .collect()
}

/// Usulan rute dari IP PPPoE yang terlihat poller.
fn suggestions(conn: &Connection) -> Sql<Vec<Value>> {
    let existing: Vec<(u32, u32)> = conn
        .prepare("SELECT cidr FROM vps_routes")?
        .query_map([], |r| r.get::<_, String>(0))?
        .filter_map(|c| c.map(|c| network(&c)).transpose())
        .collect::<Sql<_>>()?;
    let mut groups: Vec<((u32, u32), Option<i64>, i64)> = Vec::new();
    let mut states = conn.prepare(
        "SELECT pppoe_ip, mikrotik_id FROM onu_link_states
         WHERE pppoe_ip IS NOT NULL AND pppoe_ip != ''",
    )?;
    let mut rows = states.query([])?;
    while let Some(row) = rows.next()? {
        let Ok(ip) = row.get::<_, String>(0)?.parse::<Ipv4Addr>() else {
            continue;
        };
        let ip = u32::from(ip);
        if !private((ip, 32)) {
            continue;
        }
        let len = if ip >> 16 == 0xC0A8 { 24 } else { 16 };
        let key = ((ip & mask(len), len), row.get::<_, Option<i64>>(1)?);
        match groups.iter_mut().find(|g| (g.0, g.1) == key) {
            Some(group) => group.2 += 1,
            None => groups.push((key.0, key.1, 1)),
        }
    }
    groups.sort_by_key(|g| -g.2);
    let mut out = Vec::with_capacity(groups.len());
    for (net, router, clients) in groups {
        let device: Option<(Option<String>, Option<String>)> = conn
            .query_row(
                "SELECT name, host FROM mikrotik_devices WHERE id = ?1",
                [router],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let gateway = device
            .as_ref()
            .and_then(|d| d.1.as_deref()?.parse::<IpAddr>().ok())
            .map_or_else(String::new, |ip| ip.to_string());
        out.push(json!({
            "cidr": format!("{}/{}", Ipv4Addr::from(net.0), net.1),
            "gateway": gateway,
            "mikrotik_id": router,
            "router": device.and_then(|d| d.0),
            "clients": clients,
            "covered": existing.iter().any(|e| subnet_of(net, *e)),
        }));
    }
    Ok(out)
}

fn list(conn: &Connection) -> Sql<Option<Reply>> {
    let helper = helper_status();
    let kernel: Vec<(String, String)> = match helper {
        "ok" => match sudo(&["list"], 5) {
            (true, out) => serde_json::from_str::<Vec<Value>>(&out)
                .unwrap_or_default()
                .iter()
                .filter_map(|k| Some((k["cidr"].as_str()?.into(), k["gateway"].as_str()?.into())))
                .collect(),
            _ => Vec::new(),
        },
        _ => Vec::new(),
    };
    let mut routes = dicts(conn, None)?;
    for row in &mut routes {
        let active = (helper == "ok").then(|| {
            kernel
                .iter()
                .any(|(c, g)| row["cidr"] == c.as_str() && row["gateway"] == g.as_str())
        });
        row.insert("active".into(), json!(active));
    }
    Ok(admin::ok(json!({
        "success": true, "helper": helper, "setup_cmd": SETUP_CMD,
        "routes": routes, "suggestions": suggestions(conn)?,
    })))
}

/// Pasang rute lalu catat hasilnya pada baris. (berhasil, keluaran)
fn apply(conn: &Connection, row: &Row) -> Sql<(bool, String)> {
    let (ok, out) = sudo(&["add", &row.cidr, &row.gateway], 15);
    if ok {
        conn.execute(
            "UPDATE vps_routes SET status = 'ok', last_error = '', applied_at = ?1 WHERE id = ?2",
            params![db::now_stored(), row.id],
        )?;
    } else {
        conn.execute(
            "UPDATE vps_routes SET status = 'error', last_error = ?1 WHERE id = ?2",
            params![out, row.id],
        )?;
    }
    Ok((ok, out))
}

fn add(conn: &Connection, data: &Map<String, Value>) -> Sql<Option<Reply>> {
    let text = |key: &str| match data.get(key) {
        None | Some(Value::Null) => Some(""),
        Some(value) => value.as_str(),
    };
    let router = match data.get("mikrotik_id") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if s.is_empty() => None,
        Some(value) => match value.as_i64() {
            Some(n) => (n != 0).then_some(n),
            None => return Ok(None),
        },
    };
    let (Some(cidr), Some(gateway), Some(note)) = (text("cidr"), text("gateway"), text("note"))
    else {
        return Ok(None);
    };
    let Some((cidr, gateway)) = validate(cidr, gateway) else {
        return Ok(None);
    };
    let exists: bool = conn.query_row(
        "SELECT count(*) > 0 FROM vps_routes WHERE cidr = ?1",
        [&cidr],
        |r| r.get(0),
    )?;
    if exists || helper_status() != "ok" {
        return Ok(None);
    }
    let (ok, out) = sudo(&["add", &cidr, &gateway], 15);
    if !ok {
        let message = format!("Rute ditolak: {out}");
        return Ok(admin::status(
            StatusCode::BAD_REQUEST,
            json!({"success": false, "message": message}),
        ));
    }
    let now = db::now_stored();
    conn.execute(
        "INSERT INTO vps_routes (cidr, gateway, mikrotik_id, note, enabled, status, last_error,
                                 applied_at, created_at)
         VALUES (?1, ?2, ?3, ?4, 1, 'ok', '', ?5, ?5)",
        params![
            cidr,
            gateway,
            router,
            note.chars().take(120).collect::<String>(),
            now
        ],
    )?;
    let route = dicts(conn, Some(conn.last_insert_rowid()))?.pop();
    Ok(admin::saved(
        json!({"success": true, "route": route}),
        Note {
            action: "vps_route_add",
            category: "settings",
            detail: format!("via {gateway}"),
            target: cidr,
        },
    ))
}

fn delete(conn: &Connection, id: i64) -> Sql<Option<Reply>> {
    let Some(row) = find(conn, id)? else {
        return Ok(None);
    };
    let (ok, out) = sudo(&["del", &row.cidr, &row.gateway], 15);
    if !ok && helper_status() == "ok" {
        let message = format!("Gagal menghapus rute: {out}");
        return Ok(admin::status(
            StatusCode::BAD_REQUEST,
            json!({"success": false, "message": message}),
        ));
    }
    conn.execute("DELETE FROM vps_routes WHERE id = ?1", [id])?;
    Ok(admin::saved(
        json!({"success": true}),
        Note {
            action: "vps_route_delete",
            category: "settings",
            detail: format!("via {}", row.gateway),
            target: row.cidr,
        },
    ))
}

pub fn run(conn: &Connection, me: &Me, op: VpsOp, data: &Map<String, Value>) -> Sql<Option<Reply>> {
    if !me.super_admin {
        return Ok(None);
    }
    match op {
        VpsOp::List => list(conn),
        VpsOp::Add => add(conn, data),
        VpsOp::Delete(id) => delete(conn, id),
        VpsOp::Apply(id) => {
            let Some(row) = find(conn, id)? else {
                return Ok(None);
            };
            let (ok, out) = apply(conn, &row)?;
            let route = dicts(conn, Some(id))?.pop();
            Ok(admin::ok(
                json!({"success": ok, "message": out, "route": route}),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::validate;

    #[test]
    fn hanya_rute_privat_dengan_gateway_di_luar() {
        assert_eq!(
            validate(" 10.10.5.7/16 ", "192.168.54.1"),
            Some(("10.10.0.0/16".into(), "192.168.54.1".into()))
        );
        for (cidr, gateway) in [
            ("8.8.8.0/24", "192.168.1.1"),
            ("10.0.0.0/7", "192.168.1.1"),
            ("10.10.0.0/16", "10.10.0.1"),
            ("10.10.0.0/33", "192.168.1.1"),
            ("-x", "192.168.1.1"),
        ] {
            assert_eq!(validate(cidr, gateway), None, "{cidr} {gateway}");
        }
    }
}
