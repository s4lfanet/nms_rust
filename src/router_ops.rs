//! Operasi yang menghubungi router MikroTik atas klik pengguna: tes koneksi,
//! daftar terblokir, blokir, dan buka blokir (mikrotik_block.py).
//! Kegagalan apa pun → None: Python mengulang dan menyusun pesan galatnya
//! sendiri. Semua tulisan ke router aman diulang.

use crate::{
    admin::{self, Me, Note, Reply},
    config::Config,
    db, misc, olt,
    poll::{
        pppoe,
        routeros::{Client, Router},
    },
};

mod audit;
mod match_mac;
use rusqlite::{params, Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs, UdpSocket};
use std::time::Duration;
use time::OffsetDateTime;

const LIST: &str = "nms-blokir";
const DROP_RULE: &str = "/ip firewall raw add chain=prerouting src-address-list=nms-blokir \
                         action=drop comment=\"NMS: blokir manual\"";
const TIMEOUT: Duration = Duration::from_secs(8);

#[derive(Clone, PartialEq, Debug)]
pub enum RouterOp {
    Test(i64),
    Block,
    Unblock,
    MacApply,
    Ping(i64),
    VpsTest,
    Audit(i64),
}

pub fn route(method: &str, path: &str) -> Option<RouterOp> {
    if method != "POST" {
        return None;
    }
    let number = |id: &str| {
        let digits = !id.is_empty() && id.len() <= 9 && id.bytes().all(|b| b.is_ascii_digit());
        digits.then(|| id.parse::<i64>().ok()).flatten()
    };
    if path == "/api/vps-routes/test" {
        return Some(RouterOp::VpsTest);
    }
    if let Some(rest) = path.strip_prefix("/api/onu/") {
        return number(rest.strip_suffix("/ping")?).map(RouterOp::Ping);
    }
    let rest = path.strip_prefix("/api/mikrotik/")?;
    match rest {
        "security/block" => Some(RouterOp::Block),
        "security/unblock" => Some(RouterOp::Unblock),
        "mac-match" => Some(RouterOp::MacApply),
        _ => match rest.strip_prefix("security/audit/") {
            Some(id) => number(id).map(RouterOp::Audit),
            None => number(rest.strip_suffix("/test")?).map(RouterOp::Test),
        },
    }
}

struct Device {
    id: i64,
    name: String,
    router: Router,
}

/// Semua perangkat (atau yang aktif saja), urut nama.
fn devices(conn: &Connection, cfg: &Config, only_enabled: bool) -> Sql<Vec<Device>> {
    conn.prepare(
        "SELECT id, name, host, api_mode, api_port, api_ssl, api_user, api_password
         FROM mikrotik_devices WHERE ?1 = 0 OR enabled = 1 ORDER BY name",
    )?
    .query_map([only_enabled], |r| {
        let text = |i| Ok::<_, rusqlite::Error>(r.get::<_, Option<String>>(i)?.unwrap_or_default());
        let mode = Some(text(3)?)
            .filter(|m| !m.is_empty())
            .unwrap_or_else(|| "api".into())
            .to_lowercase();
        let ssl = r.get::<_, Option<bool>>(5)?.unwrap_or(false);
        let default = match (mode.as_str(), ssl) {
            ("api", _) => 8728,
            (_, true) => 443,
            _ => 80,
        };
        Ok(Device {
            id: r.get(0)?,
            name: text(1)?,
            router: Router {
                host: text(2)?,
                mode,
                port: r
                    .get::<_, Option<i64>>(4)?
                    .and_then(|p| u16::try_from(p).ok())
                    .filter(|p| *p != 0)
                    .unwrap_or(default),
                ssl,
                user: text(6)?,
                password: olt::decrypt(cfg, &text(7)?),
            },
        })
    })?
    .collect()
}

type Entry = std::collections::HashMap<String, String>;

fn entries(client: &mut Client) -> std::io::Result<Vec<Entry>> {
    client.print_where("ip/firewall/address-list", "list", LIST)
}

fn field<'a>(row: &'a Entry, key: &str) -> &'a str {
    row.get(key).map_or("", String::as_str)
}

/// GET /api/mikrotik/security/blocked
pub fn blocked(conn: &Connection, cfg: &Config) -> Sql<Option<Value>> {
    let mut out = Vec::new();
    for d in devices(conn, cfg, true)? {
        let Ok(found) = Client::connect(&d.router, TIMEOUT).and_then(|mut c| entries(&mut c))
        else {
            return Ok(None);
        };
        out.extend(found.iter().map(|r| {
            json!({"device_id": d.id, "router": d.name, "ip": field(r, "address"),
                   "timeout": field(r, "timeout"), "comment": field(r, "comment")})
        }));
    }
    Ok(Some(json!({
        "success": true, "blocked": out, "errors": [], "drop_rule_command": DROP_RULE,
    })))
}

/// GET /api/mikrotik/mac-match
pub fn mac_preview(conn: &Connection, cfg: &Config, query: Option<&str>) -> Sql<Option<Value>> {
    match_mac::preview(conn, cfg, query)
}

fn ping_onu(conn: &Connection, cfg: &Config, onu: i64) -> Sql<Option<Reply>> {
    let Some((source, ip, ping)) = pppoe::ping_client(conn, cfg, onu)? else {
        return Ok(None);
    };
    let found = olt::rows(conn, &format!("{} WHERE onu_id = ?1", misc::LINK), [onu])?;
    let Some(row) = found.into_iter().next() else {
        return Ok(None);
    };
    let state = misc::link(row).1;
    Ok(admin::ok(json!({
        "success": true, "source": source, "ip": ip, "ping": ping, "state": state,
    })))
}

fn vps_test(data: &Map<String, Value>) -> Option<Reply> {
    let ip = data.get("ip")?.as_str()?.trim();
    ip.parse::<Ipv4Addr>().ok()?;
    let (ping, reachable) = pppoe::test_from_vps(ip)?;
    admin::ok(json!({"success": true, "ip": ip, "ping": ping, "reachable": reachable}))
}

/// IPv4 yang jelas publik; rentang khusus dan bentuk lain diserahkan ke Python.
fn public_ipv4(text: &str) -> Option<String> {
    let ip: Ipv4Addr = text.trim().parse().ok()?;
    let [a, b, c, _] = ip.octets();
    let special = matches!(a, 0 | 10 | 127 | 224..)
        || (a == 100 && (64..128).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..32).contains(&b))
        || (a == 192 && b == 168)
        || (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113);
    (!special).then(|| ip.to_string())
}

/// Daftar pengecualian tersimpan (entri yang tidak terbaca diabaikan).
fn whitelisted(list: &str, ip: Ipv4Addr) -> bool {
    list.split(|c: char| c.is_whitespace() || c == ',' || c == ';')
        .filter_map(|token| {
            let (address, bits) = token.split_once('/').unwrap_or((token, "32"));
            let bits: u32 = bits.parse().ok().filter(|b| *b <= 32)?;
            Some((u32::from(address.parse::<Ipv4Addr>().ok()?), bits))
        })
        .any(|(network, bits)| {
            let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
            u32::from(ip) & mask == network & mask
        })
}

/// IP router itu sendiri dan IP server NMS ke arah router.
fn own_ip(router: &Router, ip: &str) -> bool {
    let Some(address) = (router.host.as_str(), 9)
        .to_socket_addrs()
        .ok()
        .and_then(|mut list| list.find(|a| a.is_ipv4()))
    else {
        return false;
    };
    let same = |found: IpAddr| found.to_string() == ip;
    // connect pada UDP tidak mengirim paket.
    let local =
        UdpSocket::bind("0.0.0.0:0").and_then(|s| s.connect(address).and_then(|()| s.local_addr()));
    same(address.ip()) || local.is_ok_and(|a| same(a.ip()))
}

fn since(days: i64) -> String {
    db::timestamps(OffsetDateTime::now_utc() - time::Duration::days(days)).0
}

fn block(
    conn: &Connection,
    cfg: &Config,
    me: &Me,
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    let raw = data.get("ip").and_then(Value::as_str);
    let Some(ip) = raw.and_then(public_ipv4) else {
        return Ok(None);
    };
    let list: Option<Option<String>> = conn
        .query_row(
            "SELECT value FROM system_config WHERE key = 'mt_sec_whitelist'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    let Ok(address) = ip.parse() else {
        return Ok(None);
    };
    if whitelisted(&list.flatten().unwrap_or_default(), address) {
        return Ok(None);
    }
    let attacked: Vec<i64> = conn
        .prepare(
            "SELECT DISTINCT device_id FROM mt_sec_events
             WHERE kind = 'login_fail' AND ip = ?1 AND created_at >= ?2",
        )?
        .query_map(params![ip, since(30)], |r| r.get(0))?
        .collect::<Sql<_>>()?;
    let mut targets = devices(conn, cfg, true)?;
    targets.retain(|d| attacked.contains(&d.id));
    let logged_in = conn
        .query_row(
            "SELECT 1 FROM mt_sec_events
             WHERE kind = 'login_ok' AND ip = ?1 AND created_at >= ?2",
            params![ip, since(7)],
            |_| Ok(()),
        )
        .optional()?
        .is_some();
    let forced = data.get("force") == Some(&Value::Bool(true));
    if targets.is_empty()
        || targets.iter().any(|d| own_ip(&d.router, &ip))
        || (logged_in && !forced)
    {
        return Ok(None);
    }
    let comment: String = format!("NMS: diblokir oleh {}", me.username)
        .chars()
        .take(100)
        .collect();
    let mut results = Vec::new();
    let mut lines = Vec::new();
    for d in &targets {
        let added = Client::connect(&d.router, TIMEOUT).and_then(|mut client| {
            if !entries(&mut client)?
                .iter()
                .any(|r| field(r, "address") == ip)
            {
                client.address_list_add(&[
                    ("list", LIST),
                    ("address", &ip),
                    ("timeout", "1d"),
                    ("comment", &comment),
                ])?;
            }
            Ok(drop_rule(&mut client).ok())
        });
        let Ok(rule) = added else {
            return Ok(None);
        };
        results.push(json!({"router": d.name, "ok": true, "error": "", "drop_rule": rule}));
        lines.push(format!("{}: ok", d.name));
    }
    Ok(admin::saved(
        json!({"success": true, "results": results, "drop_rule_command": DROP_RULE}),
        Note {
            action: "mikrotik_block_ip",
            category: "security",
            target: raw.unwrap_or_default().chars().take(45).collect(),
            detail: lines.join("; ").chars().take(500).collect(),
        },
    ))
}

fn drop_rule(client: &mut Client) -> std::io::Result<bool> {
    for menu in ["ip/firewall/raw", "ip/firewall/filter"] {
        let found = client.print(menu)?.iter().any(|r| {
            field(r, "src-address-list") == LIST
                && field(r, "action") == "drop"
                && !["true", "yes"].contains(&field(r, "disabled").to_lowercase().as_str())
        });
        if found {
            return Ok(true);
        }
    }
    Ok(false)
}

fn unblock(conn: &Connection, cfg: &Config, data: &Map<String, Value>) -> Sql<Option<Reply>> {
    let raw = data.get("ip").and_then(Value::as_str);
    let id = data.get("device_id").and_then(Value::as_i64);
    let (Some(ip), Some(id)) = (raw.and_then(public_ipv4), id) else {
        return Ok(None);
    };
    let Some(d) = devices(conn, cfg, false)?.into_iter().find(|d| d.id == id) else {
        return Ok(None);
    };
    let removed = Client::connect(&d.router, TIMEOUT).and_then(|mut client| {
        let found: Vec<Entry> = entries(&mut client)?
            .into_iter()
            .filter(|r| field(r, "address") == ip)
            .collect();
        for entry in &found {
            client.address_list_remove(field(entry, ".id"))?;
        }
        Ok(found.len())
    });
    let Ok(removed) = removed else {
        return Ok(None);
    };
    Ok(admin::saved(
        json!({"success": true, "removed": removed}),
        Note {
            action: "mikrotik_unblock_ip",
            category: "security",
            target: raw.unwrap_or_default().chars().take(45).collect(),
            detail: format!("router {id}, {removed} entri"),
        },
    ))
}

fn test(conn: &Connection, cfg: &Config, id: i64) -> Sql<Option<Reply>> {
    let Some(d) = devices(conn, cfg, false)?.into_iter().find(|d| d.id == id) else {
        return Ok(None);
    };
    let answer = Client::connect(&d.router, TIMEOUT).and_then(|mut client| {
        let identity = client.print("system/identity")?;
        let sessions = client.print("ppp/active")?;
        let name = identity.first().map_or("", |r| field(r, "name"));
        Ok((name.to_string(), sessions.len()))
    });
    let Ok((identity, sessions)) = answer else {
        return Ok(None);
    };
    conn.execute(
        "UPDATE mikrotik_devices SET last_ok = 1, last_error = '', last_polled_at = ?1
         WHERE id = ?2",
        params![db::now_stored(), id],
    )?;
    Ok(admin::ok(
        json!({"success": true, "identity": identity, "active_sessions": sessions}),
    ))
}

pub fn run(
    conn: &Connection,
    cfg: &Config,
    me: &Me,
    op: &RouterOp,
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    let allowed = match op {
        RouterOp::Ping(_) => me.has("view_onus"),
        RouterOp::VpsTest => me.super_admin,
        // Izinnya diperiksa di match_mac::apply.
        RouterOp::MacApply => true,
        _ => me.has("settings_ip_olts"),
    };
    if !allowed {
        return Ok(None);
    }
    match op {
        RouterOp::MacApply => match_mac::apply(conn, me, data),
        RouterOp::Ping(onu) => ping_onu(conn, cfg, *onu),
        RouterOp::VpsTest => Ok(vps_test(data)),
        RouterOp::Test(id) => test(conn, cfg, *id),
        RouterOp::Audit(id) => match devices(conn, cfg, false)?.into_iter().find(|d| d.id == *id) {
            Some(d) => audit::run(conn, d.id, &d.name, &d.router),
            None => Ok(None),
        },
        RouterOp::Block => block(conn, cfg, me, data),
        RouterOp::Unblock => unblock(conn, cfg, data),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hanya_ip_publik_dan_pengecualian_dihormati() {
        for ip in [
            "10.1.1.1",
            "192.168.1.1",
            "100.64.0.1",
            "127.0.0.1",
            "224.0.0.1",
            "x",
        ] {
            assert_eq!(public_ipv4(ip), None, "{ip}");
        }
        assert_eq!(public_ipv4(" 8.8.8.8 ").as_deref(), Some("8.8.8.8"));
        assert!(whitelisted(
            "8.8.8.0/24\n1.1.1.1/32",
            Ipv4Addr::new(8, 8, 8, 8)
        ));
        assert!(!whitelisted("1.1.1.1/32", Ipv4Addr::new(8, 8, 8, 8)));
    }
}
