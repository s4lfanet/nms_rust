//! GET /api/mikrotik/security: ringkasan halaman Keamanan (`mikrotik_security.summary`).
//! IP yang perlu dicari di latar, IPv6, atau data tak lazim → `None` (Python).

use crate::{
    config::Config,
    db,
    olt::rows,
    settings_read::{ip_infos, lookup_config, scope, Scope},
};
use rusqlite::{Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};
use std::collections::{BTreeSet, HashMap};
use time::{Duration, OffsetDateTime};

type Row = Map<String, Value>;

const LIMIT: usize = 200;
const NO_IP: &str = "(tanpa IP)";

fn cell(row: &Row, name: &str) -> Value {
    row.get(name).cloned().unwrap_or(Value::Null)
}

fn word<'a>(row: &'a Row, name: &str) -> &'a str {
    row.get(name).and_then(Value::as_str).unwrap_or("")
}

fn int(row: &Row, name: &str) -> i64 {
    row.get(name).and_then(Value::as_i64).unwrap_or(0)
}

/// `bool(x)` Python untuk isi kolom.
fn on(row: &Row, name: &str) -> bool {
    match row.get(name) {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64() != Some(0.0),
        Some(Value::String(s)) => !s.is_empty(),
        _ => false,
    }
}

/// `d.isoformat() + 'Z'`
fn iso(value: &str) -> Value {
    if value.is_empty() {
        return Value::Null;
    }
    let s = value.replacen(' ', "T", 1);
    json!(format!("{}Z", s.strip_suffix(".000000").unwrap_or(&s)))
}

/// (hours, device_id); bentuk angka yang tidak polos → `None`.
fn params(query: Option<&str>) -> Option<(i64, Option<i64>)> {
    let mut hours = None;
    let mut device = None;
    for (name, value) in form_urlencoded::parse(query.unwrap_or("").as_bytes()) {
        let slot = match name.as_ref() {
            "hours" => &mut hours,
            "device_id" => &mut device,
            _ => continue,
        };
        if slot.is_some() {
            continue;
        }
        if value.len() > 9 || !value.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        *slot = Some(value.parse::<i64>().ok());
    }
    // "0" bukan kosong: Python menjepitnya menjadi 1, bukan memakai bawaan.
    let hours = hours.flatten().unwrap_or(24);
    Some((
        hours.clamp(1, 24 * 30),
        device.flatten().filter(|d| *d != 0),
    ))
}

struct Attacker<'a> {
    ip: &'a str,
    count: usize,
    users: BTreeSet<&'a str>,
    via: BTreeSet<&'a str>,
    routers: BTreeSet<String>,
    last: &'a str,
}

fn customer(conn: &Connection, ip: &str) -> Sql<String> {
    let found: Option<(Option<i64>, Option<String>)> = conn
        .query_row(
            "SELECT onu_id, pppoe_user FROM onu_link_states WHERE pppoe_ip = ?1 LIMIT 1",
            [ip],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((onu, user)) = found else {
        return Ok(String::new());
    };
    let user = user.unwrap_or_default();
    let name: Option<Option<String>> = conn
        .query_row("SELECT name FROM onus WHERE id = ?1", [onu], |r| r.get(0))
        .optional()?;
    let name = name
        .flatten()
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| user.clone());
    let extra = if !user.is_empty() && user != name {
        format!(" (PPPoE {user})")
    } else {
        String::new()
    };
    Ok(format!("pelanggan {name}{extra}"))
}

pub fn summary(
    conn: &Connection,
    cfg: &Config,
    query: Option<&str>,
    now: OffsetDateTime,
) -> Sql<Option<Value>> {
    let Some((hours, device)) = params(query) else {
        return Ok(None);
    };
    let since = db::timestamps(now - Duration::hours(hours)).0;
    let learning = db::timestamps(now - Duration::hours(24)).0;
    let devices = rows(conn, "SELECT * FROM mikrotik_devices ORDER BY name", [])?;
    let names: HashMap<i64, Value> = devices
        .iter()
        .map(|d| (int(d, "id"), cell(d, "name")))
        .collect();
    let router = |row: &Row| {
        names
            .get(&int(row, "device_id"))
            .cloned()
            .unwrap_or_else(|| json!(""))
    };
    let mine = |row: &Row| device.is_none_or(|d| int(row, "device_id") == d);
    let events = rows(
        conn,
        "SELECT * FROM mt_sec_events WHERE created_at >= ?1 AND (?2 IS NULL OR device_id = ?2)
         ORDER BY id DESC LIMIT 5000",
        rusqlite::params![since, device],
    )?;
    let fails: Vec<&Row> = events
        .iter()
        .filter(|e| word(e, "kind") == "login_fail")
        .collect();

    let mut attackers: Vec<Attacker> = Vec::new();
    let mut at: HashMap<&str, usize> = HashMap::new();
    for e in &fails {
        let Some(user) = e.get("user").and_then(Value::as_str) else {
            return Ok(None);
        };
        let ip = Some(word(e, "ip"))
            .filter(|s| !s.is_empty())
            .unwrap_or(NO_IP);
        let created = word(e, "created_at");
        let i = *at.entry(ip).or_insert_with(|| {
            attackers.push(Attacker {
                ip,
                count: 0,
                users: BTreeSet::new(),
                via: BTreeSet::new(),
                routers: BTreeSet::new(),
                last: created,
            });
            attackers.len() - 1
        });
        let a = &mut attackers[i];
        a.count += 1;
        a.users.insert(user);
        if !word(e, "via").is_empty() {
            a.via.insert(word(e, "via"));
        }
        let id = int(e, "device_id");
        a.routers.insert(match names.get(&id) {
            Some(name) => name.as_str().unwrap_or("").to_string(),
            None => id.to_string(),
        });
        a.last = a.last.max(created);
    }
    let attacker_total = attackers.iter().filter(|a| a.ip != NO_IP).count();
    attackers.sort_by_key(|a| std::cmp::Reverse(a.count));
    attackers.truncate(20);

    let open = rows(
        conn,
        "SELECT * FROM mt_sec_alerts WHERE closed_at IS NULL",
        [],
    )?;
    let states: HashMap<i64, Row> = rows(conn, "SELECT * FROM mt_sec_state", [])?
        .into_iter()
        .map(|s| (int(&s, "device_id"), s))
        .collect();

    let mut routers = Vec::new();
    for d in &devices {
        let id = int(d, "id");
        if device.is_some_and(|only| only != id) {
            continue;
        }
        let state = states.get(&id);
        let own: Vec<&&Row> = fails.iter().filter(|e| int(e, "device_id") == id).collect();
        let sources: BTreeSet<String> = own.iter().map(|e| cell(e, "ip").to_string()).collect();
        let audit = rows(
            conn,
            "SELECT * FROM mt_sec_audits WHERE device_id = ?1",
            [id],
        )?
        .first()
        .map(|a| {
            let text = Some(word(a, "findings"))
                .filter(|s| !s.is_empty())
                .unwrap_or("[]");
            let findings: Value = serde_json::from_str(text).unwrap_or_else(|_| json!([]));
            json!({"at": iso(word(a, "at")), "score": cell(a, "score"),
                    "version": cell(a, "version"), "findings": findings, "error": word(a, "error")})
        });
        routers.push(
            json!({"id": id, "name": cell(d, "name"), "host": cell(d, "host"),
            "enabled": on(d, "enabled"), "audit": audit, "reachable": on(d, "last_ok"),
            "fails": own.len(), "attackers": sources.len(),
            "logins": events.iter()
                .filter(|e| int(e, "device_id") == id && word(e, "kind") == "login_ok").count(),
            "open_alerts": open.iter().filter(|a| int(a, "device_id") == id).count(),
            "last_read_at": state.map_or(Value::Null, |s| iso(word(s, "last_read_at"))),
            "learning": state.is_none_or(|s| {
                let base = word(s, "baseline_at");
                base.is_empty() || base > learning.as_str()
            }),
            "error": state.map_or("", |s| word(s, "last_error"))}),
        );
    }

    struct Group {
        list: String,
        router: Value,
        active: usize,
        seen: usize,
        recent: Vec<(String, Row)>,
    }
    let seen = rows(
        conn,
        "SELECT * FROM mt_sec_fw_seen WHERE last_seen >= ?1 AND address != ''
         AND (?2 IS NULL OR device_id = ?2) ORDER BY last_seen DESC LIMIT 3000",
        rusqlite::params![since, device],
    )?;
    let mut groups: Vec<Group> = Vec::new();
    let mut grouped: HashMap<(i64, String), usize> = HashMap::new();
    for r in &seen {
        let list = word(r, "list");
        let state = states.get(&int(r, "device_id"));
        let active = state.is_some_and(|s| {
            let read = word(s, "last_read_at");
            !read.is_empty() && word(r, "last_seen") >= read
        });
        let i = *grouped
            .entry((int(r, "device_id"), list.to_string()))
            .or_insert_with(|| {
                groups.push(Group {
                    list: list.into(),
                    router: router(r),
                    active: 0,
                    seen: 0,
                    recent: Vec::new(),
                });
                groups.len() - 1
            });
        let group = &mut groups[i];
        group.seen += 1;
        group.active += usize::from(active);
        if group.recent.len() < 15 {
            let ip = word(r, "address")
                .split('/')
                .next()
                .unwrap_or("")
                .to_string();
            let Some(kind) = scope(&ip) else {
                return Ok(None);
            };
            let who = if list.to_lowercase().contains("lan") || !matches!(kind, Scope::Public) {
                customer(conn, &ip)?
            } else {
                String::new()
            };
            let times = match int(r, "times") {
                0 => 1,
                n => n,
            };
            let mut item = Row::new();
            for (name, value) in [
                ("ip", json!(ip)),
                ("active", json!(active)),
                ("first_seen", iso(word(r, "first_seen"))),
                ("last_seen", iso(word(r, "last_seen"))),
                ("times", json!(times)),
                ("comment", json!(word(r, "comment"))),
                ("customer", json!(who)),
            ] {
                item.insert(name.into(), value);
            }
            group.recent.push((ip, item));
        }
    }

    let mut wanted: Vec<String> = attackers.iter().map(|a| a.ip.to_string()).collect();
    wanted.extend(
        groups
            .iter()
            .flat_map(|g| &g.recent)
            .filter(|(ip, _)| matches!(scope(ip), Some(Scope::Public)))
            .map(|(ip, _)| ip.clone()),
    );
    let (provider, has_token) = lookup_config(conn, cfg)?;
    let active = provider == "ip-api" || (provider == "ipinfo" && has_token);
    let Some(infos) = ip_infos(conn, &wanted, active)? else {
        return Ok(None);
    };
    let info = |ip: &str| infos.get(ip).cloned().unwrap_or(Value::Null);

    groups.sort_by(|a, b| {
        (std::cmp::Reverse(a.active), a.router.as_str(), &a.list).cmp(&(
            std::cmp::Reverse(b.active),
            b.router.as_str(),
            &b.list,
        ))
    });
    let lists: Vec<Value> = groups
        .into_iter()
        .map(|g| {
            let recent: Vec<Value> = g
                .recent
                .into_iter()
                .map(|(ip, mut item)| {
                    item.insert("info".into(), info(&ip));
                    Value::Object(item)
                })
                .collect();
            json!({"list": g.list, "router": g.router, "active": g.active, "seen": g.seen,
                "recent": recent})
        })
        .collect();
    let top: Vec<Value> = attackers
        .iter()
        .map(|a| {
            json!({"ip": a.ip, "count": a.count,
                "users": a.users.iter().take(8).collect::<Vec<_>>(), "via": a.via,
                "routers": a.routers, "last": iso(a.last), "info": info(a.ip)})
        })
        .collect();
    let alerts: Vec<Value> = rows(
        conn,
        "SELECT * FROM mt_sec_alerts WHERE closed_at IS NULL OR opened_at >= ?1
         ORDER BY id DESC LIMIT 30",
        [&since],
    )?
    .iter()
    .filter(|a| mine(a))
    .map(|a| {
        json!({"id": cell(a, "id"), "router": router(a), "kind": cell(a, "kind"),
            "key": cell(a, "key"), "severity": cell(a, "severity"), "count": cell(a, "count"),
            "detail": cell(a, "detail"), "opened_at": iso(word(a, "opened_at")),
            "last_seen_at": iso(word(a, "last_seen_at")), "closed_at": iso(word(a, "closed_at")),
            "ai_text": word(a, "ai_text")})
    })
    .collect();
    let recent: Vec<Value> = events
        .iter()
        .take(LIMIT)
        .map(|e| {
            json!({"id": cell(e, "id"), "router": router(e), "kind": cell(e, "kind"),
                "user": cell(e, "user"), "ip": cell(e, "ip"), "via": cell(e, "via"),
                "by": cell(e, "by"), "new_ip": on(e, "new_ip"), "message": cell(e, "message"),
                "at": iso(word(e, "created_at"))})
        })
        .collect();
    let count = |kind: &str| events.iter().filter(|e| word(e, "kind") == kind).count();
    Ok(Some(json!({
        "success": true,
        "hours": hours,
        "fw_lists": lists,
        "totals": {"fails": fails.len(), "attackers": attacker_total,
            "logins": count("login_ok"), "user_changes": count("user_change"),
            "fw_new": count("fw_list"), "open_alerts": open.len()},
        "routers": routers,
        "attackers": top,
        "alerts": alerts,
        "events": recent,
        "ip_lookup": provider,
    })))
}
