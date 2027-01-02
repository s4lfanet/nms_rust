//! `acs_mapping.py`: pemetaan ONU ↔ perangkat Native ACS (database saja).

use crate::{
    admin::{saved, Me, Note, Reply},
    db,
    olt::{self, rows},
};
use axum::http::StatusCode;
use rusqlite::{params, Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};
use std::collections::{BTreeSet, HashMap, HashSet};

const MAC_PARAMS: [&str; 5] = [
    "WANPPPConnection",
    "WANIPConnection",
    "PPP.Interface",
    "IP.Interface",
    "Ethernet.Interface",
];
const USER_PARAMS: [&str; 2] = ["WANPPPConnection", "PPP.Interface"];

/// Bentuk kanonik serial GPON (`normalize_serial`).
pub fn normalize_serial(sn: &str) -> String {
    let s: String = sn
        .chars()
        .filter(|c| !(c.is_whitespace() || ":-_.".contains(*c)))
        .collect::<String>()
        .to_uppercase();
    if s.len() == 16 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'A'..=b'F')) {
        let vendor: Option<String> = (0..4)
            .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok())
            .map(|b| b.filter(u8::is_ascii_alphabetic).map(char::from))
            .collect();
        if let Some(vendor) = vendor {
            return vendor.to_uppercase() + &s[8..];
        }
    }
    s
}

pub fn normalize_mac(v: &str) -> String {
    let h: String = v
        .chars()
        .filter(char::is_ascii_hexdigit)
        .collect::<String>()
        .to_ascii_lowercase();
    if h.len() == 12 && h != "000000000000" {
        h
    } else {
        String::new()
    }
}

/// `...<nama>.<angka>.<akhiran>`
fn instance_of(path: &str, names: &[&str], suffix: &str) -> bool {
    let Some(head) = path.strip_suffix(suffix) else {
        return false;
    };
    let Some((name, index)) = head.rsplit_once('.') else {
        return false;
    };
    !index.is_empty()
        && index.bytes().all(|b| b.is_ascii_digit())
        && names.iter().any(|n| name.ends_with(n))
}

fn mac_param(path: &str) -> bool {
    instance_of(path, &MAC_PARAMS, ".MACAddress")
        || instance_of(path, &["Ethernet.Link"], ".MACAddress")
}

#[derive(Default)]
struct Evidence {
    serial: String,
    macs: BTreeSet<String>,
    users: BTreeSet<String>,
}

fn add_evidence(ev: &mut Evidence, path: &str, value: &str) {
    if mac_param(path) {
        let m = normalize_mac(value);
        if !m.is_empty() {
            ev.macs.insert(m);
        }
    } else if instance_of(path, &USER_PARAMS, ".Username") && !value.trim().is_empty() {
        ev.users.insert(value.trim().to_lowercase());
    }
}

#[derive(Default)]
struct Index {
    serial: HashMap<String, BTreeSet<i64>>,
    mac: HashMap<String, BTreeSet<i64>>,
    user: HashMap<String, BTreeSet<i64>>,
    prefix: HashMap<String, BTreeSet<String>>,
}

impl Index {
    fn load(conn: &Connection) -> Sql<Index> {
        let mut idx = Index::default();
        let text =
            |r: &rusqlite::Row, i| r.get::<_, Option<String>>(i).map(Option::unwrap_or_default);
        let mut stmt = conn.prepare("SELECT id, serial_number, pppoe FROM onus")?;
        let mut found = stmt.query([])?;
        while let Some(r) = found.next()? {
            let (id, sn, pppoe): (i64, String, String) = (r.get(0)?, text(r, 1)?, text(r, 2)?);
            let serial = normalize_serial(&sn);
            if !serial.is_empty() {
                idx.serial.entry(serial).or_default().insert(id);
            }
            let mac = normalize_mac(&sn);
            if !mac.is_empty() {
                idx.mac.entry(mac).or_default().insert(id);
            }
            if !pppoe.trim().is_empty() {
                idx.user
                    .entry(pppoe.trim().to_lowercase())
                    .or_default()
                    .insert(id);
            }
        }
        let mut stmt = conn.prepare("SELECT onu_id, caller_id, pppoe_user FROM onu_link_states")?;
        let mut found = stmt.query([])?;
        while let Some(r) = found.next()? {
            let (id, caller, user): (i64, String, String) = (r.get(0)?, text(r, 1)?, text(r, 2)?);
            let mac = normalize_mac(&caller);
            if !mac.is_empty() {
                idx.mac.entry(mac).or_default().insert(id);
            }
            if !user.trim().is_empty() {
                idx.user
                    .entry(user.trim().to_lowercase())
                    .or_default()
                    .insert(id);
            }
        }
        for mac in idx.mac.keys() {
            idx.prefix
                .entry(mac[..10].to_string())
                .or_default()
                .insert(mac.clone());
        }
        Ok(idx)
    }
}

/// (onu, peringkat 3=exact 2=high 1=possible, alasan)
type Candidate = (i64, u8, String);

fn near(a: &str, b: &str) -> bool {
    let tail = |s: &str| i16::from_str_radix(&s[10..], 16).unwrap_or(0);
    a[..10] == b[..10] && (tail(a) - tail(b)).abs() == 1
}

fn label(rank: u8) -> &'static str {
    match rank {
        3 => "exact",
        2 => "high",
        _ => "possible",
    }
}

/// (klasifikasi, onu, kandidat terurut)
fn evaluate(ev: &Evidence, idx: &Index) -> (&'static str, Option<i64>, Vec<Candidate>) {
    let mut found: HashMap<i64, (u8, String)> = HashMap::new();
    let mut add = |ids: Option<&BTreeSet<i64>>, rank: u8, reason: String| {
        for id in ids.into_iter().flatten() {
            if found.get(id).is_none_or(|(r, _)| rank > *r) {
                found.insert(*id, (rank, reason.clone()));
            }
        }
    };
    if !ev.serial.is_empty() {
        add(
            idx.serial.get(&ev.serial),
            3,
            format!("serial {}", ev.serial),
        );
    }
    for m in &ev.macs {
        add(idx.mac.get(m), 2, format!("MAC {m}"));
        for other in idx.prefix.get(&m[..10]).into_iter().flatten() {
            if near(m, other) {
                add(idx.mac.get(other), 1, format!("MAC {m} ≈ {other}"));
            }
        }
    }
    for u in &ev.users {
        add(idx.user.get(u), 1, format!("PPPoE {u}"));
    }
    let mut list: Vec<Candidate> = found
        .into_iter()
        .map(|(id, (rank, reason))| (id, rank, reason))
        .collect();
    list.sort_by_key(|c| (std::cmp::Reverse(c.1), c.0));
    let Some(best) = list.first().map(|c| c.1) else {
        return ("unmapped", None, list);
    };
    if list.iter().filter(|c| c.1 == best).count() > 1 {
        ("ambiguous", None, list)
    } else if best >= 2 {
        (label(best), Some(list[0].0), list)
    } else {
        ("possible", None, list)
    }
}

struct Link {
    id: i64,
    onu: i64,
    device: i64,
    confidence: String,
    pinned: bool,
    stale: bool,
}

const LINKS: &str = "SELECT id, onu_id, device_id, confidence, pinned, stale FROM acs_device_map";

fn link_row(r: &rusqlite::Row) -> Sql<Link> {
    Ok(Link {
        id: r.get(0)?,
        onu: r.get(1)?,
        device: r.get(2)?,
        confidence: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
        pinned: r.get::<_, Option<bool>>(4)?.unwrap_or(false),
        stale: r.get::<_, Option<bool>>(5)?.unwrap_or(false),
    })
}

fn links(conn: &Connection) -> Sql<Vec<Link>> {
    let mut stmt = conn.prepare(LINKS)?;
    let list = stmt.query_map([], link_row)?.collect();
    list
}

fn history(
    conn: &Connection,
    onu: i64,
    key: &str,
    action: &str,
    confidence: &str,
    by: &str,
    note: &str,
) -> Sql<()> {
    let note: String = note.chars().take(256).collect();
    conn.execute(
        "INSERT INTO acs_map_history (onu_id, device_key, action, confidence, by_user, note, at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            onu,
            key,
            action,
            confidence,
            by,
            (!note.is_empty()).then_some(note),
            db::now_stored()
        ],
    )?;
    Ok(())
}

fn device_key(conn: &Connection, id: i64) -> Sql<String> {
    Ok(conn
        .query_row(
            "SELECT device_key FROM acs_devices WHERE id = ?1",
            [id],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or_else(|| format!("#{id}")))
}

fn remove(conn: &Connection, link: i64) -> Sql<()> {
    conn.execute("DELETE FROM acs_device_map WHERE id = ?1", [link])?;
    Ok(())
}

/// Urutan kunci ringkasan mengikuti `str(dict)` Python (urutan pertama bertambah).
#[derive(Default)]
struct Stats(Vec<(&'static str, i64)>);

impl Stats {
    fn add(&mut self, key: &'static str) {
        match self.0.iter_mut().find(|s| s.0 == key) {
            Some(s) => s.1 += 1,
            None => self.0.push((key, 1)),
        }
    }
}

/// `reconcile_all()`; dipanggil di dalam transaksi.
fn reconcile(conn: &Connection, by: &str) -> Sql<Vec<(&'static str, i64)>> {
    let idx = Index::load(conn)?;
    let mut devices: Vec<(i64, String, Evidence)> = Vec::new();
    let mut stmt = conn.prepare("SELECT id, device_key, serial_number FROM acs_devices")?;
    let mut found = stmt.query([])?;
    while let Some(r) = found.next()? {
        let ev = Evidence {
            serial: normalize_serial(&r.get::<_, Option<String>>(2)?.unwrap_or_default()),
            ..Evidence::default()
        };
        devices.push((r.get(0)?, r.get(1)?, ev));
    }
    let position: HashMap<i64, usize> = devices.iter().enumerate().map(|(i, d)| (d.0, i)).collect();
    let mut stmt =
        conn.prepare("SELECT device_id, path, value FROM acs_parameters WHERE secret IS 0")?;
    let mut found = stmt.query([])?;
    while let Some(r) = found.next()? {
        if let Some(&i) = position.get(&r.get::<_, i64>(0)?) {
            let path: String = r.get(1)?;
            let value: String = r.get::<_, Option<String>>(2)?.unwrap_or_default();
            add_evidence(&mut devices[i].2, &path, &value);
        }
    }

    let mut live = HashSet::new();
    let mut stmt = conn.prepare("SELECT id FROM onus")?;
    for id in stmt.query_map([], |r| r.get::<_, i64>(0))? {
        live.insert(id?);
    }
    for m in links(conn)? {
        if !live.contains(&m.onu) {
            let key = device_key(conn, m.device)?;
            history(
                conn,
                m.onu,
                &key,
                "unlink",
                &m.confidence,
                by,
                "ONU sudah dihapus",
            )?;
            remove(conn, m.id)?;
        }
    }
    // Kunci = device_id; `taken` memetakan onu → device pemegang.
    let mut maps: HashMap<i64, Link> = links(conn)?.into_iter().map(|m| (m.device, m)).collect();
    let mut taken: HashMap<i64, i64> = maps.values().map(|m| (m.onu, m.device)).collect();
    let now = db::now_stored();
    let mut stats = Stats::default();

    let results: Vec<_> = devices.iter().map(|d| evaluate(&d.2, &idx)).collect();
    let mut claims: HashMap<i64, usize> = HashMap::new();
    for (class, onu, _) in &results {
        if let (true, Some(onu)) = (matches!(*class, "exact" | "high"), onu) {
            *claims.entry(*onu).or_default() += 1;
        }
    }

    for ((device, key, _), (class, onu, cands)) in devices.iter().zip(&results) {
        let (device, mut class, mut onu) = (*device, *class, *onu);
        let mut auto = matches!(class, "exact" | "high");
        if auto && onu.is_some_and(|o| claims.get(&o).is_some_and(|n| *n > 1)) {
            (class, onu, auto) = ("ambiguous", None, false);
        }
        if let Some(current) = maps.get_mut(&device) {
            if current.pinned {
                stats.add("manual");
                continue;
            }
            if auto && onu == Some(current.onu) {
                conn.execute(
                    "UPDATE acs_device_map SET checked_at = ?2, confidence = ?3, stale = 0 WHERE id = ?1",
                    params![current.id, now, class],
                )?;
                current.confidence = class.into();
                if current.stale {
                    current.stale = false;
                    history(
                        conn,
                        current.onu,
                        key,
                        "restore",
                        class,
                        by,
                        "bukti kembali cocok",
                    )?;
                }
                stats.add("kept");
                continue;
            }
            if !current.stale {
                current.stale = true;
                conn.execute(
                    "UPDATE acs_device_map SET stale = 1, checked_at = ?2 WHERE id = ?1",
                    params![current.id, now],
                )?;
                let why = if class == "unmapped" {
                    "bukti tidak lagi cocok".to_string()
                } else {
                    format!("bukti sekarang: {class}")
                };
                history(
                    conn,
                    current.onu,
                    key,
                    "stale",
                    &current.confidence,
                    by,
                    &why,
                )?;
                stats.add("stale");
            }
            if !(auto && onu != Some(current.onu)) {
                continue;
            }
            history(
                conn,
                current.onu,
                key,
                "unlink",
                &current.confidence,
                by,
                "diganti tautan baru",
            )?;
            taken.remove(&current.onu);
            remove(conn, current.id)?;
            maps.remove(&device);
        }

        let Some(onu) = onu.filter(|_| auto) else {
            stats.add(class);
            continue;
        };
        if let Some(holder) = taken.get(&onu).and_then(|d| maps.get(d)) {
            if holder.pinned || !holder.stale {
                stats.add("conflict");
                continue;
            }
            let old = device_key(conn, holder.device)?;
            let note = format!("diganti {key}");
            history(conn, onu, &old, "replace", &holder.confidence, by, &note)?;
            let (id, dev) = (holder.id, holder.device);
            maps.remove(&dev);
            remove(conn, id)?;
        }
        let reason = cands
            .iter()
            .find(|c| c.0 == onu)
            .map_or("", |c| c.2.as_str());
        let short: String = reason.chars().take(256).collect();
        conn.execute(
            "INSERT INTO acs_device_map (onu_id, device_id, confidence, reason, pinned, stale,
             linked_at, linked_by, checked_at) VALUES (?1, ?2, ?3, ?4, 0, 0, ?5, ?6, ?5)",
            params![onu, device, class, short, now, by],
        )?;
        maps.insert(
            device,
            Link {
                id: conn.last_insert_rowid(),
                onu,
                device,
                confidence: class.into(),
                pinned: false,
                stale: false,
            },
        );
        taken.insert(onu, device);
        history(conn, onu, key, "link", class, by, reason)?;
        stats.add("linked");
    }
    match stats.0.iter_mut().find(|s| s.0 == "devices") {
        Some(s) => s.1 = devices.len() as i64,
        None => stats.0.push(("devices", devices.len() as i64)),
    }
    Ok(stats.0)
}

/// Klasifikasi & 5 kandidat teratas untuk perangkat tanpa tautan.
fn evidence(conn: &Connection, id: i64) -> Sql<Evidence> {
    let serial: Option<String> = conn.query_row(
        "SELECT serial_number FROM acs_devices WHERE id = ?1",
        [id],
        |r| r.get(0),
    )?;
    let mut ev = Evidence {
        serial: normalize_serial(&serial.unwrap_or_default()),
        ..Evidence::default()
    };
    let mut stmt = conn
        .prepare("SELECT path, value FROM acs_parameters WHERE device_id = ?1 AND secret IS 0")?;
    let mut found = stmt.query([id])?;
    while let Some(r) = found.next()? {
        let path: String = r.get(0)?;
        let value: String = r.get::<_, Option<String>>(1)?.unwrap_or_default();
        add_evidence(&mut ev, &path, &value);
    }
    drop(found);
    drop(stmt);
    Ok(ev)
}

/// `candidates_for_onu`: perangkat ACS yang buktinya menunjuk ONU ini.
pub(crate) fn candidates_for_onu(conn: &Connection, onu: i64) -> Sql<Vec<Value>> {
    let idx = Index::load(conn)?;
    let devices: Vec<(i64, String)> = conn
        .prepare("SELECT id, device_key FROM acs_devices ORDER BY id")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Sql<_>>()?;
    let mut found = Vec::new();
    for (id, key) in devices {
        let (_, _, cands) = evaluate(&evidence(conn, id)?, &idx);
        for (target, rank, reason) in cands {
            if target == onu {
                found.push((
                    rank,
                    json!({"device_id": id, "device_key": key,
                    "confidence": label(rank), "reason": reason}),
                ));
            }
        }
    }
    found.sort_by_key(|b| std::cmp::Reverse(b.0));
    Ok(found.into_iter().map(|(_, v)| v).collect())
}

pub(crate) fn classify(
    conn: &Connection,
    devices: &[i64],
) -> Sql<HashMap<i64, (&'static str, Vec<Value>)>> {
    let idx = Index::load(conn)?;
    let mut out = HashMap::new();
    for &id in devices {
        let ev = evidence(conn, id)?;
        let (class, _, cands) = evaluate(&ev, &idx);
        let mut list = Vec::new();
        for (onu, rank, reason) in cands.into_iter().take(5) {
            let name: Option<String> = conn
                .query_row("SELECT name FROM onus WHERE id = ?1", [onu], |r| r.get(0))
                .optional()?
                .flatten();
            list.push(
                json!({"onu_id": onu, "confidence": label(rank), "reason": reason,
                             "onu_name": name}),
            );
        }
        out.insert(id, (class, list));
    }
    Ok(out)
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum MapOp {
    Link,
    Unlink(i64),
    Reconcile,
}

fn note(action: &'static str, target: String, detail: String) -> Note {
    Note {
        action,
        category: "acs",
        target,
        detail,
    }
}

/// `int(data.get(k))` untuk bentuk polos; selain itu Python yang menjawab.
fn integer(value: Option<&Value>) -> Option<i64> {
    match value? {
        Value::Number(n) => n.as_i64(),
        Value::String(s) if s.len() <= 9 && s.bytes().all(|b| b.is_ascii_digit()) => s.parse().ok(),
        _ => None,
    }
}

fn link_dict(conn: &Connection, onu: i64) -> Sql<Value> {
    let mut list = rows(
        conn,
        "SELECT m.onu_id, o.name AS onu_name, o.serial_number AS onu_serial, m.confidence, m.reason,
                m.pinned, m.stale, m.linked_at, m.linked_by, m.checked_at
         FROM acs_device_map m LEFT JOIN onus o ON o.id = m.onu_id WHERE m.onu_id = ?1",
        [onu],
    )?;
    let Some(mut row) = list.pop() else {
        return Ok(Value::Null);
    };
    for flag in ["pinned", "stale"] {
        let on = row[flag].as_i64().is_some_and(|v| v != 0) || row[flag] == Value::Bool(true);
        row.insert(flag.into(), json!(on));
    }
    olt::utc(&mut row, "linked_at", "+00:00");
    olt::utc(&mut row, "checked_at", "+00:00");
    Ok(Value::Object(row))
}

/// `manual_link`; `None` = tidak ada (Python menjawab 404).
fn manual(conn: &Connection, me: &Me, data: &Map<String, Value>) -> Sql<Option<Reply>> {
    let (Some(device), Some(onu)) = (integer(data.get("device_id")), integer(data.get("onu_id")))
    else {
        return Ok(None);
    };
    let replace = match data.get("replace") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        _ => return Ok(None),
    };
    let key: Option<String> = conn
        .query_row(
            "SELECT device_key FROM acs_devices WHERE id = ?1",
            [device],
            |r| r.get(0),
        )
        .optional()?;
    let known = conn
        .query_row("SELECT 1 FROM onus WHERE id = ?1", [onu], |_| Ok(()))
        .optional()?;
    let (Some(key), Some(())) = (key, known) else {
        return Ok(None);
    };
    let all = links(conn)?;
    let by_device = all.iter().find(|m| m.device == device);
    let by_onu = all.iter().find(|m| m.onu == onu);
    let me_name = me.username.as_str();
    let same = matches!((by_device, by_onu), (Some(a), Some(b)) if a.id == b.id);
    match by_device {
        Some(m) if same => {
            if !m.pinned {
                conn.execute(
                    "UPDATE acs_device_map SET pinned = 1, confidence = 'manual', stale = 0,
                     linked_by = ?2, checked_at = ?3 WHERE id = ?1",
                    params![m.id, me_name, db::now_stored()],
                )?;
                history(conn, onu, &key, "link", "manual", me_name, "dikunci manual")?;
            }
        }
        _ => {
            let others: Vec<&Link> = [by_device, by_onu].into_iter().flatten().collect();
            if !others.is_empty() && !replace {
                return Ok(crate::admin::status(
                    StatusCode::CONFLICT,
                    json!({"success": false,
                        "message": "ONU atau perangkat sudah tertaut ke pasangan lain; ganti tautan lama?"}),
                ));
            }
            for m in others {
                let old = device_key(conn, m.device)?;
                history(
                    conn,
                    m.onu,
                    &old,
                    "replace",
                    &m.confidence,
                    me_name,
                    "diganti tautan manual",
                )?;
                remove(conn, m.id)?;
            }
            let now = db::now_stored();
            conn.execute(
                "INSERT INTO acs_device_map (onu_id, device_id, confidence, reason, pinned, stale,
                 linked_at, linked_by, checked_at)
                 VALUES (?1, ?2, 'manual', 'ditautkan manual', 1, 0, ?3, ?4, ?3)",
                params![onu, device, now, me_name],
            )?;
            history(conn, onu, &key, "link", "manual", me_name, "tautan manual")?;
        }
    }
    Ok(saved(
        json!({"success": true, "map": link_dict(conn, onu)?}),
        note(
            "acs_map_link",
            format!("ONU {onu}"),
            format!("{key} (manual)"),
        ),
    ))
}

/// Dipanggil di dalam transaksi; `None` = diserahkan ke Python.
pub fn run(conn: &Connection, me: &Me, op: MapOp, data: &Map<String, Value>) -> Sql<Option<Reply>> {
    match op {
        MapOp::Link => manual(conn, me, data),
        MapOp::Unlink(onu) => {
            let Some(m) = links(conn)?.into_iter().find(|m| m.onu == onu) else {
                return Ok(None);
            };
            let key = device_key(conn, m.device)?;
            history(
                conn,
                onu,
                &key,
                "unlink",
                &m.confidence,
                &me.username,
                "dilepas manual",
            )?;
            remove(conn, m.id)?;
            Ok(saved(
                json!({"success": true}),
                note("acs_map_unlink", format!("ONU {onu}"), String::new()),
            ))
        }
        MapOp::Reconcile => {
            let stats = reconcile(conn, &me.username)?;
            let text: Vec<String> = stats.iter().map(|(k, v)| format!("'{k}': {v}")).collect();
            let body: Map<String, Value> = stats
                .iter()
                .map(|(k, v)| (k.to_string(), json!(v)))
                .collect();
            Ok(saved(
                json!({"success": true, "stats": body}),
                note(
                    "acs_map_reconcile",
                    String::new(),
                    format!("{{{}}}", text.join(", ")),
                ),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalisasi() {
        assert_eq!(normalize_serial("48575443abcd1234"), "HWTCABCD1234");
        assert_eq!(normalize_serial("zteg-c8a1b2c3"), "ZTEGC8A1B2C3");
        assert_eq!(normalize_mac("AA:BB:CC:00:11:22"), "aabbcc001122");
        assert_eq!(normalize_mac("000000000000"), "");
        assert!(mac_param("Device.Ethernet.Link.2.MACAddress"));
        assert!(!mac_param("Device.Hosts.Host.2.MACAddress"));
    }
}
