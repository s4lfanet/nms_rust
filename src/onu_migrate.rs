//! Pindah ONU: satuan, massal (satu OLT), dan antar-OLT, sama dengan
//! `migrate_onu`, `migrate_onu_batch`, dan `migrate_cross_olt`. Berbeda dari
//! Python demi keamanan: penolakan OLT saat mendaftar diperiksa lalu ONU
//! dikembalikan, OLT tujuan dihubungi sebelum ONU lama dihapus, dan migrasi
//! massal menolak ONU milik OLT lain. Sesudah perintah pertama terkirim tidak
//! ada fallback.

use crate::admin::{self, Me, Note, Reply};
use crate::config::Config;
use crate::onu_action::{deregister_at, enter, send, SILENT};
use crate::onu_cli::{olt_cli, Cli};
use crate::onu_replace::epon_mac;
use crate::telnet::Telnet;
use rusqlite::{params, Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};
use std::collections::HashSet;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum MigrateOp {
    Single(i64),
    Batch(i64),
    Cross,
}

#[derive(Clone, Copy)]
struct Place {
    frame: i64,
    slot: i64,
    port: i64,
    number: i64,
}

impl Place {
    fn label(&self) -> String {
        let Place {
            frame,
            slot,
            port,
            number,
        } = self;
        format!("{frame}/{slot}/{port}:{number}")
    }
}

struct Row {
    olt: i64,
    at: Place,
    serial: String,
    kind: String,
    name: String,
    description: String,
    epon: bool,
}

fn load(conn: &Connection, id: i64) -> Sql<Option<Row>> {
    conn.query_row(
        "SELECT olt_id, frame, slot, port, onu_id, serial_number, onu_type, name,
                description, card
         FROM onus WHERE id = ?1",
        [id],
        |r| {
            let text = |i| r.get::<_, Option<String>>(i).map(Option::unwrap_or_default);
            let number = |i| r.get::<_, Option<i64>>(i).map(Option::unwrap_or_default);
            let kind = text(6)?;
            Ok(Row {
                olt: r.get(0)?,
                at: Place {
                    frame: number(1)?,
                    slot: number(2)?,
                    port: number(3)?,
                    number: number(4)?,
                },
                serial: text(5)?,
                kind: if kind.is_empty() {
                    "ZTE-F609".into()
                } else {
                    kind
                },
                name: text(7)?,
                description: text(8)?,
                epon: text(9)?.eq_ignore_ascii_case("epon"),
            })
        },
    )
    .optional()
}

/// `sanitize_cli_text`; None = ditolak.
fn clean(value: &str, max: usize) -> Option<String> {
    let value = value.trim();
    let bad = |c: char| c.is_ascii_control() || ";|&`$<>\"'\\".contains(c);
    (value.chars().count() <= max && !value.chars().any(bad)).then(|| value.replace(' ', "_"))
}

fn token(value: &str) -> Option<String> {
    clean(value, 32).filter(|v| !v.is_empty() && !v.contains('?'))
}

/// Perintah `onu N type ...`; None = tipe/serial tidak aman untuk CLI.
fn command(row: &Row, number: i64) -> Option<String> {
    let kind = token(&row.kind)?;
    let serial = token(&row.serial)?;
    Some(if !row.epon {
        format!("onu {number} type {kind} sn {serial}")
    } else if serial.starts_with("EPON-") {
        format!("onu {number} type {kind}")
    } else {
        format!("onu {number} type {kind} mac {}", epon_mac(&serial))
    })
}

fn register(tn: &mut Telnet, row: &Row, to: Place) -> Result<(), String> {
    let kind = if row.epon { "epon" } else { "gpon" };
    let Some(line) = command(row, to.number) else {
        return Err("Tipe atau serial ONU tidak valid untuk CLI".into());
    };
    let Place {
        frame, slot, port, ..
    } = to;
    let outcome = enter(tn, &format!("interface {kind}-olt_{frame}/{slot}/{port}"))
        .and_then(|()| send(tn, &line));
    let _ = tn.command("end", 5);
    outcome
}

/// Nama dan deskripsi (beserta service bawaan `configure_onu_profile`).
/// Kegagalan di sini diabaikan: ONU sudah terdaftar.
fn profile(tn: &mut Telnet, row: &Row, to: Place) -> Option<()> {
    if row.name.is_empty() && row.description.is_empty() {
        return None;
    }
    let name = clean(&row.name, 64)?;
    let description = clean(&row.description, 128)?;
    let kind = if row.epon { "epon" } else { "gpon" };
    tn.command("configure terminal", 5)?;
    let out = tn
        .command(&format!("interface {kind}-onu_{}", to.label()), 5)?
        .to_lowercase();
    if out.contains("error") || out.contains("invalid") {
        return None;
    }
    let failed = |out: String| out.contains('%') && out.to_lowercase().contains("error");
    if row.epon {
        tn.command(&format!("property description $${name}$${description}"), 5)?;
    } else {
        if !name.is_empty() {
            tn.command(&format!("name {name}"), 5)?;
        }
        if !description.is_empty() {
            tn.command(&format!("description {description}"), 5)?;
        }
        for tcont in [
            "tcont 1 name VLAN0100 profile default",
            "tcont 1 profile default",
        ] {
            if !failed(tn.command(tcont, 5)?) {
                break;
            }
        }
        tn.command("gemport 1 tcont 1", 5)?;
    }
    tn.command("service-port 1 vport 1 user-vlan 100 vlan 100", 5)?;
    Some(())
}

enum Failure {
    /// Belum ada yang berubah, atau ONU lama masih ada.
    Deregister(String),
    /// ONU lama sudah dihapus; pesan menjelaskan hasil pengembaliannya.
    Register(String, &'static str),
}

/// Hapus dari posisi lama, daftarkan di `to`. `target` None = OLT yang sama.
fn transfer(source: &Cli, target: Option<&Cli>, row: &Row, to: Place) -> Result<(), Failure> {
    let offline = || "Telnet connection failed".to_string();
    if command(row, to.number).is_none() {
        let why = "Tipe atau serial ONU tidak valid untuk CLI";
        return Err(Failure::Deregister(why.into()));
    }
    // OLT tujuan dihubungi dulu agar ONU tidak dihapus bila ia mati.
    let mut other = match target {
        Some(cli) => Some(
            cli.login()
                .ok_or_else(|| Failure::Deregister(format!("OLT tujuan: {}", offline())))?,
        ),
        None => None,
    };
    let mut tn = source
        .login()
        .ok_or_else(|| Failure::Deregister(offline()))?;
    let old = row.at;
    let kind = if row.epon { "epon" } else { "gpon" };
    let port = format!("{}/{}/{}", old.frame, old.slot, old.port);
    let iface = format!("{kind}-onu_{}", old.label());
    let removed = deregister_at(&mut tn, kind, &port, &old.number.to_string(), &iface);
    let _ = tn.command("end", 5);
    removed.map_err(Failure::Deregister)?;

    let destination = other.as_mut().unwrap_or(&mut tn);
    if let Err(why) = register(destination, row, to) {
        // Tanpa jawaban, pendaftaran mungkin berhasil: jangan daftarkan dua kali.
        let after = if why == SILENT {
            "Status di PON baru tidak diketahui — periksa OLT sebelum mengulang."
        } else if register(&mut tn, row, old).is_ok() {
            "Rolled back to old PON."
        } else {
            "Gagal mengembalikan ke PON lama — daftarkan ONU secara manual."
        };
        return Err(Failure::Register(why, after));
    }
    let _ = profile(destination, row, to);
    let _ = destination.command("end", 5);
    Ok(())
}

fn integer(value: &Value) -> Option<i64> {
    match value {
        Value::Number(n) => n.as_i64(),
        Value::String(s) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => {
            s.parse().ok()
        }
        _ => None,
    }
}

fn used(conn: &Connection, olt: i64, to: (i64, i64, i64), except: i64) -> Sql<HashSet<i64>> {
    let mut query = conn.prepare(
        "SELECT onu_id FROM onus
         WHERE olt_id = ?1 AND frame = ?2 AND slot = ?3 AND port = ?4 AND id != ?5
           AND onu_id IS NOT NULL",
    )?;
    let found = query.query_map(params![olt, to.0, to.1, to.2, except], |r| r.get(0))?;
    found.collect()
}

fn free(used: &HashSet<i64>) -> Option<i64> {
    (1..=128).find(|i| !used.contains(i))
}

fn moved(conn: &Connection, id: i64, to: Place) -> Sql<()> {
    conn.execute(
        "UPDATE onus SET frame = ?1, slot = ?2, port = ?3, onu_id = ?4 WHERE id = ?5",
        params![to.frame, to.slot, to.port, to.number, id],
    )?;
    Ok(())
}

fn single(
    conn: &Connection,
    cfg: &Config,
    id: i64,
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    // Tanpa tujuan sama sekali, biarkan Python yang menjawab.
    if !data.contains_key("card") && !data.contains_key("pon") {
        return Ok(None);
    }
    if data.get("register_mode").is_some_and(|m| m != "cli") {
        return Ok(None);
    }
    let Some(row) = load(conn, id)? else {
        return Ok(None);
    };
    let pick = |key: &str, default: i64| data.get(key).map_or(Some(default), integer);
    let (Some(slot), Some(port)) = (pick("card", row.at.slot), pick("pon", row.at.port)) else {
        return Ok(None);
    };
    let auto = data.get("onu_id_mode").is_none_or(|m| m == "auto");
    let number = if auto {
        free(&used(conn, row.olt, (row.at.frame, slot, port), id)?)
    } else {
        pick("onu_id_value", row.at.number).filter(|n| (1..=128).contains(n))
    };
    let Some(number) = number else {
        return Ok(None);
    };
    if row.serial.is_empty() {
        return Ok(None);
    }
    let Some(cli) = olt_cli(conn, cfg, row.olt)? else {
        return Ok(None);
    };
    let to = Place {
        frame: row.at.frame,
        slot,
        port,
        number,
    };
    let body = match transfer(&cli, None, &row, to) {
        Ok(()) => {
            moved(conn, id, to)?;
            let message = format!("ONU migrated from {} to {}", row.at.label(), to.label());
            json!({"success": true, "message": message})
        }
        Err(Failure::Deregister(why)) => {
            json!({"success": false, "message": format!("Deregister failed: {why}")})
        }
        Err(Failure::Register(why, after)) => json!({"success": false,
            "message": format!("Register on new PON failed: {why}. {after}")}),
    };
    Ok(admin::ok(body))
}

/// Massal (`target` None) atau antar-OLT.
fn many(
    conn: &Connection,
    cfg: &Config,
    source: i64,
    target: Option<i64>,
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    let ids: Option<Vec<i64>> = data
        .get("onu_ids")
        .and_then(Value::as_array)
        .and_then(|list| list.iter().map(Value::as_i64).collect());
    let number = |key: &str| data.get(key).and_then(integer).filter(|n| *n > 0);
    let (Some(ids), Some(slot), Some(port)) = (ids, number("card"), number("pon")) else {
        return Ok(None);
    };
    if ids.is_empty() || ids.len() > 512 {
        return Ok(None);
    }
    let name = |olt: i64| {
        conn.query_row(
            "SELECT COALESCE(name, '') FROM olts WHERE id = ?1",
            [olt],
            |r| r.get::<_, String>(0),
        )
        .optional()
    };
    let Some(from_name) = name(source)? else {
        return Ok(None);
    };
    let Some(from) = olt_cli(conn, cfg, source)? else {
        return Ok(None);
    };
    let other = match target {
        None => None,
        Some(olt) => match (name(olt)?, olt_cli(conn, cfg, olt)?) {
            (Some(label), Some(cli)) => Some((olt, label, cli)),
            _ => return Ok(None),
        },
    };
    let destination = other.as_ref().map_or(source, |o| o.0);
    let mut taken = used(conn, destination, (1, slot, port), 0)?;
    let auto = data.get("onu_id_mode").is_none_or(|m| m == "auto");
    let (mut details, mut migrated) = (Vec::new(), 0usize);
    for &id in &ids {
        let Some(row) = load(conn, id)? else {
            details.push(json!({"id": id, "success": false, "message": "ONU not found"}));
            continue;
        };
        let was = row.at.label();
        let mut fail = |message: String| {
            details.push(json!({"id": id, "onu_id_str": was, "success": false,
                "message": message}));
        };
        if row.olt != source {
            let owner = if other.is_some() { "source" } else { "this" };
            fail(format!("ONU does not belong to {owner} OLT"));
            continue;
        }
        if row.serial.is_empty() {
            fail("No serial number".into());
            continue;
        }
        let onward = if other.is_some() {
            " on target PON"
        } else {
            ""
        };
        let new = if auto {
            match free(&taken) {
                Some(n) => n,
                None => {
                    fail(format!("No available ONU IDs{onward}"));
                    continue;
                }
            }
        } else {
            let wanted = data
                .get("onu_id_value")
                .map_or(Some(row.at.number), integer);
            match wanted {
                None => {
                    fail("Invalid ONU ID".into());
                    continue;
                }
                Some(n) if !(1..=128).contains(&n) => {
                    fail("ONU ID must be 1-128".into());
                    continue;
                }
                Some(n) if taken.contains(&n) => {
                    fail(format!("ONU ID {n} already used{onward}"));
                    continue;
                }
                Some(n) => n,
            }
        };
        let to = Place {
            frame: if other.is_some() { 1 } else { row.at.frame },
            slot,
            port,
            number: new,
        };
        match transfer(&from, other.as_ref().map(|o| &o.2), &row, to) {
            Err(Failure::Deregister(why)) => {
                let at = if other.is_some() {
                    " from source OLT"
                } else {
                    ""
                };
                fail(format!("Deregister{at} failed: {why}"));
                continue;
            }
            Err(Failure::Register(why, after)) => {
                let at = if other.is_some() {
                    " on target OLT"
                } else {
                    ""
                };
                fail(format!("Register{at} failed: {why}. {after}"));
                continue;
            }
            Ok(()) => {}
        }
        let new_label = to.label();
        let message = match &other {
            None => {
                moved(conn, id, to)?;
                format!("Migrated to {new_label}")
            }
            Some((olt, label, _)) => {
                conn.execute(
                    "UPDATE onus SET olt_id = ?1, frame = ?2, slot = ?3, port = ?4, onu_id = ?5,
                        status = 'offline', rx_power = NULL, tx_power = NULL,
                        onu_rx_power = NULL, distance = NULL, last_dereg_reason = ''
                     WHERE id = ?6",
                    params![olt, to.frame, to.slot, to.port, to.number, id],
                )?;
                format!("Migrated to {label} {new_label}")
            }
        };
        taken.insert(new);
        migrated += 1;
        details.push(json!({"id": id, "onu_id_str": new_label, "success": true,
            "message": message, "new_onu_id_str": new_label}));
    }
    let failed = ids.len() - migrated;
    let body = json!({"success": migrated > 0, "migrated": migrated, "failed": failed,
        "total": ids.len(), "details": details});
    Ok(match other {
        None => admin::ok(body),
        Some((_, to_name, _)) => admin::saved(
            body,
            Note {
                action: "migrate_cross_olt",
                category: "system",
                target: String::new(),
                detail: format!(
                    "Source OLT {from_name} → Target OLT {to_name}: {migrated} migrated, \
                     {failed} failed"
                ),
            },
        ),
    })
}

pub fn run(
    conn: &Connection,
    cfg: &Config,
    me: &Me,
    op: MigrateOp,
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    if !cfg.telnet || !me.has("configure_onu") {
        return Ok(None);
    }
    match op {
        MigrateOp::Single(id) => single(conn, cfg, id, data),
        MigrateOp::Batch(olt) => many(conn, cfg, olt, None, data),
        MigrateOp::Cross => {
            let id = |key: &str| data.get(key).and_then(integer).filter(|v| *v > 0);
            match (id("source_olt_id"), id("target_olt_id")) {
                (Some(source), Some(target)) if source != target => {
                    many(conn, cfg, source, Some(target), data)
                }
                _ => Ok(None),
            }
        }
    }
}

pub fn route(method: &str, parts: &[&str]) -> Option<MigrateOp> {
    let number = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| s.parse().ok())
            .flatten()
    };
    Some(match (method, parts) {
        ("POST", ["onu", id, "migrate"]) => MigrateOp::Single(number(id)?),
        ("POST", ["olt", id, "migrate-batch"]) => MigrateOp::Batch(number(id)?),
        ("POST", ["olt", "migrate-cross-olt"]) => MigrateOp::Cross,
        _ => return None,
    })
}
