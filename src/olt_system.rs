//! Deteksi kartu lewat CLI (`show card`) dan konfigurasi sistem OLT
//! (community SNMP dan user admin), dari routes_olt_settings.py.

use crate::{
    admin::{self, Me, Note, Reply},
    config::Config,
    olt,
    onu_cli::olt_cli,
    telnet::Telnet,
};
use regex::Regex;
use rusqlite::{params, Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum SystemOp {
    Discover(i64),
    Configure(i64),
}

pub fn route(method: &str, path: &str) -> Option<SystemOp> {
    if method != "POST" {
        return None;
    }
    let (id, what) = path.strip_prefix("/api/olt/")?.split_once('/')?;
    let digits = !id.is_empty() && id.len() <= 9 && id.bytes().all(|b| b.is_ascii_digit());
    let id: i64 = digits.then(|| id.parse().ok()).flatten()?;
    match what {
        "discover-slots" => Some(SystemOp::Discover(id)),
        "system-config" => Some(SystemOp::Configure(id)),
        _ => None,
    }
}

struct Card {
    rack: i64,
    shelf: i64,
    slot: i64,
    cfg_type: String,
    real_type: String,
    status: String,
    ports: i64,
}

impl Card {
    fn kind(&self) -> &str {
        if self.real_type.is_empty() {
            &self.cfg_type
        } else {
            &self.real_type
        }
    }
}

fn parse_cards(output: &str) -> Vec<Card> {
    output
        .lines()
        .filter_map(|line| {
            let line = line.trim();
            if line.starts_with('-') || line.starts_with("Rack") || line.starts_with("Slot") {
                return None;
            }
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 4 {
                return None;
            }
            let real = parts.get(4).filter(|p| p.chars().all(char::is_alphabetic));
            let ports = parts
                .get(5)
                .filter(|p| p.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|p| p.parse().ok())
                .unwrap_or(0);
            Some(Card {
                rack: parts[0].parse().ok()?,
                shelf: parts[1].parse().ok()?,
                slot: parts[2].parse().ok()?,
                cfg_type: parts[3].into(),
                real_type: real.map_or_else(String::new, |p| (*p).into()),
                status: parts.last()?.to_uppercase(),
                ports,
            })
        })
        .collect()
}

/// (nomor, level, rpm)
fn parse_fans(output: &str) -> Vec<(i64, String, i64)> {
    let mut fans = Vec::new();
    let mut table = false;
    for line in output.lines().map(str::trim) {
        if line.contains("FanUnitId") && line.contains("ActualSpeed") {
            table = true;
            continue;
        }
        if !table || line.is_empty() || line.starts_with("---") {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 3 {
            match (parts[0].parse(), parts[2].parse()) {
                (Ok(number), Ok(rpm)) => fans.push((number, parts[1].into(), rpm)),
                _ => table = false,
            }
        } else if !line.starts_with(|c: char| c.is_ascii_digit()) {
            table = false;
        }
    }
    fans
}

/// slot → (cpu 1 menit, memori %, memori MB)
fn parse_process(output: &str) -> Vec<(i64, i64, i64, i64)> {
    let percent = |s: &str| s.trim_end_matches('%').parse::<i64>().ok();
    output
        .lines()
        .filter_map(|line| {
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() < 8 || !parts[0].bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            percent(parts[3])?;
            percent(parts[5])?;
            Some((
                parts[2].parse().ok()?,
                percent(parts[4])?,
                percent(parts[7])?,
                parts[6].parse().ok()?,
            ))
        })
        .collect()
}

fn temperature(fan_output: &str, card_output: &str) -> Option<i64> {
    let first = |pattern: &str, text: &str| -> Option<i64> {
        Regex::new(pattern).ok()?.captures(text)?[1].parse().ok()
    };
    let env = first(r"Environment Temperature\s*:\s*(\d+)", fan_output);
    match env {
        Some(t) if t != 0 => env,
        _ => first(r"(\d+)\s*°?C", card_output).or(env),
    }
}

/// Perintah baca saja: apa pun yang gagal diserahkan ke Python.
fn discover(conn: &Connection, mut tn: Telnet, id: i64, name: String) -> Sql<Option<Reply>> {
    let Some(card_output) = tn.command("show card", 15) else {
        return Ok(None);
    };
    let cards = parse_cards(&card_output);
    let (Some(fan_output), Some(process_output)) =
        (tn.command("show fan", 15), tn.command("show process", 15))
    else {
        return Ok(None);
    };
    let _ = tn.write("exit");
    if cards.is_empty() {
        return Ok(None);
    }
    let fans = parse_fans(&fan_output);
    let load = parse_process(&process_output);

    let tx = conn.unchecked_transaction()?;
    tx.execute("DELETE FROM olt_cards WHERE olt_id = ?1", [id])?;
    for card in &cards {
        tx.execute(
            "INSERT INTO olt_cards (olt_id, slot, card_type, status, total_ports, cpu_usage,
                memory_usage, memory_total, ports_up, ports_down, ports_shutdown)
             VALUES (?1, ?2, ?3, ?4, ?5, 0, 0, 0, 0, 0, 0)",
            params![id, card.slot, card.kind(), card.status, card.ports],
        )?;
    }
    if !fans.is_empty() {
        tx.execute("DELETE FROM fans WHERE olt_id = ?1", [id])?;
        for (number, level, rpm) in &fans {
            tx.execute(
                "INSERT INTO fans (olt_id, fan_number, status, rpm, speed_level)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    id,
                    number,
                    if *rpm > 0 { "online" } else { "offline" },
                    rpm,
                    format!("Standard ({level})")
                ],
            )?;
        }
    }
    tx.commit()?;

    let listed: Vec<Value> = cards
        .iter()
        .map(|c| {
            let mut row = json!({
                "slot": c.slot, "rack": c.rack, "shelf": c.shelf, "type": c.kind(),
                "cfg_type": c.cfg_type, "real_type": c.real_type, "status": c.status,
                "port_count": c.ports,
            });
            if let Some(p) = load.iter().rev().find(|p| p.0 == c.slot) {
                row["cpu"] = json!(p.1);
                row["memory"] = json!(p.2);
                row["memory_total"] = json!(p.3);
            }
            row
        })
        .collect();
    let fans: Vec<Value> = fans
        .iter()
        .map(|(number, level, rpm)| {
            json!({
                "number": number, "status": if *rpm > 0 { "online" } else { "offline" },
                "rpm": rpm, "speed_level": format!("Standard ({level})"),
            })
        })
        .collect();
    let count = listed.len();
    Ok(admin::saved(
        json!({
            "success": true, "message": format!("Discovered {count} card(s) from OLT"),
            "cards": listed, "fans": fans,
            "temperature": temperature(&fan_output, &card_output),
        }),
        Note {
            action: "olt_discover_slots",
            category: "olt",
            detail: format!("Discovered {count} cards via CLI"),
            target: name,
        },
    ))
}

struct Wanted {
    ro: String,
    rw: String,
    user: String,
    password: String,
}

fn wanted(data: &Map<String, Value>) -> Option<Wanted> {
    let field = |key: &str| {
        let value = match data.get(key) {
            None | Some(Value::Null) => "",
            Some(value) => value.as_str()?,
        }
        .trim();
        (!value.chars().any(char::is_control)).then(|| value.to_string())
    };
    let wanted = Wanted {
        ro: field("snmp_community_ro")?,
        rw: field("snmp_community_rw")?,
        user: field("admin_username")?,
        password: field("admin_password")?,
    };
    (!(wanted.ro.is_empty() && wanted.rw.is_empty() && wanted.user.is_empty())).then_some(wanted)
}

/// (perintah, yang dicatat di log)
fn commands(w: &Wanted) -> Vec<(String, String)> {
    let same = |c: String| (c.clone(), c);
    let mut list = Vec::new();
    if !w.ro.is_empty() {
        if w.ro != "public" {
            list.push(same("no snmp-server community public".into()));
        }
        list.push(same(format!("snmp-server community {} ro", w.ro)));
    }
    if !w.rw.is_empty() {
        list.push(same(format!("snmp-server community {} rw", w.rw)));
    }
    if !w.user.is_empty() && !w.password.is_empty() {
        list.push((
            format!("username {} password {} level 15", w.user, w.password),
            format!("username {} password *** level 15", w.user),
        ));
    }
    list.push(same("end".into()));
    list.push(same("write".into()));
    list
}

fn rejected(output: &str) -> bool {
    ["%Error", "%Code", "% Invalid"]
        .iter()
        .any(|mark| output.contains(mark))
        || (output.contains("% ") && output.contains("Error"))
}

fn configure(
    conn: &Connection,
    cfg: &Config,
    mut tn: Telnet,
    id: i64,
    name: String,
    w: Wanted,
) -> Sql<Option<Reply>> {
    // `configure terminal` belum mengubah apa pun: gagal di sini boleh ke Python.
    let Some(first) = tn.command("configure terminal", 15) else {
        return Ok(None);
    };
    let mut log = vec![format!("$ configure terminal\n{first}")];
    let mut failed = None;
    for (command, shown) in commands(&w) {
        let seconds = if command == "write" { 30 } else { 15 };
        let Some(output) = tn.command(&command, seconds) else {
            failed = Some("OLT tidak menjawab — periksa konfigurasi OLT sebelum mengulang");
            break;
        };
        // Gema perintah dari OLT bisa memuat sandi.
        let output = if w.password.is_empty() {
            output
        } else {
            output.replace(&w.password, "***")
        };
        if rejected(&output) {
            failed = Some("CLI returned errors — check log");
        }
        log.push(format!("$ {shown}\n{output}"));
    }
    if let Some(message) = failed {
        return Ok(admin::ok(
            json!({"success": false, "message": message, "log": log.join("\n")}),
        ));
    }

    let stored: (Option<String>, Option<String>, Option<String>) = conn.query_row(
        "SELECT snmp_community, snmp_community_write, cli_username FROM olts WHERE id = ?1",
        [id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    let secret = |value: &Option<String>| olt::decrypt(cfg, value.as_deref().unwrap_or(""));
    let current_ro = Some(secret(&stored.0))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "public".into());
    let mut changed = Vec::new();
    let set = |column: &str, value: Option<String>| -> Sql<()> {
        // Tanpa kunci enkripsi nilai tidak disimpan sebagai teks biasa.
        if let Some(value) = value {
            conn.execute(
                &format!("UPDATE olts SET {column} = ?1 WHERE id = ?2"),
                params![value, id],
            )?;
        }
        Ok(())
    };
    if !w.ro.is_empty() && w.ro != current_ro {
        set("snmp_community", olt::encrypt(cfg, &w.ro))?;
        changed.push("SNMP read community");
    }
    if !w.rw.is_empty() && w.rw != secret(&stored.1) {
        set("snmp_community_write", olt::encrypt(cfg, &w.rw))?;
        changed.push("SNMP write community");
    }
    if !w.user.is_empty() && !w.password.is_empty() {
        if Some(w.user.as_str()) != stored.2.as_deref() {
            set("cli_username", Some(w.user.clone()))?;
            changed.push("CLI username");
        }
        set("cli_password", olt::encrypt(cfg, &w.password))?;
        changed.push("CLI password");
    }
    let detail = if changed.is_empty() {
        "no local changes".to_string()
    } else {
        changed.join(", ")
    };
    Ok(admin::saved(
        json!({
            "success": true, "message": "System configuration applied successfully",
            "log": log.join("\n"),
        }),
        Note {
            action: "olt_system_config",
            category: "olt",
            detail: format!("Configured: {detail}"),
            target: name,
        },
    ))
}

pub fn run(
    conn: &Connection,
    cfg: &Config,
    me: &Me,
    op: SystemOp,
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    let (SystemOp::Discover(id) | SystemOp::Configure(id)) = op;
    if !cfg.telnet || !me.has("settings_ip_olts") {
        return Ok(None);
    }
    let name: Option<String> = conn
        .query_row("SELECT name FROM olts WHERE id = ?1", [id], |r| r.get(0))
        .optional()?
        .flatten();
    let (Some(name), Some(cli)) = (name, olt_cli(conn, cfg, id)?) else {
        return Ok(None);
    };
    match op {
        SystemOp::Discover(_) => match cli.login() {
            Some(tn) => discover(conn, tn, id, name),
            None => Ok(None),
        },
        SystemOp::Configure(_) => match (wanted(data), cli.login()) {
            (Some(w), Some(tn)) => configure(conn, cfg, tn, id, name, w),
            _ => Ok(None),
        },
    }
}
