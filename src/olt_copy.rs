//! POST /api/olt/copy-config: salin VLAN, ONU type, profil kecepatan, dan
//! profil WAN IP lewat CLI ke OLT tujuan, sama dengan `copy_olt_config`.
//! Sesudah perintah pertama terkirim tidak ada fallback.

use crate::admin::{self, Me, Note, Reply};
use crate::config::Config;
use crate::db;
use crate::onu_cli::olt_cli;
use crate::telnet::Telnet;
use rusqlite::{params, Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};
use std::collections::HashSet;
use time::OffsetDateTime;

/// Satu baris sumber yang akan disalin beserta perintahnya.
struct Item {
    id: i64,
    /// Awalan pesan penolakan, mis. "VLAN 100".
    label: String,
    key: Vec<String>,
    commands: Vec<String>,
}

struct Group {
    /// Mode CLI sesudah `configure terminal`.
    mode: &'static str,
    table: &'static str,
    columns: &'static str,
    /// Sumber punya baris walau semuanya sudah ada di tujuan.
    present: bool,
    items: Vec<Item>,
}

/// Kolom kosong (NULL) diisi nilai bawaan model, seperti saat Python menyalin.
fn filled(column: &str) -> String {
    let default = match column {
        "vlan_type" => "'L2'",
        "pon_type" => "'gpon'",
        "fixed_bandwidth" | "assured_bandwidth" | "max_bandwidth" => "'0'",
        c if c.starts_with("max_") => "0",
        "vlan_id" | "type_name" | "name" => return column.to_string(),
        "profile_type" => "'tcont'",
        _ => "''",
    };
    format!("COALESCE({column}, {default})")
}

/// Baris tabel sebagai teks; NULL = "".
fn rows(conn: &Connection, sql: &str, olt: i64) -> Sql<Vec<(i64, Vec<String>)>> {
    let mut query = conn.prepare(sql)?;
    let count = query.column_count();
    let found = query.query_map([olt], |row| {
        let fields = (1..count)
            .map(|i| row.get::<_, String>(i))
            .collect::<Sql<Vec<_>>>()?;
        Ok((row.get(0)?, fields))
    })?;
    found.collect()
}

/// `key` = jumlah kolom pertama yang menandai baris kembar.
fn group(
    conn: &Connection,
    (source, target): (i64, i64),
    (mode, table): (&'static str, &'static str),
    // Kata label dan kolom `select` yang menamai barisnya.
    (kind, named): (&'static str, usize),
    columns: &'static str,
    (select, key): (&str, usize),
    commands: impl Fn(&[String]) -> Vec<String>,
) -> Sql<Group> {
    let sql = format!("SELECT id, {select} FROM {table} WHERE olt_id = ?1 ORDER BY id");
    let seen: HashSet<Vec<String>> = rows(conn, &sql, target)?
        .into_iter()
        .map(|(_, f)| f[..key].to_vec())
        .collect();
    let all = rows(conn, &sql, source)?;
    let present = !all.is_empty();
    let items = all
        .into_iter()
        .filter(|(_, f)| !seen.contains(&f[..key]))
        .map(|(id, f)| Item {
            id,
            label: format!("{kind} {}", f[named]),
            key: f[..key].to_vec(),
            commands: commands(&f),
        })
        .collect();
    Ok(Group {
        mode,
        table,
        columns,
        present,
        items,
    })
}

fn plan(conn: &Connection, pair: (i64, i64)) -> Sql<[Group; 4]> {
    let option = |line: &mut String, word: &str, value: &str| {
        if !value.is_empty() {
            line.push_str(&format!(" {word} {value}"));
        }
    };
    Ok([
        group(
            conn,
            pair,
            ("vlan database", "onu_vlans"),
            ("VLAN", 0),
            "vlan_id, vlan_name, vlan_type, onu_profiles, tagged_ports, untagged_ports",
            ("CAST(vlan_id AS TEXT), COALESCE(vlan_name, '')", 2),
            |f| {
                let mut out = vec![format!("vlan {}", f[0])];
                if !f[1].is_empty() {
                    out.push(format!("vlan {} name {}", f[0], f[1]));
                }
                out
            },
        )?,
        group(
            conn,
            pair,
            ("pon", "onu_types"),
            ("ONU Type", 0),
            "type_name, pon_type, description, max_tcont, max_gem, max_switch, max_flow,
             max_ip_host, max_veip, interfaces",
            (
                "COALESCE(type_name, ''), COALESCE(pon_type, ''), COALESCE(description, '')",
                1,
            ),
            |f| {
                let pon = if f[1].is_empty() { "gpon" } else { &f[1] };
                let mut line = format!("onu-type {} {pon}", f[0]);
                if !f[2].is_empty() {
                    line.push_str(&format!(" description \"{}\"", f[2]));
                }
                vec![line]
            },
        )?,
        group(
            conn,
            pair,
            ("gpon", "speed_profiles"),
            ("Speed Profile", 1),
            "profile_type, name, type_val, fixed_bandwidth, assured_bandwidth, max_bandwidth,
             sir, pir",
            (
                "COALESCE(profile_type, ''), COALESCE(name, ''), COALESCE(type_val, ''),
                 COALESCE(max_bandwidth, ''), COALESCE(sir, ''), COALESCE(pir, '')",
                2,
            ),
            |f| match f[0].as_str() {
                "tcont" => {
                    let mut line = format!("profile tcont {}", f[1]);
                    option(&mut line, "type", &f[2]);
                    if f[3] != "0" {
                        option(&mut line, "maximum", &f[3]);
                    }
                    vec![line]
                }
                "traffic" => {
                    let mut line = format!("profile traffic {}", f[1]);
                    option(&mut line, "sir", &f[4]);
                    option(&mut line, "pir", &f[5]);
                    vec![line]
                }
                _ => Vec::new(),
            },
        )?,
        group(
            conn,
            pair,
            ("gpon", "wan_ip_profiles"),
            ("WAN IP Profile", 0),
            "name, ip_address, netmask, gateway, dns1, dns2",
            (
                "COALESCE(name, ''), COALESCE(ip_address, ''), COALESCE(netmask, ''),
                 COALESCE(gateway, '')",
                1,
            ),
            |f| {
                let mut line = format!("profile wan-ip {}", f[0]);
                option(&mut line, "ipaddress", &f[1]);
                option(&mut line, "netmask", &f[2]);
                option(&mut line, "gateway", &f[3]);
                vec![line]
            },
        )?,
    ])
}

/// Sama dengan `_send_cmd_check`: pesan penolakan OLT, bila ada.
fn refusal(output: &str) -> Option<String> {
    let low = output.to_lowercase();
    let refused = [
        "%error",
        "% invalid",
        "%code",
        "incomplete command",
        "ambiguous command",
        "return error",
    ]
    .iter()
    .any(|mark| low.contains(mark));
    refused.then(|| output.trim().chars().take(120).collect())
}

/// Kirim perintah; penolakan dicatat di `errors` dan menghasilkan `false`.
fn checked(
    tn: &mut Telnet,
    errors: &mut Vec<String>,
    label: &str,
    command: &str,
    seconds: u64,
) -> Option<bool> {
    let why = refusal(&tn.command(command, seconds)?);
    let accepted = why.is_none();
    errors.extend(why.map(|why| format!("{label}: {why}")));
    Some(accepted)
}

#[derive(Default)]
struct Sent {
    /// Baris sumber yang diterima OLT, per kelompok.
    accepted: [Vec<i64>; 4],
    errors: Vec<String>,
}

/// None = OLT diam di tengah jalan.
fn send(tn: &mut Telnet, groups: &[Group]) -> Option<Sent> {
    let mut sent = Sent::default();
    for (group, accepted) in groups.iter().zip(&mut sent.accepted) {
        if !group.present {
            continue;
        }
        tn.command("end", 5)?;
        tn.command("configure terminal", 5)?;
        let mode = format!("Mode \"{}\"", group.mode);
        if !checked(tn, &mut sent.errors, &mode, group.mode, 5)? {
            continue;
        }
        let mut done = HashSet::new();
        'items: for item in &group.items {
            if done.contains(&item.key) {
                continue;
            }
            for command in &item.commands {
                if !checked(tn, &mut sent.errors, &item.label, command, 5)? {
                    continue 'items;
                }
            }
            done.insert(&item.key);
            accepted.push(item.id);
        }
        tn.command("exit", 5)?;
    }
    tn.command("end", 5)?;
    checked(tn, &mut sent.errors, "Write", "write", 15)?;
    Some(sent)
}

fn reply(source: &str, target: &str, counts: &[usize], errors: &[String]) -> Option<Reply> {
    let total: usize = counts.iter().sum();
    let mut message = format!("Copied {total} config items");
    if !errors.is_empty() {
        message.push_str(&format!(" ({} errors)", errors.len()));
    }
    admin::saved(
        json!({
            "success": total > 0 || errors.is_empty(),
            "copied": {"vlans": counts[0], "onu_types": counts[1],
                       "speed_profiles": counts[2], "wan_ip_profiles": counts[3]},
            "errors": errors,
            "message": message,
        }),
        Note {
            action: "copy_olt_config",
            category: "system",
            detail: format!(
                "{source} → {target}: VLANs={}, ONU Types={}, Speed Profiles={}, WAN IP={}",
                counts[0], counts[1], counts[2], counts[3]
            ),
            target: String::new(),
        },
    )
}

pub fn run(
    conn: &mut Connection,
    cfg: &Config,
    me: &Me,
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    if !cfg.telnet || !me.has("settings_ip_olts") {
        return Ok(None);
    }
    let id = |key: &str| data.get(key).and_then(Value::as_i64).filter(|v| *v > 0);
    let (Some(source), Some(target)) = (id("source_olt_id"), id("target_olt_id")) else {
        return Ok(None);
    };
    if source == target {
        return Ok(None);
    }
    let name = |olt: i64| {
        conn.query_row(
            "SELECT COALESCE(name, '') FROM olts WHERE id = ?1",
            [olt],
            |row| row.get::<_, String>(0),
        )
        .optional()
    };
    let (Some(from), Some(to)) = (name(source)?, name(target)?) else {
        return Ok(None);
    };
    let groups = plan(conn, (source, target))?;
    let odd = groups
        .iter()
        .flat_map(|g| &g.items)
        .flat_map(|i| &i.commands)
        .any(|c| c.chars().any(char::is_control));
    if odd {
        return Ok(None);
    }
    let Some(cli) = olt_cli(conn, cfg, target)? else {
        return Ok(None);
    };
    let Some(mut tn) = cli.login() else {
        return Ok(None);
    };
    let sent = send(&mut tn, &groups);
    let _ = tn.write("exit");
    let Some(Sent { accepted, errors }) = sent else {
        // Tidak dicatat di database: hasil di OLT belum tentu lengkap.
        let silent = "General error: OLT tidak menjawab — periksa konfigurasi OLT tujuan";
        return Ok(reply(&from, &to, &[0; 4], &[silent.to_string()]));
    };
    let now = db::timestamps(OffsetDateTime::now_utc()).0;
    let tx = conn.transaction()?;
    for (group, accepted) in groups.iter().zip(&accepted) {
        let Group { table, columns, .. } = group;
        let values: Vec<String> = columns.split(',').map(|c| filled(c.trim())).collect();
        let values = values.join(", ");
        let sql = format!(
            "INSERT INTO {table} (olt_id, {columns}, created_at)
             SELECT ?1, {values}, ?2 FROM {table} WHERE id = ?3"
        );
        for id in accepted {
            tx.execute(&sql, params![target, now, id])?;
        }
    }
    tx.commit()?;
    let counts = accepted.map(|ids| ids.len());
    Ok(reply(&from, &to, &counts, &errors))
}
