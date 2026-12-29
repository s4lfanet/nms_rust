//! Tipe ONU, profil SLA EPON, dan kipas OLT. Berbeda dari Python: galat CLI
//! dilaporkan gagal dan database tidak diubah; tipe ONU yang sudah ada ditolak
//! sebelum OLT disentuh.

use crate::{
    admin::{self, Note, Reply},
    db,
    onu_cli::{show_fan, Cli},
    telnet::Telnet,
};
use rusqlite::{params, Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum TypeOp {
    Add,
    Delete(i64),
    SlaAdd,
    SlaDelete(i64),
    Fan,
}

/// Bagian jalur setelah `/api/olt/<id>/`.
pub fn route(method: &str, tail: &str) -> Option<TypeOp> {
    if method == "PUT" {
        return (tail == "fan-config").then_some(TypeOp::Fan);
    }
    if method != "POST" {
        return None;
    }
    let number = |kind: &str| {
        let id = tail.strip_prefix(kind)?.strip_suffix("/delete")?;
        let digits = !id.is_empty() && id.len() <= 9 && id.bytes().all(|b| b.is_ascii_digit());
        digits.then(|| id.parse().ok()).flatten()
    };
    match tail {
        "onu-type/add" => Some(TypeOp::Add),
        "sla/add" => Some(TypeOp::SlaAdd),
        _ => number("onu-type/")
            .map(TypeOp::Delete)
            .or_else(|| number("sla/").map(TypeOp::SlaDelete)),
    }
}

/// Satu kata tanpa spasi, aman disisipkan ke perintah CLI.
fn word(text: &str) -> bool {
    !text.is_empty()
        && !text
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || c == '?')
}

fn answer(ok: bool, message: String) -> Option<Reply> {
    admin::ok(json!({"success": ok, "message": message}))
}

enum Sent {
    Done,
    Refused(String),
    Silent,
}

/// Kirim berurutan; berhenti di galat pertama agar sisanya tidak salah mode.
fn send(tn: &mut Telnet, commands: &[String], log: &mut Vec<String>) -> Sent {
    for command in commands {
        let Some(output) = tn.command(command, 15) else {
            return Sent::Silent;
        };
        log.push(format!("$ {command}\n{output}"));
        if ["%Error", "%Code", "Invalid", "Incomplete"]
            .iter()
            .any(|mark| output.contains(mark))
        {
            return Sent::Refused(output.trim().chars().take(200).collect());
        }
    }
    Sent::Done
}

const SILENT: &str = "OLT tidak menjawab — periksa konfigurasi OLT sebelum mengulang";

/// Jalankan di sesi baru. `None` = belum ada perintah yang dikirim.
fn session(cli: &Cli, commands: &[String], exits: usize) -> Option<Sent> {
    let mut tn = cli.login()?;
    let mut log = Vec::new();
    let sent = send(&mut tn, commands, &mut log);
    if matches!(sent, Sent::Done) {
        for _ in 0..exits {
            if tn.command("exit", 5).is_none() {
                break;
            }
        }
    }
    Some(sent)
}

/// Bilangan seperti `int(data.get(k, d) or d)`.
fn count(data: &Map<String, Value>, key: &str, default: u32) -> Option<u32> {
    let value = match data.get(key) {
        None | Some(Value::Null) => return Some(default),
        Some(Value::String(s)) if s.is_empty() => return Some(default),
        Some(Value::String(s)) if s.bytes().all(|b| b.is_ascii_digit()) => s.parse().ok()?,
        Some(value) => u32::try_from(value.as_u64()?).ok()?,
    };
    Some(if value == 0 { default } else { value })
}

fn add(
    conn: &Connection,
    cli: Option<&Cli>,
    olt: i64,
    data: &Map<String, Value>,
    target: String,
) -> Sql<Option<Reply>> {
    let optional = |key: &str, default: &'static str| {
        data.get(key)
            .map_or(Some(default), Value::as_str)
            .filter(|t| !t.chars().any(|c| c.is_control() || c == '?'))
    };
    let (Some(name), Some(pon), Some(description)) = (
        data.get("type_name")
            .and_then(Value::as_str)
            .filter(|n| word(n)),
        optional("pon_type", "gpon").filter(|p| word(p)),
        optional("description", ""),
    ) else {
        return Ok(None);
    };
    let interfaces: Option<Vec<String>> = match data.get("interfaces") {
        None | Some(Value::Null) => Some(Vec::new()),
        Some(Value::String(s)) => Some(
            s.split(',')
                .map(str::trim)
                .filter(|i| !i.is_empty())
                .map(str::to_string)
                .collect(),
        ),
        Some(Value::Array(items)) => items
            .iter()
            .map(|i| i.as_str().map(str::to_string))
            .collect(),
        Some(_) => None,
    };
    let Some(interfaces) = interfaces.filter(|list| list.iter().all(|i| word(i))) else {
        return Ok(None);
    };
    let limits = [
        ("max-tcont", count(data, "max_tcont", 8)),
        ("max-gemport", count(data, "max_gem", 32)),
        ("max-switch-perslot", count(data, "max_switch", 8)),
        ("max-flow-perswitch", count(data, "max_flow", 32)),
        ("max-iphost", count(data, "max_ip_host", 5)),
    ];
    let (Some(values), Some(veip)) = (
        limits.iter().map(|(_, v)| *v).collect::<Option<Vec<_>>>(),
        count(data, "max_veip", 0),
    ) else {
        return Ok(None);
    };
    let existing: i64 = conn.query_row(
        "SELECT count(*) FROM onu_types WHERE olt_id = ?1 AND type_name = ?2",
        params![olt, name],
        |r| r.get(0),
    )?;
    if existing > 0 {
        return Ok(answer(false, format!("ONU type {name} already exists")));
    }
    if let Some(cli) = cli {
        let mut create = format!("onu-type {name} {pon}");
        if !description.is_empty() {
            create += &format!(" description {description}");
        }
        let mut commands = vec!["configure terminal".into(), "pon".into(), create];
        for ((word, _), value) in limits.iter().zip(&values) {
            commands.push(format!("onu-type {name} {pon} {word} {value}"));
        }
        commands.extend(interfaces.iter().map(|i| format!("onu-type-if {name} {i}")));
        match session(cli, &commands, 2) {
            None => return Ok(None),
            Some(Sent::Silent) => return Ok(answer(false, SILENT.into())),
            Some(Sent::Refused(why)) => {
                return Ok(answer(false, format!("OLT menolak perintah: {why}")));
            }
            Some(Sent::Done) => {}
        }
    }
    conn.execute(
        "INSERT INTO onu_types (olt_id, type_name, pon_type, description, max_tcont, max_gem,
             max_switch, max_flow, max_ip_host, max_veip, interfaces, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
        params![
            olt,
            name,
            pon,
            description,
            values[0],
            values[1],
            values[2],
            values[3],
            values[4],
            veip,
            interfaces.join(","),
            db::now_stored()
        ],
    )?;
    let message = if cli.is_some() {
        "ONU type saved and pushed to OLT"
    } else {
        "ONU type saved"
    };
    Ok(admin::saved(
        json!({"success": true, "message": message}),
        Note {
            action: "onu_type_create",
            category: "olt",
            detail: format!("Type {name}"),
            target,
        },
    ))
}

fn delete(conn: &Connection, cli: &Cli, olt: i64, id: i64, target: String) -> Sql<Option<Reply>> {
    let found: Option<String> = conn
        .query_row(
            "SELECT type_name FROM onu_types WHERE id = ?1 AND olt_id = ?2",
            params![id, olt],
            |r| r.get(0),
        )
        .optional()?;
    let Some(name) = found.filter(|n| word(n)) else {
        return Ok(None);
    };
    let commands = [
        "configure terminal".into(),
        "pon".into(),
        format!("no onu-type {name}"),
    ];
    match session(cli, &commands, 2) {
        None => return Ok(None),
        Some(Sent::Silent) => return Ok(answer(false, SILENT.into())),
        Some(Sent::Refused(why)) => {
            return Ok(answer(false, format!("OLT menolak perintah: {why}")));
        }
        Some(Sent::Done) => {}
    }
    conn.execute("DELETE FROM onu_types WHERE id = ?1", [id])?;
    Ok(admin::saved(
        json!({"success": true, "message": format!("ONU type {name} deleted")}),
        Note {
            action: "onu_type_delete",
            category: "olt",
            detail: format!("Type {name}"),
            target,
        },
    ))
}

/// Laju kbps: teks angka atau bilangan.
fn rate(data: &Map<String, Value>, key: &str, default: &str) -> Option<String> {
    let text = match data.get(key) {
        None => default.to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(value) => value.as_u64()?.to_string(),
    };
    (!text.is_empty() && text.bytes().all(|b| b.is_ascii_digit())).then_some(text)
}

fn sla_add(
    conn: &Connection,
    cli: &Cli,
    olt: i64,
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    let name = data.get("name").and_then(Value::as_str).map(str::trim);
    let (Some(name), Some(up_cir), Some(up_pir), Some(down_cir), Some(down_pir)) = (
        name.filter(|n| word(n)),
        rate(data, "up_cir", "0"),
        rate(data, "up_pir", "1000000"),
        rate(data, "down_cir", "0"),
        rate(data, "down_pir", "1000000"),
    ) else {
        return Ok(None);
    };
    let commands = [
        "configure terminal".into(),
        "epon".into(),
        format!("onu-profile sla {name}"),
        format!("upstream pir {up_pir} cir {up_cir}"),
        format!("downstream pir {down_pir} cir {down_cir}"),
        "end".into(),
    ];
    match session(cli, &commands, 0) {
        None => return Ok(None),
        Some(Sent::Silent) => return Ok(answer(false, SILENT.into())),
        Some(Sent::Refused(why)) => {
            return Ok(answer(
                false,
                format!("Failed to create SLA profile: {why}"),
            ));
        }
        Some(Sent::Done) => {}
    }
    conn.execute(
        "INSERT INTO speed_profiles (olt_id, profile_type, name, type_val, fixed_bandwidth,
             assured_bandwidth, max_bandwidth, sir, pir, created_at)
         VALUES (?1, 'sla', ?2, '', '0', ?3, ?4, ?5, ?6, ?7)",
        params![
            olt,
            name,
            down_cir,
            down_pir,
            up_cir,
            up_pir,
            db::now_stored()
        ],
    )?;
    Ok(answer(
        true,
        format!("EPON SLA Profile {name} created successfully"),
    ))
}

fn sla_delete(conn: &Connection, cli: &Cli, olt: i64, id: i64) -> Sql<Option<Reply>> {
    let found: Option<String> = conn
        .query_row(
            "SELECT name FROM speed_profiles
             WHERE id = ?1 AND olt_id = ?2 AND profile_type = 'sla'",
            params![id, olt],
            |r| r.get(0),
        )
        .optional()?;
    let Some(name) = found.filter(|n| word(n)) else {
        return Ok(None);
    };
    let failed = |why: &str| {
        answer(
            false,
            format!("Failed to delete SLA profile (it might be in use): {why}"),
        )
    };
    let Some(mut tn) = cli.login() else {
        return Ok(None);
    };
    let mut log = Vec::new();
    let commands = [
        "configure terminal".into(),
        "epon".into(),
        format!("no onu-profile sla {name}"),
    ];
    match send(&mut tn, &commands, &mut log) {
        Sent::Silent => return Ok(answer(false, SILENT.into())),
        Sent::Refused(why) => return Ok(failed(&why)),
        Sent::Done => {}
    }
    // "used" dicari di jawaban perintah hapus saja, tanpa baris gema.
    let reply = log.last().map(String::as_str).unwrap_or_default();
    let body: String = reply.lines().skip(2).collect::<Vec<_>>().join("\n");
    if body.to_lowercase().contains("used") {
        return Ok(failed(body.trim()));
    }
    let _ = tn.command("end", 5);
    conn.execute("DELETE FROM speed_profiles WHERE id = ?1", [id])?;
    Ok(answer(
        true,
        format!("EPON SLA Profile {name} deleted successfully"),
    ))
}

/// fan_config.validate_fan_payload; hanya meneruskan isian yang sah.
fn fan_values(data: &Map<String, Value>, c320: bool) -> Option<([u64; 4], [u64; 4])> {
    let four = |key: &str| -> Option<[u64; 4]> {
        let list = data.get(key)?.as_array()?;
        let numbers: Vec<u64> = list.iter().map(Value::as_u64).collect::<Option<_>>()?;
        numbers.try_into().ok()
    };
    let (percents, temps) = (four("percents")?, four("temps")?);
    let rising = |values: &[u64; 4], strict: bool| {
        values
            .windows(2)
            .all(|w| w[0] < w[1] || (!strict && w[0] == w[1]))
    };
    if percents.iter().any(|p| !(5..=100).contains(p))
        || temps.iter().any(|t| !(10..=70).contains(t))
        || !rising(&percents, c320)
        || !rising(&temps, true)
        || percents[3] < 30
    {
        return None;
    }
    if c320 {
        let percent_ranges = [10..=97, 11..=98, 12..=99, 13..=100];
        let temp_ranges = [10..=55, 15..=60, 20..=65, 25..=70];
        let inside = percents
            .iter()
            .zip(&percent_ranges)
            .chain(temps.iter().zip(&temp_ranges))
            .all(|(value, range)| range.contains(value));
        if !inside {
            return None;
        }
    }
    Some((percents, temps))
}

fn fan(
    conn: &Connection,
    cli: &Cli,
    olt: i64,
    data: &Map<String, Value>,
    target: String,
) -> Sql<Option<Reply>> {
    let (vendor, model): (String, String) = conn.query_row(
        "SELECT upper(COALESCE(NULLIF(vendor, ''), 'zte')), upper(COALESCE(model, ''))
         FROM olts WHERE id = ?1",
        [olt],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let c320 = model.contains("C320");
    if vendor != "ZTE" || !(c320 || model.contains("C300")) {
        return Ok(None);
    }
    let Some((percents, temps)) = fan_values(data, c320) else {
        return Ok(None);
    };
    let Some(mut tn) = cli.login() else {
        return Ok(None);
    };
    let previous = tn.command("show fan", 15).as_deref().and_then(show_fan);
    let join = |values: &[u64; 4]| values.map(|v| v.to_string()).join(" ");
    let commands = [
        "configure terminal".into(),
        format!(
            "fan speed-percent-set {} rackno 1 shelfno 1",
            join(&percents)
        ),
        format!("fan control temp_level {} rackno 1 shelfno 1", join(&temps)),
    ];
    let mut log = Vec::new();
    let mut config = None;
    let (ok, message) = match send(&mut tn, &commands, &mut log) {
        Sent::Silent => (false, SILENT),
        Sent::Refused(_) => {
            let _ = tn.command("end", 5);
            (false, "OLT menolak perintah kipas — konfigurasi dihentikan")
        }
        Sent::Done => {
            let end = tn.command("end", 15);
            log.extend(end.map(|out| format!("$ end\n{out}")));
            config = tn.command("show fan", 15).as_deref().and_then(show_fan);
            let same = config
                .as_ref()
                .is_some_and(|c| c["percents"] == json!(percents) && c["temps"] == json!(temps));
            if !same {
                (
                    false,
                    "Nilai di OLT tidak sama dengan yang diminta (tidak disimpan ke startup)",
                )
            } else {
                match send(&mut tn, &["write".into()], &mut log) {
                    Sent::Done => (true, "Pengaturan kipas diterapkan dan disimpan"),
                    _ => (
                        false,
                        "Nilai diterapkan tetapi gagal disimpan ke startup — periksa OLT",
                    ),
                }
            }
        }
    };
    let list = |values: &[u64; 4]| format!("[{}]", values.map(|v| v.to_string()).join(", "));
    let before = previous
        .as_ref()
        .map_or("tidak terbaca".to_string(), |old| {
            let part = |key: &str| old[key].to_string().replace(',', ", ");
            format!("{}%/{}C", part("percents"), part("temps"))
        });
    let detail = format!(
        "{}: {}%/{}C (sebelumnya {before})",
        if ok { "OK" } else { "GAGAL" },
        list(&percents),
        list(&temps)
    );
    Ok(admin::saved(
        json!({"success": ok, "message": message, "log": log.join("\n"),
            "config": config, "previous": previous}),
        Note {
            action: if ok {
                "olt_fan_config"
            } else {
                "olt_fan_config_failed"
            },
            category: "olt",
            detail,
            target,
        },
    ))
}

/// `cli` None hanya boleh untuk menambah tipe ONU pada OLT tanpa CLI.
pub fn run(
    conn: &Connection,
    cli: Option<&Cli>,
    olt: i64,
    op: TypeOp,
    data: &Map<String, Value>,
    target: String,
) -> Sql<Option<Reply>> {
    if op == TypeOp::Add {
        return add(conn, cli, olt, data, target);
    }
    let Some(cli) = cli else { return Ok(None) };
    match op {
        TypeOp::Add => Ok(None),
        TypeOp::Delete(id) => delete(conn, cli, olt, id, target),
        TypeOp::SlaAdd => sla_add(conn, cli, olt, data),
        TypeOp::SlaDelete(id) => sla_delete(conn, cli, olt, id),
        TypeOp::Fan => fan(conn, cli, olt, data, target),
    }
}
