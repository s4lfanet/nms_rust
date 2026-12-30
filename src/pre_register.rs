//! POST /api/pre-register untuk template bridge dan PPPoE lewat CLI, urutan
//! perintahnya sama dengan telnet_client. Template lain, mode SNMP,
//! dan isian yang tidak lazim tetap dijawab Python. Sesudah perintah
//! pendaftaran dikirim tidak ada fallback.

use crate::admin::{self, Me, Note, Reply};
use crate::config::Config;
use crate::onu_cli::{olt_cli, Cli};
use crate::telnet::Telnet;
use axum::http::StatusCode;
use rusqlite::{params, Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};
use std::thread::sleep;
use std::time::Duration;

/// Teks untuk CLI: dipangkas, spasi jadi `_`. None = biar Python yang menilai.
fn text(data: &Map<String, Value>, key: &str, max: usize) -> Option<String> {
    let value = match data.get(key) {
        None | Some(Value::Null) => "",
        Some(value) => value.as_str()?.trim(),
    };
    let odd = |c: char| c.is_control() || "?!#$%&|;<>`\"'\\".contains(c);
    (value.chars().count() <= max && !value.chars().any(odd)).then(|| value.replace(' ', "_"))
}

fn number(data: &Map<String, Value>, key: &str, default: i64) -> Option<i64> {
    match data.get(key) {
        None => Some(default),
        Some(value) => value.as_i64().filter(|n| (0..=4096).contains(n)),
    }
}

struct Request {
    olt: i64,
    frame: i64,
    slot: i64,
    port: i64,
    number: i64,
    vlan: i64,
    epon: bool,
    kind: String,
    serial: String,
    tcont: String,
    name: String,
    description: String,
    sla: String,
    pppoe: Option<Pppoe>,
}

struct Pppoe {
    user: String,
    password: String,
    profile: String,
}

fn parse(data: &Map<String, Value>) -> Option<Request> {
    let is = |key: &str, wanted: &str| data.get(key).is_none_or(|v| v.as_str() == Some(wanted));
    let wan = data.get("template").and_then(Value::as_str) == Some("pppoe");
    if (!wan && !is("template", "bridge"))
        || data
            .get("register_mode")
            .is_some_and(|v| v.as_str() != Some("cli"))
        || data
            .get("configure")
            .is_some_and(|v| v != &Value::Bool(true) && !(wan && v.is_boolean()))
        || data
            .get("dry_run")
            .is_some_and(|v| v != &Value::Bool(false))
    {
        return None;
    }
    let empty = Map::new();
    let extra = match data.get("extra") {
        None => &empty,
        Some(value) => value.as_object()?,
    };
    let pppoe_keys = [
        "pppoe_user",
        "pppoe_pass",
        "vlan_profile",
        "_show_pppoe_pass",
    ];
    if extra.keys().any(|k| {
        k != "sla_profile" && k != "traffic_profile" && !(wan && pppoe_keys.contains(&k.as_str()))
    }) {
        return None;
    }
    // Profil traffic tidak dipakai template bridge, tetapi tetap divalidasi.
    text(data, "traffic_profile", 32)?;
    text(extra, "traffic_profile", 64)?;
    let mut sla = text(data, "sla_profile", 32)?;
    let extra_sla = text(extra, "sla_profile", 64)?;
    if sla.is_empty() {
        sla = extra_sla;
    }
    let serial = text(data, "serial", 32)?;
    if serial.is_empty() {
        return None;
    }
    let pon = data.get("pon_port").and_then(Value::as_str).unwrap_or("");
    let flag = match data.get("is_epon") {
        None | Some(Value::Null) => false,
        Some(value) => value.as_bool()?,
    };
    let epon = flag || pon.contains("epon-olt") || pon.contains("epon_olt");
    let mut kind = text(data, "onu_type", 32)?;
    if kind.is_empty() {
        kind = "All".into();
    }
    if epon && kind.eq_ignore_ascii_case("all") {
        kind = "ALL-EPON".into();
    }
    let tcont = text(data, "tcont_profile", 32)?;
    let pppoe = if wan {
        // Template GPON; EPON tetap di Python.
        if epon {
            return None;
        }
        text(extra, "_show_pppoe_pass", 64)?;
        let profile = match extra.get("vlan_profile") {
            None => "pppoe".to_string(),
            Some(_) => text(extra, "vlan_profile", 64).filter(|v| !v.is_empty())?,
        };
        Some(Pppoe {
            user: text(extra, "pppoe_user", 64)?,
            password: text(extra, "pppoe_pass", 64)?,
            profile,
        })
    } else {
        None
    };
    Some(Request {
        olt: data.get("olt_id")?.as_i64()?,
        frame: number(data, "frame", 1)?,
        slot: number(data, "slot", 1)?,
        port: number(data, "port", 1)?,
        number: number(data, "onu_id", 1)?,
        vlan: number(data, "vlan", 100).filter(|v| (1..=4094).contains(v))?,
        epon,
        kind,
        serial,
        tcont: if tcont.is_empty() {
            "default".into()
        } else {
            tcont
        },
        name: text(data, "name", 64)?,
        description: text(data, "description", 128)?,
        sla,
        pppoe,
    })
}

/// None = OLT diam; Some(Some(galat)) = ditolak.
fn check(tn: &mut Telnet, command: &str) -> Option<Option<String>> {
    // `Telnet::command` sudah membuang gema dan prompt.
    let output = tn.command(command, 15)?;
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
    Some(refused.then(|| output.trim().chars().take(120).collect()))
}

/// MAC bertitik untuk CLI EPON.
fn epon_mac(serial: &str) -> String {
    let hex: String = serial.chars().filter(char::is_ascii_hexdigit).collect();
    if hex.len() != 12 {
        return serial.to_string();
    }
    let hex = hex.to_lowercase();
    format!("{}.{}.{}", &hex[0..4], &hex[4..8], &hex[8..12])
}

const SILENT: &str = "OLT tidak menjawab";

enum Step<'a> {
    Done(String),
    /// Sudah terdaftar; template masih harus diterapkan.
    Configure(&'a Pppoe),
}

/// Ok(None) = OLT tidak menjawab sebelum ada yang diubah (aman diteruskan).
fn register<'a>(tn: &mut Telnet, r: &'a Request) -> Result<Option<Step<'a>>, String> {
    let kind = if r.epon { "epon" } else { "gpon" };
    let pon = format!("{}/{}/{}", r.frame, r.slot, r.port);
    let place = format!("{pon}:{}", r.number);
    for command in ["end", "configure terminal"] {
        if tn.command(command, 15).is_none() {
            return Ok(None);
        }
    }
    match check(tn, &format!("interface {kind}-olt_{pon}")) {
        None => return Ok(None),
        Some(Some(why)) => {
            let _ = tn.command("end", 5);
            return Err(format!("Failed to enter PON interface: {why}"));
        }
        Some(None) => {}
    }
    let unsure =
        || format!("{SILENT} saat mendaftarkan — periksa ONU {place} di OLT sebelum mengulang");
    let command = if !r.epon {
        format!("onu {} type {} sn {}", r.number, r.kind, r.serial)
    } else if r.serial.starts_with("EPON-") {
        format!("onu {} type {}", r.number, r.kind)
    } else {
        format!(
            "onu {} type {} mac {}",
            r.number,
            r.kind,
            epon_mac(&r.serial)
        )
    };
    if let Some(why) = check(tn, &command).ok_or_else(unsure)? {
        let _ = tn.command("end", 5);
        return Err(format!("Registration failed: {why}"));
    }
    let partial = || format!("{SILENT}; ONU {place} terdaftar tetapi konfigurasinya belum lengkap");
    if let Some(wan) = &r.pppoe {
        return Ok(Some(Step::Configure(wan)));
    }
    tn.command("exit", 15).ok_or_else(partial)?;
    sleep(Duration::from_secs(2));
    if check(tn, &format!("interface {kind}-onu_{place}"))
        .ok_or_else(partial)?
        .is_some()
    {
        let _ = tn.command("end", 5);
        return Ok(Some(Step::Done(format!(
            "ONU {place} registered (config skipped - ONU not ready)"
        ))));
    }
    let vlan = r.vlan;
    let service = format!("service-port 1 vport 1 user-vlan {vlan} vlan {vlan}");
    if r.epon {
        if !r.name.is_empty() || !r.description.is_empty() {
            let line = format!("property description $${}$${}", r.name, r.description);
            check(tn, &line).ok_or_else(partial)?;
        }
        if !r.sla.is_empty() {
            check(tn, &format!("sla-profile {} vport 1", r.sla)).ok_or_else(partial)?;
        }
        check(tn, &service).ok_or_else(partial)?;
        tn.command("end", 15).ok_or_else(partial)?;
        return Ok(Some(Step::Done(format!(
            "ONU {place} registered with basic bridge service (VLAN {vlan})"
        ))));
    }
    for (keyword, value) in [("name", &r.name), ("description", &r.description)] {
        if !value.is_empty() {
            tn.command(&format!("{keyword} {value}"), 15)
                .ok_or_else(partial)?;
        }
    }
    let label = format!("VLAN{vlan:04}");
    let tcont = &r.tcont;
    // Profil yang diminta dulu, lalu profil `default`.
    for line in [
        format!("tcont 1 name {label} profile {tcont}"),
        format!("tcont 1 profile {tcont}"),
        format!("tcont 1 name {label} profile default"),
        "tcont 1 profile default".to_string(),
    ] {
        if check(tn, &line).ok_or_else(partial)?.is_none() {
            break;
        }
    }
    check(tn, "gemport 1 tcont 1").ok_or_else(partial)?;
    check(tn, &service).ok_or_else(partial)?;
    tn.command("end", 15).ok_or_else(partial)?;
    Ok(Some(Step::Done(format!(
        "ONU {place} registered and configured"
    ))))
}

/// Sisa template PPPoE sesudah `onu N type .. sn ..` diterima. `Ok(false)` =
/// interface ONU belum siap. Err = keterangan kegagalan (perlu dibatalkan).
fn pppoe(tn: &mut Telnet, r: &Request, wan: &Pppoe) -> Result<bool, String> {
    let place = format!("{}/{}/{}:{}", r.frame, r.slot, r.port, r.number);
    let onu = format!("gpon-onu_{place}");
    let silent = || SILENT.to_string();
    tn.command("exit", 15).ok_or_else(silent)?;
    sleep(Duration::from_secs(2));
    if check(tn, &format!("interface {onu}"))
        .ok_or_else(silent)?
        .is_some()
    {
        let _ = tn.command("end", 5);
        return Ok(false);
    }
    let vlan = r.vlan;
    let mut last: Option<String> = None;
    let mut required = |tn: &mut Telnet, line: &str| -> Result<(), String> {
        if let Some(why) = check(tn, line).ok_or_else(silent)? {
            last = Some(why);
        }
        Ok(())
    };
    if !r.name.is_empty() {
        required(tn, &format!("name {}", r.name))?;
    }
    if !r.description.is_empty() {
        required(tn, &format!("description {}", r.description))?;
    }
    let label = format!("VLAN{vlan:04}");
    let tcont = &r.tcont;
    let mut done = false;
    if tcont != "default" {
        for line in [
            format!("tcont 1 name {label} profile {tcont}"),
            format!("tcont 1 profile {tcont}"),
        ] {
            if check(tn, &line).ok_or_else(silent)?.is_none() {
                done = true;
                break;
            }
        }
    }
    if !done {
        let named = format!("tcont 1 name {label} profile default");
        if check(tn, &named).ok_or_else(silent)?.is_some() {
            required(tn, "tcont 1 profile default")?;
        }
    }
    required(tn, "gemport 1 tcont 1")?;
    required(
        tn,
        &format!("service-port 1 vport 1 user-vlan {vlan} vlan {vlan}"),
    )?;
    tn.command("exit", 15).ok_or_else(silent)?;
    tn.command(&format!("pon-onu-mng {onu}"), 15)
        .ok_or_else(silent)?;
    required(tn, &format!("service INTERNET gemport 1 vlan {vlan}"))?;
    for port in 1..=4 {
        let line = format!("vlan port eth_0/{port} mode hybrid def-vlan {vlan}");
        check(tn, &line).ok_or_else(silent)?;
    }
    let account = if wan.user.is_empty() {
        String::new()
    } else {
        format!(" username {} password {}", wan.user, wan.password)
    };
    let line = format!(
        "wan-ip 1 mode pppoe{account} vlan-profile {} host 1",
        wan.profile
    );
    required(tn, &line)?;
    tn.command("end", 15).ok_or_else(silent)?;
    match last {
        Some(why) if wan.password.is_empty() => Err(why),
        Some(why) => Err(why.replace(&wan.password, "***")),
        None => Ok(true),
    }
}

/// `_rollback_registration`: hapus ONU yang baru didaftarkan, koneksi baru.
fn rollback(cli: &Cli, r: &Request) -> String {
    let pon = format!("gpon-olt_{}/{}/{}", r.frame, r.slot, r.port);
    let manual = format!("hapus manual: interface {pon} → no onu {}", r.number);
    let Some(mut tn) = cli.login() else {
        return format!("registrasi di OLT TIDAK dapat dibatalkan (koneksi gagal); {manual}");
    };
    let outcome = (|| {
        tn.command("end", 15)?;
        tn.command("configure terminal", 15)?;
        let mut refused = check(&mut tn, &format!("interface {pon}"))?;
        if refused.is_none() {
            refused = check(&mut tn, &format!("no onu {}", r.number))?;
        }
        tn.command("end", 15)?;
        Some(refused)
    })();
    let _ = tn.write("exit");
    match outcome {
        Some(None) => "registrasi dibatalkan otomatis di OLT, aman untuk register ulang".into(),
        Some(Some(why)) => format!("registrasi di OLT gagal dibatalkan ({why}); {manual}"),
        None => format!("registrasi di OLT TIDAK dapat dibatalkan ({SILENT}); {manual}"),
    }
}

/// `_verify_onu_registered`: status ONU menurut OLT, bila terbaca.
fn state(tn: &mut Telnet, r: &Request) -> Option<String> {
    let kind = if r.epon { "epon" } else { "gpon" };
    tn.command("enable", 5)?;
    let output = tn.command(
        &format!(
            "show {kind} onu state {kind}-olt_{}/{}/{}",
            r.frame, r.slot, r.port
        ),
        15,
    )?;
    let number = r.number.to_string();
    output.lines().find_map(|line| {
        let mut parts = line.split_whitespace();
        (parts.next()? == number).then(|| parts.next().map(str::to_string))?
    })
}

pub fn run(
    conn: &Connection,
    cfg: &Config,
    me: &Me,
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    if !cfg.telnet || !me.has("add_onu") {
        return Ok(None);
    }
    let Some(r) = parse(data) else {
        return Ok(None);
    };
    let olt: Option<(String, String)> = conn
        .query_row(
            "SELECT lower(COALESCE(NULLIF(vendor, ''), 'zte')), COALESCE(name, '')
             FROM olts WHERE id = ?1",
            [r.olt],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((_, olt_name)) = olt.filter(|(vendor, _)| vendor == "zte") else {
        return Ok(None);
    };
    // Serial yang sudah terdaftar di posisi lain ditolak.
    let taken: Option<(String, bool, String, String)> = conn
        .query_row(
            "SELECT COALESCE(o.name, u.olt_id), COALESCE(u.card, '') = 'epon',
                    u.frame || '/' || u.slot || '/' || u.port || ':' || u.onu_id,
                    COALESCE(u.name, '')
             FROM onus u LEFT JOIN olts o ON o.id = u.olt_id
             WHERE u.serial_number = ?1 AND (u.olt_id != ?2 OR u.frame != ?3 OR u.slot != ?4
                   OR u.port != ?5 OR u.onu_id != ?6) LIMIT 1",
            params![r.serial, r.olt, r.frame, r.slot, r.port, r.number],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()?;
    if let Some((olt, epon, place, name)) = taken {
        let prefix = if epon { "epon-onu" } else { "gpon-onu" };
        let message = format!(
            "Serial {} is already registered on {olt} {prefix}_{place} (\"{name}\"). \
             Deregister it there first if you are moving this modem.",
            r.serial
        );
        return Ok(admin::status(
            StatusCode::CONFLICT,
            json!({"success": false, "message": message}),
        ));
    }
    let Some(cli) = olt_cli(conn, cfg, r.olt)? else {
        return Ok(None);
    };
    let Some(mut tn) = cli.login() else {
        return Ok(None);
    };
    let failed = |why: String| Ok(admin::ok(json!({"success": false, "message": why})));
    let found = || {
        sleep(Duration::from_secs(2));
        cli.login().and_then(|mut tn| state(&mut tn, &r))
    };
    let message = match register(&mut tn, &r) {
        Ok(None) => return Ok(None),
        Err(why) => return failed(why),
        Ok(Some(Step::Done(mut message))) => {
            let _ = tn.write("exit");
            if message.ends_with("registered and configured") {
                match found() {
                    Some(found) => message = format!("{message} (state={found})"),
                    None => message.push_str(" — verification pending"),
                }
            }
            message
        }
        Ok(Some(Step::Configure(wan))) => {
            let place = format!("ONU {}/{}/{}:{}", r.frame, r.slot, r.port, r.number);
            let outcome = pppoe(&mut tn, &r, wan);
            let _ = tn.write("exit");
            match outcome {
                Ok(false) => format!("{place} registered (config skipped)"),
                Ok(true) => match found() {
                    Some(found) => format!("{place} registered (pppoe, state={found})"),
                    None => format!("{place} registered (pppoe) — verification pending"),
                },
                Err(why) => {
                    let undone = rollback(&cli, &r);
                    return failed(format!("CLI error: {why} — {undone}"));
                }
            }
        }
    };
    attach(conn, &r, data)?;
    crate::onu_action::write_later(conn, cfg, r.olt)?;
    let prefix = if r.epon { "epon-onu" } else { "gpon-onu" };
    Ok(admin::saved(
        json!({"success": true, "message": message}),
        Note {
            action: "onu_register",
            category: "onu",
            detail: format!("Registered SN={} on {olt_name} as {}", r.serial, r.kind),
            target: format!("{prefix}_{}/{}/{}:{}", r.frame, r.slot, r.port, r.number),
        },
    ))
}

/// Teknisi dan port ODP, hanya bila baris ONU sudah ada (biasanya baru
/// muncul sesudah sync).
fn attach(conn: &Connection, r: &Request, data: &Map<String, Value>) -> Sql<()> {
    let id = |key: &str| {
        data.get(key)
            .and_then(|v| v.as_i64().or_else(|| v.as_str()?.parse().ok()))
            .filter(|v| *v > 0)
    };
    let (technician, port) = (id("technician_id"), id("odp_port_id"));
    if technician.is_none() && port.is_none() {
        return Ok(());
    }
    let onu: Option<i64> = conn
        .query_row(
            "SELECT id FROM onus WHERE olt_id = ?1 AND frame = ?2 AND slot = ?3
             AND port = ?4 AND onu_id = ?5 LIMIT 1",
            params![r.olt, r.frame, r.slot, r.port, r.number],
            |row| row.get(0),
        )
        .optional()?;
    let Some(onu) = onu else {
        return Ok(());
    };
    if let Some(technician) = technician {
        conn.execute(
            "UPDATE onus SET technician_id = ?1 WHERE id = ?2",
            params![technician, onu],
        )?;
    }
    if let Some(port) = port {
        crate::onu_action::link_port(conn, onu, Some(port))?;
    }
    Ok(())
}
