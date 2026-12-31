//! Aksi ONU lewat Telnet: reboot, enable/disable, simpan konfigurasi, dan ubah
//! kolom. Berbeda dari Python: perintah berhenti bila masuk mode ditolak, dan
//! nama/deskripsi tidak disimpan bila OLT menolaknya.

use crate::{
    admin::{self, Me, Note, Reply},
    config::Config,
    live_detail::{self, Sync},
    olt_admin,
    onu_cli::{olt_cli, Cli},
    telnet::Telnet,
};
use regex::Regex;
use rusqlite::{params, types::Value as SqlValue, Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::Instant;
use std::{thread, time::Duration};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum OnuCmd {
    Action,
    SaveConfig,
    Field,
    Refresh,
    Resync,
    /// POST /api/onu/<id>/delete (hapus lalu sync OLT).
    Remove,
    Traffic,
    /// POST /api/onu/<id>/update (form edit dan ubah teknisi/ODP).
    Update,
}

struct Onu {
    olt: i64,
    vendor: String,
    has_cli: bool,
    /// `frame/slot/port:id`, seperti `onu_id_str`.
    place: Option<String>,
    epon: bool,
    name: String,
    description: String,
    serial: String,
}

impl Onu {
    fn load(conn: &Connection, id: i64) -> Sql<Option<Onu>> {
        conn.query_row(
            "SELECT u.olt_id, lower(COALESCE(NULLIF(o.vendor, ''), 'zte')),
                    (COALESCE(o.telnet_enabled, 0) = 1 OR COALESCE(o.ssh_enabled, 0) = 1)
                        AND COALESCE(o.cli_username, '') != '',
                    u.frame || '/' || u.slot || '/' || u.port || ':' || u.onu_id,
                    u.card, u.name, u.description, u.serial_number
             FROM onus u JOIN olts o ON o.id = u.olt_id WHERE u.id = ?1",
            [id],
            |r| {
                let text = |i| r.get::<_, Option<String>>(i).map(Option::unwrap_or_default);
                Ok(Onu {
                    olt: r.get(0)?,
                    vendor: text(1)?,
                    has_cli: r.get::<_, Option<bool>>(2)?.unwrap_or(false),
                    place: r.get(3)?,
                    epon: text(4)?.eq_ignore_ascii_case("epon"),
                    name: text(5)?,
                    description: text(6)?,
                    serial: text(7)?,
                })
            },
        )
        .optional()
    }

    fn interface(&self) -> Option<String> {
        let kind = if self.epon { "epon" } else { "gpon" };
        Some(format!("{kind}-onu_{}", self.place.as_ref()?))
    }

    fn label(&self) -> String {
        self.place.clone().unwrap_or_else(|| "None".into())
    }
}

fn answer(ok: bool, message: impl Into<String>) -> Option<Reply> {
    admin::ok(json!({"success": ok, "message": message.into()}))
}

fn refused(output: &str) -> bool {
    let low = output.to_lowercase();
    [
        "%error",
        "% invalid",
        "%code",
        "incomplete command",
        "return error",
    ]
    .iter()
    .any(|mark| low.contains(mark))
}

pub(crate) const SILENT: &str =
    "OLT tidak menjawab — periksa ONU dan konfigurasi OLT sebelum mengulang";

/// `configure terminal` lalu masuk mode. Err = pesan; belum ada yang berubah.
pub(crate) fn enter(tn: &mut Telnet, mode: &str) -> Result<(), String> {
    for command in ["configure terminal", mode] {
        let output = tn.command(command, 10).ok_or(SILENT)?;
        if refused(&output) {
            return Err(format!("CLI error: {}", short(&output)));
        }
    }
    Ok(())
}

fn short(output: &str) -> String {
    output.trim().chars().take(100).collect()
}

fn leave(tn: &mut Telnet) {
    for _ in 0..2 {
        if tn.command("exit", 5).is_none() {
            break;
        }
    }
}

pub(crate) fn send(tn: &mut Telnet, command: &str) -> Result<(), String> {
    let output = tn.command(command, 20).ok_or(SILENT)?;
    if refused(&output) {
        return Err(format!("CLI error: {}", short(&output)));
    }
    Ok(())
}

/// `no onu N` di interface OLT; bila ditolak, coba `delete gpon onu`.
fn deregister(tn: &mut Telnet, onu: &Onu, iface: &str) -> Result<(), String> {
    let (port, number) = onu
        .place
        .as_deref()
        .and_then(|p| p.split_once(':'))
        .ok_or("Posisi ONU tidak lengkap")?;
    let kind = if onu.epon { "epon" } else { "gpon" };
    deregister_at(tn, kind, port, number, iface)
}

pub(crate) fn deregister_at(
    tn: &mut Telnet,
    kind: &str,
    port: &str,
    number: &str,
    iface: &str,
) -> Result<(), String> {
    enter(tn, &format!("interface {kind}-olt_{port}"))?;
    let Err(why) = send(tn, &format!("no onu {number}")) else {
        return Ok(());
    };
    if why == SILENT {
        return Err(why);
    }
    let _ = tn.command("exit", 5);
    send(tn, &format!("delete gpon onu {iface}")).map_err(|_| why)
}

/// ONU ZTE: reboot OMCI; merek lain: shutdown lalu no shutdown.
fn reboot(tn: &mut Telnet, iface: &str, zte: bool) -> Result<(), String> {
    if zte {
        enter(tn, &format!("pon-onu-mng {iface}"))?;
        let mut output = tn.confirmable("reboot", 20).ok_or(SILENT)?;
        if output.to_lowercase().contains("yes/no") {
            output = tn.command("yes", 20).ok_or(SILENT)?;
        }
        if refused(&output) {
            return Err(format!("CLI error: {}", short(&output)));
        }
        return Ok(());
    }
    enter(tn, &format!("interface {iface}"))?;
    send(tn, "shutdown")?;
    thread::sleep(Duration::from_secs(2));
    send(tn, "no shutdown")
        .map_err(|why| format!("{why} — ONU mungkin masih shutdown, aktifkan manual"))
}

fn action(
    conn: &Connection,
    cli: &Cli,
    me: &Me,
    id: i64,
    onu: &Onu,
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    let Some(action) = data.get("action").and_then(Value::as_str) else {
        return Ok(None);
    };
    let (permission, log) = match action {
        "reboot" => ("reboot_onu", "onu_reboot"),
        "reset" => ("reboot_onu", "onu_reset"),
        "disable" => ("disable_onu", "onu_disable"),
        "enable" => ("disable_onu", "onu_enable"),
        // Hapus lewat SNMP tetap di Python.
        "delete" if data.get("register_mode").is_none_or(|m| m == "cli") => {
            ("delete_onu", "onu_delete")
        }
        _ => return Ok(None),
    };
    let Some(iface) = onu.interface() else {
        return Ok(None);
    };
    if !me.has(permission) {
        return Ok(None);
    }
    let Some(mut tn) = cli.login() else {
        return Ok(None);
    };
    let zte = onu.serial.to_uppercase().starts_with("ZTE");
    let outcome = match action {
        "disable" => {
            enter(&mut tn, &format!("interface {iface}")).and_then(|()| send(&mut tn, "shutdown"))
        }
        "enable" => enter(&mut tn, &format!("interface {iface}"))
            .and_then(|()| send(&mut tn, "no shutdown")),
        "delete" => deregister(&mut tn, onu, &iface),
        _ => reboot(&mut tn, &iface, zte),
    };
    leave(&mut tn);
    if let Err(why) = outcome {
        return Ok(answer(false, why));
    }
    if action == "delete" {
        let message = format!("ONU {iface} deregistered successfully");
        olt_admin::delete_onu_row(conn, id, onu.olt)?;
        return Ok(admin::saved(
            json!({"success": true, "message": message}),
            Note {
                action: log,
                category: "onu",
                detail: format!("delete on {} ({}) — {message}", onu.name, onu.serial),
                target: onu.label(),
            },
        ));
    }
    let message = match action {
        "disable" => format!("ONU {} disabled", onu.label()),
        "enable" => format!("ONU {} enabled", onu.label()),
        _ => {
            let method = if zte {
                "OMCI reboot"
            } else {
                "shutdown/no-shutdown (non-ZTE fallback)"
            };
            format!("ONU {iface} rebooted successfully ({method})")
        }
    };
    let status = match action {
        "disable" => Some("offline"),
        "enable" => Some("online"),
        _ => None,
    };
    if let Some(status) = status {
        conn.execute(
            "UPDATE onus SET status = ?1 WHERE id = ?2",
            params![status, id],
        )?;
    }
    Ok(admin::saved(
        json!({"success": true, "message": message}),
        Note {
            action: log,
            category: "onu",
            detail: format!("{action} on {} ({}) — {message}", onu.name, onu.serial),
            target: onu.label(),
        },
    ))
}

fn save_config(cli: &Cli) -> Option<Reply> {
    let mut tn = cli.login()?;
    let Some(output) = tn.command("write", 30) else {
        return answer(false, "Save failed: OLT tidak menjawab perintah write");
    };
    if output.to_lowercase().contains("error") || output.contains('%') {
        return answer(false, format!("Save failed: {}", output.trim()));
    }
    answer(true, "Config saved to startup-config")
}

/// `write` di latar belakang, seperti `_auto_write_config`.
pub(crate) fn write_later(conn: &Connection, cfg: &Config, olt: i64) -> Sql<()> {
    if let Some(cli) = olt_cli(conn, cfg, olt)? {
        thread::spawn(move || {
            if let Some(mut tn) = cli.login() {
                if tn.command("write", 30).is_none() {
                    eprintln!("Auto-write OLT {olt}: tidak ada jawaban");
                }
            }
        });
    }
    Ok(())
}

fn coordinate(text: &str) -> Option<f64> {
    text.parse::<f64>().ok().filter(|v| v.is_finite())
}

fn field(
    conn: &Connection,
    cfg: &Config,
    me: &Me,
    id: i64,
    onu: &Onu,
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    let Some(name) = data.get("field").and_then(Value::as_str) else {
        return Ok(None);
    };
    let value = match data.get("value") {
        None => "",
        Some(Value::String(s)) if !s.chars().any(char::is_control) => s.trim(),
        Some(_) => return Ok(None),
    };
    let permission = match name {
        "name" | "actual_type" => "edit_onu_name",
        "description" => "edit_onu_description",
        "serial_number" | "latitude" | "longitude" | "location" => "configure_onu",
        _ => return Ok(None),
    };
    if !me.has(permission) {
        return Ok(None);
    }
    let mut shown = value.to_string();
    let mut wrote_olt = false;
    match name {
        "name" | "description" => {
            if onu.vendor == "hioso" {
                return Ok(None);
            }
            if onu.vendor == "zte" && onu.has_cli {
                let command = if onu.epon {
                    let (title, note) = if name == "name" {
                        (value, onu.description.as_str())
                    } else {
                        (onu.name.as_str(), value)
                    };
                    format!("property description $${title}$${note}")
                } else {
                    format!("{name} {value}")
                };
                let cli = if cfg.telnet && !value.is_empty() && !value.contains('?') {
                    olt_cli(conn, cfg, onu.olt)?
                } else {
                    None
                };
                let (Some(cli), Some(iface)) = (cli, onu.interface()) else {
                    return Ok(None);
                };
                let Some(mut tn) = cli.login() else {
                    return Ok(None);
                };
                let outcome = enter(&mut tn, &format!("interface {iface}"))
                    .and_then(|()| send(&mut tn, &command));
                let _ = tn.command("end", 5);
                if let Err(why) = outcome {
                    return Ok(answer(false, why));
                }
                wrote_olt = true;
            }
            // `name` hanya "name" atau "description".
            conn.execute(
                &format!("UPDATE onus SET {name} = ?1 WHERE id = ?2"),
                params![value, id],
            )?;
        }
        "actual_type" | "serial_number" => {
            conn.execute(
                &format!("UPDATE onus SET {name} = ?1 WHERE id = ?2"),
                params![value, id],
            )?;
        }
        "latitude" | "longitude" => {
            let number = coordinate(value);
            if number.is_none() && !value.is_empty() {
                return Ok(answer(
                    false,
                    "Invalid coordinate — use decimal degrees, e.g. -6.575317",
                ));
            }
            shown = number.map_or_else(|| "None".into(), |n| format!("{n:?}"));
            conn.execute(
                &format!("UPDATE onus SET {name} = ?1 WHERE id = ?2"),
                params![number, id],
            )?;
        }
        _ => {
            let pair = value
                .split_once(',')
                .and_then(|(lat, lng)| Some((coordinate(lat.trim())?, coordinate(lng.trim())?)));
            let Some((lat, lng)) = pair else {
                return Ok(answer(
                    false,
                    "Invalid location — use \"lat,lng\" decimal format",
                ));
            };
            conn.execute(
                "UPDATE onus SET latitude = ?1, longitude = ?2 WHERE id = ?3",
                params![lat, lng, id],
            )?;
        }
    }
    if wrote_olt {
        write_later(conn, cfg, onu.olt)?;
    }
    Ok(admin::saved(
        json!({"success": true, "message": format!("{name} updated to \"{shown}\"")}),
        Note {
            action: "onu_field_update",
            category: "onu",
            detail: format!("{name}=\"{shown}\""),
            target: onu.label(),
        },
    ))
}

/// Nilai satu kolom form edit; None = biar Python yang menangani.
fn column(key: &str, value: &Value) -> Option<SqlValue> {
    let text = |v: &str| (!v.chars().any(char::is_control)).then(|| v.to_string());
    let blank = matches!(value, Value::Null) || value.as_str() == Some("");
    Some(match key {
        "name" | "description" => SqlValue::Text(text(value.as_str()?)?),
        "actual_type" | "serial_number" => SqlValue::Text(text(value.as_str()?.trim())?),
        "pppoe" if value.is_null() => SqlValue::Null,
        "pppoe" => SqlValue::Text(text(value.as_str()?)?),
        "technician_id" if blank => SqlValue::Null,
        "technician_id" => SqlValue::Integer(integer(value).filter(|v| *v > 0)?),
        "latitude" | "longitude" if blank => SqlValue::Null,
        "latitude" | "longitude" => {
            let number = match value {
                Value::String(s) => coordinate(s.trim())?,
                other => other.as_f64()?,
            };
            // Angka 0 dianggap kosong oleh Python.
            if value.is_number() && number == 0.0 {
                return None;
            }
            SqlValue::Real(number)
        }
        "map_locked" => SqlValue::Integer(i64::from(value.as_bool()?)),
        _ => return None,
    })
}

fn integer(value: &Value) -> Option<i64> {
    match value {
        Value::String(s) => s.trim().parse().ok(),
        other => other.as_i64(),
    }
}

/// Seperti Python: database disimpan, lalu nama/deskripsi dikirim ke OLT ZTE;
/// kegagalan OLT tidak menggagalkan penyimpanan. `onu_type` tetap di Python.
fn update(
    conn: &Connection,
    cfg: &Config,
    me: &Me,
    id: i64,
    onu: &Onu,
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    let mut columns: Vec<(&str, SqlValue)> = Vec::new();
    let mut port = None;
    let mut fields = Vec::new();
    for (key, value) in data {
        let permission = match key.as_str() {
            "name" | "actual_type" => "edit_onu_name",
            "description" => "edit_onu_description",
            "pppoe" | "serial_number" | "onu_id" | "technician_id" | "latitude" | "longitude"
            | "map_locked" | "odp_port_id" => "configure_onu",
            "onu_type" => return Ok(None),
            // Python mengabaikan kunci lain.
            _ => {
                fields.push(format!("'{key}'"));
                continue;
            }
        };
        if !me.has(permission) {
            return Ok(None);
        }
        fields.push(format!("'{key}'"));
        match key.as_str() {
            "odp_port_id" => {
                let blank = value.is_null() || value.as_str() == Some("");
                port = match integer(value) {
                    _ if blank => Some(None),
                    Some(n) => Some((n != 0).then_some(n)),
                    None => return Ok(None),
                };
            }
            "onu_id" => match integer(value) {
                Some(n) if (1..=128).contains(&n) => columns.push(("onu_id", SqlValue::Integer(n))),
                Some(_) => {}
                None => return Ok(None),
            },
            name => {
                let Some(value) = column(name, value) else {
                    return Ok(None);
                };
                let name = match name {
                    "name" => "name",
                    "description" => "description",
                    "actual_type" => "actual_type",
                    "serial_number" => "serial_number",
                    "pppoe" => "pppoe",
                    "technician_id" => "technician_id",
                    "latitude" => "latitude",
                    "longitude" => "longitude",
                    _ => "map_locked",
                };
                columns.push((name, value));
            }
        }
    }
    if onu.vendor == "hioso" && data.contains_key("name") {
        return Ok(None);
    }
    let given = |key: &str| data.get(key).and_then(Value::as_str);
    let (title, note) = (given("name"), given("description"));
    let mut commands = Vec::new();
    if onu.vendor == "zte" && (title.is_some() || note.is_some()) {
        if onu.epon {
            commands.push(format!(
                "property description $${}$${}",
                title.unwrap_or(&onu.name),
                note.unwrap_or(&onu.description)
            ));
        } else {
            commands.extend(title.map(|v| format!("name {v}")));
            commands.extend(note.map(|v| format!("description {v}")));
        }
    }
    // '?' memicu bantuan CLI; biarkan Python.
    if commands.iter().any(|c| c.contains('?')) {
        return Ok(None);
    }
    let cli = if commands.is_empty() || !onu.has_cli {
        None
    } else if cfg.telnet {
        let Some(cli) = olt_cli(conn, cfg, onu.olt)? else {
            return Ok(None);
        };
        Some(cli)
    } else {
        return Ok(None);
    };

    for (name, value) in &columns {
        conn.execute(
            &format!("UPDATE onus SET {name} = ?1 WHERE id = ?2"),
            params![value, id],
        )?;
    }
    if let Some(port) = port {
        link_port(conn, id, port)?;
    }
    if let (Some(cli), Some(position)) = (cli, position(conn, id)?) {
        let kind = if onu.epon { "epon" } else { "gpon" };
        let iface = format!("{kind}-onu_{position}");
        match cli.login() {
            Some(mut tn) => {
                let _ = tn.command("end", 5);
                if enter(&mut tn, &format!("interface {iface}")).is_ok() {
                    for command in &commands {
                        if tn.command(command, 10).is_none() {
                            break;
                        }
                    }
                }
                let _ = tn.command("end", 5);
            }
            None => eprintln!("Update ONU {id}: CLI tidak tersambung, hanya database disimpan"),
        }
    }
    if !commands.is_empty() && onu.has_cli {
        write_later(conn, cfg, onu.olt)?;
    }
    let (place, name): (Option<String>, Option<String>) = conn.query_row(
        "SELECT frame || '/' || slot || '/' || port || ':' || onu_id, name FROM onus WHERE id = ?1",
        [id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok(admin::saved(
        json!({"success": true}),
        Note {
            action: "onu_update",
            category: "onu",
            detail: format!(
                "Updated {} — fields: [{}]",
                name.unwrap_or_else(|| "None".into()),
                fields.join(", ")
            ),
            target: place.unwrap_or_else(|| id.to_string()),
        },
    ))
}

/// Posisi ONU sesudah disimpan (ONU ID bisa baru saja diubah).
fn position(conn: &Connection, id: i64) -> Sql<Option<String>> {
    conn.query_row(
        "SELECT frame || '/' || slot || '/' || port || ':' || onu_id FROM onus WHERE id = ?1",
        [id],
        |r| r.get(0),
    )
}

/// `_link_odp_port`: lepas port lama, lalu pasang (menggeser penghuni lama).
pub(crate) fn link_port(conn: &Connection, onu: i64, port: Option<i64>) -> Sql<()> {
    conn.execute(
        "UPDATE ftth_odp_port SET onu_id = NULL, status = 'available' WHERE onu_id = ?1",
        [onu],
    )?;
    if let Some(port) = port {
        conn.execute(
            "UPDATE ftth_odp_port SET onu_id = ?1, status = 'used' WHERE id = ?2",
            params![onu, port],
        )?;
    }
    Ok(())
}

fn remove(conn: &Connection, cli: &Cli, id: i64, onu: &Onu) -> Sql<Option<Reply>> {
    let (Some(iface), Some(mut tn)) = (onu.interface(), cli.login()) else {
        return Ok(None);
    };
    let outcome = deregister(&mut tn, onu, &iface);
    leave(&mut tn);
    // Berbeda dari Python: bila OLT menolak, baris di database dipertahankan.
    if let Err(why) = outcome {
        return Ok(answer(false, why));
    }
    let olt_name: Option<String> =
        conn.query_row("SELECT name FROM olts WHERE id = ?1", [onu.olt], |r| {
            r.get(0)
        })?;
    olt_admin::delete_onu_row(conn, id, onu.olt)?;
    Ok(admin::saved(
        json!({"success": true, "message": "ONU deleted. Auto-syncing OLT..."}),
        Note {
            action: "onu_delete",
            category: "onu",
            detail: format!(
                "Deleted {} ({}) from {}",
                onu.name,
                onu.serial,
                olt_name.unwrap_or_default()
            ),
            target: onu.place.clone().unwrap_or_else(|| id.to_string()),
        },
    ))
}

/// Bacaan sebelumnya per ONU: (waktu, byte masuk, byte keluar).
type Reading = (Instant, u64, u64);
static TRAFFIC: LazyLock<Mutex<HashMap<i64, Reading>>> = LazyLock::new(Mutex::default);

fn speed(bps: f64) -> String {
    if bps >= 1e9 {
        format!("{:.1} Gbps", bps / 1e9)
    } else if bps >= 1e6 {
        format!("{:.1} Mbps", bps / 1e6)
    } else if bps >= 1e3 {
        format!("{:.1} Kbps", bps / 1e3)
    } else {
        format!("{bps:.0} bps")
    }
}

/// Total byte masuk dan keluar dari `show interface`.
fn totals(output: &str) -> Option<(u64, u64)> {
    let (mut input, mut out, mut side) = (None, None, None);
    for line in output.lines().map(str::trim) {
        if line.contains("Input:") && !line.contains("Total") {
            side = Some(true);
        } else if line.contains("Output:") {
            side = Some(false);
        } else if line.starts_with("Bytes") {
            let value = line
                .split_once(':')
                .and_then(|(_, v)| v.split_whitespace().next()?.parse::<u64>().ok());
            match (value, side) {
                (Some(v), Some(true)) => input = Some(v),
                (Some(v), Some(false)) => out = Some(v),
                _ => {}
            }
        }
    }
    Some((input?, out?))
}

/// Laju dari baris "input/output rate" untuk bacaan pertama. (unggah, unduh)
fn rates(output: &str) -> (Option<String>, Option<String>) {
    let (mut up, mut down) = (None, None);
    let find = |pattern: &str, line: &str| -> Option<String> {
        let found = Regex::new(pattern).ok()?.captures(line)?;
        let value: f64 = found[1].parse().ok()?;
        let factor = match &found[2] {
            "gbps" => 1e9,
            "mbps" => 1e6,
            "kbps" => 1e3,
            // Pada ZTE "Bps" berarti byte per detik.
            _ => 8.0,
        };
        Some(speed(value * factor))
    };
    for line in output.lines() {
        let line = line.trim().to_lowercase();
        if line.contains("input rate") && line.contains("bps") {
            up = find(r"input\s+rate\s*:\s*([\d.]+)\s*(bps|kbps|mbps|gbps)", &line).or(up);
        } else if line.contains("output rate") && line.contains("bps") {
            down = find(
                r"output\s+rate\s*:\s*([\d.]+)\s*(bps|kbps|mbps|gbps)",
                &line,
            )
            .or(down);
        }
    }
    (up, down)
}

fn traffic(conn: &Connection, cfg: &Config, id: i64, onu: &Onu) -> Sql<Option<Reply>> {
    let mut up = "0 Kbps".to_string();
    let mut down = up.clone();
    if onu.has_cli {
        let cli = if cfg.telnet {
            olt_cli(conn, cfg, onu.olt)?
        } else {
            None
        };
        let (Some(cli), Some(iface)) = (cli, onu.interface()) else {
            return Ok(None);
        };
        let Some(output) = cli.login().and_then(|mut tn| {
            let output = tn.command(&format!("show interface {iface}"), 10);
            let _ = tn.write("exit");
            output
        }) else {
            return Ok(None);
        };
        if let Some((input, out)) = totals(&output) {
            let now = Instant::now();
            let previous = TRAFFIC
                .lock()
                .ok()
                .and_then(|mut cache| cache.insert(id, (now, input, out)));
            match previous {
                Some((at, last_in, last_out)) => {
                    let seconds = now.duration_since(at).as_secs_f64();
                    if seconds > 0.5 {
                        // Penghitung 32 bit yang berputar.
                        let delta = |new: u64, old: u64| {
                            let d = i128::from(new) - i128::from(old);
                            if d < 0 {
                                d + (1 << 32)
                            } else {
                                d
                            }
                        };
                        up = speed(delta(input, last_in) as f64 * 8.0 / seconds);
                        down = speed(delta(out, last_out) as f64 * 8.0 / seconds);
                    }
                }
                None => {
                    let first = rates(&output);
                    up = first.0.unwrap_or(up);
                    down = first.1.unwrap_or(down);
                }
            }
        }
    }
    Ok(admin::ok(json!({
        "success": true,
        "traffic": {"downstream_kbps": down, "upstream_kbps": up},
    })))
}

pub fn run(
    conn: &Connection,
    cfg: &Config,
    me: &Me,
    id: i64,
    cmd: OnuCmd,
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    let Some(onu) = Onu::load(conn, id)? else {
        return Ok(None);
    };
    if cmd == OnuCmd::Traffic {
        return traffic(conn, cfg, id, &onu);
    }
    if cmd == OnuCmd::Field {
        return field(conn, cfg, me, id, &onu, data);
    }
    if cmd == OnuCmd::Update {
        return update(conn, cfg, me, id, &onu, data);
    }
    let resync =
        cmd == OnuCmd::Action && data.get("action").and_then(Value::as_str) == Some("resync");
    let sync = match cmd {
        OnuCmd::Refresh => Some(Sync::Refresh),
        OnuCmd::Resync => Some(Sync::Config),
        _ if resync => Some(Sync::Action),
        _ => None,
    };
    if let Some(sync) = sync {
        if onu.vendor != "zte" || !onu.has_cli {
            return Ok(None);
        }
        let label = onu.label();
        let target = (label.as_str(), onu.name.as_str(), onu.serial.as_str());
        return live_detail::sync(conn, cfg, me, id, sync, target);
    }
    if !cfg.telnet || onu.vendor != "zte" {
        return Ok(None);
    }
    let Some(cli) = olt_cli(conn, cfg, onu.olt)? else {
        return Ok(None);
    };
    match cmd {
        // Sync sesudahnya dipicu dengan sesi pengguna, jadi perlu izin OLT.
        OnuCmd::Remove if me.has("delete_onu") && me.has("settings_ip_olts") => {
            remove(conn, &cli, id, &onu)
        }
        OnuCmd::Action => {
            let reply = action(conn, &cli, me, id, &onu, data)?;
            // Penghapusan disimpan ke startup di latar belakang.
            let gone: i64 =
                conn.query_row("SELECT count(*) FROM onus WHERE id = ?1", [id], |r| {
                    r.get(0)
                })?;
            if gone == 0 {
                write_later(conn, cfg, onu.olt)?;
            }
            Ok(reply)
        }
        OnuCmd::SaveConfig if me.has("configure_onu") => Ok(save_config(&cli)),
        _ => Ok(None),
    }
}
