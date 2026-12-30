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
use rusqlite::{params, Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};
use std::{thread, time::Duration};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum OnuCmd {
    Action,
    SaveConfig,
    Field,
    Refresh,
    Resync,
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

const SILENT: &str = "OLT tidak menjawab — periksa ONU dan konfigurasi OLT sebelum mengulang";

/// `configure terminal` lalu masuk mode. Err = pesan; belum ada yang berubah.
fn enter(tn: &mut Telnet, mode: &str) -> Result<(), String> {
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

fn send(tn: &mut Telnet, command: &str) -> Result<(), String> {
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
fn write_later(conn: &Connection, cfg: &Config, olt: i64) -> Sql<()> {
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
    if cmd == OnuCmd::Field {
        return field(conn, cfg, me, id, &onu, data);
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
