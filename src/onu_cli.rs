//! Baca konfigurasi ONU lewat Telnet (GET /api/onu/<id>/running-config). Hanya
//! perintah `show`. Aktif bila NMS_RUST_TELNET=1; kegagalan apa pun → Python.

use crate::{config::Config, olt, telnet::Telnet};
use rusqlite::{Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Value};

const KEYWORDS: [&str; 27] = [
    "vlan port ",
    "interface eth ",
    "tr069-mgmt",
    "pppoe ",
    "wan-ip ",
    "service ",
    "service-port ",
    "name ",
    "description ",
    "switchport ",
    "wifi ",
    "security-mgmt",
    "reboot",
    "restore",
    "firewall",
    "igmp",
    "pon-onu-mng ",
    "interface ",
    "!",
    "end",
    "ZXAN",
    "#",
    "ssid ctrl ",
    "ssid auth ",
    "interface wifi ",
    "wan ",
    "tcont ",
];

/// Sambung baris yang terpotong lebar terminal (_join_wrapped_lines).
fn dewrap(text: &str) -> String {
    let mut lines: Vec<String> = Vec::new();
    for line in text.split('\n') {
        let stripped = line.trim();
        let keyword =
            stripped.starts_with("gemport ") || KEYWORDS.iter().any(|k| stripped.starts_with(k));
        match lines.last_mut() {
            Some(last) if !stripped.is_empty() && !keyword => {
                *last = format!("{}{stripped}", last.trim_end());
            }
            _ => lines.push(line.to_string()),
        }
    }
    lines.join("\n")
}

/// Bagian `pon-onu-mng <iface>` dari running-config penuh.
fn section(global: &str, iface: &str) -> String {
    let header = format!("pon-onu-mng {iface}");
    let (mut out, mut inside) = (String::new(), false);
    for line in global.split('\n') {
        let stripped = line.trim();
        if stripped == header {
            inside = true;
        } else if inside
            && (stripped.starts_with("pon-onu-mng ") || stripped == "!" || stripped == "end")
        {
            if stripped == "!" {
                out.push_str(line);
                out.push('\n');
            }
            inside = false;
            continue;
        }
        if inside {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

fn part(header: &str, body: &str, skip: &str) -> Option<String> {
    let lines: Vec<String> = body
        .split('\n')
        .map(str::trim)
        .filter(|l| !l.is_empty() && *l != "!" && !l.starts_with(skip))
        .map(|l| format!("  {l}"))
        .collect();
    (!lines.is_empty()).then(|| format!("{header}\n{}\n!", lines.join("\n")))
}

fn gpon(tn: &mut Telnet, place: &str, id: i64) -> Option<String> {
    let olt_iface = format!("gpon-olt_{place}");
    let iface = format!("gpon-onu_{place}:{id}");
    let interface = dewrap(&tn.command(&format!("show running-config interface {iface}"), 15)?);
    let mut mng = tn.command(&format!("show running-config pon-onu-mng {iface}"), 15)?;
    if mng.contains("%Error") || mng.contains("Invalid") {
        mng = section(&tn.long_command("show running-config")?, &iface);
    }
    let port = tn.command(&format!("show running-config interface {olt_iface}"), 10)?;
    let mut parts = Vec::new();
    let wanted = format!("onu {id}");
    if let Some(line) = port
        .split('\n')
        .map(str::trim)
        .find(|l| l.contains(&wanted))
    {
        parts.push(format!("interface {olt_iface}\n  {line}\n!"));
    }
    parts.extend(part(
        &format!("interface {iface}"),
        &interface,
        "interface gpon-onu",
    ));
    parts.extend(part(&format!("pon-onu-mng {iface}"), &mng, "pon-onu-mng"));
    Some(if parts.is_empty() {
        format!("(no running config for {iface})")
    } else {
        parts.join("\n")
    })
}

struct Target {
    host: String,
    port: u16,
    user: String,
    password: String,
    place: String,
    id: i64,
    epon: bool,
}

fn target(conn: &Connection, cfg: &Config, onu: i64) -> Sql<Option<Target>> {
    conn.query_row(
        "SELECT o.ip_address, o.telnet_port, o.cli_username, o.cli_password,
                u.frame, u.slot, u.port, u.onu_id, u.card
         FROM onus u JOIN olts o ON o.id = u.olt_id
         WHERE u.id = ?1 AND o.telnet_enabled = 1 AND COALESCE(o.ssh_enabled, 0) = 0
           AND lower(COALESCE(NULLIF(o.vendor, ''), 'zte')) = 'zte'
           AND u.frame IS NOT NULL AND u.slot IS NOT NULL AND u.port IS NOT NULL
           AND u.onu_id IS NOT NULL",
        [onu],
        |r| {
            let text =
                |i| Ok::<_, rusqlite::Error>(r.get::<_, Option<String>>(i)?.unwrap_or_default());
            let port = r
                .get::<_, Option<i64>>(1)?
                .filter(|p| *p != 0)
                .unwrap_or(23);
            Ok(Target {
                host: text(0)?,
                port: u16::try_from(port).unwrap_or(23),
                user: text(2)?,
                password: olt::decrypt(cfg, &text(3)?),
                place: format!(
                    "{}/{}/{}",
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?
                ),
                id: r.get(7)?,
                epon: text(8)?.eq_ignore_ascii_case("epon"),
            })
        },
    )
    .optional()
}

pub fn running_config(conn: &Connection, cfg: &Config, onu: i64) -> Sql<Option<Value>> {
    if !cfg.telnet {
        return Ok(None);
    }
    let Some(t) = target(conn, cfg, onu)? else {
        return Ok(None);
    };
    let read = || {
        let mut tn = Telnet::login(&t.host, t.port, &t.user, &t.password)?;
        let config = if t.epon {
            let iface = format!("epon-onu_{}:{}", t.place, t.id);
            tn.command(&format!("show running-config interface {iface}"), 12)?
                .trim()
                .to_string()
        } else {
            gpon(&mut tn, &t.place, t.id)?
        };
        let _ = tn.write("exit");
        Some(config)
    };
    Ok(read().map(|config| {
        let config = if config.is_empty() {
            "No config available".to_string()
        } else {
            config
        };
        json!({"success": true, "config": config})
    }))
}
