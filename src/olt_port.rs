//! Ubah port PON dan uplink di OLT, lalu samakan database. Berbeda dari Python:
//! galat CLI dilaporkan sebagai gagal (bukan sukses), dan bila `interface`
//! ditolak, perintah berikutnya tidak dikirim.

use crate::{
    admin::{self, Note, Reply},
    onu_cli::Cli,
};
use rusqlite::{params, Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum PortOp {
    PonEdit(i64),
    PonToggle(i64),
    UplinkToggle(i64),
    UplinkDescription(i64),
    UplinkConfigure(i64),
}

impl PortOp {
    pub fn permission(self) -> &'static str {
        match self {
            Self::PonToggle(_) => "pon_port_control",
            _ => "settings_ip_olts",
        }
    }
}

/// Bagian jalur setelah `/api/olt/<id>/`.
pub fn route(tail: &str) -> Option<PortOp> {
    let parts: Vec<&str> = tail.split('/').collect();
    let [kind, id, action] = parts[..] else {
        return None;
    };
    let digits = !id.is_empty() && id.len() <= 9 && id.bytes().all(|b| b.is_ascii_digit());
    let id: i64 = digits.then(|| id.parse().ok()).flatten()?;
    Some(match (kind, action) {
        ("pon-port", "edit") => PortOp::PonEdit(id),
        ("pon-port", "toggle") => PortOp::PonToggle(id),
        ("uplink", "toggle") => PortOp::UplinkToggle(id),
        ("uplink", "description") => PortOp::UplinkDescription(id),
        ("uplink", "configure") => PortOp::UplinkConfigure(id),
        _ => return None,
    })
}

enum Applied {
    Done,
    Failed(String),
}

/// Sama dengan `_send_cmd_check` di Python.
fn refused(output: &str) -> bool {
    let low = output.to_lowercase();
    [
        "%error",
        "% invalid",
        "%code",
        "incomplete command",
        "ambiguous command",
        "return error",
    ]
    .iter()
    .any(|mark| low.contains(mark))
}

/// `configure terminal` → `interface <port>` → perintah. `None` = belum ada
/// perubahan yang dikirim.
fn apply(cli: &Cli, port: &str, commands: &[String]) -> Option<Applied> {
    let mut tn = cli.login()?;
    tn.command("configure terminal", 5)?;
    let entered = tn.command(&format!("interface {port}"), 5)?;
    let mut failure = refused(&entered).then(|| entered.trim().to_string());
    if failure.is_none() {
        for command in commands {
            let Some(output) = tn.command(command, 10) else {
                return Some(Applied::Failed(
                    "OLT tidak menjawab — periksa konfigurasi OLT sebelum mengulang".into(),
                ));
            };
            if refused(&output) {
                failure.get_or_insert_with(|| output.trim().to_string());
            }
        }
    }
    let exits = if failure.is_some() && refused(&entered) {
        1
    } else {
        2
    };
    for _ in 0..exits {
        if tn.command("exit", 5).is_none() {
            break;
        }
    }
    Some(failure.map_or(Applied::Done, |text| {
        let short: String = text.chars().take(120).collect();
        Applied::Failed(format!("OLT menolak perintah: {short}"))
    }))
}

fn clean(text: &str) -> bool {
    !text.chars().any(char::is_control)
}

/// Baris `name <nilai>` atau `no name`.
fn field(word: &str, value: &str) -> String {
    if value.is_empty() {
        format!("no {word}")
    } else {
        format!("{word} {value}")
    }
}

fn answer(ok: bool, message: String) -> Value {
    json!({"success": ok, "message": message})
}

fn pon_edit(
    conn: &Connection,
    cli: &Cli,
    port: (i64, String),
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    let mut changes = Vec::new();
    for column in ["name", "description"] {
        match data.get(column) {
            None => {}
            Some(Value::String(s)) if clean(s) => changes.push((column, s.clone())),
            Some(_) => return Ok(None),
        }
    }
    if changes.is_empty() {
        return Ok(None);
    }
    let mut failure = None;
    for (index, (column, value)) in changes.iter().enumerate() {
        match apply(cli, &port.1, &[field(column, value)]) {
            // Belum ada yang berubah hanya bila ini perubahan pertama.
            None if index == 0 => return Ok(None),
            None => failure = Some("CLI connection failed".to_string()),
            Some(Applied::Failed(why)) => failure = Some(why),
            Some(Applied::Done) => {
                // `column` hanya "name" atau "description".
                conn.execute(
                    &format!("UPDATE olt_pon_ports SET {column} = ?1 WHERE id = ?2"),
                    params![value, port.0],
                )?;
            }
        }
    }
    Ok(admin::ok(match failure {
        Some(why) => answer(false, why),
        None => answer(true, "PON port updated".into()),
    }))
}

fn pon_toggle(
    conn: &Connection,
    cli: &Cli,
    olt: i64,
    port: (i64, String),
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    let (number, mut status, affected): (Option<i64>, Option<String>, i64) = conn.query_row(
        "SELECT port_number, admin_status, COALESCE(onu_count, 0) FROM olt_pon_ports WHERE id = ?1",
        [port.0],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    match data.get("preview") {
        None | Some(Value::Null | Value::Bool(false)) => {}
        Some(Value::Bool(true)) => {
            return Ok(admin::ok(json!({"success": true, "preview": true,
                "affected_onus": affected, "admin_status": status})));
        }
        Some(_) => return Ok(None),
    }
    let enable = match data.get("action").map_or(Some("enable"), Value::as_str) {
        Some("enable") => true,
        Some("disable") => false,
        _ => return Ok(None),
    };
    let command = if enable { "no shutdown" } else { "shutdown" };
    let Some(done) = apply(cli, &port.1, &[command.to_string()]) else {
        return Ok(None);
    };
    if let Applied::Failed(why) = done {
        return Ok(admin::ok(json!({"success": false, "message": why,
            "admin_status": status, "affected_onus": affected})));
    }
    let new_status = if enable { "up" } else { "down" };
    status = Some(new_status.into());
    conn.execute(
        "UPDATE olt_pon_ports SET admin_status = ?1 WHERE id = ?2",
        params![new_status, port.0],
    )?;
    if !enable {
        // Sama dengan Python: alarm ONU pada nomor port ini ditahan.
        conn.execute(
            "UPDATE alert_history SET suppressed_by = 'pon_disabled' WHERE id IN (
                 SELECT MIN(h.id) FROM alert_history h JOIN onus o ON o.id = h.onu_id
                 WHERE o.olt_id = ?1 AND o.port = ?2
                   AND h.alert_type IN ('offline', 'dyinggasp', 'los')
                 GROUP BY h.onu_id, h.alert_type)
             AND COALESCE(suppressed_by, '') = ''",
            params![olt, number],
        )?;
    }
    let message = format!(
        "PON port {} {}",
        port.1,
        if enable { "enabled" } else { "disabled" }
    );
    Ok(admin::saved(
        json!({"success": true, "message": message,
            "admin_status": status, "affected_onus": affected}),
        Note {
            action: if enable {
                "pon_port_enable"
            } else {
                "pon_port_disable"
            },
            category: "olt",
            detail: format!("{} affected={affected} status={new_status}", port.1),
            target: olt.to_string(),
        },
    ))
}

fn uplink_toggle(
    conn: &Connection,
    cli: &Cli,
    port: (i64, String),
    data: &Map<String, Value>,
    target: String,
) -> Sql<Option<Reply>> {
    let (action, command, status, word) =
        match data.get("action").map_or(Some("enable"), Value::as_str) {
            Some("enable") => ("enable", "no shutdown", "up", "enabled"),
            Some("disable") => ("disable", "shutdown", "down", "disabled"),
            _ => return Ok(None),
        };
    let Some(done) = apply(cli, &port.1, &[command.to_string()]) else {
        return Ok(None);
    };
    if let Applied::Failed(why) = done {
        let current: Option<String> = conn.query_row(
            "SELECT admin_status FROM olt_uplinks WHERE id = ?1",
            [port.0],
            |r| r.get(0),
        )?;
        return Ok(admin::ok(
            json!({"success": false, "message": why, "admin_status": current}),
        ));
    }
    conn.execute(
        "UPDATE olt_uplinks SET admin_status = ?1 WHERE id = ?2",
        params![status, port.0],
    )?;
    Ok(admin::saved(
        json!({"success": true, "message": format!("Port {} {word}", port.1),
            "admin_status": status}),
        Note {
            action: "uplink_toggle",
            category: "olt",
            detail: format!("{} {action}d", port.1),
            target,
        },
    ))
}

fn uplink_description(
    conn: &Connection,
    cli: &Cli,
    port: (i64, String),
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    let Some(text) = data
        .get("description")
        .map_or(Some(""), Value::as_str)
        .filter(|t| clean(t))
    else {
        return Ok(None);
    };
    let Some(done) = apply(cli, &port.1, &[field("description", text)]) else {
        return Ok(None);
    };
    if let Applied::Failed(why) = done {
        return Ok(admin::ok(answer(false, why)));
    }
    conn.execute(
        "UPDATE olt_uplinks SET description = ?1 WHERE id = ?2",
        params![text, port.0],
    )?;
    let message = format!("Port {} description updated", port.1);
    Ok(admin::ok(answer(true, message)))
}

fn uplink_configure(
    conn: &Connection,
    cli: &Cli,
    port: (i64, String),
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    // (kolom, nilai); nilai kosong tidak dikirim.
    let mut commands = Vec::new();
    let mut columns = Vec::new();
    for key in [
        "speed",
        "duplex",
        "negotiation",
        "flowcontrol",
        "description",
    ] {
        let value = match data.get(key) {
            None | Some(Value::Null) => continue,
            Some(Value::String(s)) if clean(s) => s.as_str(),
            Some(_) => return Ok(None),
        };
        if key == "description" {
            commands.push(field(key, value));
            columns.push((key, value.to_string()));
            continue;
        }
        if value.is_empty() {
            continue;
        }
        commands.push(match key {
            "negotiation" if value == "auto" => "negotiation auto".to_string(),
            "negotiation" => "no negotiation auto".to_string(),
            _ => format!("{key} {value}"),
        });
        let stored = match (key, value) {
            ("speed", "10000") => "10G",
            ("speed", "1000") => "1G",
            ("speed", "100") => "100M",
            _ => value,
        };
        columns.push((key, stored.to_string()));
    }
    if commands.is_empty() {
        return Ok(None);
    }
    let Some(done) = apply(cli, &port.1, &commands) else {
        return Ok(None);
    };
    if let Applied::Failed(why) = done {
        return Ok(admin::ok(answer(false, why)));
    }
    for (column, value) in columns {
        // `column` berasal dari daftar tetap di atas.
        conn.execute(
            &format!("UPDATE olt_uplinks SET {column} = ?1 WHERE id = ?2"),
            params![value, port.0],
        )?;
    }
    let message = format!("Port {} configured: {}", port.1, commands.join(", "));
    Ok(admin::ok(answer(true, message)))
}

pub fn run(
    conn: &Connection,
    cli: &Cli,
    olt: i64,
    op: PortOp,
    data: &Map<String, Value>,
    target: String,
) -> Sql<Option<Reply>> {
    let (table, id) = match op {
        PortOp::PonEdit(id) | PortOp::PonToggle(id) => ("olt_pon_ports", id),
        PortOp::UplinkToggle(id) | PortOp::UplinkDescription(id) | PortOp::UplinkConfigure(id) => {
            ("olt_uplinks", id)
        }
    };
    let found: Option<Option<String>> = conn
        .query_row(
            &format!("SELECT port_name FROM {table} WHERE id = ?1 AND olt_id = ?2"),
            params![id, olt],
            |r| r.get(0),
        )
        .optional()?;
    let Some(name) = found.flatten().filter(|n| !n.is_empty() && clean(n)) else {
        return Ok(None);
    };
    let port = (id, name);
    match op {
        PortOp::PonEdit(_) => pon_edit(conn, cli, port, data),
        PortOp::PonToggle(_) => pon_toggle(conn, cli, olt, port, data),
        PortOp::UplinkToggle(_) => uplink_toggle(conn, cli, port, data, target),
        PortOp::UplinkDescription(_) => uplink_description(conn, cli, port, data),
        PortOp::UplinkConfigure(_) => uplink_configure(conn, cli, port, data),
    }
}
