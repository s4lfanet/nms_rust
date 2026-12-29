//! Profil TCONT/Traffic dan VLAN: ubah di OLT, lalu samakan database.
//! Perintah dan syarat berhasil mengikuti `telnet_client.py`. `None` = belum ada
//! perubahan yang dikirim ke OLT (boleh dijawab Python).

use crate::{
    admin::{self, Note, Reply},
    db,
    onu_cli::Cli,
};
use rusqlite::{params, Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Profile {
    Tcont,
    Traffic,
}

impl Profile {
    fn word(self) -> &'static str {
        match self {
            Self::Tcont => "tcont",
            Self::Traffic => "traffic",
        }
    }

    fn title(self) -> &'static str {
        match self {
            Self::Tcont => "TCONT",
            Self::Traffic => "Traffic",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum ProfOp {
    Add(Profile),
    Delete(Profile, i64),
    CreateVlan,
    DeleteVlan(i64),
    RenameVlan(i64),
}

impl ProfOp {
    pub fn bodyless(self) -> bool {
        matches!(self, Self::Delete(..) | Self::DeleteVlan(_))
    }
}

fn number(text: &str) -> Option<i64> {
    let digits = !text.is_empty() && text.len() <= 9 && text.bytes().all(|b| b.is_ascii_digit());
    digits.then(|| text.parse().ok()).flatten()
}

/// Bagian jalur setelah `/api/olt/<id>/`.
pub fn route(tail: &str) -> Option<ProfOp> {
    let parts: Vec<&str> = tail.split('/').collect();
    let profile = |word: &str| match word {
        "tcont" => Some(Profile::Tcont),
        "traffic" => Some(Profile::Traffic),
        _ => None,
    };
    Some(match parts.as_slice() {
        ["vlan", "create"] => ProfOp::CreateVlan,
        ["vlan", id, "delete"] => ProfOp::DeleteVlan(number(id)?),
        ["vlan", id, "rename"] => ProfOp::RenameVlan(number(id)?),
        [word, "add"] => ProfOp::Add(profile(word)?),
        [word, id, "delete"] => ProfOp::Delete(profile(word)?, number(id)?),
        _ => return None,
    })
}

/// Teks atau bilangan bulat tanpa karakter kendali.
fn value(data: &Map<String, Value>, key: &str, missing: &str) -> Option<String> {
    let found = match data.get(key) {
        None => missing.to_string(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.as_i64()?.to_string(),
        Some(_) => return None,
    };
    (!found.chars().any(char::is_control)).then_some(found)
}

/// `configure terminal` → konteks → satu perintah → `exit` sebanyak `exits`.
/// Err(()) = perintah sudah terkirim tetapi OLT tidak menjawab.
fn configure(cli: &Cli, context: &str, command: &str, exits: u8) -> Option<Result<String, ()>> {
    let mut tn = cli.login()?;
    tn.command("configure terminal", 5)?;
    tn.command(context, 5)?;
    let Some(output) = tn.command(command, 10) else {
        return Some(Err(()));
    };
    for _ in 0..exits {
        if tn.command("exit", 5).is_none() {
            break;
        }
    }
    Some(Ok(output))
}

const SILENT: &str = "OLT tidak menjawab — periksa konfigurasi OLT sebelum mengulang";

fn result(ok: bool, message: String) -> Value {
    json!({"success": ok, "message": message})
}

fn short(output: &str) -> String {
    let cut: String = output.trim().chars().take(100).collect();
    format!("CLI error: {cut}")
}

fn add(
    conn: &Connection,
    cli: &Cli,
    olt: i64,
    kind: Profile,
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    let Some(name) = data.get("name").and_then(Value::as_str).map(str::trim) else {
        return Ok(None);
    };
    if name.is_empty() || name.chars().any(char::is_control) {
        return Ok(None);
    }
    // (type_val, fixed, assured, max, sir, pir)
    let (command, stored) = match kind {
        Profile::Tcont => {
            let (Some(kind_of), Some(fixed), Some(assured), Some(max)) = (
                value(data, "type_val", "4"),
                value(data, "fixed_bandwidth", "0"),
                value(data, "assured_bandwidth", "0"),
                value(data, "max_bandwidth", "0"),
            ) else {
                return Ok(None);
            };
            let mut command = format!("profile tcont {name} type {kind_of}");
            if !max.is_empty() && max != "0" {
                command.push_str(&format!(" maximum {max}"));
            }
            (
                command,
                [kind_of, fixed, assured, max, String::new(), String::new()],
            )
        }
        Profile::Traffic => {
            let (Some(sir), Some(pir)) = (value(data, "sir", "0"), value(data, "pir", "0")) else {
                return Ok(None);
            };
            let command = format!("profile traffic {name} sir {sir} pir {pir}");
            let zero = || "0".to_string();
            (command, [String::new(), zero(), zero(), zero(), sir, pir])
        }
    };
    let Some(done) = configure(cli, "gpon", &command, 2) else {
        return Ok(None);
    };
    let Ok(output) = done else {
        return Ok(admin::ok(result(false, SILENT.into())));
    };
    if !output.contains("Successful") {
        return Ok(admin::ok(result(false, short(&output))));
    }
    let [type_val, fixed, assured, max, sir, pir] = stored;
    conn.execute(
        "INSERT INTO speed_profiles (olt_id, profile_type, name, type_val, fixed_bandwidth,
             assured_bandwidth, max_bandwidth, sir, pir, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        params![
            olt,
            kind.word(),
            name,
            type_val,
            fixed,
            assured,
            max,
            sir,
            pir,
            db::now_stored()
        ],
    )?;
    let message = format!("{} profile {name} created", kind.title());
    Ok(admin::ok(result(true, message)))
}

fn delete(
    conn: &Connection,
    cli: &Cli,
    olt: i64,
    kind: Profile,
    profile: i64,
    target: String,
) -> Sql<Option<Reply>> {
    let found: Option<String> = conn
        .query_row(
            "SELECT name FROM speed_profiles WHERE id = ?1 AND olt_id = ?2 AND profile_type = ?3",
            params![profile, olt, kind.word()],
            |r| r.get(0),
        )
        .optional()?;
    let Some(name) = found.filter(|n| !n.chars().any(char::is_control)) else {
        return Ok(None);
    };
    let command = format!("no profile {} {name}", kind.word());
    let Some(done) = configure(cli, "gpon", &command, 2) else {
        return Ok(None);
    };
    let Ok(output) = done else {
        return Ok(admin::ok(result(false, SILENT.into())));
    };
    if !(output.contains("Successful") || output.to_lowercase().contains("ok")) {
        return Ok(admin::ok(result(false, short(&output))));
    }
    conn.execute("DELETE FROM speed_profiles WHERE id = ?1", [profile])?;
    let action = match kind {
        Profile::Tcont => "tcont_delete",
        Profile::Traffic => "traffic_profile_delete",
    };
    Ok(admin::saved(
        result(true, format!("{} profile {name} deleted", kind.title())),
        Note {
            action,
            category: "olt",
            detail: format!("Profile {name}"),
            target,
        },
    ))
}

fn vlan(
    conn: &Connection,
    cli: &Cli,
    olt: i64,
    op: ProfOp,
    data: &Map<String, Value>,
    target: String,
) -> Sql<Option<Reply>> {
    let Some(name) = value(data, "name", "") else {
        return Ok(None);
    };
    let (id, shown) = match op {
        ProfOp::DeleteVlan(id) | ProfOp::RenameVlan(id) => (id, id.to_string()),
        _ => {
            let Some(shown) = value(data, "vlan_id", "") else {
                return Ok(None);
            };
            let Some(id) = number(&shown) else {
                return Ok(None);
            };
            (id, shown)
        }
    };
    if !(1..=4094).contains(&id) || (matches!(op, ProfOp::RenameVlan(_)) && name.is_empty()) {
        return Ok(None);
    }
    let command = match op {
        ProfOp::DeleteVlan(_) => format!("no vlan {id}"),
        ProfOp::RenameVlan(_) => format!("vlan {id} name {name}"),
        _ if name.is_empty() => format!("vlan {id}"),
        _ => format!("vlan {id} name {name}"),
    };
    let Some(done) = configure(cli, "vlan database", &command, 1) else {
        return Ok(None);
    };
    let Ok(output) = done else {
        return Ok(admin::ok(result(false, SILENT.into())));
    };
    let creating = op == ProfOp::CreateVlan;
    let rejected = output.contains("Error")
        || output.contains("Invalid")
        || (creating && output.to_lowercase().contains("incomplete"));
    if rejected {
        let why = match op {
            ProfOp::DeleteVlan(_) => "OLT rejected delete".to_string(),
            ProfOp::RenameVlan(_) => "OLT rejected rename".to_string(),
            _ => format!("OLT rejected VLAN {id}"),
        };
        return Ok(admin::ok(result(
            false,
            format!("{why}: {}", output.trim()),
        )));
    }
    let (action, detail, message) = match op {
        ProfOp::DeleteVlan(_) => {
            conn.execute(
                "DELETE FROM onu_vlans WHERE id = (SELECT id FROM onu_vlans
                     WHERE olt_id = ?1 AND vlan_id = ?2 LIMIT 1)",
                params![olt, id],
            )?;
            (
                "vlan_delete",
                format!("VLAN {id}"),
                format!("VLAN {id} deleted"),
            )
        }
        ProfOp::RenameVlan(_) => {
            conn.execute(
                "UPDATE onu_vlans SET vlan_name = ?3 WHERE id = (SELECT id FROM onu_vlans
                     WHERE olt_id = ?1 AND vlan_id = ?2 LIMIT 1)",
                params![olt, id, name],
            )?;
            (
                "vlan_rename",
                format!("VLAN {id} -> {name}"),
                format!("VLAN {id} renamed to {name}"),
            )
        }
        _ => {
            let stored = if name.is_empty() {
                format!("VLAN{shown}")
            } else {
                name.clone()
            };
            conn.execute(
                "INSERT INTO onu_vlans (olt_id, vlan_id, vlan_name, vlan_type, onu_profiles,
                     tagged_ports, untagged_ports, created_at)
                 SELECT ?1, ?2, ?3, 'L2', '', '', '', ?4
                 WHERE NOT EXISTS (SELECT 1 FROM onu_vlans WHERE olt_id = ?1 AND vlan_id = ?2)",
                params![olt, id, stored, db::now_stored()],
            )?;
            (
                "vlan_create",
                format!("VLAN {shown} ({name})"),
                format!("VLAN {id} created"),
            )
        }
    };
    Ok(admin::saved(
        result(true, message),
        Note {
            action,
            category: "olt",
            detail,
            target,
        },
    ))
}

pub fn run(
    conn: &Connection,
    cli: &Cli,
    olt: i64,
    op: ProfOp,
    data: &Map<String, Value>,
    target: String,
) -> Sql<Option<Reply>> {
    match op {
        ProfOp::Add(kind) => add(conn, cli, olt, kind, data),
        ProfOp::Delete(kind, profile) => delete(conn, cli, olt, kind, profile, target),
        _ => vlan(conn, cli, olt, op, data, target),
    }
}
