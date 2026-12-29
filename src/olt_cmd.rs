//! Tambah/hapus community SNMP dan user CLI di OLT (mengubah konfigurasi OLT).
//! Hanya dengan `NMS_RUST_TELNET=1`. Isian tidak lazim atau login gagal → `None`
//! (Python). Setelah perintah perubahan terkirim, tidak pernah jatuh ke Python.

use crate::{
    admin::{self, Me, Note, Reply},
    config::Config,
    onu_cli::olt_cli,
    telnet::Telnet,
};
use rusqlite::{Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum OltCmd {
    AddCommunity(i64),
    DeleteCommunity(i64),
    AddUser(i64),
    DeleteUser(i64),
}

impl OltCmd {
    pub fn is_delete(self) -> bool {
        matches!(self, Self::DeleteCommunity(_) | Self::DeleteUser(_))
    }

    fn olt(self) -> i64 {
        match self {
            Self::AddCommunity(id)
            | Self::DeleteCommunity(id)
            | Self::AddUser(id)
            | Self::DeleteUser(id) => id,
        }
    }
}

pub fn route(method: &str, path: &str) -> Option<OltCmd> {
    let (id, what) = path.strip_prefix("/api/olt/")?.split_once('/')?;
    let digits = !id.is_empty() && id.len() <= 9 && id.bytes().all(|b| b.is_ascii_digit());
    let id: i64 = digits.then(|| id.parse().ok()).flatten()?;
    Some(match (method, what) {
        ("POST", "snmp-communities") => OltCmd::AddCommunity(id),
        ("DELETE", "snmp-communities") => OltCmd::DeleteCommunity(id),
        ("POST", "cli-users") => OltCmd::AddUser(id),
        ("DELETE", "cli-users") => OltCmd::DeleteUser(id),
        _ => return None,
    })
}

struct Plan {
    command: String,
    /// Perintah seperti yang dicatat di log (sandi disamarkan).
    shown: String,
    done: String,
    action: &'static str,
    detail: String,
}

/// Teks wajib, sudah dipangkas, tanpa karakter kendali.
fn text(data: &Map<String, Value>, key: &str) -> Option<String> {
    let value = data.get(key)?.as_str()?.trim();
    (!value.is_empty() && !value.chars().any(char::is_control)).then(|| value.to_string())
}

fn plan(op: OltCmd, data: &Map<String, Value>) -> Option<Plan> {
    let same = |command: String, done, action, detail| Plan {
        shown: command.clone(),
        command,
        done,
        action,
        detail,
    };
    Some(match op {
        OltCmd::AddCommunity(_) => {
            let name = text(data, "community")?;
            let access = match data.get("access") {
                None => "ro".to_string(),
                Some(_) => text(data, "access")?,
            };
            same(
                format!("snmp-server community {name} {access}"),
                format!("SNMP community \"{name}\" ({access}) added"),
                "olt_snmp_add",
                format!("Added community {name} ({access})"),
            )
        }
        OltCmd::DeleteCommunity(_) => {
            let name = text(data, "community")?;
            same(
                format!("no snmp-server community {name}"),
                format!("SNMP community \"{name}\" deleted"),
                "olt_snmp_delete",
                format!("Deleted community {name}"),
            )
        }
        OltCmd::AddUser(_) => {
            let name = text(data, "username")?;
            let password = text(data, "password")?;
            let level = match data.get("level") {
                None => 15,
                Some(value) => value.as_i64()?,
            };
            Plan {
                command: format!("username {name} password {password} level {level}"),
                shown: format!("username {name} password *** level {level}"),
                done: format!("User \"{name}\" saved (level {level})"),
                action: "olt_user_add",
                detail: format!("Saved user {name} (level {level})"),
            }
        }
        OltCmd::DeleteUser(_) => {
            let name = text(data, "username")?;
            same(
                format!("no username {name}"),
                format!("User \"{name}\" deleted"),
                "olt_user_delete",
                format!("Deleted user {name}"),
            )
        }
    })
}

/// Jalankan sisa perintah dan catat keluarannya. Err = pesan kegagalan.
fn apply(tn: &mut Telnet, plan: &Plan, log: &mut Vec<String>) -> Result<(), &'static str> {
    for (command, shown, seconds) in [
        (plan.command.as_str(), plan.shown.as_str(), 15),
        ("end", "end", 15),
        ("write", "write", 30),
    ] {
        let Some(output) = tn.command(command, seconds) else {
            return Err("OLT tidak menjawab — periksa konfigurasi OLT sebelum mengulang");
        };
        log.push(format!("$ {shown}\n{output}"));
    }
    let full = log.join("\n");
    if full.contains("% ") && full.contains("Error") {
        return Err("CLI error — check log");
    }
    Ok(())
}

pub fn run(
    conn: &Connection,
    cfg: &Config,
    me: &Me,
    op: OltCmd,
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    if !cfg.telnet || !me.has("settings_ip_olts") {
        return Ok(None);
    }
    let (Some(plan), Some(cli)) = (plan(op, data), olt_cli(conn, cfg, op.olt())?) else {
        return Ok(None);
    };
    let name: Option<String> = conn
        .query_row("SELECT name FROM olts WHERE id = ?1", [op.olt()], |r| {
            r.get(0)
        })
        .optional()?
        .flatten();
    let Some(name) = name else {
        return Ok(None);
    };
    // `configure terminal` belum mengubah apa pun: gagal di sini boleh ke Python.
    let ready = cli.login().and_then(|mut tn| {
        let output = tn.command("configure terminal", 15)?;
        Some((tn, format!("$ configure terminal\n{output}")))
    });
    let Some((mut tn, first)) = ready else {
        return Ok(None);
    };
    let mut log = vec![first];
    let outcome = apply(&mut tn, &plan, &mut log);
    let message = outcome.err().map_or(plan.done.clone(), str::to_string);
    let body = json!({"success": outcome.is_ok(), "message": message, "log": log.join("\n")});
    Ok(if outcome.is_ok() {
        admin::saved(
            body,
            Note {
                action: plan.action,
                category: "olt",
                detail: plan.detail,
                target: name,
            },
        )
    } else {
        admin::ok(body)
    })
}
