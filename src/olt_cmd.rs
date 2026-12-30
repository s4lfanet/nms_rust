//! Perintah ke OLT yang mengubah sesuatu: community SNMP, user CLI, simpan
//! konfigurasi ke startup, dan backup running-config ke database.
//! Hanya dengan `NMS_RUST_TELNET=1`. Isian tidak lazim atau login gagal → `None`
//! (Python). Setelah perintah perubahan terkirim, tidak pernah jatuh ke Python.

use crate::{
    admin::{self, Me, Note, Reply},
    config::Config,
    db,
    olt_port::{self, PortOp},
    olt_prof::{self, ProfOp},
    olt_type::{self, TypeOp},
    onu_cli::{olt_cli, Cli},
    telnet::Telnet,
};
use rusqlite::{params, Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum OltCmd {
    AddCommunity(i64),
    DeleteCommunity(i64),
    AddUser(i64),
    DeleteUser(i64),
    WriteConfig(i64),
    BackupSave(i64),
    /// Unduh running-config sebagai berkas.
    BackupConfig(i64),
    AddWanIp(i64),
    DeleteWanIp(i64, i64),
    Profile(i64, ProfOp),
    Port(i64, PortOp),
    Type(i64, TypeOp),
}

impl OltCmd {
    /// Tombol tanpa isian: body JSON tidak disyaratkan.
    pub fn bodyless(self) -> bool {
        match self {
            Self::WriteConfig(_)
            | Self::BackupSave(_)
            | Self::BackupConfig(_)
            | Self::DeleteWanIp(..) => true,
            Self::Profile(_, op) => op.bodyless(),
            Self::Type(_, op) => matches!(op, TypeOp::Delete(_) | TypeOp::SlaDelete(_)),
            _ => false,
        }
    }

    pub fn is_delete(self) -> bool {
        matches!(self, Self::DeleteCommunity(_) | Self::DeleteUser(_))
    }

    fn olt(self) -> i64 {
        match self {
            Self::AddCommunity(id)
            | Self::DeleteCommunity(id)
            | Self::AddUser(id)
            | Self::DeleteUser(id)
            | Self::WriteConfig(id)
            | Self::BackupSave(id)
            | Self::BackupConfig(id)
            | Self::AddWanIp(id)
            | Self::DeleteWanIp(id, _)
            | Self::Profile(id, _)
            | Self::Port(id, _)
            | Self::Type(id, _) => id,
        }
    }
}

pub fn route(method: &str, path: &str) -> Option<OltCmd> {
    let (id, what) = path.strip_prefix("/api/olt/")?.split_once('/')?;
    let digits = !id.is_empty() && id.len() <= 9 && id.bytes().all(|b| b.is_ascii_digit());
    let id: i64 = digits.then(|| id.parse().ok()).flatten()?;
    if let Some(op) = olt_type::route(method, what) {
        return Some(OltCmd::Type(id, op));
    }
    Some(match (method, what) {
        ("POST", "snmp-communities") => OltCmd::AddCommunity(id),
        ("DELETE", "snmp-communities") => OltCmd::DeleteCommunity(id),
        ("POST", "cli-users") => OltCmd::AddUser(id),
        ("DELETE", "cli-users") => OltCmd::DeleteUser(id),
        ("POST", "write-config") => OltCmd::WriteConfig(id),
        ("POST", "backup-save") => OltCmd::BackupSave(id),
        ("POST", "backup-config") => OltCmd::BackupConfig(id),
        ("POST", "wan-ip/add") => OltCmd::AddWanIp(id),
        ("POST", other) if !other.starts_with("wan-ip/") => match olt_port::route(other) {
            Some(op) => OltCmd::Port(id, op),
            None => OltCmd::Profile(id, olt_prof::route(other)?),
        },
        ("POST", other) => {
            let profile = other.strip_prefix("wan-ip/")?.strip_suffix("/delete")?;
            let digits = profile.len() <= 9 && profile.bytes().all(|b| b.is_ascii_digit());
            OltCmd::DeleteWanIp(id, digits.then(|| profile.parse().ok()).flatten()?)
        }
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
        OltCmd::WriteConfig(_)
        | OltCmd::BackupSave(_)
        | OltCmd::BackupConfig(_)
        | OltCmd::AddWanIp(_)
        | OltCmd::DeleteWanIp(..)
        | OltCmd::Profile(..)
        | OltCmd::Port(..)
        | OltCmd::Type(..) => return None,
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

/// `write`: sekali terkirim, jawabannya selalu dari sini.
fn write_config(mut tn: Telnet, name: String) -> Option<Reply> {
    let fail = |message: String| admin::ok(json!({"success": false, "message": message}));
    let Some(output) = tn.command("write", 30) else {
        return fail("OLT tidak menjawab perintah write".to_string());
    };
    if output.to_lowercase().contains("error") || output.contains('%') {
        let short: String = output.trim().chars().take(200).collect();
        return fail(format!("Save failed: {short}"));
    }
    admin::saved(
        json!({"success": true, "message": "Configuration saved to startup-config"}),
        Note {
            action: "olt_write_config",
            category: "olt",
            detail: "Saved running-config to startup".to_string(),
            target: name,
        },
    )
}

/// `write memory` lalu running-config diunduh; tidak disimpan ke database.
fn backup_file(conn: &Connection, mut tn: Telnet, name: &str) -> Sql<Option<Reply>> {
    let saved = tn.command("write memory", 30);
    let Some(config) = saved.and_then(|_| tn.long_command("show running-config")) else {
        return Ok(None);
    };
    if config.chars().count() <= 10 {
        return Ok(None);
    }
    let stamp: String = conn.query_row(
        "SELECT strftime('%Y%m%d_%H%M%S', 'now', 'localtime')",
        [],
        |r| r.get(0),
    )?;
    Ok(admin::download(
        &format!("{name}_backup_{stamp}.cfg"),
        config,
    ))
}

/// `write memory` lalu running-config. Keduanya aman diulang, jadi keluaran
/// yang tidak lengkap diserahkan ke Python.
fn backup(conn: &Connection, mut tn: Telnet, olt: i64, name: String) -> Sql<Option<Reply>> {
    let saved = tn.command("write memory", 30);
    let Some(config) = saved.and_then(|_| tn.long_command("show running-config")) else {
        return Ok(None);
    };
    let size = config.chars().count();
    if size < 50 {
        return Ok(None);
    }
    let now = db::now_stored();
    let tx = conn.unchecked_transaction()?;
    tx.execute(
        "INSERT INTO olt_config_backups
             (olt_id, config_text, config_size, backup_type, status, error_message, created_at)
         VALUES (?1, ?2, ?3, 'manual', 'success', '', ?4)",
        params![olt, config, size as i64, now],
    )?;
    let id = tx.last_insert_rowid();
    tx.execute(
        "UPDATE olts SET last_backup_at = ?1 WHERE id = ?2",
        params![now, olt],
    )?;
    tx.commit()?;
    Ok(admin::saved(
        json!({"success": true, "message": format!("Backup saved ({size} bytes)"), "backup_id": id}),
        Note {
            action: "backup_olt_config",
            category: "olt",
            detail: format!("Manual backup saved ({size} bytes)"),
            target: name,
        },
    ))
}

/// `configure terminal` → `gpon` → satu perintah profil, lalu keluar lagi.
/// `None` = belum ada perubahan yang dikirim.
fn wan_profile(mut tn: Telnet, command: &str) -> Option<String> {
    tn.command("configure terminal", 5)?;
    tn.command("gpon", 5)?;
    let output = tn.command(command, 5).unwrap_or_default();
    for _ in 0..2 {
        if tn.command("exit", 5).is_none() {
            break;
        }
    }
    let _ = tn.write("exit");
    Some(output)
}

const WAN_FIELDS: [&str; 5] = ["ip_address", "netmask", "gateway", "dns1", "dns2"];

fn add_wan_ip(
    conn: &Connection,
    cli: &Cli,
    olt: i64,
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    let Some(name) = text(data, "name") else {
        return Ok(None);
    };
    let mut values = Vec::new();
    for key in WAN_FIELDS {
        match data.get(key).map_or(Some(""), Value::as_str) {
            Some(value) if !value.chars().any(char::is_control) => values.push(value),
            _ => return Ok(None),
        }
    }
    let [ip, netmask, gateway, dns1, dns2] = values[..] else {
        return Ok(None);
    };
    let mut command =
        format!("profile wan-ip {name} ipaddress {ip} netmask {netmask} gateway {gateway}");
    for (word, value) in [("primary-dns", dns1), ("secondary-dns", dns2)] {
        if !value.is_empty() {
            command.push_str(&format!(" {word} {value}"));
        }
    }
    let Some(output) = cli.login().and_then(|tn| wan_profile(tn, &command)) else {
        return Ok(None);
    };
    let ok = output.contains("Successful") || output.to_lowercase().contains("[ok]");
    let message = if ok {
        conn.execute(
            "INSERT INTO wan_ip_profiles
                 (olt_id, name, ip_address, netmask, gateway, dns1, dns2, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                olt,
                name,
                ip,
                netmask,
                gateway,
                dns1,
                dns2,
                db::now_stored()
            ],
        )?;
        format!("WAN IP profile {name} created")
    } else {
        cli_error(&output)
    };
    Ok(admin::ok(json!({"success": ok, "message": message})))
}

fn cli_error(output: &str) -> String {
    let short: String = output.trim().chars().take(100).collect();
    format!("CLI error: {short}")
}

fn delete_wan_ip(
    conn: &Connection,
    cli: &Cli,
    olt: i64,
    profile: i64,
    target: String,
) -> Sql<Option<Reply>> {
    let found: Option<String> = conn
        .query_row(
            "SELECT name FROM wan_ip_profiles WHERE id = ?1 AND olt_id = ?2",
            params![profile, olt],
            |r| r.get(0),
        )
        .optional()?;
    let Some(name) = found.filter(|n| !n.chars().any(char::is_control)) else {
        return Ok(None);
    };
    let command = format!("no profile wan-ip {name}");
    let Some(output) = cli.login().and_then(|tn| wan_profile(tn, &command)) else {
        return Ok(None);
    };
    if !(output.contains("Successful") || output.to_lowercase().contains("ok")) {
        return Ok(admin::ok(
            json!({"success": false, "message": cli_error(&output)}),
        ));
    }
    conn.execute("DELETE FROM wan_ip_profiles WHERE id = ?1", [profile])?;
    Ok(admin::saved(
        json!({"success": true, "message": format!("WAN IP profile {name} deleted")}),
        Note {
            action: "wan_ip_delete",
            category: "olt",
            detail: format!("Profile {name}"),
            target,
        },
    ))
}

pub fn run(
    conn: &Connection,
    cfg: &Config,
    me: &Me,
    op: OltCmd,
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    let permission = match op {
        OltCmd::Port(_, task) => task.permission(),
        _ => "settings_ip_olts",
    };
    if !cfg.telnet || !me.has(permission) {
        return Ok(None);
    }
    let cli = olt_cli(conn, cfg, op.olt())?;
    let name: Option<String> = conn
        .query_row("SELECT name FROM olts WHERE id = ?1", [op.olt()], |r| {
            r.get(0)
        })
        .optional()?
        .flatten();
    let Some(name) = name else {
        return Ok(None);
    };
    if let OltCmd::Type(olt, task) = op {
        // Tipe ONU pada OLT tanpa CLI cukup disimpan di database.
        if cli.is_none() {
            let has_cli: bool = conn.query_row(
                "SELECT (COALESCE(telnet_enabled, 0) = 1 OR COALESCE(ssh_enabled, 0) = 1)
                        AND COALESCE(cli_username, '') != '' FROM olts WHERE id = ?1",
                [olt],
                |r| r.get(0),
            )?;
            if has_cli {
                return Ok(None);
            }
        }
        return olt_type::run(conn, cli.as_ref(), olt, task, data, name);
    }
    let Some(cli) = cli else {
        return Ok(None);
    };
    match op {
        OltCmd::WriteConfig(_) => {
            return Ok(cli.login().and_then(|tn| write_config(tn, name)));
        }
        OltCmd::BackupSave(olt) => {
            let Some(tn) = cli.login() else {
                return Ok(None);
            };
            return backup(conn, tn, olt, name);
        }
        OltCmd::BackupConfig(_) => {
            let Some(tn) = cli.login() else {
                return Ok(None);
            };
            return backup_file(conn, tn, &name);
        }
        OltCmd::AddWanIp(olt) => return add_wan_ip(conn, &cli, olt, data),
        OltCmd::DeleteWanIp(olt, profile) => {
            return delete_wan_ip(conn, &cli, olt, profile, name);
        }
        OltCmd::Port(olt, task) => {
            return olt_port::run(conn, &cli, olt, task, data, name);
        }
        OltCmd::Profile(olt, task) => {
            return olt_prof::run(conn, &cli, olt, task, data, name);
        }
        _ => {}
    }
    let Some(plan) = plan(op, data) else {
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
