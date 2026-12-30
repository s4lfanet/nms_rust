//! WAN service ONU lewat CLI (POST/DELETE /api/onu/<id>/wan-service/<n>),
//! dengan kunci dan kepemilikan konfigurasi yang sama seperti onu_config.py.

use crate::admin::{self, Me, Reply};
use crate::config::Config;
use crate::onu_cli::olt_cli;
use crate::telnet::Telnet;
use axum::http::StatusCode;
use rusqlite::{params, Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};
use std::thread::sleep;
use std::time::Duration;
use time::OffsetDateTime;

const LOCK_SECONDS: i64 = 180;
const SILENT: &str = "OLT tidak menjawab — periksa ONU dan konfigurasi OLT sebelum mengulang";

pub(crate) struct Onu {
    pub(crate) olt: i64,
    /// `frame/slot/port:id`
    pub(crate) place: String,
    pub(crate) epon: bool,
    pub(crate) serial: String,
}

pub(crate) fn load(conn: &Connection, id: i64) -> Sql<Option<Onu>> {
    conn.query_row(
        "SELECT olt_id, frame || '/' || slot || '/' || port || ':' || onu_id,
                lower(COALESCE(card, '')), upper(COALESCE(serial_number, ''))
         FROM onus WHERE id = ?1",
        [id],
        |r| {
            Ok(r.get::<_, Option<String>>(1)?.map(|place| {
                Ok::<_, rusqlite::Error>(Onu {
                    olt: r.get(0)?,
                    place,
                    epon: r.get::<_, String>(2)? == "epon",
                    serial: r.get(3)?,
                })
            }))
        },
    )
    .optional()?
    .flatten()
    .transpose()
}

pub(crate) fn iso(stored: &str) -> String {
    let text = stored.replacen(' ', "T", 1);
    format!("{}Z", text.strip_suffix(".000000").unwrap_or(&text))
}

pub(crate) fn answer(ok: bool, message: impl Into<String>) -> Option<Reply> {
    admin::ok(json!({"success": ok, "message": message.into()}))
}

/// Respons 409 bila domain terakhir diubah lewat ACS dan belum dikonfirmasi.
pub(crate) fn owner_conflict(
    conn: &Connection,
    onu: i64,
    domain: &str,
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    let owner: Option<String> = conn
        .query_row(
            "SELECT method FROM onu_config_owner WHERE onu_id = ?1 AND domain = ?2",
            params![onu, domain],
            |r| r.get(0),
        )
        .optional()?;
    let confirmed = data.get("override_owner") == Some(&Value::Bool(true));
    Ok(match owner {
        Some(owner) if owner != "omci" && !confirmed => admin::status(
            StatusCode::CONFLICT,
            json!({"success": false, "error_code": "owner_conflict", "domain": domain, "owner": owner,
                   "message": format!("Konfigurasi {domain} ONU ini terakhir diubah lewat Native ACS. \
                       Mengubah lewat metode lain bisa saling menimpa — konfirmasi untuk lanjut.")}),
        ),
        _ => None,
    })
}

pub(crate) enum Lock {
    Held,
    Busy(Option<Reply>),
    /// Kunci ACS: Python yang tahu cara menyelesaikannya.
    Python,
}

/// method, operation, holder, ref, acquired_at, expires_at
type LockRow = (String, String, Option<String>, Option<i64>, String, String);

pub(crate) fn acquire(conn: &Connection, onu: i64, me: &Me, operation: &str) -> Sql<Lock> {
    let now = OffsetDateTime::now_utc();
    let stored = crate::db::timestamps(now).0;
    let expires = crate::db::timestamps(now + time::Duration::seconds(LOCK_SECONDS)).0;
    let found: Option<LockRow> = conn
        .query_row(
            "SELECT method, operation, holder, ref, acquired_at, expires_at
             FROM onu_config_lock WHERE onu_id = ?1",
            [onu],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            },
        )
        .optional()?;
    if let Some((method, operation, holder, reference, acquired, until)) = found {
        if method != "omci" {
            return Ok(Lock::Python);
        }
        if until > stored {
            return Ok(Lock::Busy(admin::status(
                StatusCode::CONFLICT,
                json!({"success": false, "error_code": "onu_locked",
                       "lock": {"method": method, "operation": operation, "holder": holder,
                                "ref": reference, "acquired_at": iso(&acquired), "expires_at": iso(&until)},
                       "message": format!("ONU sedang dikonfigurasi lewat OMCI (CLI OLT) ({operation}). \
                           Tunggu sampai selesai.")}),
            )));
        }
        conn.execute("DELETE FROM onu_config_lock WHERE onu_id = ?1", [onu])?;
    }
    // Kunci primer onu_id menolak pengambil kedua.
    let taken = conn.execute(
        "INSERT OR IGNORE INTO onu_config_lock
            (onu_id, method, operation, holder, ref, acquired_at, expires_at)
         VALUES (?1, 'omci', ?2, ?3, NULL, ?4, ?5)",
        params![onu, operation, me.username, stored, expires],
    )?;
    Ok(if taken == 1 { Lock::Held } else { Lock::Python })
}

pub(crate) fn set_owner(conn: &Connection, onu: i64, domain: &str, me: &Me) -> Sql<()> {
    conn.execute(
        "INSERT INTO onu_config_owner (onu_id, domain, method, changed_at, changed_by)
         VALUES (?1, ?2, 'omci', ?3, ?4)
         ON CONFLICT(onu_id, domain) DO UPDATE SET
            method = excluded.method, changed_at = excluded.changed_at,
            changed_by = excluded.changed_by",
        params![onu, domain, crate::db::now_stored(), me.username],
    )?;
    Ok(())
}

/// Sesi CLI: keluaran berisi galat dikembalikan, OLT diam menghentikan semuanya.
pub(crate) struct Session {
    pub(crate) tn: Telnet,
}

impl Session {
    pub(crate) fn run(&mut self, command: &str) -> Result<Option<String>, String> {
        let output = self.tn.command(command, 10).ok_or(SILENT)?;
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
        Ok(refused.then(|| output.trim().chars().take(120).collect()))
    }

    /// Perintah ONU: "sudah ada" dihapus lalu dicoba sekali lagi.
    fn apply(&mut self, command: &str, last: &mut Option<String>) -> Result<(), String> {
        let Some(why) = self.run(command)? else {
            return Ok(());
        };
        let low = why.to_lowercase();
        if low.contains("does not exist") || low.contains("%code 63990") {
            return Ok(());
        }
        if !(low.contains("63869") || low.contains("already exists")) {
            *last = Some(why);
            return Ok(());
        }
        let index = command.split_whitespace().nth(1).unwrap_or("");
        let undo = match command.split_whitespace().next() {
            Some("pppoe") => vec![
                format!("no wan {index} service"),
                format!("no pppoe {index}"),
            ],
            Some("wan-ip") => vec![format!("no wan-ip {index}")],
            Some("service") => vec![format!("no {command}")],
            Some("wan") => vec![format!("no wan {index} service")],
            _ => {
                *last = Some(why);
                return Ok(());
            }
        };
        for command in undo {
            self.run(&command)?;
        }
        sleep(Duration::from_millis(500));
        if let Some(again) = self.run(command)? {
            *last = Some(again);
        }
        Ok(())
    }
}

pub(crate) fn text(data: &Map<String, Value>, key: &str, fallback: &str) -> String {
    match data.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => fallback.to_string(),
    }
}

pub(crate) fn truthy(data: &Map<String, Value>, key: &str) -> bool {
    match data.get(key) {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Number(n)) => n.as_f64() != Some(0.0),
        _ => false,
    }
}

/// Ok(Err(..)) = penolakan yang dilaporkan apa adanya ke pengguna.
type Outcome = Result<Result<String, String>, String>;

fn remove(cli: &mut Session, onu: &Onu, path: &str, index: i64) -> Outcome {
    cli.run("configure terminal")?;
    cli.run(&format!("interface {path}"))?;
    cli.run(&format!("no service-port {index}"))?;
    if !onu.epon {
        cli.run(&format!("no gemport {index}"))?;
        cli.run(&format!("no tcont {index}"))?;
    }
    cli.run("exit")?;
    if !onu.epon {
        cli.run(&format!("pon-onu-mng {path}"))?;
        for command in [
            format!("no service service{index}"),
            format!("no service {index}"),
            format!("no wan {index} service"),
            format!("no wan-ip {index}"),
            format!("no pppoe {index}"),
            "end".to_string(),
        ] {
            cli.run(&command)?;
        }
    }
    Ok(Ok(format!("WAN Service {index} deleted")))
}

fn edit(
    cli: &mut Session,
    onu: &Onu,
    path: &str,
    index: i64,
    data: &Map<String, Value>,
) -> Outcome {
    let mode = text(data, "mode", "Bridge / ONU Webpage");
    let vlan = text(data, "vlan", "").trim().to_string();
    let service = text(data, "service_name", &format!("service{index}"));
    let download = text(data, "download_profile", "");
    let upload = text(data, "upload_profile", "");
    let enabled = text(data, "status", "enable") == "enable";
    let service_port = format!("service-port {index} vport {index} user-vlan {vlan} vlan {vlan}");
    let mut last = None;

    cli.run("configure terminal")?;
    // TCONT dan gemport harus ada sebelum `service` di pon-onu-mng.
    cli.run(&format!("interface {path}"))?;
    cli.run(&format!("no service-port {index}"))?;
    if onu.epon {
        if enabled && !vlan.is_empty() {
            last = cli.run(&service_port)?;
        }
        cli.run("end")?;
        return Ok(match last {
            Some(why) => Err(format!("CLI error: {why}")),
            None => Ok(format!(
                "WAN Service {index} updated (EPON mode: service-port only)"
            )),
        });
    }
    if enabled {
        if !upload.is_empty() {
            cli.run(&format!("tcont {index} profile {upload}"))?;
        }
        cli.run(&format!("gemport {index} tcont {index}"))?;
        if !vlan.is_empty() {
            cli.run(&service_port)?;
        }
        if !download.is_empty() && download != "default" {
            cli.run(&format!(
                "gemport {index} traffic-limit downstream {download}"
            ))?;
        }
    }
    cli.run("exit")?;
    cli.run(&format!("pon-onu-mng {path}"))?;

    // ONU non-ZTE memakai VEIP (host 1) dan tidak mendukung PPPoE lewat OMCI.
    let veip = !onu.serial.is_empty() && !onu.serial.starts_with("ZTE");
    let host = if veip {
        "1".to_string()
    } else {
        index.to_string()
    };
    let wan_mode = text(data, "wan_ip_mode", "dhcp").to_lowercase();
    if enabled && veip && mode == "PPPoE NAT" {
        return Ok(Err(
            "PPPoE NAT tidak didukung untuk ONU FiberHome (VEIP). Gunakan Bridge atau Wan-IP DHCP."
                .into(),
        ));
    }
    if enabled && veip && mode == "Wan-IP" && wan_mode == "pppoe" {
        return Ok(Err(
            "Wan-IP PPPoE tidak didukung untuk ONU FiberHome (VEIP). Gunakan DHCP atau Static."
                .into(),
        ));
    }
    // Binding WAN dilepas dulu sebelum pppoe/wan-ip, kalau tidak 63869.
    for command in [
        format!("no service {service}"),
        format!("no service {index}"),
        format!("no wan {index} service"),
        format!("no wan-ip {index}"),
        format!("no pppoe {index}"),
    ] {
        cli.run(&command)?;
    }
    sleep(Duration::from_secs(1));

    let tag = if vlan.is_empty() {
        String::new()
    } else {
        format!(" vlan {vlan}")
    };
    let plain = format!("service {service} gemport {index}{tag}");
    let hosted = format!("service {service} gemport {index} iphost {index}{tag}");
    if enabled {
        match mode.as_str() {
            "Bridge / ONU Webpage" => cli.apply(&plain, &mut last)?,
            "PPPoE NAT" => {
                cli.apply(&hosted, &mut last)?;
                let user = text(data, "pppoe_username", "");
                let password = text(data, "pppoe_password", "");
                if !user.is_empty() {
                    cli.apply(
                        &format!("pppoe {index} nat enable user {user} password {password}"),
                        &mut last,
                    )?;
                    cli.apply(
                        &format!("wan {index} service internet host {index}"),
                        &mut last,
                    )?;
                }
                // Jangan kembalikan sandi PPPoE di pesan galat.
                if !password.is_empty() {
                    last = last.map(|why| why.replace(&password, "***"));
                }
            }
            "Wan-IP" => {
                cli.apply(if veip { &plain } else { &hosted }, &mut last)?;
                let profile = text(data, "vlan_profile", "");
                if wan_mode == "dhcp" {
                    if profile.is_empty() {
                        cli.run(&format!("wan-ip {index} mode dhcp host {host}"))?;
                    } else {
                        cli.apply(
                            &format!("wan-ip {index} mode dhcp vlan-profile {profile} host {host}"),
                            &mut last,
                        )?;
                    }
                    if truthy(data, "ping_response") {
                        cli.run(&format!("wan-ip {index} ping-response enable"))?;
                    }
                    if truthy(data, "traceroute_response") {
                        cli.run(&format!("wan-ip {index} traceroute-response enable"))?;
                    }
                } else if wan_mode == "static" {
                    let mut command = format!("wan-ip {index} mode static");
                    if !profile.is_empty() {
                        command += &format!(" vlan-profile {profile}");
                    }
                    command += &format!(" host {host}");
                    for (word, key) in [
                        ("ipaddress", "wan_ip"),
                        ("netmask", "wan_netmask"),
                        ("gateway", "wan_gateway"),
                        ("dns", "wan_dns1"),
                    ] {
                        let value = text(data, key, "");
                        if !value.is_empty() {
                            command += &format!(" {word} {value}");
                        }
                    }
                    cli.apply(&command, &mut last)?;
                }
            }
            _ => {}
        }
    }
    cli.run("end")?;
    Ok(match last {
        Some(why) => Err(format!("CLI error: {why}")),
        None => Ok(format!("WAN Service {index} updated")),
    })
}

pub fn run(
    conn: &Connection,
    cfg: &Config,
    me: &Me,
    id: i64,
    index: i64,
    delete: bool,
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    if !cfg.telnet || !me.has("configure_onu") {
        return Ok(None);
    }
    let Some(onu) = load(conn, id)? else {
        return Ok(None);
    };
    // olt_cli hanya menerima OLT ZTE dengan Telnet.
    let Some(cli) = olt_cli(conn, cfg, onu.olt)? else {
        return Ok(None);
    };
    if let Some(conflict) = owner_conflict(conn, id, "wan", data)? {
        return Ok(Some(conflict));
    }
    let operation = format!("{} {index}", if delete { "DELETE" } else { "POST" });
    match acquire(conn, id, me, &operation)? {
        Lock::Held => {}
        Lock::Busy(reply) => return Ok(reply),
        Lock::Python => return Ok(None),
    }
    let kind = if onu.epon { "epon" } else { "gpon" };
    let path = format!("{kind}-onu_{}", onu.place);
    let outcome = match cli.login() {
        None => Ok(Err("CLI connection failed".to_string())),
        Some(tn) => {
            let mut session = Session { tn };
            if delete {
                remove(&mut session, &onu, &path, index)
            } else {
                edit(&mut session, &onu, &path, index, data)
            }
        }
    };
    conn.execute(
        "DELETE FROM onu_config_lock WHERE onu_id = ?1 AND method = 'omci'",
        [id],
    )?;
    Ok(match outcome {
        Ok(Ok(message)) => {
            set_owner(conn, id, "wan", me)?;
            answer(true, message)
        }
        Ok(Err(message)) | Err(message) => answer(false, message),
    })
}
