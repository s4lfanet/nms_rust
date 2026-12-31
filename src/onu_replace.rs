//! POST /api/onu/<id>/replace: ganti ONU (SN/MAC baru) dengan konfigurasi
//! lama, urutan perintahnya sama dengan telnet_client.replace_onu.
//! Sebelum perintah hapus dikirim, keraguan diteruskan ke Python; sesudahnya
//! tidak ada fallback dan kegagalan dilaporkan apa adanya.

use crate::admin::{self, Me, Note, Reply};
use crate::config::Config;
use crate::onu_cli::olt_cli;
use crate::telnet::Telnet;
use rusqlite::{params, Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};
use std::thread::sleep;
use std::time::Duration;

/// Balasan, dan OLT yang perlu di-sync bila penggantian berhasil.
pub type Done = (Option<Reply>, Option<i64>);

struct Onu {
    olt: i64,
    /// `frame/slot/port`
    pon: String,
    number: i64,
    epon: bool,
    serial: String,
    kind: String,
    place: Option<String>,
}

fn load(conn: &Connection, id: i64) -> Sql<Option<Onu>> {
    conn.query_row(
        "SELECT olt_id, frame || '/' || slot || '/' || port, onu_id,
                lower(COALESCE(card, '')), COALESCE(serial_number, ''), COALESCE(onu_type, '')
         FROM onus WHERE id = ?1",
        [id],
        |r| {
            let (Some(pon), Some(number)) =
                (r.get::<_, Option<String>>(1)?, r.get::<_, Option<i64>>(2)?)
            else {
                return Ok(None);
            };
            let kind: String = r.get(5)?;
            Ok(Some(Onu {
                olt: r.get(0)?,
                place: Some(format!("{pon}:{number}")),
                pon,
                number,
                epon: r.get::<_, String>(3)? == "epon",
                serial: r.get(4)?,
                kind: if kind.is_empty() { "All".into() } else { kind },
            }))
        },
    )
    .optional()
    .map(Option::flatten)
}

fn vendor(serial: &str) -> &'static str {
    let serial = serial.to_uppercase();
    [
        ("ZTE", "ZTE"),
        ("FHT", "FiberHome"),
        ("HW", "Huawei"),
        ("GPON", "GPON"),
    ]
    .iter()
    .find(|(prefix, _)| serial.starts_with(prefix))
    .map_or("Unknown", |(_, name)| name)
}

/// MAC bertitik seperti yang diminta CLI EPON; bentuk lain diteruskan apa adanya.
pub(crate) fn epon_mac(serial: &str) -> String {
    let hex: String = serial.chars().filter(char::is_ascii_hexdigit).collect();
    if hex.len() != 12 {
        return serial.to_string();
    }
    let hex = hex.to_lowercase();
    format!("{}.{}.{}", &hex[0..4], &hex[4..8], &hex[8..12])
}

#[derive(Default)]
struct Backup {
    service_ports: Vec<String>,
    interface: Vec<String>,
    mng: Vec<String>,
}

fn parse(config: &str, iface: &str) -> Backup {
    enum Section {
        None,
        Interface,
        Mng,
    }
    let mut backup = Backup::default();
    let mut section = Section::None;
    let interface = format!("interface {iface}");
    let mng = format!("pon-onu-mng {iface}");
    for line in config.lines().map(str::trim) {
        if line.starts_with("service-port ") {
            backup.service_ports.push(line.into());
            section = Section::None;
        } else if line.starts_with(&interface) {
            section = Section::Interface;
        } else if line.starts_with(&mng) {
            section = Section::Mng;
        } else if line.starts_with('!') {
            section = Section::None;
        } else if !line.is_empty() {
            match section {
                Section::Interface => backup.interface.push(line.into()),
                Section::Mng => backup.mng.push(line.into()),
                Section::None => {}
            }
        }
    }
    backup
}

/// Potongan blok pon-onu-mng ONU ini dari running-config penuh.
fn mng_block(config: &str, iface: &str) -> String {
    let start = format!("pon-onu-mng {iface}");
    let mut block = String::new();
    let mut inside = false;
    for line in config.lines() {
        let text = line.trim();
        if text == start {
            inside = true;
        } else if inside && (text.starts_with("pon-onu-mng ") || text == "!" || text == "end") {
            inside = false;
            continue;
        }
        if inside {
            block.push_str(line);
            block.push('\n');
        }
    }
    block
}

/// Cadangkan konfigurasi ONU lama. None = OLT tidak menjawab (belum ada yang diubah).
fn backup(tn: &mut Telnet, iface: &str, epon: bool) -> Option<Result<Backup, ()>> {
    let output = tn.command(&format!("show running-config interface {iface}"), 15)?;
    let mut config = crate::live_detail::join_wrapped(&output);
    if config.is_empty() || config.to_lowercase().contains("error") {
        return Some(Err(()));
    }
    if !epon {
        let mut mng = tn.command(&format!("show running-config pon-onu-mng {iface}"), 15)?;
        if mng.contains("%Error") || mng.contains("Invalid") {
            mng = mng_block(&tn.long_command("show running-config")?, iface);
        }
        if !mng.trim().is_empty() {
            config.push('\n');
            config.push_str(&crate::live_detail::join_wrapped(&mng));
        }
    }
    Some(Ok(parse(&config, iface)))
}

fn refused(output: &str) -> bool {
    let low = output.to_lowercase();
    low.contains("error") && !low.contains("ambiguous")
}

fn short(output: &str, length: usize) -> String {
    output.trim().chars().take(length).collect()
}

const SILENT: &str = "OLT tidak menjawab";

/// Sesudah cadangan: hapus, daftarkan, pulihkan. Ok = pesan sukses.
fn swap(tn: &mut Telnet, onu: &Onu, saved: &Backup, serial: &str) -> Result<String, String> {
    let kind = if onu.epon { "epon" } else { "gpon" };
    let iface = format!("{kind}-onu_{}:{}", onu.pon, onu.number);
    let pon = format!("interface {kind}-olt_{}", onu.pon);
    let old = &onu.serial;
    let mut send = |command: &str, seconds: u64| tn.command(command, seconds);

    send("configure terminal", 5).ok_or_else(|| format!("{SILENT}; ONU lama belum dihapus"))?;
    send(&pon, 5).ok_or_else(|| format!("{SILENT}; ONU lama belum dihapus"))?;
    let unsure = || {
        format!("{SILENT} sesudah perintah hapus — periksa ONU {iface} di OLT sebelum mengulang")
    };
    let output = send(&format!("no onu {}", onu.number), 15).ok_or_else(unsure)?;
    if refused(&output) {
        send("exit", 5);
        send("exit", 5);
        return Err(format!("Failed to delete old ONU: {}", short(&output, 100)));
    }
    send("exit", 5).ok_or_else(unsure)?;
    sleep(Duration::from_secs(1));

    let gone = format!("ONU lama ({old}) sudah terhapus; daftarkan ulang secara manual");
    let register = if !onu.epon {
        format!("onu {} type {} sn {serial}", onu.number, onu.kind)
    } else if serial.starts_with("EPON-") {
        format!("onu {} type {}", onu.number, onu.kind)
    } else {
        format!(
            "onu {} type {} mac {}",
            onu.number,
            onu.kind,
            epon_mac(serial)
        )
    };
    let mut failure = String::new();
    let mut registered = false;
    for attempt in 0..3 {
        send(&pon, 5).ok_or_else(|| format!("{SILENT}. {gone}"))?;
        let output = send(&register, 10).ok_or_else(|| format!("{SILENT}. {gone}"))?;
        send("exit", 5).ok_or_else(|| format!("{SILENT}. {gone}"))?;
        if !refused(&output) {
            registered = true;
            break;
        }
        failure = short(&output, 100);
        if attempt < 2 {
            sleep(Duration::from_secs(2));
        }
    }
    if !registered {
        send("exit", 5);
        return Err(format!(
            "Registration failed after 3 attempts: {failure}. {gone}"
        ));
    }

    sleep(Duration::from_secs(3));
    let skipped = format!(
        "ONU replaced (SN: {old} -> {serial}) — registered but config could not be applied \
         (ONU not ready). Please re-apply config manually."
    );
    let mut ready = false;
    for _ in 0..5 {
        let Some(output) = send(&format!("interface {iface}"), 5) else {
            return Ok(skipped);
        };
        let low = output.to_lowercase();
        if !low.contains("error") && !low.contains("invalid") {
            ready = true;
            break;
        }
        sleep(Duration::from_secs(2));
    }
    if !ready {
        send("exit", 5);
        return Ok(skipped);
    }

    // Sesudah ONU terdaftar, OLT yang diam membuat konfigurasi tidak lengkap.
    let partial = format!(
        "{SILENT} saat memulihkan konfigurasi. ONU baru ({serial}) terdaftar; periksa konfigurasinya"
    );
    // service-port berada di konteks interface, sesudah tcont/gemport.
    for line in saved.interface.iter().chain(&saved.service_ports) {
        send(line, 5).ok_or_else(|| partial.clone())?;
    }
    send("exit", 5).ok_or_else(|| partial.clone())?;
    if !saved.mng.is_empty() && !onu.epon {
        let output = send(&format!("pon-onu-mng {iface}"), 5).ok_or_else(|| partial.clone())?;
        if !output.to_lowercase().contains("error") {
            // Rahasia yang disamarkan '***' tidak boleh ditulis ulang.
            for line in saved.mng.iter().filter(|line| !line.contains("***")) {
                send(line, 5).ok_or_else(|| partial.clone())?;
            }
            send("exit", 5).ok_or_else(|| partial.clone())?;
        }
    }
    send("exit", 5);
    Ok(format!(
        "ONU replaced successfully (SN: {old} -> {serial}), all config restored"
    ))
}

fn answer(ok: bool, message: impl Into<String>) -> Done {
    (
        admin::ok(json!({"success": ok, "message": message.into()})),
        None,
    )
}

pub fn run(
    conn: &Connection,
    cfg: &Config,
    me: &Me,
    id: i64,
    data: &Map<String, Value>,
) -> Sql<Done> {
    let pass = (None, None);
    // Sync sesudahnya dipicu dengan sesi pengguna, jadi perlu izin OLT.
    if !cfg.telnet || !me.has("configure_onu") || !me.has("settings_ip_olts") {
        return Ok(pass);
    }
    let serial = data
        .get("new_serial")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_uppercase();
    let Some(onu) = load(conn, id)? else {
        return Ok(pass);
    };
    let Some(cli) = olt_cli(conn, cfg, onu.olt)? else {
        return Ok(pass);
    };
    if serial.is_empty() {
        return Ok(answer(false, "New serial number is required"));
    }
    if !serial
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || ".:-".contains(c))
    {
        return Ok(answer(
            false,
            "Serial number hanya boleh huruf, angka, . : -",
        ));
    }
    let (before, after) = (vendor(&onu.serial), vendor(&serial));
    if before != after && before != "Unknown" && after != "Unknown" {
        return Ok(answer(
            false,
            format!(
                "Vendor mismatch: old ONU is {before} ({}), new SN is {after} ({serial}). \
                 ONU vendor must match.",
                onu.serial
            ),
        ));
    }
    let Some(mut tn) = cli.login() else {
        return Ok(pass);
    };
    let kind = if onu.epon { "epon" } else { "gpon" };
    let iface = format!("{kind}-onu_{}:{}", onu.pon, onu.number);
    let saved = match backup(&mut tn, &iface, onu.epon) {
        None => return Ok(pass),
        Some(Err(())) => {
            return Ok(answer(false, "Failed to read old ONU running-config"));
        }
        Some(Ok(saved)) => saved,
    };
    let outcome = swap(&mut tn, &onu, &saved, &serial);
    let _ = tn.write("exit");
    let message = match outcome {
        Ok(message) => message,
        Err(why) => return Ok(answer(false, why)),
    };
    conn.execute(
        "UPDATE onus SET serial_number = ?1, status = 'offline' WHERE id = ?2",
        params![serial, id],
    )?;
    crate::onu_action::write_later(conn, cfg, onu.olt)?;
    let reply = admin::saved(
        json!({"success": true, "message": message}),
        Note {
            action: "onu_replace",
            category: "onu",
            detail: format!("Replaced ONU: {} -> {serial} — {message}", onu.serial),
            target: onu.place.unwrap_or_else(|| id.to_string()),
        },
    );
    Ok((reply, Some(onu.olt)))
}
