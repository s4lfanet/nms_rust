//! Route `sync` dan `sync-all` (`services_sync.py`), aktif hanya bila
//! `NMS_RUST_SYNC=1`. OLT yang belum ditangani (bukan ZTE, C300, SSH) membuat
//! seluruh permintaan diteruskan ke Python.
//!
//! Beda yang disengaja: bila sambungan CLI putus atau perintah pokok tidak
//! dijawab, tidak ada yang ditulis. Python menyimpan hasil yang terpotong,
//! sehingga ONU bisa tercatat offline dan konfigurasi terhapus.

use super::{lock::Lock, poll, save, walk::Agent};
use crate::{
    admin::{self, Me, Note, Reply},
    config::Config,
    db, olt, onu_scan,
    telnet::Telnet,
};
use rusqlite::{params, Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Value};
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const WORKERS: usize = 5;
const SINGLE_WAIT: Duration = Duration::from_secs(120);
const ALL_WAIT: Duration = Duration::from_secs(30);
/// Batas keras satu sync, supaya OLT yang macet tidak memegang kunci selamanya.
const LIMIT: Duration = Duration::from_secs(3600);

struct Target {
    id: i64,
    name: String,
    host: String,
    model_ok: bool,
    zte: bool,
    ssh: bool,
    snmp: bool,
    community: String,
    snmp_port: u16,
    telnet: bool,
    telnet_port: u16,
    user: String,
    password: String,
}

impl Target {
    /// Yang sudah sama dengan Python.
    fn supported(&self) -> bool {
        self.zte
            && self.model_ok
            && !self.ssh
            && (self.snmp || self.telnet)
            && (!self.telnet || !self.user.is_empty())
    }
}

fn load(conn: &Connection, cfg: &Config, id: i64) -> Sql<Option<Target>> {
    conn.query_row(
        "SELECT name, ip_address, model, vendor, ssh_enabled, snmp_enabled, snmp_community,
                snmp_port, telnet_enabled, telnet_port, cli_username, cli_password
         FROM olts WHERE id = ?1",
        [id],
        |r| {
            let text =
                |i| Ok::<_, rusqlite::Error>(r.get::<_, Option<String>>(i)?.unwrap_or_default());
            let flag = |i| Ok::<_, rusqlite::Error>(r.get::<_, Option<bool>>(i)?.unwrap_or(false));
            let port = |i, fallback: u16| {
                Ok::<_, rusqlite::Error>(
                    r.get::<_, Option<i64>>(i)?
                        .and_then(|p| u16::try_from(p).ok())
                        .filter(|p| *p != 0)
                        .unwrap_or(fallback),
                )
            };
            let model = text(2)?.to_uppercase();
            let vendor = text(3)?.to_lowercase();
            let community = olt::decrypt(cfg, &text(6)?);
            Ok(Target {
                id,
                name: text(0)?,
                host: text(1)?,
                model_ok: model.is_empty() || model.contains("C320"),
                zte: vendor.is_empty() || vendor == "zte",
                ssh: flag(4)?,
                snmp: flag(5)?,
                community: if community.is_empty() {
                    "public".into()
                } else {
                    community
                },
                snmp_port: port(7, 161)?,
                telnet: flag(8)?,
                telnet_port: port(9, 23)?,
                user: text(10)?,
                password: olt::decrypt(cfg, &text(11)?),
            })
        },
    )
    .optional()
}

/// Buat atau mulai ulang baris status; `keep` mempertahankan progres sync lain.
fn begin(conn: &Connection, olt: i64, message: &str, keep: bool) -> Sql<()> {
    let now = db::now_stored();
    let row: Option<i64> = conn
        .query_row(
            "SELECT id FROM olt_sync_status WHERE olt_id = ?1 ORDER BY id LIMIT 1",
            [olt],
            |r| r.get(0),
        )
        .optional()?;
    match row {
        Some(id) => conn.execute(
            "UPDATE olt_sync_status SET status = 'running', message = ?2, started_at = ?3,
                    completed_at = NULL,
                    progress = CASE WHEN ?4 THEN progress ELSE 0 END
             WHERE id = ?1",
            params![id, message, now, keep],
        )?,
        None => conn.execute(
            "INSERT INTO olt_sync_status
                    (olt_id, progress, status, message, started_at, onu_count, sync_type,
                     triggered_by)
             VALUES (?1, 0, 'running', ?2, ?3, 0, 'full', 'manual')",
            params![olt, message, now],
        )?,
    };
    Ok(())
}

fn progress(conn: &Connection, olt: i64, percent: i64, message: &str) {
    let _ = conn.execute(
        "UPDATE olt_sync_status SET progress = ?2, message = ?3 WHERE olt_id = ?1",
        params![olt, percent, message],
    );
}

fn finish(conn: &Connection, olt: i64, status: &str, message: &str) -> Sql<()> {
    let message: String = message.chars().take(256).collect();
    conn.execute(
        "UPDATE olt_sync_status SET status = ?2, message = ?3, completed_at = ?4,
                progress = CASE WHEN ?2 = 'completed' THEN 100 ELSE progress END
         WHERE olt_id = ?1",
        params![olt, status, message, db::now_stored()],
    )?;
    Ok(())
}

/// Perintah pokok: tanpa jawabannya hasil sync tidak bisa dipercaya. Perintah
/// per ONU (`gpon-onu_…`, `epon-onu_…`) boleh gagal.
fn critical(command: &str) -> bool {
    !command.contains("-onu_")
}

fn stage(command: &str) -> Option<(i64, &'static str)> {
    Some(match command {
        "show fan" => (32, "CLI: membaca chassis..."),
        c if c.starts_with("show gpon onu baseinfo") => (38, "Collecting ONU data via CLI..."),
        "show vlan summary" => (91, "Collecting VLAN configuration..."),
        "show onu-type" => (92, "Collecting ONU types..."),
        "show gpon profile tcont" => (93, "Collecting speed profiles..."),
        "show gpon profile wan-ip" => (94, "Collecting WAN IP profiles..."),
        "show ip interface brief" => (94, "Collecting uplinks..."),
        _ => return None,
    })
}

/// Sambungan Telnet yang disambung ulang setelah perintah tak dijawab, agar
/// sisa keluarannya tidak terbaca sebagai jawaban perintah berikutnya.
struct Session<'a> {
    target: &'a Target,
    tn: Option<Telnet>,
    lost: Option<String>,
    end: Instant,
}

impl Session<'_> {
    fn send(&mut self, command: &str, seconds: u64) -> Option<String> {
        if self.lost.is_some() {
            return None;
        }
        if Instant::now() >= self.end {
            self.lost = Some("Sync melewati batas waktu".into());
            return None;
        }
        if self.tn.is_none() {
            let t = self.target;
            self.tn = Telnet::login(&t.host, t.telnet_port, &t.user, &t.password);
        }
        let Some(tn) = &mut self.tn else {
            self.lost = Some("Login Telnet ke OLT gagal".into());
            return None;
        };
        let output = if seconds == 0 {
            tn.long_command(command)
        } else {
            tn.command(command, seconds)
        };
        if output.is_none() {
            self.tn = None;
            if critical(command) {
                self.lost = Some(format!("OLT tidak menjawab: {command}"));
            }
        }
        output
    }
}

/// Ambil data OLT. Err = jangan tulis apa pun.
fn collect(conn: &Connection, target: &Target, lock: &mut Lock) -> Result<Value, String> {
    let agent = target
        .snmp
        .then(|| Agent::new(&target.host, target.snmp_port, &target.community));
    let snmp = agent.as_ref().map(|a| a as &dyn poll::Snmp);
    if snmp.is_some() {
        progress(conn, target.id, 5, "Connecting SNMP...");
    }
    if !target.telnet {
        let result = poll::full(snmp, None);
        // SNMP yang diam menghasilkan daftar kosong; jangan dianggap ONU hilang.
        let silent = result["system"]["description"]
            .as_str()
            .unwrap_or("")
            .is_empty();
        return if silent {
            Err("SNMP tidak menjawab".into())
        } else {
            Ok(result)
        };
    }
    let mut session = Session {
        target,
        tn: None,
        lost: None,
        end: Instant::now() + LIMIT,
    };
    let mut beat = Instant::now();
    let mut send = |command: &str, seconds: u64| {
        if beat.elapsed() >= Duration::from_secs(20) {
            lock.heartbeat();
            beat = Instant::now();
        }
        if let Some((percent, message)) = stage(command) {
            progress(conn, target.id, percent, message);
        }
        session.send(command, seconds)
    };
    let result = poll::full(snmp, Some(&mut send));
    if let Some(mut tn) = session.tn.take() {
        let _ = tn.write("exit");
    }
    match session.lost {
        Some(reason) => Err(reason),
        None => Ok(result),
    }
}

/// `check_unregistered_onus`: notifikasi bila ada ONU belum terdaftar.
fn unregistered(conn: &Connection, target: &Target) {
    if !target.telnet {
        return;
    }
    let Some(mut tn) = Telnet::login(
        &target.host,
        target.telnet_port,
        &target.user,
        &target.password,
    ) else {
        return;
    };
    let count = onu_scan::unregistered(&mut tn).map_or(0, |found| found.len());
    let _ = tn.write("exit");
    if count == 0 {
        return;
    }
    if let Err(e) = notify(conn, target, count) {
        eprintln!(
            "Notifikasi ONU belum terdaftar OLT {} gagal: {e}",
            target.id
        );
    }
}

fn notify(conn: &Connection, target: &Target, count: usize) -> Sql<()> {
    let title = format!("⚠️ {count} ONU Belum Terdaftar — {}", target.name);
    let message = format!(
        "{count} ONU(s) waiting for registration on OLT {}",
        target.name
    );
    let now = db::now_stored();
    let updated = conn.execute(
        "UPDATE notifications SET title = ?2, message = ?3, created_at = ?4 WHERE id = (
            SELECT id FROM notifications
            WHERE olt_id = ?1 AND category = 'unconfig' AND is_read = 0 ORDER BY id LIMIT 1)",
        params![target.id, title, message, now],
    )?;
    if updated == 0 {
        conn.execute(
            "INSERT INTO notifications
                    (olt_id, title, message, severity, category, target_roles, is_read,
                     acknowledged, acknowledged_by, resolved, created_at)
             VALUES (?1, ?2, ?3, 'warning', 'unconfig', '', 0, 0, '', 0, ?4)",
            params![target.id, title, message, now],
        )?;
    }
    Ok(())
}

/// Satu OLT dari ambil sampai simpan; kunci sudah dipegang.
fn run(conn: &Connection, target: &Target, lock: &mut Lock) -> Sql<()> {
    progress(conn, target.id, 5, "Connecting to OLT...");
    let result = match collect(conn, target, lock) {
        Ok(result) => result,
        Err(reason) => {
            return finish(conn, target.id, "error", &format!("Sync failed: {reason}"));
        }
    };
    lock.heartbeat();
    let count = result["onus"].as_array().map_or(0, Vec::len);
    progress(conn, target.id, 95, &format!("Saving {count} ONUs..."));
    let saved = save::save_full(conn, target.id, &result, &db::now_stored())?;
    conn.execute(
        "UPDATE olt_sync_status SET onu_count = ?2 WHERE olt_id = ?1",
        params![target.id, count],
    )?;
    unregistered(conn, target);
    finish(
        conn,
        target.id,
        "completed",
        &format!("Synced {saved} ONUs"),
    )
}

fn work(cfg: &Config, target: &Target, wait: Duration) {
    let Some(sqlite) = &cfg.sqlite else {
        return;
    };
    let done = db::open(sqlite).and_then(|conn| {
        // Python tidak menyalakan foreign key; samakan perilakunya.
        conn.pragma_update(None, "foreign_keys", false)?;
        let Some(mut lock) = Lock::acquire(cfg, target.id, wait) else {
            return finish(
                &conn,
                target.id,
                "skipped",
                "Sync already in progress — skipped",
            );
        };
        if let Err(e) = run(&conn, target, &mut lock) {
            finish(&conn, target.id, "error", &e.to_string())?;
        }
        Ok(())
    });
    if let Err(e) = done {
        eprintln!("Sync OLT {} gagal: {e}", target.id);
    }
}

fn spawn(cfg: &Arc<Config>, targets: Vec<Target>, wait: Duration) {
    let workers = WORKERS.min(targets.len());
    let queue = Arc::new(Mutex::new(VecDeque::from(targets)));
    for _ in 0..workers {
        let (cfg, queue) = (Arc::clone(cfg), Arc::clone(&queue));
        std::thread::spawn(move || loop {
            let next = queue.lock().ok().and_then(|mut q| q.pop_front());
            let Some(target) = next else {
                break;
            };
            work(&cfg, &target, wait);
        });
    }
}

fn enabled(cfg: &Config, me: &Me) -> bool {
    cfg.sync && me.has("settings_ip_olts") && super::lock::shared(cfg)
}

pub fn single(conn: &Connection, cfg: &Arc<Config>, me: &Me, id: i64) -> Sql<Option<Reply>> {
    if !enabled(cfg, me) {
        return Ok(None);
    }
    let Some(target) = load(conn, cfg, id)?.filter(Target::supported) else {
        return Ok(None);
    };
    let queued = Lock::acquire(cfg, id, Duration::ZERO).is_none();
    let (status, detail, message) = if queued {
        (
            "Queued — waiting for ongoing sync to finish...",
            "Manual sync queued (another sync running)",
            "Sync queued — waiting for ongoing sync to finish",
        )
    } else {
        (
            "Starting synchronization...",
            "Manual sync triggered",
            "Synchronization started",
        )
    };
    begin(conn, id, status, queued)?;
    let note = Note {
        action: "olt_sync",
        category: "olt",
        target: target.name.clone(),
        detail: detail.into(),
    };
    spawn(cfg, vec![target], SINGLE_WAIT);
    Ok(admin::saved(
        json!({"success": true, "queued": queued, "message": message}),
        note,
    ))
}

pub fn all(conn: &Connection, cfg: &Arc<Config>, me: &Me) -> Sql<Option<Reply>> {
    if !enabled(cfg, me) {
        return Ok(None);
    }
    let ids: Vec<i64> = conn
        .prepare(
            "SELECT id FROM olts WHERE COALESCE(snmp_enabled, 0) != 0
                    OR COALESCE(cli_username, '') != '' ORDER BY id",
        )?
        .query_map([], |r| r.get(0))?
        .collect::<Sql<_>>()?;
    let mut targets = Vec::new();
    for id in ids {
        let Some(target) = load(conn, cfg, id)?.filter(Target::supported) else {
            return Ok(None);
        };
        targets.push(target);
    }
    if targets.is_empty() {
        return Ok(None);
    }
    for target in &targets {
        begin(conn, target.id, "Queued for parallel sync...", false)?;
    }
    let count = targets.len();
    let note = Note {
        action: "olt_sync_all",
        category: "olt",
        target: "all".into(),
        detail: format!("Synced {count} OLTs"),
    };
    spawn(cfg, targets, ALL_WAIT);
    Ok(admin::saved(
        json!({"success": true, "message": format!("Syncing {count} OLT(s)")}),
        note,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    /// OLT tiruan: menjawab tiap perintah dengan prompt, atau memutus
    /// sambungan pada `cut`.
    fn olt_server(cut: Option<&'static str>) -> u16 {
        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for client in server.incoming() {
                let mut out = client.unwrap();
                std::thread::spawn(move || {
                    let mut lines = BufReader::new(out.try_clone().unwrap()).lines();
                    let _ = out.write_all(b"Username:");
                    let _ = lines.next();
                    let _ = out.write_all(b"Password:");
                    let _ = lines.next();
                    let _ = out.write_all(b"\r\nZXAN#");
                    for line in lines.map_while(Result::ok) {
                        if cut.is_some_and(|c| line == c) || line == "exit" {
                            break;
                        }
                        let _ = out.write_all(format!("{line}\r\nZXAN#").as_bytes());
                    }
                });
            }
        });
        port
    }

    /// Database kosong berskema Python dengan satu OLT dan satu ONU.
    fn database(id: i64, port: u16) -> (Connection, Config) {
        let cases: Value =
            serde_json::from_str(include_str!("../../tests/golden/save_full.json")).unwrap();
        let conn = Connection::open_in_memory().unwrap();
        for sql in cases[0]["schema"].as_array().unwrap() {
            conn.execute_batch(sql.as_str().unwrap()).unwrap();
        }
        conn.execute(
            "INSERT INTO olts (id, name, ip_address, telnet_enabled, telnet_port, cli_username,
                    cli_password, is_online)
             VALUES (?1, 'uji', '127.0.0.1', 1, ?2, 'uji', 'x', 0)",
            params![id, port],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO onus (olt_id, onu_index, serial_number, status) VALUES (?1, 7, 'A', 'online')",
            [id],
        )
        .unwrap();
        let dir = std::env::temp_dir().join(format!("sync-job-{}-{id}", std::process::id()));
        (conn, Config::from_dir(&dir).unwrap())
    }

    fn outcome(conn: &Connection) -> (String, String, i64) {
        let (status, message) = conn
            .query_row("SELECT status, message FROM olt_sync_status", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap();
        let online = conn
            .query_row(
                "SELECT count(*) FROM onus WHERE status = 'online'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        (status, message, online)
    }

    fn attempt(id: i64, cut: Option<&'static str>) -> (String, String, i64) {
        let (conn, cfg) = database(id, olt_server(cut));
        let target = load(&conn, &cfg, id).unwrap().unwrap();
        assert!(target.supported());
        begin(&conn, id, "mulai", false).unwrap();
        let mut lock = Lock::acquire(&cfg, id, Duration::ZERO).unwrap();
        assert!(Lock::acquire(&cfg, id, Duration::ZERO).is_none());
        run(&conn, &target, &mut lock).unwrap();
        drop(lock);
        assert!(Lock::acquire(&cfg, id, Duration::ZERO).is_some());
        outcome(&conn)
    }

    #[test]
    fn sambungan_putus_tidak_menulis_apa_pun() {
        let (status, message, online) = attempt(990_001, None);
        let (status2, message2, online2) = attempt(990_002, Some("show card"));
        assert_eq!((status2.as_str(), online2), ("error", 1), "{message2}");
        assert!(message2.contains("show card"), "{message2}");
        // Sambungan utuh: hasil kosong disimpan dan ONU lama dihapus.
        assert_eq!(status, "completed", "{message}");
        assert_eq!(online, 0);
    }

    #[test]
    fn olt_yang_belum_didukung_diserahkan_ke_python() {
        let (conn, cfg) = database(990_003, 23);
        for change in [
            "ssh_enabled = 1",
            "ssh_enabled = 0, model = 'C300'",
            "model = 'C320', vendor = 'huawei'",
            "vendor = 'zte', cli_username = ''",
        ] {
            conn.execute(&format!("UPDATE olts SET {change}"), [])
                .unwrap();
            assert!(!load(&conn, &cfg, 990_003).unwrap().unwrap().supported());
        }
    }
}
