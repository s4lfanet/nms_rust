//! `--uji-sync`: ambil data light sync dari OLT lewat Rust lalu bandingkan
//! dengan isi database. Database dibuka baca-saja; tidak ada yang ditulis.
//! Community tidak pernah dicetak.

use super::walk::{collect_light, Agent};
use super::zte_light::{Onu, TABLES};
use crate::{config::Config, olt};
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use std::collections::BTreeMap;
use std::fmt::Write;
use std::time::{Duration, Instant};

const SHOWN: usize = 15;

struct Stored {
    status: String,
    serial: String,
    rx: Option<f64>,
}

fn position(index: i64) -> String {
    if index >= 1_000_000_000 {
        let n = index - 1_000_000_000;
        return format!(
            "{}/{}/{}:{}",
            n / 10_000_000,
            n / 100_000 % 100,
            n / 1000 % 100,
            n % 1000
        );
    }
    format!(
        "{}/{}/{}:{}",
        index / 100_000,
        index / 10_000 % 10,
        index / 100 % 100,
        index % 100
    )
}

fn section(out: &mut String, title: &str, lines: &[String]) {
    let _ = writeln!(out, "\n{title}: {}", lines.len());
    for line in lines.iter().take(SHOWN) {
        let _ = writeln!(out, "  {line}");
    }
    if lines.len() > SHOWN {
        let _ = writeln!(out, "  ... {} lagi", lines.len() - SHOWN);
    }
}

fn compare(out: &mut String, onus: &[Onu], mut stored: BTreeMap<i64, Stored>) {
    let (mut new, mut status, mut serial, mut rx) = (vec![], vec![], vec![], vec![]);
    let mut same = 0;
    for onu in onus {
        let at = position(onu.onu_index);
        let Some(old) = stored.remove(&onu.onu_index) else {
            new.push(format!("{at} {} {}", onu.serial_number, onu.status));
            continue;
        };
        let mut differs = false;
        if old.serial != onu.serial_number {
            serial.push(format!(
                "{at} OLT {} | DB {}",
                onu.serial_number, old.serial
            ));
            differs = true;
        }
        if onu.status != "unknown" && old.status != onu.status {
            status.push(format!("{at} OLT {} | DB {}", onu.status, old.status));
            differs = true;
        }
        if let (Some(a), Some(b)) = (onu.rx_power, old.rx) {
            if (a - b).abs() > 1.0 {
                rx.push(format!("{at} OLT {a} | DB {b} dBm"));
                differs = true;
            }
        }
        same += usize::from(!differs);
    }
    let gone: Vec<String> = stored
        .iter()
        .map(|(i, o)| format!("{} {} {}", position(*i), o.serial, o.status))
        .collect();
    let _ = writeln!(out, "\nCocok dengan database: {same} ONU");
    section(out, "Ada di OLT, tidak ada di database", &new);
    section(out, "Ada di database, tidak terbaca dari OLT", &gone);
    section(out, "Status berbeda", &status);
    section(out, "Serial berbeda", &serial);
    section(out, "Redaman beda lebih dari 1 dB", &rx);
}

fn report(cfg: &Config, olt_id: Option<i64>, tune: impl Fn(&mut Agent)) -> Result<String, String> {
    let path = cfg
        .sqlite
        .as_ref()
        .ok_or("hanya mendukung database SQLite")?;
    let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .map_err(|e| format!("database tidak bisa dibuka: {e}"))?;
    conn.busy_timeout(Duration::from_secs(10))
        .map_err(|e| e.to_string())?;
    let sql = |e: rusqlite::Error| format!("database: {e}");
    let mut out = String::new();

    let Some(id) = olt_id else {
        let mut list = conn
            .prepare("SELECT id, name, vendor, model FROM olts ORDER BY id")
            .map_err(sql)?;
        let mut rows = list.query([]).map_err(sql)?;
        out.push_str("Pilih OLT: --uji-sync <id>\n");
        while let Some(r) = rows.next().map_err(sql)? {
            let text = |i| {
                r.get::<_, Option<String>>(i)
                    .ok()
                    .flatten()
                    .unwrap_or_default()
            };
            let _ = writeln!(
                out,
                "  {}  {}  {} {}",
                r.get::<_, i64>(0).map_err(sql)?,
                text(1),
                text(2),
                text(3)
            );
        }
        return Ok(out);
    };

    let found = conn
        .query_row(
            "SELECT name, vendor, model, ip_address, snmp_community, snmp_port
             FROM olts WHERE id = ?1",
            [id],
            |r| {
                let text = |i| r.get::<_, Option<String>>(i).map(Option::unwrap_or_default);
                Ok((
                    text(0)?,
                    text(1)?.to_lowercase(),
                    text(2)?.to_uppercase(),
                    text(3)?,
                    text(4)?,
                    r.get::<_, Option<i64>>(5)?,
                ))
            },
        )
        .optional()
        .map_err(sql)?;
    let (name, vendor, model, host, community, port) =
        found.ok_or_else(|| format!("OLT {id} tidak ada"))?;
    if !matches!(vendor.as_str(), "" | "zte") || model.contains("C300") {
        return Err(format!("baru mendukung ZTE C320; OLT ini {vendor} {model}"));
    }
    let community = olt::decrypt(cfg, &community);
    let community = if community.is_empty() {
        "public"
    } else {
        &community
    };
    let port = port.and_then(|p| u16::try_from(p).ok()).unwrap_or(161);
    let mut agent = Agent::new(&host, port, community);
    tune(&mut agent);

    let _ = writeln!(out, "OLT {id}: {name} ({host}:{port})");
    let started = Instant::now();
    let (onus, tables) = collect_light(&agent);
    let _ = writeln!(
        out,
        "Terbaca {} ONU dalam {:.1} detik",
        onus.len(),
        started.elapsed().as_secs_f64()
    );
    for (i, (rows, cut)) in tables.iter().enumerate() {
        let note = if *cut { "  TERPOTONG" } else { "" };
        let _ = writeln!(out, "  tabel .{}: {rows} baris{note}", TABLES[i]);
    }
    if onus.is_empty() {
        out.push_str("\nTidak ada ONU terbaca. Periksa IP, port, community, dan akses SNMP.\n");
        return Ok(out);
    }
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    for onu in &onus {
        *counts.entry(onu.status).or_default() += 1;
    }
    let _ = writeln!(out, "Status: {counts:?}");

    // ONU EPON dibaca lewat CLI, bukan SNMP: belum ikut dibandingkan.
    let mut list = conn
        .prepare(
            "SELECT onu_index, status, serial_number, rx_power FROM onus
             WHERE olt_id = ?1 AND coalesce(card, '') != 'epon'",
        )
        .map_err(sql)?;
    let stored = list
        .query_map([id], |r| {
            let text = |i| r.get::<_, Option<String>>(i).map(Option::unwrap_or_default);
            Ok((
                r.get::<_, Option<i64>>(0)?.unwrap_or(0),
                Stored {
                    status: text(1)?,
                    serial: text(2)?,
                    rx: r.get(3)?,
                },
            ))
        })
        .map_err(sql)?
        .collect::<rusqlite::Result<BTreeMap<_, _>>>()
        .map_err(sql)?;
    compare(&mut out, &onus, stored);
    out.push_str("\nDatabase bisa tertinggal beberapa menit dari OLT. Tidak ada yang diubah.\n");
    Ok(out)
}

pub fn run(cfg: &Config, olt_id: Option<i64>) -> Result<String, String> {
    report(cfg, olt_id, |_| {})
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::walk::tests::{agent, fast, golden, mib};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    #[test]
    fn posisi_dari_indeks() {
        assert_eq!(position(120_305), "1/2/3:5");
        assert_eq!(
            position(1_000_000_000 + 10_000_000 + 200_000 + 3000 + 105),
            "1/2/3:105"
        );
    }

    #[test]
    fn laporan_membandingkan_tanpa_mengubah_database() {
        let cases = golden();
        let case = &cases[0];
        let stop = Arc::new(AtomicBool::new(false));
        let port = agent(mib(case), u64::MAX, Arc::clone(&stop));
        let dir = std::env::temp_dir().join(format!("uji-sync-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("instance")).unwrap();
        let path = dir.join("instance/nms.db");
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE olts (id INTEGER PRIMARY KEY, name TEXT, vendor TEXT, model TEXT,
                 ip_address TEXT, snmp_community TEXT, snmp_port INTEGER);
             CREATE TABLE onus (olt_id INTEGER, onu_index INTEGER, status TEXT, card TEXT,
                 serial_number TEXT, rx_power REAL);",
        )
        .unwrap();
        conn.execute(
            "INSERT INTO olts VALUES (1, 'Uji', 'ZTE', 'C320', '127.0.0.1', 'uji', ?1)",
            [port],
        )
        .unwrap();
        let first = &case["onus"][0];
        conn.execute(
            "INSERT INTO onus VALUES (1, ?1, 'salah', '', ?2, NULL), (1, 999999, 'online', '', 'ZTEGHILANG', NULL)",
            rusqlite::params![first["onu_index"].as_i64(), first["serial_number"].as_str()],
        )
        .unwrap();
        drop(conn);
        std::fs::write(
            dir.join(".env"),
            format!("DATABASE_URL=sqlite:///{}\n", path.display()),
        )
        .unwrap();
        let mut cfg = Config::from_dir(&dir).unwrap();
        cfg.sqlite = Some(path.clone());
        let before = std::fs::read(&path).unwrap();

        let list = report(&cfg, None, |_| {}).unwrap();
        assert!(list.contains("1  Uji  ZTE C320"), "{list}");
        let text = report(&cfg, Some(1), |a| {
            a.short_wait = fast(port).short_wait;
            a.retry_pause = Duration::ZERO;
        })
        .unwrap();
        stop.store(true, Ordering::Relaxed);
        let total = case["onus"].as_array().unwrap().len();
        assert!(text.contains(&format!("Terbaca {total} ONU")), "{text}");
        assert!(text.contains("Status berbeda: 1"), "{text}");
        assert!(text.contains("tidak terbaca dari OLT: 1"), "{text}");
        assert!(
            !text.contains("community: uji") && !text.contains("TERPOTONG"),
            "{text}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
