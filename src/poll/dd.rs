//! Siklus Down Detector + DNS Monitor (downdetector.py::run_cycle dan prune).
//! Notifikasinya tetap dibuat siklus alert Python dari tabel dd_state.

use super::{probe, routeros};
use crate::{config::Config, db, olt};
use rusqlite::{params, Connection, OptionalExtension, Result as Sql, TransactionBehavior};
use std::net::Ipv4Addr;
use std::path::Path;
use std::time::Duration;
use time::OffsetDateTime;

/// key, nama, host, kategori, urutan
const TARGETS: [(&str, &str, &str, &str, i64); 14] = [
    ("facebook", "Facebook", "www.facebook.com", "social", 1),
    ("instagram", "Instagram", "www.instagram.com", "social", 2),
    (
        "whatsapp",
        "WhatsApp Web",
        "web.whatsapp.com",
        "messaging",
        3,
    ),
    ("x", "X (Twitter)", "x.com", "social", 4),
    ("tiktok", "TikTok", "www.tiktok.com", "social", 5),
    (
        "telegram",
        "Telegram Web",
        "web.telegram.org",
        "messaging",
        6,
    ),
    ("youtube", "YouTube", "www.youtube.com", "video", 7),
    ("netflix", "Netflix", "www.netflix.com", "video", 8),
    ("spotify", "Spotify", "open.spotify.com", "video", 9),
    ("google", "Google", "www.google.com", "search", 10),
    (
        "cloudflare",
        "Cloudflare",
        "www.cloudflare.com",
        "cloud",
        11,
    ),
    ("shopee", "Shopee", "shopee.co.id", "shop", 12),
    ("tokopedia", "Tokopedia", "www.tokopedia.com", "shop", 13),
    ("steam", "Steam", "store.steampowered.com", "game", 14),
];
const DOMAINS: [&str; 10] = [
    "facebook.com",
    "instagram.com",
    "whatsapp.com",
    "x.com",
    "tiktok.com",
    "youtube.com",
    "google.com",
    "netflix.com",
    "shopee.co.id",
    "detik.com",
];
const RESOLVERS: [(&str, &str); 3] = [
    ("Google DNS", "8.8.8.8"),
    ("Cloudflare DNS", "1.1.1.1"),
    ("Quad9", "9.9.9.9"),
];
const WORKERS: usize = 16;

/// SystemConfig angka dengan batas (cfg_int).
pub fn setting(conn: &Connection, key: &str, default: i64, low: i64, high: i64) -> Sql<i64> {
    let value: Option<String> = conn
        .query_row(
            "SELECT value FROM system_config WHERE key = ?1",
            [key],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    Ok(value
        .and_then(|v| v.trim().parse::<f64>().ok())
        .filter(|v| v.is_finite())
        .map_or(default, |v| v as i64)
        .clamp(low, high))
}

fn seed(conn: &Connection) -> Sql<()> {
    for (key, name, host, category, sort) in TARGETS {
        conn.execute(
            "INSERT INTO dd_targets (key, name, host, category, check_http, check_icmp, enabled, builtin, sort)
             SELECT ?1, ?2, ?3, ?4, 1, 1, 1, 1, ?5
             WHERE NOT EXISTS (SELECT 1 FROM dd_targets WHERE key = ?1)",
            params![key, name, host, category, sort],
        )?;
    }
    for domain in DOMAINS {
        conn.execute(
            "INSERT INTO dns_domains (domain, enabled, builtin)
             SELECT ?1, 1, 1 WHERE NOT EXISTS (SELECT 1 FROM dns_domains WHERE domain = ?1)",
            [domain],
        )?;
    }
    for (name, ip) in RESOLVERS {
        conn.execute(
            "INSERT INTO dns_resolvers (name, ip, kind, enabled, builtin)
             SELECT ?1, ?2, 'public', 1, 1
             WHERE NOT EXISTS (SELECT 1 FROM dns_resolvers WHERE ip = ?2)",
            [name, ip],
        )?;
    }
    Ok(())
}

struct Target {
    id: i64,
    host: String,
    http: bool,
    icmp: bool,
}

struct Outcome {
    ok: bool,
    latency_ms: Option<f64>,
    detail: String,
}

/// valid_resolver_ip
fn resolver_ip(text: &str) -> Option<Ipv4Addr> {
    let a: Ipv4Addr = text.trim().parse().ok()?;
    let reserved = a.octets()[0] >= 240;
    (!(a.is_loopback() || a.is_link_local() || a.is_multicast() || a.is_unspecified() || reserved))
        .then_some(a)
}

/// Jalankan `work` atas `items` dengan paling banyak WORKERS utas.
fn parallel<T: Sync, R: Send>(items: &[T], work: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let mut out = Vec::with_capacity(items.len());
    for batch in items.chunks(WORKERS) {
        std::thread::scope(|scope| {
            let handles: Vec<_> = batch
                .iter()
                .map(|item| scope.spawn(|| work(item)))
                .collect();
            // Utas yang panic berarti bug; hasilnya dilewati dengan menghentikan siklus.
            out.extend(handles.into_iter().filter_map(|h| h.join().ok()));
        });
    }
    out
}

/// Satu koneksi per router, ping semua target.
fn ping_all(router: &routeros::Router, targets: &[&Target]) -> Result<Vec<(i64, Outcome)>, String> {
    let timeout = Duration::from_secs(20);
    let mut client = routeros::Client::connect(router, timeout).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for target in targets {
        let outcome = match client.ping(&target.host, 2) {
            Ok(p) if p.received > 0 || p.loss_pct < 100.0 => Outcome {
                ok: true,
                latency_ms: p.avg_rtt_ms,
                detail: format!("loss {}%", p.loss_pct),
            },
            Ok(_) => Outcome {
                ok: false,
                latency_ms: None,
                detail: "tidak ada balasan (DNS router gagal, situs down, atau ICMP diblokir)"
                    .into(),
            },
            // Koneksi macet: hentikan router ini pada siklus ini.
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                break
            }
            Err(e) => Outcome {
                ok: false,
                latency_ms: None,
                detail: format!("API: {e}").chars().take(200).collect(),
            },
        };
        out.push((target.id, outcome));
    }
    Ok(out)
}

/// apply_result: catat hasil dan perbarui dd_state (debounce).
fn apply(
    conn: &Connection,
    target: i64,
    source: &str,
    res: &Outcome,
    now: &str,
    threshold: i64,
    slow_ms: i64,
) -> Sql<()> {
    let detail: String = res.detail.chars().take(200).collect();
    conn.execute(
        "INSERT INTO dd_checks (target_id, source, ts, ok, latency_ms, detail)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![target, source, now, res.ok, res.latency_ms, detail],
    )?;
    let found: Option<(Option<String>, Option<i64>, Option<String>)> = conn
        .query_row(
            "SELECT status, fails, since FROM dd_state WHERE target_id = ?1 AND source = ?2",
            params![target, source],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let exists = found.is_some();
    let (status, fails, since) = found.unwrap_or((None, None, None));
    let good = |s: &str| s == "up" || s == "slow";
    let was_good = status.as_deref().is_some_and(good);
    let (status, fails) = if res.ok {
        let slow = res.latency_ms.is_some_and(|l| l > slow_ms as f64);
        (if slow { "slow" } else { "up" }, 0)
    } else {
        let fails = fails.unwrap_or(0) + 1;
        (
            if fails >= threshold {
                "down"
            } else {
                "degraded"
            },
            fails,
        )
    };
    let since = since
        .filter(|_| was_good == good(status))
        .unwrap_or_else(|| now.to_string());
    let sql = if exists {
        "UPDATE dd_state SET status = ?3, fails = ?4, since = ?5, updated_at = ?6, latency_ms = ?7,
         detail = ?8 WHERE target_id = ?1 AND source = ?2"
    } else {
        "INSERT INTO dd_state (target_id, source, status, fails, since, updated_at, latency_ms, detail)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)"
    };
    conn.execute(
        sql,
        params![
            target,
            source,
            status,
            fails,
            since,
            now,
            res.latency_ms,
            detail
        ],
    )?;
    Ok(())
}

/// Satu putaran. → (hasil HTTPS, hasil DNS).
pub fn cycle(path: &Path, cfg: &Config) -> Sql<(usize, usize)> {
    let mut conn = db::open(path)?;
    seed(&conn)?;
    let threshold = setting(&conn, "dd_fail_threshold", 3, 1, 20)?;
    let slow_ms = setting(&conn, "dd_slow_ms", 1500, 100, 30000)?;
    let targets: Vec<Target> = conn
        .prepare(
            "SELECT id, host, check_http, check_icmp FROM dd_targets WHERE enabled = 1 ORDER BY id",
        )?
        .query_map([], |r| {
            Ok(Target {
                id: r.get(0)?,
                host: r.get(1)?,
                http: r.get::<_, Option<bool>>(2)?.unwrap_or(false),
                icmp: r.get::<_, Option<bool>>(3)?.unwrap_or(false),
            })
        })?
        .collect::<Sql<_>>()?;
    let routers: Vec<(i64, String, routeros::Router)> = conn
        .prepare(
            "SELECT id, name, host, api_mode, api_port, api_ssl, api_user, api_password
             FROM mikrotik_devices WHERE enabled = 1 ORDER BY id",
        )?
        .query_map([], |r| {
            let mode = r
                .get::<_, Option<String>>(3)?
                .filter(|m| !m.is_empty())
                .unwrap_or_else(|| "api".into())
                .to_lowercase();
            let ssl = r.get::<_, Option<bool>>(5)?.unwrap_or(false);
            let default = match (mode.as_str(), ssl) {
                ("api", _) => 8728,
                (_, true) => 443,
                _ => 80,
            };
            let port = r
                .get::<_, Option<i64>>(4)?
                .and_then(|p| u16::try_from(p).ok())
                .filter(|p| *p != 0)
                .unwrap_or(default);
            Ok((
                r.get(0)?,
                r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                routeros::Router {
                    host: r.get(2)?,
                    mode,
                    port,
                    ssl,
                    user: r.get::<_, Option<String>>(6)?.unwrap_or_default(),
                    password: olt::decrypt(
                        cfg,
                        &r.get::<_, Option<String>>(7)?.unwrap_or_default(),
                    ),
                },
            ))
        })?
        .collect::<Sql<_>>()?;
    let mut resolvers: Vec<String> = conn
        .prepare("SELECT ip FROM dns_resolvers WHERE enabled = 1 ORDER BY id")?
        .query_map([], |r| r.get(0))?
        .collect::<Sql<_>>()?;
    resolvers.extend(
        routers
            .iter()
            .filter(|(_, _, r)| resolver_ip(&r.host).is_some())
            .map(|(_, _, r)| r.host.clone()),
    );
    let domains: Vec<String> = conn
        .prepare("SELECT domain FROM dns_domains WHERE enabled = 1 ORDER BY id")?
        .query_map([], |r| r.get(0))?
        .collect::<Sql<_>>()?;

    // Seluruh I/O jaringan tanpa transaksi terbuka.
    let web: Vec<&Target> = targets.iter().filter(|t| t.http).collect();
    let pings: Vec<&Target> = targets.iter().filter(|t| t.icmp).collect();
    let mut queries: Vec<(String, String)> = Vec::new();
    for ip in &resolvers {
        for domain in &domains {
            let pair = (ip.clone(), domain.clone());
            if !queries.contains(&pair) {
                queries.push(pair);
            }
        }
    }
    let (web_results, router_results, dns_results) = std::thread::scope(|scope| {
        let web_job = scope.spawn(|| {
            parallel(&web, |t| {
                let r = probe::https(&t.host, Duration::from_secs(8));
                (
                    t.id,
                    Outcome {
                        ok: r.ok,
                        latency_ms: r.latency_ms,
                        detail: r.detail,
                    },
                )
            })
        });
        let router_job = scope.spawn(|| {
            if pings.is_empty() {
                return Vec::new();
            }
            parallel(&routers, |(id, _, router)| (*id, ping_all(router, &pings)))
        });
        let dns_job = scope.spawn(|| {
            parallel(&queries, |(ip, domain)| {
                let address: Option<Ipv4Addr> = ip.parse().ok();
                address.map(|a| {
                    let r = probe::dns(a, 53, domain, Duration::from_millis(2500));
                    (ip.clone(), domain.clone(), r)
                })
            })
        });
        (
            web_job.join().unwrap_or_default(),
            router_job.join().unwrap_or_default(),
            dns_job.join().unwrap_or_default(),
        )
    });

    let now = db::timestamps(OffsetDateTime::now_utc()).0;
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    for (id, outcome) in &web_results {
        apply(&tx, *id, "nms", outcome, &now, threshold, slow_ms)?;
    }
    for (router, result) in &router_results {
        let source = format!("mt:{router}");
        match result {
            Ok(list) => {
                for (id, outcome) in list {
                    apply(&tx, *id, &source, outcome, &now, threshold, slow_ms)?;
                }
            }
            // Router tak terjangkau bukan salah situs: tandai unknown.
            Err(error) => {
                let detail: String = format!("router tidak terjangkau: {error}")
                    .chars()
                    .take(200)
                    .collect();
                for target in &pings {
                    let changed = tx.execute(
                        "UPDATE dd_state SET status = 'unknown', detail = ?3, updated_at = ?4
                         WHERE target_id = ?1 AND source = ?2",
                        params![target.id, source, detail, now],
                    )?;
                    if changed == 0 {
                        tx.execute(
                            "INSERT INTO dd_state (target_id, source, status, fails, updated_at, detail)
                             VALUES (?1, ?2, 'unknown', 0, ?3, ?4)",
                            params![target.id, source, now, detail],
                        )?;
                    }
                }
            }
        }
    }
    let mut answered = 0;
    for (ip, domain, r) in dns_results.iter().flatten() {
        tx.execute(
            "INSERT INTO dns_checks (resolver, domain, ts, ok, latency_ms, rcode, answers, flag, detail)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![ip, domain, now, r.ok, r.latency_ms, r.rcode, r.answers, r.flag, r.detail],
        )?;
        answered += 1;
    }
    tx.commit()?;
    Ok((web_results.len(), answered))
}

/// Hapus riwayat yang lewat masa simpan.
pub fn prune(path: &Path) -> Sql<()> {
    let conn = db::open(path)?;
    let hours = setting(&conn, "dd_retention_hours", 48, 1, 720)?;
    let cutoff = db::timestamps(OffsetDateTime::now_utc() - time::Duration::hours(hours)).0;
    conn.execute("DELETE FROM dd_checks WHERE ts < ?1", [&cutoff])?;
    conn.execute("DELETE FROM dns_checks WHERE ts < ?1", [&cutoff])?;
    Ok(())
}
