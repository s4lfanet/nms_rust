//! GET /api/traffic/grid dan /api/traffic/live, sama dengan routes_traffic.py
//! dan `get_port_traffic_rates_snmp`. Cache counter hidup di proses ini;
//! kedua rute pindah bersama supaya tidak ada dua cache.

use crate::olt::{self, rows, text};
use crate::{config::Config, db, pages, session, snmp_get, web};
use axum::{
    body::Body,
    http::{HeaderMap, Response, StatusCode},
};
use rusqlite::{params, Connection, Result as Sql};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};
use time::OffsetDateTime;

const GRID_TTL: Duration = Duration::from_secs(10);
const LIVE_TTL: Duration = Duration::from_secs(5);
const RATE_TTL: Duration = Duration::from_secs(60);
const IF_IN: &str = "1.3.6.1.2.1.2.2.1.10";
const IF_OUT: &str = "1.3.6.1.2.1.2.2.1.16";

/// (masuk, keluar) dalam Mbps.
type Rate = (f64, f64);
type Cached = (Instant, HashMap<String, Rate>);

struct Sample {
    counters: (i64, i64),
    at: Instant,
    rate: Rate,
}

static SAMPLES: LazyLock<Mutex<HashMap<String, Sample>>> = LazyLock::new(Default::default);
static RECENT: LazyLock<Mutex<HashMap<(i64, String), Cached>>> = LazyLock::new(Default::default);

#[derive(Clone, PartialEq, Debug)]
pub enum Request {
    Grid {
        olt: i64,
        port_type: String,
        period: String,
        search: String,
    },
    Live {
        olt: i64,
        port_type: String,
        port: String,
    },
}

/// None = bentuk permintaan tak lazim; Python yang menjawab.
pub fn route(path: &str, query: Option<&str>) -> Option<Request> {
    let arg = |name: &str| {
        form_urlencoded::parse(query.unwrap_or("").as_bytes())
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.into_owned())
    };
    let live = match path {
        "/api/traffic/grid" => false,
        "/api/traffic/live" => true,
        _ => return None,
    };
    let olt = arg("olt_id")?;
    let olt: i64 = olt
        .bytes()
        .all(|b| b.is_ascii_digit())
        .then_some(olt)?
        .parse()
        .ok()?;
    let port_type = arg("port_type").unwrap_or_else(|| "pon".into());
    if olt == 0 {
        return None;
    }
    Some(if live {
        Request::Live {
            olt,
            port_type,
            port: arg("port_name").filter(|v| !v.is_empty())?,
        }
    } else {
        Request::Grid {
            olt,
            port_type,
            period: arg("period").unwrap_or_else(|| "6h".into()),
            search: arg("search").unwrap_or_default().trim().to_lowercase(),
        }
    })
}

fn round3(value: f64) -> f64 {
    format!("{value:.3}").parse().unwrap_or(value)
}

/// `_zte_ifindex` untuk nama DB (`gpon-olt_1/1/1`) maupun ifName.
fn ifindex(port: &str) -> Option<i64> {
    let name = port.replace("gpon-olt_", "gpon_");
    let mut pieces = name.split('_');
    let kind = i64::from(pieces.next()?.to_lowercase() == "gpon");
    let mut place = pieces.next()?.split('/').skip(1);
    let slot: i64 = place.next()?.parse().ok()?;
    let port: i64 = place.next()?.parse().ok()?;
    Some(0x1100_0000 | (slot << 16) | (kind << 8) | port)
}

struct Device {
    name: String,
    host: String,
    port: u16,
    community: String,
}

fn device(conn: &Connection, cfg: &Config, olt: i64) -> Sql<Option<Device>> {
    let found = rows(
        conn,
        "SELECT name, ip_address, COALESCE(snmp_community, '') AS community,
                COALESCE(NULLIF(snmp_port, 0), 161) AS port
         FROM olts WHERE id = ?1",
        [olt],
    )?;
    Ok(found.into_iter().next().and_then(|row| {
        let community = olt::decrypt(cfg, text(&row["community"]));
        Some(Device {
            name: text(&row["name"]).to_string(),
            host: text(&row["ip_address"]).to_string(),
            port: u16::try_from(row["port"].as_i64()?).ok()?,
            community: if community.is_empty() {
                "public".into()
            } else {
                community
            },
        })
    }))
}

fn mbps(now: i64, before: i64, seconds: f64) -> (i64, f64) {
    let mut delta = now - before;
    if delta < 0 {
        delta += 1 << 32;
    }
    (delta, delta as f64 * 8.0 / seconds / 1e6)
}

/// Laju tiap port; counter pertama dibaca dua kali berjarak 3 detik.
/// Sesudah tiga kegagalan beruntun OLT dianggap mati dan tidak ditanya lagi.
fn rates(olt: &Device, ports: &[String]) -> HashMap<String, Rate> {
    let mut failures = 0;
    let mut read = |index: i64| {
        if failures >= 3 {
            return None;
        }
        let get = |base: &str| {
            let oid = format!("{base}.{index}");
            snmp_get::integer(&olt.host, olt.port, &olt.community, &oid)
        };
        let found = get(IF_IN).and_then(|i| Some((i, get(IF_OUT)?)));
        failures = if found.is_some() { 0 } else { failures + 1 };
        found
    };
    let mut out = HashMap::new();
    let mut pending = Vec::new();
    for name in ports {
        out.insert(name.clone(), (0.0, 0.0));
        let Some(index) = ifindex(name) else {
            continue;
        };
        let key = format!("{}:{index}", olt.host);
        let found = read(index);
        let now = Instant::now();
        let Ok(mut samples) = SAMPLES.lock() else {
            return out;
        };
        let previous = samples.get(&key);
        let rate = match (found, previous) {
            (None, Some(p)) if now - p.at < RATE_TTL => p.rate,
            (None, _) => (0.0, 0.0),
            (Some(counters), Some(p)) => {
                let seconds = (now - p.at).as_secs_f64();
                if seconds > 0.0 {
                    let (di, i) = mbps(counters.0, p.counters.0, seconds);
                    let (dout, o) = mbps(counters.1, p.counters.1, seconds);
                    // Counter ZTE baru berubah tiap ±10 detik.
                    let rate = (
                        if di == 0 { p.rate.0 } else { round3(i) },
                        if dout == 0 { p.rate.1 } else { round3(o) },
                    );
                    samples.insert(
                        key,
                        Sample {
                            counters,
                            at: now,
                            rate,
                        },
                    );
                    rate
                } else {
                    p.rate
                }
            }
            (Some(counters), None) => {
                pending.push((name, index, key, counters, now));
                (0.0, 0.0)
            }
        };
        out.insert(name.clone(), rate);
    }
    if pending.is_empty() {
        return out;
    }
    std::thread::sleep(Duration::from_secs(3));
    for (name, index, key, first, at) in pending {
        let found = read(index);
        let now = Instant::now();
        let sample = match found {
            None => Sample {
                counters: first,
                at,
                rate: (0.0, 0.0),
            },
            Some(counters) => {
                let seconds = (now - at).as_secs_f64().max(0.001);
                let rate = (
                    round3(mbps(counters.0, first.0, seconds).1),
                    round3(mbps(counters.1, first.1, seconds).1),
                );
                Sample {
                    counters,
                    at: now,
                    rate,
                }
            }
        };
        out.insert(name.clone(), sample.rate);
        if let Ok(mut samples) = SAMPLES.lock() {
            samples.insert(key, sample);
        }
    }
    out
}

/// Sampel terakhir di DB, dalam (masuk, keluar).
fn last_logged(conn: &Connection, olt: i64, port_type: &str, port: &str) -> Sql<Option<Rate>> {
    let found = rows(
        conn,
        "SELECT COALESCE(rx_mbps, 0) AS rx, COALESCE(tx_mbps, 0) AS tx FROM traffic_logs
         WHERE olt_id = ?1 AND port_type = ?2 AND port_name = ?3
         ORDER BY recorded_at DESC LIMIT 1",
        params![olt, port_type, port],
    )?;
    Ok(found.first().map(|row| {
        let (rx, tx) = (
            row["rx"].as_f64().unwrap_or(0.0),
            row["tx"].as_f64().unwrap_or(0.0),
        );
        oriented(port_type, (rx, tx))
    }))
}

/// Uplink: unduh = masuk. PON: unduh = keluar. Berlaku dua arah.
fn oriented(port_type: &str, (a, b): Rate) -> Rate {
    if port_type == "uplink" {
        (a, b)
    } else {
        (b, a)
    }
}

fn cached(key: &(i64, String), ttl: Duration) -> Option<HashMap<String, Rate>> {
    let recent = RECENT.lock().ok()?;
    let (at, found) = recent.get(key)?;
    (at.elapsed() < ttl).then(|| found.clone())
}

fn remember(key: (i64, String), value: HashMap<String, Rate>) {
    if let Ok(mut recent) = RECENT.lock() {
        recent.insert(key, (Instant::now(), value));
    }
}

fn now_iso() -> String {
    format!("{}+00:00", db::timestamps(OffsetDateTime::now_utc()).1)
}

fn live(
    conn: &Connection,
    cfg: &Config,
    olt: i64,
    port_type: &str,
    port: &str,
) -> Sql<Option<Value>> {
    let Some(target) = device(conn, cfg, olt)? else {
        return Ok(None);
    };
    let key = (olt, port.to_string());
    let rate = match cached(&key, LIVE_TTL).and_then(|c| c.get(port).copied()) {
        Some(rate) => rate,
        None => {
            let ports = [port.to_string()];
            let mut rate = rates(&target, &ports)
                .get(port)
                .copied()
                .unwrap_or((0.0, 0.0));
            if rate == (0.0, 0.0) {
                rate = last_logged(conn, olt, port_type, port)?.unwrap_or(rate);
            }
            remember(key, HashMap::from([(port.to_string(), rate)]));
            rate
        }
    };
    let (rx, tx) = oriented(port_type, rate);
    let (rx, tx) = (round3(rx), round3(tx));
    // Disimpan supaya grafik riwayat sejalan dengan angka live; gagal diabaikan.
    let _ = conn.execute(
        "INSERT INTO traffic_logs (olt_id, port_type, port_name, rx_mbps, tx_mbps, recorded_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![olt, port_type, port, rx, tx, db::now_stored()],
    );
    Ok(Some(json!({"success": true, "rx_mbps": rx, "tx_mbps": tx,
                   "ts": OffsetDateTime::now_utc().unix_timestamp()})))
}

struct Point {
    at: i64,
    stamp: String,
    rx: f64,
    tx: f64,
}

/// Riwayat satu port sejak `since`, mentah atau per jam.
fn history(
    conn: &Connection,
    olt: i64,
    port_type: &str,
    port: &str,
    since: &str,
    hourly: bool,
) -> Sql<Option<Vec<Point>>> {
    let sql = if hourly {
        "SELECT CAST(strftime('%s', hour_start) AS INTEGER) AS at, hour_start AS t,
                rx_mbps_avg AS rx, tx_mbps_avg AS tx FROM traffic_log_hourly
         WHERE olt_id = ?1 AND port_type = ?2 AND port_name = ?3 AND hour_start >= ?4
         ORDER BY hour_start"
    } else {
        "SELECT CAST(strftime('%s', recorded_at) AS INTEGER) AS at, recorded_at AS t,
                COALESCE(rx_mbps, 0) AS rx, COALESCE(tx_mbps, 0) AS tx FROM traffic_logs
         WHERE olt_id = ?1 AND port_type = ?2 AND port_name = ?3 AND recorded_at >= ?4
         ORDER BY recorded_at"
    };
    let mut points = Vec::new();
    for mut row in rows(conn, sql, params![olt, port_type, port, since])? {
        let (Some(at), Some(rx), Some(tx)) =
            (row["at"].as_i64(), row["rx"].as_f64(), row["tx"].as_f64())
        else {
            return Ok(None);
        };
        olt::utc(&mut row, "t", "+00:00");
        let stamp = text(&row["t"]).to_string();
        points.push(Point { at, stamp, rx, tx });
    }
    Ok(Some(points))
}

/// `_bucket_traffic_rows`.
fn bucketed(points: &[Point], seconds: i64) -> Option<Vec<Value>> {
    let mut buckets = BTreeMap::<i64, (f64, f64, u32)>::new();
    for p in points {
        let sum = buckets
            .entry(p.at.div_euclid(seconds) * seconds)
            .or_default();
        sum.0 += p.rx;
        sum.1 += p.tx;
        sum.2 += 1;
    }
    buckets
        .into_iter()
        .map(|(key, (rx, tx, count))| {
            let at = OffsetDateTime::from_unix_timestamp(key).ok()?;
            let count = f64::from(count);
            Some(json!({"t": format!("{}+00:00", db::timestamps(at).1),
                        "rx": round3(rx / count), "tx": round3(tx / count)}))
        })
        .collect()
}

fn grid(
    conn: &Connection,
    cfg: &Config,
    olt: i64,
    port_type: &str,
    period: &str,
    search: &str,
) -> Sql<Option<Value>> {
    let Some(target) = device(conn, cfg, olt)? else {
        return Ok(None);
    };
    let table = if port_type == "uplink" {
        "SELECT port_name FROM olt_uplinks WHERE olt_id = ?1 ORDER BY port_number"
    } else {
        "SELECT port_name FROM olt_pon_ports WHERE olt_id = ?1 ORDER BY port_number"
    };
    let ports: Vec<String> = rows(conn, table, [olt])?
        .iter()
        .map(|row| text(&row["port_name"]).to_string())
        .filter(|name| !name.is_empty() && name.to_lowercase().contains(search))
        .collect();
    let now = OffsetDateTime::now_utc();
    let ago = |minutes| db::timestamps(now - time::Duration::minutes(minutes)).0;
    let mut cards = Vec::new();
    if period == "live" && !ports.is_empty() {
        let key = (olt, format!("\0{port_type}"));
        let current = match cached(&key, GRID_TTL) {
            Some(found) => found,
            None => {
                let mut found = rates(&target, &ports);
                if found.values().all(|r| r.0 <= 0.0 && r.1 <= 0.0) {
                    for name in &ports {
                        if let Some(rate) = last_logged(conn, olt, port_type, name)? {
                            found.insert(name.clone(), rate);
                        }
                    }
                }
                remember(key, found.clone());
                found
            }
        };
        let since = ago(15);
        for name in &ports {
            let rate = current.get(name).copied().unwrap_or((0.0, 0.0));
            let (rx, tx) = oriented(port_type, rate);
            let (rx, tx) = (round3(rx), round3(tx));
            let Some(logged) = history(conn, olt, port_type, name, &since, false)? else {
                return Ok(None);
            };
            let Some(mut points) = bucketed(&logged, 300) else {
                return Ok(None);
            };
            points.push(json!({"t": now_iso(), "rx": rx, "tx": tx}));
            cards.push(
                json!({"port_name": name, "points": points, "current_rx": rx,
                              "current_tx": tx, "has_data": true}),
            );
        }
    } else {
        let (quarters, seconds) = match period {
            "live" => (1, 300),
            "1h" => (4, 300),
            "1d" => (96, 1800),
            "3d" => (288, 3600),
            "7d" => (672, 7200),
            "30d" => (2880, 21600),
            _ => (24, 900),
        };
        let hourly = quarters > 672;
        let since = ago(quarters * 15);
        for name in &ports {
            let Some(logged) = history(conn, olt, port_type, name, &since, hourly)? else {
                return Ok(None);
            };
            let points = if hourly {
                logged
                    .iter()
                    .map(|p| json!({"t": p.stamp, "rx": round3(p.rx), "tx": round3(p.tx)}))
                    .collect()
            } else {
                match bucketed(&logged, seconds) {
                    Some(points) => points,
                    None => return Ok(None),
                }
            };
            let (rx, tx) = match logged.last() {
                Some(p) => (json!(round3(p.rx)), json!(round3(p.tx))),
                None => (json!(0), json!(0)),
            };
            cards.push(
                json!({"port_name": name, "points": points, "current_rx": rx,
                              "current_tx": tx, "has_data": !logged.is_empty()}),
            );
        }
    }
    Ok(Some(
        json!({"success": true, "olt_name": target.name, "port_type": port_type,
                   "period": period, "cards": cards}),
    ))
}

pub async fn handle(
    cfg: &std::sync::Arc<Config>,
    request: Request,
    headers: &HeaderMap,
) -> Option<Response<Body>> {
    let secret = cfg.secret_key.clone()?;
    let path = cfg.sqlite.clone()?;
    let sess = session::verify(&secret, web::session_cookie(headers)?, web::now())?;
    let cfg = cfg.clone();
    let body = tokio::task::spawn_blocking(move || -> Sql<Option<Value>> {
        let conn = db::open(&path)?;
        if pages::reader(&conn, sess.user_id)?.is_none() {
            return Ok(None);
        }
        match request {
            Request::Grid {
                olt,
                port_type,
                period,
                search,
            } => grid(&conn, &cfg, olt, &port_type, &period, &search),
            Request::Live {
                olt,
                port_type,
                port,
            } => live(&conn, &cfg, olt, &port_type, &port),
        }
    })
    .await
    .ok()?
    .ok()??;
    Some(web::json(StatusCode::OK, &body, headers, None))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ifindex_and_wrap() {
        assert_eq!(ifindex("gpon-olt_1/1/1"), Some(285_278_465));
        assert_eq!(ifindex("xgei_1/3/1"), Some(0x1103_0001));
        assert_eq!(ifindex("mgmt"), None);
        assert_eq!(mbps(10, (1 << 32) - 10, 1.0).0, 20);
    }
}
