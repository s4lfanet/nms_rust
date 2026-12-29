//! Deteksi anomali redaman ONU (rx_anomaly.py): sinyal turun tajam dibanding
//! kebiasaan ONU itu sendiri. Alertnya tetap dikirim siklus alert Python.

use crate::db;
use rusqlite::{params, Connection, OptionalExtension, Result as Sql, TransactionBehavior};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use time::OffsetDateTime;

const MIN_SAMPLES: i64 = 50;
const MIN_BUCKETS: usize = 24;
const RECENT_N: usize = 3;
const HYSTERESIS: f64 = 0.5;
const KEEP_RESOLVED_DAYS: i64 = 90;
const METRICS: [&str; 2] = ["onu_rx", "rx"];

#[derive(Debug)]
struct Verdict {
    baseline: f64,
    mad: f64,
    threshold: f64,
    current: f64,
    delta: f64,
    anomaly: bool,
}

fn round2(v: f64) -> f64 {
    format!("{v:.2}").parse().unwrap_or(v)
}

/// sum() float Python 3.12 (Neumaier).
fn sum(values: &[f64]) -> f64 {
    let (mut total, mut lost) = (0.0_f64, 0.0_f64);
    for &v in values {
        let next = total + v;
        lost += if total.abs() >= v.abs() {
            (total - next) + v
        } else {
            (v - next) + total
        };
        total = next;
    }
    total + lost
}

fn median(mut values: Vec<f64>) -> f64 {
    values.sort_by(f64::total_cmp);
    let n = values.len();
    if n % 2 == 1 {
        values[n / 2]
    } else {
        (values[n / 2 - 1] + values[n / 2]) / 2.0
    }
}

/// buckets = (rata-rata dBm, jumlah sampel) per jam; recent = terbaru dulu.
fn evaluate(buckets: &[(f64, i64)], recent: &[f64], min_db: f64, mad_mult: f64) -> Option<Verdict> {
    if buckets.len() < MIN_BUCKETS
        || buckets.iter().map(|b| b.1).sum::<i64>() < MIN_SAMPLES
        || recent.len() < RECENT_N
    {
        return None;
    }
    let series: Vec<f64> = buckets.iter().map(|b| b.0).collect();
    let baseline = median(series.clone());
    let mad = median(series.iter().map(|v| (v - baseline).abs()).collect());
    let threshold = min_db.max(mad_mult * mad);
    let current = sum(&recent[..RECENT_N]) / RECENT_N as f64;
    let delta = baseline - current;
    Some(Verdict {
        baseline: round2(baseline),
        mad: round2(mad),
        threshold: round2(threshold),
        current: round2(current),
        delta: round2(delta),
        anomaly: delta > threshold,
    })
}

fn config(conn: &Connection, key: &str, default: f64) -> Sql<f64> {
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
        .unwrap_or(default))
}

/// Detak job supaya NMS tidak menganggap deteksi ini macet (job_health.beat).
fn beat(conn: &Connection) -> Sql<()> {
    let now = OffsetDateTime::now_utc();
    let stamp = db::timestamps(now).0;
    let (key, value) = ("job_beat_rx-anomaly", now.unix_timestamp().to_string());
    let changed = conn.execute(
        "UPDATE system_config SET value = ?2, updated_at = ?3 WHERE key = ?1",
        params![key, value, stamp],
    )?;
    if changed == 0 {
        conn.execute(
            "INSERT INTO system_config (key, value, updated_at) VALUES (?1, ?2, ?3)",
            params![key, value, stamp],
        )?;
    }
    Ok(())
}

/// Per ONU: untuk tiap metrik, jam → (rata-rata, jumlah sampel).
type Series = HashMap<i64, [BTreeMap<String, (f64, i64)>; 2]>;
type Recent = HashMap<i64, [Vec<f64>; 2]>;

fn load(conn: &Connection, now: OffsetDateTime, days: i64) -> Sql<(Series, Recent)> {
    let low = db::timestamps(now - time::Duration::days(days)).0;
    // Dua jam terakhir tidak masuk baseline.
    let high = db::timestamps(now - time::Duration::hours(2)).0;
    let mut series = Series::new();
    let mut query = conn.prepare(
        "SELECT onu_id, substr(hour, 1, 13), onu_rx_avg, rx_avg, samples FROM onu_rx_hourly
         WHERE hour >= ?1 AND hour < ?2",
    )?;
    let mut rows = query.query([&low, &high])?;
    while let Some(r) = rows.next()? {
        let entry = series.entry(r.get(0)?).or_default();
        let hour: String = r.get(1)?;
        let n = r.get::<_, Option<i64>>(4)?.filter(|n| *n != 0).unwrap_or(1);
        for (metric, column) in [(0, 2), (1, 3)] {
            if let Some(v) = r.get::<_, Option<f64>>(column)? {
                entry[metric].insert(hour.clone(), (v, n));
            }
        }
    }
    let mut query = conn.prepare(
        "SELECT onu_id, strftime('%Y-%m-%d %H', polled_at), avg(onu_rx_dbm), count(onu_rx_dbm),
                avg(rx_dbm), count(rx_dbm)
         FROM onu_rx_samples WHERE polled_at >= ?1 AND polled_at < ?2
         GROUP BY onu_id, strftime('%Y-%m-%d %H', polled_at)",
    )?;
    let mut rows = query.query([&low, &high])?;
    while let Some(r) = rows.next()? {
        let entry = series.entry(r.get(0)?).or_default();
        let Some(hour) = r.get::<_, Option<String>>(1)? else {
            continue;
        };
        // Sampel mentah menimpa agregat di jam batas.
        for (metric, column) in [(0, 2), (1, 4)] {
            let count: i64 = r.get(column + 1)?;
            if let Some(v) = r.get::<_, Option<f64>>(column)? {
                if count != 0 {
                    entry[metric].insert(hour.clone(), (v, count));
                }
            }
        }
    }
    let mut recent = Recent::new();
    let since = db::timestamps(now - time::Duration::minutes(30)).0;
    let mut query = conn.prepare(
        "SELECT onu_id, onu_rx_dbm, rx_dbm FROM onu_rx_samples WHERE polled_at >= ?1
         ORDER BY onu_id, polled_at DESC",
    )?;
    let mut rows = query.query([&since])?;
    while let Some(r) = rows.next()? {
        let entry = recent.entry(r.get(0)?).or_default();
        for (metric, column) in [(0, 1), (1, 2)] {
            if let Some(v) = r.get::<_, Option<f64>>(column)? {
                if entry[metric].len() < RECENT_N {
                    entry[metric].push(v);
                }
            }
        }
    }
    Ok((series, recent))
}

/// Buka, perbarui, atau tutup baris onu_anomaly. → (dibuka, ditutup)
pub fn detect(path: &Path) -> Sql<(usize, usize)> {
    let mut conn = db::open(path)?;
    conn.pragma_update(None, "foreign_keys", false)?;
    if config(&conn, "rx_anomaly_enabled", 1.0)? == 0.0 {
        beat(&conn)?;
        return Ok((0, 0));
    }
    let min_db = config(&conn, "rx_anomaly_min_db", 3.0)?.max(0.5);
    let mad_mult = config(&conn, "rx_anomaly_mad_mult", 3.0)?.max(1.0);
    let days = config(&conn, "rx_anomaly_baseline_days", 7.0)?.clamp(3.0, 30.0) as i64;
    let now = OffsetDateTime::now_utc();
    let stamp = db::timestamps(now).0;
    let online: Vec<(i64, i64)> = conn
        .prepare("SELECT id, olt_id FROM onus WHERE status = 'online' ORDER BY id")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Sql<_>>()?;
    let (series, recent) = load(&conn, now, days)?;

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let open: HashMap<i64, i64> = tx
        .prepare("SELECT onu_id, id FROM onu_anomaly WHERE resolved_at IS NULL ORDER BY id")?
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Sql<_>>()?;
    let (mut opened, mut resolved) = (0, 0);
    for (onu, olt) in &online {
        let (Some(rec), Some(ser)) = (recent.get(onu), series.get(onu)) else {
            continue;
        };
        let found = (0..METRICS.len()).find_map(|m| {
            let buckets: Vec<(f64, i64)> = ser[m].values().copied().collect();
            evaluate(&buckets, &rec[m], min_db, mad_mult).map(|v| (METRICS[m], v))
        });
        let Some((metric, v)) = found else {
            continue;
        };
        match open.get(onu) {
            Some(row) if v.anomaly => {
                tx.execute(
                    "UPDATE onu_anomaly SET metric = ?2, baseline = ?3, mad = ?4, current = ?5,
                     delta = ?6, updated_at = ?7 WHERE id = ?1",
                    params![row, metric, v.baseline, v.mad, v.current, v.delta, stamp],
                )?;
            }
            None if v.anomaly => {
                tx.execute(
                    "INSERT INTO onu_anomaly (onu_id, olt_id, metric, baseline, mad, current,
                     delta, detected_at, updated_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?8)",
                    params![onu, olt, metric, v.baseline, v.mad, v.current, v.delta, stamp],
                )?;
                opened += 1;
            }
            Some(row) => {
                // Membaik tapi belum pulih penuh: tetap terbuka, angkanya diperbarui.
                let healed = v.delta <= v.threshold * HYSTERESIS;
                tx.execute(
                    "UPDATE onu_anomaly SET current = ?2, delta = ?3, updated_at = ?4,
                     resolved_at = CASE WHEN ?5 THEN ?4 ELSE resolved_at END WHERE id = ?1",
                    params![row, v.current, v.delta, stamp, healed],
                )?;
                resolved += usize::from(healed);
            }
            None => {}
        }
    }
    // ONU tidak online lagi: alert LOS/offline yang berlaku.
    let present: HashSet<i64> = online.iter().map(|o| o.0).collect();
    for (onu, row) in &open {
        if !present.contains(onu) {
            tx.execute(
                "UPDATE onu_anomaly SET resolved_at = ?2 WHERE id = ?1",
                params![row, stamp],
            )?;
            resolved += 1;
        }
    }
    let expired = db::timestamps(now - time::Duration::days(KEEP_RESOLVED_DAYS)).0;
    tx.execute(
        "DELETE FROM onu_anomaly WHERE resolved_at IS NOT NULL AND resolved_at < ?1",
        [&expired],
    )?;
    beat(&tx)?;
    tx.commit()?;
    Ok((opened, resolved))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anomali_hanya_bila_turun_dari_kebiasaan() {
        let history = vec![(-20.0, 3); 30];
        let drop = evaluate(&history, &[-25.0, -25.0, -25.0], 3.0, 3.0).unwrap();
        assert!(drop.anomaly);
        assert_eq!((drop.baseline, drop.delta), (-20.0, 5.0));
        assert!(
            !evaluate(&history, &[-21.0, -21.0, -21.0], 3.0, 3.0)
                .unwrap()
                .anomaly
        );
        assert!(evaluate(&history[..10], &[-25.0; 3], 3.0, 3.0).is_none());
        assert!(evaluate(&history, &[-25.0; 2], 3.0, 3.0).is_none());
    }
}
