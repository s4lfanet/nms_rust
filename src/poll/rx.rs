//! Perapian riwayat redaman (rx_history.py): rangkum sampel lama jadi per jam,
//! hapus sampel dan rangkuman yang lewat masa simpan.

use crate::db;
use rusqlite::{params, Connection, OptionalExtension, Result as Sql, TransactionBehavior};
use std::path::Path;
use time::OffsetDateTime;

/// _cfg_int tanpa batas; nilai yang tidak masuk akal memakai bawaan.
fn config(conn: &Connection, key: &str, default: i64) -> Sql<i64> {
    let value: Option<String> = conn
        .query_row(
            "SELECT value FROM system_config WHERE key = ?1",
            [key],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    Ok(value
        .and_then(|v| v.trim().parse::<i64>().ok())
        .filter(|v| (0..=100_000).contains(v))
        .unwrap_or(default))
}

/// round(x, 3) Python.
fn round3(value: Option<f64>) -> Option<f64> {
    value.map(|v| format!("{v:.3}").parse().unwrap_or(v))
}

struct Hour {
    rx: [Option<f64>; 3],
    tx: Option<f64>,
    onu_rx: Option<f64>,
    samples: i64,
}

/// → (baris per jam yang ditulis, rangkuman lama yang dihapus)
pub fn maintain(path: &Path) -> Sql<(usize, usize)> {
    let mut conn = db::open(path)?;
    // Seperti Python: sampel milik ONU yang sudah dihapus tidak boleh menggagalkan perapian.
    conn.pragma_update(None, "foreign_keys", false)?;
    let keep_hours = config(&conn, "rx_sample_retention_hours", 48)?;
    let keep_days = config(&conn, "rx_hourly_retention_days", 90)?;
    let now = OffsetDateTime::now_utc();
    // Hanya jam yang sudah seluruhnya lewat batas simpan.
    let old = db::timestamps(now - time::Duration::hours(keep_hours)).0;
    let cutoff = format!("{}:00:00.000000", &old[..13]);

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let pairs: Vec<(i64, i64, Option<String>)> = tx
        .prepare(
            "SELECT DISTINCT onu_id, olt_id, strftime('%Y-%m-%d %H:00:00', polled_at)
             FROM onu_rx_samples WHERE polled_at < ?1",
        )?
        .query_map([&cutoff], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<Sql<_>>()?;
    let mut written = 0;
    for (onu, olt, hour) in &pairs {
        let Some(hour) = hour else { continue };
        let start = format!("{hour}.000000");
        let found = tx.query_row(
            "SELECT min(rx_dbm), avg(rx_dbm), max(rx_dbm), avg(tx_dbm), avg(onu_rx_dbm), count(id)
             FROM onu_rx_samples
             WHERE onu_id = ?1 AND polled_at >= ?2
               AND polled_at < strftime('%Y-%m-%d %H:%M:%S', ?3, '+1 hour') || '.000000'",
            params![onu, start, hour],
            |r| {
                Ok(Hour {
                    rx: [r.get(0)?, r.get(1)?, r.get(2)?],
                    tx: r.get(3)?,
                    onu_rx: r.get(4)?,
                    samples: r.get(5)?,
                })
            },
        )?;
        if found.samples == 0 {
            continue;
        }
        let [low, average, high] = found.rx.map(round3);
        let values = params![
            onu,
            start,
            low,
            average,
            high,
            round3(found.tx),
            round3(found.onu_rx),
            found.samples,
        ];
        let changed = tx.execute(
            "UPDATE onu_rx_hourly SET rx_min = ?3, rx_avg = ?4, rx_max = ?5, tx_avg = ?6,
             onu_rx_avg = ?7, samples = ?8 WHERE onu_id = ?1 AND hour = ?2",
            values,
        )?;
        if changed == 0 {
            tx.execute(
                "INSERT INTO onu_rx_hourly
                 (onu_id, hour, rx_min, rx_avg, rx_max, tx_avg, onu_rx_avg, samples, olt_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    onu,
                    start,
                    low,
                    average,
                    high,
                    round3(found.tx),
                    round3(found.onu_rx),
                    found.samples,
                    olt
                ],
            )?;
        }
        written += 1;
    }
    tx.execute("DELETE FROM onu_rx_samples WHERE polled_at < ?1", [&cutoff])?;
    let expired = db::timestamps(now - time::Duration::days(keep_days)).0;
    let pruned = tx.execute("DELETE FROM onu_rx_hourly WHERE hour < ?1", [&expired])?;
    tx.commit()?;
    Ok((written, pruned))
}
