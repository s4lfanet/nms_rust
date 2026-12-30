//! Laporan SNMP bulanan, billing 95th percentile, dan grafik (routes_snmp.py).
//! Isian yang akan ditolak Python → `None` (Python yang menjawab).

use crate::{db, ftth::export::Csv};
use rusqlite::{params, Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use time::{macros::format_description, Date, Duration, Month, OffsetDateTime, PrimitiveDateTime};

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind {
    Report,
    Billing,
    Graph,
}

pub struct Output {
    pub kind: &'static str,
    pub disposition: String,
    pub body: Vec<u8>,
}

fn query_map(query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for (key, value) in form_urlencoded::parse(query.as_bytes()) {
        map.entry(key.into_owned())
            .or_insert_with(|| value.into_owned());
    }
    map
}

fn int(q: &HashMap<String, String>, key: &str) -> Option<i64> {
    q.get(key).and_then(|v| v.trim().parse().ok())
}

fn iso(t: OffsetDateTime) -> String {
    format!("{}+00:00", db::timestamps(t).1)
}

fn stored(t: OffsetDateTime) -> String {
    db::timestamps(t).0
}

fn parse(text: &str) -> Option<OffsetDateTime> {
    let format = format_description!("[year]-[month]-[day] [hour]:[minute]:[second].[subsecond]");
    Some(PrimitiveDateTime::parse(text, format).ok()?.assume_utc())
}

fn round(value: f64, places: usize) -> f64 {
    format!("{value:.places$}").parse().unwrap_or(value)
}

fn p95(values: &[f64]) -> Option<f64> {
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let index = (0.95 * sorted.len() as f64).round_ties_even() as i64 - 1;
    sorted.get(index.max(0) as usize).copied()
}

fn peak(values: impl Iterator<Item = f64>) -> Option<f64> {
    values.reduce(f64::max)
}

/// 'YYYY-MM' + offset zona waktu (menit) → (awal, akhir) UTC.
fn bounds(month: &str, offset: i64) -> Option<(OffsetDateTime, OffsetDateTime)> {
    let (year, number) = month.split_once('-')?;
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    if year.len() != 4 || !(1..=2).contains(&number.len()) || !digits(year) || !digits(number) {
        return None;
    }
    let year: i32 = year.parse().ok().filter(|y| (1900..9999).contains(y))?;
    let number: u8 = number.parse().ok()?;
    let first = |year, month: u8| {
        let date = Date::from_calendar_date(year, Month::try_from(month).ok()?, 1).ok()?;
        Some(date.midnight().assume_utc() - Duration::minutes(offset))
    };
    let end = if number == 12 {
        first(year + 1, 1)?
    } else {
        first(year, number + 1)?
    };
    Some((first(year, number)?, end))
}

#[derive(Default)]
struct Series {
    count: i64,
    total: f64,
    averages: Vec<f64>,
    peaks: Vec<f64>,
}

fn summary(series: Option<&Series>) -> Value {
    let empty = Series::default();
    let s = series.unwrap_or(&empty);
    let volume: f64 = s.averages.iter().map(|a| a * 3600.0 / 8.0).sum();
    json!({
        "avg_bps": (!s.averages.is_empty()).then(|| round(s.total / s.count as f64, 1)),
        "max_bps": peak(s.peaks.iter().copied()),
        "p95_bps": p95(&s.averages),
        "volume_bytes": volume.round_ties_even() as i64,
    })
}

struct Port {
    id: i64,
    device: i64,
    name: String,
    alias: String,
    speed: Option<i64>,
    watched: bool,
    customer: String,
    commit: Option<f64>,
    rate: Option<f64>,
}

/// (persen terjangkau, menit mati) dari event device_down/device_up.
fn availability(
    conn: &Connection,
    device: i64,
    start: OffsetDateTime,
    end: OffsetDateTime,
    now: OffsetDateTime,
) -> Sql<Option<(f64, i64)>> {
    let stop = end.min(now);
    if stop <= start {
        return Ok(None);
    }
    let kinds = "device_id = ?1 AND kind IN ('device_down', 'device_up')";
    let last: Option<String> = conn
        .query_row(
            &format!(
                "SELECT kind FROM snmp_events WHERE {kinds} AND created_at < ?2
                 ORDER BY created_at DESC LIMIT 1"
            ),
            params![device, stored(start)],
            |r| r.get(0),
        )
        .optional()?;
    let mut down = (last.as_deref() == Some("device_down")).then_some(start);
    let mut total = 0.0;
    let mut statement = conn.prepare(&format!(
        "SELECT kind, created_at FROM snmp_events
         WHERE {kinds} AND created_at >= ?2 AND created_at < ?3 ORDER BY created_at"
    ))?;
    let mut rows = statement.query(params![device, stored(start), stored(stop)])?;
    while let Some(row) = rows.next()? {
        let kind: String = row.get(0)?;
        let Some(at) = parse(&row.get::<_, String>(1)?) else {
            continue;
        };
        match (kind.as_str(), down) {
            ("device_down", None) => down = Some(at),
            ("device_up", Some(since)) => {
                total += (at - since).as_seconds_f64();
                down = None;
            }
            _ => {}
        }
    }
    if let Some(since) = down {
        total += (stop - since).as_seconds_f64();
    }
    let percent = (100.0 - total / (stop - start).as_seconds_f64() * 100.0).max(0.0);
    Ok(Some((
        round(percent, 3),
        (total / 60.0).round_ties_even() as i64,
    )))
}

struct Built {
    ports: Vec<Map<String, Value>>,
    devices: Vec<Map<String, Value>>,
    start: OffsetDateTime,
    end: OffsetDateTime,
}

fn build(
    conn: &Connection,
    month: &str,
    offset: i64,
    device: Option<i64>,
    scope: &str,
) -> Sql<Option<Built>> {
    let Some((start, end)) = bounds(month, offset) else {
        return Ok(None);
    };
    let now = OffsetDateTime::now_utc();
    let device = device.filter(|d| *d != 0);
    let filter = match scope {
        "watched" => "AND watched = 1",
        "billing" => "AND ((customer IS NOT NULL AND customer != '') OR commit_mbps IS NOT NULL)",
        _ => "",
    };
    let ports: Vec<Port> = conn
        .prepare(&format!(
            "SELECT id, device_id, name, alias, speed_mbps, watched, customer, commit_mbps,
                    overage_rate
             FROM snmp_ports WHERE deleted = 0 AND ignored = 0
                  AND (?1 IS NULL OR device_id = ?1) {filter}"
        ))?
        .query_map([device], |r| {
            Ok(Port {
                id: r.get(0)?,
                device: r.get(1)?,
                name: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                alias: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                speed: r.get(4)?,
                watched: r.get::<_, Option<bool>>(5)?.unwrap_or(false),
                customer: r.get::<_, Option<String>>(6)?.unwrap_or_default(),
                commit: r.get(7)?,
                rate: r.get(8)?,
            })
        })?
        .collect::<Sql<_>>()?;
    let devices: Vec<(i64, String, String)> = conn
        .prepare("SELECT id, name, host FROM snmp_devices ORDER BY name")?
        .query_map([], |r| {
            Ok((
                r.get(0)?,
                r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                r.get::<_, Option<String>>(2)?.unwrap_or_default(),
            ))
        })?
        .collect::<Sql<_>>()?;
    let elapsed = if now > start {
        ((end.min(now) - start).whole_seconds() / 3600).max(1)
    } else {
        0
    };

    let mut hourly = conn.prepare(
        "SELECT metric, total, count, vmax FROM snmp_samples_hourly
         WHERE port_id = ?1 AND metric IN ('in', 'out') AND hour >= ?2 AND hour < ?3",
    )?;
    let mut list = Vec::new();
    for port in &ports {
        let Some(owner) = devices.iter().find(|d| d.0 == port.device) else {
            continue;
        };
        let mut series: HashMap<String, Series> = HashMap::new();
        let mut rows = hourly.query(params![port.id, stored(start), stored(end)])?;
        while let Some(row) = rows.next()? {
            let count: i64 = row.get::<_, Option<i64>>(2)?.unwrap_or(0);
            if count == 0 {
                continue;
            }
            let total: f64 = row.get::<_, Option<f64>>(1)?.unwrap_or(0.0);
            let s = series.entry(row.get(0)?).or_default();
            s.count += count;
            s.total += total;
            s.averages.push(total / count as f64);
            s.peaks.extend(row.get::<_, Option<f64>>(3)?);
        }
        let hours = series.values().map(|s| s.averages.len()).max().unwrap_or(0);
        let inbound = summary(series.get("in"));
        let outbound = summary(series.get("out"));
        let largest = |key: &str| {
            [&inbound, &outbound]
                .iter()
                .map(|s| s[key].as_f64().unwrap_or(0.0))
                .fold(0.0, f64::max)
        };
        let (top, ninety) = (largest("max_bps"), largest("p95_bps"));
        let capacity = port.speed.unwrap_or(0) as f64 * 1e6;
        let usage = |v: f64| (capacity != 0.0 && v != 0.0).then(|| round(v / capacity * 100.0, 1));
        let billed = round(ninety / 1e6, 2);
        let over = port.commit.map(|c| (billed - c).max(0.0));
        if scope != "billing" && scope != "watched" && hours == 0 {
            continue;
        }
        let coverage = if elapsed != 0 {
            json!(round(hours as f64 / elapsed as f64 * 100.0, 1))
        } else {
            json!(0)
        };
        let cost = over
            .zip(port.rate.filter(|r| *r != 0.0))
            .map(|(o, r)| (o * r).round_ties_even() as i64);
        let value = json!({
            "port_id": port.id, "device_id": owner.0, "device_name": owner.1, "port": port.name,
            "alias": port.alias, "speed_mbps": port.speed, "watched": port.watched,
            "in": inbound, "out": outbound,
            "peak_util_pct": usage(top), "p95_util_pct": usage(ninety), "coverage_pct": coverage,
            "customer": port.customer, "commit_mbps": port.commit, "overage_rate": port.rate,
            "billing_p95_mbps": billed, "overage_mbps": over.map(|o| round(o, 2)),
            "overage_cost": cost,
        });
        if let Value::Object(map) = value {
            list.push(map);
        }
    }
    list.sort_by(|a, b| {
        let key = |r: &Map<String, Value>| {
            (
                r["device_name"].as_str().unwrap_or_default().to_string(),
                r["port"].as_str().unwrap_or_default().to_string(),
            )
        };
        key(a).cmp(&key(b))
    });

    let mut health = conn.prepare(
        "SELECT metric, total, count, vmax FROM snmp_samples_hourly
         WHERE device_id = ?1 AND port_id IS NULL AND hour >= ?2 AND hour < ?3
               AND (metric = 'cpu:cpu' OR metric LIKE 'temperature:%')",
    )?;
    let mut rows_out = Vec::new();
    for (id, name, host) in &devices {
        if device.is_some_and(|d| d != *id) {
            continue;
        }
        let up = availability(conn, *id, start, end, now)?;
        let (mut total, mut count) = (0.0, 0i64);
        let (mut cpu, mut heat) = (Vec::new(), Vec::new());
        let mut rows = health.query(params![id, stored(start), stored(end)])?;
        while let Some(row) = rows.next()? {
            let top: Option<f64> = row.get(3)?;
            if row.get::<_, String>(0)? == "cpu:cpu" {
                total += row.get::<_, Option<f64>>(1)?.unwrap_or(0.0);
                count += row.get::<_, Option<i64>>(2)?.unwrap_or(0);
                cpu.extend(top);
            } else {
                heat.extend(top);
            }
        }
        let value = json!({
            "device_id": id, "device_name": name, "host": host,
            "availability_pct": up.map(|u| u.0), "downtime_min": up.map(|u| u.1),
            "cpu_avg": (count != 0).then(|| round(total / count as f64, 1)),
            "cpu_max": peak(cpu.into_iter()), "temp_max": peak(heat.into_iter()),
        });
        if let Value::Object(map) = value {
            rows_out.push(map);
        }
    }
    Ok(Some(Built {
        ports: list,
        devices: rows_out,
        start,
        end,
    }))
}

fn cells(row: &Map<String, Value>, keys: &[&str]) -> Vec<Value> {
    keys.iter().map(|k| row[*k].clone()).collect()
}

fn gigabytes(row: &Map<String, Value>, side: &str) -> Value {
    json!(round(
        row[side]["volume_bytes"].as_f64().unwrap_or(0.0) / 1e9,
        2
    ))
}

fn words(list: &[&str]) -> Vec<Value> {
    list.iter().map(|w| json!(w)).collect()
}

fn report_csv(month: &str, built: &Built) -> Option<String> {
    let mut csv = Csv("\u{feff}".into());
    csv.line(&words(&["Laporan SNMP", month]))?;
    csv.line(&[])?;
    csv.line(&words(&["PERANGKAT"]))?;
    csv.line(&words(&[
        "Perangkat",
        "Host",
        "Ketersediaan %",
        "Downtime (menit)",
        "CPU rata-rata %",
        "CPU maks %",
        "Suhu maks °C",
    ]))?;
    for d in &built.devices {
        csv.line(&cells(
            d,
            &[
                "device_name",
                "host",
                "availability_pct",
                "downtime_min",
                "cpu_avg",
                "cpu_max",
                "temp_max",
            ],
        ))?;
    }
    csv.line(&[])?;
    csv.line(&words(&["PORT"]))?;
    csv.line(&words(&[
        "Perangkat",
        "Port",
        "Keterangan",
        "Kecepatan (Mbps)",
        "Masuk rata-rata (Mbps)",
        "Masuk 95% (Mbps)",
        "Masuk puncak (Mbps)",
        "Volume masuk (GB)",
        "Keluar rata-rata (Mbps)",
        "Keluar 95% (Mbps)",
        "Keluar puncak (Mbps)",
        "Volume keluar (GB)",
        "Utilisasi 95% (%)",
        "Utilisasi puncak (%)",
        "Cakupan data (%)",
    ]))?;
    for r in &built.ports {
        let mut line = cells(r, &["device_name", "port", "alias"]);
        line.push(match r["speed_mbps"].as_i64() {
            Some(n) if n != 0 => json!(n),
            _ => Value::Null,
        });
        for side in ["in", "out"] {
            for key in ["avg_bps", "p95_bps", "max_bps"] {
                line.push(json!(r[side][key].as_f64().map(|v| round(v / 1e6, 2))));
            }
            line.push(gigabytes(r, side));
        }
        line.extend(cells(r, &["p95_util_pct", "peak_util_pct", "coverage_pct"]));
        csv.line(&line)?;
    }
    Some(csv.0)
}

fn billing_csv(month: &str, ports: &[Map<String, Value>]) -> Option<String> {
    let mut csv = Csv("\u{feff}".into());
    csv.line(&words(&["Billing port (burstable 95%)", month]))?;
    csv.line(&words(&[
        "Pelanggan",
        "Perangkat",
        "Port",
        "Keterangan",
        "Komitmen (Mbps)",
        "Pemakaian 95% (Mbps)",
        "Kelebihan (Mbps)",
        "Tarif kelebihan /Mbps",
        "Biaya kelebihan",
        "Volume masuk (GB)",
        "Volume keluar (GB)",
        "Cakupan data (%)",
    ]))?;
    let mut total = 0;
    for r in ports {
        total += r["overage_cost"].as_i64().unwrap_or(0);
        let mut line = cells(
            r,
            &[
                "customer",
                "device_name",
                "port",
                "alias",
                "commit_mbps",
                "billing_p95_mbps",
                "overage_mbps",
                "overage_rate",
                "overage_cost",
            ],
        );
        line.push(gigabytes(r, "in"));
        line.push(gigabytes(r, "out"));
        line.push(r["coverage_pct"].clone());
        csv.line(&line)?;
    }
    csv.line(&[])?;
    csv.line(&[json!("Total biaya kelebihan"), json!(total)])?;
    Some(csv.0)
}

fn json_output(value: Value) -> Output {
    Output {
        kind: "application/json",
        disposition: String::new(),
        body: value.to_string().into_bytes(),
    }
}

fn csv_output(name: String, body: String) -> Output {
    Output {
        kind: "text/csv; charset=utf-8",
        disposition: format!("attachment; filename={name}"),
        body: body.into_bytes(),
    }
}

fn monthly(conn: &Connection, billing: bool, q: &HashMap<String, String>) -> Sql<Option<Output>> {
    let now = OffsetDateTime::now_utc();
    let month = match q.get("month").filter(|m| !m.is_empty()) {
        Some(month) => month.clone(),
        None => format!("{:04}-{:02}", now.year(), u8::from(now.month())),
    };
    let offset = int(q, "tz").unwrap_or(0).clamp(-720, 840);
    let scope = match q.get("scope").map(String::as_str) {
        _ if billing => "billing",
        Some("all") => "all",
        Some("billing") => "billing",
        _ => "watched",
    };
    let Some(mut built) = build(conn, &month, offset, int(q, "device_id"), scope)? else {
        return Ok(None);
    };
    let as_csv = q.get("format").map(String::as_str) == Some("csv");
    if !billing {
        if as_csv {
            let name = format!("laporan-snmp-{month}.csv");
            return Ok(report_csv(&month, &built).map(|body| csv_output(name, body)));
        }
        return Ok(Some(json_output(json!({
            "success": true, "month": month, "start": iso(built.start), "end": iso(built.end),
            "ports": built.ports, "devices": built.devices,
        }))));
    }
    let customer = q.get("customer").map_or("", |c| c.trim());
    if !customer.is_empty() {
        built.ports.retain(|r| r["customer"] == customer);
    }
    if as_csv {
        let safe: String = customer
            .chars()
            .map(|c| {
                if c.is_alphanumeric() || "-_".contains(c) {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let safe = if safe.is_empty() {
            "semua".into()
        } else {
            safe
        };
        let name = format!("billing-{safe}-{month}.csv");
        return Ok(billing_csv(&month, &built.ports).map(|body| csv_output(name, body)));
    }
    let customers: BTreeSet<&str> = built
        .ports
        .iter()
        .filter_map(|r| r["customer"].as_str().filter(|c| !c.is_empty()))
        .collect();
    Ok(Some(json_output(json!({
        "success": true, "month": month, "start": iso(built.start), "end": iso(built.end),
        "customers": customers, "ports": built.ports,
    }))))
}

/// Titik grafik: (waktu, rata-rata, maksimum).
type Point = (OffsetDateTime, f64, Option<f64>);

fn graph(conn: &Connection, q: &HashMap<String, String>) -> Sql<Option<Output>> {
    let device = int(q, "device_id").filter(|d| *d != 0);
    let port = int(q, "port_id").filter(|p| *p != 0);
    let range = q.get("range").map_or("24h", String::as_str);
    let metrics: Vec<&str> = q
        .get("metrics")
        .map_or("", String::as_str)
        .split(',')
        .filter(|m| !m.is_empty())
        .take(12)
        .collect();
    let (duration, bucket) = match range {
        "6h" => (Duration::hours(6), 0),
        "24h" => (Duration::hours(24), 0),
        "7d" => (Duration::days(7), 3600),
        "30d" => (Duration::days(30), 3600 * 3),
        "1y" => (Duration::days(365), 86400),
        _ => return Ok(None),
    };
    let Some(device) = device.filter(|_| !metrics.is_empty()) else {
        return Ok(None);
    };
    if let Some(port) = port {
        let found = conn
            .query_row(
                "SELECT 1 FROM snmp_ports WHERE id = ?1 AND device_id = ?2",
                [port, device],
                |_| Ok(()),
            )
            .optional()?;
        if found.is_none() {
            return Ok(None);
        }
    }
    let previous = q.get("compare").map(String::as_str) == Some("1") && range != "1y";
    let shift = if previous { duration } else { Duration::ZERO };
    let end = OffsetDateTime::now_utc() - shift;
    let start = end - duration;
    let mut series = Map::new();
    let mut stats = Map::new();
    for metric in metrics {
        let mut points: Vec<Point> = Vec::new();
        let mut values = Vec::new();
        let mut tops = Vec::new();
        let filter = "device_id = ?1 AND metric = ?2 AND port_id IS ?3";
        if bucket == 0 {
            let mut statement = conn.prepare(&format!(
                "SELECT ts, value FROM snmp_samples
                 WHERE {filter} AND ts >= ?4 AND ts < ?5 ORDER BY ts"
            ))?;
            let mut rows =
                statement.query(params![device, metric, port, stored(start), stored(end)])?;
            while let Some(row) = rows.next()? {
                let (Some(at), Some(value)) = (
                    parse(&row.get::<_, String>(0)?),
                    row.get::<_, Option<f64>>(1)?,
                ) else {
                    return Ok(None);
                };
                points.push((at, value, Some(value)));
                values.push(value);
                tops.push(value);
            }
        } else {
            // Python mengartikan jam naif sebagai waktu lokal server saat membagi ember.
            let mut statement = conn.prepare(&format!(
                "SELECT hour, total, count, vmax,
                        CAST(strftime('%s', hour, 'utc') AS INTEGER)
                 FROM snmp_samples_hourly
                 WHERE {filter} AND hour >= ?4 AND hour < ?5 ORDER BY hour"
            ))?;
            let mut rows =
                statement.query(params![device, metric, port, stored(start), stored(end)])?;
            let mut buckets: BTreeMap<i64, (OffsetDateTime, f64, i64, Option<f64>)> =
                BTreeMap::new();
            while let Some(row) = rows.next()? {
                let top: Option<f64> = row.get(3)?;
                tops.extend(top);
                let count: i64 = row.get::<_, Option<i64>>(2)?.unwrap_or(0);
                if count == 0 {
                    continue;
                }
                let total: f64 = row.get::<_, Option<f64>>(1)?.unwrap_or(0.0);
                let Some(at) = parse(&row.get::<_, String>(0)?) else {
                    return Ok(None);
                };
                values.push(total / count as f64);
                let key = row.get::<_, i64>(4)?.div_euclid(bucket);
                let entry = buckets.entry(key).or_insert((at, 0.0, 0, None));
                entry.1 += total;
                entry.2 += count;
                entry.3 = match entry.3 {
                    None => top,
                    Some(m) => Some(m.max(top.unwrap_or(0.0))),
                };
            }
            points = buckets
                .into_values()
                .map(|(at, total, count, top)| (at, total / count as f64, top))
                .collect();
        }
        stats.insert(
            metric.into(),
            json!({
                "current": points.last().map(|p| p.1),
                "avg": (!values.is_empty())
                    .then(|| values.iter().sum::<f64>() / values.len() as f64),
                "max": peak(tops.into_iter()),
                "p95": p95(&values),
                "samples": values.len(),
            }),
        );
        let points: Vec<Value> = points
            .iter()
            .map(|(at, avg, top)| json!({"t": iso(*at + shift), "avg": avg, "max": top}))
            .collect();
        series.insert(metric.into(), json!(points));
    }
    Ok(Some(json_output(json!({
        "success": true, "series": series, "stats": stats,
        "source": if bucket == 0 { "raw" } else { "hourly" }, "range": range,
    }))))
}

pub fn run(conn: &Connection, kind: Kind, query: &str) -> Sql<Option<Output>> {
    let q = query_map(query);
    match kind {
        Kind::Graph => graph(conn, &q),
        Kind::Report => monthly(conn, false, &q),
        Kind::Billing => monthly(conn, true, &q),
    }
}
