//! GET /api/snmp/report.pdf (snmp_report.py: collect + build_pdf). Tata letak
//! mengikuti fpdf2: A4 tegak, margin 10 mm, Helvetica.
//! Tanpa perangkat atau isian tak lazim → `None` (Python yang menjawab).

use crate::{db, report_pdf};
use rusqlite::{Connection, OptionalExtension, Result as Sql};
use std::{collections::HashMap, fmt::Write};
use time::{macros::format_description, Duration, OffsetDateTime, PrimitiveDateTime};

const K: f64 = 72.0 / 25.4;
const WIDTH: f64 = 210.0;
const HEIGHT: f64 = 297.0;
const MARGIN: f64 = 28.35 / K;
const INNER: f64 = WIDTH - 2.0 * MARGIN;
/// Batas pindah halaman otomatis (margin bawah 15 mm).
const BREAK: f64 = HEIGHT - 15.0;
const BLACK: &str = "0 0 0";
const WHITE: &str = "1 1 1";
const SLATE: &str = "0.118 0.161 0.231";
const STRIPE: &str = "0.961 0.969 0.980";
const RED: &str = "0.784 0.118 0.118";
const AMBER: &str = "0.706 0.431 0.000";
const BOLD: u8 = 1;
const REGULAR: u8 = 2;
const ITALIC: u8 = 3;

/// _txt: di luar Latin-1 menjadi '?', lalu dipotong.
fn latin(text: &str, max: usize) -> String {
    text.chars()
        .map(|c| if u32::from(c) > 255 { '?' } else { c })
        .take(max)
        .collect()
}

struct Doc {
    pages: Vec<String>,
    y: f64,
}

impl Doc {
    fn page(&mut self) {
        self.pages.push("0.57 w\n".into());
        self.y = MARGIN;
    }

    fn ensure(&mut self, height: f64) {
        if self.y + height > BREAK {
            self.page();
        }
    }

    fn put(&mut self, x: f64, height: f64, font: u8, size: f64, color: &str, text: &str) {
        if text.is_empty() {
            return;
        }
        let baseline = self.y + 0.5 * height + 0.3 * size / K;
        if let Some(page) = self.pages.last_mut() {
            let _ = writeln!(
                page,
                "BT /F{font} {size:.2} Tf {color} rg {:.2} {:.2} Td ({}) Tj ET",
                x * K,
                (HEIGHT - baseline) * K,
                report_pdf::escaped(text)
            );
        }
    }

    fn line(&mut self, height: f64, font: u8, size: f64, color: &str, text: &str) {
        self.ensure(height);
        self.put(MARGIN + MARGIN / 10.0, height, font, size, color, text);
        self.y += height;
    }

    fn heading(&mut self, text: &str) {
        self.y += 3.0;
        self.line(7.0, BOLD, 11.0, SLATE, text);
    }

    /// Satu sel berkotak; `widths` dalam pecahan lebar isi.
    #[allow(clippy::too_many_arguments)]
    fn cells(
        &mut self,
        widths: &[f64],
        cells: &[String],
        colors: &[&str],
        height: f64,
        font: u8,
        fill: &str,
    ) {
        self.ensure(height);
        let mut x = MARGIN;
        for ((width, cell), color) in widths.iter().zip(cells).zip(colors) {
            let width = width * INNER;
            if let Some(page) = self.pages.last_mut() {
                let _ = writeln!(
                    page,
                    "{fill} rg {:.2} {:.2} {:.2} {:.2} re B",
                    x * K,
                    (HEIGHT - self.y) * K,
                    width * K,
                    -height * K
                );
            }
            self.put(x + MARGIN / 10.0, height, font, 8.0, color, cell);
            x += width;
        }
        self.y += height;
    }

    fn table(&mut self, head: &[&str], widths: &[f64], rows: &[(Vec<String>, Vec<&str>)]) {
        let head: Vec<String> = head.iter().map(|h| h.to_string()).collect();
        let white = vec![WHITE; head.len()];
        self.cells(widths, &head, &white, 6.0, BOLD, SLATE);
        for (i, (row, colors)) in rows.iter().enumerate() {
            if self.y > HEIGHT - 22.0 {
                self.page();
            }
            let fill = if i % 2 == 1 { STRIPE } else { WHITE };
            let row: Vec<String> = row.iter().map(|v| latin(v, 40)).collect();
            self.cells(widths, &row, colors, 5.5, REGULAR, fill);
        }
    }

    fn footer(&mut self, text: &str) {
        self.y = HEIGHT - 15.0;
        let units: u32 = text
            .chars()
            .map(|c| {
                let at = (c as usize).wrapping_sub(32);
                u32::from(report_pdf::WIDTHS.get(at).copied().unwrap_or(556))
            })
            .sum();
        let wide = f64::from(units) * 7.0 / 1000.0 / K;
        let x = MARGIN + (INNER - wide) / 2.0;
        self.put(x, 5.0, ITALIC, 7.0, BLACK, text);
    }
}

fn parsed(text: &str) -> Option<OffsetDateTime> {
    let format = format_description!(
        "[year]-[month]-[day] [hour]:[minute]:[second][optional [.[subsecond]]]"
    );
    Some(PrimitiveDateTime::parse(text, format).ok()?.assume_utc())
}

fn downtime(
    events: &[(String, OffsetDateTime)],
    start: OffsetDateTime,
    end: OffsetDateTime,
) -> i64 {
    let mut events = events.to_vec();
    events.sort_by_key(|e| e.1);
    let seconds = |from: OffsetDateTime, to: OffsetDateTime| (to - from).as_seconds_f64().max(0.0);
    let mut total = 0.0;
    let mut down = events.first().filter(|e| e.0 == "device_up").map(|_| start);
    for (kind, at) in events {
        match down {
            None if kind == "device_down" => down = Some(at),
            Some(since) if kind == "device_up" => {
                total += seconds(since, at);
                down = None;
            }
            _ => {}
        }
    }
    if let Some(since) = down {
        total += seconds(since, end);
    }
    total as i64
}

fn duration(seconds: i64) -> String {
    if seconds < 60 {
        return format!("{seconds} dtk");
    }
    let minutes = seconds / 60;
    if minutes < 60 {
        format!("{minutes} mnt")
    } else {
        format!("{} j {} mnt", minutes / 60, minutes % 60)
    }
}

/// `days` dari query: bawaan 7, dijepit 1–31.
pub fn days(query: &str) -> Option<i64> {
    let value = form_urlencoded::parse(query.as_bytes())
        .find(|(k, _)| k == "days")
        .map(|(_, v)| v.into_owned());
    let Some(value) = value else {
        return Some(7);
    };
    let digits = value.strip_prefix('-').unwrap_or(&value);
    if digits.is_empty() || digits.len() > 6 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    value.parse::<i64>().ok().map(|d| d.clamp(1, 31))
}

struct Device {
    id: i64,
    name: String,
    host: String,
    status: String,
    downs: usize,
    down_seconds: i64,
    uptime: f64,
}

pub fn build(conn: &Connection, days: i64, now: OffsetDateTime) -> Sql<Option<Vec<u8>>> {
    let start = now - Duration::days(days);
    let since = db::timestamps(start).0;
    let mut events: HashMap<i64, Vec<(String, OffsetDateTime)>> = HashMap::new();
    let mut flaps: Vec<(i64, i64)> = Vec::new();
    let mut statement = conn.prepare(
        "SELECT device_id, COALESCE(kind, ''), created_at, port_id
         FROM snmp_events WHERE created_at >= ?1",
    )?;
    let mut found = statement.query([&since])?;
    while let Some(row) = found.next()? {
        let kind: String = row.get(1)?;
        if kind == "device_down" || kind == "device_up" {
            let Some(at) = parsed(&row.get::<_, String>(2)?) else {
                return Ok(None);
            };
            events.entry(row.get(0)?).or_default().push((kind, at));
        } else if kind == "port_down" {
            if let Some(port) = row.get::<_, Option<i64>>(3)?.filter(|p| *p != 0) {
                match flaps.iter_mut().find(|f| f.0 == port) {
                    Some(f) => f.1 += 1,
                    None => flaps.push((port, 1)),
                }
            }
        }
    }
    let span = (days * 86400) as f64;
    let mut devices = conn
        .prepare(
            "SELECT id, COALESCE(name, ''), COALESCE(host, ''), COALESCE(status, '')
             FROM snmp_devices WHERE enabled = 1 ORDER BY name",
        )?
        .query_map([], |r| {
            let status: String = r.get(3)?;
            Ok(Device {
                id: r.get(0)?,
                name: r.get(1)?,
                host: r.get(2)?,
                status: if status.is_empty() {
                    "unknown".into()
                } else {
                    status
                },
                downs: 0,
                down_seconds: 0,
                uptime: 100.0,
            })
        })?
        .collect::<Sql<Vec<_>>>()?;
    if devices.is_empty() {
        return Ok(None);
    }
    for device in &mut devices {
        let own = events.get(&device.id).map(Vec::as_slice).unwrap_or(&[]);
        device.down_seconds = downtime(own, start, now);
        device.downs = own.iter().filter(|e| e.0 == "device_down").count();
        device.uptime = (100.0 - device.down_seconds as f64 / span * 100.0).max(0.0);
    }
    let names: HashMap<i64, String> = devices.iter().map(|d| (d.id, d.name.clone())).collect();
    let named = |id: i64| names.get(&id).cloned().unwrap_or_else(|| "?".into());

    flaps.sort_by_key(|f| std::cmp::Reverse(f.1));
    let mut top = Vec::new();
    for (port, count) in flaps.into_iter().take(10) {
        let found: Option<(i64, String)> = conn
            .query_row(
                "SELECT device_id, COALESCE(name, '') FROM snmp_ports WHERE id = ?1",
                [port],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        if let Some((device, name)) = found {
            top.push((named(device), name, count));
        }
    }
    let mut busy: Vec<(f64, String, String)> = conn
        .prepare(
            "SELECT device_id, COALESCE(name, ''), speed_mbps,
                    MAX(COALESCE(in_bps, 0), COALESCE(out_bps, 0))
             FROM snmp_ports WHERE watched = 1 AND ignored = 0 AND deleted = 0
               AND oper_status = 'up' AND COALESCE(speed_mbps, 0) != 0",
        )?
        .query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, f64>(2)?,
                r.get::<_, f64>(3)?,
            ))
        })?
        .collect::<Sql<Vec<_>>>()?
        .into_iter()
        .filter_map(|(device, name, speed, rate)| {
            Some((
                rate / (speed * 1e6) * 100.0,
                names.get(&device)?.clone(),
                name,
            ))
        })
        .collect();
    busy.sort_by(|a, b| {
        b.0.total_cmp(&a.0)
            .then_with(|| (&b.1, &b.2).cmp(&(&a.1, &a.2)))
    });
    busy.truncate(10);
    let rules: Vec<(String, String, String)> = conn
        .prepare(
            "SELECT device_id, COALESCE(NULLIF(name, ''), metric, ''), status
             FROM snmp_sensor_rules WHERE enabled = 1 AND status IN ('warning', 'down')",
        )?
        .query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
            ))
        })?
        .collect::<Sql<Vec<_>>>()?
        .into_iter()
        .filter_map(|(device, name, status)| Some((names.get(&device)?.clone(), name, status)))
        .collect();
    let maintenance: i64 = conn.query_row(
        "SELECT COUNT(*) FROM snmp_maintenance WHERE end_time >= ?1 AND start_time <= ?2",
        [&since, &db::timestamps(now).0],
        |r| r.get(0),
    )?;
    let brand: Option<Option<String>> = conn
        .query_row(
            "SELECT value FROM system_config WHERE key = 'nms_name' LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()?;
    let brand = latin(
        &brand
            .flatten()
            .filter(|b| !b.is_empty())
            .unwrap_or_else(|| "Salfanet NMS".into()),
        60,
    );
    // Karakter kendali tidak bisa ditiru persis.
    let control = |t: &str| t.chars().any(|c| c.is_control());
    if control(&brand)
        || devices.iter().any(|d| control(&d.name) || control(&d.host))
        || top.iter().any(|t| control(&t.1))
        || busy.iter().any(|t| control(&t.2))
        || rules.iter().any(|t| control(&t.1))
    {
        return Ok(None);
    }

    let mut doc = Doc {
        pages: Vec::new(),
        y: 0.0,
    };
    doc.page();
    doc.line(9.0, BOLD, 16.0, BLACK, &brand);
    let title = format!("Laporan Pemantauan SNMP - {days} hari");
    doc.line(6.0, REGULAR, 11.0, BLACK, &title);
    let stamp = |t: OffsetDateTime| {
        format!(
            "{:02}-{:02}-{} {:02}:{:02}",
            t.day(),
            u8::from(t.month()),
            t.year(),
            t.hour(),
            t.minute()
        )
    };
    let (from, to) = (stamp(start), stamp(now));
    let period = format!("Periode {from} s/d {to} (UTC)");
    doc.line(5.0, ITALIC, 8.0, BLACK, &period);

    let up = devices.iter().filter(|d| d.status == "up").count();
    let average = devices.iter().map(|d| d.uptime).sum::<f64>() / devices.len() as f64;
    doc.heading("Ringkasan");
    for text in [
        format!(
            "Perangkat dipantau: {}  (naik: {up}, turun/lainnya: {})",
            devices.len(),
            devices.len() - up
        ),
        format!("Rata-rata ketersediaan: {average:.2}%"),
        format!("Sensor kustom bermasalah: {}", rules.len()),
        format!("Jendela pemeliharaan di periode ini: {maintenance}"),
    ] {
        doc.line(5.5, REGULAR, 10.0, SLATE, &text);
    }

    doc.heading("Ketersediaan per perangkat");
    devices.sort_by(|a, b| a.uptime.total_cmp(&b.uptime));
    let rows: Vec<(Vec<String>, Vec<&str>)> = devices
        .iter()
        .map(|d| {
            let total = if d.down_seconds != 0 {
                duration(d.down_seconds)
            } else {
                "-".into()
            };
            let mut colors = vec![BLACK; 6];
            if d.status != "up" {
                colors[2] = RED;
            }
            if d.uptime < 99.0 {
                colors[3] = RED;
            }
            (
                vec![
                    d.name.clone(),
                    d.host.clone(),
                    d.status.clone(),
                    format!("{:.2}%", d.uptime),
                    d.downs.to_string(),
                    total,
                ],
                colors,
            )
        })
        .collect();
    doc.table(
        &[
            "Perangkat",
            "Alamat",
            "Status",
            "Uptime",
            "Turun",
            "Total turun",
        ],
        &[0.28, 0.2, 0.12, 0.12, 0.1, 0.18],
        &rows,
    );
    if !rules.is_empty() {
        doc.heading("Sensor kustom bermasalah saat ini");
        let rows: Vec<_> = rules
            .iter()
            .map(|(device, name, status)| {
                let color = if status == "down" { RED } else { AMBER };
                (
                    vec![device.clone(), name.clone(), status.to_uppercase()],
                    vec![BLACK, BLACK, color],
                )
            })
            .collect();
        doc.table(
            &["Perangkat", "Sensor", "Status"],
            &[0.35, 0.45, 0.2],
            &rows,
        );
    }
    if !top.is_empty() {
        doc.heading("Port paling sering naik-turun");
        let rows: Vec<_> = top
            .iter()
            .map(|(device, port, count)| {
                (
                    vec![device.clone(), port.clone(), format!("{count}x")],
                    vec![BLACK; 3],
                )
            })
            .collect();
        doc.table(&["Perangkat", "Port", "Kejadian"], &[0.4, 0.4, 0.2], &rows);
    }
    if !busy.is_empty() {
        doc.heading("Port dipantau paling padat (saat ini)");
        let rows: Vec<_> = busy
            .iter()
            .map(|(load, device, port)| {
                (
                    vec![device.clone(), port.clone(), format!("{load:.0}%")],
                    vec![BLACK; 3],
                )
            })
            .collect();
        doc.table(&["Perangkat", "Port", "Utilisasi"], &[0.4, 0.4, 0.2], &rows);
    }
    doc.footer(&format!("Dibuat otomatis oleh {brand}"));
    Ok(Some(
        report_pdf::assemble(&doc.pages, WIDTH, HEIGHT).into_bytes(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn days_and_durations() {
        assert_eq!(days(""), Some(7));
        assert_eq!(days("days=90"), Some(31));
        assert_eq!(days("days=x"), None);
        assert_eq!(duration(5715), "1 j 35 mnt");
    }
}
