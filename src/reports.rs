//! Laporan CSV dan PDF (routes_reports.py).

use crate::{ftth::export::Csv, olt::rows, report_pdf};
use rusqlite::{
    params_from_iter, types::Value as Cell, Connection, OptionalExtension, Result as Sql,
};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use time::{Duration, OffsetDateTime};

type Row = Map<String, Value>;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind {
    Inventory,
    PoorRx,
    LongOffline,
    Alarms,
    OltSla,
}

#[derive(Clone, PartialEq, Debug)]
pub struct Report {
    kind: Kind,
    pdf: bool,
    olt: Option<i64>,
    days: Option<i64>,
    threshold: f64,
}

impl Report {
    pub fn file(&self) -> &'static str {
        let (csv, pdf) = match self.kind {
            Kind::Inventory => ("inventory.csv", "inventory.pdf"),
            Kind::PoorRx => ("poor_rx.csv", "poor_rx.pdf"),
            Kind::LongOffline => ("long_offline.csv", "long_offline.pdf"),
            Kind::Alarms => ("alarms.csv", "alarms.pdf"),
            Kind::OltSla => ("olt_sla.csv", "olt_sla.pdf"),
        };
        if self.pdf {
            pdf
        } else {
            csv
        }
    }

    pub fn is_pdf(&self) -> bool {
        self.pdf
    }

    /// Judul dan keterangan di atas tabel PDF.
    fn captions(&self, total: usize, olts: usize) -> (String, String) {
        match self.kind {
            Kind::Inventory => {
                let olt = self.olt.map_or_else(|| "Semua".into(), |id| id.to_string());
                (
                    "Laporan Inventaris ONU".into(),
                    format!("OLT: {olt} | Total: {total}"),
                )
            }
            Kind::PoorRx => {
                let limit = self.threshold;
                (
                    format!("Laporan RX Power Buruk (< {limit:?} dBm)"),
                    format!("Threshold: {limit:?} dBm | Total: {total}"),
                )
            }
            Kind::LongOffline => {
                let days = self.days.unwrap_or(7);
                (
                    format!("Laporan ONU Offline Lama (>= {days} hari)"),
                    format!("Periode: {days} hari | Total: {total}"),
                )
            }
            Kind::Alarms => {
                let days = self.days.unwrap_or(30);
                (
                    format!("Ringkasan Alarm ({days} hari terakhir)"),
                    format!("Periode: {days} hari | Total: {total}"),
                )
            }
            Kind::OltSla => {
                let days = self.days.unwrap_or(30);
                (
                    format!("Laporan SLA/uptime OLT ({days} hari)"),
                    format!("Periode: {days} hari | OLT: {olts}"),
                )
            }
        }
    }
}

fn digits(text: &str) -> Option<i64> {
    (!text.is_empty() && text.len() <= 5 && text.bytes().all(|b| b.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

/// None = bukan CSV/PDF atau parameternya tidak lazim (Python yang menjawab).
pub fn page(path: &str, query: Option<&str>) -> Option<Report> {
    let (name, format) = path.strip_prefix("/api/reports/")?.rsplit_once('.')?;
    let pdf = match format {
        "csv" => false,
        "pdf" => true,
        _ => return None,
    };
    let kind = match name {
        "inventory" => Kind::Inventory,
        "poor-rx" => Kind::PoorRx,
        "long-offline" => Kind::LongOffline,
        "alarms" => Kind::Alarms,
        "olt-sla" => Kind::OltSla,
        _ => return None,
    };
    let mut report = Report {
        kind,
        pdf,
        olt: None,
        days: None,
        threshold: -28.0,
    };
    let mut seen = Vec::new();
    for (key, value) in form_urlencoded::parse(query.unwrap_or("").as_bytes()) {
        // Flask memakai nilai pertama.
        if seen.contains(&key) {
            continue;
        }
        match key.as_ref() {
            "olt_id" if !value.is_empty() => report.olt = Some(digits(&value)?),
            "days" => report.days = Some(digits(&value)?),
            "threshold" => {
                let plain = value.strip_prefix('-').unwrap_or(&value);
                if !plain.starts_with(|c: char| c.is_ascii_digit())
                    || !plain.bytes().all(|b| b.is_ascii_digit() || b == b'.')
                {
                    return None;
                }
                report.threshold = value.parse().ok()?;
            }
            _ => {}
        }
        seen.push(key);
    }
    Some(report)
}

fn allowed(conn: &Connection, user: i64, perm: &str) -> Sql<bool> {
    let found: Option<(Option<bool>, Option<String>)> = conn
        .query_row(
            "SELECT u.is_super_admin, r.permissions
             FROM users u LEFT JOIN roles r ON r.id = u.role_id WHERE u.id = ?1",
            [user],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    Ok(found.is_some_and(|(admin, perms)| {
        admin == Some(true)
            || perms
                .unwrap_or_default()
                .split(',')
                .any(|p| p.trim() == "all_olt" || p.trim() == perm)
    }))
}

/// `x or ''`
fn or_empty(value: &Value) -> Value {
    let falsy = match value {
        Value::Null => true,
        Value::String(s) => s.is_empty(),
        Value::Number(n) => n.as_f64() == Some(0.0),
        _ => false,
    };
    if falsy {
        json!("")
    } else {
        value.clone()
    }
}

fn dbm(value: &Value) -> Value {
    value
        .as_f64()
        .map_or_else(|| json!(""), |v| json!(format!("{v:.2}")))
}

/// strftime('%Y-%m-%d %H:%M') atas nilai tersimpan.
fn minute(value: &Value) -> Value {
    json!(value
        .as_str()
        .and_then(|s| s.get(..16))
        .unwrap_or("")
        .replace('T', " "))
}

fn onu_line(olts: &HashMap<i64, Value>, o: &Row) -> Vec<Value> {
    let shown = |key: &str| {
        o[key]
            .as_i64()
            .map_or_else(|| "None".to_string(), |v| v.to_string())
    };
    vec![
        o["olt_id"]
            .as_i64()
            .and_then(|id| olts.get(&id).cloned())
            .unwrap_or_else(|| json!("")),
        json!(format!(
            "{}/{}/{}:{}",
            shown("frame"),
            shown("slot"),
            shown("port"),
            shown("onu_id")
        )),
        or_empty(&o["name"]),
        or_empty(&o["serial_number"]),
    ]
}

/// None = pengguna tanpa izin atau ada nilai yang tidak bisa ditiru.
pub fn render(conn: &Connection, user: i64, report: &Report) -> Sql<Option<String>> {
    let perm = if report.kind == Kind::Alarms {
        "receive_alerts"
    } else {
        "view_onus"
    };
    if !allowed(conn, user, perm)? {
        return Ok(None);
    }
    let filter = if report.olt.filter(|id| *id != 0).is_some() {
        "WHERE id = ?1"
    } else {
        "WHERE ?1 IS NULL"
    };
    let olt_rows = rows(
        conn,
        &format!("SELECT * FROM olts {filter} ORDER BY name"),
        [report.olt.filter(|id| *id != 0)],
    )?;
    let ids: Vec<i64> = olt_rows.iter().filter_map(|o| o["id"].as_i64()).collect();
    let names: HashMap<i64, Value> = olt_rows
        .iter()
        .filter_map(|o| Some((o["id"].as_i64()?, o["name"].clone())))
        .collect();
    let marks = vec!["?"; ids.len()].join(", ");
    let in_olts = format!("olt_id IN ({marks})");
    let mut values: Vec<Cell> = ids.iter().map(|id| Cell::Integer(*id)).collect();
    let now = OffsetDateTime::now_utc();
    let cutoff = |days: i64| {
        now.checked_sub(Duration::days(days))
            .map(|t| Cell::Text(crate::db::timestamps(t).0))
    };

    let (header, lines): (&str, Vec<Vec<Value>>) = match report.kind {
        Kind::Inventory => {
            // Tanpa OLT yang cocok, Python mengambil semua ONU.
            let sql = if ids.is_empty() {
                values.clear();
                "SELECT * FROM onus ORDER BY olt_id, frame, slot, port, onu_id".to_string()
            } else {
                format!(
                    "SELECT * FROM onus WHERE {in_olts} ORDER BY olt_id, frame, slot, port, onu_id"
                )
            };
            let lines = rows(conn, &sql, params_from_iter(values))?
                .iter()
                .map(|o| {
                    let kind = if or_empty(&o["actual_type"]) == "" {
                        or_empty(&o["onu_type"])
                    } else {
                        o["actual_type"].clone()
                    };
                    let mut line = onu_line(&names, o);
                    line.extend([
                        or_empty(&o["status"]),
                        dbm(&o["rx_power"]),
                        dbm(&o["tx_power"]),
                        dbm(&o["onu_rx_power"]),
                        or_empty(&o["distance"]),
                        kind,
                        or_empty(&o["pppoe"]),
                        minute(&o["last_seen"]),
                    ]);
                    line
                })
                .collect();
            (
                "OLT|ONU ID|Name|Serial|Status|RX (dBm)|TX (dBm)|RX ONU (dBm)|Distance (m)|Type|PPPoE|Last Seen",
                lines,
            )
        }
        Kind::PoorRx => {
            values.push(Cell::Real(report.threshold));
            let sql = format!(
                "SELECT * FROM onus WHERE {in_olts} AND status = 'online' AND rx_power IS NOT NULL
                 AND rx_power < ? ORDER BY rx_power ASC"
            );
            let lines = rows(conn, &sql, params_from_iter(values))?
                .iter()
                .map(|o| {
                    let mut line = onu_line(&names, o);
                    line.extend([
                        dbm(&o["rx_power"]),
                        dbm(&o["tx_power"]),
                        dbm(&o["onu_rx_power"]),
                        or_empty(&o["distance"]),
                        or_empty(&o["pppoe"]),
                    ]);
                    line
                })
                .collect();
            (
                "OLT|ONU ID|Name|Serial|RX (dBm)|TX (dBm)|RX ONU (dBm)|Distance (m)|PPPoE",
                lines,
            )
        }
        Kind::LongOffline => {
            let days = report.days.unwrap_or(7);
            let mut extra = "";
            if days > 0 {
                let Some(at) = cutoff(days) else {
                    return Ok(None);
                };
                values.push(at);
                extra = "AND last_offline IS NOT NULL AND last_offline < ?";
            }
            let sql = format!(
                "SELECT *, (?{n} - CAST(strftime('%s', last_offline) AS INTEGER)) AS age_secs
                 FROM onus WHERE {in_olts} AND status IN ('offline', 'dyinggasp', 'los') {extra}
                 ORDER BY last_offline ASC NULLS LAST",
                n = values.len() + 1
            );
            values.push(Cell::Integer(now.unix_timestamp()));
            // Parameter bernomor di SELECT mendahului yang anonim di WHERE.
            let sql = number(&sql);
            let lines = rows(conn, &sql, params_from_iter(values))?
                .iter()
                .map(|o| {
                    let age = o["age_secs"]
                        .as_i64()
                        .map_or_else(|| json!(""), |s| json!(s.div_euclid(86400).to_string()));
                    let mut line = onu_line(&names, o);
                    line.extend([
                        or_empty(&o["status"]),
                        minute(&o["last_online"]),
                        minute(&o["last_offline"]),
                        age,
                        or_empty(&o["pppoe"]),
                    ]);
                    line
                })
                .collect();
            (
                "OLT|ONU ID|Name|Serial|Status|Last Online|Last Offline|Days Offline|PPPoE",
                lines,
            )
        }
        Kind::Alarms => {
            let Some(at) = cutoff(report.days.unwrap_or(30)) else {
                return Ok(None);
            };
            let scope = if ids.is_empty() {
                values.clear();
                String::new()
            } else {
                format!("AND ({in_olts} OR olt_id IS NULL)")
            };
            values.insert(0, at);
            let sql = format!(
                "SELECT * FROM alert_history WHERE last_alert_at >= ? {scope}
                 ORDER BY last_alert_at DESC"
            );
            let lines = rows(conn, &sql, params_from_iter(values))?
                .iter()
                .map(|r| {
                    let olt = r["olt_id"]
                        .as_i64()
                        .and_then(|id| names.get(&id).cloned())
                        .unwrap_or_else(|| json!(""));
                    vec![
                        olt,
                        or_empty(&r["alert_type"]),
                        or_empty(&r["onu_id"]),
                        or_empty(&r["last_value"]),
                        minute(&r["last_alert_at"]),
                        or_empty(&r["suppressed_by"]),
                    ]
                })
                .collect();
            (
                "OLT|Alert Type|ONU ID|Last Value|Last Alert At|Suppressed By",
                lines,
            )
        }
        Kind::OltSla => {
            let mut lines = Vec::new();
            for olt in &olt_rows {
                let counts = rows(
                    conn,
                    "SELECT COUNT(*) AS total,
                            COALESCE(SUM(status = 'online'), 0) AS online,
                            COALESCE(SUM(status = 'offline'), 0) AS offline,
                            COALESCE(SUM(status = 'los'), 0) AS los,
                            COALESCE(SUM(status = 'dyinggasp'), 0) AS dg
                     FROM onus WHERE olt_id = ?1",
                    [olt["id"].as_i64()],
                )?;
                let Some(c) = counts.first() else {
                    return Ok(None);
                };
                let total = c["total"].as_i64().unwrap_or(0);
                let online = c["online"].as_i64().unwrap_or(0);
                let pct = if total != 0 {
                    format!("{:.1}", online as f64 / total as f64 * 100.0)
                } else {
                    "0.0".into()
                };
                let up = olt["is_online"].as_i64().is_some_and(|v| v != 0);
                lines.push(vec![
                    olt["name"].clone(),
                    olt["ip_address"].clone(),
                    or_empty(&olt["vendor"]),
                    json!(total),
                    json!(online),
                    c["offline"].clone(),
                    c["los"].clone(),
                    c["dg"].clone(),
                    json!(pct),
                    json!(if up { "Yes" } else { "No" }),
                ]);
            }
            (
                "OLT|IP|Vendor|Total ONUs|Online|Offline|LOS|DyingGasp|Online %|Is Online",
                lines,
            )
        }
    };
    let header: Vec<Value> = header.split('|').map(|h| json!(h)).collect();
    if report.pdf {
        return pdf(conn, report, &header, &lines, olt_rows.len());
    }
    let mut out = Csv(String::new());
    for line in std::iter::once(&header).chain(&lines) {
        if out.line(line).is_none() {
            return Ok(None);
        }
    }
    Ok(Some(out.0))
}

fn pdf(
    conn: &Connection,
    report: &Report,
    header: &[Value],
    lines: &[Vec<Value>],
    olts: usize,
) -> Sql<Option<String>> {
    // str(val) di Python.
    let shown = |value: &Value| match value {
        Value::String(s) => s.clone(),
        Value::Null => "None".into(),
        other => other.to_string(),
    };
    let cells = |line: &[Value]| line.iter().map(shown).collect::<Vec<_>>();
    let header = cells(header);
    let lines: Vec<Vec<String>> = lines.iter().map(|l| cells(l)).collect();
    let brand: Option<Option<String>> = conn
        .query_row(
            "SELECT value FROM system_config WHERE key = 'nms_name'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    let brand = brand.flatten().unwrap_or_else(|| "Salfanet NMS".into());
    // datetime.now(): jam lokal server.
    let now: String = conn.query_row(
        "SELECT strftime('%Y-%m-%d %H:%M', 'now', 'localtime')",
        [],
        |r| r.get(0),
    )?;
    let (title, subtitle) = report.captions(lines.len(), olts);
    let footer = format!("Dibuat: {now} | {brand}");
    let texts = lines.iter().flatten().chain(&header);
    if !texts
        .chain([&footer, &brand])
        .all(|t| report_pdf::printable(t))
    {
        return Ok(None);
    }
    Ok(Some(report_pdf::table(
        &brand, &title, &subtitle, &header, &lines, &footer,
    )))
}

/// Ganti setiap `?` tanpa nomor dengan nomor urut mulai 1.
fn number(sql: &str) -> String {
    let mut out = String::new();
    let mut next = 1;
    let mut chars = sql.chars().peekable();
    while let Some(c) = chars.next() {
        out.push(c);
        if c == '?' && !chars.peek().is_some_and(char::is_ascii_digit) {
            out.push_str(&next.to_string());
            next += 1;
        }
    }
    out
}
