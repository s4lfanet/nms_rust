//! Halaman baca: dashboard, denyut jaringan, dan daftar teknisi (routes_dashboard.py).

use crate::{
    acs, alerts, db, dd, field, flow, ftth, insight, misc, monitor, olt, onu_view, onus, reads,
    reports, session, settings_read, snmp, trace, web, App,
};
use axum::{
    body::Body,
    http::{HeaderMap, HeaderValue, Response, StatusCode},
};
use rusqlite::{Connection, OptionalExtension, Result as Sql};
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::{collections::HashMap, path::Path, time::UNIX_EPOCH};
use time::OffsetDateTime;

#[derive(Clone, PartialEq, Debug)]
pub enum Page {
    AllOnus(onus::Query),
    OnuCsv(onus::Query),
    Report(reports::Report),
    Dashboard,
    Pulse(i64),
    Technicians,
    Olt(i64, olt::OltPage),
    Ftth(ftth::FtthPage),
    Alerts(alerts::AlertPage),
    Monitor(monitor::MonitorPage),
    Field(field::FieldPage),
    Onu(onu_view::OnuPage),
    Snmp(snmp::SnmpPage),
    Misc(misc::MiscPage),
    Insight(insight::InsightPage),
    Read(reads::ReadPage),
    Acs(acs::AcsPage),
    Dd(dd::DdPage),
    Trace(trace::TracePage),
    Flow(flow::FlowPage),
    Settings(settings_read::SettingsPage),
}

/// None = bukan halaman yang dipindah, atau parameter tidak lazim (Python).
pub fn page(path: &str, query: Option<&str>) -> Option<Page> {
    match path {
        "/api/dashboard" => Some(Page::Dashboard),
        "/api/technicians" => Some(Page::Technicians),
        "/api/all-onus" => onus::Query::parse(query).map(Page::AllOnus),
        "/api/all-onus/export" => onus::Query::parse(query).map(Page::OnuCsv),
        "/api/dashboard/pulse" => {
            let hours = query
                .into_iter()
                .flat_map(|q| q.split('&'))
                .find_map(|p| p.strip_prefix("hours="));
            match hours {
                None => Some(Page::Pulse(24)),
                Some(h) if !h.is_empty() && h.bytes().all(|b| b.is_ascii_digit()) => {
                    h.parse().ok().map(Page::Pulse)
                }
                Some(_) => None,
            }
        }
        _ => olt::page(path, query)
            .map(|(id, page)| Page::Olt(id, page))
            .or_else(|| reports::page(path, query).map(Page::Report))
            .or_else(|| ftth::page(path, query).map(Page::Ftth))
            .or_else(|| alerts::page(path, query).map(Page::Alerts))
            .or_else(|| monitor::page(path, query).map(Page::Monitor))
            .or_else(|| field::page(path, query).map(Page::Field))
            .or_else(|| onu_view::page(path, query).map(Page::Onu))
            .or_else(|| snmp::page(path, query).map(Page::Snmp))
            .or_else(|| misc::page(path, query).map(Page::Misc))
            .or_else(|| insight::page(path, query).map(Page::Insight))
            .or_else(|| reads::page(path, query).map(Page::Read))
            .or_else(|| acs::page(path, query).map(Page::Acs))
            .or_else(|| dd::page(path, query).map(Page::Dd))
            .or_else(|| trace::page(path).map(Page::Trace))
            .or_else(|| settings_read::page(path, query).map(Page::Settings))
            .or_else(|| flow::page(path, query).map(Page::Flow)),
    }
}

#[derive(Default, Clone, Copy)]
struct Counts {
    total: i64,
    online: i64,
    los: i64,
    dyinggasp: i64,
    offline: i64,
    other: i64,
}

fn onu_counts(conn: &Connection) -> Sql<HashMap<i64, Counts>> {
    let mut out: HashMap<i64, Counts> = HashMap::new();
    let mut stmt =
        conn.prepare("SELECT olt_id, status, COUNT(id) FROM onus GROUP BY olt_id, status")?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        let Some(olt) = r.get::<_, Option<i64>>(0)? else {
            continue;
        };
        let (status, n): (Option<String>, i64) = (r.get(1)?, r.get(2)?);
        let c = out.entry(olt).or_default();
        c.total += n;
        match status.as_deref() {
            Some("online") => c.online += n,
            Some("los") => c.los += n,
            Some("dyinggasp") => c.dyinggasp += n,
            Some("offline") => c.offline += n,
            _ => c.other += n,
        }
    }
    Ok(out)
}

/// helpers.utc_iso untuk nilai DateTime yang disimpan SQLite.
fn utc_iso(stored: Option<String>) -> Option<String> {
    let text = stored.filter(|s| !s.is_empty())?.replacen(' ', "T", 1);
    let text = text.strip_suffix(".000000").unwrap_or(&text);
    Some(format!("{text}+00:00"))
}

fn slug(text: &str) -> String {
    let mut out = String::new();
    for c in text.to_lowercase().chars() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() {
            out.push(c);
        } else if !out.ends_with('-') {
            out.push('-');
        }
    }
    out.trim_matches('-').chars().take(60).collect()
}

/// (path berkas, waktu ubah) foto pertama yang ada: png, jpg, webp.
fn image(dir: &Path, name: &str) -> Option<u64> {
    ["png", "jpg", "webp"].iter().find_map(|ext| {
        let meta = std::fs::metadata(dir.join(format!("{name}.{ext}"))).ok()?;
        let modified = meta.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
        meta.is_file().then_some(modified.as_secs())
    })
}

/// olt_images.resolve → (image_url, image_source)
pub fn image_of(instance: &Path, id: i64, vendor: &str, model: &str) -> (Value, Value) {
    if let Some(v) = image(&instance.join("olt_images"), &id.to_string()) {
        return (json!(format!("/api/olt/{id}/image?v={v}")), json!("olt"));
    }
    let vendor = slug(if vendor.is_empty() { "zte" } else { vendor });
    let model = slug(model);
    if !vendor.is_empty() && !model.is_empty() {
        let key = format!("{vendor}--{model}");
        if let Some(v) = image(&instance.join("olt_model_images"), &key) {
            return (
                json!(format!("/api/olt-models/{key}/image?v={v}")),
                json!("model"),
            );
        }
    }
    (Value::Null, Value::Null)
}

fn grouped(
    conn: &Connection,
    sql: &str,
    row: fn(&rusqlite::Row) -> Sql<Value>,
) -> Sql<HashMap<i64, Vec<Value>>> {
    let mut out: HashMap<i64, Vec<Value>> = HashMap::new();
    let mut stmt = conn.prepare(sql)?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        out.entry(r.get(0)?).or_default().push(row(r)?);
    }
    Ok(out)
}

/// round(x, 2) Python: pembulatan genap atas nilai biner yang tepat.
fn percent(part: i64, total: i64) -> f64 {
    let value = part as f64 / total.max(1) as f64 * 100.0;
    format!("{value:.2}").parse().unwrap_or(0.0)
}

fn dashboard(conn: &Connection, instance: &Path) -> Sql<Value> {
    let fans = grouped(
        conn,
        "SELECT olt_id, fan_number, status, rpm, speed_level FROM fans ORDER BY id",
        |r| {
            Ok(json!({
                "number": r.get::<_, i64>(1)?,
                "status": r.get::<_, Option<String>>(2)?,
                "rpm": r.get::<_, Option<i64>>(3)?,
                "speed_level": r.get::<_, Option<String>>(4)?,
            }))
        },
    )?;
    let cards = grouped(
        conn,
        "SELECT olt_id, slot, card_type, status, total_ports, ports_up, ports_down,
                cpu_usage, memory_usage, memory_total, temperature FROM olt_cards ORDER BY id",
        |r| {
            Ok(json!({
                "slot": r.get::<_, i64>(1)?,
                "card_type": r.get::<_, Option<String>>(2)?,
                "status": r.get::<_, Option<String>>(3)?,
                "total_ports": r.get::<_, Option<i64>>(4)?,
                "ports_up": r.get::<_, Option<i64>>(5)?,
                "ports_down": r.get::<_, Option<i64>>(6)?,
                "cpu_usage": r.get::<_, Option<i64>>(7)?.unwrap_or(0),
                "memory_usage": r.get::<_, Option<i64>>(8)?.unwrap_or(0),
                "memory_total": r.get::<_, Option<i64>>(9)?.unwrap_or(0),
                "temperature": r.get::<_, Option<f64>>(10)?,
            }))
        },
    )?;
    let uplinks = grouped(conn, "SELECT olt_id, id FROM olt_uplinks", |_| {
        Ok(Value::Null)
    })?;
    let live = onu_counts(conn)?;
    let mut total = Counts::default();
    let mut olts = Vec::new();
    let mut stmt = conn.prepare(
        "SELECT id, name, ip_address, model, firmware_version, is_online, temperature, last_sync,
                connection_status, vendor, uptime, snmp_status, telnet_status, polling_interval,
                total_fan FROM olts ORDER BY id",
    )?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        let id: i64 = r.get(0)?;
        let c = live.get(&id).copied().unwrap_or_default();
        total.total += c.total;
        total.online += c.online;
        total.los += c.los;
        total.dyinggasp += c.dyinggasp;
        total.offline += c.offline;
        total.other += c.other;
        let ip: Option<String> = r.get(2)?;
        let model: Option<String> = r.get(3)?;
        let vendor: Option<String> = r.get::<_, Option<String>>(9)?.filter(|v| !v.is_empty());
        let status = |i| -> Sql<String> {
            Ok(r.get::<_, Option<String>>(i)?
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "disconnected".into()))
        };
        let (image_url, image_source) = image_of(
            instance,
            id,
            vendor.as_deref().unwrap_or(""),
            model.as_deref().unwrap_or(""),
        );
        olts.push(json!({
            "id": id,
            "name": r.get::<_, Option<String>>(1)?,
            "ip_address": ip,
            "model": model,
            "firmware_version": r.get::<_, Option<String>>(4)?,
            "is_online": r.get::<_, Option<bool>>(5)?,
            "total_onu": c.total,
            "online_onu": c.online,
            "los_onu": c.los,
            "dyinggasp_onu": c.dyinggasp,
            "offline_onu": c.offline,
            "temperature": r.get::<_, Option<f64>>(6)?,
            "last_sync": utc_iso(r.get(7)?),
            "connection_status": r.get::<_, Option<String>>(8)?,
            "fans": fans.get(&id).cloned().unwrap_or_default(),
            "ip": ip,
            "vendor": vendor.unwrap_or_else(|| "zte".into()),
            "cards": cards.get(&id).cloned().unwrap_or_default(),
            "uplink_count": uplinks.get(&id).map_or(0, Vec::len),
            "image_url": image_url,
            "image_source": image_source,
            "uptime": r.get::<_, Option<i64>>(10)?.unwrap_or(0),
            "snmp_status": status(11)?,
            "telnet_status": status(12)?,
            "polling_interval": r.get::<_, Option<i64>>(13)?.filter(|v| *v != 0).unwrap_or(300),
            "total_fan": r.get::<_, Option<i64>>(14)?.unwrap_or(0),
        }));
    }
    let t = total.total;
    Ok(json!({
        "stats": {
            "total_olts": olts.len(),
            "total_onu": t,
            "online": total.online, "online_pct": percent(total.online, t),
            "los": total.los, "los_pct": percent(total.los, t),
            "dyinggasp": total.dyinggasp, "dyinggasp_pct": percent(total.dyinggasp, t),
            "offline": total.offline, "offline_pct": percent(total.offline, t),
            "other": total.other,
        },
        "olts": olts,
    }))
}

fn level(drops: i64, total: i64) -> i64 {
    if drops <= 0 {
        return 0;
    }
    let ratio = drops as f64 / total.max(1) as f64;
    if drops >= 10 || ratio >= 0.10 {
        3
    } else if drops >= 3 || ratio >= 0.03 {
        2
    } else {
        1
    }
}

/// "YYYY-MM-DD HH:MM:SS[.ffffff]" → mikrodetik sejak epoch.
pub(crate) fn micros(text: &str) -> Option<i128> {
    let number = |range: std::ops::Range<usize>| text.get(range)?.parse::<u32>().ok();
    let month = time::Month::try_from(number(5..7)? as u8).ok()?;
    let date =
        time::Date::from_calendar_date(number(0..4)? as i32, month, number(8..10)? as u8).ok()?;
    let fraction = text.get(20..).unwrap_or("");
    let micro: u32 = format!("{fraction:0<6}").get(..6)?.parse().ok()?;
    let clock = time::Time::from_hms_micro(
        number(11..13)? as u8,
        number(14..16)? as u8,
        number(17..19)? as u8,
        micro,
    )
    .ok()?;
    Some(date.with_time(clock).assume_utc().unix_timestamp_nanos() / 1000)
}

fn python_iso(t: OffsetDateTime) -> String {
    let (stored, _) = db::timestamps(t);
    let text = stored.replacen(' ', "T", 1);
    format!("{}Z", text.strip_suffix(".000000").unwrap_or(&text))
}

fn pulse(conn: &Connection, hours: i64, now: OffsetDateTime) -> Sql<Value> {
    let hours = hours.clamp(1, 72);
    let n = hours as usize;
    let start = now - time::Duration::hours(hours);
    let live = onu_counts(conn)?;
    let total_onu: i64 = conn.query_row("SELECT COUNT(*) FROM onus", [], |r| r.get::<_, i64>(0))?;
    let mut changes: HashMap<i64, (Vec<i64>, Vec<i64>)> = HashMap::new();
    let start_micros = start.unix_timestamp_nanos() / 1000;
    let mut stmt = conn.prepare(
        "SELECT olt_id, old_status, new_status, created_at FROM onu_status_history
         WHERE created_at >= ?1",
    )?;
    let mut rows = stmt.query([db::timestamps(start).0])?;
    while let Some(r) = rows.next()? {
        let (old, new): (Option<String>, Option<String>) = (r.get(1)?, r.get(2)?);
        let Some(at) = r.get::<_, Option<String>>(3)?.as_deref().and_then(micros) else {
            continue;
        };
        let i = (at - start_micros).div_euclid(3_600_000_000);
        if i < 0 || i >= i128::from(hours) {
            continue;
        }
        let entry = changes
            .entry(r.get(0)?)
            .or_insert_with(|| (vec![0; n], vec![0; n]));
        let online = |s: &Option<String>| s.as_deref() == Some("online");
        if online(&old) && !online(&new) {
            entry.0[i as usize] += 1;
        } else if online(&new) && !online(&old) {
            entry.1[i as usize] += 1;
        }
    }
    let mut olts = Map::new();
    let (mut all_online, mut all_drops) = (vec![0i64; n], vec![0i64; n]);
    let mut stmt = conn.prepare("SELECT id FROM olts ORDER BY id")?;
    let ids = stmt.query_map([], |r| r.get::<_, i64>(0))?;
    for id in ids {
        let id = id?;
        let c = live.get(&id).copied().unwrap_or_default();
        let (drops, recovers) = changes
            .remove(&id)
            .unwrap_or_else(|| (vec![0; n], vec![0; n]));
        let mut series = vec![0i64; n];
        let mut current = c.online;
        for i in (0..n).rev() {
            series[i] = current.min(c.total).max(0);
            current = current - recovers[i] + drops[i];
        }
        for i in 0..n {
            all_online[i] += series[i];
            all_drops[i] += drops[i];
        }
        let levels: Vec<i64> = drops.iter().map(|d| level(*d, c.total)).collect();
        olts.insert(
            id.to_string(),
            json!({"drops": drops, "recovers": recovers, "online": series,
                   "level": levels, "total": c.total}),
        );
    }
    let buckets: Vec<String> = (0..hours)
        .map(|i| python_iso(start + time::Duration::hours(i)))
        .collect();
    Ok(json!({
        "success": true,
        "hours": hours,
        "start": python_iso(start),
        "buckets": buckets,
        "total_onu": total_onu,
        "online": all_online,
        "drops": all_drops,
        "olts": olts,
    }))
}

fn technicians(conn: &Connection) -> Sql<Value> {
    let mut stmt = conn.prepare(
        "SELECT u.id, u.full_name, u.username, u.phone, r.permissions
         FROM users u JOIN roles r ON r.id = u.role_id WHERE u.is_super_admin = 0 ORDER BY u.id",
    )?;
    let mut rows = stmt.query([])?;
    let mut list = Vec::new();
    while let Some(r) = rows.next()? {
        let permissions: Option<String> = r.get(4)?;
        let receives = permissions
            .unwrap_or_default()
            .split(',')
            .any(|p| p.trim() == "receive_alerts");
        if receives {
            list.push(json!({
                "id": r.get::<_, i64>(0)?,
                "full_name": r.get::<_, String>(1)?,
                "username": r.get::<_, String>(2)?,
                "phone": r.get::<_, Option<String>>(3)?.unwrap_or_default(),
            }));
        }
    }
    Ok(json!({ "technicians": list }))
}

/// Pengguna yang boleh membaca: ada dan tidak sedang wajib ganti sandi.
/// → Some(boleh mengelola pengaturan OLT).
pub(crate) fn reader(conn: &Connection, id: i64) -> Sql<Option<bool>> {
    Ok(conn
        .query_row(
            "SELECT u.must_change_password, u.is_super_admin, r.permissions
             FROM users u LEFT JOIN roles r ON r.id = u.role_id WHERE u.id = ?1",
            [id],
            |r| {
                let must_change = r.get::<_, Option<bool>>(0)?.unwrap_or(false);
                let super_admin = r.get::<_, Option<bool>>(1)?.unwrap_or(false);
                let permissions = r.get::<_, Option<String>>(2)?.unwrap_or_default();
                let manage = super_admin
                    || permissions
                        .split(',')
                        .any(|p| matches!(p.trim(), "all_olt" | "settings_ip_olts"));
                Ok((!must_change).then_some(manage))
            },
        )
        .optional()?
        .flatten())
}

pub async fn handle(app: &App, page: Page, headers: &HeaderMap) -> Option<Response<Body>> {
    let cfg = app.cfg.clone();
    let secret = cfg.secret_key.clone()?;
    let path = cfg.sqlite.clone()?;
    let sess = session::verify(&secret, web::session_cookie(headers)?, web::now())?;
    let user_id = sess.user_id;
    const CSV: &str = "text/csv; charset=utf-8";
    let download = match page {
        Page::Ftth(ftth::FtthPage::Export) => {
            Some(("ftth_infrastructure.json", "application/json"))
        }
        Page::Ftth(ftth::FtthPage::Csv) => Some(("ftth_infrastructure.csv", CSV)),
        Page::OnuCsv(_) => Some(("all_onus.csv", CSV)),
        // Python memberi tanda kutip pada nama berkas laporan.
        Page::Report(ref report) if report.is_pdf() => Some((report.file(), "application/pdf")),
        Page::Report(ref report) => Some((report.file(), CSV)),
        _ => None,
    };
    let result = tokio::task::spawn_blocking(move || -> Sql<Option<(StatusCode, Value)>> {
        let conn = db::open(&path)?;
        let Some(can_manage) = reader(&conn, user_id)? else {
            return Ok(None);
        };
        let body = match page {
            Page::Olt(id, page) => return olt::render(&conn, &cfg, id, &page, can_manage),
            Page::Ftth(ftth::FtthPage::Export) => {
                let now = db::timestamps(OffsetDateTime::now_utc()).1;
                match ftth::export::export(&conn, &cfg.instance, &now)? {
                    Some(body) => body,
                    None => return Ok(None),
                }
            }
            // Isi teks; diberi header unduhan di bawah.
            Page::Ftth(ftth::FtthPage::Csv) => match ftth::export::csv(&conn)? {
                Some(text) => Value::String(text),
                None => return Ok(None),
            },
            Page::Ftth(ftth::FtthPage::Photos(kind, id)) => {
                return Ok(
                    ftth::export::photo_list(&cfg.instance, &kind, id).map(|(ok, body)| {
                        let status = if ok {
                            StatusCode::OK
                        } else {
                            StatusCode::BAD_REQUEST
                        };
                        (status, body)
                    }),
                )
            }
            Page::Ftth(page) => return ftth::render(&conn, &page),
            Page::Alerts(page) => {
                let now = db::timestamps(OffsetDateTime::now_utc()).0;
                alerts::render(&conn, &page, &now)?
            }
            Page::Monitor(page) => {
                match monitor::render(&conn, &page, user_id, OffsetDateTime::now_utc())? {
                    Some(body) => body,
                    None => return Ok(None),
                }
            }
            Page::Field(page) => return field::render(&conn, &page, user_id),
            Page::Onu(page) => {
                return onu_view::render(&conn, &page, user_id, OffsetDateTime::now_utc())
            }
            Page::Snmp(page) => {
                let now = OffsetDateTime::now_utc();
                let stamp = |at| db::timestamps(at).0;
                let yesterday = stamp(now - time::Duration::days(1));
                return snmp::render(&conn, &cfg, &page, can_manage, &stamp(now), &yesterday);
            }
            Page::Misc(page) => {
                return misc::render(&conn, &cfg, &page, user_id, OffsetDateTime::now_utc())
            }
            Page::Insight(page) => {
                return insight::render(&conn, &cfg, &page, user_id, OffsetDateTime::now_utc())
            }
            Page::Read(page) => return reads::render(&conn, &page, user_id),
            Page::Settings(page) => return settings_read::render(&conn, &cfg, &page, user_id),
            Page::Trace(page) => return trace::render(&conn, &page),
            Page::Flow(page) => return flow::render(&conn, &page, OffsetDateTime::now_utc()),
            Page::Dd(page) => return dd::render(&conn, &page, user_id, OffsetDateTime::now_utc()),
            Page::Acs(page) => {
                return acs::render(&conn, &page, user_id, OffsetDateTime::now_utc())
            }
            Page::AllOnus(q) => match onus::all(&conn, &q)? {
                Some(body) => body,
                None => return Ok(None),
            },
            Page::OnuCsv(q) => match onus::export(&conn, &q)? {
                Some(text) => Value::String(text),
                None => return Ok(None),
            },
            Page::Report(report) => match reports::render(&conn, user_id, &report)? {
                Some(text) => Value::String(text),
                None => return Ok(None),
            },
            Page::Dashboard => dashboard(&conn, &cfg.instance)?,
            Page::Pulse(hours) => pulse(&conn, hours, OffsetDateTime::now_utc())?,
            Page::Technicians => technicians(&conn)?,
        };
        Ok(Some((StatusCode::OK, body)))
    })
    .await;
    let (status, body) = match result {
        Ok(Ok(body)) => body?,
        Ok(Err(e)) => {
            eprintln!("database: {e}");
            return None;
        }
        Err(e) => {
            eprintln!("database: {e}");
            return None;
        }
    };
    let now = web::now();
    let cookie = web::set_session(&app.cfg, &sess.refreshed(&secret, now), sess.permanent, now);
    let mut res = web::json(status, &body, headers, Some(cookie));
    if let Some((file, kind)) = download {
        let content = match &body {
            Value::String(text) => text.clone().into_bytes(),
            other => indented(other)?,
        };
        *res.body_mut() = Body::from(content);
        let name = if file == "all_onus.csv" || file.starts_with("ftth_") {
            format!("attachment; filename={file}")
        } else {
            format!("attachment; filename=\"{file}\"")
        };
        res.headers_mut()
            .insert("content-disposition", HeaderValue::from_str(&name).ok()?);
        res.headers_mut()
            .insert("content-type", HeaderValue::from_static(kind));
    }
    Some(res)
}

/// json.dumps(indent=1).
fn indented(body: &Value) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let format = serde_json::ser::PrettyFormatter::with_indent(b" ");
    body.serialize(&mut serde_json::Serializer::with_formatter(
        &mut out, format,
    ))
    .ok()?;
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_python_formats() {
        assert_eq!(slug("ZXA10  C320!"), "zxa10-c320");
        assert_eq!(
            utc_iso(Some("2026-01-02 03:04:05.000000".into())).unwrap(),
            "2026-01-02T03:04:05+00:00"
        );
        assert_eq!(percent(1, 3), 33.33);
        assert_eq!(percent(0, 0), 0.0);
        assert_eq!(
            page("/api/dashboard/pulse", Some("hours=6")),
            Some(Page::Pulse(6))
        );
        assert_eq!(page("/api/dashboard/pulse", Some("hours=x")), None);
        assert_eq!(micros("1970-01-01 00:00:01.500000"), Some(1_500_000));
    }
}
