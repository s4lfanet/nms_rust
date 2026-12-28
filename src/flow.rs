//! Baca Trafik Aplikasi (routes_flow.py): ringkasan layanan, pelanggan teratas,
//! rincian pelanggan, dan daftar interface. Status kolektor tetap di Python.

use crate::{db, olt};
use axum::http::StatusCode;
use rusqlite::{params_from_iter, types::Value as Cell, Connection, Result as Sql};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap, HashSet};
use time::{Duration, OffsetDateTime};

type Row = Map<String, Value>;
/// (IP pengirim, nama, daftar (ifIndex, nama port))
type Exporter = (String, String, Vec<(i64, Value)>);

const TOP: usize = 8;
const REST: &str = "Lainnya (gabungan)";
const OTHER: &str = "Lainnya";

#[derive(Clone, PartialEq, Debug)]
pub enum FlowPage {
    Overview(Args),
    Clients(Args),
    Client(String, Args),
    Interfaces(Args),
}

#[derive(Clone, PartialEq, Debug)]
pub struct Args {
    /// (nama rentang, jam, sumber per jam?, detik per titik)
    range: (&'static str, i64, bool, i64),
    device: Option<i64>,
    exporter: Option<String>,
    if_index: Option<i64>,
    service: Option<String>,
    needle: String,
}

fn number(text: &str) -> Option<i64> {
    if text.is_empty() || text.len() > 12 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn args(query: Option<&str>) -> Option<Args> {
    let arg = |name: &str| {
        form_urlencoded::parse(query.unwrap_or("").as_bytes())
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.into_owned())
            .filter(|v| !v.is_empty())
    };
    let range = match arg("range").as_deref() {
        Some("1h") => ("1h", 1, false, 300),
        Some("6h") => ("6h", 6, false, 300),
        Some("7d") => ("7d", 168, true, 3600),
        Some("30d") => ("30d", 720, true, 3600),
        _ => ("24h", 24, false, 300),
    };
    // Angka tak lazim: Python yang menafsirkan.
    let int = |name: &str| match arg(name) {
        None => Some(None),
        Some(v) => number(&v).map(Some),
    };
    Some(Args {
        range,
        device: int("device_id")?,
        exporter: arg("exporter"),
        if_index: int("if_index")?,
        service: arg("service"),
        needle: arg("q").unwrap_or_default().trim().to_string(),
    })
}

pub fn page(path: &str, query: Option<&str>) -> Option<FlowPage> {
    let rest = path.strip_prefix("/api/flow/")?;
    Some(match rest {
        "overview" => FlowPage::Overview(args(query)?),
        "clients" => FlowPage::Clients(args(query)?),
        "interfaces" => FlowPage::Interfaces(args(query)?),
        _ => {
            let ip = rest.strip_prefix("client/")?;
            if ip.is_empty() || ip.contains('%') || ip.contains('/') {
                return None;
            }
            FlowPage::Client(ip.to_string(), args(query)?)
        }
    })
}

fn text<'a>(row: &'a Row, key: &str) -> &'a str {
    row.get(key).and_then(Value::as_str).unwrap_or("")
}

fn int(row: &Row, key: &str) -> i64 {
    row.get(key).and_then(Value::as_i64).unwrap_or(0)
}

fn all(conn: &Connection, sql: &str, binds: &[Cell]) -> Sql<Vec<Row>> {
    olt::rows(conn, sql, params_from_iter(binds))
}

/// Penyaring WHERE yang dibangun bertahap; nama kolom selalu konstanta.
struct Filter {
    clause: String,
    binds: Vec<Cell>,
}

impl Filter {
    fn since(since: &str) -> Self {
        Filter {
            clause: "ts >= ?1".into(),
            binds: vec![Cell::Text(since.into())],
        }
    }

    fn and(&mut self, column: &str, value: Cell) {
        self.binds.push(value);
        let n = self.binds.len();
        self.clause.push_str(&format!(" AND {column} = ?{n}"));
    }

    fn exporter(&mut self, exporter: &str) {
        if !exporter.is_empty() {
            self.and("exporter", Cell::Text(exporter.into()));
        }
    }
}

/// (baris perangkat, IP pengirim). None = perangkat tidak ada (Python: 404).
fn exporter_of(conn: &Connection, a: &Args) -> Sql<Option<(Option<i64>, String)>> {
    let Some(id) = a.device else {
        return Ok(Some((None, a.exporter.clone().unwrap_or_default())));
    };
    let sql =
        "SELECT COALESCE(NULLIF(flow_ip, ''), host, '') AS ip FROM snmp_devices WHERE id = ?1";
    Ok(all(conn, sql, &[Cell::Integer(id)])?
        .first()
        .map(|d| (Some(id), text(d, "ip").trim().to_string())))
}

fn utc(value: &str) -> Value {
    let mut row = Row::new();
    row.insert("ts".into(), json!(value));
    olt::utc(&mut row, "ts", "+00:00");
    row.remove("ts").unwrap_or_default()
}

/// round(part / whole * 100, 1)
fn percent(part: i64, whole: i64) -> f64 {
    format!("{:.1}", part as f64 / whole as f64 * 100.0)
        .parse()
        .unwrap_or(0.0)
}

fn overview(conn: &Connection, a: &Args, exporter: &str, now: OffsetDateTime) -> Sql<Value> {
    let (key, hours, hourly, step) = a.range;
    let table = if hourly {
        "flow_service_hours"
    } else {
        "flow_buckets"
    };
    let since = db::timestamps(now - Duration::hours(hours)).0;
    let mut filter = Filter::since(&since);
    filter.exporter(exporter);
    if let Some(index) = a.if_index {
        filter.and("if_index", Cell::Integer(index));
    }
    let sql = format!(
        "SELECT service, SUM(down_bytes) AS d, SUM(up_bytes) AS u FROM {table}
         WHERE {} GROUP BY service",
        filter.clause
    );
    let mut rows: Vec<(String, i64, i64)> = all(conn, &sql, &filter.binds)?
        .iter()
        .map(|r| (text(r, "service").to_string(), int(r, "d"), int(r, "u")))
        .collect();
    let down: i64 = rows.iter().map(|r| r.1).sum();
    let up: i64 = rows.iter().map(|r| r.2).sum();
    let grand = if down + up == 0 { 1 } else { down + up };
    rows.sort_by_key(|r| -(r.1 + r.2));
    let services: Vec<Value> = rows
        .iter()
        .take(50)
        .map(|(s, d, u)| {
            json!({"service": s, "down": d, "up": u, "total": d + u,
                   "share": percent(d + u, grand)})
        })
        .collect();
    let top: Vec<String> = rows.iter().take(TOP).map(|r| r.0.clone()).collect();

    let sql = format!(
        "SELECT ts, service, SUM(down_bytes) AS d, SUM(up_bytes) AS u FROM {table}
         WHERE {} GROUP BY ts, service ORDER BY ts",
        filter.clause
    );
    let mut by_ts: BTreeMap<String, HashMap<String, (i64, i64)>> = BTreeMap::new();
    let mut merged = false;
    for r in all(conn, &sql, &filter.binds)? {
        let service = text(&r, "service");
        let name = if top.iter().any(|t| t == service) {
            service
        } else {
            REST
        };
        merged |= name == REST;
        let cell = by_ts
            .entry(text(&r, "ts").to_string())
            .or_default()
            .entry(name.to_string())
            .or_default();
        cell.0 += int(&r, "d");
        cell.1 += int(&r, "u");
    }
    let mut names = top;
    if merged {
        names.push(REST.into());
    }
    let points: Vec<Value> = by_ts
        .iter()
        .map(|(ts, cells)| {
            let mut point = Row::new();
            point.insert("ts".into(), utc(ts));
            for name in &names {
                let (d, u) = cells.get(name).copied().unwrap_or_default();
                point.insert(name.clone(), json!([d, u]));
            }
            Value::Object(point)
        })
        .collect();

    let mut filter = Filter::since(&since);
    filter.exporter(exporter);
    let sql = format!(
        "SELECT COUNT(DISTINCT client_ip) AS n FROM flow_client_hours WHERE {}",
        filter.clause
    );
    let clients = all(conn, &sql, &filter.binds)?
        .first()
        .map_or(0, |r| int(r, "n"));
    let unresolved = rows.iter().find(|r| r.0 == OTHER).map_or(0, |r| r.1 + r.2);
    Ok(
        json!({"success": true, "range": key, "step": step, "down": down, "up": up,
               "services": services, "series_names": names, "series": points,
               "clients": clients, "unresolved_share": percent(unresolved, grand)}),
    )
}

/// _client_labels: ip → (user PPPoE, nama ONU) dari sesi 'up' terbaru.
fn labels(conn: &Connection, ips: &[String]) -> Sql<HashMap<String, (String, String)>> {
    let mut out = HashMap::new();
    if ips.is_empty() {
        return Ok(out);
    }
    let marks = vec!["?"; ips.len()].join(", ");
    let sql = format!(
        "SELECT e.ip AS ip, COALESCE(e.pppoe_user, '') AS user, COALESCE(o.name, '') AS onu
         FROM pppoe_session_events e LEFT JOIN onus o ON o.id = e.onu_id
         WHERE e.ip IN ({marks}) AND e.event = 'up' ORDER BY e.at DESC"
    );
    let binds: Vec<Cell> = ips.iter().map(|i| Cell::Text(i.clone())).collect();
    for r in all(conn, &sql, &binds)? {
        out.entry(text(&r, "ip").to_string())
            .or_insert_with(|| (text(&r, "user").to_string(), text(&r, "onu").to_string()));
    }
    Ok(out)
}

fn clients(conn: &Connection, a: &Args, exporter: &str, now: OffsetDateTime) -> Sql<Value> {
    let (key, hours, ..) = a.range;
    let (since, iso) = db::timestamps(now - Duration::hours(hours.max(2)));
    let mut filter = Filter::since(&since);
    filter.exporter(exporter);
    if let Some(service) = &a.service {
        filter.and("service", Cell::Text(service.clone()));
    }
    if !a.needle.is_empty() {
        filter.binds.push(Cell::Text(format!("%{}%", a.needle)));
        let n = filter.binds.len();
        filter.clause.push_str(&format!(" AND client_ip LIKE ?{n}"));
    }
    let sql = format!(
        "SELECT client_ip, SUM(down_bytes) AS d, SUM(up_bytes) AS u FROM flow_client_hours
         WHERE {} GROUP BY client_ip ORDER BY SUM(down_bytes + up_bytes) DESC LIMIT 50",
        filter.clause
    );
    let rows = all(conn, &sql, &filter.binds)?;
    let ips: Vec<String> = rows.iter().map(|r| text(r, "client_ip").into()).collect();

    let mut top: HashMap<String, Vec<(String, i64)>> = HashMap::new();
    if !ips.is_empty() {
        let mut filter = Filter::since(&since);
        let marks: Vec<String> = ips
            .iter()
            .map(|ip| {
                filter.binds.push(Cell::Text(ip.clone()));
                format!("?{}", filter.binds.len())
            })
            .collect();
        filter
            .clause
            .push_str(&format!(" AND client_ip IN ({})", marks.join(", ")));
        filter.exporter(exporter);
        let sql = format!(
            "SELECT client_ip, service, SUM(down_bytes + up_bytes) AS t FROM flow_client_hours
             WHERE {} GROUP BY client_ip, service",
            filter.clause
        );
        for r in all(conn, &sql, &filter.binds)? {
            top.entry(text(&r, "client_ip").into())
                .or_default()
                .push((text(&r, "service").into(), int(&r, "t")));
        }
    }
    let names = labels(conn, &ips)?;
    let list: Vec<Value> = rows
        .iter()
        .map(|r| {
            let ip = text(r, "client_ip");
            let mut services = top.remove(ip).unwrap_or_default();
            services.sort_by_key(|s| -s.1);
            let services: Vec<Value> = services
                .into_iter()
                .take(3)
                .map(|(s, t)| json!({"service": s, "total": t}))
                .collect();
            let (user, onu) = names.get(ip).cloned().unwrap_or_default();
            json!({"ip": ip, "down": int(r, "d"), "up": int(r, "u"),
                   "total": int(r, "d") + int(r, "u"), "user": user, "onu": onu,
                   "top_services": services})
        })
        .collect();
    let since = format!("{iso}+00:00");
    Ok(json!({"success": true, "range": key, "since": since, "clients": list}))
}

fn client(
    conn: &Connection,
    a: &Args,
    ip: &str,
    exporter: &str,
    now: OffsetDateTime,
) -> Sql<Value> {
    let hours = a.range.1;
    let since = db::timestamps(now - Duration::hours(hours.max(2))).0;
    let mut filter = Filter::since(&since);
    filter.and("client_ip", Cell::Text(ip.into()));
    filter.exporter(exporter);
    let sql = format!(
        "SELECT ts, service, down_bytes, up_bytes, exporter, client_ip, id
         FROM flow_client_hours WHERE {}",
        filter.clause
    );
    // Urutan kemunculan menentukan urutan layanan dengan total sama.
    let mut totals: Vec<(String, i64, i64)> = Vec::new();
    let mut by_ts: BTreeMap<String, HashMap<String, (i64, i64)>> = BTreeMap::new();
    for r in all(conn, &sql, &filter.binds)? {
        let service = text(&r, "service").to_string();
        let (d, u) = (int(&r, "down_bytes"), int(&r, "up_bytes"));
        match totals.iter_mut().find(|t| t.0 == service) {
            Some(t) => {
                t.1 += d;
                t.2 += u;
            }
            None => totals.push((service.clone(), d, u)),
        }
        let cell = by_ts
            .entry(text(&r, "ts").to_string())
            .or_default()
            .entry(service)
            .or_default();
        cell.0 += d;
        cell.1 += u;
    }
    totals.sort_by_key(|t| -(t.1 + t.2));
    let top: HashSet<&str> = totals.iter().take(TOP).map(|t| t.0.as_str()).collect();
    let mut names: Vec<&str> = totals.iter().take(TOP).map(|t| t.0.as_str()).collect();
    let merged = totals.len() > TOP;
    if merged {
        names.push(REST);
    }
    let series: Vec<Value> = by_ts
        .iter()
        .map(|(ts, cells)| {
            let mut point = Row::new();
            point.insert("ts".into(), utc(ts));
            let mut rest = (0, 0);
            for (service, &(d, u)) in cells {
                if top.contains(service.as_str()) {
                    point.insert(service.clone(), json!([d, u]));
                } else {
                    rest.0 += d;
                    rest.1 += u;
                }
            }
            if merged {
                point.insert(REST.into(), json!([rest.0, rest.1]));
            }
            Value::Object(point)
        })
        .collect();
    let services: Vec<Value> = totals
        .iter()
        .map(|(s, d, u)| json!({"service": s, "down": d, "up": u, "total": d + u}))
        .collect();
    let (user, onu) = labels(conn, &[ip.to_string()])?
        .remove(ip)
        .unwrap_or_default();
    Ok(
        json!({"success": true, "ip": ip, "user": user, "onu": onu, "services": services,
               "series_names": names, "series": series, "step": 3600}),
    )
}

fn interfaces(
    conn: &Connection,
    device: Option<i64>,
    exporter: &str,
    now: OffsetDateTime,
) -> Sql<Value> {
    let since = db::timestamps(now - Duration::days(3)).0;
    let mut filter = Filter::since(&since);
    filter.exporter(exporter);
    let sql = format!(
        "SELECT DISTINCT exporter, if_index FROM flow_buckets WHERE {}",
        filter.clause
    );
    let mut out: Vec<Exporter> = Vec::new();
    for r in all(conn, &sql, &filter.binds)? {
        let (ip, index) = (text(&r, "exporter").to_string(), int(&r, "if_index"));
        let bind = [Cell::Text(ip.clone())];
        let snmp = all(
            conn,
            "SELECT id, name FROM snmp_devices WHERE flow_ip = ?1 OR host = ?1 LIMIT 1",
            &bind,
        )?;
        let at = match out.iter().position(|e| e.0 == ip) {
            Some(at) => at,
            None => {
                let name = match snmp.first() {
                    Some(d) => text(d, "name").to_string(),
                    None => all(
                        conn,
                        "SELECT name FROM mikrotik_devices WHERE host = ?1 LIMIT 1",
                        &bind,
                    )?
                    .first()
                    .map_or_else(|| ip.clone(), |m| text(m, "name").to_string()),
                };
                out.push((ip.clone(), name, Vec::new()));
                out.len() - 1
            }
        };
        let owner = device.or_else(|| snmp.first().map(|d| int(d, "id")));
        let port = match owner.filter(|_| index != 0) {
            Some(id) => all(
                conn,
                "SELECT name FROM snmp_ports WHERE device_id = ?1 AND if_index = ?2 LIMIT 1",
                &[Cell::Integer(id), Cell::Integer(index)],
            )?
            .into_iter()
            .next(),
            None => None,
        };
        let name = match port {
            Some(mut p) => p.remove("name").unwrap_or_default(),
            None if index != 0 => json!(format!("ifIndex {index}")),
            None => json!("-"),
        };
        out[at].2.push((index, name));
    }
    let exporters: Vec<Value> = out
        .into_iter()
        .map(|(ip, name, mut list)| {
            list.sort_by_key(|i| i.0);
            let list: Vec<Value> = list
                .into_iter()
                .map(|(i, n)| json!({"if_index": i, "name": n}))
                .collect();
            json!({"exporter": ip, "name": name, "interfaces": list})
        })
        .collect();
    Ok(json!({"success": true, "exporters": exporters}))
}

pub fn render(
    conn: &Connection,
    page: &FlowPage,
    now: OffsetDateTime,
) -> Sql<Option<(StatusCode, Value)>> {
    let (FlowPage::Overview(a)
    | FlowPage::Clients(a)
    | FlowPage::Client(_, a)
    | FlowPage::Interfaces(a)) = page;
    let Some((device, exporter)) = exporter_of(conn, a)? else {
        return Ok(None);
    };
    let body = match page {
        FlowPage::Overview(_) => overview(conn, a, &exporter, now)?,
        FlowPage::Clients(_) => clients(conn, a, &exporter, now)?,
        FlowPage::Client(ip, _) => client(conn, a, ip, &exporter, now)?,
        FlowPage::Interfaces(_) => interfaces(conn, device, &exporter, now)?,
    };
    Ok(Some((StatusCode::OK, body)))
}
