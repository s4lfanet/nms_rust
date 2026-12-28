//! GET /api/all-onus (routes_dashboard.py::api_all_onus).

use crate::ftth::export::Csv;
use rusqlite::{
    params_from_iter, types::Value as Sqlv, Connection, OptionalExtension, Result as Sql,
};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Clone, Debug, PartialEq)]
pub struct Query {
    olt: Option<i64>,
    status: String,
    pon: String,
    signal: String,
    vendor: String,
    search: String,
    page: i64,
    page_size: i64,
    sort_by: String,
    descending: bool,
}

fn digits(text: &str) -> Option<i64> {
    (!text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

impl Query {
    /// None = angka yang tidak lazim; Python yang menjawab.
    pub fn parse(query: Option<&str>) -> Option<Query> {
        let mut args: HashMap<String, String> = HashMap::new();
        for (k, v) in form_urlencoded::parse(query.unwrap_or("").as_bytes()) {
            args.entry(k.into_owned()).or_insert_with(|| v.into_owned());
        }
        let get = |k: &str, d: &str| args.get(k).map_or(d, String::as_str).to_string();
        let olt = match get("olt", "all").as_str() {
            "all" => None,
            v => Some(digits(v)?),
        };
        Some(Query {
            olt,
            status: get("status", "all"),
            pon: get("pon", "all"),
            signal: get("signal", "all"),
            vendor: get("vendor", "all"),
            search: get("search", "").trim().to_string(),
            page: digits(&get("page", "1"))?.clamp(1, 1_000_000_000),
            page_size: digits(&get("page_size", "20"))?.clamp(1, 200),
            sort_by: get("sort_by", ""),
            descending: get("sort_dir", "asc") == "desc",
        })
    }
}

struct Range {
    min: f64,
    max: f64,
    color: Option<String>,
    label: Option<String>,
    raw_min: Value,
    raw_max: Value,
}

impl Range {
    fn color(&self) -> &str {
        self.color.as_deref().unwrap_or("gray")
    }
}

const DEFAULT_RANGES: &str = r#"[
    {"min": -25, "max": 0, "color": "green", "label": "Good"},
    {"min": -28, "max": -25, "color": "yellow", "label": "Warning"},
    {"min": -99, "max": -28, "color": "red", "label": "Critical"}
]"#;

fn parse_range(item: &Value) -> Option<Range> {
    let text = |k: &str| match item.get(k) {
        None => Some(None),
        Some(Value::String(s)) => Some(Some(s.clone())),
        Some(_) => None,
    };
    Some(Range {
        min: item.get("min")?.as_f64()?,
        max: item.get("max")?.as_f64()?,
        color: text("color")?,
        label: text("label")?,
        raw_min: item.get("min")?.clone(),
        raw_max: item.get("max")?.clone(),
    })
}

/// None = pengaturan warna berbentuk tidak lazim.
fn ranges(conn: &Connection) -> Sql<Option<Vec<Range>>> {
    let stored: Option<String> = conn
        .query_row(
            "SELECT value FROM system_config WHERE key = 'rx_color_ranges'",
            [],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    let parsed: Value = stored
        .filter(|s| !s.is_empty())
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| serde_json::from_str(DEFAULT_RANGES).unwrap_or_default());
    Ok(parsed
        .as_array()
        .and_then(|list| list.iter().map(parse_range).collect()))
}

#[derive(Default)]
struct Filter {
    clauses: Vec<String>,
    values: Vec<Sqlv>,
}

impl Filter {
    fn add(&mut self, clause: impl Into<String>, values: impl IntoIterator<Item = Sqlv>) {
        self.clauses.push(clause.into());
        self.values.extend(values);
    }

    fn sql(&self) -> String {
        if self.clauses.is_empty() {
            String::new()
        } else {
            format!(" WHERE {}", self.clauses.join(" AND "))
        }
    }
}

const OPEN_ANOMALY: &str = "onus.id IN (SELECT onu_id FROM onu_anomaly WHERE resolved_at IS NULL)";

/// None = pon berisi angka yang tidak lazim.
fn filter(
    conn: &Connection,
    q: &Query,
    ranges: &[Range],
    lowest: Option<&Range>,
) -> Sql<Option<Filter>> {
    let mut f = Filter::default();
    let text = |s: &str| Sqlv::Text(s.to_string());
    if let Some(olt) = q.olt {
        f.add("onus.olt_id = ?", [Sqlv::Integer(olt)]);
    }
    match q.status.as_str() {
        "" | "all" => {}
        "problem" => f.add("onus.status IN ('los', 'offline', 'dyinggasp')", []),
        status => f.add("onus.status = ?", [text(status)]),
    }
    if q.pon != "all" && q.olt.is_some() {
        let parts: Vec<&str> = q.pon.split('/').collect();
        let numbers: Vec<Option<i64>> = parts.iter().map(|p| digits(p)).collect();
        // int() Python juga menerima bentuk seperti " 1"; serahkan itu ke Python.
        let odd = |p: &&str| digits(p).is_none() && p.trim().parse::<i64>().is_ok();
        if parts.iter().any(odd) {
            return Ok(None);
        }
        match numbers.as_slice() {
            [Some(frame), Some(slot), Some(port)] => f.add(
                "onus.frame = ? AND onus.slot = ? AND onus.port = ?",
                [*frame, *slot, *port].map(Sqlv::Integer),
            ),
            [_, Some(slot)] if parts[0] == "slot" => f.add("onus.slot = ?", [Sqlv::Integer(*slot)]),
            _ => {}
        }
    }
    match q.signal.as_str() {
        "" | "all" => {}
        "na" => f.add("onus.onu_rx_power IS NULL", []),
        "los_na" => f.add("(onus.status = 'los' OR onus.onu_rx_power IS NULL)", []),
        "anomaly" => f.add(OPEN_ANOMALY, []),
        color => {
            let mut any = Vec::new();
            let mut values = Vec::new();
            for r in ranges.iter().filter(|r| r.color() == color) {
                any.push("(onus.onu_rx_power >= ? AND onus.onu_rx_power < ?)");
                values.extend([Sqlv::Real(r.min), Sqlv::Real(r.max)]);
            }
            if let Some(low) = lowest.filter(|r| r.color() == color) {
                any.push("onus.onu_rx_power < ?");
                values.push(Sqlv::Real(low.min));
            }
            if !any.is_empty() {
                f.add(format!("({})", any.join(" OR ")), values);
            }
        }
    }
    const VENDORS: [(&str, &str); 4] = [
        ("zte", "ZTEG"),
        ("fiberhome", "FHTT"),
        ("huawei", "HWTC"),
        ("nokia", "ALCL"),
    ];
    if let Some((_, prefix)) = VENDORS.iter().find(|(v, _)| *v == q.vendor) {
        f.add(
            "lower(onus.serial_number) LIKE lower(?)",
            [text(&format!("{prefix}%"))],
        );
    } else if q.vendor == "other" {
        for (_, prefix) in VENDORS {
            f.add(
                "lower(onus.serial_number) NOT LIKE lower(?)",
                [text(&format!("{prefix}%"))],
            );
        }
    }
    if !q.search.is_empty() {
        let like = format!("%{}%", q.search);
        let olts = conn
            .prepare("SELECT id FROM olts WHERE lower(name) LIKE lower(?1)")?
            .query_map([&like], |r| r.get::<_, i64>(0))?
            .collect::<Sql<Vec<_>>>()?;
        let columns = [
            "name",
            "serial_number",
            "description",
            "pppoe",
            "actual_type",
        ];
        let mut any: Vec<String> = columns
            .iter()
            .map(|c| format!("lower(onus.{c}) LIKE lower(?)"))
            .collect();
        let mut values: Vec<Sqlv> = columns.iter().map(|_| text(&like)).collect();
        if !olts.is_empty() {
            any.push(format!(
                "onus.olt_id IN ({})",
                vec!["?"; olts.len()].join(", ")
            ));
            values.extend(olts.into_iter().map(Sqlv::Integer));
        }
        f.add(format!("({})", any.join(" OR ")), values);
    }
    Ok(Some(f))
}

fn order(q: &Query) -> String {
    let column = match q.sort_by.as_str() {
        "olt" => "olt_id",
        "name" => "name",
        "description" => "description",
        "pppoe" => "pppoe",
        "onu_id" => "onu_id",
        "status" => "status",
        "rx_olt" => "rx_power",
        "rx_onu" => "onu_rx_power",
        "sn" => "serial_number",
        "type" => "actual_type",
        "distance" => "distance",
        _ => return " ORDER BY onus.id ASC".into(),
    };
    let direction = if q.descending { "DESC" } else { "ASC" };
    format!(" ORDER BY onus.{column} {direction}")
}

fn percent(part: i64, total: i64) -> f64 {
    let value = part as f64 / total.max(1) as f64 * 100.0;
    format!("{value:.1}").parse().unwrap_or(0.0)
}

fn capitalize(text: &str) -> String {
    let mut chars = text.chars();
    chars.next().map_or_else(String::new, |first| {
        first.to_uppercase().collect::<String>() + &chars.as_str().to_lowercase()
    })
}

fn signal_stats(
    conn: &Connection,
    f: &Filter,
    ranges: &[Range],
    sorted: &[&Range],
) -> Sql<(Value, i64)> {
    let classify = |v: f64| -> &str {
        sorted
            .iter()
            .find(|r| r.min <= v && v < r.max)
            .map(|r| r.color())
            .or_else(|| sorted.last().map(|r| r.color.as_deref().unwrap_or("red")))
            .unwrap_or("red")
    };
    let mut onu: HashMap<&str, i64> = HashMap::new();
    let mut olt: HashMap<&str, i64> = HashMap::new();
    let (mut total, mut los, mut online, mut offline, mut gasp, mut na, mut los_na) =
        (0i64, 0i64, 0i64, 0i64, 0i64, 0i64, 0i64);
    let mut stmt = conn.prepare(&format!(
        "SELECT rx_power, onu_rx_power, status FROM onus{}",
        f.sql()
    ))?;
    let mut rows = stmt.query(params_from_iter(&f.values))?;
    while let Some(r) = rows.next()? {
        let (rx_olt, rx_onu): (Option<f64>, Option<f64>) = (r.get(0)?, r.get(1)?);
        let status: Option<String> = r.get(2)?;
        total += 1;
        if let Some(v) = rx_onu {
            *onu.entry(classify(v)).or_default() += 1;
        }
        if let Some(v) = rx_olt {
            *olt.entry(classify(v)).or_default() += 1;
        }
        match status.as_deref() {
            Some("los") => los += 1,
            Some("online") => online += 1,
            Some("offline") => offline += 1,
            Some("dyinggasp") => gasp += 1,
            _ => {}
        }
        na += i64::from(rx_onu.is_none());
        los_na += i64::from(status.as_deref() == Some("los") || rx_onu.is_none());
    }
    let mut out = Map::new();
    for r in ranges {
        let color = r.color();
        let count = onu.get(color).copied().unwrap_or(0);
        out.insert(
            color.to_string(),
            json!({
                "count": count,
                "pct": percent(count, total),
                "label": r.label.clone().unwrap_or_else(|| capitalize(color)),
                "min": r.raw_min,
                "max": r.raw_max,
                "rx_olt": olt.get(color).copied().unwrap_or(0),
                "rx_onu": count,
            }),
        );
    }
    let anomaly: i64 = {
        let mut with = f.clauses.clone();
        with.push(OPEN_ANOMALY.to_string());
        conn.query_row(
            &format!("SELECT COUNT(*) FROM onus WHERE {}", with.join(" AND ")),
            params_from_iter(&f.values),
            |r| r.get(0),
        )?
    };
    for (key, value) in [
        ("los", json!(los)),
        ("na", json!(na)),
        ("na_pct", json!(percent(na, total))),
        ("los_na", json!(los_na)),
        ("los_na_pct", json!(percent(los_na, total))),
        ("anomaly", json!(anomaly)),
        ("online", json!(online)),
        ("offline", json!(offline)),
        ("dyinggasp", json!(gasp)),
        ("total", json!(total)),
    ] {
        out.insert(key.to_string(), value);
    }
    Ok((Value::Object(out), total))
}

fn iso(stored: Option<String>, suffix: &str) -> Option<String> {
    let text = stored.filter(|s| !s.is_empty())?.replacen(' ', "T", 1);
    let text = text.strip_suffix(".000000").unwrap_or(&text);
    Some(format!("{text}{suffix}"))
}

fn anomaly(conn: &Connection, onu: i64) -> Sql<Value> {
    Ok(conn
        .prepare_cached(
            "SELECT baseline, current, delta, metric, detected_at FROM onu_anomaly
             WHERE resolved_at IS NULL AND onu_id = ?1 ORDER BY id DESC LIMIT 1",
        )?
        .query_row([onu], |r| {
            Ok(json!({
                "baseline": r.get::<_, Option<f64>>(0)?,
                "current": r.get::<_, Option<f64>>(1)?,
                "delta": r.get::<_, Option<f64>>(2)?,
                "metric": r.get::<_, Option<String>>(3)?,
                "detected_at": iso(r.get(4)?, "Z"),
            }))
        })
        .optional()?
        .unwrap_or(Value::Null))
}

fn page_rows(
    conn: &Connection,
    q: &Query,
    f: &Filter,
    olts: &HashMap<i64, (String, String)>,
) -> Sql<Vec<Value>> {
    let sql = format!(
        "SELECT id, olt_id, name, description, pppoe, status, rx_power, onu_rx_power, tx_power,
                serial_number, actual_type, frame, slot, port, onu_id, card, distance,
                technician_id, latitude, longitude, last_seen, last_online, last_offline
         FROM onus{}{} LIMIT {} OFFSET {}",
        f.sql(),
        order(q),
        q.page_size,
        (q.page - 1) * q.page_size
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query(params_from_iter(&f.values))?;
    let mut out = Vec::new();
    while let Some(r) = rows.next()? {
        let id: i64 = r.get(0)?;
        let olt_id: i64 = r.get(1)?;
        let (olt_name, olt_vendor) = olts.get(&olt_id).cloned().unwrap_or_default();
        let number = |i| r.get::<_, Option<i64>>(i);
        let shown = |v: Option<i64>| v.map_or_else(|| "None".to_string(), |v| v.to_string());
        let (frame, slot, port, onu_id) = (number(11)?, number(12)?, number(13)?, number(14)?);
        let technician_id = number(17)?;
        let technician: Option<(Option<String>, Option<String>)> = match technician_id {
            Some(t) => conn
                .prepare_cached("SELECT full_name, phone FROM users WHERE id = ?1")?
                .query_row([t], |r| Ok((r.get(0)?, r.get(1)?)))
                .optional()?,
            None => None,
        };
        let (technician_name, technician_phone) = match technician {
            Some((name, phone)) => (json!(name), json!(phone)),
            None => (json!(""), json!("")),
        };
        let odp = conn
            .prepare_cached(
                "SELECT o.name, p.port_number, p.id, p.customer_name, p.customer_phone
                 FROM ftth_odp_port p LEFT JOIN ftth_odp o ON o.id = p.odp_id
                 WHERE p.onu_id = ?1 ORDER BY p.id LIMIT 1",
            )?
            .query_row([id], |r| {
                Ok([
                    json!(r.get::<_, Option<String>>(0)?.unwrap_or_default()),
                    json!(r.get::<_, Option<i64>>(1)?),
                    json!(r.get::<_, i64>(2)?),
                    json!(r.get::<_, Option<String>>(3)?),
                    json!(r.get::<_, Option<String>>(4)?),
                ])
            })
            .optional()?
            .unwrap_or_else(|| [json!(""), Value::Null, Value::Null, json!(""), json!("")]);
        let [odp_name, odp_port_number, odp_port_id, customer_name, customer_phone] = odp;
        let text = |i| r.get::<_, Option<String>>(i);
        let real = |i| r.get::<_, Option<f64>>(i);
        out.push(json!({
            "id": id, "olt_id": olt_id, "olt_name": olt_name, "olt_vendor": olt_vendor,
            "name": text(2)?, "description": text(3)?, "pppoe": text(4)?,
            "onu_id_str": format!("{}/{}/{}:{}", shown(frame), shown(slot), shown(port), shown(onu_id)),
            "status": text(5)?,
            "rx_power": real(6)?, "onu_rx_power": real(7)?, "tx_power": real(8)?,
            "serial_number": text(9)?, "actual_type": text(10)?,
            "frame": frame, "slot": slot, "port": port, "onu_id": onu_id,
            "card": text(15)?.unwrap_or_default(),
            "distance": number(16)?,
            "technician_id": technician_id,
            "technician_name": technician_name,
            "technician_phone": technician_phone,
            "odp_name": odp_name,
            "odp_port_number": odp_port_number,
            "odp_port_id": odp_port_id,
            "customer_name": customer_name,
            "customer_phone": customer_phone,
            "latitude": real(18)?,
            "longitude": real(19)?,
            "last_seen": iso(text(20)?, "+00:00"),
            "last_online": iso(text(21)?, "+00:00"),
            "last_offline": iso(text(22)?, "+00:00"),
            "rx_anomaly": anomaly(conn, id)?,
        }));
    }
    Ok(out)
}

/// Awalan kartu layanan PON (profiles/*.yaml): Some(true) = EPON.
fn card_epon(card_type: &str) -> Option<bool> {
    let kind = card_type.to_uppercase();
    if kind.starts_with("GTG") || kind.starts_with("GTC") {
        Some(false)
    } else {
        kind.starts_with("ETG").then_some(true)
    }
}

fn entry(frame: i64, slot: i64, port: i64) -> (i64, Value) {
    let value = json!({
        "value": format!("{frame}/{slot}/{port}"),
        "label": format!("PON {port}"),
        "port": port,
    });
    (port, value)
}

fn sorted_ports(mut ports: Vec<(i64, Value)>) -> Vec<Value> {
    ports.sort_by_key(|p| p.0);
    ports.into_iter().map(|p| p.1).collect()
}

/// Daftar port PON per slot untuk dropdown filter.
fn pon_ports(conn: &Connection, olt: i64) -> Sql<Vec<Value>> {
    let cards = conn
        .prepare("SELECT slot, card_type, status, total_ports FROM olt_cards WHERE olt_id = ?1 ORDER BY slot")?
        .query_map([olt], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                r.get::<_, Option<i64>>(3)?.unwrap_or(0),
            ))
        })?
        .collect::<Sql<Vec<_>>>()?;
    let names = conn
        .prepare("SELECT port_name FROM olt_pon_ports WHERE olt_id = ?1")?
        .query_map([olt], |r| r.get::<_, Option<String>>(0))?
        .collect::<Sql<Vec<_>>>()?;
    let used = conn
        .prepare("SELECT DISTINCT frame, slot, port FROM onus WHERE olt_id = ?1")?
        .query_map([olt], |r| {
            Ok((
                r.get::<_, Option<i64>>(0)?,
                r.get::<_, Option<i64>>(1)?,
                r.get::<_, Option<i64>>(2)?,
            ))
        })?
        .collect::<Sql<Vec<_>>>()?;
    let mut out = Vec::new();
    if cards.iter().any(|c| card_epon(&c.1).is_some()) {
        for (slot, card_type, status, total) in cards {
            if card_epon(&card_type).is_none() {
                continue;
            }
            let mut ports = Vec::new();
            let mut seen = BTreeSet::new();
            for name in &names {
                let name = name
                    .as_deref()
                    .unwrap_or("")
                    .replace("gpon-olt_", "")
                    .replace("epon-olt_", "");
                let mut parts = name.split('/').map(|p| p.trim().parse::<i64>());
                if let (Some(Ok(frame)), Some(Ok(pslot)), Some(Ok(port))) =
                    (parts.next(), parts.next(), parts.next())
                {
                    if pslot == slot {
                        seen.insert(port);
                        ports.push(entry(frame, pslot, port));
                    }
                }
            }
            // Meniru Python: port cadangan dan port dari ONU sama-sama hanya
            // dibandingkan dengan OLTPort.
            for port in (1..=total.min(128)).filter(|p| !seen.contains(p)) {
                ports.push(entry(1, slot, port));
            }
            let onu_ports: BTreeSet<i64> = used
                .iter()
                .filter(|u| u.1 == Some(slot))
                .filter_map(|u| u.2)
                .collect();
            for port in onu_ports.into_iter().filter(|p| !seen.contains(p)) {
                ports.push(entry(1, slot, port));
            }
            if !ports.is_empty() {
                out.push(
                    json!({"slot": slot, "card_type": card_type, "card_status": status,
                                "ports": sorted_ports(ports)}),
                );
            }
        }
    } else {
        let mut slots: BTreeMap<i64, Vec<(i64, Value)>> = BTreeMap::new();
        for (frame, slot, port) in used {
            if let (Some(frame), Some(slot), Some(port)) = (frame, slot, port) {
                slots
                    .entry(slot)
                    .or_default()
                    .push(entry(frame, slot, port));
            }
        }
        for (slot, ports) in slots {
            out.push(json!({"slot": slot, "card_type": "", "card_status": "",
                            "ports": sorted_ports(ports)}));
        }
    }
    Ok(out)
}

const EXPORT_HEADER: &str = "OLT Name Description Status Frame Slot Port ONU_ID Serial_Number \
    Actual_Type PPPoE RX_dBm Distance_m Last_Dereg_Reason Technician Latitude Longitude ODP_Name \
    ODP_Port Customer_Name Customer_Phone Last_Seen Last_Online Last_Offline";

/// GET /api/all-onus/export: saringan sama dengan daftar, tanpa saringan vendor.
pub fn export(conn: &Connection, q: &Query) -> Sql<Option<String>> {
    let Some(ranges) = ranges(conn)? else {
        return Ok(None);
    };
    let lowest = ranges.iter().min_by(|a, b| a.min.total_cmp(&b.min));
    let q = Query {
        vendor: "all".into(),
        ..q.clone()
    };
    let Some(f) = filter(conn, &q, &ranges, lowest)? else {
        return Ok(None);
    };
    let mut out = Csv(String::new());
    let header: Vec<Value> = EXPORT_HEADER.split(' ').map(|h| json!(h)).collect();
    if out.line(&header).is_none() {
        return Ok(None);
    }
    let sql = format!(
        "SELECT onus.id,
                (SELECT name FROM olts WHERE id = onus.olt_id),
                onus.name, onus.description, onus.status, onus.frame, onus.slot, onus.port,
                onus.onu_id, onus.serial_number, onus.actual_type, onus.pppoe, onus.onu_rx_power,
                onus.distance, onus.last_dereg_reason,
                (SELECT full_name FROM users WHERE id = onus.technician_id),
                onus.latitude, onus.longitude, onus.last_seen, onus.last_online, onus.last_offline
         FROM onus{}{}",
        f.sql(),
        order(&q)
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query(params_from_iter(&f.values))?;
    while let Some(r) = rows.next()? {
        let id: i64 = r.get(0)?;
        let text = |i| {
            r.get::<_, Option<String>>(i)
                .map(|v| json!(v.unwrap_or_default()))
        };
        let number = |i| r.get::<_, Option<i64>>(i);
        let decimal = |i, places: usize| {
            r.get::<_, Option<f64>>(i)
                .map(|v| v.map_or_else(|| json!(""), |v| json!(format!("{v:.places$}"))))
        };
        let (frame, slot, port, onu_id) = (number(5)?, number(6)?, number(7)?, number(8)?);
        let shown = |v: Option<i64>| v.map_or_else(|| "None".to_string(), |v| v.to_string());
        let ports = conn
            .prepare_cached(
                "SELECT o.name, p.port_number, p.customer_name, p.customer_phone
                 FROM ftth_odp_port p LEFT JOIN ftth_odp o ON o.id = p.odp_id WHERE p.onu_id = ?1",
            )?
            .query_map([id], |r| {
                Ok([
                    json!(r.get::<_, Option<String>>(0)?),
                    json!(r.get::<_, Option<i64>>(1)?),
                    json!(r.get::<_, Option<String>>(2)?),
                    json!(r.get::<_, Option<String>>(3)?),
                ])
            })?
            .collect::<Sql<Vec<_>>>()?;
        // Satu ONU di dua port ODP: Python yang menentukan.
        if ports.len() > 1 {
            return Ok(None);
        }
        let [odp_name, odp_port, customer, phone] = ports
            .into_iter()
            .next()
            .unwrap_or_else(|| [json!(""), json!(""), json!(""), json!("")]);
        let mut line = vec![
            text(1)?,
            text(2)?,
            text(3)?,
            json!(r.get::<_, Option<String>>(4)?),
            json!(frame),
            json!(slot),
            json!(port),
            json!(format!(
                "{}/{}/{}:{}",
                shown(frame),
                shown(slot),
                shown(port),
                shown(onu_id)
            )),
            text(9)?,
            text(10)?,
            text(11)?,
            decimal(12, 2)?,
            json!(r.get::<_, Option<f64>>(13)?),
            text(14)?,
            text(15)?,
            decimal(16, 6)?,
            decimal(17, 6)?,
            odp_name,
            odp_port,
            customer,
            phone,
        ];
        // Kolom jarak bisa INTEGER atau REAL; tulis sesuai jenis simpannya.
        if let rusqlite::types::ValueRef::Integer(v) = r.get_ref(13)? {
            line[12] = json!(v);
        }
        for i in 18..21 {
            line.push(json!(iso(r.get(i)?, "+00:00")));
        }
        if out.line(&line).is_none() {
            return Ok(None);
        }
    }
    Ok(Some(out.0))
}

/// None = ada yang tidak bisa ditiru persis; Python yang menjawab.
pub fn all(conn: &Connection, q: &Query) -> Sql<Option<Value>> {
    let Some(ranges) = ranges(conn)? else {
        return Ok(None);
    };
    let mut sorted: Vec<&Range> = ranges.iter().collect();
    sorted.sort_by(|a, b| b.min.total_cmp(&a.min));
    let Some(f) = filter(conn, q, &ranges, sorted.last().copied())? else {
        return Ok(None);
    };
    let (stats, total) = signal_stats(conn, &f, &ranges, &sorted)?;
    let mut list = Vec::new();
    let mut olts = HashMap::new();
    let mut stmt = conn.prepare("SELECT id, name, vendor FROM olts ORDER BY id")?;
    let mut rows = stmt.query([])?;
    while let Some(r) = rows.next()? {
        let (id, name): (i64, String) = (r.get(0)?, r.get(1)?);
        let vendor = r
            .get::<_, Option<String>>(2)?
            .unwrap_or_default()
            .to_lowercase();
        list.push(json!({"id": id, "name": name}));
        olts.insert(id, (name, vendor));
    }
    let ports = match q.olt {
        Some(olt) => pon_ports(conn, olt)?,
        None => Vec::new(),
    };
    Ok(Some(json!({
        "onus": page_rows(conn, q, &f, &olts)?,
        "signal_stats": stats,
        "olts": list,
        "pon_ports": ports,
        "total": total,
        "page": q.page,
        "page_size": q.page_size,
        "total_pages": ((total + q.page_size - 1) / q.page_size).max(1),
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_query_like_flask() {
        let q = Query::parse(Some("search=onu+1%2F2&page_size=999&olt=3&olt=4")).unwrap();
        assert_eq!(
            (q.search.as_str(), q.page_size, q.olt),
            ("onu 1/2", 200, Some(3))
        );
        assert!(Query::parse(Some("page=abc")).is_none());
        assert_eq!(card_epon("gtgh"), Some(false));
        assert_eq!(card_epon("SMXA"), None);
    }
}
