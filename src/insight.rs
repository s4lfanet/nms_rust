//! Riwayat trafik & metrik, template, profil TR069, pengaturan ZTP, dan
//! ringkasan kinerja gangguan.

use crate::{
    config::Config,
    db::timestamps,
    olt::{self, fallback, rows, text, utc},
};
use axum::http::StatusCode;
use rusqlite::{Connection, Result as Sql};
use serde_json::{json, Map, Value};
use time::{Duration, OffsetDateTime};

type Row = Map<String, Value>;

#[derive(Clone, PartialEq, Debug)]
pub enum InsightPage {
    TrafficMeta,
    TrafficHistory {
        olt: i64,
        port_type: String,
        port_name: String,
        period: String,
    },
    Metrics {
        kind: String,
        olt: i64,
        onu: i64,
        hours: i64,
    },
    Templates,
    Tr069,
    Ztp,
    IncidentReport(i64),
}

fn number(text: &str) -> Option<i64> {
    if text.is_empty() || text.len() > 9 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

pub fn page(path: &str, query: Option<&str>) -> Option<InsightPage> {
    let arg = |name: &str| {
        form_urlencoded::parse(query.unwrap_or("").as_bytes())
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.into_owned())
    };
    let int = |name: &str, default: i64| arg(name).map_or(Some(default), |v| number(&v));
    Some(match path {
        "/api/traffic/meta" => InsightPage::TrafficMeta,
        "/api/traffic/history" => InsightPage::TrafficHistory {
            olt: number(&arg("olt_id")?).filter(|v| *v != 0)?,
            port_type: arg("port_type").unwrap_or_else(|| "pon".into()),
            port_name: arg("port_name").filter(|v| !v.is_empty())?,
            period: arg("period").unwrap_or_else(|| "1d".into()),
        },
        "/api/metrics/history" => InsightPage::Metrics {
            kind: arg("type").unwrap_or_else(|| "rx_power".into()),
            olt: int("olt_id", 0)?,
            onu: int("onu_id", 0)?,
            hours: int("hours", 24)?,
        },
        "/api/template" => InsightPage::Templates,
        "/api/tr069" => InsightPage::Tr069,
        "/api/ztp-config" => InsightPage::Ztp,
        "/api/incidents/report" => InsightPage::IncidentReport(int("days", 30)?.clamp(1, 365)),
        _ => return None,
    })
}

fn traffic_meta(conn: &Connection) -> Sql<Value> {
    let mut olts = rows(
        conn,
        "SELECT id, name FROM olts WHERE cli_username IS NOT NULL AND cli_username != ''
         ORDER BY name",
        [],
    )?;
    for olt in &mut olts {
        let id = olt["id"].as_i64().unwrap_or(0);
        let uplinks = rows(
            conn,
            "SELECT port_name, admin_status FROM olt_uplinks
             WHERE olt_id = ?1 AND port_name != '' ORDER BY port_number",
            [id],
        )?;
        let pons = rows(
            conn,
            "SELECT port_name, onu_count, onu_online, admin_status FROM olt_pon_ports
             WHERE olt_id = ?1 AND port_name != '' ORDER BY port_number",
            [id],
        )?;
        olt.insert("uplinks".into(), json!(uplinks));
        olt.insert("pon_ports".into(), json!(pons));
    }
    Ok(json!({"success": true, "olts": olts}))
}

/// round(x, 3) Python.
fn round3(value: f64) -> f64 {
    format!("{value:.3}").parse().unwrap_or(value)
}

fn traffic_history(
    conn: &Connection,
    olt: i64,
    port_type: &str,
    port_name: &str,
    period: &str,
    now: OffsetDateTime,
) -> Sql<Option<Value>> {
    let (quarters, bucket) = match period {
        "live" => (1, 300),
        "1h" => (4, 300),
        "6h" => (24, 900),
        "3d" => (288, 3600),
        "7d" => (672, 7200),
        "30d" => (2880, 21600),
        _ => (96, 1800),
    };
    let since = timestamps(now - Duration::minutes(quarters * 15)).0;
    let params = rusqlite::params![olt, port_type, port_name, since];
    let mut points = Vec::new();
    let has_data;
    if quarters > 672 {
        let found = rows(
            conn,
            "SELECT hour_start AS t, rx_mbps_avg AS rx, tx_mbps_avg AS tx FROM traffic_log_hourly
             WHERE olt_id = ?1 AND port_type = ?2 AND port_name = ?3 AND hour_start >= ?4
             ORDER BY hour_start",
            params,
        )?;
        for mut row in found {
            let (Some(rx), Some(tx)) = (row["rx"].as_f64(), row["tx"].as_f64()) else {
                return Ok(None);
            };
            utc(&mut row, "t", "+00:00");
            points.push(json!({"t": row["t"], "rx": round3(rx), "tx": round3(tx)}));
        }
        has_data = !points.is_empty();
    } else {
        let found = rows(
            conn,
            "SELECT CAST(strftime('%s', recorded_at) AS INTEGER) AS at,
                    COALESCE(rx_mbps, 0) AS rx, COALESCE(tx_mbps, 0) AS tx FROM traffic_logs
             WHERE olt_id = ?1 AND port_type = ?2 AND port_name = ?3 AND recorded_at >= ?4
             ORDER BY recorded_at",
            params,
        )?;
        has_data = !found.is_empty();
        let mut buckets = std::collections::BTreeMap::<i64, (f64, f64, u32)>::new();
        for row in &found {
            let Some(at) = row["at"].as_i64() else {
                return Ok(None);
            };
            let sum = buckets.entry(at.div_euclid(bucket) * bucket).or_default();
            sum.0 += row["rx"].as_f64().unwrap_or(0.0);
            sum.1 += row["tx"].as_f64().unwrap_or(0.0);
            sum.2 += 1;
        }
        for (key, (rx, tx, count)) in buckets {
            let Ok(at) = OffsetDateTime::from_unix_timestamp(key) else {
                return Ok(None);
            };
            let count = f64::from(count);
            points.push(json!({
                "t": format!("{}+00:00", timestamps(at).1),
                "rx": round3(rx / count), "tx": round3(tx / count),
            }));
        }
    }
    Ok(Some(json!({
        "success": true, "period": period, "points": points, "has_data": has_data
    })))
}

fn metrics(
    conn: &Connection,
    kind: &str,
    olt: i64,
    onu: i64,
    hours: i64,
    now: OffsetDateTime,
) -> Sql<Option<Value>> {
    let Some(since) = now.checked_sub(Duration::hours(hours)) else {
        return Ok(None);
    };
    let mut data = rows(
        conn,
        "SELECT value, recorded_at AS time, metric_type AS type FROM metric_history
         WHERE recorded_at >= ?1 AND (?2 = '' OR metric_type = ?2)
           AND (?3 = 0 OR olt_id = ?3) AND (?4 = 0 OR onu_id = ?4)
         ORDER BY recorded_at LIMIT 500",
        rusqlite::params![timestamps(since).0, kind, olt, onu],
    )?;
    for row in &mut data {
        utc(row, "time", "+00:00");
    }
    Ok(Some(json!({"success": true, "data": data})))
}

fn templates(conn: &Connection) -> Sql<Value> {
    let mut list = rows(
        conn,
        "SELECT id, name, vendor, model, onu_type, tcont_profile, traffic_profile, vlan,
                description, config, created_at FROM templates ORDER BY name",
        [],
    )?;
    for row in &mut list {
        fallback(row, &["config"], json!(""));
        utc(row, "created_at", "");
    }
    Ok(json!(list))
}

fn tr069(conn: &Connection, cfg: &Config) -> Sql<Value> {
    let mut list = rows(
        conn,
        "SELECT p.id AS id, p.name AS name, p.acs_url AS acs_url,
                p.acs_username AS acs_username, p.acs_password AS acs_password,
                p.default_olt_id AS default_olt_id, p.vlan AS vlan, p.vlan_mode AS vlan_mode,
                o.name AS default_olt_name
         FROM tr069_profiles p LEFT JOIN olts o ON o.id = p.default_olt_id",
        [],
    )?;
    for row in &mut list {
        let stored = olt::decrypt(cfg, text(&row["acs_password"]));
        let masked = if stored.is_empty() { "" } else { "***" };
        row.insert("acs_password".into(), json!(masked));
        fallback(row, &["vlan_mode"], json!("tag"));
    }
    Ok(json!(list))
}

fn ztp(conn: &Connection) -> Sql<Value> {
    let config: Row = rows(
        conn,
        "SELECT key, value FROM system_config WHERE key LIKE 'ztp_%'",
        [],
    )?
    .into_iter()
    .map(|r| (text(&r["key"]).to_string(), r["value"].clone()))
    .collect();
    let value = |key: &str| config.get(key).map(text).unwrap_or("");
    let ids = |key: &str| -> Vec<i64> {
        value(key)
            .split(',')
            .filter_map(|x| number(x.trim()))
            .collect()
    };
    let mode = Some(value("ztp_vlan_mode")).filter(|v| !v.is_empty());
    let olts = rows(conn, "SELECT id, name FROM olts ORDER BY name", [])?;
    Ok(json!({"success": true, "olts": olts, "config": {
        "ztp_enabled": value("ztp_enabled") == "true",
        "ztp_vlans": ids("ztp_vlans"),
        "ztp_vlan_mode": mode.unwrap_or("tag"),
        "ztp_profile": value("ztp_profile"),
        "ztp_traffic_profile": value("ztp_traffic_profile"),
        "ztp_epon_sla": value("ztp_epon_sla"),
        "ztp_allowed_olts": ids("ztp_allowed_olts"),
    }}))
}

/// Mikrodetik sejak epoch dari kolom waktu.
fn micros(column: &str) -> String {
    format!(
        "CAST(strftime('%s', {column}) AS INTEGER) * 1000000
         + CAST(substr({column}, 21, 6) AS INTEGER)"
    )
}

struct Node {
    kind: Value,
    id: Value,
    name: Value,
    count: i64,
    customers: i64,
}

fn incident_report(conn: &Connection, days: i64, now: OffsetDateTime) -> Sql<Option<Value>> {
    let mut ttr = 3;
    let stored = rows(
        conn,
        "SELECT value FROM system_config WHERE key = 'escalation_ttr_hours'",
        [],
    )?;
    if let Some(value) = stored.first().map(|r| text(&r["value"])) {
        if !value.is_empty() {
            let Some(hours) = number(value) else {
                return Ok(None);
            };
            ttr = hours.clamp(1, 72);
        }
    }
    let found = rows(
        conn,
        &format!(
            "SELECT node_type, node_id, node_name, cause, status, resolved_by, peak_affected,
                    {} AS opened, {} AS acked, {} AS resolved
             FROM incidents WHERE opened_at >= ?1 AND status != 'merged'",
            micros("opened_at"),
            micros("acknowledged_at"),
            micros("resolved_at"),
        ),
        [timestamps(now - Duration::days(days)).0],
    )?;
    let now = (now.unix_timestamp_nanos() / 1000) as i64;
    let minutes = |from: i64, to: i64| (to - from) as f64 / 1e6 / 60.0;
    let (mut active, mut handled, mut recovered, mut breaches) = (0, 0, 0, 0);
    let (mut repair, mut answer) = (Vec::new(), Vec::new());
    let mut causes = [("power", 0), ("fiber", 0), ("mixed", 0)];
    let mut nodes: Vec<Node> = Vec::new();
    let mut techs: Vec<(String, i64, f64)> = Vec::new();
    for row in &found {
        let Some(opened) = row["opened"].as_i64() else {
            return Ok(None);
        };
        let resolved = row["resolved"].as_i64();
        let by = text(&row["resolved_by"]);
        let status = text(&row["status"]);
        if status == "resolved" && !by.is_empty() {
            let Some(resolved) = resolved else {
                return Ok(None);
            };
            handled += 1;
            let spent = minutes(opened, resolved);
            repair.push(spent);
            match techs.iter_mut().find(|t| t.0 == by) {
                Some(tech) => {
                    tech.1 += 1;
                    tech.2 += spent;
                }
                None => techs.push((by.to_string(), 1, spent)),
            }
        } else if status == "resolved" {
            recovered += 1;
        }
        if let Some(acked) = row["acked"].as_i64() {
            answer.push(minutes(opened, acked));
        }
        if minutes(opened, resolved.unwrap_or(now)) > (ttr * 60) as f64 {
            breaches += 1;
        }
        if ["open", "acknowledged", "en_route", "on_site"].contains(&status) {
            active += 1;
        }
        let cause = causes.iter().position(|c| row["cause"] == c.0).unwrap_or(2);
        causes[cause].1 += 1;
        let affected = row["peak_affected"].as_i64().unwrap_or(0);
        match nodes
            .iter_mut()
            .find(|n| n.kind == row["node_type"] && n.id == row["node_id"])
        {
            Some(node) => {
                node.count += 1;
                node.customers += affected;
            }
            None => nodes.push(Node {
                kind: row["node_type"].clone(),
                id: row["node_id"].clone(),
                name: row["node_name"].clone(),
                count: 1,
                customers: affected,
            }),
        }
    }
    let average = |list: &[f64]| {
        (!list.is_empty())
            .then(|| (list.iter().sum::<f64>() / list.len() as f64).round_ties_even() as i64)
    };
    nodes.sort_by_key(|n| (-n.count, -n.customers));
    let top: Vec<Value> = nodes
        .iter()
        .take(10)
        .map(|n| {
            json!({"node_type": n.kind, "node_id": n.id, "node_name": n.name, "count": n.count,
                   "customers": n.customers})
        })
        .collect();
    let mut technicians: Vec<(String, i64, i64)> = techs
        .into_iter()
        .map(|(name, count, total)| {
            let mean = (total / count as f64).round_ties_even() as i64;
            (name, count, mean)
        })
        .collect();
    technicians.sort_by_key(|t| (-t.1, t.2));
    let technicians: Vec<Value> = technicians
        .into_iter()
        .map(|(name, count, mean)| json!({"name": name, "resolved": count, "avg_minutes": mean}))
        .collect();
    let causes: Row = causes
        .iter()
        .map(|(name, count)| (name.to_string(), json!(count)))
        .collect();
    Ok(Some(json!({
        "success": true, "days": days, "ttr_hours": ttr,
        "total": found.len(), "active": active,
        "resolved_handled": handled, "resolved_self": recovered,
        "mttr_minutes": average(&repair), "mtta_minutes": average(&answer),
        "ttr_breaches": breaches,
        "causes": causes, "top_nodes": top, "technicians": technicians,
    })))
}

/// None = diteruskan ke Python (tak berizin atau data di luar perkiraan).
pub fn render(
    conn: &Connection,
    cfg: &Config,
    page: &InsightPage,
    user: i64,
    now: OffsetDateTime,
) -> Sql<Option<(StatusCode, Value)>> {
    let permission = match page {
        InsightPage::Templates => Some("manage_templates"),
        InsightPage::Ztp => Some("settings_ip_olts"),
        _ => None,
    };
    if let Some(permission) = permission {
        if !crate::misc::access(conn, user, permission)?.1 {
            return Ok(None);
        }
    }
    let body = match page {
        InsightPage::TrafficMeta => Some(traffic_meta(conn)?),
        InsightPage::TrafficHistory {
            olt,
            port_type,
            port_name,
            period,
        } => traffic_history(conn, *olt, port_type, port_name, period, now)?,
        InsightPage::Metrics {
            kind,
            olt,
            onu,
            hours,
        } => metrics(conn, kind, *olt, *onu, *hours, now)?,
        InsightPage::Templates => Some(templates(conn)?),
        InsightPage::Tr069 => Some(tr069(conn, cfg)?),
        InsightPage::Ztp => Some(ztp(conn)?),
        InsightPage::IncidentReport(days) => incident_report(conn, *days, now)?,
    };
    Ok(body.map(|body| (StatusCode::OK, body)))
}
