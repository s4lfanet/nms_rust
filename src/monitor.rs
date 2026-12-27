//! Lonceng notifikasi dan statistik uptime (routes_notifications.py).

use crate::{
    db,
    olt::{fallback, rows, text, utc},
};
use rusqlite::{Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use time::{format_description::FormatItem, macros::format_description, OffsetDateTime};

#[derive(Clone, PartialEq, Debug)]
pub enum MonitorPage {
    Notifications {
        limit: i64,
        unread: bool,
        kind: String,
    },
    OnuUptime {
        onu: i64,
        days: i64,
    },
    OltUptime {
        olt: i64,
        days: i64,
    },
}

const ALARM: &str = "('offline','dyinggasp','los','olt_offline','signal','signal_drop',
    'offline_batch','dyinggasp_batch','los_batch','signal_drop_batch','olt_cpu_high',
    'olt_mem_high','olt_temp_high','olt_backup_failed','odp_outage','outage','mikrotik_down',
    'mikrotik_cpu','mikrotik_temp','snmp_down','snmp_port_down','snmp_port_flap',
    'snmp_port_util','snmp_port_err','snmp_cpu','snmp_temp','snmp_optical','snmp_rule',
    'flow_anomaly','snmp_status','snmp_routing','snmp_wifi','mt_security','job_stale',
    'sync_partial','rx_anomaly','server_health','acs_service','down_detector')";
const UNREGISTER: &str = "('unconfig','unconfigured')";

fn number(text: &str) -> Option<i64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

pub fn page(path: &str, query: Option<&str>) -> Option<MonitorPage> {
    let mut args = BTreeMap::new();
    for (k, v) in form_urlencoded::parse(query.unwrap_or("").as_bytes()) {
        args.entry(k.into_owned()).or_insert_with(|| v.into_owned());
    }
    let arg = |name: &str, default: i64| args.get(name).map_or(Some(default), |v| number(v));
    if path == "/api/notifications" {
        return Some(MonitorPage::Notifications {
            limit: arg("limit", 50)?.min(100_000),
            unread: args.get("unread").is_some_and(|v| v == "true"),
            kind: args.get("type").cloned().unwrap_or_default(),
        });
    }
    let (scope, id) = path.strip_prefix("/api/uptime/")?.split_once('/')?;
    let id = number(id)?;
    let days = arg("range", 30).filter(|d| (1..=36_500).contains(d))?;
    match scope {
        "onu" => Some(MonitorPage::OnuUptime { onu: id, days }),
        "olt" => Some(MonitorPage::OltUptime { olt: id, days }),
        _ => None,
    }
}

fn scalar<T: rusqlite::types::FromSql>(
    conn: &Connection,
    sql: &str,
    params: impl rusqlite::Params,
) -> Sql<Option<T>> {
    conn.query_row(sql, params, |r| r.get(0)).optional()
}

fn notifications(conn: &Connection, user: i64, limit: i64, unread: bool, kind: &str) -> Sql<Value> {
    let alarm = ALARM;
    // Peran tanpa all_olt hanya melihat notifikasi umum atau yang menyebut id perannya.
    let role: Option<(i64, String)> = conn
        .query_row(
            "SELECT r.id, COALESCE(r.permissions, '') FROM users u JOIN roles r ON r.id = u.role_id
             WHERE u.id = ?1",
            [user],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let restrict = role
        .filter(|(_, p)| !p.split(',').any(|p| p.trim() == "all_olt"))
        .map(|(id, _)| format!("%{id}%"));
    let by_kind = match kind {
        "alarm" => format!("category IN {alarm}"),
        "unregister" => format!("category IN {UNREGISTER}"),
        "general" => format!("(category NOT IN {alarm} AND category NOT IN {UNREGISTER})"),
        _ => "1".to_string(),
    };
    let only_unread = if unread { "is_read = 0" } else { "1" };
    let mut list = rows(
        conn,
        &format!(
            "SELECT id, severity, category, title, message, is_read, acknowledged,
                    acknowledged_by, acknowledged_at, resolved, resolved_at, olt_id, onu_id,
                    target_type, target_id, created_at
             FROM notifications
             WHERE {only_unread} AND {by_kind}
               AND (?1 IS NULL OR target_roles = '' OR target_roles LIKE ?1)
             ORDER BY created_at DESC LIMIT ?2"
        ),
        rusqlite::params![restrict, limit],
    )?;
    for row in &mut list {
        let category = text(&row["category"]).to_string();
        let quoted = format!("'{category}'");
        let group = if alarm.contains(&quoted) && !category.contains('\'') {
            "alarm"
        } else if category == "unconfig" || category == "unconfigured" {
            "unregister"
        } else {
            "general"
        };
        row.insert("type".into(), json!(group));
        for key in ["is_read", "acknowledged", "resolved"] {
            let value = row[key].as_i64().map(|v| v != 0);
            row.insert(key.into(), json!(value));
        }
        for key in ["acknowledged_at", "resolved_at", "created_at"] {
            utc(row, key, "+00:00");
        }
        let mut incident: Option<i64> = None;
        let target = row["target_id"].as_i64().filter(|id| *id != 0);
        if let (true, Some(target)) = (category == "odp_outage" || category == "outage", target) {
            incident = scalar(
                conn,
                "SELECT id FROM incidents WHERE node_type IS ?1 AND node_id = ?2
                 ORDER BY id DESC LIMIT 1",
                rusqlite::params![row["target_type"].as_str(), target],
            )?;
        }
        row.insert("incident_id".into(), json!(incident));
        fallback(row, &["target_type"], json!(""));
    }
    let count = |filter: String| -> Sql<i64> {
        let sql = format!(
            "SELECT COUNT(*) FROM notifications WHERE is_read = 0 AND resolved = 0 AND {filter}"
        );
        conn.query_row(&sql, [], |r| r.get(0))
    };
    let alarms = count(format!("category IN {alarm}"))?;
    let unregistered = count(format!("category IN {UNREGISTER}"))?;
    let general = count(format!(
        "(category NOT IN {alarm} AND category NOT IN {UNREGISTER})"
    ))?;
    Ok(json!({
        "notifications": list,
        "unread_count": alarms + unregistered + general,
        "alarm_unread": alarms,
        "unregister_unread": unregistered,
        "general_unread": general,
    }))
}

const SQL_TIME: &[FormatItem<'static>] =
    format_description!("[year]-[month]-[day] [hour]:[minute]:[second][optional [.[subsecond]]]");

fn percent(total: f64, offline: f64) -> f64 {
    format!("{:.2}", (total - offline) / total * 100.0)
        .parse()
        .unwrap_or(0.0)
}

fn since(now: OffsetDateTime, days: i64) -> String {
    db::timestamps(now - time::Duration::days(days)).0
}

/// Sama seperti Python: waktu offline tidak pernah dijumlahkan, jadi selalu 100%.
fn onu_uptime(conn: &Connection, onu: i64, days: i64, now: OffsetDateTime) -> Sql<Value> {
    let mut logs = rows(
        conn,
        "SELECT new_status, changed_at FROM uptime_log WHERE onu_id = ?1 AND changed_at >= ?2
         ORDER BY changed_at",
        rusqlite::params![onu, since(now, days)],
    )?;
    let incidents = logs.iter().filter(|l| l["new_status"] != "online").count();
    let last = logs.last_mut().map_or(Value::Null, |log| {
        utc(log, "changed_at", "+00:00");
        log["changed_at"].clone()
    });
    Ok(json!({
        "onu_id": onu, "range_days": days, "uptime_pct": 100.0,
        "total_incidents": incidents, "last_incident": last,
    }))
}

/// None = gangguan belum berakhir (Python) atau waktu tidak terbaca.
fn olt_uptime(conn: &Connection, olt: i64, days: i64, now: OffsetDateTime) -> Sql<Option<Value>> {
    let logs = rows(
        conn,
        "SELECT new_status, changed_at FROM uptime_log
         WHERE olt_id = ?1 AND onu_id IS NULL AND changed_at >= ?2 ORDER BY changed_at",
        rusqlite::params![olt, since(now, days)],
    )?;
    let parse = |v: &Value| time::PrimitiveDateTime::parse(text(v), SQL_TIME).ok();
    let mut offline = 0.0;
    let mut incidents = 0;
    for (i, log) in logs.iter().enumerate() {
        if log["new_status"] != "offline" {
            continue;
        }
        incidents += 1;
        let back = logs[i + 1..].iter().find(|l| l["new_status"] == "online");
        let (Some(start), Some(end)) = (
            parse(&log["changed_at"]),
            back.and_then(|l| parse(&l["changed_at"])),
        ) else {
            return Ok(None);
        };
        offline += (end - start).as_seconds_f64();
    }
    Ok(Some(json!({
        "olt_id": olt, "range_days": days,
        "uptime_pct": percent(days as f64 * 86400.0, offline),
        "total_incidents": incidents,
    })))
}

pub fn render(
    conn: &Connection,
    page: &MonitorPage,
    user: i64,
    now: OffsetDateTime,
) -> Sql<Option<Value>> {
    Ok(match page {
        MonitorPage::Notifications {
            limit,
            unread,
            kind,
        } => Some(notifications(conn, user, *limit, *unread, kind)?),
        MonitorPage::OnuUptime { onu, days } => Some(onu_uptime(conn, *onu, *days, now)?),
        MonitorPage::OltUptime { olt, days } => olt_uptime(conn, *olt, *days, now)?,
    })
}
