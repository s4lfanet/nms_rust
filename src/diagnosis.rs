//! Diagnosis otomatis per ONU dari data tersimpan (diagnosis.py). Baca-saja.
//! Kasus yang butuh korelasi Native ACS atau topologi insiden FTTH tidak
//! ditiru di sini: `None` → Python yang menjawab.

use rusqlite::{params, Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Value};
use time::OffsetDateTime;

use crate::db;

struct Finding {
    code: &'static str,
    level: &'static str,
    text: String,
}

/// (event, at, ip, prev_uptime)
type Event = (Option<String>, String, Option<String>, Option<String>);

struct Link {
    mikrotik: Option<i64>,
    user: String,
    ip: String,
    up: bool,
    uptime: String,
    state: Option<String>,
    rtt: Option<f64>,
    loss: Option<f64>,
    checked: Option<String>,
}

fn rank(level: &str) -> u8 {
    match level {
        "critical" => 3,
        "warning" => 2,
        "info" => 1,
        _ => 0,
    }
}

/// Penulisan angka pecahan seperti Python (-28.0, -27.5).
fn float(value: f64) -> String {
    serde_json::to_string(&value).unwrap_or_default()
}

/// "2026-01-02 03:04:05.000000" → "2026-01-02T03:04:05Z" (isoformat + 'Z').
fn iso(stored: &str) -> String {
    let text = stored.replacen(' ', "T", 1);
    let text = text.strip_suffix(".000000").unwrap_or(&text);
    format!("{text}Z")
}

fn action(code: &str) -> Option<&'static str> {
    Some(match code {
        "fiber" => "Kirim teknisi: cek kabel drop dari ODP ke rumah dan konektor.",
        "power" => "Hubungi pelanggan: pastikan modem/adaptor menyala.",
        "offline" => "Hubungi pelanggan untuk cek modem; bila mati total, kirim teknisi.",
        "pppoe_down" => "Cek akun di billing/RADIUS, lalu cek PPPoE di modem (TR-069) atau minta pelanggan restart modem.",
        "no_reply" => "Reboot modem (TR-069 atau minta pelanggan).",
        "weak_signal" => "Jadwalkan perbaikan redaman.",
        "flapping_physical" => "Jadwalkan pengecekan fisik (konektor, kabel, adaptor).",
        "flapping_pppoe" => "Reboot/ganti modem; cek log router untuk sesi ganda.",
        "flapping_optical" => "Jadwalkan pengecekan fisik.",
        _ => return None,
    })
}

fn exists(conn: &Connection, sql: &str, onu: i64) -> Sql<bool> {
    Ok(conn.query_row(sql, [onu], |_| Ok(())).optional()?.is_some())
}

pub fn onu(conn: &Connection, id: i64, now: OffsetDateTime) -> Sql<Option<Value>> {
    let found: Option<(Option<String>, Option<f64>)> = conn
        .query_row(
            "SELECT status, rx_power FROM onus WHERE id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((raw_status, rx)) = found else {
        return Ok(None);
    };
    let status = raw_status.as_deref().unwrap_or("").to_lowercase();
    let online = status == "online";
    if exists(conn, "SELECT 1 FROM acs_device_map WHERE onu_id = ?1", id)? {
        return Ok(None);
    }
    if !online
        && exists(
            conn,
            "SELECT 1 FROM ftth_odp_port WHERE onu_id = ?1 AND odp_id IS NOT NULL
             AND EXISTS (SELECT 1 FROM incidents
                 WHERE status IN ('open', 'acknowledged', 'en_route', 'on_site'))",
            id,
        )?
    {
        return Ok(None);
    }

    let since = db::timestamps(now - time::Duration::hours(24)).0;
    let link = conn
        .query_row(
            "SELECT mikrotik_id, pppoe_user, pppoe_ip, session_up, session_uptime, link_state,
                    rtt_ms, loss_pct, checked_at FROM onu_link_states WHERE onu_id = ?1 LIMIT 1",
            [id],
            |r| {
                let text = |i| {
                    Ok::<_, rusqlite::Error>(r.get::<_, Option<String>>(i)?.unwrap_or_default())
                };
                Ok(Link {
                    mikrotik: r.get(0)?,
                    user: text(1)?,
                    ip: text(2)?,
                    up: r.get::<_, Option<bool>>(3)?.unwrap_or(false),
                    uptime: text(4)?,
                    state: r.get(5)?,
                    rtt: r.get(6)?,
                    loss: r.get(7)?,
                    checked: r.get(8)?,
                })
            },
        )
        .optional()?;
    let events: Vec<Event> = conn
        .prepare(
            "SELECT event, at, ip, prev_uptime FROM pppoe_session_events
             WHERE onu_id = ?1 AND at >= ?2 ORDER BY at DESC",
        )?
        .query_map(params![id, since], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
        })?
        .collect::<Sql<_>>()?;
    let drops = events
        .iter()
        .filter(|e| matches!(e.0.as_deref(), Some("down" | "reconnect")))
        .count();
    let onu_drops: i64 = conn.query_row(
        "SELECT count(*) FROM onu_status_history
         WHERE onu_id = ?1 AND created_at >= ?2 AND new_status != 'online'",
        params![id, since],
        |r| r.get(0),
    )?;

    let mut findings = Vec::new();
    let mut add = |code, level, text: String| findings.push(Finding { code, level, text });

    if status == "los" {
        add("fiber", "critical", "Sinyal optik hilang (LOS): kabel drop putus/tertekuk, konektor lepas, atau port ODP bermasalah.".into());
    } else if status == "dyinggasp" {
        add("power", "warning", "Modem kehilangan listrik (dying gasp): adaptor dicabut, listrik rumah padam, atau adaptor rusak.".into());
    } else if !status.is_empty() && !online {
        add("offline", "warning", "ONU offline tanpa alarm LOS/dying gasp: modem mati, hang, atau baru saja putus — cek fisik modem.".into());
    }

    if let Some(rx) = rx.filter(|_| online) {
        let limit: Option<Option<f64>> = conn
            .query_row("SELECT rx_threshold FROM alert_rules LIMIT 1", [], |r| {
                r.get(0)
            })
            .optional()?;
        let limit = limit.flatten().unwrap_or(-28.0);
        if rx < limit {
            add("weak_signal", "warning", format!(
                "Redaman lemah ({} dBm, batas {} dBm): bersihkan/ganti konektor, cek tekukan kabel drop.",
                float(rx), float(limit)));
        }
    }

    if let Some(st) = link.as_ref().filter(|_| online) {
        match st.state.as_deref() {
            Some("no_session") => add("pppoe_down", "critical", "ONU menyala tetapi PPPoE tidak login: cek status akun/isolir di billing, username/password PPPoE di modem, atau WAN modem (VLAN/mode).".into()),
            Some("down") => add("no_reply", "warning", "PPPoE tersambung tetapi ping ke modem gagal: modem hang/sibuk atau memblokir ping — coba reboot modem.".into()),
            Some("slow") => add("slow", "info", format!(
                "Koneksi lambat/ada loss (RTT {} ms, loss {}%).",
                st.rtt.filter(|v| *v != 0.0).map_or_else(|| "-".into(), float),
                st.loss.filter(|v| *v != 0.0).map_or_else(|| "0".into(), float))),
            _ => {}
        }
    }

    if drops >= 3 {
        if onu_drops >= 2 {
            add("flapping_physical", "warning", format!("Putus-nyambung {drops}x dalam 24 jam dan ONU juga {onu_drops}x drop di OLT: masalah fisik/listrik (redaman, konektor, adaptor)."));
        } else {
            add("flapping_pppoe", "warning", format!("PPPoE putus-nyambung {drops}x dalam 24 jam padahal optik stabil: cek modem (hang/panas), beban router, atau sesi ganda."));
        }
    } else if onu_drops >= 3 {
        add(
            "flapping_optical",
            "warning",
            format!("ONU drop {onu_drops}x dalam 24 jam di OLT: cek redaman/konektor/adaptor."),
        );
    }

    if online {
        let age: Option<Option<f64>> = conn
            .query_row(
                "SELECT (julianday(?2) - julianday(last_inform)) * 24.0
                 FROM genieacs_device_map WHERE onu_id = ?1 LIMIT 1",
                params![id, db::timestamps(now).0],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(age) = age.flatten() {
            let stored: Option<Option<String>> = conn
                .query_row(
                    "SELECT value FROM system_config WHERE key = 'genieacs_stale_hours'",
                    [],
                    |r| r.get(0),
                )
                .optional()?;
            let hours: f64 = stored
                .flatten()
                .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|v| v.parse().ok())
                .unwrap_or(24.0);
            if age > hours {
                add("acs_stale", "info", format!("Modem tidak lapor ke GenieACS selama {} jam: perintah TR-069 tidak akan sampai — cek VLAN/IP manajemen dan setelan ACS di modem.", age.trunc()));
            }
        }
    }

    if findings.is_empty() {
        let (code, level, text) = match link.as_ref() {
            Some(st) if online && st.state.as_deref() == Some("ok") => (
                "ok", "ok", "Normal: optik baik, PPPoE tersambung, ping lancar."),
            None if online => (
                "no_pppoe_data", "info", "ONU online. Data PPPoE belum ada (ONU belum terhubung ke MikroTik di NMS) — diagnosis hanya dari sisi optik."),
            _ => ("ok", "ok", "Tidak ada masalah terdeteksi."),
        };
        findings.push(Finding {
            code,
            level,
            text: text.into(),
        });
    }
    findings.sort_by_key(|f| std::cmp::Reverse(rank(f.level)));

    let pppoe = match &link {
        None => Value::Null,
        Some(st) => {
            let router: Option<Option<String>> = conn
                .query_row(
                    "SELECT name FROM mikrotik_devices WHERE id = ?1",
                    [st.mikrotik],
                    |r| r.get(0),
                )
                .optional()?;
            let filled = |v: &str| (!v.is_empty()).then(|| v.to_string());
            json!({
                "user": filled(&st.user), "ip": filled(&st.ip), "session_up": st.up,
                "uptime": filled(&st.uptime), "link_state": st.state, "rtt_ms": st.rtt,
                "loss_pct": st.loss, "router": router.flatten(),
                "checked_at": st.checked.as_deref().map(iso),
            })
        }
    };
    let top = &findings[0];
    let recent: Vec<Value> = events
        .iter()
        .take(10)
        .map(|(event, at, ip, uptime)| {
            let filled = |v: &Option<String>| v.clone().filter(|v| !v.is_empty());
            json!({"event": event, "at": iso(at), "ip": filled(ip),
                   "prev_uptime": filled(uptime)})
        })
        .collect();
    let list: Vec<Value> = findings
        .iter()
        .map(|f| json!({"code": f.code, "level": f.level, "text": f.text}))
        .collect();
    Ok(Some(json!({"success": true, "diagnosis": {
        "level": top.level, "code": top.code, "title": top.text,
        "action": action(top.code), "findings": list, "pppoe": pppoe,
        "onu_status": raw_status, "rx_power": rx,
        "events_24h": {"pppoe_drops": drops, "onu_drops": onu_drops},
        "recent_events": recent,
    }})))
}
