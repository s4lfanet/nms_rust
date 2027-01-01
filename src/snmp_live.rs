//! Uji kredensial SNMP dan counter port "Live" (`routes_snmp.py`). Hanya jalur
//! berhasil SNMPv2c yang dijawab Rust; selain itu (v1/v3, tidak terjawab, isian
//! salah) diteruskan ke Python yang menyusun pesannya. Hanya membaca perangkat.

use crate::{
    admin::{self, Me, Reply},
    config::Config,
    olt::{self, rows},
    snmp_get::{get_v2, Value as Snmp},
};
use axum::http::StatusCode;
use rusqlite::{Connection, Result as Sql};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

type Row = Map<String, Value>;

const IF: &str = "1.3.6.1.2.1.2.2.1";
const IFX: &str = "1.3.6.1.2.1.31.1.1.1";

/// Pembacaan live terakhir per port (pembatas 1x/detik).
static LAST: Mutex<Option<HashMap<i64, Instant>>> = Mutex::new(None);

fn device(conn: &Connection, id: i64) -> Sql<Option<Row>> {
    Ok(rows(
        conn,
        "SELECT host, port, snmp_version, community, enabled FROM snmp_devices WHERE id = ?1",
        [id],
    )?
    .into_iter()
    .next())
}

fn word<'a>(row: &'a Row, key: &str) -> &'a str {
    row.get(key).map_or("", olt::text)
}

fn community(cfg: &Config, stored: &str) -> Option<String> {
    if stored.is_empty() {
        return Some("public".into());
    }
    let plain = olt::decrypt(cfg, stored);
    (!plain.is_empty()).then_some(plain)
}

/// GET /api/snmp/ports/<id>/live
pub fn live(conn: &Connection, cfg: &Config, id: i64) -> Sql<Option<(StatusCode, Value)>> {
    let Some(port) = rows(
        conn,
        "SELECT device_id, if_index, speed_mbps, deleted FROM snmp_ports WHERE id = ?1",
        [id],
    )?
    .into_iter()
    .next() else {
        return Ok(None);
    };
    if port["deleted"].as_i64().unwrap_or(0) != 0 {
        return Ok(None);
    }
    let (Some(owner), Some(index)) = (port["device_id"].as_i64(), port["if_index"].as_i64()) else {
        return Ok(None);
    };
    let Some(found) = device(conn, owner)? else {
        return Ok(None);
    };
    if found["enabled"].as_i64().unwrap_or(0) == 0 || word(&found, "snmp_version") != "2c" {
        return Ok(None);
    }
    let number = found["port"].as_i64().filter(|p| *p != 0).unwrap_or(161);
    let (Ok(number), Some(secret)) = (
        u16::try_from(number),
        community(cfg, word(&found, "community")),
    ) else {
        return Ok(None);
    };
    {
        let mut guard = LAST.lock().unwrap_or_else(|e| e.into_inner());
        let seen = guard.get_or_insert_with(HashMap::new);
        if seen
            .get(&id)
            .is_some_and(|at| at.elapsed() < Duration::from_secs(1))
        {
            return Ok(Some((
                StatusCode::TOO_MANY_REQUESTS,
                json!({"success": false, "message": "Terlalu cepat"}),
            )));
        }
        seen.insert(id, Instant::now());
    }
    let read = |oids: &[String]| {
        let list: Vec<&str> = oids.iter().map(String::as_str).collect();
        get_v2(
            word(&found, "host"),
            number,
            &secret,
            &list,
            Duration::from_secs(2),
        )
    };
    // in, out, paket in, paket out (64-bit), status, galat in, galat out.
    let first = [
        format!("{IFX}.6.{index}"),
        format!("{IFX}.10.{index}"),
        format!("{IFX}.7.{index}"),
        format!("{IFX}.11.{index}"),
        format!("{IF}.8.{index}"),
        format!("{IF}.14.{index}"),
        format!("{IF}.20.{index}"),
    ];
    let Some(mut got) = read(&first) else {
        return Ok(None);
    };
    let wide = matches!(got[0], Snmp::Int(_));
    if !wide {
        // Agen tanpa counter 64-bit.
        let second = [
            format!("{IF}.10.{index}"),
            format!("{IF}.16.{index}"),
            format!("{IF}.11.{index}"),
            format!("{IF}.17.{index}"),
        ];
        let Some(narrow) = read(&second) else {
            return Ok(None);
        };
        for (slot, value) in got.iter_mut().zip(narrow) {
            *slot = value;
        }
    }
    let plain = |v: &Snmp| match v {
        Snmp::Int(n) => u64::try_from(*n).ok().map(|n| json!(n)),
        Snmp::Missing => Some(Value::Null),
        _ => None,
    };
    let numbers: Option<Vec<Value>> = got.iter().map(plain).collect();
    let Some(numbers) = numbers.filter(|n| !n[0].is_null()) else {
        return Ok(None);
    };
    let oper = match numbers[4].as_u64() {
        Some(1) => "up",
        Some(2) => "down",
        Some(3) => "testing",
        Some(4) => "unknown",
        Some(5) => "dormant",
        Some(6) => "notPresent",
        Some(7) => "lowerLayerDown",
        _ => "",
    };
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);
    Ok(Some((
        StatusCode::OK,
        json!({"success": true, "ts": stamp, "speed_mbps": port["speed_mbps"],
            "in": numbers[0], "out": numbers[1], "pin": numbers[2], "pout": numbers[3],
            "in_err": numbers[5], "out_err": numbers[6], "oper": oper, "hc": wide}),
    )))
}

/// `_text`
fn clean(value: &Snmp) -> String {
    match value {
        Snmp::Bytes(b) => String::from_utf8_lossy(b)
            .replace('\0', "")
            .trim()
            .to_string(),
        Snmp::Int(n) => n.to_string(),
        Snmp::Oid(o) => o.clone(),
        Snmp::Missing => String::new(),
    }
}

/// (vendor, os) dari sysDescr + sysObjectID (`identify`).
fn identify(descr: &str, object: &str) -> (&'static str, &'static str) {
    let enterprise = object
        .trim_start_matches('.')
        .strip_prefix("1.3.6.1.4.1.")
        .map(|rest| rest.split('.').next().unwrap_or_default());
    let (vendor, os) = match enterprise.unwrap_or_default() {
        "14988" => ("MikroTik", "routeros"),
        "9" => ("Cisco", "ios"),
        "2011" => ("Huawei", "vrp"),
        "3902" => ("ZTE", "zxros"),
        "8072" => ("Net-SNMP", "linux"),
        "311" => ("Microsoft", "windows"),
        "41112" | "10002" => ("Ubiquiti", "airos"),
        "4413" => ("Ubiquiti", "edgeswitch"),
        "25506" => ("H3C", "comware"),
        "2636" => ("Juniper", "junos"),
        "30065" => ("Arista", "eos"),
        "318" => ("APC", "apc"),
        "6574" => ("Synology", "dsm"),
        "17713" => ("Cambium", "cambium"),
        "4526" => ("Netgear", "netgear"),
        "11" => ("HP", "hp"),
        "11863" => ("TP-Link", "tplink"),
        "171" => ("D-Link", "dlink"),
        "12356" => ("Fortinet", "fortios"),
        "25461" => ("Palo Alto", "panos"),
        "674" => ("Dell", "dell"),
        "2620" => ("Check Point", "gaia"),
        "50224" => ("HSGQ", "hsgq"),
        "8886" => ("Raisecom", "raisecom"),
        "3320" => ("BDCOM", "bdcom"),
        "34592" => ("C-Data", "cdata"),
        "37950" => ("V-SOL", "vsol"),
        "5875" => ("FiberHome", "fiberhome"),
        "6296" => ("Dasan", "dasan"),
        _ => ("", ""),
    };
    let (vendor, os) = if os == "routeros" || descr.starts_with("RouterOS") {
        ("MikroTik", "routeros")
    } else if descr.starts_with("Linux") && vendor.is_empty() {
        ("Linux", "linux")
    } else if descr.contains("Cisco") {
        ("Cisco", if os.is_empty() { "ios" } else { os })
    } else if descr.contains("Windows") {
        ("Microsoft", "windows")
    } else {
        (vendor, os)
    };
    (
        if vendor.is_empty() { "Generic" } else { vendor },
        if os.is_empty() { "generic" } else { os },
    )
}

fn given<'a>(data: &'a Row, key: &str) -> Option<&'a str> {
    data.get(key).and_then(Value::as_str)
}

/// POST /api/snmp/test — tidak menyimpan apa pun.
pub fn test(conn: &Connection, cfg: &Config, me: &Me, data: &Row) -> Sql<Option<Reply>> {
    if !me.has("settings_ip_olts") {
        return Ok(None);
    }
    let stored = match data.get("device_id") {
        None | Some(Value::Null) => None,
        Some(value) => match value.as_i64() {
            Some(0) => None,
            Some(id) => device(conn, id)?,
            None => return Ok(None),
        },
    };
    let creating = stored.is_none();
    let kept = |key: &str| stored.as_ref().map_or("", |d| word(d, key)).to_string();
    // Nama: bawaan "test"; bila dikirim harus terisi.
    if data.contains_key("name") && given(data, "name").is_none_or(|n| n.trim().is_empty()) {
        return Ok(None);
    }
    let mut host = kept("host");
    if data.contains_key("host") || creating {
        host = given(data, "host").unwrap_or_default().trim().to_string();
        if host.is_empty() || host.contains(' ') || host.len() > 255 {
            return Ok(None);
        }
    }
    let mut port = stored
        .as_ref()
        .and_then(|d| d["port"].as_i64())
        .unwrap_or(161);
    match data.get("port") {
        None => {}
        Some(Value::Null) => port = 161,
        Some(Value::String(s)) if s.is_empty() => port = 161,
        Some(Value::Number(n)) => match n.as_i64() {
            Some(0) => port = 161,
            Some(p) => port = p,
            None => return Ok(None),
        },
        Some(Value::String(s)) if s.len() <= 5 && s.bytes().all(|b| b.is_ascii_digit()) => {
            port = s.parse().unwrap_or(0);
        }
        Some(_) => return Ok(None),
    }
    let version = if data.contains_key("snmp_version") {
        given(data, "snmp_version").unwrap_or_default().to_string()
    } else if creating {
        "2c".to_string()
    } else {
        kept("snmp_version")
    };
    // Isian SNMPv3 ikut divalidasi Python; di sini hanya v2c tanpa isian v3.
    let v3 = [
        "v3_level",
        "v3_auth_proto",
        "v3_priv_proto",
        "v3_auth_pass",
        "v3_priv_pass",
    ];
    let v3_filled = v3
        .iter()
        .any(|k| data.get(*k).is_some_and(|v| !v.is_null() && v != ""));
    if version != "2c" || v3_filled || !(0..=65535).contains(&port) {
        return Ok(None);
    }
    if data.contains_key("port") && port == 0 {
        return Ok(None);
    }
    let secret = match data.get("community") {
        Some(Value::String(s)) if !s.is_empty() => {
            Some(s.trim().to_string()).filter(|s| !s.is_empty())
        }
        None | Some(Value::Null) | Some(Value::String(_)) => community(cfg, &kept("community")),
        Some(_) => None,
    };
    let Some(secret) = secret else {
        return Ok(None);
    };
    let port = if port == 0 { 161 } else { port as u16 as i64 };
    let started = Instant::now();
    let Some(got) = get_v2(
        &host,
        port as u16,
        &secret,
        &[
            "1.3.6.1.2.1.1.5.0",
            "1.3.6.1.2.1.1.1.0",
            "1.3.6.1.2.1.1.2.0",
        ],
        Duration::from_secs(3),
    ) else {
        return Ok(None);
    };
    if got[0] == Snmp::Missing && got[1] == Snmp::Missing {
        return Ok(None);
    }
    let (name, descr) = (clean(&got[0]), clean(&got[1]));
    let (vendor, os) = identify(&descr, &clean(&got[2]));
    let short: String = descr.chars().take(300).collect();
    Ok(admin::ok(
        json!({"success": true, "ok": true, "sys_name": name, "sys_descr": short,
        "vendor": vendor, "os": os, "ms": started.elapsed().as_millis() as u64}),
    ))
}
