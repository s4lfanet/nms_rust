//! Detail OLT yang hanya membaca database (routes_olt_*.py). Rute yang
//! menghubungi OLT lewat Telnet/SNMP tetap di Python.

use crate::{config::Config, pages};
use axum::http::StatusCode;
use rusqlite::{params, types::ValueRef, Connection, OptionalExtension, Params, Result as Sql};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, PartialEq, Debug)]
pub enum OltPage {
    Detail,
    PonStructure,
    OnuTypes,
    Uplinks,
    Vlans,
    WanIpProfiles,
    SpeedProfiles,
    SyncHistory,
    StatusHistory { limit: i64, status: String },
}

/// (id OLT, halaman); None = bukan milik modul ini atau parameter tidak lazim.
pub fn page(path: &str, query: Option<&str>) -> Option<(i64, OltPage)> {
    let rest = path.strip_prefix("/api/olt/")?;
    let (id, tail) = rest.split_once('/').map_or((rest, ""), |(a, b)| (a, b));
    if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) || rest.ends_with('/') {
        return None;
    }
    let page = match tail {
        "" => OltPage::Detail,
        "pon-structure" => OltPage::PonStructure,
        "onu-types-full" => OltPage::OnuTypes,
        "uplinks" => OltPage::Uplinks,
        "vlans/db" => OltPage::Vlans,
        "wan-ip-profiles" => OltPage::WanIpProfiles,
        "speed-profiles" => OltPage::SpeedProfiles,
        "sync-history" => OltPage::SyncHistory,
        "onu-status-history" => {
            let mut args = BTreeMap::new();
            for (k, v) in form_urlencoded::parse(query.unwrap_or("").as_bytes()) {
                args.entry(k.into_owned()).or_insert_with(|| v.into_owned());
            }
            let limit = args.get("limit").map_or("100", String::as_str);
            if limit.is_empty() || !limit.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            OltPage::StatusHistory {
                limit: limit.parse::<i64>().ok()?.min(500),
                status: args.get("status").cloned().unwrap_or_default(),
            }
        }
        _ => return None,
    };
    Some((id.parse().ok()?, page))
}

fn cell(value: ValueRef<'_>) -> Value {
    match value {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(v) => json!(v),
        ValueRef::Real(v) => json!(v),
        ValueRef::Text(t) => json!(String::from_utf8_lossy(t)),
        ValueRef::Blob(_) => Value::Null,
    }
}

/// Satu objek per baris, nama kunci = nama kolom, nilai apa adanya.
pub fn rows(conn: &Connection, sql: &str, params: impl Params) -> Sql<Vec<Map<String, Value>>> {
    let mut stmt = conn.prepare(sql)?;
    let names: Vec<String> = stmt.column_names().iter().map(|n| n.to_string()).collect();
    let mut found = stmt.query(params)?;
    let mut out = Vec::new();
    while let Some(row) = found.next()? {
        let mut object = Map::new();
        for (i, name) in names.iter().enumerate() {
            object.insert(name.clone(), cell(row.get_ref(i)?));
        }
        out.push(object);
    }
    Ok(out)
}

fn empty(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(s) => s.is_empty(),
        Value::Number(n) => n.as_f64() == Some(0.0),
        _ => false,
    }
}

/// `nilai or bawaan` Python untuk sekumpulan kolom.
pub fn fallback(row: &mut Map<String, Value>, keys: &[&str], default: Value) {
    for key in keys {
        if row.get(*key).is_some_and(empty) {
            row.insert((*key).to_string(), default.clone());
        }
    }
}

pub fn text(value: &Value) -> &str {
    value.as_str().unwrap_or("")
}

pub fn utc(row: &mut Map<String, Value>, key: &str, suffix: &str) {
    let stored = row.get(key).and_then(Value::as_str).map(String::from);
    let value = stored.filter(|s| !s.is_empty()).map(|s| {
        let s = s.replacen(' ', "T", 1);
        format!("{}{suffix}", s.strip_suffix(".000000").unwrap_or(&s))
    });
    row.insert(key.to_string(), json!(value));
}

fn leading_number(text: &str) -> Option<(i64, &str)> {
    let end = text
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(text.len());
    Some((text[..end].parse().ok()?, &text[end..]))
}

/// re.match(r'(?:gpon|epon)-olt_(\d+)/(\d+)/(\d+)') → (slot, port)
fn slot_port(name: &str) -> Option<(i64, i64)> {
    let rest = name
        .strip_prefix("gpon-olt_")
        .or_else(|| name.strip_prefix("epon-olt_"))?;
    let (_, rest) = leading_number(rest)?;
    let (slot, rest) = leading_number(rest.strip_prefix('/')?)?;
    let (port, _) = leading_number(rest.strip_prefix('/')?)?;
    Some((slot, port))
}

/// None = data tidak lazim (Python).
fn pon_structure(conn: &Connection, olt: i64) -> Sql<Option<Value>> {
    let mut structure: BTreeMap<i64, BTreeSet<i64>> = BTreeMap::new();
    for row in rows(
        conn,
        "SELECT port_name FROM olt_pon_ports WHERE olt_id = ?1",
        [olt],
    )? {
        if let Some((slot, port)) = slot_port(text(&row["port_name"])) {
            structure.entry(slot).or_default().insert(port);
        }
    }
    if structure.is_empty() {
        for row in rows(conn, "SELECT slot, port FROM onus WHERE olt_id = ?1", [olt])? {
            let (Some(slot), Some(port)) = (row["slot"].as_i64(), row["port"].as_i64()) else {
                return Ok(None);
            };
            structure.entry(slot).or_default().insert(port);
        }
    }
    let list: Vec<Value> = structure
        .into_iter()
        .map(|(card, ports)| json!({"card": card, "ports": ports}))
        .collect();
    Ok(Some(json!({"success": true, "structure": list})))
}

fn onu_types(conn: &Connection, olt: i64) -> Sql<Value> {
    let mut list = rows(
        conn,
        "SELECT id, type_name, pon_type, description, max_tcont, max_gem, max_switch, max_flow,
                max_ip_host, max_veip, interfaces
         FROM onu_types WHERE olt_id = ?1 ORDER BY type_name",
        [olt],
    )?;
    for row in &mut list {
        fallback(row, &["pon_type"], json!("gpon"));
        fallback(row, &["description", "interfaces"], json!(""));
        let counts = [
            "max_tcont",
            "max_gem",
            "max_switch",
            "max_flow",
            "max_ip_host",
            "max_veip",
        ];
        fallback(row, &counts, json!(0));
    }
    Ok(json!({"success": true, "onu_types": list}))
}

fn uplinks(conn: &Connection, olt: i64) -> Sql<Value> {
    let mut list = rows(
        conn,
        "SELECT id, port_number, port_name, speed, duplex, medium, admin_status, oper_status,
                line_protocol, description, negotiation, flowcontrol, switchport_mode,
                vlans_tagged, input_rate, output_rate, input_utilization, output_utilization,
                input_packets, output_packets, input_bytes, output_bytes, crc_errors, dropped,
                sfp_vendor, sfp_serial, sfp_type, sfp_wavelength, sfp_connector, sfp_distance,
                sfp_rx_power, sfp_tx_power, sfp_temperature, sfp_voltage, sfp_bias_current,
                phy_attribute, linktrap, port_protect, uplink_isolate, port_type, ip_vlan_id,
                ip_address, ip_mask, ip_gateway
         FROM olt_uplinks WHERE olt_id = ?1 ORDER BY port_number",
        [olt],
    )?;
    for row in &mut list {
        let texts = [
            "sfp_vendor",
            "sfp_serial",
            "sfp_type",
            "sfp_wavelength",
            "sfp_connector",
            "sfp_distance",
            "sfp_rx_power",
            "sfp_tx_power",
            "sfp_temperature",
            "sfp_voltage",
            "sfp_bias_current",
            "phy_attribute",
            "port_type",
            "ip_address",
            "ip_mask",
            "ip_gateway",
        ];
        fallback(row, &texts, json!(""));
        fallback(row, &["linktrap"], json!("enable"));
        fallback(row, &["port_protect", "uplink_isolate"], json!("disable"));
        fallback(row, &["ip_vlan_id"], json!(0));
    }
    Ok(json!({"success": true, "uplinks": list}))
}

fn vlans(conn: &Connection, olt: i64) -> Sql<Value> {
    let mut list = rows(
        conn,
        "SELECT vlan_id, vlan_name, vlan_type, onu_profiles FROM onu_vlans
         WHERE olt_id = ?1 ORDER BY vlan_id",
        [olt],
    )?;
    for row in &mut list {
        fallback(row, &["vlan_name", "onu_profiles"], json!(""));
        fallback(row, &["vlan_type"], json!("L2"));
    }
    Ok(json!({"success": true, "vlans": list}))
}

/// Nama profil dari database. `None` bila kosong sementara SNMP aktif:
/// Python yang mengambilnya dari OLT.
fn speed_profiles(conn: &Connection, olt: i64) -> Sql<Option<Value>> {
    let names = |kind: &str| -> Sql<Vec<Value>> {
        conn.prepare(
            "SELECT name FROM speed_profiles WHERE olt_id = ?1 AND profile_type = ?2 ORDER BY name",
        )?
        .query_map(params![olt, kind], |r| Ok(cell(r.get_ref(0)?)))?
        .collect()
    };
    let (tcont, traffic) = (names("tcont")?, names("traffic")?);
    if tcont.is_empty() || traffic.is_empty() {
        let snmp: bool = conn.query_row(
            "SELECT COUNT(*) FROM olts WHERE id = ?1 AND snmp_enabled = 1",
            [olt],
            |r| r.get(0),
        )?;
        if snmp {
            return Ok(None);
        }
    }
    let wan: Vec<Value> = conn
        .prepare(
            "SELECT name, COALESCE(ip_address, ''), COALESCE(dns1, '') FROM wan_ip_profiles
             WHERE olt_id = ?1 ORDER BY name",
        )?
        .query_map([olt], |r| {
            let dns: String = r.get(2)?;
            let cvlan = if dns.starts_with("cvlan:") {
                dns.replace("cvlan:", "")
            } else {
                String::new()
            };
            Ok(json!({"name": cell(r.get_ref(0)?), "ip_address": r.get::<_, String>(1)?, "cvlan": cvlan}))
        })?
        .collect::<Sql<_>>()?;
    Ok(Some(json!({
        "success": true, "tcont": tcont, "traffic": traffic,
        "wan_ip_profiles": wan, "source": "database",
    })))
}

fn wan_ip_profiles(conn: &Connection, olt: i64) -> Sql<Value> {
    let mut list = rows(
        conn,
        "SELECT id, name, ip_address, netmask, gateway, dns1, dns2 FROM wan_ip_profiles
         WHERE olt_id = ?1 ORDER BY name",
        [olt],
    )?;
    for row in &mut list {
        fallback(
            row,
            &["ip_address", "netmask", "gateway", "dns1", "dns2"],
            json!(""),
        );
        let (ip, netmask) = (
            text(&row["ip_address"]).to_string(),
            text(&row["netmask"]).to_string(),
        );
        let (dns1, dns2) = (
            text(&row["dns1"]).to_string(),
            text(&row["dns2"]).to_string(),
        );
        let vlan = if dns1.starts_with("cvlan:") {
            dns1.replace("cvlan:", "")
        } else {
            netmask
        };
        let priority = if dns2.starts_with("pri:") {
            dns2.replace("pri:", "")
        } else {
            dns2
        };
        let dhcp = ip.is_empty() || ip.to_lowercase() == "dhcp";
        row.insert("vlan".into(), json!(vlan));
        row.insert("priority".into(), json!(priority));
        row.insert(
            "ip_mode".into(),
            json!(if dhcp { "dhcp" } else { "static" }),
        );
    }
    Ok(json!({"success": true, "wan_ip_profiles": list}))
}

fn sync_history(conn: &Connection, olt: i64) -> Sql<Value> {
    let mut list = rows(
        conn,
        "SELECT job_id, status, sync_type, triggered_by, progress, message, onu_count,
                error_detail, started_at, completed_at, duration_seconds
         FROM sync_jobs WHERE olt_id = ?1 ORDER BY created_at DESC LIMIT 20",
        [olt],
    )?;
    for row in &mut list {
        utc(row, "started_at", "+00:00");
        utc(row, "completed_at", "+00:00");
    }
    Ok(json!({ "jobs": list }))
}

fn exists(conn: &Connection, olt: i64) -> Sql<bool> {
    Ok(conn
        .query_row("SELECT 1 FROM olts WHERE id = ?1", [olt], |_| Ok(()))
        .optional()?
        .is_some())
}

fn status_history(conn: &Connection, olt: i64, limit: i64, status: &str) -> Sql<Value> {
    if !exists(conn, olt)? {
        return Ok(json!({"success": false, "message": "OLT not found"}));
    }
    let wanted = if status == "all" { "" } else { status };
    let extra = if wanted.is_empty() {
        "?2 = ''"
    } else {
        "new_status = ?2"
    };
    let mut list = rows(
        conn,
        &format!(
            "SELECT id, onu_id, onu_name, onu_index, serial_number, old_status, new_status,
                    dereg_reason, rx_power, distance, source, created_at
             FROM onu_status_history WHERE olt_id = ?1 AND {extra}
             ORDER BY created_at DESC LIMIT ?3"
        ),
        rusqlite::params![olt, wanted, limit],
    )?;
    for row in &mut list {
        utc(row, "created_at", "");
    }
    Ok(json!({"success": true, "total": list.len(), "records": list}))
}

/// models.decrypt_field: coba kunci sekarang, lalu SECRET_KEY, lalu anggap teks biasa.
/// models.encrypt_field. None = tidak ada kunci.
pub fn encrypt(cfg: &Config, value: &str) -> Option<String> {
    use base64::{engine::general_purpose::URL_SAFE, Engine};
    use sha2::{Digest, Sha256};
    if value.is_empty() {
        return Some(String::new());
    }
    let secret = cfg
        .credential_key
        .as_deref()
        .filter(|s| !s.is_empty())
        .or(cfg.secret_key.as_deref())?;
    let key = fernet::Fernet::new(&URL_SAFE.encode(Sha256::digest(secret)))?;
    Some(key.encrypt(value.as_bytes()))
}

pub fn decrypt(cfg: &Config, value: &str) -> String {
    use base64::{engine::general_purpose::URL_SAFE, Engine};
    use sha2::{Digest, Sha256};
    if value.is_empty() {
        return String::new();
    }
    [cfg.credential_key.as_deref(), cfg.secret_key.as_deref()]
        .into_iter()
        .flatten()
        .filter_map(|secret| fernet::Fernet::new(&URL_SAFE.encode(Sha256::digest(secret))))
        .filter_map(|key| key.decrypt(value).ok())
        .find_map(|plain| String::from_utf8(plain).ok())
        .unwrap_or_else(|| value.to_string())
}

fn detail(conn: &Connection, cfg: &Config, olt: i64, can_manage: bool) -> Sql<(StatusCode, Value)> {
    let found = rows(
        conn,
        "SELECT id, name, ip_address, vendor, model, firmware_version, snmp_enabled,
                snmp_community, snmp_community_write, snmp_port, telnet_enabled, telnet_port,
                web_port, ssh_enabled, ssh_port, cli_username, cli_password, monitoring_enabled,
                polling_interval, is_online, connection_status, snmp_status, telnet_status
         FROM olts WHERE id = ?1",
        [olt],
    )?;
    let Some(mut row) = found.into_iter().next() else {
        return Ok((
            StatusCode::NOT_FOUND,
            json!({"success": false, "message": "OLT not found"}),
        ));
    };
    for key in [
        "snmp_enabled",
        "telnet_enabled",
        "ssh_enabled",
        "monitoring_enabled",
        "is_online",
    ] {
        let value = row[key].as_i64().map(|v| v != 0);
        row.insert(key.into(), json!(value));
    }
    fallback(&mut row, &["firmware_version"], json!(""));
    fallback(&mut row, &["web_port"], json!(80));
    let community = decrypt(cfg, text(&row["snmp_community"]));
    let community = if community.is_empty() {
        "public".to_string()
    } else {
        community
    };
    let write = decrypt(cfg, text(&row["snmp_community_write"]));
    let password = decrypt(cfg, text(&row["cli_password"]));
    row.insert(
        "snmp_community".into(),
        json!(if can_manage { community } else { "***".into() }),
    );
    row.insert(
        "snmp_community_write".into(),
        json!(if can_manage { write } else { String::new() }),
    );
    if !can_manage {
        row.insert("cli_username".into(), json!(""));
    }
    row.insert(
        "cli_password".into(),
        json!(if password.is_empty() { "" } else { "***" }),
    );
    let (vendor, model) = (
        text(&row["vendor"]).to_string(),
        text(&row["model"]).to_string(),
    );
    let (url, source) = pages::image_of(&cfg.instance, olt, &vendor, &model);
    row.insert("image_url".into(), url);
    row.insert("image_source".into(), source);
    row.insert("success".into(), json!(true));
    Ok((StatusCode::OK, Value::Object(row)))
}

pub fn render(
    conn: &Connection,
    cfg: &Config,
    olt: i64,
    page: &OltPage,
    can_manage: bool,
) -> Sql<Option<(StatusCode, Value)>> {
    let body = match page {
        OltPage::Detail => return detail(conn, cfg, olt, can_manage).map(Some),
        OltPage::PonStructure => match pon_structure(conn, olt)? {
            Some(body) => body,
            None => return Ok(None),
        },
        OltPage::OnuTypes => onu_types(conn, olt)?,
        OltPage::Uplinks => uplinks(conn, olt)?,
        OltPage::Vlans => vlans(conn, olt)?,
        OltPage::WanIpProfiles => wan_ip_profiles(conn, olt)?,
        OltPage::SpeedProfiles => match speed_profiles(conn, olt)? {
            Some(body) => body,
            None => return Ok(None),
        },
        OltPage::SyncHistory => sync_history(conn, olt)?,
        OltPage::StatusHistory { limit, status } => status_history(conn, olt, *limit, status)?,
    };
    Ok(Some((StatusCode::OK, body)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_and_port_names() {
        assert_eq!(page("/api/olt/3", None), Some((3, OltPage::Detail)));
        assert_eq!(page("/api/olt/3/vlans/db", None), Some((3, OltPage::Vlans)));
        assert_eq!(page("/api/olt/3/vlans", None), None);
        assert_eq!(page("/api/olt/3/", None), None);
        assert_eq!(page("/api/olt/x/uplinks", None), None);
        assert_eq!(slot_port("gpon-olt_1/2/13:4"), Some((2, 13)));
        assert_eq!(slot_port("gei_1/3/1"), None);
    }
}
