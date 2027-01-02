//! Ubah konfigurasi perangkat lewat antrean tugas ACS (routes_acs.py:
//! device_config_apply). Semua penolakan dijawab Python; begitu tugas pertama
//! dikirim, tidak ada lagi yang diteruskan ke Python.

use crate::{
    acs_action::{busy, device, failed, kick, refresh, roots, Device, LOST},
    acs_config,
    acs_remote::{self, call, Answer},
    admin::{self, Me, Note, Reply},
    config::Config,
    extras::dumps,
};
use rusqlite::{Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};
use sha1::{Digest, Sha1};
use std::collections::HashMap;
use time::OffsetDateTime;

const CONFIRM: &str = "UBAH KONFIGURASI";
const DELETE_CONFIRM: &str = "HAPUS OBJEK";

const TABLES: [&str; 3] = [
    r"^InternetGatewayDevice\.WANDevice\.\d+\.WANConnectionDevice\.\d+\.WAN(?:PPP|IP)Connection\.$",
    r"^InternetGatewayDevice\.WANDevice\.\d+\.WANConnectionDevice\.$",
    r"^Device\.PPP\.Interface\.$",
];
const INSTANCES: [&str; 2] = [
    r"^InternetGatewayDevice\.WANDevice\.\d+\.WANConnectionDevice\.\d+\.WAN(?:PPP|IP)Connection\.\d+\.$",
    r"^Device\.PPP\.Interface\.\d+\.$",
];

fn matches(patterns: &[&str], text: &str) -> bool {
    text.is_ascii()
        && patterns
            .iter()
            .any(|p| regex::Regex::new(p).is_ok_and(|rx| rx.is_match(text)))
}

/// `validate_value`; None = ditolak atau bentuk tak lazim (Python yang menjawab).
fn value(field: &Value, raw: &Value) -> Option<String> {
    let name = field["name"].as_str()?;
    let leaf = name.rsplit('.').next().unwrap_or("").to_lowercase();
    // str(raw) Python untuk teks, boolean, dan bilangan bulat.
    let shown = match raw {
        Value::String(s) => s.clone(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::Number(n) => n.as_i64()?.to_string(),
        _ => return None,
    };
    match field["kind"].as_str()? {
        "bool" => match shown.trim().to_lowercase().as_str() {
            "true" | "1" | "on" | "yes" => Some("true".into()),
            "false" | "0" | "off" | "no" => Some("false".into()),
            _ => None,
        },
        "number" => {
            let text = shown.trim();
            let digits = text.strip_prefix('-').unwrap_or(text);
            if digits.is_empty() || digits.len() > 10 || !digits.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            let n: i64 = text.parse().ok()?;
            let range = match leaf.as_str() {
                "vlanid" | "vlanidmark" => Some((0, 4094)),
                "channel" => Some((0, 196)),
                "periodicinforminterval" => Some((30, 604_800)),
                _ => None,
            };
            if range.is_some_and(|(low, high)| n < low || n > high) {
                return None;
            }
            let unsigned = matches!(field["xsd"].as_str(), Some("unsignedInt" | "unsignedLong"));
            (!unsigned || n >= 0).then(|| n.to_string())
        }
        _ => {
            let text = raw.as_str()?;
            if text.is_empty()
                || text.chars().count() > 128
                || text.chars().any(|c| (c as u32) < 32 || c == '\u{7f}')
            {
                return None;
            }
            let range = match leaf.as_str() {
                "ssid" => Some((1, 32)),
                "keypassphrase" | "presharedkey" => Some((8, 64)),
                _ => None,
            };
            let fits = range.is_none_or(|(low, high)| (low..=high).contains(&text.len()));
            fits.then(|| text.to_string())
        }
    }
}

/// `data.get(key) or []`; None = bukan daftar (Python yang menolak).
fn list<'a>(data: &'a Map<String, Value>, key: &str) -> Option<&'a [Value]> {
    match data.get(key) {
        None | Some(Value::Null | Value::Bool(false)) => Some(&[]),
        Some(Value::Array(items)) => Some(items),
        Some(Value::String(s)) if s.is_empty() => Some(&[]),
        Some(Value::Object(map)) if map.is_empty() => Some(&[]),
        Some(Value::Number(n)) if n.as_f64() == Some(0.0) => Some(&[]),
        _ => None,
    }
}

struct Change {
    params: Vec<(String, String, String)>,
    /// Nama yang dibaca ulang (bukan rahasia).
    names: Vec<String>,
    adds: Vec<String>,
    deletes: Vec<String>,
}

fn change(conn: &Connection, d: &Device, data: &Map<String, Value>) -> Sql<Option<Change>> {
    if data.get("confirm").and_then(Value::as_str) != Some(CONFIRM) {
        return Ok(None);
    }
    let (Some(sets), Some(adds), Some(deletes)) =
        (list(data, "set"), list(data, "add"), list(data, "delete"))
    else {
        return Ok(None);
    };
    let total = sets.len() + adds.len() + deletes.len();
    if total == 0
        || total > 40
        || (!deletes.is_empty()
            && data.get("confirm_delete").and_then(Value::as_str) != Some(DELETE_CONFIRM))
    {
        return Ok(None);
    }
    let ps = acs_config::load(conn, d.id)?;
    let sections = acs_config::build(&d.model, &ps)?;
    let editable: HashMap<&str, &Value> = sections
        .iter()
        .flat_map(|s| s["fields"].as_array().into_iter().flatten())
        .filter(|f| f["editable"] == json!(true))
        .filter_map(|f| Some((f["name"].as_str()?, f)))
        .collect();
    let mut out = Change {
        params: Vec::new(),
        names: Vec::new(),
        adds: Vec::new(),
        deletes: Vec::new(),
    };
    for item in sets {
        let Some(name) = item.get("name").and_then(Value::as_str) else {
            return Ok(None);
        };
        let Some(field) = editable.get(name) else {
            return Ok(None);
        };
        let Some(text) = value(field, item.get("value").unwrap_or(&Value::Null)) else {
            return Ok(None);
        };
        let also = field["also"].as_array().into_iter().flatten();
        for n in std::iter::once(name).chain(also.filter_map(Value::as_str)) {
            if !n.is_ascii() {
                return Ok(None);
            }
            let xsd = field["xsd"].as_str().unwrap_or("string").to_string();
            out.params.push((n.to_string(), text.clone(), xsd));
            if field["secret"] != json!(true) {
                out.names.push(n.to_string());
            }
        }
    }
    for object in adds {
        match object.as_str() {
            Some(o) if matches(&TABLES, o) => out.adds.push(o.into()),
            _ => return Ok(None),
        }
    }
    for object in deletes {
        match object.as_str() {
            Some(o) if matches(&INSTANCES, o) && ps.keys().any(|k| k.starts_with(o)) => {
                out.deletes.push(o.into())
            }
            _ => return Ok(None),
        }
    }
    Ok(Some(out))
}

pub fn run(
    conn: &Connection,
    cfg: &Config,
    me: &Me,
    id: i64,
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    if !me.has("configure_onu") {
        return Ok(None);
    }
    let Some(d) = device(conn, id)? else {
        return Ok(None);
    };
    let link: Option<(i64, Option<bool>)> = conn
        .query_row(
            "SELECT onu_id, stale FROM acs_device_map WHERE device_id = ?1 LIMIT 1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    if let Some((onu, stale)) = link {
        if stale.unwrap_or(false) || busy(conn, onu)? {
            return Ok(None);
        }
    }
    let Some(change) = change(conn, &d, data)? else {
        return Ok(None);
    };
    // sha1(json.dumps([[nama, nilai]] + add + delete))
    let mut signed: Vec<Value> = change
        .params
        .iter()
        .map(|(n, v, _)| json!([n, v]))
        .collect();
    signed.extend(change.adds.iter().map(|o| json!(o)));
    signed.extend(change.deletes.iter().map(|o| json!(o)));
    let Some(signed) = dumps(&Value::Array(signed)) else {
        return Ok(None);
    };
    let sig: String = Sha1::digest(signed.as_bytes())
        .iter()
        .take(6)
        .map(|b| format!("{b:02x}"))
        .collect();
    let (base, token) = acs_remote::target(conn, cfg)?;
    if token.is_empty() {
        return Ok(None);
    }
    let root = match d.model.as_str() {
        "tr098" => Some("InternetGatewayDevice."),
        "tr181" => Some("Device."),
        _ => None,
    };
    let bucket = OffsetDateTime::now_utc().unix_timestamp() / 60;
    let user = if me.username.is_empty() {
        "nms"
    } else {
        &me.username
    };
    let cut = |text: String, limit: usize| text.chars().take(limit).collect::<String>();
    let key = |kind: &str| cut(format!("nms-{kind}-{bucket}"), 32);
    let mut requests: Vec<(Value, String)> = Vec::new();
    if !change.params.is_empty() {
        let params: Vec<Value> = change
            .params
            .iter()
            .map(|(n, v, x)| json!({"name": n, "value": v, "xsd_type": x}))
            .collect();
        requests.push((
            json!({"rpc": "SetParameterValues", "params": params, "parameter_key": key("cfg")}),
            "set".into(),
        ));
        if !change.names.is_empty() {
            requests.push((
                json!({"rpc": "GetParameterValues", "names": change.names}),
                "ver".into(),
            ));
        }
    }
    for (i, object) in change.adds.iter().enumerate() {
        requests.push((
            json!({"rpc": "AddObject", "object": object, "parameter_key": key("add")}),
            format!("add{i}"),
        ));
    }
    for (i, object) in change.deletes.iter().enumerate() {
        requests.push((
            json!({"rpc": "DeleteObject", "object": object, "parameter_key": key("del")}),
            format!("del{i}"),
        ));
    }
    let reread = !(change.adds.is_empty() && change.deletes.is_empty());
    let mut created: Vec<Value> = Vec::new();
    let mut sent = false;
    let mut pending = requests.into_iter();
    let mut last = false;
    loop {
        let (request, tag) = match pending.next() {
            Some(next) => next,
            None => {
                // Baca ulang agar instans baru/terhapus tampil.
                let Some(root) = root.filter(|_| reread && !last) else {
                    break;
                };
                last = true;
                let names = roots(&base, &token, &d.profile, root)
                    .unwrap_or_else(|| vec![root.to_string()]);
                (
                    json!({"rpc": "GetParameterValues", "names": names}),
                    "refresh".into(),
                )
            }
        };
        let body = json!({"device_key": d.key, "request": request, "priority": 0,
            "created_by": cut(user.to_string(), 100),
            "idempotency_key": cut(format!("dcfg{}-{sig}-{tag}-{bucket}", d.id), 100)});
        match call(&base, &token, "POST", "/api/v1/tasks", Some(body)) {
            Answer::Data(task) => {
                sent = true;
                created.push(task.get("id").cloned().unwrap_or(Value::Null));
                refresh(conn, cfg, &base, &token)?;
            }
            Answer::Failed(status, why) => {
                return Ok(failed(if status == 503 { 503 } else { 400 }, why))
            }
            Answer::Lost => return Ok(failed(503, LOST.into())),
            Answer::Delegate if sent => return Ok(failed(503, LOST.into())),
            Answer::Delegate => return Ok(None),
        }
    }
    // Log tanpa nilai (bisa berisi rahasia): hanya nama parameter/objek.
    let names: Vec<&String> = change.params.iter().map(|(n, ..)| n).collect();
    let part = |v: Value| dumps(&v).unwrap_or_default();
    let detail = format!(
        "{{\"set\": {}, \"add\": {}, \"delete\": {}, \"tasks\": {}}}",
        part(json!(names)),
        part(json!(change.adds)),
        part(json!(change.deletes)),
        part(Value::Array(created.clone())),
    );
    let (delivery, info) = kick(conn, cfg, &base, &token, d.id, user)?;
    Ok(admin::saved(
        json!({"success": true, "tasks": created, "delivery": delivery, "connection_request": info}),
        Note {
            action: "acs_device_config",
            category: "acs",
            target: format!("ACS {}", d.key),
            detail,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules() {
        let field = json!({"name": "A.VLANID", "kind": "number", "xsd": "unsignedInt"});
        assert_eq!(value(&field, &json!(" 100 ")), Some("100".into()));
        assert_eq!(value(&field, &json!(5000)), None);
        let field = json!({"name": "A.KeyPassphrase", "kind": "text", "xsd": "string"});
        assert_eq!(value(&field, &json!("pendek")), None);
        assert!(matches(&TABLES, "Device.PPP.Interface."));
        assert!(!matches(&INSTANCES, "Device.PPP.Interface."));
    }
}
