//! Operasi GenieACS lewat NBI (genieacs_client.py). Aturan penting: perintah
//! yang tidak aman diulang (reboot, reset pabrik, tambah objek) TIDAK BOLEH
//! diserahkan ke Python setelah terkirim. `None` hanya sebelum ada yang dikirim.

#[path = "genieacs_wan.rs"]
mod wan;

use crate::{
    admin::{self, Me, Note, Reply},
    config::Config,
    db, olt,
    poll::{net, routeros::dechunk},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use percent_encoding::{percent_decode_str, utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use rusqlite::{Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};
use std::io::{Read, Write};
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(15);
const QUEUED: &str = "Perintah antre di GenieACS: modem belum merespons connection request, \
                      perintah dijalankan saat modem lapor (inform) berikutnya.";
const TR181_UNSUPPORTED: &str =
    "Belum didukung untuk modem TR-181 (Device.*) — atur langsung dari GenieACS.";
/// Sama dengan urllib.parse.quote(safe="").
const QUOTE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'_')
    .remove(b'.')
    .remove(b'-')
    .remove(b'~');

#[derive(Clone, PartialEq, Debug)]
pub enum GenieOp {
    Test,
    DeleteFault(String),
    Reboot(i64),
    Refresh(i64),
    FactoryReset(i64),
    Wifi(i64),
    Params(i64),
    Pppoe(i64),
    AddObject(i64),
    DelObject(i64),
    AddWan(i64),
    WanBind(i64),
    /// GET /api/genieacs/bulk/jobs/<id> dan /bulk/options.
    BulkJob(i64),
    BulkOptions,
    /// POST /api/genieacs/bulk/preview: hanya membaca basis data.
    BulkPreview,
    /// POST /api/genieacs/sync
    Sync,
}

impl GenieOp {
    /// Operasi yang tidak membaca body permintaan.
    pub fn bodyless(&self) -> bool {
        matches!(
            self,
            Self::Test
                | Self::BulkJob(_)
                | Self::BulkOptions
                | Self::Sync
                | Self::DeleteFault(_)
                | Self::Reboot(_)
                | Self::Refresh(_)
                | Self::FactoryReset(_)
        )
    }
}

fn number(text: &str) -> Option<i64> {
    let digits = !text.is_empty() && text.len() <= 9 && text.bytes().all(|b| b.is_ascii_digit());
    digits.then(|| text.parse().ok()).flatten()
}

pub mod params;
mod sync;

/// Nilai yang dianggap kosong oleh Python.
fn blank(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Bool(b) => !b,
        Value::Number(n) => n.as_f64() == Some(0.0),
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
    }
}

pub fn route(method: &str, path: &str) -> Option<GenieOp> {
    if method == "DELETE" {
        let raw = path.strip_prefix("/api/genieacs/faults/")?;
        let id = percent_decode_str(raw).decode_utf8().ok()?;
        let fine = !id.is_empty() && !id.chars().any(char::is_control);
        return fine.then(|| GenieOp::DeleteFault(id.into_owned()));
    }
    if method == "GET" {
        if path == "/api/genieacs/bulk/options" {
            return Some(GenieOp::BulkOptions);
        }
        let id = path.strip_prefix("/api/genieacs/bulk/jobs/")?;
        return number(id).map(GenieOp::BulkJob);
    }
    if method != "POST" {
        return None;
    }
    if path == "/api/genieacs/bulk/preview" {
        return Some(GenieOp::BulkPreview);
    }
    if path == "/api/genieacs/sync" {
        return Some(GenieOp::Sync);
    }
    if path == "/api/genieacs/test" {
        return Some(GenieOp::Test);
    }
    let (onu, action) = path.strip_prefix("/api/onu/")?.split_once("/tr069/")?;
    let onu = number(onu)?;
    Some(match action {
        "reboot" => GenieOp::Reboot(onu),
        "refresh" => GenieOp::Refresh(onu),
        "factory-reset" => GenieOp::FactoryReset(onu),
        "wifi" => GenieOp::Wifi(onu),
        "params" => GenieOp::Params(onu),
        "pppoe" => GenieOp::Pppoe(onu),
        "add-object" => GenieOp::AddObject(onu),
        "del-object" => GenieOp::DelObject(onu),
        "add-wan" => GenieOp::AddWan(onu),
        "wan-bind" => GenieOp::WanBind(onu),
        _ => return None,
    })
}

struct Nbi {
    host: String,
    port: u16,
    base: String,
    auth: Option<String>,
}

fn setting(conn: &Connection, key: &str) -> Sql<String> {
    let found: Option<Option<String>> = conn
        .query_row(
            "SELECT value FROM system_config WHERE key = ?1",
            [key],
            |r| r.get(0),
        )
        .optional()?;
    Ok(found.flatten().unwrap_or_default())
}

/// Hanya `http://host[:port][/jalur]` yang sederhana; bentuk lain (https,
/// kredensial di URL, IPv6) diserahkan ke Python.
fn parse_url(url: &str) -> Option<(String, u16, String)> {
    let rest = url.trim_end_matches('/').strip_prefix("http://")?;
    if !rest
        .bytes()
        .all(|b| b.is_ascii_graphic() && !b"@?#[]".contains(&b))
    {
        return None;
    }
    let (authority, base) = match rest.find('/') {
        Some(at) => rest.split_at(at),
        None => (rest, ""),
    };
    let (host, port) = match authority.split_once(':') {
        Some((host, port)) => (host, port.parse().ok()?),
        None => (authority, 80),
    };
    (!host.is_empty()).then(|| (host.to_string(), port, base.to_string()))
}

enum Server {
    Empty,
    Unsupported,
    Ready(Nbi),
}

fn nbi(conn: &Connection, cfg: &Config) -> Sql<Server> {
    let url = setting(conn, "genieacs_nbi_url")?;
    if url.trim_end_matches('/').is_empty() {
        return Ok(Server::Empty);
    }
    let Some((host, port, base)) = parse_url(&url) else {
        return Ok(Server::Unsupported);
    };
    let user = setting(conn, "genieacs_nbi_user")?;
    let auth = (!user.is_empty()).then(|| {
        let password = olt::decrypt(
            cfg,
            &setting(conn, "genieacs_nbi_password").unwrap_or_default(),
        );
        format!("Basic {}", STANDARD.encode(format!("{user}:{password}")))
    });
    Ok(Server::Ready(Nbi {
        host,
        port,
        base,
        auth,
    }))
}

enum Sent {
    /// Gagal tersambung: belum ada yang dikirim.
    Never,
    /// Permintaan (mungkin) terkirim tetapi jawabannya tidak didapat.
    Lost(String),
    Done(u16, Vec<u8>),
}

impl Nbi {
    fn send(&self, method: &str, target: &str, body: Option<&str>) -> Sent {
        let Ok(mut stream) = net::connect(&self.host, self.port, TIMEOUT) else {
            return Sent::Never;
        };
        let mut head = format!(
            "{method} {}{target} HTTP/1.1\r\nHost: {}:{}\r\nAccept: */*\r\nConnection: close\r\n",
            self.base, self.host, self.port
        );
        if let Some(auth) = &self.auth {
            head.push_str(&format!("Authorization: {auth}\r\n"));
        }
        if let Some(body) = body {
            head.push_str(&format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body.len()
            ));
        }
        head.push_str("\r\n");
        head.push_str(body.unwrap_or(""));
        let mut reply = Vec::new();
        let exchanged = stream
            .write_all(head.as_bytes())
            .and_then(|()| (&mut stream).take(16 << 20).read_to_end(&mut reply));
        match (parse_reply(&reply), exchanged) {
            (Some((status, body)), _) => Sent::Done(status, body),
            (None, Err(e)) => Sent::Lost(e.to_string()),
            (None, Ok(_)) => Sent::Lost("jawaban tidak lengkap".into()),
        }
    }

    /// GET yang berhasil dan berisi JSON; selain itu None.
    fn get(&self, target: &str) -> Option<(u16, Option<Value>)> {
        match self.send("GET", target, None) {
            Sent::Done(status, body) => Some((status, serde_json::from_slice(&body).ok())),
            _ => None,
        }
    }
}

fn parse_reply(raw: &[u8]) -> Option<(u16, Vec<u8>)> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&raw[..end]).to_ascii_lowercase();
    let status = head.split_whitespace().nth(1)?.parse().ok()?;
    let body = &raw[end + 4..];
    let header = |name: &str| {
        head.lines()
            .find_map(|l| l.strip_prefix(name).map(|v| v.trim().to_string()))
    };
    let body = if header("transfer-encoding:").is_some_and(|v| v.contains("chunked")) {
        dechunk(body)?
    } else if let Some(length) = header("content-length:") {
        body.get(..length.parse().ok()?)?.to_vec()
    } else {
        body.to_vec()
    };
    Some((status, body))
}

fn query(value: &Value) -> String {
    utf8_percent_encode(&value.to_string(), QUOTE).to_string()
}

/// str() Python untuk nilai sederhana; bentuk lain → None.
fn text(value: Option<&Value>) -> Option<String> {
    match value {
        None => Some(String::new()),
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Number(n)) if n.is_i64() || n.is_u64() => Some(n.to_string()),
        _ => None,
    }
}

/// GET /api/genieacs/faults
pub fn faults(conn: &Connection, cfg: &Config) -> Sql<Option<Value>> {
    let server = match nbi(conn, cfg)? {
        Server::Empty => return Ok(Some(json!({"success": true, "faults": []}))),
        Server::Unsupported => return Ok(None),
        Server::Ready(server) => server,
    };
    let Some((200, Some(Value::Array(rows)))) = server.get("/faults?limit=200") else {
        return Ok(None);
    };
    let mut out = Vec::new();
    for fault in &rows {
        let message = fault.get("message").filter(|m| m.as_str() != Some(""));
        let message = message.or_else(|| {
            let detail = fault.get("detail")?;
            detail
                .get("faultString")
                .filter(|v| v.as_str() != Some(""))
                .or_else(|| detail.get("message"))
        });
        let (Some(message), Some(code), Some(stamp), Some(device)) = (
            text(message),
            text(fault.get("code")),
            text(fault.get("timestamp")),
            text(fault.get("device")),
        ) else {
            return Ok(None);
        };
        let mapped: Option<(i64, Option<String>)> = conn
            .query_row(
                "SELECT o.id, o.name FROM genieacs_device_map m JOIN onus o ON o.id = m.onu_id
                 WHERE m.device_id = ?1 ORDER BY m.id DESC LIMIT 1",
                [&device],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let message: String = message.chars().take(300).collect();
        out.push(json!({
            "_id": fault.get("_id").cloned().unwrap_or_else(|| json!("")),
            "device": fault.get("device").cloned().unwrap_or_else(|| json!("")),
            "channel": fault.get("channel").cloned().unwrap_or_else(|| json!("")),
            "code": code, "message": message,
            "retries": fault.get("retries").cloned().unwrap_or_else(|| json!(0)),
            "timestamp": stamp,
            "onu_id": mapped.as_ref().map(|m| m.0),
            "onu_name": mapped.and_then(|m| m.1),
        }));
    }
    Ok(Some(json!({"success": true, "faults": out})))
}

fn mapped(conn: &Connection, onu: i64) -> Sql<Option<String>> {
    conn.query_row(
        "SELECT device_id FROM genieacs_device_map WHERE onu_id = ?1 ORDER BY id LIMIT 1",
        [onu],
        |r| r.get(0),
    )
    .optional()
}

/// GET /api/onu/<id>/tr069/tasks
pub fn tasks(conn: &Connection, cfg: &Config, onu: i64) -> Sql<Option<Value>> {
    let empty = json!({"success": true, "tasks": []});
    let Some(device) = mapped(conn, onu)? else {
        return Ok(Some(empty));
    };
    let server = match nbi(conn, cfg)? {
        Server::Empty => return Ok(Some(empty)),
        Server::Unsupported => return Ok(None),
        Server::Ready(server) => server,
    };
    let target = format!("/tasks?query={}", query(&json!({"device": device})));
    let Some((200, Some(Value::Array(rows)))) = server.get(&target) else {
        return Ok(None);
    };
    let mut out = Vec::new();
    for task in rows.iter().skip(rows.len().saturating_sub(10)) {
        let Some(stamp) = text(task.get("_timestamp")) else {
            return Ok(None);
        };
        out.push(json!({
            "_id": task.get("_id").cloned().unwrap_or_else(|| json!("")),
            "name": task.get("name").cloned().unwrap_or_else(|| json!("")),
            "timestamp": stamp,
            "retries": task.get("retries").cloned().unwrap_or_else(|| json!(0)),
        }));
    }
    Ok(Some(json!({"success": true, "tasks": out})))
}

/// ID perangkat yang aman ditaruh apa adanya di jalur URL.
fn path_safe(device: &str) -> bool {
    !device.is_empty()
        && device
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._~%-".contains(&b))
}

/// data_model Python; None bila tidak bisa dipastikan (belum ada yang dikirim).
fn is_tr181(server: &Nbi, device: &str) -> Option<bool> {
    let target = format!(
        "/devices?query={}&projection={}",
        query(&json!({"_id": device})),
        "InternetGatewayDevice.DeviceInfo.ModelName%2CDevice.DeviceInfo.ModelName"
    );
    let Some((200, Some(Value::Array(found)))) = server.get(&target) else {
        return None;
    };
    Some(
        found
            .first()
            .is_some_and(|d| d.get("Device").is_some() && d.get("InternetGatewayDevice").is_none()),
    )
}

fn python_bool(value: bool) -> &'static str {
    if value {
        "True"
    } else {
        "False"
    }
}

type Detail = Box<dyn Fn(bool, &str) -> String>;

struct Task {
    body: Value,
    action: &'static str,
    /// Isi log setelah diketahui (ok, pesan).
    detail: Detail,
}

fn wifi(data: &Map<String, Value>, tr181: bool) -> Option<Value> {
    let ssid = data.get("ssid").map_or(Some(""), Value::as_str)?;
    let password = match data.get("password") {
        None | Some(Value::Null) => "",
        Some(value) => value.as_str()?,
    };
    let band = data.get("band").map_or(Some("2.4g"), Value::as_str)?;
    let index = match data.get("index") {
        None | Some(Value::Null) => None,
        Some(Value::Number(n)) => Some(n.as_u64()?).filter(|n| *n != 0).map(|n| n.to_string()),
        Some(Value::String(s)) if s.bytes().all(|b| b.is_ascii_digit()) => {
            Some(s.clone()).filter(|s| !s.is_empty())
        }
        _ => return None,
    };
    let index = index.unwrap_or_else(|| if band == "2.4g" { "1" } else { "2" }.into());
    let values = if tr181 {
        let access = format!("Device.WiFi.AccessPoint.{index}");
        let mut values = vec![
            json!([format!("Device.WiFi.SSID.{index}.SSID"), ssid, "xsd:string"]),
            json!([
                format!("Device.WiFi.SSID.{index}.Enable"),
                true,
                "xsd:boolean"
            ]),
            json!([
                format!("{access}.SSIDAdvertisementEnabled"),
                true,
                "xsd:boolean"
            ]),
        ];
        if !password.is_empty() {
            let key = format!("{access}.Security.KeyPassphrase");
            values.push(json!([key, password, "xsd:string"]));
        }
        values
    } else {
        let base = format!("InternetGatewayDevice.LANDevice.1.WLANConfiguration.{index}");
        let mut values = vec![
            json!([format!("{base}.SSID"), ssid, "xsd:string"]),
            json!([format!("{base}.Enable"), true, "xsd:string"]),
            json!([
                format!("{base}.SSIDAdvertisementEnabled"),
                true,
                "xsd:string"
            ]),
        ];
        if !password.is_empty() {
            values.push(json!([
                format!("{base}.KeyPassphrase"),
                password,
                "xsd:string"
            ]));
        }
        values
    };
    Some(json!({"name": "setParameterValues", "parameterValues": values}))
}

/// Jalur (tanpa `.Username`) koneksi PPP pertama di dokumen perangkat.
fn ppp_base(node: &Value, path: &str) -> Option<String> {
    let map = node.as_object()?;
    if map.contains_key("_value") {
        let base = path.strip_suffix(".Username")?;
        let (head, index) = base.rsplit_once('.')?;
        let numbered = !index.is_empty() && index.bytes().all(|b| b.is_ascii_digit());
        let ppp = head.ends_with("WANPPPConnection") || head.ends_with("PPP.Interface");
        return (numbered && ppp).then(|| base.to_string());
    }
    map.iter()
        .filter(|(key, child)| !key.starts_with('_') && child.is_object())
        .find_map(|(key, child)| {
            let next = if path.is_empty() {
                key.clone()
            } else {
                format!("{path}.{key}")
            };
            ppp_base(child, &next)
        })
}

enum Pppoe {
    Ready(Task),
    Refused(Task, &'static str),
}

/// set_pppoe: cari koneksi PPP yang ada, lalu setParameterValues.
fn pppoe(server: &Nbi, device: &str, data: &Map<String, Value>) -> Option<Pppoe> {
    let username = data
        .get("username")
        .map_or(Some(""), Value::as_str)?
        .to_string();
    let password = match data.get("password") {
        None | Some(Value::Null) => "",
        Some(value) => value.as_str()?,
    };
    let target = format!("/devices?query={}", query(&json!({"_id": device})));
    let Some((200, Some(Value::Array(found)))) = server.get(&target) else {
        return None;
    };
    let user = username.clone();
    let mut task = Task {
        body: Value::Null,
        action: "tr069_set_pppoe",
        detail: Box::new(move |ok, message: &str| {
            format!("user={user} ok={} {message}", python_bool(ok))
        }),
    };
    let Some(doc) = found.first() else {
        return Some(Pppoe::Refused(task, "device not found"));
    };
    let Some(base) = ppp_base(doc, "") else {
        return Some(Pppoe::Refused(task, "no PPPoE connection on device"));
    };
    let mut values = vec![json!([format!("{base}.Username"), username, "xsd:string"])];
    if !password.is_empty() {
        values.push(json!([format!("{base}.Password"), password, "xsd:string"]));
    }
    task.body = json!({"name": "setParameterValues", "parameterValues": values});
    Some(Pppoe::Ready(task))
}

/// GET /api/genieacs/stale
pub fn stale(conn: &Connection, hours: Option<i64>, now: time::OffsetDateTime) -> Sql<Value> {
    let hours = match hours {
        Some(hours) => hours,
        None => setting(conn, "genieacs_stale_hours")?
            .trim()
            .parse()
            .ok()
            .filter(|h| (0..=1_000_000).contains(h))
            .unwrap_or(24),
    };
    let cutoff = db::timestamps(now - time::Duration::hours(hours)).0;
    let devices: Vec<Value> = conn
        .prepare(
            "SELECT o.id, o.name, m.device_id, m.last_inform FROM genieacs_device_map m
             JOIN onus o ON o.id = m.onu_id
             WHERE o.status = 'online' AND m.last_inform IS NOT NULL AND m.last_inform < ?1
             ORDER BY m.last_inform",
        )?
        .query_map([cutoff], |r| {
            let stored: String = r.get(3)?;
            let iso = stored.replacen(' ', "T", 1);
            let iso = iso.strip_suffix(".000000").unwrap_or(&iso);
            Ok(
                json!({"onu_id": r.get::<_, i64>(0)?, "name": r.get::<_, Option<String>>(1)?,
                      "device_id": r.get::<_, String>(2)?, "last_inform": format!("{iso}Z")}),
            )
        })?
        .collect::<Sql<_>>()?;
    Ok(json!({"success": true, "hours": hours, "devices": devices}))
}

fn task(op: &GenieOp, server: &Nbi, device: &str, data: &Map<String, Value>) -> Option<Task> {
    let logged = |action, detail: Detail, body| {
        Some(Task {
            body,
            action,
            detail,
        })
    };
    let outcome = |ok: bool, message: &str| format!("ok={} {message}", python_bool(ok));
    match op {
        GenieOp::Reboot(_) => logged("tr069_reboot", Box::new(outcome), json!({"name": "reboot"})),
        GenieOp::Refresh(_) => {
            let root = if is_tr181(server, device)? {
                "Device."
            } else {
                "InternetGatewayDevice."
            };
            let body = json!({"name": "refreshObject", "objectName": root});
            logged("tr069_refresh", Box::new(outcome), body)
        }
        GenieOp::FactoryReset(_) => logged(
            "tr069_factory_reset",
            Box::new(|ok, _: &str| format!("ok={}", python_bool(ok))),
            json!({"name": "factoryReset"}),
        ),
        GenieOp::Wifi(_) => {
            let body = wifi(data, is_tr181(server, device)?)?;
            let ssid = data
                .get("ssid")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let band = data
                .get("band")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            logged(
                "tr069_set_wifi",
                Box::new(move |ok, _: &str| {
                    format!("ssid={ssid} band={band} ok={}", python_bool(ok))
                }),
                body,
            )
        }
        GenieOp::Params(_) => {
            let pairs = data.get("params")?.as_object().filter(|p| !p.is_empty())?;
            let values: Vec<Value> = pairs
                .iter()
                .map(|(k, v)| json!([k, v, "xsd:string"]))
                .collect();
            let count = values.len();
            logged(
                "tr069_set_params",
                Box::new(move |ok, _: &str| format!("{count} params ok={}", python_bool(ok))),
                json!({"name": "setParameterValues", "parameterValues": values}),
            )
        }
        GenieOp::Pppoe(_) => None,
        GenieOp::DelObject(_) | GenieOp::AddObject(_) => {
            let object = data
                .get("object_name")?
                .as_str()
                .filter(|o| !o.is_empty())?
                .to_string();
            let adding = matches!(op, GenieOp::AddObject(_));
            let name = if adding { "addObject" } else { "deleteObject" };
            let body = json!({"name": name, "objectName": object});
            let action = if adding {
                "tr069_add_object"
            } else {
                "tr069_del_object"
            };
            logged(
                action,
                Box::new(move |ok, info: &str| {
                    let ok = python_bool(ok);
                    if adding {
                        format!("{object} ok={ok} inst={info}")
                    } else {
                        format!("{object} ok={ok}")
                    }
                }),
                body,
            )
        }
        GenieOp::Test | GenieOp::DeleteFault(_) => None,
        GenieOp::BulkJob(_) | GenieOp::BulkOptions | GenieOp::BulkPreview | GenieOp::Sync => None,
        GenieOp::AddWan(_) | GenieOp::WanBind(_) => None,
    }
}

/// acs_bulk.job_dict dengan daftar item. Job tidak ada → Python (404).
fn bulk_job(conn: &Connection, id: i64) -> Sql<Option<Reply>> {
    let parsed = |text: Option<String>| -> Value {
        let text = text
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| "{}".into());
        serde_json::from_str(&text).unwrap_or_else(|_| json!({}))
    };
    let time = |text: Option<String>| text.map(|t| crate::omci_wan::iso(&t));
    let job = conn
        .query_row(
            "SELECT action, params, filters, total, done, queued, failed, status, created_by,
                    created_at, finished_at FROM acs_bulk_jobs WHERE id = ?1",
            [id],
            |r| {
                Ok(json!({
                    "id": id,
                    "action": r.get::<_, Option<String>>(0)?,
                    "params": parsed(r.get(1)?),
                    "filters": parsed(r.get(2)?),
                    "total": r.get::<_, Option<i64>>(3)?,
                    "done": r.get::<_, Option<i64>>(4)?,
                    "queued": r.get::<_, Option<i64>>(5)?,
                    "failed": r.get::<_, Option<i64>>(6)?,
                    "status": r.get::<_, Option<String>>(7)?,
                    "created_by": r.get::<_, Option<String>>(8)?,
                    "created_at": time(r.get(9)?),
                    "finished_at": time(r.get(10)?),
                }))
            },
        )
        .optional()?;
    let Some(mut job) = job else {
        return Ok(None);
    };
    let items: Vec<Value> = conn
        .prepare(
            "SELECT onu_id, onu_name, status, message FROM acs_bulk_job_items
             WHERE job_id = ?1 ORDER BY id",
        )?
        .query_map([id], |r| {
            Ok(json!({
                "onu_id": r.get::<_, Option<i64>>(0)?,
                "name": r.get::<_, Option<String>>(1)?,
                "status": r.get::<_, Option<String>>(2)?,
                "message": r.get::<_, Option<String>>(3)?,
            }))
        })?
        .collect::<Sql<_>>()?;
    job["items"] = Value::Array(items);
    Ok(admin::ok(json!({"success": true, "job": job})))
}

fn bulk_options(conn: &Connection, server: Option<&Nbi>) -> Sql<Option<Reply>> {
    let named = |sql: &str| -> Sql<Vec<(i64, Option<String>)>> {
        conn.prepare(sql)?
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?
            .collect()
    };
    let olts: Vec<Value> = named("SELECT id, name FROM olts ORDER BY name")?
        .into_iter()
        .map(|(id, name)| json!({"id": id, "name": name}))
        .collect();
    let mut models: Vec<String> = conn
        .prepare(
            "SELECT COALESCE(NULLIF(o.actual_type, ''), o.onu_type, '') FROM onus o
             JOIN genieacs_device_map m ON m.onu_id = o.id",
        )?
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<Sql<Vec<_>>>()?
        .into_iter()
        .map(|m| m.trim().to_string())
        .filter(|m| !m.is_empty())
        .collect();
    models.sort();
    models.dedup();
    let mut nodes = Vec::new();
    for (kind, table) in [
        ("otb", "ftth_otb"),
        ("jc", "ftth_jc"),
        ("odc", "ftth_odc"),
        ("odp", "ftth_odp"),
    ] {
        for (id, name) in named(&format!("SELECT id, name FROM {table} ORDER BY name"))? {
            nodes.push(json!({"type": kind, "id": id, "name": name}));
        }
    }
    let files: Vec<Value> = match server {
        None => Vec::new(),
        Some(server) => {
            let Some((200, Some(Value::Array(rows)))) = server.get("/files") else {
                return Ok(None);
            };
            let pick = |row: &Value, key: &str| row.get(key).cloned().unwrap_or(json!(""));
            rows.iter()
                .map(|file| {
                    let meta = file.get("metadata").cloned().unwrap_or(Value::Null);
                    let name = file
                        .get("_id")
                        .and_then(Value::as_str)
                        .filter(|n| !n.is_empty())
                        .map_or_else(|| pick(file, "filename"), |n| json!(n));
                    json!({
                        "name": name,
                        "type": pick(&meta, "fileType"),
                        "oui": pick(&meta, "oui"),
                        "product_class": pick(&meta, "productClass"),
                        "version": pick(&meta, "version"),
                        "size": file.get("length").cloned().unwrap_or(Value::Null),
                    })
                })
                .collect()
        }
    };
    Ok(admin::ok(json!({
        "success": true, "olts": olts, "models": models, "nodes": nodes,
        "files": files, "max": 500,
    })))
}

/// `acs_bulk.preview`. Filter node FTTH atau tipe tak lazim → Python.
fn bulk_preview(conn: &Connection, data: &Map<String, Value>) -> Sql<Option<Reply>> {
    const MAX_TARGETS: usize = 500;
    let empty = Map::new();
    let filters = match data.get("filters") {
        None | Some(Value::Null) => &empty,
        Some(Value::Object(f)) => f,
        Some(_) => return Ok(None),
    };
    let set = |name: &str| filters.get(name).filter(|v| !blank(v));
    if set("node_type").is_some() && set("node_id").is_some() {
        return Ok(None);
    }
    let whole = |v: &Value| match v {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => number(s),
        _ => None,
    };
    let mut sql = String::from(
        "SELECT o.id, o.name, o.olt_id, o.actual_type, o.onu_type, m.device_id, m.last_inform
         FROM onus o JOIN genieacs_device_map m ON m.onu_id = o.id WHERE 1 = 1",
    );
    let mut values: Vec<rusqlite::types::Value> = Vec::new();
    if let Some(ids) = set("onu_ids") {
        let Some(ids) = ids
            .as_array()
            .and_then(|a| a.iter().map(whole).collect::<Option<Vec<_>>>())
        else {
            return Ok(None);
        };
        if ids.len() > 900 {
            return Ok(None);
        }
        sql.push_str(&format!(
            " AND o.id IN ({})",
            vec!["?"; ids.len()].join(",")
        ));
        values.extend(ids.into_iter().map(Into::into));
    }
    if let Some(olt) = set("olt_id") {
        let Some(olt) = whole(olt) else {
            return Ok(None);
        };
        sql.push_str(" AND o.olt_id = ?");
        values.push(olt.into());
    }
    if let Some(model) = set("model") {
        let Some(model) = model.as_str() else {
            return Ok(None);
        };
        sql.push_str(
            " AND (o.actual_type = ? OR ((o.actual_type IS NULL OR o.actual_type = '')
             AND o.onu_type = ?))",
        );
        values.extend([model.to_string().into(), model.to_string().into()]);
    }
    let status = match filters.get("status") {
        None => Some("online"),
        Some(v) if blank(v) => None,
        Some(Value::String(s)) => Some(s.as_str()),
        Some(_) => return Ok(None),
    };
    if let Some(status) = status.filter(|s| *s != "all") {
        sql.push_str(" AND o.status = ?");
        values.push(status.to_string().into());
    }
    sql.push_str(" ORDER BY o.name");
    let olts: std::collections::HashMap<i64, Value> =
        crate::olt::rows(conn, "SELECT id, name FROM olts", [])?
            .into_iter()
            .filter_map(|r| Some((r.get("id")?.as_i64()?, r.get("name")?.clone())))
            .collect();
    let cutoff = db::timestamps(time::OffsetDateTime::now_utc() - time::Duration::hours(24)).0;
    let found = crate::olt::rows(conn, &sql, rusqlite::params_from_iter(values))?;
    let mut stale_count = 0;
    let mut items = Vec::new();
    for row in &found {
        let cell = |name: &str| row.get(name).cloned().unwrap_or(Value::Null);
        let inform = cell("last_inform");
        let inform = inform.as_str().filter(|s| !s.is_empty());
        let stale = inform.is_some_and(|s| s < cutoff.as_str());
        stale_count += usize::from(stale);
        if items.len() < 200 {
            let actual = cell("actual_type");
            let model = if blank(&actual) {
                cell("onu_type")
            } else {
                actual
            };
            let olt = cell("olt_id")
                .as_i64()
                .and_then(|id| olts.get(&id).cloned());
            let inform = inform.map(|s| {
                let s = s.replacen(' ', "T", 1);
                format!("{}Z", s.strip_suffix(".000000").unwrap_or(&s))
            });
            items.push(
                json!({"onu_id": cell("id"), "name": cell("name"), "olt": olt,
                "model": model, "device_id": cell("device_id"), "last_inform": inform,
                "stale": stale}),
            );
        }
    }
    Ok(admin::ok(
        json!({"success": true, "count": found.len(), "stale": stale_count,
        "too_many": found.len() > MAX_TARGETS, "max": MAX_TARGETS, "items": items}),
    ))
}

pub fn run(
    conn: &Connection,
    cfg: &Config,
    me: &Me,
    op: &GenieOp,
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    if !me.has("genieacs_manage") {
        return Ok(None);
    }
    if let GenieOp::BulkJob(id) = op {
        return bulk_job(conn, *id);
    }
    if *op == GenieOp::BulkPreview {
        return bulk_preview(conn, data);
    }
    let server = nbi(conn, cfg)?;
    if matches!(server, Server::Unsupported) {
        return Ok(None);
    }
    let server = match server {
        Server::Ready(server) => Some(server),
        _ => None,
    };
    if *op == GenieOp::BulkOptions {
        return bulk_options(conn, server.as_ref());
    }
    if *op == GenieOp::Sync {
        return sync::run(conn, server.as_ref());
    }
    let onu = match op {
        GenieOp::Test => return Ok(test(server.as_ref())),
        GenieOp::BulkJob(_) | GenieOp::BulkOptions | GenieOp::BulkPreview | GenieOp::Sync => {
            return Ok(None)
        }
        GenieOp::DeleteFault(id) => return Ok(delete_fault(server.as_ref(), id)),
        GenieOp::Reboot(onu)
        | GenieOp::Refresh(onu)
        | GenieOp::FactoryReset(onu)
        | GenieOp::Wifi(onu)
        | GenieOp::Params(onu)
        | GenieOp::Pppoe(onu)
        | GenieOp::AddObject(onu)
        | GenieOp::DelObject(onu)
        | GenieOp::AddWan(onu)
        | GenieOp::WanBind(onu) => *onu,
    };
    // Tanpa tautan atau tanpa server: pesan galatnya disusun Python.
    let (Some(device), Some(server)) = (mapped(conn, onu)?, server) else {
        return Ok(None);
    };
    if !path_safe(&device) {
        return Ok(None);
    }
    if matches!(op, GenieOp::AddWan(_) | GenieOp::WanBind(_)) {
        let adding = matches!(op, GenieOp::AddWan(_));
        let done = if adding {
            wan::add(&server, &device, data)
        } else {
            wan::bind(&server, &device, data)
        };
        let Some((ok, message, note)) = done else {
            return Ok(None);
        };
        let (action, body) = if adding {
            let (instance, text) = if ok {
                (message.as_str(), "")
            } else {
                ("", message.as_str())
            };
            let body = json!({"success": ok, "instance": instance, "message": text});
            ("tr069_add_wan", body)
        } else {
            let queued = ok && message == QUEUED;
            let body = json!({"success": ok, "message": message, "queued": queued});
            ("tr069_wan_bind", body)
        };
        return Ok(admin::saved(
            body,
            Note {
                action,
                category: "onu",
                target: onu.to_string(),
                detail: format!("{note} ok={}", python_bool(ok)),
            },
        ));
    }
    let prepared = match op {
        GenieOp::Pppoe(_) => match pppoe(&server, &device, data) {
            Some(Pppoe::Ready(task)) => Some(task),
            // Tidak ada yang dikirim; pesan sama dengan Python.
            Some(Pppoe::Refused(task, message)) => {
                return Ok(answer(op, onu, &task, false, message))
            }
            None => None,
        },
        _ => task(op, &server, &device, data),
    };
    let Some(task) = prepared else {
        return Ok(None);
    };
    let adding = matches!(op, GenieOp::AddObject(_));
    let tr181_blocked = adding
        && task.body["objectName"]
            .as_str()
            .is_some_and(|o| o.starts_with("InternetGatewayDevice."));
    if tr181_blocked {
        match is_tr181(&server, &device) {
            None => return Ok(None),
            Some(true) => return Ok(answer(op, onu, &task, false, TR181_UNSUPPORTED)),
            Some(false) => {}
        }
    }
    let target = format!("/devices/{device}/tasks?connection_request");
    let (ok, message) = match server.send("POST", &target, Some(&task.body.to_string())) {
        Sent::Never => return Ok(None),
        Sent::Lost(e) => (false, format!("GenieACS tidak menjawab: {e}")),
        Sent::Done(status, body) if adding && matches!(status, 200 | 202 | 204) => {
            let reply: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            let instance = reply.get("instance").and_then(|v| text(Some(v)));
            (true, instance.unwrap_or_default())
        }
        Sent::Done(202, _) if !adding => (true, QUEUED.into()),
        Sent::Done(200 | 204, _) if !adding => (true, String::new()),
        Sent::Done(status, _) => (false, format!("HTTP {status}")),
    };
    Ok(answer(op, onu, &task, ok, &message))
}

fn answer(op: &GenieOp, onu: i64, task: &Task, ok: bool, message: &str) -> Option<Reply> {
    let body = if matches!(op, GenieOp::AddObject(_)) {
        json!({"success": ok, "instance": if ok { message } else { "" },
               "message": if ok { "" } else { message }})
    } else {
        json!({"success": ok, "message": message, "queued": ok && message == QUEUED})
    };
    admin::saved(
        body,
        Note {
            action: task.action,
            category: "onu",
            target: onu.to_string(),
            detail: (task.detail)(ok, message),
        },
    )
}

fn test(server: Option<&Nbi>) -> Option<Reply> {
    let (ok, count, error) = match server {
        None => (false, 0, "NBI URL belum dikonfigurasi".to_string()),
        Some(server) => match server.get("/devices?limit=1")? {
            (200, Some(found)) => (true, found.as_array().map_or(0, Vec::len), String::new()),
            (200, None) => return None,
            (status, _) => (false, 0, format!("HTTP {status}")),
        },
    };
    admin::ok(json!({"success": ok, "device_count": count, "error": error}))
}

fn delete_fault(server: Option<&Nbi>, id: &str) -> Option<Reply> {
    let (ok, error) = match server {
        None => (false, "NBI not configured".to_string()),
        Some(server) => {
            let target = format!("/faults/{}", utf8_percent_encode(id, QUOTE));
            // Menghapus aman diulang, jadi kegagalan sambungan boleh ke Python.
            match server.send("DELETE", &target, None) {
                Sent::Done(200 | 204, _) => (true, String::new()),
                Sent::Done(status, _) => (false, format!("HTTP {status}")),
                _ => return None,
            }
        }
    };
    admin::saved(
        json!({"success": ok, "message": error}),
        Note {
            action: "tr069_fault_delete",
            category: "settings",
            target: id.chars().take(120).collect(),
            detail: format!("ok={} {error}", python_bool(ok)),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_dan_jawaban_http() {
        assert_eq!(
            parse_url("http://10.0.0.5:7557/"),
            Some(("10.0.0.5".into(), 7557, String::new()))
        );
        assert_eq!(parse_url("https://acs.example"), None);
        assert_eq!(parse_url("http://u:p@acs"), None);
        let raw = b"HTTP/1.1 202 Accepted\r\nContent-Length: 2\r\n\r\n{}";
        assert_eq!(parse_reply(raw), Some((202, b"{}".to_vec())));
        assert_eq!(
            parse_reply(b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\n{}"),
            None
        );
    }
}
