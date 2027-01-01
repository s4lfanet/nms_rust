//! Tombol tes notifikasi Telegram dan WhatsApp Gateway (porting `services_wa.py`).
//! Gagal tersambung → `None` (Python). Setelah permintaan terkirim tidak pernah diulang.

use crate::{
    admin::{self, Me, Reply},
    config::Config,
    olt,
    poll::{net, routeros::dechunk},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};
use rusqlite::{Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};
use std::{
    io::{ErrorKind, Read, Write},
    time::Duration,
};

const TIMEOUT: Duration = Duration::from_secs(15);
const AGENT: &str = "Mozilla/5.0 (compatible; SalfanetNMS/3.0; +https://salfanet.id)";
const WA_MESSAGE: &str = "🔔 *Salfanet NMS — Test Notifikasi*\n\nPesan ini dikirim untuk menguji koneksi WhatsApp Gateway pada Salfanet NMS.\nJika pesan ini diterima, konfigurasi WhatsApp Gateway sudah berfungsi dengan baik!";
const TG_MESSAGE: &str = "🔔 *FiberNMS Test Message*\n\nThis is a test notification from FiberNMS.\nIf you see this, your Telegram bot is configured correctly!";
/// Sama dengan `urllib.parse.quote` bawaan Python.
const QUOTE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'_')
    .remove(b'.')
    .remove(b'-')
    .remove(b'~')
    .remove(b'/');

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum NotifyOp {
    Telegram,
    Whatsapp,
}

pub fn route(method: &str, path: &str) -> Option<NotifyOp> {
    match (method, path) {
        ("POST", "/api/bot-config/telegram/test") => Some(NotifyOp::Telegram),
        ("POST", "/api/bot-config/whatsapp/test") => Some(NotifyOp::Whatsapp),
        _ => None,
    }
}

#[derive(Debug, PartialEq)]
pub(crate) struct Request {
    pub(crate) method: &'static str,
    pub(crate) url: String,
    pub(crate) headers: Vec<(&'static str, String)>,
    pub(crate) body: Vec<u8>,
}

fn normalize(phone: &str) -> String {
    let p = phone.trim();
    if p.contains('@') || p.to_lowercase().starts_with("whatsapp:") {
        return p.into();
    }
    let digits: String = p
        .chars()
        .filter(|c| c.is_ascii_digit() || *c == '+')
        .collect();
    let digits = digits.strip_prefix('+').unwrap_or(&digits);
    match digits.strip_prefix("08") {
        Some(rest) => format!("628{rest}"),
        None => digits.into(),
    }
}

fn provider(url: &str, hint: &str) -> String {
    let hint = hint.trim().to_lowercase();
    if !hint.is_empty() && hint != "auto" {
        return hint;
    }
    let url = url.trim().to_lowercase();
    const KNOWN: [(&[&str], &str); 20] = [
        (&["fonnte.com"], "fonnte"),
        (&["wablas.com"], "wablas"),
        (&["starsender"], "starsender"),
        (&["onesender", "/api/v1/messages"], "onesender"),
        (&["ruangwa"], "ruangwa"),
        (&["whacenter"], "whacenter"),
        (&["dripsender"], "dripsender"),
        (&["notifapi.com", "woowa", "woo-wa"], "woowa"),
        (&["kirimi.id"], "kirimi"),
        (&["zenziva"], "zenziva"),
        (&["callmebot.com"], "callmebot"),
        (&["green-api.com"], "greenapi"),
        (&["graph.facebook.com"], "meta"),
        (&["twilio.com"], "twilio"),
        (&["ultramsg.com"], "ultramsg"),
        (&["360dialog.io"], "360dialog"),
        (&["wati.io"], "wati"),
        (&["/api/sendtext"], "waha"),
        (&["/send/message"], "gowa"),
        (&["/send-message"], "mpwa"),
    ];
    KNOWN
        .iter()
        .find(|(marks, _)| marks.iter().any(|m| url.contains(m)))
        .map_or("custom", |(_, name)| name)
        .into()
}

fn form(pairs: &[(&str, &str)]) -> Vec<u8> {
    form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
        .into_bytes()
}

fn bearer(key: &str) -> String {
    if key.to_lowercase().starts_with("bearer ") {
        key.into()
    } else {
        format!("Bearer {key}")
    }
}

/// Permintaan ke satu tujuan, sama dengan `_send_single_target`.
fn request(
    url: &str,
    provider: &str,
    key: &str,
    sender: &str,
    target: &str,
    message: &str,
) -> Request {
    let to = if target.contains(',') {
        target
            .split(',')
            .filter(|t| !t.trim().is_empty())
            .map(normalize)
            .collect::<Vec<_>>()
            .join(",")
    } else {
        normalize(target)
    };
    let jid = |suffix: &str| {
        if to.contains('@') {
            to.clone()
        } else {
            format!("{to}{suffix}")
        }
    };
    let quote = |text: &str| utf8_percent_encode(text, QUOTE).to_string();
    let mut url = url.trim().to_string();
    let mut method = "POST";
    let mut headers = vec![("User-Agent", AGENT.to_string())];
    let mut auth = |name: &'static str, value: String| headers.push((name, value));
    let mut json_body = None;
    let mut form_body = None;
    match provider {
        "fonnte" => {
            let mut pairs = vec![
                ("target", to.as_str()),
                ("message", message),
                ("countryCode", "62"),
            ];
            if !sender.is_empty() {
                pairs.push(("device", sender));
            }
            form_body = Some(form(&pairs));
            auth("Authorization", key.into());
        }
        "wablas" => {
            json_body = Some(json!({"phone": to, "message": message}));
            if !key.is_empty() {
                let value = if !sender.is_empty() && !key.contains('.') {
                    format!("{key}.{sender}")
                } else {
                    key.into()
                };
                auth("Authorization", value);
            }
        }
        "mpwa" => {
            json_body = Some(json!({"api_key": key, "sender": sender, "number": to,
                "phone": to, "message": message}));
            if !key.is_empty() {
                auth("Authorization", format!("Bearer {key}"));
            }
        }
        "starsender" => {
            json_body = Some(json!({"messageType": "text", "to": to, "body": message,
                "message": message}));
            if !key.is_empty() {
                auth("Authorization", key.into());
                auth("apikey", key.into());
            }
        }
        "onesender" => {
            let kind = if to.contains("@g.us") {
                "group"
            } else {
                "individual"
            };
            json_body = Some(json!({"recipient_type": kind, "to": to, "type": "text",
                "text": {"body": message}}));
            if !key.is_empty() {
                auth("Authorization", bearer(key));
            }
        }
        "ruangwa" => {
            form_body = Some(form(&[
                ("token", key),
                ("number", &to),
                ("message", message),
            ]));
        }
        "whacenter" => {
            let device = if sender.is_empty() { key } else { sender };
            form_body = Some(form(&[
                ("device_id", device),
                ("number", &to),
                ("message", message),
            ]));
        }
        "dripsender" => json_body = Some(json!({"api_key": key, "phone": to, "text": message})),
        "woowa" => json_body = Some(json!({"phone_no": to, "key": key, "message": message})),
        "kirimi" => {
            let (user, device) = sender.split_once(':').unwrap_or((sender, ""));
            json_body = Some(
                json!({"user_code": user, "device_id": device, "secret": key,
                "receiver": to, "message": message}),
            );
        }
        "zenziva" => {
            let (user, pass) = match key.split_once(':') {
                Some(pair) if sender.is_empty() => pair,
                _ => (sender, key),
            };
            form_body = Some(form(&[
                ("userkey", user),
                ("passkey", pass),
                ("to", &to),
                ("message", message),
            ]));
        }
        "waha" => {
            let session = if sender.is_empty() { "default" } else { sender };
            json_body = Some(json!({"chatId": jid("@c.us"), "text": message, "session": session}));
            if !key.is_empty() {
                auth("X-Api-Key", key.into());
                auth("Authorization", format!("Bearer {key}"));
            }
        }
        "gowa" => {
            json_body = Some(json!({"phone": jid("@s.whatsapp.net"), "message": message}));
            if key.contains(':') {
                auth("Authorization", format!("Basic {}", STANDARD.encode(key)));
            } else if !key.is_empty() {
                auth("Authorization", format!("Bearer {key}"));
            }
        }
        "callmebot" => {
            let sep = if url.contains('?') { '&' } else { '?' };
            url = format!(
                "{url}{sep}phone={}&text={}&apikey={}",
                quote(&to),
                quote(message),
                quote(key)
            );
            method = "GET";
        }
        "greenapi" => json_body = Some(json!({"chatId": jid("@c.us"), "message": message})),
        "meta" => {
            json_body = Some(
                json!({"messaging_product": "whatsapp", "to": to, "type": "text",
                "text": {"body": message}}),
            );
            if !key.is_empty() {
                auth("Authorization", bearer(key));
            }
        }
        "360dialog" => {
            json_body = Some(json!({"messaging_product": "whatsapp",
                "recipient_type": "individual", "to": to, "type": "text",
                "text": {"body": message}}));
            if !key.is_empty() {
                auth("D360-API-KEY", key.into());
            }
        }
        "wati" => {
            let sep = if url.contains('?') { '&' } else { '?' };
            let base = url.trim_end_matches('/');
            if !base.ends_with(&to) {
                url = format!("{base}/{to}{sep}messageText={}", quote(message));
            }
            form_body = Some(form(&[("messageText", message)]));
            if !key.is_empty() {
                auth("Authorization", bearer(key));
            }
        }
        "twilio" => {
            let dest = if to.starts_with("whatsapp:") {
                to.clone()
            } else {
                format!("whatsapp:+{to}")
            };
            let from = if sender.is_empty() {
                "+14155238886"
            } else {
                sender
            };
            let from = if from.starts_with("whatsapp:") {
                from.to_string()
            } else if from.starts_with('+') {
                format!("whatsapp:{from}")
            } else {
                format!("whatsapp:+{from}")
            };
            form_body = Some(form(&[("To", &dest), ("From", &from), ("Body", message)]));
            if !key.is_empty() {
                let creds = if key.contains(':') {
                    key.to_string()
                } else {
                    format!("{sender}:{key}")
                };
                auth("Authorization", format!("Basic {}", STANDARD.encode(creds)));
            }
        }
        "ultramsg" => {
            form_body = Some(form(&[("token", key), ("to", &to), ("body", message)]));
        }
        _ => {
            let mut body = Map::new();
            for name in ["phone", "number", "target", "to", "chatId"] {
                body.insert(name.into(), json!(to));
            }
            for name in ["message", "text", "body"] {
                body.insert(name.into(), json!(message));
            }
            if !key.is_empty() {
                body.insert("api_key".into(), json!(key));
                body.insert("token".into(), json!(key));
                auth("Authorization", bearer(key));
                auth("X-Api-Key", key.into());
            }
            if !sender.is_empty() {
                body.insert("sender".into(), json!(sender));
                body.insert("device".into(), json!(sender));
            }
            json_body = Some(Value::Object(body));
        }
    }
    let mut body = Vec::new();
    if let Some(value) = json_body {
        headers.push(("Content-Type", "application/json".into()));
        body = value.to_string().into_bytes();
    } else if let Some(value) = form_body {
        headers.push(("Content-Type", "application/x-www-form-urlencoded".into()));
        body = value;
    }
    Request {
        method,
        url,
        headers,
        body,
    }
}

pub(crate) enum Sent {
    /// Belum ada yang dikirim.
    Never,
    Failed(String),
    Done(u16, String, String),
}

/// (tls, host, port, path) — hanya http/https.
fn target(url: &str) -> Option<(bool, String, u16, String)> {
    let uri: hyper::Uri = url.parse().ok()?;
    let secure = match uri.scheme_str()? {
        "https" => true,
        "http" => false,
        _ => return None,
    };
    let host = uri.host()?.trim_matches(['[', ']']).to_string();
    let port = uri.port_u16().unwrap_or(if secure { 443 } else { 80 });
    let path = uri.path_and_query().map_or("/", |p| p.as_str()).to_string();
    Some((secure, host, port, path))
}

/// Satu pertukaran HTTP/1.1; `redirect` berisi alamat lanjutan bila 301/302/303.
pub(crate) fn exchange(req: &Request, redirect: &mut Option<String>) -> Sent {
    let Some((secure, host, port, path)) = target(&req.url) else {
        return Sent::Never;
    };
    if req
        .headers
        .iter()
        .any(|(_, v)| v.chars().any(char::is_control))
    {
        return Sent::Never;
    }
    let Ok(tcp) = net::connect(&host, port, TIMEOUT) else {
        return Sent::Never;
    };
    let mut stream: Box<dyn net::Stream> = if secure {
        match net::tls(tcp, &host, true) {
            Ok(s) => s,
            Err(_) => return Sent::Never,
        }
    } else {
        Box::new(tcp)
    };
    let authority = req.url.split('/').nth(2).unwrap_or(&host);
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let mut head = format!(
        "{} {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\nAccept-Encoding: identity\r\n",
        req.method
    );
    for (name, value) in &req.headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    if req.method == "POST" {
        head.push_str(&format!("Content-Length: {}\r\n", req.body.len()));
    }
    head.push_str("\r\n");
    let mut bytes = head.into_bytes();
    bytes.extend_from_slice(&req.body);
    if let Err(e) = stream.write_all(&bytes).and_then(|()| stream.flush()) {
        return Sent::Failed(e.to_string());
    }
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match stream.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == ErrorKind::UnexpectedEof && !raw.is_empty() => break,
            Err(e) => return Sent::Failed(e.to_string()),
        }
        if raw.len() > 1 << 20 {
            break;
        }
    }
    parse(&raw, redirect).unwrap_or_else(|| Sent::Failed("Jawaban HTTP tidak utuh".into()))
}

fn parse(raw: &[u8], redirect: &mut Option<String>) -> Option<Sent> {
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&raw[..split]).into_owned();
    let mut lines = head.lines();
    let mut status = lines.next()?.splitn(3, ' ').skip(1);
    let code: u16 = status.next()?.parse().ok()?;
    let reason = status.next().unwrap_or("").to_string();
    let header = |name: &str| {
        head.lines()
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim().to_string())
    };
    let body = &raw[split + 4..];
    let body = if header("transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
        dechunk(body)?
    } else {
        body.to_vec()
    };
    if matches!(code, 301..=303) {
        *redirect = header("location");
    }
    Some(Sent::Done(
        code,
        reason,
        String::from_utf8_lossy(&body).into_owned(),
    ))
}

/// Seperti `urlopen`: pengalihan diikuti sebagai GET tanpa body.
fn send(mut req: Request) -> Sent {
    for hop in 0..6 {
        let mut next = None;
        let sent = exchange(&req, &mut next);
        let Some(next) = next else {
            return match sent {
                Sent::Never if hop > 0 => Sent::Failed("Pengalihan tidak bisa diikuti".into()),
                other => other,
            };
        };
        let next = if next.starts_with('/') {
            let origin: Vec<&str> = req.url.splitn(4, '/').take(3).collect();
            format!("{}{next}", origin.join("/"))
        } else {
            next
        };
        // Kunci tidak ikut ke host lain.
        if target(&next).map(|t| t.1) != target(&req.url).map(|t| t.1) {
            req.headers.retain(|(name, _)| *name == "User-Agent");
        }
        req.headers.retain(|(name, _)| *name != "Content-Type");
        req.method = "GET";
        req.body.clear();
        req.url = next;
    }
    Sent::Failed("Terlalu banyak pengalihan".into())
}

fn text(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64() != Some(0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(o) => !o.is_empty(),
    }
}

/// `_parse_gateway_response`: HTTP 200 pun bisa berisi penolakan.
fn verdict(status: u16, body: &str, provider: &str) -> (bool, String) {
    let short = |limit: usize| body.chars().take(limit).collect::<String>();
    if !matches!(status, 200..=202) {
        return (false, format!("HTTP {status}: {}", short(200)));
    }
    let body = body.trim();
    if body.is_empty() {
        return (true, "OK".into());
    }
    let cut = |limit: usize| body.chars().take(limit).collect::<String>();
    let Ok(Value::Object(data)) = serde_json::from_str::<Value>(body) else {
        return (true, cut(120));
    };
    let first = |names: &[&str]| {
        names
            .iter()
            .filter_map(|n| data.get(*n))
            .find(|v| truthy(v))
            .map(text)
    };
    let refused = |v: &Value| {
        v == &Value::Bool(false) || v.as_str().is_some_and(|s| s.eq_ignore_ascii_case("false"))
    };
    if data.get("status").is_some_and(refused) {
        let why = first(&["reason", "message", "msg"]).unwrap_or_else(|| cut(200));
        return (false, format!("{provider}: {why}"));
    }
    if data.get("success") == Some(&Value::Bool(false)) {
        let why = first(&["message", "error", "reason"]).unwrap_or_else(|| cut(200));
        return (false, format!("{provider}: {why}"));
    }
    let has = |n: &str| data.get(n).is_some_and(truthy);
    if has("error") && !has("id") && !has("status") {
        let error = &data["error"];
        let why = match error {
            Value::Object(o) => o
                .get("message")
                .filter(|v| truthy(v))
                .map_or_else(|| error.to_string(), text),
            other => text(other),
        };
        return (false, format!("{provider}: {why}"));
    }
    (
        true,
        first(&["detail", "message", "reason"]).unwrap_or_else(|| "OK".into()),
    )
}

/// `None` = belum ada yang dikirim.
fn single(
    url: &str,
    provider: &str,
    key: &str,
    sender: &str,
    target: &str,
) -> Option<(bool, String)> {
    let req = request(url, provider, key, sender, target, WA_MESSAGE);
    match send(req) {
        Sent::Never => None,
        Sent::Failed(why) => Some((false, why)),
        Sent::Done(code @ 200..=299, _, body) => Some(verdict(code, &body, provider)),
        Sent::Done(code, _, body) => Some((
            false,
            format!(
                "HTTP {code}: {}",
                body.chars().take(200).collect::<String>()
            ),
        )),
    }
}

fn failed(message: impl Into<String>) -> Option<Reply> {
    admin::ok(json!({"success": false, "message": message.into()}))
}

fn passed(message: impl Into<String>) -> Option<Reply> {
    admin::ok(json!({"success": true, "message": message.into()}))
}

struct Bot {
    enabled: bool,
    token: String,
    key: String,
    chat: String,
    url: String,
    phone: String,
}

fn bot(conn: &Connection, cfg: &Config, kind: &str) -> Sql<Option<Bot>> {
    conn.query_row(
        "SELECT enabled, bot_token, api_key, chat_id, api_url, phone_number FROM bot_config
         WHERE bot_type = ?1 ORDER BY id LIMIT 1",
        [kind],
        |r| {
            let get =
                |i| Ok::<_, rusqlite::Error>(r.get::<_, Option<String>>(i)?.unwrap_or_default());
            Ok(Bot {
                enabled: r.get::<_, Option<bool>>(0)? == Some(true),
                token: olt::decrypt(cfg, &get(1)?),
                key: olt::decrypt(cfg, &get(2)?),
                chat: get(3)?,
                url: get(4)?,
                phone: get(5)?,
            })
        },
    )
    .optional()
}

fn telegram(conn: &Connection, cfg: &Config) -> Sql<Option<Reply>> {
    let Some(bot) = bot(conn, cfg, "telegram")?.filter(|b| b.enabled) else {
        return Ok(failed("Telegram not configured or disabled"));
    };
    if bot.token.is_empty() || bot.chat.is_empty() {
        return Ok(failed("Bot token and chat ID are required"));
    }
    // Token masuk ke alamat: tolak karakter yang bisa mengubah permintaan.
    if bot.token.chars().any(|c| c.is_control() || c == ' ') {
        return Ok(None);
    }
    let payload = json!({"chat_id": bot.chat, "text": TG_MESSAGE, "parse_mode": "Markdown"});
    let req = Request {
        method: "POST",
        url: format!("https://api.telegram.org/bot{}/sendMessage", bot.token),
        headers: vec![("Content-Type", "application/json".into())],
        body: payload.to_string().into_bytes(),
    };
    Ok(match send(req) {
        Sent::Never => None,
        Sent::Failed(why) => failed(why),
        Sent::Done(200, ..) => passed("Test message sent!"),
        Sent::Done(code @ 201..=299, ..) => failed(format!("HTTP {code}")),
        Sent::Done(code, reason, _) => failed(format!("HTTP Error {code}: {reason}")),
    })
}

/// Isian form yang belum disimpan menang atas yang tersimpan; `None` = bukan teks.
fn field(data: &Map<String, Value>, name: &str, saved: &str) -> Option<String> {
    match data.get(name) {
        None => Some(saved.into()),
        Some(Value::String(s)) => Some(s.clone()),
        Some(v) if !truthy(v) => Some(String::new()),
        Some(_) => None,
    }
}

fn whatsapp(conn: &Connection, cfg: &Config, data: &Map<String, Value>) -> Sql<Option<Reply>> {
    let saved = bot(conn, cfg, "whatsapp")?;
    let get = |pick: fn(&Bot) -> &String| saved.as_ref().map_or("", |b| pick(b).as_str());
    let sender_name = if data.contains_key("sender") {
        "sender"
    } else {
        "chat_id"
    };
    let (Some(url), Some(phone), Some(sender), Some(hint), Some(typed)) = (
        field(data, "api_url", get(|b| &b.url)),
        field(data, "phone_number", get(|b| &b.phone)),
        field(data, sender_name, get(|b| &b.chat)),
        field(data, "provider", get(|b| &b.token)),
        field(data, "api_key", ""),
    ) else {
        return Ok(None);
    };
    let key = if !typed.is_empty() && !typed.contains("...") && typed != "***" {
        typed
    } else {
        get(|b| &b.key).to_string()
    };
    if url.is_empty() || phone.is_empty() {
        return Ok(failed("API URL dan nomor telepon tujuan wajib diisi"));
    }
    let (url, key, phone, sender) = (url.trim(), key.trim(), phone.trim(), sender.trim());
    let refuse = |why: &str| Ok(failed(format!("Gagal mengirim pesan test: {why}")));
    if url.is_empty() {
        return refuse("API URL belum diisi");
    }
    if phone.is_empty() {
        return refuse("Nomor telepon tujuan belum diisi");
    }
    let provider = provider(url, hint.trim());
    let targets: Vec<&str> = phone
        .split(',')
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .collect();
    if targets.is_empty() {
        return refuse("Nomor telepon tujuan tidak valid");
    }
    let result = if provider == "fonnte" || targets.len() == 1 {
        single(url, &provider, key, sender, phone)
    } else {
        let mut good = 0;
        let mut last = String::new();
        let mut sent = false;
        for target in &targets {
            match single(url, &provider, key, sender, target) {
                Some((true, _)) => {
                    good += 1;
                    sent = true;
                }
                Some((false, why)) => {
                    last = why;
                    sent = true;
                }
                None => last = "Gateway tidak bisa dihubungi".into(),
            }
        }
        if good > 0 {
            Some((true, format!("Terkirim ke {good}/{} nomor", targets.len())))
        } else {
            sent.then_some((false, last))
        }
    };
    Ok(match result {
        None => None,
        Some((true, detail)) => passed(format!("Pesan test berhasil dikirim! ({detail})")),
        Some((false, detail)) => failed(format!("Gagal mengirim pesan test: {detail}")),
    })
}

pub fn run(
    conn: &Connection,
    cfg: &Config,
    me: &Me,
    op: NotifyOp,
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    if !me.has("customization") {
        return Ok(None);
    }
    match op {
        NotifyOp::Telegram => telegram(conn, cfg),
        NotifyOp::Whatsapp => whatsapp(conn, cfg, data),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nomor_dan_provider() {
        assert_eq!(normalize(" 0812-3456 "), "628123456");
        assert_eq!(normalize("+62 812"), "62812");
        assert_eq!(normalize("12@g.us"), "12@g.us");
        assert_eq!(provider("https://api.fonnte.com/send", "auto"), "fonnte");
        assert_eq!(provider("http://x/send/message", ""), "gowa");
        assert_eq!(provider("http://x/send-message", ""), "mpwa");
        assert_eq!(provider("http://x", " WAHA "), "waha");
    }

    #[test]
    fn penolakan_di_jawaban_200() {
        let bad = verdict(200, r#"{"status":false,"reason":"kuota"}"#, "fonnte");
        assert_eq!(bad, (false, "fonnte: kuota".into()));
        assert_eq!(verdict(201, "", "x"), (true, "OK".into()));
        assert!(!verdict(200, r#"{"error":{"message":"m"}}"#, "x").0);
        assert!(verdict(200, r#"{"error":"e","id":"1"}"#, "x").0);
    }

    #[test]
    fn alamat() {
        assert_eq!(
            target("https://a.id/x?y=1"),
            Some((true, "a.id".into(), 443, "/x?y=1".into()))
        );
        assert_eq!(
            target("http://10.0.0.1:3000"),
            Some((false, "10.0.0.1".into(), 3000, "/".into()))
        );
        assert_eq!(target("ftp://a.id"), None);
    }
}
