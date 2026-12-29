//! WhatsApp Native: status/QR/tes/logout/reconnect lewat gateway lokal (port 3000).
//! GET yang gagal → `None` (Python). Perintah yang sudah terkirim tidak pernah diulang.

use crate::{
    admin::{self, Me, Reply},
    poll::{net, routeros::dechunk},
};
use rusqlite::{Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Value};
use std::{
    io::{ErrorKind, Read, Write},
    time::Duration,
};

const PORT: u16 = 3000;
const TEST_MESSAGE: &str = "🔔 *FiberNMS Test*\n\nThis is a test notification from FiberNMS via Native WhatsApp Gateway.\nIf you see this, your native WA gateway is working correctly!";

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum WaOp {
    Test,
    Logout,
    Reconnect,
}

pub fn route(method: &str, path: &str) -> Option<WaOp> {
    if method != "POST" {
        return None;
    }
    Some(
        match path.strip_prefix("/api/bot-config/whatsapp-native/")? {
            "test" => WaOp::Test,
            "logout" => WaOp::Logout,
            "reconnect" => WaOp::Reconnect,
            _ => return None,
        },
    )
}

enum Sent {
    /// Gagal tersambung: belum ada yang dikirim.
    Never,
    /// Terkirim (mungkin) tetapi tanpa jawaban utuh.
    Lost(&'static str),
    /// Kode status, teks alasan, body.
    Done(u16, String, Vec<u8>),
}

fn send(method: &str, path: &str, body: Option<&str>, seconds: u64) -> Sent {
    let Ok(mut stream) = net::connect("localhost", PORT, Duration::from_secs(seconds)) else {
        return Sent::Never;
    };
    let mut head =
        format!("{method} {path} HTTP/1.1\r\nHost: localhost:{PORT}\r\nConnection: close\r\n");
    if let Some(body) = body {
        head.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\n",
            body.len()
        ));
    }
    head.push_str("\r\n");
    head.push_str(body.unwrap_or(""));
    let mut raw = Vec::new();
    let exchanged = stream
        .write_all(head.as_bytes())
        .and_then(|()| (&mut stream).take(4 << 20).read_to_end(&mut raw));
    match (parse(&raw), exchanged) {
        (Some((status, reason, body)), _) => Sent::Done(status, reason, body),
        (None, Err(e)) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
            Sent::Lost("timed out")
        }
        _ => Sent::Lost("Remote end closed connection without response"),
    }
}

fn parse(raw: &[u8]) -> Option<(u16, String, Vec<u8>)> {
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = String::from_utf8_lossy(&raw[..end]);
    let mut lines = head.lines();
    let mut first = lines.next()?.splitn(3, ' ');
    let status = first.nth(1)?.parse().ok()?;
    let reason = first.next().unwrap_or("").trim().to_string();
    let headers: Vec<String> = lines.map(str::to_ascii_lowercase).collect();
    let header = |name: &str| {
        headers
            .iter()
            .find_map(|l| l.strip_prefix(name).map(str::trim))
    };
    let body = &raw[end + 4..];
    let body = if header("transfer-encoding:").is_some_and(|v| v.contains("chunked")) {
        dechunk(body)?
    } else if let Some(length) = header("content-length:") {
        body.get(..length.parse().ok()?)?.to_vec()
    } else {
        body.to_vec()
    };
    Some((status, reason, body))
}

/// GET /status atau /qr: JSON gateway diteruskan apa adanya.
pub fn read(path: &str) -> Option<Value> {
    match send("GET", path, None, 5) {
        Sent::Done(200..=299, _, body) => serde_json::from_slice(&body).ok(),
        _ => None,
    }
}

fn failed(message: impl Into<String>) -> Option<Reply> {
    admin::ok(json!({"success": false, "message": message.into()}))
}

fn passed(message: &str) -> Option<Reply> {
    admin::ok(json!({"success": true, "message": message}))
}

fn command(path: &str, done: &str) -> Option<Reply> {
    match send("POST", path, Some("{}"), 10) {
        Sent::Never => None,
        Sent::Lost(why) => failed(why),
        Sent::Done(200..=299, ..) => passed(done),
        Sent::Done(status, reason, _) => failed(format!("HTTP Error {status}: {reason}")),
    }
}

fn test(conn: &Connection) -> Sql<Option<Reply>> {
    let found: Option<(Option<bool>, Option<String>)> = conn
        .query_row(
            "SELECT enabled, phone_number FROM bot_config WHERE bot_type = 'whatsapp_native'
             ORDER BY id LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((Some(true), phone)) = found else {
        return Ok(failed("WhatsApp Native not configured or disabled"));
    };
    let Some(phone) = phone.filter(|p| !p.is_empty()) else {
        return Ok(failed("Phone number required"));
    };
    let payload = json!({"phone": phone, "message": TEST_MESSAGE}).to_string();
    Ok(match send("POST", "/send", Some(&payload), 15) {
        Sent::Never => None,
        Sent::Lost(why) => failed(why),
        Sent::Done(200 | 201, ..) => passed("Test message sent! Check your WhatsApp."),
        Sent::Done(status @ 200..=299, _, body) => {
            failed(format!("HTTP {status}: {}", String::from_utf8_lossy(&body)))
        }
        // Python berakhir 500 di sini (`_urllib.error` tidak ada); ini pesan yang dimaksud.
        Sent::Done(status, _, body) => {
            let text: String = String::from_utf8_lossy(&body).chars().take(200).collect();
            failed(format!("Gateway error: {status} — {text}"))
        }
    })
}

pub fn run(conn: &Connection, me: &Me, op: WaOp) -> Sql<Option<Reply>> {
    if !me.has("customization") {
        return Ok(None);
    }
    Ok(match op {
        WaOp::Test => return test(conn),
        WaOp::Logout => command("/logout", "Logged out. New QR will be generated."),
        WaOp::Reconnect => command("/reconnect", "Reconnecting..."),
    })
}
