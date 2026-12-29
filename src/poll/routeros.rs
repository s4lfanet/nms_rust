//! Klien RouterOS (routeros_client.py): API biner (8728/8729) dan REST v7.
//! Login, ping, print, dan tulis address-list (dipakai blokir manual).

use super::net::{self, Stream};
use base64::{engine::general_purpose::STANDARD, Engine};
use md5::{Digest, Md5};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::time::Duration;

const MAX_WORD: usize = 1 << 20;

pub struct Router {
    pub host: String,
    pub mode: String,
    pub port: u16,
    pub ssl: bool,
    pub user: String,
    pub password: String,
}

#[derive(Debug, PartialEq)]
pub struct Ping {
    pub sent: i64,
    pub received: i64,
    pub loss_pct: f64,
    pub avg_rtt_ms: Option<f64>,
}

type Row = HashMap<String, String>;

pub enum Client<'a> {
    Api(Box<dyn Stream>),
    Rest(&'a Router, Duration),
}

fn fail(message: impl Into<String>) -> io::Error {
    io::Error::other(message.into())
}

fn length(n: usize) -> Vec<u8> {
    let n = n as u32;
    match n {
        0..=0x7f => vec![n as u8],
        0x80..=0x3fff => (n as u16 | 0x8000).to_be_bytes().to_vec(),
        0x4000..=0x1f_ffff => (n | 0x00c0_0000).to_be_bytes()[1..].to_vec(),
        _ => (n | 0xe000_0000).to_be_bytes().to_vec(),
    }
}

fn byte(stream: &mut dyn Stream) -> io::Result<u8> {
    let mut one = [0];
    stream.read_exact(&mut one)?;
    Ok(one[0])
}

fn word(stream: &mut dyn Stream) -> io::Result<String> {
    let first = byte(stream)?;
    let (mut n, more) = match first {
        0..=0x7f => (usize::from(first), 0),
        0x80..=0xbf => (usize::from(first & 0x3f), 1),
        0xc0..=0xdf => (usize::from(first & 0x1f), 2),
        0xe0..=0xef => (usize::from(first & 0x0f), 3),
        _ => (0, 4),
    };
    for _ in 0..more {
        n = (n << 8) | usize::from(byte(stream)?);
    }
    if n > MAX_WORD {
        return Err(fail("jawaban router terlalu besar"));
    }
    let mut data = vec![0; n];
    stream.read_exact(&mut data)?;
    Ok(String::from_utf8_lossy(&data).into_owned())
}

/// Kirim satu kalimat perintah, kumpulkan baris `!re` / atribut `!done`.
fn talk(stream: &mut dyn Stream, words: &[&str]) -> io::Result<Vec<Row>> {
    let mut out = Vec::new();
    for w in words.iter().chain(&[""]) {
        out.extend(length(w.len()));
        out.extend_from_slice(w.as_bytes());
    }
    stream.write_all(&out)?;
    stream.flush()?;
    let (mut rows, mut current) = (Vec::new(), Row::new());
    let (mut trap, mut trapped): (Vec<String>, bool) = (Vec::new(), false);
    // Batas agar router yang rusak tidak membuat pemantau berputar selamanya.
    for _ in 0..100_000 {
        let w = word(stream)?;
        match w.as_str() {
            "" => {}
            "!done" | "!re" => {
                if !current.is_empty() {
                    rows.push(std::mem::take(&mut current));
                }
                if w == "!done" {
                    // !done masih diikuti atribut lalu kata kosong.
                    loop {
                        let extra = word(stream)?;
                        if extra.is_empty() {
                            break;
                        }
                        if let Some((k, v)) =
                            extra.strip_prefix('=').and_then(|e| e.split_once('='))
                        {
                            current.insert(k.into(), v.into());
                        }
                    }
                    if !current.is_empty() {
                        rows.push(current);
                    }
                    if !trap.is_empty() {
                        return Err(fail(trap.join("; ")));
                    }
                    return Ok(rows);
                }
            }
            "!trap" => trapped = true,
            "!fatal" => return Err(fail(format!("API fatal: {}", word(stream)?))),
            _ => {
                let Some((k, v)) = w.strip_prefix('=').and_then(|e| e.split_once('=')) else {
                    return Err(fail("jawaban router tidak dikenal"));
                };
                if trapped && (k == "message" || k == "category") {
                    trap.push(v.into());
                    trapped = k != "message";
                } else {
                    trapped = false;
                    current.insert(k.into(), v.into());
                }
            }
        }
    }
    Err(fail("jawaban router terlalu panjang"))
}

fn login(stream: &mut dyn Stream, user: &str, password: &str) -> io::Result<()> {
    let name = format!("=name={user}");
    let reply = talk(stream, &["/login", &name, &format!("=password={password}")])?;
    // RouterOS sebelum 6.43 menjawab dengan tantangan MD5.
    let Some(challenge) = reply.first().and_then(|r| r.get("ret")) else {
        return Ok(());
    };
    let mut hash = Md5::new();
    hash.update([0]);
    hash.update(password.as_bytes());
    for i in (0..challenge.len()).step_by(2) {
        let pair = challenge
            .get(i..i + 2)
            .ok_or_else(|| fail("tantangan login rusak"))?;
        hash.update([u8::from_str_radix(pair, 16).map_err(|_| fail("tantangan login rusak"))?]);
    }
    let digest: String = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
    talk(stream, &["/login", &name, &format!("=response=00{digest}")])?;
    Ok(())
}

/// Buang pengodean chunked.
pub(crate) fn dechunk(mut body: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let end = body.windows(2).position(|w| w == b"\r\n")?;
        let size = std::str::from_utf8(&body[..end]).ok()?;
        let size = usize::from_str_radix(size.split(';').next()?.trim(), 16).ok()?;
        if size == 0 {
            return Some(out);
        }
        let start = end + 2;
        out.extend_from_slice(body.get(start..start.checked_add(size)?)?);
        body = body.get(start + size + 2..)?;
    }
}

fn rest(
    router: &Router,
    timeout: Duration,
    method: &str,
    path: &str,
    body: &str,
) -> io::Result<Vec<Row>> {
    let tcp = net::connect(&router.host, router.port, timeout)?;
    let mut stream: Box<dyn Stream> = if router.ssl {
        net::tls(tcp, &router.host, false)?
    } else {
        Box::new(tcp)
    };
    let auth = if router.user.is_empty() {
        String::new()
    } else {
        let pair = STANDARD.encode(format!("{}:{}", router.user, router.password));
        format!("Authorization: Basic {pair}\r\n")
    };
    write!(
        stream,
        "{method} /rest/{path} HTTP/1.1\r\nHost: {}\r\n{auth}Content-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        router.host,
        body.len()
    )?;
    stream.flush()?;
    let mut reply = Vec::new();
    // Sebagian server menutup TLS tanpa close_notify; isi yang sudah diterima dipakai.
    if let Err(e) = stream.take(MAX_WORD as u64).read_to_end(&mut reply) {
        if reply.is_empty() {
            return Err(e);
        }
    }
    let split = reply
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| fail("balasan bukan HTTP"))?;
    let head = String::from_utf8_lossy(&reply[..split]).to_lowercase();
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| fail("balasan bukan HTTP"))?;
    let mut content = reply[split + 4..].to_vec();
    if head.contains("transfer-encoding: chunked") {
        content = dechunk(&content).ok_or_else(|| fail("balasan terpotong"))?;
    }
    if status >= 400 {
        let text: String = String::from_utf8_lossy(&content)
            .chars()
            .take(200)
            .collect();
        return Err(fail(format!("REST {status}: {text}")));
    }
    // DELETE membalas 204 tanpa isi.
    if content.is_empty() && method == "DELETE" {
        return Ok(Vec::new());
    }
    let parsed: Value = serde_json::from_slice(&content).map_err(io::Error::other)?;
    let list = match parsed {
        Value::Array(list) => list,
        other => vec![other],
    };
    Ok(list
        .iter()
        .filter_map(Value::as_object)
        .map(|o| {
            o.iter()
                .map(|(k, v)| {
                    let v = v.as_str().map_or_else(|| v.to_string(), str::to_string);
                    (k.clone(), v)
                })
                .collect()
        })
        .collect())
}

/// "1ms250us" / "1.5" → milidetik.
fn rtt_ms(value: &str) -> Option<f64> {
    let value = value.trim();
    if let Ok(plain) = value.parse::<f64>() {
        return Some(plain);
    }
    let pattern = regex::Regex::new(r"([0-9.]+)\s*(ms|us|s)").ok()?;
    let total: f64 = pattern
        .captures_iter(value)
        .filter_map(|c| {
            let scale = match &c[2] {
                "s" => 1000.0,
                "ms" => 1.0,
                _ => 0.001,
            };
            Some(c[1].parse::<f64>().ok()? * scale)
        })
        .sum();
    (total != 0.0).then_some(total)
}

/// _parse_ping_rows
fn summarize(rows: &[Row]) -> Ping {
    let (mut sent, mut received) = (0_i64, 0_i64);
    let (mut loss, mut avg) = (None, None);
    let number = |r: &Row, key: &str| r.get(key).and_then(|v| v.parse::<i64>().ok());
    for r in rows {
        if r.contains_key("avg-rtt") || r.contains_key("packet-loss") {
            let text = r.get("packet-loss").map_or("0", String::as_str);
            if let Ok(v) = text.replace('%', "").trim().parse::<f64>() {
                loss = Some(v);
            }
            avg = r.get("avg-rtt").and_then(|v| rtt_ms(v));
            sent = number(r, "sent").unwrap_or(sent);
            received = number(r, "received").unwrap_or(received);
        }
        let answered = r.get("time").is_some_and(|t| !t.is_empty());
        if answered && r.get("status").is_none_or(|s| s != "timeout") {
            received += 1;
        }
        if let Some(seq) = r.get("seq").and_then(|s| s.parse::<i64>().ok()) {
            sent = sent.max(seq + 1);
        }
    }
    let computed = if sent != 0 {
        ((1.0 - received as f64 / sent as f64) * 1000.0).round() / 10.0
    } else {
        100.0
    };
    Ping {
        sent,
        received,
        loss_pct: loss.unwrap_or(computed),
        avg_rtt_ms: avg,
    }
}

impl<'a> Client<'a> {
    pub fn connect(router: &'a Router, timeout: Duration) -> io::Result<Self> {
        if router.mode == "rest" {
            return Ok(Client::Rest(router, timeout));
        }
        let tcp = net::connect(&router.host, router.port, timeout)?;
        let mut stream: Box<dyn Stream> = if router.ssl {
            net::tls(tcp, &router.host, false)?
        } else {
            Box::new(tcp)
        };
        login(stream.as_mut(), &router.user, &router.password)?;
        Ok(Client::Api(stream))
    }

    /// Baca satu menu, mis. "ppp/active".
    pub fn print(&mut self, path: &str) -> io::Result<Vec<HashMap<String, String>>> {
        match self {
            Client::Api(stream) => talk(stream.as_mut(), &[&format!("/{path}/print")]),
            Client::Rest(router, timeout) => rest(router, *timeout, "GET", path, ""),
        }
    }

    /// print dengan saringan persis di router. `key`/`value` harus tetapan dari kode.
    pub fn print_where(
        &mut self,
        path: &str,
        key: &str,
        value: &str,
    ) -> io::Result<Vec<HashMap<String, String>>> {
        match self {
            Client::Api(stream) => talk(
                stream.as_mut(),
                &[&format!("/{path}/print"), &format!("?{key}={value}")],
            ),
            Client::Rest(router, timeout) => rest(
                router,
                *timeout,
                "GET",
                &format!("{path}?{key}={value}"),
                "",
            ),
        }
    }

    pub fn address_list_add(&mut self, fields: &[(&str, &str)]) -> io::Result<()> {
        match self {
            Client::Api(stream) => {
                let words: Vec<String> = fields.iter().map(|(k, v)| format!("={k}={v}")).collect();
                let mut sentence = vec!["/ip/firewall/address-list/add"];
                sentence.extend(words.iter().map(String::as_str));
                talk(stream.as_mut(), &sentence)?;
            }
            Client::Rest(router, timeout) => {
                let body: serde_json::Map<String, Value> = fields
                    .iter()
                    .map(|(k, v)| ((*k).into(), json!(v)))
                    .collect();
                let body = Value::Object(body).to_string();
                rest(router, *timeout, "PUT", "ip/firewall/address-list", &body)?;
            }
        }
        Ok(())
    }

    pub fn address_list_remove(&mut self, id: &str) -> io::Result<()> {
        // id berasal dari router: tolak yang bisa mengubah alamat permintaan.
        if !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'*') {
            return Err(fail("id entri tidak dikenal"));
        }
        match self {
            Client::Api(stream) => {
                talk(
                    stream.as_mut(),
                    &["/ip/firewall/address-list/remove", &format!("=.id={id}")],
                )?;
            }
            Client::Rest(router, timeout) => {
                let path = format!("ip/firewall/address-list/{id}");
                rest(router, *timeout, "DELETE", &path, "")?;
            }
        }
        Ok(())
    }

    pub fn ping(&mut self, address: &str, count: u32) -> io::Result<Ping> {
        let rows = match self {
            Client::Api(stream) => talk(
                stream.as_mut(),
                &[
                    "/ping",
                    &format!("=address={address}"),
                    &format!("=count={count}"),
                ],
            )?,
            Client::Rest(router, timeout) => {
                let body = json!({"address": address, "count": count.to_string()}).to_string();
                rest(router, *timeout, "POST", "ping", &body)?
            }
        };
        Ok(summarize(&rows))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn panjang_kata_dan_ringkasan_ping() {
        assert_eq!(length(5), [5]);
        assert_eq!(length(200), [0x80, 200]);
        assert_eq!(length(20_000), [0xc0, 0x4e, 0x20]);
        assert_eq!(rtt_ms("1ms250us"), Some(1.25));
        let row = |pairs: &[(&str, &str)]| -> Row {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        };
        let done = summarize(&[
            row(&[
                ("seq", "0"),
                ("time", "3ms"),
                ("sent", "1"),
                ("received", "1"),
                ("packet-loss", "0"),
                ("avg-rtt", "3ms"),
            ]),
            row(&[
                ("seq", "1"),
                ("status", "timeout"),
                ("sent", "2"),
                ("received", "1"),
                ("packet-loss", "50"),
                ("avg-rtt", "3ms"),
            ]),
        ]);
        assert_eq!((done.loss_pct, done.avg_rtt_ms), (50.0, Some(3.0)));
        assert!(done.received > 0);
        assert_eq!(summarize(&[]).loss_pct, 100.0);
    }
}
