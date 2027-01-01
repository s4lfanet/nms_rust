//! Hal yang berlaku untuk semua jawaban Rust: header keamanan, cookie sesi,
//! dan alamat pengunjung (client_ip.py).

use crate::{config::Config, session};
use axum::{
    body::Body,
    http::{header, HeaderMap, HeaderValue, Response, StatusCode},
};
use std::{
    net::IpAddr,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const CSP: &str = "default-src 'self'; \
script-src 'self' https://static.cloudflareinsights.com https://unpkg.com; \
style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://unpkg.com; \
font-src 'self' https://fonts.gstatic.com data:; \
img-src 'self' data: blob: https:; \
connect-src 'self' ws: wss: https:; \
frame-ancestors 'none';";

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub fn session_cookie(headers: &HeaderMap) -> Option<&str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|c| c.trim().strip_prefix("session="))
}

fn cookie_attributes(cfg: &Config) -> String {
    let secure = if cfg.cookie_secure { "; Secure" } else { "" };
    format!(
        "{secure}; HttpOnly; Path=/; SameSite={}",
        cfg.cookie_samesite
    )
}

pub fn set_session(cfg: &Config, value: &str, permanent: bool, now: u64) -> String {
    let mut cookie = format!("session={value}");
    if permanent {
        let until = UNIX_EPOCH + Duration::from_secs(now + session::LIFETIME_SECS);
        cookie.push_str(&format!("; Expires={}", httpdate::fmt_http_date(until)));
    }
    cookie + &cookie_attributes(cfg)
}

pub fn delete_session(cfg: &Config) -> String {
    format!(
        "session=; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0{}",
        cookie_attributes(cfg)
    )
}

pub fn json(
    status: StatusCode,
    body: &serde_json::Value,
    request: &HeaderMap,
    cookie: Option<String>,
) -> Response<Body> {
    let mut res = Response::new(Body::from(body.to_string()));
    *res.status_mut() = status;
    let headers = res.headers_mut();
    for (name, value) in [
        ("content-type", "application/json"),
        ("x-frame-options", "DENY"),
        ("x-content-type-options", "nosniff"),
        ("x-xss-protection", "1; mode=block"),
        ("referrer-policy", "strict-origin-when-cross-origin"),
        (
            "permissions-policy",
            "geolocation=(self), microphone=(self), camera=()",
        ),
        ("content-security-policy", CSP),
        ("cache-control", "no-cache, no-store, must-revalidate"),
        ("cdn-cache-control", "no-cache, no-store, must-revalidate"),
        ("vary", "Cookie"),
        ("x-nms-engine", "rust"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    if request
        .get("x-forwarded-proto")
        .is_some_and(|v| v == "https")
    {
        headers.insert(
            "strict-transport-security",
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    if let Some(v) = cookie.and_then(|c| HeaderValue::from_str(&c).ok()) {
        headers.insert(header::SET_COOKIE, v);
    }
    res
}

/// Jawaban berkas frontend: header keamanan yang sama, tanpa aturan cache API.
pub fn page(request: &HeaderMap, body: Body) -> Response<Body> {
    let mut res = Response::new(body);
    let headers = res.headers_mut();
    for (name, value) in [
        ("x-frame-options", "DENY"),
        ("x-content-type-options", "nosniff"),
        ("x-xss-protection", "1; mode=block"),
        ("referrer-policy", "strict-origin-when-cross-origin"),
        (
            "permissions-policy",
            "geolocation=(self), microphone=(self), camera=()",
        ),
        ("content-security-policy", CSP),
        ("x-nms-engine", "rust"),
    ] {
        headers.insert(name, HeaderValue::from_static(value));
    }
    if request
        .get("x-forwarded-proto")
        .is_some_and(|v| v == "https")
    {
        headers.insert(
            "strict-transport-security",
            HeaderValue::from_static("max-age=31536000; includeSubDomains"),
        );
    }
    res
}

pub fn is_json(headers: &HeaderMap) -> bool {
    let kind = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    kind == "application/json" || (kind.starts_with("application/") && kind.ends_with("+json"))
}

/// Werkzeug membaca header sebagai Latin-1.
pub fn latin1(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .map(|v| v.as_bytes().iter().map(|b| char::from(*b)).collect())
}

fn forwarded(headers: &HeaderMap, last: bool) -> Option<String> {
    let all: Vec<String> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|v| v.trim().to_string())
        .collect();
    if last {
        all.last().cloned()
    } else {
        all.first().cloned()
    }
}

pub struct Client {
    pub ip: String,
    pub country: String,
    pub user_agent: String,
}

/// `headers` sudah dibersihkan proxy::client_headers.
pub fn client(headers: &HeaderMap, peer: IpAddr) -> Client {
    let peer = peer.to_canonical();
    let hop = forwarded(headers, true)
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| peer.to_string());
    let mut ip = hop.clone();
    let mut country = String::new();
    let via_local = peer.is_loopback() && hop.parse::<IpAddr>().is_ok_and(|h| h.is_loopback());
    if !peer.is_loopback() {
        ip = peer.to_string();
    } else if via_local {
        if let Some(cf) = latin1(headers, "cf-connecting-ip") {
            if let Ok(parsed) = cf.trim().parse::<IpAddr>() {
                ip = parsed.to_string();
            }
            let cc = latin1(headers, "cf-ipcountry")
                .unwrap_or_default()
                .trim()
                .to_uppercase();
            if cc.len() == 2 && cc.bytes().all(|b| b.is_ascii_alphabetic()) && cc != "XX" {
                country = cc;
            }
        }
    }
    let user_agent = latin1(headers, "user-agent").unwrap_or_default();
    Client {
        ip,
        country,
        user_agent: user_agent.chars().take(300).collect(),
    }
}

/// repr() bytes Python, dipakai Flask-Login saat membuat `_id`.
fn bytes_repr(b: &[u8]) -> String {
    let quote = if b.contains(&b'\'') && !b.contains(&b'"') {
        '"'
    } else {
        '\''
    };
    let mut out = format!("b{quote}");
    for &c in b {
        match c {
            b'\\' => out.push_str("\\\\"),
            b'\t' => out.push_str("\\t"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            c if char::from(c) == quote => {
                out.push('\\');
                out.push(quote);
            }
            0x20..=0x7e => out.push(char::from(c)),
            c => out.push_str(&format!("\\x{c:02x}")),
        }
    }
    out.push(quote);
    out
}

pub fn identifier(headers: &HeaderMap, peer: IpAddr) -> String {
    use sha2::{Digest, Sha512};
    let address =
        latin1(headers, "x-forwarded-for").unwrap_or_else(|| peer.to_canonical().to_string());
    let address = address.split(',').next().unwrap_or("").trim().to_string();
    let agent = latin1(headers, "user-agent")
        .map_or_else(|| "None".to_string(), |a| bytes_repr(a.as_bytes()));
    let base = format!("{}|{agent}", bytes_repr(address.as_bytes()));
    hex(&Sha512::digest(base.as_bytes()))
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        pairs
            .iter()
            .map(|(k, v)| (k.parse().unwrap(), HeaderValue::from_static(v)))
            .collect()
    }

    #[test]
    fn client_ip_like_python() {
        let tunnel = headers(&[
            ("x-forwarded-for", "127.0.0.1"),
            ("cf-connecting-ip", "8.8.8.8"),
            ("cf-ipcountry", "id"),
        ]);
        let c = client(&tunnel, "127.0.0.1".parse().unwrap());
        assert_eq!((c.ip.as_str(), c.country.as_str()), ("8.8.8.8", "ID"));

        // lewat Nginx dari LAN: CF-Connecting-IP palsu diabaikan
        let lan = headers(&[
            ("x-forwarded-for", "192.168.1.9"),
            ("cf-connecting-ip", "8.8.8.8"),
        ]);
        let c = client(&lan, "127.0.0.1".parse().unwrap());
        assert_eq!(c.ip, "192.168.1.9");
    }
}
