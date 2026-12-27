//! Cookie sesi Flask (itsdangerous TimestampSigner, HMAC-SHA1) — dibaca dan
//! diperpanjang persis seperti Python, sehingga login di salah satu sisi berlaku
//! di keduanya.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use std::io::Read;

type HmacSha1 = Hmac<Sha1>;

/// PERMANENT_SESSION_LIFETIME di config.py.
pub const LIFETIME_SECS: u64 = 12 * 3600;
const MAX_SESSION_BYTES: u64 = 64 * 1024;

pub struct Session {
    pub user_id: i64,
    pub permanent: bool,
    payload: String,
}

fn mac(secret: &str, value: &str) -> HmacSha1 {
    let mut derive = HmacSha1::new_from_slice(secret.as_bytes()).expect("hmac");
    derive.update(b"cookie-session");
    let key = derive.finalize().into_bytes();
    let mut m = HmacSha1::new_from_slice(&key).expect("hmac");
    m.update(value.as_bytes());
    m
}

fn sign(secret: &str, payload: &str, now: u64) -> String {
    let bytes = now.to_be_bytes();
    let start = bytes.iter().position(|b| *b != 0).unwrap_or(7);
    let value = format!("{payload}.{}", B64.encode(&bytes[start..]));
    let sig = B64.encode(mac(secret, &value).finalize().into_bytes());
    format!("{value}.{sig}")
}

/// → sesi bila tanda tangan sah, belum kedaluwarsa, dan berisi pengguna login.
pub fn verify(secret: &str, cookie: &str, now: u64) -> Option<Session> {
    let (value, sig) = cookie.rsplit_once('.')?;
    mac(secret, value)
        .verify_slice(&B64.decode(sig).ok()?)
        .ok()?;
    let (payload, ts) = value.rsplit_once('.')?;
    let ts = B64.decode(ts).ok()?;
    if ts.len() > 8 {
        return None;
    }
    let ts = ts.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
    if ts > now || now - ts > LIFETIME_SECS {
        return None;
    }
    let raw = match payload.strip_prefix('.') {
        Some(z) => {
            let mut out = Vec::new();
            flate2::read::ZlibDecoder::new(&B64.decode(z).ok()?[..])
                .take(MAX_SESSION_BYTES)
                .read_to_end(&mut out)
                .ok()?;
            out
        }
        None => B64.decode(payload).ok()?,
    };
    let json: serde_json::Value = serde_json::from_slice(&raw).ok()?;
    Some(Session {
        user_id: json.get("_user_id")?.as_str()?.parse().ok()?,
        permanent: json
            .get("_permanent")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
        payload: payload.to_string(),
    })
}

/// Sesi baru seperti login_user(): pengguna, _fresh, _id, permanent.
pub fn login(secret: &str, user_id: i64, identifier: &str, now: u64) -> String {
    let json = serde_json::json!({
        "_fresh": true,
        "_id": identifier,
        "_permanent": true,
        "_user_id": user_id.to_string(),
    });
    sign(secret, &B64.encode(json.to_string()), now)
}

impl Session {
    /// Isi sesi tidak diubah; hanya waktunya diperbarui (SESSION_REFRESH_EACH_REQUEST).
    pub fn refreshed(&self, secret: &str, now: u64) -> String {
        sign(secret, &self.payload, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cookie(secret: &str, now: u64) -> String {
        sign(
            secret,
            &B64.encode(br#"{"_user_id":"7","_permanent":true}"#),
            now,
        )
    }

    #[test]
    fn verifies_and_expires() {
        let secret = ["kunci", "uji"].join("-");
        let c = cookie(&secret, 1_000_000);
        let s = verify(&secret, &c, 1_000_000 + 10).expect("sah");
        assert_eq!((s.user_id, s.permanent), (7, true));
        assert!(verify(&secret, &c, 1_000_000 + LIFETIME_SECS + 1).is_none());
        assert!(verify("lain", &c, 1_000_000).is_none());
        assert!(verify(&secret, &format!("x{c}"), 1_000_000).is_none());
        let later = s.refreshed(&secret, 1_000_000 + 3600);
        assert!(verify(&secret, &later, 1_000_000 + LIFETIME_SECS + 1).is_some());
    }
}
