//! Pemeriksaan hash sandi Werkzeug (`scrypt:N:r:p$garam$hex`, `pbkdf2:sha256:n$garam$hex`).

use crate::web::hex;
use hmac::Hmac;
use sha2::{Sha256, Sha512};

fn equal(key: &[u8], expected: &str) -> bool {
    let got = hex(key);
    got.len() == expected.len()
        && got
            .bytes()
            .zip(expected.bytes())
            .fold(0, |acc, (a, b)| acc | (a ^ b))
            == 0
}

/// Hash baru dengan bawaan Werkzeug: scrypt:32768:8:1 dan garam 16 karakter.
pub fn hash(password: &str) -> Option<String> {
    const CHARS: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    let mut salt = String::with_capacity(16);
    while salt.len() < 16 {
        let mut byte = [0u8; 1];
        getrandom::getrandom(&mut byte).ok()?;
        // 248 = kelipatan 62 terbesar di bawah 256, supaya tidak berat sebelah.
        if byte[0] < 248 {
            salt.push(char::from(CHARS[usize::from(byte[0]) % CHARS.len()]));
        }
    }
    let params = scrypt::Params::new(15, 8, 1, 64).ok()?;
    let mut key = [0u8; 64];
    scrypt::scrypt(password.as_bytes(), salt.as_bytes(), &params, &mut key).ok()?;
    Some(format!("scrypt:32768:8:1${salt}${}", hex(&key)))
}

/// None = format tidak dikenal.
pub fn verify(stored: &str, password: &str) -> Option<bool> {
    let mut parts = stored.splitn(3, '$');
    let (method, salt, expected) = (parts.next()?, parts.next()?, parts.next()?);
    let method: Vec<&str> = method.split(':').collect();
    let (password, salt) = (password.as_bytes(), salt.as_bytes());
    match method.as_slice() {
        ["scrypt", n, r, p] => {
            let n: u64 = n.parse().ok()?;
            if !n.is_power_of_two() || n > 1 << 20 {
                return None;
            }
            let params = scrypt::Params::new(
                n.trailing_zeros() as u8,
                r.parse().ok()?,
                p.parse().ok()?,
                64,
            )
            .ok()?;
            let mut key = [0u8; 64];
            scrypt::scrypt(password, salt, &params, &mut key).ok()?;
            Some(equal(&key, expected))
        }
        ["pbkdf2", digest, rounds] => {
            let rounds: u32 = rounds.parse().ok()?;
            match *digest {
                "sha256" => Some(equal(
                    &pbkdf2::pbkdf2_array::<Hmac<Sha256>, 32>(password, salt, rounds).ok()?,
                    expected,
                )),
                "sha512" => Some(equal(
                    &pbkdf2::pbkdf2_array::<Hmac<Sha512>, 64>(password, salt, rounds).ok()?,
                    expected,
                )),
                _ => None,
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_hash_verifies() {
        let secret = ["sandi", "uji", "baru"].join("-");
        let stored = hash(&secret).unwrap();
        assert_eq!(verify(&stored, &secret), Some(true));
        assert_eq!(verify(&stored, "salah"), Some(false));
    }

    #[test]
    fn unknown_formats_are_rejected() {
        assert_eq!(verify("md5$x$y", "a"), None);
        assert_eq!(verify("tanpa-dolar", "a"), None);
        let stored = format!("pbkdf2:sha256:1000$garam${}", "0".repeat(64));
        assert_eq!(verify(&stored, "a"), Some(false));
    }
}
