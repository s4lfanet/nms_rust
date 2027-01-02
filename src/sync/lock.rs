//! Kunci per OLT yang sama dengan `sync_lock.py`, supaya sync Rust dan Python
//! (web maupun cron) tidak menyentuh satu OLT bersamaan. Berkas `flock` selalu
//! dipakai; bila `REDIS_URL` diisi, kunci Redis ikut diambil karena Python
//! memakai yang itu.

use crate::config::Config;
use std::{
    fs::{File, OpenOptions, Permissions},
    io::{BufRead, BufReader, Read, Seek, Write},
    net::TcpStream,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// `_LOCK_TTL` Python; diperpanjang selama sync masih berjalan.
const TTL: u64 = 600;

fn directory() -> PathBuf {
    std::env::var_os("SYNC_LOCK_DIR").map_or_else(|| "/tmp".into(), PathBuf::from)
}

/// `/tmp` pribadi (systemd PrivateTmp) tidak terlihat oleh Python.
fn private_tmp(mountinfo: &str) -> bool {
    mountinfo.lines().any(|line| {
        let mut fields = line.split(' ').skip(3);
        let root = fields.next().unwrap_or("");
        fields.next() == Some("/tmp") && root.contains("systemd-private")
    })
}

/// Apakah kunci yang diambil di sini benar-benar dilihat Python.
pub fn shared(cfg: &Config) -> bool {
    if std::env::var_os("SYNC_LOCK_DIR").is_none()
        && std::fs::read_to_string("/proc/self/mountinfo").is_ok_and(|m| private_tmp(&m))
    {
        return false;
    }
    cfg.redis_url
        .as_deref()
        .is_none_or(|url| Redis::open(url).is_some())
}

struct Redis {
    stream: BufReader<TcpStream>,
}

impl Redis {
    /// Hanya `redis://[[user]:sandi@]host[:port][/db]`.
    fn open(url: &str) -> Option<Redis> {
        let rest = url.strip_prefix("redis://")?;
        let (auth, rest) = match rest.rsplit_once('@') {
            Some((auth, rest)) => (Some(auth), rest),
            None => (None, rest),
        };
        let (address, db) = rest.split_once('/').unwrap_or((rest, ""));
        let address = match address {
            "" => "127.0.0.1:6379".to_string(),
            a if a.contains(':') => a.to_string(),
            a => format!("{a}:6379"),
        };
        let stream = TcpStream::connect(address).ok()?;
        stream.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .ok()?;
        let mut redis = Redis {
            stream: BufReader::new(stream),
        };
        if let Some(auth) = auth {
            let (user, password) = auth.split_once(':').unwrap_or(("", auth));
            let decode = |s: &str| {
                percent_encoding::percent_decode_str(s)
                    .decode_utf8_lossy()
                    .into_owned()
            };
            let (user, password) = (decode(user), decode(password));
            if user.is_empty() {
                redis.call(&["AUTH", &password])?;
            } else {
                redis.call(&["AUTH", &user, &password])?;
            }
        }
        if !db.is_empty() && db != "0" {
            redis.call(&["SELECT", db])?;
        }
        redis.call(&["PING"])?;
        Some(redis)
    }

    /// Jawaban satu baris (status/angka) atau isi bulk; None bila galat.
    /// `Some(None)` = nil.
    fn call(&mut self, parts: &[&str]) -> Option<Option<String>> {
        let mut request = format!("*{}\r\n", parts.len());
        for part in parts {
            request.push_str(&format!("${}\r\n{part}\r\n", part.len()));
        }
        self.stream.get_mut().write_all(request.as_bytes()).ok()?;
        let mut line = String::new();
        self.stream.read_line(&mut line).ok()?;
        let line = line.trim_end();
        let (kind, value) = (line.get(..1)?, line.get(1..)?);
        match kind {
            "+" | ":" => Some(Some(value.to_string())),
            "$" => {
                let Ok(length) = usize::try_from(value.parse::<i64>().ok()?) else {
                    return Some(None);
                };
                let mut body = vec![0; length.checked_add(2).filter(|n| *n <= 4096)?];
                self.stream.read_exact(&mut body).ok()?;
                body.truncate(length);
                Some(Some(String::from_utf8(body).ok()?))
            }
            _ => None,
        }
    }
}

const RELEASE: &str = "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('del', KEYS[1]) else return 0 end";
const EXTEND: &str = "if redis.call('get', KEYS[1]) == ARGV[1] then return redis.call('expire', KEYS[1], ARGV[2]) else return 0 end";

fn key(olt: i64) -> String {
    format!("sync_lock:olt:{olt}")
}

fn token() -> Option<String> {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).ok()?;
    Some(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

fn open_file(path: &Path) -> Option<File> {
    // Tanpa `create` dulu: fs.protected_regular menolak O_CREAT pada berkas
    // milik pengguna lain di /tmp.
    let mut options = OpenOptions::new();
    options.read(true).write(true);
    let file = options
        .open(path)
        .or_else(|_| options.create(true).open(path))
        .ok()?;
    // Gagal bila bukan pemiliknya; berkas itu sudah 0666.
    let _ = file.set_permissions(Permissions::from_mode(0o666));
    Some(file)
}

fn stamp(file: &mut File, token: &str) -> std::io::Result<()> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64());
    file.rewind()?;
    file.set_len(0)?;
    write!(file, "{token}\n{}\n{now}\n", std::process::id())?;
    file.flush()
}

pub struct Lock {
    olt: i64,
    token: String,
    file: File,
    redis: Option<Redis>,
}

impl Lock {
    fn attempt(cfg: &Config, olt: i64) -> Option<Lock> {
        let token = token()?;
        let mut file = open_file(&directory().join(format!("salfanet_sync_lock_olt_{olt}.lock")))?;
        file.try_lock().ok()?;
        stamp(&mut file, &token).ok()?;
        let redis = match cfg.redis_url.as_deref() {
            None => None,
            Some(url) => {
                let mut redis = Redis::open(url)?;
                let ttl = TTL.to_string();
                redis.call(&["SET", &key(olt), &token, "NX", "EX", &ttl])??;
                Some(redis)
            }
        };
        Some(Lock {
            olt,
            token,
            file,
            redis,
        })
    }

    pub fn acquire(cfg: &Config, olt: i64, wait: Duration) -> Option<Lock> {
        let end = Instant::now() + wait;
        loop {
            if let Some(lock) = Lock::attempt(cfg, olt) {
                return Some(lock);
            }
            if Instant::now() >= end {
                return None;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    /// Perbarui cap waktu agar Python tidak menganggapnya basi lalu mematikan
    /// proses ini.
    pub fn heartbeat(&mut self) {
        let _ = stamp(&mut self.file, &self.token);
        if let Some(redis) = &mut self.redis {
            let ttl = TTL.to_string();
            let _ = redis.call(&["EVAL", EXTEND, "1", &key(self.olt), &self.token, &ttl]);
        }
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        if let Some(redis) = &mut self.redis {
            let _ = redis.call(&["EVAL", RELEASE, "1", &key(self.olt), &self.token]);
        }
        let _ = self.file.unlock();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tmp_pribadi_dikenali() {
        let private =
            "36 25 8:1 /tmp/systemd-private-ab-x.service-1/tmp /tmp rw - ext4 /dev/sda1 rw";
        assert!(private_tmp(private));
        assert!(!private_tmp("30 25 0:27 / /tmp rw - tmpfs tmpfs rw"));
        assert!(!private_tmp("25 1 8:1 / / rw - ext4 /dev/sda1 rw"));
    }

    #[test]
    fn perintah_redis_dikirim_dan_dibaca() {
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        let fake = std::thread::spawn(move || {
            let (mut client, _) = server.accept().unwrap();
            let mut seen = Vec::new();
            for answer in ["+PONG\r\n", "+OK\r\n", "$-1\r\n"] {
                let mut chunk = [0u8; 512];
                let n = client.read(&mut chunk).unwrap();
                seen.push(String::from_utf8_lossy(&chunk[..n]).into_owned());
                client.write_all(answer.as_bytes()).unwrap();
            }
            seen
        });
        let mut redis = Redis::open(&format!("redis://127.0.0.1:{port}/0")).unwrap();
        assert_eq!(redis.call(&["SET", "k", "v"]), Some(Some("OK".into())));
        assert_eq!(redis.call(&["GET", "x"]), Some(None));
        assert_eq!(
            fake.join().unwrap()[1],
            "*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$1\r\nv\r\n"
        );
    }
}
