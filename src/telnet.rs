//! Klien Telnet OLT ZTE (telnet_client.py: SimpleTelnet + login). Keluaran yang
//! tidak diakhiri prompt dianggap gagal, tidak dipotong diam-diam.

use crate::poll::net;
use std::{
    io::{ErrorKind, Read, Write},
    net::TcpStream,
    time::{Duration, Instant},
};

const LIMIT: usize = 8 << 20;

pub struct Telnet {
    stream: TcpStream,
    /// Potongan negosiasi IAC yang belum lengkap.
    pending: Vec<u8>,
}

impl Telnet {
    /// Tambah data dari soket ke `out`; false bila sepi/terputus.
    fn receive(&mut self, out: &mut Vec<u8>, wait: Duration) -> bool {
        if out.len() > LIMIT || self.stream.set_read_timeout(Some(wait)).is_err() {
            return false;
        }
        let mut chunk = [0u8; 8192];
        match self.stream.read(&mut chunk) {
            Ok(0) => false,
            Ok(n) => {
                self.pending.extend_from_slice(&chunk[..n]);
                self.negotiate(out);
                true
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => true,
            Err(_) => false,
        }
    }

    /// Jawab IAC (tolak semua opsi) dan salin data biasa.
    fn negotiate(&mut self, out: &mut Vec<u8>) {
        let data = std::mem::take(&mut self.pending);
        let mut i = 0;
        while i < data.len() {
            if data[i] != 0xFF {
                out.push(data[i]);
                i += 1;
                continue;
            }
            let Some(&command) = data.get(i + 1) else {
                break;
            };
            match command {
                0xFB..=0xFE => {
                    let Some(&option) = data.get(i + 2) else {
                        break;
                    };
                    if command == 0xFB || command == 0xFD {
                        let answer = if command == 0xFD { 0xFC } else { 0xFE };
                        // DO → WONT, WILL → DONT.
                        let _ = self.stream.write_all(&[0xFF, answer, option]);
                    }
                    i += 3;
                }
                0xFA => {
                    let Some(end) = data[i..].windows(2).position(|w| w == [0xFF, 0xF0]) else {
                        break;
                    };
                    i += end + 2;
                }
                0xFF => {
                    out.push(0xFF);
                    i += 2;
                }
                _ => i += 2,
            }
        }
        self.pending = data[i.min(data.len())..].to_vec();
    }

    /// Satu baris perintah; karakter kendali dibuang agar tidak bisa menyisipkan perintah.
    pub fn write(&mut self, line: &str) -> Option<()> {
        let mut bytes: Vec<u8> = line.bytes().filter(|b| *b >= 0x20).collect();
        bytes.extend_from_slice(b"\r\n");
        self.stream.write_all(&bytes).ok()
    }

    /// Baca sampai `done` terpenuhi; None bila habis waktu atau terputus.
    fn read_until(&mut self, seconds: u64, done: impl Fn(&[u8]) -> bool) -> Option<Vec<u8>> {
        let end = Instant::now() + Duration::from_secs(seconds);
        let mut out = Vec::new();
        while !done(&out) {
            let left = end.checked_duration_since(Instant::now())?;
            if !self.receive(&mut out, left.max(Duration::from_millis(1))) {
                return None;
            }
        }
        Some(out)
    }

    pub fn login(host: &str, port: u16, user: &str, password: &str) -> Option<Telnet> {
        let stream = net::connect(host, port, Duration::from_secs(15)).ok()?;
        let mut tn = Telnet {
            stream,
            pending: Vec::new(),
        };
        let has = |data: &[u8], text: &[u8]| data.windows(text.len()).any(|w| w == text);
        tn.read_until(15, |d| has(d, b"Username:"))?;
        tn.write(user)?;
        tn.read_until(10, |d| has(d, b"Password:"))?;
        tn.write(password)?;
        let reply = tn.read_until(10, |d| has(d, b"#") || has(d, b">") || has(d, b"Username:"))?;
        let text = String::from_utf8_lossy(&reply);
        let lower = text.to_lowercase();
        if text.contains("Error")
            || text.contains("Username:")
            || lower.contains("incorrect")
            || lower.contains("fail")
        {
            return None;
        }
        // Mode pengguna ('>') tidak ditangani di sini: Python yang melakukan `enable`.
        if !reply.contains(&b'#') {
            return None;
        }
        tn.command("terminal length 0", 5)?;
        Some(tn)
    }

    /// Baca sampai prompt '#' di akhir keluaran lalu sepi sejenak. '#' di tengah
    /// isi (mis. sandi WiFi) tidak memotong keluaran.
    fn until_prompt(&mut self, seconds: u64, quiet: Duration) -> Option<Vec<u8>> {
        let end = Instant::now() + Duration::from_secs(seconds);
        let mut out = Vec::new();
        loop {
            let tail = out.trim_ascii_end();
            let prompted = tail.ends_with(b"#");
            // Baris terakhir satu kata ("ZXAN#") hampir pasti prompt: cukup
            // tunggu sebentar. '#' di tengah baris isi menunggu lebih lama.
            let word = tail
                .rsplit(|b| *b == b'\n')
                .next()
                .is_some_and(|l| !l.iter().any(u8::is_ascii_whitespace));
            let left = end.checked_duration_since(Instant::now())?;
            let wait = match (prompted, word) {
                (false, _) => left,
                (true, true) => quiet.min(Duration::from_millis(60)),
                (true, false) => quiet,
            };
            if !self.receive(&mut out, wait.max(Duration::from_millis(1))) {
                return prompted.then_some(out);
            }
        }
    }

    fn run(&mut self, command: &str, seconds: u64, quiet: Duration) -> Option<String> {
        self.pending.clear();
        self.write(command)?;
        let raw = self.until_prompt(seconds, quiet)?;
        let text = String::from_utf8_lossy(&raw)
            .replace("\r\n", "\n")
            .replace('\r', "");
        let mut lines: Vec<&str> = text.split('\n').skip(1).collect();
        if lines
            .last()
            .is_some_and(|l| l.trim().ends_with('#') || l.trim().ends_with('>'))
        {
            lines.pop();
        }
        Some(lines.join("\n"))
    }

    /// Keluaran perintah tanpa baris gema dan prompt.
    pub fn command(&mut self, command: &str, seconds: u64) -> Option<String> {
        self.run(command, seconds, Duration::from_millis(400))
    }

    /// Perintah yang mungkin meminta konfirmasi `yes/no` alih-alih memberi prompt.
    pub fn confirmable(&mut self, command: &str, seconds: u64) -> Option<String> {
        self.pending.clear();
        self.write(command)?;
        let raw = self.read_until(seconds, |out| {
            out.trim_ascii_end().ends_with(b"#")
                || out.windows(6).any(|w| w.eq_ignore_ascii_case(b"yes/no"))
        })?;
        Some(String::from_utf8_lossy(&raw).into_owned())
    }

    /// Untuk keluaran panjang (running-config penuh).
    pub fn long_command(&mut self, command: &str) -> Option<String> {
        self.run(command, 60, Duration::from_secs(2))
    }
}
