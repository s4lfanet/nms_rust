//! Pemeriksaan dari server NMS: HTTPS dan DNS (downdetector.py).

use super::net;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant};

pub struct Web {
    pub ok: bool,
    pub latency_ms: Option<f64>,
    pub detail: String,
}

pub struct Dns {
    pub ok: bool,
    pub latency_ms: Option<f64>,
    pub rcode: String,
    pub answers: String,
    pub flag: &'static str,
    pub detail: String,
}

pub fn elapsed_ms(since: Instant) -> f64 {
    (since.elapsed().as_secs_f64() * 10_000.0).round() / 10.0
}

fn private_v4(a: Ipv4Addr) -> bool {
    let [x, y, z, w] = a.octets();
    let exception = [x, y, z] == [192, 0, 0] && (w == 9 || w == 10);
    !exception
        && (x == 0
            || a.is_private()
            || a.is_loopback()
            || a.is_link_local()
            || [x, y, z] == [192, 0, 0]
            || [x, y, z] == [192, 0, 2]
            || (x == 198 && (y == 18 || y == 19))
            || [x, y, z] == [198, 51, 100]
            || [x, y, z] == [203, 0, 113]
            || x >= 240)
}

/// Alamat yang boleh dihubungi (anti-SSRF). IPv6 hanya unicast global 2000::/3
/// di luar blok khusus, lebih ketat daripada Python.
pub fn is_global(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => {
            let [x, y, ..] = a.octets();
            !private_v4(a) && !(x == 100 && (64..128).contains(&y)) && !a.is_multicast()
        }
        IpAddr::V6(a) => global_v6(a),
    }
}

fn global_v6(a: Ipv6Addr) -> bool {
    let [s0, s1, ..] = a.segments();
    (s0 & 0xe000) == 0x2000
        && !(s0 == 0x2001 && s1 < 0x0200)
        && !(s0 == 0x2001 && s1 == 0x0db8)
        && s0 != 0x2002
        && !(s0 == 0x3fff && s1 < 0x1000)
}

fn bad(latency_ms: Option<f64>, detail: impl Into<String>) -> Web {
    Web {
        ok: false,
        latency_ms,
        detail: detail.into().chars().take(200).collect(),
    }
}

/// HEAD / lewat HTTPS dengan sertifikat diverifikasi; status 5xx = gagal.
pub fn https(host: &str, timeout: Duration) -> Web {
    let started = Instant::now();
    let addresses: Vec<SocketAddr> = match (host, 443).to_socket_addrs() {
        Ok(list) => list.collect(),
        Err(e) => {
            let text = e
                .to_string()
                .replace("failed to lookup address information: ", "");
            return bad(None, format!("DNS gagal: {text}"));
        }
    };
    let Some(address) = addresses.into_iter().find(|a| is_global(a.ip())) else {
        return bad(None, "DNS menghasilkan alamat non-publik (diblokir)");
    };
    let timed_out =
        |e: &std::io::Error| matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut);
    let explain = |e: std::io::Error| {
        if timed_out(&e) {
            format!("timeout {} dtk", timeout.as_secs())
        } else {
            e.to_string()
        }
    };
    let head = net::connect_to(address, timeout)
        .and_then(|tcp| net::tls(tcp, host, true))
        .and_then(|mut stream| {
            write!(
                stream,
                "HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: SalfaNMS-DownDetector/1\r\n\
                 Accept: */*\r\nConnection: close\r\n\r\n"
            )?;
            stream.flush()?;
            let mut head = Vec::new();
            let mut chunk = [0; 256];
            while !head.windows(2).any(|w| w == b"\r\n") && head.len() < 1024 {
                let n = stream.read(&mut chunk)?;
                if n == 0 {
                    break;
                }
                head.extend_from_slice(&chunk[..n]);
            }
            Ok(head)
        });
    let head = match head {
        Ok(h) => h,
        Err(e) => return bad(None, explain(e)),
    };
    let latency = Some(elapsed_ms(started));
    let text = String::from_utf8_lossy(&head);
    let code = text
        .strip_prefix("HTTP/")
        .and_then(|rest| rest.split_whitespace().nth(1))
        .and_then(|c| c.get(..3))
        .and_then(|c| c.parse::<u16>().ok());
    match code {
        None => bad(latency, "balasan bukan HTTP"),
        Some(code) => Web {
            ok: code < 500,
            latency_ms: latency,
            detail: format!("HTTP {code}"),
        },
    }
}

pub fn build_query(domain: &str, id: u16) -> Vec<u8> {
    let mut out = id.to_be_bytes().to_vec();
    for field in [0x0100_u16, 1, 0, 0, 0] {
        out.extend(field.to_be_bytes());
    }
    for label in domain.trim_end_matches('.').split('.') {
        out.push(label.len().min(63) as u8);
        out.extend_from_slice(&label.as_bytes()[..label.len().min(63)]);
    }
    out.extend([0, 0, 1, 0, 1]);
    out
}

fn skip_name(buf: &[u8], mut at: usize) -> Option<usize> {
    loop {
        let b = *buf.get(at)?;
        if b == 0 {
            return Some(at + 1);
        }
        if b & 0xc0 == 0xc0 {
            return Some(at + 2);
        }
        at += 1 + usize::from(b);
    }
}

/// → (rcode, alamat A). None = bukan balasan sah untuk query ini.
pub fn parse_response(buf: &[u8], id: u16) -> Option<(String, Vec<Ipv4Addr>)> {
    let word = |at: usize| Some(u16::from_be_bytes([*buf.get(at)?, *buf.get(at + 1)?]));
    let flags = word(2)?;
    if buf.len() < 12 || word(0)? != id || flags & 0x8000 == 0 {
        return None;
    }
    let mut at = 12;
    for _ in 0..word(4)? {
        at = skip_name(buf, at)? + 4;
    }
    let mut ips = Vec::new();
    for _ in 0..word(6)? {
        at = skip_name(buf, at)?;
        let kind = word(at)?;
        let size = usize::from(word(at + 8)?);
        at += 10;
        let data = buf.get(at..at + size)?;
        if kind == 1 && size == 4 {
            ips.push(Ipv4Addr::new(data[0], data[1], data[2], data[3]));
        }
        at += size;
    }
    let rcode = match flags & 0xf {
        0 => "NOERROR".into(),
        1 => "FORMERR".into(),
        2 => "SERVFAIL".into(),
        3 => "NXDOMAIN".into(),
        4 => "NOTIMP".into(),
        5 => "REFUSED".into(),
        other => format!("RCODE{other}"),
    };
    Some((rcode, ips))
}

fn dns_error(rcode: &str, detail: String) -> Dns {
    Dns {
        ok: false,
        latency_ms: None,
        rcode: rcode.into(),
        answers: String::new(),
        flag: "",
        detail: detail.chars().take(200).collect(),
    }
}

pub fn dns(resolver: Ipv4Addr, port: u16, domain: &str, timeout: Duration) -> Dns {
    let mut random = [0; 2];
    if getrandom::getrandom(&mut random).is_err() {
        return dns_error("ERROR", "sumber acak tidak tersedia".into());
    }
    let id = u16::from_be_bytes(random);
    let started = Instant::now();
    let socket = UdpSocket::bind(("0.0.0.0", 0)).and_then(|s| {
        s.send_to(&build_query(domain, id), (resolver, port))?;
        Ok(s)
    });
    let socket = match socket {
        Ok(s) => s,
        Err(e) => return dns_error("ERROR", e.to_string()),
    };
    let late = || format!("timeout {} dtk", timeout.as_secs_f64());
    let mut buf = [0; 1500];
    loop {
        let Some(left) = timeout
            .checked_sub(started.elapsed())
            .filter(|d| !d.is_zero())
        else {
            return dns_error("TIMEOUT", late());
        };
        if let Err(e) = socket.set_read_timeout(Some(left)) {
            return dns_error("ERROR", e.to_string());
        }
        let (n, from) = match socket.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                return dns_error("TIMEOUT", late());
            }
            Err(e) => return dns_error("ERROR", e.to_string()),
        };
        if from.ip() != IpAddr::V4(resolver) {
            continue;
        }
        let Some((rcode, ips)) = parse_response(&buf[..n], id) else {
            continue;
        };
        let ok = rcode == "NOERROR" && !ips.is_empty();
        // Jawaban privat/loopback = blokir atau pembajakan DNS.
        let suspect = ips.iter().any(|a| a.is_unspecified() || private_v4(*a));
        let detail = if suspect {
            "jawaban mencurigakan (blokir/pembajakan DNS?)".into()
        } else if ok {
            String::new()
        } else if rcode != "NOERROR" {
            rcode.clone()
        } else {
            "tanpa jawaban A".into()
        };
        let answers: Vec<String> = ips.iter().take(4).map(ToString::to_string).collect();
        return Dns {
            ok: ok && !suspect,
            latency_ms: Some(elapsed_ms(started)),
            rcode,
            answers: answers.join(","),
            flag: if suspect { "suspect" } else { "" },
            detail,
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alamat_publik_saja() {
        for bad in [
            "10.0.0.1",
            "100.64.1.1",
            "127.0.0.1",
            "192.168.1.1",
            "0.0.0.0",
            "::1",
            "fd00::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(!is_global(bad.parse().unwrap()), "{bad}");
        }
        for good in ["8.8.8.8", "1.1.1.1", "2606:4700::1111"] {
            assert!(is_global(good.parse().unwrap()), "{good}");
        }
    }

    #[test]
    fn jawaban_dns_palsu_ditandai() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = server.local_addr().unwrap().port();
        let thread = std::thread::spawn(move || {
            let mut buf = [0; 512];
            let (n, from) = server.recv_from(&mut buf).unwrap();
            let mut reply = buf[..n].to_vec();
            reply[2] = 0x81;
            reply[3] = 0x80;
            reply[7] = 1;
            reply.extend([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 0, 0, 1]);
            server.send_to(&reply, from).unwrap();
        });
        let result = dns(
            Ipv4Addr::LOCALHOST,
            port,
            "contoh.test",
            Duration::from_secs(2),
        );
        thread.join().unwrap();
        assert_eq!(
            (result.ok, result.flag, result.answers.as_str()),
            (false, "suspect", "10.0.0.1")
        );
    }
}
