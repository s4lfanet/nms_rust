//! SNMP GET v1 dan walk GETNEXT v1, sama dengan yang dipakai Python.

use std::net::UdpSocket;
use std::time::Duration;

pub(crate) fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match body.len() {
        n @ 0..=127 => out.push(n as u8),
        n => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend(body);
    out
}

/// (tag, isi, sisa).
pub(crate) fn take(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = data.split_first()?;
    let (&first, mut rest) = rest.split_first()?;
    let mut length = first as usize;
    if first & 0x80 != 0 {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 2 || rest.len() < count {
            return None;
        }
        length = rest[..count].iter().fold(0, |n, b| n << 8 | *b as usize);
        rest = &rest[count..];
    }
    (rest.len() >= length).then(|| (tag, &rest[..length], &rest[length..]))
}

pub(crate) fn number(body: &[u8]) -> u64 {
    body.iter().take(8).fold(0, |n, b| n << 8 | u64::from(*b))
}

fn message(version: u8, kind: u8, community: &str, id: [u8; 4], oid: &[u8]) -> Vec<u8> {
    let bind = tlv(0x30, &[tlv(0x06, oid), tlv(0x05, &[])].concat());
    let pdu = [
        tlv(0x02, &id),
        tlv(0x02, &[0]),
        tlv(0x02, &[0]),
        tlv(0x30, &bind),
    ]
    .concat();
    let message = [
        tlv(0x02, &[version]),
        tlv(0x04, community.as_bytes()),
        tlv(kind, &pdu),
    ]
    .concat();
    tlv(0x30, &message)
}

fn request(community: &str, id: [u8; 4], oid: &[u8]) -> Vec<u8> {
    message(0, 0xa0, community, id, oid)
}

/// (tag, isi) nilai dari jawaban dengan nomor permintaan yang sama.
fn answer(packet: &[u8], id: [u8; 4]) -> Option<(u8, Vec<u8>)> {
    let (_, message, _) = take(packet)?;
    let (_, _, rest) = take(message)?; // versi
    let (_, _, rest) = take(rest)?; // community
    let (tag, pdu, _) = take(rest)?;
    let (_, got, rest) = take(pdu)?;
    let (_, status, rest) = take(rest)?;
    let (_, _, rest) = take(rest)?;
    if tag != 0xa2 || number(got) != number(&id) || number(status) != 0 {
        return None;
    }
    let (_, list, _) = take(rest)?;
    let (_, bind, _) = take(list)?;
    let (_, _, rest) = take(bind)?; // OID
    let (tag, value, _) = take(rest)?;
    Some((tag, value.to_vec()))
}

fn get(host: &str, port: u16, community: &str, oid: &[u8]) -> Option<(u8, Vec<u8>)> {
    let mut id = [0; 4];
    getrandom::getrandom(&mut id).ok()?;
    id[0] = id[0] & 0x3f | 0x40; // positif dan tanpa nol di depan
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect((host, port)).ok()?;
    socket.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    let packet = request(community, id, oid);
    let mut buffer = [0; 4096];
    for _ in 0..2 {
        socket.send(&packet).ok()?;
        if let Ok(size) = socket.recv(&mut buffer) {
            return answer(&buffer[..size], id);
        }
    }
    None
}

/// sysUpTime dalam perseratus detik; tidak terjawab → `None`.
pub fn uptime(host: &str, port: u16, community: &str) -> Option<u64> {
    let (tag, value) = get(host, port, community, &[0x2b, 6, 1, 2, 1, 1, 3, 0])?;
    (tag == 0x43).then(|| number(&value))
}

/// OCTET STRING dari OID bertitik (dibaca latin-1 seperti pysnmp).
pub fn string(host: &str, port: u16, community: &str, oid: &str) -> Option<String> {
    let (tag, value) = get(host, port, community, &encode(oid)?)?;
    (tag == 0x04).then(|| value.into_iter().map(char::from).collect())
}

pub(crate) fn encode(oid: &str) -> Option<Vec<u8>> {
    let parts: Vec<u64> = oid
        .split('.')
        .map(|p| p.parse().ok())
        .collect::<Option<_>>()?;
    let (first, rest) = parts.split_at_checked(2)?;
    let mut body = vec![(first[0] * 40 + first[1]) as u8];
    for part in rest {
        let mut bytes = vec![(part & 0x7f) as u8];
        let mut left = part >> 7;
        while left > 0 {
            bytes.push((left & 0x7f) as u8 | 0x80);
            left >>= 7;
        }
        body.extend(bytes.iter().rev());
    }
    Some(body)
}

/// Nilai INTEGER dari OID bertitik.
pub fn integer(host: &str, port: u16, community: &str, oid: &str) -> Option<i64> {
    let (tag, value) = get(host, port, community, &encode(oid)?)?;
    if !matches!(tag, 0x02 | 0x41 | 0x42) {
        return None;
    }
    let start = if tag == 0x02 && value.first().is_some_and(|b| b & 0x80 != 0) {
        -1
    } else {
        0
    };
    Some(value.iter().fold(start, |n: i64, b| n << 8 | i64::from(*b)))
}

/// (OID, tag, isi).
type Bind = (Vec<u8>, u8, Vec<u8>);

/// Varbind jawaban GETNEXT untuk permintaan `id`; `Some(None)` = akhir MIB
/// (SNMP v1: noSuchName).
fn next_answer(packet: &[u8], id: [u8; 4]) -> Option<Option<Bind>> {
    let (_, message, _) = take(packet)?;
    let (_, _, rest) = take(message)?; // versi
    let (_, _, rest) = take(rest)?; // community
    let (tag, pdu, _) = take(rest)?;
    let (_, got, rest) = take(pdu)?;
    let (_, status, rest) = take(rest)?;
    let (_, _, rest) = take(rest)?;
    if tag != 0xa2 || number(got) != number(&id) {
        return None;
    }
    if number(status) != 0 {
        return Some(None);
    }
    let (_, list, _) = take(rest)?;
    let (_, bind, _) = take(list)?;
    let (_, oid, rest) = take(bind)?;
    let (tag, value, _) = take(rest)?;
    Some(Some((oid.to_vec(), tag, value.to_vec())))
}

/// Arc OID dari isi BER.
pub(crate) fn arcs(body: &[u8]) -> Option<Vec<u64>> {
    let (&first, rest) = body.split_first()?;
    let mut out = vec![u64::from(first / 40), u64::from(first % 40)];
    let mut value = 0u64;
    for byte in rest {
        value = value.checked_mul(128)? | u64::from(byte & 0x7f);
        if byte & 0x80 == 0 {
            out.push(value);
            value = 0;
        }
    }
    Some(out)
}

/// Satu baris hasil walk: sisa OID di bawah akar, tag, dan isi nilai.
pub type Entry = (Vec<u64>, u8, Vec<u8>);

/// Seluruh subtree `oid`. None = agen tidak menjawab atau jawabannya rusak.
pub fn walk(host: &str, port: u16, community: &str, oid: &str) -> Option<Vec<Entry>> {
    let root = encode(oid)?;
    let base = arcs(&root)?;
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect((host, port)).ok()?;
    socket.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
    let mut current = root;
    let mut last = base.clone();
    let mut out = Vec::new();
    let mut seed = [0; 4];
    getrandom::getrandom(&mut seed).ok()?;
    let mut serial = u32::from_be_bytes(seed) & 0x00ff_ffff;
    let mut buffer = [0; 4096];
    loop {
        serial = (serial + 1) & 0x00ff_ffff;
        let id = (serial | 0x4000_0000).to_be_bytes();
        let packet = message(0, 0xa1, community, id, &current);
        let mut found = None;
        for _ in 0..3 {
            socket.send(&packet).ok()?;
            // Jawaban terlambat dari permintaan sebelumnya dilewati.
            while let Ok(size) = socket.recv(&mut buffer) {
                found = next_answer(&buffer[..size], id);
                if found.is_some() {
                    break;
                }
            }
            if found.is_some() {
                break;
            }
        }
        let Some((next, tag, value)) = found? else {
            return Some(out);
        };
        let full = arcs(&next)?;
        if !full.starts_with(&base) || full <= last {
            return Some(out);
        }
        out.push((full[base.len()..].to_vec(), tag, value));
        if out.len() > 20_000 {
            return None;
        }
        last = full;
        current = next;
    }
}

/// Nilai GET SNMPv2c.
#[derive(Debug, PartialEq)]
pub enum Value {
    Int(i128),
    Bytes(Vec<u8>),
    Oid(String),
    /// noSuchObject/noSuchInstance/endOfMibView/Null, atau jenis lain.
    Missing,
}

fn value(tag: u8, body: &[u8]) -> Value {
    let unsigned = || {
        body.iter()
            .fold(0i128, |n, b| n.wrapping_shl(8) | i128::from(*b))
    };
    match tag {
        0x02 => {
            let sign = if body.first().is_some_and(|b| b & 0x80 != 0) {
                -1
            } else {
                0
            };
            Value::Int(body.iter().fold(sign, |n, b| n << 8 | i128::from(*b)))
        }
        0x41 | 0x42 | 0x43 | 0x46 if body.len() <= 9 => Value::Int(unsigned()),
        0x04 => Value::Bytes(body.to_vec()),
        0x06 => arcs(body).map_or(Value::Missing, |a| {
            let parts: Vec<String> = a.iter().map(u64::to_string).collect();
            Value::Oid(parts.join("."))
        }),
        _ => Value::Missing,
    }
}

/// Satu GET SNMPv2c untuk beberapa OID (≤10), tanpa pengulangan. `None` = tidak
/// terjawab, galat, atau jawabannya tidak cocok.
pub fn get_v2(
    host: &str,
    port: u16,
    community: &str,
    oids: &[&str],
    wait: Duration,
) -> Option<Vec<Value>> {
    let wanted: Vec<Vec<u8>> = oids.iter().map(|o| encode(o)).collect::<Option<_>>()?;
    let mut id = [0; 4];
    getrandom::getrandom(&mut id).ok()?;
    id[0] = id[0] & 0x3f | 0x40;
    let binds: Vec<u8> = wanted
        .iter()
        .flat_map(|o| tlv(0x30, &[tlv(0x06, o), tlv(0x05, &[])].concat()))
        .collect();
    let pdu = [
        tlv(0x02, &id),
        tlv(0x02, &[0]),
        tlv(0x02, &[0]),
        tlv(0x30, &binds),
    ]
    .concat();
    let body = [
        tlv(0x02, &[1]),
        tlv(0x04, community.as_bytes()),
        tlv(0xa0, &pdu),
    ]
    .concat();
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect((host, port)).ok()?;
    socket.set_read_timeout(Some(wait)).ok()?;
    socket.send(&tlv(0x30, &body)).ok()?;
    let mut buffer = [0; 8192];
    let size = socket.recv(&mut buffer).ok()?;
    values(&buffer[..size], id, &wanted)
}

fn values(packet: &[u8], id: [u8; 4], wanted: &[Vec<u8>]) -> Option<Vec<Value>> {
    let (_, message, _) = take(packet)?;
    let (_, _, rest) = take(message)?; // versi
    let (_, _, rest) = take(rest)?; // community
    let (tag, pdu, _) = take(rest)?;
    let (_, got, rest) = take(pdu)?;
    let (_, status, rest) = take(rest)?;
    let (_, _, rest) = take(rest)?;
    if tag != 0xa2 || number(got) != number(&id) || number(status) != 0 {
        return None;
    }
    let (_, mut list, _) = take(rest)?;
    let mut out = Vec::new();
    for oid in wanted {
        let (_, bind, next) = take(list)?;
        let (_, name, rest) = take(bind)?;
        if name != oid.as_slice() {
            return None;
        }
        let (tag, body, _) = take(rest)?;
        out.push(value(tag, body));
        list = next;
    }
    Some(out)
}
