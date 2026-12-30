//! SNMP v1 GET (sama dengan Python) untuk satu angka (dipakai uptime OLT).

use std::net::UdpSocket;
use std::time::Duration;

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match body.len() {
        n @ 0..=127 => out.push(n as u8),
        n => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend(body);
    out
}

/// (tag, isi, sisa).
fn take(data: &[u8]) -> Option<(u8, &[u8], &[u8])> {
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

fn number(body: &[u8]) -> u64 {
    body.iter().take(8).fold(0, |n, b| n << 8 | u64::from(*b))
}

fn request(community: &str, id: [u8; 4], oid: &[u8]) -> Vec<u8> {
    let bind = tlv(0x30, &[tlv(0x06, oid), tlv(0x05, &[])].concat());
    let pdu = [
        tlv(0x02, &id),
        tlv(0x02, &[0]),
        tlv(0x02, &[0]),
        tlv(0x30, &bind),
    ]
    .concat();
    let message = [
        tlv(0x02, &[0]),
        tlv(0x04, community.as_bytes()),
        tlv(0xa0, &pdu),
    ]
    .concat();
    tlv(0x30, &message)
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

fn encode(oid: &str) -> Option<Vec<u8>> {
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
