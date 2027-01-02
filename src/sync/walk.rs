//! Walk SNMP GETBULK v2c seperti `snmp_core.py: _bulk_walk`, dan pengambilan
//! light sync C320 di atasnya.
//!
//! Beda dari Python: tidak ada jalur mundur GETNEXT (Python memakainya hanya
//! bila pustaka SNMP melempar galat, bukan saat OLT diam).

use super::zte_light::{self, Onu, Raw, Row};
use crate::snmp_get::{arcs, encode, number, take, tlv};
use std::collections::HashMap;
use std::net::UdpSocket;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const MIN_REPETITIONS: u32 = 5;
const ROW_LIMIT: usize = 100_000;

pub struct Agent {
    pub host: String,
    pub port: u16,
    pub community: String,
    pub repetitions: u32,
    /// Tunggu per kiriman selama paket masih bisa dikecilkan (2 kiriman).
    pub short_wait: Duration,
    /// Tunggu per kiriman pada paket terkecil (4 kiriman).
    pub long_wait: Duration,
    /// Jeda sebelum tabel yang tak lengkap diambil ulang.
    pub retry_pause: Duration,
}

impl Agent {
    pub fn new(host: &str, port: u16, community: &str) -> Self {
        let repetitions = std::env::var("SNMP_MAX_REPETITIONS")
            .ok()
            .and_then(|v| v.trim().parse::<u32>().ok())
            .unwrap_or(50)
            .clamp(10, 200);
        Self {
            host: host.into(),
            port,
            community: community.into(),
            repetitions,
            short_wait: Duration::from_secs(5),
            long_wait: Duration::from_secs(10),
            retry_pause: Duration::from_secs(2),
        }
    }
}

/// Tabel yang hanya dijawab dalam paket kecil diingat selama proses hidup.
type Limits = Mutex<HashMap<(String, u16, String), u32>>;

fn limits() -> &'static Limits {
    static LIMITS: OnceLock<Limits> = OnceLock::new();
    LIMITS.get_or_init(Default::default)
}

fn integer(value: u32) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let skip = bytes.iter().take_while(|b| **b == 0).count().min(3);
    let mut body = bytes[skip..].to_vec();
    if body[0] & 0x80 != 0 {
        body.insert(0, 0);
    }
    tlv(0x02, &body)
}

fn get_bulk(community: &str, id: u32, repetitions: u32, oid: &[u8]) -> Vec<u8> {
    let bind = tlv(0x30, &[tlv(0x06, oid), tlv(0x05, &[])].concat());
    let pdu = [
        integer(id),
        integer(0),
        integer(repetitions),
        tlv(0x30, &bind),
    ]
    .concat();
    let message = [integer(1), tlv(0x04, community.as_bytes()), tlv(0xa5, &pdu)].concat();
    tlv(0x30, &message)
}

/// (errorStatus, [(OID, tag, isi)]) untuk permintaan `id`.
type Reply = (u64, Vec<(Vec<u8>, u8, Vec<u8>)>);

fn parse(packet: &[u8], id: u32) -> Option<Reply> {
    let (_, message, _) = take(packet)?;
    let (_, _, rest) = take(message)?; // versi
    let (_, _, rest) = take(rest)?; // community
    let (tag, pdu, _) = take(rest)?;
    let (_, got, rest) = take(pdu)?;
    let (_, status, rest) = take(rest)?;
    let (_, _, rest) = take(rest)?;
    if tag != 0xa2 || number(got) != u64::from(id) {
        return None;
    }
    let (_, mut list, _) = take(rest)?;
    let mut binds = Vec::new();
    while !list.is_empty() {
        let (_, bind, next) = take(list)?;
        let (_, oid, rest) = take(bind)?;
        let (tag, value, _) = take(rest)?;
        binds.push((oid.to_vec(), tag, value.to_vec()));
        list = next;
    }
    Some((number(status), binds))
}

/// `None` = tidak ada jawaban untuk permintaan ini.
fn exchange(
    socket: &UdpSocket,
    packet: &[u8],
    id: u32,
    wait: Duration,
    sends: u32,
) -> Option<Reply> {
    let mut buffer = vec![0; 65_535];
    for _ in 0..sends {
        socket.send(packet).ok()?;
        let deadline = Instant::now() + wait;
        // Jawaban terlambat dari permintaan sebelumnya dilewati.
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() || socket.set_read_timeout(Some(left)).is_err() {
                break;
            }
            let Ok(size) = socket.recv(&mut buffer) else {
                break;
            };
            if let Some(reply) = parse(&buffer[..size], id) {
                return Some(reply);
            }
        }
    }
    None
}

fn raw(tag: u8, body: Vec<u8>) -> Raw {
    match tag {
        0x02 => {
            let start = if body.first().is_some_and(|b| b & 0x80 != 0) {
                -1
            } else {
                0
            };
            Raw::Int(body.iter().fold(start, |n: i64, b| n << 8 | i64::from(*b)))
        }
        0x41 | 0x42 | 0x43 | 0x47 => Raw::Int(number(&body) as i64),
        _ => Raw::Bytes(body),
    }
}

/// Seluruh subtree `oid` dan tanda apakah walk terpotong.
pub fn bulk_walk(agent: &Agent, oid: &str) -> (Vec<Row>, bool) {
    let mut rows = Vec::new();
    let Some((root, base)) = encode(oid).and_then(|r| arcs(&r).map(|b| (r, b))) else {
        return (rows, true);
    };
    let socket = UdpSocket::bind("0.0.0.0:0")
        .ok()
        .filter(|s| s.connect((agent.host.as_str(), agent.port)).is_ok());
    let Some(socket) = socket else {
        return (rows, true);
    };
    let key = (agent.host.clone(), agent.port, oid.to_string());
    let known = limits().lock().ok().and_then(|m| m.get(&key).copied());
    let mut repetitions = known.map_or(agent.repetitions, |k| k.min(agent.repetitions));
    let mut current = root;
    let mut last = base.clone();
    let mut id: u32 = 0x4000_0000;
    let mut errors = 0;
    loop {
        id = id.wrapping_add(1) & 0x7fff_ffff;
        let packet = get_bulk(&agent.community, id, repetitions, &current);
        let shrinkable = repetitions > MIN_REPETITIONS;
        let (wait, sends) = if shrinkable {
            (agent.short_wait, 2)
        } else {
            (agent.long_wait, 4)
        };
        let Some((status, binds)) = exchange(&socket, &packet, id, wait, sends) else {
            // Sebagian C320 diam (bukan menolak) bila diminta terlalu banyak baris.
            if shrinkable {
                repetitions = (repetitions / 3).max(MIN_REPETITIONS);
                continue;
            }
            errors += 1;
            if errors > 10 {
                return (rows, true);
            }
            continue;
        };
        if repetitions < agent.repetitions {
            if let Ok(mut map) = limits().lock() {
                map.insert(key.clone(), repetitions);
            }
        }
        if status != 0 {
            return (rows, true);
        }
        let mut advanced = false;
        for (name, tag, value) in binds {
            let Some(full) = arcs(&name) else {
                return (rows, true);
            };
            // noSuchObject/noSuchInstance/endOfMibView, keluar subtree, atau mundur.
            if matches!(tag, 0x80..=0x82) || !full.starts_with(&base) || full <= last {
                return (rows, false);
            }
            let suffix = full[base.len()..].iter().map(|&n| n as i64).collect();
            rows.push((suffix, raw(tag, value)));
            if rows.len() > ROW_LIMIT {
                return (rows, true);
            }
            last = full;
            current = name;
            advanced = true;
        }
        if !advanced {
            return (rows, false);
        }
        errors = 0;
    }
}

/// Jumlah walk paralel jalur light (`SNMP_LIGHT_CONCURRENCY`, 1-8, bawaan 4).
fn concurrency() -> usize {
    std::env::var("SNMP_LIGHT_CONCURRENCY")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(4)
        .clamp(1, 8)
}

/// Daya optik per serial untuk full sync C320.
pub fn collect_signal(agent: &Agent) -> serde_json::Map<String, serde_json::Value> {
    let mut raw: [Vec<Row>; 5] = Default::default();
    // Paling banyak empat walk sekaligus; lebih dari itu OLT memotong jawaban.
    for (tables, out) in zte_light::SIGNAL_TABLES.chunks(4).zip(raw.chunks_mut(4)) {
        std::thread::scope(|scope| {
            let running: Vec<_> = tables
                .iter()
                .map(|&t| scope.spawn(move || bulk_walk(agent, &zte_light::table_oid(t)).0))
                .collect();
            for (rows, handle) in out.iter_mut().zip(running) {
                *rows = handle.join().unwrap_or_default();
            }
        });
    }
    zte_light::signal(&raw)
}

/// Ambil delapan tabel (paralel terbatas), ulangi berurutan yang tak lengkap.
/// Juga mengembalikan (jumlah baris, terpotong) tiap tabel pada hasil akhir.
pub fn collect_light(agent: &Agent) -> (Vec<Onu>, Vec<(usize, bool)>) {
    let tables = zte_light::TABLES.len();
    let mut first: Vec<Option<(Vec<Row>, bool)>> = (0..tables).map(|_| None).collect();
    let all: Vec<usize> = (0..tables).collect();
    for group in all.chunks(concurrency()) {
        std::thread::scope(|scope| {
            let running: Vec<_> = group
                .iter()
                .map(|&t| {
                    (
                        t,
                        scope.spawn(move || bulk_walk(agent, &zte_light::table_oid(t))),
                    )
                })
                .collect();
            for (t, handle) in running {
                first[t] = handle.join().ok();
            }
        });
    }
    let mut paused = false;
    let mut seen = vec![(0, false); tables];
    let onus = zte_light::collect(|table, again| {
        if !again {
            let (rows, cut) = first[table].take().unwrap_or((Vec::new(), true));
            seen[table] = (rows.len(), cut);
            return (rows, cut);
        }
        if !paused {
            std::thread::sleep(agent.retry_pause);
            paused = true;
        }
        let (rows, cut) = bulk_walk(agent, &zte_light::table_oid(table));
        if rows.len() > seen[table].0 {
            seen[table] = (rows.len(), cut);
        }
        (rows, cut)
    });
    (onus, seen)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use serde_json::Value;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    pub(crate) type Table = Vec<(Vec<u64>, u8, Vec<u8>)>;

    pub(crate) fn golden() -> Value {
        serde_json::from_str(include_str!("../../tests/golden/zte_light.json")).unwrap()
    }

    /// Isi kasus pertama sebagai MIB terurut.
    pub(crate) fn mib(case: &Value) -> Table {
        let mut out = Table::new();
        for (table, rows) in case["first"].as_object().unwrap() {
            let root =
                arcs(&encode(&zte_light::table_oid(table.parse().unwrap())).unwrap()).unwrap();
            for row in rows.as_array().unwrap() {
                let mut name = root.clone();
                name.extend(
                    row[0]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|n| n.as_u64().unwrap()),
                );
                let (tag, body) = match row[1].as_u64() {
                    Some(n) => (0x02, integer(u32::try_from(n).unwrap())[2..].to_vec()),
                    None => (
                        0x04,
                        row[1]
                            .as_array()
                            .unwrap()
                            .iter()
                            .map(|b| b.as_u64().unwrap() as u8)
                            .collect(),
                    ),
                };
                out.push((name, tag, body));
            }
        }
        out.sort();
        out
    }

    fn ber_oid(arcs: &[u64]) -> Vec<u8> {
        let text: Vec<String> = arcs.iter().map(u64::to_string).collect();
        encode(&text.join(".")).unwrap()
    }

    /// Agen tiruan. Diam bila diminta lebih dari `most` baris.
    pub(crate) fn agent(table: Table, most: u64, stop: Arc<AtomicBool>) -> u16 {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let port = socket.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut buffer = [0; 2048];
            while !stop.load(Ordering::Relaxed) {
                let Ok((size, from)) = socket.recv_from(&mut buffer) else {
                    continue;
                };
                let (_, message, _) = take(&buffer[..size]).unwrap();
                let (_, _, rest) = take(message).unwrap();
                let (_, _, rest) = take(rest).unwrap();
                let (_, pdu, _) = take(rest).unwrap();
                let (_, id, rest) = take(pdu).unwrap();
                let (_, _, rest) = take(rest).unwrap();
                let (_, repetitions, rest) = take(rest).unwrap();
                let (_, list, _) = take(rest).unwrap();
                let (_, bind, _) = take(list).unwrap();
                let (_, oid, _) = take(bind).unwrap();
                if number(repetitions) > most {
                    continue;
                }
                let after = arcs(oid).unwrap();
                let mut binds = Vec::new();
                for (name, tag, value) in table
                    .iter()
                    .filter(|r| r.0 > after)
                    .take(number(repetitions) as usize)
                {
                    let one = [tlv(0x06, &ber_oid(name)), tlv(*tag, value)].concat();
                    binds.extend(tlv(0x30, &one));
                }
                if binds.is_empty() {
                    let end = [tlv(0x06, oid), tlv(0x82, &[])].concat();
                    binds = tlv(0x30, &end);
                }
                let pdu = [tlv(0x02, id), integer(0), integer(0), tlv(0x30, &binds)].concat();
                let reply = [integer(1), tlv(0x04, b"uji"), tlv(0xa2, &pdu)].concat();
                socket.send_to(&tlv(0x30, &reply), from).unwrap();
            }
        });
        port
    }

    pub(crate) fn fast(port: u16) -> Agent {
        let mut out = Agent::new("127.0.0.1", port, "uji");
        out.repetitions = 50;
        out.short_wait = Duration::from_millis(150);
        out.long_wait = Duration::from_millis(150);
        out.retry_pause = Duration::ZERO;
        out
    }

    fn check(most: u64) {
        let cases = golden();
        let case = &cases[0];
        let stop = Arc::new(AtomicBool::new(false));
        let port = agent(mib(case), most, Arc::clone(&stop));
        let onus: Vec<Value> = collect_light(&fast(port))
            .0
            .iter()
            .map(Onu::to_json)
            .collect();
        stop.store(true, Ordering::Relaxed);
        assert_eq!(Value::Array(onus), case["onus"]);
    }

    #[test]
    fn hasil_lewat_udp_sama_dengan_python() {
        check(u64::MAX);
    }

    #[test]
    fn paket_dikecilkan_bila_agen_diam() {
        check(16);
    }

    #[test]
    fn agen_mati_dianggap_terpotong() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut target = fast(socket.local_addr().unwrap().port());
        target.long_wait = Duration::from_millis(10);
        target.short_wait = Duration::from_millis(10);
        let (rows, cut) = bulk_walk(&target, &zte_light::table_oid(0));
        assert!(rows.is_empty() && cut);
    }
}
