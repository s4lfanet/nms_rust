//! Olah hasil walk SNMP "light sync" ZTE C320 menjadi daftar ONU
//! (`snmp_core.py: _collect_onus_light_async`). Transport SNMP diberikan
//! pemanggil, sehingga bagian ini murni dan diuji terhadap keluaran Python.

use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};

const ROOT: &str = "1.3.6.1.4.1.3902.1012.3.";
/// Urutan tabel sama dengan `_light_oids` di Python.
pub const TABLES: [&str; 8] = [
    "28.1.1.2",     // nama
    "28.1.1.5",     // serial
    "50.12.1.1.6",  // oper_state
    "50.12.1.1.7",  // dereg_reason
    "50.12.1.1.10", // RX ONU
    "50.12.1.1.11", // TX
    "50.12.1.1.18", // RX OLT
    "28.1.1.3",     // deskripsi
];
const NAME: usize = 0;
const SERIAL: usize = 1;
const OPER: usize = 2;
const DEREG: usize = 3;
const RX: usize = 4;
const TX: usize = 5;
const OLT_RX: usize = 6;
const DESC: usize = 7;

const BOARD1_BASE: i64 = 268_500_992;
const BOARD2_BASE: i64 = 268_509_184;
const PON_INCREMENT: i64 = 256;
const BIG: i64 = 1_000_000_000;

pub fn table_oid(table: usize) -> String {
    format!("{ROOT}{}", TABLES[table])
}

#[derive(Debug, Clone)]
pub enum Raw {
    Int(i64),
    Bytes(Vec<u8>),
}

/// Satu baris walk: angka OID sesudah OID tabel, dan nilainya.
pub type Row = (Vec<i64>, Raw);

#[derive(Debug)]
pub struct Onu {
    pub frame: i64,
    pub slot: i64,
    pub port: i64,
    pub onu_id: i64,
    pub onu_index: i64,
    pub serial_number: String,
    pub name: String,
    pub description: String,
    pub status: &'static str,
    pub oper_state: i64,
    pub reg_status: i64,
    pub rx_power: Option<f64>,
    pub onu_rx_power: Option<f64>,
    pub tx_power: Option<f64>,
    pub distance: Option<i64>,
    pub actual_type: &'static str,
    pub last_dereg_reason: String,
    pub pppoe: &'static str,
}

impl Onu {
    /// Bentuk dict yang sama dengan Python, untuk disimpan/dibandingkan.
    pub fn to_json(&self) -> Value {
        json!({"frame": self.frame, "slot": self.slot, "port": self.port, "onu_id": self.onu_id, "onu_index": self.onu_index, "serial_number": self.serial_number, "name": self.name, "description": self.description, "status": self.status, "oper_state": self.oper_state, "reg_status": self.reg_status, "rx_power": self.rx_power, "onu_rx_power": self.onu_rx_power, "tx_power": self.tx_power, "distance": self.distance, "actual_type": self.actual_type, "last_dereg_reason": self.last_dereg_reason, "pppoe": self.pppoe})
    }
}

/// `str(OctetString)` pysnmp: satu byte satu karakter (latin-1).
fn text(value: &Raw) -> String {
    match value {
        Raw::Int(n) => n.to_string(),
        Raw::Bytes(b) => b.iter().map(|&c| char::from(c)).collect(),
    }
}

/// 4 byte vendor ASCII + sisanya heksa.
fn serial(value: &Raw) -> String {
    match value {
        Raw::Bytes(b) if b.len() >= 8 => {
            let mut out: String = b[..4]
                .iter()
                .map(|&c| {
                    if c.is_ascii() {
                        char::from(c)
                    } else {
                        '\u{fffd}'
                    }
                })
                .collect();
            out.extend(b[4..].iter().map(|c| format!("{c:02X}")));
            out
        }
        other => text(other),
    }
}

/// `None` berarti nilai yang tak bisa dijadikan angka (dilewati Python).
fn number(value: &Raw) -> Option<i64> {
    match value {
        Raw::Int(n) => Some(*n),
        Raw::Bytes(b) => std::str::from_utf8(b).ok()?.trim().parse().ok(),
    }
}

fn rx_power(raw: i64) -> Option<f64> {
    if raw == 0 || raw == 65535 {
        return None;
    }
    Some(((raw as f64 / 500.0 - 30.0) * 100.0).round() / 100.0)
}

fn pon_position(pon: i64) -> (i64, i64) {
    if (pon >> 24) == 0x10 && ((pon >> 16) & 0xff) >= 2 {
        return ((pon >> 16) & 0xff, (pon >> 8) & 0xff);
    }
    if pon >= BOARD2_BASE {
        return (2, (pon - BOARD2_BASE).div_euclid(PON_INCREMENT));
    }
    (1, (pon - BOARD1_BASE).div_euclid(PON_INCREMENT))
}

pub(crate) fn onu_index(frame: i64, slot: i64, port: i64, onu: i64) -> i64 {
    if (0..100).contains(&onu) && (0..100).contains(&port) {
        frame * 100_000 + slot * 10_000 + port * 100 + onu
    } else {
        BIG + frame * 10_000_000 + slot * 100_000 + port * 1000 + onu
    }
}

fn dereg_reason(value: i64) -> String {
    let names = [
        "",
        "Unknown",
        "LOS",
        "LOSi",
        "LOFi",
        "SFi",
        "LOAi",
        "LOAMi",
        "AuthFail",
        "PowerOff",
        "DeactiveSucc",
        "DeactiveFail",
        "Reboot",
        "Shutdown",
    ];
    usize::try_from(value)
        .ok()
        .and_then(|i| names.get(i))
        .map_or_else(|| format!("Unknown({value})"), |n| (*n).to_string())
}

/// oper_state 5 bisa online atau dyinggasp; pembedanya ada tidaknya sinyal.
fn classify(oper: i64, dereg: i64, signal: bool) -> &'static str {
    let state = match oper {
        1 => "not_present",
        2 => "inactive",
        3 => "activating",
        4 | 5 => "online",
        6 => "dyinggasp",
        _ => "offline",
    };
    let reason = dereg_reason(dereg);
    let down = || {
        if reason.contains("LOS") {
            "los"
        } else if reason == "PowerOff" {
            "dyinggasp"
        } else {
            "offline"
        }
    };
    match state {
        "online" if !signal => down(),
        "inactive" => down(),
        other => other,
    }
}

type Key = (i64, i64);

fn by_key<T>(rows: &[Row], parts: usize, read: impl Fn(&Raw) -> Option<T>) -> HashMap<Key, T> {
    rows.iter()
        .filter(|(suffix, _)| suffix.len() >= parts)
        .filter_map(|(suffix, value)| Some(((suffix[0], suffix[1]), read(value)?)))
        .collect()
}

struct Parsed {
    name: HashMap<Key, String>,
    desc: HashMap<Key, String>,
    serial: HashMap<Key, String>,
    oper: HashMap<Key, i64>,
    dereg: HashMap<Key, i64>,
    rx: HashMap<Key, Option<f64>>,
    tx: HashMap<Key, Option<f64>>,
    olt_rx: HashMap<Key, Option<f64>>,
    oper_incomplete: bool,
    rx_incomplete: bool,
}

fn parse(raw: &[Vec<Row>]) -> Parsed {
    let power = |t: usize| by_key(&raw[t], 3, |v| number(v).map(rx_power));
    let oper = by_key(&raw[OPER], 3, number);
    let serial = by_key(&raw[SERIAL], 2, |v| Some(serial(v)));
    let rx = power(RX);
    let olt_rx = power(OLT_RX);

    let missing = serial.keys().filter(|k| !oper.contains_key(k)).count();
    let oper_incomplete =
        serial.len() >= 20 && missing as f64 > (serial.len() as f64 * 0.1).max(3.0);
    let active: Vec<&Key> = oper
        .iter()
        .filter(|(_, v)| matches!(v, 4 | 5))
        .map(|(k, _)| k)
        .collect();
    let lost =
        |m: &HashMap<Key, Option<f64>>| active.iter().filter(|k| !m.contains_key(**k)).count();
    let half = active.len() as f64 * 0.5;
    let rx_incomplete =
        active.len() >= 20 && (lost(&olt_rx) as f64 > half || lost(&rx) as f64 > half);

    Parsed {
        name: by_key(&raw[NAME], 2, |v| Some(text(v))),
        desc: by_key(&raw[DESC], 2, |v| Some(text(v))),
        serial,
        oper,
        dereg: by_key(&raw[DEREG], 3, number),
        rx,
        tx: power(TX),
        olt_rx,
        oper_incomplete,
        rx_incomplete,
    }
}

/// Tabel yang dibaca full sync untuk daya optik (nomor di `TABLES`).
pub const SIGNAL_TABLES: [usize; 5] = [OPER, RX, TX, OLT_RX, SERIAL];

/// Sinyal per serial untuk full sync C320 (`_collect_onus_async`).
/// `raw` berisi baris tabel menurut urutan `SIGNAL_TABLES`.
pub fn signal(raw: &[Vec<Row>; 5]) -> serde_json::Map<String, Value> {
    let [oper_rows, rx_rows, tx_rows, olt_rows, serial_rows] = raw;
    let power = |rows: &[Row]| by_key(rows, 3, |v| number(v).map(rx_power));
    let oper = by_key(oper_rows, 3, number);
    let serials = by_key(serial_rows, 2, |v| Some(serial(v)));
    let (rx, tx, olt) = (power(rx_rows), power(tx_rows), power(olt_rows));
    let mut out = serde_json::Map::new();
    // RX OLT didahulukan; ONU yang tak punya baris itu tetap dicatat dari RX ONU.
    for (rows, table, upstream) in [(olt_rows, &olt, true), (rx_rows, &rx, false)] {
        for (suffix, _) in rows.iter().filter(|(suffix, _)| suffix.len() >= 3) {
            let key = (suffix[0], suffix[1]);
            let Some(name) = serials.get(&key).filter(|n| !n.is_empty()) else {
                continue;
            };
            if !table.contains_key(&key) || (!upstream && out.contains_key(name)) {
                continue;
            }
            let value = |m: &HashMap<Key, Option<f64>>| m.get(&key).copied().flatten();
            out.insert(
                name.clone(),
                json!({
                    "rx_power": if upstream { value(&olt) } else { None },
                    "onu_rx_power": value(&rx), "tx_power": value(&tx),
                    "oper_state": oper.get(&key).copied().unwrap_or(0),
                }),
            );
        }
    }
    out
}

/// `walk(tabel, ulang)` mengembalikan (baris, terpotong). `ulang` benar pada
/// putaran kedua, yang di Python dikerjakan berurutan sesudah jeda 2 detik.
pub fn collect(mut walk: impl FnMut(usize, bool) -> (Vec<Row>, bool)) -> Vec<Onu> {
    let mut raw = Vec::with_capacity(TABLES.len());
    let mut truncated = BTreeSet::new();
    for table in 0..TABLES.len() {
        let (rows, cut) = walk(table, false);
        raw.push(rows);
        if cut {
            truncated.insert(table);
        }
    }
    let mut found = parse(&raw);
    let mut retry = truncated;
    if found.oper_incomplete {
        retry.insert(OPER);
    }
    if found.rx_incomplete {
        retry.extend([OLT_RX, RX]);
    }
    if !retry.is_empty() {
        for table in retry {
            let (rows, _) = walk(table, true);
            if rows.len() > raw[table].len() {
                raw[table] = rows;
            }
        }
        found = parse(&raw);
    }
    build(&found)
}

fn build(p: &Parsed) -> Vec<Onu> {
    let keys: BTreeMap<Key, ()> = p
        .name
        .keys()
        .chain(p.serial.keys())
        .chain(p.oper.keys())
        .map(|k| (*k, ()))
        .collect();
    keys.into_keys()
        .filter_map(|key| {
            let (slot, port) = pon_position(key.0);
            let sn = p.serial.get(&key).filter(|s| !s.is_empty())?;
            if slot == 0 {
                return None;
            }
            let signal = |m: &HashMap<Key, Option<f64>>| m.get(&key).copied().flatten();
            let (olt_rx, onu_rx) = (signal(&p.olt_rx), signal(&p.rx));
            let seen = olt_rx.is_some() || onu_rx.is_some();
            let dereg = p.dereg.get(&key).copied().unwrap_or(0);
            let (status, oper, dereg) = match p.oper.get(&key) {
                Some(&o) if p.rx_incomplete && matches!(o, 4 | 5) && !seen => ("unknown", o, dereg),
                Some(&o) => (classify(o, dereg, seen), o, dereg),
                None if p.oper_incomplete => ("unknown", 0, 0),
                None => (classify(0, dereg, seen), 0, dereg),
            };
            Some(Onu {
                frame: 1,
                slot,
                port,
                onu_id: key.1,
                onu_index: onu_index(1, slot, port, key.1),
                serial_number: sn.clone(),
                name: p.name.get(&key).cloned().unwrap_or_default(),
                description: p.desc.get(&key).cloned().unwrap_or_default(),
                status,
                oper_state: oper,
                reg_status: 0,
                rx_power: olt_rx,
                onu_rx_power: onu_rx,
                tx_power: signal(&p.tx),
                distance: None,
                actual_type: "",
                last_dereg_reason: dereg_reason(dereg),
                pppoe: "",
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fixture dan jawabannya dibuat `tools/golden_light.py` dari kode Python.
    #[test]
    fn sama_dengan_python() {
        let cases: Value =
            serde_json::from_str(include_str!("../../tests/golden/zte_light.json")).unwrap();
        for case in cases.as_array().unwrap() {
            let rows = |round: &str, table: usize| -> Option<Vec<Row>> {
                let list = case[round].get(table.to_string())?.as_array()?;
                Some(
                    list.iter()
                        .map(|r| {
                            let suffix = r[0].as_array().unwrap();
                            let raw = r[1].as_i64().map_or_else(
                                || {
                                    let bytes = r[1].as_array().unwrap();
                                    Raw::Bytes(
                                        bytes.iter().map(|b| b.as_u64().unwrap() as u8).collect(),
                                    )
                                },
                                Raw::Int,
                            );
                            (suffix.iter().map(|n| n.as_i64().unwrap()).collect(), raw)
                        })
                        .collect(),
                )
            };
            let onus = collect(|table, again| {
                if again {
                    let second = rows("second", table).or_else(|| rows("first", table));
                    (second.unwrap_or_default(), false)
                } else {
                    let cut = case["truncated"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|t| t.as_u64() == Some(table as u64));
                    (rows("first", table).unwrap_or_default(), cut)
                }
            });
            assert_eq!(
                Value::Array(onus.iter().map(Onu::to_json).collect()),
                case["onus"],
                "kasus {}",
                case["name"]
            );
        }
    }
}
