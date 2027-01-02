//! Penggabungan hasil full sync (`snmp_collector.py::poll_olt`).

use super::walk::{bulk_walk, collect_light, collect_signal, Agent};
use super::zte_light::{Raw, Row};
use super::{chassis, cli, config, uplink};
use serde_json::{json, Map, Value};

const VLAN_NAME: &str = "1.3.6.1.2.1.17.7.1.4.3.1.1";
const PROFILES: &str = "1.3.6.1.4.1.3902.1012.3.26.";

/// `send(perintah, batas_detik)` ke CLI OLT; batas 0 = keluaran panjang.
pub type Send<'a> = dyn FnMut(&str, u64) -> Option<String> + 'a;

/// Pembacaan SNMP yang dipakai full sync.
pub trait Snmp {
    fn system(&self) -> Value;
    fn signal(&self) -> Map<String, Value>;
    fn light(&self) -> Vec<Value>;
    fn walk(&self, oid: &str) -> Vec<Row>;
}

fn uptime_text(ticks: u64) -> String {
    if ticks == 0 {
        return String::new();
    }
    let s = ticks / 100;
    let (days, hours, minutes) = (s / 86400, s % 86400 / 3600, s % 3600 / 60);
    format!("{days} days {hours} hours {minutes} minutes")
}

impl Snmp for Agent {
    fn system(&self) -> Value {
        let (host, port, community) = (self.host.as_str(), self.port, self.community.as_str());
        let ticks = crate::snmp_get::uptime(host, port, community).unwrap_or(0);
        let text = |oid: &str| {
            crate::snmp_get::string(host, port, community, oid)
                .map_or_else(String::new, |v| v.trim().to_string())
        };
        json!({
            "description": text("1.3.6.1.2.1.1.1.0"), "uptime": ticks / 100,
            "uptime_str": uptime_text(ticks), "sys_name": text("1.3.6.1.2.1.1.5.0"),
        })
    }

    fn signal(&self) -> Map<String, Value> {
        collect_signal(self)
    }

    fn light(&self) -> Vec<Value> {
        collect_light(self).0.iter().map(|o| o.to_json()).collect()
    }

    fn walk(&self, oid: &str) -> Vec<Row> {
        bulk_walk(self, oid).0
    }
}

fn text(value: &Raw) -> String {
    let text = match value {
        Raw::Int(n) => n.to_string(),
        Raw::Bytes(b) => b.iter().map(|&c| char::from(c)).collect(),
    };
    text.trim().trim_matches('"').to_string()
}

/// Nilai angka pada baris dengan indeks yang sama persis; 0 bila tak ada.
fn number_at(rows: &[Row], suffix: &[i64]) -> i64 {
    rows.iter()
        .find(|row| row.0 == suffix)
        .and_then(|row| match &row.1 {
            Raw::Int(n) => Some(*n),
            Raw::Bytes(b) => std::str::from_utf8(b).ok()?.trim().parse().ok(),
        })
        .unwrap_or(0)
}

/// Satu dict per profil bernama; kolom `columns` dibaca dari tabel sebelahnya.
fn profiles(snmp: &dyn Snmp, table: u8, columns: &[(&str, u8)]) -> Vec<Value> {
    let walk = |column: u8| snmp.walk(&format!("{PROFILES}{table}.1.{column}"));
    let names = walk(2);
    let values: Vec<(&str, Vec<Row>)> = columns.iter().map(|&(key, c)| (key, walk(c))).collect();
    names
        .iter()
        .filter_map(|(suffix, name)| {
            let name = text(name);
            if name.is_empty() {
                return None;
            }
            let mut profile = json!({ "name": name });
            for (key, rows) in &values {
                profile[*key] = json!(number_at(rows, suffix));
            }
            Some(profile)
        })
        .collect()
}

/// VLAN dan profil lewat SNMP, dipakai bila CLI tak tersedia.
fn snmp_config(result: &mut Value, snmp: &dyn Snmp) {
    let vlans: Vec<Value> = snmp
        .walk(VLAN_NAME)
        .iter()
        .filter_map(|(suffix, name)| {
            let id = *suffix.last()?;
            (id != 1).then(|| json!({ "vlan_id": id, "name": text(name) }))
        })
        .collect();
    if !vlans.is_empty() {
        result["vlans"] = json!(vlans);
    }
    let columns = [
        ("fixed_bandwidth", 3),
        ("assured_bandwidth", 4),
        ("max_bandwidth", 5),
        ("type", 6),
    ];
    let tcont = profiles(snmp, 1, &columns);
    if !tcont.is_empty() {
        result["speed_profiles"] = json!({ "tcont": tcont, "traffic": [] });
    }
    let traffic = profiles(snmp, 2, &[("sir", 3), ("pir", 4)]);
    if !traffic.is_empty() {
        if result["speed_profiles"].is_null() {
            result["speed_profiles"] = json!({ "tcont": [], "traffic": [] });
        }
        result["speed_profiles"]["traffic"] = json!(traffic);
    }
}

/// Full sync ZTE C320. `cli` kosong bila Telnet/SSH OLT dimatikan, `snmp`
/// kosong bila SNMP dimatikan. C300 belum ditangani di sini.
pub fn full(snmp: Option<&dyn Snmp>, cli_send: Option<&mut Send>) -> Value {
    let mut result = json!({
        "system": {}, "onus": [], "chassis": {}, "success": false, "errors": [],
        "telnet_ok": false, "snmp_ok": false,
    });
    let mut signal = Map::new();
    if let Some(snmp) = snmp {
        result["system"] = snmp.system();
        result["snmp_ok"] = json!(true);
        signal = snmp.signal();
        result["success"] = json!(true);
    }
    let Some(send) = cli_send else {
        if let Some(snmp) = snmp {
            result["onus"] = json!(snmp.light());
            snmp_config(&mut result, snmp);
        }
        return result;
    };
    let chassis = chassis::chassis(&mut *send);
    let mut onus = cli::onus(&mut *send);
    enrich(&mut onus, &signal);
    result["telnet_ok"] = json!(true);
    result["success"] = json!(true);
    result["onus"] = json!(onus);
    result["vlans"] = json!(config::vlans(&mut *send));
    result["onu_types"] = json!(config::onu_types(&mut *send));
    result["speed_profiles"] = config::speed_profiles(&mut *send);
    result["wan_ip_profiles"] = json!(config::wan_ip_profiles(&mut *send));
    result["uplinks"] = json!(uplink::uplinks(&mut *send));
    let mut ports = Vec::new();
    for card in chassis["cards"].as_array().into_iter().flatten() {
        let kind = card["type"].as_str().unwrap_or("").to_uppercase();
        let offline = card["status"].as_str().unwrap_or("").contains("OFFLINE");
        if (kind.starts_with("GTG") || kind.starts_with("ETG")) && !offline {
            ports.extend(chassis::pon_ports(
                card["slot"].as_i64().unwrap_or(1),
                &mut *send,
            ));
        }
    }
    result["pon_ports"] = json!(ports);
    result["chassis"] = chassis;
    result
}

/// Lengkapi ONU dari CLI dengan daya optik SNMP, dicocokkan lewat serial.
pub fn enrich(onus: &mut [Value], signal: &Map<String, Value>) {
    for onu in onus {
        let status = onu["status"].as_str().unwrap_or("").to_lowercase();
        // SNMP menyimpan nilai lama untuk ONU yang tidak online.
        if status != "online" {
            for key in ["rx_power", "onu_rx_power", "tx_power"] {
                onu[key] = Value::Null;
            }
            continue;
        }
        // SNMP tidak mengenal ONU EPON.
        if onu["card_type"] == "epon" {
            continue;
        }
        let Some(found) = onu["serial_number"].as_str().and_then(|s| signal.get(s)) else {
            continue;
        };
        // RX/TX dari CLI lebih akurat; SNMP hanya cadangan.
        for key in ["rx_power", "tx_power"] {
            if onu[key].is_null() {
                onu[key] = found[key].clone();
            }
        }
        onu["onu_rx_power"] = found["onu_rx_power"].clone();
        onu["oper_state"] = json!(found["oper_state"]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync::zte_light::{signal, SIGNAL_TABLES};

    fn raw_value(value: &Value) -> Raw {
        match value.as_i64() {
            Some(n) => Raw::Int(n),
            None => Raw::Bytes(serde_json::from_value(value.clone()).unwrap()),
        }
    }

    struct Fake<'a>(&'a Value);

    impl Snmp for Fake<'_> {
        fn system(&self) -> Value {
            self.0["system"].clone()
        }
        fn signal(&self) -> Map<String, Value> {
            self.0["signal"].as_object().unwrap().clone()
        }
        fn light(&self) -> Vec<Value> {
            self.0["light"].as_array().unwrap().clone()
        }
        fn walk(&self, oid: &str) -> Vec<Row> {
            let rows = self.0["walks"][oid].as_array().into_iter().flatten();
            rows.map(|r| {
                (
                    serde_json::from_value(r[0].clone()).unwrap(),
                    raw_value(&r[1]),
                )
            })
            .collect()
        }
    }

    /// `poll_olt` utuh; fixture dibuat `tools/golden_poll.py`.
    #[test]
    fn poll_sama_dengan_python() {
        let file: Value =
            serde_json::from_str(include_str!("../../tests/golden/poll.json")).unwrap();
        let fake = Fake(&file["snmp"]);
        for case in file["cases"].as_array().unwrap() {
            let mut send = |command: &str, _| {
                Some(file["outputs"][command].as_str().unwrap_or("").to_string())
            };
            let snmp: Option<&dyn Snmp> = case["snmp"].as_bool().unwrap().then_some(&fake);
            let cli: Option<&mut Send> = if case["cli"].as_bool().unwrap() {
                Some(&mut send)
            } else {
                None
            };
            let got = full(snmp, cli);
            let want = case["want"].as_object().unwrap();
            for (key, value) in got.as_object().unwrap() {
                assert_eq!(Some(value), want.get(key), "{key}, kasus {}", case["name"]);
            }
            assert_eq!(
                got.as_object().unwrap().len(),
                want.len(),
                "{}",
                case["name"]
            );
        }
    }

    #[test]
    fn waktu_hidup() {
        assert_eq!(uptime_text(0), "");
        assert_eq!(uptime_text(9_006_100), "1 days 1 hours 1 minutes");
    }

    /// Fixture dan jawabannya dibuat `tools/golden_signal.py` dari kode Python.
    #[test]
    fn sama_dengan_python() {
        let cases: Value =
            serde_json::from_str(include_str!("../../tests/golden/signal.json")).unwrap();
        for case in cases.as_array().unwrap() {
            let raw: [Vec<Row>; 5] = SIGNAL_TABLES.map(|table| {
                let rows = case["tables"][table.to_string()].as_array().unwrap();
                rows.iter()
                    .map(|row| {
                        let suffix = serde_json::from_value(row[0].clone()).unwrap();
                        (suffix, raw_value(&row[1]))
                    })
                    .collect()
            });
            let found = signal(&raw);
            assert_eq!(
                Value::from(found.clone()),
                case["signal"],
                "{}",
                case["name"]
            );
            let mut onus = case["cli"].as_array().unwrap().clone();
            enrich(&mut onus, &found);
            assert_eq!(Value::from(onus), case["onus"], "onu {}", case["name"]);
        }
    }
}
