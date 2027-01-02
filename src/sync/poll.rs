//! Penggabungan hasil full sync (`snmp_collector.py::poll_olt`).

use serde_json::{json, Map, Value};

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
    use crate::sync::zte_light::{signal, Raw, Row, SIGNAL_TABLES};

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
                        let value = match row[1].as_i64() {
                            Some(n) => Raw::Int(n),
                            None => Raw::Bytes(serde_json::from_value(row[1].clone()).unwrap()),
                        };
                        (suffix, value)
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
