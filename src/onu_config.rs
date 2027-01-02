//! Konfigurasi ONU lewat Native ACS (onu_config.py): penemuan WLAN/PPPoE dari
//! parameter modem dan isi panel di halaman ONU. Hanya untuk ONU tanpa kunci
//! atau perubahan tertunda; penyelesaiannya dikerjakan Python.

use crate::{acs_config::natural, olt};
use rusqlite::{Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};
use std::collections::HashMap;

pub(crate) struct Wlan {
    pub(crate) key: String,
    pub(crate) ssid: Value,
    pub(crate) band: Option<&'static str>,
    pub(crate) passphrase_path: Option<String>,
}

pub(crate) struct Pppoe {
    pub(crate) username_path: String,
    pub(crate) username: Value,
    pub(crate) password_path: String,
}

/// Parameter satu perangkat, dalam urutan baris.
struct Params {
    order: Vec<String>,
    values: HashMap<String, Option<String>>,
}

fn params(conn: &Connection, device: i64) -> Sql<Params> {
    let mut stmt =
        conn.prepare("SELECT path, value FROM acs_parameters WHERE device_id = ?1 ORDER BY rowid")?;
    let mut rows = stmt.query([device])?;
    let mut out = Params {
        order: Vec::new(),
        values: HashMap::new(),
    };
    while let Some(r) = rows.next()? {
        let path: String = r.get(0)?;
        out.order.push(path.clone());
        out.values.insert(path, r.get(1)?);
    }
    Ok(out)
}

fn states(conn: &Connection, device: i64) -> Sql<HashMap<String, String>> {
    let mut stmt =
        conn.prepare("SELECT domain, raw_path FROM acs_device_state WHERE device_id = ?1")?;
    let rows = stmt.query_map([device], |r| {
        Ok((
            r.get(0)?,
            r.get::<_, Option<String>>(1)?.unwrap_or_default(),
        ))
    })?;
    rows.collect()
}

fn band(text: &str) -> Option<&'static str> {
    let t = text.to_lowercase().replace(' ', "");
    if t.contains("5g") || t.starts_with('5') {
        Some("5GHz")
    } else if t.contains("2.4") || t.contains("2,4") || t.starts_with('2') {
        Some("2.4GHz")
    } else {
        None
    }
}

fn pattern(text: &str) -> regex::Regex {
    regex::Regex::new(text).expect("pola tetap")
}

impl Params {
    fn has(&self, path: &str) -> bool {
        self.values.contains_key(path)
    }

    fn text(&self, path: &str) -> &str {
        self.values
            .get(path)
            .and_then(Option::as_deref)
            .unwrap_or_default()
    }

    fn value(&self, path: &str) -> Value {
        json!(self.values.get(path).cloned().flatten())
    }

    fn sorted(&self) -> Vec<&String> {
        let mut paths: Vec<&String> = self.order.iter().collect();
        paths.sort_by_cached_key(|p| natural(p));
        paths
    }
}

pub(crate) fn wlans(conn: &Connection, device: i64, model: &str) -> Sql<Vec<Wlan>> {
    let ps = params(conn, device)?;
    let state = states(conn, device)?;
    let mut out = Vec::new();
    if model == "tr098" {
        let rx =
            pattern(r"^(InternetGatewayDevice\.LANDevice\.\d+\.WLANConfiguration\.\d+\.)SSID$");
        for path in ps.sorted() {
            let Some(found) = rx.captures(path) else {
                continue;
            };
            let base = &found[1];
            let passphrase = [
                "PreSharedKey.1.KeyPassphrase",
                "PreSharedKey.1.PreSharedKey",
                "KeyPassphrase",
            ]
            .iter()
            .map(|c| format!("{base}{c}"))
            .find(|p| ps.has(p));
            let frequency = ps
                .order
                .iter()
                .find(|k| {
                    k.strip_prefix(base)
                        .is_some_and(|t| t.ends_with("FrequencyBand") && !t.contains('.'))
                })
                .and_then(|k| band(ps.text(k)));
            let frequency = frequency.or_else(|| {
                if state.get("wifi.ssid_24") == Some(path) {
                    Some("2.4GHz")
                } else {
                    (state.get("wifi.ssid_5") == Some(path)).then_some("5GHz")
                }
            });
            out.push(Wlan {
                key: path.clone(),
                ssid: ps.value(path),
                band: frequency,
                passphrase_path: passphrase,
            });
        }
    } else if model == "tr181" {
        let rx = pattern(r"^Device\.WiFi\.SSID\.(\d+)\.SSID$");
        let reference = pattern(r"^Device\.WiFi\.AccessPoint\.\d+\.SSIDReference$");
        let mut refs: HashMap<&str, &str> = HashMap::new();
        for path in ps.order.iter().filter(|k| reference.is_match(k)) {
            refs.insert(ps.text(path).trim_end_matches('.'), path);
        }
        for path in ps.sorted() {
            let Some(found) = rx.captures(path) else {
                continue;
            };
            let n = &found[1];
            let object = format!("Device.WiFi.SSID.{n}");
            let point = match refs.get(object.as_str()) {
                Some(key) => key.trim_end_matches("SSIDReference").to_string(),
                None => format!("Device.WiFi.AccessPoint.{n}."),
            };
            let passphrase = Some(format!("{point}Security.KeyPassphrase")).filter(|p| ps.has(p));
            let radio = ps
                .text(&format!("{object}.LowerLayers"))
                .trim_end_matches('.')
                .to_string();
            let frequency = Some(radio)
                .filter(|r| !r.is_empty())
                .and_then(|r| band(ps.text(&format!("{r}.OperatingFrequencyBand"))));
            out.push(Wlan {
                key: path.clone(),
                ssid: ps.value(path),
                band: frequency,
                passphrase_path: passphrase,
            });
        }
    }
    Ok(out)
}

pub(crate) fn pppoe(conn: &Connection, device: i64, model: &str) -> Sql<Option<Pppoe>> {
    let ps = params(conn, device)?;
    let chosen: Option<String> = states(conn, device)?.remove("wan.pppoe_username");
    let rx = pattern(if model == "tr098" {
        r"^InternetGatewayDevice\.WANDevice\.\d+\.WANConnectionDevice\.\d+\.WANPPPConnection\.\d+\.Username$"
    } else {
        r"^Device\.PPP\.Interface\.\d+\.Username$"
    });
    let mut candidates: Vec<&str> = chosen
        .iter()
        .map(String::as_str)
        .filter(|c| rx.is_match(c))
        .collect();
    candidates.extend(
        ps.sorted()
            .into_iter()
            .map(String::as_str)
            .filter(|k| rx.is_match(k) && !ps.text(k).is_empty()),
    );
    Ok(candidates
        .into_iter()
        .find(|c| ps.has(c))
        .map(|path| Pppoe {
            username_path: path.into(),
            username: ps.value(path),
            password_path: format!("{}Password", path.trim_end_matches("Username")),
        }))
}

/// `change_dict` dari satu baris acs_config_change.
pub(crate) fn change_dict(mut row: Map<String, Value>) -> Option<Value> {
    for key in ["expected", "previous"] {
        let stored = row.get(key).and_then(Value::as_str).unwrap_or_default();
        let parsed = if stored.is_empty() {
            json!({})
        } else {
            serde_json::from_str(stored).ok()?
        };
        row.insert(key.into(), parsed);
    }
    olt::utc(&mut row, "created_at", "Z");
    olt::utc(&mut row, "finished_at", "Z");
    Some(Value::Object(row))
}

pub(crate) const CHANGE: &str = "SELECT id, domain, status, detail, expected, previous, secrets,
     created_by, created_at, finished_at FROM acs_config_change";

/// `_config_view` untuk ONU tanpa kunci dan perubahan tertunda.
pub(crate) fn view(conn: &Connection, onu: i64, device: i64) -> Sql<Option<Value>> {
    let model: Option<String> = conn
        .query_row(
            "SELECT data_model FROM acs_devices WHERE id = ?1",
            [device],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    let model = model.unwrap_or_default();
    let wlans: Vec<Value> = wlans(conn, device, &model)?
        .into_iter()
        .map(|w| {
            json!({"key": w.key, "ssid": w.ssid, "band": w.band,
                "can_set_password": w.passphrase_path.is_some()})
        })
        .collect();
    let pppoe = pppoe(conn, device, &model)?.map(|p| json!({"username": p.username}));
    let mut owners = Map::new();
    for mut row in olt::rows(
        conn,
        "SELECT domain, method, changed_at, changed_by FROM onu_config_owner WHERE onu_id = ?1",
        [onu],
    )? {
        olt::utc(&mut row, "changed_at", "Z");
        let Some(domain) = row
            .remove("domain")
            .and_then(|d| d.as_str().map(String::from))
        else {
            return Ok(None);
        };
        owners.insert(domain, Value::Object(row));
    }
    let found = olt::rows(
        conn,
        &format!("{CHANGE} WHERE onu_id = ?1 ORDER BY id DESC LIMIT 10"),
        [onu],
    )?;
    let Some(changes) = found
        .into_iter()
        .map(change_dict)
        .collect::<Option<Vec<_>>>()
    else {
        return Ok(None);
    };
    Ok(Some(
        json!({"wlans": wlans, "pppoe": pppoe, "owners": owners, "lock": null,
        "changes": changes}),
    ))
}
