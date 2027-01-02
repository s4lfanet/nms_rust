//! Pindai ONU belum terdaftar lewat Telnet (POST /api/scan-unconfigured).
//! Mode SNMP, ONU EPON tanpa SN, atau pembacaan gagal → `None` (Python).

use crate::{
    admin::{self, Me, Reply},
    config::Config,
    olt_list::types_in_order,
    onu_cli::olt_cli,
    telnet::Telnet,
};
use regex::Regex;
use rusqlite::{Connection, Result as Sql};
use serde_json::{json, Map, Value};
use std::collections::{BTreeSet, HashMap};

pub(crate) struct Found {
    port: String,
    sn: String,
    vendor: String,
    model: String,
    id: Option<u64>,
    epon: bool,
}

pub(crate) fn vendor(sn: &str) -> String {
    let sn = sn.to_uppercase();
    for (prefix, name) in [
        ("FHTT", "Fiberhome"),
        ("FHTC", "Fiberhome"),
        ("FHHT", "Fiberhome"),
        ("HWTC", "Huawei"),
        ("HWTB", "Huawei"),
        ("HWTD", "Huawei"),
        ("HWT9", "Huawei"),
        ("ZTEG", "ZTE"),
        ("ZICG", "ZTE"),
        ("ZTES", "ZTE"),
        ("ZTEI", "ZTE"),
        ("ALCL", "Alcatel-Lucent"),
        ("ALCF", "Alcatel-Lucent"),
        ("ECRG", "ECI"),
        ("ECI0", "ECI"),
        ("UBNT", "Ubiquiti"),
        ("SCOM", "Sercomm"),
        ("CXNK", "Calix"),
        ("DLNK", "D-Link"),
        ("TPNK", "TP-Link"),
        ("GSWD", "Genexis"),
        ("SPEN", "Sagemcom"),
        ("PRTL", "Planet"),
    ] {
        if sn.starts_with(prefix) {
            return name.into();
        }
    }
    let head: String = sn.chars().take(4).collect();
    if head.chars().count() == 4 && head.chars().all(char::is_alphabetic) {
        head
    } else {
        "Unknown".into()
    }
}

/// Buang karakter kendali seperti Python.
fn clean(output: &str) -> String {
    output
        .chars()
        .filter(|c| matches!(c, '\t' | '\n' | '\r') || (*c >= ' ' && *c != '\u{ff}'))
        .collect()
}

fn nothing(lower: &str) -> bool {
    lower.trim().is_empty() || lower.contains("no unconfigured") || lower.contains("no related")
}

/// Baris data (bukan judul atau pemisah).
fn data_lines(output: &str) -> impl Iterator<Item = (&str, String)> {
    output.split('\n').map(str::trim).filter_map(|line| {
        let lower = line.to_lowercase();
        let header = ["oltindex", "onuindex", "f/s/p", "onuid", "onutype"];
        let skip = line.is_empty()
            || line.contains("---")
            || line.contains("===")
            || header.iter().any(|h| lower.contains(h))
            || ["pon port", "slot", "no "]
                .iter()
                .any(|p| lower.starts_with(p));
        (!skip).then_some((line, lower))
    })
}

struct Patterns {
    olt: Regex,
    onu: Regex,
    serial: Regex,
    hex_model: Regex,
}

impl Patterns {
    fn new() -> Option<Self> {
        Some(Self {
            olt: Regex::new(r"[ge]pon[_-]olt[_-](\d+/\d+/\d+)\s+(\S+)\s+(\S+)").ok()?,
            onu: Regex::new(r"[ge]pon-onu_(\d+/\d+/\d+):(\d+)").ok()?,
            serial: Regex::new(r"^[A-Z]{4}[0-9A-Fa-f]{4,}").ok()?,
            hex_model: Regex::new(r"^[A-Z]{4}[0-9A-Fa-f]+$").ok()?,
        })
    }

    /// Baris `gpon-olt_1/1/5 Model SN PW` (atau EPON).
    fn table(&self, line: &str, epon: bool) -> Option<Found> {
        let found = self.olt.captures(line)?;
        let (port, first, second) = (&found[1], &found[2], &found[3]);
        let serial = self.serial.is_match(first);
        let mac = first.len() == 12 && first.bytes().all(|b| b.is_ascii_hexdigit());
        let (mut sn, mut model) = if serial || (epon && mac) {
            (first.to_string(), second)
        } else {
            (second.to_string(), first)
        };
        if sn.len() < 8 || sn.eq_ignore_ascii_case("N/A") {
            if !epon {
                return None;
            }
            sn = format!("EPON-{}", port.replace('/', "-"));
        }
        if epon && model.eq_ignore_ascii_case("N/A") {
            model = "";
        }
        let lettered = sn.len() >= 4 && sn.bytes().take(4).all(|b| b.is_ascii_uppercase());
        Some(Found {
            port: port.to_string(),
            vendor: if !epon || lettered {
                vendor(&sn)
            } else {
                "Unknown".into()
            },
            model: if self.hex_model.is_match(model) {
                String::new()
            } else {
                model.to_string()
            },
            sn,
            id: None,
            epon,
        })
    }

    /// Baris `gpon-onu_1/1/5:1 SN unknown` (atau EPON).
    fn row(&self, line: &str, epon: bool) -> Option<Found> {
        let mut parts = line.split_whitespace();
        let (first, sn) = (parts.next()?, parts.next()?);
        let found = self.onu.captures(first)?;
        if sn.len() < 8 {
            return None;
        }
        let lettered = sn.bytes().take(4).all(|b| b.is_ascii_uppercase());
        Some(Found {
            port: found[1].to_string(),
            sn: sn.to_string(),
            vendor: if !epon || lettered {
                vendor(sn)
            } else {
                "Unknown".into()
            },
            model: String::new(),
            id: Some(found[2].parse().ok()?),
            epon,
        })
    }

    fn parse(&self, output: &str, epon_scan: bool, onus: &mut Vec<Found>) {
        for (line, lower) in data_lines(output) {
            let has = |name: &str| lower.contains(name);
            let found = if !epon_scan && (has("gpon-olt") || has("gpon_olt")) {
                self.table(line, false)
            } else if has("epon-olt") || has("epon_olt") {
                self.table(line, true)
            } else if !epon_scan && (has("gpon-onu") || has("gpon_onu")) {
                self.row(line, false)
            } else if has("epon-onu") || has("epon_onu") {
                self.row(line, true)
            } else if !epon_scan && line.contains('|') {
                let parts: Vec<&str> = line.split('|').map(str::trim).collect();
                (parts.len() >= 3 && parts[2].len() >= 8).then(|| Found {
                    port: parts[1].to_string(),
                    sn: parts[2].to_string(),
                    vendor: vendor(parts[2]),
                    model: parts
                        .get(3)
                        .filter(|m| **m != "-")
                        .map_or_else(String::new, ToString::to_string),
                    id: None,
                    epon: false,
                })
            } else {
                None
            };
            onus.extend(found);
        }
    }
}

pub(crate) fn unregistered(tn: &mut Telnet) -> Option<Vec<Found>> {
    let patterns = Patterns::new()?;
    let mut output = clean(&tn.command("show pon onu uncfg", 15)?);
    let lower = output.to_lowercase();
    if lower.trim().is_empty() || lower.contains("error") || lower.contains("%code") {
        output = clean(&tn.command("show gpon onu uncfg", 15)?);
    }
    let mut onus = Vec::new();
    if !nothing(&output.to_lowercase()) {
        patterns.parse(&output, false, &mut onus);
    }
    let epon = clean(&tn.command("show epon onu uncfg", 15)?);
    let lower = epon.to_lowercase();
    if !nothing(&lower) && !lower.contains("invalid input") && !lower.contains("error 20200") {
        patterns.parse(&epon, true, &mut onus);
    }
    // SN EPON dicari Python lewat MAC/SNMP.
    let blind = onus.iter().any(|o| o.epon && o.sn.starts_with("EPON-"));
    (!blind).then_some(onus)
}

/// ID kosong pertama pada port menurut OLT.
fn next_id(tn: &mut Telnet, port: &str, epon: bool) -> Option<u64> {
    let (command, kind) = if epon {
        (format!("show epon onu state epon-olt_{port}"), "epon")
    } else {
        (format!("show gpon onu baseinfo gpon-olt_{port}"), "gpon")
    };
    let output = tn.command(&command, 15)?;
    let pattern = Regex::new(&format!(r"{kind}-onu_\d+/\d+/\d+:(\d+)")).ok()?;
    let used: BTreeSet<u64> = output
        .split('\n')
        .filter_map(|line| pattern.captures(line)?[1].parse().ok())
        .collect();
    (1..=128).find(|id| !used.contains(id))
}

fn matched(model: &str, types: &[String]) -> String {
    if model.is_empty() || types.is_empty() {
        return String::new();
    }
    let model = model.to_uppercase();
    let find = |test: &dyn Fn(&str) -> bool| types.iter().find(|t| test(&t.to_uppercase()));
    let base = Regex::new(r"[V.]\d")
        .ok()
        .and_then(|r| r.split(&model).next().map(str::to_string))
        .unwrap_or_default();
    find(&|t| t == model)
        .or_else(|| find(&|t| model.starts_with(t)))
        .or_else(|| find(&|t| model.contains(t)))
        .or_else(|| {
            (!base.is_empty() && base != model)
                .then(|| find(&|t| t == base || base.starts_with(t)))
                .flatten()
        })
        .cloned()
        .unwrap_or_else(|| {
            let all = types.iter().any(|t| t.eq_ignore_ascii_case("all"));
            if all {
                "All".into()
            } else {
                String::new()
            }
        })
}

pub fn run(
    conn: &Connection,
    cfg: &Config,
    me: &Me,
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    let olt = data.get("olt_id").and_then(Value::as_i64);
    let mode = data.get("register_mode").and_then(Value::as_str);
    if !cfg.telnet || !me.has("add_onu") || !matches!(mode, None | Some("cli")) {
        return Ok(None);
    }
    let Some(cli) = olt.map(|id| olt_cli(conn, cfg, id)).transpose()?.flatten() else {
        return Ok(None);
    };
    let Some(mut tn) = cli.login() else {
        return Ok(None);
    };
    let Some(mut onus) = unregistered(&mut tn) else {
        return Ok(None);
    };
    let Some(output) = tn.long_command("show onu-type") else {
        return Ok(None);
    };
    let types: Vec<String> = types_in_order(&output).into_iter().map(|t| t.0).collect();
    let mut next: HashMap<String, u64> = HashMap::new();
    let mut list = Vec::new();
    for onu in &mut onus {
        let id = match onu.id.filter(|id| *id != 0) {
            Some(id) => id,
            None => {
                let id = match next.get(&onu.port) {
                    Some(id) => *id,
                    None => match next_id(&mut tn, &onu.port, onu.epon) {
                        Some(id) => id,
                        None => return Ok(None),
                    },
                };
                next.insert(onu.port.clone(), id + 1);
                id
            }
        };
        let mut entry = json!({
            "pon_port": onu.port,
            "sn": onu.sn,
            "vendor": onu.vendor,
            "model": onu.model,
            "onu_id": id,
            "matched_type": matched(&onu.model, &types),
        });
        if onu.epon {
            entry["is_epon"] = true.into();
        }
        list.push(entry);
    }
    let _ = tn.write("exit");
    Ok(admin::ok(
        json!({"success": true, "onus": list, "registered_types": types}),
    ))
}
