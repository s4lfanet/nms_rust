//! Bacaan lewat Telnet: running-config dan riwayat ONU, log, user CLI, dan
//! community SNMP OLT. Hanya perintah `show`. Aktif bila NMS_RUST_TELNET=1; kegagalan apa pun → Python.

use crate::{config::Config, olt, olt_list, telnet::Telnet};
use regex::Regex;
use rusqlite::{Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};

const KEYWORDS: [&str; 27] = [
    "vlan port ",
    "interface eth ",
    "tr069-mgmt",
    "pppoe ",
    "wan-ip ",
    "service ",
    "service-port ",
    "name ",
    "description ",
    "switchport ",
    "wifi ",
    "security-mgmt",
    "reboot",
    "restore",
    "firewall",
    "igmp",
    "pon-onu-mng ",
    "interface ",
    "!",
    "end",
    "ZXAN",
    "#",
    "ssid ctrl ",
    "ssid auth ",
    "interface wifi ",
    "wan ",
    "tcont ",
];

/// Sambung baris yang terpotong lebar terminal (_join_wrapped_lines).
fn dewrap(text: &str) -> String {
    let mut lines: Vec<String> = Vec::new();
    for line in text.split('\n') {
        let stripped = line.trim();
        let keyword =
            stripped.starts_with("gemport ") || KEYWORDS.iter().any(|k| stripped.starts_with(k));
        match lines.last_mut() {
            Some(last) if !stripped.is_empty() && !keyword => {
                *last = format!("{}{stripped}", last.trim_end());
            }
            _ => lines.push(line.to_string()),
        }
    }
    lines.join("\n")
}

/// Bagian `pon-onu-mng <iface>` dari running-config penuh.
fn section(global: &str, iface: &str) -> String {
    let header = format!("pon-onu-mng {iface}");
    let (mut out, mut inside) = (String::new(), false);
    for line in global.split('\n') {
        let stripped = line.trim();
        if stripped == header {
            inside = true;
        } else if inside
            && (stripped.starts_with("pon-onu-mng ") || stripped == "!" || stripped == "end")
        {
            if stripped == "!" {
                out.push_str(line);
                out.push('\n');
            }
            inside = false;
            continue;
        }
        if inside {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

fn part(header: &str, body: &str, skip: &str) -> Option<String> {
    let lines: Vec<String> = body
        .split('\n')
        .map(str::trim)
        .filter(|l| !l.is_empty() && *l != "!" && !l.starts_with(skip))
        .map(|l| format!("  {l}"))
        .collect();
    (!lines.is_empty()).then(|| format!("{header}\n{}\n!", lines.join("\n")))
}

fn gpon(tn: &mut Telnet, place: &str, id: i64) -> Option<String> {
    let olt_iface = format!("gpon-olt_{place}");
    let iface = format!("gpon-onu_{place}:{id}");
    let interface = dewrap(&tn.command(&format!("show running-config interface {iface}"), 15)?);
    let mut mng = tn.command(&format!("show running-config pon-onu-mng {iface}"), 15)?;
    if mng.contains("%Error") || mng.contains("Invalid") {
        mng = section(&tn.long_command("show running-config")?, &iface);
    }
    let port = tn.command(&format!("show running-config interface {olt_iface}"), 10)?;
    let mut parts = Vec::new();
    let wanted = format!("onu {id}");
    if let Some(line) = port
        .split('\n')
        .map(str::trim)
        .find(|l| l.contains(&wanted))
    {
        parts.push(format!("interface {olt_iface}\n  {line}\n!"));
    }
    parts.extend(part(
        &format!("interface {iface}"),
        &interface,
        "interface gpon-onu",
    ));
    parts.extend(part(&format!("pon-onu-mng {iface}"), &mng, "pon-onu-mng"));
    Some(if parts.is_empty() {
        format!("(no running config for {iface})")
    } else {
        parts.join("\n")
    })
}

pub(crate) struct Target {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) user: String,
    pub(crate) password: String,
    pub(crate) place: String,
    pub(crate) id: i64,
    pub(crate) epon: bool,
}

pub(crate) fn target(conn: &Connection, cfg: &Config, onu: i64) -> Sql<Option<Target>> {
    conn.query_row(
        "SELECT o.ip_address, o.telnet_port, o.cli_username, o.cli_password,
                u.frame, u.slot, u.port, u.onu_id, u.card
         FROM onus u JOIN olts o ON o.id = u.olt_id
         WHERE u.id = ?1 AND o.telnet_enabled = 1 AND COALESCE(o.ssh_enabled, 0) = 0
           AND lower(COALESCE(NULLIF(o.vendor, ''), 'zte')) = 'zte'
           AND u.frame IS NOT NULL AND u.slot IS NOT NULL AND u.port IS NOT NULL
           AND u.onu_id IS NOT NULL",
        [onu],
        |r| {
            let text =
                |i| Ok::<_, rusqlite::Error>(r.get::<_, Option<String>>(i)?.unwrap_or_default());
            let port = r
                .get::<_, Option<i64>>(1)?
                .filter(|p| *p != 0)
                .unwrap_or(23);
            Ok(Target {
                host: text(0)?,
                port: u16::try_from(port).unwrap_or(23),
                user: text(2)?,
                password: olt::decrypt(cfg, &text(3)?),
                place: format!(
                    "{}/{}/{}",
                    r.get::<_, i64>(4)?,
                    r.get::<_, i64>(5)?,
                    r.get::<_, i64>(6)?
                ),
                id: r.get(7)?,
                epon: text(8)?.eq_ignore_ascii_case("epon"),
            })
        },
    )
    .optional()
}

pub fn running_config(conn: &Connection, cfg: &Config, onu: i64) -> Sql<Option<Value>> {
    if !cfg.telnet {
        return Ok(None);
    }
    let Some(t) = target(conn, cfg, onu)? else {
        return Ok(None);
    };
    let read = || {
        let mut tn = Telnet::login(&t.host, t.port, &t.user, &t.password)?;
        let config = if t.epon {
            let iface = format!("epon-onu_{}:{}", t.place, t.id);
            tn.command(&format!("show running-config interface {iface}"), 12)?
                .trim()
                .to_string()
        } else {
            gpon(&mut tn, &t.place, t.id)?
        };
        let _ = tn.write("exit");
        Some(config)
    };
    Ok(read().map(|config| {
        let config = if config.is_empty() {
            "No config available".to_string()
        } else {
            config
        };
        json!({"success": true, "config": config})
    }))
}

pub(crate) struct Cli {
    host: String,
    port: u16,
    user: String,
    password: String,
}

impl Cli {
    pub(crate) fn login(&self) -> Option<Telnet> {
        Telnet::login(&self.host, self.port, &self.user, &self.password)
    }
}

/// OLT ZTE dengan Telnet (bukan SSH) dan username terisi.
pub(crate) fn olt_cli(conn: &Connection, cfg: &Config, id: i64) -> Sql<Option<Cli>> {
    conn.query_row(
        "SELECT ip_address, telnet_port, cli_username, cli_password FROM olts
         WHERE id = ?1 AND telnet_enabled = 1 AND COALESCE(ssh_enabled, 0) = 0
           AND lower(COALESCE(NULLIF(vendor, ''), 'zte')) = 'zte'
           AND COALESCE(cli_username, '') != ''",
        [id],
        |r| {
            let text =
                |i| Ok::<_, rusqlite::Error>(r.get::<_, Option<String>>(i)?.unwrap_or_default());
            let port = r
                .get::<_, Option<i64>>(1)?
                .filter(|p| *p != 0)
                .unwrap_or(23);
            Ok(Cli {
                host: text(0)?,
                port: u16::try_from(port).unwrap_or(23),
                user: text(2)?,
                password: olt::decrypt(cfg, &text(3)?),
            })
        },
    )
    .optional()
}

#[derive(Clone, PartialEq, Debug)]
pub enum OltRead {
    Users,
    Communities,
    Logs {
        kind: String,
        limit: usize,
    },
    Optical(i64),
    Fan,
    LiveTraffic,
    /// `true`: hanya nama (`/api/onu-types`).
    OnuTypes(bool),
    Vlans,
    PonPorts,
    PonStats(i64),
}

/// Parameter log yang tidak lazim → None (Python).
pub fn logs(query: Option<&str>) -> Option<OltRead> {
    let (mut kind, mut limit) = (None, None);
    for (key, value) in form_urlencoded::parse(query.unwrap_or("").as_bytes()) {
        // Flask memakai nilai pertama.
        match key.as_ref() {
            "type" if kind.is_none() => kind = Some(value.into_owned()),
            "lines" if limit.is_none() => {
                let digits = value.len() <= 6 && value.bytes().all(|b| b.is_ascii_digit());
                limit = Some(digits.then(|| value.parse::<usize>().ok()).flatten()?);
            }
            _ => {}
        }
    }
    Some(OltRead::Logs {
        kind: kind.unwrap_or_else(|| "alarmlog".into()),
        limit: limit.unwrap_or(200).min(2000),
    })
}

fn users(output: &str) -> Vec<Value> {
    let (mut data, mut seen, mut found) = (false, Vec::new(), Vec::new());
    for line in output.split('\n').map(str::trim) {
        if line.starts_with("---") && line.len() > 10 {
            data = true;
            continue;
        }
        let lower = line.to_lowercase();
        if !data
            || matches!(line, "" | "Enable" | "status")
            || ["suspend", "cli user", "name "]
                .iter()
                .any(|p| lower.starts_with(p))
        {
            continue;
        }
        let number = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 4 && number(parts[1]) && !seen.contains(&parts[0]) {
            seen.push(parts[0]);
            let level = if number(parts[2]) { parts[2] } else { "" };
            found.push(json!({"username": parts[0], "level": level}));
        }
    }
    found
}

fn communities(output: &str) -> Vec<Value> {
    let mut found: Vec<Value> = Vec::new();
    for line in output.split('\n') {
        if !line.to_lowercase().contains("snmp-server community") {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        let Some(at) = parts
            .iter()
            .position(|p| p.eq_ignore_ascii_case("community"))
        else {
            continue;
        };
        let Some(name) = parts.get(at + 1) else {
            continue;
        };
        let rw = parts.last().is_some_and(|p| p.eq_ignore_ascii_case("rw"));
        let entry = json!({"community": name, "access": if rw { "rw" } else { "ro" }});
        if !found.contains(&entry) {
            found.push(entry);
        }
    }
    found
}

pub fn olt_read(conn: &Connection, cfg: &Config, id: i64, what: &OltRead) -> Sql<Option<Value>> {
    if !cfg.telnet {
        return Ok(None);
    }
    // 0: OLT pertama, seperti `OLT.query.first()`.
    let id = if id == 0 {
        let first = conn
            .query_row("SELECT id FROM olts LIMIT 1", [], |r| r.get(0))
            .optional()?;
        let Some(first) = first else {
            return Ok(None);
        };
        first
    } else {
        id
    };
    let Some(cli) = olt_cli(conn, cfg, id)? else {
        return Ok(None);
    };
    match what {
        OltRead::OnuTypes(names) => return Ok(olt_list::onu_types(&cli, *names)),
        OltRead::Vlans => return Ok(olt_list::vlans(&cli)),
        OltRead::PonPorts => return olt_list::pon_ports(conn, &cli, id),
        OltRead::PonStats(slot) => return Ok(olt_list::pon_stats(&cli, *slot)),
        OltRead::Optical(port) => return optical(conn, &cli, id, *port),
        OltRead::Fan => return fan(conn, &cli, id),
        OltRead::LiveTraffic => return live_traffic(conn, &cli, id),
        _ => {}
    }
    let read = || {
        let mut tn = cli.login()?;
        let body = match what {
            OltRead::Users => {
                let raw = tn.command("show username", 10)?;
                json!({"success": true, "users": users(&raw), "raw": raw})
            }
            OltRead::Communities => {
                let raw = tn.long_command("show running-config")?;
                json!({"success": true, "communities": communities(&raw), "raw": raw})
            }
            OltRead::Logs { kind, limit } => {
                let command = match kind.as_str() {
                    "cmdlog" => "show log cmdlog",
                    "snmplog" => "show log snmplog",
                    _ => "show log alarmlog",
                };
                let output = tn.command(command, 30)?;
                let lines: Vec<&str> = output
                    .split('\n')
                    .filter(|l| {
                        !l.trim().is_empty()
                            && !l.starts_with("Max ")
                            && !l.starts_with("Current ")
                            && !l.trim().starts_with('%')
                    })
                    .collect();
                // lines=0 berarti semua (perilaku potongan Python).
                let skip = if *limit == 0 {
                    0
                } else {
                    lines.len().saturating_sub(*limit)
                };
                json!({
                    "success": true, "type": kind, "total_lines": lines.len(),
                    "lines": &lines[skip..],
                })
            }
            _ => return None,
        };
        let _ = tn.write("exit");
        Some(body)
    };
    Ok(read())
}

fn events(output: &str, either: bool) -> Vec<Value> {
    let stamp = r"(\d{4}-\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2})";
    let (Ok(first), Ok(second)) = (
        Regex::new(&format!(r"^{stamp}\s+(.*)")),
        Regex::new(&format!(r"^(\S+)\s+{stamp}")),
    ) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for line in output.split('\n').map(str::trim) {
        if either && (line.is_empty() || line.contains("---") || line.contains("History")) {
            continue;
        }
        if let Some(m) = first.captures(line) {
            found.push(json!({"timestamp": m[1].trim(), "status": m[2].trim()}));
        } else if let Some(m) = second.captures(line).filter(|_| either) {
            found.push(json!({"timestamp": m[2].trim(), "status": m[1].trim()}));
        }
    }
    found
}

pub fn history(conn: &Connection, cfg: &Config, onu: i64) -> Sql<Option<Value>> {
    if !cfg.telnet {
        return Ok(None);
    }
    let Some(t) = target(conn, cfg, onu)? else {
        return Ok(None);
    };
    if t.epon {
        return Ok(None);
    }
    let read = || {
        let mut tn = Telnet::login(&t.host, t.port, &t.user, &t.password)?;
        let iface = format!("gpon-onu_{}:{}", t.place, t.id);
        let mut found = events(
            &tn.command(&format!("show gpon onu history {iface}"), 10)?,
            true,
        );
        if found.is_empty() {
            let log = tn.command(&format!("show gpon onu event-log {iface}"), 10)?;
            found = events(&log, false);
        }
        found.truncate(10);
        let _ = tn.write("exit");
        Some(json!({"success": true, "events": found}))
    };
    Ok(read())
}

/// Nilai modul optik tanpa satuan dalam kurung.
fn optical_values(output: &str) -> Option<Map<String, Value>> {
    let pair = Regex::new(r"(\S+(?:-\S+)*)\s*:\s*(.+?)(?:\s{2,}|\s*$)").ok()?;
    let unit = Regex::new(r"\s*\([^)]*\)\s*").ok()?;
    let mut found = Map::new();
    for line in output.split('\n').map(str::trim) {
        for m in pair.captures_iter(line) {
            let key = m[1].trim().to_lowercase();
            let value = unit.replace_all(m[2].trim(), "").trim().to_string();
            if value.is_empty() || value == "N/A" {
                continue;
            }
            let has = |text: &str| key.contains(text);
            let live = !has("upper") && !has("lower");
            let name = if has("vendor-name") {
                "vendor"
            } else if has("vendor-pn") {
                "type"
            } else if has("vendor-sn") {
                "serial"
            } else if has("wavelength") {
                "wavelength"
            } else if has("connector") {
                "connector"
            } else if has("trans-distance") {
                "distance"
            } else if has("rxpower") && live {
                "rx_power"
            } else if has("txpower") && live {
                "tx_power"
            } else if has("txbias") {
                "bias_current"
            } else if has("temperature") && live {
                "temperature"
            } else if has("supply-vol") {
                "voltage"
            } else {
                continue;
            };
            found.insert(name.into(), json!(value));
        }
    }
    Some(found)
}

fn optical(conn: &Connection, cli: &Cli, olt: i64, port: i64) -> Sql<Option<Value>> {
    let name: Option<Option<String>> = conn
        .query_row(
            "SELECT port_name FROM olt_pon_ports WHERE id = ?1 AND olt_id = ?2",
            [port, olt],
            |r| r.get(0),
        )
        .optional()?;
    let Some(Some(name)) = name else {
        return Ok(None);
    };
    let read = || {
        let mut tn = cli.login()?;
        let output = tn.command(&format!("show interface optical-module-info {name}"), 10)?;
        let _ = tn.write("exit");
        let sfp = if !output.contains("%Error") && output.contains("Optical module") {
            optical_values(&output)?
        } else {
            Map::new()
        };
        Some(json!({"success": true, "optical": sfp}))
    };
    Ok(read())
}

/// fan_config.parse_show_fan; None bila bukan format C300/C320.
pub(crate) fn show_fan(text: &str) -> Option<Value> {
    let first = |pattern: &str| {
        let found = Regex::new(&format!(r"(?m)^\s*{pattern}")).ok()?;
        Some(found.captures(text)?[1].to_string())
    };
    let four = |list: String| {
        let numbers: Vec<i64> = list
            .split_whitespace()
            .map(|n| n.trim_end_matches('%').parse().ok())
            .collect::<Option<_>>()?;
        (numbers.len() == 4).then_some(numbers)
    };
    let temps = four(first(r"TemperatureThreshold\s*:\s*((?:\d+\s+){3}\d+)")?)?;
    let percents = four(first(r"FanSpeedLevelPercent\s*:\s*((?:\d+%\s+){3}\d+%)")?)?;
    let number = |pattern| first(pattern).and_then(|v| v.parse::<i64>().ok());
    let units = Regex::new(r"(?m)^\s*(\d+)\s+(\d+)\s+(\d+)\s*$").ok()?;
    let units: Vec<Value> = units
        .captures_iter(text)
        .map(|m| {
            Some(json!({
                "unit": m[1].parse::<i64>().ok()?,
                "level": m[2].parse::<i64>().ok()?,
                "rpm": m[3].parse::<i64>().ok()?,
            }))
        })
        .collect::<Option<_>>()?;
    Some(json!({
        "control_type": first(r"FanControlType\s*:\s*(\S+)").unwrap_or_default(),
        "temps": temps,
        "percents": percents,
        "env_temp": number(r"Environment Temperature\s*:\s*(-?\d+)"),
        "fan_temp": number(r"Fan Temperature\s*:\s*(-?\d+)"),
        "board_status": first(r"Upper Fanboard Status\s*:\s*(\S+)").unwrap_or_default(),
        "units": units,
    }))
}

fn fan(conn: &Connection, cli: &Cli, olt: i64) -> Sql<Option<Value>> {
    let model: String = conn.query_row(
        "SELECT upper(COALESCE(model, '')) FROM olts WHERE id = ?1",
        [olt],
        |r| r.get(0),
    )?;
    let c320 = model.contains("C320");
    if !c320 && !model.contains("C300") {
        return Ok(None);
    }
    let limits = if c320 {
        json!({
            "min_pct": 10, "max_pct": 100, "min_top_pct": 30, "min_temp": 10, "max_temp": 70,
            "pct_ranges": [[10, 97], [11, 98], [12, 99], [13, 100]],
            "temp_ranges": [[10, 55], [15, 60], [20, 65], [25, 70]],
        })
    } else {
        json!({"min_pct": 5, "max_pct": 100, "min_top_pct": 30, "min_temp": 10, "max_temp": 70})
    };
    let read = || {
        let mut tn = cli.login()?;
        let config = show_fan(&tn.command("show fan", 15)?)?;
        let _ = tn.write("exit");
        Some(json!({"success": true, "config": config, "limits": limits}))
    };
    Ok(read())
}

/// Laju dan total byte dari `show interface` uplink.
fn rates(output: &str, id: i64, name: &str) -> Option<Value> {
    let rate = Regex::new(r":\s+(\d+)\s+(Bps|Kbps|Mbps|Gbps)").ok()?;
    let input = Regex::new(r"input\s+([\d.]+)%").ok()?;
    let out = Regex::new(r"output\s+([\d.]+)%").ok()?;
    let bytes = Regex::new(r"Bytes\s*:\s*(\d+)").ok()?;
    let (mut in_rate, mut out_rate) = ("0 Bps".to_string(), "0 Bps".to_string());
    let (mut in_util, mut out_util) = ("0%".to_string(), "0%".to_string());
    let mut totals: Vec<u64> = Vec::new();
    if !output.trim().is_empty() && !output.contains("%Error") {
        for line in output.split('\n').map(str::trim) {
            let lower = line.to_lowercase();
            let speed = || rate.captures(line).map(|m| format!("{} {}", &m[1], &m[2]));
            if lower.contains("input rate") && lower.contains("seconds") {
                in_rate = speed().unwrap_or(in_rate);
            } else if lower.contains("output rate") && lower.contains("seconds") {
                out_rate = speed().unwrap_or(out_rate);
            } else if lower.contains("utilization") {
                if let Some(m) = input.captures(line) {
                    in_util = format!("{}%", &m[1]);
                }
                if let Some(m) = out.captures(line) {
                    out_util = format!("{}%", &m[1]);
                }
            } else if line.contains("Packets") && line.contains("Bytes") {
                if let Some(m) = bytes.captures(line) {
                    totals.push(m[1].parse().ok()?);
                }
            }
        }
    }
    let total = |i: usize| totals.get(i).copied().unwrap_or(0);
    Some(json!({
        "id": id, "port_name": name,
        "in_rate_str": in_rate, "out_rate_str": out_rate,
        "in_util": in_util, "out_util": out_util,
        "total_in": total(0), "total_out": total(1),
    }))
}

fn live_traffic(conn: &Connection, cli: &Cli, olt: i64) -> Sql<Option<Value>> {
    let rows: Vec<(i64, Option<String>)> = conn
        .prepare("SELECT id, port_name FROM olt_uplinks WHERE olt_id = ?1 ORDER BY port_number")?
        .query_map([olt], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Sql<_>>()?;
    let now = crate::web::now();
    if rows.is_empty() {
        return Ok(Some(json!({"success": true, "uplinks": [], "ts": now})));
    }
    let read = || {
        let mut tn = cli.login()?;
        let mut ports = Vec::new();
        for (id, name) in &rows {
            let Some(name) = name.as_deref().filter(|n| !n.is_empty()) else {
                continue;
            };
            let output = tn.command(&format!("show interface {name}"), 10)?;
            ports.push(rates(&output, *id, name)?);
        }
        let _ = tn.write("exit");
        Some(json!({"success": true, "uplinks": ports, "ts": crate::web::now()}))
    };
    Ok(read())
}

#[cfg(test)]
mod tests {
    #[test]
    fn show_fan_format_c300() {
        let text = "FanControlType : temp\nTemperatureThreshold : 25 33 39 45\nFanSpeedLevelPercent : 20% 40% 60% 80%\nEnvironment Temperature : 31\n 1   2   4300\n";
        let parsed = super::show_fan(text).expect("terbaca");
        assert_eq!(parsed["temps"], serde_json::json!([25, 33, 39, 45]));
        assert_eq!(parsed["percents"], serde_json::json!([20, 40, 60, 80]));
    }
}
