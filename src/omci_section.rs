//! POST /api/onu/<id>/section-config: WiFi, LAN, VEIP, TR069, dan ACL lewat
//! pon-onu-mng, dengan kunci dan kepemilikan konfigurasi yang sama.
//! Berbeda dari Python: tidak memicu sync ringan sesudahnya (poller yang
//! memperbarui status), dan sandi tidak ikut ditulis ke log atau pesan galat.

use crate::admin::{self, Me, Note, Reply};
use crate::config::Config;
use crate::omci_wan::{self as omci, answer, text, Lock, Onu, Session};
use crate::onu_cli::olt_cli;
use rusqlite::{params, Connection, Result as Sql};
use serde_json::{json, Map, Value};

type Fields = Map<String, Value>;

/// Nilai terisi menurut Python: teks tidak kosong atau angka bukan nol.
fn given(data: &Fields, key: &str) -> Option<String> {
    Some(text(data, key, "")).filter(|v| !v.is_empty() && omci::truthy(data, key))
}

struct Job<'a> {
    cli: Session,
    path: String,
    last: Option<String>,
    cfg: &'a Fields,
}

impl Job<'_> {
    fn open(&mut self) -> Result<(), String> {
        self.cli.run("configure terminal")?;
        self.cli.run(&format!("pon-onu-mng {}", self.path))?;
        Ok(())
    }

    /// Kirim satu perintah; Ok(true) = diterima. `optional` = varian yang boleh
    /// ditolak sintaksnya oleh firmware tertentu.
    fn check(&mut self, command: &str, optional: bool) -> Result<bool, String> {
        let Some(why) = self.cli.run(command)? else {
            return Ok(true);
        };
        let low = why.to_lowercase();
        if low.contains("does not exist") {
            return Ok(true);
        }
        let limit = ["%code 63990", "ont return error", "%error 20202"];
        let syntax = ["%error 20201", "invalid input", "invalid command"];
        let tolerated = limit.iter().any(|m| low.contains(m))
            || (optional && syntax.iter().any(|m| low.contains(m)));
        if !tolerated {
            self.last = Some(why);
        }
        Ok(false)
    }

    fn wifi_delete(&mut self, ssid: i64) -> Result<(), String> {
        self.open()?;
        self.check(&format!("no ssid ctrl wifi_0/{ssid} name"), true)?;
        for tail in ["no-auth", "encrypt none", "no-key"] {
            self.check(&format!("ssid auth wpa wifi_0/{ssid} {tail}"), true)?;
        }
        self.cli.run(&format!("no vlan port wifi_0/{ssid} mode"))?;
        Ok(())
    }

    fn wifi(&mut self, ssid: i64) -> Result<(), String> {
        let cfg = self.cfg;
        let mode = text(cfg, "wifiMode", "N/A");
        let status = text(cfg, "wifiStatus", "enable");
        let vlan = given(cfg, "vlan");
        let port = format!("wifi_0/{ssid}");
        self.open()?;
        if status == "disable" {
            self.check(&format!("interface {port} state lock"), false)?;
        } else {
            self.check(&format!("interface {port} state unlock"), true)?;
        }
        if status == "enable" && mode != "N/A" {
            self.cli.run(&format!("no vlan port {port} mode"))?;
            match (mode.as_str(), &vlan) {
                ("Access", Some(v)) => {
                    self.check(&format!("vlan port {port} mode tag vlan {v}"), false)?;
                }
                ("Hybrid", Some(v)) => {
                    self.check(&format!("vlan port {port} mode hybrid def-vlan {v}"), false)?;
                }
                ("Trunk", _) => {
                    self.check(&format!("vlan port {port} mode trunk"), false)?;
                }
                _ => {}
            }
            if let Some(priority) = given(cfg, "priority").filter(|p| p != "0") {
                self.check(&format!("vlan port {port} priority {priority}"), true)?;
            }
        } else if mode == "N/A" || status == "disable" {
            self.cli.run(&format!("no vlan port {port} mode"))?;
        }
        let name = ssid_name(cfg);
        if !name.is_empty() {
            self.check(&format!("ssid ctrl {port} name {name}"), false)?;
        }
        let auth = text(cfg, "ssid_auth_type", "").trim().to_string();
        let key = text(cfg, "ssid_password", "").trim().to_string();
        if ["wpa2-psk", "wpa-psk", "wpa-wpa2-psk"].contains(&auth.as_str()) && !key.is_empty() {
            for tail in [auth, "encrypt aes".to_string(), format!("key {key}")] {
                self.check(&format!("ssid auth wpa {port} {tail}"), false)?;
            }
        } else if auth == "open" {
            // Tiap firmware menerima bentuk "open" yang berbeda; cukup satu.
            let mut accepted = false;
            for command in [
                format!("ssid auth wpa {port} no-auth"),
                format!("ssid auth wpa {port} encrypt none"),
                format!("ssid auth wpa {port} no-key"),
                format!("ssid auth wep {port} open-system"),
            ] {
                accepted |= self.check(&command, true)?;
            }
            if !accepted {
                self.last = Some(format!(
                    "ONU firmware rejected all open-auth commands for {port}"
                ));
            }
        }
        Ok(())
    }

    fn lan(&mut self, index: i64) -> Result<(), String> {
        let cfg = self.cfg;
        let mode = text(cfg, "lanMode", "Access");
        let status = text(cfg, "lanStatus", "enable");
        let port = format!("eth_0/{index}");
        self.open()?;
        if let Some(vlan) = given(cfg, "access_vlan") {
            self.cli.run(&format!("no vlan port {port} mode"))?;
            let kind = match mode.as_str() {
                "Access" => Some(format!("tag vlan {vlan}")),
                "Trunk" => Some("trunk".to_string()),
                "Hybrid" => Some(format!("hybrid def-vlan {vlan}")),
                _ => None,
            };
            if let Some(kind) = kind {
                self.check(&format!("vlan port {port} mode {kind}"), false)?;
            }
        }
        let state = if status == "enable" { "unlock" } else { "lock" };
        self.check(&format!("interface eth {port} state {state}"), false)?;
        Ok(())
    }

    fn veip(&mut self, index: i64) -> Result<(), String> {
        let mode = text(self.cfg, "mode", "hybrid").to_lowercase();
        self.open()?;
        self.check(&format!("vlan port veip_{index} mode {mode}"), false)?;
        Ok(())
    }

    fn tr069(&mut self) -> Result<(), String> {
        let cfg = self.cfg;
        self.open()?;
        if text(cfg, "tr069Status", "enable") == "disable" {
            self.check("tr069-mgmt 1 state lock", false)?;
            return Ok(());
        }
        self.check("tr069-mgmt 1 state unlock", false)?;
        if let Some(url) = given(cfg, "acs_url") {
            let mut command = format!("tr069-mgmt 1 acs {url} validate basic");
            for key in ["username", "password"] {
                if let Some(value) = given(cfg, key) {
                    command += &format!(" {key} {value}");
                }
            }
            self.check(&command, false)?;
        }
        let vlan = text(cfg, "vlan", "");
        if ["untag", "none", "0", ""].contains(&vlan.to_lowercase().as_str()) {
            self.check("tr069-mgmt 1 untag", false)?;
        } else {
            let priority = text(cfg, "priority", "0");
            self.check(
                &format!("tr069-mgmt 1 tag pri {priority} vlan {vlan}"),
                false,
            )?;
        }
        Ok(())
    }

    fn acl(&mut self, raw: i64, delete: bool) -> Result<(), String> {
        let index = if raw > 0 { raw } else { 1 };
        self.open()?;
        if delete {
            self.cli.run(&format!("no security-mgmt {index}"))?;
            return Ok(());
        }
        let mode = text(self.cfg, "mode", "forward").to_lowercase();
        let mode = if ["forward", "allow", "permit"].contains(&mode.as_str()) {
            "forward"
        } else {
            "block"
        };
        let mut protocols: Vec<String> = text(self.cfg, "service_list", "HTTP")
            .to_uppercase()
            .split(',')
            .filter_map(|service| match service.trim() {
                "" => None,
                "HTTP" | "WEB" => Some("web".to_string()),
                other => Some(other.to_lowercase()),
            })
            .collect();
        if protocols.is_empty() {
            protocols.push("web".to_string());
        }
        let base = format!("security-mgmt {index} state enable mode {mode}");
        let unsupported = |why: &str| {
            let low = why.to_lowercase();
            ["return error", "%code", "%error"]
                .iter()
                .any(|m| low.contains(m))
        };
        match self
            .cli
            .run(&format!("{base} protocol {}", protocols.join(" ")))?
        {
            Some(why) if unsupported(&why) => {
                // Firmware tanpa parameter protocol: coba bentuk sederhana.
                if let Some(again) = self.cli.run(&base)? {
                    self.last = Some(if unsupported(&again) {
                        "ONU firmware does not support ACL/Remote Access (security-mgmt)".into()
                    } else {
                        again
                    });
                }
            }
            Some(why) => self.last = Some(why),
            None => {}
        }
        Ok(())
    }
}

fn ssid_name(cfg: &Fields) -> String {
    text(cfg, "ssid_name", "").trim().replace(' ', "_")
}

fn number(value: &Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_str()?.trim().parse().ok())
}

/// Simpan perubahan SSID ke onus.wifi_config seperti Python.
fn save_wifi(conn: &Connection, onu: i64, ssid: i64, entry: Option<Value>) -> Sql<()> {
    let stored: Option<String> =
        conn.query_row("SELECT wifi_config FROM onus WHERE id = ?1", [onu], |r| {
            r.get(0)
        })?;
    let mut config: Fields = stored
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let mut ssids = config
        .get("ssids")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    let same = |s: &Value| s.get("ssid_num").and_then(number).unwrap_or(0) == ssid;
    match entry {
        None => ssids.retain(|s| !same(s)),
        Some(entry) => match ssids.iter().position(same) {
            Some(at) => ssids[at] = entry,
            None => ssids.push(entry),
        },
    }
    config.insert("ssids".into(), Value::Array(ssids));
    conn.execute(
        "UPDATE onus SET wifi_config = ?1 WHERE id = ?2",
        params![Value::Object(config).to_string(), onu],
    )?;
    Ok(())
}

pub fn run(conn: &Connection, cfg: &Config, me: &Me, id: i64, data: &Fields) -> Sql<Option<Reply>> {
    if !cfg.telnet || !me.has("configure_onu") {
        return Ok(None);
    }
    let section = text(data, "section", "");
    let empty = Fields::new();
    let fields = match data.get("data") {
        None => &empty,
        Some(Value::Object(fields)) => fields,
        Some(_) => return Ok(None),
    };
    let Some(raw) = data.get("index").map_or(Some(0), Value::as_i64) else {
        return Ok(None);
    };
    let ssid = match fields.get("ssid_num") {
        None => raw + 1,
        Some(value) => match number(value) {
            Some(n) => n,
            None => return Ok(None),
        },
    };
    if !["wifi", "lan", "veip", "tr069", "acl"].contains(&section.as_str()) {
        return Ok(None);
    }
    let Some(onu) = omci::load(conn, id)? else {
        return Ok(None);
    };
    let Some(cli) = olt_cli(conn, cfg, onu.olt)? else {
        return Ok(None);
    };
    let domain = matches!(section.as_str(), "wifi" | "lan").then_some(section.as_str());
    if let Some(domain) = domain {
        if let Some(conflict) = omci::owner_conflict(conn, id, domain, data)? {
            return Ok(Some(conflict));
        }
    }
    match omci::acquire(conn, id, me, "POST section-config")? {
        Lock::Held => {}
        Lock::Busy(reply) => return Ok(reply),
        Lock::Python => return Ok(None),
    }
    let action = text(data, "action", "save");
    let delete = action == "delete";
    let outcome = send(&cli, &onu, &section, raw, ssid, delete, fields);
    conn.execute(
        "DELETE FROM onu_config_lock WHERE onu_id = ?1 AND method = 'omci'",
        [id],
    )?;
    let last = match outcome {
        Ok(last) => last,
        Err(why) => return Ok(answer(false, why)),
    };
    if section == "wifi" {
        let entry = (!delete).then(|| {
            let raw_value = |key: &str, fallback: &str| {
                fields.get(key).cloned().unwrap_or_else(|| json!(fallback))
            };
            json!({
                "ssid_num": ssid,
                "ssid_name": ssid_name(fields),
                "ssid_auth_type": text(fields, "ssid_auth_type", "").trim(),
                "ssid_password": text(fields, "ssid_password", "").trim(),
                "wifi_mode": raw_value("wifiMode", "N/A"),
                "wifi_status": raw_value("wifiStatus", "enable"),
                "vlan": raw_value("vlan", ""),
            })
        });
        save_wifi(conn, id, ssid, entry)?;
    }
    if let Some(mut why) = last {
        for key in ["ssid_password", "password"] {
            let secret = text(fields, key, "");
            let secret = secret.trim();
            if !secret.is_empty() {
                why = why.replace(secret, "***");
            }
        }
        return Ok(answer(false, format!("CLI error: {why}")));
    }
    if let Some(domain) = domain {
        omci::set_owner(conn, id, domain, me)?;
    }
    let message = match section.as_str() {
        "wifi" if delete => format!("WiFi SSID {ssid} deleted"),
        "wifi" => format!("WiFi SSID {ssid} config updated"),
        "lan" => "LAN config updated".into(),
        "veip" => "VEIP config updated".into(),
        "tr069" => "TR069 config updated".into(),
        _ => "ACL config updated".into(),
    };
    Ok(admin::saved(
        json!({"success": true, "message": message}),
        Note {
            action: "onu_section_config",
            category: "onu",
            detail: format!("{section} {action}"),
            target: onu.place,
        },
    ))
}

/// Ok(galat CLI terakhir); Err = tidak terhubung atau OLT diam.
fn send(
    cli: &crate::onu_cli::Cli,
    onu: &Onu,
    section: &str,
    raw: i64,
    ssid: i64,
    delete: bool,
    fields: &Fields,
) -> Result<Option<String>, String> {
    let tn = cli.login().ok_or("CLI connection failed")?;
    let kind = if onu.epon { "epon" } else { "gpon" };
    let mut job = Job {
        cli: Session { tn },
        path: format!("{kind}-onu_{}", onu.place),
        last: None,
        cfg: fields,
    };
    match section {
        "wifi" if delete => job.wifi_delete(ssid)?,
        "wifi" => job.wifi(ssid)?,
        "lan" => job.lan(raw + 1)?,
        "veip" => job.veip(raw + 1)?,
        "tr069" => job.tr069()?,
        _ => job.acl(raw, delete)?,
    }
    job.cli.run("end")?;
    Ok(job.last)
}
