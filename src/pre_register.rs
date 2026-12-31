//! POST /api/pre-register untuk template bridge, PPPoE, zte_multi, dan nokia; urutan
//! perintahnya sama dengan telnet_client. Template lain, mode SNMP,
//! dan isian yang tidak lazim tetap dijawab Python. Sesudah perintah
//! pendaftaran dikirim tidak ada fallback.

use crate::admin::{self, Me, Note, Reply};
use crate::config::Config;
use crate::onu_cli::{olt_cli, Cli};
use crate::telnet::Telnet;
use crate::zte_multi::{self, Multi, Ssid};
use crate::zte_nokia::{self, Nokia};
use axum::http::StatusCode;
use rusqlite::{params, Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};
use std::thread::sleep;
use std::time::Duration;

/// Teks untuk CLI: dipangkas, spasi jadi `_`. None = biar Python yang menilai.
fn text(data: &Map<String, Value>, key: &str, max: usize) -> Option<String> {
    let value = match data.get(key) {
        None | Some(Value::Null) => "",
        Some(value) => value.as_str()?.trim(),
    };
    let odd = |c: char| c.is_control() || "?!#$%&|;<>`\"'\\".contains(c);
    (value.chars().count() <= max && !value.chars().any(odd)).then(|| value.replace(' ', "_"))
}

fn number(data: &Map<String, Value>, key: &str, default: i64) -> Option<i64> {
    match data.get(key) {
        None => Some(default),
        Some(value) => value.as_i64().filter(|n| (0..=4096).contains(n)),
    }
}

struct Request {
    olt: i64,
    frame: i64,
    slot: i64,
    port: i64,
    number: i64,
    vlan: i64,
    epon: bool,
    kind: String,
    serial: String,
    tcont: String,
    name: String,
    description: String,
    sla: String,
    template: Option<Template>,
}

enum Template {
    Pppoe(Pppoe),
    Multi(Multi),
    Nokia(Box<Nokia>),
}

impl Template {
    fn name(&self) -> &'static str {
        match self {
            Self::Pppoe(_) => "pppoe",
            Self::Multi(_) => "zte_multi",
            Self::Nokia(_) => "nokia",
        }
    }

    fn secrets(&self) -> Vec<&str> {
        match self {
            Self::Pppoe(wan) if wan.password.is_empty() => Vec::new(),
            Self::Pppoe(wan) => vec![&wan.password],
            Self::Multi(m) => m.secrets().collect(),
            Self::Nokia(n) => n.secrets().collect(),
        }
    }
}

struct Pppoe {
    user: String,
    password: String,
    profile: String,
}

fn parse(data: &Map<String, Value>) -> Option<Request> {
    let is = |key: &str, wanted: &str| data.get(key).is_none_or(|v| v.as_str() == Some(wanted));
    let chosen = data.get("template").and_then(Value::as_str);
    let wan = chosen == Some("pppoe");
    let multi = chosen == Some("zte_multi");
    let nokia = chosen == Some("nokia");
    // Template yang memvalidasi `extra` sendiri.
    let many = multi || nokia;
    if (!wan && !many && !is("template", "bridge"))
        || data
            .get("register_mode")
            .is_some_and(|v| v.as_str() != Some("cli"))
        || data
            .get("configure")
            .is_some_and(|v| v != &Value::Bool(true) && !((wan || many) && v.is_boolean()))
        || data
            .get("dry_run")
            .is_some_and(|v| v != &Value::Bool(false))
    {
        return None;
    }
    let empty = Map::new();
    let extra = match data.get("extra") {
        None => &empty,
        Some(value) => value.as_object()?,
    };
    let pppoe_keys = [
        "pppoe_user",
        "pppoe_pass",
        "vlan_profile",
        "_show_pppoe_pass",
    ];
    let unknown = extra.keys().any(|k| {
        k != "sla_profile" && k != "traffic_profile" && !(wan && pppoe_keys.contains(&k.as_str()))
    });
    if unknown && !many {
        return None;
    }
    // Profil traffic tidak dipakai template bridge, tetapi tetap divalidasi.
    text(data, "traffic_profile", 32)?;
    if !many {
        text(extra, "traffic_profile", 64)?;
    }
    let mut sla = text(data, "sla_profile", 32)?;
    let extra_sla = if many {
        String::new()
    } else {
        text(extra, "sla_profile", 64)?
    };
    if sla.is_empty() {
        sla = extra_sla;
    }
    let serial = text(data, "serial", 32)?;
    if serial.is_empty() {
        return None;
    }
    let pon = data.get("pon_port").and_then(Value::as_str).unwrap_or("");
    let flag = match data.get("is_epon") {
        None | Some(Value::Null) => false,
        Some(value) => value.as_bool()?,
    };
    let epon = flag || pon.contains("epon-olt") || pon.contains("epon_olt");
    let mut kind = text(data, "onu_type", 32)?;
    if kind.is_empty() {
        kind = "All".into();
    }
    if epon && kind.eq_ignore_ascii_case("all") {
        kind = "ALL-EPON".into();
    }
    let tcont = text(data, "tcont_profile", 32)?;
    let mut vlan = number(data, "vlan", 100)?;
    // Wizard mengirim 0 bila service pertama untag; VLAN per service tetap
    // diambil dari extra.services.
    if vlan == 0 && many && !epon {
        vlan = 100;
    }
    (1..=4094).contains(&vlan).then_some(())?;
    let template = if many {
        // Template GPON; EPON tetap di Python.
        if epon {
            return None;
        }
        Some(if multi {
            Template::Multi(zte_multi::parse(data, vlan)?)
        } else {
            Template::Nokia(Box::new(zte_nokia::parse(data)?))
        })
    } else if wan {
        // Template GPON; EPON tetap di Python.
        if epon {
            return None;
        }
        text(extra, "_show_pppoe_pass", 64)?;
        let profile = match extra.get("vlan_profile") {
            None => "pppoe".to_string(),
            Some(_) => text(extra, "vlan_profile", 64).filter(|v| !v.is_empty())?,
        };
        Some(Template::Pppoe(Pppoe {
            user: text(extra, "pppoe_user", 64)?,
            password: text(extra, "pppoe_pass", 64)?,
            profile,
        }))
    } else {
        None
    };
    Some(Request {
        olt: data.get("olt_id")?.as_i64()?,
        frame: number(data, "frame", 1)?,
        slot: number(data, "slot", 1)?,
        port: number(data, "port", 1)?,
        number: number(data, "onu_id", 1)?,
        vlan,
        epon,
        kind,
        serial,
        tcont: if tcont.is_empty() {
            "default".into()
        } else {
            tcont
        },
        name: text(data, "name", 64)?,
        description: text(data, "description", 128)?,
        sla,
        template,
    })
}

/// None = OLT diam; Some(Some(galat)) = ditolak.
fn check(tn: &mut Telnet, command: &str) -> Option<Option<String>> {
    // `Telnet::command` sudah membuang gema dan prompt.
    let output = tn.command(command, 15)?;
    let low = output.to_lowercase();
    let refused = [
        "%error",
        "% invalid",
        "%code",
        "incomplete command",
        "ambiguous command",
        "return error",
    ]
    .iter()
    .any(|mark| low.contains(mark));
    Some(refused.then(|| output.trim().chars().take(120).collect()))
}

/// MAC bertitik untuk CLI EPON.
fn epon_mac(serial: &str) -> String {
    let hex: String = serial.chars().filter(char::is_ascii_hexdigit).collect();
    if hex.len() != 12 {
        return serial.to_string();
    }
    let hex = hex.to_lowercase();
    format!("{}.{}.{}", &hex[0..4], &hex[4..8], &hex[8..12])
}

const SILENT: &str = "OLT tidak menjawab";

enum Step<'a> {
    Done(String),
    /// Sudah terdaftar; template masih harus diterapkan.
    Configure(&'a Template),
}

/// Ok(None) = OLT tidak menjawab sebelum ada yang diubah (aman diteruskan).
fn register<'a>(tn: &mut Telnet, r: &'a Request) -> Result<Option<Step<'a>>, String> {
    let kind = if r.epon { "epon" } else { "gpon" };
    let pon = format!("{}/{}/{}", r.frame, r.slot, r.port);
    let place = format!("{pon}:{}", r.number);
    for command in ["end", "configure terminal"] {
        if tn.command(command, 15).is_none() {
            return Ok(None);
        }
    }
    match check(tn, &format!("interface {kind}-olt_{pon}")) {
        None => return Ok(None),
        Some(Some(why)) => {
            let _ = tn.command("end", 5);
            return Err(format!("Failed to enter PON interface: {why}"));
        }
        Some(None) => {}
    }
    let unsure =
        || format!("{SILENT} saat mendaftarkan — periksa ONU {place} di OLT sebelum mengulang");
    let command = if !r.epon {
        format!("onu {} type {} sn {}", r.number, r.kind, r.serial)
    } else if r.serial.starts_with("EPON-") {
        format!("onu {} type {}", r.number, r.kind)
    } else {
        format!(
            "onu {} type {} mac {}",
            r.number,
            r.kind,
            epon_mac(&r.serial)
        )
    };
    if let Some(why) = check(tn, &command).ok_or_else(unsure)? {
        let _ = tn.command("end", 5);
        return Err(format!("Registration failed: {why}"));
    }
    let partial = || format!("{SILENT}; ONU {place} terdaftar tetapi konfigurasinya belum lengkap");
    if let Some(template) = &r.template {
        return Ok(Some(Step::Configure(template)));
    }
    tn.command("exit", 15).ok_or_else(partial)?;
    sleep(Duration::from_secs(2));
    if check(tn, &format!("interface {kind}-onu_{place}"))
        .ok_or_else(partial)?
        .is_some()
    {
        let _ = tn.command("end", 5);
        return Ok(Some(Step::Done(format!(
            "ONU {place} registered (config skipped - ONU not ready)"
        ))));
    }
    let vlan = r.vlan;
    let service = format!("service-port 1 vport 1 user-vlan {vlan} vlan {vlan}");
    if r.epon {
        if !r.name.is_empty() || !r.description.is_empty() {
            let line = format!("property description $${}$${}", r.name, r.description);
            check(tn, &line).ok_or_else(partial)?;
        }
        if !r.sla.is_empty() {
            check(tn, &format!("sla-profile {} vport 1", r.sla)).ok_or_else(partial)?;
        }
        check(tn, &service).ok_or_else(partial)?;
        tn.command("end", 15).ok_or_else(partial)?;
        return Ok(Some(Step::Done(format!(
            "ONU {place} registered with basic bridge service (VLAN {vlan})"
        ))));
    }
    for (keyword, value) in [("name", &r.name), ("description", &r.description)] {
        if !value.is_empty() {
            tn.command(&format!("{keyword} {value}"), 15)
                .ok_or_else(partial)?;
        }
    }
    let label = format!("VLAN{vlan:04}");
    let tcont = &r.tcont;
    // Profil yang diminta dulu, lalu profil `default`.
    for line in [
        format!("tcont 1 name {label} profile {tcont}"),
        format!("tcont 1 profile {tcont}"),
        format!("tcont 1 name {label} profile default"),
        "tcont 1 profile default".to_string(),
    ] {
        if check(tn, &line).ok_or_else(partial)?.is_none() {
            break;
        }
    }
    check(tn, "gemport 1 tcont 1").ok_or_else(partial)?;
    check(tn, &service).ok_or_else(partial)?;
    tn.command("end", 15).ok_or_else(partial)?;
    Ok(Some(Step::Done(format!(
        "ONU {place} registered and configured"
    ))))
}

/// Sesi konfigurasi template: galat wajib dicatat, sisanya diabaikan.
struct Session<'a> {
    tn: &'a mut Telnet,
    last: Option<String>,
}

impl Session<'_> {
    fn send(&mut self, line: &str) -> Result<(), String> {
        self.tn.command(line, 15).ok_or(SILENT)?;
        Ok(())
    }

    /// True = ditolak OLT.
    fn refused(&mut self, line: &str) -> Result<Option<String>, String> {
        Ok(check(self.tn, line).ok_or(SILENT)?)
    }

    /// `sc`: penolakan membuat registrasi dibatalkan.
    fn required(&mut self, line: &str) -> Result<(), String> {
        if let Some(why) = self.refused(line)? {
            self.last = Some(why);
        }
        Ok(())
    }

    /// `sc_warn`: penolakan tidak fatal.
    fn optional(&mut self, line: &str) -> Result<(), String> {
        self.refused(line)?;
        Ok(())
    }

    /// `sc_tcont`: profil diminta, lalu `default`.
    fn tcont(&mut self, id: i64, label: &str, profile: &str) -> Result<(), String> {
        if profile != "default"
            && (self
                .refused(&format!("tcont {id} name {label} profile {profile}"))?
                .is_none()
                || self
                    .refused(&format!("tcont {id} profile {profile}"))?
                    .is_none())
        {
            return Ok(());
        }
        if self
            .refused(&format!("tcont {id} name {label} profile default"))?
            .is_some()
        {
            self.required(&format!("tcont {id} profile default"))?;
        }
        Ok(())
    }
}

fn pppoe(s: &mut Session, r: &Request, wan: &Pppoe, onu: &str) -> Result<(), String> {
    let vlan = r.vlan;
    s.tcont(1, &format!("VLAN{vlan:04}"), &r.tcont)?;
    s.required("gemport 1 tcont 1")?;
    s.required(&format!(
        "service-port 1 vport 1 user-vlan {vlan} vlan {vlan}"
    ))?;
    s.send("exit")?;
    s.send(&format!("pon-onu-mng {onu}"))?;
    s.required(&format!("service INTERNET gemport 1 vlan {vlan}"))?;
    for port in 1..=4 {
        s.optional(&format!(
            "vlan port eth_0/{port} mode hybrid def-vlan {vlan}"
        ))?;
    }
    let account = if wan.user.is_empty() {
        String::new()
    } else {
        format!(" username {} password {}", wan.user, wan.password)
    };
    s.required(&format!(
        "wan-ip 1 mode pppoe{account} vlan-profile {} host 1",
        wan.profile
    ))
}

fn multi(s: &mut Session, m: &Multi, onu: &str, veip: bool) -> Result<(), String> {
    // Fase 1: TCONT, gemport, service-port per service.
    for (index, service) in m.services.iter().enumerate() {
        let n = index + 1;
        let vlan = service.vlan;
        s.required(&format!(
            "tcont {n} name service{n} profile {}",
            service.upload
        ))?;
        s.required(&format!("gemport {n} tcont {n}"))?;
        if !service.download.is_empty() {
            s.required(&format!(
                "gemport {n} traffic-limit downstream {}",
                service.download
            ))?;
        }
        let tagged = |v: i64| format!("service-port {n} vport {n} user-vlan {v} vlan {v}");
        let line = if service.kind == "iptv" {
            tagged(if service.mvlan != 0 {
                service.mvlan
            } else {
                vlan
            })
        } else if service.vlan_mode == "qinq" && service.cvlan != 0 {
            format!(
                "service-port {n} vport {n} user-vlan {} vlan {vlan} QinQ",
                service.cvlan
            )
        } else if service.vlan_mode == "untag" {
            format!("service-port {n} vport {n} untag")
        } else {
            tagged(vlan)
        };
        s.required(&line)?;
    }
    s.send("exit")?;
    // Fase 2: pon-onu-mng.
    s.send(&format!("pon-onu-mng {onu}"))?;
    for (index, service) in m.services.iter().enumerate() {
        let n = index + 1;
        let kind = service.kind.as_str();
        let wan = service.wan_mode.as_str();
        let carried = if kind == "iptv" && service.mvlan != 0 {
            service.mvlan
        } else {
            service.vlan
        };
        let suffix = match service.vlan_mode.as_str() {
            "untag" => String::new(),
            "qinq" if service.cvlan != 0 => format!(" vlan {carried} cvlan {}", service.cvlan),
            _ => format!(" vlan {carried}"),
        };
        let iphost =
            !veip && (kind == "tr069" || (kind == "internet" && matches!(wan, "nat" | "wan")));
        let host = if iphost {
            format!(" iphost {n}")
        } else if !veip && n == 1 {
            " iphost 1".to_string()
        } else {
            String::new()
        };
        s.required(&format!("service service{n} gemport {n}{host}{suffix}"))?;
        let profile = &service.vlan_profile;
        let ping = format!("wan-ip {n} ping-response enable traceroute-response enable");
        match kind {
            "bridge" if !veip && !service.untagged => {
                for port in 1..=4 {
                    s.optional(&format!(
                        "vlan port eth_0/{port} mode hybrid def-vlan {carried}"
                    ))?;
                }
            }
            "tr069" if !veip => {
                s.required(&format!(
                    "ip-host {n} dhcp-enable enable ping-response disable traceroute-response disable"
                ))?;
                s.required(&format!("wan {n} service tr069"))?;
            }
            "tr069" if !profile.is_empty() => {
                s.required(&format!(
                    "wan-ip {n} mode dhcp vlan-profile {profile} host {n}"
                ))?;
                s.required(&ping)?;
            }
            "internet" if wan == "nat" && !service.username.is_empty() => {
                s.required(&format!(
                    "pppoe {n} nat enable user {} password {}",
                    service.username, service.password
                ))?;
                s.required(&format!("wan {n} service internet host {n}"))?;
            }
            "internet" if wan == "wan" => match service.wan_ip_mode.as_str() {
                "PPPoE" if !service.username.is_empty() => {
                    s.required(&format!(
                        "wan-ip {n} mode pppoe username {} password {} vlan-profile {profile} host {n}",
                        service.username, service.password
                    ))?;
                    s.required(&ping)?;
                }
                "DHCP" => {
                    s.required(&format!(
                        "wan-ip {n} mode dhcp vlan-profile {profile} host {n}"
                    ))?;
                    s.required(&ping)?;
                }
                "STATIC" => {
                    if !service.ip_profile.is_empty() {
                        s.required(&format!(
                            "wan-ip {n} mode static ip-profile {} vlan-profile {profile} host {n}",
                            service.ip_profile
                        ))?;
                    } else if !service.ip_address.is_empty() {
                        s.required(&format!(
                            "wan-ip {n} mode static ip-address {} mask {} vlan-profile {profile} host {n}",
                            service.ip_address, service.subnet_mask
                        ))?;
                    }
                    s.required(&ping)?;
                }
                _ => {}
            },
            _ => {}
        }
    }
    if veip {
        s.required("vlan port veip_1 mode hybrid")?;
        s.required("vlan port veip_1 vlan 1")?;
    }
    // Port LAN: daftar eksplisit, atau mengikuti VLAN service (tanpa tr069).
    if m.lan_vlans.is_empty() {
        for (index, service) in m.services.iter().filter(|s| s.kind != "tr069").enumerate() {
            if index < 4 && service.kind != "bridge" && !service.untagged {
                s.optional(&format!(
                    "vlan port eth_0/{} mode tag vlan {}",
                    index + 1,
                    service.vlan
                ))?;
            }
        }
    } else {
        for (index, vlan) in m.lan_vlans.iter().take(4).enumerate() {
            if let Some(vlan) = vlan {
                s.optional(&format!(
                    "vlan port eth_0/{} mode tag vlan {vlan}",
                    index + 1
                ))?;
            }
        }
    }
    for ssid in m.ssids.iter().filter(|s| !s.name.is_empty()) {
        if let Some(vlan) = &ssid.vlan {
            s.optional(&format!("vlan port {} mode tag vlan {vlan}", ssid.port))?;
        }
    }
    if m.services.iter().any(|s| s.kind != "bridge") {
        s.required("firewall enable level low")?;
        s.required(
            "security-mgmt 1 state enable mode forward protocol web ftp telnet ssh https snmp tr069",
        )?;
    }
    if let Some(acs) = &m.tr069 {
        s.required("tr069-mgmt 1 state unlock")?;
        s.required(&format!(
            "tr069-mgmt 1 acs {} validate basic username {} password {}",
            acs.url, acs.user, acs.password
        ))?;
        s.required(&match &acs.tag {
            Some(vlan) => format!("tr069-mgmt 1 tag pri 0 vlan {vlan}"),
            None => "tr069-mgmt 1 untag".to_string(),
        })?;
    }
    Ok(())
}

fn nokia(s: &mut Session, r: &Request, n: &Nokia, onu: &str) -> Result<(), String> {
    s.required("sn-bind enable sn")?;
    let mut gemports: Vec<i64> = Vec::new();
    for row in &n.rows {
        if !gemports.contains(&row.gemport) {
            gemports.push(row.gemport);
        }
    }
    for g in gemports {
        // Label TCONT kosong, sama dengan Python (spasi ganda).
        s.tcont(g, "", &r.tcont)?;
        s.required(&format!("gemport {g} tcont {g}"))?;
        if !n.download.is_empty() {
            s.required(&format!(
                "gemport {g} traffic-limit downstream {}",
                n.download
            ))?;
        }
    }
    for (index, row) in n.rows.iter().enumerate() {
        let v = row.vlan;
        s.required(&format!(
            "service-port {} vport {} user-vlan {v} vlan {v}",
            index + 1,
            row.gemport
        ))?;
    }
    s.send("exit")?;
    s.send(&format!("pon-onu-mng {onu}"))?;
    // Hapus dulu agar pendaftaran ulang tidak kena "Record already exists".
    for row in &n.rows {
        s.send(&format!("no service {}", row.name()))?;
    }
    let last = n.rows.len().max(3);
    for i in 1..=last {
        s.send(&format!("no service service{i}"))?;
        s.send(&format!("no service {i}"))?;
    }
    for i in 1..=last {
        s.send(&format!("no wan {i}"))?;
        s.send(&format!("no wan-ip {i}"))?;
        s.send(&format!("no pppoe {i}"))?;
    }
    sleep(Duration::from_secs(1));
    for row in &n.rows {
        s.required(&format!(
            "service {} gemport {} cos {} vlan {}",
            row.name(),
            row.gemport,
            row.cos,
            row.vlan
        ))?;
    }
    s.required("vlan port veip_1 mode hybrid")?;
    for (port, mode, vlan) in &n.ports {
        let tail = match (mode.as_str(), vlan) {
            ("tag", Some(v)) => format!("tag vlan {v}"),
            ("hybrid", Some(v)) => format!("hybrid def-vlan {v}"),
            _ => mode.clone(),
        };
        s.optional(&format!("vlan port {port} mode {tail}"))?;
    }
    let wan = n.internet_index();
    let profile = &n.vlan_profile;
    let ping = format!("wan-ip {wan} ping-response enable traceroute-response enable");
    if n.wan_mode == "pppoe" && !n.user.is_empty() {
        if profile.is_empty() {
            s.required(&format!(
                "pppoe {wan} nat enable user {} password {}",
                n.user, n.password
            ))?;
            s.required(&format!("wan {wan} service internet host 1"))?;
        } else {
            s.required(&format!(
                "wan-ip {wan} mode pppoe username {} password {} vlan-profile {profile} host 1",
                n.user, n.password
            ))?;
            s.required(&ping)?;
        }
    } else if n.wan_mode == "dhcp" || n.wan_ip_mode == "DHCP" {
        if !profile.is_empty() {
            s.required(&format!(
                "wan-ip {wan} mode dhcp vlan-profile {profile} host 1"
            ))?;
            s.required(&ping)?;
        }
    } else if n.wan_ip_mode == "STATIC" {
        if !n.ip_profile.is_empty() && !profile.is_empty() {
            s.required(&format!(
                "wan-ip {wan} mode static ip-profile {} vlan-profile {profile} host 1",
                n.ip_profile
            ))?;
        } else if !n.ip_address.is_empty() && !profile.is_empty() {
            s.required(&format!(
                "wan-ip {wan} mode static ip-address {} mask {} vlan-profile {profile} host 1",
                n.ip_address, n.subnet_mask
            ))?;
        }
        s.required(&ping)?;
    }
    s.required("tr069-mgmt 1 state unlock")?;
    s.required(&format!(
        "tr069-mgmt 1 acs {} validate basic username {} password {}",
        n.acs_url, n.acs_user, n.acs_pass
    ))?;
    s.required(&match n.tr069_vlan {
        Some(vlan) => format!("tr069-mgmt 1 tag pri 0 vlan {vlan}"),
        None => "tr069-mgmt 1 untag".to_string(),
    })?;
    if let Some(port) = &n.web_port {
        s.required(&format!(
            "security-mgmt {port} state enable mode forward protocol web"
        ))?;
    }
    Ok(())
}

/// SSID diatur di sesi tersendiri sesudah konfigurasi awal diproses ONU.
fn wifi(s: &mut Session, ssids: &[Ssid], onu: &str) -> Result<(), String> {
    if ssids.iter().all(|s| s.name.is_empty()) {
        return Ok(());
    }
    s.send("end")?;
    sleep(Duration::from_secs(5));
    s.send("configure terminal")?;
    s.send(&format!("pon-onu-mng {onu}"))?;
    for ssid in ssids.iter().filter(|s| !s.name.is_empty()) {
        let port = &ssid.port;
        if !ssid.enabled {
            s.optional(&format!("interface wifi {port} state lock"))?;
            continue;
        }
        s.optional(&format!("interface wifi {port} state unlock"))?;
        let hide = if ssid.hidden { "enable" } else { "disable" };
        s.optional(&format!("ssid ctrl {port} name {} hide {hide}", ssid.name))?;
        if ssid.auth == "open" {
            s.optional(&format!("no ssid auth wpa {port}"))?;
            s.optional(&format!("ssid auth wep {port} open-system"))?;
            continue;
        }
        let mode = match ssid.auth.as_str() {
            "wpa" => "wpa-psk",
            "mixed" => "wpa-wpa2-psk",
            _ => "wpa2-psk",
        };
        let auth = format!("ssid auth wpa {port} {mode}");
        // ONU bisa masih inisialisasi: coba sekali lagi.
        if s.refused(&auth)?.is_some() {
            sleep(Duration::from_secs(3));
            s.optional(&auth)?;
        }
        s.optional(&format!("ssid auth wpa {port} encrypt aes"))?;
        if !ssid.pass.is_empty() {
            s.optional(&format!("ssid auth wpa {port} key {}", ssid.pass))?;
        }
    }
    Ok(())
}

/// Sisa template sesudah `onu N type .. sn ..` diterima. `Ok(false)` =
/// interface ONU belum siap. Err = keterangan kegagalan (perlu dibatalkan).
fn provision(tn: &mut Telnet, r: &Request, template: &Template) -> Result<bool, String> {
    let onu = format!("gpon-onu_{}/{}/{}:{}", r.frame, r.slot, r.port, r.number);
    let mut s = Session { tn, last: None };
    s.send("exit")?;
    let (ssids, defaults): (&[Ssid], &[&str]) = match template {
        Template::Multi(m) => (&m.ssids, &["wifi_0/1", "wifi_0/2", "wifi_0/5", "wifi_0/6"]),
        Template::Nokia(n) => (&n.ssids, &["wifi_0/1", "wifi_0/2"]),
        Template::Pppoe(_) => (&[], &[]),
    };
    if ssids.iter().any(|s| !s.name.is_empty()) {
        s.send("pon")?;
        let mut ports: Vec<&str> = ssids
            .iter()
            .filter(|s| !s.name.is_empty())
            .map(|s| s.port.as_str())
            .chain(defaults.iter().copied())
            .collect();
        // Semua `wifi_0/N` dengan N satu digit, jadi urut teks = urut port.
        ports.sort_unstable();
        ports.dedup();
        for port in ports {
            s.optional(&format!("onu-type-if {} {port}", r.kind))?;
        }
        s.send("exit")?;
    }
    sleep(Duration::from_secs(2));
    if s.refused(&format!("interface {onu}"))?.is_some() {
        let _ = s.tn.command("end", 5);
        return Ok(false);
    }
    if !r.name.is_empty() {
        s.required(&format!("name {}", r.name))?;
    }
    if !r.description.is_empty() {
        s.required(&format!("description {}", r.description))?;
    }
    match template {
        Template::Pppoe(wan) => pppoe(&mut s, r, wan, &onu)?,
        Template::Multi(m) => {
            let veip = !r.serial.to_uppercase().starts_with("ZTEG");
            multi(&mut s, m, &onu, veip)?;
            wifi(&mut s, &m.ssids, &onu)?;
        }
        Template::Nokia(n) => {
            nokia(&mut s, r, n, &onu)?;
            wifi(&mut s, &n.ssids, &onu)?;
        }
    }
    s.send("end")?;
    match s.last {
        Some(why) => Err(template
            .secrets()
            .iter()
            .fold(why, |why, secret| why.replace(secret, "***"))),
        None => Ok(true),
    }
}

/// `_rollback_registration`: hapus ONU yang baru didaftarkan, koneksi baru.
fn rollback(cli: &Cli, r: &Request) -> String {
    let pon = format!("gpon-olt_{}/{}/{}", r.frame, r.slot, r.port);
    let manual = format!("hapus manual: interface {pon} → no onu {}", r.number);
    let Some(mut tn) = cli.login() else {
        return format!("registrasi di OLT TIDAK dapat dibatalkan (koneksi gagal); {manual}");
    };
    let outcome = (|| {
        tn.command("end", 15)?;
        tn.command("configure terminal", 15)?;
        let mut refused = check(&mut tn, &format!("interface {pon}"))?;
        if refused.is_none() {
            refused = check(&mut tn, &format!("no onu {}", r.number))?;
        }
        tn.command("end", 15)?;
        Some(refused)
    })();
    let _ = tn.write("exit");
    match outcome {
        Some(None) => "registrasi dibatalkan otomatis di OLT, aman untuk register ulang".into(),
        Some(Some(why)) => format!("registrasi di OLT gagal dibatalkan ({why}); {manual}"),
        None => format!("registrasi di OLT TIDAK dapat dibatalkan ({SILENT}); {manual}"),
    }
}

/// `_verify_onu_registered`: status ONU menurut OLT, bila terbaca.
fn state(tn: &mut Telnet, r: &Request) -> Option<String> {
    let kind = if r.epon { "epon" } else { "gpon" };
    tn.command("enable", 5)?;
    let output = tn.command(
        &format!(
            "show {kind} onu state {kind}-olt_{}/{}/{}",
            r.frame, r.slot, r.port
        ),
        15,
    )?;
    let number = r.number.to_string();
    output.lines().find_map(|line| {
        let mut parts = line.split_whitespace();
        (parts.next()? == number).then(|| parts.next().map(str::to_string))?
    })
}

pub fn run(
    conn: &Connection,
    cfg: &Config,
    me: &Me,
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    if !cfg.telnet || !me.has("add_onu") {
        return Ok(None);
    }
    let Some(r) = parse(data) else {
        return Ok(None);
    };
    let olt: Option<(String, String)> = conn
        .query_row(
            "SELECT lower(COALESCE(NULLIF(vendor, ''), 'zte')), COALESCE(name, '')
             FROM olts WHERE id = ?1",
            [r.olt],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?;
    let Some((_, olt_name)) = olt.filter(|(vendor, _)| vendor == "zte") else {
        return Ok(None);
    };
    // Serial yang sudah terdaftar di posisi lain ditolak.
    let taken: Option<(String, bool, String, String)> = conn
        .query_row(
            "SELECT COALESCE(o.name, u.olt_id), COALESCE(u.card, '') = 'epon',
                    u.frame || '/' || u.slot || '/' || u.port || ':' || u.onu_id,
                    COALESCE(u.name, '')
             FROM onus u LEFT JOIN olts o ON o.id = u.olt_id
             WHERE u.serial_number = ?1 AND (u.olt_id != ?2 OR u.frame != ?3 OR u.slot != ?4
                   OR u.port != ?5 OR u.onu_id != ?6) LIMIT 1",
            params![r.serial, r.olt, r.frame, r.slot, r.port, r.number],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()?;
    if let Some((olt, epon, place, name)) = taken {
        let prefix = if epon { "epon-onu" } else { "gpon-onu" };
        let message = format!(
            "Serial {} is already registered on {olt} {prefix}_{place} (\"{name}\"). \
             Deregister it there first if you are moving this modem.",
            r.serial
        );
        return Ok(admin::status(
            StatusCode::CONFLICT,
            json!({"success": false, "message": message}),
        ));
    }
    let Some(cli) = olt_cli(conn, cfg, r.olt)? else {
        return Ok(None);
    };
    let Some(mut tn) = cli.login() else {
        return Ok(None);
    };
    let failed = |why: String| Ok(admin::ok(json!({"success": false, "message": why})));
    let found = || {
        sleep(Duration::from_secs(2));
        cli.login().and_then(|mut tn| state(&mut tn, &r))
    };
    let message = match register(&mut tn, &r) {
        Ok(None) => return Ok(None),
        Err(why) => return failed(why),
        Ok(Some(Step::Done(mut message))) => {
            let _ = tn.write("exit");
            if message.ends_with("registered and configured") {
                match found() {
                    Some(found) => message = format!("{message} (state={found})"),
                    None => message.push_str(" — verification pending"),
                }
            }
            message
        }
        Ok(Some(Step::Configure(template))) => {
            let place = format!("ONU {}/{}/{}:{}", r.frame, r.slot, r.port, r.number);
            let outcome = provision(&mut tn, &r, template);
            let kind = template.name();
            let _ = tn.write("exit");
            match outcome {
                Ok(false) => format!("{place} registered (config skipped)"),
                Ok(true) => match found() {
                    Some(found) => format!("{place} registered ({kind}, state={found})"),
                    None => format!("{place} registered ({kind}) — verification pending"),
                },
                Err(why) => {
                    let undone = rollback(&cli, &r);
                    return failed(format!("CLI error: {why} — {undone}"));
                }
            }
        }
    };
    attach(conn, &r, data)?;
    crate::onu_action::write_later(conn, cfg, r.olt)?;
    let prefix = if r.epon { "epon-onu" } else { "gpon-onu" };
    Ok(admin::saved(
        json!({"success": true, "message": message}),
        Note {
            action: "onu_register",
            category: "onu",
            detail: format!("Registered SN={} on {olt_name} as {}", r.serial, r.kind),
            target: format!("{prefix}_{}/{}/{}:{}", r.frame, r.slot, r.port, r.number),
        },
    ))
}

/// Teknisi dan port ODP, hanya bila baris ONU sudah ada (biasanya baru
/// muncul sesudah sync).
fn attach(conn: &Connection, r: &Request, data: &Map<String, Value>) -> Sql<()> {
    let id = |key: &str| {
        data.get(key)
            .and_then(|v| v.as_i64().or_else(|| v.as_str()?.parse().ok()))
            .filter(|v| *v > 0)
    };
    let (technician, port) = (id("technician_id"), id("odp_port_id"));
    if technician.is_none() && port.is_none() {
        return Ok(());
    }
    let onu: Option<i64> = conn
        .query_row(
            "SELECT id FROM onus WHERE olt_id = ?1 AND frame = ?2 AND slot = ?3
             AND port = ?4 AND onu_id = ?5 LIMIT 1",
            params![r.olt, r.frame, r.slot, r.port, r.number],
            |row| row.get(0),
        )
        .optional()?;
    let Some(onu) = onu else {
        return Ok(());
    };
    if let Some(technician) = technician {
        conn.execute(
            "UPDATE onus SET technician_id = ?1 WHERE id = ?2",
            params![technician, onu],
        )?;
    }
    if let Some(port) = port {
        crate::onu_action::link_port(conn, onu, Some(port))?;
    }
    Ok(())
}
