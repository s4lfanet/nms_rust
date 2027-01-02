//! `acs_config.py`: bagian konfigurasi & host LAN dari parameter yang dilaporkan modem (baca saja).

use rusqlite::{Connection, Result as Sql};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};

const IGD: &str = r"InternetGatewayDevice\.";
const SECRET_LEAF: [&str; 6] = [
    "password",
    "passphrase",
    "presharedkey",
    "pwd",
    "token",
    "community",
];

pub(crate) struct Param {
    value: String,
    xsd: String,
    writable: Option<bool>,
    secret: bool,
}

pub(crate) type Params = HashMap<String, Param>;

#[derive(PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Part {
    Text(String),
    Number(u128),
}

/// `natural()`: angka dibandingkan sebagai angka.
pub(crate) fn natural(s: &str) -> Vec<Part> {
    let mut out = Vec::new();
    let mut rest = s;
    loop {
        let at = rest
            .find(|c: char| c.is_ascii_digit())
            .unwrap_or(rest.len());
        out.push(Part::Text(rest[..at].to_string()));
        if at == rest.len() {
            return out;
        }
        let tail = &rest[at..];
        let end = tail
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(tail.len());
        out.push(Part::Number(tail[..end].parse().unwrap_or(u128::MAX)));
        rest = &tail[end..];
    }
}

pub(crate) fn load(conn: &Connection, device: i64) -> Sql<Params> {
    let mut stmt = conn.prepare(
        "SELECT path, value, xsd_type, writable, secret FROM acs_parameters WHERE device_id = ?1",
    )?;
    let list = stmt
        .query_map([device], |r| {
            Ok((
                r.get(0)?,
                Param {
                    value: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                    xsd: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                    writable: r.get(3)?,
                    secret: r.get::<_, Option<bool>>(4)?.unwrap_or(false),
                },
            ))
        })?
        .collect();
    list
}

fn is_secret(path: &str) -> bool {
    let leaf = path.rsplit('.').next().unwrap_or(path).to_lowercase();
    SECRET_LEAF.iter().any(|k| leaf.contains(k))
        || leaf.starts_with("wepkey")
        || leaf.ends_with("secret")
}

fn canonical(xsd: &str) -> Option<&'static str> {
    Some(match xsd.rsplit(':').next()?.to_lowercase().as_str() {
        "string" => "string",
        "int" => "int",
        "unsignedint" => "unsignedInt",
        "long" => "long",
        "unsignedlong" => "unsignedLong",
        "boolean" => "boolean",
        _ => return None,
    })
}

fn field(path: &str, p: &Param, hint: &str, editable: bool) -> Value {
    let secret = p.secret || is_secret(path);
    let xsd = canonical(&p.xsd);
    let kind = match xsd {
        _ if secret => "text",
        Some("boolean") => "bool",
        Some("int" | "unsignedInt" | "long" | "unsignedLong") => "number",
        _ => hint,
    };
    json!({"name": path, "label": path.rsplit('.').next(),
        "value": if secret { "" } else { p.value.as_str() }, "kind": kind, "secret": secret,
        "editable": editable && p.writable != Some(false), "xsd": xsd.unwrap_or("string")})
}

type Leaves = &'static [(&'static str, &'static str, bool)];

const WIFI98: Leaves = &[
    ("Enable", "bool", true),
    ("SSID", "text", true),
    ("KeyPassphrase", "text", true),
    ("PreSharedKey.1.KeyPassphrase", "text", true),
    ("PreSharedKey.1.PreSharedKey", "text", true),
    ("Channel", "number", true),
    ("SSIDAdvertisementEnabled", "bool", true),
    ("Standard", "text", false),
    ("BeaconType", "text", false),
    ("BSSID", "text", false),
    ("TotalAssociations", "number", false),
];
const WAN98: Leaves = &[
    ("Enable", "bool", true),
    ("Name", "text", true),
    ("ConnectionType", "text", false),
    ("Username", "text", true),
    ("Password", "text", true),
    ("VLANID", "number", true),
    ("VLANEnable", "bool", true),
    ("MaxMTUSize", "number", true),
    ("DNSServers", "text", true),
    ("ConnectionStatus", "text", false),
    ("ExternalIPAddress", "text", false),
    ("MACAddress", "text", false),
];
const LINK98: Leaves = &[
    ("X_FH_WANGponLinkConfig.VLANID", "number", true),
    ("X_FH_WANGponLinkConfig.VLANIDMark", "number", true),
    ("X_FH_WANEponLinkConfig.VLANID", "number", true),
    ("X_FH_WANEponLinkConfig.VLANIDMark", "number", true),
];
const LAN98: Leaves = &[
    ("DHCPServerEnable", "bool", true),
    ("MinAddress", "text", true),
    ("MaxAddress", "text", true),
    ("SubnetMask", "text", true),
    ("DNSServers", "text", true),
    ("DomainName", "text", true),
    ("IPInterface.1.IPInterfaceIPAddress", "text", true),
    ("IPInterface.1.IPInterfaceSubnetMask", "text", true),
];
const MGMT: Leaves = &[
    ("PeriodicInformEnable", "bool", true),
    ("PeriodicInformInterval", "number", true),
];

fn specs(model: &str) -> Vec<(&'static str, String, Leaves)> {
    match model {
        "tr098" => vec![
            (
                "wifi",
                format!(r"{IGD}LANDevice\.\d+\.WLANConfiguration\.\d+\."),
                WIFI98,
            ),
            (
                "wan",
                format!(
                    r"{IGD}WANDevice\.\d+\.WANConnectionDevice\.\d+\.WAN(?:PPP|IP)Connection\.\d+\."
                ),
                WAN98,
            ),
            (
                "wanlink",
                format!(r"{IGD}WANDevice\.\d+\.WANConnectionDevice\.\d+\."),
                LINK98,
            ),
            (
                "lan",
                format!(r"{IGD}LANDevice\.\d+\.LANHostConfigManagement\."),
                LAN98,
            ),
            ("mgmt", format!(r"{IGD}ManagementServer\."), MGMT),
        ],
        "tr181" => vec![
            (
                "wifi",
                r"Device\.WiFi\.SSID\.\d+\.".into(),
                &[("Enable", "bool", true), ("SSID", "text", true)],
            ),
            (
                "wifi",
                r"Device\.WiFi\.AccessPoint\.\d+\.".into(),
                &[
                    ("SSIDAdvertisementEnabled", "bool", true),
                    ("Security.KeyPassphrase", "text", true),
                ],
            ),
            (
                "wan",
                r"Device\.PPP\.Interface\.\d+\.".into(),
                &[
                    ("Enable", "bool", true),
                    ("Username", "text", true),
                    ("Password", "text", true),
                ],
            ),
            (
                "lan",
                r"Device\.DHCPv4\.Server\.Pool\.\d+\.".into(),
                &[
                    ("Enable", "bool", true),
                    ("MinAddress", "text", true),
                    ("MaxAddress", "text", true),
                ],
            ),
            ("mgmt", r"Device\.ManagementServer\.".into(), MGMT),
        ],
        _ => Vec::new(),
    }
}

/// `_merge_wifi_password`: satu kolom untuk semua alias passphrase.
fn merge_wifi(base: &str, mut fields: Vec<Value>) -> Vec<Value> {
    let named = |fields: &[Value], n: &str| fields.iter().position(|f| f["name"] == n);
    let present: Vec<String> = ["PreSharedKey.1.KeyPassphrase", "KeyPassphrase"]
        .iter()
        .map(|s| format!("{base}{s}"))
        .filter(|n| named(&fields, n).is_some())
        .collect();
    let Some(main) = present.first().and_then(|n| named(&fields, n)) else {
        return fields;
    };
    let also: Vec<&String> = present[1..]
        .iter()
        .filter(|n| named(&fields, n).is_some_and(|i| fields[i]["editable"] == json!(true)))
        .collect();
    fields[main]["also"] = json!(also);
    fields[main]["label"] = json!("KeyPassphrase");
    let raw = format!("{base}PreSharedKey.1.PreSharedKey");
    fields.retain(|f| {
        let name = f["name"].as_str().unwrap_or_default();
        name != raw && !present[1..].iter().any(|n| n == name)
    });
    fields
}

fn admin_sections(ps: &Params) -> Sql<Vec<Value>> {
    let rx = regex::Regex::new(
        r"(?i)^(InternetGatewayDevice\.(?:DeviceInfo|UserInterface)\.(?:X_[^.]+\.)+[^.]*(?:Web|Admin)[^.]*\.)([^.]+)$",
    )
    .expect("pola tetap");
    let mut groups: BTreeMap<String, Vec<(String, &String)>> = BTreeMap::new();
    for path in ps.keys() {
        if let Some(m) = rx.captures(path) {
            groups
                .entry(m[1].to_string())
                .or_default()
                .push((m[2].to_string(), path));
        }
    }
    let mut bases: Vec<&String> = groups.keys().collect();
    bases.sort_by_cached_key(|b| natural(b));
    let mut out = Vec::new();
    for base in bases {
        let mut leaves = groups[base].clone();
        leaves.sort_by_cached_key(|l| (natural(&l.0), l.1.clone()));
        let fields: Vec<Value> = leaves
            .iter()
            .map(|(leaf, path)| {
                let low = leaf.to_lowercase();
                let (hint, editable) = if low.contains("password") {
                    ("text", true)
                } else if low.contains("enable") {
                    ("bool", true)
                } else if (low.contains("user") && low.contains("name")) || low == "user" {
                    ("text", true)
                } else {
                    ("text", false)
                };
                field(path, &ps[*path], hint, editable)
            })
            .collect();
        out.push(json!({"section": "admin", "base": base, "fields": fields}));
    }
    Ok(out)
}

pub(crate) fn build(model: &str, ps: &Params) -> Sql<Vec<Value>> {
    let mut out = Vec::new();
    for (key, pattern, leaves) in specs(model) {
        let rx = regex::Regex::new(&format!("^({pattern})")).expect("pola tetap");
        let mut bases: Vec<&str> = ps
            .keys()
            .filter_map(|p| rx.find(p).map(|m| m.as_str()))
            .collect();
        bases.sort_unstable();
        bases.dedup();
        bases.sort_by_cached_key(|b| natural(b));
        for base in bases {
            let mut fields: Vec<Value> = leaves
                .iter()
                .filter_map(|(suffix, kind, editable)| {
                    let name = format!("{base}{suffix}");
                    ps.get(&name).map(|p| field(&name, p, kind, *editable))
                })
                .collect();
            if key == "wifi" {
                fields = merge_wifi(base, fields);
            }
            if !fields.is_empty() {
                out.push(json!({"section": key, "base": base, "fields": fields}));
            }
        }
    }
    if model == "tr098" {
        out.extend(admin_sections(ps)?);
    }
    Ok(out)
}

fn hosts(ps: &Params) -> Vec<Value> {
    let rx = regex::Regex::new(
        r"^((?:InternetGatewayDevice\.LANDevice\.\d+\.Hosts|Device\.Hosts)\.Host\.\d+)\.(.+)$",
    )
    .expect("pola tetap");
    let mut found: HashMap<String, HashMap<String, &str>> = HashMap::new();
    for (path, p) in ps {
        if let Some(m) = rx.captures(path) {
            found
                .entry(m[1].to_string())
                .or_default()
                .insert(m[2].to_string(), p.value.as_str());
        }
    }
    let mut bases: Vec<&String> = found.keys().collect();
    bases.sort_by_cached_key(|b| (natural(b), (*b).clone()));
    bases
        .into_iter()
        .map(|base| {
            let r = &found[base];
            let first = |names: &[&str]| {
                names
                    .iter()
                    .find_map(|n| r.get(*n).copied().filter(|v| !v.is_empty()))
                    .unwrap_or_default()
            };
            let active = first(&["Active"]).to_lowercase();
            json!({"id": base, "name": first(&["HostName", "X_HostName"]),
                "ip": first(&["IPAddress"]), "mac": first(&["MACAddress", "PhysAddress"]),
                "iface": first(&["InterfaceType", "Layer1Interface"]),
                "source": first(&["AddressSource"]), "active": active == "1" || active == "true"})
        })
        .collect()
}

/// (sections, hosts) satu perangkat.
pub fn view(conn: &Connection, device: i64, model: &str) -> Sql<(Vec<Value>, Vec<Value>)> {
    let ps = load(conn, device)?;
    Ok((build(model, &ps)?, hosts(&ps)))
}
