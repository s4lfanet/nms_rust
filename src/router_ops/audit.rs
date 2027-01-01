//! Audit konfigurasi keamanan MikroTik (`mikrotik_audit.py`). Hanya membaca
//! router. Bila satu menu pun gagal dibaca → `None` (Python yang mengaudit dan
//! mencatat galatnya).

use crate::{
    admin::{self, Note, Reply},
    db,
    olt::{rows, text},
    poll::routeros::{Client, Router},
};
use rusqlite::{params, Connection, Result as Sql};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::time::Duration;

type Entry = HashMap<String, String>;

const MENUS: [&str; 11] = [
    "system/resource",
    "ip/service",
    "user",
    "ip/dns",
    "ip/proxy",
    "ip/socks",
    "system/scheduler",
    "system/script",
    "tool/bandwidth-server",
    "ip/upnp",
    "ip/firewall/filter",
];
const MGMT: [&str; 8] = [
    "winbox", "ssh", "api", "api-ssl", "www", "www-ssl", "telnet", "ftp",
];
const SUSPICIOUS: &str = r"(?i)(/tool\s+fetch|\bfetch\b[^\n]*url=|/ip\s+socks|socks\s+set|/ip\s+proxy\s+set|\bimport\b|/user\s+add|/system\s+reset|/file\s+remove)";

struct Finding {
    id: String,
    severity: &'static str,
    title: String,
    detail: String,
    fix: String,
}

#[derive(Default)]
struct Report(Vec<Finding>);

impl Report {
    fn add(
        &mut self,
        id: impl Into<String>,
        severity: &'static str,
        title: impl Into<String>,
        detail: impl Into<String>,
        fix: impl Into<String>,
    ) {
        self.0.push(Finding {
            id: id.into(),
            severity,
            title: title.into(),
            detail: detail.into(),
            fix: fix.into(),
        });
    }
}

fn get<'a>(row: &'a Entry, key: &str) -> &'a str {
    row.get(key).map_or("", String::as_str)
}

fn yes(value: &str) -> bool {
    ["true", "yes", "1"].contains(&value.to_lowercase().as_str())
}

fn version(text: &str) -> Option<(u64, u64, u64)> {
    let pattern = regex::Regex::new(r"^(\d+)\.(\d+)(?:\.(\d+))?").ok()?;
    let found = pattern.captures(text)?;
    let part = |i| found.get(i).map_or(Ok(0), |m| m.as_str().parse()).ok();
    Some((part(1)?, part(2)?, part(3)?))
}

/// (temuan terurut, skor, versi). `menus` mengikuti urutan `MENUS`.
fn evaluate(menus: &[Vec<Entry>]) -> Option<(Vec<Finding>, i64, String)> {
    let blank = Entry::new();
    let first = |i: usize| menus[i].first().unwrap_or(&blank);
    let mut f = Report::default();
    let running = get(first(0), "version").to_string();
    let filter: Vec<&Entry> = menus[10]
        .iter()
        .filter(|r| !yes(get(r, "disabled")) && !yes(get(r, "dynamic")))
        .collect();
    let dropping =
        |r: &&Entry| get(r, "chain") == "input" && ["drop", "reject"].contains(&get(r, "action"));
    let guarded = filter.iter().any(dropping);

    if let Some(v) = version(&running) {
        if v < (6, 42, 1) {
            f.add(
                "ver_cve_2018_14847",
                "critical",
                format!("RouterOS {running} rentan celah Winbox (CVE-2018-14847)"),
                "Celah ini memungkinkan penyerang membaca file user (termasuk password) TANPA login. \
                 Banyak router dibobol lewat celah ini.",
                "/system package update check-for-updates; /system package update install  (lalu ganti SEMUA password)",
            );
        } else if v < (6, 49, 0) {
            f.add(
                "ver_old",
                "warning",
                format!("RouterOS {running} sudah lama"),
                "Versi di bawah 6.49 belum memuat banyak perbaikan keamanan. Perbarui ke long-term/stable terbaru.",
                "/system package update set channel=long-term; /system package update check-for-updates",
            );
        }
    }
    for s in &menus[1] {
        let name = get(s, "name");
        if !MGMT.contains(&name) || yes(get(s, "disabled")) {
            continue;
        }
        if ["telnet", "ftp", "www"].contains(&name) {
            f.add(
                format!("svc_plain_{name}"),
                "warning",
                format!("Layanan {name} aktif (tanpa enkripsi)"),
                format!(
                    "{name} mengirim password tanpa enkripsi dan sering jadi sasaran brute force."
                ),
                format!("/ip service set {name} disabled=yes"),
            );
        }
        if get(s, "address").trim().is_empty() {
            let port = s.get("port").map_or("?", String::as_str);
            let why = if guarded {
                "Batasi hanya ke IP admin."
            } else {
                "Router juga tidak punya aturan drop di chain input, jadi layanan ini terbuka ke internet."
            };
            f.add(
                format!("svc_open_{name}"),
                if guarded { "warning" } else { "critical" },
                format!("Layanan {name} (port {port}) bisa diakses dari IP mana pun"),
                format!("Tidak ada batas \"Available From\". {why}"),
                format!("/ip service set {name} address=<IP-admin>/32,<jaringan-NMS>"),
            );
        }
    }
    let active: Vec<&Entry> = menus[2]
        .iter()
        .filter(|u| !yes(get(u, "disabled")))
        .collect();
    if active.iter().any(|u| get(u, "name") == "admin") {
        f.add(
            "user_admin",
            "warning",
            "User bawaan \"admin\" masih aktif",
            "Bot brute force hampir selalu mencoba user \"admin\". Buat user baru grup full, lalu nonaktifkan/hapus admin.",
            "/user add name=<nama-baru> group=full password=<kuat>; /user disable admin",
        );
    }
    let mut open = Vec::new();
    for u in &active {
        if get(u, "group") == "full" && get(u, "address").trim().is_empty() {
            open.push(u.get("name")?.as_str());
        }
    }
    if !open.is_empty() {
        let shown = &open[..open.len().min(6)];
        f.add(
            "user_full_open",
            "info",
            format!("User grup full tanpa batas IP: {}", shown.join(", ")),
            "User full bisa login dari IP mana pun. Isi \"Allowed Address\" untuk user admin.",
            "/user set <nama> address=<IP-admin>/32",
        );
    }
    if yes(get(first(3), "allow-remote-requests"))
        && !filter
            .iter()
            .any(|r| dropping(r) && get(r, "dst-port").contains("53"))
    {
        f.add(
            "dns_open",
            "warning",
            "DNS router menerima permintaan luar tanpa aturan firewall port 53",
            "Bila port 53 terbuka ke internet, router bisa dipakai untuk serangan DDoS amplifikasi.",
            "/ip firewall filter add chain=input in-interface-list=WAN protocol=udp dst-port=53 action=drop",
        );
    }
    let port = |i: usize| first(i).get("port").map_or("?", String::as_str);
    if yes(get(first(4), "enabled")) {
        f.add(
            "proxy_on",
            "warning",
            format!("Web proxy aktif (port {})", port(4)),
            "Proxy terbuka bisa dipakai orang luar menyamarkan trafik. Matikan bila tidak dipakai.",
            "/ip proxy set enabled=no",
        );
    }
    if yes(get(first(5), "enabled")) {
        f.add(
            "socks_on",
            "critical",
            format!("SOCKS proxy aktif (port {})", port(5)),
            "SOCKS aktif adalah tanda umum router yang sudah dibobol botnet (mis. Meris). Cek user, scheduler, \
             dan script; ganti password.",
            "/ip socks set enabled=no",
        );
    }
    if yes(get(first(8), "enabled")) {
        let checked = first(8).get("authenticate").map_or("yes", String::as_str);
        f.add(
            "btest_on",
            if yes(checked) { "info" } else { "warning" },
            "Bandwidth-test server aktif",
            "Bisa dipakai menghabiskan bandwidth/CPU. Matikan bila tidak dipakai.",
            "/tool bandwidth-server set enabled=no",
        );
    }
    if yes(get(first(9), "enabled")) {
        f.add(
            "upnp_on",
            "info",
            "UPnP aktif",
            "Perangkat di jaringan bisa membuka port ke internet sendiri.",
            "/ip upnp set enabled=no",
        );
    }
    let pattern = regex::Regex::new(SUSPICIOUS).ok()?;
    let mut odd = Vec::new();
    let label = |s: &Entry| s.get("name").map_or("?", String::as_str).to_string();
    for s in &menus[6] {
        if !yes(get(s, "disabled")) && pattern.is_match(get(s, "on-event")) {
            odd.push(format!("scheduler \"{}\"", label(s)));
        }
    }
    for s in &menus[7] {
        if pattern.is_match(get(s, "source")) {
            odd.push(format!("script \"{}\"", label(s)));
        }
    }
    if !odd.is_empty() {
        odd.truncate(6);
        f.add(
            "suspicious_scripts",
            "warning",
            format!("Scheduler/script perlu dicek: {}", odd.join(", ")),
            "Berisi perintah unduh (fetch), import, tambah user, atau SOCKS/proxy. Bisa sah (mis. backup), \
             tapi juga pola umum router yang dibobol. Pastikan Anda mengenalinya.",
            "/system scheduler print detail; /system script print detail",
        );
    }
    if !guarded {
        f.add(
            "no_input_drop",
            "critical",
            "Tidak ada aturan drop di chain input",
            "Semua layanan router (Winbox, SSH, DNS, API…) terbuka dari internet. Pasang firewall dasar \
             (lihat Generator script di tab Keamanan).",
            "/ip firewall filter add chain=input in-interface-list=WAN action=drop  (setelah aturan accept established & admin)",
        );
    }
    let mut found = f.0;
    let weight = |s: &str| match s {
        "critical" => (0, 25),
        "warning" => (1, 8),
        _ => (2, 2),
    };
    let lost: i64 = found.iter().map(|x| weight(x.severity).1).sum();
    found.sort_by_key(|x| weight(x.severity).0);
    Some((found, (100 - lost).max(0), running))
}

pub(super) fn run(conn: &Connection, id: i64, name: &str, router: &Router) -> Sql<Option<Reply>> {
    let menus = Client::connect(router, Duration::from_secs(10)).and_then(|mut client| {
        MENUS
            .iter()
            .map(|m| client.print(m))
            .collect::<std::io::Result<Vec<_>>>()
    });
    let Some((found, score, running)) = menus.ok().as_deref().and_then(evaluate) else {
        return Ok(None);
    };
    let now = db::now_stored();
    let list: Vec<Value> = found
        .iter()
        .map(|f| {
            json!({"id": f.id, "severity": f.severity, "title": f.title,
                "detail": f.detail, "fix": f.fix})
        })
        .collect();
    let short: String = running.chars().take(60).collect();

    let tx = rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
    let previous = rows(
        conn,
        "SELECT at, score, findings FROM mt_sec_audits WHERE device_id = ?1",
        [id],
    )?
    .into_iter()
    .next();
    let known: Vec<String> = previous
        .as_ref()
        .and_then(|p| serde_json::from_str::<Vec<Value>>(text(&p["findings"])).ok())
        .unwrap_or_default()
        .iter()
        .filter(|f| f["severity"] == "critical")
        .filter_map(|f| f["id"].as_str().map(String::from))
        .collect();
    let first = previous
        .as_ref()
        .is_none_or(|p| p["at"].is_null() || p["score"].is_null());
    let stored = Value::Array(list.clone()).to_string();
    let changed = conn.execute(
        "UPDATE mt_sec_audits SET at = ?2, score = ?3, version = ?4, error = '', findings = ?5
         WHERE device_id = ?1",
        params![id, now, score, short, stored],
    )?;
    if changed == 0 {
        conn.execute(
            "INSERT INTO mt_sec_audits (device_id, at, score, version, error, findings)
             VALUES (?1, ?2, ?3, ?4, '', ?5)",
            params![id, now, score, short, stored],
        )?;
    }
    let fresh: Vec<&Finding> = found
        .iter()
        .filter(|f| f.severity == "critical" && !known.contains(&f.id))
        .collect();
    if !fresh.is_empty() {
        let join = |parts: Vec<&str>, sep: &str, max: usize| -> String {
            parts.join(sep).chars().take(max).collect()
        };
        let who = join(fresh.iter().map(|f| f.id.as_str()).collect(), ",", 120);
        let message = join(fresh.iter().map(|f| f.title.as_str()).collect(), " | ", 300);
        conn.execute(
            "INSERT INTO mt_sec_events (device_id, kind, \"user\", ip, via, \"by\", new_ip,
                                        message, log_time, created_at, alerted)
             VALUES (?1, 'audit', '', '', '', ?2, 0, ?3, ?4, ?5, 0)",
            params![id, who, message, if first { "awal" } else { "" }, now],
        )?;
    }
    tx.commit()?;
    let at = format!("{}Z", now.replacen(' ', "T", 1).trim_end_matches(".000000"));
    Ok(admin::saved(
        json!({"success": true, "audit": {"at": at, "score": score, "version": short,
            "findings": list, "error": ""}}),
        Note {
            action: "mikrotik_security_audit",
            category: "settings",
            target: name.to_string(),
            detail: format!("skor {score}"),
        },
    ))
}
