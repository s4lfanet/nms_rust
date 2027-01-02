//! Baca halaman log & pengaturan: log aktivitas, konfigurasi bot, pengaturan AI,
//! kunci push publik, dan nomor ONU berikutnya (tanpa CLI).

use crate::{config::Config, db, misc, olt};
use axum::http::StatusCode;
use rusqlite::{types::ToSql, Connection, Result as Sql};
use serde_json::{json, Map, Value};
use std::net::IpAddr;
use time::{Duration, OffsetDateTime};

type Row = Map<String, Value>;

#[derive(Clone, PartialEq, Debug)]
pub enum SettingsPage {
    ActionLogs(Filter),
    Bots,
    Ai,
    VapidKey,
    Snmp,
    NextOnuId {
        olt: i64,
        frame: i64,
        slot: i64,
        port: i64,
    },
}

#[derive(Clone, PartialEq, Debug, Default)]
pub struct Filter {
    page: i64,
    per_page: i64,
    category: String,
    search: String,
    username: String,
    ip: String,
}

fn number(text: &str) -> Option<i64> {
    if text.is_empty() || text.len() > 9 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

pub fn page(path: &str, query: Option<&str>) -> Option<SettingsPage> {
    let arg = |name: &str| {
        form_urlencoded::parse(query.unwrap_or("").as_bytes())
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.into_owned())
    };
    let int = |name: &str, default: i64| arg(name).map_or(Some(default), |v| number(&v));
    let text = |name: &str| arg(name).unwrap_or_default().trim().to_string();
    Some(match path {
        "/api/action-logs" => {
            let filter = Filter {
                page: int("page", 1)?,
                per_page: int("per_page", 50)?,
                category: text("category"),
                search: text("search"),
                username: text("username"),
                ip: text("ip"),
            };
            if filter.page < 1 {
                return None;
            }
            SettingsPage::ActionLogs(filter)
        }
        "/api/bot-config" => SettingsPage::Bots,
        "/api/ai/settings" => SettingsPage::Ai,
        "/api/push/vapid-key" => SettingsPage::VapidKey,
        "/api/snmp/settings" => SettingsPage::Snmp,
        "/api/onu/next-id" => {
            // is_epon hanya berpengaruh pada jalur CLI, yang tetap di Python.
            SettingsPage::NextOnuId {
                olt: int("olt_id", 0)?,
                frame: int("frame", 1)?,
                slot: int("slot", 1)?,
                port: int("port", 1)?,
            }
        }
        _ => return None,
    })
}

fn config_value(conn: &Connection, key: &str) -> Sql<String> {
    let rows = olt::rows(
        conn,
        "SELECT value FROM system_config WHERE key = ?1 LIMIT 1",
        [key],
    )?;
    Ok(rows
        .first()
        .and_then(|r| r["value"].as_str())
        .unwrap_or("")
        .to_string())
}

// ─── Info IP (ip_info.cached, tanpa jaringan) ───

pub(crate) enum Scope {
    Public,
    Local(&'static str),
    Invalid,
}

/// None = klasifikasi Python tidak pasti di sini.
pub(crate) fn scope(ip: &str) -> Option<Scope> {
    let Ok(address) = ip.parse::<IpAddr>() else {
        return (!ip.contains('%')).then_some(Scope::Invalid);
    };
    if address.is_loopback() {
        return Some(Scope::Local("loopback"));
    }
    let IpAddr::V4(v4) = address else {
        return None;
    };
    let [a, b, c, _] = v4.octets();
    if a == 100 && (64..128).contains(&b) {
        return Some(Scope::Local("cgnat"));
    }
    // Rentang dokumentasi & benchmark juga `is_private` di Python.
    let reserved = v4.is_private()
        || v4.is_link_local()
        || v4.is_documentation()
        || (a == 198 && b & 254 == 18);
    if reserved {
        return Some(Scope::Local("private"));
    }
    let special =
        a == 0 || a >= 224 || (a == 192 && b == 0 && c == 0) || (a == 192 && b == 88 && c == 99);
    (!special).then_some(Scope::Public)
}

/// (provider, has_token)
pub(crate) fn lookup_config(conn: &Connection, cfg: &Config) -> Sql<(String, bool)> {
    let token = olt::decrypt(cfg, &config_value(conn, "ip_lookup_token")?);
    let has_token = !token.is_empty();
    let mut provider = config_value(conn, "ip_lookup_provider")?;
    if provider.is_empty() {
        provider = if has_token { "ipinfo" } else { "off" }.into();
    }
    if !["off", "ipinfo", "ip-api"].contains(&provider.as_str()) {
        provider = "off".into();
    }
    Ok((provider, has_token))
}

/// None = Python perlu memulai pencarian di latar.
pub(crate) fn ip_infos(conn: &Connection, ips: &[String], active: bool) -> Sql<Option<Row>> {
    let mut out = Row::new();
    let now = OffsetDateTime::now_utc();
    let ok = db::timestamps(now - Duration::days(30)).0;
    let failed = db::timestamps(now - Duration::hours(1)).0;
    for ip in ips.iter().filter(|ip| !ip.is_empty()) {
        match scope(ip) {
            None => return Ok(None),
            Some(Scope::Invalid) => {}
            Some(Scope::Local(label)) => {
                out.insert(ip.clone(), json!({"scope": label}));
            }
            Some(Scope::Public) => {
                let found = olt::rows(conn, "SELECT * FROM ip_info WHERE ip = ?1", [ip])?;
                let row = found.first();
                let error = |r: &Row| r["error"].as_str().is_some_and(|e| !e.is_empty());
                if let Some(r) = row.filter(|r| !error(r)) {
                    let keys = [
                        "asn",
                        "as_name",
                        "as_domain",
                        "country_code",
                        "country",
                        "region",
                        "city",
                    ];
                    let info: Row = keys
                        .iter()
                        .map(|k| (k.to_string(), r[*k].clone()))
                        .collect();
                    out.insert(ip.clone(), Value::Object(info));
                }
                let stale = row.is_none_or(|r| {
                    let limit = if error(r) { &failed } else { &ok };
                    r["fetched_at"]
                        .as_str()
                        .is_none_or(|at| at < limit.as_str())
                });
                if stale && active {
                    return Ok(None);
                }
            }
        }
    }
    Ok(Some(out))
}

// ─── Log aktivitas ───

fn action_logs(
    conn: &Connection,
    cfg: &Config,
    f: &Filter,
    super_admin: bool,
) -> Sql<Option<Value>> {
    let mut wheres: Vec<String> = Vec::new();
    let mut args: Vec<Box<dyn ToSql>> = Vec::new();
    let bind = |args: &mut Vec<Box<dyn ToSql>>, value: String| {
        args.push(Box::new(value));
        format!("?{}", args.len())
    };
    if !f.ip.is_empty() {
        let p = bind(&mut args, f.ip.clone());
        wheres.push(format!("ip_address = {p}"));
    }
    if !f.category.is_empty() {
        let p = bind(&mut args, f.category.clone());
        wheres.push(format!("category = {p}"));
    }
    if !f.username.is_empty() {
        let p = bind(&mut args, format!("%{}%", f.username));
        wheres.push(format!("lower(username) LIKE lower({p})"));
    }
    if !f.search.is_empty() {
        let p = bind(&mut args, format!("%{}%", f.search));
        let columns = ["action", "target", "detail", "username", "ip_address"];
        let any: Vec<String> = columns
            .iter()
            .map(|c| format!("lower({c}) LIKE lower({p})"))
            .collect();
        wheres.push(format!("({})", any.join(" OR ")));
    }
    let filter = if wheres.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", wheres.join(" AND "))
    };
    let params = || rusqlite::params_from_iter(args.iter().map(|a| a.as_ref()));
    let total: i64 = conn.query_row(
        &format!("SELECT COUNT(*) FROM action_logs{filter}"),
        params(),
        |r| r.get(0),
    )?;
    let per_page = f.per_page.clamp(1, 200);
    let offset = (f.page - 1).saturating_mul(per_page);
    let mut logs = olt::rows(
        conn,
        &format!(
            "SELECT id, username, action, category, target, detail, ip_address, ip_country,
                    user_agent, created_at
             FROM action_logs{filter} ORDER BY id DESC LIMIT {per_page} OFFSET {offset}"
        ),
        params(),
    )?;
    let mut ips: Vec<String> = Vec::new();
    for log in &logs {
        if let Some(ip) = log["ip_address"].as_str() {
            if !ips.iter().any(|i| i == ip) {
                ips.push(ip.to_string());
            }
        }
    }
    let (provider, has_token) = lookup_config(conn, cfg)?;
    // Penyedia "off"/tanpa token: pencarian latar Python tidak berbuat apa-apa.
    let active = provider == "ip-api" || (provider == "ipinfo" && has_token);
    let Some(infos) = ip_infos(conn, &ips, active)? else {
        return Ok(None);
    };
    for log in &mut logs {
        olt::fallback(log, &["ip_country", "user_agent"], json!(""));
        olt::utc(log, "created_at", "+00:00");
        let info = log["ip_address"]
            .as_str()
            .and_then(|ip| infos.get(ip))
            .cloned();
        log.insert("ip_info".into(), json!(info));
    }
    let mut categories: Vec<String> =
        olt::rows(conn, "SELECT DISTINCT category FROM action_logs", [])?
            .iter()
            .filter_map(|r| r["category"].as_str())
            .filter(|c| !c.is_empty())
            .map(String::from)
            .collect();
    categories.sort();
    Ok(Some(json!({
        "logs": logs,
        "ip_lookup": {"provider": provider, "has_token": has_token, "can_edit": super_admin},
        "total": total, "page": f.page, "per_page": per_page,
        "pages": (total + per_page - 1) / per_page, "categories": categories,
    })))
}

// ─── Konfigurasi bot ───

/// services_wa.detect_wa_provider
fn wa_provider(url: &str, hint: &str) -> String {
    let hint = hint.trim().to_lowercase();
    if !hint.is_empty() && hint != "auto" {
        return hint;
    }
    let url = url.trim().to_lowercase();
    let known: &[(&[&str], &str)] = &[
        (&["fonnte.com"], "fonnte"),
        (&["wablas.com"], "wablas"),
        (&["starsender"], "starsender"),
        (&["onesender", "/api/v1/messages"], "onesender"),
        (&["ruangwa"], "ruangwa"),
        (&["whacenter"], "whacenter"),
        (&["dripsender"], "dripsender"),
        (&["notifapi.com", "woowa", "woo-wa"], "woowa"),
        (&["kirimi.id"], "kirimi"),
        (&["zenziva"], "zenziva"),
        (&["callmebot.com"], "callmebot"),
        (&["green-api.com"], "greenapi"),
        (&["graph.facebook.com"], "meta"),
        (&["twilio.com"], "twilio"),
        (&["ultramsg.com"], "ultramsg"),
        (&["360dialog.io"], "360dialog"),
        (&["wati.io"], "wati"),
        (&["/api/sendtext"], "waha"),
        (&["/send/message"], "gowa"),
        (&["/send-message"], "mpwa"),
    ];
    known
        .iter()
        .find(|(needles, _)| needles.iter().any(|n| url.contains(n)))
        .map_or("custom", |(_, name)| name)
        .to_string()
}

fn masked(secret: &str) -> String {
    if secret.is_empty() {
        String::new()
    } else if secret.chars().count() > 6 {
        format!("{}...", secret.chars().take(6).collect::<String>())
    } else {
        "***".into()
    }
}

fn bots(conn: &Connection, cfg: &Config) -> Sql<Value> {
    let configs: Vec<Value> = olt::rows(conn, "SELECT * FROM bot_config", [])?
        .iter()
        .map(|c| {
            let text = |k: &str| c[k].as_str().unwrap_or("");
            // Kedua kolom tersimpan terenkripsi (BotConfig.bot_token/api_key).
            let token = olt::decrypt(cfg, text("bot_token"));
            let key = olt::decrypt(cfg, text("api_key"));
            let (token, key) = (token.as_str(), key.as_str());
            let kind = text("bot_type");
            let shown = if kind == "telegram" {
                masked(token)
            } else {
                token.to_string()
            };
            let mut item = json!({
                "id": c["id"], "bot_type": c["bot_type"],
                "enabled": c["enabled"].as_i64().map(|v| v != 0),
                "bot_token": shown, "has_bot_token": !token.is_empty(),
                "chat_id": text("chat_id"), "api_url": text("api_url"),
                "api_key": masked(key), "has_api_key": !key.is_empty(),
                "phone_number": text("phone_number"),
            });
            if kind == "whatsapp" {
                item["provider"] = json!(wa_provider(text("api_url"), token));
                item["sender"] = json!(text("chat_id"));
            }
            item
        })
        .collect();
    Ok(json!({"configs": configs}))
}

// ─── Pengaturan AI ───

pub(crate) fn ai(conn: &Connection, cfg: &Config) -> Sql<Option<Value>> {
    let defaults = [
        ("ai_enabled", "0"),
        ("ai_provider", "anthropic"),
        ("ai_base_url", ""),
        ("ai_model", ""),
        ("ai_max_tokens", "1024"),
        ("ai_allowed_senders", ""),
        ("ai_channel_whatsapp", "1"),
        ("ai_channel_telegram", "0"),
        ("ai_stt_base_url", ""),
        ("ai_stt_model", ""),
    ];
    let mut out = Row::new();
    for (key, default) in defaults {
        let mut value = config_value(conn, key)?;
        if value.is_empty() {
            value = default.into();
        }
        out.insert(key.into(), json!(value));
    }
    let models = [("anthropic", "claude-haiku-5-5"), ("openai", "gpt-4o-mini")];
    let bases = [
        ("anthropic", "https://api.anthropic.com"),
        ("openai", "https://api.openai.com/v1"),
    ];
    let provider = if out["ai_provider"] == "openai" { 1 } else { 0 };
    out.insert("ai_provider".into(), json!(models[provider].0));
    let mut fill = |key: &str, default: &str| {
        let value = out[key].as_str().unwrap_or("").to_string();
        let value = if value.is_empty() {
            default.to_string()
        } else {
            value
        };
        out.insert(key.to_string(), json!(value));
        value
    };
    let model = fill("ai_model", models[provider].1);
    let base = fill("ai_base_url", bases[provider].1);
    let base = base.trim_end_matches('/').to_string();
    // Model pensiun: Python menulis penggantinya ke database.
    if base.contains("generativelanguage.googleapis.com") && model == "gemini-2.5-flash" {
        return Ok(None);
    }
    out.insert("ai_base_url".into(), json!(base));
    for (field, key) in [
        ("has_key", "ai_api_key_enc"),
        ("has_stt_key", "ai_stt_key_enc"),
    ] {
        let secret = olt::decrypt(cfg, &config_value(conn, key)?);
        out.insert(field.into(), json!(!secret.is_empty()));
    }
    let map = |pairs: [(&str, &str); 2]| -> Row {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), json!(v)))
            .collect()
    };
    Ok(Some(json!({"success": true, "config": out,
                   "default_model": map(models), "default_base": map(bases)})))
}

fn next_onu_id(
    conn: &Connection,
    olt: i64,
    frame: i64,
    slot: i64,
    port: i64,
) -> Sql<Option<Value>> {
    let found = olt::rows(
        conn,
        "SELECT telnet_enabled, ssh_enabled, cli_username FROM olts WHERE id = ?1",
        [olt],
    )?;
    let Some(row) = found.first() else {
        return Ok(None);
    };
    let on = |k: &str| row[k].as_i64().is_some_and(|v| v != 0);
    let username = row["cli_username"].as_str().is_some_and(|u| !u.is_empty());
    // CLI aktif: Python bertanya langsung ke OLT.
    if (on("telnet_enabled") || on("ssh_enabled")) && username {
        return Ok(None);
    }
    let used: std::collections::HashSet<i64> = olt::rows(
        conn,
        "SELECT onu_id FROM onus WHERE olt_id = ?1 AND frame = ?2 AND slot = ?3 AND port = ?4",
        [olt, frame, slot, port],
    )?
    .iter()
    .filter_map(|r| r["onu_id"].as_i64())
    .collect();
    Ok((1..=128)
        .find(|id| !used.contains(id))
        .map(|id| json!({"success": true, "onu_id": id})))
}

/// None = serahkan ke Python (termasuk bila izin kurang).
pub fn render(
    conn: &Connection,
    cfg: &Config,
    page: &SettingsPage,
    user: i64,
) -> Sql<Option<(StatusCode, Value)>> {
    let allowed = |perm: &str| misc::access(conn, user, perm).map(|a| a.1);
    let body = match page {
        SettingsPage::ActionLogs(filter) => {
            if !allowed("manage_users")? {
                return Ok(None);
            }
            let super_admin = misc::access(conn, user, "manage_users")?.0;
            action_logs(conn, cfg, filter, super_admin)?
        }
        SettingsPage::Bots => {
            if !allowed("customization")? {
                return Ok(None);
            }
            Some(bots(conn, cfg)?)
        }
        SettingsPage::Ai => {
            if !misc::access(conn, user, "customization")?.0 {
                return Ok(None);
            }
            ai(conn, cfg)?
        }
        SettingsPage::VapidKey => {
            let public = config_value(conn, "vapid_public_key")?;
            // Belum ada pasangan kunci: Python yang membuatnya.
            if public.is_empty() || config_value(conn, "vapid_private_key")?.is_empty() {
                return Ok(None);
            }
            Some(json!({"success": true, "public_key": public}))
        }
        SettingsPage::Snmp => {
            let can_edit = allowed("settings_ip_olts")?;
            crate::snmp_settings::view(conn, cfg, can_edit)?
        }
        SettingsPage::NextOnuId {
            olt,
            frame,
            slot,
            port,
        } => {
            if !allowed("add_onu")? {
                return Ok(None);
            }
            next_onu_id(conn, *olt, *frame, *slot, *port)?
        }
    };
    Ok(body.map(|b| (StatusCode::OK, b)))
}
