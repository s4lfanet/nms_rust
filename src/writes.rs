//! Simpan/ubah/hapus: wilayah teknisi, template, profil TR069, aturan alert,
//! dan jadwal pemeliharaan.
//!
//! Hanya jalur sukses dengan tipe data lazim yang dijawab Rust. Semua yang
//! lain (tanpa izin, data tidak ada, isian salah) diteruskan ke Python selagi
//! belum ada yang tersimpan, jadi pesan penolakannya tetap dari Python.

use crate::{
    acs, acs_map, acs_remote,
    admin::{self, saved, Me, Note, Reply},
    cloudflare,
    config::Config,
    db, dd, extras, field, files, ftth_write, genieacs, notify_test, olt, olt_admin, olt_cmd,
    olt_copy, olt_prof, olt_system, olt_test, olt_uplink, omci_section, omci_wan, onu_action,
    onu_migrate, onu_replace, onu_scan, onu_signal, onu_status, pre_register, router_ops,
    settings_write, snmp, snmp_live, syslog, system_update, vps_routes, wa, web, App,
};
use axum::{
    body::Body,
    http::{HeaderMap, Method, Response},
};
use rusqlite::{
    params, params_from_iter, types::Value as Cell, Connection, OptionalExtension, Result as Sql,
    TransactionBehavior,
};
use serde_json::{json, Map, Value};
use std::{net::IpAddr, sync::Arc};
use time::{format_description::well_known::Rfc3339, OffsetDateTime, UtcOffset};

type Data = Map<String, Value>;

#[derive(Clone, PartialEq, Debug)]
pub enum Write {
    AddArea,
    AreaScope,
    AddAreas,
    DeleteArea(i64),
    CreateTemplate,
    UpdateTemplate(i64),
    DeleteTemplate(i64),
    CreateTr069,
    UpdateTr069(i64),
    DeleteTr069(i64),
    AlertRule(i64),
    AddWindow,
    Files(files::Files),
    Genie(genieacs::GenieOp),
    Wa(wa::WaOp),
    AcsRemote(acs_remote::AcsOp),
    SnmpTest,
    Notify(notify_test::NotifyOp),
    Olt(olt_admin::OltOp),
    TestOlt(Option<i64>),
    SlaProfiles(i64),
    /// None = semua OLT.
    Sync(Option<i64>),
    /// (onu, indeks service, hapus)
    OmciWan(i64, i64, bool),
    OmciSection(i64),
    OnuReplace(i64),
    PreRegister,
    UplinkRefresh(i64),
    Vps(vps_routes::VpsOp),
    Cloudflare(cloudflare::CfOp),
    UpdateCheck,
    OltSystem(olt_system::SystemOp),
    OnuStatus(i64),
    Onu(i64, onu_action::OnuCmd),
    ClearSyslog,
    ScanOnu,
    Signal(i64),
    CopyConfig,
    Migrate(onu_migrate::MigrateOp),
    OltCmd(olt_cmd::OltCmd),
    Router(router_ops::RouterOp),
    Extra(extras::Extra),
    Ftth(ftth_write::FtthWrite),
    Acs(acs::AcsWrite),
    Dd(dd::DdWrite),
    Settings(settings_write::SettingsWrite),
    Snmp(snmp::write::SnmpWrite),
}

fn number(text: &str) -> Option<i64> {
    if text.is_empty() || text.len() > 18 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

pub fn route(method: &Method, path: &str) -> Option<Write> {
    use Write::*;
    let parts: Vec<&str> = path.strip_prefix("/api/")?.split('/').collect();
    Some(match (method.as_str(), parts.as_slice()) {
        ("POST", ["technician-areas"]) => AddArea,
        ("POST", ["onu", id, "get-status"]) => OnuStatus(number(id)?),
        ("POST", ["syslog", "clear"]) => ClearSyslog,
        ("POST", ["scan-unconfigured"]) => ScanOnu,
        ("POST", ["olt", "copy-config"]) => CopyConfig,
        ("POST", ["olt", id, "refresh-signal"]) => Signal(number(id)?),
        ("POST", ["onu", id, "action"]) => Onu(number(id)?, onu_action::OnuCmd::Action),
        ("POST", ["onu", id, "save-config"]) => Onu(number(id)?, onu_action::OnuCmd::SaveConfig),
        ("POST", ["onu", id, "refresh-status"]) => Onu(number(id)?, onu_action::OnuCmd::Refresh),
        (verb @ ("POST" | "DELETE"), ["onu", id, "wan-service", index]) => {
            OmciWan(number(id)?, number(index)?, verb == "DELETE")
        }
        ("POST", ["olt", id, "uplink", "refresh"]) => UplinkRefresh(number(id)?),
        ("POST", ["onu", id, "replace"]) => OnuReplace(number(id)?),
        ("POST", ["pre-register"]) => PreRegister,
        ("POST", ["onu", id, "section-config"]) => OmciSection(number(id)?),
        ("POST", ["onu", id, "delete"]) => Onu(number(id)?, onu_action::OnuCmd::Remove),
        ("GET", ["onu", id, "traffic"]) => Onu(number(id)?, onu_action::OnuCmd::Traffic),
        ("GET", ["olt", id, "speed-profiles-full"]) => SlaProfiles(number(id)?),
        ("POST", ["onu", id, "resync-config"]) => Onu(number(id)?, onu_action::OnuCmd::Resync),
        ("POST", ["olt", "sync-all"]) => Sync(None),
        ("POST", ["olt", id, "sync"]) => Sync(Some(number(id)?)),
        ("POST", ["olt", "test-connection"]) => TestOlt(None),
        ("POST", ["olt", id, "test-connection"]) => TestOlt(Some(number(id)?)),
        ("POST", ["onu", id, "update-field"]) => Onu(number(id)?, onu_action::OnuCmd::Field),
        ("POST", ["onu", id, "update"]) => Onu(number(id)?, onu_action::OnuCmd::Update),
        ("PUT", ["technician-areas", "scope"]) => AreaScope,
        ("POST", ["technician-areas", "bulk"]) => AddAreas,
        ("DELETE", ["technician-areas", id]) => DeleteArea(number(id)?),
        ("POST", ["template"]) => CreateTemplate,
        ("PUT", ["template", id]) => UpdateTemplate(number(id)?),
        ("DELETE", ["template", id]) => DeleteTemplate(number(id)?),
        ("POST", ["tr069"]) => CreateTr069,
        ("PUT", ["tr069", id]) => UpdateTr069(number(id)?),
        ("DELETE", ["tr069", id]) => DeleteTr069(number(id)?),
        ("PUT", ["alert-rules", id]) => AlertRule(number(id)?),
        ("POST", ["maintenance"]) => AddWindow,
        ("GET", ["system", "update", "check"]) => UpdateCheck,
        _ => extras::route(method, path)
            .map(Extra)
            .or_else(|| files::route(method, path).map(Files))
            .or_else(|| genieacs::route(method.as_str(), path).map(Genie))
            .or_else(|| wa::route(method.as_str(), path).map(Wa))
            .or_else(|| acs_remote::route(method.as_str(), path).map(AcsRemote))
            .or_else(|| (method.as_str() == "POST" && path == "/api/snmp/test").then_some(SnmpTest))
            .or_else(|| notify_test::route(method.as_str(), path).map(Notify))
            .or_else(|| olt_admin::route(method.as_str(), path).map(Olt))
            .or_else(|| vps_routes::route(method.as_str(), path).map(Vps))
            .or_else(|| cloudflare::route(method.as_str(), path).map(Cloudflare))
            .or_else(|| olt_system::route(method.as_str(), path).map(OltSystem))
            .or_else(|| olt_cmd::route(method.as_str(), path).map(OltCmd))
            .or_else(|| onu_migrate::route(method.as_str(), &parts).map(Migrate))
            .or_else(|| router_ops::route(method.as_str(), path).map(Router))
            .or_else(|| ftth_write::route(method, path).map(Ftth))
            .or_else(|| acs::route(method, path).map(Acs))
            .or_else(|| dd::route(method, path).map(Dd))
            .or_else(|| settings_write::route(method, path).map(Settings))
            .or_else(|| snmp::write::route(method, path).map(Snmp))?,
    })
}

pub async fn handle(
    app: &App,
    write: Write,
    method: &Method,
    headers: &HeaderMap,
    body: &[u8],
    peer: IpAddr,
) -> Option<Response<Body>> {
    let cfg = Arc::clone(&app.cfg);
    let agent = web::latin1(headers, "user-agent").unwrap_or_default();
    // Reset kolom tidak membaca body; jangan syaratkan JSON seperti POST lain.
    let method = match &write {
        Write::Genie(op) if op.bodyless() => &Method::DELETE,
        Write::Wa(_) | Write::OnuStatus(_) | Write::Sync(_) => &Method::DELETE,
        Write::Acs(acs::AcsWrite::Map(acs_map::MapOp::Reconcile)) => &Method::DELETE,
        Write::AcsRemote(acs_remote::AcsOp::Cancel(..)) => &Method::DELETE,
        Write::Notify(notify_test::NotifyOp::Telegram) => &Method::DELETE,
        Write::Onu(
            _,
            onu_action::OnuCmd::SaveConfig
            | onu_action::OnuCmd::Refresh
            | onu_action::OnuCmd::Resync
            | onu_action::OnuCmd::Remove,
        ) => &Method::DELETE,
        Write::OltCmd(op) if op.bodyless() => &Method::DELETE,
        // Isi JSON pada DELETE ini wajib dibaca.
        Write::OltCmd(op) if op.is_delete() => &Method::POST,
        Write::Vps(vps_routes::VpsOp::Apply(_)) => &Method::DELETE,
        Write::OltSystem(olt_system::SystemOp::Discover(_)) => &Method::DELETE,
        Write::Cloudflare(
            cloudflare::CfOp::Install | cloudflare::CfOp::Start | cloudflare::CfOp::Stop,
        ) => &Method::DELETE,
        Write::Extra(extras::Extra::ResetColumns)
        | Write::Files(files::Files::Unpin(_))
        | Write::Router(
            router_ops::RouterOp::Test(_)
            | router_ops::RouterOp::Ping(_)
            | router_ops::RouterOp::Audit(_),
        ) => &Method::DELETE,
        // Hapus tanpa isi; pengulangan setelah konfirmasi membawa JSON.
        Write::OmciWan(_, _, true) if body.is_empty() => &Method::DELETE,
        Write::OmciWan(_, _, true) => &Method::POST,
        Write::UplinkRefresh(_) | Write::Signal(_) => &Method::DELETE,
        _ => method,
    };
    let created = Arc::new(std::sync::OnceLock::new());
    let new_olt = Arc::clone(&created);
    let response = admin::respond(app, method, headers, body, peer, move |conn, me, data| {
        // Python tidak menyalakan foreign key; samakan perilakunya.
        conn.pragma_update(None, "foreign_keys", false)?;
        if me.must_change {
            return Ok(None);
        }
        let data = data.cloned().unwrap_or_default();
        match write {
            Write::Extra(extra) => extras::run(conn, me, extra, &data, &agent),
            Write::Files(write) => files::run(conn, &cfg, me, write, &data),
            Write::Genie(op) => genieacs::run(conn, &cfg, me, &op, &data),
            Write::Wa(op) => wa::run(conn, me, op),
            Write::AcsRemote(op) => acs_remote::run(conn, &cfg, me, op, &data),
            Write::SnmpTest => snmp_live::test(conn, &cfg, me, &data),
            Write::Notify(op) => notify_test::run(conn, &cfg, me, op, &data),
            Write::OnuStatus(onu) => onu_status::get_status(conn, &cfg, me, onu),
            Write::ScanOnu => onu_scan::run(conn, &cfg, me, &data),
            Write::CopyConfig => olt_copy::run(conn, &cfg, me, &data),
            Write::Migrate(op) => onu_migrate::run(conn, &cfg, me, op, &data),
            Write::Signal(olt) => onu_signal::run(conn, &cfg, me, olt),
            Write::ClearSyslog => syslog::clear(&cfg, me, &data),
            Write::Onu(onu, cmd @ onu_action::OnuCmd::Remove) => {
                // OLT dicatat sebelum barisnya hilang, untuk memicu sync.
                let olt: Option<i64> = conn
                    .query_row("SELECT olt_id FROM onus WHERE id = ?1", [onu], |r| r.get(0))
                    .optional()?;
                let reply = onu_action::run(conn, &cfg, me, onu, cmd, &data)?;
                let left: i64 =
                    conn.query_row("SELECT count(*) FROM onus WHERE id = ?1", [onu], |r| {
                        r.get(0)
                    })?;
                if let (Some(olt), 0) = (olt, left) {
                    let _ = new_olt.set(olt);
                }
                Ok(reply)
            }
            Write::Onu(onu, cmd) => onu_action::run(conn, &cfg, me, onu, cmd, &data),
            Write::OltCmd(op) => olt_cmd::run(conn, &cfg, me, op, &data),
            Write::Vps(op) => vps_routes::run(conn, me, op, &data),
            Write::Cloudflare(op) => cloudflare::run(conn, me, op, &data),
            Write::UpdateCheck => system_update::check(&cfg.data, me),
            Write::OltSystem(op) => olt_system::run(conn, &cfg, me, op, &data),
            Write::SlaProfiles(olt) => olt_prof::sla_list(conn, &cfg, olt),
            Write::OmciWan(onu, index, delete) => {
                omci_wan::run(conn, &cfg, me, onu, index, delete, &data)
            }
            Write::OmciSection(onu) => omci_section::run(conn, &cfg, me, onu, &data),
            Write::UplinkRefresh(olt) if me.has("settings_ip_olts") => {
                olt_uplink::refresh(conn, &cfg, olt)
            }
            Write::UplinkRefresh(_) => Ok(None),
            Write::PreRegister => pre_register::run(conn, &cfg, me, &data),
            Write::OnuReplace(onu) => {
                let (reply, olt) = onu_replace::run(conn, &cfg, me, onu, &data)?;
                if let Some(olt) = olt {
                    let _ = new_olt.set(olt);
                }
                Ok(reply)
            }
            Write::Sync(Some(olt)) => crate::sync::job::single(conn, &cfg, me, olt),
            Write::Sync(None) => crate::sync::job::all(conn, &cfg, me),
            Write::TestOlt(olt) => olt_test::run(conn, &cfg, me, olt, &data),
            Write::Olt(olt_admin::OltOp::Create) => {
                olt_admin::create(conn, &cfg, me, &data, &new_olt)
            }
            Write::Olt(op) => olt_admin::run(conn, &cfg, me, op, &data),
            Write::Router(op) => router_ops::run(conn, &cfg, me, &op, &data),
            Write::Ftth(write) => ftth_write::run(conn, &cfg, me, write, &data),
            Write::Acs(write) => acs::run(conn, &cfg, me, write, &data),
            Write::Dd(write) => dd::run(conn, me, write, &data),
            Write::Settings(write) => settings_write::run(conn, &cfg, me, write, &data),
            Write::Snmp(write) => snmp::write::run(conn, me, write, &data),
            _ => run(conn, &cfg, me, write, &data),
        }
    })
    .await;
    if let Some(&id) = created.get() {
        initial_sync(app, id, headers, peer).await;
    }
    response
}

/// Sync pertama OLT baru masih dijalankan Python (thread di prosesnya), dipicu
/// dengan sesi pengguna. Bila gagal, auto-sync berkala tetap mengambilnya.
async fn initial_sync(app: &App, id: i64, headers: &HeaderMap, peer: IpAddr) {
    let mut request = axum::http::Request::new(Body::from("{}"));
    *request.method_mut() = Method::POST;
    let Ok(uri) = format!("/api/olt/{id}/sync").parse() else {
        return;
    };
    *request.uri_mut() = uri;
    *request.headers_mut() = headers.clone();
    request.headers_mut().remove("content-length");
    request
        .headers_mut()
        .remove(axum::http::header::TRANSFER_ENCODING);
    let response = crate::proxy::forward(&app.client, &app.cfg.backend, peer, request).await;
    if !response.status().is_success() {
        eprintln!("Sync awal OLT {id} tidak terpicu: {}", response.status());
    }
}

fn reply(body: Value) -> Option<Reply> {
    admin::ok(body)
}

fn done() -> Option<Reply> {
    reply(json!({"success": true}))
}

fn note(action: &'static str, category: &'static str, target: String, detail: String) -> Note {
    Note {
        action,
        category,
        target,
        detail,
    }
}

#[derive(Clone, Copy)]
enum Kind {
    Text,
    Int,
    OptionalInt,
    Real,
    Flag,
}

/// Nilai JSON → isi kolom; None = tipe tidak lazim.
fn cell(value: &Value, kind: Kind) -> Option<Cell> {
    Some(match (kind, value) {
        (Kind::Text, Value::String(s)) => Cell::Text(s.clone()),
        (Kind::Int | Kind::OptionalInt, Value::Number(n)) => Cell::Integer(n.as_i64()?),
        (Kind::OptionalInt, Value::Null) => Cell::Null,
        (Kind::Real, Value::Number(n)) => Cell::Real(n.as_f64()?),
        (Kind::Flag, Value::Bool(b)) => Cell::Integer(i64::from(*b)),
        _ => return None,
    })
}

/// Kolom yang dikirim, dalam urutan `fields`.
fn sent(data: &Data, fields: &[(&'static str, Kind)]) -> Option<Vec<(&'static str, Cell)>> {
    fields
        .iter()
        .filter_map(|(name, kind)| {
            data.get(*name)
                .map(|value| cell(value, *kind).map(|cell| (*name, cell)))
        })
        .collect()
}

fn update(conn: &Connection, table: &str, id: i64, values: Vec<(&str, Cell)>) -> Sql<()> {
    if values.is_empty() {
        return Ok(());
    }
    let columns: Vec<String> = values.iter().map(|(n, _)| format!("{n} = ?")).collect();
    let mut cells: Vec<Cell> = values.into_iter().map(|(_, c)| c).collect();
    cells.push(Cell::Integer(id));
    conn.execute(
        &format!("UPDATE {table} SET {} WHERE id = ?", columns.join(", ")),
        params_from_iter(cells),
    )?;
    Ok(())
}

fn insert(conn: &Connection, table: &str, mut values: Vec<(&str, Cell)>) -> Sql<i64> {
    values.push(("created_at", Cell::Text(db::now_stored())));
    let columns: Vec<&str> = values.iter().map(|(n, _)| *n).collect();
    let marks = vec!["?"; columns.len()].join(", ");
    conn.execute(
        &format!(
            "INSERT INTO {table} ({}) VALUES ({marks})",
            columns.join(", ")
        ),
        params_from_iter(values.into_iter().map(|(_, c)| c)),
    )?;
    Ok(conn.last_insert_rowid())
}

/// Semua kolom dengan nilai bawaan seperti `data.get(nama, bawaan)`.
fn filled(
    data: &Data,
    fields: &[(&'static str, Kind, Value)],
) -> Option<Vec<(&'static str, Cell)>> {
    fields
        .iter()
        .map(|(name, kind, default)| {
            cell(data.get(*name).unwrap_or(default), *kind).map(|c| (*name, c))
        })
        .collect()
}

fn single(conn: &Connection, sql: &str, id: i64) -> Sql<Option<String>> {
    Ok(conn
        .query_row(sql, [id], |r| r.get::<_, Option<String>>(0))
        .optional()?
        .map(Option::unwrap_or_default))
}

const TEMPLATE: [(&str, Kind); 9] = [
    ("name", Kind::Text),
    ("vendor", Kind::Text),
    ("model", Kind::Text),
    ("onu_type", Kind::Text),
    ("tcont_profile", Kind::Text),
    ("traffic_profile", Kind::Text),
    ("vlan", Kind::Int),
    ("description", Kind::Text),
    ("config", Kind::Text),
];

const TR069: [(&str, Kind); 6] = [
    ("name", Kind::Text),
    ("acs_url", Kind::Text),
    ("acs_username", Kind::Text),
    ("default_olt_id", Kind::OptionalInt),
    ("vlan", Kind::Int),
    ("vlan_mode", Kind::Text),
];

const RULE: [(&str, Kind); 21] = [
    ("name", Kind::Text),
    ("enabled", Kind::Flag),
    ("check_offline", Kind::Flag),
    ("check_dyinggasp", Kind::Flag),
    ("check_los", Kind::Flag),
    ("check_rx_power", Kind::Flag),
    ("rx_threshold", Kind::Real),
    ("rx_change_threshold", Kind::Real),
    ("check_olt_offline", Kind::Flag),
    ("check_olt_cpu", Kind::Flag),
    ("check_olt_memory", Kind::Flag),
    ("check_olt_temperature", Kind::Flag),
    ("olt_cpu_threshold", Kind::Real),
    ("olt_memory_threshold", Kind::Real),
    ("olt_temp_threshold", Kind::Real),
    ("notify_bell", Kind::Flag),
    ("notify_telegram", Kind::Flag),
    ("notify_whatsapp", Kind::Flag),
    ("notify_whatsapp_native", Kind::Flag),
    ("notify_push", Kind::Flag),
    ("target_roles", Kind::Text),
];

fn node_name(conn: &Connection, kind: &str, id: i64) -> Sql<Option<String>> {
    if kind == "olt" {
        return single(conn, "SELECT name FROM olts WHERE id = ?1", id);
    }
    Ok(field::node(conn, kind, &json!(id))?.map(|n| olt::text(&n["name"]).to_string()))
}

fn area_role(data: &Data) -> &'static str {
    if data.get("role").and_then(Value::as_str) == Some("backup") {
        "backup"
    } else {
        "primary"
    }
}

/// Buat atau ubah peran; true = baris baru, false = peran diubah, None = sama.
fn put_area(
    conn: &Connection,
    user: i64,
    kind: &str,
    node: i64,
    role: &str,
) -> Sql<(i64, Option<bool>)> {
    let found: Option<(i64, String)> = conn
        .query_row(
            "SELECT id, role FROM technician_areas
             WHERE user_id = ?1 AND node_type = ?2 AND node_id = ?3",
            params![user, kind, node],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    Ok(match found {
        Some((id, old)) if old == role => (id, None),
        Some((id, _)) => {
            conn.execute(
                "UPDATE technician_areas SET role = ?1 WHERE id = ?2",
                params![role, id],
            )?;
            (id, Some(false))
        }
        None => {
            let values = vec![
                ("user_id", Cell::Integer(user)),
                ("node_type", Cell::Text(kind.into())),
                ("node_id", Cell::Integer(node)),
                ("role", Cell::Text(role.into())),
            ];
            (insert(conn, "technician_areas", values)?, Some(true))
        }
    })
}

const USERNAME: &str = "SELECT username FROM users WHERE id = ?1";

fn add_area(conn: &mut Connection, data: &Data) -> Sql<Option<Reply>> {
    let int = |key: &str| data.get(key).and_then(Value::as_i64);
    let (Some(user), Some(node), Some(kind)) = (
        int("user_id"),
        int("node_id"),
        data.get("node_type").and_then(Value::as_str),
    ) else {
        return Ok(None);
    };
    if !["olt", "otb", "jc", "odc", "odp"].contains(&kind) {
        return Ok(None);
    }
    let role = area_role(data);
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let (Some(username), Some(name)) = (single(&tx, USERNAME, user)?, node_name(&tx, kind, node)?)
    else {
        return Ok(None);
    };
    let (id, _) = put_area(&tx, user, kind, node, role)?;
    let all = field::areas(&tx)?;
    let area = all["areas"]
        .as_array()
        .and_then(|list| list.iter().find(|a| a["id"] == id))
        .cloned()
        .unwrap_or_default();
    tx.commit()?;
    Ok(saved(
        json!({"success": true, "area": area}),
        note(
            "technician_area_set",
            "users",
            username,
            format!("{} {name} ({role})", kind.to_uppercase()),
        ),
    ))
}

fn add_areas(conn: &mut Connection, data: &Data) -> Sql<Option<Reply>> {
    let list = |key: &str| data.get(key).and_then(Value::as_array);
    let (Some(users), Some(nodes)) = (list("user_ids"), list("nodes")) else {
        return Ok(None);
    };
    let users: Option<std::collections::BTreeSet<i64>> = users.iter().map(Value::as_i64).collect();
    let nodes: Option<std::collections::BTreeSet<(String, i64)>> = nodes
        .iter()
        .map(|n| {
            let kind = n.get("node_type")?.as_str()?;
            Some((kind.to_string(), n.get("node_id")?.as_i64()?))
        })
        .collect();
    let (Some(users), Some(nodes)) = (users, nodes) else {
        return Ok(None);
    };
    if users.is_empty() || nodes.is_empty() || users.len() * nodes.len() > 2000 {
        return Ok(None);
    }
    let role = area_role(data);
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut names = Vec::new();
    for user in &users {
        let Some(name) = single(&tx, USERNAME, *user)? else {
            return Ok(None);
        };
        names.push(name);
    }
    for (kind, node) in &nodes {
        let known = ["olt", "otb", "jc", "odc", "odp"].contains(&kind.as_str());
        if !known || node_name(&tx, kind, *node)?.is_none() {
            return Ok(None);
        }
    }
    let (mut added, mut changed) = (0, 0);
    for user in &users {
        for (kind, node) in &nodes {
            match put_area(&tx, *user, kind, *node, role)?.1 {
                Some(true) => added += 1,
                Some(false) => changed += 1,
                None => {}
            }
        }
    }
    tx.commit()?;
    Ok(saved(
        json!({"success": true, "added": added, "changed": changed}),
        note(
            "technician_area_bulk",
            "users",
            names.join(","),
            format!(
                "{} wilayah ({role}): +{added}, diubah {changed}",
                nodes.len()
            ),
        ),
    ))
}

/// ISO-8601 dengan zona waktu → UTC naif tersimpan. Tanpa zona: Python.
fn moment(data: &Data, key: &str) -> Option<(OffsetDateTime, String)> {
    let text = data.get(key)?.as_str()?;
    if text.as_bytes().get(10) != Some(&b'T') {
        return None;
    }
    let at = OffsetDateTime::parse(text, &Rfc3339)
        .ok()?
        .to_offset(UtcOffset::UTC);
    Some((at, db::timestamps(at).0))
}

fn add_window(conn: &mut Connection, me: &Me, data: &Data) -> Sql<Option<Reply>> {
    let (Some(start), Some(end)) = (moment(data, "start_time"), moment(data, "end_time")) else {
        return Ok(None);
    };
    if end.0 <= start.0 {
        return Ok(None);
    }
    let kind = match data.get("node_type") {
        None | Some(Value::Null) => "",
        Some(Value::String(s)) => s,
        Some(_) => return Ok(None),
    };
    let Some(reason) = data.get("reason").map_or(Some(""), Value::as_str) else {
        return Ok(None);
    };
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let (node, olt_id) = if kind.is_empty() {
        let Some(olt_id) = cell(
            data.get("olt_id").unwrap_or(&Value::Null),
            Kind::OptionalInt,
        ) else {
            return Ok(None);
        };
        (Cell::Null, olt_id)
    } else {
        let Some(node) = data.get("node_id").and_then(Value::as_i64) else {
            return Ok(None);
        };
        if kind == "olt" || node == 0 || field::node(&tx, kind, &json!(node))?.is_none() {
            return Ok(None);
        }
        (Cell::Integer(node), Cell::Null)
    };
    let id = insert(
        &tx,
        "maintenance_windows",
        vec![
            ("node_type", Cell::Text(kind.into())),
            ("node_id", node),
            ("olt_id", olt_id),
            ("start_time", Cell::Text(start.1)),
            ("end_time", Cell::Text(end.1)),
            ("reason", Cell::Text(reason.into())),
            ("created_by", Cell::Text(me.username.clone())),
        ],
    )?;
    tx.commit()?;
    Ok(saved(
        json!({"success": true, "id": id}),
        note(
            "create",
            "maintenance",
            id.to_string(),
            format!("Maintenance: {reason}"),
        ),
    ))
}

fn run(
    conn: &mut Connection,
    cfg: &Config,
    me: &Me,
    write: Write,
    data: &Data,
) -> Sql<Option<Reply>> {
    use Write::*;
    let permission = match write {
        AddArea | AreaScope | AddAreas | DeleteArea(_) => "manage_users",
        CreateTemplate | UpdateTemplate(_) | DeleteTemplate(_) => "manage_templates",
        CreateTr069 | UpdateTr069(_) | DeleteTr069(_) => "manage_tr069",
        AlertRule(_) | AddWindow => "customization",
        Extra(_) | Files(_) | Genie(_) | Wa(_) | Olt(_) | TestOlt(_) | SlaProfiles(_) | Sync(_)
        | OmciWan(..) | OmciSection(_) | OnuReplace(_) | PreRegister | UplinkRefresh(_)
        | Vps(_) | OltSystem(_) | OnuStatus(_) | Onu(..) | ClearSyslog | ScanOnu | Signal(_)
        | CopyConfig | Migrate(_) | OltCmd(_) | Router(_) | Ftth(_) | Acs(_) | Dd(_)
        | Settings(_) | Snmp(_) | Notify(_) | AcsRemote(_) | SnmpTest | Cloudflare(_)
        | UpdateCheck => return Ok(None),
    };
    if !me.has(permission) {
        return Ok(None);
    }
    let begin = TransactionBehavior::Immediate;
    Ok(match write {
        AddArea => add_area(conn, data)?,
        AddAreas => add_areas(conn, data)?,
        AddWindow => add_window(conn, me, data)?,
        AreaScope => {
            let scope = match data.get("scope").and_then(Value::as_str) {
                Some("area") => "area",
                _ => "all",
            };
            let tx = conn.transaction_with_behavior(begin)?;
            let changed = tx.execute(
                "UPDATE system_config SET value = ?1 WHERE key = 'tech_alert_scope'",
                [scope],
            )?;
            if changed == 0 {
                tx.execute(
                    "INSERT INTO system_config (key, value, updated_at)
                     VALUES ('tech_alert_scope', ?1, ?2)",
                    params![scope, db::now_stored()],
                )?;
            }
            tx.commit()?;
            saved(
                json!({"success": true, "scope": scope}),
                note(
                    "technician_alert_scope",
                    "users",
                    "alert".into(),
                    scope.into(),
                ),
            )
        }
        DeleteArea(id) => {
            let tx = conn.transaction_with_behavior(begin)?;
            let found = tx
                .query_row(
                    "SELECT a.node_type, a.node_id, a.role, COALESCE(u.username, '')
                     FROM technician_areas a LEFT JOIN users u ON u.id = a.user_id
                     WHERE a.id = ?1",
                    [id],
                    |r| {
                        let kind: String = r.get(0)?;
                        let node: i64 = r.get(1)?;
                        let role: String = r.get(2)?;
                        let detail = format!("{} #{node} ({role})", kind.to_uppercase());
                        Ok((detail, r.get::<_, String>(3)?))
                    },
                )
                .optional()?;
            let Some((detail, username)) = found else {
                return Ok(None);
            };
            tx.execute("DELETE FROM technician_areas WHERE id = ?1", [id])?;
            tx.commit()?;
            saved(
                json!({"success": true}),
                note("technician_area_delete", "users", username, detail),
            )
        }
        CreateTemplate => {
            let fields: Vec<_> = TEMPLATE
                .iter()
                .map(|(name, kind)| {
                    let default = if *name == "vlan" {
                        json!(100)
                    } else {
                        json!("")
                    };
                    (*name, *kind, default)
                })
                .collect();
            let Some(values) = filled(data, &fields) else {
                return Ok(None);
            };
            let name = data.get("name").and_then(Value::as_str).unwrap_or("");
            let id = insert(conn, "templates", values)?;
            saved(
                json!({"success": true, "id": id}),
                note(
                    "create_template",
                    "system",
                    String::new(),
                    format!("Template: {name}"),
                ),
            )
        }
        UpdateTemplate(id) | DeleteTemplate(id) => {
            let tx = conn.transaction_with_behavior(begin)?;
            let Some(mut name) = single(&tx, "SELECT name FROM templates WHERE id = ?1", id)?
            else {
                return Ok(None);
            };
            let action = if write == DeleteTemplate(id) {
                tx.execute("DELETE FROM templates WHERE id = ?1", [id])?;
                "delete_template"
            } else {
                let Some(values) = sent(data, &TEMPLATE) else {
                    return Ok(None);
                };
                update(&tx, "templates", id, values)?;
                if let Some(new) = data.get("name").and_then(Value::as_str) {
                    name = new.to_string();
                }
                "update_template"
            };
            tx.commit()?;
            saved(
                json!({"success": true}),
                note(action, "system", String::new(), format!("Template: {name}")),
            )
        }
        CreateTr069 => {
            let fields: Vec<_> = TR069
                .iter()
                .map(|(name, kind)| {
                    let default = match *name {
                        "default_olt_id" => Value::Null,
                        "vlan" => json!(0),
                        "vlan_mode" => json!("tag"),
                        _ => json!(""),
                    };
                    (*name, *kind, default)
                })
                .collect();
            let password = data.get("acs_password").map_or(Some(""), Value::as_str);
            let (Some(mut values), Some(password)) = (filled(data, &fields), password) else {
                return Ok(None);
            };
            let Some(sealed) = olt::encrypt(cfg, password) else {
                return Ok(None);
            };
            values.push(("acs_password", Cell::Text(sealed)));
            let id = insert(conn, "tr069_profiles", values)?;
            reply(json!({"success": true, "id": id}))
        }
        UpdateTr069(id) => {
            let tx = conn.transaction_with_behavior(begin)?;
            let found = single(&tx, "SELECT name FROM tr069_profiles WHERE id = ?1", id)?;
            let (Some(_), Some(mut values)) = (found, sent(data, &TR069)) else {
                return Ok(None);
            };
            let password = match data.get("acs_password") {
                None | Some(Value::Null) => "",
                Some(Value::String(s)) => s,
                Some(_) => return Ok(None),
            };
            if !password.is_empty() && !password.starts_with("***") {
                let Some(sealed) = olt::encrypt(cfg, password) else {
                    return Ok(None);
                };
                values.push(("acs_password", Cell::Text(sealed)));
            }
            update(&tx, "tr069_profiles", id, values)?;
            tx.commit()?;
            done()
        }
        DeleteTr069(id) => match conn.execute("DELETE FROM tr069_profiles WHERE id = ?1", [id])? {
            0 => None,
            _ => done(),
        },
        AlertRule(id) => {
            let tx = conn.transaction_with_behavior(begin)?;
            let found = single(&tx, "SELECT name FROM alert_rules WHERE id = ?1", id)?;
            let (Some(_), Some(values)) = (found, sent(data, &RULE)) else {
                return Ok(None);
            };
            update(&tx, "alert_rules", id, values)?;
            tx.commit()?;
            done()
        }
        Extra(_) | Files(_) | Genie(_) | Wa(_) | Olt(_) | TestOlt(_) | SlaProfiles(_) | Sync(_)
        | OmciWan(..) | OmciSection(_) | OnuReplace(_) | PreRegister | UplinkRefresh(_)
        | Vps(_) | OltSystem(_) | OnuStatus(_) | Onu(..) | ClearSyslog | ScanOnu | Signal(_)
        | CopyConfig | Migrate(_) | OltCmd(_) | Router(_) | Ftth(_) | Acs(_) | Dd(_)
        | Settings(_) | Snmp(_) | Notify(_) | AcsRemote(_) | SnmpTest | Cloudflare(_)
        | UpdateCheck => None,
    })
}
