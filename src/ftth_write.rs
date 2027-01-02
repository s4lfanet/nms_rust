//! Simpan FTTH: node OTB/ODC/ODP/JC (buat & ubah), port ODP, splice, port PON,
//! status core, budget redaman, dan kunci peta (routes_ftth.py).
//!
//! Semua dalam satu transaksi. Kalau ada yang tidak lolos (validasi, bentuk
//! data tak lazim) transaksi dibatalkan dan Python yang menjawab, termasuk
//! pesan galatnya. Hapus OTB/ODC yang masih punya anak tetap di Python (kaskade
//! ORM berantai).

use crate::ftth::export;
use crate::notify_test::{exchange, Request, Sent};
use crate::{
    admin::{self, saved, Me, Note, Reply},
    config::Config,
    db, ftth, olt, reads,
};
use axum::http::Method;
use rusqlite::{
    params, params_from_iter, types::Value as Cell, Connection, OptionalExtension, Result as Sql,
    TransactionBehavior,
};
use serde_json::{json, Map, Value};

type Data = Map<String, Value>;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Node {
    Otb,
    Odc,
    Odp,
    Jc,
}

impl Node {
    fn name(self) -> &'static str {
        match self {
            Node::Otb => "otb",
            Node::Odc => "odc",
            Node::Odp => "odp",
            Node::Jc => "jc",
        }
    }
}

#[derive(Clone, PartialEq, Debug)]
pub enum FtthWrite {
    Create(Node),
    Update(Node, i64),
    OdpPort(i64),
    AddSplice(i64),
    UpdateSplice(i64, i64),
    DeleteSplice(i64, i64),
    AddPon,
    AutoRoute,
    UpdatePon(i64),
    Core(String, i64, i64),
    Budget,
    MapConfig,
    Delete(Node, i64),
    DeleteOdpPort(i64),
    SeedCoords(i64),
    DeletePhoto(Node, i64, String),
}

fn number(text: &str) -> Option<i64> {
    if text.is_empty() || text.len() > 12 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn node(text: &str) -> Option<Node> {
    Some(match text {
        "otb" => Node::Otb,
        "odc" => Node::Odc,
        "odp" => Node::Odp,
        "jc" => Node::Jc,
        _ => return None,
    })
}

pub fn route(method: &Method, path: &str) -> Option<FtthWrite> {
    use FtthWrite::*;
    let parts: Vec<&str> = path.strip_prefix("/api/ftth/")?.split('/').collect();
    Some(match (method.as_str(), parts.as_slice()) {
        ("POST", ["pon"]) => AddPon,
        ("POST", ["auto-route"]) => AutoRoute,
        ("PUT", ["pon", id]) => UpdatePon(number(id)?),
        ("POST", [kind]) => Create(node(kind)?),
        ("PUT", ["budget-settings"]) => Budget,
        ("PUT", ["map-config"]) => MapConfig,
        ("PUT", ["odp-port", id]) => OdpPort(number(id)?),
        ("POST", ["jc", id, "splice"]) => AddSplice(number(id)?),
        ("PUT", ["jc", id, "splice", splice]) => UpdateSplice(number(id)?, number(splice)?),
        ("DELETE", ["jc", id, "splice", splice]) => DeleteSplice(number(id)?, number(splice)?),
        ("PUT", ["cores", kind, id, core]) => Core((*kind).to_string(), number(id)?, number(core)?),
        ("PUT", [kind, id]) => Update(node(kind)?, number(id)?),
        ("DELETE", ["odp-port", id]) => DeleteOdpPort(number(id)?),
        ("POST", ["odp", id, "seed-onu-coords"]) => SeedCoords(number(id)?),
        ("DELETE", ["photos", kind, id, name]) => {
            DeletePhoto(node(kind)?, number(id)?, (*name).to_string())
        }
        ("DELETE", [kind, id]) => Delete(node(kind)?, number(id)?),
        _ => return None,
    })
}

// ─── Kolom ───

#[derive(Clone, Copy)]
enum Kind {
    Text,
    Int,
    Real,
}

/// (nama, jenis, bawaan saat buat, boleh NULL).
type Column = (&'static str, Kind, Option<&'static str>, bool);

const OTB: &[Column] = &[
    ("name", Kind::Text, Some(""), false),
    ("type", Kind::Text, Some("otb"), true),
    ("model", Kind::Text, Some(""), true),
    ("location", Kind::Text, Some(""), true),
    ("latitude", Kind::Real, None, true),
    ("longitude", Kind::Real, None, true),
    ("olt_id", Kind::Int, None, true),
    ("pon_port", Kind::Text, Some(""), true),
    ("total_cores", Kind::Int, Some("12"), true),
    ("fibers_per_tube", Kind::Int, Some("12"), false),
    ("feed_source", Kind::Text, Some("pon"), false),
    ("jc_id", Kind::Int, None, true),
    ("jc_core_number", Kind::Int, None, true),
    ("cable_length_meters", Kind::Real, None, true),
    ("cable_attenuation_per_km", Kind::Real, Some("0.35"), true),
    ("description", Kind::Text, Some(""), true),
];

const ODC: &[Column] = &[
    ("name", Kind::Text, Some(""), false),
    ("model", Kind::Text, Some(""), true),
    ("location", Kind::Text, Some(""), true),
    ("latitude", Kind::Real, None, true),
    ("longitude", Kind::Real, None, true),
    ("otb_id", Kind::Int, None, true),
    ("otb_core_number", Kind::Int, Some("1"), true),
    ("feed_source", Kind::Text, Some("otb"), false),
    ("jc_id", Kind::Int, None, true),
    ("jc_core_number", Kind::Int, None, true),
    ("total_cores", Kind::Int, Some("8"), true),
    ("fibers_per_tube", Kind::Int, Some("12"), false),
    ("splitter_model", Kind::Text, Some(""), true),
    ("splitter_ratio_type", Kind::Text, Some("even"), true),
    ("splitter_tap_loss_db", Kind::Real, None, true),
    ("splitter_through_loss_db", Kind::Real, None, true),
    ("cable_length_meters", Kind::Real, None, true),
    ("cable_attenuation_per_km", Kind::Real, Some("0.35"), true),
    ("description", Kind::Text, Some(""), true),
];

const ODP: &[Column] = &[
    ("name", Kind::Text, Some(""), false),
    ("model", Kind::Text, Some(""), true),
    ("location", Kind::Text, Some(""), true),
    ("latitude", Kind::Real, None, true),
    ("longitude", Kind::Real, None, true),
    ("odc_id", Kind::Int, None, true),
    ("odc_core_number", Kind::Int, Some("1"), true),
    ("feed_source", Kind::Text, Some("odc"), false),
    ("jc_id", Kind::Int, None, true),
    ("jc_core_number", Kind::Int, None, true),
    ("parent_odp_port_id", Kind::Int, None, true),
    ("total_ports", Kind::Int, Some("8"), false),
    ("splitter_model", Kind::Text, Some(""), true),
    ("splitter_ratio_type", Kind::Text, Some("even"), true),
    ("splitter_tap_loss_db", Kind::Real, None, true),
    ("splitter_through_loss_db", Kind::Real, None, true),
    ("cable_length_meters", Kind::Real, None, true),
    ("cable_attenuation_per_km", Kind::Real, Some("0.35"), true),
    ("description", Kind::Text, Some(""), true),
];

const JC: &[Column] = &[
    ("name", Kind::Text, Some(""), false),
    ("closure_type", Kind::Text, Some("inline"), true),
    ("location", Kind::Text, Some(""), true),
    ("latitude", Kind::Real, None, true),
    ("longitude", Kind::Real, None, true),
    ("total_cores", Kind::Int, Some("12"), true),
    ("fibers_per_tube", Kind::Int, Some("12"), false),
    ("parent_type", Kind::Text, None, true),
    ("parent_id", Kind::Int, None, true),
    ("cable_length_meters", Kind::Real, None, true),
    ("cable_attenuation_per_km", Kind::Real, Some("0.35"), true),
    ("description", Kind::Text, Some(""), true),
];

fn columns(node: Node) -> &'static [Column] {
    match node {
        Node::Otb => OTB,
        Node::Odc => ODC,
        Node::Odp => ODP,
        Node::Jc => JC,
    }
}

fn cell(value: &Value, kind: Kind) -> Option<Cell> {
    Some(match (kind, value) {
        (_, Value::Null) => Cell::Null,
        (Kind::Text, Value::String(s)) => Cell::Text(s.clone()),
        (Kind::Int, Value::Number(n)) => Cell::Integer(n.as_i64()?),
        (Kind::Real, Value::Number(n)) => Cell::Real(n.as_f64()?),
        _ => return None,
    })
}

fn default(column: &Column) -> Cell {
    match (column.2, column.1) {
        (None, _) => Cell::Null,
        (Some(v), Kind::Text) => Cell::Text(v.into()),
        (Some(v), Kind::Int) => v.parse().map_or(Cell::Null, Cell::Integer),
        (Some(v), Kind::Real) => v.parse().map_or(Cell::Null, Cell::Real),
    }
}

/// Nilai bawaan kolom (bawaan ORM Python) untuk baris hasil import.
pub(crate) fn node_defaults(kind: &str) -> Vec<(&'static str, Cell)> {
    let mut values: Vec<(&str, Cell)> = Vec::new();
    if kind == "odp_port" {
        values.extend([
            ("status", Cell::Text("available".into())),
            ("customer_name", Cell::Text(String::new())),
            ("customer_phone", Cell::Text(String::new())),
            ("description", Cell::Text(String::new())),
            ("feed_source", Cell::Text("direct".into())),
            ("cable_attenuation_per_km", Cell::Real(0.35)),
        ]);
    } else if let Some(node) = node(kind) {
        values.extend(columns(node).iter().map(|c| (c.0, default(c))));
        for name in ["cable_label", "cable_type", "cable_route"] {
            values.push((name, Cell::Text(String::new())));
        }
        values.push(("node_status", Cell::Text("active".into())));
    }
    values.push(("created_at", Cell::Text(db::now_stored())));
    values
}

// ─── _apply_field_info ───

fn iso_date(text: &str) -> Option<String> {
    let head: String = text.chars().take(10).collect();
    let b = head.as_bytes();
    let shape = b.len() == 10
        && b.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b'-',
            _ => c.is_ascii_digit(),
        });
    if !shape {
        return None;
    }
    let month = time::Month::try_from(head[5..7].parse::<u8>().ok()?).ok()?;
    time::Date::from_calendar_date(head[..4].parse().ok()?, month, head[8..].parse().ok()?).ok()?;
    Some(head)
}

/// None = payload ditolak atau bentuknya hanya dipahami Python.
fn field_info(data: &Data) -> Option<Vec<(&'static str, Cell)>> {
    let mut out = Vec::new();
    let text = |value: &Value| match value {
        Value::Null => Some(String::new()),
        Value::String(s) => Some(s.trim().to_string()),
        _ => None,
    };
    let cut = |s: String, n: usize| Cell::Text(s.chars().take(n).collect());
    if let Some(v) = data.get("cable_label") {
        out.push(("cable_label", cut(text(v)?, 100)));
    }
    if let Some(v) = data.get("cable_route") {
        out.push(("cable_route", cut(text(v)?, 2000)));
    }
    if let Some(v) = data.get("cable_type") {
        let kind = text(v)?.to_lowercase();
        let known = ["", "adss", "figure8", "duct", "drop", "indoor", "other"];
        if !known.contains(&kind.as_str()) {
            return None;
        }
        out.push(("cable_type", Cell::Text(kind)));
    }
    if let Some(v) = data.get("cable_cores") {
        let cores = match v {
            Value::Null => Cell::Null,
            Value::String(s) if s.is_empty() => Cell::Null,
            _ => Cell::Integer(v.as_i64().filter(|n| (1..=576).contains(n))?),
        };
        out.push(("cable_cores", cores));
    }
    if let Some(v) = data.get("node_status") {
        let mut status = text(v)?;
        if matches!(v, Value::Null) || v.as_str() == Some("") {
            status = "active".into();
        }
        let status = status.to_lowercase();
        if !["planned", "active", "maintenance", "retired"].contains(&status.as_str()) {
            return None;
        }
        out.push(("node_status", Cell::Text(status)));
    }
    if let Some(v) = data.get("installed_at") {
        let date = match v {
            Value::Null => Cell::Null,
            Value::String(s) if s.is_empty() => Cell::Null,
            Value::String(s) => Cell::Text(iso_date(s)?),
            _ => return None,
        };
        out.push(("installed_at", date));
    }
    Some(out)
}

// ─── Baris & SQL kecil ───

fn set(conn: &Connection, table: &str, id: i64, column: &str, value: &Cell) -> Sql<usize> {
    // `table` dan `column` selalu konstanta dari kode ini.
    conn.execute(
        &format!("UPDATE {table} SET {column} = ?1 WHERE id = ?2"),
        params![value, id],
    )
}

pub(crate) fn insert(conn: &Connection, table: &str, values: &[(&str, Cell)]) -> Sql<i64> {
    let names: Vec<&str> = values.iter().map(|(n, _)| *n).collect();
    let marks: Vec<String> = (1..=values.len()).map(|i| format!("?{i}")).collect();
    conn.execute(
        &format!(
            "INSERT INTO {table} ({}) VALUES ({})",
            names.join(", "),
            marks.join(", ")
        ),
        params_from_iter(values.iter().map(|(_, v)| v)),
    )?;
    Ok(conn.last_insert_rowid())
}

fn row(conn: &Connection, table: &str, id: i64) -> Sql<Option<Data>> {
    Ok(
        olt::rows(conn, &format!("SELECT * FROM {table} WHERE id = ?1"), [id])?
            .into_iter()
            .next(),
    )
}

fn int(row: &Data, key: &str) -> i64 {
    row.get(key).and_then(Value::as_i64).unwrap_or(0)
}

fn word<'a>(row: &'a Data, key: &str) -> &'a str {
    row.get(key).and_then(Value::as_str).unwrap_or("")
}

// ─── Core ───

/// users_of: node hilir pemakai core keluar.
fn users(conn: &Connection, owner: &str, id: i64, core: i64) -> Sql<Vec<(&'static str, i64)>> {
    let sources: &[(&'static str, &str)] = match owner {
        "otb" => &[(
            "odc",
            "ftth_odc WHERE feed_source = 'otb' AND otb_id = ?1 AND otb_core_number = ?2",
        )],
        "odc" => &[(
            "odp",
            "ftth_odp WHERE feed_source = 'odc' AND odc_id = ?1 AND odc_core_number = ?2",
        )],
        "jc" => &[
            (
                "otb",
                "ftth_otb WHERE feed_source = 'jc' AND jc_id = ?1 AND jc_core_number = ?2",
            ),
            (
                "odc",
                "ftth_odc WHERE feed_source = 'jc' AND jc_id = ?1 AND jc_core_number = ?2",
            ),
            (
                "odp",
                "ftth_odp WHERE feed_source = 'jc' AND jc_id = ?1 AND jc_core_number = ?2",
            ),
            (
                "odp_port",
                "ftth_odp_port WHERE feed_source = 'jc' AND jc_id = ?1 AND jc_core_number = ?2",
            ),
        ],
        _ => &[],
    };
    let mut out = Vec::new();
    for (kind, source) in sources {
        let mut stmt = conn.prepare(&format!("SELECT id FROM {source}"))?;
        let found = stmt.query_map([id, core], |r| r.get(0))?;
        for user in found {
            out.push((*kind, user?));
        }
    }
    Ok(out)
}

struct CoreRow {
    id: i64,
    status: String,
    holder: Option<(String, i64)>,
}

fn core_row(conn: &Connection, owner: &str, id: i64, core: i64) -> Sql<Option<CoreRow>> {
    conn.query_row(
        "SELECT id, status, assigned_to_type, assigned_to_id FROM ftth_fiber_core
         WHERE owner_type = ?1 AND owner_id = ?2 AND core_number = ?3 LIMIT 1",
        params![owner, id, core],
        |r| {
            let kind: Option<String> = r.get(2)?;
            let who: Option<i64> = r.get(3)?;
            Ok(CoreRow {
                id: r.get(0)?,
                status: r.get(1)?,
                holder: kind.zip(who),
            })
        },
    )
    .optional()
}

fn owns_cores(owner: &str) -> bool {
    matches!(owner, "otb" | "odc" | "jc")
}

struct Who<'a> {
    username: &'a str,
}

impl Who<'_> {
    #[allow(clippy::too_many_arguments)]
    fn history(
        &self,
        conn: &Connection,
        core: i64,
        action: &str,
        previous: Option<&str>,
        status: &str,
        holder: Option<(&str, i64)>,
        reason: &str,
    ) -> Sql<()> {
        conn.execute(
            "INSERT INTO ftth_core_assignment_history
                 (core_id, action, previous_status, new_status, assigned_to_type,
                  assigned_to_id, performed_by, reason, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                core,
                action,
                previous,
                status,
                holder.map(|h| h.0),
                holder.map(|h| h.1),
                self.username,
                reason,
                db::now_stored()
            ],
        )?;
        Ok(())
    }

    /// _touch_core
    #[allow(clippy::too_many_arguments)]
    fn touch(
        &self,
        conn: &Connection,
        owner: &str,
        owner_id: i64,
        core: i64,
        status: &str,
        holder: Option<(&str, i64)>,
        reason: &str,
    ) -> Sql<()> {
        if !owns_cores(owner) || owner_id == 0 || core == 0 {
            return Ok(());
        }
        let found = core_row(conn, owner, owner_id, core)?;
        let now = db::now_stored();
        let (kind, who) = (holder.map(|h| h.0), holder.map(|h| h.1));
        let (id, previous) = match &found {
            Some(c) => {
                conn.execute(
                    "UPDATE ftth_fiber_core SET status = ?1, assigned_to_type = ?2,
                            assigned_to_id = ?3, updated_at = ?4
                     WHERE id = ?5 AND (status IS NOT ?1 OR assigned_to_type IS NOT ?2
                                        OR assigned_to_id IS NOT ?3)",
                    params![status, kind, who, now, c.id],
                )?;
                (c.id, Some(c.status.as_str()))
            }
            None => {
                conn.execute(
                    "INSERT INTO ftth_fiber_core
                         (owner_type, owner_id, core_number, status, assigned_to_type,
                          assigned_to_id, notes, created_at, updated_at)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, '', ?7, ?7)",
                    params![owner, owner_id, core, status, kind, who, now],
                )?;
                (conn.last_insert_rowid(), None)
            }
        };
        if previous != Some(status) {
            let action = match (previous, status) {
                (None | Some("available"), "used") => "assigned",
                (Some("used"), "available") => "unassigned",
                _ => "status_change",
            };
            self.history(conn, id, action, previous, status, holder, reason)?;
        }
        Ok(())
    }

    /// _release_core
    fn release(
        &self,
        conn: &Connection,
        owner: &str,
        owner_id: i64,
        core: i64,
        reason: &str,
    ) -> Sql<()> {
        let found = core_row(conn, owner, owner_id, core)?;
        let holder = found.as_ref().and_then(|c| c.holder.clone());
        let damaged = found.as_ref().is_some_and(|c| c.status == "damaged");
        let other = users(conn, owner, owner_id, core)?
            .into_iter()
            .find(|(kind, id)| holder.as_ref().is_none_or(|h| h.0 != *kind || h.1 != *id));
        if let Some(other) = other {
            let status = if damaged { "damaged" } else { "used" };
            return self.touch(conn, owner, owner_id, core, status, Some(other), reason);
        }
        if let Some(c) = found.filter(|_| damaged) {
            conn.execute(
                "UPDATE ftth_fiber_core SET assigned_to_type = NULL, assigned_to_id = NULL,
                        updated_at = ?1
                 WHERE id = ?2 AND (assigned_to_type IS NOT NULL OR assigned_to_id IS NOT NULL)",
                params![db::now_stored(), c.id],
            )?;
            return Ok(());
        }
        self.touch(conn, owner, owner_id, core, "available", None, reason)
    }
}

// ─── Validasi feed (ftth_quality) ───

/// True = core boleh dipakai `me`.
fn core_free(
    conn: &Connection,
    owner: &str,
    owner_id: i64,
    core: Option<i64>,
    me: (&str, i64),
) -> Sql<bool> {
    let Some(core) = core.filter(|_| owner_id != 0) else {
        return Ok(true);
    };
    let total: Option<i64> = conn
        .query_row(
            &format!("SELECT COALESCE(total_cores, 0) FROM ftth_{owner} WHERE id = ?1"),
            [owner_id],
            |r| r.get(0),
        )
        .optional()?;
    let Some(total) = total else {
        return Ok(false);
    };
    if core < 1 || (total != 0 && core > total) {
        return Ok(false);
    }
    if core_row(conn, owner, owner_id, core)?.is_some_and(|c| c.status == "damaged") {
        return Ok(false);
    }
    Ok(users(conn, owner, owner_id, core)?
        .iter()
        .all(|(kind, id)| *kind == me.0 && *id == me.1))
}

/// feed_tuple
fn feed(kind: &str, row: &Data) -> Vec<Value> {
    let keys: &[&str] = match kind {
        "odc" => &[
            "feed_source",
            "otb_id",
            "otb_core_number",
            "jc_id",
            "jc_core_number",
        ],
        "odp" => &[
            "feed_source",
            "odc_id",
            "odc_core_number",
            "jc_id",
            "jc_core_number",
        ],
        _ => &["feed_source", "jc_id", "jc_core_number"],
    };
    keys.iter().map(|k| row[*k].clone()).collect()
}

/// feed_error(kind, row) == None.
fn feed_ok(conn: &Connection, kind: &str, row: &Data, me: i64) -> Sql<bool> {
    let source = word(row, "feed_source");
    if source == "jc" {
        let (jc, core) = (int(row, "jc_id"), int(row, "jc_core_number"));
        if jc != 0 && core != 0 {
            return core_free(conn, "jc", jc, Some(core), (kind, me));
        }
        return Ok(true);
    }
    for (child, owner) in [("odc", "otb"), ("odp", "odc")] {
        let id = int(row, &format!("{owner}_id"));
        if kind == child && source == owner && id != 0 {
            let core = row[&format!("{owner}_core_number")].as_i64();
            return core_free(conn, owner, id, core, (child, me));
        }
    }
    Ok(true)
}

fn pon_core_free(conn: &Connection, otb: i64, core: Option<i64>, me: i64) -> Sql<bool> {
    let Some(core) = core.filter(|_| otb != 0) else {
        return Ok(true);
    };
    let total: Option<i64> = conn
        .query_row(
            "SELECT COALESCE(total_cores, 0) FROM ftth_otb WHERE id = ?1",
            [otb],
            |r| r.get(0),
        )
        .optional()?;
    let Some(total) = total else {
        return Ok(false);
    };
    if core < 1 || (total != 0 && core > total) {
        return Ok(false);
    }
    if core_row(conn, "otb", otb, core)?.is_some_and(|c| c.status == "damaged") {
        return Ok(false);
    }
    let taken: i64 = conn.query_row(
        "SELECT COUNT(*) FROM ftth_pon_port WHERE otb_id = ?1 AND otb_core_number = ?2 AND id != ?3",
        [otb, core, me],
        |r| r.get(0),
    )?;
    Ok(taken == 0)
}

/// Port ODP boleh menjadi feed ODP `me` (_odp_parent_port_conflict).
fn port_free(conn: &Connection, port: i64, me: i64) -> Sql<bool> {
    let Some(found) = row(conn, "ftth_odp_port", port)? else {
        return Ok(false);
    };
    if int(&found, "onu_id") != 0 || word(&found, "status") == "used" {
        return Ok(false);
    }
    let other: Option<i64> = conn
        .query_row(
            "SELECT id FROM ftth_odp WHERE feed_source = 'odp' AND parent_odp_port_id = ?1
             LIMIT 1",
            [port],
            |r| r.get(0),
        )
        .optional()?;
    Ok(other.is_none_or(|id| id == me))
}

/// Induk baru tidak membentuk rantai melingkar.
fn odp_parent_ok(conn: &Connection, me: i64, port: i64) -> Sql<bool> {
    if port == 0 {
        return Ok(true);
    }
    if let Some(found) = row(conn, "ftth_odp_port", port)? {
        let mut current = int(&found, "odp_id");
        if current == me {
            return Ok(false);
        }
        let mut depth = 0;
        while current != 0 && depth < 25 {
            if current == me {
                return Ok(false);
            }
            let Some(parent) = row(conn, "ftth_odp", current)? else {
                break;
            };
            let up = int(&parent, "parent_odp_port_id");
            if word(&parent, "feed_source") != "odp" || up == 0 {
                break;
            }
            current = row(conn, "ftth_odp_port", up)?.map_or(0, |p| int(&p, "odp_id"));
            depth += 1;
        }
        if depth >= 25 {
            return Ok(false);
        }
    }
    port_free(conn, port, me)
}

fn jc_parent_ok(conn: &Connection, me: i64, mut parent: i64) -> Sql<bool> {
    if parent == me {
        return Ok(false);
    }
    let mut depth = 0;
    while parent != 0 && depth < 25 {
        if parent == me {
            return Ok(false);
        }
        let Some(found) = row(conn, "ftth_jc", parent)? else {
            break;
        };
        parent = if word(&found, "parent_type") == "jc" {
            int(&found, "parent_id")
        } else {
            0
        };
        depth += 1;
    }
    Ok(depth < 25)
}

fn otb_ports(conn: &Connection, otb: i64, total: i64) -> Sql<()> {
    for n in 1..=total.clamp(0, 4096) {
        conn.execute(
            "INSERT INTO ftth_otb_port (otb_id, port_number, label, description, created_at)
             SELECT ?1, ?2, '', '', ?3 WHERE NOT EXISTS
                 (SELECT 1 FROM ftth_otb_port WHERE otb_id = ?1 AND port_number = ?2)",
            params![otb, n, db::now_stored()],
        )?;
    }
    Ok(())
}

fn odp_ports(conn: &Connection, odp: i64, from: i64, total: i64) -> Sql<()> {
    for n in from..=total.min(4096) {
        conn.execute(
            "INSERT INTO ftth_odp_port
                 (odp_id, port_number, status, customer_name, customer_phone, description,
                  feed_source, cable_attenuation_per_km, created_at)
             VALUES (?1, ?2, 'available', '', '', '', 'direct', 0.35, ?3)",
            params![odp, n, db::now_stored()],
        )?;
    }
    Ok(())
}

/// Core induk yang dipakai baris node sekarang.
fn claim(kind: &str, row: &Data) -> Option<(&'static str, i64, i64)> {
    let source = word(row, "feed_source");
    let (owner, id, core) = match (kind, source) {
        ("odc", "otb") => ("otb", "otb_id", "otb_core_number"),
        ("odp", "odc") => ("odc", "odc_id", "odc_core_number"),
        (_, "jc") => ("jc", "jc_id", "jc_core_number"),
        _ => return None,
    };
    let (id, core) = (int(row, id), int(row, core));
    (id != 0 && core != 0).then_some((owner, id, core))
}

// ─── Node ───

fn item(conn: &Connection, node: Node, id: i64) -> Sql<Option<Reply>> {
    Ok(ftth::item(conn, node.name(), id)?
        .and_then(|item| admin::ok(json!({"success": true, "item": item}))))
}

fn create(conn: &Connection, who: &Who, node: Node, data: &Data) -> Sql<Option<Reply>> {
    let kind = node.name();
    let mut values: Vec<(&str, Cell)> = Vec::new();
    for column in columns(node) {
        let value = match data.get(column.0) {
            Some(Value::Null) if !column.3 => return Ok(None),
            Some(v) => match cell(v, column.1) {
                Some(Cell::Null) => default(column),
                Some(value) => value,
                None => return Ok(None),
            },
            None => default(column),
        };
        values.push((column.0, value));
    }
    // Induk hanya disimpan bila sesuai sumber feed-nya.
    let source = values
        .iter()
        .find(|(n, _)| *n == "feed_source")
        .and_then(|(_, v)| match v {
            Cell::Text(s) => Some(s.clone()),
            _ => None,
        })
        .unwrap_or_default();
    for (name, value) in &mut values {
        let keep = match (node, *name) {
            (Node::Otb, "olt_id") => source == "pon",
            (Node::Otb, "pon_port") => {
                if source != "pon" {
                    *value = Cell::Text(String::new());
                }
                true
            }
            (Node::Odc, "otb_id") => source == "otb",
            (Node::Odp, "odc_id") => source == "odc",
            (Node::Odp, "parent_odp_port_id") => source == "odp",
            (Node::Otb | Node::Odc | Node::Odp, "jc_id" | "jc_core_number") => source == "jc",
            _ => true,
        };
        if !keep {
            *value = Cell::Null;
        }
    }
    let Some(info) = field_info(data) else {
        return Ok(None);
    };
    for (name, default) in [
        ("cable_label", Cell::Text(String::new())),
        ("cable_type", Cell::Text(String::new())),
        ("cable_route", Cell::Text(String::new())),
        ("node_status", Cell::Text("active".into())),
        ("cable_cores", Cell::Null),
        ("installed_at", Cell::Null),
    ] {
        let value = info
            .iter()
            .find(|(n, _)| *n == name)
            .map_or(default, |(_, v)| v.clone());
        values.push((name, value));
    }
    values.push(("created_at", Cell::Text(db::now_stored())));

    // Baris disisipkan dulu lalu diperiksa; bila ditolak transaksi dibatalkan.
    let id = insert(conn, &format!("ftth_{kind}"), &values)?;
    let Some(saved) = row(conn, &format!("ftth_{kind}"), id)? else {
        return Ok(None);
    };
    if node != Node::Jc && !feed_ok(conn, kind, &saved, id)? {
        return Ok(None);
    }
    let parent_port = int(&saved, "parent_odp_port_id");
    if node == Node::Odp && parent_port != 0 && !port_free(conn, parent_port, id)? {
        return Ok(None);
    }
    match node {
        Node::Otb => otb_ports(conn, id, int(&saved, "total_cores"))?,
        Node::Odp => odp_ports(conn, id, 1, int(&saved, "total_ports"))?,
        _ => {}
    }
    if node != Node::Jc {
        if let Some((owner, owner_id, core)) = claim(kind, &saved) {
            who.touch(conn, owner, owner_id, core, "used", Some((kind, id)), "")?;
        }
    }
    item(conn, node, id)
}

/// Kolom yang boleh diubah mengikuti sumber feed (ftth_*_update).
fn ignored(node: Node, column: &str, source: Option<&str>) -> bool {
    let Some(source) = source else {
        return false;
    };
    match (node, column) {
        (Node::Otb, "olt_id") => source != "pon",
        (Node::Odc, "otb_id") => source != "otb",
        (Node::Odp, "odc_id") => source != "odc",
        (Node::Odp, "parent_odp_port_id") => source != "odp",
        (Node::Otb | Node::Odc | Node::Odp, "jc_id" | "jc_core_number") => source != "jc",
        _ => false,
    }
}

/// Kolom yang dikosongkan saat sumber feed diganti.
fn cleared(node: Node, source: &str) -> &'static [&'static str] {
    match (node, source) {
        (Node::Otb, "pon") => &["jc_id", "jc_core_number"],
        (Node::Otb, "jc") => &["olt_id"],
        (Node::Odc, "otb") => &["jc_id", "jc_core_number"],
        (Node::Odc, "jc") => &["otb_id"],
        (Node::Odp, "odc") => &["jc_id", "jc_core_number", "parent_odp_port_id"],
        (Node::Odp, "jc") => &["odc_id", "parent_odp_port_id"],
        (Node::Odp, "odp") => &["odc_id", "jc_id", "jc_core_number"],
        _ => &[],
    }
}

fn update(conn: &Connection, who: &Who, node: Node, id: i64, data: &Data) -> Sql<Option<Reply>> {
    let kind = node.name();
    let table = format!("ftth_{kind}");
    let Some(old) = row(conn, &table, id)? else {
        return Ok(None);
    };
    let source = match data.get("feed_source") {
        None => None,
        Some(v) if node != Node::Jc => match v.as_str() {
            Some(s) => Some(s),
            None => return Ok(None),
        },
        Some(_) => None,
    };
    if node == Node::Jc {
        let parent_type = data.get("parent_type").unwrap_or(&old["parent_type"]);
        let parent = data.get("parent_id").unwrap_or(&old["parent_id"]);
        if parent_type == "jc"
            && parent.as_i64().is_some_and(|p| p != 0)
            && !jc_parent_ok(conn, id, parent.as_i64().unwrap_or(0))?
        {
            return Ok(None);
        }
    }
    if node == Node::Odp {
        let target = source.unwrap_or_else(|| word(&old, "feed_source"));
        let port = match data.get("parent_odp_port_id") {
            Some(v) => Some(v.as_i64().unwrap_or(0)),
            None => source.map(|_| int(&old, "parent_odp_port_id")),
        };
        if target == "odp" {
            if let Some(port) = port {
                if !odp_parent_ok(conn, id, port)? {
                    return Ok(None);
                }
            }
        }
    }
    let mut changes: Vec<(&str, Cell)> = Vec::new();
    for column in columns(node) {
        let Some(value) = data.get(column.0) else {
            continue;
        };
        if ignored(node, column.0, source) {
            continue;
        }
        // Tanpa ganti sumber, induk ODP-port hanya berlaku untuk feed 'odp'.
        if column.0 == "parent_odp_port_id"
            && source.is_none()
            && word(&old, "feed_source") != "odp"
        {
            continue;
        }
        if value.is_null() && !column.3 {
            return Ok(None);
        }
        let Some(value) = cell(value, column.1) else {
            return Ok(None);
        };
        changes.push((column.0, value));
    }
    if let Some(source) = source {
        for column in cleared(node, source) {
            changes.push((column, Cell::Null));
        }
    }
    let Some(info) = field_info(data) else {
        return Ok(None);
    };
    changes.extend(info);
    for (column, value) in &changes {
        set(conn, &table, id, column, value)?;
    }
    let Some(new) = row(conn, &table, id)? else {
        return Ok(None);
    };
    if node != Node::Jc && feed(kind, &old) != feed(kind, &new) && !feed_ok(conn, kind, &new, id)? {
        return Ok(None);
    }
    if data.contains_key("total_cores") && node == Node::Otb {
        otb_ports(conn, id, int(&new, "total_cores"))?;
    }
    if data.contains_key("total_ports") && node == Node::Odp {
        let existing: i64 = conn.query_row(
            "SELECT COUNT(*) FROM ftth_odp_port WHERE odp_id = ?1",
            [id],
            |r| r.get(0),
        )?;
        odp_ports(conn, id, existing + 1, int(&new, "total_ports"))?;
    }
    if node != Node::Jc {
        let reason = format!("{} feed changed", kind.to_uppercase());
        let now = claim(kind, &new);
        if let Some(before) = claim(kind, &old).filter(|c| Some(*c) != now) {
            who.release(conn, before.0, before.1, before.2, &reason)?;
        }
        if let Some((owner, owner_id, core)) = now {
            who.touch(conn, owner, owner_id, core, "used", Some((kind, id)), "")?;
        }
    }
    item(conn, node, id)
}

// ─── Port ODP ───

/// Koordinat pelanggan: angka, null, atau "". Teks angka diserahkan ke Python.
fn coordinate(value: &Value) -> Option<Cell> {
    match value {
        Value::Null => Some(Cell::Null),
        Value::String(s) if s.is_empty() => Some(Cell::Null),
        Value::Number(n) => n.as_f64().map(Cell::Real),
        _ => None,
    }
}

fn odp_port(conn: &Connection, who: &Who, id: i64, data: &Data) -> Sql<Option<Reply>> {
    const COLUMNS: &[Column] = &[
        ("port_number", Kind::Int, None, false),
        ("onu_id", Kind::Int, None, true),
        ("status", Kind::Text, None, true),
        ("customer_name", Kind::Text, None, true),
        ("customer_phone", Kind::Text, None, true),
        ("description", Kind::Text, None, true),
        ("cable_length_meters", Kind::Real, None, true),
        ("cable_attenuation_per_km", Kind::Real, None, true),
        ("feed_source", Kind::Text, None, false),
        ("jc_id", Kind::Int, None, true),
        ("jc_core_number", Kind::Int, None, true),
    ];
    let Some(old) = row(conn, "ftth_odp_port", id)? else {
        return Ok(None);
    };
    let onu = data.get("onu_id").and_then(Value::as_i64).unwrap_or(0);
    if onu != 0 {
        let taken: i64 = conn.query_row(
            "SELECT (SELECT COUNT(*) FROM ftth_odp
                      WHERE feed_source = 'odp' AND parent_odp_port_id = ?1)
                  + (SELECT COUNT(*) FROM ftth_odp_port WHERE onu_id = ?2 AND id != ?1)",
            [id, onu],
            |r| r.get(0),
        )?;
        if taken != 0 {
            return Ok(None);
        }
    }
    let source = data.get("feed_source").and_then(Value::as_str);
    for column in COLUMNS {
        let Some(value) = data.get(column.0) else {
            continue;
        };
        if source.is_some_and(|s| s != "jc") && matches!(column.0, "jc_id" | "jc_core_number") {
            continue;
        }
        if value.is_null() && !column.3 {
            return Ok(None);
        }
        let Some(value) = cell(value, column.1) else {
            return Ok(None);
        };
        set(conn, "ftth_odp_port", id, column.0, &value)?;
    }
    if source.is_some_and(|s| s != "jc") {
        set(conn, "ftth_odp_port", id, "jc_id", &Cell::Null)?;
        set(conn, "ftth_odp_port", id, "jc_core_number", &Cell::Null)?;
    }
    conn.execute(
        "UPDATE ftth_odp_port SET status = CASE
             WHEN COALESCE(onu_id, 0) != 0 THEN 'used'
             WHEN status = 'used' THEN 'available'
             ELSE status END
         WHERE id = ?1",
        [id],
    )?;
    let Some(new) = row(conn, "ftth_odp_port", id)? else {
        return Ok(None);
    };
    let linked = int(&new, "onu_id");
    // ONU baru dipasang: Python menghitung peringatan beda PON dari jalur fisik.
    if linked != 0 && linked != int(&old, "onu_id") {
        return Ok(None);
    }
    if linked != 0 {
        for column in ["latitude", "longitude"] {
            if let Some(value) = data.get(column) {
                let Some(value) = coordinate(value) else {
                    return Ok(None);
                };
                set(conn, "onus", linked, column, &value)?;
            }
        }
    }
    if feed("odp_port", &old) != feed("odp_port", &new) && !feed_ok(conn, "odp_port", &new, id)? {
        return Ok(None);
    }
    let now = claim("odp_port", &new);
    if let Some(before) = claim("odp_port", &old).filter(|c| Some(*c) != now) {
        who.release(conn, before.0, before.1, before.2, "ODP port feed changed")?;
    }
    if let Some((owner, owner_id, core)) = now {
        who.touch(
            conn,
            owner,
            owner_id,
            core,
            "used",
            Some(("odp_port", id)),
            "",
        )?;
    }
    let found = ftth::odp_port(conn, int(&new, "odp_id"), id)?;
    Ok(found.and_then(|port| admin::ok(json!({"success": true, "port": port, "warning": null}))))
}

// ─── Splice ───

fn splice_reply(conn: &Connection, id: i64) -> Sql<Option<Reply>> {
    let found = olt::rows(
        conn,
        "SELECT id, jc_id, core_in, core_out, COALESCE(label, '') AS label,
                COALESCE(tube_in_label, '') AS tube_in_label,
                COALESCE(tube_out_label, '') AS tube_out_label
         FROM ftth_jc_splice WHERE id = ?1",
        [id],
    )?;
    Ok(found
        .into_iter()
        .next()
        .and_then(|s| admin::ok(json!({"success": true, "splice": s}))))
}

fn core_out_used(conn: &Connection, jc: i64, core: i64) -> Sql<bool> {
    Ok(conn
        .query_row(
            "SELECT 1 FROM ftth_jc_splice WHERE jc_id = ?1 AND core_out = ?2 LIMIT 1",
            [jc, core],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

/// (jenis, id) induk JC bila induk itu memiliki core.
fn upstream(jc: &Data) -> Option<(&str, i64)> {
    let (kind, id) = (word(jc, "parent_type"), int(jc, "parent_id"));
    (owns_cores(kind) && id != 0).then_some((kind, id))
}

const LABELS: [&str; 3] = ["label", "tube_in_label", "tube_out_label"];

fn add_splice(conn: &Connection, who: &Who, jc: i64, data: &Data) -> Sql<Option<Reply>> {
    let Some(found) = row(conn, "ftth_jc", jc)? else {
        return Ok(None);
    };
    let core = |key: &str| data.get(key).and_then(Value::as_i64).filter(|v| *v != 0);
    let (Some(input), Some(output)) = (core("core_in"), core("core_out")) else {
        return Ok(None);
    };
    let total = int(&found, "total_cores");
    if output < 1 || (total != 0 && output > total) || core_out_used(conn, jc, output)? {
        return Ok(None);
    }
    let mut values = vec![
        ("jc_id", Cell::Integer(jc)),
        ("core_in", Cell::Integer(input)),
        ("core_out", Cell::Integer(output)),
        ("created_at", Cell::Text(db::now_stored())),
    ];
    for key in LABELS {
        let value = match data.get(key) {
            None => Cell::Text(String::new()),
            Some(Value::String(s)) => Cell::Text(s.clone()),
            Some(_) => return Ok(None),
        };
        values.push((key, value));
    }
    let id = insert(conn, "ftth_jc_splice", &values)?;
    who.touch(conn, "jc", jc, output, "used", Some(("jc_splice", id)), "")?;
    if let Some((kind, parent)) = upstream(&found) {
        who.touch(conn, kind, parent, input, "used", Some(("jc", jc)), "")?;
    }
    splice_reply(conn, id)
}

fn update_splice(
    conn: &Connection,
    who: &Who,
    jc: i64,
    id: i64,
    data: &Data,
) -> Sql<Option<Reply>> {
    let Some(old) = row(conn, "ftth_jc_splice", id)?.filter(|s| int(s, "jc_id") == jc) else {
        return Ok(None);
    };
    let parent = row(conn, "ftth_jc", jc)?;
    for key in ["core_in", "core_out"] {
        let Some(value) = data.get(key) else {
            continue;
        };
        let Some(value) = value.as_i64() else {
            return Ok(None);
        };
        if key == "core_out" && value != int(&old, key) && core_out_used(conn, jc, value)? {
            return Ok(None);
        }
        set(conn, "ftth_jc_splice", id, key, &Cell::Integer(value))?;
    }
    for key in LABELS {
        if let Some(value) = data.get(key) {
            let Some(value) = cell(value, Kind::Text) else {
                return Ok(None);
            };
            set(conn, "ftth_jc_splice", id, key, &value)?;
        }
    }
    let Some(new) = row(conn, "ftth_jc_splice", id)? else {
        return Ok(None);
    };
    let (before, after) = (int(&old, "core_out"), int(&new, "core_out"));
    if before != after {
        who.release(conn, "jc", jc, before, "splice core_out changed")?;
        who.touch(conn, "jc", jc, after, "used", Some(("jc_splice", id)), "")?;
    }
    let (before, after) = (int(&old, "core_in"), int(&new, "core_in"));
    if before != after {
        if let Some((kind, owner)) = parent.as_ref().and_then(upstream) {
            who.release(conn, kind, owner, before, "splice core_in changed")?;
            who.touch(conn, kind, owner, after, "used", Some(("jc", jc)), "")?;
        }
    }
    splice_reply(conn, id)
}

fn delete_splice(conn: &Connection, who: &Who, jc: i64, id: i64) -> Sql<Option<Reply>> {
    let Some(old) = row(conn, "ftth_jc_splice", id)?.filter(|s| int(s, "jc_id") == jc) else {
        return Ok(None);
    };
    let parent = row(conn, "ftth_jc", jc)?;
    let output = int(&old, "core_out");
    for table in ["ftth_odc", "ftth_odp", "ftth_otb", "ftth_odp_port"] {
        conn.execute(
            &format!(
                "UPDATE {table} SET jc_id = NULL, jc_core_number = NULL
                 WHERE feed_source = 'jc' AND jc_id = ?1 AND jc_core_number = ?2"
            ),
            [jc, output],
        )?;
    }
    who.release(conn, "jc", jc, output, "splice deleted")?;
    let input = int(&old, "core_in");
    if let Some((kind, owner)) = parent.as_ref().and_then(upstream).filter(|_| input != 0) {
        who.release(conn, kind, owner, input, "splice deleted")?;
    }
    conn.execute("DELETE FROM ftth_jc_splice WHERE id = ?1", [id])?;
    Ok(admin::ok(json!({"success": true})))
}

// ─── Port PON ───

const PON: &[Column] = &[
    ("olt_id", Kind::Int, None, true),
    ("olt_name", Kind::Text, Some(""), true),
    ("frame", Kind::Int, Some("1"), true),
    ("slot", Kind::Int, Some("1"), true),
    ("port", Kind::Int, Some("1"), true),
    ("pon_name", Kind::Text, Some(""), true),
    ("otb_id", Kind::Int, None, true),
    ("otb_core_number", Kind::Int, Some("1"), true),
    ("description", Kind::Text, Some(""), true),
];

fn pon_reply(conn: &Connection, id: i64) -> Sql<Option<Reply>> {
    Ok(ftth::item(conn, "pon", id)?
        .and_then(|item| admin::ok(json!({"success": true, "item": item}))))
}

fn add_pon(conn: &Connection, data: &Data) -> Sql<Option<Reply>> {
    let mut values: Vec<(&str, Cell)> = Vec::new();
    for column in PON {
        let value = match data.get(column.0) {
            None => default(column),
            Some(v) => match cell(v, column.1) {
                Some(Cell::Null) => default(column),
                Some(value) => value,
                None => return Ok(None),
            },
        };
        values.push((column.0, value));
    }
    values.push(("created_at", Cell::Text(db::now_stored())));
    let id = insert(conn, "ftth_pon_port", &values)?;
    let Some(new) = row(conn, "ftth_pon_port", id)? else {
        return Ok(None);
    };
    let core = new["otb_core_number"].as_i64();
    if !pon_core_free(conn, int(&new, "otb_id"), core, id)? {
        return Ok(None);
    }
    pon_reply(conn, id)
}

fn update_pon(conn: &Connection, id: i64, data: &Data) -> Sql<Option<Reply>> {
    let Some(old) = row(conn, "ftth_pon_port", id)? else {
        return Ok(None);
    };
    for column in PON {
        let Some(value) = data.get(column.0) else {
            continue;
        };
        let value = match column.0 {
            // int(d[k])
            "frame" | "slot" | "port" | "otb_core_number" => match value.as_i64() {
                Some(v) => Cell::Integer(v),
                None => return Ok(None),
            },
            // d[k] if d[k] else None
            "olt_id" | "otb_id" => match value {
                Value::Null => Cell::Null,
                _ => match value.as_i64() {
                    Some(0) => Cell::Null,
                    Some(v) => Cell::Integer(v),
                    None => return Ok(None),
                },
            },
            _ => match cell(value, column.1) {
                Some(v) => v,
                None => return Ok(None),
            },
        };
        set(conn, "ftth_pon_port", id, column.0, &value)?;
    }
    let Some(new) = row(conn, "ftth_pon_port", id)? else {
        return Ok(None);
    };
    let pair = |r: &Data| (r["otb_id"].clone(), r["otb_core_number"].clone());
    let core = new["otb_core_number"].as_i64();
    if pair(&old) != pair(&new) && !pon_core_free(conn, int(&new, "otb_id"), core, id)? {
        return Ok(None);
    }
    pon_reply(conn, id)
}

// ─── Status core ───

fn core_status(
    conn: &Connection,
    who: &Who,
    kind: &str,
    owner: i64,
    core: i64,
    data: &Data,
) -> Sql<Option<Reply>> {
    if !owns_cores(kind) {
        return Ok(None);
    }
    let total: Option<i64> = conn
        .query_row(
            &format!("SELECT COALESCE(total_cores, 0) FROM ftth_{kind} WHERE id = ?1"),
            [owner],
            |r| r.get(0),
        )
        .optional()?;
    let Some(total) = total else {
        return Ok(None);
    };
    if core < 1 || (total != 0 && core > total) {
        return Ok(None);
    }
    let status = match data.get("status") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) if matches!(s.as_str(), "available" | "reserved" | "damaged") => {
            Some(s.as_str())
        }
        Some(_) => return Ok(None),
    };
    let mut found = users(conn, kind, owner, core)?;
    if kind == "otb" {
        let mut stmt = conn
            .prepare("SELECT id FROM ftth_pon_port WHERE otb_id = ?1 AND otb_core_number = ?2")?;
        for id in stmt.query_map([owner, core], |r| r.get(0))? {
            found.push(("pon", id?));
        }
    }
    if matches!(status, Some("available" | "reserved")) && !found.is_empty() {
        return Ok(None);
    }
    let now = db::now_stored();
    let entry = match core_row(conn, kind, owner, core)? {
        Some(c) => c,
        None => {
            conn.execute(
                "INSERT INTO ftth_fiber_core
                     (owner_type, owner_id, core_number, status, notes, created_at, updated_at)
                 VALUES (?1, ?2, ?3, 'available', '', ?4, ?4)",
                params![kind, owner, core, now],
            )?;
            CoreRow {
                id: conn.last_insert_rowid(),
                status: "available".into(),
                holder: None,
            }
        }
    };
    let change = |column: &str, value: Cell| {
        conn.execute(
            &format!(
                "UPDATE ftth_fiber_core SET {column} = ?1, updated_at = ?2
                 WHERE id = ?3 AND {column} IS NOT ?1"
            ),
            params![value, now, entry.id],
        )
    };
    if let Some(v) = data.get("attenuation_db") {
        let Some(value) = coordinate(v) else {
            return Ok(None);
        };
        change("attenuation_db", value)?;
    }
    if let Some(v) = data.get("notes") {
        let notes = match v {
            Value::Null => String::new(),
            Value::String(s) => s.trim().chars().take(1000).collect(),
            _ => return Ok(None),
        };
        change("notes", Cell::Text(notes))?;
    }
    let previous = entry.status.clone();
    if let Some(status) = status.filter(|s| *s != previous) {
        let mut holder = entry.holder.clone();
        if status == "damaged" && holder.is_none() {
            holder = found.first().map(|(k, id)| ((*k).to_string(), *id));
            if let Some((k, id)) = &holder {
                change("assigned_to_type", Cell::Text(k.clone()))?;
                change("assigned_to_id", Cell::Integer(*id))?;
            }
        }
        if status != "damaged" {
            holder = None;
            change("assigned_to_type", Cell::Null)?;
            change("assigned_to_id", Cell::Null)?;
        }
        change("status", Cell::Text(status.into()))?;
        let notes: String = conn.query_row(
            "SELECT COALESCE(notes, '') FROM ftth_fiber_core WHERE id = ?1",
            [entry.id],
            |r| r.get(0),
        )?;
        let holder = holder.as_ref().map(|(k, id)| (k.as_str(), *id));
        who.history(
            conn,
            entry.id,
            "status_change",
            Some(&previous),
            status,
            holder,
            &notes,
        )?;
    }
    let Some(mut shown) = olt::rows(
        conn,
        "SELECT id, owner_type, owner_id, core_number, status, assigned_to_type, assigned_to_id,
                attenuation_db, COALESCE(notes, '') AS notes, updated_at
         FROM ftth_fiber_core WHERE id = ?1",
        [entry.id],
    )?
    .into_iter()
    .next() else {
        return Ok(None);
    };
    olt::utc(&mut shown, "updated_at", "+00:00");
    let current = word(&shown, "status").to_string();
    let warning = (current == "damaged" && !found.is_empty()).then(|| {
        format!(
            "Core {core} ditandai rusak padahal masih dipakai {} node — pindahkan ke core lain",
            found.len()
        )
    });
    Ok(saved(
        json!({"success": true, "core": shown, "warning": warning}),
        Note {
            action: "ftth_core_status",
            category: "ftth",
            target: format!("{kind}:{owner}:{core}"),
            detail: format!("{previous} -> {current}"),
        },
    ))
}

// ─── Pengaturan ───

fn config(conn: &Connection, key: &str, value: &str) -> Sql<()> {
    let changed = conn.execute(
        "UPDATE system_config SET value = ?1 WHERE key = ?2",
        params![value, key],
    )?;
    if changed == 0 {
        conn.execute(
            "INSERT INTO system_config (key, value, updated_at) VALUES (?1, ?2, ?3)",
            params![key, value, db::now_stored()],
        )?;
    }
    Ok(())
}

fn budget(conn: &Connection, data: &Data) -> Sql<Option<Reply>> {
    let mut shown = Vec::new();
    for (key, low, high) in [
        ("ftth_connector_loss_db", 0.0, 3.0),
        ("ftth_splice_loss_db", 0.0, 1.0),
        ("ftth_olt_tx_dbm", -5.0, 12.0),
        ("ftth_budget_tolerance_db", 0.5, 15.0),
    ] {
        let Some(raw) = data.get(key) else {
            continue;
        };
        let Some(value) = raw.as_f64().filter(|v| (low..=high).contains(v)) else {
            return Ok(None);
        };
        if value != 0.0 && value.abs() < 1e-4 {
            return Ok(None);
        }
        config(conn, key, &format!("{value:?}"))?;
        // str(dict) Python: bilangan bulat tetap tanpa ".0".
        let text = raw
            .as_i64()
            .map_or_else(|| format!("{value:?}"), |i| i.to_string());
        shown.push(format!("'{key}': {text}"));
    }
    let Some(settings) = reads::budget_settings(conn)? else {
        return Ok(None);
    };
    Ok(saved(
        json!({"success": true, "settings": settings}),
        Note {
            action: "ftth_budget_settings",
            category: "ftth",
            target: String::new(),
            detail: format!("{{{}}}", shown.join(", ")),
        },
    ))
}

fn map_config(conn: &Connection, cfg: &Config, data: &Data) -> Sql<Option<Reply>> {
    let clear = match data.get("clear") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return Ok(None),
    };
    let value = if clear {
        String::new()
    } else {
        let Some(key) = data
            .get("google_key")
            .and_then(Value::as_str)
            .map(str::trim)
        else {
            return Ok(None);
        };
        let valid = (30..=80).contains(&key.len())
            && key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
        match olt::encrypt(cfg, key).filter(|_| valid) {
            Some(v) => v,
            None => return Ok(None),
        }
    };
    config(conn, "gmaps_api_key_enc", &value)?;
    let state = if value.is_empty() {
        "dihapus"
    } else {
        "diatur"
    };
    Ok(saved(
        json!({"success": true, "google": !value.is_empty()}),
        Note {
            action: "ftth_map_config",
            category: "ftth",
            target: String::new(),
            detail: format!("gmaps key {state}"),
        },
    ))
}

// ─── Hapus ───

/// (feed_source, kolom id sumber, kolom core, jenis pemilik core)
type Feed = (&'static str, &'static str, &'static str, &'static str);

const FROM_OTB: Feed = ("otb", "otb_id", "otb_core_number", "otb");
const FROM_ODC: Feed = ("odc", "odc_id", "odc_core_number", "odc");
const FROM_JC: Feed = ("jc", "jc_id", "jc_core_number", "jc");

/// Lepas core yang dipakai baris ini di sumbernya. False = baris tidak ada.
fn release_feed(
    conn: &Connection,
    who: &Who,
    table: &str,
    id: i64,
    feeds: &[Feed],
    reason: &str,
) -> Sql<bool> {
    // `table` dan nama kolom selalu konstanta.
    let found: Option<String> = conn
        .query_row(
            &format!("SELECT COALESCE(feed_source, '') FROM {table} WHERE id = ?1"),
            [id],
            |r| r.get(0),
        )
        .optional()?;
    let Some(source) = found else {
        return Ok(false);
    };
    if let Some((_, owner_col, core_col, owner)) = feeds.iter().find(|f| f.0 == source) {
        let (owner_id, core): (i64, i64) = conn.query_row(
            &format!(
                "SELECT COALESCE({owner_col}, 0), COALESCE({core_col}, 0)
                 FROM {table} WHERE id = ?1"
            ),
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if owner_id != 0 && core != 0 {
            who.release(conn, owner, owner_id, core, reason)?;
        }
    }
    Ok(true)
}

fn detach_jcs(conn: &Connection, parent: &str, id: i64) -> Sql<()> {
    conn.execute(
        "UPDATE ftth_jc SET parent_type = NULL, parent_id = NULL
         WHERE parent_type = ?1 AND parent_id = ?2",
        params![parent, id],
    )?;
    Ok(())
}

fn delete_cores(conn: &Connection, owner: &str, id: i64) -> Sql<()> {
    conn.execute(
        "DELETE FROM ftth_fiber_core WHERE owner_type = ?1 AND owner_id = ?2",
        params![owner, id],
    )?;
    Ok(())
}

fn any(conn: &Connection, sql: &str, id: i64) -> Sql<bool> {
    Ok(conn.query_row(sql, [id], |_| Ok(())).optional()?.is_some())
}

fn delete_odp_port(conn: &Connection, who: &Who, id: i64) -> Sql<Option<Reply>> {
    if !any(conn, "SELECT 1 FROM ftth_odp_port WHERE id = ?1", id)? {
        return Ok(None);
    }
    detach_jcs(conn, "odp_port", id)?;
    release_feed(
        conn,
        who,
        "ftth_odp_port",
        id,
        &[FROM_JC],
        "ODP port deleted",
    )?;
    conn.execute(
        "UPDATE ftth_odp SET parent_odp_port_id = NULL WHERE parent_odp_port_id = ?1",
        [id],
    )?;
    conn.execute("DELETE FROM ftth_odp_port WHERE id = ?1", [id])?;
    Ok(admin::ok(json!({"success": true})))
}

/// Salin posisi ODP ke ONU pelanggan yang belum punya koordinat.
fn seed_coords(conn: &Connection, id: i64) -> Sql<Option<Reply>> {
    let found: Option<(Option<f64>, Option<f64>)> = conn
        .query_row(
            "SELECT latitude, longitude FROM ftth_odp WHERE id = ?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((Some(lat), Some(lng))) = found else {
        return Ok(None);
    };
    if lat == 0.0 || lng == 0.0 {
        return Ok(None);
    }
    let ports = conn
        .prepare("SELECT onu_id, port_number FROM ftth_odp_port WHERE odp_id = ?1 ORDER BY id")?
        .query_map([id], |r| {
            Ok((r.get::<_, Option<i64>>(0)?, r.get::<_, Option<i64>>(1)?))
        })?
        .collect::<Sql<Vec<_>>>()?;
    let round = |v: f64| format!("{v:.7}").parse::<f64>().unwrap_or(v);
    let (mut updated, mut skipped) = (0, 0);
    for (onu, port) in ports {
        let Some(onu) = onu.filter(|o| *o != 0) else {
            continue;
        };
        let at: Option<(Option<f64>, Option<f64>)> = conn
            .query_row(
                "SELECT latitude, longitude FROM onus WHERE id = ?1",
                [onu],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some(at) = at else {
            continue;
        };
        if matches!(at, (Some(a), Some(b)) if a != 0.0 && b != 0.0) {
            skipped += 1;
            continue;
        }
        let port = port.filter(|p| *p != 0).unwrap_or(1);
        let angle = (port as f64 * 137.5).to_radians();
        let radius = (15 + port.rem_euclid(3) * 10) as f64;
        conn.execute(
            "UPDATE onus SET latitude = ?1, longitude = ?2 WHERE id = ?3",
            rusqlite::params![
                round(lat + radius * angle.cos() / 111320.0),
                round(lng + radius * angle.sin() / (111320.0 * lat.to_radians().cos())),
                onu
            ],
        )?;
        updated += 1;
    }
    let message = format!("{updated} lokasi pelanggan diisi dari posisi ODP");
    Ok(admin::ok(
        json!({"success": true, "updated": updated, "skipped": skipped,
        "message": message}),
    ))
}

/// Hapus satu foto node. Jawaban disusun sebelum berkas dihapus, supaya kasus
/// yang harus dijawab Python belum mengubah apa pun.
fn delete_photo(cfg: &Config, node: Node, id: i64, name: &str) -> Option<Reply> {
    if !export::photo_name(name) {
        return None;
    }
    let file = cfg
        .instance
        .join("ftth_photos")
        .join(node.name())
        .join(id.to_string())
        .join(name);
    if !file.is_file() {
        return None;
    }
    let mut left = export::photos(&cfg.instance, node.name(), id)?;
    left.retain(|p| p["name"] != name);
    std::fs::remove_file(file).ok()?;
    admin::saved(
        json!({"success": true, "photos": left}),
        Note {
            action: "ftth_photo_delete",
            category: "ftth",
            target: format!("{}:{id}", node.name()),
            detail: name.to_string(),
        },
    )
}

fn delete_node(conn: &Connection, who: &Who, node: Node, id: i64) -> Sql<Option<Reply>> {
    let table = format!("ftth_{}", node.name());
    if !any(conn, &format!("SELECT 1 FROM {table} WHERE id = ?1"), id)? {
        return Ok(None);
    }
    let run = |sql: &str| conn.execute(sql, [id]).map(|_| ());
    match node {
        Node::Otb => {
            if any(conn, "SELECT 1 FROM ftth_odc WHERE otb_id = ?1", id)? {
                return Ok(None);
            }
            detach_jcs(conn, "otb", id)?;
            release_feed(conn, who, &table, id, &[FROM_JC], "OTB deleted")?;
            delete_cores(conn, "otb", id)?;
            run("DELETE FROM ftth_otb_port WHERE otb_id = ?1")?;
            run("UPDATE ftth_pon_port SET otb_id = NULL WHERE otb_id = ?1")?;
        }
        Node::Odc => {
            if any(conn, "SELECT 1 FROM ftth_odp WHERE odc_id = ?1", id)? {
                return Ok(None);
            }
            detach_jcs(conn, "odc", id)?;
            release_feed(conn, who, &table, id, &[FROM_OTB, FROM_JC], "ODC deleted")?;
            delete_cores(conn, "odc", id)?;
        }
        Node::Odp => {
            release_feed(conn, who, &table, id, &[FROM_ODC, FROM_JC], "ODP deleted")?;
            run(
                "UPDATE ftth_odp SET parent_odp_port_id = NULL WHERE parent_odp_port_id IN
                     (SELECT id FROM ftth_odp_port WHERE odp_id = ?1)",
            )?;
            run("DELETE FROM ftth_odp_port WHERE odp_id = ?1")?;
        }
        Node::Jc => {
            for other in ["ftth_odc", "ftth_odp", "ftth_otb", "ftth_odp_port"] {
                run(&format!(
                    "UPDATE {other} SET jc_id = NULL, jc_core_number = NULL
                     WHERE feed_source = 'jc' AND jc_id = ?1"
                ))?;
                // Sisa rujukan dilepas relasi ORM (core dibiarkan).
                run(&format!("UPDATE {other} SET jc_id = NULL WHERE jc_id = ?1"))?;
            }
            detach_jcs(conn, "jc", id)?;
            let (kind, parent): (String, i64) = conn.query_row(
                "SELECT COALESCE(parent_type, ''), COALESCE(parent_id, 0)
                 FROM ftth_jc WHERE id = ?1",
                [id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            if ["otb", "odc", "jc"].contains(&kind.as_str()) && parent != 0 {
                let mut stmt = conn.prepare(
                    "SELECT core_in FROM ftth_jc_splice
                     WHERE jc_id = ?1 AND COALESCE(core_in, 0) != 0 ORDER BY id",
                )?;
                let cores: Vec<i64> = stmt.query_map([id], |r| r.get(0))?.collect::<Sql<_>>()?;
                for core in cores {
                    who.release(conn, &kind, parent, core, "JC deleted")?;
                }
            }
            delete_cores(conn, "jc", id)?;
            run("DELETE FROM ftth_jc_splice WHERE jc_id = ?1")?;
        }
    }
    run(&format!("DELETE FROM {table} WHERE id = ?1"))?;
    Ok(admin::ok(json!({"success": true})))
}

/// `ftth_auto_route`: rute jalan dari OSRM publik lalu disimpan sebagai jalur.
/// Gagal di tahap apa pun sebelum simpan → `None` (Python yang menjawab).
fn auto_route(conn: &Connection, data: &Data) -> Sql<Option<Reply>> {
    let Some(ask) = AutoAsk::read(data) else {
        return Ok(None);
    };
    let [from_lat, from_lng, to_lat, to_lng] = ask.points;
    let request = Request {
        method: "GET",
        url: format!(
            "https://router.project-osrm.org/route/v1/driving/{from_lng},{from_lat};{to_lng},{to_lat}?overview=full&geometries=geojson"
        ),
        headers: vec![("User-Agent", "Salfanet-NMS/1.0".into())],
        body: Vec::new(),
    };
    let Sent::Done(200, _, body) = exchange(&request, &mut None) else {
        return Ok(None);
    };
    match osrm_coordinates(&body) {
        Some(coordinates) => save_route(conn, &ask, coordinates),
        None => Ok(None),
    }
}

struct AutoAsk {
    points: [f64; 4],
    from: (String, i64),
    to: (String, i64),
}

impl AutoAsk {
    fn read(data: &Data) -> Option<AutoAsk> {
        let point = |key: &str, limit: f64| {
            let value = data.get(key)?;
            let number = value
                .as_f64()
                .or_else(|| value.as_str()?.trim().parse().ok())?;
            (-limit..=limit).contains(&number).then_some(number)
        };
        let node = |kind: &str, id: &str| {
            let kind = match data.get(kind) {
                None => "",
                Some(v) => v.as_str()?,
            };
            let id = match data.get(id) {
                None => 0,
                Some(v) => v.as_i64()?,
            };
            Some((kind.to_string(), id))
        };
        Some(AutoAsk {
            points: [
                point("from_lat", 90.0)?,
                point("from_lng", 180.0)?,
                point("to_lat", 90.0)?,
                point("to_lng", 180.0)?,
            ],
            from: node("from_type", "from_id")?,
            to: node("to_type", "to_id")?,
        })
    }
}

/// OSRM memberi [lng, lat]; Leaflet memakai [lat, lng].
fn osrm_coordinates(body: &str) -> Option<Value> {
    let answer: Value = serde_json::from_str(body).ok()?;
    if answer["code"] != "Ok" {
        return None;
    }
    let points = answer["routes"][0]["geometry"]["coordinates"].as_array()?;
    let flipped: Option<Vec<Value>> = points
        .iter()
        .map(|p| Some(json!([p.get(1)?, p.get(0)?])))
        .collect();
    Some(Value::Array(flipped?))
}

fn save_route(conn: &Connection, ask: &AutoAsk, coordinates: Value) -> Sql<Option<Reply>> {
    let Some(text) = crate::extras::dumps(&coordinates) else {
        return Ok(None);
    };
    let now = db::now_stored();
    conn.execute(
        "INSERT INTO ftth_fiber_path
                (from_type, from_id, to_type, to_id, coordinates, path_type, created_at, updated_at)
         VALUES (?1, ?2, ?3, ?4, ?5, 'auto', ?6, ?6)",
        params![ask.from.0, ask.from.1, ask.to.0, ask.to.1, text, now],
    )?;
    Ok(admin::ok(json!({
        "success": true, "id": conn.last_insert_rowid(), "coordinates": coordinates,
    })))
}

pub fn run(
    conn: &mut Connection,
    cfg: &Config,
    me: &Me,
    write: FtthWrite,
    data: &Data,
) -> Sql<Option<Reply>> {
    use FtthWrite::*;
    if !me.has("settings_ip_olts") {
        return Ok(None);
    }
    let who = Who {
        username: &me.username,
    };
    // Panggilan ke OSRM tidak boleh memegang kunci tulis database.
    if write == AutoRoute {
        return auto_route(conn, data);
    }
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let reply = match write {
        AutoRoute => None,
        Create(node) => create(&tx, &who, node, data)?,
        Update(node, id) => update(&tx, &who, node, id, data)?,
        OdpPort(id) => odp_port(&tx, &who, id, data)?,
        AddSplice(jc) => add_splice(&tx, &who, jc, data)?,
        UpdateSplice(jc, id) => update_splice(&tx, &who, jc, id, data)?,
        DeleteSplice(jc, id) => delete_splice(&tx, &who, jc, id)?,
        AddPon => add_pon(&tx, data)?,
        UpdatePon(id) => update_pon(&tx, id, data)?,
        Core(ref kind, id, core) => core_status(&tx, &who, kind, id, core, data)?,
        Budget => budget(&tx, data)?,
        MapConfig => map_config(&tx, cfg, data)?,
        Delete(node, id) => delete_node(&tx, &who, node, id)?,
        DeleteOdpPort(id) => delete_odp_port(&tx, &who, id)?,
        SeedCoords(id) => seed_coords(&tx, id)?,
        DeletePhoto(node, id, ref name) => delete_photo(cfg, node, id, name),
    };
    // Tanpa jawaban = dibatalkan (drop), Python yang mengerjakan.
    if reply.is_some() {
        tx.commit()?;
        if let Delete(node, id) = write {
            // ftth_photos.remove_all (galat diabaikan, sama seperti Python)
            let folder = cfg.instance.join("ftth_photos").join(node.name());
            let _ = std::fs::remove_dir_all(folder.join(id.to_string()));
        }
    }
    Ok(reply)
}

#[cfg(test)]
mod auto_route_tests {
    use super::*;

    #[test]
    fn koordinat_dibalik_dan_disimpan_seperti_python() {
        let body = r#"{"code":"Ok","routes":[{"geometry":{"coordinates":[[106.5,-6.25],[106.75,-6.5]]}}]}"#;
        let coordinates = osrm_coordinates(body).unwrap();
        assert_eq!(
            crate::extras::dumps(&coordinates).unwrap(),
            "[[-6.25, 106.5], [-6.5, 106.75]]"
        );
        assert!(osrm_coordinates(r#"{"code":"NoRoute"}"#).is_none());
        let ask = |v: Value| AutoAsk::read(v.as_object().unwrap()).is_some();
        assert!(ask(
            json!({"from_lat": -6, "from_lng": "106.5", "to_lat": 0, "to_lng": 0})
        ));
        assert!(!ask(
            json!({"from_lat": 91, "from_lng": 0, "to_lat": 0, "to_lng": 0})
        ));
    }
}
