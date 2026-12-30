//! User, role, hak akses, dan profil (routes_users.py).
//!
//! Rust hanya menjawab permintaan yang bisa ditiru persis. Selain itu (belum
//! login, tanpa izin, header CSRF tidak ada, tipe data tidak lazim, galat
//! database sebelum menyimpan) hasilnya None dan Python yang menjawab,
//! termasuk mencatat penolakan ke log aktivitas.

use crate::{db, password, session, web, App};
use axum::{
    body::Body,
    http::{HeaderMap, HeaderValue, Method, Response, StatusCode},
};
use rusqlite::{params, Connection, OptionalExtension, Result as Sql, TransactionBehavior};
use serde_json::{json, Map, Value};
use std::net::IpAddr;

pub const MAX_BODY: u64 = 1024 * 1024;

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Route {
    Users,
    Permissions,
    CreateUser,
    GetUser(i64),
    UpdateUser(i64),
    DeleteUser(i64),
    CreateRole,
    UpdateRole(i64),
    DeleteRole(i64),
    Profile,
}

fn id(text: &str) -> Option<i64> {
    text.bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| text.parse().ok())
        .flatten()
}

pub fn route(method: &Method, path: &str) -> Option<Route> {
    use Route::*;
    Some(match (method.as_str(), path) {
        ("GET", "/api/users") => Users,
        ("GET", "/api/permissions") => Permissions,
        ("POST", "/api/user") => CreateUser,
        ("POST", "/api/role") => CreateRole,
        ("POST", "/api/profile") => Profile,
        _ => {
            if let Some(rest) = path.strip_prefix("/api/user/") {
                let id = id(rest)?;
                match method.as_str() {
                    "GET" => GetUser(id),
                    "PUT" => UpdateUser(id),
                    "DELETE" => DeleteUser(id),
                    _ => return None,
                }
            } else {
                let id = id(path.strip_prefix("/api/role/")?)?;
                match method.as_str() {
                    "PUT" => UpdateRole(id),
                    "DELETE" => DeleteRole(id),
                    _ => return None,
                }
            }
        }
    })
}

/// models.AVAILABLE_PERMISSIONS (dicocokkan dengan Python oleh tools/compat.py).
const PERMISSIONS: [(&str, &str); 23] = [
    ("all_olt", "Access to all OLTs"),
    ("add_onu", "Page Add-Onu"),
    ("configure_onu", "Configure ONU"),
    ("delete_onu", "Delete ONU"),
    ("reboot_onu", "Reboot ONU"),
    ("reset_onu", "Reset ONU"),
    ("clear_config_onu", "Clear Config ONU"),
    ("disable_onu", "Disable ONU"),
    ("edit_onu_name", "Edit ONU Name"),
    ("edit_onu_description", "Edit ONU Description"),
    ("settings_ip_olts", "OLT Settings Page"),
    ("manage_templates", "Manage Templates"),
    ("manage_users", "User Management"),
    ("manage_tr069", "TR069 Profile Management"),
    ("genieacs_manage", "GenieACS TR-069 Actions"),
    ("manage_api_tokens", "API Token Management"),
    ("olt_terminal", "OLT Terminal (Telnet/SSH)"),
    ("pon_port_control", "Enable/Disable PON Port"),
    ("customization", "Customization"),
    ("ai_agent", "AI Agent (tanya status jaringan)"),
    ("view_dashboard", "View Dashboard"),
    ("view_onus", "View All ONUs"),
    ("receive_alerts", "Receive Alert Notifications"),
];

fn split_permissions(text: Option<String>) -> Vec<String> {
    text.filter(|t| !t.is_empty())
        .map(|t| t.split(',').map(|p| p.trim().to_string()).collect())
        .unwrap_or_default()
}

pub(crate) struct Me {
    pub(crate) id: i64,
    pub(crate) username: String,
    pub(crate) super_admin: bool,
    pub(crate) must_change: bool,
    password_hash: String,
    perms: Vec<String>,
}

impl Me {
    fn load(conn: &Connection, id: i64) -> Sql<Option<Me>> {
        conn.query_row(
            "SELECT u.username, u.is_super_admin, u.must_change_password, u.password_hash,
                    r.permissions
             FROM users u LEFT JOIN roles r ON r.id = u.role_id WHERE u.id = ?1",
            [id],
            |r| {
                Ok(Me {
                    id,
                    username: r.get(0)?,
                    super_admin: r.get::<_, Option<bool>>(1)?.unwrap_or(false),
                    must_change: r.get::<_, Option<bool>>(2)?.unwrap_or(false),
                    password_hash: r.get(3)?,
                    perms: split_permissions(r.get(4)?),
                })
            },
        )
        .optional()
    }

    pub(crate) fn has(&self, perm: &str) -> bool {
        self.super_admin || self.perms.iter().any(|p| p == "all_olt" || p == perm)
    }

    fn within(&self, perms: &[String]) -> bool {
        self.super_admin || perms.iter().filter(|p| !p.is_empty()).all(|p| self.has(p))
    }
}

pub(crate) struct Note {
    pub(crate) action: &'static str,
    pub(crate) category: &'static str,
    pub(crate) target: String,
    pub(crate) detail: String,
}

pub(crate) struct Reply {
    status: StatusCode,
    body: Value,
    note: Option<Note>,
    /// Unduhan teks (nama berkas, isi) sebagai pengganti JSON.
    file: Option<Box<(HeaderValue, String)>>,
}

pub(crate) fn ok(body: Value) -> Option<Reply> {
    status(StatusCode::OK, body)
}

pub(crate) fn status(status: StatusCode, body: Value) -> Option<Reply> {
    Some(Reply {
        status,
        body,
        note: None,
        file: None,
    })
}

pub(crate) fn download(filename: &str, text: String) -> Option<Reply> {
    let disposition = HeaderValue::from_str(&format!("attachment;filename={filename}")).ok()?;
    let mut reply = ok(Value::Null)?;
    reply.file = Some(Box::new((disposition, text)));
    Some(reply)
}

pub(crate) fn saved(body: Value, note: Note) -> Option<Reply> {
    Some(Reply {
        status: StatusCode::OK,
        body,
        note: Some(note),
        file: None,
    })
}

fn forbidden() -> Option<Reply> {
    status(
        StatusCode::FORBIDDEN,
        json!({"success": false, "error_code": "forbidden", "message": "Melebihi hak akses Anda"}),
    )
}

fn failed(message: &str) -> Option<Reply> {
    ok(json!({"success": false, "message": message}))
}

fn not_found() -> Option<Reply> {
    status(StatusCode::NOT_FOUND, json!({"success": false}))
}

/// helpers.validate_password; false = biarkan Python yang menjawab.
fn strong(password: &str) -> bool {
    const WEAK: [&str; 8] = [
        "admin123",
        "password",
        "password1",
        "12345678",
        "123456789",
        "qwerty123",
        "admin1234",
        "salfanet",
    ];
    password.chars().count() >= 8 && !WEAK.contains(&password.to_lowercase().as_str())
}

fn weak_password(password: &str) -> Option<Reply> {
    let message = if password.chars().count() < 8 {
        "Password must be at least 8 characters."
    } else {
        "Password is too common. Choose a different one."
    };
    status(
        StatusCode::BAD_REQUEST,
        json!({"success": false, "error_code": "weak_password", "message": message}),
    )
}

/// str(list(data.keys())) Python. None untuk nama kunci yang perlu di-escape.
fn key_list(data: &Map<String, Value>) -> Option<String> {
    let mut parts = Vec::new();
    for key in data.keys() {
        let plain = key
            .bytes()
            .all(|b| (0x20..0x7f).contains(&b) && b != b'\'' && b != b'\\');
        if !plain {
            return None;
        }
        parts.push(format!("'{key}'"));
    }
    Some(format!("[{}]", parts.join(", ")))
}

/// Field teks: tidak ada → `Some(None)`, teks → `Some(Some)`, tipe lain → None.
fn text<'a>(data: &'a Map<String, Value>, key: &str) -> Option<Option<&'a str>> {
    match data.get(key) {
        None => Some(None),
        Some(Value::String(s)) => Some(Some(s)),
        Some(_) => None,
    }
}

/// role_id: null / "" / 0 / "0" boleh tanpa cek; angka harus role yang ada.
enum RoleId {
    Empty(Option<i64>),
    Id(i64),
}

fn role_id(value: Option<&Value>) -> Option<RoleId> {
    Some(match value {
        None | Some(Value::Null) => RoleId::Empty(None),
        Some(Value::Number(n)) => match n.as_i64()? {
            0 => RoleId::Empty(Some(0)),
            v => RoleId::Id(v),
        },
        Some(_) => return None,
    })
}

struct Role {
    name: String,
    system: bool,
    perms: Vec<String>,
}

fn find_role(conn: &Connection, id: i64) -> Sql<Option<Role>> {
    conn.query_row(
        "SELECT name, is_system, permissions FROM roles WHERE id = ?1",
        [id],
        |r| {
            Ok(Role {
                name: r.get(0)?,
                system: r.get::<_, Option<bool>>(1)?.unwrap_or(false),
                perms: split_permissions(r.get(2)?),
            })
        },
    )
    .optional()
}

fn assignable(conn: &Connection, me: &Me, role: &RoleId) -> Sql<bool> {
    Ok(match role {
        RoleId::Empty(_) => true,
        RoleId::Id(id) => find_role(conn, *id)?.is_some_and(|r| me.within(&r.perms)),
    })
}

fn stored(role: &RoleId) -> Option<i64> {
    match role {
        RoleId::Empty(v) => *v,
        RoleId::Id(v) => Some(*v),
    }
}

struct Target {
    username: String,
    full_name: String,
    super_admin: bool,
    perms: Vec<String>,
}

fn find_user(conn: &Connection, id: i64) -> Sql<Option<Target>> {
    conn.query_row(
        "SELECT u.username, u.full_name, u.is_super_admin, r.permissions
         FROM users u LEFT JOIN roles r ON r.id = u.role_id WHERE u.id = ?1",
        [id],
        |r| {
            Ok(Target {
                username: r.get(0)?,
                full_name: r.get(1)?,
                super_admin: r.get::<_, Option<bool>>(2)?.unwrap_or(false),
                perms: split_permissions(r.get(3)?),
            })
        },
    )
    .optional()
}

fn can_manage(me: &Me, user: &Target) -> bool {
    me.super_admin || (!user.super_admin && me.within(&user.perms))
}

fn list_users(conn: &Connection) -> Sql<Value> {
    let users = conn
        .prepare(
            "SELECT u.id, u.full_name, u.username, r.name, u.role_id, u.phone, u.is_super_admin
             FROM users u LEFT JOIN roles r ON r.id = u.role_id ORDER BY u.id",
        )?
        .query_map([], |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "full_name": r.get::<_, String>(1)?,
                "username": r.get::<_, String>(2)?,
                "role": r.get::<_, Option<String>>(3)?.unwrap_or_else(|| "User".into()),
                "role_id": r.get::<_, Option<i64>>(4)?.unwrap_or(0),
                "phone": r.get::<_, Option<String>>(5)?.unwrap_or_default(),
                "is_super_admin": r.get::<_, Option<bool>>(6)?.unwrap_or(false),
            }))
        })?
        .collect::<Sql<Vec<_>>>()?;
    let roles = conn
        .prepare("SELECT id, name, description, permissions, is_system FROM roles ORDER BY id")?
        .query_map([], |r| {
            Ok(json!({
                "id": r.get::<_, i64>(0)?,
                "name": r.get::<_, String>(1)?,
                "description": r.get::<_, Option<String>>(2)?,
                "permissions": r.get::<_, Option<String>>(3)?,
                "is_system": r.get::<_, Option<bool>>(4)?,
            }))
        })?
        .collect::<Sql<Vec<_>>>()?;
    Ok(json!({"users": users, "roles": roles}))
}

fn create_user(conn: &mut Connection, me: &Me, data: &Map<String, Value>) -> Sql<Option<Reply>> {
    let (Some(role), Some(Some(username)), Some(full_name), Some(phone), Some(pass)) = (
        role_id(data.get("role_id")),
        text(data, "username"),
        text(data, "full_name"),
        text(data, "phone"),
        text(data, "password"),
    ) else {
        return Ok(None);
    };
    let pass = pass.unwrap_or("");
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if !assignable(&tx, me, &role)? {
        return Ok(forbidden());
    }
    if db::find_login(&tx, username)?.is_some() {
        return Ok(failed("Username already exists"));
    }
    if !strong(pass) {
        return Ok(weak_password(pass));
    }
    let Some(hash) = password::hash(pass) else {
        return Ok(None);
    };
    let full_name = full_name.unwrap_or("");
    tx.execute(
        "INSERT INTO users (full_name, username, password_hash, role_id, is_super_admin, phone,
                            profile_image, sidebar_name, must_change_password, theme, language,
                            created_at)
         VALUES (?1, ?2, ?3, ?4, 0, ?5, 'default.png', 'FiberNMS', 0, 'system', 'id', ?6)",
        params![
            full_name,
            username,
            hash,
            stored(&role),
            phone.unwrap_or(""),
            db::now_stored()
        ],
    )?;
    let new_id = tx.last_insert_rowid();
    tx.commit()?;
    Ok(saved(
        json!({"success": true, "id": new_id}),
        Note {
            action: "user_create",
            category: "user",
            target: username.to_string(),
            detail: format!("Created user {username} ({full_name})"),
        },
    ))
}

fn get_user(conn: &Connection, id: i64) -> Sql<Option<Reply>> {
    let user = conn
        .query_row(
            "SELECT id, full_name, username, role_id, phone FROM users WHERE id = ?1",
            [id],
            |r| {
                Ok(json!({
                    "id": r.get::<_, i64>(0)?,
                    "full_name": r.get::<_, String>(1)?,
                    "username": r.get::<_, String>(2)?,
                    "role_id": r.get::<_, Option<i64>>(3)?,
                    "phone": r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                }))
            },
        )
        .optional()?;
    Ok(match user {
        Some(user) => ok(json!({"success": true, "user": user})),
        None => not_found(),
    })
}

fn update_user(
    conn: &mut Connection,
    me: &Me,
    id: i64,
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let Some(user) = find_user(&tx, id)? else {
        return Ok(not_found());
    };
    let role = match data.get("role_id") {
        None => None,
        Some(v) => match role_id(Some(v)) {
            Some(role) => Some(role),
            None => return Ok(None),
        },
    };
    let assign_ok = match &role {
        Some(role) => assignable(&tx, me, role)?,
        None => true,
    };
    if !can_manage(me, &user) || !assign_ok {
        return Ok(forbidden());
    }
    let (Some(full_name), Some(keys)) = (text(data, "full_name"), key_list(data)) else {
        return Ok(None);
    };
    let phone = match data.get("phone") {
        None => None,
        Some(Value::Null) => Some(None),
        Some(Value::String(s)) => Some(Some(s.as_str())),
        Some(_) => return Ok(None),
    };
    let pass = match data.get("password") {
        None | Some(Value::Null) => "",
        Some(Value::String(s)) => s,
        Some(_) => return Ok(None),
    };
    if !pass.is_empty() && !strong(pass) {
        return Ok(weak_password(pass));
    }
    if let Some(name) = full_name {
        tx.execute(
            "UPDATE users SET full_name = ?1 WHERE id = ?2",
            params![name, id],
        )?;
    }
    if let Some(role) = &role {
        tx.execute(
            "UPDATE users SET role_id = ?1 WHERE id = ?2",
            params![stored(role), id],
        )?;
    }
    if let Some(phone) = phone {
        tx.execute(
            "UPDATE users SET phone = ?1 WHERE id = ?2",
            params![phone, id],
        )?;
    }
    if !pass.is_empty() {
        let Some(hash) = password::hash(pass) else {
            return Ok(None);
        };
        tx.execute(
            "UPDATE users SET password_hash = ?1 WHERE id = ?2",
            params![hash, id],
        )?;
    }
    tx.commit()?;
    Ok(saved(
        json!({"success": true}),
        Note {
            action: "user_update",
            category: "user",
            detail: format!("Updated user {} — fields: {keys}", user.username),
            target: user.username,
        },
    ))
}

fn delete_user(conn: &mut Connection, me: &Me, id: i64) -> Sql<Option<Reply>> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let Some(user) = find_user(&tx, id)? else {
        return Ok(failed("User not found"));
    };
    if id == me.id {
        return Ok(failed("Cannot delete your own account"));
    }
    if !can_manage(me, &user) {
        return Ok(forbidden());
    }
    // Akun yang masih punya token API gagal dihapus di Python; samakan.
    let tokens: i64 = tx.query_row(
        "SELECT COUNT(*) FROM api_tokens WHERE user_id = ?1",
        [id],
        |r| r.get(0),
    )?;
    if tokens > 0 {
        return Ok(None);
    }
    tx.execute(
        "UPDATE onus SET technician_id = NULL WHERE technician_id = ?1",
        [id],
    )?;
    tx.execute("DELETE FROM technician_areas WHERE user_id = ?1", [id])?;
    tx.execute("DELETE FROM users WHERE id = ?1", [id])?;
    tx.commit()?;
    Ok(saved(
        json!({"success": true}),
        Note {
            action: "user_delete",
            category: "user",
            detail: format!("Deleted user {} ({})", user.username, user.full_name),
            target: user.username,
        },
    ))
}

/// Hanya daftar teks; izin yang tidak dikenal dibuang.
fn requested_permissions(value: Option<&Value>) -> Option<(Vec<String>, usize)> {
    let list = match value {
        None => return Some((Vec::new(), 0)),
        Some(Value::Array(list)) => list,
        Some(_) => return None,
    };
    let mut clean = Vec::new();
    for item in list {
        let name = item.as_str()?;
        if PERMISSIONS.iter().any(|(p, _)| *p == name) {
            clean.push(name.to_string());
        }
    }
    Some((clean, list.len()))
}

fn create_role(conn: &mut Connection, me: &Me, data: &Map<String, Value>) -> Sql<Option<Reply>> {
    let (Some((perms, sent)), Some(name), Some(description)) = (
        requested_permissions(data.get("permissions")),
        text(data, "name"),
        text(data, "description"),
    ) else {
        return Ok(None);
    };
    if !me.within(&perms) {
        return Ok(forbidden());
    }
    let name = name.unwrap_or("");
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    tx.execute(
        "INSERT INTO roles (name, description, is_system, permissions, created_at)
         VALUES (?1, ?2, 0, ?3, ?4)",
        params![
            name,
            description.unwrap_or(""),
            perms.join(","),
            db::now_stored()
        ],
    )?;
    let new_id = tx.last_insert_rowid();
    tx.commit()?;
    Ok(saved(
        json!({"success": true, "id": new_id}),
        Note {
            action: "role_create",
            category: "role",
            target: name.to_string(),
            detail: format!("Created role {name} with {sent} permissions"),
        },
    ))
}

fn update_role(
    conn: &mut Connection,
    me: &Me,
    id: i64,
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let Some(role) = find_role(&tx, id)? else {
        return Ok(not_found());
    };
    let (Some((perms, _)), Some(name), Some(description), Some(keys)) = (
        requested_permissions(data.get("permissions")),
        text(data, "name"),
        text(data, "description"),
        key_list(data),
    ) else {
        return Ok(None);
    };
    if !me.within(&role.perms) || !me.within(&perms) {
        return Ok(forbidden());
    }
    if let Some(name) = name {
        tx.execute(
            "UPDATE roles SET name = ?1 WHERE id = ?2",
            params![name, id],
        )?;
    }
    if let Some(description) = description {
        tx.execute(
            "UPDATE roles SET description = ?1 WHERE id = ?2",
            params![description, id],
        )?;
    }
    if data.contains_key("permissions") {
        tx.execute(
            "UPDATE roles SET permissions = ?1 WHERE id = ?2",
            params![perms.join(","), id],
        )?;
    }
    tx.commit()?;
    let name = name.map_or(role.name, String::from);
    Ok(saved(
        json!({"success": true}),
        Note {
            action: "role_update",
            category: "role",
            detail: format!("Updated role {name} — fields: {keys}"),
            target: name,
        },
    ))
}

fn delete_role(conn: &mut Connection, me: &Me, id: i64) -> Sql<Option<Reply>> {
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let Some(role) = find_role(&tx, id)? else {
        return Ok(failed("Role not found"));
    };
    if role.system {
        return Ok(failed("Cannot delete system role"));
    }
    if !me.within(&role.perms) {
        return Ok(forbidden());
    }
    tx.execute("UPDATE users SET role_id = NULL WHERE role_id = ?1", [id])?;
    tx.execute("DELETE FROM roles WHERE id = ?1", [id])?;
    tx.commit()?;
    Ok(saved(
        json!({"success": true}),
        Note {
            action: "role_delete",
            category: "role",
            detail: format!("Deleted role {}", role.name),
            target: role.name,
        },
    ))
}

/// Perubahan profil sendiri. Semua penolakan diteruskan ke Python.
fn update_profile(conn: &mut Connection, me: &Me, data: &Map<String, Value>) -> Sql<Option<Reply>> {
    let (Some(full_name), Some(sidebar), Some(theme), Some(language), Some(keys)) = (
        text(data, "full_name"),
        text(data, "sidebar_name"),
        text(data, "theme"),
        text(data, "language"),
        key_list(data),
    ) else {
        return Ok(None);
    };
    let bad_theme = theme.is_some_and(|t| !["dark", "light", "system"].contains(&t));
    let bad_language = language.is_some_and(|l| !["id", "en"].contains(&l));
    if (sidebar.is_some() && !me.super_admin) || bad_theme || bad_language {
        return Ok(None);
    }
    let pass = match data.get("password") {
        None | Some(Value::Null) => "",
        Some(Value::String(s)) => s,
        Some(_) => return Ok(None),
    };
    let mut hash = None;
    if !pass.is_empty() {
        let Some(Some(current)) = text(data, "current_password") else {
            return Ok(None);
        };
        if password::verify(&me.password_hash, current) != Some(true) || !strong(pass) {
            return Ok(None);
        }
        hash = password::hash(pass);
        if hash.is_none() {
            return Ok(None);
        }
    }

    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
    for (column, value) in [
        ("full_name", full_name),
        ("sidebar_name", sidebar),
        ("theme", theme),
        ("language", language),
    ] {
        if let Some(value) = value {
            tx.execute(
                &format!("UPDATE users SET {column} = ?1 WHERE id = ?2"),
                params![value, me.id],
            )?;
        }
    }
    if let Some(name) = sidebar {
        let changed = tx.execute(
            "UPDATE system_config SET value = ?1 WHERE key = 'nms_name'",
            [name],
        )?;
        if changed == 0 {
            tx.execute(
                "INSERT INTO system_config (key, value, updated_at) VALUES ('nms_name', ?1, ?2)",
                params![name, db::now_stored()],
            )?;
        }
    }
    let changed_password = hash.is_some();
    if let Some(hash) = hash {
        tx.execute(
            "UPDATE users SET password_hash = ?1, must_change_password = 0 WHERE id = ?2",
            params![hash, me.id],
        )?;
    }
    tx.commit()?;
    Ok(saved(
        json!({"success": true, "must_change_password": me.must_change && !changed_password}),
        Note {
            action: "profile_update",
            category: "user",
            target: me.username.clone(),
            detail: format!("Updated own profile — fields: {keys}"),
        },
    ))
}

fn run(
    conn: &mut Connection,
    me: &Me,
    route: Route,
    data: Option<&Map<String, Value>>,
) -> Sql<Option<Reply>> {
    use Route::*;
    if route != Profile && (me.must_change || !me.has("manage_users")) {
        return Ok(None);
    }
    Ok(match (route, data) {
        (Users, _) => ok(list_users(conn)?),
        (Permissions, _) => {
            let all: Map<String, Value> = PERMISSIONS
                .iter()
                .map(|(k, v)| (k.to_string(), json!(v)))
                .collect();
            ok(json!({ "permissions": all }))
        }
        (GetUser(id), _) => get_user(conn, id)?,
        (DeleteUser(id), _) => delete_user(conn, me, id)?,
        (DeleteRole(id), _) => delete_role(conn, me, id)?,
        (CreateUser, Some(d)) => create_user(conn, me, d)?,
        (UpdateUser(id), Some(d)) => update_user(conn, me, id, d)?,
        (CreateRole, Some(d)) => create_role(conn, me, d)?,
        (UpdateRole(id), Some(d)) => update_role(conn, me, id, d)?,
        (Profile, Some(d)) => update_profile(conn, me, d)?,
        _ => None,
    })
}

pub async fn handle(
    app: &App,
    route: Route,
    method: &Method,
    headers: &HeaderMap,
    body: &[u8],
    peer: IpAddr,
) -> Option<Response<Body>> {
    respond(app, method, headers, body, peer, move |conn, me, data| {
        run(conn, me, route, data)
    })
    .await
}

/// Sesi, header CSRF, body JSON, log aktivitas, dan cookie; `run` berisi rutenya.
pub(crate) async fn respond<F>(
    app: &App,
    method: &Method,
    headers: &HeaderMap,
    body: &[u8],
    peer: IpAddr,
    run: F,
) -> Option<Response<Body>>
where
    F: FnOnce(&mut Connection, &Me, Option<&Map<String, Value>>) -> Sql<Option<Reply>>
        + Send
        + 'static,
{
    if method != Method::GET && headers.get("x-requested-with").is_none_or(|v| v.is_empty()) {
        return None;
    }
    let secret = app.cfg.secret_key.clone()?;
    let path = app.cfg.sqlite.clone()?;
    let sess = session::verify(&secret, web::session_cookie(headers)?, web::now())?;
    let wants_body = matches!(method.as_str(), "POST" | "PUT");
    let data = if wants_body {
        if !web::is_json(headers) {
            return None;
        }
        match serde_json::from_slice::<Value>(body) {
            Ok(Value::Object(map)) => Some(map),
            _ => return None,
        }
    } else {
        None
    };
    let client = web::client(headers, peer);
    let user_id = sess.user_id;
    let reply = tokio::task::spawn_blocking(move || -> Sql<Option<Reply>> {
        let mut conn = db::open(&path)?;
        let Some(me) = Me::load(&conn, user_id)? else {
            return Ok(None);
        };
        let reply = run(&mut conn, &me, data.as_ref())?;
        if let Some(note) = reply.as_ref().and_then(|r| r.note.as_ref()) {
            let entry = db::Entry {
                actor: Some((me.id, &me.username)),
                username: None,
                action: note.action,
                category: note.category,
                target: &note.target,
                detail: &note.detail,
            };
            if let Err(e) = db::log_action(&mut conn, &client, &entry) {
                eprintln!("log aktivitas: {e}");
            }
        }
        Ok(reply)
    })
    .await;
    let reply = match reply {
        Ok(Ok(reply)) => reply?,
        Ok(Err(e)) => {
            eprintln!("database: {e}");
            return None;
        }
        Err(e) => {
            eprintln!("database: {e}");
            return None;
        }
    };
    let now = web::now();
    let cookie = web::set_session(&app.cfg, &sess.refreshed(&secret, now), sess.permanent, now);
    let mut response = web::json(reply.status, &reply.body, headers, Some(cookie));
    if let Some((disposition, text)) = reply.file.map(|file| *file) {
        let head = response.headers_mut();
        head.insert(
            "content-type",
            HeaderValue::from_static("text/plain; charset=utf-8"),
        );
        head.insert("content-disposition", disposition);
        head.remove("content-length");
        *response.body_mut() = Body::from(text);
    }
    Some(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn routes_and_key_list() {
        assert_eq!(
            route(&Method::PUT, "/api/user/12"),
            Some(Route::UpdateUser(12))
        );
        assert_eq!(route(&Method::PUT, "/api/user/-1"), None);
        assert_eq!(
            route(&Method::DELETE, "/api/role/3"),
            Some(Route::DeleteRole(3))
        );
        assert_eq!(route(&Method::GET, "/api/role/3"), None);
        let data: Value = serde_json::from_str(r#"{"phone":"1","full_name":"a"}"#).unwrap();
        let keys = key_list(data.as_object().unwrap()).unwrap();
        assert_eq!(keys, "['phone', 'full_name']");
    }
}
