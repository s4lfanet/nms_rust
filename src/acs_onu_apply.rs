//! Ubah WiFi / PPPoE pelanggan lewat Native ACS (routes_acs.py:
//! onu_acs_config): SetParameterValues lalu baca ulang. Penolakan dijawab
//! Python; setelah tugas terkirim tidak ada yang diteruskan.

use crate::{
    acs_action::{busy, device, failed, kick, refresh, LOST},
    acs_remote::{self, call, Answer},
    admin::{self, Me, Note, Reply},
    config::Config,
    extras::dumps,
    olt,
    onu_config::{self, CHANGE},
};
use rusqlite::{params, Connection, OptionalExtension, Result as Sql};
use serde_json::{json, Map, Value};
use time::{Duration, OffsetDateTime};

const PPPOE_CONFIRM: &str = "UBAH PPPOE";

struct Plan {
    /// (path, nilai)
    params: Vec<(String, String)>,
    /// (path, nilai baru, nilai lama) — tanpa rahasia.
    expected: Vec<(String, String, Value)>,
    secrets: i64,
}

fn clean(text: &str) -> bool {
    !text.chars().any(|c| (c as u32) < 32 || c == '\u{7f}')
}

fn within(text: Option<&str>, low: usize, high: usize) -> bool {
    text.is_none_or(|t| (low..=high).contains(&t.chars().count()) && clean(t))
}

fn filled<'a>(data: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    data.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

/// None = ditolak (Python yang menyusun pesannya).
fn plan(
    conn: &Connection,
    id: i64,
    model: &str,
    domain: &str,
    data: &Map<String, Value>,
) -> Sql<Option<Plan>> {
    let mut out = Plan {
        params: Vec::new(),
        expected: Vec::new(),
        secrets: 0,
    };
    let password = filled(data, "password");
    if domain == "wifi" {
        let ssid = filled(data, "ssid");
        if !within(ssid, 1, 32)
            || !within(password, 8, 63)
            || (ssid.is_none() && password.is_none())
        {
            return Ok(None);
        }
        let key = data.get("key").and_then(Value::as_str);
        let Some(wlan) = onu_config::wlans(conn, id, model)?
            .into_iter()
            .find(|w| Some(w.key.as_str()) == key)
        else {
            return Ok(None);
        };
        if let Some(ssid) = ssid.filter(|s| wlan.ssid.as_str() != Some(s)) {
            out.params.push((wlan.key.clone(), ssid.into()));
            out.expected.push((wlan.key, ssid.into(), wlan.ssid));
        }
        if let Some(password) = password {
            let Some(path) = wlan.passphrase_path else {
                return Ok(None);
            };
            out.params.push((path, password.into()));
            out.secrets += 1;
        }
    } else {
        if data.get("confirm").and_then(Value::as_str) != Some(PPPOE_CONFIRM) {
            return Ok(None);
        }
        let user = filled(data, "username");
        if !within(user, 1, 64)
            || user.is_some_and(|u| u.contains(' '))
            || !within(password, 1, 64)
            || (user.is_none() && password.is_none())
        {
            return Ok(None);
        }
        let Some(found) = onu_config::pppoe(conn, id, model)? else {
            return Ok(None);
        };
        if let Some(user) = user.filter(|u| found.username.as_str() != Some(u)) {
            out.params.push((found.username_path.clone(), user.into()));
            out.expected
                .push((found.username_path, user.into(), found.username));
        }
        if let Some(password) = password {
            out.params.push((found.password_path, password.into()));
            out.secrets += 1;
        }
    }
    Ok((!out.params.is_empty()).then_some(out))
}

/// `data.get('override_owner')` versi Python.
fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64() != Some(0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
    }
}

/// Batalkan catatan dan lepas kunci bila belum ada tugas yang dibuat.
fn undo(conn: &Connection, onu: i64, change: i64) -> Sql<()> {
    conn.execute(
        "DELETE FROM onu_config_lock WHERE onu_id = ?1 AND method = 'acs' AND ref = ?2",
        params![onu, change],
    )?;
    conn.execute("DELETE FROM acs_config_change WHERE id = ?1", [change])?;
    Ok(())
}

pub fn run(
    conn: &Connection,
    cfg: &Config,
    me: &Me,
    onu: i64,
    data: &Map<String, Value>,
) -> Sql<Option<Reply>> {
    if !me.has("configure_onu") {
        return Ok(None);
    }
    let (domain, action) = match data.get("domain").and_then(Value::as_str) {
        Some("wifi") => ("wifi", "acs_config_wifi"),
        Some("wan") => ("wan", "acs_config_wan"),
        _ => return Ok(None),
    };
    let link: Option<(i64, Option<bool>)> = conn
        .query_row(
            "SELECT device_id, stale FROM acs_device_map WHERE onu_id = ?1 LIMIT 1",
            [onu],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((id, stale)) = link else {
        return Ok(None);
    };
    if stale.unwrap_or(false) || busy(conn, onu)? {
        return Ok(None);
    }
    let Some(d) = device(conn, id)? else {
        return Ok(None);
    };
    let Some(plan) = plan(conn, d.id, &d.model, domain, data)? else {
        return Ok(None);
    };
    let owner: Option<String> = conn
        .query_row(
            "SELECT method FROM onu_config_owner WHERE onu_id = ?1 AND domain = ?2 LIMIT 1",
            params![onu, domain],
            |r| r.get(0),
        )
        .optional()?;
    if owner.is_some_and(|o| o != "acs") && !truthy(data.get("override_owner")) {
        return Ok(None);
    }
    let (base, token) = acs_remote::target(conn, cfg)?;
    if token.is_empty() {
        return Ok(None);
    }
    let object = |old: bool| {
        let map: Map<String, Value> = plan
            .expected
            .iter()
            .map(|(k, new, previous)| {
                let value = if old { previous.clone() } else { json!(new) };
                (k.clone(), value)
            })
            .collect();
        dumps(&Value::Object(map))
    };
    let (Some(expected), Some(previous)) = (object(false), object(true)) else {
        return Ok(None);
    };
    let user = if me.username.is_empty() {
        "nms"
    } else {
        &me.username
    };
    let holder = (!me.username.is_empty()).then_some(&me.username);
    let interval = crate::acs_devices::intervals(conn)?
        .get(&id)
        .copied()
        .filter(|i| *i != 0)
        .unwrap_or(3600);
    let ttl = interval.saturating_mul(2).clamp(15 * 60, 6 * 3600);
    let now = OffsetDateTime::now_utc();
    let stamp = crate::db::timestamps(now).0;
    // Kunci dulu; bila proses lain mendahului, Python yang menjawab "terkunci".
    let locked = conn.execute(
        "INSERT OR IGNORE INTO onu_config_lock
         (onu_id, method, operation, holder, acquired_at, expires_at)
         VALUES (?1, 'acs', ?2, ?3, ?4, ?5)",
        params![
            onu,
            format!("ubah {domain}"),
            holder,
            stamp,
            crate::db::timestamps(now + Duration::seconds(ttl)).0
        ],
    )?;
    if locked == 0 {
        return Ok(None);
    }
    conn.execute(
        "INSERT INTO acs_config_change
         (onu_id, device_id, domain, expected, previous, secrets, status, created_by, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'pending', ?7, ?8)",
        params![
            onu,
            d.id,
            domain,
            expected,
            previous,
            plan.secrets,
            holder,
            stamp
        ],
    )?;
    let change = conn.last_insert_rowid();
    conn.execute(
        "UPDATE onu_config_lock SET ref = ?2 WHERE onu_id = ?1",
        params![onu, change],
    )?;

    let create = |request: Value, tag: &str| {
        let body = json!({"device_key": d.key, "request": request, "priority": 0,
            "created_by": user.chars().take(100).collect::<String>(),
            "idempotency_key": format!("cfg{change}-{tag}")});
        call(&base, &token, "POST", "/api/v1/tasks", Some(body))
    };
    let values: Vec<Value> = plan
        .params
        .iter()
        .map(|(n, v)| json!({"name": n, "value": v, "xsd_type": "string"}))
        .collect();
    let spv = create(
        json!({"rpc": "SetParameterValues", "params": values,
            "parameter_key": format!("nms-cfg-{change}")}),
        "spv",
    );
    let code = |status: u16| if status == 503 { 503 } else { 400 };
    let task = match spv {
        Answer::Data(task) => task,
        other => {
            undo(conn, onu, change)?;
            return Ok(match other {
                Answer::Failed(status, why) => failed(code(status), why),
                Answer::Lost => failed(503, LOST.into()),
                _ => None,
            });
        }
    };
    let spv_id = task.get("id").and_then(Value::as_i64);
    conn.execute(
        "UPDATE acs_config_change SET spv_task_id = ?2 WHERE id = ?1",
        params![change, spv_id],
    )?;
    refresh(conn, cfg, &base, &token)?;
    if !plan.expected.is_empty() {
        let names: Vec<&String> = plan.expected.iter().map(|(k, ..)| k).collect();
        match create(
            json!({"rpc": "GetParameterValues", "names": names}),
            "verify",
        ) {
            Answer::Data(task) => {
                conn.execute(
                    "UPDATE acs_config_change SET verify_task_id = ?2 WHERE id = ?1",
                    params![change, task.get("id").and_then(Value::as_i64)],
                )?;
                refresh(conn, cfg, &base, &token)?;
            }
            other => {
                // SPV sudah antre: hasilnya 'unknown' setelah SPV selesai.
                conn.execute(
                    "UPDATE acs_config_change SET detail = 'tugas baca-ulang gagal dibuat'
                     WHERE id = ?1",
                    [change],
                )?;
                return Ok(match other {
                    Answer::Failed(status, why) => failed(code(status), why),
                    _ => failed(503, LOST.into()),
                });
            }
        }
    }
    // Log tanpa nilai rahasia.
    let mut changes: Vec<String> = plan.expected.iter().map(|(k, ..)| k.clone()).collect();
    if plan.secrets > 0 {
        changes.push(format!("{} nilai rahasia", plan.secrets));
    }
    let detail = format!(
        "{{\"changes\": {}, \"task\": {}}}",
        dumps(&json!(changes)).unwrap_or_default(),
        spv_id.map_or_else(|| "null".into(), |i| i.to_string()),
    );
    let name: Option<Option<String>> = conn
        .query_row("SELECT name FROM onus WHERE id = ?1", [onu], |r| r.get(0))
        .optional()?;
    let name = name.map_or_else(|| "-".into(), |n| n.unwrap_or_else(|| "None".into()));
    let (delivery, info) = kick(conn, cfg, &base, &token, d.id, user)?;
    let row = olt::rows(conn, &format!("{CHANGE} WHERE id = ?1"), [change])?.pop();
    let Some(view) = row.and_then(onu_config::change_dict) else {
        return Ok(failed(503, LOST.into()));
    };
    Ok(admin::saved(
        json!({"success": true, "change": view, "delivery": delivery, "connection_request": info}),
        Note {
            action,
            category: "acs",
            target: format!("ONU {onu} ({name})"),
            detail,
        },
    ))
}
