//! Data peta FTTH (/api/ftth/map): penanda node & ONU serta garis sambungan.
//! Urutan baris mengikuti query Python (tanpa ORDER BY).

use crate::olt::{rows, utc};
use rusqlite::{Connection, Result as Sql};
use serde_json::{json, Map, Value};
use std::collections::HashMap;

type Row = Map<String, Value>;

struct Table {
    list: Vec<Row>,
    index: HashMap<i64, usize>,
}

impl Table {
    fn load(conn: &Connection, name: &str) -> Sql<Table> {
        // `name` selalu konstanta dari berkas ini.
        let list = rows(conn, &format!("SELECT * FROM {name}"), [])?;
        let index = list
            .iter()
            .enumerate()
            .map(|(i, r)| (int(r, "id"), i))
            .collect();
        Ok(Table { list, index })
    }

    fn get(&self, id: &Value) -> Option<&Row> {
        let id = id.as_i64().filter(|i| *i != 0)?;
        self.index.get(&id).map(|&i| &self.list[i])
    }
}

fn int(row: &Row, key: &str) -> i64 {
    row.get(key).and_then(Value::as_i64).unwrap_or(0)
}

/// Kebenaran ala Python.
fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64() != Some(0.0),
        Value::String(s) => !s.is_empty(),
        _ => true,
    }
}

fn or_empty(value: &Value) -> Value {
    if truthy(value) {
        value.clone()
    } else {
        json!("")
    }
}

/// Isi f-string Python.
fn shown(value: &Value) -> String {
    match value {
        Value::Null => "None".into(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

fn placed(row: &Row) -> bool {
    truthy(&row["latitude"]) && truthy(&row["longitude"])
}

fn name_in(table: &Table, id: &Value) -> Value {
    table
        .get(id)
        .map_or_else(|| json!(""), |r| r["name"].clone())
}

struct Nodes {
    otb: Table,
    odc: Table,
    odp: Table,
    jc: Table,
    ports: Table,
}

impl Nodes {
    fn table(&self, kind: &str) -> Option<&Table> {
        match kind {
            "otb" => Some(&self.otb),
            "odc" => Some(&self.odc),
            "odp" => Some(&self.odp),
            "jc" => Some(&self.jc),
            _ => None,
        }
    }

    /// _node_latlng
    fn position(&self, kind: &str, id: &Value) -> Option<(Value, Value)> {
        let node = self.table(kind)?.get(id)?;
        placed(node).then(|| (node["latitude"].clone(), node["longitude"].clone()))
    }

    fn ports_of(&self, odp: &Row) -> impl Iterator<Item = &Row> {
        let id = int(odp, "id");
        self.ports
            .list
            .iter()
            .filter(move |p| int(p, "odp_id") == id)
    }
}

#[allow(clippy::too_many_arguments)]
fn line(
    from: (&Value, &Value),
    to: (&Value, &Value),
    kinds: (&str, &str),
    ids: (&Value, &Value),
    label: Value,
) -> Row {
    let mut out = Row::new();
    for (key, value) in [
        ("from_lat", from.0.clone()),
        ("from_lng", from.1.clone()),
        ("to_lat", to.0.clone()),
        ("to_lng", to.1.clone()),
        ("from_type", json!(kinds.0)),
        ("to_type", json!(kinds.1)),
        ("from_id", ids.0.clone()),
        ("to_id", ids.1.clone()),
        ("label", label),
    ] {
        out.insert(key.into(), value);
    }
    out
}

fn link_fields(states: &HashMap<i64, Row>, onu: i64) -> Row {
    let mut out = Row::new();
    let Some(s) = states.get(&onu) else {
        out.insert("link_state".into(), json!("unknown"));
        return out;
    };
    let state = if truthy(&s["link_state"]) {
        s["link_state"].clone()
    } else {
        json!("unknown")
    };
    out.insert("link_state".into(), state);
    out.insert("pppoe_ip".into(), or_empty(&s["pppoe_ip"]));
    out.insert("session_uptime".into(), or_empty(&s["session_uptime"]));
    out.insert("rtt_ms".into(), s["rtt_ms"].clone());
    out.insert("loss_pct".into(), s["loss_pct"].clone());
    let mut at = Row::new();
    at.insert("at".into(), s["checked_at"].clone());
    utc(&mut at, "at", "Z");
    out.insert("link_checked_at".into(), at["at"].clone());
    out
}

fn node_markers(n: &Nodes, olts: &HashMap<i64, Value>, splices: &[Row]) -> Vec<Value> {
    let mut out = Vec::new();
    let olt_name = |id: &Value| {
        id.as_i64()
            .filter(|i| *i != 0)
            .and_then(|i| olts.get(&i).cloned())
            .unwrap_or_else(|| json!(""))
    };
    for o in n.otb.list.iter().filter(|o| placed(o)) {
        let id = int(o, "id");
        let mut cores: Vec<String> = n
            .odc
            .list
            .iter()
            .filter(|c| int(c, "otb_id") == id)
            .map(|c| shown(&c["otb_core_number"]))
            .collect();
        cores.sort_unstable();
        cores.dedup();
        out.push(
            json!({"type": "otb", "id": id, "name": o["name"], "lat": o["latitude"],
            "lng": o["longitude"], "subtype": o["type"], "model": or_empty(&o["model"]),
            "location": or_empty(&o["location"]), "olt_name": olt_name(&o["olt_id"]),
            "pon_port": or_empty(&o["pon_port"]), "total_cores": o["total_cores"],
            "used_cores": cores.len(), "description": or_empty(&o["description"])}),
        );
    }
    let jc_label = |id: &Value| {
        n.jc.get(id)
            .map_or_else(|| json!(""), |j| json!(format!("JC {}", shown(&j["name"]))))
    };
    for o in n.odc.list.iter().filter(|o| placed(o)) {
        let id = int(o, "id");
        let feed = o["feed_source"].as_str().unwrap_or("");
        let parent = if feed == "jc" && truthy(&o["jc_id"]) {
            jc_label(&o["jc_id"])
        } else {
            name_in(&n.otb, &o["otb_id"])
        };
        let used = n
            .odp
            .list
            .iter()
            .filter(|p| int(p, "odc_id") == id && truthy(&p["latitude"]))
            .count();
        let core = match feed {
            "otb" => o["otb_core_number"].clone(),
            "jc" => o["jc_core_number"].clone(),
            _ => Value::Null,
        };
        out.push(
            json!({"type": "odc", "id": id, "name": o["name"], "lat": o["latitude"],
            "lng": o["longitude"], "model": or_empty(&o["model"]),
            "location": or_empty(&o["location"]),
            "splitter_model": or_empty(&o["splitter_model"]),
            "total_cores": o["total_cores"], "used_cores": used,
            "feed_source": o["feed_source"], "parent_name": parent, "odc_core_number": core,
            "description": or_empty(&o["description"])}),
        );
    }
    for o in n.odp.list.iter().filter(|o| placed(o)) {
        let feed = o["feed_source"].as_str().unwrap_or("");
        let parent = match feed {
            "odc" if truthy(&o["odc_id"]) => name_in(&n.odc, &o["odc_id"]),
            "jc" if truthy(&o["jc_id"]) => jc_label(&o["jc_id"]),
            "odp" => n
                .ports
                .get(&o["parent_odp_port_id"])
                .and_then(|port| {
                    n.odp.get(&port["odp_id"]).map(|p| {
                        json!(format!(
                            "{} (Port {})",
                            shown(&p["name"]),
                            shown(&port["port_number"])
                        ))
                    })
                })
                .unwrap_or_else(|| json!("")),
            _ => json!(""),
        };
        let used = n.ports_of(o).filter(|p| p["status"] == "used").count();
        out.push(
            json!({"type": "odp", "id": o["id"], "name": o["name"], "lat": o["latitude"],
            "lng": o["longitude"], "model": or_empty(&o["model"]),
            "location": or_empty(&o["location"]),
            "splitter_model": or_empty(&o["splitter_model"]),
            "total_ports": o["total_ports"], "used_ports": used,
            "feed_source": o["feed_source"], "parent_name": parent,
            "description": or_empty(&o["description"])}),
        );
    }
    for j in n.jc.list.iter().filter(|j| placed(j)) {
        let id = int(j, "id");
        let kind = j["parent_type"].as_str().unwrap_or("");
        let parent = n
            .table(kind)
            .map_or_else(|| json!(""), |t| name_in(t, &j["parent_id"]));
        let count = splices.iter().filter(|s| int(s, "jc_id") == id).count();
        out.push(
            json!({"type": "jc", "id": id, "name": j["name"], "lat": j["latitude"],
            "lng": j["longitude"], "subtype": j["closure_type"],
            "location": or_empty(&j["location"]), "total_cores": j["total_cores"],
            "splice_count": count, "parent_type": or_empty(&j["parent_type"]),
            "parent_name": parent, "description": or_empty(&j["description"])}),
        );
    }
    out
}

fn node_lines(n: &Nodes) -> Vec<Row> {
    let mut out = Vec::new();
    let core = |v: &Value| json!(format!("Core {}", shown(v)));
    let at = |r: &Row| (r["latitude"].clone(), r["longitude"].clone());
    let mut push = |from: &(Value, Value), to: &Row, kinds, parent: &Value, label| {
        out.push(line(
            (&from.0, &from.1),
            (&to["latitude"], &to["longitude"]),
            kinds,
            (parent, &to["id"]),
            label,
        ));
    };
    for otb in &n.otb.list {
        if otb["feed_source"] == "jc" && truthy(&otb["jc_id"]) && truthy(&otb["latitude"]) {
            if let Some(jc) = n.position("jc", &otb["jc_id"]) {
                let label = core(&otb["jc_core_number"]);
                push(&jc, otb, ("jc", "otb"), &otb["jc_id"], label);
            }
        }
    }
    for odc in &n.odc.list {
        if odc["feed_source"] == "otb" && truthy(&odc["otb_id"]) {
            if let Some(otb) = n.otb.get(&odc["otb_id"]) {
                if truthy(&otb["latitude"]) && truthy(&odc["latitude"]) {
                    let label = core(&odc["otb_core_number"]);
                    push(&at(otb), odc, ("otb", "odc"), &otb["id"], label);
                }
            }
        } else if odc["feed_source"] == "jc" && truthy(&odc["jc_id"]) {
            if let Some(jc) = n.position("jc", &odc["jc_id"]) {
                if truthy(&odc["latitude"]) {
                    let label = core(&odc["jc_core_number"]);
                    push(&jc, odc, ("jc", "odc"), &odc["jc_id"], label);
                }
            }
        }
    }
    for odp in &n.odp.list {
        if odp["feed_source"] == "odc" && truthy(&odp["odc_id"]) {
            if let Some(odc) = n.odc.get(&odp["odc_id"]) {
                if truthy(&odc["latitude"]) && truthy(&odp["latitude"]) {
                    let label = core(&odp["odc_core_number"]);
                    push(&at(odc), odp, ("odc", "odp"), &odc["id"], label);
                }
            }
        } else if odp["feed_source"] == "jc" && truthy(&odp["jc_id"]) {
            if let Some(jc) = n.position("jc", &odp["jc_id"]) {
                if truthy(&odp["latitude"]) {
                    let label = core(&odp["jc_core_number"]);
                    push(&jc, odp, ("jc", "odp"), &odp["jc_id"], label);
                }
            }
        } else if odp["feed_source"] == "odp" {
            let Some(port) = n.ports.get(&odp["parent_odp_port_id"]) else {
                continue;
            };
            if let Some(parent) = n.odp.get(&port["odp_id"]) {
                if truthy(&parent["latitude"]) && truthy(&odp["latitude"]) {
                    let label = json!(format!("Port {}", shown(&port["port_number"])));
                    push(&at(parent), odp, ("odp", "odp"), &parent["id"], label);
                }
            }
        }
    }
    for j in &n.jc.list {
        if truthy(&j["parent_type"]) && truthy(&j["parent_id"]) {
            let kind = j["parent_type"].as_str().unwrap_or("");
            let here = n.position("jc", &j["id"]);
            let parent = n.position(kind, &j["parent_id"]);
            if let (Some(here), Some(parent)) = (here, parent) {
                out.push(line(
                    (&parent.0, &parent.1),
                    (&here.0, &here.1),
                    (kind, "jc"),
                    (&j["parent_id"], &j["id"]),
                    j["name"].clone(),
                ));
            }
        }
    }
    out
}

pub fn map(conn: &Connection) -> Sql<Value> {
    let nodes = Nodes {
        otb: Table::load(conn, "ftth_otb")?,
        odc: Table::load(conn, "ftth_odc")?,
        odp: Table::load(conn, "ftth_odp")?,
        jc: Table::load(conn, "ftth_jc")?,
        ports: Table::load(conn, "ftth_odp_port")?,
    };
    let splices = rows(conn, "SELECT jc_id FROM ftth_jc_splice", [])?;
    let olts: HashMap<i64, Value> = rows(conn, "SELECT id, name FROM olts", [])?
        .into_iter()
        .map(|r| (int(&r, "id"), r["name"].clone()))
        .collect();
    let technicians: HashMap<i64, Value> = rows(conn, "SELECT id, full_name FROM users", [])?
        .into_iter()
        .map(|r| (int(&r, "id"), r["full_name"].clone()))
        .collect();
    let states: HashMap<i64, Row> = rows(conn, "SELECT * FROM onu_link_states", [])?
        .into_iter()
        .map(|r| (int(&r, "onu_id"), r))
        .collect();

    // Port ODP tempat tiap ONU tercolok (ODP belakangan menimpa).
    let mut plugged: HashMap<i64, (Value, Value, Value, Value)> = HashMap::new();
    for odp in &nodes.odp.list {
        for p in nodes.ports_of(odp).filter(|p| truthy(&p["onu_id"])) {
            plugged.insert(
                int(p, "onu_id"),
                (
                    odp["name"].clone(),
                    p["port_number"].clone(),
                    p["customer_name"].clone(),
                    p["customer_phone"].clone(),
                ),
            );
        }
    }

    let mut markers = node_markers(&nodes, &olts, &splices);
    let onus = Table::load(conn, "onus")?;
    for o in onus.list.iter().filter(|o| placed(o)) {
        let id = int(o, "id");
        let (odp_name, odp_port, customer, phone) = plugged
            .get(&id)
            .cloned()
            .unwrap_or_else(|| (json!(""), json!(0), json!(""), json!("")));
        let onu_id_str = format!(
            "{}/{}/{}:{}",
            shown(&o["frame"]),
            shown(&o["slot"]),
            shown(&o["port"]),
            shown(&o["onu_id"])
        );
        let name = [&o["name"], &o["serial_number"]]
            .into_iter()
            .find(|v| truthy(v))
            .cloned()
            .unwrap_or_else(|| json!(format!("ONU {onu_id_str}")));
        let technician = if truthy(&o["technician_id"]) {
            technicians
                .get(&int(o, "technician_id"))
                .cloned()
                .unwrap_or_else(|| json!(""))
        } else {
            json!("")
        };
        let mut marker = json!({"type": "onu", "id": id, "name": name, "lat": o["latitude"],
            "lng": o["longitude"], "status": o["status"], "serial": o["serial_number"],
            "olt_id": o["olt_id"],
            "olt_name": olts.get(&int(o, "olt_id")).cloned().unwrap_or_else(|| json!("")),
            "onu_id_str": onu_id_str, "rx_power": o["rx_power"], "tx_power": o["tx_power"],
            "onu_rx_power": o["onu_rx_power"], "description": or_empty(&o["description"]),
            "distance": o["distance"], "pppoe": or_empty(&o["pppoe"]),
            "actual_type": or_empty(&o["actual_type"]), "technician": technician,
            "odp_name": odp_name, "odp_port": odp_port, "customer_name": customer,
            "customer_phone": phone, "map_locked": truthy(&o["map_locked"])});
        if let Some(map) = marker.as_object_mut() {
            map.extend(link_fields(&states, id));
        }
        markers.push(marker);
    }

    let mut lines = node_lines(&nodes);
    // ODP → ONU, atau JC → ONU bila kabel drop lewat JC.
    for odp in &nodes.odp.list {
        if !(truthy(&odp["latitude"]) && (truthy(&odp["odc_id"]) || truthy(&odp["jc_id"]))) {
            continue;
        }
        for port in nodes.ports_of(odp) {
            let Some(onu) = onus.get(&port["onu_id"]).filter(|o| truthy(&o["latitude"])) else {
                continue;
            };
            let to = (&onu["latitude"], &onu["longitude"]);
            let via_jc = (port["feed_source"] == "jc" && truthy(&port["jc_id"]))
                .then(|| nodes.position("jc", &port["jc_id"]))
                .flatten();
            let mut drop = match &via_jc {
                Some(jc) => line(
                    (&jc.0, &jc.1),
                    to,
                    ("jc", "onu"),
                    (&port["jc_id"], &onu["id"]),
                    json!(format!("Core {}", shown(&port["jc_core_number"]))),
                ),
                None => line(
                    (&odp["latitude"], &odp["longitude"]),
                    to,
                    ("odp", "onu"),
                    (&odp["id"], &onu["id"]),
                    json!(format!("Port {}", shown(&port["port_number"]))),
                ),
            };
            drop.extend(link_fields(&states, int(onu, "id")));
            lines.push(drop);
        }
    }
    Ok(json!({"success": true, "markers": markers, "lines": lines}))
}
