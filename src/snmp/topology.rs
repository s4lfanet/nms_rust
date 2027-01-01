//! Peta topologi (`snmp_topology.build`, `components`, `annotate`).

use super::tables::{int, iso, links, normal, rounded, word};
use crate::olt::rows;
use rusqlite::{Connection, Result as Sql};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

type Row = Map<String, Value>;

fn node_id(node: &Value) -> &str {
    node["id"].as_str().unwrap_or_default()
}

fn ends(edge: &Value) -> (&str, &str) {
    (
        edge["source"].as_str().unwrap_or_default(),
        edge["target"].as_str().unwrap_or_default(),
    )
}

/// `_util`: pemakaian port dalam persen.
fn util(port: Option<&&Row>) -> Value {
    let Some(port) = port else {
        return Value::Null;
    };
    let speed = port["speed_mbps"].as_f64().unwrap_or(0.0);
    if speed == 0.0 {
        return Value::Null;
    }
    let bps = |k: &str| port[k].as_f64().unwrap_or(0.0);
    json!(rounded(
        bps("in_bps").max(bps("out_bps")) / (speed * 1e6) * 100.0,
        1
    ))
}

fn field(port: Option<&&Row>, key: &str, missing: &str) -> Value {
    port.map_or_else(|| json!(missing), |p| p[key].clone())
}

struct Link {
    ends: [(String, String); 2],
    body: Row,
}

pub fn build(conn: &Connection, device: Option<i64>, now: &str) -> Sql<Value> {
    let devices = rows(
        conn,
        "SELECT id, name, host, status, enabled, vendor, hardware, sys_name, parent_id
         FROM snmp_devices",
        [],
    )?;
    let known: HashSet<i64> = devices.iter().map(|d| int(d, "id")).collect();
    let stored = rows(
        conn,
        "SELECT id, device_id, name, alias, speed_mbps, in_bps, out_bps, oper_status
         FROM snmp_ports WHERE deleted = 0",
        [],
    )?;
    let ports: HashMap<i64, &Row> = stored.iter().map(|p| (int(p, "id"), p)).collect();
    let find = |value: &Value| value.as_i64().and_then(|i| ports.get(&i));

    let mut nodes: Vec<Value> = devices
        .iter()
        .map(|d| {
            let status = if int(d, "enabled") != 0 {
                d["status"].clone()
            } else {
                json!("disabled")
            };
            json!({"id": format!("d{}", int(d, "id")), "device_id": d["id"], "name": d["name"],
                "host": d["host"], "status": status, "vendor": word(d, "vendor"),
                "hardware": word(d, "hardware"), "external": false})
        })
        .collect();
    let mut seen: HashSet<String> = nodes.iter().map(|n| node_id(n).into()).collect();
    let mut edges: Vec<Link> = Vec::new();
    let neighbors = rows(
        conn,
        "SELECT device_id, protocol, local_if_index, port_id, remote_name, remote_chassis,
                remote_port, remote_port_descr, remote_platform, remote_ip, remote_device_id,
                remote_port_id, last_seen FROM snmp_neighbors",
        [],
    )?;
    for n in &neighbors {
        if !known.contains(&int(n, "device_id")) {
            continue;
        }
        let a = format!("d{}", int(n, "device_id"));
        let remote = int(n, "remote_device_id");
        let b = if remote != 0 && known.contains(&remote) {
            format!("d{remote}")
        } else {
            let chassis = word(n, "remote_chassis");
            let name = normal(word(n, "remote_name"));
            let ext = [chassis, name.as_str(), word(n, "remote_ip")]
                .into_iter()
                .find(|s| !s.is_empty())
                .unwrap_or_default()
                .to_string();
            let id = format!("x:{ext}");
            if seen.insert(id.clone()) {
                let shown = [word(n, "remote_name"), word(n, "remote_ip"), chassis]
                    .into_iter()
                    .find(|s| !s.is_empty())
                    .unwrap_or_default();
                nodes.push(json!({"id": id, "device_id": null, "name": shown,
                    "host": n["remote_ip"], "status": "external", "vendor": "",
                    "hardware": n["remote_platform"], "external": true}));
            }
            id
        };
        let (lp, rp) = (find(&n["port_id"]), find(&n["remote_port_id"]));
        let side_a = json!({"port_id": n["port_id"], "port": field(lp, "name", ""),
            "alias": field(lp, "alias", "")});
        let far = rp.map_or_else(
            || {
                let named = !word(n, "remote_port").is_empty();
                n[if named {
                    "remote_port"
                } else {
                    "remote_port_descr"
                }]
                .clone()
            },
            |p| p["name"].clone(),
        );
        let side_b = json!({"port_id": n["remote_port_id"], "port": far,
            "alias": field(rp, "alias", "")});
        // Kunci tak berarah: pasangan node + pasangan port (bila diketahui).
        let label = |port: &Value, fallback: String| match port.as_i64() {
            Some(p) if p != 0 => p.to_string(),
            _ => format!("?{fallback}"),
        };
        let index = n["local_if_index"]
            .as_i64()
            .map_or_else(|| "None".to_string(), |i| i.to_string());
        let mut key = [
            (a.clone(), label(&n["port_id"], index)),
            (
                b.clone(),
                label(&n["remote_port_id"], normal(word(n, "remote_port"))),
            ),
        ];
        key.sort();
        let mut existing = None;
        if n["remote_port_id"].is_null() && remote != 0 {
            existing = edges.iter().position(|l| {
                let s = l.body["source"].as_str().unwrap_or_default();
                let t = l.body["target"].as_str().unwrap_or_default();
                ((s == a && t == b) || (s == b && t == a))
                    && (l.body["source_port"]["port_id"] == n["port_id"]
                        || l.body["target_port"]["port_id"] == n["port_id"])
            });
        }
        let existing = existing.or_else(|| edges.iter().position(|l| l.ends == key));
        if let Some(at) = existing {
            let mut set: BTreeSet<String> = edges[at].body["protocols"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(String::from))
                        .collect()
                })
                .unwrap_or_default();
            set.insert(word(n, "protocol").into());
            edges[at].body.insert("protocols".into(), json!(set));
            continue;
        }
        let id = format!("{}:{}|{}:{}", key[0].0, key[0].1, key[1].0, key[1].1);
        let oper = lp
            .or(rp)
            .map_or_else(|| json!(""), |p| p["oper_status"].clone());
        let body = json!({
            "id": id, "source": a, "target": b, "source_port": side_a, "target_port": side_b,
            "protocols": [n["protocol"]],
            "speed_mbps": lp.or(rp).map_or(Value::Null, |p| p["speed_mbps"].clone()),
            "util_pct": util(lp.or(rp)),
            "in_bps": lp.map_or(Value::Null, |p| p["in_bps"].clone()),
            "out_bps": lp.map_or(Value::Null, |p| p["out_bps"].clone()),
            "oper_status": oper, "last_seen": iso(&n["last_seen"]),
        });
        if let Value::Object(body) = body {
            edges.push(Link { ends: key, body });
        }
    }

    // OLT: node + garis ke port perangkat SNMP tempat OLT terhubung.
    let olts = rows(
        conn,
        "SELECT id, name, ip_address AS ip, is_online, vendor, model, online_onu, total_onu
         FROM olts",
        [],
    )?;
    let mut olt_keys = HashSet::new();
    for link in links(conn, &olts)? {
        let Some(did) = link.device.as_i64().filter(|d| known.contains(d)) else {
            continue;
        };
        let Some(o) = olts.iter().find(|o| int(o, "id") == link.olt) else {
            continue;
        };
        let nid = format!("o{}", link.olt);
        let online = int(o, "is_online") != 0;
        if seen.insert(nid.clone()) {
            nodes.push(
                json!({"id": nid, "device_id": null, "olt_id": o["id"], "kind": "olt",
                "name": o["name"], "host": o["ip"],
                "status": if online { "up" } else { "down" },
                "vendor": word(o, "vendor").to_uppercase(),
                "hardware": format!("{} · ONU {}/{}", word(o, "model"), int(o, "online_onu"),
                    int(o, "total_onu")),
                "external": false}),
            );
        }
        let pid = link.port.as_i64().filter(|p| *p != 0);
        if !olt_keys.insert((did, pid, link.olt)) {
            continue;
        }
        let lp = find(&link.port);
        let oper = if online {
            field(lp, "oper_status", "")
        } else {
            json!("down")
        };
        let protocol = if link.source == "manual" {
            "olt"
        } else {
            link.source
        };
        let body = json!({
            "id": format!("olt:{did}:{}:{}", pid.unwrap_or(0), link.olt),
            "source": format!("d{did}"), "target": nid,
            "source_port": {"port_id": link.port, "port": field(lp, "name", ""),
                "alias": field(lp, "alias", "")},
            "target_port": {"port_id": null, "port": o["name"], "alias": ""},
            "protocols": [protocol],
            "speed_mbps": lp.map_or(Value::Null, |p| p["speed_mbps"].clone()),
            "util_pct": util(lp),
            "in_bps": lp.map_or(Value::Null, |p| p["in_bps"].clone()),
            "out_bps": lp.map_or(Value::Null, |p| p["out_bps"].clone()),
            "oper_status": oper, "last_seen": null, "olt_link_id": link.id,
        });
        if let Value::Object(body) = body {
            edges.push(Link {
                ends: Default::default(),
                body,
            });
        }
    }
    let mut list: Vec<Value> = edges.into_iter().map(|l| Value::Object(l.body)).collect();

    // Pemeliharaan, sensor kustom, dan dependensi induk-anak.
    let windows = rows(
        conn,
        "SELECT device_id FROM snmp_maintenance WHERE start_time <= ?1 AND end_time >= ?1",
        [now],
    )?;
    let everyone = windows.iter().any(|w| w["device_id"].is_null());
    let held: BTreeSet<i64> = windows
        .iter()
        .filter_map(|w| w["device_id"].as_i64())
        .collect();
    let mut rules: BTreeMap<i64, (u64, u64)> = BTreeMap::new();
    for r in rows(
        conn,
        "SELECT device_id, status FROM snmp_sensor_rules WHERE enabled = 1",
        [],
    )? {
        let count = rules.entry(int(&r, "device_id")).or_default();
        match word(&r, "status") {
            "warning" => count.0 += 1,
            "down" => count.1 += 1,
            _ => {}
        }
    }
    for node in &mut nodes {
        let did = node["device_id"].as_i64();
        let found = did.and_then(|i| devices.iter().find(|d| int(d, "id") == i));
        let (warn, down) = did.and_then(|i| rules.get(&i).copied()).unwrap_or_default();
        node["parent_id"] = found.map_or(Value::Null, |d| d["parent_id"].clone());
        node["in_maintenance"] =
            json!(found.is_some_and(|d| everyone || held.contains(&int(d, "id"))));
        node["rules_warn"] = json!(warn);
        node["rules_down"] = json!(down);
    }
    let mut deps: Vec<Value> = devices
        .iter()
        .filter(|d| {
            let parent = int(d, "parent_id");
            parent != 0 && known.contains(&parent)
        })
        .map(|d| {
            let (id, parent) = (int(d, "id"), int(d, "parent_id"));
            json!({"id": format!("dep{id}"), "source": format!("d{parent}"),
                "target": format!("d{id}")})
        })
        .collect();

    // Jalur yang saling terhubung.
    let mut adjacent: HashMap<String, Vec<String>> = nodes
        .iter()
        .map(|n| (node_id(n).into(), Vec::new()))
        .collect();
    for edge in list.iter().chain(&deps) {
        let (s, t) = ends(edge);
        if adjacent.contains_key(s) && adjacent.contains_key(t) {
            let (s, t) = (s.to_string(), t.to_string());
            adjacent.entry(s.clone()).or_default().push(t.clone());
            adjacent.entry(t).or_default().push(s);
        }
    }
    let mut visited: HashSet<String> = HashSet::new();
    let mut parts: Vec<HashSet<String>> = Vec::new();
    for n in &nodes {
        if visited.contains(node_id(n)) {
            continue;
        }
        let (mut part, mut stack) = (HashSet::new(), vec![node_id(n).to_string()]);
        while let Some(x) = stack.pop() {
            if part.insert(x.clone()) {
                stack.extend(adjacent.get(&x).into_iter().flatten().cloned());
            }
        }
        visited.extend(part.iter().cloned());
        parts.push(part);
    }
    parts.sort_by_key(|p| std::cmp::Reverse(p.len()));

    let mut degree: HashMap<&str, usize> = HashMap::new();
    for edge in list.iter().chain(&deps) {
        let (s, t) = ends(edge);
        *degree.entry(s).or_default() += 1;
        *degree.entry(t).or_default() += 1;
    }
    let mut groups = Vec::new();
    for part in parts.iter().filter(|p| p.len() >= 2) {
        let registered: Vec<&Value> = nodes
            .iter()
            .filter(|n| part.contains(node_id(n)) && int_of(n, "device_id") != 0)
            .collect();
        let rank = |n: &&Value| {
            (
                degree.get(node_id(n)).copied().unwrap_or(0),
                n["name"].as_str().unwrap_or_default().to_lowercase(),
            )
        };
        // Python `max` mengambil yang pertama bila seri.
        let Some(head) = registered.iter().rev().max_by_key(|n| rank(n)) else {
            continue;
        };
        let mut ids: Vec<i64> = registered.iter().map(|n| int_of(n, "device_id")).collect();
        ids.sort_unstable();
        groups.push(json!({"device_id": head["device_id"], "name": head["name"],
            "nodes": part.len(), "device_ids": ids}));
    }

    if let Some(did) = device.filter(|d| *d != 0) {
        let wanted = format!("d{did}");
        let keep = parts
            .iter()
            .find(|p| p.contains(&wanted))
            .cloned()
            .unwrap_or_else(|| HashSet::from([wanted]));
        nodes.retain(|n| keep.contains(node_id(n)));
        let inside = |e: &Value| {
            let (s, t) = ends(e);
            keep.contains(s) && keep.contains(t)
        };
        list.retain(inside);
        deps.retain(inside);
    }
    Ok(json!({"success": true, "nodes": nodes, "links": list, "deps": deps, "groups": groups}))
}

fn int_of(node: &Value, key: &str) -> i64 {
    node[key].as_i64().unwrap_or(0)
}
