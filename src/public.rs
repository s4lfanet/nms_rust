//! Rute tanpa login (routes_public.py): manifest PWA dan healthcheck.

use crate::{
    config::Config,
    db,
    notify_test::{exchange, Request, Sent},
    web,
};
use axum::{
    body::Body,
    http::{header, HeaderMap, Response, StatusCode},
};
use serde_json::{json, Value};

const DEFAULT_MANIFEST: &str = r##"{"name":"","short_name":"","description":"Salfanet NMS — FTTH Network Management System","start_url":"/","display":"standalone","background_color":"#0A0C14","theme_color":"#0A0C14","scope":"/","orientation":"any","id":"/","categories":["utilities","productivity"],"icons":[{"src":"/pwa/icon-192.png","sizes":"192x192","type":"image/png","purpose":"any"},{"src":"/pwa/icon-512.png","sizes":"512x512","type":"image/png","purpose":"any"},{"src":"/pwa/maskable-192.png","sizes":"192x192","type":"image/png","purpose":"maskable"},{"src":"/pwa/maskable-512.png","sizes":"512x512","type":"image/png","purpose":"maskable"}]}"##;

fn config_value(conn: &rusqlite::Connection, key: &str) -> Option<String> {
    use rusqlite::OptionalExtension;
    conn.query_row(
        "SELECT value FROM system_config WHERE \"key\" = ?1",
        [key],
        |r| r.get::<_, Option<String>>(0),
    )
    .optional()
    .ok()?
    .flatten()
}

fn manifest_body(cfg: &Config, name: &str, logo: Option<&str>, icons: bool) -> Value {
    let mut manifest: Value = std::fs::read_to_string(cfg.dist.join("manifest.webmanifest"))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .filter(Value::is_object)
        .unwrap_or_else(|| serde_json::from_str(DEFAULT_MANIFEST).unwrap_or_default());
    manifest["name"] = json!(format!("{name} — FTTH Network Management"));
    manifest["short_name"] = json!(name.chars().take(30).collect::<String>());
    if icons {
        let version = logo
            .and_then(|url| url.split_once("v="))
            .map_or("0", |(_, v)| v.split('&').next().unwrap_or(""));
        let icon = |file: &str, size: u32, purpose: &str| {
            json!({"src": format!("/static/uploads/pwa/{file}-{size}.png?v={version}"),
                   "sizes": format!("{size}x{size}"), "type": "image/png", "purpose": purpose})
        };
        manifest["icons"] = json!([
            icon("icon", 192, "any"),
            icon("icon", 512, "any"),
            icon("maskable", 192, "maskable"),
            icon("maskable", 512, "maskable"),
        ]);
    }
    manifest
}

fn manifest(cfg: &Config) -> Option<Response<Body>> {
    let conn = db::open(cfg.sqlite.as_ref()?).ok()?;
    let uploads = cfg.assets.join("uploads");
    let icons = uploads.join("pwa").join("icon-192.png").is_file();
    // Logo ada tetapi ikonnya belum dibuat: Python yang membuatnya.
    let logo_file = std::fs::read_dir(&uploads).ok().is_some_and(|files| {
        files
            .flatten()
            .any(|f| f.file_name().to_string_lossy().starts_with("company-logo."))
    });
    if logo_file && !icons {
        return None;
    }
    let name = config_value(&conn, "nms_name").unwrap_or_else(|| "Salfanet NMS".into());
    let logo = config_value(&conn, "nms_logo_url");
    let body = manifest_body(cfg, &name, logo.as_deref(), icons);
    Response::builder()
        .header(header::CONTENT_TYPE, "application/manifest+json")
        .header(header::CACHE_CONTROL, "no-cache, no-store, must-revalidate")
        .header("x-nms-engine", "rust")
        .body(Body::from(body.to_string()))
        .ok()
}

/// `self_check.liveness`: database dan server WebSocket Python.
fn health(cfg: &Config, headers: &HeaderMap) -> Option<Response<Body>> {
    let database = db::open(cfg.sqlite.as_ref()?)
        .and_then(|c| c.query_row("SELECT count(*) FROM system_config", [], |_| Ok(())))
        .is_ok();
    let request = Request {
        method: "GET",
        url: format!("http://{}/health", cfg.ws),
        headers: Vec::new(),
        body: Vec::new(),
    };
    let websocket = matches!(
        exchange(&request, &mut None),
        Sent::Done(200, _, body)
            if serde_json::from_str::<Value>(&body).is_ok_and(|b| b["status"] == "ok")
    );
    let ok = database && websocket;
    let body = json!({
        "status": if ok { "ok" } else { "degraded" },
        "database": database,
        "websocket": websocket,
    });
    let status = if ok {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    let mut response = web::json(status, &body, headers, None);
    response
        .headers_mut()
        .insert("x-nms-engine", header::HeaderValue::from_static("rust"));
    Some(response)
}

#[derive(Clone, Copy)]
pub enum Public {
    Manifest,
    Health,
}

pub fn route(path: &str) -> Option<Public> {
    match path {
        "/manifest.webmanifest" => Some(Public::Manifest),
        "/api/public/health" => Some(Public::Health),
        _ => None,
    }
}

pub async fn handle(
    cfg: std::sync::Arc<Config>,
    wanted: Public,
    headers: HeaderMap,
) -> Option<Response<Body>> {
    tokio::task::spawn_blocking(move || match wanted {
        Public::Manifest => manifest(&cfg),
        Public::Health => health(&cfg, &headers),
    })
    .await
    .ok()?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manifest_memakai_nama_dan_ikon_logo() {
        let cfg = Config::from_dir(&std::env::temp_dir().join("tidak-ada")).unwrap();
        let plain = manifest_body(&cfg, "ISP Uji", None, false);
        assert_eq!(plain["name"], "ISP Uji — FTTH Network Management");
        assert_eq!(plain["icons"][0]["src"], "/pwa/icon-192.png");
        let branded = manifest_body(&cfg, "ISP Uji", Some("/static/x.png?v=12&a=1"), true);
        assert_eq!(
            branded["icons"][3]["src"],
            "/static/uploads/pwa/maskable-512.png?v=12"
        );
    }
}
