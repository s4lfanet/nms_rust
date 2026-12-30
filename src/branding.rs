//! Favicon dari logo yang diunggah (ikon sudah dibuat Python) dan GET /logout.
//! Ikon belum ada → `None` (Python membuatnya atau memakai bawaan frontend).

use crate::{config::Config, web};
use axum::{
    body::Body,
    http::{header, Response, StatusCode},
};

fn icon_name(path: &str) -> Option<(&'static str, &'static str)> {
    match path {
        "/branding/favicon.png" => Some(("favicon-32.png", "image/png")),
        "/favicon.ico" | "/branding/favicon.ico" => {
            Some(("favicon.ico", "image/vnd.microsoft.icon"))
        }
        "/branding/apple-touch-icon.png" => Some(("apple-touch-icon.png", "image/png")),
        _ => None,
    }
}

pub fn icon(cfg: &Config, path: &str) -> Option<Response<Body>> {
    let (file, kind) = icon_name(path)?;
    let dir = cfg.assets.join("uploads").join("pwa");
    dir.join("icon-192.png").is_file().then_some(())?;
    let data = std::fs::read(dir.join(file)).ok()?;
    Response::builder()
        .header(header::CONTENT_TYPE, kind)
        .header(header::CACHE_CONTROL, "no-cache")
        .header("x-nms-engine", "rust")
        .body(Body::from(data))
        .ok()
}

/// logout_user() lalu pindah ke halaman login.
pub fn logout(cfg: &Config) -> Option<Response<Body>> {
    Response::builder()
        .status(StatusCode::FOUND)
        .header(header::LOCATION, "/login")
        .header(header::SET_COOKIE, web::delete_session(cfg))
        .header("x-nms-engine", "rust")
        .body(Body::empty())
        .ok()
}
