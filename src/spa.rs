//! Berkas frontend (`/` dan `/<path>`), sama dengan `serve_spa_root`/`serve_spa`.
//! Yang tidak lazim (bersyarat, sebagian, berkas hilang, folder) → `None` (Python).

use axum::{
    body::Body,
    http::{header, HeaderMap, HeaderValue, Method, Response},
};
use percent_encoding::percent_decode_str;
use std::path::{Path, PathBuf};

const NO_STORE: &str = "no-cache, no-store, must-revalidate";
/// Rute Flask lain yang mendahului penangkap-semua, atau bukan milik SPA.
const RESERVED: [&str; 10] = [
    "api",
    "auth",
    "static",
    "metrics",
    "ws",
    "socket.io",
    "logout",
    "branding",
    "favicon.ico",
    "manifest.webmanifest",
];

struct Found {
    file: PathBuf,
    name: String,
    fresh: bool,
}

fn kind(name: &str) -> Option<&'static str> {
    Some(match name.rsplit_once('.')?.1 {
        "html" => "text/html; charset=utf-8",
        "js" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json",
        "svg" => "image/svg+xml; charset=utf-8",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        _ => return None,
    })
}

fn find(dist: &Path, path: &str) -> Option<Found> {
    let path = percent_decode_str(path.strip_prefix('/')?)
        .decode_utf8()
        .ok()?;
    let index = || Found {
        file: dist.join("index.html"),
        name: "index.html".into(),
        fresh: true,
    };
    if path.is_empty() {
        return Some(index());
    }
    let parts: Vec<&str> = path.split('/').collect();
    let unsafe_part = |p: &&str| {
        p.is_empty() || p.starts_with('.') || p.contains(['\\', '\0']) || p.contains(':')
    };
    if parts.iter().any(unsafe_part) || RESERVED.contains(&parts[0]) {
        return None;
    }
    let file = dist.join(&*path);
    let name = (*parts.last()?).to_string();
    match std::fs::metadata(&file) {
        Ok(meta) if meta.is_file() => {
            let fresh = path.ends_with(".html")
                || ["sw.js", "registerSW.js", "sw-reload.js"].contains(&path.as_ref())
                || path.starts_with("workbox-");
            Some(Found { file, name, fresh })
        }
        // Tautan dalam SPA (tanpa ekstensi) mendapat index.html.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && !name.contains('.') => Some(index()),
        _ => None,
    }
}

pub fn handle(
    dist: &Path,
    method: &Method,
    path: &str,
    request: &HeaderMap,
) -> Option<Response<Body>> {
    let special = ["range", "if-none-match", "if-modified-since", "upgrade"];
    if method != Method::GET || special.iter().any(|h| request.contains_key(*h)) {
        return None;
    }
    let found = find(dist, path)?;
    let content_type = kind(&found.name)?;
    let modified = std::fs::metadata(&found.file).ok()?.modified().ok()?;
    let body = std::fs::read(&found.file).ok()?;
    let length = body.len();
    let mut res = crate::web::page(request, Body::from(body));
    let headers = res.headers_mut();
    let mut set = |name: header::HeaderName, value: &str| {
        HeaderValue::from_str(value)
            .ok()
            .map(|v| headers.insert(name, v))
    };
    set(header::CONTENT_TYPE, content_type);
    set(header::CONTENT_LENGTH, &length.to_string());
    set(header::LAST_MODIFIED, &httpdate::fmt_http_date(modified));
    set(
        header::CONTENT_DISPOSITION,
        &format!("inline; filename={}", found.name),
    );
    if found.fresh {
        set(header::CACHE_CONTROL, NO_STORE);
        set(header::PRAGMA, "no-cache");
        set(header::EXPIRES, "0");
    } else {
        set(header::CACHE_CONTROL, "no-cache");
    }
    Some(res)
}
