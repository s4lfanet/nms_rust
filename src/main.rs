//! Salfanet NMS dalam Rust, dipindah bertahap. Rute yang belum ada di sini
//! diteruskan ke NMS Python.

mod acs;
mod acs_action;
mod acs_apply;
mod acs_config;
mod acs_devices;
mod acs_map;
mod acs_onu_apply;
mod acs_remote;
mod actions;
mod admin;
mod alerts;
mod api;
mod auth;
mod branding;
mod chassis;
mod cloudflare;
mod config;
mod db;
mod dd;
mod diagnosis;
mod download;
mod extras;
mod field;
mod files;
mod flow;
mod ftth;
mod ftth_import;
mod ftth_write;
mod genieacs;
mod insight;
mod limit;
mod live_detail;
mod logo;
mod misc;
mod monitor;
mod mt_security;
mod notify_test;
mod olt;
mod olt_admin;
mod olt_cmd;
mod olt_copy;
mod olt_list;
mod olt_port;
mod olt_prof;
mod olt_system;
mod olt_test;
mod olt_type;
mod olt_uplink;
mod omci_section;
mod omci_wan;
mod onu_action;
mod onu_cli;
mod onu_config;
mod onu_live;
mod onu_migrate;
mod onu_replace;
mod onu_scan;
mod onu_signal;
mod onu_status;
mod onu_view;
mod onus;
mod pages;
mod password;
mod poll;
mod pre_register;
mod proxy;
mod public;
mod rack;
mod reads;
mod report_pdf;
mod reports;
mod router_ops;
mod session;
mod settings_read;
mod settings_write;
mod snmp;
mod snmp_get;
mod snmp_live;
mod snmp_pdf;
mod snmp_read;
mod snmp_report;
mod snmp_settings;
mod spa;
mod sync;
mod syslog;
mod system_update;
mod telnet;
mod trace;
mod traffic;
mod uploads;
mod vps_routes;
mod wa;
mod web;
mod writes;
mod zte_multi;
mod zte_nokia;

use axum::{
    body::{to_bytes, Body},
    extract::{ConnectInfo, Request, State},
    http::{header, Method, StatusCode},
    response::Response,
    Router,
};
use std::{net::SocketAddr, sync::Arc};

pub struct App {
    cfg: Arc<config::Config>,
    client: proxy::HttpClient,
    limiter: limit::Limiter,
}

/// Rute yang membaca body permintaan.
enum Target {
    Admin(admin::Route),
    Write(writes::Write),
}

async fn handle(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    mut req: Request,
) -> Response {
    // Header proxy dibersihkan sebelum rute mana pun membacanya.
    proxy::client_headers(req.headers_mut(), peer.ip());
    // Flask mencocokkan jalur setelah percent-decoding; ikuti, supaya
    // "/api/auth/%6Cogin" tidak lolos ke Python dengan hitungan login terpisah.
    let path = percent_encoding::percent_decode_str(req.uri().path())
        .decode_utf8_lossy()
        .into_owned();
    let ip = peer.ip();
    match (req.method(), path.as_str()) {
        // Untuk memeriksa dari installer/browser bahwa permintaan lewat Rust.
        (&Method::GET, "/api/rust/status") => {
            let body = serde_json::json!({"engine": "rust", "version": env!("CARGO_PKG_VERSION")});
            return web::json(StatusCode::OK, &body, req.headers(), None);
        }
        (&Method::GET, "/logout") => {
            if let Some(res) = branding::logout(&app.cfg) {
                return res;
            }
        }
        (&Method::GET, "/api/auth/me") => {
            if let Some(res) = auth::me(&app, req.headers()).await {
                return res;
            }
        }
        (&Method::POST, "/api/auth/logout") => {
            if let Some(res) = auth::logout(&app, req.headers(), ip).await {
                return res;
            }
        }
        (&Method::POST, "/api/auth/login") if auth::native_login(&app) => {
            return auth::login(&app, req, ip).await;
        }
        _ => {}
    }
    if req.method() == Method::GET {
        if let Some(res) = branding::icon(&app.cfg, &path) {
            return res;
        }
    }
    if req.method() == Method::GET {
        if let Some(wanted) = public::route(&path) {
            let cfg = Arc::clone(&app.cfg);
            if let Some(res) = public::handle(cfg, wanted, req.headers().clone()).await {
                return res;
            }
        }
    }
    if let Some(wanted) = download::route(req.method(), &path, req.uri().query()) {
        if let Some(res) = download::handle(&app, wanted, req.headers(), ip).await {
            return res;
        }
    }
    if req.method() == Method::GET {
        if let Some(wanted) = traffic::route(&path, req.uri().query()) {
            if let Some(res) = traffic::handle(&app.cfg, wanted, req.headers()).await {
                return res;
            }
        }
        if let Some(call) = api::route(&path, req.uri().query()) {
            if let Some(res) = api::handle(&app, call, req.headers(), ip).await {
                return res;
            }
        }
        if let Some(page) = pages::page(&path, req.uri().query()) {
            if let Some(res) = pages::handle(&app, page, req.headers()).await {
                return res;
            }
        }
    }
    if let Some(action) = actions::action(req.method(), &path, req.uri().query()) {
        if let Some(res) = actions::handle(&app, action, req.headers(), ip).await {
            return res;
        }
    }
    if let Some(upload) = uploads::route(req.method(), &path) {
        let length = req
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        if length.is_some_and(|n| n <= uploads::MAX_UPLOAD) {
            let (parts, body) = req.into_parts();
            let Ok(bytes) = to_bytes(body, uploads::MAX_UPLOAD as usize).await else {
                return proxy::bad_request();
            };
            if let Some(res) = uploads::handle(&app, upload, &parts.headers, &bytes, ip).await {
                return res;
            }
            req = Request::from_parts(parts, Body::from(bytes));
        }
    }
    let target = admin::route(req.method(), &path)
        .map(Target::Admin)
        .or_else(|| writes::route(req.method(), &path).map(Target::Write));
    if let Some(target) = target {
        // Body dibaca dulu; bila Rust tidak menjawab, body yang sama diteruskan.
        let length = req
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        let readable = match length {
            Some(n) => n <= admin::MAX_BODY,
            None => matches!(*req.method(), Method::GET | Method::DELETE),
        };
        if readable {
            let (parts, body) = req.into_parts();
            let Ok(bytes) = to_bytes(body, admin::MAX_BODY as usize).await else {
                return proxy::bad_request();
            };
            let (method, headers) = (&parts.method, &parts.headers);
            let native = match target {
                Target::Admin(route) => {
                    admin::handle(&app, route, method, headers, &bytes, ip).await
                }
                Target::Write(write) => {
                    writes::handle(&app, write, method, headers, &bytes, ip).await
                }
            };
            if let Some(res) = native {
                return res;
            }
            req = Request::from_parts(parts, Body::from(bytes));
        }
    }
    if let Some(res) = spa::handle(&app.cfg.dist, req.method(), req.uri().path(), req.headers()) {
        return res;
    }
    proxy::forward(&app.client, &app.cfg.backend, ip, req).await
}

#[tokio::main]
async fn main() {
    let cfg = match config::Config::load() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };
    // Uji sync baca saja: `--uji-sync` (daftar OLT) atau `--uji-sync <id>`.
    let args: Vec<String> = std::env::args().collect();
    if let Some(at) = args.iter().position(|a| a == "--uji-sync") {
        let id = match args.get(at + 1).map(|v| v.parse::<i64>()) {
            None => None,
            Some(Ok(id)) => Some(id),
            Some(Err(_)) => {
                eprintln!("pemakaian: --uji-sync <id OLT>");
                std::process::exit(2);
            }
        };
        match sync::probe::run(&cfg, id) {
            Ok(text) => print!("{text}"),
            Err(e) => {
                eprintln!("uji sync gagal: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    // Satu putaran pemantau lalu keluar, untuk memeriksa hasil di server.
    if std::env::args().any(|a| a == "--dd-cycle") {
        match poll::once(&cfg) {
            Ok((web, dns)) => println!("down detector: {web} cek HTTPS, {dns} query DNS"),
            Err(e) => {
                eprintln!("down detector gagal: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    if std::env::args().any(|a| a == "--rx-maint") {
        match poll::rx_once(&cfg) {
            Ok((hours, pruned)) => {
                println!("riwayat redaman: {hours} jam dirangkum, {pruned} dihapus")
            }
            Err(e) => {
                eprintln!("riwayat redaman gagal: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    if std::env::args().any(|a| a == "--pppoe-cycle") {
        match poll::pppoe_once(&cfg) {
            Ok((ok, all)) => println!("pppoe: {ok} dari {all} MikroTik terbaca"),
            Err(e) => {
                eprintln!("pppoe gagal: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    if std::env::args().any(|a| a == "--rx-anomaly") {
        match poll::anomaly_once(&cfg) {
            Ok((opened, resolved)) => {
                println!("anomali redaman: {opened} dibuka, {resolved} ditutup")
            }
            Err(e) => {
                eprintln!("anomali redaman gagal: {e}");
                std::process::exit(1);
            }
        }
        return;
    }
    let listener = match tokio::net::TcpListener::bind(cfg.listen).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("Tidak bisa membuka {}: {e}", cfg.listen);
            std::process::exit(1);
        }
    };
    println!(
        "salfanet-nms {} di {} → Python {}",
        env!("CARGO_PKG_VERSION"),
        cfg.listen,
        cfg.backend
    );
    let cfg = Arc::new(cfg);
    poll::start(&cfg, &cfg.pollers);
    let app = Arc::new(App {
        cfg,
        client: proxy::client(),
        limiter: limit::Limiter::default(),
    });
    let router = Router::new().fallback(handle).with_state(app);
    let service = router.into_make_service_with_connect_info::<SocketAddr>();
    if let Err(e) = axum::serve(listener, service)
        .with_graceful_shutdown(shutdown())
        .await
    {
        eprintln!("Server berhenti: {e}");
        std::process::exit(1);
    }
}

async fn shutdown() {
    use tokio::signal::unix::{signal, SignalKind};
    match signal(SignalKind::terminate()) {
        Ok(mut term) => tokio::select! {
            _ = term.recv() => {}
            _ = tokio::signal::ctrl_c() => {}
        },
        Err(_) => {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}
