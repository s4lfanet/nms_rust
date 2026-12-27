//! Salfanet NMS dalam Rust, dipindah bertahap. Rute yang belum ada di sini
//! diteruskan ke NMS Python.

mod auth;
mod config;
mod proxy;
mod session;

use axum::{
    extract::{ConnectInfo, Request, State},
    http::Method,
    response::Response,
    Router,
};
use std::{net::SocketAddr, sync::Arc};

struct App {
    cfg: config::Config,
    client: proxy::HttpClient,
}

async fn handle(
    State(app): State<Arc<App>>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    mut req: Request,
) -> Response {
    // Header proxy dibersihkan sebelum rute mana pun membacanya.
    proxy::client_headers(req.headers_mut(), peer.ip());
    if req.method() == Method::GET && req.uri().path() == "/api/auth/me" {
        if let Some(res) = auth::me(&app.cfg, req.headers()).await {
            return res;
        }
    }
    proxy::forward(&app.client, &app.cfg.backend, peer.ip(), req).await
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
    let app = Arc::new(App {
        cfg,
        client: proxy::client(),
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
