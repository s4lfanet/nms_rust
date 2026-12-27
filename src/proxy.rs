//! Meneruskan rute yang belum dipindah ke NMS Python, apa adanya.

use axum::{
    body::Body,
    http::{header, HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode, Uri},
};
use hyper_util::{
    client::legacy::{connect::HttpConnector, Client},
    rt::TokioExecutor,
};
use std::net::IpAddr;

pub type HttpClient = Client<HttpConnector, Body>;

pub fn client() -> HttpClient {
    Client::builder(TokioExecutor::new()).build_http()
}

const HOP_BY_HOP: [&str; 8] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let listed: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|n| n.trim().parse().ok())
        .collect();
    for name in listed {
        headers.remove(name);
    }
    for name in HOP_BY_HOP {
        headers.remove(name);
    }
}

/// Python melihat koneksi dari loopback (proses ini), jadi header proxy hanya
/// boleh lewat bila pengirimnya juga proxy lokal (Nginx/cloudflared). Dari LAN
/// atau internet, header itu dibuang dan diganti alamat TCP asli.
pub fn client_headers(headers: &mut HeaderMap, peer: IpAddr) {
    let peer = peer.to_canonical();
    if peer.is_loopback() {
        return;
    }
    for name in [
        "cf-connecting-ip",
        "cf-ipcountry",
        "forwarded",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-forwarded-prefix",
        "x-real-ip",
    ] {
        headers.remove(name);
    }
    if let Ok(v) = HeaderValue::from_str(&peer.to_string()) {
        headers.insert("x-forwarded-for", v);
    }
}

pub async fn forward(
    client: &HttpClient,
    backend: &str,
    peer: IpAddr,
    mut req: Request<Body>,
) -> Response<Body> {
    strip_hop_by_hop(req.headers_mut());
    client_headers(req.headers_mut(), peer);
    let path = req.uri().path_and_query().map_or("/", |p| p.as_str());
    match Uri::builder()
        .scheme("http")
        .authority(backend)
        .path_and_query(path)
        .build()
    {
        Ok(uri) => *req.uri_mut() = uri,
        Err(_) => return unavailable(),
    }
    match client.request(req).await {
        Ok(res) => {
            let (mut parts, body) = res.into_parts();
            strip_hop_by_hop(&mut parts.headers);
            Response::from_parts(parts, Body::new(body))
        }
        Err(e) => {
            eprintln!("NMS Python tidak terjangkau: {e}");
            unavailable()
        }
    }
}

pub fn bad_request() -> Response<Body> {
    let mut res = Response::new(Body::empty());
    *res.status_mut() = StatusCode::BAD_REQUEST;
    res
}

fn unavailable() -> Response<Body> {
    let mut res = Response::new(Body::from(
        r#"{"success":false,"message":"NMS backend tidak terjangkau"}"#,
    ));
    *res.status_mut() = StatusCode::BAD_GATEWAY;
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers() -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("cf-connecting-ip", HeaderValue::from_static("8.8.8.8"));
        h.insert("x-forwarded-for", HeaderValue::from_static("1.2.3.4"));
        h
    }

    #[test]
    fn proxy_headers_only_trusted_from_loopback() {
        let mut local = headers();
        client_headers(&mut local, "127.0.0.1".parse().unwrap());
        assert_eq!(local["cf-connecting-ip"], "8.8.8.8");
        assert_eq!(local["x-forwarded-for"], "1.2.3.4");

        let mut lan = headers();
        client_headers(&mut lan, "::ffff:192.168.1.9".parse().unwrap());
        assert!(!lan.contains_key("cf-connecting-ip"));
        assert_eq!(lan["x-forwarded-for"], "192.168.1.9");
    }
}
