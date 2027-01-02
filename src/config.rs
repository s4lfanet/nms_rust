//! Konfigurasi: variabel lingkungan dan `.env` milik NMS (aturan sama dengan config.py).

use std::{collections::HashMap, net::SocketAddr, path::PathBuf};

pub struct Config {
    /// Pemantau yang diambil alih dari Python (NMS_RUST_POLLERS, env atau .env).
    /// NMS_DATA_DIR (tempat instance/backups).
    pub data: PathBuf,
    pub sync_log: PathBuf,
    /// Folder `static` Flask (logo). Di server NMS sama dengan data_dir/static.
    pub assets: PathBuf,
    pub pollers: String,
    /// Rute Telnet OLT dilayani Rust (NMS_RUST_TELNET=1). Bawaan: Python.
    pub telnet: bool,
    /// Route sync OLT dilayani Rust (NMS_RUST_SYNC=1). Bawaan: Python.
    pub sync: bool,
    /// Untuk mengirim perubahan ke WebSocket Python (ws_bridge.py).
    pub internal_key: Option<String>,
    pub ws: String,
    pub listen: SocketAddr,
    /// host:port NMS Python yang melayani rute yang belum dipindah.
    pub backend: String,
    pub secret_key: Option<String>,
    /// CREDENTIAL_ENCRYPTION_KEY; kosong = kredensial dienkripsi dengan SECRET_KEY.
    pub credential_key: Option<String>,
    /// None = bukan SQLite (PostgreSQL), semua rute diteruskan ke Python.
    pub sqlite: Option<PathBuf>,
    /// Folder `instance` Flask (foto OLT). Di server NMS sama dengan data_dir/instance.
    pub instance: PathBuf,
    pub cookie_secure: bool,
    /// BACKUP_REMOTE_SCP_TARGET diisi: unggahan backup tetap dikerjakan Python.
    pub backup_remote: bool,
    /// (ACS_INTERNAL_URL, ACS_INTERNAL_TOKEN) bila token diisi lewat environment.
    pub acs_env: Option<(String, String)>,
    /// Hasil build frontend (NMS_FRONTEND_DIST). Di server NMS: data_dir/../frontend/dist.
    pub dist: PathBuf,
    pub cookie_samesite: String,
    /// Dengan Redis, hitungan percobaan login dipegang Python.
    pub redis: bool,
    /// Untuk kunci sync yang sama dengan Python.
    pub redis_url: Option<String>,
}

pub fn parse_env_file(text: &str) -> HashMap<String, String> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| {
            let v = v.trim().trim_matches('"').trim_matches('\'');
            (k.trim().to_string(), v.to_string())
        })
        .collect()
}

impl Config {
    pub fn load() -> Result<Self, String> {
        let data_dir = PathBuf::from(std::env::var("NMS_DATA_DIR").map_err(|_| {
            "NMS_DATA_DIR wajib diisi (folder backend NMS, tempat .env dan instance/)".to_string()
        })?);
        Self::from_dir(&data_dir)
    }

    pub fn from_dir(data_dir: &std::path::Path) -> Result<Self, String> {
        let data_dir = data_dir.to_path_buf();
        let file = std::fs::read_to_string(data_dir.join(".env"))
            .map(|t| parse_env_file(&t))
            .unwrap_or_default();
        let get = |k: &str| {
            std::env::var(k)
                .ok()
                .or_else(|| file.get(k).cloned())
                .filter(|v| !v.is_empty())
        };
        let listen = get("NMS_RUST_LISTEN").unwrap_or_else(|| "127.0.0.1:5080".into());
        Ok(Config {
            dist: get("NMS_FRONTEND_DIST").map_or_else(
                || data_dir.parent().unwrap_or(&data_dir).join("frontend/dist"),
                PathBuf::from,
            ),
            backup_remote: get("BACKUP_REMOTE_SCP_TARGET").is_some_and(|v| !v.trim().is_empty()),
            acs_env: get("ACS_INTERNAL_TOKEN")
                .map(|t| t.trim().to_string())
                .filter(|t| !t.is_empty())
                .map(|t| (get("ACS_INTERNAL_URL").unwrap_or_default(), t)),
            assets: get("NMS_STATIC_DIR").map_or_else(|| data_dir.join("static"), PathBuf::from),
            sync_log: get("SYNC_LOG_PATH")
                .map_or_else(|| "/var/log/salfanet-sync.log".into(), PathBuf::from),
            data: data_dir.clone(),
            pollers: get("NMS_RUST_POLLERS").unwrap_or_default(),
            telnet: get("NMS_RUST_TELNET").is_some_and(|v| v == "1"),
            sync: get("NMS_RUST_SYNC").is_some_and(|v| v == "1"),
            internal_key: get("INTERNAL_API_KEY"),
            ws: get("NMS_WS_BACKEND").unwrap_or_else(|| {
                let port: u16 = get("NMS_WS_PORT")
                    .and_then(|p| p.parse().ok())
                    .unwrap_or(8765);
                format!("127.0.0.1:{port}")
            }),
            listen: listen
                .parse()
                .map_err(|e| format!("NMS_RUST_LISTEN {listen}: {e}"))?,
            backend: get("NMS_PYTHON_BACKEND").unwrap_or_else(|| "127.0.0.1:5000".into()),
            secret_key: get("SECRET_KEY"),
            credential_key: get("CREDENTIAL_ENCRYPTION_KEY"),
            instance: get("NMS_INSTANCE_DIR")
                .map_or_else(|| data_dir.join("instance"), PathBuf::from),
            sqlite: get("DATABASE_URL")
                .is_none()
                .then(|| data_dir.join("instance").join("nms.db")),
            cookie_secure: get("SESSION_COOKIE_SECURE").is_none_or(|v| v == "1"),
            redis: get("REDIS_URL").is_some(),
            redis_url: get("REDIS_URL").filter(|u| !u.is_empty()),
            cookie_samesite: get("SESSION_COOKIE_SAMESITE").unwrap_or_else(|| "Lax".into()),
        })
    }
}
