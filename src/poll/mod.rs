//! Pemantau latar belakang versi Rust. Bawaannya MATI: selama NMS Python
//! masih menjalankan pemantau yang sama, menyalakannya berarti bekerja dobel.
//! Nyalakan dengan NMS_RUST_POLLERS=downdetector di backend/.env.

mod anomaly;
mod dd;
pub(crate) mod net;
pub(crate) mod pppoe;
mod probe;
pub(crate) mod routeros;
mod rx;

use crate::{config::Config, db};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn down_detector(cfg: &Config) {
    let Some(path) = cfg.sqlite.clone() else {
        eprintln!("downdetector: hanya untuk SQLite");
        return;
    };
    std::thread::sleep(Duration::from_secs(25));
    let mut pruned: Option<Instant> = None;
    loop {
        let settings = db::open(&path).and_then(|conn| {
            Ok((
                dd::setting(&conn, "dd_enabled", 1, 0, 1)? == 1,
                dd::setting(&conn, "dd_interval", 30, 10, 300)?,
            ))
        });
        let mut interval = 30;
        match settings {
            Ok((enabled, seconds)) => {
                interval = seconds;
                if enabled {
                    if let Err(e) = dd::cycle(&path, cfg) {
                        eprintln!("downdetector: siklus gagal: {e}");
                    }
                }
            }
            Err(e) => eprintln!("downdetector: {e}"),
        }
        if pruned.is_none_or(|t| t.elapsed() > Duration::from_secs(3600)) {
            pruned = Some(Instant::now());
            if let Err(e) = dd::prune(&path) {
                eprintln!("downdetector: pembersihan gagal: {e}");
            }
        }
        std::thread::sleep(Duration::from_secs(interval.unsigned_abs()));
    }
}

fn rx_history(cfg: &Config) {
    let Some(path) = cfg.sqlite.clone() else {
        eprintln!("rxhistory: hanya untuk SQLite");
        return;
    };
    std::thread::sleep(Duration::from_secs(25));
    loop {
        if let Err(e) = rx::maintain(&path) {
            eprintln!("rxhistory: gagal: {e}");
        }
        std::thread::sleep(Duration::from_secs(3600));
    }
}

fn rx_anomaly(cfg: &Config) {
    let Some(path) = cfg.sqlite.clone() else {
        eprintln!("rxanomaly: hanya untuk SQLite");
        return;
    };
    std::thread::sleep(Duration::from_secs(25));
    loop {
        if let Err(e) = anomaly::detect(&path) {
            eprintln!("rxanomaly: gagal: {e}");
        }
        std::thread::sleep(Duration::from_secs(15 * 60));
    }
}

fn link_state(cfg: &Config) {
    let Some(path) = cfg.sqlite.clone() else {
        eprintln!("pppoe: hanya untuk SQLite");
        return;
    };
    std::thread::sleep(Duration::from_secs(25));
    let mut state = pppoe::State::default();
    let mut pruned: Option<Instant> = None;
    loop {
        let interval = db::open(&path)
            .and_then(|conn| dd::setting(&conn, "link_check_interval", 45, 15, 600))
            .unwrap_or(45);
        if let Err(e) = pppoe::cycle(&path, cfg, &mut state) {
            eprintln!("pppoe: siklus gagal: {e}");
        }
        if pruned.is_none_or(|t| t.elapsed() > Duration::from_secs(3600)) {
            pruned = Some(Instant::now());
            if let Err(e) = pppoe::prune(&path) {
                eprintln!("pppoe: pembersihan gagal: {e}");
            }
        }
        std::thread::sleep(Duration::from_secs(interval.unsigned_abs()));
    }
}

/// Jalankan pemantau yang diminta lewat NMS_RUST_POLLERS.
pub fn start(cfg: &Arc<Config>, names: &str) {
    for name in names.split(',').map(str::trim).filter(|n| !n.is_empty()) {
        let run: fn(&Config) = match name {
            "downdetector" => down_detector,
            "rxhistory" => rx_history,
            "pppoe" => link_state,
            "rxanomaly" => rx_anomaly,
            _ => {
                eprintln!("NMS_RUST_POLLERS: '{name}' tidak dikenal");
                continue;
            }
        };
        let cfg = cfg.clone();
        std::thread::spawn(move || run(&cfg));
        println!("pemantau Rust aktif: {name}");
    }
}

/// Satu perapian riwayat redaman lalu keluar (untuk uji).
pub fn rx_once(cfg: &Config) -> Result<(usize, usize), String> {
    let path = cfg.sqlite.clone().ok_or("hanya untuk SQLite")?;
    rx::maintain(&path).map_err(|e| e.to_string())
}

/// Satu deteksi anomali lalu keluar (untuk uji).
pub fn anomaly_once(cfg: &Config) -> Result<(usize, usize), String> {
    let path = cfg.sqlite.clone().ok_or("hanya untuk SQLite")?;
    anomaly::detect(&path).map_err(|e| e.to_string())
}

/// Satu siklus PPPoE lalu keluar (untuk uji).
pub fn pppoe_once(cfg: &Config) -> Result<(usize, usize), String> {
    let path = cfg.sqlite.clone().ok_or("hanya untuk SQLite")?;
    pppoe::cycle(&path, cfg, &mut pppoe::State::default()).map_err(|e| e.to_string())
}

/// Satu putaran Down Detector lalu keluar (untuk uji).
pub fn once(cfg: &Config) -> Result<(usize, usize), String> {
    let path = cfg.sqlite.clone().ok_or("hanya untuk SQLite")?;
    dd::cycle(&path, cfg).map_err(|e| e.to_string())
}
