//! Pemantau latar belakang versi Rust. Bawaannya MATI: selama NMS Python
//! masih menjalankan pemantau yang sama, menyalakannya berarti bekerja dobel.
//! Nyalakan dengan NMS_RUST_POLLERS=downdetector di backend/.env.

mod dd;
mod net;
mod probe;
mod routeros;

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

/// Jalankan pemantau yang diminta lewat NMS_RUST_POLLERS.
pub fn start(cfg: &Arc<Config>, names: &str) {
    for name in names.split(',').map(str::trim).filter(|n| !n.is_empty()) {
        if name == "downdetector" {
            let cfg = cfg.clone();
            std::thread::spawn(move || down_detector(&cfg));
            println!("pemantau Rust aktif: downdetector");
        } else {
            eprintln!("NMS_RUST_POLLERS: '{name}' tidak dikenal");
        }
    }
}

/// Satu putaran Down Detector lalu keluar (untuk uji).
pub fn once(cfg: &Config) -> Result<(usize, usize), String> {
    let path = cfg.sqlite.clone().ok_or("hanya untuk SQLite")?;
    dd::cycle(&path, cfg).map_err(|e| e.to_string())
}
