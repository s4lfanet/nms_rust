//! Batas percobaan login (helpers.py, mode memori): 5 kegagalan dalam 300 detik.

use std::{collections::HashMap, sync::Mutex, time::Instant};

const MAX_ATTEMPTS: usize = 5;
const WINDOW: f64 = 300.0;
const LOCK: f64 = 900.0;

#[derive(Default)]
pub struct Limiter(Mutex<HashMap<String, Vec<Instant>>>);

impl Limiter {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Vec<Instant>>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Err(detik tunggu) bila diblokir.
    pub fn check(&self, ip: &str, now: Instant) -> Result<(), u64> {
        let mut map = self.lock();
        let recent: Vec<f64> = map
            .get(ip)
            .into_iter()
            .flatten()
            .map(|t| now.saturating_duration_since(*t).as_secs_f64())
            .filter(|age| *age < WINDOW)
            .collect();
        if recent.len() >= MAX_ATTEMPTS {
            let oldest = recent.iter().copied().fold(0.0, f64::max);
            let retry = (LOCK - oldest) as u64;
            if retry > 0 {
                return Err(retry);
            }
            map.remove(ip);
        }
        Ok(())
    }

    pub fn fail(&self, ip: &str, now: Instant) {
        let mut map = self.lock();
        // Buang IP yang sudah lewat jendela supaya peta tidak terus membesar.
        map.retain(|_, v| {
            v.retain(|t| now.saturating_duration_since(*t).as_secs_f64() < WINDOW);
            !v.is_empty()
        });
        map.entry(ip.to_string()).or_default().push(now);
    }

    pub fn clear(&self, ip: &str) {
        self.lock().remove(ip);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn blocks_after_five_failures_until_window_passes() {
        let l = Limiter::default();
        let start = Instant::now();
        for _ in 0..5 {
            assert!(l.check("a", start).is_ok());
            l.fail("a", start);
        }
        assert_eq!(l.check("a", start + Duration::from_secs(10)), Err(890));
        assert!(l.check("b", start).is_ok());
        assert!(l.check("a", start + Duration::from_secs(301)).is_ok());
    }
}
