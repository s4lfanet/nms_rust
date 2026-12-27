# Aturan migrasi

- Repo `s4lfanet/nms-ztec320` hanya dibaca untuk migrasi ini.
- Satu kelompok rute per PR. Baca kode Python dulu, tiru persis, tambahkan kasus di `tools/compat.py`.
- Ragu (sesi, database, galat) → teruskan ke Python, jangan menebak.
- Semua jalur Python termasuk hook (`before_request`/`after_request`) harus ikut ditiru di rute Rust,
  terutama CSRF, wajib ganti password, izin, dan log aktivitas untuk rute yang mengubah data.
- Jangan menulis rahasia ke repo (repo publik). Rahasia uji dibuat saat runtime.
- Repo ini: setelah CI hijau, PR langsung di-squash merge (izin pemilik, 28 Des 2026), lalu lanjut tahap berikutnya.
