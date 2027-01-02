# Salfanet NMS (Rust)

Penulisan ulang [Salfanet NMS](https://github.com/s4lfanet/nms-ztec320) ke Rust, bertahap.
**Belum untuk dipakai di server produksi.** Repo NMS lama tetap jalur utama.

## Cara kerja selama migrasi

    Nginx → salfanet-nms (Rust) → NMS Python

Rute yang sudah dipindah dijawab Rust. Sisanya diteruskan apa adanya ke Python.
Keduanya memakai database dan cookie sesi yang sama.

Status per rute: [docs/ROUTES.md](docs/ROUTES.md). Sudah dipindah: login, logout,
`/api/auth/me`, user, role, hak akses, dan profil (unggah logo masih di Python),
dashboard, denyut jaringan, daftar teknisi, dan daftar Semua ONU beserta unduhan CSV-nya,
detail OLT, daftar dan pohon FTTH, statistik FTTH, lonceng notifikasi,
uptime, insiden, wilayah teknisi,
detail ONU dan riwayat redaman,
perangkat SNMP,
pengaturan sistem, verifikasi log, MikroTik (baca), backup OLT, data peta,
buat/ubah node FTTH, port ODP, splice, port PON, status core, budget redaman, kunci peta,
integrasi ACS bagian database (tugas, fault, tag, pin, riwayat mapping, pengaturan),
Down Detector dan DNS Monitor (tanpa probe),
FTTH impact/trace/kualitas data, log aktivitas, konfigurasi bot, pengaturan AI,
kunci push, nomor ONU berikutnya, simpan ambang server, info IP, konfigurasi bot, pengaturan AI, label & kredensial CR modem, REST API v1, token API, branding publik, VLAN/wireless/grafik mini SNMP,
pencarian, riwayat alert, port OTB/PON, status sync, opsi ZTP, budget redaman,
simpan kustomisasi, pengaturan sistem dan ZTP, jalur fiber, catatan insiden, langganan push,
simpan/ubah/hapus wilayah teknisi, template, profil TR069, aturan alert dan jadwal pemeliharaan,
aksi notifikasi (baca, tangani, hapus), hapus jadwal pemeliharaan,
riwayat trafik, template, TR069, pengaturan ZTP, ringkasan gangguan,
riwayat/aturan alert, dan jadwal pemeliharaan
(semuanya hanya membaca database).
Terbaru: peta, cadangan JSON/CSV, foto (daftar dan hapus) FTTH, koordinat ONU dari ODP, tautan Google Maps,
pencarian MAC/IP dan hapus perangkat SNMP, laporan CSV (PDF masih di Python), jadwal backup OLT dan database. Yang menghubungi OLT langsung tetap di Python. Hanya untuk SQLite (dengan PostgreSQL semua rute diteruskan).

Catatan login: hitungan percobaan gagal dipegang Rust di memori, jadi ikut kosong bila
server Rust di-restart. Bila `REDIS_URL` diisi, login tetap ditangani Python.

## Menjalankan untuk uji

    cargo build --release
    NMS_DATA_DIR=/opt/salfanet-nms/backend ./target/release/salfanet-nms

| Variabel | Bawaan | Arti |
|---|---|---|
| `NMS_DATA_DIR` | wajib | folder berisi `.env` dan `instance/nms.db` |
| `NMS_INSTANCE_DIR` | `NMS_DATA_DIR/instance` | folder `instance` Flask (foto OLT) |
| `NMS_RUST_LISTEN` | `127.0.0.1:5080` | alamat server Rust |
| `NMS_PYTHON_BACKEND` | `127.0.0.1:5000` | alamat NMS Python |
| `NMS_RUST_POLLERS` | kosong (mati) | pemantau latar belakang versi Rust: `downdetector`, `rxhistory`, `pppoe`, `rxanomaly` |
| `NMS_RUST_TELNET` | kosong (mati) | `1` = Telnet ZTE (profil port PON dan uplink (termasuk VLAN trunk dan IP), tipe ONU, SLA, kipas, daftar tipe ONU/VLAN/port PON, reboot/enable/disable ONU, ubah nama ONU, TCONT/Traffic/WAN IP, VLAN, simpan konfigurasi, backup ke database, tambah/hapus community SNMP dan user CLI, Get Status, running-config dan riwayat ONU, log, user CLI, community SNMP) dilayani Rust; gagal tersambung → Python; hapus ONU; pindai ONU belum terdaftar; detail ONU live, refresh status, dan resync config |
| `NMS_RUST_SYNC` | kosong (mati) | `1` = tombol Sync dan Sync All ZTE C320 (SNMP dan/atau Telnet) dikerjakan Rust; C300, SSH, dan vendor lain tetap Python. Belum diuji ke OLT asli |

## Pemantau latar belakang

Semua pemantau bawaannya dijalankan Python. Down Detector + DNS Monitor bisa dipindah ke Rust:
isi `NMS_RUST_POLLERS=downdetector` di `backend/.env`, lalu
`systemctl restart salfanet-nms salfanet-nms-rust`. Perlu NMS Python yang sudah punya sakelarnya
([nms-ztec320 #302](https://github.com/s4lfanet/nms-ztec320/pull/302)); tanpa itu pengecekan dan
riwayatnya dobel. Jangan diisi bila layanan Rust tidak berjalan, karena pemantauan berhenti.

Perapian riwayat redaman (`rxhistory`) dipindah dengan cara yang sama (pisahkan dengan koma);
perlu NMS Python yang sudah punya sakelarnya. Sekali jalan: `salfanet-nms --rx-maint`.

Pemantau PPPoE MikroTik (`pppoe`) juga begitu: sesi aktif, kesehatan router, ping, dan update peta
dijalankan Rust, sedangkan log keamanan router tetap dibaca Python. Ping dari server memakai
`/usr/bin/ping`. Sekali jalan: `salfanet-nms --pppoe-cycle`.

Deteksi anomali redaman (`rxanomaly`) sama caranya; alertnya tetap dikirim Python.
Sekali jalan: `salfanet-nms --rx-anomaly`.

Untuk mencoba satu putaran saja (menulis hasil ke database):

    NMS_DATA_DIR=/opt/salfanet-nms/backend ./salfanet-nms --dd-cycle

## Uji

    cargo test
    tools/compat.py ../nms-ztec320 target/release/salfanet-nms   # banding dengan Python
    tools/routes.py ../nms-ztec320                               # perbarui docs/ROUTES.md

## Pasang di VPS (uji coba)

Ubuntu 22.04/24.04 x86_64 yang masih kosong. Memasang NMS lengkap (Python + web dari
`nms-ztec320`) dengan backend Rust di depannya.

```bash
curl -fsSL https://raw.githubusercontent.com/s4lfanet/nms_rust/main/install-vps.sh -o install-vps.sh
sudo bash install-vps.sh
```

- Cek: buka `http://ALAMAT/api/rust/status` → `"engine":"rust"`.
- Login masih dijalankan Python (installer memakai Redis).
- Mundur ke Python: `sudo bash install-vps.sh --python`; kembali: `--rust`.
- Memperbarui: unduh ulang installer lalu jalankan lagi.
- Jangan pakai halaman System Update: ia mengembalikan Nginx ke Python. Bila sudah
  terlanjur, jalankan `sudo bash install-vps.sh --rust`.
- Menghapus semuanya (termasuk database): `sudo bash install-vps.sh --uninstall`.

## Uji sync OLT (baca saja)

Membaca OLT ZTE C320 lewat SNMP memakai kode Rust, lalu membandingkannya dengan database. Tidak menulis apa pun; community tidak dicetak. Beban ke OLT setara satu light sync.

```bash
cd /tmp
sudo -u salfanet NMS_DATA_DIR=/opt/salfanet-nms/backend salfanet-nms-rust --uji-sync        # daftar OLT
sudo -u salfanet NMS_DATA_DIR=/opt/salfanet-nms/backend salfanet-nms-rust --uji-sync 1      # uji OLT id 1
```

Jalankan sebagai user aplikasi (`salfanet`), bukan root.
