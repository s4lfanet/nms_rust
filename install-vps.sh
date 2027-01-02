#!/bin/bash
# Salfanet NMS dengan backend Rust — installer untuk VPS Ubuntu 22.04/24.04 (x86_64).
#
#   bash install-vps.sh [domain]   pasang / perbarui
#   bash install-vps.sh --uninstall   hapus seluruh NMS beserta database
#   bash install-vps.sh --python   sementara lewati Rust (Nginx langsung ke Python)
#   bash install-vps.sh --rust     pakai Rust lagi
#
# Rute yang belum dipindah ke Rust masih dijalankan NMS Python, jadi NMS lengkap
# dipasang dari s4lfanet/nms-ztec320 lalu Rust ditaruh di depannya:
#   Nginx :80 → Rust 127.0.0.1:5080 → Python :5000   (/ws/ tetap langsung ke Python)
set -euo pipefail

APP_DIR=/opt/salfanet-nms
APP_USER=salfanet
SERVICE=salfanet-nms-rust
BIN=/usr/local/bin/salfanet-nms-rust
SITE=/etc/nginx/sites-available/salfanet-nms
PYTHON_INSTALLER=https://raw.githubusercontent.com/s4lfanet/nms-ztec320/main/install-vps.sh
PYTHON_UNINSTALLER=https://raw.githubusercontent.com/s4lfanet/nms-ztec320/main/uninstall-vps.sh
RELEASE=${NMS_RUST_RELEASE:-https://github.com/s4lfanet/nms_rust/releases/latest/download}
ASSET=salfanet-nms-linux-x86_64

die() { echo "[ERROR] $*" >&2; exit 1; }

# Arahkan Nginx ke port 5080 (Rust) atau 5000 (Python); batalkan bila konfigurasi ditolak.
point_nginx() {
    [ -f "$SITE" ] || die "$SITE tidak ada — jalankan installer penuh dulu."
    cp "$SITE" "$SITE.bak"
    sed -i -E "s#proxy_pass http://127\.0\.0\.1:(5000|5080);#proxy_pass http://127.0.0.1:$1;#" "$SITE"
    if ! { nginx -t >/dev/null 2>&1 && systemctl reload nginx; }; then
        mv "$SITE.bak" "$SITE"
        die "Konfigurasi Nginx ditolak, dikembalikan seperti semula."
    fi
    rm -f "$SITE.bak"
    grep -q "proxy_pass http://127.0.0.1:$1;" "$SITE" || die "Baris proxy_pass tidak ditemukan di $SITE."
}

# Tunggu sampai jawaban benar-benar dari Rust (Python menjawab 200 untuk alamat apa pun).
wait_for() {
    for _ in $(seq 1 30); do
        curl -fsS "$1" 2>/dev/null | grep -q '"engine":"rust"' && return 0
        sleep 1
    done
    return 1
}

[ "$(id -u)" -eq 0 ] || die "Jalankan sebagai root: sudo bash install-vps.sh"

case "${1:-}" in
    --python) point_nginx 5000; echo "Nginx sekarang langsung ke Python."; exit 0 ;;
    --rust)
        wait_for http://127.0.0.1:5080/api/rust/status || die "Layanan $SERVICE belum jalan."
        point_nginx 5080; echo "Nginx sekarang lewat Rust."; exit 0 ;;
    --uninstall)
        echo "Ini menghapus SELURUH NMS (Rust dan Python) termasuk database di $APP_DIR."
        read -r -p "Ketik 'yes' untuk melanjutkan: " answer || answer=
        [ "$answer" = yes ] || { echo "Dibatalkan."; exit 0; }
        # Unduh dulu: bila gagal, belum ada yang dihapus.
        script=$(curl -fsSL "$PYTHON_UNINSTALLER") || die "Uninstaller Python tidak bisa diunduh."
        systemctl disable --now "$SERVICE" 2>/dev/null || true
        rm -f "/etc/systemd/system/$SERVICE.service" "$BIN"
        systemctl daemon-reload
        bash -c "$script" <<<yes
        exit 0 ;;
    -*) die "Pilihan tidak dikenal: $1" ;;
esac

[ "$(uname -m)" = x86_64 ] || die "Baru tersedia untuk x86_64."

TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
apt-get -o DPkg::Lock::Timeout=300 update -qq
DEBIAN_FRONTEND=noninteractive apt-get -o DPkg::Lock::Timeout=300 install -y -qq curl ca-certificates cron >/dev/null

# Unduh binary Rust lebih dulu supaya gagal cepat bila rilis tidak tersedia.
echo "== Mengunduh backend Rust"
curl -fsSL "$RELEASE/$ASSET" -o "$TMP/$ASSET" || die "Binary Rust tidak bisa diunduh dari $RELEASE."
curl -fsSL "$RELEASE/$ASSET.sha256" -o "$TMP/$ASSET.sha256" || die "Checksum tidak bisa diunduh."
(cd "$TMP" && sha256sum -c --quiet "$ASSET.sha256") || die "Checksum binary tidak cocok."

echo "== Memasang NMS (Python + tampilan web)"
curl -fsSL "$PYTHON_INSTALLER" -o "$TMP/python-installer.sh"
bash "$TMP/python-installer.sh" ${1:+"$1"}

echo "== Memasang backend Rust di depan Python"
install -m 0755 "$TMP/$ASSET" "$BIN"
cat > /etc/systemd/system/$SERVICE.service <<EOF
[Unit]
Description=Salfanet NMS - backend Rust
After=network.target salfanet-nms.service

[Service]
User=$APP_USER
Group=$APP_USER
Environment=NMS_DATA_DIR=$APP_DIR/backend
ExecStart=$BIN
Restart=always
RestartSec=3
# Tanpa NoNewPrivileges/ProtectSystem: keduanya memblokir sudo ke helper rute
# (salfanet-route), sama seperti unit Python.
ProtectHome=true
# /tmp dipakai bersama Python untuk kunci sync per OLT.
PrivateTmp=false

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable $SERVICE >/dev/null 2>&1
systemctl restart $SERVICE
wait_for http://127.0.0.1:5080/api/rust/status \
    || die "Backend Rust tidak menyala. NMS tetap jalan lewat Python. Cek: journalctl -u $SERVICE -n 50"
point_nginx 5080
wait_for http://127.0.0.1/api/rust/status || { point_nginx 5000; die "Lewat Nginx gagal, dikembalikan ke Python."; }

echo
echo "Selesai. Backend Rust aktif: $(curl -fsS http://127.0.0.1/api/rust/status)"
echo "  Alamat : http://$(hostname -I | awk '{print $1}')   (login awal admin / admin123, segera ganti)"
echo "  Cek    : http://ALAMAT/api/rust/status"
echo "  Log    : journalctl -u $SERVICE -f"
echo "  Mundur : bash install-vps.sh --python"
