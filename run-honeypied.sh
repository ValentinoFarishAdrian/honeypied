#!/bin/bash
# run-honeypied.sh — Jalankan honeypied-run.yaml dengan env yang benar
# Menggabungkan T-Pot .env + honeypied.env sebelum docker compose up

set -e
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_FILE="$SCRIPT_DIR/honeypied-run.yaml"
ENV_TPOT="$SCRIPT_DIR/.env"
ENV_HONEYPIED="$SCRIPT_DIR/honeypied.env"
MERGED_ENV="/tmp/honeypied-merged.env"

# Validasi
if [ ! -f "$COMPOSE_FILE" ]; then
    echo "[!] honeypied-run.yaml tidak ditemukan di $SCRIPT_DIR"
    echo "    Jalankan hdbscan-cluster.py terlebih dahulu."
    exit 1
fi

if [ ! -f "$ENV_TPOT" ]; then
    echo "[!] T-Pot .env tidak ditemukan di $ENV_TPOT"
    exit 1
fi

if [ ! -f "$ENV_HONEYPIED" ]; then
    echo "[!] honeypied.env tidak ditemukan di $ENV_HONEYPIED"
    exit 1
fi

# Gabungkan kedua env file (hapus komentar dan baris kosong)
grep -v '^\s*#' "$ENV_TPOT" | grep '=' > "$MERGED_ENV"
grep -v '^\s*#' "$ENV_HONEYPIED" | grep '=' >> "$MERGED_ENV"

echo "[*] Env files digabungkan:"
echo "    TPOT_DATA_PATH=$(grep TPOT_DATA_PATH $MERGED_ENV | cut -d= -f2)"
echo "    HONEYPIED_HPOT_INTERFACE=$(grep HONEYPIED_HPOT_INTERFACE $MERGED_ENV | cut -d= -f2)"
echo "    HONEYPIED_HPOT_SUBNET=$(grep HONEYPIED_HPOT_SUBNET $MERGED_ENV | cut -d= -f2)"
echo ""

# Jalankan docker compose dengan env yang sudah digabung
docker compose \
    --project-directory "$SCRIPT_DIR" \
    --env-file "$MERGED_ENV" \
    -f "$COMPOSE_FILE" \
    up -d --pull never

rm -f "$MERGED_ENV"
echo "[*] honeypied stack berjalan."
