#!/bin/bash
# stop-honeypied.sh — Matikan seluruh honeypied stack secara bersih
# Gunakan script ini selalu untuk stop, agar resource (network, volume) dibersihkan.
#
# Usage:
#   sudo bash stop-honeypied.sh          — stop dan hapus container + network
#   sudo bash stop-honeypied.sh --purge  — stop + hapus volume data honeypot juga

set -e
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
COMPOSE_FILE="$SCRIPT_DIR/honeypied-run.yaml"
ENV_TPOT="$SCRIPT_DIR/.env"
ENV_HONEYPIED="$SCRIPT_DIR/honeypied.env"
MERGED_ENV="/tmp/honeypied-merged-stop.env"
PURGE=false

# Parse arguments
for arg in "$@"; do
    case $arg in
        --purge) PURGE=true ;;
        *) echo "[!] Unknown argument: $arg"; exit 1 ;;
    esac
done

echo "============================================================"
echo "  stop-honeypied.sh — Honeypied Stack Shutdown"
if [ "$PURGE" = true ]; then
    echo "  MODE: PURGE (container + network + volumes)"
else
    echo "  MODE: STOP (container + network, volumes preserved)"
fi
echo "============================================================"
echo ""

# Validasi
if [ ! -f "$COMPOSE_FILE" ]; then
    echo "[!] honeypied-run.yaml tidak ditemukan di $SCRIPT_DIR"
    echo "    Stack mungkin sudah berhenti atau belum pernah dijalankan."
    exit 0
fi

if [ ! -f "$ENV_TPOT" ]; then
    echo "[!] .env tidak ditemukan. Mencoba stop tanpa env file..."
    docker compose -f "$COMPOSE_FILE" down --remove-orphans
    exit 0
fi

# Gabungkan env files
grep -v '^\s*#' "$ENV_TPOT" | grep '=' > "$MERGED_ENV" 2>/dev/null || true
if [ -f "$ENV_HONEYPIED" ]; then
    grep -v '^\s*#' "$ENV_HONEYPIED" | grep '=' >> "$MERGED_ENV" 2>/dev/null || true
fi

echo "[*] Menghentikan container honeypied..."
echo ""

# Pilih mode stop
if [ "$PURGE" = true ]; then
    # --volumes menghapus anonymous volumes; named volumes (data mount) aman
    docker compose \
        --project-directory "$SCRIPT_DIR" \
        --env-file "$MERGED_ENV" \
        -f "$COMPOSE_FILE" \
        down --remove-orphans --volumes
else
    docker compose \
        --project-directory "$SCRIPT_DIR" \
        --env-file "$MERGED_ENV" \
        -f "$COMPOSE_FILE" \
        down --remove-orphans
fi

rm -f "$MERGED_ENV"

echo ""
echo "[*] Membersihkan network yang tidak terpakai..."
docker network prune -f 2>/dev/null || true

echo ""
# Verifikasi
REMAINING=$(docker ps --filter "name=nginx_host" --filter "name=cowrie_host" \
    --filter "name=snare_host" --filter "name=tanner_host" \
    --filter "name=qhoneypots_host" --filter "name=ddospot_host" \
    --format "{{.Names}}" 2>/dev/null | wc -l)

if [ "$REMAINING" -eq 0 ]; then
    echo "[✓] Semua honeypied container berhasil dihentikan."
else
    echo "[!] Masih ada $REMAINING container honeypied yang berjalan:"
    docker ps --filter "name=_host" --format "  {{.Names}} ({{.Status}})"
fi

if [ "$PURGE" = true ]; then
    echo ""
    echo "[*] PURGE selesai. Data log honeypot DI LUAR /data tetap ada."
    echo "    Untuk hapus data log: sudo rm -rf /data/cowrie_host* /data/nginx_host*"
    echo "    (HATI-HATI: ini menghapus semua log honeypot)"
fi

echo ""
echo "[*] Selesai. Untuk menjalankan kembali: sudo bash run-honeypied.sh"
