"""
resource_monitor.py — Resource Monitoring Daemon
=================================================
Berjalan sebagai background daemon pada Honeynet Host.
Mengambil data CPU dan RAM secara periodik, menghitung moving average
dalam sliding window 60 detik, lalu mendiskretisasi menjadi 3 state:
  0 = SAFE     (L < 50%)
  1 = WARNING  (50% <= L < 80%)
  2 = CRITICAL (L >= 80%)

Output: /opt/honeypied/logs/resource_status.json (atomic write)
Dibaca oleh: state_aggregator.py

Jalankan: python3 resource_monitor.py
"""

import psutil
import json
import time
import os
import sys
from collections import deque
from datetime import datetime

# ─── KONFIGURASI ──────────────────────────────────────────────────────────────

# Bobot Load Score (§3.5.2 Tesis)
W_RAM = 0.7   # Bobot RAM — prioritas tinggi (Docker container heavy on memory)
W_CPU = 0.3   # Bobot CPU

# Timing
SAMPLE_INTERVAL    = 5   # Detik antar pengambilan sampel
MOVING_AVG_WINDOW  = 60  # Detik total window sliding average
MAX_SAMPLES        = MOVING_AVG_WINDOW // SAMPLE_INTERVAL  # = 12 sampel

# Path Output
LOG_DIR   = "/opt/honeypied/logs"
FINAL_OUT = os.path.join(LOG_DIR, "resource_status.json")
TEMP_OUT  = os.path.join(LOG_DIR, "resource_status.tmp")

# ─── INISIALISASI BUFFER ──────────────────────────────────────────────────────

# deque dengan maxlen otomatis membuang sampel terlama (FIFO O(1))
data_buffer: deque = deque(maxlen=MAX_SAMPLES)


# ─── FUNGSI UTAMA ─────────────────────────────────────────────────────────────

def sample_resources() -> dict:
    """
    Ambil satu sampel CPU dan RAM secara blocking.

    Catatan: cpu_percent(interval=1) memblokir selama 1 detik untuk menghasilkan
    pembacaan yang akurat. Menggunakan interval=None tidak reliable di panggilan
    pertama (mengembalikan 0.0 karena tidak ada baseline sebelumnya).
    """
    cpu = psutil.cpu_percent(interval=1)
    ram = psutil.virtual_memory().percent
    return {"cpu": cpu, "ram": ram}


def compute_load_score(buffer: deque) -> tuple[float, float, float]:
    """
    Hitung rata-rata bergerak CPU dan RAM dari buffer,
    lalu hitung Load Score L = W_RAM * avg_ram + W_CPU * avg_cpu.

    Returns:
        (avg_cpu, avg_ram, load_score)
    """
    n = len(buffer)
    if n == 0:
        return 0.0, 0.0, 0.0

    avg_cpu = sum(d["cpu"] for d in buffer) / n
    avg_ram = sum(d["ram"] for d in buffer) / n
    load_score = (W_RAM * avg_ram) + (W_CPU * avg_cpu)

    return round(avg_cpu, 2), round(avg_ram, 2), round(load_score, 2)


def discretize_load(load_score: float) -> tuple[int, str]:
    """
    Diskretisasi Load Score menjadi 3 state (§3.5.2 Tesis).

    Returns:
        (state_code, state_label)
    """
    if load_score >= 80.0:
        return 2, "CRITICAL"
    elif load_score >= 50.0:
        return 1, "WARNING"
    else:
        return 0, "SAFE"


def build_output(avg_cpu, avg_ram, load_score, state_code, state_label, n_samples) -> dict:
    """Susun dictionary output JSON."""
    return {
        "timestamp":    datetime.now().isoformat(),
        "raw_cpu_avg":  avg_cpu,
        "raw_ram_avg":  avg_ram,
        "load_score":   load_score,
        "state_code":   state_code,   # Input untuk RL Agent (R_load)
        "state_label":  state_label,
        "sample_count": n_samples,    # Jumlah sampel dalam buffer (debug)
        "max_samples":  MAX_SAMPLES
    }


def write_atomic(data: dict) -> None:
    """
    Tulis JSON secara atomik menggunakan pola temp-file → os.replace.
    Memastikan state_aggregator selalu membaca file yang valid (tidak corrupt
    karena crash di tengah penulisan).
    """
    os.makedirs(LOG_DIR, exist_ok=True)
    with open(TEMP_OUT, "w") as f:
        json.dump(data, f, indent=2)
    os.replace(TEMP_OUT, FINAL_OUT)


# ─── ENTRY POINT ─────────────────────────────────────────────────────────────

def main():
    print("=" * 55)
    print("  Resource Monitor Daemon — Honeynet Host")
    print("=" * 55)
    print(f"  Output  : {FINAL_OUT}")
    print(f"  Interval: {SAMPLE_INTERVAL}s | Window: {MOVING_AVG_WINDOW}s ({MAX_SAMPLES} samples)")
    print(f"  Bobot   : RAM={W_RAM} | CPU={W_CPU}")
    print("=" * 55)
    print("  [CTRL+C untuk berhenti]\n")

    iteration = 0

    while True:
        iteration += 1

        # 1. Ambil sampel
        sample = sample_resources()
        data_buffer.append(sample)

        # 2. Hitung load score
        avg_cpu, avg_ram, load_score = compute_load_score(data_buffer)
        state_code, state_label = discretize_load(load_score)

        # 3. Susun output
        output = build_output(
            avg_cpu, avg_ram, load_score,
            state_code, state_label,
            n_samples=len(data_buffer)
        )

        # 4. Tulis atomik ke disk
        try:
            write_atomic(output)
        except OSError as e:
            print(f"[!] Gagal menulis ke disk: {e}", file=sys.stderr)

        # 5. Log ke console (setiap 6 iterasi = 30 detik agar tidak terlalu noise)
        if iteration % 6 == 1:
            print(
                f"[{output['timestamp']}] "
                f"CPU: {avg_cpu:5.1f}% | RAM: {avg_ram:5.1f}% | "
                f"L: {load_score:5.1f}% → {state_label} (code={state_code}) "
                f"[{len(data_buffer)}/{MAX_SAMPLES} samples]"
            )
        else:
            # Log ringkas untuk iterasi biasa
            print(
                f"  [{iteration:04d}] CPU={sample['cpu']:5.1f}% RAM={sample['ram']:5.1f}% "
                f"→ avg_L={load_score:5.1f}% [{state_label}]"
            )

        # 6. Tunggu interval berikutnya
        # cpu_percent(interval=1) sudah memakan 1 detik, jadi tidur SAMPLE_INTERVAL - 1
        sleep_duration = max(0, SAMPLE_INTERVAL - 1)
        time.sleep(sleep_duration)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[*] Resource Monitor dihentikan.")
        sys.exit(0)
