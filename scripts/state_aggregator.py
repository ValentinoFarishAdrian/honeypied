"""
state_aggregator.py — State Aggregation Service
================================================
Berjalan sebagai Flask service pada Honeynet Host (port 5000).
Bertugas sebagai penghubung antara dua sensor input:
  1. Tren serangan (dari ids-bridge via HTTP POST ke /ingest_threat)
  2. Beban resource (dari resource_status.json yang ditulis resource_monitor.py)

Dan menyediakan State Vector terstruktur untuk rl_controller.py melalui
GET /get_mdp_state.

Endpoint:
  POST /ingest_threat  — Menerima data serangan dari IDS Host (ids-bridge)
  GET  /get_mdp_state  — Memberikan vektor state ke RL Controller
  POST /reset_window   — Reset counter serangan setelah RL mengambil keputusan
  GET  /health         — Health check (untuk monitoring/debugging)

Output State Vector: [R_load, T_http, T_ssh, T_smb, T_rdp, T_vnc]
  R_load : 0=SAFE, 1=WARNING, 2=CRITICAL
  T_*    : 0=LOW (<50 alert/interval), 1=HIGH (>=50 alert/interval)

Jalankan: python3 state_aggregator.py
"""

import json
import os
import sys
import tempfile

from datetime import datetime

from flask import Flask, jsonify, request
import logging

# Matikan Werkzeug HTTP access log — terlalu noisy untuk monitoring
logging.getLogger('werkzeug').setLevel(logging.ERROR)


# ─── KONFIGURASI ──────────────────────────────────────────────────────────────

# Path file
LOG_DIR             = "/opt/honeypied/logs"
RESOURCE_LOG_PATH   = os.path.join(LOG_DIR, "resource_status.json")
THREAT_BUFFER_PATH  = os.path.join(LOG_DIR, "threat_buffer.json")

# Threshold diskretisasi serangan (§3.6.2 Tesis)
ATTACK_THRESHOLD_HIGH = 50  # alert per interval → HIGH (1)

# Stale threshold untuk resource data
# resource_monitor.py menulis setiap 5 detik. Jika data lebih tua dari 30 detik
# (= 6× interval sampling), dianggap sensor mati → fallback WARNING.
RESOURCE_STALE_THRESHOLD_SECONDS = 30

# Port yang dipantau honeynet (harus konsisten dengan Snort rules)
VALID_PORTS = {"80", "22", "445", "3389", "5900"}

# Port Flask service ini
FLASK_PORT = 5000
FLASK_HOST = "0.0.0.0"  # Dengarkan dari semua interface agar ids-bridge bisa kirim

# ─── STATE GLOBAL (In-Memory Buffer) ─────────────────────────────────────────

# Buffer akumulasi serangan per-port dalam satu decision window.
# Di-reset setiap kali rl_controller memanggil /reset_window.
threat_memory: dict = {
    "timestamp": None,
    "counts": {
        "80":   0,  # HTTP
        "22":   0,  # SSH/Cowrie
        "445":  0,  # SMB
        "3389": 0,  # RDP
        "5900": 0   # VNC
    }
}

# Track last resource state untuk detect perubahan (hindari log berulang)
_last_resource_state_code: int | None = None
_last_resource_file_exists: bool = False

# ─── APLIKASI FLASK ───────────────────────────────────────────────────────────

os.environ.setdefault("FLASK_SKIP_DOTENV", "1")

app = Flask(__name__)


# ─── HELPERS ──────────────────────────────────────────────────────────────────

def write_threat_buffer_atomic() -> None:
    """
    Tulis threat_memory ke disk secara atomik.
    Sama seperti resource_monitor: temp file → os.replace agar tidak corrupt.
    """
    os.makedirs(LOG_DIR, exist_ok=True)
    try:
        fd, tmp_path = tempfile.mkstemp(dir=LOG_DIR, suffix=".tmp")
        with os.fdopen(fd, "w") as f:
            json.dump(threat_memory, f, indent=2)
        os.replace(tmp_path, THREAT_BUFFER_PATH)
    except Exception as e:
        print(f"[!] Gagal menulis threat buffer ke disk: {e}", file=sys.stderr)
        # Cleanup temp file jika os.replace gagal
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def load_threat_buffer_from_disk() -> None:
    """
    Recovery: muat ulang threat_memory dari disk saat startup.
    Berguna ketika state_aggregator di-restart di tengah decision window —
    counter serangan tidak hilang.
    """
    global threat_memory
    if not os.path.exists(THREAT_BUFFER_PATH):
        print("[*] Tidak ada threat buffer di disk — mulai dari nol.")
        return

    try:
        with open(THREAT_BUFFER_PATH, "r") as f:
            saved = json.load(f)

        # Validasi struktur sebelum restore
        if "counts" in saved and isinstance(saved["counts"], dict):
            # Hanya restore port yang valid
            for port in VALID_PORTS:
                if port in saved["counts"]:
                    threat_memory["counts"][port] = int(saved["counts"][port])
            threat_memory["timestamp"] = saved.get("timestamp")
            print(f"[*] Threat buffer dipulihkan dari disk: {threat_memory['counts']}")
        else:
            print("[!] Format threat buffer di disk tidak valid — mulai dari nol.")
    except Exception as e:
        print(f"[!] Gagal memuat threat buffer dari disk: {e}", file=sys.stderr)


def get_latest_resource_state() -> dict | None:
    global _last_resource_state_code, _last_resource_file_exists

    file_exists = os.path.exists(RESOURCE_LOG_PATH)

    # Log hanya saat file pertama kali hilang/muncul
    if file_exists != _last_resource_file_exists:
        if not file_exists:
            print("[RESOURCE] ✗ resource_status.json tidak ada — resource_monitor belum berjalan")
        else:
            print("[RESOURCE] ✓ resource_status.json ditemukan — resource_monitor aktif")
        _last_resource_file_exists = file_exists

    if not file_exists:
        return None

    try:
        with open(RESOURCE_LOG_PATH, "r") as f:
            data = json.load(f)

        log_time = datetime.fromisoformat(data["timestamp"])
        age_seconds = (datetime.now() - log_time).total_seconds()

        if age_seconds > RESOURCE_STALE_THRESHOLD_SECONDS:
            if _last_resource_state_code is not None:
                print(
                    f"[RESOURCE] ⚠ Data STALE ({age_seconds:.0f}s) — "
                    f"resource_monitor mungkin mati"
                )
                _last_resource_state_code = None
            return None

        # Log hanya saat state berubah
        new_code = data["state_code"]
        if new_code != _last_resource_state_code:
            print(
                f"[RESOURCE] State berubah: "
                f"{_last_resource_state_code} → {new_code} "
                f"({data['state_label']}) | "
                f"L={data['load_score']:.1f}% "
                f"(CPU={data['raw_cpu_avg']:.1f}% RAM={data['raw_ram_avg']:.1f}%)"
            )
            _last_resource_state_code = new_code

        return data

    except (json.JSONDecodeError, KeyError, ValueError) as e:
        print(f"[RESOURCE] ✗ Gagal parse resource_status.json: {e}", file=sys.stderr)
        return None

#
#def get_latest_resource_state() -> dict | None:
#
#    Baca resource_status.json yang ditulis resource_monitor.py.
#    Mengembalikan None jika:
#      - File tidak ada (resource_monitor belum jalan)
#      - Data lebih tua dari RESOURCE_STALE_THRESHOLD_SECONDS (sensor mati)
#      - File corrupt (JSON error)
#
#    if not os.path.exists(RESOURCE_LOG_PATH):
#        print("[!] resource_status.json tidak ditemukan — resource_monitor mungkin belum berjalan.")
#        return None
#
#    try:
#        with open(RESOURCE_LOG_PATH, "r") as f:
#            data = json.load(f)
#
#        # Validasi timestamp
#        log_time = datetime.fromisoformat(data["timestamp"])
#        age_seconds = (datetime.now() - log_time).total_seconds()
#
#        if age_seconds > RESOURCE_STALE_THRESHOLD_SECONDS:
#            print(
#                f"[!] Resource data STALE: usia {age_seconds:.0f}s "
#                f"(threshold={RESOURCE_STALE_THRESHOLD_SECONDS}s). "
#                f"Apakah resource_monitor.py masih berjalan?"
#            )
#            return None
#
#        return data
#
#    except (json.JSONDecodeError, KeyError, ValueError) as e:
#        print(f"[!] Gagal mem-parse resource_status.json: {e}", file=sys.stderr)
#        return None


def discretize_threat(count: int) -> int:
    """
    Diskretisasi jumlah alert menjadi binary state (§3.6.2 Tesis):
      0 = LOW  (count < ATTACK_THRESHOLD_HIGH)
      1 = HIGH (count >= ATTACK_THRESHOLD_HIGH)
    """
    return 1 if count >= ATTACK_THRESHOLD_HIGH else 0


# ─── ENDPOINT 1: INGEST THREAT ────────────────────────────────────────────────

@app.route("/ingest_threat", methods=["POST"])
def ingest_threat():
    """
    Menerima data serangan dari ids-bridge (IDS Host).
    Payload JSON yang diharapkan:
      { "counts": { "22": 15, "80": 3, ... } }

    Sifat asinkron: dapat dipanggil kapan saja.
    Data diakumulasikan ke threat_memory sampai /reset_window dipanggil.
    """
    global threat_memory

    # Validasi payload
    if not request.is_json:
        return jsonify({"status": "error", "msg": "Content-Type harus application/json"}), 400

    payload = request.get_json(silent=True)
    if not payload or "counts" not in payload:
        return jsonify({"status": "error", "msg": "Payload harus berisi key 'counts'"}), 400

    incoming_counts = payload["counts"]
    if not isinstance(incoming_counts, dict):
        return jsonify({"status": "error", "msg": "'counts' harus berupa object/dict"}), 400

    # Agregasi dengan validasi per-port
    rejected_ports = []
    for port, count in incoming_counts.items():
        if port not in VALID_PORTS:
            rejected_ports.append(port)
            continue
        if not isinstance(count, (int, float)) or count < 0:
            print(f"[!] Nilai count tidak valid untuk port {port}: {count}", file=sys.stderr)
            continue
        threat_memory["counts"][port] += int(count)

    threat_memory["timestamp"] = datetime.now().isoformat()

    # Persist ke disk (atomic)
    write_threat_buffer_atomic()

    if rejected_ports:
        print(f"[!] Port tidak dikenal diabaikan: {rejected_ports}")

    print(
        f"[INGEST] +{sum(incoming_counts.values())} alert | "
        f"Total buffer: {threat_memory['counts']}"
    )

    return jsonify({
        "status": "aggregated",
        "current_totals": threat_memory["counts"],
        "rejected_ports": rejected_ports
    }), 200


# ─── ENDPOINT 2: GET MDP STATE ────────────────────────────────────────────────

@app.route("/get_mdp_state", methods=["GET"])
def get_mdp_state():
    """
    Dipanggil oleh rl_controller.py setiap decision interval (15 menit).
    Menggabungkan data resource + data serangan menjadi State Vector S_t.

    Response JSON:
      {
        "timestamp": "...",
        "vector": [R_load, T_http, T_ssh, T_smb, T_rdp, T_vnc],
        "resource_status": "ok" | "stale" | "unavailable",
        "debug_info": { ... }
      }
    """
    # 1. Ambil data resource (R_load)
    res_data = get_latest_resource_state()

    if res_data is not None:
        r_load = res_data["state_code"]
        resource_status = "ok"
    else:
        # Fallback: asumsikan WARNING (1) agar agen tidak agresif scale up
        r_load = 1
        resource_status = "stale" if os.path.exists(RESOURCE_LOG_PATH) else "unavailable"
        print(f"[!] Fallback R_load=1 (WARNING) karena resource data {resource_status}")

    # 2. Diskretisasi data serangan (T_service)
    counts = threat_memory["counts"]
    t_http = discretize_threat(counts["80"])
    t_ssh  = discretize_threat(counts["22"])
    t_smb  = discretize_threat(counts["445"])
    t_rdp  = discretize_threat(counts["3389"])
    t_vnc  = discretize_threat(counts["5900"])

    # 3. Susun State Vector — urutan HARUS konsisten dengan encode_state di rl_controller
    # [R_load, T_http, T_ssh, T_smb, T_rdp, T_vnc]
    vector = [r_load, t_http, t_ssh, t_smb, t_rdp, t_vnc]

    print(
        f"[STATE] Vector={vector} | "
        f"R_load={r_load} | "
        f"Threats: HTTP={counts['80']} SSH={counts['22']} "
        f"SMB={counts['445']} RDP={counts['3389']} VNC={counts['5900']}"
    )

    return jsonify({
        "timestamp":       datetime.now().isoformat(),
        "vector":          vector,
        "resource_status": resource_status,
        "debug_info": {
            "r_load_raw":       res_data,
            "threat_counts_raw": counts,
            "threat_discretized": {
                "http": t_http, "ssh": t_ssh, "smb": t_smb,
                "rdp":  t_rdp,  "vnc": t_vnc
            }
        }
    }), 200


# ─── ENDPOINT 3: RESET WINDOW ─────────────────────────────────────────────────

@app.route("/reset_window", methods=["POST"])
def reset_window():
    """
    Dipanggil oleh rl_controller.py SETELAH berhasil mengambil keputusan & eksekusi.
    Mereset semua counter serangan ke 0 agar decision window berikutnya
    tidak terkontaminasi data lama.
    """
    global threat_memory

    for port in threat_memory["counts"]:
        threat_memory["counts"][port] = 0
    threat_memory["timestamp"] = datetime.now().isoformat()

    write_threat_buffer_atomic()

    print("[RESET] Threat window di-reset. Counter semua port kembali ke 0.")
    return jsonify({"status": "reset_complete", "timestamp": threat_memory["timestamp"]}), 200


# ─── ENDPOINT 4: HEALTH CHECK ─────────────────────────────────────────────────

@app.route("/health", methods=["GET"])
def health():
    """
    Health check endpoint untuk debugging dan monitoring.
    Mengembalikan status semua komponen sistem.
    """
    res_data  = get_latest_resource_state()
    res_ok    = res_data is not None

    threat_ts = threat_memory.get("timestamp")
    threat_age = None
    if threat_ts:
        threat_age = round((datetime.now() - datetime.fromisoformat(threat_ts)).total_seconds(), 1)

    return jsonify({
        "status": "ok",
        "timestamp": datetime.now().isoformat(),
        "components": {
            "resource_monitor": {
                "file_exists": os.path.exists(RESOURCE_LOG_PATH),
                "data_fresh":  res_ok,
                "state_code":  res_data["state_code"] if res_ok else None,
                "state_label": res_data["state_label"] if res_ok else None,
                "load_score":  res_data["load_score"] if res_ok else None,
            },
            "threat_buffer": {
                "last_ingest_seconds_ago": threat_age,
                "counts": threat_memory["counts"],
                "total_alerts": sum(threat_memory["counts"].values())
            }
        }
    }), 200


# ─── ENTRY POINT ──────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print("=" * 55)
    print("  State Aggregator Service — Honeynet Host")
    print("=" * 55)
    print(f"  Flask Port   : {FLASK_PORT}")
    print(f"  Resource path: {RESOURCE_LOG_PATH}")
    print(f"  Stale limit  : {RESOURCE_STALE_THRESHOLD_SECONDS}s")
    print(f"  Attack thresh: {ATTACK_THRESHOLD_HIGH} alert/interval → HIGH")
    print("=" * 55)

    # Recovery dari disk saat startup
    load_threat_buffer_from_disk()

    print(f"\n[*] Mendengarkan di http://{FLASK_HOST}:{FLASK_PORT}")
    print("  Endpoint tersedia:")
    print("    POST /ingest_threat  — Terima data IDS")
    print("    GET  /get_mdp_state  — Ambil state vector")
    print("    POST /reset_window   — Reset counter serangan")
    print("    GET  /health         — Status komponen\n")

    app.run(host=FLASK_HOST, port=FLASK_PORT, debug=False)
