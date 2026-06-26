"""
rl_controller.py — Reinforcement Learning Controller (Q-Learning Agent)
========================================================================
Dapat dijalankan dalam dua mode:

  MODE LOOP (LOOP_MODE = True) — untuk testing & validasi:
    Berjalan sebagai daemon. Setiap DECISION_INTERVAL_SECONDS detik
    menjalankan satu siklus penuh dan mencetak reward + action ke console.
    Gunakan mode ini untuk mengamati perilaku agen secara real-time.
    Jalankan: python3 rl_controller.py

  MODE CRON (LOOP_MODE = False) — untuk produksi:
    Setiap pemanggilan menjalankan satu siklus dan keluar.
    Jadwalkan via cron:
      */15 * * * * /usr/bin/python3 /opt/honeypied/rl_controller.py >> /opt/honeypied/logs/rl.log 2>&1

Siklus per iterasi (reset-first pattern):
  [0]   Reset threat window aggregator (/reset_window) — mulai akumulasi bersih
  [0.5] Sleep DECISION_INTERVAL_SECONDS — biarkan serangan terakumulasi
  [1]   Ambil state vector dari state_aggregator (/get_mdp_state)
  [2]   Update Q-Table berdasarkan hasil aksi sebelumnya (retrospektif)
  [3]   Pilih aksi baru dengan strategi epsilon-greedy
  [4]   Eksekusi orkestrasi (DRY-RUN jika ORCHESTRATION_ENABLED=False)
  [5]   Simpan state + aksi saat ini ke last_action.json
        (TIDAK ada reset di akhir — reset dilakukan di Step 0 siklus berikutnya)

Mengapa reset-first pattern?
  Reset di AWAL siklus + sleep memastikan state yang diobservasi (S_t)
  merepresentasikan akumulasi serangan yang terjadi SELAMA interval keputusan.
  Dengan pola ini, Hit reward bisa diperoleh jika serangan persisten melewati
  satu window penuh (DECISION_INTERVAL_SECONDS detik).

honeynet-state.json schema v1.1:
  Setiap host memiliki field:
    host_idx, id, ip, mac, oui, cluster_origin, status
    primary_service  — abstraksi RL: http|ssh_only|smb|rdp|vnc|ddos
    svc              — list service sesuai format hdbscan-cluster.py (untuk --regen-only)
    containers       — dict nama container aktual: {proxy, primary, bonus}
    traffic_load     — digunakan SCALE_DOWN (pilih host terendah)
    alert_count_session, last_mutated_at

State Vector: [R_load, T_http, T_ssh, T_smb, T_rdp, T_vnc]
  R_load in {0,1,2}  | 0=SAFE (<50%), 1=WARNING (50-80%), 2=CRITICAL (>=80%)
  T_*    in {0,1}    | 0=LOW (<50 alert/window), 1=HIGH (>=50 alert/window)
  Total States = 3 x 32 = 96

Action Space (8 aksi):
  0=NO_OP, 1=MUTATE_HTTP, 2=MUTATE_SSH, 3=MUTATE_SMB,
  4=MUTATE_RDP, 5=MUTATE_VNC, 6=SCALE_DOWN, 7=SCALE_UP

Reward Function (paragraf 3.6.4 Tesis):
  R = (alpha x Hit) - (beta x Cost) - (omega x Crash) + (delta x Efficiency)
  alpha=1.0, beta=2.0, omega=100.0, delta=1.0
"""

import json
import os
import random
import secrets
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime

import numpy as np
import requests

# ─── KONFIGURASI ──────────────────────────────────────────────────────────────

# URL State Aggregator (lokal — rl_controller berjalan di host yang sama)
AGGREGATOR_URL = "http://127.0.0.1:5000"

# Mode eksekusi
LOOP_MODE                 = True   # True = daemon loop, False = cron single-shot
DECISION_INTERVAL_SECONDS = 120     # Detik window akumulasi (60s testing, 900s produksi)

# Path file persisten
DATA_DIR         = "/opt/honeypied/data"
CONFIG_DIR       = "/opt/honeypied/config/"
LOG_DIR          = "/opt/honeypied/logs"
Q_TABLE_PATH     = os.path.join(DATA_DIR,   "q_table.npy")
LAST_ACTION_PATH = os.path.join(DATA_DIR,   "last_action.json")
STATE_FILE_PATH  = os.path.join(CONFIG_DIR, "honeynet-state.json")
REGEN_SCRIPT     = "/home/userhoney/tpotce/hdbscan-cluster.py"
RL_LOG_PATH      = os.path.join(LOG_DIR,    "rl_decisions.log")

# Hyperparameter Q-Learning (paragraf 3.6.5 Tesis)
ALPHA   = 0.1    # Learning rate
GAMMA   = 0.9    # Discount factor
EPSILON = 0.1    # Exploration rate (epsilon-greedy)

# Hyperparameter Reward Function (paragraf 3.6.4 Tesis)
ALPHA_W = 1.0    # Gain weight (alpha)
BETA_W  = 2.0    # Cost weight (beta)
OMEGA_W = 100.0  # Crash penalty weight (omega)
DELTA_W = 1.0    # Efficiency bonus weight (delta)

# Batas minimum host aktif (SCALE_DOWN tidak dieksekusi di bawah ini)
MIN_HOSTS = 3

# Mode orkestrasi — set True setelah hdbscan-cluster.py --regen-only siap
ORCHESTRATION_ENABLED = True  # DRY-RUN: hitung reward & action tanpa eksekusi nyata

# ─── DEFINISI ACTION SPACE ────────────────────────────────────────────────────

ACTIONS = [
    "NO_OP",        # 0 — Tidak ada perubahan
    "MUTATE_HTTP",  # 1 — Ubah satu host ke service HTTP (snare/tanner)
    "MUTATE_SSH",   # 2 — Ubah satu host ke SSH-only (cowrie)
    "MUTATE_SMB",   # 3 — Ubah satu host ke service SMB (qhoneypots)
    "MUTATE_RDP",   # 4 — Ubah satu host ke service RDP (qhoneypots)
    "MUTATE_VNC",   # 5 — Ubah satu host ke service VNC (qhoneypots)
    "SCALE_DOWN",   # 6 — Hapus satu host honeypot
    "SCALE_UP",     # 7 — Tambah satu host honeypot baru
]

# Mapping nama aksi → index threat vector
# vector: [R_load, T_http, T_ssh, T_smb, T_rdp, T_vnc]
#           idx 0   idx 1   idx 2  idx 3  idx 4   idx 5
MUTATE_THREAT_IDX = {
    "MUTATE_HTTP": 1,
    "MUTATE_SSH":  2,
    "MUTATE_SMB":  3,
    "MUTATE_RDP":  4,
    "MUTATE_VNC":  5,
}

# Mapping RL action name → primary_service value di honeynet-state.json
RL_ACTION_TO_SERVICE = {
    "MUTATE_HTTP": "http",
    "MUTATE_SSH":  "ssh_only",
    "MUTATE_SMB":  "smb",
    "MUTATE_RDP":  "rdp",
    "MUTATE_VNC":  "vnc",
}

# Mapping primary_service → svc list (format identik dengan hpot_profile['svc']
# di hdbscan-cluster.py agar --regen-only bisa langsung menggunakannya)
SERVICE_SVC_MAP = {
    "http": [
        {"name": "http", "port": "80/tcp"},
        {"name": "ssh",  "port": "22/tcp"},
    ],
    "ssh_only": [
        {"name": "ssh", "port": "22/tcp"},
    ],
    "smb": [
        {"name": "microsoft-ds",  "port": "445/tcp"},
        {"name": "ms-wbt-server", "port": "3389/tcp"},
        {"name": "vnc",           "port": "5900/tcp"},
        {"name": "ssh",           "port": "22/tcp"},
    ],
    "rdp": [
        {"name": "ms-wbt-server", "port": "3389/tcp"},
        {"name": "ssh",           "port": "22/tcp"},
    ],
    "vnc": [
        {"name": "vnc", "port": "5900/tcp"},
        {"name": "ssh", "port": "22/tcp"},
    ],
    "ddos": [
        {"name": "domain", "port": "53/udp"},
        {"name": "ntp",    "port": "123/udp"},
        {"name": "ssh",    "port": "22/tcp"},
    ],
}

# Biaya operasional aksi (sebelum dikali beta)
ACTION_COST = {
    "NO_OP":       0.0,
    "MUTATE_HTTP": 0.1,
    "MUTATE_SSH":  0.1,
    "MUTATE_SMB":  0.1,
    "MUTATE_RDP":  0.1,
    "MUTATE_VNC":  0.1,
    "SCALE_DOWN":  0.0,
    "SCALE_UP":    2.0,
}

# Label state R_load untuk logging
RLOAD_LABEL = {0: "SAFE", 1: "WARNING", 2: "CRITICAL"}


# ─── Q-LEARNING AGENT ─────────────────────────────────────────────────────────

class QLearningAgent:
    """Agen Q-Learning dengan Q-Table 96x8 yang dipersisten ke disk."""

    STATE_SIZE  = 96
    ACTION_SIZE = len(ACTIONS)

    def __init__(self):
        os.makedirs(DATA_DIR, exist_ok=True)
        self.q_table = self._load_q_table()

    def _load_q_table(self) -> np.ndarray:
        if os.path.exists(Q_TABLE_PATH):
            table = np.load(Q_TABLE_PATH)
            print(f"[RL] Q-Table dimuat: {table.shape[0]}x{table.shape[1]} "
                  f"(non-zero entries: {np.count_nonzero(table)})")
            return table
        print("[RL] Q-Table baru (cold start) — semua Q = 0.0")
        return np.zeros((self.STATE_SIZE, self.ACTION_SIZE), dtype=np.float64)

    def save_q_table(self) -> None:
        np.save(Q_TABLE_PATH, self.q_table)

    def encode_state(self, vector: list) -> int:
        """
        Encode state vector ke integer index (0–95).
        Formula (paragraf 3.6.5 Tesis): R_load x 32 + binary(T_http..T_vnc)
        """
        if len(vector) != 6:
            raise ValueError(f"State vector harus panjang 6, dapat {len(vector)}")
        if vector[0] not in (0, 1, 2):
            raise ValueError(f"R_load harus 0/1/2, dapat {vector[0]}")
        r_load     = vector[0]
        threat_bin = "".join(str(int(v)) for v in vector[1:])
        threat_val = int(threat_bin, 2)
        idx        = (r_load * 32) + threat_val
        if not (0 <= idx < self.STATE_SIZE):
            raise ValueError(f"State index {idx} di luar range [0, 96)")
        return int(idx)

    def choose_action(self, state_idx: int) -> tuple:
        """
        Pilih aksi dengan strategi epsilon-greedy.
        Returns: (action_idx, mode_str)
        """
        if random.random() < EPSILON:
            action = random.randint(0, self.ACTION_SIZE - 1)
            mode   = "eksplorasi"
        else:
            action = int(np.argmax(self.q_table[state_idx]))
            mode   = "eksploitasi"
        return action, mode

    def calculate_reward(
        self,
        prev_vector:    list,
        action_idx:     int,
        current_vector: list,
    ) -> tuple:
        """
        Hitung reward retrospektif untuk transisi (S_{t-1}, A_{t-1}) -> S_t.

        Dengan reset-first pattern, current_vector (S_t) merepresentasikan
        akumulasi serangan selama DECISION_INTERVAL_SECONDS setelah aksi
        sebelumnya dieksekusi. Hit dapat diperoleh jika serangan persisten.

        Formula (paragraf 3.6.4 Tesis):
          R = (alpha x Hit) - (beta x Cost) - (omega x Crash) + (delta x Efficiency)

        Returns: (reward_float, breakdown_dict)
        """
        action_name = ACTIONS[action_idx]
        r_load_curr = current_vector[0]

        # 1. Crash: apakah sistem CRITICAL setelah aksi?
        crash_flag = 1 if r_load_curr == 2 else 0

        # 2. Cost operasional aksi sebelumnya
        base_cost = ACTION_COST.get(action_name, 0.1)

        # 3. Hit: apakah service yang menjadi target aksi masih diserang
        #    HIGH di S_t (melewati threshold selama window akumulasi)?
        hit = 0.0
        if action_name in MUTATE_THREAT_IDX:
            threat_idx = MUTATE_THREAT_IDX[action_name]
            if current_vector[threat_idx] == 1:
                hit = 50.0
        elif action_name == "SCALE_UP":
            active_threats = sum(current_vector[1:])
            if active_threats >= 2:
                hit = 30.0

        # 4. Efficiency: sistem SAFE dan tidak crash
        efficiency = 1.0 if (r_load_curr == 0 and crash_flag == 0) else 0.0

        reward = (
            (ALPHA_W * hit) -
            (BETA_W  * base_cost) -
            (OMEGA_W * crash_flag) +
            (DELTA_W * efficiency)
        )

        breakdown = {
            "hit":        hit,
            "cost":       base_cost,
            "crash":      crash_flag,
            "efficiency": efficiency,
            "total":      round(reward, 4),
        }
        return reward, breakdown

    def update_q_table(self, current_vector: list) -> tuple:
        """
        Update Q-Table berdasarkan transisi (S_{t-1}, A_{t-1}) -> S_t.
        Membaca last_action.json untuk data episode sebelumnya.

        Returns: (current_state_idx, update_info_dict | None)
          None berarti cold start (last_action.json tidak ada).
        """
        current_state_idx = self.encode_state(current_vector)

        if not os.path.exists(LAST_ACTION_PATH):
            return current_state_idx, None

        try:
            with open(LAST_ACTION_PATH, "r") as f:
                last_data = json.load(f)
        except (json.JSONDecodeError, OSError) as e:
            print(f"[!] Gagal baca last_action.json: {e}", file=sys.stderr)
            return current_state_idx, None

        prev_vector    = last_data["state_vector"]
        prev_action    = int(last_data["action_idx"])
        prev_timestamp = last_data.get("timestamp", "?")

        if prev_action >= self.ACTION_SIZE:
            print(f"[!] action_idx {prev_action} di luar range valid. Skip Q-update.")
            return current_state_idx, None

        reward, breakdown = self.calculate_reward(prev_vector, prev_action, current_vector)
        prev_state_idx    = self.encode_state(prev_vector)

        # Bellman update — Q-Learning (off-policy)
        old_q    = self.q_table[prev_state_idx, prev_action]
        next_max = float(np.max(self.q_table[current_state_idx]))
        td_error = reward + (GAMMA * next_max) - old_q
        new_q    = old_q + ALPHA * td_error

        self.q_table[prev_state_idx, prev_action] = new_q
        self.save_q_table()

        update_info = {
            "prev_state_idx":   prev_state_idx,
            "prev_action_idx":  prev_action,
            "prev_action_name": ACTIONS[prev_action],
            "prev_timestamp":   prev_timestamp,
            "prev_vector":      prev_vector,
            "reward":           round(reward, 4),
            "reward_breakdown": breakdown,
            "old_q":            round(float(old_q), 4),
            "next_max_q":       round(next_max, 4),
            "td_error":         round(td_error, 4),
            "new_q":            round(float(new_q), 4),
        }
        return current_state_idx, update_info


# ─── RESET THREAT WINDOW ──────────────────────────────────────────────────────

def reset_aggregator_window() -> bool:
    """
    Reset threat counter di state_aggregator via POST /reset_window.

    Dipanggil di AWAL setiap siklus (Step 0) sebagai bagian dari reset-first
    pattern. Memulai window akumulasi bersih sebelum periode pengamatan.

    Returns:
        True  — reset berhasil, counter semua port kembali ke 0
        False — reset gagal (network error)
    """
    try:
        resp = requests.post(f"{AGGREGATOR_URL}/reset_window", timeout=10)
        resp.raise_for_status()
        return True
    except requests.exceptions.RequestException as e:
        print(f"[!] Gagal reset window: {e}", file=sys.stderr)
        return False


# ─── HELPER FUNCTIONS ORKESTRASI ─────────────────────────────────────────────

def _build_containers_for_host(primary_service: str, host_idx: int) -> dict:
    """
    Bangun dict 'containers' sesuai schema honeynet-state.json v1.1.

    Mapping primary_service → container names:
      http     → snare + tanner stack (5 containers)
      ssh_only → tidak ada primary, hanya cowrie (bonus)
      smb/rdp/vnc → qhoneypots_hostN (1 container, melayani semua TCP service)
      ddos     → ddospot_hostN (1 container)

    Args:
        primary_service: nilai dari SERVICE_SVC_MAP keys
        host_idx: angka urut host (digunakan untuk penamaan container)

    Returns:
        dict dengan keys: proxy (str), primary (list[str]), bonus (list[str])
    """
    proxy = f"nginx_host{host_idx}"
    bonus = [f"cowrie_host{host_idx}"]

    if primary_service == "http":
        primary = [
            f"snare_host{host_idx}",
            f"tanner_host{host_idx}",
            f"tanner_api_host{host_idx}",
            f"tanner_redis_host{host_idx}",
            f"tanner_phpox_host{host_idx}",
        ]
    elif primary_service in ("smb", "rdp", "vnc"):
        # SMB, RDP, VNC semuanya menggunakan container qhoneypots yang sama.
        # Satu container qhoneypots dapat melayani ketiga protokol sekaligus.
        primary = [f"qhoneypots_host{host_idx}"]
    elif primary_service == "ddos":
        primary = [f"ddospot_host{host_idx}"]
    else:
        # ssh_only atau nilai tidak dikenal — tidak ada primary container
        primary = []

    return {"proxy": proxy, "primary": primary, "bonus": bonus}


def _find_dominant_cluster(hosts: list) -> int:
    """
    Temukan cluster_origin yang paling banyak muncul di antara hosts yang ada.
    Digunakan SCALE_UP untuk memilih template dari cluster yang paling representatif.

    Returns: cluster_origin int, atau 0 sebagai fallback.
    """
    if not hosts:
        return 0
    counts = Counter(h.get("cluster_origin", 0) for h in hosts)
    return counts.most_common(1)[0][0]


def _generate_new_host(hosts: list) -> dict | None:
    """
    Generate profil host baru untuk aksi SCALE_UP.

    Proses:
      1. Tentukan cluster dominan dari hosts yang ada
      2. Ambil template dari cluster tersebut (host dengan traffic_load terendah)
      3. Generate IP baru (last octet unused dari subnet yang ada)
      4. Generate MAC baru (OUI dari template + random 3-byte suffix)
      5. host_idx = max existing + 1
      6. primary_service = ssh_only (aman sebagai default — minimum footprint)

    Args:
        hosts: list host dari honeynet-state.json["hosts"]

    Returns:
        dict host baru sesuai schema v1.1, atau None jika tidak bisa generate
    """
    if not hosts:
        return None

    # Pilih cluster dominan dan template dari cluster tersebut
    dominant_cluster = _find_dominant_cluster(hosts)
    cluster_hosts = [h for h in hosts if h.get("cluster_origin") == dominant_cluster]
    # Template: host di cluster tersebut dengan traffic_load terendah
    template = min(cluster_hosts, key=lambda h: h.get("traffic_load", 0))

    # Hitung host_idx dan id baru
    new_idx = max(h.get("host_idx", 0) for h in hosts) + 1
    new_id  = max(h.get("id", 0) for h in hosts) + 1

    # Generate IP baru: cari last octet yang belum dipakai
    ip_parts   = template["ip"].split(".")
    ip_prefix  = ".".join(ip_parts[:3])
    used_bytes = {int(h["ip"].split(".")[-1]) for h in hosts if "ip" in h}
    # Hindari reserved/common gateway (1, 2, 254) dan yang sudah dipakai
    available  = [i for i in range(3, 250) if i not in used_bytes and i not in (1, 2, 254)]
    if not available:
        print("[!] Tidak ada IP yang tersedia untuk host baru.", file=sys.stderr)
        return None
    new_ip = f"{ip_prefix}.{random.choice(available)}"

    # Generate MAC baru: OUI dari template + 3-byte random suffix
    oui = template.get("oui", "F0:18:98")
    suffix_hex  = secrets.token_hex(3).upper()
    new_mac = f"{oui}:{suffix_hex[0:2]}:{suffix_hex[2:4]}:{suffix_hex[4:6]}"

    # Pastikan MAC tidak collision dengan yang sudah ada
    existing_macs = {h.get("mac", "") for h in hosts}
    attempts = 0
    while new_mac in existing_macs and attempts < 16:
        suffix_hex = secrets.token_hex(3).upper()
        new_mac    = f"{oui}:{suffix_hex[0:2]}:{suffix_hex[2:4]}:{suffix_hex[4:6]}"
        attempts  += 1
    if new_mac in existing_macs:
        print("[!] MAC collision tidak bisa diselesaikan. Skip SCALE_UP.", file=sys.stderr)
        return None

    primary_svc = "ssh_only"
    new_host = {
        "host_idx":            new_idx,
        "id":                  new_id,
        "ip":                  new_ip,
        "mac":                 new_mac,
        "oui":                 oui,
        "cluster_origin":      dominant_cluster,
        "status":              "running",
        "primary_service":     primary_svc,
        "svc":                 SERVICE_SVC_MAP[primary_svc],
        "containers":          _build_containers_for_host(primary_svc, new_idx),
        "traffic_load":        0,
        "alert_count_session": 0,
        "last_mutated_at":     None,
    }
    return new_host


def _update_rl_metadata(
    honeynet_state: dict,
    action_idx:     int,
    action_name:    str,
    state_vector:   list,
    state_idx:      int,
) -> None:
    """
    Update bagian rl_metadata di honeynet_state in-place.
    Dipanggil setelah setiap aksi yang mengubah state file.

    Args:
        honeynet_state: dict hasil json.load dari STATE_FILE_PATH
        action_idx, action_name: aksi yang baru dieksekusi
        state_vector, state_idx: state saat pengambilan keputusan
    """
    meta = honeynet_state.setdefault("rl_metadata", {})
    meta["total_decisions"]  = meta.get("total_decisions", 0) + 1
    meta["last_action_idx"]  = action_idx
    meta["last_action_name"] = action_name
    meta["last_action_at"]   = datetime.now().isoformat()
    meta["last_state_vector"] = state_vector
    meta["last_state_idx"]   = state_idx
    meta["orchestration_mode"] = "active" if ORCHESTRATION_ENABLED else "dry_run"
    meta["q_table_path"]     = Q_TABLE_PATH


def _write_state_file_atomic(honeynet_state: dict, context: str = "") -> bool:
    """
    Tulis honeynet-state.json secara atomic (tulis ke tmp, lalu rename).

    Args:
        honeynet_state: dict yang akan ditulis
        context: string konteks untuk logging

    Returns:
        True jika berhasil, False jika gagal
    """
    import tempfile
    honeynet_state["last_updated"]    = datetime.now().isoformat()
    honeynet_state["last_updated_by"] = "rl_controller"

    tmp_path = STATE_FILE_PATH + ".tmp"
    try:
        with open(tmp_path, "w") as f:
            json.dump(honeynet_state, f, indent=4)
        os.replace(tmp_path, STATE_FILE_PATH)
        n_hosts = len(honeynet_state.get("hosts", []))
        print(f"[ORCH] honeynet-state.json diperbarui ({n_hosts} host aktif){context}")
        return True
    except OSError as e:
        print(f"[!] Gagal tulis honeynet-state.json: {e}", file=sys.stderr)
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        return False


def _trigger_regen(action_name: str, current_vector: list, current_state_idx: int) -> None:
    """
    Panggil hdbscan-cluster.py --regen-only setelah state file diupdate.
    Script ini akan membaca honeynet-state.json dan merekonstruksi honeypied-run.yaml.

    Args:
        action_name: nama aksi yang ditrigger (untuk logging)
        current_vector, current_state_idx: state saat keputusan (diteruskan ke metadata)
    """
    if not os.path.exists(REGEN_SCRIPT):
        print(f"[!] Regen script tidak ditemukan: {REGEN_SCRIPT}")
        print("     honeynet-state.json sudah diperbarui, honeypied-run.yaml belum.")
        return

    print(f"[ORCH] Memulai regenerasi honeypied-run.yaml ...")
    try:
        result = subprocess.run(
            ["python3", REGEN_SCRIPT, "--regen-only"],
            capture_output=True,
            text=True,
            timeout=120,
            cwd=os.path.dirname(REGEN_SCRIPT),
            check=True,
        )
        print("[ORCH] Regenerasi berhasil. Docker akan reload pada restart berikutnya.")
        if result.stdout.strip():
            for line in result.stdout.strip().split("\n"):
                print(f"[REGEN] {line}")
    except subprocess.CalledProcessError as e:
        print(f"[!] Regenerasi gagal (exit {e.returncode}):", file=sys.stderr)
        if e.stderr:
            print(f"     {e.stderr.strip()}", file=sys.stderr)
    except subprocess.TimeoutExpired:
        print("[!] Regenerasi timeout (>120s). Cek hdbscan-cluster.py.", file=sys.stderr)


# ─── ORKESTRASI ───────────────────────────────────────────────────────────────

def execute_orchestration(
    action_idx:    int,
    current_vector: list,
    current_state_idx: int,
) -> bool:
    """
    Terjemahkan action_idx menjadi perubahan pada honeynet-state.json
    dan trigger regenerasi honeypied-run.yaml via hdbscan-cluster.py --regen-only.

    Schema yang dibaca dan ditulis: honeynet-state.json v1.1
      Setiap host memiliki: primary_service, svc, containers, traffic_load, dll.

    Mode DRY-RUN (ORCHESTRATION_ENABLED=False):
      Hanya mencetak apa yang AKAN dilakukan. Tidak menyentuh file apapun.

    Mode AKTIF (ORCHESTRATION_ENABLED=True):
      1. Baca honeynet-state.json
      2. Terapkan perubahan (MUTATE/SCALE_DOWN/SCALE_UP)
      3. Update rl_metadata di state file
      4. Tulis honeynet-state.json (atomic)
      5. Trigger hdbscan-cluster.py --regen-only

    Args:
        action_idx: index aksi dari ACTIONS list
        current_vector: state vector saat keputusan (untuk rl_metadata)
        current_state_idx: state index (untuk rl_metadata)

    Returns:
        True  — ada perubahan (atau disimulasikan)
        False — NO_OP atau tidak ada perubahan
    """
    action_name = ACTIONS[action_idx]

    # ── DRY-RUN mode ────────────────────────────────────────────────────────
    if not ORCHESTRATION_ENABLED:
        if action_name == "NO_OP":
            print("[ORCH] DRY-RUN | NO_OP — tidak ada perubahan.")
            return False

        # Simulasikan apa yang akan terjadi tanpa mengubah file
        print(f"[ORCH] DRY-RUN | Aksi '{action_name}' DISIMULASIKAN")

        if not os.path.exists(STATE_FILE_PATH):
            print(f"     [!] honeynet-state.json belum ada di {STATE_FILE_PATH}")
            print(f"        Jalankan hdbscan-cluster.py terlebih dahulu untuk membuat state awal.")
            return True

        try:
            with open(STATE_FILE_PATH, "r") as f:
                honeynet_state = json.load(f)
        except (json.JSONDecodeError, OSError) as e:
            print(f"     [!] Tidak bisa baca state file untuk preview: {e}")
            return True

        hosts = honeynet_state.get("hosts", [])

        if action_name in RL_ACTION_TO_SERVICE:
            target_svc = RL_ACTION_TO_SERVICE[action_name]
            candidates = [h for h in hosts if h.get("primary_service") != target_svc]
            if candidates:
                victim = min(candidates, key=lambda h: h.get("traffic_load", 0))
                print(f"     Target host  : {victim['ip']} (host_idx={victim['host_idx']})")
                print(f"     Perubahan    : primary_service "
                      f"'{victim.get('primary_service','?')}' → '{target_svc}'")
                print(f"     Containers   : {_build_containers_for_host(target_svc, victim['host_idx'])}")
                print(f"     Svc list     : {SERVICE_SVC_MAP[target_svc]}")
            else:
                print(f"     Semua host sudah menjalankan '{target_svc}'. Tidak ada yang dimutasi.")

        elif action_name == "SCALE_DOWN":
            if len(hosts) > MIN_HOSTS:
                victim = min(hosts, key=lambda h: h.get("traffic_load", 0))
                print(f"     Hapus host   : {victim['ip']} "
                      f"(host_idx={victim['host_idx']}, traffic={victim.get('traffic_load',0)})")
                print(f"     Sisa host    : {len(hosts) - 1}")
            else:
                print(f"     Minimum host ({MIN_HOSTS}) tercapai. Skip.")

        elif action_name == "SCALE_UP":
            new_host = _generate_new_host(hosts)
            if new_host:
                print(f"     Host baru    : ip={new_host['ip']} mac={new_host['mac']}")
                print(f"     host_idx     : {new_host['host_idx']}")
                print(f"     primary_svc  : {new_host['primary_service']}")
                print(f"     Total host   : {len(hosts) + 1}")
            else:
                print("     Tidak bisa generate host baru (IP/MAC exhausted).")

        return True

    # ── Mode AKTIF ──────────────────────────────────────────────────────────
    if action_name == "NO_OP":
        print("[ORCH] NO_OP — tidak ada perubahan pada honeynet-state.json.")
        return False

    if not os.path.exists(STATE_FILE_PATH):
        print(f"[!] STATE FILE tidak ditemukan: {STATE_FILE_PATH}", file=sys.stderr)
        print(f"    Jalankan hdbscan-cluster.py (tanpa --regen-only) untuk inisialisasi.")
        return False

    try:
        with open(STATE_FILE_PATH, "r") as f:
            honeynet_state = json.load(f)
    except (json.JSONDecodeError, OSError) as e:
        print(f"[!] Gagal baca honeynet-state.json: {e}", file=sys.stderr)
        return False

    hosts    = honeynet_state.get("hosts", [])
    modified = False
    now_iso  = datetime.now().isoformat()

    # ── MUTATE actions ──────────────────────────────────────────────────────
    if action_name in RL_ACTION_TO_SERVICE:
        target_svc = RL_ACTION_TO_SERVICE[action_name]

        # Kandidat: host yang primary_service-nya bukan target_svc
        candidates = [h for h in hosts if h.get("primary_service") != target_svc]

        if not candidates:
            print(f"[ORCH] Semua {len(hosts)} host sudah menjalankan '{target_svc}'. "
                  "Tidak ada mutasi.")
        else:
            # Pilih host dengan traffic_load terendah (dampak terkecil)
            victim    = min(candidates, key=lambda h: h.get("traffic_load", 0))
            old_svc   = victim.get("primary_service", "unknown")
            host_idx  = victim["host_idx"]

            # Terapkan perubahan pada dict host (in-place)
            victim["primary_service"] = target_svc
            victim["svc"]             = SERVICE_SVC_MAP[target_svc]
            victim["containers"]      = _build_containers_for_host(target_svc, host_idx)
            victim["last_mutated_at"] = now_iso
            modified = True

            print(f"[ORCH] MUTATE host {victim['ip']} (host_idx={host_idx})")
            print(f"       primary_service : '{old_svc}' → '{target_svc}'")
            print(f"       svc list        : {victim['svc']}")
            print(f"       containers      : {victim['containers']}")

    # ── SCALE_DOWN ──────────────────────────────────────────────────────────
    elif action_name == "SCALE_DOWN":
        if len(hosts) <= MIN_HOSTS:
            print(f"[ORCH] Minimum host ({MIN_HOSTS}) sudah tercapai. Skip SCALE_DOWN.")
        else:
            # Hapus host dengan traffic_load terendah
            victim = min(hosts, key=lambda h: h.get("traffic_load", 0))
            hosts.remove(victim)
            honeynet_state["hosts"] = hosts
            modified = True

            print(f"[ORCH] SCALE_DOWN — dihapus: {victim['ip']} "
                  f"(host_idx={victim['host_idx']}, traffic={victim.get('traffic_load',0)})")
            print(f"       Sisa host: {len(hosts)}")

    # ── SCALE_UP ────────────────────────────────────────────────────────────
    elif action_name == "SCALE_UP":
        new_host = _generate_new_host(hosts)
        if new_host is None:
            print("[!] SCALE_UP gagal: tidak bisa generate host baru.", file=sys.stderr)
        else:
            hosts.append(new_host)
            honeynet_state["hosts"] = hosts
            modified = True

            print(f"[ORCH] SCALE_UP — host baru ditambahkan:")
            print(f"       ip={new_host['ip']}  mac={new_host['mac']}")
            print(f"       host_idx={new_host['host_idx']}  "
                  f"cluster_origin={new_host['cluster_origin']}")
            print(f"       primary_service={new_host['primary_service']}")
            print(f"       Total host sekarang: {len(hosts)}")

    # ── Tulis state file dan trigger regen ──────────────────────────────────
    if modified:
        # Update rl_metadata sebelum menulis
        _update_rl_metadata(
            honeynet_state,
            action_idx, action_name,
            current_vector, current_state_idx,
        )

        write_ok = _write_state_file_atomic(honeynet_state)
        if write_ok:
            _trigger_regen(action_name, current_vector, current_state_idx)
        else:
            print("[!] honeynet-state.json gagal ditulis — regen dibatalkan.",
                  file=sys.stderr)
            return False

    return modified


# ─── LOG KEPUTUSAN ────────────────────────────────────────────────────────────

def log_decision(
    vector:     list,
    state_idx:  int,
    action_idx: int,
    reward:     float = None,
) -> None:
    """
    Append satu baris JSON ke rl_decisions.log.
    reward diteruskan dari update_info["reward"] siklus ini sehingga log
    mencatat reward yang BENAR-BENAR diterima, bukan None.
    """
    os.makedirs(LOG_DIR, exist_ok=True)
    entry = {
        "timestamp":    datetime.now().isoformat(),
        "state_vector": vector,
        "state_idx":    state_idx,
        "action_idx":   action_idx,
        "action_name":  ACTIONS[action_idx],
        "reward":       round(reward, 4) if reward is not None else None,
    }
    try:
        with open(RL_LOG_PATH, "a") as f:
            f.write(json.dumps(entry) + "\n")
    except OSError as e:
        print(f"[!] Gagal tulis RL log: {e}", file=sys.stderr)


# ─── SATU SIKLUS RL ───────────────────────────────────────────────────────────

def run_one_cycle(cycle_num: int = 1) -> None:
    """
    Satu siklus penuh dengan reset-first pattern.

    Urutan eksekusi:
      [0]   reset_aggregator_window() — mulai window akumulasi bersih
      [0.5] time.sleep(DECISION_INTERVAL_SECONDS) — kumpulkan serangan
      [1]   GET /get_mdp_state — baca akumulasi
      [2]   update_q_table() — Bellman update retrospektif
      [3]   choose_action() — epsilon-greedy
      [4]   execute_orchestration() — DRY-RUN atau aktif
      [5]   simpan last_action.json — TANPA reset di sini
    """
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"\n{'─'*60}")
    print(f"  SIKLUS #{cycle_num:04d} | {ts}")
    print(f"{'─'*60}")

    # ── Step 0: Reset threat window ────────────────────────────────────────
    print(f"\n[0] Reset threat window (memulai window akumulasi bersih)...")
    reset_ok = reset_aggregator_window()
    if reset_ok:
        print(f"     Berhasil. Menunggu {DECISION_INTERVAL_SECONDS}s "
              "untuk akumulasi serangan...")
    else:
        print(f"     Gagal reset — window melanjutkan dari akumulasi sebelumnya.")

    # ── Step 0.5: Sleep ────────────────────────────────────────────────────
    time.sleep(DECISION_INTERVAL_SECONDS)

    # ── Step 1: Ambil state dari aggregator ───────────────────────────────
    print(f"\n[1] Mengambil state dari aggregator "
          f"(akumulasi {DECISION_INTERVAL_SECONDS}s terakhir)...")
    try:
        resp = requests.get(f"{AGGREGATOR_URL}/get_mdp_state", timeout=10)
        resp.raise_for_status()
        data           = resp.json()
        current_vector = data["vector"]
        res_status     = data.get("resource_status", "?")
        threat_raw     = data.get("debug_info", {}).get("threat_counts_raw", {})
        r_raw          = data.get("debug_info", {}).get("r_load_raw") or {}
    except requests.exceptions.ConnectionError:
        print("[!] Tidak bisa terhubung ke aggregator. "
              "Pastikan state_aggregator.py berjalan.")
        return
    except requests.exceptions.RequestException as e:
        print(f"[!] Error dari aggregator: {e}")
        return

    rload_label    = RLOAD_LABEL.get(current_vector[0], "?")
    services_label = ["HTTP", "SSH", "SMB", "RDP", "VNC"]
    threat_summary = " | ".join(
        f"{s}={'HIGH' if v else 'low '}"
        for s, v in zip(services_label, current_vector[1:])
    )

    print(f"     Vector       : {current_vector}")
    print(f"     R_load       : {current_vector[0]} ({rload_label}) "
          f"| L={r_raw.get('load_score', '?')}% "
          f"CPU={r_raw.get('raw_cpu_avg', '?')}% "
          f"RAM={r_raw.get('raw_ram_avg', '?')}%")
    print(f"     Threats      : {threat_summary}")
    print(f"     Raw counts   : {dict(threat_raw)}")
    print(f"     Resource src : {res_status}")

    # ── Step 2: Inisialisasi agen dan update Q-Table ──────────────────────
    print("\n[2] Update Q-Table (retrospektif dari siklus sebelumnya)...")
    agent             = QLearningAgent()
    current_state_idx, update_info = agent.update_q_table(current_vector)

    if update_info is None:
        print("     Cold start — tidak ada episode sebelumnya. Q-Update dilewati.")
        reward_this_cycle = None
    else:
        ui = update_info
        rb = ui["reward_breakdown"]
        print(f"     Episode sebelumnya : t={ui['prev_timestamp']}")
        print(f"     State sebelumnya   : {ui['prev_vector']} (idx={ui['prev_state_idx']})")
        print(f"     Aksi sebelumnya    : {ui['prev_action_name']}")
        print(f"     Reward breakdown:")
        print(f"       Hit        = {rb['hit']:>7.2f}  "
              f"(alpha x Hit   = {ALPHA_W} x {rb['hit']} = {ALPHA_W*rb['hit']:.2f})")
        print(f"       Cost       = {rb['cost']:>7.2f}  "
              f"(beta  x Cost  = {BETA_W} x {rb['cost']} = {BETA_W*rb['cost']:.2f})")
        print(f"       Crash      = {rb['crash']:>7d}  "
              f"(omega x Crash = {OMEGA_W} x {rb['crash']} = {OMEGA_W*rb['crash']:.2f})")
        print(f"       Efficiency = {rb['efficiency']:>7.2f}  "
              f"(delta x Eff   = {DELTA_W} x {rb['efficiency']} = {DELTA_W*rb['efficiency']:.2f})")
        print(f"     ─────────────────────────────────────────────────")
        print(f"     REWARD TOTAL       : R = {rb['total']:+.4f}")
        print(f"     Q-Update           : Q({ui['prev_state_idx']},{ui['prev_action_name']}) "
              f"{ui['old_q']:.4f} -> {ui['new_q']:.4f}  "
              f"(TD_err={ui['td_error']:.4f})")
        reward_this_cycle = ui["reward"]

    print(f"\n     State saat ini     : idx={current_state_idx}")
    print(f"     Q-values (state {current_state_idx:02d}): "
          f"{[round(float(q), 3) for q in agent.q_table[current_state_idx]]}")

    # ── Step 3: Pilih aksi dengan epsilon-greedy ──────────────────────────
    print(f"\n[3] Pemilihan aksi (epsilon-greedy, epsilon={EPSILON:.0%})...")
    action_idx, mode = agent.choose_action(current_state_idx)
    q_chosen = float(agent.q_table[current_state_idx, action_idx])

    print(f"     Mode        : {mode}")
    print(f"     Aksi dipilih: [{action_idx}] {ACTIONS[action_idx]}  "
          f"(Q={q_chosen:.4f})")

    # ── Step 4: Eksekusi orkestrasi ────────────────────────────────────────
    print(f"\n[4] Orkestrasi ({'DRY-RUN' if not ORCHESTRATION_ENABLED else 'AKTIF'})...")
    execute_orchestration(action_idx, current_vector, current_state_idx)

    # ── Step 5: Simpan last_action.json ───────────────────────────────────
    print("\n[5] Menyimpan last_action.json (tanpa reset — reset ada di awal siklus)...")
    os.makedirs(DATA_DIR, exist_ok=True)
    last_action_data = {
        "state_vector": current_vector,
        "action_idx":   int(action_idx),
        "action_name":  ACTIONS[action_idx],
        "state_idx":    current_state_idx,
        "timestamp":    datetime.now().isoformat(),
    }
    try:
        with open(LAST_ACTION_PATH, "w") as f:
            json.dump(last_action_data, f, indent=2)
        print(f"     Disimpan: {last_action_data}")
    except OSError as e:
        print(f"[!] Gagal simpan last_action.json: {e}")

    # Log keputusan dengan reward yang sebenarnya diterima
    log_decision(current_vector, current_state_idx, action_idx,
                 reward=reward_this_cycle)

    # ── Ringkasan siklus ──────────────────────────────────────────────────
    reward_str = (f"{reward_this_cycle:+.4f}" if reward_this_cycle is not None
                  else "(cold start)")
    print(f"\n{'─'*60}")
    print(f"  Siklus #{cycle_num:04d} selesai")
    print(f"    State  : {current_vector} -> idx={current_state_idx}")
    print(f"    Action : [{action_idx}] {ACTIONS[action_idx]}")
    print(f"    Reward : {reward_str}")
    print(f"    Berikutnya: reset window lalu tunggu {DECISION_INTERVAL_SECONDS}s")
    print(f"{'─'*60}")


# ─── ENTRY POINT ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    # Pastikan semua direktori yang dibutuhkan ada
    for d in [DATA_DIR, CONFIG_DIR, LOG_DIR]:
        os.makedirs(d, exist_ok=True)

    _mode_str = (
        f"LOOP ({DECISION_INTERVAL_SECONDS}s window per siklus)"
        if LOOP_MODE else "CRON (single-shot)"
    )

    print("=" * 60)
    print("  RL Controller — Q-Learning Agent  [reset-first pattern]")
    print("=" * 60)
    print(f"  Aggregator   : {AGGREGATOR_URL}")
    print(f"  Q-Table      : {Q_TABLE_PATH}")
    print(f"  State file   : {STATE_FILE_PATH}")
    print(f"  Regen script : {REGEN_SCRIPT}")
    print(f"  Last Action  : {LAST_ACTION_PATH}")
    print(f"  RL Log       : {RL_LOG_PATH}")
    print(f"  Mode         : {_mode_str}")
    print(f"  Orkestrasi   : {'AKTIF' if ORCHESTRATION_ENABLED else 'DRY-RUN (simulasi)'}")
    print(f"  epsilon-greedy : epsilon={EPSILON} | alpha={ALPHA} | gamma={GAMMA}")
    print(f"  Reward weights : alpha_w={ALPHA_W} | beta_w={BETA_W} "
          f"| omega_w={OMEGA_W} | delta_w={DELTA_W}")
    print(f"  Alur siklus    : reset -> sleep({DECISION_INTERVAL_SECONDS}s) "
          "-> observe -> update Q -> choose -> execute -> save")

    # Tampilkan ringkasan state file jika ada
    if os.path.exists(STATE_FILE_PATH):
        try:
            with open(STATE_FILE_PATH) as f:
                st = json.load(f)
            n_hosts  = len(st.get("hosts", []))
            gen_by   = st.get("generated_by", "?")
            last_upd = st.get("last_updated", "?")[:19]
            svc_dist = {}
            for h in st.get("hosts", []):
                ps = h.get("primary_service", "?")
                svc_dist[ps] = svc_dist.get(ps, 0) + 1
            print(f"  State file   : {n_hosts} host aktif | "
                  f"gen={gen_by} | updated={last_upd}")
            print(f"  Service dist : {svc_dist}")
        except Exception:
            pass
    else:
        print(f"  State file   : BELUM ADA — jalankan hdbscan-cluster.py untuk inisialisasi")

    print("=" * 60)

    if LOOP_MODE:
        cycle = 0
        try:
            while True:
                cycle += 1
                run_one_cycle(cycle)
                # Tidak ada time.sleep di sini.
                # Sleep sudah dilakukan di dalam run_one_cycle (Step 0.5).
        except KeyboardInterrupt:
            print("\n[*] RL Controller dihentikan (CTRL+C).")
            sys.exit(0)
    else:
        run_one_cycle(cycle_num=1)
