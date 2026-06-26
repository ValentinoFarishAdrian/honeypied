"""
hdbscan-cluster.py — Honeypot Orchestration Builder
=====================================================
Menjalankan nmap scan, HDBSCAN clustering, dan membangun konfigurasi
docker-compose (honeypied-run.yaml) berdasarkan profil jaringan nyata.

Dua mode operasi (via argparse):

  MODE INITIAL (tanpa flag):
    1. nmap scan jaringan → temukan host aktif
    2. HDBSCAN clustering berdasarkan OUI + service similarity
    3. Generate honeypot profile (IP, MAC, service) dari cluster
    4. Compose honeypied-run.yaml + nginx.conf + logstash.conf
    5. Tulis honeynet-state.json (persistent state untuk rl_controller)

    Jalankan: python3 hdbscan-cluster.py

  MODE REGEN (--regen-only):
    1. Baca honeynet-state.json (ditulis/dimodifikasi oleh rl_controller)
    2. Detect perubahan: bandingkan primary_service di state vs honeypied-run.yaml
    3. Jika tidak ada perubahan → exit tanpa rebuild (hemat resource)
    4. Jika ada perubahan → rebuild honeypied-run.yaml + nginx.conf
    5. Panggil docker compose up -d (reload container yang berubah)

    Jalankan: python3 hdbscan-cluster.py --regen-only

  MODE DRY-RUN (--regen-only --dry-run):
    Tampilkan perubahan yang AKAN terjadi tanpa menulis file apapun.
    Berguna untuk validasi sebelum menjalankan regen sungguhan.

    Jalankan: python3 hdbscan-cluster.py --regen-only --dry-run

Output utama:
  /honeypied-run.yaml            — docker-compose untuk seluruh honeypot stack
  /data/nginx_hostN/nginx.conf   — konfigurasi nginx per virtual host
  /data/logstash/logstash.conf   — konfigurasi logstash input
  /opt/honeypied/config/honeynet-state.json — persistent state untuk rl_controller

honeynet-state.json schema v1.1:
  Berisi profil setiap virtual honeypot host: ip, mac, oui, cluster_origin,
  primary_service, svc list, containers dict, traffic_load, dan rl_metadata.
  Digunakan oleh rl_controller.py untuk read states dan write changes.
"""

import argparse
import json
import math
import os
import random
import secrets
import subprocess
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime

import hdbscan
import numpy as np
from dotenv import load_dotenv
from libnmap.parser import NmapParser
from libnmap.process import NmapProcess
from ruamel.yaml import YAML

# ─── ARGUMENT PARSING ─────────────────────────────────────────────────────────

parser = argparse.ArgumentParser(
    description="Honeypot Orchestration Builder — HDBSCAN Clustering + Docker Compose"
)
parser.add_argument(
    "--regen-only",
    action="store_true",
    default=False,
    help="Regen honeypied-run.yaml dari honeynet-state.json tanpa nmap scan ulang",
)
parser.add_argument(
    "--dry-run",
    action="store_true",
    default=False,
    help="(dengan --regen-only) Tampilkan perubahan tanpa menulis file apapun",
)
args = parser.parse_args()

if args.dry_run and not args.regen_only:
    print("[!] --dry-run hanya bisa digunakan bersama --regen-only")
    sys.exit(1)

# ─── KONFIGURASI ──────────────────────────────────────────────────────────────

load_dotenv("honeypied.env")

honeynet_addr        = os.environ["HONEYPIED_HPOT_SUBNET"]
honeynet_scan_ip     = os.environ["HONEYPIED_SCANHOST_IPADDR"]
max_cluster_amount   = int(os.environ["HONEYPIED_MAX_CLUSTER"])
hpot_host_ratio      = float(os.environ["HONEYPIED_HPOT_HOST_RATIO"])
hpot_interface       = os.environ.get("HONEYPIED_HPOT_INTERFACE", "")

YAML_OUTPUT_PATH  = os.path.join(os.path.dirname(os.path.abspath(__file__)), "honeypied-run.yaml")
STATE_FILE_PATH   = "/opt/honeypied/config/honeynet-state.json"
DOCKER_COMPOSE_BIN = "docker"   # atau "docker-compose" tergantung instalasi


# ─── HELPER FUNCTIONS ─────────────────────────────────────────────────────────

def mkdir_and_set_ownership(path: str) -> None:
    """Buat direktori dan set ownership ke uid=gid=2000 (T-Pot honeypot user)."""
    os.makedirs(path, exist_ok=True)
    os.chown(path, 2000, 2000)
    os.chmod(path, 0o770)


def _determine_primary_service(svc_list: list) -> str:
    """
    Tentukan primary_service dari svc list hasil profiling / honeynet-state.

    Urutan prioritas (dari atas ke bawah, sesuai threat surface yang dicakup):
      http      — Snare/Tanner (web honeypot, paling banyak traffic)
      smb       — qhoneypots microsoft-ds (SMB, sering dipakai ransomware)
      rdp       — qhoneypots ms-wbt-server
      vnc       — qhoneypots vnc
      ssh_only  — hanya cowrie (fallback, tidak ada primary container)
    """
    svc_names = {s["name"] for s in svc_list}

    if "http" in svc_names or "https" in svc_names:
        return "http"
    if "microsoft-ds" in svc_names:
       # qhoneypots bisa melayani SMB+RDP+VNC sekaligus di satu container
        return "smb"
    if "ms-wbt-server" in svc_names:
        return "rdp"
    if "vnc" in svc_names:
        return "vnc"
    return "ssh_only"


def _build_containers_state(primary_service: str, host_idx: int) -> dict:
    """
    Bangun dict 'containers' untuk honeynet-state.json schema v1.1.

    Mapping:
      http     → snare + tanner stack (5 containers)
      ssh_only → tidak ada primary, hanya cowrie (bonus)
      smb/rdp/vnc → qhoneypots_hostN (1 container, melayani semua TCP service)

    Args:
        primary_service: nilai dari _determine_primary_service()
        host_idx: angka urut host (1-based, sesuai penamaan nginx_host1 dst)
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
        primary = [f"qhoneypots_host{host_idx}"]
    else:
        primary = []

    return {"proxy": proxy, "primary": primary, "bonus": bonus}


def _write_honeynet_state(
    hpot_profile:    list,
    real_host_count: int,
    clusters_found:  int,
) -> None:
    """
    Tulis honeynet-state.json setelah initial run selesai.

    Dipanggil HANYA pada initial run (bukan --regen-only).
    honeynet-state.json ini menjadi persistent state yang dibaca dan ditulis
    oleh rl_controller.py untuk setiap keputusan MUTATE/SCALE.

    Args:
        hpot_profile:    list profil honeypot dari HONEYPOT PROFILE GENERATION
        real_host_count: jumlah host nyata yang di-scan nmap (sebelum hpot ditambahkan)
        clusters_found:  jumlah cluster unik hasil HDBSCAN
    """
    now_iso = datetime.now().isoformat()

    hosts_state = []
    for host_idx, hpot in enumerate(hpot_profile):
        idx         = host_idx + 1   # 1-based, sesuai container naming
        primary_svc = _determine_primary_service(hpot["svc"])
        containers  = _build_containers_state(primary_svc, idx)

        host_entry = {
            "host_idx":            idx,
            "id":                  hpot["id"],
            "ip":                  hpot["ip"],
            "mac":                 hpot["mac"],
            "oui":                 hpot["oui"],
            "cluster_origin":      hpot.get("cluster_origin", 0),
            "status":              "running",
            "primary_service":     primary_svc,
            "svc":                 hpot["svc"],
            "containers":          containers,
            "traffic_load":        0,
            "alert_count_session": 0,
            "last_mutated_at":     None,
        }
        hosts_state.append(host_entry)

    honeynet_state = {
        "schema_version":  "1.1",
        "generated_at":    now_iso,
        "generated_by":    "hdbscan-cluster",
        "last_updated":    now_iso,
        "last_updated_by": "hdbscan-cluster",

        "network": {
            "subnet":          honeynet_addr,
            "interface":       hpot_interface,
            "scan_host_ip":    honeynet_scan_ip,
            "hpot_host_ratio": hpot_host_ratio,
        },

        "clustering": {
            "algorithm":          "HDBSCAN",
            "real_hosts_scanned": real_host_count,
            "clusters_found":     clusters_found,
            "hpot_count_initial": len(hpot_profile),
            "run_timestamp":      now_iso,
        },

        "hosts": hosts_state,

        "rl_metadata": {
            "total_decisions":    0,
            "last_action_idx":    None,
            "last_action_name":   None,
            "last_action_at":     None,
            "last_state_vector":  None,
            "last_state_idx":     None,
            "orchestration_mode": "dry_run",
            "q_table_path":       "/opt/honeypied/data/q_table.npy",
        },
    }

    os.makedirs(os.path.dirname(STATE_FILE_PATH), exist_ok=True)
    tmp_path = STATE_FILE_PATH + ".tmp"
    with open(tmp_path, "w") as f:
        json.dump(honeynet_state, f, indent=4)
    os.replace(tmp_path, STATE_FILE_PATH)
    os.chown(STATE_FILE_PATH, 1000, 1000)

    print(f"[*] honeynet-state.json ditulis: {len(hosts_state)} host profil")
    print(f"    Path: {STATE_FILE_PATH}")


def _load_hpot_profile_from_state() -> tuple:
    """
    Baca honeynet-state.json dan rekonstruksi hpot_profile untuk --regen-only.

    hpot_profile format identik dengan output HONEYPOT PROFILE GENERATION:
      [{'id', 'ip', 'mac', 'oui', 'svc', 'cluster_origin'}, ...]
    Host diurutkan berdasarkan host_idx agar enumerate() menghasilkan
    penamaan container yang konsisten (nginx_host1, nginx_host2, ...).

    Returns:
        (hpot_profile, honeynet_state_dict)
    """
    if not os.path.exists(STATE_FILE_PATH):
        print(f"[!] honeynet-state.json tidak ditemukan: {STATE_FILE_PATH}")
        print("    Jalankan hdbscan-cluster.py (tanpa flag) terlebih dahulu.")
        sys.exit(1)

    try:
        with open(STATE_FILE_PATH) as f:
            state = json.load(f)
    except (json.JSONDecodeError, OSError) as e:
        print(f"[!] Gagal baca honeynet-state.json: {e}")
        sys.exit(1)

    hosts = state.get("hosts", [])
    if not hosts:
        print("[!] honeynet-state.json tidak berisi host. Cek file.")
        sys.exit(1)

    # Urutkan berdasarkan host_idx agar enumerate menghasilkan urutan yang benar
    hosts_sorted = sorted(hosts, key=lambda h: h.get("host_idx", 0))

    hpot_profile = []
    for h in hosts_sorted:
        profile = {
            "id":             h["id"],
            "ip":             h["ip"],
            "mac":            h["mac"],
            "oui":            h["oui"],
            "svc":            h["svc"],
            "cluster_origin": h.get("cluster_origin", 0),
            # host_idx disimpan untuk referensi, tapi composing menggunakan enumerate
            "_host_idx":      h.get("host_idx", 0),
        }
        hpot_profile.append(profile)

    schema_ver = state.get("schema_version", "?")
    n_hosts    = len(hpot_profile)
    last_upd   = state.get("last_updated", "?")[:19]
    last_by    = state.get("last_updated_by", "?")
    print(f"[REGEN] Loaded honeynet-state.json (schema={schema_ver})")
    print(f"        {n_hosts} hosts | last_updated={last_upd} by {last_by}")

    rl_meta = state.get("rl_metadata", {})
    if rl_meta.get("last_action_name"):
        print(f"        Last RL action: {rl_meta['last_action_name']} "
              f"at {str(rl_meta.get('last_action_at','?'))[:19]}")

    return hpot_profile, state


def _detect_compose_changes(hpot_profile: list) -> list:
    """
    Deteksi perubahan antara honeynet-state.json dan honeypied-run.yaml saat ini.
    Implementasi Gambar 3.15: "Check 'service' field" sebelum memutuskan rebuild.

    Metode (berbasis SERVICE TYPE, bukan container list):
      1. Baca honeypied-run.yaml yang sedang berjalan (jika ada)
      2. Tentukan service type aktual dari container yang ADA di compose
      3. Bandingkan dengan primary_service yang diharapkan dari hpot_profile
      4. Detect juga penambahan/penghapusan host (SCALE_UP/DOWN)

    Mengapa tidak membandingkan container list dari depends_on?
      nginx_hostN hanya depends_on snare_hostN secara langsung, bukan full tanner stack.
      Perbandingan depends_on vs containers.primary akan selalu berbeda untuk HTTP hosts.
      Pendekatan service TYPE lebih akurat dan tidak menghasilkan false positive.

    Returns:
        list of change description strings (kosong = tidak ada perubahan)
    """
    # smb, rdp, vnc semuanya menggunakan qhoneypots — dianggap setara untuk deteksi
    QHONEYPOTS_GROUP = {"smb", "rdp", "vnc"}

    def _svc_from_compose(host_num: str, services: dict) -> str:
        """Tentukan service type dari container yang ada di compose untuk host_num."""
        if f"snare_host{host_num}" in services:
            return "http"
        elif f"qhoneypots_host{host_num}" in services:
            return "smb"   # representatif untuk qhoneypots group
        else:
            return "ssh_only"

    def _svc_equivalent(s1: str, s2: str) -> bool:
        """Cek apakah dua service dianggap setara (smb/rdp/vnc semua pakai qhoneypots)."""
        if s1 in QHONEYPOTS_GROUP and s2 in QHONEYPOTS_GROUP:
            return True
        return s1 == s2

    changes = []

    # Jika YAML belum ada, ini adalah initial run — pasti "berubah"
    if not os.path.exists(YAML_OUTPUT_PATH):
        changes.append("honeypied-run.yaml belum ada (initial state)")
        return changes

    try:
        yaml_r = YAML()
        with open(YAML_OUTPUT_PATH) as f:
            existing = yaml_r.load(f)
        existing_services = existing.get("services", {})
    except Exception as e:
        changes.append(f"Gagal parse honeypied-run.yaml: {e}")
        return changes

    # Bangun expected: nginx_hostN → primary_service dari hpot_profile
    expected_svc = {}
    expected_hosts = set()
    for host_idx, hpot in enumerate(hpot_profile):
        idx  = host_idx + 1
        name = f"nginx_host{idx}"
        expected_svc[name]  = _determine_primary_service(hpot["svc"])
        expected_hosts.add(name)

    # Bangun actual: nginx_hostN → service type dari container yang ADA di compose
    actual_svc   = {}
    actual_hosts = set()
    for svc_name in existing_services:
        if not svc_name.startswith("nginx_host"):
            continue
        host_num = svc_name.replace("nginx_host", "")
        actual_svc[svc_name]  = _svc_from_compose(host_num, existing_services)
        actual_hosts.add(svc_name)

    # 1. Deteksi SCALE change (penambahan/penghapusan host)
    if expected_hosts != actual_hosts:
        added   = expected_hosts - actual_hosts
        removed = actual_hosts - expected_hosts
        if added:
            changes.append(f"Host baru ditambahkan: {sorted(added)}")
        if removed:
            changes.append(f"Host dihapus: {sorted(removed)}")

    # 2. Deteksi MUTATE change (perubahan service type per host)
    for nginx_name in expected_svc:
        if nginx_name not in actual_svc:
            continue   # sudah tercakup oleh SCALE detection di atas
        exp = expected_svc[nginx_name]
        act = actual_svc[nginx_name]
        if not _svc_equivalent(exp, act):
            changes.append(
                f"{nginx_name}: service berubah '{act}' → '{exp}'"
            )

    return changes


def _trigger_docker_reload() -> None:
    """
    Panggil docker compose up -d setelah regen berhasil.
    Hanya container yang berubah (atau baru) yang akan direstart oleh Docker.
    """
    print("\n[REGEN] Memulai docker compose reload...")
    try:
        result = subprocess.run(
            [DOCKER_COMPOSE_BIN, "compose", "-f", YAML_OUTPUT_PATH,
             "up", "-d", "--remove-orphans"],
            capture_output=True,
            text=True,
            timeout=300,
        )
        if result.returncode == 0:
            print("[REGEN] Docker compose reload berhasil.")
            if result.stdout.strip():
                for line in result.stdout.strip().split("\n"):
                    print(f"  [docker] {line}")
        else:
            print(f"[!] Docker compose gagal (exit {result.returncode}):")
            if result.stderr:
                print(f"    {result.stderr.strip()}")
            print(f"    Jalankan manual: docker compose -f {YAML_OUTPUT_PATH} up -d")
    except subprocess.TimeoutExpired:
        print("[!] Docker compose timeout (>300s).")
        print(f"    Jalankan manual: docker compose -f {YAML_OUTPUT_PATH} up -d")
    except FileNotFoundError:
        print(f"[!] '{DOCKER_COMPOSE_BIN} compose' tidak ditemukan.")
        print(f"    Jalankan manual: docker compose -f {YAML_OUTPUT_PATH} up -d")


# ─── DISPLAY HELPER FUNCTIONS ─────────────────────────────────────────────────

def _print_cluster_detail(cluster_data: dict, hpot_per_cluster: int) -> None:
    """
    Tampilkan tabel detail setiap cluster hasil HDBSCAN sebelum profiling.

    Membedakan:
      - Cluster utama : ukuran ≥ 2 (hasil HDBSCAN asli)
      - Singleton     : ukuran = 1 (noise point yang dikonversi menjadi cluster unik)

    Setiap cluster utama akan menghasilkan min(hpot_per_cluster, ukuran) honeypot.
    Singleton menghasilkan 1 honeypot (tidak bisa lebih).

    Args:
        cluster_data    : dict {cluster_id: [host, ...]} setelah noise conversion
        hpot_per_cluster: nilai HONEYPIED_MAX_CLUSTER (host per cluster)
    """
    W_CID = 11
    W_N   = 5
    W_OUI = 32
    W_SVC = 35

    sep_top = (
        "  ┌" + "─"*W_CID + "┬" + "─"*W_N + "┬" + "─"*W_OUI + "┬" + "─"*W_SVC + "┐"
    )
    sep_mid = (
        "  ├" + "─"*W_CID + "┼" + "─"*W_N + "┼" + "─"*W_OUI + "┼" + "─"*W_SVC + "┤"
    )
    sep_bot = (
        "  └" + "─"*W_CID + "┴" + "─"*W_N + "┴" + "─"*W_OUI + "┴" + "─"*W_SVC + "┘"
    )

    def row(cid_str, n_str, oui_str, svc_str):
        return (
            f"  │{cid_str:^{W_CID}}"
            f"│{n_str:^{W_N}}"
            f"│ {oui_str:<{W_OUI-1}}"
            f"│ {svc_str:<{W_SVC-1}}│"
        )

    print("\n[HDBSCAN] Detail cluster yang ditemukan:\n")
    print(sep_top)
    print(row("  Cluster  ", "Host", "  OUI Dominan", "  Services Terdeteksi"))
    print(sep_mid)

    utama_ids    = sorted(cid for cid, hosts in cluster_data.items() if len(hosts) >= 2)
    singleton_ids = sorted(cid for cid, hosts in cluster_data.items() if len(hosts) == 1)

    total_hosts   = 0
    total_hpot    = 0

    for cid in utama_ids:
        hosts = cluster_data[cid]
        n     = len(hosts)
        total_hosts += n

        # OUI distribution
        oui_cnt  = Counter(h["oui"] for h in hosts)
        oui_parts = [f"{oui}(×{c})" for oui, c in oui_cnt.most_common(3)]
        if len(oui_cnt) > 3:
            oui_parts.append(f"+{len(oui_cnt)-3}")
        oui_str = ", ".join(oui_parts)

        # Non-SSH services
        svcs = sorted({
            s["name"] for h in hosts for s in h["svc"]
            if s["name"] not in ("ssh", "unknown")
        })
        svc_str = ", ".join(svcs) if svcs else "(ssh only)"

        n_gen     = min(hpot_per_cluster, n)
        total_hpot += n_gen
        cid_label  = f"Cluster {cid:>2}"

        print(row(cid_label, str(n), oui_str, svc_str))

    if singleton_ids:
        print(sep_mid)
        # Kelompokkan semua singleton menjadi satu baris ringkasan
        all_sing_oui = Counter(
            h["oui"]
            for cid in singleton_ids
            for h in cluster_data[cid]
        )
        n_sing     = len(singleton_ids)
        total_hosts += n_sing
        total_hpot  += n_sing   # 1 per singleton

        oui_parts = [f"{oui}(×{c})" for oui, c in all_sing_oui.most_common(3)]
        if len(all_sing_oui) > 3:
            oui_parts.append(f"+{len(all_sing_oui)-3}")

        print(row(
            f"Singleton",
            str(n_sing),
            ", ".join(oui_parts),
            "(varied — 1 host masing-masing)"
        ))

    print(sep_bot)
    print(
        f"\n  Ringkasan  :  {total_hosts} host nyata  │  "
        f"{len(utama_ids)} cluster utama  │  "
        f"{len(singleton_ids)} singleton"
    )
    print(
        f"  Akan dibuat:  {total_hpot} honeypot host  "
        f"({hpot_per_cluster} per cluster utama, 1 per singleton)"
    )
    print()


def _print_profile_table(hpot_profile: list) -> None:
    """
    Tampilkan tabel profil honeypot host yang akan di-deploy
    dalam honeypied-run.yaml dan disimpan di honeynet-state.json.

    Kolom: IDX | IP | MAC | Service (Primary) | Cluster

    Args:
        hpot_profile: list profil hasil HONEYPOT PROFILE GENERATION
    """
    if not hpot_profile:
        return

    W_IDX = 4
    W_IP  = 17
    W_MAC = 19
    W_SVC = 17
    W_CID = 7

    sep_top = (
        "  ┌" + "─"*W_IDX + "┬" + "─"*W_IP + "┬" + "─"*W_MAC
        + "┬" + "─"*W_SVC + "┬" + "─"*W_CID + "┐"
    )
    sep_mid = (
        "  ├" + "─"*W_IDX + "┼" + "─"*W_IP + "┼" + "─"*W_MAC
        + "┼" + "─"*W_SVC + "┼" + "─"*W_CID + "┤"
    )
    sep_bot = (
        "  └" + "─"*W_IDX + "┴" + "─"*W_IP + "┴" + "─"*W_MAC
        + "┴" + "─"*W_SVC + "┴" + "─"*W_CID + "┘"
    )

    def row(idx_s, ip_s, mac_s, svc_s, cid_s):
        return (
            f"  │{idx_s:^{W_IDX}}"
            f"│ {ip_s:<{W_IP-1}}"
            f"│ {mac_s:<{W_MAC-1}}"
            f"│ {svc_s:<{W_SVC-1}}"
            f"│{cid_s:^{W_CID}}│"
        )

    print("[PROFILE] Tabel host yang akan di-deploy (honeynet-state.json + honeypied-run.yaml):\n")
    print(sep_top)
    print(row("IDX", "IP", "MAC", "Service (Primary)", "Cluster"))
    print(sep_mid)

    prev_cluster = None
    svc_dist     = Counter()

    for host_idx, hpot in enumerate(hpot_profile):
        idx     = host_idx + 1
        ip      = hpot["ip"]
        mac     = hpot["mac"]
        primary = _determine_primary_service(hpot["svc"])
        cid     = hpot.get("cluster_origin", "?")

        # Tambahkan separator visual antar cluster
        if prev_cluster is not None and cid != prev_cluster:
            print(sep_mid)
        prev_cluster = cid

        svc_dist[primary] += 1
        print(row(str(idx), ip, mac, primary, str(cid)))

    print(sep_bot)

    # ── Distribusi service ─────────────────────────────────────────
    print()
    print(f"  Total  : {len(hpot_profile)} honeypot host\n")
    print("  Distribusi service:")
    for svc, cnt in sorted(svc_dist.items(), key=lambda x: -x[1]):
        bar = "█" * cnt
        print(f"    {svc:<14}  {cnt:>2}  {bar}")
    print()


# ─── COMPOSING FUNCTION ───────────────────────────────────────────────────────

def run_composing(hpot_profile: list, dry_run: bool = False) -> None:
    """
    Bangun seluruh konfigurasi docker-compose dari hpot_profile.

    Dipanggil dari dua jalur:
      - Initial run: setelah profiling selesai
      - --regen-only: setelah hpot_profile direkonstruksi dari state

    Menghasilkan:
      - honeypied-run.yaml (YAML_OUTPUT_PATH)
      - /data/nginx_hostN/nginx.conf per host
      - /data/logstash/logstash.conf
      - /data/tanner_hostN/config.yaml (hanya jika belum ada — preserve existing)

    Args:
        hpot_profile: list profil host [{id, ip, mac, oui, svc, cluster_origin}]
        dry_run:      jika True, tidak menulis file apapun (preview only)
    """
    if dry_run:
        print("\n[DRY-RUN] Preview composing — tidak ada file yang ditulis:\n")

    yaml = YAML()
    yaml.preserve_quotes = True
    with open("docker-compose-template.yaml") as f:
        data = yaml.load(f)

    container_idx    = list(data["services"]).index("tpotinit") + 1
    to_logstash_conf = []

    for host_idx, hpot in enumerate(hpot_profile):
        idx = host_idx + 1   # 1-based naming

        # ── Tambahkan network internal per host ──────────────────────────────
        data["networks"][f"internal_host{idx}"] = None

        # ── Nginx-as-Honeypot-Host (NaHH) container ─────────────────────────
        cur_nginx = {
            "container_name": f"nginx_host{idx}",
            "restart":        "always",
            "depends_on":     {"tpotinit": {"condition": "service_healthy"}},
            "tmpfs": [
                "/var/tmp/nginx/client_body", "/var/tmp/nginx/proxy",
                "/var/tmp/nginx/fastcgi",     "/var/tmp/nginx/uwsgi",
                "/var/tmp/nginx/scgi",        "/run",
                "/var/lib/nginx/tmp:uid=100,gid=82",
                "/var/cache/nginx",           "/tmp",
            ],
            "cap_add":    ["NET_BIND_SERVICE"],
            "user":       "2000:2000",
            "tty":        True,
            "networks": {
                f"internal_host{idx}": None,
                "external_hosts": {
                    "mac_address": hpot["mac"],
                    "ipv4_address": hpot["ip"],
                },
            },
            "image":       "nginx:stable-alpine",
            "volumes": [
                f"${{TPOT_DATA_PATH}}/nginx_host{idx}/nginx.conf:/etc/nginx/nginx.conf:ro",
                f"${{TPOT_DATA_PATH}}/nginx_host{idx}/log/:/var/log/nginx/:rw",
            ],
            "pull_policy": "${TPOT_PULL_POLICY}",
            "read_only":   True,
        }
        data["services"].insert(container_idx, f"nginx_host{idx}", cur_nginx)
        container_idx += 1
        nginx_conf = []

        if not dry_run:
            mkdir_and_set_ownership(f"/data/nginx_host{idx}/")
            mkdir_and_set_ownership(f"/data/nginx_host{idx}/log")

        # Logstash entry untuk nginx access log
        to_logstash_conf.append(
            "  file {\n"
            f'    path => ["/data/nginx_host{idx}/log/access.log"]\n'
            f'    codec => json\n'
            f'    type => "nginx_host{idx}"\n'
            f'    add_field => {{\n'
            f'      "host_group" => "host{idx}"\n'
            f'      "container_group" => "nginx"\n'
            "    }\n"
            "  }\n\n"
        )

        container_composed = {
            "snare": False, "cowrie": False, "qhoneypots": False
        }

        for service in hpot["svc"]:

            # ── Unknown service ──────────────────────────────────────────────
            if "name" not in service:
                nginx_conf.append((None, service["port"].split("/")[0]))

            # ── Snare + Tanner (HTTP) ────────────────────────────────────────
            elif service["name"] == "http":
                if container_composed["snare"]:
                    nginx_conf.append(
                        (f"snare_host{idx}:80", service["port"].split("/")[0])
                    )
                    continue

                # tanner-redis
                data["services"].insert(container_idx, f"tanner_redis_host{idx}", {
                    "container_name": f"tanner_redis_host{idx}",
                    "restart":        "always",
                    "depends_on":     {"tpotinit": {"condition": "service_healthy"}},
                    "tty":            True,
                    "networks":       {f"internal_host{idx}": None},
                    "image":          "${TPOT_REPO}/redis:${TPOT_VERSION}",
                    "pull_policy":    "${TPOT_PULL_POLICY}",
                    "read_only":      True,
                })
                container_idx += 1

                # tanner-phpox
                data["services"].insert(container_idx, f"tanner_phpox_host{idx}", {
                    "container_name": f"tanner_phpox_host{idx}",
                    "restart":        "always",
                    "depends_on":     {"tpotinit": {"condition": "service_healthy"}},
                    "tty":            True,
                    "networks":       {f"internal_host{idx}": None},
                    "image":          "${TPOT_REPO}/phpox:${TPOT_VERSION}",
                    "pull_policy":    "${TPOT_PULL_POLICY}",
                    "read_only":      True,
                })
                container_idx += 1

                # tanner-api
                data["services"].insert(container_idx, f"tanner_api_host{idx}", {
                    "container_name": f"tanner_api_host{idx}",
                    "restart":        "always",
                    "depends_on":     [f"tanner_redis_host{idx}"],
                    "tmpfs":          [f"/tmp/tanner:uid=2000,gid=2000"],
                    "tty":            True,
                    "networks":       {f"internal_host{idx}": None},
                    "image":          "${TPOT_REPO}/tanner:${TPOT_VERSION}",
                    "pull_policy":    "${TPOT_PULL_POLICY}",
                    "read_only":      True,
                    "volumes": [
                        f"${{TPOT_DATA_PATH}}/tanner_host{idx}/config.yaml:/opt/tanner/data/config.yaml:ro",
                        f"${{TPOT_DATA_PATH}}/tanner_host{idx}/log:/var/log/tanner",
                    ],
                    "command": "tannerapi",
                })
                container_idx += 1

                # tanner
                data["services"].insert(container_idx, f"tanner_host{idx}", {
                    "container_name": f"tanner_host{idx}",
                    "restart":        "always",
                    "depends_on":     [f"tanner_api_host{idx}", f"tanner_phpox_host{idx}"],
                    "tmpfs":          [f"/tmp/tanner:uid=2000,gid=2000"],
                    "tty":            True,
                    "networks":       {f"internal_host{idx}": None},
                    "image":          "${TPOT_REPO}/tanner:${TPOT_VERSION}",
                    "pull_policy":    "${TPOT_PULL_POLICY}",
                    "command":        "tanner",
                    "read_only":      True,
                    "volumes": [
                        f"${{TPOT_DATA_PATH}}/tanner_host{idx}/config.yaml:/opt/tanner/data/config.yaml:ro",
                        f"${{TPOT_DATA_PATH}}/tanner_host{idx}/log:/var/log/tanner",
                        f"${{TPOT_DATA_PATH}}/tanner_host{idx}/files:/opt/tanner/files",
                    ],
                })
                container_idx += 1

                # snare
                data["services"].insert(container_idx, f"snare_host{idx}", {
                    "container_name": f"snare_host{idx}",
                    "restart":        "always",
                    "depends_on":     [f"tanner_host{idx}"],
                    "tty":            True,
                    "networks":       {f"internal_host{idx}": None},
                    "command": (
                        f"sh -c \"snare --tanner tanner_host{idx} "
                        "--debug true --auto-update false "
                        f"--host-ip 0.0.0.0 --port 80 "
                        f"--page-dir $(shuf -i 1-10 -n 1)\"\n"
                    ),
                    "image":       "${TPOT_REPO}/snare:${TPOT_VERSION}",
                    "pull_policy": "${TPOT_PULL_POLICY}",
                })
                container_idx += 1

                if not dry_run:
                    mkdir_and_set_ownership(f"/data/tanner_host{idx}")
                    mkdir_and_set_ownership(f"/data/tanner_host{idx}/log")
                    mkdir_and_set_ownership(f"/data/tanner_host{idx}/files")

                    # Tulis tanner config HANYA jika belum ada (preserve existing)
                    tanner_cfg_path = f"/data/tanner_host{idx}/config.yaml"
                    if not os.path.exists(tanner_cfg_path):
                        with open("tanner-template.yaml", "r") as f_t:
                            cfg = f_t.read()
                        cfg = cfg.replace("host1", f"host{idx}")
                        with open(tanner_cfg_path, "w") as f_t:
                            f_t.write(cfg)
                        os.chown(tanner_cfg_path, 2000, 2000)
                    else:
                        print(f"  [skip] tanner_host{idx}/config.yaml sudah ada — tidak ditimpa")

                to_logstash_conf.append(
                    "  file {\n"
                    f'    path => ["/data/tanner_host{idx}/log/tanner_report.json"]\n'
                    f'    codec => json\n'
                    f'    type => "tanner_host{idx}"\n'
                    f'    add_field => {{ "host_group" => "host{idx}" }}\n'
                    "  }\n\n"
                )

                data["services"][f"nginx_host{idx}"]["depends_on"].update(
                    {f"snare_host{idx}": {"condition": "service_started"}}
                )
                nginx_conf.append((f"snare_host{idx}:80", service["port"].split("/")[0]))
                container_composed["snare"] = True

            # ── Cowrie (SSH) ─────────────────────────────────────────────────
            elif service["name"] == "ssh":
                if container_composed["cowrie"]:
                    nginx_conf.append(
                        (f"cowrie_host{idx}:22", service["port"].split("/")[0])
                    )
                    continue

                data["services"].insert(container_idx, f"cowrie_host{idx}", {
                    "container_name": f"cowrie_host{idx}",
                    "restart":        "always",
                    "depends_on":     {"tpotinit": {"condition": "service_healthy"}},
                    "tmpfs": [
                        f"/tmp/cowrie:uid=2000,gid=2000",
                        f"/tmp/cowrie/data:uid=2000,gid=2000",
                    ],
                    "networks":    [f"internal_host{idx}"],
                    "image":       "${TPOT_REPO}/cowrie:${TPOT_VERSION}",
                    "pull_policy": "${TPOT_PULL_POLICY}",
                    "read_only":   True,
                    "volumes": [
                        f"${{TPOT_DATA_PATH}}/cowrie_host{idx}/downloads:/home/cowrie/cowrie/dl",
                        f"${{TPOT_DATA_PATH}}/cowrie_host{idx}/keys:/home/cowrie/cowrie/etc",
                        f"${{TPOT_DATA_PATH}}/cowrie_host{idx}/log:/home/cowrie/cowrie/log",
                        f"${{TPOT_DATA_PATH}}/cowrie_host{idx}/log/tty:/home/cowrie/cowrie/log/tty",
                    ],
                })
                container_idx += 1

                if not dry_run:
                    mkdir_and_set_ownership(f"/data/cowrie_host{idx}")
                    mkdir_and_set_ownership(f"/data/cowrie_host{idx}/downloads")
                    mkdir_and_set_ownership(f"/data/cowrie_host{idx}/keys")
                    mkdir_and_set_ownership(f"/data/cowrie_host{idx}/log")
                    mkdir_and_set_ownership(f"/data/cowrie_host{idx}/log/tty")

                to_logstash_conf.append(
                    "  file {\n"
                    f'    path => ["/data/cowrie_host{idx}/log/cowrie.json"]\n'
                    f'    codec => json\n'
                    f'    type => "cowrie_host{idx}"\n'
                    f'    add_field => {{ "host_group" => "host{idx}" }}\n'
                    "  }\n\n"
                )
                data["services"][f"nginx_host{idx}"]["depends_on"].update(
                    {f"cowrie_host{idx}": {"condition": "service_started"}}
                )
                nginx_conf.append((f"cowrie_host{idx}:22", service["port"].split("/")[0]))
                container_composed["cowrie"] = True

            # ── Qhoneypots (SMB / RDP / VNC) ─────────────────────────────────
            elif (
                service["port"].split("/")[1] == "tcp"
                and service["name"] in ("microsoft-ds", "vnc", "ms-wbt-server")
            ):
                if container_composed["qhoneypots"]:
                    port_map = {
                        "microsoft-ds":  (f"qhoneypots_host{idx}:445", "445"),
                        "vnc":           (f"qhoneypots_host{idx}:5900", "5900"),
                        "ms-wbt-server": (f"qhoneypots_host{idx}:3389", "3389"),
                    }
                    upstream, _ = port_map[service["name"]]
                    nginx_conf.append((upstream, service["port"].split("/")[0]))
                    continue

                data["services"].insert(container_idx, f"qhoneypots_host{idx}", {
                    "container_name": f"qhoneypots_host{idx}",
                    "stdin_open":     True,
                    "tty":            True,
                    "restart":        "always",
                    "depends_on":     {"tpotinit": {"condition": "service_healthy"}},
                    "tmpfs":          [f"/tmp:uid=2000,gid=2000"],
                    "networks":       [f"internal_host{idx}"],
                    "image":          "${TPOT_REPO}/honeypots:${TPOT_VERSION}",
                    "pull_policy":    "${TPOT_PULL_POLICY}",
                    "read_only":      True,
                    "volumes": [
                        f"${{TPOT_DATA_PATH}}/qhoneypots_host{idx}/log:/var/log/honeypots"
                    ],
                })
                container_idx += 1

                if not dry_run:
                    mkdir_and_set_ownership(f"/data/qhoneypots_host{idx}")
                    mkdir_and_set_ownership(f"/data/qhoneypots_host{idx}/log")

                to_logstash_conf.append(
                    "  file {\n"
                    f'    path => ["/data/qhoneypots_host{idx}/log/*.log"]\n'
                    f'    codec => json\n'
                    f'    type => "qhoneypots_host{idx}"\n'
                    f'    add_field => {{ "host_group" => "host{idx}" }}\n'
                    "  }\n\n"
                )
                data["services"][f"nginx_host{idx}"]["depends_on"].update(
                    {f"qhoneypots_host{idx}": {"condition": "service_started"}}
                )

                port_map = {
                    "microsoft-ds":  (f"qhoneypots_host{idx}:445", service["port"].split("/")[0]),
                    "vnc":           (f"qhoneypots_host{idx}:5900", service["port"].split("/")[0]),
                    "ms-wbt-server": (f"qhoneypots_host{idx}:3389", service["port"].split("/")[0]),
                }
                upstream, listen_port = port_map[service["name"]]
                nginx_conf.append((upstream, listen_port))
                container_composed["qhoneypots"] = True

            else:
                nginx_conf.append((None, service["port"].split("/")[0]))

        # ── Generate nginx.conf untuk host ini ──────────────────────────────
        stream_blocks = ""
        for entry in nginx_conf:
            if entry[0] is None:
                stream_blocks += (
                    "  server {\n"
                    f"    listen {entry[1]};\n"
                    "    return 444;\n"
                    "  }\n"
                )
            else:
                stream_blocks += (
                    "    server {\n"
                    f"        listen {entry[1]};\n"
                    f"        proxy_pass {entry[0]};\n"
                    "    }\n"
                )

        with open("nginx-template.conf", "r") as f_n:
            nginx_template_lines = f_n.readlines()

        new_nginx_lines = []
        for line in nginx_template_lines:
            new_nginx_lines.append(line)
            if "### START OF TEMPLATE ENTRY" in line:
                new_nginx_lines.extend(stream_blocks)

        if dry_run:
            svc_names = [s["name"] for s in hpot["svc"]]
            primary   = _determine_primary_service(hpot["svc"])
            print(
                f"  nginx_host{idx}: ip={hpot['ip']} mac={hpot['mac']} "
                f"primary_service={primary} svc={svc_names}"
            )
        else:
            mkdir_and_set_ownership(f"/data/nginx_host{idx}")
            with open(f"/data/nginx_host{idx}/nginx.conf", "w") as f_n:
                f_n.writelines(new_nginx_lines)
            os.chown(f"/data/nginx_host{idx}/nginx.conf", 2000, 2000)

    # ── Logstash.conf ────────────────────────────────────────────────────────
    with open("logstash-template.conf", "r") as f_l:
        logstash_lines = f_l.readlines()

    new_logstash_lines = []
    for line in logstash_lines:
        new_logstash_lines.append(line)
        if "### HONEYPIED INPUT SECTION" in line:
            new_logstash_lines.extend(to_logstash_conf)

    if not dry_run:
        mkdir_and_set_ownership("/data/logstash")
        with open("/data/logstash/logstash.conf", "w") as f_l:
            f_l.writelines(new_logstash_lines)
        os.chown("/data/logstash/logstash.conf", 2000, 2000)

    # ── honeypied-run.yaml ───────────────────────────────────────────────────
    if not dry_run:
        with open(YAML_OUTPUT_PATH, "w") as f_y:
            yaml.dump(data, f_y)
        os.chown(YAML_OUTPUT_PATH, 1000, 1000)
        total_svc = len(data["services"])
        print(f"[*] honeypied-run.yaml ditulis: {total_svc} services total")
        print(f"    Path: {YAML_OUTPUT_PATH}")
    else:
        total_svc = len(data["services"])
        print(f"\n[DRY-RUN] honeypied-run.yaml AKAN ditulis: {total_svc} services total")


# ─── MAIN EXECUTION ───────────────────────────────────────────────────────────

# ════════════════════════════════════════════════════════════════════════════
# JALUR A: --regen-only (baca state → detect changes → rebuild jika berubah)
# ════════════════════════════════════════════════════════════════════════════

if args.regen_only:
    print("=" * 60)
    print("  hdbscan-cluster.py — MODE: REGEN-ONLY")
    if args.dry_run:
        print("  (DRY-RUN: tidak ada file yang akan ditulis)")
    print("=" * 60)

    hpot_profile, honeynet_state = _load_hpot_profile_from_state()

    print(f"\n[REGEN] Mendeteksi perubahan vs {YAML_OUTPUT_PATH} ...")
    changes = _detect_compose_changes(hpot_profile)

    if not changes:
        print("[REGEN] Tidak ada perubahan service yang terdeteksi.")
        print("        Rebuild dilewati. Docker tidak perlu restart.")
        sys.exit(0)

    print(f"[REGEN] {len(changes)} perubahan terdeteksi:")
    for ch in changes:
        print(f"  • {ch}")

    if args.dry_run:
        print("\n[DRY-RUN] Perubahan di atas AKAN diterapkan jika dijalankan tanpa --dry-run.")
        print("          Tidak ada file yang ditulis.")
        run_composing(hpot_profile, dry_run=True)
        sys.exit(0)

    # Regen sungguhan
    print(f"\n[REGEN] Membangun ulang honeypied-run.yaml dari {len(hpot_profile)} host profil...")
    run_composing(hpot_profile, dry_run=False)

    # Trigger docker reload
    _trigger_docker_reload()

    print("\n[REGEN] Selesai.")
    sys.exit(0)


# ════════════════════════════════════════════════════════════════════════════
# JALUR B: Initial run (nmap → clustering → profiling → composing → state)
# ════════════════════════════════════════════════════════════════════════════

print("=" * 60)
print("  hdbscan-cluster.py — MODE: INITIAL (nmap + HDBSCAN + compose)")
print("=" * 60)

####################################
### NMAP SCANNING
####################################
# Options: -n (no DNS), -sS (TCP SYN), -sU (UDP), -p "U:53,123,1900,T:-" (all TCP + key UDP)
# -T4 (aggressive timing for speed)
print("\n[NMAP] Memulai scan jaringan...")
network_scan = NmapProcess(
    targets=honeynet_addr,
    options='-n -sS -sU -p "U:53,123,1900,T:-" -T4',
    fqp="/usr/bin/nmap",
)
network_scan.run_background()

timeout_counter = 0
while not network_scan.has_terminated():
    if timeout_counter == 30:
        print("Exited: Nmap scan took longer than 30 minutes.")
        sys.exit(1)
    time.sleep(60)
    timeout_counter += 1
    print(f"Running nmap... ({network_scan.progress})")

if network_scan.rc != 0:
    print("FATAL ERROR!")
    print(network_scan.stderr)
    sys.exit(1)

scan_result = NmapParser.parse(network_scan.stdout)

if scan_result.hosts_total == 0 or scan_result.hosts_up == 0:
    print("Exited: No active host from scan result")
    sys.exit(1)

if scan_result.hosts_up < 2:
    print("Exited: Too few host inside network")
    sys.exit(1)

active_hosts = [host for host in scan_result.hosts if host.is_up()]

cur_dataset = []
for host_id, host in enumerate(active_hosts):
    if not host.mac:
        continue

    list_service = []
    for service_match in host.services:
        service_appinfo = service_match.service_dict
        keys_to_remove = [
            "servicefp", "conf", "cpelist", "method", "ostype",
            "hostname", "product", "version", "extrainfo",
        ]
        for key in keys_to_remove:
            service_appinfo.pop(key, None)
        if "name" not in service_appinfo or not service_appinfo["name"]:
            service_appinfo["name"] = "unknown"
        service_appinfo["port"] = f"{service_match.port}/{service_match.protocol}"
        list_service.append(service_appinfo)

    cur_dataset.append({
        "id":  host_id,
        "ip":  host.ipv4,
        "mac": host.mac,
        "oui": host.mac[0:8],
        "svc": list_service,
    })

real_host_count = len(cur_dataset)
print(f"[NMAP] {real_host_count} host aktif ditemukan (dengan MAC address)")

####################################
### NETWORK CLUSTERING (HDBSCAN)
####################################
print("\n[HDBSCAN] Menghitung distance matrix dan clustering...")
host_count = len(cur_dataset)
to_cluster = [
    {k: v for k, v in host.items() if k not in ("id", "ip", "mac")}
    for host in cur_dataset
]

distance_matrix = np.zeros((host_count, host_count), dtype=float)
for row, hostr in enumerate(to_cluster):
    for col, hostc in enumerate(to_cluster):
        dist_oui = 0 if hostr["oui"] == hostc["oui"] else 1
        svc_r    = {e["name"] for e in hostr["svc"]}
        svc_c    = {e["name"] for e in hostc["svc"]}
        union    = svc_r | svc_c
        dist_svc = 0 if not union else 1 - len(svc_r & svc_c) / len(union)
        distance_matrix[row][col] = (dist_oui + dist_svc) / 2

clusterer = hdbscan.HDBSCAN(
    metric="precomputed", min_cluster_size=2, allow_single_cluster=True
)
clusterer.fit(distance_matrix)
optimal_cluster = clusterer.labels_.tolist()

# HDBSCAN: -1 = noise → jadikan cluster unik
max_label       = max(optimal_cluster)
optimal_cluster = [
    x if x != -1 else (max_label + 1 + i) for i, x in enumerate(optimal_cluster)
]

clusters_found = len(set(optimal_cluster))
print(f"[HDBSCAN] {clusters_found} cluster ditemukan dari {host_count} host")

####################################
### HONEYPOT PROFILE GENERATION
####################################
print("\n[PROFILE] Membuat honeypot profile dari cluster...")

# ── Bangun cluster_data dari hasil HDBSCAN ───────────────────────────────────
cluster_data = defaultdict(list)
for host, cluster in zip(cur_dataset, optimal_cluster):
    cluster_data[cluster].append(host)

# ── Tampilkan detail cluster sebelum profiling ───────────────────────────────
# HONEYPIED_MAX_CLUSTER = jumlah honeypot yang dibuat per cluster ditemukan
_print_cluster_detail(cluster_data, max_cluster_amount)

# ── Parse subnet untuk IP generation ────────────────────────────────────────
base_addr_str, subnet_str = honeynet_addr.split("/")
subnet    = int(subnet_str)
base_addr = [int(b) for b in base_addr_str.split(".")]

byte_nonzero_start = 4 - int(math.ceil((32 - subnet) / 8))
highest_byte_range = pow(2, 8 - (subnet % 8))

netaddr_range = []
for idx, byte in enumerate(base_addr):
    if idx < byte_nonzero_start:
        netaddr_range.append((byte, byte, 0))
    elif idx == byte_nonzero_start:
        netaddr_range.append((byte + 1, byte + highest_byte_range - 1, highest_byte_range - 2))
    else:
        netaddr_range.append((1, 254, 254))

# ── Generate profil: HONEYPIED_MAX_CLUSTER host per cluster ─────────────────
# Menggantikan logika ratio-based (hpot_host_ratio * total_hosts).
# Setiap cluster menghasilkan tepat min(HONEYPIED_MAX_CLUSTER, ukuran_cluster)
# honeypot host, dipilih secara acak dari anggota cluster tersebut.
# Cluster singleton (ukuran=1, mantan noise HDBSCAN) menghasilkan 1 host.

hpot_profile = []
for cluster_id in sorted(cluster_data.keys()):
    hosts_in_cluster = cluster_data[cluster_id]
    n_to_generate    = min(max_cluster_amount, len(hosts_in_cluster))

    # Sample tanpa replacement: hindari profil duplikat dari cluster yang sama
    source_hosts = random.sample(hosts_in_cluster, n_to_generate)

    for source_host in source_hosts:
        cur_profile = source_host.copy()

        # Simpan cluster_origin — dibutuhkan untuk honeynet-state.json dan SCALE_UP logic
        cur_profile["cluster_origin"] = int(cluster_id)

        # Service: 1 non-SSH primary + cowrie bonus (ssh)
        original_svc = cur_profile["svc"]
        _DDOS_SVC    = {"domain", "ntp", "upnp"}
        non_ssh      = [s for s in original_svc if s["name"] != "ssh" and s["name"] not in _DDOS_SVC]
        new_svc      = []
        if non_ssh:
            new_svc.append(random.choice(non_ssh))
        has_ssh = any(s["name"] == "ssh" or s["port"].startswith("22/") for s in new_svc)
        if not has_ssh:
            new_svc.append({"name": "ssh", "port": "22/tcp", "protocol": "tcp"})
        cur_profile["svc"] = new_svc

        # Mutate IP (unik, tidak tumpang-tindih dengan host nyata maupun hpot lain)
        base_ip     = cur_profile["ip"].split(".")
        unused_last = list(range(netaddr_range[3][0], netaddr_range[3][1] + 1))
        for x in [1, 2, 254]:
            if x in unused_last:
                unused_last.remove(x)
        scan_last = int(honeynet_scan_ip.split(".")[3].split("/")[0])
        if scan_last in unused_last:
            unused_last.remove(scan_last)
        for h in cur_dataset:
            h_parts = h["ip"].split(".")
            if h_parts[:3] == base_ip[:3] and int(h_parts[3]) in unused_last:
                unused_last.remove(int(h_parts[3]))
        base_ip[3]        = str(random.choice(unused_last))
        cur_profile["ip"] = ".".join(base_ip)

        # Mutate MAC (collision-safe, pertahankan OUI asli)
        has_collision = True
        while has_collision:
            oui_hpot           = cur_profile["mac"][0:8]
            hid                = secrets.token_hex(3).upper()
            cur_profile["mac"] = f"{oui_hpot}:{hid[:2]}:{hid[2:4]}:{hid[4:6]}"
            has_collision      = any(h["mac"] == cur_profile["mac"] for h in cur_dataset)

        cur_profile["id"] = host_count
        host_count        += 1
        hpot_profile.append(cur_profile)
        cur_dataset.append(cur_profile)

print(
    f"[PROFILE] {len(hpot_profile)} honeypot host profile dibuat  "
    f"({max_cluster_amount} per cluster × {clusters_found} cluster, "
    f"disesuaikan ukuran cluster)"
)

# ── Tampilkan tabel profil host yang akan di-deploy ──────────────────────────
_print_profile_table(hpot_profile)

####################################
### HONEYNET COMPOSING
####################################
print(f"\n[COMPOSE] Membangun honeypied-run.yaml untuk {len(hpot_profile)} host...")
run_composing(hpot_profile, dry_run=False)

####################################
### WRITE honeynet-state.json
####################################
print("\n[STATE] Menulis honeynet-state.json...")
_write_honeynet_state(hpot_profile, real_host_count, clusters_found)

print("=" * 60)
print("  [*] Initial run selesai.")
print("=" * 60)
print(f"  Host nyata   : {real_host_count}")
print(f"  Cluster      : {clusters_found}")
print(f"  Honeypot     : {len(hpot_profile)}")
print(f"  Per cluster  : {max_cluster_amount} (HONEYPIED_MAX_CLUSTER)")
print()
print(f"  Compose      : {YAML_OUTPUT_PATH}")
print(f"  State        : {STATE_FILE_PATH}")
print()
print(f"  Langkah selanjutnya:")
print(f"    1. sudo bash run-honeypied.sh")
print(f"    2. sudo python3 scripts/resource_monitoring.py")
print(f"    3. sudo python3 scripts/state_aggregator.py")
print(f"    4. sudo python3 scripts/rl_controller.py")
