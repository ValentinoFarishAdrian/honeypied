#!/bin/bash
# show-profiles.sh — Tampilkan profil honeypot dari honeynet-state.json
# Jalankan SEBELUM run-honeypied.sh untuk memvalidasi profil yang akan di-deploy.
#
# Usage:
#   bash show-profiles.sh              — tampilkan tabel profil lengkap
#   bash show-profiles.sh --summary    — ringkasan saja (cluster + service distribution)
#   bash show-profiles.sh --validate   — cek konflik IP + MAC sebelum deploy

STATE_FILE="/opt/honeypied/config/honeynet-state.json"
MODE="${1:-full}"

if [ ! -f "$STATE_FILE" ]; then
    echo "[!] honeynet-state.json tidak ditemukan: $STATE_FILE"
    echo "    Jalankan hdbscan-cluster.py terlebih dahulu."
    exit 1
fi

python3 << PYEOF
import json
import sys
from collections import Counter

STATE_FILE = "$STATE_FILE"
MODE       = "$MODE"

with open(STATE_FILE) as f:
    state = json.load(f)

hosts      = state.get("hosts", [])
clustering = state.get("clustering", {})
network    = state.get("network", {})
rl_meta    = state.get("rl_metadata", {})
gen_at     = state.get("generated_at", "?")[:19]
last_upd   = state.get("last_updated", "?")[:19]
last_by    = state.get("last_updated_by", "?")

# ── Header ───────────────────────────────────────────────────────────────────
print("=" * 72)
print("  HONEYPIED PROFILE VIEWER")
print("=" * 72)
print(f"  State file   : {STATE_FILE}")
print(f"  Schema ver   : {state.get('schema_version','?')}")
print(f"  Generated at : {gen_at}  by {state.get('generated_by','?')}")
print(f"  Last updated : {last_upd}  by {last_by}")
print(f"  Subnet       : {network.get('subnet','?')}  Interface: {network.get('interface','?')}")
print(f"  Scan host    : {network.get('scan_host_ip','?')}")
print()
print(f"  Real hosts scanned : {clustering.get('real_hosts_scanned','?')}")
print(f"  Clusters found     : {clustering.get('clusters_found','?')}")
print(f"  Honeypot count     : {len(hosts)}")
print(f"  Run timestamp      : {str(clustering.get('run_timestamp','?'))[:19]}")
print()

# ── Service & Cluster distribution ───────────────────────────────────────────
svc_dist  = Counter(h.get("primary_service","?") for h in hosts)
clust_dist = Counter(h.get("cluster_origin", -1) for h in hosts)

print("  Service distribution:")
svc_icons = {"http":"[HTTP/snare]","ssh_only":"[SSH-only ]","smb":"[SMB/qhoney]",
             "rdp":"[RDP/qhoney]","vnc":"[VNC/qhoney]"}
for svc, count in sorted(svc_dist.items(), key=lambda x: -x[1]):
    bar = "█" * count
    print(f"    {svc_icons.get(svc, '['+svc+']'):14s}  {count:3d}  {bar}")

print()
print("  Cluster distribution:")
for cluster_id, count in sorted(clust_dist.items()):
    bar = "█" * count
    svc_in_cluster = Counter(h.get("primary_service","?")
                             for h in hosts if h.get("cluster_origin") == cluster_id)
    svc_str = " | ".join(f"{s}:{n}" for s,n in svc_in_cluster.most_common())
    print(f"    Cluster {cluster_id:3d}  {count:3d} hosts  [{svc_str}]  {bar}")

if MODE == "--summary":
    print()
    print("  (Gunakan tanpa flag untuk tabel lengkap, atau --validate untuk cek konflik)")
    sys.exit(0)

# ── Full table ────────────────────────────────────────────────────────────────
if MODE != "--validate":
    print()
    print("─" * 72)
    print(f"  {'#':>3}  {'IP':>15}  {'MAC':>17}  {'Cluster':>7}  {'Service':>10}  {'Status':>8}  Containers")
    print("─" * 72)
    for h in sorted(hosts, key=lambda x: x.get("host_idx",0)):
        idx     = h.get("host_idx", "?")
        ip      = h.get("ip", "?")
        mac     = h.get("mac", "?")
        cluster = h.get("cluster_origin", "?")
        svc     = h.get("primary_service", "?")
        status  = h.get("status", "?")
        primary = h.get("containers", {}).get("primary", [])
        bonus   = h.get("containers", {}).get("bonus", [])
        # Short container names
        primary_short = [c.split("_host")[0] for c in primary]
        bonus_short   = [c.split("_host")[0] for c in bonus]
        containers    = "+".join(primary_short + bonus_short) or "nginx-only"
        print(f"  {idx:>3}  {ip:>15}  {mac:>17}  {cluster:>7}  {svc:>10}  {status:>8}  {containers}")
    print("─" * 72)

# ── Validation ────────────────────────────────────────────────────────────────
print()
print("  VALIDATION CHECKS:")
errors = 0
warnings = 0

# Check duplicate IPs
ips = [h.get("ip") for h in hosts]
ip_dupes = {ip for ip in ips if ips.count(ip) > 1}
if ip_dupes:
    print(f"  [FAIL] Duplicate IPs detected: {sorted(ip_dupes)}")
    errors += 1
else:
    print(f"  [OK  ] No duplicate IPs ({len(set(ips))} unique IPs)")

# Check duplicate MACs
macs = [h.get("mac") for h in hosts]
mac_dupes = {m for m in macs if macs.count(m) > 1}
if mac_dupes:
    print(f"  [FAIL] Duplicate MACs detected: {sorted(mac_dupes)}")
    errors += 1
else:
    print(f"  [OK  ] No duplicate MACs ({len(set(macs))} unique MACs)")

# Check host_idx continuity
idxs = sorted(h.get("host_idx", 0) for h in hosts)
expected = list(range(1, len(hosts)+1))
if idxs != expected:
    print(f"  [WARN] Non-contiguous host_idx: {idxs}")
    warnings += 1
else:
    print(f"  [OK  ] host_idx contiguous 1..{len(hosts)}")

# Check primary service diversity
if len(svc_dist) < 2:
    print(f"  [WARN] Low service diversity: only {len(svc_dist)} service type(s)")
    warnings += 1
else:
    print(f"  [OK  ] Service diversity: {len(svc_dist)} types")

# Check RL metadata
total_dec = rl_meta.get("total_decisions", 0)
last_act  = rl_meta.get("last_action_name", "None")
print(f"  [INFO] RL decisions so far: {total_dec}, last action: {last_act}")
print(f"  [INFO] Orchestration mode: {rl_meta.get('orchestration_mode','?')}")

print()
if errors > 0:
    print(f"  ✗ {errors} ERROR(S) — PERBAIKI SEBELUM deploy")
elif warnings > 0:
    print(f"  ⚠ {warnings} WARNING(S) — periksa sebelum deploy")
else:
    print(f"  ✓ Semua validasi lulus — aman untuk deploy")
print()
PYEOF
