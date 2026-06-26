#!/bin/bash
# honeypied-orchestrate.sh — HoneyPied Orchestration Manager
# =============================================================
# Mengelola seluruh lifecycle stack HoneyPied dalam satu script.
#
# Usage:
#   sudo bash honeypied-orchestrate.sh start    — Full startup (scan+deploy+RL)
#   sudo bash honeypied-orchestrate.sh stop     — Stop bersih + prune Docker
#   sudo bash honeypied-orchestrate.sh status   — Status semua proses
#   sudo bash honeypied-orchestrate.sh logs     — Log real-time (Ctrl+C keluar)
#   sudo bash honeypied-orchestrate.sh regen    — Regen config tanpa scan ulang

# ── Paths ─────────────────────────────────────────────────────────────────────
TPOTCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPTS_DIR="$TPOTCE_DIR/scripts"

LOG_DIR="/opt/honeypied/logs"
PID_DIR="/opt/honeypied/run"
DATA_DIR="/opt/honeypied/data"
CONFIG_DIR="/opt/honeypied/config"

PID_FILE="$PID_DIR/orchestrator.pids"
LOG_MAIN="$LOG_DIR/orchestrator.log"
LOG_RESOURCE="$LOG_DIR/resource_monitor.log"
LOG_AGGREGATOR="$LOG_DIR/state_aggregator.log"
LOG_RL="$LOG_DIR/rl_controller.log"

HDBSCAN_SCRIPT="$TPOTCE_DIR/hdbscan-cluster.py"
SHOW_PROFILES="$TPOTCE_DIR/show-profiles.sh"
RUN_SCRIPT="$TPOTCE_DIR/run-honeypied.sh"
STOP_SCRIPT="$TPOTCE_DIR/stop-honeypied.sh"
RESOURCE_MON_SCRIPT="$SCRIPTS_DIR/resource_monitoring.py"
STATE_AGG_SCRIPT="$SCRIPTS_DIR/state_aggregator.py"
RL_CTRL_SCRIPT="$SCRIPTS_DIR/rl_controller.py"

LAST_ACTION_FILE="$DATA_DIR/last_action.json"
STATE_FILE="$CONFIG_DIR/honeynet-state.json"

# ── Colors (disable if not a terminal) ───────────────────────────────────────
if [ -t 1 ]; then
    RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
    BLUE='\033[0;34m'; CYAN='\033[0;36m'; MAGENTA='\033[0;35m'
    BOLD='\033[1m'; DIM='\033[2m'; NC='\033[0m'
else
    RED=''; GREEN=''; YELLOW=''; BLUE=''; CYAN=''; MAGENTA=''; BOLD=''; DIM=''; NC=''
fi

# ── Core Helpers ──────────────────────────────────────────────────────────────

TS() { date '+%Y-%m-%d %H:%M:%S'; }

ensure_dirs() {
    mkdir -p "$LOG_DIR" "$PID_DIR" "$DATA_DIR" "$CONFIG_DIR" 2>/dev/null || true
}

mlog() {
    local level="$1"; shift
    local msg="$*"
    case "$level" in
        STEP) echo -e "\n${BOLD}${CYAN}━━━ ${msg}${NC}" ;;
        OK)   echo -e "  ${GREEN}✓${NC} ${msg}" ;;
        ERR)  echo -e "  ${RED}✗${NC} ${msg}" >&2 ;;
        WARN) echo -e "  ${YELLOW}⚠${NC} ${msg}" ;;
        INFO) echo -e "  ${BLUE}→${NC} ${msg}" ;;
        *)    echo "    ${msg}" ;;
    esac
    echo "$(TS)  [${level}]  ${msg}" >> "$LOG_MAIN" 2>/dev/null || true
}

is_running() {
    local pid="$1"
    [ -n "$pid" ] && [ "$pid" -gt 0 ] 2>/dev/null && kill -0 "$pid" 2>/dev/null
}

read_pids() {
    RESOURCE_PID=""; STATE_AGG_PID=""; RL_PID=""; STARTED_AT=""
    [ -f "$PID_FILE" ] || return 0
    RESOURCE_PID=$(grep  "^RESOURCE_PID="  "$PID_FILE" 2>/dev/null | cut -d= -f2)
    STATE_AGG_PID=$(grep "^STATE_AGG_PID=" "$PID_FILE" 2>/dev/null | cut -d= -f2)
    RL_PID=$(grep        "^RL_PID="        "$PID_FILE" 2>/dev/null | cut -d= -f2)
    STARTED_AT=$(grep    "^STARTED_AT="    "$PID_FILE" 2>/dev/null | cut -d= -f2-)
}

write_pids() {
    printf "RESOURCE_PID=%s\nSTATE_AGG_PID=%s\nRL_PID=%s\nSTARTED_AT=%s\n" \
        "$1" "$2" "$3" "$(TS)" > "$PID_FILE"
}

graceful_stop() {
    local name="$1" pid="$2"
    if is_running "$pid"; then
        mlog INFO "Menghentikan ${name} (PID ${pid})..."
        kill -SIGTERM "$pid" 2>/dev/null
        local i=0
        while is_running "$pid" && [ "$i" -lt 10 ]; do
            sleep 1; i=$((i + 1))
        done
        if is_running "$pid"; then
            mlog WARN "${name} tidak merespons SIGTERM — kirim SIGKILL..."
            kill -SIGKILL "$pid" 2>/dev/null || true
        fi
        mlog OK "${name} dihentikan."
    else
        mlog WARN "${name} (PID ${pid}) sudah tidak berjalan."
    fi
}

check_root() {
    if [ "$(id -u)" -ne 0 ]; then
        echo -e "${RED}[ERR]${NC} Harus dijalankan sebagai root:"
        echo "      sudo bash $(basename "$0") ${1:-start}"
        exit 1
    fi
}

check_already_running() {
    read_pids
    if is_running "$RESOURCE_PID" || is_running "$STATE_AGG_PID" || is_running "$RL_PID"; then
        echo -e "\n${YELLOW}⚠  Honeypied sudah berjalan!${NC}"
        is_running "$RESOURCE_PID"  && echo "   resource_monitoring : PID $RESOURCE_PID"
        is_running "$STATE_AGG_PID" && echo "   state_aggregator    : PID $STATE_AGG_PID"
        is_running "$RL_PID"        && echo "   rl_controller       : PID $RL_PID"
        echo ""
        echo "   Gunakan: sudo bash $(basename "$0") stop    untuk hentikan"
        echo "   Gunakan: sudo bash $(basename "$0") status  untuk cek status"
        exit 1
    fi
}

rotate_log() {
    local log="$1"
    local max_bytes=10485760  # 10 MB
    if [ -f "$log" ]; then
        local size
        size=$(wc -c < "$log" 2>/dev/null || echo 0)
        if [ "$size" -gt "$max_bytes" ]; then
            mv "$log" "${log}.$(date +%Y%m%d-%H%M%S).bak"
            mlog INFO "Log dirotasi: $(basename "$log")"
        fi
    fi
}

wait_dots() {
    local seconds="$1" label="$2"
    echo -ne "  ${BLUE}→${NC} ${label}"
    for i in $(seq 1 "$seconds"); do echo -n "."; sleep 1; done
    echo -e "  ${GREEN}OK${NC}"
}

# ── CMD: START ────────────────────────────────────────────────────────────────

cmd_start() {
    check_root "start"
    ensure_dirs
    check_already_running

    # Rotate large logs before start
    for log in "$LOG_MAIN" "$LOG_RESOURCE" "$LOG_AGGREGATOR" "$LOG_RL"; do
        rotate_log "$log"
    done

    echo ""
    echo -e "${BOLD}${CYAN}╔══════════════════════════════════════════════════════════╗"
    echo -e "║          HoneyPied Orchestration — START                 ║"
    echo -e "╚══════════════════════════════════════════════════════════╝${NC}"
    echo -e "  ${DIM}$(TS)${NC}"
    echo -e "  ${DIM}Log utama: $LOG_MAIN${NC}"
    mlog INFO "=== START sequence dimulai ==="

    # ── STEP 1: HDBSCAN ──────────────────────────────────────────────────────
    mlog STEP "1/6  HDBSCAN Clustering + Compose (nmap scan: 5–30 menit)"
    mlog INFO "Output hdbscan-cluster.py:"
    echo "──────────────────────────────────────────────────────────────"

    python3 "$HDBSCAN_SCRIPT" 2>&1 | tee -a "$LOG_MAIN"
    _exit=${PIPESTATUS[0]}
        echo "──────────────────────────────────────────────────────────────"
    if [ "$_exit" -eq 0 ]; then
        mlog OK "hdbscan-cluster.py selesai — honeypied-run.yaml siap."
    else
        echo "──────────────────────────────────────────────────────────────"
        mlog ERR "hdbscan-cluster.py gagal! Cek: $LOG_MAIN"
        exit 1
    fi

    # ── STEP 2: Reset RL state ────────────────────────────────────────────────
    mlog STEP "2/6  Reset RL State (fresh Q-learning)"
    if [ -f "$LAST_ACTION_FILE" ]; then
        rm -f "$LAST_ACTION_FILE"
        mlog OK "last_action.json dihapus — Q-learning fresh start."
    else
        mlog INFO "last_action.json tidak ada — sudah fresh."
    fi

    # ── STEP 3: Validate profiles ─────────────────────────────────────────────
    mlog STEP "3/6  Validasi Profil Honeypot"
    echo "──────────────────────────────────────────────────────────────"
    validation_out=$(bash "$SHOW_PROFILES" --validate 2>&1)
    echo "$validation_out" | tee -a "$LOG_MAIN"
    echo "──────────────────────────────────────────────────────────────"

    if echo "$validation_out" | grep -q "\[FAIL\]"; then
        mlog ERR "Validasi gagal — perbaiki error sebelum deploy!"
        exit 1
    elif echo "$validation_out" | grep -q "\[WARN\]"; then
        mlog WARN "Validasi ada warning — lanjutkan dengan hati-hati."
    else
        mlog OK "Validasi profil lulus — aman untuk deploy."
    fi

    # ── STEP 4: Deploy Docker ─────────────────────────────────────────────────
    mlog STEP "4/6  Deploy Docker Stack (honeypied-run.yaml)"
    echo "──────────────────────────────────────────────────────────────"

    bash "$RUN_SCRIPT" 2>&1 | tee -a "$LOG_MAIN"
    _exit=${PIPESTATUS[0]}
        echo "──────────────────────────────────────────────────────────────"
    if [ "$_exit" -eq 0 ]; then
        mlog OK "Docker stack berhasil dijalankan."
    else
        echo "──────────────────────────────────────────────────────────────"
        mlog ERR "Docker stack gagal! Cek: $LOG_MAIN"
        exit 1
    fi

    wait_dots 10 "Menunggu container warm-up (10 detik)"
    mlog INFO "Container warm-up selesai."

    # ── STEP 5: Background services ───────────────────────────────────────────
    mlog STEP "5/6  Menjalankan Background Services"

    # 5a. resource_monitoring.py
    mlog INFO "Memulai resource_monitoring.py..."
    printf "\n%s === resource_monitoring.py START ===\n" "$(TS)" >> "$LOG_RESOURCE"
    nohup python3 "$RESOURCE_MON_SCRIPT" >> "$LOG_RESOURCE" 2>&1 &
    RESOURCE_PID=$!
    sleep 1

    if is_running "$RESOURCE_PID"; then
        mlog OK "resource_monitoring.py — PID: $RESOURCE_PID"
    else
        mlog ERR "resource_monitoring.py gagal start! Cek: $LOG_RESOURCE"
        exit 1
    fi

    # 5b. state_aggregator.py — check port first
    if ss -tlnp 2>/dev/null | grep -q ':5000 '; then
        mlog ERR "Port 5000 sudah dipakai — state_aggregator tidak bisa start."
        mlog ERR "Jalankan: sudo fuser -k 5000/tcp"
        kill "$RESOURCE_PID" 2>/dev/null || true
        exit 1
    fi

    mlog INFO "Memulai state_aggregator.py (Flask :5000)..."
    printf "\n%s === state_aggregator.py START ===\n" "$(TS)" >> "$LOG_AGGREGATOR"
    nohup python3 "$STATE_AGG_SCRIPT" >> "$LOG_AGGREGATOR" 2>&1 &
    STATE_AGG_PID=$!
    sleep 2

    if is_running "$STATE_AGG_PID"; then
        mlog OK "state_aggregator.py — PID: $STATE_AGG_PID"
    else
        mlog ERR "state_aggregator.py gagal start! Cek: $LOG_AGGREGATOR"
        kill "$RESOURCE_PID" 2>/dev/null || true
        exit 1
    fi

    # Tunggu Flask bind
    wait_dots 5 "Menunggu state_aggregator Flask siap (5 detik)"

    # Verifikasi Flask endpoint
    if command -v curl >/dev/null 2>&1; then
        if curl -sf --max-time 3 "http://127.0.0.1:5000/health" >/dev/null 2>&1; then
            mlog OK "state_aggregator /health OK."
        else
            mlog WARN "state_aggregator /health belum merespons — mungkin masih starting."
        fi
    fi

    # 5c. rl_controller.py
    mlog INFO "Memulai rl_controller.py..."
    printf "\n%s === rl_controller.py START ===\n" "$(TS)" >> "$LOG_RL"
    nohup python3 "$RL_CTRL_SCRIPT" >> "$LOG_RL" 2>&1 &
    RL_PID=$!
    sleep 2

    if is_running "$RL_PID"; then
        mlog OK "rl_controller.py — PID: $RL_PID"
    else
        mlog ERR "rl_controller.py gagal start! Cek: $LOG_RL"
        kill "$RESOURCE_PID" "$STATE_AGG_PID" 2>/dev/null || true
        exit 1
    fi

    write_pids "$RESOURCE_PID" "$STATE_AGG_PID" "$RL_PID"
    mlog OK "PIDs disimpan: $PID_FILE"

    # ── STEP 6: Done ──────────────────────────────────────────────────────────
    mlog STEP "6/6  Selesai"
    mlog INFO "=== START sequence selesai ==="

    echo ""
    echo -e "${BOLD}${GREEN}╔══════════════════════════════════════════════════════════╗"
    echo -e "║   HoneyPied BERJALAN — Semua service aktif              ║"
    echo -e "╚══════════════════════════════════════════════════════════╝${NC}"
    echo ""
    printf "  %-24s %-8s  %s\n" "Service" "PID" "Log File"
    echo "  ──────────────────────────────────────────────────────────"
    printf "  %-24s %-8s  %s\n" "resource_monitoring.py" "$RESOURCE_PID"  "$LOG_RESOURCE"
    printf "  %-24s %-8s  %s\n" "state_aggregator.py"    "$STATE_AGG_PID" "$LOG_AGGREGATOR"
    printf "  %-24s %-8s  %s\n" "rl_controller.py"       "$RL_PID"        "$LOG_RL"
    echo ""
    echo -e "  ${DIM}sudo bash $(basename "$0") status   — cek status${NC}"
    echo -e "  ${DIM}sudo bash $(basename "$0") logs     — log real-time${NC}"
    echo -e "  ${DIM}sudo bash $(basename "$0") stop     — hentikan semua${NC}"
    echo ""
}

# ── CMD: STOP ─────────────────────────────────────────────────────────────────

cmd_stop() {
    check_root "stop"
    ensure_dirs

    echo ""
    echo -e "${BOLD}${YELLOW}╔══════════════════════════════════════════════════════════╗"
    echo -e "║          HoneyPied Orchestration — STOP                  ║"
    echo -e "╚══════════════════════════════════════════════════════════╝${NC}"
    echo ""
    mlog INFO "=== STOP sequence dimulai ==="

    # ── Step 1: Stop Python services ─────────────────────────────────────────
    mlog STEP "1/3  Menghentikan Background Services"
    read_pids

    # Stop in reverse order: RL first, then aggregator, then resource monitor
    [ -n "$RL_PID" ]        && graceful_stop "rl_controller"       "$RL_PID"
    [ -n "$STATE_AGG_PID" ] && graceful_stop "state_aggregator"    "$STATE_AGG_PID"
    [ -n "$RESOURCE_PID" ]  && graceful_stop "resource_monitoring" "$RESOURCE_PID"

    # Fallback: kill by process name in case PIDs are stale
    for pyname in "rl_controller.py" "state_aggregator.py" "resource_monitoring.py"; do
        if pgrep -f "$pyname" >/dev/null 2>&1; then
            pkill -SIGTERM -f "$pyname" 2>/dev/null || true
            sleep 1
            pkill -SIGKILL -f "$pyname" 2>/dev/null || true
            mlog INFO "Killed stray process: ${pyname}"
        fi
    done

    rm -f "$PID_FILE"
    mlog OK "PID file dihapus."

    # ── Step 2: Stop Docker ───────────────────────────────────────────────────
    mlog STEP "2/3  Menghentikan Docker Stack"
    echo "──────────────────────────────────────────────────────────────"

    if [ -f "$STOP_SCRIPT" ]; then
        bash "$STOP_SCRIPT" 2>&1 | tee -a "$LOG_MAIN"
    elif [ -f "$TPOTCE_DIR/honeypied-run.yaml" ]; then
        mlog WARN "stop-honeypied.sh tidak ditemukan — stop langsung via docker compose."
        docker compose -f "$TPOTCE_DIR/honeypied-run.yaml" down --remove-orphans 2>&1 | tee -a "$LOG_MAIN"
    else
        mlog WARN "honeypied-run.yaml tidak ditemukan — skip docker stop."
    fi

    echo "──────────────────────────────────────────────────────────────"
    mlog OK "Docker stack dihentikan."

    # ── Step 3: Docker cleanup ────────────────────────────────────────────────
    mlog STEP "3/3  Pembersihan Docker Resources"
    docker container prune -f 2>&1 | tee -a "$LOG_MAIN"
    docker network prune -f 2>&1 | tee -a "$LOG_MAIN"
    mlog OK "Docker cleanup selesai."
    mlog INFO "=== STOP sequence selesai ==="

    echo ""
    echo -e "${BOLD}${YELLOW}╔══════════════════════════════════════════════════════════╗"
    echo -e "║   HoneyPied BERHENTI — Semua service dihentikan         ║"
    echo -e "╚══════════════════════════════════════════════════════════╝${NC}"
    echo ""
    echo -e "  Untuk start ulang: ${BOLD}sudo bash $(basename "$0") start${NC}"
    echo ""
}

# ── CMD: STATUS ───────────────────────────────────────────────────────────────

cmd_status() {
    ensure_dirs
    read_pids

    echo ""
    echo -e "${BOLD}╔══════════════════════════════════════════════════════════╗"
    echo -e "║          HoneyPied — STATUS                              ║"
    echo -e "╚══════════════════════════════════════════════════════════╝${NC}"
    echo -e "  ${DIM}$(TS)${NC}"
    echo ""

    # Background services
    echo -e "  ${BOLD}Background Services:${NC}"
    local all_ok=true

    show_proc() {
        local name="$1" pid="$2"
        if is_running "$pid"; then
            local cpu_mem
            cpu_mem=$(ps -p "$pid" -o %cpu,%mem --no-headers 2>/dev/null | \
                      awk '{printf "cpu=%.1f%% mem=%.1f%%", $1, $2}' || echo "")
            echo -e "  ${GREEN}●${NC} ${name}  PID=${pid}  ${DIM}${cpu_mem}${NC}"
        elif [ -n "$pid" ]; then
            echo -e "  ${RED}●${NC} ${name}  (last PID=${pid}) — TIDAK BERJALAN"
            all_ok=false
        else
            echo -e "  ${YELLOW}●${NC} ${name}  — belum distart"
            all_ok=false
        fi
    }

    show_proc "resource_monitoring.py" "$RESOURCE_PID"
    show_proc "state_aggregator.py   " "$STATE_AGG_PID"
    show_proc "rl_controller.py      " "$RL_PID"
    [ -n "$STARTED_AT" ] && echo -e "  ${DIM}Started: $STARTED_AT${NC}"

    # Docker containers
    echo ""
    echo -e "  ${BOLD}Docker Containers:${NC}"
    local containers
    containers=$(docker ps --format "{{.Names}}\t{{.Status}}" 2>/dev/null | \
                 grep "_host" || true)
    if [ -n "$containers" ]; then
        echo "$containers" | while IFS=$'\t' read -r name status; do
            echo -e "  ${GREEN}●${NC} ${name}  ${DIM}${status}${NC}"
        done
    else
        echo -e "  ${YELLOW}●${NC} Tidak ada container honeypied yang berjalan."
    fi

    # State file info
    echo ""
    echo -e "  ${BOLD}Honeynet State:${NC}"
    if [ -f "$STATE_FILE" ]; then
        python3 - "$STATE_FILE" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
hosts     = d.get("hosts", [])
rl        = d.get("rl_metadata", {})
last_upd  = d.get("last_updated", "?")[:19]
from collections import Counter
svc_dist  = dict(Counter(h.get("primary_service","?") for h in hosts))
print(f"  Hosts       : {len(hosts)}")
print(f"  Last update : {last_upd}  by {d.get('last_updated_by','?')}")
print(f"  Services    : {svc_dist}")
print(f"  RL mode     : {rl.get('orchestration_mode','?')}")
print(f"  RL decisions: {rl.get('total_decisions', 0)}")
print(f"  Last action : {rl.get('last_action_name','None')}")
PYEOF
    else
        echo -e "  ${RED}●${NC} honeynet-state.json TIDAK ADA"
        echo -e "    Jalankan: sudo bash $(basename "$0") start"
    fi

    # State aggregator health
    echo ""
    echo -e "  ${BOLD}State Aggregator API (port 5000):${NC}"
    if command -v curl >/dev/null 2>&1; then
        local resp
        if resp=$(curl -sf --max-time 3 "http://127.0.0.1:5000/health" 2>/dev/null); then
            echo -e "  ${GREEN}●${NC} /health — OK"
            echo "$resp" | python3 -c "
import json, sys
d = json.load(sys.stdin)
tb = d.get('components',{}).get('threat_buffer',{})
rm = d.get('components',{}).get('resource_monitor',{})
print(f'    alerts_buffered : {tb.get(\"total_alerts\",\"?\")}')
print(f'    counts          : {tb.get(\"counts\",{})}')
print(f'    resource_code   : {rm.get(\"state_code\",\"?\")} ({rm.get(\"state_label\",\"?\")}) load={rm.get(\"load_score\",\"?\")}%')
" 2>/dev/null || true
        else
            echo -e "  ${YELLOW}●${NC} /health — tidak dapat dijangkau"
        fi
    else
        echo -e "  ${DIM}(curl tidak tersedia — skip)${NC}"
    fi

    # Log file sizes
    echo ""
    echo -e "  ${BOLD}Log Files:${NC}"
    for log in "$LOG_MAIN" "$LOG_RESOURCE" "$LOG_AGGREGATOR" "$LOG_RL"; do
        if [ -f "$log" ]; then
            local sz lines
            sz=$(du -h "$log" 2>/dev/null | cut -f1)
            lines=$(wc -l < "$log" 2>/dev/null || echo "?")
            echo -e "  ${DIM}${log}${NC}  ${sz} / ${lines} baris"
        else
            echo -e "  ${DIM}${log}${NC}  (belum ada)"
        fi
    done

    echo ""
    if $all_ok; then
        echo -e "  ${BOLD}${GREEN}✓ Semua background service berjalan.${NC}"
    else
        echo -e "  ${BOLD}${YELLOW}⚠ Beberapa service tidak berjalan.${NC}"
        echo -e "  Jalankan: ${BOLD}sudo bash $(basename "$0") start${NC}"
    fi
    echo ""
}

# ── CMD: LOGS ─────────────────────────────────────────────────────────────────

cmd_logs() {
    ensure_dirs
    for log in "$LOG_MAIN" "$LOG_RESOURCE" "$LOG_AGGREGATOR" "$LOG_RL"; do
        touch "$log" 2>/dev/null || true
    done

    # ANSI escapes for sed prefixes
    C_CYAN=$(printf '\033[0;36m')
    C_GREEN=$(printf '\033[0;32m')
    C_YELLOW=$(printf '\033[1;33m')
    C_MAGENTA=$(printf '\033[0;35m')
    C_RESET=$(printf '\033[0m')

    echo ""
    echo -e "${BOLD}HoneyPied — Live Log Monitor${NC}  ${DIM}(Ctrl+C untuk keluar)${NC}"
    echo ""
    echo -e "  ${C_CYAN}[ORCHEST]${C_RESET}  orchestrator.log"
    echo -e "  ${C_GREEN}[RESOURCE]${C_RESET} resource_monitor.log (CPU/RAM metrics)"
    echo -e "  ${C_YELLOW}[AGGREGAT]${C_RESET} state_aggregator.log (Flask + threat)"
    echo -e "  ${C_MAGENTA}[RL_CTRL ]${C_RESET} rl_controller.log (Q-learning decisions)"
    echo ""
    echo -e "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
    echo ""

    declare -a TAIL_PIDS=()

    cleanup_tails() {
        kill "${TAIL_PIDS[@]}" 2>/dev/null || true
        echo -e "\n${DIM}Log monitor dihentikan.${NC}"
        exit 0
    }
    trap 'cleanup_tails' SIGINT SIGTERM

    tail -n 20 -F "$LOG_MAIN"       2>/dev/null | sed "s|^|${C_CYAN}[ORCHEST] ${C_RESET}|" &
    TAIL_PIDS+=($!)
    tail -n 20 -F "$LOG_RESOURCE"   2>/dev/null | sed "s|^|${C_GREEN}[RESOURCE]${C_RESET} |" &
    TAIL_PIDS+=($!)
    tail -n 20 -F "$LOG_AGGREGATOR" 2>/dev/null | sed "s|^|${C_YELLOW}[AGGREGAT]${C_RESET} |" &
    TAIL_PIDS+=($!)
    tail -n 20 -F "$LOG_RL"         2>/dev/null | sed "s|^|${C_MAGENTA}[RL_CTRL ]${C_RESET} |" &
    TAIL_PIDS+=($!)

    wait
}

# ── CMD: REGEN ────────────────────────────────────────────────────────────────

cmd_regen() {
    check_root "regen"
    ensure_dirs

    echo ""
    echo -e "${BOLD}HoneyPied — REGEN${NC}  ${DIM}(tanpa nmap rescan)${NC}"
    echo ""
    mlog INFO "=== REGEN dimulai ==="

    mlog STEP "1/1  Regenerasi honeypied-run.yaml dari honeynet-state.json"
    echo "──────────────────────────────────────────────────────────────"

    python3 "$HDBSCAN_SCRIPT" --regen-only 2>&1 | tee -a "$LOG_MAIN"
    _exit=${PIPESTATUS[0]}
        echo "──────────────────────────────────────────────────────────────"
    if [ "$_exit" -eq 0 ]; then
        mlog OK "Regen selesai — honeypied-run.yaml diperbarui."
    else
        echo "──────────────────────────────────────────────────────────────"
        mlog ERR "Regen gagal! Cek: $LOG_MAIN"
        exit 1
    fi

    mlog INFO "=== REGEN selesai ==="
    echo ""
    echo -e "${GREEN}✓ Regen OK.${NC}"
    echo -e "  Restart Docker untuk terapkan: ${BOLD}sudo bash $(basename "$0") stop && sudo bash $(basename "$0") start${NC}"
    echo ""
}

# ── MAIN ──────────────────────────────────────────────────────────────────────

case "${1:-help}" in
    start)  cmd_start  ;;
    stop)   cmd_stop   ;;
    status) cmd_status ;;
    logs)   cmd_logs   ;;
    regen)  cmd_regen  ;;
    help|*)
        echo ""
        echo -e "${BOLD}HoneyPied Orchestration Manager${NC}"
        echo ""
        echo -e "  Usage: ${BOLD}sudo bash $(basename "$0") <command>${NC}"
        echo ""
        echo -e "  ${CYAN}start${NC}    Full startup: nmap → HDBSCAN → deploy Docker → RL agents"
        echo -e "  ${CYAN}stop${NC}     Hentikan RL agents → Docker down → container+network prune"
        echo -e "  ${CYAN}status${NC}   Status proses, Docker, state file, dan aggregator API"
        echo -e "  ${CYAN}logs${NC}     Monitor log real-time dari semua service (Ctrl+C keluar)"
        echo -e "  ${CYAN}regen${NC}    Regen honeypied-run.yaml dari state tanpa nmap rescan"
        echo ""
        echo -e "  Log files:"
        echo -e "  ${DIM}$LOG_MAIN${NC}"
        echo -e "  ${DIM}$LOG_RESOURCE${NC}"
        echo -e "  ${DIM}$LOG_AGGREGATOR${NC}"
        echo -e "  ${DIM}$LOG_RL${NC}"
        echo ""
        ;;
esac
