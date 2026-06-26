#!/usr/bin/env bash
# HoneyPied Installer
# Installs HoneyPied — a resource-aware, HDBSCAN-driven dynamic honeynet
# built on T-Pot with MACVLAN networking and Q-learning orchestration.
#
# Usage: bash installer.sh
# Must NOT be run as root. Uses sudo internally.

set -euo pipefail

# ── Paths ────────────────────────────────────────────────────────────────────
myUSER=$(whoami)
HONEYPIED_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TPOT_CONF_FILE="${HONEYPIED_DIR}/.env"
HONEYPIED_CONF_FILE="${HONEYPIED_DIR}/honeypied.env"
OPT_DIR="/opt/honeypied"
VENV_DIR="${OPT_DIR}/venv"
myANSIBLE_PLAYBOOK="${HONEYPIED_DIR}/installer/install/honeypied.yml"
INSTALL_LOG="${HOME}/install_honeypied.log"

# ── Bootstrap package lists ───────────────────────────────────────────────────
myPACKAGES_DEBIAN="ansible apache2-utils cracklib-runtime wget nmap python3-venv python3-pip"
myPACKAGES_FEDORA="ansible cracklib httpd-tools wget nmap python3"
myPACKAGES_ROCKY="ansible-core ansible-collection-redhat-rhel_mgmt epel-release cracklib httpd-tools wget nmap python3"
myPACKAGES_OPENSUSE="ansible apache2-utils cracklib wget nmap python3"

# ── Colors ───────────────────────────────────────────────────────────────────
if [ -t 1 ]; then
  RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'
  CYAN='\033[0;36m'; BOLD='\033[1m'; DIM='\033[2m'; NC='\033[0m'
else
  RED=''; GREEN=''; YELLOW=''; CYAN=''; BOLD=''; DIM=''; NC=''
fi

log_step() { echo -e "\n${BOLD}${CYAN}━━━ $*${NC}"; }
log_ok()   { echo -e "  ${GREEN}✓${NC} $*"; }
log_err()  { echo -e "  ${RED}✗${NC} $*" >&2; }
log_warn() { echo -e "  ${YELLOW}⚠${NC} $*"; }
log_info() { echo -e "  → $*"; }

# ── Banner ───────────────────────────────────────────────────────────────────
echo -e "${BOLD}${CYAN}"
cat << 'EOF'
  _   _                        ____  _          _
 | | | | ___  _ __   ___ _   _|  _ \(_) ___  __| |
 | |_| |/ _ \| '_ \ / _ \ | | | |_) | |/ _ \/ _` |
 |  _  | (_) | | | |  __/ |_| |  __/| |  __/ (_| |
 |_| |_|\___/|_| |_|\___|\__, |_|   |_|\___|\__,_|
                          |___/
  Dynamic Honeynet with HDBSCAN + Q-Learning + MACVLAN
EOF
echo -e "${NC}"

# ── Pre-flight checks ─────────────────────────────────────────────────────────
if [ "${EUID}" -eq 0 ]; then
  log_err "Do not run as root. Run as a regular user — sudo is used internally."
  exit 1
fi

mySUPPORTED_DISTRIBUTIONS=("AlmaLinux" "Debian GNU/Linux" "Fedora Linux" "openSUSE Tumbleweed" "Raspbian GNU/Linux" "Rocky Linux" "Ubuntu")
myCURRENT_DISTRIBUTION=$(awk -F= '/^NAME/{print $2}' /etc/os-release | tr -d '"')

if [[ ! " ${mySUPPORTED_DISTRIBUTIONS[*]} " =~ " ${myCURRENT_DISTRIBUTION} " ]]; then
  log_err "Unsupported distribution: ${myCURRENT_DISTRIBUTION}"
  log_info "Supported: AlmaLinux, Debian, Fedora, openSUSE Tumbleweed, Raspbian, Rocky Linux, Ubuntu"
  exit 1
fi

echo "### This installer will set up HoneyPied and all its dependencies on ${myCURRENT_DISTRIBUTION}."
echo "### The following will be configured:"
echo "###   - Docker CE, T-Pot user/group, sysctl, SSH port → 64295"
echo "###   - MACVLAN kernel module + interface selection"
echo "###   - Python venv at /opt/honeypied/venv"
echo "###   - honeypied.service (systemd), RL cron job"
echo "###   - Docker image pull (requires internet, may take a while)"
echo ""
myQST=""
while [ "${myQST}" != "y" ] && [ "${myQST}" != "n" ]; do
  read -rp "### Install HoneyPied? (y/n) " myQST
done
if [ "${myQST}" = "n" ]; then
  echo "### Aborting."
  exit 0
fi

# ── Phase 1: Bootstrap packages ───────────────────────────────────────────────
log_step "Phase 1/9 — Installing bootstrap packages"

case "${myCURRENT_DISTRIBUTION}" in
  "Fedora Linux")
    sudo dnf -y --refresh install ${myPACKAGES_FEDORA}
    ;;
  "Debian GNU/Linux"|"Raspbian GNU/Linux"|"Ubuntu")
    if ! command -v sudo >/dev/null 2>&1; then
      log_warn "'sudo' not found — installing via su (enter root password):"
      su -c "apt -y update && \
             NEEDRESTART_SUSPEND=1 apt -y install sudo ${myPACKAGES_DEBIAN} && \
             /usr/sbin/usermod -aG sudo ${myUSER} && \
             echo '${myUSER} ALL=(ALL:ALL) ALL' | tee /etc/sudoers.d/${myUSER} >/dev/null && \
             chmod 440 /etc/sudoers.d/${myUSER}"
      sudo echo "### sudo acquired."
    else
      sudo apt-get update -qq
      sudo NEEDRESTART_SUSPEND=1 apt-get install -y ${myPACKAGES_DEBIAN}
    fi
    ;;
  "openSUSE Tumbleweed")
    sudo zypper refresh
    sudo zypper install -y ${myPACKAGES_OPENSUSE}
    echo "export ANSIBLE_PYTHON_INTERPRETER=/bin/python3" | sudo tee /etc/profile.d/ansible.sh >/dev/null
    # shellcheck disable=SC1091
    source /etc/profile.d/ansible.sh
    ;;
  "AlmaLinux"|"Rocky Linux")
    sudo dnf -y --refresh install ${myPACKAGES_ROCKY}
    ansible-galaxy collection install ansible.posix
    ;;
esac
log_ok "Bootstrap packages installed."

# ── Phase 2: MACVLAN interface detection ──────────────────────────────────────
log_step "Phase 2/9 — Detecting MACVLAN-capable interfaces (nmap scan per interface)"
log_warn "This may take a few minutes depending on your network size."

supported_ifaces=()
# Only consider interfaces with a configured kernel route (not the default route)
active_ifaces=$(ip route | grep -v '^default' | grep -v 'linkdown' | grep 'kernel' | awk '{print $3}' | sort -u)

if [ -z "${active_ifaces}" ]; then
  log_err "No active interfaces found with a configured IPv4 address."
  log_info "Ensure your honeynet interface is up and has an IPv4 address."
  exit 1
fi

for iface in ${active_ifaces}; do
  ip_info=$(ip -o -f inet addr show "${iface}" 2>/dev/null | awk '{print $4}' | head -1)
  [ -z "${ip_info}" ] && continue

  full_ip=$(echo "${ip_info}" | cut -d'/' -f1)
  ip_base=$(echo "${ip_info}" | cut -d'.' -f1-3)
  prefix_len=$(echo "${ip_info}" | cut -d'/' -f2)

  log_info "Testing ${iface} (${ip_info}) — scanning ${ip_base}.0/${prefix_len}..."
  live_ips=$(nmap -sn -n "${ip_base}.0/${prefix_len}" 2>/dev/null \
             | grep 'Nmap scan report for' | awk '{print $NF}' | tr -d '()')

  # Other live hosts (exclude self)
  nethost_ips=$(echo "${live_ips}" | grep -v "^${full_ip}$" | grep -v "^$" || true)
  [ -z "${nethost_ips}" ] && continue

  # Build pool of unused IPs (.2–.254)
  unused_ips=()
  for i in $(seq 2 254); do
    candidate="${ip_base}.${i}"
    if ! echo "${live_ips}" | grep -q "^${candidate}$"; then
      unused_ips+=("${candidate}")
    fi
  done
  [ "${#unused_ips[@]}" -eq 0 ] && continue

  # Pick a random unused IP as MACVLAN test source
  test_ip="${unused_ips[$((RANDOM % ${#unused_ips[@]}))]}"
  # Pick a random live host as ping target
  test_target=$(echo "${nethost_ips}" | shuf -n 1)
  # Random MAC for test interface
  test_mac="AA:BB:CC:$(hexdump -n3 -e '3/1 "%02X"' /dev/urandom | sed 's/\(..\)/\1:/g;s/:$//')"

  sudo ip link add link "${iface}" name macvlan-test addr "${test_mac}" type macvlan mode bridge 2>/dev/null || true
  sudo ip link set macvlan-test up 2>/dev/null || true
  sudo ip addr add "${test_ip}/${prefix_len}" dev macvlan-test 2>/dev/null || true

  if ping -I macvlan-test -c 2 -W 2 "${test_target}" >/dev/null 2>&1; then
    supported_ifaces+=("${iface}")
    log_ok "${iface} — MACVLAN capable (reached ${test_target} via ${test_ip})"
  else
    log_info "${iface} — MACVLAN test failed, skipping."
  fi

  sudo ip addr del "${test_ip}/${prefix_len}" dev macvlan-test 2>/dev/null || true
  sudo ip link set macvlan-test down 2>/dev/null || true
  sudo ip link del macvlan-test 2>/dev/null || true
done

if [ "${#supported_ifaces[@]}" -eq 0 ]; then
  log_err "No MACVLAN-capable interface found."
  log_info "Ensure the honeynet interface has an IPv4 address and other hosts are reachable on that network."
  exit 1
fi

echo ""
printf "  ${BOLD}%-6s %-14s %-24s %-20s${NC}\n" "Select" "Interface" "IP/Prefix" "MAC"
printf "  %-6s %-14s %-24s %-20s\n"              "------" "---------" "---------" "---"
index=1
for iface in "${supported_ifaces[@]}"; do
  ip_addr=$(ip -o -f inet addr show "${iface}" | awk '{print $4}' | head -1)
  mac=$(cat "/sys/class/net/${iface}/address" 2>/dev/null || echo "N/A")
  printf "  %-6s %-14s %-24s %-20s\n" "${index}" "${iface}" "${ip_addr}" "${mac}"
  ((index++))
done
echo ""

HONEY_IFACE=""
while true; do
  read -rp "### Select honeynet interface [1-$((index-1))]: " myHONEY_SELECT
  if [[ "${myHONEY_SELECT}" =~ ^[0-9]+$ ]] && ((myHONEY_SELECT >= 1 && myHONEY_SELECT < index)); then
    HONEY_IFACE="${supported_ifaces[$((myHONEY_SELECT-1))]}"
    HONEY_IP=$(ip -o -f inet addr show "${HONEY_IFACE}" | awk '{print $4}' | head -1)
    HONEY_SUBNET=$(ip route | grep -v '^default' | grep 'kernel' | grep "${HONEY_IFACE}" | awk '{print $1}' | head -1)
    break
  fi
  log_warn "Invalid selection. Enter a number between 1 and $((index-1))."
done
log_ok "Selected interface: ${HONEY_IFACE}  IP: ${HONEY_IP}  Subnet: ${HONEY_SUBNET}"

# ── Phase 3: Configure honeypied.env ──────────────────────────────────────────
log_step "Phase 3/9 — Configuring HoneyPied environment"

read -rp "  Max HDBSCAN clusters [default: 3]: " myMAX_CLUSTER
myMAX_CLUSTER="${myMAX_CLUSTER:-3}"

read -rp "  Honeypot-to-real-host ratio 0.1–1.0 [default: 0.5]: " myHPOT_RATIO
myHPOT_RATIO="${myHPOT_RATIO:-0.5}"

read -rp "  AttackMap timezone (e.g. Asia/Jakarta) [default: UTC]: " myTIMEZONE
myTIMEZONE="${myTIMEZONE:-UTC}"

sed -i "s|^HONEYPIED_HPOT_INTERFACE=.*|HONEYPIED_HPOT_INTERFACE=${HONEY_IFACE}|"     "${HONEYPIED_CONF_FILE}"
sed -i "s|^HONEYPIED_HPOT_SUBNET=.*|HONEYPIED_HPOT_SUBNET=${HONEY_SUBNET}|"           "${HONEYPIED_CONF_FILE}"
sed -i "s|^HONEYPIED_SCANHOST_IPADDR=.*|HONEYPIED_SCANHOST_IPADDR=${HONEY_IP}|"       "${HONEYPIED_CONF_FILE}"
sed -i "s|^HONEYPIED_MAX_CLUSTER=.*|HONEYPIED_MAX_CLUSTER=${myMAX_CLUSTER}|"           "${HONEYPIED_CONF_FILE}"
sed -i "s|^HONEYPIED_HPOT_HOST_RATIO=.*|HONEYPIED_HPOT_HOST_RATIO=${myHPOT_RATIO}|"   "${HONEYPIED_CONF_FILE}"
sed -i "s|^TPOT_ATTACKMAP_TEXT_TIMEZONE=.*|TPOT_ATTACKMAP_TEXT_TIMEZONE=${myTIMEZONE}|" "${HONEYPIED_CONF_FILE}"
log_ok "honeypied.env configured."

# ── Phase 4: Web user setup ───────────────────────────────────────────────────
log_step "Phase 4/9 — Web interface user configuration"

myWEB_USER=""
while true; do
  myOK=""
  read -rp "  Web username: " myWEB_USER
  myWEB_USER=$(echo "${myWEB_USER}" | tr -cd "[:alnum:]_.-")
  echo "  Username: ${myWEB_USER}"
  while [[ ! "${myOK}" =~ [YyNn] ]]; do
    read -rp "  Correct? (y/n) " myOK
  done
  [[ "${myOK}" =~ [Yy] ]] && [ -n "${myWEB_USER}" ] && break
  echo ""
done

myWEB_PW="__unset__"
myWEB_PW2="__unset2__"
mySECURE=0
while [ "${myWEB_PW}" != "${myWEB_PW2}" ] || [ "${mySECURE}" = "0" ]; do
  while [ "${myWEB_PW}" = "__unset__" ] || [ -z "${myWEB_PW}" ]; do
    read -rsp "  Password: " myWEB_PW; echo
  done
  read -rsp "  Repeat password: " myWEB_PW2; echo
  if [ "${myWEB_PW}" != "${myWEB_PW2}" ]; then
    log_warn "Passwords do not match."
    myWEB_PW="__unset__"; myWEB_PW2="__unset2__"
    continue
  fi
  mySECURE=$(printf "%s" "${myWEB_PW}" | /usr/sbin/cracklib-check | grep -c "OK" || echo 0)
  if [ "${mySECURE}" = "0" ]; then
    myOK=""
    while [[ ! "${myOK}" =~ [YyNn] ]]; do
      read -rp "  Password is weak. Keep it anyway? (y/n) " myOK
    done
    if [[ "${myOK}" =~ [Nn] ]]; then
      myWEB_PW="__unset__"; myWEB_PW2="__unset2__"; mySECURE=0
    fi
  fi
done

if [ ! -f "${TPOT_CONF_FILE}" ]; then
  cp "${HONEYPIED_DIR}/env.example" "${TPOT_CONF_FILE}"
  log_info ".env created from env.example"
fi
myWEB_USER_ENC=$(htpasswd -b -n "${myWEB_USER}" "${myWEB_PW}")
myWEB_USER_ENC_B64=$(echo -n "${myWEB_USER_ENC}" | base64 -w0)
sed -i "s|^WEB_USER=.*|WEB_USER=${myWEB_USER_ENC_B64}|"                   "${TPOT_CONF_FILE}"
sed -i "s|^TPOT_DOCKER_COMPOSE=.*|TPOT_DOCKER_COMPOSE=./honeypied-run.yaml|" "${TPOT_CONF_FILE}"
log_ok "Web user '${myWEB_USER}' configured in .env"

# ── Phase 5: Ansible system setup ────────────────────────────────────────────
log_step "Phase 5/9 — Ansible system setup (Docker CE, sysctl, SSH, MACVLAN module, service)"

# Determine Ansible distro tag
case "${myCURRENT_DISTRIBUTION}" in
  "Fedora Linux")        myANSIBLE_TAG="Fedora" ;;
  "Debian GNU/Linux")    myANSIBLE_TAG="Debian" ;;
  "Raspbian GNU/Linux")  myANSIBLE_TAG="Raspbian" ;;
  "Rocky Linux")         myANSIBLE_TAG="Rocky" ;;
  *)                     myANSIBLE_TAG="${myCURRENT_DISTRIBUTION}" ;;
esac

if sudo -n true >/dev/null 2>&1; then
  myANSIBLE_BECOME_OPTION="--become"
else
  myANSIBLE_BECOME_OPTION="--ask-become-pass"
  log_info "Ansible will prompt for your sudo password (BECOME password)."
fi

rm -f "${INSTALL_LOG}"
log_info "Ansible log: ${INSTALL_LOG}"
ANSIBLE_LOG_PATH="${INSTALL_LOG}" ansible-playbook "${myANSIBLE_PLAYBOOK}" \
  -i "127.0.0.1," -c local \
  --tags "${myANSIBLE_TAG}" \
  -e "honeypied_dir=${HONEYPIED_DIR} honeypied_user=${myUSER}" \
  ${myANSIBLE_BECOME_OPTION}

if [ $? -ne 0 ]; then
  log_err "Ansible playbook failed. Review: ${INSTALL_LOG}"
  exit 1
fi
log_ok "Ansible setup complete."

# ── Phase 6: /opt/honeypied structure + Python venv ──────────────────────────
log_step "Phase 6/9 — Creating /opt/honeypied and Python virtual environment"

sudo mkdir -p "${OPT_DIR}"/{config,data,logs,run,venv}
sudo chown -R "${myUSER}:${myUSER}" "${OPT_DIR}"/{config,data,logs,run}
log_ok "/opt/honeypied directories created."

sudo python3 -m venv "${VENV_DIR}"
sudo chown -R "${myUSER}:${myUSER}" "${VENV_DIR}"
log_info "Installing Python packages (this may take a minute)..."
"${VENV_DIR}/bin/pip" install --upgrade pip --quiet
"${VENV_DIR}/bin/pip" install -r "${HONEYPIED_DIR}/requirements.txt"
log_ok "Python venv ready: ${VENV_DIR}"
log_ok "Packages installed: hdbscan, python-libnmap, ruamel.yaml, Flask, psutil, python-dotenv, numpy"

# ── Phase 7: ELK data directories ─────────────────────────────────────────────
log_step "Phase 7/9 — Preparing ELK data directories"

sudo mkdir -p "${HONEYPIED_DIR}/data/elk"/{data,log}
sudo chown -R 1000:1000 "${HONEYPIED_DIR}/data/elk"
sudo chmod -R 755 "${HONEYPIED_DIR}/data/elk"
log_ok "ELK dirs created with uid=1000 ownership: ${HONEYPIED_DIR}/data/elk"

# Verify disk space
AVAILABLE_GB=$(df -BG "${HONEYPIED_DIR}" | tail -1 | awk '{print $4}' | sed 's/G//')
if [ "${AVAILABLE_GB:-0}" -lt 10 ]; then
  log_warn "Only ${AVAILABLE_GB}GB free. Elasticsearch requires at least 10GB."
else
  log_ok "${AVAILABLE_GB}GB free — adequate for Elasticsearch."
fi

# ── Phase 8: RL cron job ──────────────────────────────────────────────────────
log_step "Phase 8/9 — Installing RL controller cron job"

CRON_JOB="*/15 * * * * ${VENV_DIR}/bin/python3 ${HONEYPIED_DIR}/scripts/rl_controller.py >> ${OPT_DIR}/logs/rl_controller.log 2>&1"
# Remove any pre-existing rl_controller.py cron entry, then add the new one
(crontab -l 2>/dev/null | grep -v "rl_controller.py" || true; echo "${CRON_JOB}") | crontab -
log_ok "RL controller scheduled: every 15 minutes via cron."

# ── Phase 9: Docker image pull ────────────────────────────────────────────────
log_step "Phase 9/9 — Pulling Docker images (internet required, ~GB of data)"
log_warn "This will take a while. Images are pulled once and cached locally."

sudo docker compose \
  --project-directory "${HONEYPIED_DIR}" \
  --env-file "${TPOT_CONF_FILE}" \
  --env-file "${HONEYPIED_CONF_FILE}" \
  -f "${HONEYPIED_DIR}/docker-compose-template.yaml" \
  pull

log_ok "Docker images pulled."

# ── Port conflict check ───────────────────────────────────────────────────────
echo ""
echo "### Checking for potential port conflicts with existing services:"
sudo netstat -tulpen 2>/dev/null || sudo ss -tulpen 2>/dev/null || true

# ── Done ──────────────────────────────────────────────────────────────────────
echo ""
echo -e "${BOLD}${GREEN}╔══════════════════════════════════════════════════════════╗"
echo -e "║        HoneyPied Installation Complete!                  ║"
echo -e "╚══════════════════════════════════════════════════════════╝${NC}"
echo ""
echo -e "  ${BOLD}Configuration written to:${NC}"
echo -e "  ${DIM}${HONEYPIED_CONF_FILE}${NC}  ← HoneyPied settings"
echo -e "  ${DIM}${TPOT_CONF_FILE}${NC}  ← T-Pot / web UI settings"
echo ""
echo -e "  ${BOLD}Interface:${NC} ${HONEY_IFACE}  (${HONEY_IP}, subnet ${HONEY_SUBNET})"
echo -e "  ${BOLD}Python venv:${NC} ${VENV_DIR}"
echo -e "  ${BOLD}Runtime data:${NC} ${OPT_DIR}/{config,data,logs,run}"
echo ""
echo -e "  ${BOLD}Next steps:${NC}"
echo -e "  1. ${YELLOW}Reboot${NC} and reconnect on port ${BOLD}64295${NC}:"
echo -e "     ${DIM}ssh -p 64295 ${myUSER}@<this-host>${NC}"
echo -e "  2. Run the full startup (nmap scan + deploy + RL):"
echo -e "     ${DIM}sudo bash ${HONEYPIED_DIR}/honeypied-orchestrate.sh start${NC}"
echo -e "  3. Check status anytime:"
echo -e "     ${DIM}sudo bash ${HONEYPIED_DIR}/honeypied-orchestrate.sh status${NC}"
echo ""
echo -e "  ${DIM}The honeypied.service (systemd) is installed and enabled."
echo -e "  It will auto-start HoneyPied on subsequent reboots.${NC}"
echo ""
