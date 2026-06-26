#!/bin/bash
#
# HONEYPIED ENVIRONMENT PREPARATION SCRIPT
# =========================================
# This script prepares the filesystem for Honeypied deployment
# Run this BEFORE executing dbscan-cluster.py
#

set -e

TPOT_HOME="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DATA_DIR="${TPOT_HOME}/data"

echo "========================================"
echo "  HONEYPIED Environment Preparation"
echo "========================================"
echo ""

# Check if running as root
if [ "$EUID" -ne 0 ]; then 
    echo "[!] Please run as root (sudo)"
    exit 1
fi

# Step 1: Clean old cluster data
echo "[*] Step 1: Cleaning old cluster data..."
if [ -d "${DATA_DIR}/cluster_"* ]; then
    rm -rf ${DATA_DIR}/cluster_*
    echo "    [+] Removed old cluster directories"
fi

if [ -d "${DATA_DIR}/nginx_dynamic" ]; then
    rm -rf ${DATA_DIR}/nginx_dynamic
    echo "    [+] Removed old nginx configurations"
fi

# Step 2: Prepare ELK directories
echo "[*] Step 2: Preparing ELK stack directories..."
mkdir -p ${DATA_DIR}/elk/data
mkdir -p ${DATA_DIR}/elk/log

# Elasticsearch runs as UID 1000 (NOT 2000 like other T-Pot services)
chown -R 1000:1000 ${DATA_DIR}/elk
chmod -R 755 ${DATA_DIR}/elk
echo "    [+] ELK directories created with proper permissions"

# Step 3: Verify sysctl settings for Elasticsearch
echo "[*] Step 3: Checking system configuration..."

# Check vm.max_map_count
CURRENT_MAX_MAP=$(sysctl -n vm.max_map_count 2>/dev/null || echo "0")
if [ "$CURRENT_MAX_MAP" -lt 262144 ]; then
    echo "    [!] vm.max_map_count is too low ($CURRENT_MAX_MAP)"
    echo "    [+] Setting vm.max_map_count=262144"
    sysctl -w vm.max_map_count=262144
    
    # Make it persistent
    if ! grep -q "vm.max_map_count" /etc/sysctl.conf; then
        echo "vm.max_map_count=262144" >> /etc/sysctl.conf
        echo "    [+] Made vm.max_map_count persistent in /etc/sysctl.conf"
    fi
else
    echo "    [+] vm.max_map_count is adequate ($CURRENT_MAX_MAP)"
fi

# Check memory overcommit
CURRENT_OVERCOMMIT=$(sysctl -n vm.overcommit_memory 2>/dev/null || echo "0")
if [ "$CURRENT_OVERCOMMIT" != "1" ]; then
    echo "    [!] vm.overcommit_memory should be 1 (currently $CURRENT_OVERCOMMIT)"
    echo "    [+] Setting vm.overcommit_memory=1"
    sysctl -w vm.overcommit_memory=1
    
    if ! grep -q "vm.overcommit_memory" /etc/sysctl.conf; then
        echo "vm.overcommit_memory=1" >> /etc/sysctl.conf
        echo "    [+] Made vm.overcommit_memory persistent"
    fi
else
    echo "    [+] vm.overcommit_memory is correct ($CURRENT_OVERCOMMIT)"
fi

# Step 4: Create .env file if missing
echo "[*] Step 4: Checking .env file..."
ENV_FILE="${TPOT_HOME}/.env"
if [ ! -f "$ENV_FILE" ]; then
    cat > "$ENV_FILE" << EOF
TPOT_REPO=ghcr.io/telekom-security
TPOT_VERSION=24.04.1
EOF
    echo "    [+] Created .env file at $ENV_FILE"
else
    echo "    [+] .env file already exists"
fi

# Step 5: Verify Docker is running
echo "[*] Step 5: Verifying Docker..."
if ! systemctl is-active --quiet docker; then
    echo "    [!] Docker is not running. Starting Docker..."
    systemctl start docker
    sleep 3
fi
echo "    [+] Docker is running"

# Step 6: Check available disk space
echo "[*] Step 6: Checking disk space..."
AVAILABLE_SPACE=$(df -BG ${DATA_DIR} | tail -1 | awk '{print $4}' | sed 's/G//')
if [ "$AVAILABLE_SPACE" -lt 10 ]; then
    echo "    [!] WARNING: Low disk space (${AVAILABLE_SPACE}GB available)"
    echo "    [!] Elasticsearch requires at least 10GB free space"
else
    echo "    [+] Adequate disk space (${AVAILABLE_SPACE}GB available)"
fi

echo ""
echo "========================================"
echo "  Environment Preparation Complete!"
echo "========================================"
echo ""
echo "Next steps:"
echo "  1. Run: sudo bash honeypied-orchestrate.sh start"
echo "  2. Monitor: sudo bash honeypied-orchestrate.sh logs"
echo "  3. Check status: sudo bash honeypied-orchestrate.sh status"
echo ""
echo "To disable ELK stack (for testing), edit dbscan-cluster.py and set:"
echo "  ENABLE_ELK = False"
echo ""
