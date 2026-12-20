#!/usr/bin/env bash
# ==============================================================================
# Jarvis SecOps - 24/7 Jarvis Pulse Daemon Installer (Proxmox VM 100)
#
# Auto-detects the live Jarvis mcp-server directory (e.g. /opt/jarvis/mcp-server
# or /opt/jarvis/mcp-server), ensures a local Python venv with dependencies is ready,
# and installs/restarts `jarvis-pulse.service` for 24/7 Raindrop Baseline self-healing,
# 15m SOAR sweeps, 60m C2 Beacon + DNS Tunneling hunts, and 07:00 AM Morning Briefs.
# ==============================================================================

set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "[!] Please run as root (sudo bash $0)"
  exit 1
fi

MCP_DIR="${1:-}"
if [[ -z "${MCP_DIR}" ]]; then
  for cand in /home/*/Jarvis/mcp-server /opt/jarvis/mcp-server "$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/mcp-server"; do
    if [[ -d "${cand}/src" ]]; then
      MCP_DIR="${cand}"
      break
    fi
  done
fi

if [[ -z "${MCP_DIR}" || ! -d "${MCP_DIR}/src" ]]; then
  echo "[!] Could not locate Jarvis mcp-server directory. Pass it explicitly: sudo bash $0 /path/to/Jarvis/mcp-server"
  exit 1
fi

RUN_USER="$(stat -c '%U' "${MCP_DIR}")"
VENV_DIR="${MCP_DIR}/.venv"

echo "========================================================================"
echo " Jarvis Pulse 24/7 Service Installer"
echo " MCP Dir: ${MCP_DIR} | Owner: ${RUN_USER}"
echo "========================================================================"

if [[ ! -x "${VENV_DIR}/bin/python" ]]; then
  echo "[*] Creating Python virtual environment at ${VENV_DIR}..."
  apt-get update -qq && apt-get install -y -qq python3-venv python3-pip >/dev/null 2>&1 || true
  sudo -u "${RUN_USER}" python3 -m venv "${VENV_DIR}"
fi

echo "[*] Installing / updating mcp-server dependencies..."
sudo -u "${RUN_USER}" "${VENV_DIR}/bin/pip" install --quiet --upgrade pip
sudo -u "${RUN_USER}" "${VENV_DIR}/bin/pip" install --quiet -e "${MCP_DIR}"
# Enforce Elasticsearch 8.x client compatibility against ES 8.17.0 (prevents v9 Accept-header 400 errors)
sudo -u "${RUN_USER}" "${VENV_DIR}/bin/pip" install --quiet "elasticsearch[async]>=8.15.0,<9.0.0"
ES_PY_VER="$("${VENV_DIR}/bin/python" -c 'import elasticsearch; print(elasticsearch.__version__)')"
echo "[*] Verified elasticsearch Python client version: ${ES_PY_VER}"

if [[ ! -f "${MCP_DIR}/.env" ]]; then
  echo "[!] WARNING: ${MCP_DIR}/.env not found! Copy your mcp-server/.env (with ELASTIC_API_KEY & ca.crt) to ${MCP_DIR}/.env before starting."
fi

cat > /etc/systemd/system/jarvis-pulse.service <<EOF
[Unit]
Description=Jarvis Pulse 24/7 Autonomous SecOps, SOAR, Beacon Hunter & Raindrop Baseline Service
After=network-online.target docker.service
Wants=network-online.target

[Service]
Type=simple
User=${RUN_USER}
WorkingDirectory=${MCP_DIR}
Environment="ELASTIC_HOST=127.0.0.1"
Environment="OLLAMA_HOST=127.0.0.1"
ExecStart=${VENV_DIR}/bin/python -m src.jarvis_pulse --interval 60
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable jarvis-pulse.service
systemctl restart jarvis-pulse.service
sleep 2
systemctl --no-pager -l status jarvis-pulse.service | head -n 15
echo "[+] jarvis-pulse.service active! Follow logs with: journalctl -u jarvis-pulse -f"
