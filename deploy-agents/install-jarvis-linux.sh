#!/usr/bin/env bash
# ==============================================================================
# Jarvis SecOps - Turnkey Linux & Proxmox Telemetry Installer
# (Filebeat + Optional Auditbeat for Debian / Ubuntu / Proxmox VE / LXC)
#
# Automatically detects host role and enables matching log collectors:
#   - All Linux hosts: SSH / sudo / PAM authentication (journald & /var/log/auth.log)
#   - Proxmox VE host (e.g. pve 10.0.0.10): pvedaemon / pveproxy / cluster logs
#   - Docker hosts (e.g. orchestrator 10.0.0.20): container stdout/stderr JSON logs
#     (automatically excluding jarvis-elasticsearch & jarvis-logstash to prevent loops)
#   - Samba hosts (e.g. fileshare 101): /var/log/samba/log.* SMB share & auth events
#   - Full VMs / Bare-Metal: installs Auditbeat (Linux Sysmon equivalent: execve,
#     sockets, file integrity). Automatically skipped inside LXC containers where
#     kernel auditd netlink is restricted.
#
# Usage:
#   sudo bash install-jarvis-linux.sh --elastic-host 10.0.0.20
#   sudo bash install-jarvis-linux.sh --elastic-host 10.0.0.20 --api-key "id:secret"
# ==============================================================================

set -euo pipefail

ELASTIC_HOST="10.0.0.20"
ELASTIC_PORT="9200"
ELASTIC_SCHEME="http"
ELASTIC_USER="elastic"
ELASTIC_PASSWORD=""
ELASTIC_API_KEY=""
CA_FINGERPRINT=""
BEAT_VERSION="8.17.0"
SKIP_AUDITBEAT="false"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --elastic-host) ELASTIC_HOST="$2"; shift 2 ;;
    --elastic-port) ELASTIC_PORT="$2"; shift 2 ;;
    --elastic-scheme) ELASTIC_SCHEME="$2"; shift 2 ;;
    --user) ELASTIC_USER="$2"; shift 2 ;;
    --password) ELASTIC_PASSWORD="$2"; shift 2 ;;
    --api-key) ELASTIC_API_KEY="$2"; shift 2 ;;
    --ca-fingerprint) CA_FINGERPRINT="$2"; ELASTIC_SCHEME="https"; shift 2 ;;
    --version) BEAT_VERSION="$2"; shift 2 ;;
    --skip-auditbeat) SKIP_AUDITBEAT="true"; shift 1 ;;
    -h|--help)
      grep '^#' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *) echo "[!] Unknown option: $1"; exit 1 ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  echo "[!] Please run as root (e.g. sudo bash $0 ...)"
  exit 1
fi

HOSTNAME_SHORT="$(hostname -s)"
ELASTIC_URL="${ELASTIC_SCHEME}://${ELASTIC_HOST}:${ELASTIC_PORT}"
ARCH="$(dpkg --print-architecture 2>/dev/null || echo amd64)"

# Detect environment roles
IS_LXC="false"
if grep -qaE 'container=lxc|/lxc/' /proc/1/environ /proc/1/cgroup 2>/dev/null || [[ "$(systemd-detect-virt 2>/dev/null || true)" == "lxc" ]]; then
  IS_LXC="true"
fi

IS_PROXMOX="false"
[[ -d /etc/pve ]] && IS_PROXMOX="true"

IS_DOCKER="false"
[[ -d /var/lib/docker/containers ]] && IS_DOCKER="true"

IS_SAMBA="false"
[[ -x /usr/sbin/smbd ]] && IS_SAMBA="true"

echo "========================================================================"
echo " Jarvis SecOps - Linux / Proxmox Telemetry Installer"
echo " Host: ${HOSTNAME_SHORT} (${ARCH}) -> SIEM: ${ELASTIC_URL}"
echo " Detected Roles: Proxmox=${IS_PROXMOX} | Docker=${IS_DOCKER} | Samba=${IS_SAMBA} | LXC=${IS_LXC}"
echo "========================================================================"

# Prompt securely if credentials weren't supplied
if [[ -z "${ELASTIC_API_KEY}" && -z "${ELASTIC_PASSWORD}" ]]; then
  echo ""
  read -rp "Use [1] Elastic API Key (Recommended) or [2] Username/Password? (1/2): " AUTH_MODE
  if [[ "${AUTH_MODE}" == "1" ]]; then
    read -rsp "Enter Elastic API Key (id:key): " ELASTIC_API_KEY
    echo ""
  else
    read -rp "Elasticsearch Username [${ELASTIC_USER}]: " INPUT_USER
    [[ -n "${INPUT_USER}" ]] && ELASTIC_USER="${INPUT_USER}"
    read -rsp "Elasticsearch Password for '${ELASTIC_USER}': " ELASTIC_PASSWORD
    echo ""
  fi
fi

if [[ -z "${ELASTIC_API_KEY}" && -z "${ELASTIC_PASSWORD}" ]]; then
  echo "[!] No credentials provided. Pass --api-key or --password."
  exit 1
fi

# Build YAML auth & TLS block
if [[ -n "${ELASTIC_API_KEY}" ]]; then
  AUTH_YAML="  api_key: \"${ELASTIC_API_KEY}\""
else
  AUTH_YAML="  username: \"${ELASTIC_USER}\"
  password: \"${ELASTIC_PASSWORD}\""
fi
if [[ -n "${CA_FINGERPRINT}" ]]; then
  AUTH_YAML="${AUTH_YAML}
  ssl.ca_trusted_fingerprint: \"${CA_FINGERPRINT}\""
fi

# ------------------------------------------------------------------------------
# Step 1: Install Prerequisites & Filebeat
# ------------------------------------------------------------------------------
echo "[*] Checking curl / ca-certificates..."
if ! command -v curl >/dev/null 2>&1; then
  apt-get update -qq && apt-get install -y -qq curl ca-certificates
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

FB_DEB="filebeat-${BEAT_VERSION}-${ARCH}.deb"
echo "[*] Downloading Elastic Filebeat ${BEAT_VERSION} (${ARCH})..."
curl -fsSL "https://artifacts.elastic.co/downloads/beats/filebeat/${FB_DEB}" -o "${TMP_DIR}/${FB_DEB}"
dpkg -i "${TMP_DIR}/${FB_DEB}" >/dev/null
echo "[+] Filebeat ${BEAT_VERSION} installed."

# ------------------------------------------------------------------------------
# Step 2: Generate Role-Aware /etc/filebeat/filebeat.yml
# ------------------------------------------------------------------------------
echo "[*] Writing Jarvis ECS configuration to /etc/filebeat/filebeat.yml..."

EXTRA_TAGS="\"jarvis-endpoint\", \"linux\""
[[ "${IS_PROXMOX}" == "true" ]] && EXTRA_TAGS="${EXTRA_TAGS}, \"proxmox\""
[[ "${IS_DOCKER}" == "true" ]]  && EXTRA_TAGS="${EXTRA_TAGS}, \"docker\""
[[ "${IS_SAMBA}" == "true" ]]   && EXTRA_TAGS="${EXTRA_TAGS}, \"samba\", \"fileshare\""

cat > /etc/filebeat/filebeat.yml <<EOF
# Jarvis SecOps Linux / Proxmox Telemetry Configuration
# Host: ${HOSTNAME_SHORT}

filebeat.inputs:
  # 1. Systemd Journal (captures SSH, sudo, PAM, Proxmox pvedaemon/pveproxy on Debian 12/13 & Ubuntu)
  - type: journald
    id: jarvis-journald-auth
    seek: tail
    include_matches:
      - _SYSTEMD_UNIT=ssh.service
      - _SYSTEMD_UNIT=sshd.service
      - _SYSTEMD_UNIT=sudo.service
      - _SYSTEMD_UNIT=pvedaemon.service
      - _SYSTEMD_UNIT=pveproxy.service
      - _SYSTEMD_UNIT=pve-cluster.service
      - _SYSTEMD_UNIT=smbd.service
      - _SYSTEMD_UNIT=docker.service
    fields:
      event.dataset: system.auth
    fields_under_root: true

  # 2. Classic Auth & Syslog files (if rsyslog is installed)
  - type: filestream
    id: jarvis-varlog-auth
    enabled: true
    paths:
      - /var/log/auth.log
      - /var/log/syslog
    fields:
      event.dataset: system.auth
    fields_under_root: true
EOF

if [[ "${IS_SAMBA}" == "true" ]]; then
  cat >> /etc/filebeat/filebeat.yml <<'EOF'

  # 3. Samba SMB Share & Authentication Logs (fileshare)
  - type: filestream
    id: jarvis-samba-logs
    enabled: true
    paths:
      - /var/log/samba/log.*
    prospector.scanner.exclude_files: ['\.gz$', '\.old$']
    fields:
      event.dataset: samba.audit
      service.type: samba
    fields_under_root: true
EOF
fi

if [[ "${IS_DOCKER}" == "true" ]]; then
  cat >> /etc/filebeat/filebeat.yml <<'EOF'

  # 4. Docker Container Logs (excluding SIEM containers to avoid feedback loops)
  - type: container
    id: jarvis-docker-containers
    enabled: true
    paths:
      - '/var/lib/docker/containers/*/*.log'
    processors:
      - add_docker_metadata:
          host: "unix:///var/run/docker.sock"
      - drop_event:
          when:
            or:
              - equals:
                  container.name: "jarvis-elasticsearch"
              - equals:
                  container.name: "jarvis-logstash"
              - equals:
                  container.name: "jarvis-kibana"
EOF
fi

cat >> /etc/filebeat/filebeat.yml <<EOF

setup.template.settings:
  index.number_of_shards: 1
  index.number_of_replicas: 0

tags: [${EXTRA_TAGS}]

output.elasticsearch:
  hosts: ["${ELASTIC_URL}"]
${AUTH_YAML}

processors:
  - add_host_metadata:
      when.not.contains.tags: forwarded

logging.level: info
EOF

chmod 600 /etc/filebeat/filebeat.yml
chown root:root /etc/filebeat/filebeat.yml

echo "[*] Validating Filebeat config & SIEM output..."
filebeat test config -c /etc/filebeat/filebeat.yml
filebeat test output -c /etc/filebeat/filebeat.yml
filebeat setup --index-management -c /etc/filebeat/filebeat.yml >/dev/null 2>&1 || true
systemctl daemon-reload
systemctl enable --now filebeat
systemctl restart filebeat
echo "[+] Filebeat active and shipping to ${ELASTIC_URL} -> filebeat-${BEAT_VERSION}"

# ------------------------------------------------------------------------------
# Step 3: Install Auditbeat (Linux Sysmon Equivalent) on Full VMs / Bare-Metal
# ------------------------------------------------------------------------------
if [[ "${SKIP_AUDITBEAT}" == "true" || "${IS_LXC}" == "true" ]]; then
  if [[ "${IS_LXC}" == "true" ]]; then
    echo "[*] LXC container detected: skipping Auditbeat (kernel auditd requires VM or bare-metal host)."
  else
    echo "[*] Skipping Auditbeat (--skip-auditbeat specified)."
  fi
else
  AB_DEB="auditbeat-${BEAT_VERSION}-${ARCH}.deb"
  echo "[*] Downloading Elastic Auditbeat ${BEAT_VERSION} (${ARCH}) for kernel process & socket telemetry..."
  curl -fsSL "https://artifacts.elastic.co/downloads/beats/auditbeat/${AB_DEB}" -o "${TMP_DIR}/${AB_DEB}"
  dpkg -i "${TMP_DIR}/${AB_DEB}" >/dev/null

  cat > /etc/auditbeat/auditbeat.yml <<EOF
# Jarvis SecOps Linux Kernel & Security Audit Telemetry (Auditbeat)
# Host: ${HOSTNAME_SHORT}

auditbeat.modules:
  - module: auditd
    audit_rule_files: [ '\${path.config}/audit.rules.d/*.conf' ]
    audit_rules: |
      ## Monitor 64-bit process execution (Linux equivalent of Sysmon EID 1)
      -a always,exit -F arch=b64 -S execve,execveat -k exec
      ## Monitor sensitive identity/auth file changes
      -w /etc/passwd -p wa -k identity
      -w /etc/shadow -p wa -k identity
      -w /etc/sudoers -p wa -k identity
      -w /etc/ssh/sshd_config -p wa -k sshd_config

  - module: system
    datasets:
      - login
      - user
      - socket
    state.period: 12h
    socket.include_localhost: false

setup.template.settings:
  index.number_of_shards: 1
  index.number_of_replicas: 0

tags: [${EXTRA_TAGS}, "auditbeat"]

output.elasticsearch:
  hosts: ["${ELASTIC_URL}"]
${AUTH_YAML}

processors:
  - add_host_metadata: ~

logging.level: info
EOF

  chmod 600 /etc/auditbeat/auditbeat.yml
  chown root:root /etc/auditbeat/auditbeat.yml

  echo "[*] Validating Auditbeat config & starting service..."
  auditbeat test config -c /etc/auditbeat/auditbeat.yml
  auditbeat setup --index-management -c /etc/auditbeat/auditbeat.yml >/dev/null 2>&1 || true
  systemctl daemon-reload
  systemctl enable --now auditbeat
  systemctl restart auditbeat
  echo "[+] Auditbeat active (process exec, sockets, SSH logins, identity FIM) -> auditbeat-${BEAT_VERSION}."
fi

echo ""
echo "========================================================================"
echo " Jarvis Linux Agent Installation Complete on ${HOSTNAME_SHORT}!"
echo "========================================================================"
systemctl --no-pager -l status filebeat | head -n 5
if [[ "${SKIP_AUDITBEAT}" != "true" && "${IS_LXC}" != "true" ]]; then
  systemctl --no-pager -l status auditbeat | head -n 5
fi
echo "Verify in Kibana: http://${ELASTIC_HOST}:5601 -> Discover -> filebeat-* / auditbeat-*"
