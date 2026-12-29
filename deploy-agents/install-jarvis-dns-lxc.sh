#!/usr/bin/env bash
# ==============================================================================
# Jarvis SecOps — Phase 2 Central DNS (AdGuard Home + Filebeat 8.17.0) Installer
# ==============================================================================
# Turnkey installer for a dedicated Proxmox LXC (e.g., CT 102, 10.0.0.202)
# running AdGuard Home as the homelab's authoritative recursive DNS forwarder
# across both Default (10.0.0.0/24) and IoT (10.0.20.0/24) VLANs.
#
# What this script configures:
#   1. Frees UDP/TCP port 53 cleanly if systemd-resolved stub listener is active.
#   2. Installs AdGuard Home to /opt/AdGuardHome as a systemd service.
#   3. Seeds /opt/AdGuardHome/AdGuardHome.yaml with:
#        - Encrypted DoH upstreams (Quad9 Threat-Blocking + Cloudflare fallback)
#        - Conditional local domain & private PTR forwarding to UDR7 (10.0.0.1)
#        - DNSSEC validation & zero local ratelimiting (prevents IoT/LAN bursts)
#        - Persistent NDJSON querylog.json with frequent flush (size_memory: 100)
#        - Curated security blocklists (AdGuard DNS Filter + HaGeZi TIF)
#   4. Installs Elastic Filebeat 8.17.0 tailing /opt/AdGuardHome/data/querylog.json
#      and shipping to Logstash Beats :5044 (16-dns-filter.conf -> logs-network.dns-default).
#
# Usage (inside CT 102 as root):
#   bash install-jarvis-dns-lxc.sh \
#     --siem-host 10.0.0.20 \
#     --gateway-ip 10.0.0.1 \
#     --admin-password "ChooseAStrongPassword"
# ==============================================================================
set -euo pipefail

BEAT_VERSION="8.17.0"
SIEM_HOST="${SIEM_HOST:-10.0.0.20}"
LOGSTASH_PORT="${LOGSTASH_PORT:-5044}"
GATEWAY_IP="${GATEWAY_IP:-10.0.0.1}"
LOCAL_DOMAIN="${LOCAL_DOMAIN:-localdomain}"
ADMIN_USER="${ADMIN_USER:-admin}"
ADMIN_PASSWORD="${ADMIN_PASSWORD:-}"
ADMIN_PORT="${ADMIN_PORT:-80}"
FORCE_CONFIG="false"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --siem-host)      SIEM_HOST="$2"; shift 2 ;;
    --logstash-port)  LOGSTASH_PORT="$2"; shift 2 ;;
    --gateway-ip)     GATEWAY_IP="$2"; shift 2 ;;
    --local-domain)   LOCAL_DOMAIN="$2"; shift 2 ;;
    --admin-user)     ADMIN_USER="$2"; shift 2 ;;
    --admin-password) ADMIN_PASSWORD="$2"; shift 2 ;;
    --admin-port)     ADMIN_PORT="$2"; shift 2 ;;
    --force-config)   FORCE_CONFIG="true"; shift ;;
    -h|--help)
      echo "Usage: $0 [--siem-host 10.0.0.20] [--logstash-port 5044] [--gateway-ip 10.0.0.1] [--local-domain localdomain] [--admin-user admin] [--admin-password PASS] [--admin-port 80] [--force-config]"
      exit 0
      ;;
    *) echo "[!] Unknown option: $1"; exit 1 ;;
  esac
done

if [[ "${EUID}" -ne 0 ]]; then
  echo "[!] Please run as root inside the DNS LXC."
  exit 1
fi

ARCH="$(dpkg --print-architecture)"
case "${ARCH}" in
  amd64) AGH_ARCH="amd64" ;;
  arm64) AGH_ARCH="arm64" ;;
  *) echo "[!] Unsupported architecture: ${ARCH}"; exit 1 ;;
esac

echo "========================================================================"
echo " Jarvis SecOps — Phase 2 Central DNS (AdGuard Home + Filebeat ${BEAT_VERSION})"
echo " SIEM Logstash Target : ${SIEM_HOST}:${LOGSTASH_PORT}"
echo " UDR7 Local Forwarder : ${GATEWAY_IP} (domain: .${LOCAL_DOMAIN})"
echo " Architecture         : ${ARCH}"
echo "========================================================================"

# ------------------------------------------------------------------------------
# Step 1: Prerequisites (curl, tar, apache2-utils for bcrypt, dnsutils)
# ------------------------------------------------------------------------------
echo "[*] Installing required packages..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq curl ca-certificates tar apache2-utils dnsutils >/dev/null

# ------------------------------------------------------------------------------
# Step 2: Free Port 53 if systemd-resolved Stub Listener Is Active
# ------------------------------------------------------------------------------
if systemctl is-active --quiet systemd-resolved 2>/dev/null; then
  echo "[*] Disabling systemd-resolved stub listener on :53 so AdGuard Home can bind cleanly..."
  mkdir -p /etc/systemd/resolved.conf.d
  cat > /etc/systemd/resolved.conf.d/adguardhome.conf <<EOF
[Resolve]
DNS=9.9.9.9 1.1.1.1
DNSStubListener=no
EOF
  if [[ -L /etc/resolv.conf ]]; then
    rm -f /etc/resolv.conf
  fi
  printf "nameserver 9.9.9.9\nnameserver 1.1.1.1\n" > /etc/resolv.conf
  systemctl restart systemd-resolved || true
fi

# ------------------------------------------------------------------------------
# Step 3: Install AdGuard Home (/opt/AdGuardHome)
# ------------------------------------------------------------------------------
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

if [[ ! -x /opt/AdGuardHome/AdGuardHome ]]; then
  echo "[*] Downloading latest AdGuard Home (linux_${AGH_ARCH})..."
  curl -fsSL "https://static.adguard.com/adguardhome/release/AdGuardHome_linux_${AGH_ARCH}.tar.gz" \
    -o "${TMP_DIR}/AdGuardHome.tar.gz"
  tar -xzf "${TMP_DIR}/AdGuardHome.tar.gz" -C /opt
  chmod +x /opt/AdGuardHome/AdGuardHome
  mkdir -p /opt/AdGuardHome/data
  echo "[+] Extracted AdGuard Home to /opt/AdGuardHome"
else
  echo "[*] AdGuard Home binary already installed at /opt/AdGuardHome/AdGuardHome"
fi

# ------------------------------------------------------------------------------
# Step 4: Seed Pre-Hardened AdGuardHome.yaml
# ------------------------------------------------------------------------------
AGH_CFG="/opt/AdGuardHome/AdGuardHome.yaml"
GENERATED_PW="false"
if [[ ! -f "${AGH_CFG}" || "${FORCE_CONFIG}" == "true" ]]; then
  if [[ -z "${ADMIN_PASSWORD}" ]]; then
    ADMIN_PASSWORD="$(tr -dc 'A-Za-z0-9' </dev/urandom | head -c 20)"
    GENERATED_PW="true"
  fi
  # Generate bcrypt password hash required by AdGuardHome.yaml
  PW_HASH="$(htpasswd -nbB -C 10 "${ADMIN_USER}" "${ADMIN_PASSWORD}" | cut -d: -f2)"

  echo "[*] Writing pre-configured ${AGH_CFG}..."
  cat > "${AGH_CFG}" <<EOF
http:
  pprof:
    port: 6060
    enabled: false
  address: 0.0.0.0:${ADMIN_PORT}
  session_ttl: 720h
users:
  - name: ${ADMIN_USER}
    password: ${PW_HASH}
auth_attempts: 5
block_auth_min: 15
http_proxy: ""
language: ""
theme: auto
dns:
  bind_hosts:
    - 0.0.0.0
  port: 53
  anonymize_client_ip: false
  ratelimit: 0
  ratelimit_subnet_len_ipv4: 24
  ratelimit_subnet_len_ipv6: 56
  ratelimit_whitelist: []
  refuse_any: true
  upstream_dns:
    - "[/${LOCAL_DOMAIN}/]${GATEWAY_IP}"
    - "[/0.0.10.in-addr.arpa/]${GATEWAY_IP}"
    - "[/20.0.10.in-addr.arpa/]${GATEWAY_IP}"
    - https://dns.quad9.net/dns-query
    - https://cloudflare-dns.com/dns-query
  upstream_dns_file: ""
  bootstrap_dns:
    - 9.9.9.9
    - 1.1.1.1
  fallback_dns:
    - tls://dns.quad9.net
    - tls://1.1.1.1
  upstream_mode: load_balance
  fastest_timeout: 1s
  allowed_clients: []
  disallowed_clients: []
  blocked_hosts:
    - version.bind
    - id.server
    - hostname.bind
  trusted_proxies:
    - 127.0.0.0/8
    - ::1/128
  cache_size: 8388608
  cache_ttl_min: 0
  cache_ttl_max: 0
  cache_optimistic: true
  bogus_nxdomain: []
  aaaa_disabled: false
  enable_dnssec: true
  edns_client_subnet:
    custom_ip: ""
    enabled: false
    use_custom: false
  max_goroutines: 300
  handle_ddr: true
  ipset: []
  ipset_file: ""
  bootstrap_prefer_ipv6: false
  upstream_timeout: 10s
  private_networks: []
  use_private_ptr_resolvers: true
  local_ptr_upstreams:
    - ${GATEWAY_IP}
  use_dns64: false
  dns64_prefixes: []
  serve_http3: false
  use_http3_upstreams: false
  serve_plain_dns: true
  hostsfile_enabled: true
tls:
  enabled: false
  server_name: ""
  force_https: false
  port_https: 443
  port_dns_over_tls: 853
  port_dns_over_quic: 853
  port_dnscrypt: 0
  dnscrypt_config_file: ""
  allow_unencrypted_doh: false
  certificate_chain: ""
  private_key: ""
  certificate_path: ""
  private_key_path: ""
  strict_sni_check: false
querylog:
  dir_path: ""
  ignored: []
  interval: 24h
  size_memory: 100
  enabled: true
  file_enabled: true
statistics:
  dir_path: ""
  ignored: []
  interval: 24h
  enabled: true
filters:
  - enabled: true
    url: https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt
    name: AdGuard DNS filter
    id: 1
  - enabled: true
    url: https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/tif.txt
    name: HaGeZi Threat Intelligence Feeds (Malware/C2/Phishing)
    id: 2
whitelist_filters: []
user_rules: []
dhcp:
  enabled: false
filtering:
  blocking_ipv4: ""
  blocking_ipv6: ""
  blocked_services:
    schedule:
      time_zone: UTC
    ids: []
  protection_disabled_until: null
  safe_search:
    enabled: false
  blocking_mode: default
  parental_block_host: family-block.dns.adguard.com
  safebrowsing_block_host: standard-block.dns.adguard.com
  rewrites: []
  safebrowsing_cache_size: 1048576
  safesearch_cache_size: 1048576
  parental_cache_size: 1048576
  cache_time: 30
  filters_update_interval: 24
  blocked_response_ttl: 10
  filtering_enabled: true
  parental_enabled: false
  safebrowsing_enabled: true
  protection_enabled: true
clients:
  runtime_sources:
    whois: true
    arp: true
    rdns: true
    dhcp: true
    hosts: true
  persistent: []
log:
  enabled: true
  file: ""
  max_backups: 0
  max_size: 100
  max_age: 3
  compress: false
  local_time: false
  verbose: false
os:
  group: ""
  user: ""
  rlimit_nofile: 0
schema_version: 28
EOF
  chmod 600 "${AGH_CFG}"
else
  echo "[*] Existing ${AGH_CFG} preserved (pass --force-config to overwrite)."
fi

# Install & start AdGuard Home systemd service
echo "[*] Registering and starting AdGuardHome systemd service..."
/opt/AdGuardHome/AdGuardHome -s install >/dev/null 2>&1 || true
systemctl daemon-reload
systemctl enable --now AdGuardHome
systemctl restart AdGuardHome
sleep 2

# ------------------------------------------------------------------------------
# Step 5: Install Elastic Filebeat 8.17.0 -> Logstash :5044 (16-dns-filter.conf)
# ------------------------------------------------------------------------------
if ! command -v filebeat >/dev/null 2>&1; then
  FB_DEB="filebeat-${BEAT_VERSION}-${ARCH}.deb"
  echo "[*] Downloading Elastic Filebeat ${BEAT_VERSION} (${ARCH})..."
  curl -fsSL "https://artifacts.elastic.co/downloads/beats/filebeat/${FB_DEB}" -o "${TMP_DIR}/${FB_DEB}"
  dpkg -i "${TMP_DIR}/${FB_DEB}" >/dev/null
else
  echo "[*] Filebeat already installed: $(filebeat version)"
fi

# Ensure querylog.json exists so Filebeat opens it immediately on first run
mkdir -p /opt/AdGuardHome/data
touch /opt/AdGuardHome/data/querylog.json

echo "[*] Writing /etc/filebeat/filebeat.yml -> Logstash ${SIEM_HOST}:${LOGSTASH_PORT}..."
cat > /etc/filebeat/filebeat.yml <<EOF
# Jarvis SecOps — Phase 2 Central DNS (AdGuard Home) Telemetry Shipper
# Ships AdGuard Home NDJSON query logs to Logstash :5044 (16-dns-filter.conf),
# which decodes Base64 RFC 1035 DNS Answers and indexes ECS docs into
# logs-network.dns-default (30-day ILM).

filebeat.inputs:
  - type: filestream
    id: jarvis-adguard-querylog
    enabled: true
    paths:
      - /opt/AdGuardHome/data/querylog.json
    prospector.scanner.check_interval: 5s
    fields:
      event.dataset: adguard.dns
    fields_under_root: true

tags: ["adguard_dns", "network", "dns"]

output.logstash:
  hosts: ["${SIEM_HOST}:${LOGSTASH_PORT}"]

processors:
  - add_host_metadata: ~

logging.level: info
EOF

chmod 600 /etc/filebeat/filebeat.yml
chown root:root /etc/filebeat/filebeat.yml

echo "[*] Validating Filebeat config & Logstash connectivity..."
filebeat test config -c /etc/filebeat/filebeat.yml
filebeat test output -c /etc/filebeat/filebeat.yml || echo "[!] Warning: Logstash ${SIEM_HOST}:${LOGSTASH_PORT} unreachable right now — verify UFW / container status."
systemctl daemon-reload
systemctl enable --now filebeat
systemctl restart filebeat

# ------------------------------------------------------------------------------
# Step 6: Built-In Verification (DNS Port 53 + Local Resolution)
# ------------------------------------------------------------------------------
echo ""
echo "[*] Verifying AdGuard Home UDP/TCP :53 listener..."
ss -ulnp | grep -E ':53\b' || true
echo "[*] Testing DNS resolution via 127.0.0.1..."
dig +short @127.0.0.1 example.com A || true

HOST_IP="$(hostname -I | awk '{print $1}')"
echo ""
echo "========================================================================"
echo " Jarvis Phase 2 Central DNS (AdGuard Home) Installation Complete!"
echo "========================================================================"
echo " DNS Server IP : ${HOST_IP}:53 (UDP/TCP)"
echo " Web UI        : http://${HOST_IP}:${ADMIN_PORT}"
echo " Admin User    : ${ADMIN_USER}"
if [[ "${GENERATED_PW}" == "true" ]]; then
  echo " Admin Pass    : ${ADMIN_PASSWORD}  <-- SAVE THIS NOW!"
fi
echo " Query Log     : /opt/AdGuardHome/data/querylog.json"
echo " SIEM Pipeline : Filebeat -> ${SIEM_HOST}:${LOGSTASH_PORT} -> logs-network.dns-default"
echo ""
echo " Next Steps:"
echo "   1. Verify from workstation: nslookup example.com ${HOST_IP}"
echo "   2. Ensure 16-dns-filter.conf & 20-sysmon-filter.conf are deployed on ${SIEM_HOST}"
echo "   3. Add UDR7 Zone-Based Firewall rule: IoT -> ${HOST_IP}:53 (UDP/TCP Allow)"
echo "   4. Cut over UDR7 DHCP DNS on Default & IoT networks to ${HOST_IP}"
echo "========================================================================"
