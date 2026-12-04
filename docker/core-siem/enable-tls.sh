#!/usr/bin/env bash
# ==============================================================================
# Jarvis Core SIEM - Internal TLS Certificate Provisioner
# Uses Elastic's official `elasticsearch-certutil` to mint a private Jarvis CA
# and SAN-pinned certificates for Elasticsearch (9200) and Kibana (5601).
# ==============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APPLY_COMPOSE="false"
for arg in "$@"; do
  case "$arg" in
    --apply) APPLY_COMPOSE="true" ;;
  esac
done

if [[ "${APPLY_COMPOSE}" == "true" ]]; then
  LIVE_DIR="$(docker inspect jarvis-elasticsearch 2>/dev/null | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d[0]["Config"]["Labels"].get("com.docker.compose.project.working_dir",""))' 2>/dev/null || true)"
  if [[ -n "${LIVE_DIR}" && -d "${LIVE_DIR}" && "${LIVE_DIR}" != "${SCRIPT_DIR}" ]]; then
    echo "[*] Detected live Core SIEM Compose dir: ${LIVE_DIR}"
    cp -f "${SCRIPT_DIR}/docker-compose.yml" "${LIVE_DIR}/docker-compose.yml"
    cp -f "${SCRIPT_DIR}/docker-compose.tls.yml" "${LIVE_DIR}/docker-compose.tls.yml"
    cp -f "${SCRIPT_DIR}/enable-tls.sh" "${LIVE_DIR}/enable-tls.sh"
    mkdir -p "${LIVE_DIR}/pipeline-tls"
    cp -f "${SCRIPT_DIR}/pipeline-tls/99-outputs.conf" "${LIVE_DIR}/pipeline-tls/99-outputs.conf"
    SCRIPT_DIR="${LIVE_DIR}"
  fi
fi

CERTS_DIR="${SCRIPT_DIR}/certs"
ELASTIC_VERSION="${ELASTIC_VERSION:-8.17.0}"
SIEM_IP="${SIEM_IP:-10.0.0.20}"

echo "========================================================================"
echo " Jarvis Core SIEM - Provisioning Internal TLS Certificates"
echo " Target Dir: ${CERTS_DIR} | SIEM IP: ${SIEM_IP}"
echo "========================================================================"

mkdir -p "${CERTS_DIR}"

if [[ -f "${CERTS_DIR}/ca/ca.crt" && -f "${CERTS_DIR}/es/es.crt" && -f "${CERTS_DIR}/kibana/kibana.crt" ]]; then
  echo "[*] Existing certificates found in ${CERTS_DIR} (skipping regeneration)."
else
  cat > "${CERTS_DIR}/instances.yml" <<EOF
instances:
  - name: es
    dns:
      - elasticsearch
      - localhost
      - orchestrator
      - siem.internal.lab
    ip:
      - 127.0.0.1
      - ${SIEM_IP}
  - name: kibana
    dns:
      - kibana
      - localhost
      - orchestrator
      - siem.internal.lab
    ip:
      - 127.0.0.1
      - ${SIEM_IP}
EOF

  echo "[*] Generating Jarvis Root CA via elasticsearch-certutil..."
  docker run --rm -u root \
    -v "${CERTS_DIR}:/certs" \
    "docker.elastic.co/elasticsearch/elasticsearch:${ELASTIC_VERSION}" \
    bin/elasticsearch-certutil ca --silent --pem -out /certs/ca.zip

  python3 -m zipfile -e "${CERTS_DIR}/ca.zip" "${CERTS_DIR}"

  echo "[*] Generating SAN-pinned Elasticsearch & Kibana certificates..."
  docker run --rm -u root \
    -v "${CERTS_DIR}:/certs" \
    "docker.elastic.co/elasticsearch/elasticsearch:${ELASTIC_VERSION}" \
    bin/elasticsearch-certutil cert --silent --pem \
      --in /certs/instances.yml \
      --ca-cert /certs/ca/ca.crt \
      --ca-key /certs/ca/ca.key \
      -out /certs/certs.zip

  python3 -m zipfile -e "${CERTS_DIR}/certs.zip" "${CERTS_DIR}"
  rm -f "${CERTS_DIR}/ca.zip" "${CERTS_DIR}/certs.zip"
  chmod 644 "${CERTS_DIR}/ca/ca.crt" "${CERTS_DIR}/es/es.crt" "${CERTS_DIR}/kibana/kibana.crt"
  chmod 640 "${CERTS_DIR}/ca/ca.key" "${CERTS_DIR}/es/es.key" "${CERTS_DIR}/kibana/kibana.key"
  chown -R 1000:0 "${CERTS_DIR}/ca" "${CERTS_DIR}/es" "${CERTS_DIR}/kibana"
  echo "[+] Certificates minted successfully."
fi

CA_FINGERPRINT="$(openssl x509 -fingerprint -sha256 -noout -in "${CERTS_DIR}/ca/ca.crt" | cut -d= -f2 | tr -d ':')"
cp -f "${CERTS_DIR}/ca/ca.crt" /tmp/jarvis-ca.crt
chmod 644 /tmp/jarvis-ca.crt

if [[ "${APPLY_COMPOSE}" == "true" ]]; then
  echo "[*] Recreating Core SIEM containers with internal TLS enabled..."
  (cd "${SCRIPT_DIR}" && docker compose -f docker-compose.yml -f docker-compose.tls.yml up -d)
  echo "[*] Waiting for Elasticsearch HTTPS (https://127.0.0.1:9200) to come online..."
  for i in $(seq 1 30); do
    if curl -s --cacert "${CERTS_DIR}/ca/ca.crt" -o /dev/null -w "%{http_code}" https://127.0.0.1:9200 | grep -qE '200|401'; then
      echo "[+] Elasticsearch HTTPS is responding cleanly!"
      break
    fi
    sleep 2
  done
fi

echo ""
echo "========================================================================"
echo " Jarvis TLS Provisioning Ready!"
echo "========================================================================"
echo "CA Certificate:  ${CERTS_DIR}/ca/ca.crt (copied to /tmp/jarvis-ca.crt)"
echo "CA Fingerprint:  ${CA_FINGERPRINT}"
echo ""
echo "Next steps to cut over to HTTPS:"
echo "  1. Restart Core SIEM with TLS override:"
echo "     cd ${SCRIPT_DIR} && docker compose -f docker-compose.yml -f docker-compose.tls.yml up -d"
echo "  2. Update Beats shippers to https://${SIEM_IP}:9200 with:"
echo "     ssl.ca_trusted_fingerprint: \"${CA_FINGERPRINT}\""
echo "  3. Copy ${CERTS_DIR}/ca/ca.crt to Workstation-01 (e.g. /opt/jarvis\\mcp-server\\certs\\ca.crt)"
echo "     and set in mcp-server/.env:"
echo "       ELASTIC_USE_SSL=true"
echo "       ELASTIC_VERIFY_SSL=true"
echo "       ELASTIC_CA_CERT=certs/ca.crt"
echo "       KIBANA_USE_SSL=true"
echo "       KIBANA_VERIFY_SSL=true"
echo "       KIBANA_CA_CERT=certs/ca.crt"
