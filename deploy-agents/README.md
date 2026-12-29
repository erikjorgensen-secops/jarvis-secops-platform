# Jarvis SecOps — Turnkey Multi-Device Telemetry Installers

Ready-to-run installers for onboarding additional **Windows workstations/servers** and **Linux / Proxmox VE VMs & LXCs** directly into the Jarvis Elastic SIEM (`10.0.0.20:9200`).

---

## 1. Windows Workstations & Laptops (`install-jarvis-windows.ps1`)

Installs **Microsoft Sysmon64** (with SwiftOnSecurity's modular config) + **Elastic Winlogbeat 8.17.0**, locks down `winlogbeat.yml` permissions (`SYSTEM` & `Administrators` only), and streams `Sysmon`, `Security`, `PowerShell 4104`, `System`, and `Application` logs into `winlogbeat-*`—automatically activating all 25 deployed Jarvis Kibana detection rules on the new host.

### Quick Run (Administrator PowerShell on Target Windows PC)
```powershell
# Interactive (prompts securely for Elastic API Key or password)
powershell -ExecutionPolicy Bypass -File .\install-jarvis-windows.ps1 -ElasticHost 10.0.0.20

# Non-interactive with Elastic API Key (Recommended)
powershell -ExecutionPolicy Bypass -File .\install-jarvis-windows.ps1 `
  -ElasticHost 10.0.0.20 `
  -ApiKey "YOUR_ELASTIC_API_KEY_ID:SECRET"
```

> **Tip:** Copy `install-jarvis-windows.ps1` onto your LAN file share (e.g., `\\fileshare\media\tools\`) so any Windows laptop on your network can run it without USB drives.

---

## 2. Linux VMs, LXC Containers & Proxmox Host (`install-jarvis-linux.sh`)

Installs **Elastic Filebeat 8.17.0** (and **Auditbeat 8.17.0** on full VMs/bare-metal for kernel process execution, socket tracking, and `/etc/passwd` + `sshd_config` file integrity monitoring).

The script **automatically detects each machine's role**:
| Host in Your Homelab | Detected Role(s) | Telemetry Shipped to `filebeat-*` & `auditbeat-*` |
| :--- | :--- | :--- |
| **`pve` (`10.0.0.10`)** | Proxmox VE + Bare-Metal | SSH/PAM auth (`journald`), `pvedaemon`/`pveproxy` auth, Auditbeat kernel process & socket audit |
| **`orchestrator` (`10.0.0.20`)** | Docker Host + Full VM | SSH/sudo auth, Docker container logs (auto-excluding SIEM containers to avoid loops), Auditbeat |
| **`fileshare` (`101`)** | Samba File Server (+ LXC check) | SSH/PAM auth, `/var/log/samba/log.*` SMB share & login audit (auto-skips Auditbeat if unprivileged LXC) |

### Quick Deploy From Your Workstation (`Workstation-01`)
```powershell
# 1. Copy the Linux installer to your target host (pve, orchestrator, or fileshare)
scp /opt/jarvis\deploy-agents\install-jarvis-linux.sh root@10.0.0.10:/tmp/

# 2. SSH in and execute (prompts securely for API key or elastic password)
ssh root@10.0.0.10 "sudo bash /tmp/install-jarvis-linux.sh --elastic-host 10.0.0.20"
```

Or run non-interactively with an API key:
```bash
sudo bash /tmp/install-jarvis-linux.sh \
  --elastic-host 10.0.0.20 \
  --api-key "YOUR_ELASTIC_API_KEY_ID:SECRET"
```

---

## 3. Recommended: Create a Scoped Shipper API Key in Kibana

Instead of reusing the `elastic` root password across devices, generate a single dedicated shipper API key in Kibana **Dev Tools** (`http://10.0.0.20:5601/app/dev_tools#/console`):

```json
POST /_security/api_key
{
  "name": "jarvis-endpoint-shippers",
  "role_descriptors": {
    "jarvis_beats_writer": {
      "cluster": ["monitor", "read_ilm", "manage_ilm", "manage_index_templates", "manage_ingest_pipelines"],
      "index": [
        {
          "names": ["winlogbeat-*", "filebeat-*", "auditbeat-*", "logs-system.auth-*", "logs-endpoint.*"],
          "privileges": ["create_doc", "create", "auto_configure", "write", "view_index_metadata", "manage"]
        }
      ]
    }
  }
}
```
Pass the returned `"id":"api_key"` pair as `id:api_key` to either installer!

---

## 4. Internal `TLSv1.3` / HTTPS Shipping (Recommended)

After enabling internal TLS on the Core SIEM (`docker/core-siem/enable-tls.sh --apply`), distribute `ca.crt` to your endpoints (e.g., `/etc/ssl/certs/jarvis-ca.crt` on Linux or `C:\Program Files\Winlogbeat\ca.crt` on Windows) and configure `output.elasticsearch` with:

```yaml
output.elasticsearch:
  hosts: ["https://10.0.0.20:9200"]
  ssl.certificate_authorities: ["/etc/ssl/certs/jarvis-ca.crt"]
  api_key: "YOUR_ELASTIC_API_KEY_ID:SECRET"
```

Both installers also accept `--elastic-scheme https` / `-ElasticScheme https` and `--ca-fingerprint` / `-CaFingerprint` when using a CA-chained certificate. On Windows, `install-jarvis-windows.ps1` also supports `-CaCertPath` and automatically detects a `ca.crt` file placed alongside the script for zero-touch `TLSv1.3` onboarding.

---

## 5. 24/7 Jarvis Pulse Autonomous Daemon (`install-jarvis-pulse.sh`)

Installs and enables `jarvis-pulse.service` on the Core SIEM / Orchestrator VM (`10.0.0.20`) inside an isolated `.venv` so the 60s Raindrop health & self-healing loop, 15m perimeter SOAR sweep, **60m C2 Beaconing & DNS Tunneling hunt**, 6h CTI feed sync, and 07:00 AM Morning Brief compiler run continuously while workstations sleep:

```bash
sudo bash ./deploy-agents/install-jarvis-pulse.sh /opt/jarvis/mcp-server
journalctl -u jarvis-pulse -f
```

---

## 6. Phase 2 Central DNS LXC (`install-jarvis-dns-lxc.sh`)

Provisions **AdGuard Home** + **Elastic Filebeat 8.17.0** inside a lightweight Proxmox LXC (`CT 102`, `10.0.0.202`, 1 vCPU / 512 MB RAM / 8 GB ZFS) to give Jarvis full DNS visibility across both **Default (`10.0.0.0/24`)** and **IoT (`10.0.20.0/24`)** VLANs without replacing UDR7 DHCP or local hostname resolution.

- Streams `/opt/AdGuardHome/data/querylog.json` to Logstash `:5044` (`docker/core-siem/pipeline/16-dns-filter.conf`), which decodes Base64 RFC 1035 DNS answers into ECS `dns.resolved_ip`, `dns.response_code`, and `dns.question.*` in `logs-network.dns-default` (30-day ILM via `scripts/setup_dns_ilm_and_template.py`).
- Feeds `beacon_hunter.py`'s `hunt_dns_tunneling()` and RITA v5 "No Direct Connection" C2 detection automatically.

```bash
# Inside CT 102 as root:
bash install-jarvis-dns-lxc.sh \
  --siem-host 10.0.0.20 \
  --gateway-ip 10.0.0.1 \
  --admin-password "ChooseAStrongPassword"
```
