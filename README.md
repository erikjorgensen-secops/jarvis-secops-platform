# Jarvis SecOps Platform

[![Elastic SIEM](https://img.shields.io/badge/Elastic_SIEM-8.17.0-005571?style=for-the-badge&logo=elasticsearch&logoColor=white)](https://www.elastic.co/)
[![FastMCP](https://img.shields.io/badge/FastMCP-0.4.0+-4B32C3?style=for-the-badge&logo=python&logoColor=white)](https://github.com/jlowin/fastmcp)
[![Proxmox VE](https://img.shields.io/badge/Proxmox_VE-Virtualization-E57000?style=for-the-badge&logo=proxmox&logoColor=white)](https://www.proxmox.com/)
[![Ollama GPU](https://img.shields.io/badge/Ollama_GPU-Local_Inference-black?style=for-the-badge&logo=nvidia&logoColor=white)](https://ollama.ai/)
[![Built in Antigravity](https://img.shields.io/badge/Built_in-Google_Antigravity-4285F4?style=for-the-badge&logo=google&logoColor=white)](https://idx.dev/)
[![Python Tests](https://img.shields.io/badge/Pytest-72_Passed_(100%25)-success?style=for-the-badge&logo=pytest&logoColor=white)](mcp-server/tests)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=for-the-badge)](LICENSE)

An enterprise-grade, hybrid Security Operations (SecOps) platform that unifies perimeter firewall intelligence, endpoint telemetry, virtualization observability, threat intelligence & asset vulnerability management, and agentic AI incident triage into an air-gapped, zero-cloud architecture.

Built within **Google Antigravity** on **Elasticsearch 8.17**, **Logstash**, **Kibana**, **Ubiquiti UniFi**, **Microsoft Sysmon**, **Proxmox VE**, and **FastMCP** with dedicated local GPU acceleration.

---

## 🌟 Executive Summary & Architectural Highlights

- **Perimeter & NetFlow/IPFIX Telemetry Streaming**: High-throughput syslog ingestion (UDP/TCP 514) plus UniFi Dream Router **NetFlow/IPFIX** (UDP `2055`) capturing allowed outbound LAN & IoT flows (`source.mac`, bytes, duration, MaxMind GeoIP/ASN) with automated 30-day ILM retention (`logs-network.netflow-default`).
- **Native RITA v5 + FFT C2 Beaconing, Long Connections & DNS Tunneling Engine (`beacon_hunter.py`)**: Pure-Python statistical & signal-processing engine combining Bowley Skewness, relative MADM, Radix-2 FFT spectral peak SNR + CV (recovering 20–40% jittered implants), payload exfiltration asymmetry, DNS tunneling (unique subdomain cardinality + Shannon entropy + *No Direct Connection* modifier), Data-Stream-safe 30-day rolling baselines (`first_seen`, `host_prevalence`), endpoint process attribution, scoped allowlists, and local Ollama AI triage.
- **Multi-OS Endpoint & Hypervisor Telemetry (`deploy-agents/`)**: Turnkey installers for Windows (**Microsoft Sysmon** + Winlogbeat capturing EIDs 1, 3, 11, 13, 22 + PowerShell 4104) and role-aware Linux/Proxmox hosts (**Filebeat + Auditbeat** capturing kernel `execve`, sockets, SSH/PAM, Docker container logs with SIEM feedback-loop exclusion, and Samba SMB audit logs).
- **Detection-as-Code & Native CTI `threat_match`**: 3-stage pipeline evaluating **730+ upstream `elastic/detection-rules`** against live Elasticsearch `_field_caps`, deploying **26 active Kibana Detection Engine rules** — including a continuous real-time `threat_match` rule joining UniFi, Winlogbeat, Filebeat, and Auditbeat traffic against `logs-threat_intel.indicators-*`.
- **End-to-End `TLSv1.3` & Least-Privilege Agent Guardrails**: Internal Jarvis Root CA (`docker/core-siem/enable-tls.sh` + `docker-compose.tls.yml`) securing Elasticsearch, Kibana, Logstash, FastMCP, and Beats over verified `TLSv1.3`, paired with a scoped `jarvis_mcp_agent` API key (strictly read-only on raw production telemetry with verified `403` write/security blocks).
- **Virtualization & Host Observability**: Bidirectional telemetry integration with **Proxmox VE** REST APIs, tracking node CPU/RAM allocations, virtual machine states, and ZFS storage pools.
- **Threat Intelligence & Behavioral Scoring**: Multi-feed reputation engine combining external intelligence (AbuseIPDB, VirusTotal) with local SIEM behavioral risk heuristics (0–100 score, horizontal port scan breadth, critical service targeting, Sysmon correlation).
- **Autonomous SecOps Incident Triage**: Hands-off perimeter triage workflow analyzing attack spikes, categorizing threat actor profiles, and generating actionable drop/ban recommendations via local `llama3.2:3b` at **111.5 tok/s**.
- **Dedicated Local GPU Acceleration**: Hardware PCIe passthrough to a dedicated Ollama VM powering sub-second local LLM inference (**111.5 tok/s**, 513ms warm latency) with zero external API dependencies or cloud data egress.
- **Agentic AI Flight Recorder & MCP Server**: A standards-compliant **FastMCP** server providing autonomous security agents direct tool access (43 tools + `ui://jarvis/pane.html` MCP App) to the SIEM cluster while logging structured audit trails (`logs-ai.agent_tasks-default`) capturing reasoning tokens, throughput, and system health.
- **EVE Photon Dynamic Security Panes & 24/7 Jarvis Pulse Daemon**: Unbundles traditional SIEM, SOAR, Vuln Management, Rule Engineering, and Pipeline Health consoles into a single translucent **Antigravity MCP App** (`open_jarvis_pane`) with 5 morphing Lenses, a Cyberpunk **Raindrop Baseline Pond** (Hybrid Pinned Golden + 7-Day Rolling Baseline with autonomous VRAM/TTL self-healing), and an always-on Proxmox service (`jarvis_pulse.py`) that compiles the 07:00 AM Morning Brief while workstations sleep.

---

## 🏗️ Architecture Diagram

```mermaid
flowchart TD
    subgraph Perimeter["Perimeter, Endpoint & Hypervisor Sources"]
        UDR["Ubiquiti UniFi Dream Router\n(Firewall Drops, IPS/IDS & NetFlow/IPFIX)"]
        SYS["Windows 11 Workstations\n(Sysmon + Winlogbeat TLSv1.3)"]
        LIN["Linux & Proxmox Fleet\n(Filebeat + Auditbeat TLSv1.3\npve, orchestrator, fileshare SMB)"]
        PVE_HOST["Proxmox VE Host\n(VMs, LXCs, ZFS Pool)"]
    end

    subgraph Ingestion["Ingestion & Normalization Layer"]
        LS["Logstash 8.17 Pipeline\n- Grok Syslog + IPFIX NetFlow Parser\n- TLSv1.3 Output (action: create)\n- ECS Normalization & GeoIP/ASN"]
        IP["Elasticsearch Ingest Pipeline\n(unifi-firewall-ecs-geoip)"]
    end

    subgraph CoreSIEM["Core SIEM Cluster (Proxmox VM 100 — HTTPS TLSv1.3)"]
        ES[("Elasticsearch 8.17 Cluster (HTTPS)\n- logs-network.unifi-default / netflow-default\n- winlogbeat-* / filebeat-* / auditbeat-*\n- logs-analytics.beacons-* / beacon_baselines-*\n- logs-threat_intel.indicators-default\n- logs-ai.agent_tasks-default")]
        KIB["Kibana 8.17 Analytics & Detection Engine (HTTPS)\n- 26 Active Detection Rules (incl. CTI threat_match)\n- NetFlow & C2 Beacon Hunter + UniFi Threat Map\n- Active SOAR & AI Flight Recorder"]
    end

    subgraph GPUCompute["Local GPU Compute Node (Proxmox VM 100)"]
        GPU["NVIDIA GPU Passthrough\n(GTX 1070 8GB VRAM)"]
        OLLAMA["Ollama 0.40+ Engine\n- Llama 3.2 3B (141 tok/s triage)\n- Qwen 3.5 9B (Deep Reasoning)"]
    end

    subgraph AgentLayer["Agentic AI & FastMCP Orchestration"]
        MCP["Jarvis FastMCP Server\n(43 Tools + EVE Photon MCP App)\nScoped jarvis_mcp_agent API Key"]
        AI_AGENT["Autonomous AI Agents\n(Google Antigravity, Claude, Gemini)"]
    end

    UDR -->|Syslog 514 + NetFlow/IPFIX 2055| LS
    SYS -->|Beats TLSv1.3 9200| ES
    LIN -->|Beats TLSv1.3 9200| ES
    PVE_HOST -.->|REST API 8006| MCP
    LS -->|TLSv1.3| IP --> ES
    ES <-->|TLSv1.3| KIB
    MCP <-->|HTTPS + Scoped API Key| ES
    MCP <-->|HTTPS + Scoped API Key| KIB
    MCP <-->|Local REST API 11434| OLLAMA
    GPU --- OLLAMA
    AI_AGENT <-->|Model Context Protocol| MCP
```

---

## 📊 Live Verified Benchmarks & Telemetry

| Metric / Dimension | Verified Benchmark | Context & Hardware |
| :--- | :--- | :--- |
| **Ingested Firewall Events** | **3,372,666+ documents** | Real-world WAN drop & flow telemetry from UniFi Dream Router |
| **Endpoint Events Streamed** | **117,143+ documents** | Windows Sysmon & Security telemetry forwarded via Winlogbeat |
| **Detection Rules Deployed** | **26 Active / 395 Verified** | Curated from 730 upstream `elastic/detection-rules` + native CTI `threat_match` rule |
| **Local LLM Throughput** | **111.5 tokens / second** | `llama3.2:3b` on dedicated NVIDIA GTX 1070 GPU |
| **Warm Inference Latency** | **513 ms** | Sub-second threat triage without cloud API hops |
| **Reasoning Model Support** | Native thinking extraction | Captures chain-of-thought traces (`qwen3.5:9b`) without payload truncation |
| **SIEM Storage Efficiency** | **Elasticsearch Index Lifecycle** | Automated single-node data streams with rollover policies |
| **Test Suite Reliability** | **72 / 72 Passing (100%)** | Full unit & synthetic signal benchmark coverage across RITA+FFT C2 Beaconing, DNS Tunneling, MCP tools, SOAR guardrails, Dynamic Panes, Raindrop self-healing, TLS/API-key auth, `threat_match` rules, CPE semver filtering, Purple-Team drills, and AI harness |

---

## 🖥️ Pre-Built Kibana Dashboards & Live Visuals

The repository includes an interactive **EVE Photon Dynamic Security Panes MCP App** (`ui://jarvis/pane.html`), an active **Hybrid Deterministic + Agentic SOAR Command Center**, and turnkey Kibana 8.17 dashboard exports in `docker/core-siem/dashboards/`:

### 1. EVE Photon Dynamic Security Panes & Cyberpunk Raindrop Pond (`open_jarvis_pane`)
![Jarvis Dynamic Security Panes & Cyberpunk Raindrop Pond](docs/images/jarvis-dynamic-panes-raindrop.png)
- **Unbundles 5 Security Consoles Into 1 Morphing Antigravity Sidecar**: Replaces static SIEM overviews, SOAR approval queues, EDR triage workbenches, Detection-as-Code IDEs, and Pipeline/LLM health monitors with 5 context-aware Lenses (`07:00 Morning Brief`, `Tactical Hunt`, `Rule Studio`, `Hull Posture`, and `The Raindrop Pond`) plus a non-negotiable **Pinned Top Telemetry HUD**.
- **The Raindrop Pond (Hybrid Pinned Golden + 7-Day Rolling Baseline)**: Monitors 4 holographic drops—**Log Stream** (with `22:00–07:00` Workstation Night-Mode Guard), **Ollama GPU** (8GB GTX 1070 pre-emptive VRAM model swapping & `125.7 tok/s` golden baseline), **Proxmox/ZFS** (`10.25 TB` free across `68` shards), and **Patch/KEV Drift** (PEP 440 / NVD `cpeMatch` semantic version filtering).
- **24/7 Proxmox Autonomy (`jarvis-pulse`)**: Continues running on `10.0.0.20` while workstations sleep, executing 60s self-healing loops, 15m perimeter SOAR sweeps, and compiling the **07:00 AM Morning Brief** at 06:45 AM. See the full **[Dynamic Panes, Raindrop Baseline & Active SOAR Architecture Guide](docs/dynamic-panes-and-soar-architecture.md)**.

---

### 2. Hybrid Deterministic + Agentic Active SOAR Command Center (`soar-active-response.ndjson`)
![Hybrid Deterministic + Agentic SOAR Command Center](docs/images/dashboard-soar-active-response.png)
- **Immutable Zero-Lockout Guardrails (`NEVER_BLOCK_ALLOWLIST` & `PROTECTED_INFRA_VMIDS`)**: Deterministic protection preventing any AI agent or automated playbook from blocking internal RFC 1918 LAN hosts (`.1`, `.10`, `.15`, `.20`), root DNS resolvers (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`), or isolating the Core SIEM orchestrator (`VM 100`).
- **Tier-1 Autonomous WAN Blocking & Tier-2 Proxmox Hypervisor Gates**: Automatically blocks external threat actors scoring $\ge 75/100$ or matching `abuse.ch Feodo Tracker` Botnet C2 feeds (e.g., QakBot `50.16.16.211`, Score `97/100`) in the UniFi Dream Router `Jarvis_SOAR_Blocklist` with 24h TTL expiry, while staging Proxmox ZFS forensic snapshots and two-phase virtual NIC isolation (`link_down=1`) behind human approval (`soar_approve_action` / `soar_rollback_action`).

---

### 3. Autonomous SecOps Threat Triage (`triage_threat_actors`)
![Autonomous AI SecOps Triage Workflow](docs/images/autonomous-ai-triage-demo.png)
- **RFC 1918 LAN False-Positive Exclusion**: Automatically filters internal workstation and gateway traffic before scoring external WAN threat actors.
- **Multi-Source Behavioral Risk Scoring (0–100)**: Combines AbuseIPDB v2, VirusTotal v3, and local SIEM heuristics (drop volume, horizontal port scan breadth across 142+ ports, critical service targeting on SSH/SMB/RDP/Telnet).
- **Cross-Index Endpoint Verification**: Correlates external attacker IPs against **117,000+ Windows Sysmon events** (`EID 1` Process Creation & `EID 3` Network Connect) to confirm zero internal host callbacks before synthesizing UniFi `WAN_IN` remediation rules via `llama3.2:3b` at **110+ tok/s**.

---

### 4. Detection-as-Code & 30-Day Live Retro-Hunt Pipeline (`curate_detection_rules.py`)
![Elastic Detection Rules Curation & Live Retro-Hunt Pipeline](docs/images/detection-rules-pipeline.png)
- **Stage 1 — Schema & Field Capability Matrix**: Evaluates **720 upstream `elastic/detection-rules`** against live Elasticsearch `_field_caps` and active `event.code` / `winlog.channel` mappings, isolating **393 Tier 1 Ready Candidates** ($\ge$75% field match + active Event IDs).
- **Stage 2 — 30-Day Live Dry-Run & Telemetry Liveness Proof**: Executes 12-way parallel EQL (`/_eql/search`) and KQL/Lucene dry-run queries over 30 days while verifying positive baseline event volume. Caught **3 real historical matches** (including developer `code-tunnel.exe` management, `taskkill.exe` process termination bursts, and `USBSTOR` registry peripheral tracking) while proving **378 silent candidates** are backed by live telemetry.
- **Stage 3 — Exception Tuning & Kibana Detection Engine Deployment**: Rewrites index patterns (`winlogbeat-*`, `logs-endpoint.sysmon-*`, `logs-network.unifi-default`), injects homelab exceptions, and deploys the **[Curated Homelab Top 25 Pack](detection-rules/DEPLOYED_RULES_CATALOG.md)** directly to Kibana's Detection Engine (`POST /api/detection_engine/rules`).

---

### 5. UniFi Firewall Traffic & Threat Map (`unifi-threat-map.ndjson`)
![UniFi Firewall Traffic & Threat Map Dashboard](docs/images/dashboard-unifi-threat-map.png)
- **Total Inbound Events & Filtered WAN Drops KPI**: Real-time visibility across **3.37M+ firewall events** and isolated external WAN drops.
- **Drop Velocity & Threat Surges**: 15-minute bucketed XY line chart identifying port scan spikes and volumetric attacks (e.g., `198.51.100.22` / `AS43942`).
- **Attacking Countries & Autonomous Systems (ASNs)**: Breakdown powered by MaxMind GeoIP and ASN databases across global hosting providers, VPN exit nodes, and scanner networks.
- **Targeted Destination Ports & Live Drop Stream**: Real-time tabular feed of blocked WAN probes targeting Telnet (`23`), SSH (`22`), SMB (`445`), and DNS (`53`).

---

### 6. Sysmon Endpoint Process Tree & Threat Activity (`sysmon-endpoint.ndjson`)
![Sysmon Endpoint Process Tree & Threat Activity Dashboard](docs/images/dashboard-sysmon-endpoint.png)
- **Endpoint Event ID Matrix**: Filterable visualizations for Sysmon Event IDs `1` (Process Create), `3` (Network Connect), `11` (FileCreate), `13` (Registry Value Set), and `22` (DNSEvent).
- **Process Lineage & Anomaly Feed**: Chronological process creation tracking execution paths, parent-child relationships, and command-line parameters on monitored Windows 11 endpoints.
- **Lateral Movement & Outbound Beacons**: Network connection auditing correlated with initiating process IDs and DNS queries.

---

### 7. AI Observability & Agent Flight Recorder (`ai-observability-flight-recorder.ndjson`)
![AI Observability & Agent Flight Recorder Dashboard](docs/images/dashboard-ai-flight-recorder.png)
- **Autonomous Audit Feed**: Structured stream (`logs-ai.agent_tasks-default`) tracking every agent interaction, prompt, completion, latency, and token count.
- **Inference Efficiency Metrics**: Live tracking of tokens-per-second (**111.5 tok/s** peak on `llama3.2:3b`), warm latency (**513 ms**), and model utilization across the GPU node.
- **Reasoning Traces**: Dedicated capture of internal chain-of-thought reasoning traces (`qwen3.5:9b`) separate from final structured tool outputs.

---

## 🛠️ FastMCP Server Tools Catalog

The **Jarvis FastMCP Server** (`mcp-server/`) exposes **43 enterprise tools** and the **`ui://jarvis/pane.html` MCP App** to connected AI assistants:

| Category | Tool Name | Description |
| :--- | :--- | :--- |
| **C2 Beaconing & Exfil** | `hunt_beacons` | Runs RITA v5 (Bowley/MADM) + Radix-2 FFT jitter-resistant C2 beacon, exfiltration, and strobe hunts across NetFlow/IPFIX, Sysmon EID 3, and Auditbeat with optional Ollama AI triage. |
| | `hunt_dns_tunneling` | Detects covert DNS tunneling, high-entropy Base32/hex subdomain exfiltration, DNS-cadence C2 beaconing, and RITA's *No Direct Connection* anomaly across Sysmon EID 22 & central DNS. |
| | `hunt_long_connections` | Identifies persistent long-lived external sessions (reverse shells, SSH/HTTPS tunnels) from NetFlow/IPFIX & Auditbeat durations. |
| | `manage_beacon_allowlist` | Lists, adds, or removes scoped `(host/process, destination)` false-positive allowlist rules in `mcp-server/config/beacon_allowlist.json`. |
| **Dynamic Panes & Pulse** | `open_jarvis_pane` | Opens or morphs the translucent Jarvis Dynamic Security Sidecar Pane (`ui://jarvis/pane.html`) across 5 Lenses (`morning`, `incident`, `engineering`, `posture`, `health`). |
| | `get_jarvis_workspace_state` | Fetches unified workspace telemetry across all 5 Lenses, Pinned HUD, and Raindrop Baseline. |
| | `evaluate_raindrop_baseline` | Evaluates Lens 5 (The Raindrop Pond): compares Log Pipeline, Ollama GPU Baseline, Proxmox/ZFS, and Stack Patching against Hybrid Golden + 7d Rolling Baselines with Night-Mode Guard & Self-Healing. |
| | `compile_jarvis_morning_brief` | Compiles and indexes the 07:00 AM Morning Brief (scheduled at 06:45 AM on the SIEM node) with local Ollama synthesis. |
| | `run_purple_team_drill` | Safely injects or clears synthetic Atomic Red Team ECS detection signals (`T1003.001`, `T1059.001`) to verify P0/P1 HUD alerting and Lens 2 auto-morphing. |
| **SIEM & Threat Intel** | `get_cluster_health` | Checks Elastic cluster status, shard health, and top 15 indices. |
| | `search_security_events` | Flexible Lucene query search across any ECS data stream with time bounds. |
| | `triage_unifi_firewall` | Aggregates perimeter drop spikes, top attacker IPs, targeted ports, and rules. |
| | `investigate_indicator` | Automated cross-index correlation for an IP or hostname across perimeter and endpoint logs with threat intel. |
| | `lookup_threat_intel` | Evaluates an IP, domain, or hash against AbuseIPDB, VirusTotal, and local SIEM behavioral risk heuristics. |
| | `triage_threat_actors` | Automated SecOps workflow: scans perimeter drop surges, enriches top attackers, and synthesizes executive AI triage via Llama 3.2. |
| | `sync_asset_inventory` | Discovers and syncs homelab assets (UniFi Dream Router, Proxmox VE, Windows 11, Elastic SIEM) with active LAN port probing into `logs-threat_intel.assets-default`. |
| | `ingest_threat_intel_feeds` | Ingests abuse.ch bulk IOCs + 40+ curated CTI RSS feeds, scores environment relevance, and runs a 90-day retroactive SIEM hunt. |
| | `scan_asset_vulnerabilities` | Correlates inventoried assets against CISA KEV and NIST NVD CVE API v2 with local GPU AI remediation advisories. |
| | `check_identity_exposure` | Scans HudsonRock Cavalier (infostealers), XposedOrNot (breaches), GitHub commits, and Shodan InternetDB WAN footprint. |
| | `update_intel_disposition` | Updates analyst review disposition (`actioned`, `confirmed`, `false_positive`, etc.) on any threat intel record. |
| **Active SOAR & Response** | `soar_block_wan_ip` | Blocks an external attacker IP in UniFi `Jarvis_SOAR_Blocklist` + local EDL feed with zero-lockout guardrails and TTL auto-expiration. |
| | `soar_unblock_wan_ip` | Removes an IP address from the UniFi `Jarvis_SOAR_Blocklist` address group and EDL feed. |
| | `soar_snapshot_proxmox_vm` | Triggers an immediate online forensic ZFS snapshot of a Proxmox VM (`logs-soar.actions-default`). |
| | `soar_propose_vm_isolation` | Stages a two-phase Proxmox VM virtual NIC disconnection (`link_down=1`) with pre-isolation forensic snapshot and human approval gate. |
| | `soar_approve_action` | Approves and executes a staged `pending_approval` SOAR action by `action_id`. |
| | `soar_rollback_action` | Reverses an executed SOAR action (reconnects a Proxmox VM's virtual NIC or unblocks a WAN IP). |
| | `soar_list_actions` | Queries the SOAR Flight Recorder ledger (`logs-soar.actions-default`) for active blocks, pending approvals, and rollbacks. |
| | `soar_run_autonomous_sweep` | Evaluates top WAN attackers & C2 indicators, auto-blocks high-risk IPs (`score >= 75`), and synthesizes a local GPU AI SOAR brief. |
| **Detection Engineering** | `scan_detection_rules` | Evaluates upstream `elastic/detection-rules` `.toml` definitions against live Elasticsearch `_field_caps` and stages compatible candidates. |
| | `analyze_candidate_rules` | Executes 30-day live EQL/KQL retro-hunts with telemetry liveness verification and optional local LLM false-positive review. |
| | `stage_and_deploy_detection_rule` | Rewrites rule index patterns, injects homelab exceptions, saves tuned JSON to `detection-rules/tuned/`, and deploys to Kibana's Detection Engine. |
| **Proxmox VE** | `get_proxmox_cluster_status` | Inspects virtualization host CPU, RAM, kernel version, and status. |
| | `get_proxmox_vms` | Lists all VMs and LXC containers with resource usage. |
| | `get_proxmox_vm_status` | Retrieves status and real-time CPU/memory metrics for a specific VM ID. |
| | `get_proxmox_storage_status` | Audits ZFS, LVM, and directory storage pool capacities. |
| **Ollama GPU Node** | `get_ollama_status` | Verifies local Ollama service availability, version, and model library. |
| | `get_ollama_running_models` | Queries active models loaded in GPU VRAM and their memory footprint. |
| | `pull_ollama_model` | Asynchronously pulls a model (e.g. `llama3.2:3b`, `qwen3.5:9b`) into local storage. |
| | `unload_ollama_model` | Immediately reclaims GPU VRAM without restarting the compute service. |
| **AI Observability** | `execute_ai_task` | Runs local AI inference, records telemetry, and streams audit records to Elasticsearch. |
| | `query_ai_task_audits` | Queries past AI agent decision traces and reasoning sessions. |
| | `get_ai_observability_summary` | Generates token usage, latency distributions, and model performance aggregates. |
| | `record_system_health` | Records host infrastructure, VRAM utilization, and cluster health snapshots to the SIEM. |

---

## 🚀 Quickstart & Deployment

### Prerequisites
- Docker Engine 24.0+ & Docker Compose v2.20+
- (Optional for GPU node) NVIDIA Container Toolkit with compatible driver
- Python 3.10+ (for local MCP server execution)

### 1. Launch Core SIEM (Elasticsearch, Logstash, Kibana) with Optional Internal `TLSv1.3`
```bash
cd docker/core-siem
cp .env.example .env
# Edit .env with your desired passwords and memory allocations

# Standard HTTP startup:
docker compose up -d

# Recommended: Mint internal Jarvis Root CA & launch over verified HTTPS (TLSv1.3):
sudo bash ./enable-tls.sh --apply
```
Once healthy:
- **Elasticsearch**: `https://localhost:9200` (or `http://localhost:9200` without TLS override)
- **Kibana**: `https://localhost:5601`
- **Logstash Syslog Port**: UDP/TCP `514`
- **Logstash NetFlow / IPFIX Port**: UDP `2055`
- **Logstash Beats Port**: TCP `5044`

### 2. Onboard Windows, Linux & Proxmox Hosts (`deploy-agents/`)
Use the turnkey installers in [`deploy-agents/`](deploy-agents/README.md) with a scoped Elastic shipper API key:
```powershell
# Windows 10/11 (Administrator PowerShell — installs Sysmon64 + Winlogbeat 8.17)
powershell -ExecutionPolicy Bypass -File .\deploy-agents\install-jarvis-windows.ps1 -ElasticHost 10.0.0.20 -ApiKey "id:secret"
```
```bash
# Linux / Proxmox VE / Docker / Samba LXC (auto-detects host role; installs Filebeat + Auditbeat)
sudo bash ./deploy-agents/install-jarvis-linux.sh --elastic-host 10.0.0.20 --api-key "id:secret"
```

### 3. Launch Local GPU Inference Node (Ollama)
```bash
cd docker/gpu-compute
cp .env.example .env
docker compose up -d

# Pre-load recommended high-speed triage model
docker exec -it jarvis-ollama-gpu ollama pull llama3.2:3b
```

### 4. Import Pre-built Dashboards
In the Kibana Web UI:
1. Navigate to **Stack Management** $\rightarrow$ **Saved Objects**.
2. Click **Import** in the upper-right corner.
3. Upload `docker/core-siem/dashboards/beacon-hunter-netflow.ndjson`, `unifi-threat-map.ndjson`, `sysmon-endpoint.ndjson`, `soar-active-response.ndjson`, `threat-intel-vuln-identity.ndjson`, or `ai-observability-flight-recorder.ndjson` (or run `python scripts/setup_netflow_ilm_and_dashboard.py --apply` to configure 30-day NetFlow ILM, ECS templates, and import the Beacon Hunter dashboard automatically).

### 5. Run the FastMCP Server (Least-Privilege API Key + Verified TLS)
```bash
cd mcp-server
cp .env.example .env
# Configure ELASTIC_HOST, ELASTIC_API_KEY (jarvis_mcp_agent), ELASTIC_USE_SSL=true,
# ELASTIC_CA_CERT=certs/ca.crt, PROXMOX_HOST, and OLLAMA_HOST in .env

# Run directly using FastMCP CLI
fastmcp run src/server.py:mcp
```

Or connect via Claude Desktop / Antigravity by adding to your MCP configuration:
```json
{
  "mcpServers": {
    "jarvis-secops": {
      "command": "python",
      "args": ["-m", "src.server"],
      "cwd": "/opt/jarvis/mcp-server",
      "env": {
        "ELASTIC_HOST": "10.0.0.20",
        "ELASTIC_PORT": "9200",
        "ELASTIC_API_KEY": "your_scoped_jarvis_mcp_agent_api_key",
        "ELASTIC_USE_SSL": "true",
        "ELASTIC_VERIFY_SSL": "true",
        "ELASTIC_CA_CERT": "certs/ca.crt",
        "KIBANA_USE_SSL": "true",
        "OLLAMA_HOST": "10.0.0.20",
        "OLLAMA_PORT": "11434"
      }
    }
  }
}
```

---

## 🧪 Automated Testing

The platform maintains a comprehensive unit test suite covering tool execution, error handling, mock SIEM responses, and the AI observability harness.

```bash
cd mcp-server
pytest
```

Output:
```text
============================= test session starts =============================
platform linux -- Python 3.11+, pytest-9.1.1
rootdir: /opt/jarvis/mcp-server
configfile: pyproject.toml
collected 72 items

tests/test_ai_harness.py .........                                       [ 12%]
tests/test_beacon_hunter.py .............                                [ 30%]
tests/test_detection_rules.py .....                                      [ 37%]
tests/test_dynamic_panes.py ..........                                   [ 51%]
tests/test_mcp_tools.py ...                                              [ 55%]
tests/test_ollama_tools.py ....                                          [ 61%]
tests/test_proxmox_tools.py .....                                        [ 68%]
tests/test_soar_engine.py ......                                         [ 76%]
tests/test_threat_intel.py ...........                                   [ 91%]
tests/test_threat_intel_pipeline.py ......                               [100%]

============================= 72 passed in 2.02s ==============================
```

---

## 📂 Repository Layout

```text
├── deploy-agents/              # Turnkey multi-OS endpoint telemetry installers
│   ├── install-jarvis-linux.sh   # Role-aware Filebeat + Auditbeat (Proxmox, Docker, Samba LXC)
│   ├── install-jarvis-windows.ps1 # Automated Microsoft Sysmon64 + Winlogbeat 8.17 installer
│   └── README.md                 # Multi-host rollout & scoped API key deployment guide
├── detection-rules/            # Curated & tuned Elastic SIEM detection rules
│   ├── deployed/               # 26 live Kibana Detection Engine receipts (incl. CTI threat_match)
│   ├── tuned/                  # 26 homelab-tuned rule JSON definitions
│   └── DEPLOYED_RULES_CATALOG.md # Full catalog of deployed rules & retro-hunt metrics
├── docker/
│   ├── core-siem/              # Elastic SIEM cluster definition
│   │   ├── config/             # Logstash runtime configuration
│   │   ├── dashboards/         # Exported Kibana NDJSON dashboards
│   │   ├── pipeline/           # Logstash grok, filter, and output pipelines
│   │   ├── pipeline-tls/       # TLSv1.3 Logstash output pipeline with GeoIP routing
│   │   ├── docker-compose.yml  # Base Elasticsearch, Kibana, Logstash stack
│   │   ├── docker-compose.tls.yml # Internal HTTPS / TLSv1.3 Compose override
│   │   ├── enable-tls.sh       # Private Jarvis Root CA & SAN cert provisioner
│   │   └── jarvis-pulse.service # 24/7 systemd unit for Proxmox background daemon
│   └── gpu-compute/            # Local AI compute node
│       ├── scripts/            # Model bootstrap scripts
│       └── docker-compose.yml  # Ollama with NVIDIA GPU passthrough
├── docs/                       # Technical deployment guides & dashboard previews
│   ├── images/                 # Live Kibana, Dynamic Panes, SOAR, AI triage & rule previews
│   ├── dynamic-panes-and-soar-architecture.md # EVE Photon Dynamic Panes, Raindrop, SOAR & TLS guide
│   ├── proxmox-gpu-passthrough.md # IOMMU, VFIO, and Docker CUDA configuration
│   ├── sysmon-deployment.md       # Windows Sysmon & Winlogbeat deployment
│   └── unifi-syslog-setup.md      # UniFi Dream Router remote syslog guide
├── mcp-server/                 # Python FastMCP server
│   ├── config/                 # Environment relevance profile & baseline asset inventory
│   │   └── environment-profile.json
│   ├── src/                    # Tool implementations and AI observability harness
│   │   ├── ai_harness.py       # Metrics, token extraction, VRAM swap guard & SIEM audit logging
│   │   ├── asset_inventory.py  # Hybrid asset discovery (Proxmox, SIEM, active LAN scan)
│   │   ├── client.py           # Async Elasticsearch/Kibana client (least-privilege API Key + TLS)
│   │   ├── detection_rules.py  # 3-stage Elastic rule curation & native threat_match deployment
│   │   ├── identity_osint.py   # Personal identity, infostealer & breach OSINT monitor
│   │   ├── jarvis_pulse.py     # 24/7 Proxmox background daemon (60s/15m/6h/06:45 AM loops)
│   │   ├── ollama.py           # Async Ollama client manager
│   │   ├── proxmox.py          # Async Proxmox VE REST client manager
│   │   ├── server.py           # 39 registered FastMCP tools + ui://jarvis/pane.html MCP App
│   │   ├── soar_engine.py      # Hybrid deterministic + agentic SOAR engine with zero-lockout guardrails
│   │   ├── threat_feeds.py     # Bulk IOC + 40+ CTI RSS ingestor & 90-day retro SIEM hunter
│   │   ├── threat_intel.py     # Multi-feed threat intel & behavioral risk engine
│   │   ├── ui/pane.html        # Self-contained EVE Photon translucent MCP App UI & Raindrop Pond
│   │   ├── vuln_scanner.py     # Asset-to-CVE & CISA KEV vulnerability correlator (CPE SemVer)
│   │   └── workspace_state.py  # Dynamic workspace state, Raindrop baseline & auto-healing engine
│   ├── tests/                  # Pytest automated test suite (59 unit tests)
│   ├── Dockerfile              # Containerized MCP server
│   └── pyproject.toml          # Project dependencies and tool settings
├── scripts/                    # Live verification, rule curation & SecOps runners
│   ├── curate_detection_rules.py      # 3-stage CLI for rule scanning, dry-run & deployment
│   ├── run_soar_pipeline.py           # End-to-end active SOAR verification runner
│   ├── run_threat_intel_pipeline.py   # 4-stage CTI, asset vulnerability & identity OSINT runner
│   ├── test_threat_intel_live.py      # End-to-end threat intel & AI triage demo script
│   └── verify_detections_atomic.py    # Safe Purple-Team / Atomic Red Team detection drill runner
├── LICENSE                     # MIT License
└── README.md                   # Platform documentation
```

---

## 🙏 Acknowledgments, Architectural Influences & AI Collaboration

No security engineering project is built in isolation. This platform stands on the shoulders of open-source security researchers, threat intelligence practitioners, and agentic AI tooling:

- **Built Within [Google Antigravity](https://idx.dev/)**: Architected, co-developed, tested, and verified inside **Google Antigravity**, pairing human infrastructure design and physical homelab operations (Proxmox VE, UniFi Dream Router, NVIDIA GPU passthrough, Windows 11 Sysmon) with agentic AI pair-engineering and live Model Context Protocol (**FastMCP**) execution.
- **[Matt Snyder — `matt-snyder-stuff/threat-intel`](https://github.com/matt-snyder-stuff/threat-intel)**: Special thanks to Matt Snyder's *"Building AI Agents for Threat Intel"* architecture, which directly guided our multi-source CTI ingestion pipeline, organization-weighted relevance scoring (`environment-profile.json`), 40+ curated RSS/Atom feed taxonomy, 90-day retroactive SIEM IOC matching (`late-ioc-matcher`), and analyst review disposition lifecycle.
- **[Elastic Security — `elastic/detection-rules`](https://github.com/elastic/detection-rules)**: Upstream EQL/KQL detection engineering repository powering our automated 3-stage `_field_caps` rule curation and 30-day live retro-hunt pipeline.
- **[SwiftOnSecurity — `sysmon-config`](https://github.com/SwiftOnSecurity/sysmon-config)**: High-signal Microsoft Sysmon endpoint configuration baseline.
- **Open Threat Intelligence & OSINT Communities**: Gratitude to **[abuse.ch](https://abuse.ch/)** (Feodo Tracker, URLhaus, MalwareBazaar), **[CISA Known Exploited Vulnerabilities (KEV)](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)**, **[NIST NVD](https://nvd.nist.gov/)**, **[HudsonRock Cavalier](https://www.hudsonrock.com/free-tools)**, **[XposedOrNot](https://xposedornot.com/)**, and **[Shodan InternetDB](https://internetdb.shodan.io/)** for providing accessible, high-fidelity threat and exposure telemetry.

---

## 📜 License

This project is licensed under the [MIT License](LICENSE).

