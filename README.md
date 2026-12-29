# Jarvis SecOps Platform

[![Elastic SIEM](https://img.shields.io/badge/Elastic_SIEM-8.17.0-005571?style=for-the-badge&logo=elasticsearch&logoColor=white)](https://www.elastic.co/)
[![FastMCP](https://img.shields.io/badge/FastMCP-0.4.0+-4B32C3?style=for-the-badge&logo=python&logoColor=white)](https://github.com/jlowin/fastmcp)
[![Proxmox VE](https://img.shields.io/badge/Proxmox_VE-Virtualization-E57000?style=for-the-badge&logo=proxmox&logoColor=white)](https://www.proxmox.com/)
[![Ollama GPU](https://img.shields.io/badge/Ollama_GPU-Local_Inference-black?style=for-the-badge&logo=nvidia&logoColor=white)](https://ollama.ai/)
[![Built in Antigravity](https://img.shields.io/badge/Built_in-Google_Antigravity-4285F4?style=for-the-badge&logo=google&logoColor=white)](https://idx.dev/)
[![Python Tests](https://img.shields.io/badge/Pytest-84_Passed_(100%25)-success?style=for-the-badge&logo=pytest&logoColor=white)](mcp-server/tests)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg?style=for-the-badge)](LICENSE)

An enterprise-grade, hybrid Security Operations (SecOps) platform that unifies perimeter firewall intelligence, endpoint telemetry, virtualization observability, threat intelligence & asset vulnerability management, and agentic AI incident triage into an air-gapped, zero-cloud architecture.

Built within **Google Antigravity** on **Elasticsearch 8.17**, **Logstash**, **Kibana**, **Ubiquiti UniFi**, **Microsoft Sysmon**, **Proxmox VE**, and **FastMCP** with dedicated local GPU acceleration.

---

## 🌟 Executive Summary & Architectural Highlights

- **Perimeter, UniFi 11.x CEF & NetFlow/IPFIX Telemetry Streaming**: High-throughput syslog ingestion (UDP/TCP `514`, hardened UniFi Network 11.x CEF + strict Netfilter firewall-drop parser with RFC 3164 year injection and `<30>` stdout-echo dedup) plus UniFi Dream Router **NetFlow/IPFIX** (UDP `2055`) capturing allowed outbound LAN & IoT flows (`source.mac`, bytes, duration, MaxMind GeoIP/ASN) with automated 30-day ILM retention (`logs-network.netflow-default`).
- **Phase 2 Central Proxmox DNS LXC (`AdGuard Home` + RFC 1035 Answer Decoder)**: Dedicated Debian 12 LXC (`install-jarvis-dns-lxc.sh`, `512 MB` RAM) running **AdGuard Home** (Quad9 + Cloudflare DoH upstreams, HaGeZi Threat Intel blocklist, conditional local & reverse PTR forwarding back to the gateway) serving both **Default (`10.0.0.0/24`)** and **IoT (`10.0.20.0/24`)** VLANs behind a surgical Zone-Based Firewall pinhole (`IoT → DNS:53` only). Filebeat `8.17.0` ships `querylog.json` to Logstash (`16-dns-filter.conf`), which decodes Base64 RFC 1035 wire-format DNS `Answer` packets into ECS `dns.resolved_ip`, `dns.response_code`, and `dns.answers` (`logs-network.dns-default`, 30-day ILM) — feeding whole-LAN & IoT DNS tunneling and RITA v5 *No Direct Connection* correlation.
- **Native RITA v5 + FFT C2 Beaconing, Long Connections & DNS Tunneling Engine (`beacon_hunter.py`)**: Pure-Python statistical & signal-processing engine combining Bowley Skewness, relative MADM, Radix-2 FFT spectral peak SNR + CV (recovering 20–40% jittered implants), payload exfiltration asymmetry, DNS tunneling (unique subdomain cardinality + Shannon entropy + *No Direct Connection* modifier across Sysmon EID 22 & Central DNS), Data-Stream-safe 30-day rolling baselines (`first_seen`, `host_prevalence`), endpoint process attribution, scoped allowlists, and local Ollama AI triage.
- **Purple-Team 26-Rule Attack Surface Detection Validator (`purple_team_validator.py`)**: Replays paired True Positive (attack) + True Negative (benign lookalike) raw ECS scenarios into isolated ephemeral indices (`winlogbeat-purple-tp-*` / `tn-*`) with guaranteed teardown, cross-checking Kibana's Detection Engine Preview API and live `_field_caps` / Event IDs — verified live at **`26/26` (`100.0%`) Rule Logic Valid** and **`24/26` (`92.3%`) End-to-End PASS** with `2` documented Sysmon EID 7 blind spots ([`docs/detection-coverage-scorecard.md`](docs/detection-coverage-scorecard.md)).
- **Multi-OS Endpoint & Hypervisor Telemetry (`deploy-agents/`)**: Turnkey installers for Windows (**Microsoft Sysmon** + Winlogbeat capturing EIDs 1, 3, 11, 13, 22 + PowerShell 4104), Central DNS LXCs (`install-jarvis-dns-lxc.sh`), and role-aware Linux/Proxmox hosts (**Filebeat + Auditbeat** capturing kernel `execve`, sockets, SSH/PAM, Docker container logs with SIEM feedback-loop exclusion, and Samba SMB audit logs).
- **Detection-as-Code & Native CTI `threat_match`**: 3-stage pipeline evaluating **730+ upstream `elastic/detection-rules`** against live Elasticsearch `_field_caps`, deploying **26 active Kibana Detection Engine rules** — including a continuous real-time `threat_match` rule joining UniFi, Winlogbeat, Filebeat, and Auditbeat traffic against **`4,590+` live CTI indicators** (`logs-threat_intel.indicators-*` via Emerging Threats, CINS Army, and abuse.ch Feodo Tracker).
- **End-to-End `TLSv1.3` & Least-Privilege Agent Guardrails**: Internal Jarvis Root CA (`docker/core-siem/enable-tls.sh` + `docker-compose.tls.yml`) securing Elasticsearch, Kibana, Logstash, FastMCP, and Beats over verified `TLSv1.3`, paired with a scoped `jarvis_mcp_agent` API key (strictly read-only on raw production telemetry with verified `403` write/security blocks).
- **Virtualization & Host Observability**: Bidirectional telemetry integration with **Proxmox VE** REST APIs (with automatic ticket TTL refresh & 401 retry), tracking node CPU/RAM allocations, virtual machine/LXC states, and ZFS storage pools.
- **Threat Intelligence & Behavioral Scoring**: Multi-feed reputation engine combining external intelligence (AbuseIPDB, VirusTotal, zero-auth Emerging Threats & CINS Army) with local SIEM behavioral risk heuristics (0–100 score, horizontal port scan breadth, critical service targeting, Sysmon correlation).
- **Autonomous SecOps Incident Triage**: Hands-off perimeter triage workflow analyzing attack spikes, categorizing threat actor profiles, and generating actionable drop/ban recommendations via local `llama3.2:3b` at **110–112 tok/s**.
- **Dedicated Local GPU Acceleration**: Hardware PCIe passthrough to a dedicated Ollama VM powering sub-second local LLM inference (**110–112 tok/s**, 513ms warm latency) with zero external API dependencies or cloud data egress.
- **Agentic AI Flight Recorder & MCP Server**: A standards-compliant **FastMCP** server providing autonomous security agents direct tool access (**44 tools** + `ui://jarvis/pane.html` MCP App) to the SIEM cluster while logging structured audit trails (`logs-ai.agent_tasks-default`) capturing reasoning tokens, throughput, and system health.
- **EVE Photon Dynamic Security Panes v2 & 24/7 Jarvis Pulse Daemon**: Unbundles traditional SIEM, SOAR, Vuln Management, Rule Engineering, and Pipeline Health consoles into a single translucent **Antigravity MCP App** (`open_jarvis_pane`) with 5 morphing Lenses (live NetFlow + Central DNS Drop 1 rows, AdGuard Block Watch, 26-rule Purple-Team Coverage Scorecard, CT 101/102 + Identity OSINT Posture, and `UDR7 API: LIVE` SOAR Command), a Cyberpunk **Raindrop Baseline Pond**, and an always-on Proxmox service (`jarvis_pulse.py`) that runs 60s health, 15m SOAR, 60m Beacon/DNS hunts, and compiles the 07:00 AM Morning Brief while workstations sleep.

---

## 🏗️ Architecture Diagram

```mermaid
flowchart TD
    subgraph Perimeter["Perimeter, Central DNS, Endpoint & Hypervisor Sources"]
        UDR["Ubiquiti UniFi Dream Router\n(CEF Firewall/IPS, Syslog & NetFlow/IPFIX)"]
        DNS_LXC["Proxmox CT 102 — Central DNS\n(AdGuard Home DoH + Filebeat 8.17\nDefault 10.0.0.0/24 + IoT 10.0.20.0/24)"]
        SYS["Windows 11 Workstations\n(Sysmon + Winlogbeat TLSv1.3)"]
        LIN["Linux & Proxmox Fleet\n(Filebeat + Auditbeat TLSv1.3\npve, orchestrator, fileshare SMB)"]
        PVE_HOST["Proxmox VE Host\n(VMs, LXCs, ZFS Pool)"]
    end

    subgraph Ingestion["Ingestion & Normalization Layer"]
        LS["Logstash 8.17 Pipeline\n- UniFi 11.x CEF + Netfilter Parser\n- IPFIX NetFlow + Base64 RFC 1035 DNS Decoder\n- TLSv1.3 Output (action: create) & GeoIP/ASN"]
        IP["Elasticsearch Ingest Pipeline\n(unifi-firewall-ecs-geoip)"]
    end

    subgraph CoreSIEM["Core SIEM Cluster (Proxmox VM 100 — HTTPS TLSv1.3)"]
        ES[("Elasticsearch 8.17 Cluster (HTTPS)\n- logs-network.unifi-* / netflow-* / dns-*\n- winlogbeat-* / filebeat-* / auditbeat-*\n- logs-analytics.beacons-* / beacon_baselines-*\n- logs-threat_intel.indicators-* (4,590+ IOCs)\n- logs-ai.agent_tasks-default")]
        KIB["Kibana 8.17 Analytics & Detection Engine (HTTPS)\n- 26 Active Rules (26/26 Purple-Team Logic Valid)\n- NetFlow & C2 Beacon Hunter + Central DNS View\n- Active SOAR & AI Flight Recorder"]
    end

    subgraph GPUCompute["Local GPU Compute Node (Proxmox VM 100)"]
        GPU["NVIDIA GPU Passthrough\n(GTX 1070 8GB VRAM)"]
        OLLAMA["Ollama 0.40+ Engine\n- Llama 3.2 3B (110+ tok/s triage)\n- Qwen 3.5 9B (Deep Reasoning)"]
    end

    subgraph AgentLayer["Agentic AI & FastMCP Orchestration"]
        MCP["Jarvis FastMCP Server\n(44 Tools + EVE Photon MCP App v2)\nScoped jarvis_mcp_agent API Key"]
        AI_AGENT["Autonomous AI Agents\n(Google Antigravity, Claude, Gemini)"]
    end

    UDR -->|Syslog 514 + NetFlow/IPFIX 2055| LS
    DNS_LXC -->|Filebeat querylog.json :5044| LS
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
| **Detection Rules & Purple-Team** | **26 / 26 Logic Valid (100%)** | **24 / 26 (92.3%) E2E PASS**, 2 verified Sysmon EID 7 blind spots, 0 FAIL / 0 FP (`docs/detection-coverage-scorecard.md`) |
| **Central DNS & IoT Visibility** | **Default + IoT VLANs Live** | Proxmox CT 102 AdGuard Home (DoH + Base64 RFC 1035 Answer decoder, 0% parse error, 30d ILM) |
| **Active Threat Intel IOCs** | **4,590+ Indicators Live** | Zero-auth Emerging Threats + CINS Army + abuse.ch Feodo Tracker joined via Kibana `threat_match` |
| **Local LLM Throughput** | **110.5 – 112.0 tokens / sec** | `llama3.2:3b` on dedicated NVIDIA GTX 1070 8GB GPU |
| **Warm Inference Latency** | **513 ms** | Sub-second threat triage without cloud API hops |
| **Reasoning Model Support** | Native thinking extraction | Captures chain-of-thought traces (`qwen3.5:9b`) without payload truncation |
| **SIEM Storage Efficiency** | **30-Day Data-Stream ILM** | Automated hot rollover (`7d` / `10GB`) + `30d` delete for NetFlow & Central DNS |
| **Test Suite Reliability** | **84 / 84 Passing (100%)** | Full unit & integration coverage across RITA+FFT C2 Beaconing, Phase 2 DNS pipeline, 26-rule Purple-Team validator, MCP tools, SOAR guardrails, Dynamic Panes v2, Raindrop self-healing, TLS/API-key auth, `threat_match` rules, CPE semver filtering, and AI harness |

---

## 🖥️ Pre-Built Kibana Dashboards & Live Visuals

The repository includes an interactive **EVE Photon Dynamic Security Panes MCP App** (`ui://jarvis/pane.html`), an active **Hybrid Deterministic + Agentic SOAR Command Center**, and turnkey Kibana 8.17 dashboard exports in `docker/core-siem/dashboards/`:

### 1. EVE Photon Dynamic Security Panes v2 & Cyberpunk Raindrop Pond (`open_jarvis_pane`)
![Jarvis Dynamic Security Panes v2 & Cyberpunk Raindrop Pond](docs/images/jarvis-dynamic-panes-raindrop.png)
- **Unbundles 5 Security Consoles Into 1 Morphing Antigravity Sidecar**: Replaces static SIEM overviews, SOAR approval queues, EDR triage workbenches, Detection-as-Code IDEs, and Pipeline/LLM health monitors with 5 context-aware Lenses (`07:00 Morning Brief`, `Tactical Hunt`, `Rule Studio`, `Hull Posture`, and `The Raindrop Pond`) plus a non-negotiable **Pinned Top Telemetry HUD**.
- **The Raindrop Pond v2 (6-Feed Log Stream + Hybrid Golden/Rolling Baseline)**: Monitors **UniFi Syslog/CEF**, **UniFi NetFlow/IPFIX**, **Central DNS (AdGuard Home `CT 102` — IoT + LAN Live)**, **Winlogbeat Sysmon** (with `22:00–07:00` Night-Mode Guard), **Linux/Proxmox Fleet**, and **Logstash TLSv1.3**, alongside **Ollama GPU** (`8,192 MB` GTX 1070 pre-emptive VRAM swap guard & `110.5 tok/s`), **Proxmox/ZFS** (`9.99 TB` free across `99` shards), and **Patch/KEV Drift**.
- **24/7 Proxmox Autonomy (`jarvis-pulse`)**: Runs continuously on `10.0.0.20` while workstations sleep, executing 60s self-healing loops, 15m perimeter SOAR sweeps, 60m C2 Beaconing & DNS Tunneling hunts, and compiling the **07:00 AM Morning Brief** at 06:45 AM. See the full **[Dynamic Panes, Raindrop Baseline & Active SOAR Architecture Guide](docs/dynamic-panes-and-soar-architecture.md)**.

---

### 2. NetFlow/IPFIX, RITA+FFT C2 Beaconing & Phase 2 Central DNS (`beacon-hunter-netflow.ndjson` & `central-dns-adguard.ndjson`)
![NetFlow, RITA+FFT C2 Beaconing & Central DNS Dashboard](docs/images/dashboard-beacon-netflow-dns.png)
- **Pure-Python RITA v5 + Radix-2 FFT Jitter Recovery**: Scores every `(source, destination, port)` pair across UniFi NetFlow/IPFIX (`:2055`), Windows Sysmon EID 3, and Linux Auditbeat sockets using Bowley Skewness, relative MADM, FFT spectral peak SNR + CV (recovering 20–40% jittered implants), payload exfiltration asymmetry, 24h span continuity, and 30-day rolling baselines.
- **Whole-LAN & IoT DNS Visibility (`CT 102` AdGuard Home → `16-dns-filter.conf`)**: Captures per-client DNS across both **Default (`10.0.0.0/24`)** and **IoT (`10.0.20.0/24`)** VLANs behind a surgical `IoT → DNS:53` firewall pinhole. Logstash decodes AdGuard's Base64 RFC 1035 wire-format `Answer` packets into ECS `dns.resolved_ip`, `dns.response_code`, and `dns.answers` (`0.0%` parse error) to power `hunt_dns_tunneling` and RITA v5's *No Direct Connection* correlation.

---

### 3. Purple-Team 26-Rule MITRE ATT&CK Detection Coverage Scorecard (`validate_detections_purple_team.py`)
![Purple-Team 26-Rule MITRE ATT&CK Detection Coverage Scorecard](docs/images/purple-team-coverage-scorecard.png)
- **Isolated Ephemeral TP + TN Attack Replay**: Replays `37` True Positive attack events and `28` benign True Negative lookalikes into short-lived `winlogbeat-purple-tp-*` / `tn-*` indices (1 shard, 0 replicas) with guaranteed `try/finally` teardown, validating all **26 deployed Kibana rules** across `EQL`, `KQL Query`, `Threshold`, `New Terms`, and `Threat Match`.
- **Transparent Engineering Proof (`26/26` `100.0%` Rule Logic Valid • `24/26` `92.3%` End-to-End PASS)**: Caught and fixed a real Elasticsearch `standard`-analyzer tokenization gap live in `collection_posh_screen_grabber.json` (`CopyFromScreen` → `*CopyFromScreen*`), and transparently surfaces `2` verified Sysmon EID 7 (`ImageLoad`) telemetry blind spots in [`docs/detection-coverage-scorecard.md`](docs/detection-coverage-scorecard.md) and Photon **Lens 03 (`Rule Studio`)**.

---

### 4. Hybrid Deterministic + Agentic Active SOAR Command Center (`soar-active-response.ndjson`)
![Hybrid Deterministic + Agentic SOAR Command Center](docs/images/dashboard-soar-active-response.png)
- **Immutable Zero-Lockout Guardrails (`NEVER_BLOCK_ALLOWLIST` & `PROTECTED_INFRA_VMIDS`)**: Deterministic protection preventing any AI agent or automated playbook from blocking internal RFC 1918 LAN hosts (`.1`, `.10`, `.15`, `.20`), root DNS resolvers (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`), or isolating the Core SIEM orchestrator (`VM 100`).
- **Tier-1 Autonomous WAN Blocking & Tier-2 Proxmox Hypervisor Gates**: Automatically blocks external threat actors scoring $\ge 75/100$ or matching `abuse.ch Feodo Tracker` Botnet C2 feeds (e.g., QakBot `50.16.16.211`, Score `97/100`) in the UniFi Dream Router `Jarvis_SOAR_Blocklist` with 24h TTL expiry, while staging Proxmox ZFS forensic snapshots and two-phase virtual NIC isolation (`link_down=1`) behind human approval (`soar_approve_action` / `soar_rollback_action`).

---

### 5. Autonomous SecOps Threat Triage (`triage_threat_actors`)
![Autonomous AI SecOps Triage Workflow](docs/images/autonomous-ai-triage-demo.png)
- **RFC 1918 LAN False-Positive Exclusion**: Automatically filters internal workstation and gateway traffic before scoring external WAN threat actors.
- **Multi-Source Behavioral Risk Scoring (0–100)**: Combines AbuseIPDB v2, VirusTotal v3, and local SIEM heuristics (drop volume, horizontal port scan breadth across 142+ ports, critical service targeting on SSH/SMB/RDP/Telnet).
- **Cross-Index Endpoint Verification**: Correlates external attacker IPs against **117,000+ Windows Sysmon events** (`EID 1` Process Creation & `EID 3` Network Connect) to confirm zero internal host callbacks before synthesizing UniFi `WAN_IN` remediation rules via `llama3.2:3b` at **110+ tok/s**.

---

### 6. Detection-as-Code & 30-Day Live Retro-Hunt Pipeline (`curate_detection_rules.py`)
![Elastic Detection Rules Curation & Live Retro-Hunt Pipeline](docs/images/detection-rules-pipeline.png)
- **Stage 1 — Schema & Field Capability Matrix**: Evaluates **720 upstream `elastic/detection-rules`** against live Elasticsearch `_field_caps` and active `event.code` / `winlog.channel` mappings, isolating **393 Tier 1 Ready Candidates** ($\ge$75% field match + active Event IDs).
- **Stage 2 — 30-Day Live Dry-Run & Telemetry Liveness Proof**: Executes 12-way parallel EQL (`/_eql/search`) and KQL/Lucene dry-run queries over 30 days while verifying positive baseline event volume. Caught **3 real historical matches** (including developer `code-tunnel.exe` management, `taskkill.exe` process termination bursts, and `USBSTOR` registry peripheral tracking) while proving **378 silent candidates** are backed by live telemetry.
- **Stage 3 — Exception Tuning & Kibana Detection Engine Deployment**: Rewrites index patterns (`winlogbeat-*`, `logs-endpoint.sysmon-*`, `logs-network.unifi-default`), injects homelab exceptions, and deploys the **[Curated Homelab Top 25 Pack](detection-rules/DEPLOYED_RULES_CATALOG.md)** directly to Kibana's Detection Engine (`POST /api/detection_engine/rules`).

---

### 7. UniFi Firewall Traffic & Threat Map (`unifi-threat-map.ndjson`)
![UniFi Firewall Traffic & Threat Map Dashboard](docs/images/dashboard-unifi-threat-map.png)
- **Total Inbound Events & Filtered WAN Drops KPI**: Real-time visibility across **3.37M+ firewall events** and isolated external WAN drops.
- **Drop Velocity & Threat Surges**: 15-minute bucketed XY line chart identifying port scan spikes and volumetric attacks (e.g., `198.51.100.22` / `AS43942`).
- **Attacking Countries & Autonomous Systems (ASNs)**: Breakdown powered by MaxMind GeoIP and ASN databases across global hosting providers, VPN exit nodes, and scanner networks.
- **Targeted Destination Ports & Live Drop Stream**: Real-time tabular feed of blocked WAN probes targeting Telnet (`23`), SSH (`22`), SMB (`445`), and DNS (`53`).

---

### 8. Sysmon Endpoint Process Tree & Threat Activity (`sysmon-endpoint.ndjson`)
![Sysmon Endpoint Process Tree & Threat Activity Dashboard](docs/images/dashboard-sysmon-endpoint.png)
- **Endpoint Event ID Matrix**: Filterable visualizations for Sysmon Event IDs `1` (Process Create), `3` (Network Connect), `11` (FileCreate), `13` (Registry Value Set), and `22` (DNSEvent).
- **Process Lineage & Anomaly Feed**: Chronological process creation tracking execution paths, parent-child relationships, and command-line parameters on monitored Windows 11 endpoints.
- **Lateral Movement & Outbound Beacons**: Network connection auditing correlated with initiating process IDs and DNS queries.

---

### 9. AI Observability & Agent Flight Recorder (`ai-observability-flight-recorder.ndjson`)
![AI Observability & Agent Flight Recorder Dashboard](docs/images/dashboard-ai-flight-recorder.png)
- **Autonomous Audit Feed**: Structured stream (`logs-ai.agent_tasks-default`) tracking every agent interaction, prompt, completion, latency, and token count.
- **Inference Efficiency Metrics**: Live tracking of tokens-per-second (**111.5 tok/s** peak on `llama3.2:3b`), warm latency (**513 ms**), and model utilization across the GPU node.
- **Reasoning Traces**: Dedicated capture of internal chain-of-thought reasoning traces (`qwen3.5:9b`) separate from final structured tool outputs.

---

## 🛠️ FastMCP Server Tools Catalog

The **Jarvis FastMCP Server** (`mcp-server/`) exposes **44 enterprise tools** and the **`ui://jarvis/pane.html` MCP App** to connected AI assistants:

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
| | `validate_detection_coverage` | Returns the latest 26-rule Purple-Team MITRE ATT&CK Detection Coverage Scorecard (`26/26` Logic Valid, `24/26` E2E PASS, blind spots) or runs a live ephemeral TP/TN validation replay. |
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

### 2. Onboard Windows, Linux, Proxmox & Central DNS LXC (`deploy-agents/`)
Use the turnkey installers in [`deploy-agents/`](deploy-agents/README.md) with a scoped Elastic shipper API key:
```powershell
# Windows 10/11 (Administrator PowerShell — installs Sysmon64 + Winlogbeat 8.17)
powershell -ExecutionPolicy Bypass -File .\deploy-agents\install-jarvis-windows.ps1 -ElasticHost 10.0.0.20 -ApiKey "id:secret"
```
```bash
# Linux / Proxmox VE / Docker / Samba LXC (auto-detects host role; installs Filebeat + Auditbeat)
sudo bash ./deploy-agents/install-jarvis-linux.sh --elastic-host 10.0.0.20 --api-key "id:secret"

# Phase 2 Central DNS LXC (CT 102 — installs AdGuard Home DoH + Filebeat 8.17 -> Logstash :5044)
sudo bash ./deploy-agents/install-jarvis-dns-lxc.sh --siem-host 10.0.0.20 --gateway-ip 10.0.0.1 --admin-password "<STRONG_PASS>"
```

### 3. Launch Local GPU Inference Node (Ollama)
```bash
cd docker/gpu-compute
cp .env.example .env
docker compose up -d

# Pre-load recommended high-speed triage model
docker exec -it jarvis-ollama-gpu ollama pull llama3.2:3b
```

### 4. Import Pre-built Dashboards & Configure 30-Day ILM
In the Kibana Web UI (or automatically via our setup scripts):
1. Run `python scripts/setup_netflow_ilm_and_dashboard.py --apply` (30-day NetFlow ILM + ECS templates + Beacon Hunter dashboard) and `python scripts/setup_dns_ilm_and_template.py --apply` (30-day Central DNS ILM + ECS template + AdGuard Discover view).
2. Or import manually via **Stack Management** $\rightarrow$ **Saved Objects** $\rightarrow$ **Import**: `beacon-hunter-netflow.ndjson`, `central-dns-adguard.ndjson`, `unifi-threat-map.ndjson`, `sysmon-endpoint.ndjson`, `soar-active-response.ndjson`, `threat-intel-vuln-identity.ndjson`, or `ai-observability-flight-recorder.ndjson`.
3. Validate all 26 deployed Kibana detection rules end-to-end with ephemeral TP/TN replay:
   ```bash
   python scripts/validate_detections_purple_team.py --elastic-password "<ELASTIC_PASSWORD>" --kibana-preview --out-md docs/detection-coverage-scorecard.md
   ```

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
collected 84 items

tests/test_ai_harness.py .........                                       [ 10%]
tests/test_beacon_hunter.py .............                                [ 26%]
tests/test_detection_rules.py .....                                      [ 32%]
tests/test_dns_pipeline.py ....                                          [ 36%]
tests/test_dynamic_panes.py ...........                                  [ 50%]
tests/test_mcp_tools.py ...                                              [ 53%]
tests/test_ollama_tools.py ....                                          [ 58%]
tests/test_proxmox_tools.py .....                                        [ 64%]
tests/test_purple_team_validator.py .......                              [ 72%]
tests/test_soar_engine.py ......                                         [ 79%]
tests/test_threat_intel.py ...........                                   [ 92%]
tests/test_threat_intel_pipeline.py ......                               [100%]

============================= 84 passed in 2.66s ==============================
```

---

## 📂 Repository Layout

```text
├── deploy-agents/              # Turnkey multi-OS & Central DNS telemetry installers
│   ├── install-jarvis-dns-lxc.sh  # Phase 2 Proxmox LXC AdGuard Home DoH + Filebeat 8.17 installer
│   ├── install-jarvis-linux.sh    # Role-aware Filebeat + Auditbeat (Proxmox, Docker, Samba LXC)
│   ├── install-jarvis-pulse.sh    # 24/7 Jarvis Pulse systemd service & pinned venv installer
│   ├── install-jarvis-windows.ps1 # Automated Microsoft Sysmon64 + Winlogbeat 8.17 installer
│   └── README.md                  # Multi-host rollout & scoped API key deployment guide
├── detection-rules/            # Curated & tuned Elastic SIEM detection rules
│   ├── deployed/               # 26 live Kibana Detection Engine receipts (incl. CTI threat_match)
│   ├── tuned/                  # 26 homelab-tuned rule JSON definitions
│   └── DEPLOYED_RULES_CATALOG.md # Full catalog of deployed rules & retro-hunt metrics
├── docker/
│   ├── core-siem/              # Elastic SIEM cluster definition
│   │   ├── config/             # Logstash runtime configuration
│   │   ├── dashboards/         # Exported Kibana NDJSON dashboards (incl. NetFlow/Beacon & Central DNS)
│   │   ├── pipeline/           # Logstash UniFi CEF/Syslog, NetFlow/IPFIX, RFC 1035 DNS & Sysmon filters
│   │   ├── pipeline-tls/       # TLSv1.3 Logstash output pipeline with GeoIP routing
│   │   ├── docker-compose.yml  # Base Elasticsearch, Kibana, Logstash stack (UDP 514/2055, TCP 5044)
│   │   ├── docker-compose.tls.yml # Internal HTTPS / TLSv1.3 Compose override
│   │   ├── enable-tls.sh       # Private Jarvis Root CA & SAN cert provisioner
│   │   └── jarvis-pulse.service # 24/7 systemd unit for Proxmox background daemon
│   └── gpu-compute/            # Local AI compute node
│       ├── scripts/            # Model bootstrap scripts
│       └── docker-compose.yml  # Ollama with NVIDIA GPU passthrough
├── docs/                       # Technical deployment guides, coverage scorecards & previews
│   ├── images/                 # Live Kibana, Photon Panes v2, Beacon/DNS & Purple-Team visuals
│   ├── detection-coverage-scorecard.md # Live 26-rule Purple-Team MITRE ATT&CK Coverage Scorecard
│   ├── dynamic-panes-and-soar-architecture.md # EVE Photon Dynamic Panes, Raindrop, SOAR & TLS guide
│   ├── proxmox-gpu-passthrough.md # IOMMU, VFIO, and Docker CUDA configuration
│   ├── sysmon-deployment.md       # Windows Sysmon & Winlogbeat deployment
│   └── unifi-syslog-setup.md      # UniFi Dream Router remote syslog guide
├── mcp-server/                 # Python FastMCP server
│   ├── config/                 # Environment relevance profile & scoped beacon allowlist
│   │   ├── beacon_allowlist.json
│   │   └── environment-profile.json
│   ├── src/                    # Tool implementations and AI observability harness
│   │   ├── ai_harness.py       # Metrics, token extraction, VRAM swap guard & SIEM audit logging
│   │   ├── asset_inventory.py  # Hybrid asset discovery (Proxmox, SIEM, active LAN scan)
│   │   ├── beacon_hunter.py    # Pure-Python RITA v5 + Radix-2 FFT C2 beacon & DNS tunneling engine
│   │   ├── client.py           # Async Elasticsearch/Kibana client (least-privilege API Key + TLS)
│   │   ├── detection_rules.py  # 3-stage Elastic rule curation & native threat_match deployment
│   │   ├── identity_osint.py   # Personal identity, infostealer & breach OSINT monitor
│   │   ├── jarvis_pulse.py     # 24/7 Proxmox background daemon (60s/15m/60m/6h/06:45 AM loops)
│   │   ├── ollama.py           # Async Ollama client manager
│   │   ├── proxmox.py          # Async Proxmox VE REST client manager (auto ticket TTL & 401 retry)
│   │   ├── purple_team_validator.py # Isolated ephemeral TP+TN 26-rule Purple-Team validator
│   │   ├── server.py           # 44 registered FastMCP tools + ui://jarvis/pane.html MCP App
│   │   ├── soar_engine.py      # Hybrid deterministic + agentic SOAR engine with zero-lockout guardrails
│   │   ├── threat_feeds.py     # Bulk IOC (ET, CINS, Feodo) + 40+ CTI RSS ingestor & 90d retro hunter
│   │   ├── threat_intel.py     # Multi-feed threat intel & behavioral risk engine
│   │   ├── ui/pane.html        # Self-contained EVE Photon v2 translucent MCP App UI & Raindrop Pond
│   │   ├── vuln_scanner.py     # Asset-to-CVE & CISA KEV vulnerability correlator (CPE SemVer)
│   │   └── workspace_state.py  # Dynamic workspace state, Raindrop baseline & auto-healing engine
│   ├── tests/                  # Pytest automated test suite (84 unit & integration tests)
│   ├── Dockerfile              # Containerized MCP server
│   └── pyproject.toml          # Project dependencies and tool settings
├── scripts/                    # Live verification, ILM/dashboard setup, curation & SecOps runners
│   ├── curate_detection_rules.py          # 3-stage CLI for rule scanning, dry-run & deployment
│   ├── run_beacon_hunt.py                 # CLI runner for RITA+FFT beacon & DNS tunneling hunts
│   ├── run_soar_pipeline.py               # End-to-end active SOAR verification runner
│   ├── run_threat_intel_pipeline.py       # 4-stage CTI, asset vulnerability & identity OSINT runner
│   ├── setup_dns_ilm_and_template.py      # 30d ILM, ECS template & Kibana Discover setup for Central DNS
│   ├── setup_netflow_ilm_and_dashboard.py # 30d ILM, ECS templates & Beacon Hunter Kibana dashboard setup
│   ├── test_threat_intel_live.py          # End-to-end threat intel & AI triage demo script
│   ├── validate_detections_purple_team.py # 26-rule ephemeral TP/TN Purple-Team validation CLI
│   └── verify_detections_atomic.py        # Safe Purple-Team / Atomic Red Team detection drill runner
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

