# Unbundled Security Operations: Dynamic Security Panes, Raindrop Baseline & Active Agentic SOAR

This document details the engineering architecture behind **Jarvis Dynamic Security Panes** (`ui://jarvis/pane.html`), the **24/7 Jarvis Pulse Daemon** (`jarvis_pulse.py`), the **Raindrop Baseline & Autonomous Self-Healing Engine** (`workspace_state.py`), and the **Hybrid Deterministic + Agentic SOAR Engine** (`soar_engine.py`).

![Jarvis Dynamic Security Panes & Cyberpunk Raindrop Pond](images/jarvis-dynamic-panes-raindrop.png)

---

## 1. The Thesis: Unbundling Point Security Products

Traditional Security Operations Centers (SOCs) suffer from "console swivel"—forcing analysts and engineers to switch across five distinct SaaS products that are fundamentally just **visibility over logs + external threat correlation + API action hooks**:

| Traditional Point Product | Core Underlying Primitive | How Jarvis Unbundles It |
| :--- | :--- | :--- |
| **SIEM Executive Dashboard** | Aggregated time-series queries | **Lens 01 (`07:00 AM Morning Brief`)** + Pinned Top Telemetry HUD (`UDR7 API: LIVE`, 24h NetFlow & Central DNS counters, HTTPS Kibana quick-links) |
| **SOAR Platform (Splunk SOAR / XSOAR / Tines)** | REST API connectors + approval state machine | **`SOAREngine` (`soar_engine.py`)** with immutable zero-lockout guardrails & two-phase human approval gates |
| **EDR / Threat Hunt Triage Console** | Cross-index entity correlation + containment hooks | **Lens 02 (`Tactical Incident Workbench`)** + RITA/FFT C2 Beaconing, Central DNS Block Watch, `4,590+` CTI IOC feed sync & Atomic Red Team drills |
| **Detection-as-Code IDE** | `_field_caps` schema check + historical EQL/KQL backtesting | **Lens 03 (`Rule Studio`)** + 26-rule Purple-Team Coverage Scorecard (`validate_detection_coverage`), 12-way parallel retro-hunt & blind-spot visibility |
| **Vulnerability Management (Tenable / Qualys)** | Software inventory $\times$ CISA KEV & NVD API v2 (`cpeMatch`) | **Lens 04 (`Hull Posture & KEV Matrix`)** with PEP 440 / Semantic Version range filtering, CT 101/102 fleet coverage & Personal Identity OSINT strip |
| **Pipeline APM & LLM Observability** | Ingest throughput + GPU VRAM & tok/s drift monitoring | **Lens 05 (`The Raindrop Pond v2`)** across 6 live telemetry streams (Syslog/CEF, NetFlow/IPFIX, Central DNS, Sysmon, Linux Fleet, Logstash TLSv1.3) + Autonomous Self-Healing |

---

## 2. Antigravity MCP App Architecture (`ui://jarvis/pane.html`)

Built on the **Model Context Protocol Apps Specification (SEP-1865)** inside **Google Antigravity**, `jarvis-siem` serves a self-contained, EVE Online Photon-inspired translucent workspace directly into the IDE's **Auxiliary Side Pane (`aux_pane`)** and **Global Sidebar (`global`)**.

### Bi-Directional Co-Pilot Bridge
1. **Non-Negotiable Pinned Telemetry HUD:**
   * Even when the workspace morphs between Analyst Triage and Detection Engineering, the top HUD bar remains deterministically wired to live MCP metrics (`CONCORD // PULSE` heartbeat, `ELASTIC 8.17` shard health, `PROXMOX VE` CPU/ZFS headroom, `OLLAMA GPU` tok/s, `P0/P1 SIGNALS`, `SOAR QUEUE`, and `RAINDROP POND %`)—guaranteeing that an LLM never summarizes away an active critical alert.
2. **Direct Zero-LLM Tool Execution (`tools/call`):**
   * Clicking operational buttons (`APPROVE`, `ROLLBACK`, `LOCK & BLOCK`, `SAMPLE & AUTO-HEAL`, `ATOMIC DRILL`) invokes FastMCP tools over JSON-RPC in milliseconds without waiting for an LLM round-trip.
3. **One-Click AI Uplink & Elastic Alert Deep-Links (`ui/update-model-context`, `ui/message`, `ui/open-link`):**
   * Clicking **`AI UPLINK`** or **`CO-TUNE`** on any attacker IP, CVE, detection rule, or Raindrop subsystem attaches the structured JSON telemetry directly to the Antigravity chat conversation for collaborative engineering.
   * Live Kibana Detection Engine alerts (`.alerts-security.alerts-*` across all severities, including the native CTI `threat_match` rule) include a **`↗ OPEN IN ELASTIC`** button that opens the exact filtered alert in Kibana (`https://10.0.0.20:5601/app/security/alerts?...`).

---

## 3. The Raindrop Pond: Hybrid Golden + 7-Day Rolling Baseline & Self-Healing

In security operations, **silent telemetry failure or degraded local AI inference is more dangerous than a loud alert.** Lens 05 visualizes four core subsystems as holographic raindrops in a subspace pond:

1. **Drop 1 — 6-Feed Log Ingestion Pipeline (`logs-network.unifi-*`, `logs-network.netflow-*`, `logs-network.dns-*`, `winlogbeat-*`, `filebeat-*`, & `auditbeat-*`):**
   * Compares live events/minute across UniFi 11.x CEF/Syslog, UniFi NetFlow/IPFIX (`:2055`), Phase 2 Central DNS (AdGuard Home `CT 102` `.202` across Default + IoT VLANs), Windows Sysmon (`Workstation-01`), and the Linux/Proxmox fleet (`orchestrator`, `pve`, `fileshare`) against 7-day rolling baselines and golden thresholds.
   * **Workstation Night-Mode Guard (`22:00 – 07:00 Local`):** Automatically recognizes when `Workstation-01` powers down overnight, transitioning the Sysmon stream to `Sleeping (Expected Night Mode)` instead of triggering a false-positive dead-stream alarm.
2. **Drop 2 — Local Ollama GPU Inference Baseline (`NVIDIA GTX 1070 8GB`):**
   * Tracks `llama3.2:3b` (Golden $\ge 90.0$ tok/s; live verified `111.5–125.7 tok/s`) and `qwen3.5:9b` (Golden $\ge 10.0$ tok/s).
   * **Pre-Emptive 8GB VRAM Swap Guard:** Before executing a heavy reasoning model (`qwen3.5:9b`), `AITaskHarness.ensure_vram_headroom_for_model()` automatically unloads co-resident models and caps `num_ctx: 2048` so KV cache and weights stay 100% inside physical GPU VRAM (`8,192 MB`) with zero PCIe/CPU spill.
3. **Drop 3 — Proxmox VE Hypervisor & ZFS Storage (`JarvisRAID`):**
   * Monitors node CPU/RAM utilization, Elasticsearch shard health, and ZFS free capacity ($\ge 20\%$ golden minimum; `10.25 TB` free of `10.77 TB`).
4. **Drop 4 — Stack Patching, CPE SemVer Drift & TTL Hygiene:**
   * Cross-checks running versions (`Elasticsearch 8.17.0`, `Ollama 0.40.6`, `pve-manager/9.2.2`) against CISA KEV and NVD API v2 using `packaging.version.Version` (`cpeMatch` bounds) to eliminate legacy pre-2022 CVE false positives.
   * Automatically prunes expired UniFi WAN SOAR TTL blocks and audits all self-healing actions into `logs-ai.health-default`.

---

## 4. Hybrid Deterministic + Agentic Active SOAR (`soar_engine.py`)

![Hybrid Deterministic + Agentic SOAR Command Center](images/dashboard-soar-active-response.png)

### Zero-Lockout Safety Guardrails
Before any automated or AI-requested response action executes, `SOAREngine` enforces immutable deterministic checks:
* **`NEVER_BLOCK_ALLOWLIST`:** Hardcoded protection for RFC 1918 private networks (`10.0.0.0/8`, `192.168.0.0/16`), gateway/workstation/hypervisor IPs (`.1`, `.10`, `.15`, `.20`), loopback, and critical root DNS resolvers (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`).
* **`PROTECTED_INFRA_VMIDS`:** Hardcoded protection preventing virtual NIC disconnection on `VM 100` (Core SIEM / Orchestrator).

### Active Containment Playbooks
* **Playbook 1 — Autonomous Tier-1 Perimeter Blocking (`soar_block_wan_ip` & `soar_run_autonomous_sweep`):**
  * External threat actors scoring $\ge 75/100$ or matching active Botnet C2 feeds (`abuse.ch Feodo Tracker`) are automatically added to the UniFi Dream Router Firewall Address Group (`Jarvis_SOAR_Blocklist` via `/proxy/network/api/s/default/rest/firewallgroup`) and local External Dynamic List (`jarvis_soar_blocklist.txt`) with a 24-hour TTL auto-expiration.
  * Medium-risk actors (`55–74`) are staged as `pending_approval` in the Dynamic Pane.
* **Playbook 2 — Hypervisor Forensic Snapshotting & Two-Phase NIC Isolation (`soar_snapshot_proxmox_vm` & `soar_propose_vm_isolation`):**
  * Captures an immediate online ZFS snapshot (`/nodes/{node}/qemu/{vmid}/snapshot`) and stages a virtual cable pull (`net0 link_down=1`) requiring explicit human confirmation (`soar_approve_action`) and supporting one-click rollback (`soar_rollback_action`).

---

## 5. Always-On Proxmox Service (`jarvis-pulse`)

Because analyst workstations power off overnight, `jarvis_pulse.py` runs 24/7 as a `systemd` service (`docker/core-siem/jarvis-pulse.service`) directly on the Proxmox SIEM/GPU node (`10.0.0.20`):
* **Every 60s (Fast Loop):** Evaluates the 4 Raindrop subsystems, executes safe VRAM/TTL self-healing, and checks for P0/P1 Kibana detection signals.
* **Every 15m (Perimeter SOAR Loop):** Runs `soar_run_autonomous_sweep` against inbound UniFi firewall drop surges (with active-block deduplication).
* **Every 60m (C2 Beaconing & DNS Tunneling Loop):** Runs `hunt_beacons` (RITA v5 + Radix-2 FFT) and `hunt_dns_tunneling` across NetFlow/IPFIX, Sysmon EID 3/22, Auditbeat, and Central DNS (`logs-network.dns-*`).
* **Every 6h (Hygiene Loop):** Syncs asset inventory and ingests bulk CTI IOCs (Emerging Threats, CINS Army, Feodo Tracker) + 40+ CTI RSS feeds with 90-day retroactive SIEM matching.
* **Daily @ 06:45 AM (Morning Brief Compiler):** Runs CISA KEV + NVD CPE vulnerability correlation and synthesizes the **07:00 AM Morning Brief** via local `llama3.2:3b` so it is waiting in Elasticsearch the instant the operator opens Antigravity.

---

## 6. End-to-End `TLSv1.3` Transport Security & Least-Privilege Agent Guardrails

* **Internal Jarvis Root CA (`docker/core-siem/enable-tls.sh` & `docker-compose.tls.yml`):** Mints SAN-pinned certificates via `elasticsearch-certutil` for Elasticsearch (`9200`) and Kibana (`5601`), securing Elasticsearch, Kibana, Logstash (`pipeline-tls/99-outputs.conf`), FastMCP, and all endpoint Beats (`Winlogbeat`, `Filebeat`, `Auditbeat`) over verified `TLSv1.3`.
* **Least-Privilege `jarvis_mcp_agent` API Key (`mcp-server/src/client.py`):** Replaces `elastic` superuser credentials with a scoped API key that is strictly **read-only** on raw production security telemetry (`403 Forbidden` enforced on raw telemetry writes and `.security` reads), read+write only on Jarvis operational/audit indices (`logs-ai.*`, `logs-threat_intel.*`, `logs-soar.*`, `logs-jarvis.*`), and scoped to Kibana `feature_siem.all` via `Authorization: ApiKey`.
* **Credential-Free Healthchecks:** Docker Compose healthchecks probe `https://localhost:9200/_cluster/health` with `--cacert` instead of passing `-u user:pass` on the CLI, keeping credentials out of Linux `auditd` `execve` telemetry.
