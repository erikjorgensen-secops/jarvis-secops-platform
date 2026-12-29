# Jarvis FastMCP Server: SIEM, Proxmox VE & Ollama GPU Compute

An asynchronous FastMCP server that connects AI assistants and multi-agent orchestrators directly to your **Elastic SIEM**, **Proxmox VE Hypervisor**, and **Ollama GPU Compute Node**.

---

## 🛠️ Available MCP Tools (44 Tools + `ui://jarvis/pane.html` MCP App)

### 📡 C2 Beaconing, Jitter (FFT), Long Connections & DNS Tunneling (`logs-analytics.beacons-default`)
| Tool Name | Parameters | Description |
| :--- | :--- | :--- |
| `hunt_beacons` | `hours_back`, `min_connections`, `min_span_minutes`, `include_internal`, `include_suppressed`, `top_n`, `generate_ai_triage` | Runs a RITA v5 (Bowley Skewness + relative MADM) + Radix-2 FFT jitter-resistant C2 beacon, exfiltration, and strobe hunt across NetFlow/IPFIX, Windows Sysmon EID 3, and Linux Auditbeat sockets with 30d rolling baselines and optional Ollama AI triage. |
| `hunt_dns_tunneling` | `hours_back`, `min_queries`, `top_n` | Detects covert DNS tunneling, high-entropy subdomain exfiltration, DNS-cadence C2 beaconing, and RITA's *No Direct Connection* modifier across Sysmon EID 22 and central DNS logs (`logs-network.dns-*`). |
| `hunt_long_connections` | `hours_back`, `single_session_min_sec`, `cumulative_min_sec`, `include_internal`, `top_n` | Identifies persistent long-lived external sessions (reverse shells, SSH/HTTPS tunnels) from NetFlow/IPFIX and Auditbeat socket durations. |
| `manage_beacon_allowlist` | `action`, `destination_patterns`, `process_patterns`, `host_patterns`, `reason`, `rule_id` | Lists, adds, or removes scoped `(host/process, destination)` false-positive allowlist rules in `mcp-server/config/beacon_allowlist.json`. |

### 🪟 Dynamic Security Panes, Raindrop Baseline & 24/7 Jarvis Pulse (`logs-jarvis.workspace_state-default`)
| Tool Name | Parameters | Description |
| :--- | :--- | :--- |
| `open_jarvis_pane` | `mode`, `focus_entity`, `auto_heal` | Opens or morphs the Jarvis Dynamic Security Sidecar Pane (`ui://jarvis/pane.html`) across the 5 Lenses (`morning`, `incident`, `engineering`, `posture`, `health`). |
| `get_jarvis_workspace_state` | `mode`, `focus_entity`, `auto_heal` | Returns the unified Jarvis workspace state across all 5 Lenses, Pinned Telemetry HUD, and Raindrop Baseline. |
| `evaluate_raindrop_baseline` | `auto_heal` | Evaluates Lens 5 (The Raindrop Pond): compares Log Pipeline, Ollama GPU Baseline, Proxmox/ZFS, and Stack Patching against Hybrid Golden + 7d Rolling Baselines with Night-Mode Guard & Self-Healing. |
| `compile_jarvis_morning_brief` | `hours_back`, `generate_ai_synthesis` | Compiles and indexes the 07:00 AM Morning Brief (scheduled daily at 06:45 AM on `10.0.0.20`) with local Ollama executive synthesis. |
| `run_purple_team_drill` | `technique_id`, `cleanup_previous` | Safely injects or clears synthetic Atomic Red Team ECS detection signals (`T1003.001`, `T1059.001`) to verify P0/P1 HUD alerting and automatic Lens 2 (Tactical Hunt) pane morphing. |

### 🛡️ Elastic SIEM, Threat Intelligence & Network Telemetry
| Tool Name | Parameters | Description |
| :--- | :--- | :--- |
| `get_cluster_health` | None | Returns cluster health status, shard counts, and active index statistics. |
| `search_security_events` | `query`, `index_pattern`, `hours_back`, `limit` | Executes Lucene queries across security logs (`logs-*, winlogbeat-*, filebeat-*, auditbeat-*` by default). |
| `triage_unifi_firewall` | `hours_back`, `top_n` | Aggregates UniFi Dream Router logs to discover top blocked attacker IPs and ports. |
| `investigate_indicator` | `indicator`, `hours_back` | Cross-correlates an IP, domain, or hash across UniFi, Windows Sysmon, and Linux Filebeat/Auditbeat logs with automated threat intelligence scoring. |
| `lookup_threat_intel` | `indicator`, `hours_back` | Evaluates an IP, domain, or hash against AbuseIPDB, VirusTotal, and local behavioral risk scoring heuristics. |
| `triage_threat_actors` | `hours_back`, `top_n`, `generate_ai_summary` | Autonomous SecOps workflow: scans perimeter drop surges, enriches top attackers, and synthesizes executive AI triage via Llama 3.2. |
| `sync_asset_inventory` | `run_active_scan`, `extra_ips` | Discovers and syncs homelab assets (UniFi Dream Router, Proxmox VE, Windows 11 Sysmon endpoint, Elastic SIEM, Ollama GPU) with active LAN port/banner probing into `logs-threat_intel.assets-default`. |
| `ingest_threat_intel_feeds` | `feed_set`, `include_abuse_ch`, `lookback_days` | Ingests bulk IOCs (zero-auth Emerging Threats Compromised IPs, CINS Army, abuse.ch Feodo Tracker, optional authenticated URLhaus/MalwareBazaar) + 40+ curated CTI RSS feeds, scores environment relevance, and runs a 90-day retroactive SIEM hunt across UniFi and Sysmon logs. |
| `scan_asset_vulnerabilities` | `query_nvd`, `generate_ai_advisory`, `max_per_asset` | Correlates inventoried assets against CISA Known Exploited Vulnerabilities (KEV) and NIST NVD CVE API v2, indexing prioritized CVEs and local GPU AI remediation guidance into `logs-threat_intel.vulnerabilities-default`. |
| `check_identity_exposure` | `names`, `emails`, `usernames`, `check_wan_footprint` | Scans free OSINT, infostealer logs (HudsonRock Cavalier), breach databases (XposedOrNot), GitHub public commits, and Shodan InternetDB WAN footprint into `logs-threat_intel.identity-default`. |
| `update_intel_disposition` | `item_id`, `disposition`, `index_name`, `owner`, `note`, `case_url` | Persists analyst review disposition (`unreviewed`, `actioned`, `confirmed`, `false_positive`, `expired`, `revoked`) on an indicator, CVE, or identity alert. |

### ⚡ Hybrid Deterministic + Agentic Active SOAR (`logs-soar.actions-default`)
| Tool Name | Parameters | Description |
| :--- | :--- | :--- |
| `soar_block_wan_ip` | `ip`, `reason`, `severity`, `risk_score`, `ttl_hours`, `require_approval` | Blocks an external attacker IP in UniFi `Jarvis_SOAR_Blocklist` + local EDL feed with zero-lockout guardrails and TTL auto-expiration. |
| `soar_unblock_wan_ip` | `ip`, `reason` | Removes an IP address from the UniFi `Jarvis_SOAR_Blocklist` address group and EDL feed. |
| `soar_snapshot_proxmox_vm` | `vmid`, `node`, `reason`, `include_ram` | Triggers an immediate online forensic ZFS snapshot of a Proxmox VM (`logs-soar.actions-default`). |
| `soar_propose_vm_isolation` | `vmid`, `node`, `net_iface`, `reason`, `severity`, `take_forensic_snapshot` | Stages a two-phase Proxmox VM virtual NIC disconnection (`link_down=1`) with pre-isolation forensic snapshot and human approval gate. |
| `soar_approve_action` | `action_id`, `approver`, `note` | Approves and executes a staged `pending_approval` SOAR action by `action_id`. |
| `soar_rollback_action` | `action_id`, `operator`, `reason` | Reverses an executed SOAR action (reconnects a Proxmox VM's virtual NIC or unblocks a WAN IP). |
| `soar_list_actions` | `status_filter`, `limit` | Queries the SOAR Flight Recorder ledger (`logs-soar.actions-default`) for active blocks, pending approvals, and rollbacks. |
| `soar_run_autonomous_sweep` | `hours_back`, `top_n`, `min_auto_block_score`, `ttl_hours`, `generate_ai_summary` | Evaluates top WAN attackers & C2 indicators, auto-blocks high-risk IPs (`score >= 75`), and synthesizes a local GPU AI SOAR brief. |

### 🎯 Detection Engineering & Rule Curation (`elastic/detection-rules`)
| Tool Name | Parameters | Description |
| :--- | :--- | :--- |
| `scan_detection_rules` | `categories`, `min_match_ratio`, `copy_candidates` | Scans upstream `elastic/detection-rules` `.toml` files against live Elasticsearch `_field_caps` and stages compatible candidates into `detection-rules/candidates/`. |
| `analyze_candidate_rules` | `max_rules`, `hours_back`, `category_filter`, `only_hits`, `run_ai_review` | Executes 30-day live EQL/KQL retro-hunts with telemetry liveness verification and optional local LLM false-positive analysis. |
| `stage_and_deploy_detection_rule` | `rule_file`, `deploy_to_kibana`, `enable_rule`, `custom_exception_query` | Rewrites rule index patterns, injects homelab exceptions, saves tuned JSON to `detection-rules/tuned/`, and deploys to Kibana's Detection Engine. |
| `validate_detection_coverage` | `live_replay`, `days_back` | Returns the latest 26-rule Purple-Team MITRE ATT&CK Detection Coverage Scorecard (`26/26` Logic Valid, `24/26` E2E PASS, blind spots) or runs a live ephemeral TP/TN validation replay. |

### 🖥️ Proxmox VE Hypervisor & Infrastructure
| Tool Name | Parameters | Description |
| :--- | :--- | :--- |
| `get_proxmox_cluster_status` | None | Checks node health, CPU % load, RAM usage, storage usage, and host uptime. |
| `get_proxmox_vms` | `node` (optional) | Lists all VMs/containers, status (`running`/`stopped`), CPU utilization, and allocated RAM. |
| `get_proxmox_vm_status` | `vmid`, `node` (optional) | Returns real-time CPU, RAM, disk I/O, and network transfer rates for a specific VM. |
| `get_proxmox_storage_status` | `node` (optional) | Checks capacity, used space, free space, and status of storage pools (including ZFS pools). |

### 🧠 Ollama GPU Compute & Model Management
| Tool Name | Parameters | Description |
| :--- | :--- | :--- |
| `get_ollama_status` | None | Checks Ollama daemon health, version, and lists all downloaded local models with sizes and parameter counts. |
| `get_ollama_running_models` | None | Inspects models currently loaded into GPU VRAM or system RAM, VRAM allocations, and expiration times. |
| `pull_ollama_model` | `model_name` | Pulls/downloads a model into the 24/7 Ollama GPU instance (e.g. `qwen3.5:9b`). |
| `unload_ollama_model` | `model_name` | Offloads a model from GPU VRAM to reclaim resources without restarting Ollama. |

### 🤖 AI Task Observability & Agent Auditing
| Tool Name | Parameters | Description |
| :--- | :--- | :--- |
| `execute_ai_task` | `prompt`, `task_type`, `model`, `system_prompt`, `session_id`, `agent_id`, `temperature`, `max_tokens` | Executes an AI prompt on local Ollama GPU node, extracts thinking/reasoning chains (`qwen3.5:9b`), measures token throughput, and streams full ECS audit record to Elasticsearch (`logs-ai.agent_tasks-*`). |
| `query_ai_task_audits` | `session_id`, `agent_id`, `task_type`, `hours_back`, `limit` | Searches historical AI task execution audit traces in Elasticsearch with correlation filters. |
| `get_ai_observability_summary` | `hours_back` | Calculates aggregated telemetry: total tasks, prompt/completion tokens, avg latency, avg tokens/sec, and task/model distribution. |
| `record_system_health` | None | Samples current GPU VRAM allocation, active Ollama models, and Proxmox node CPU/RAM, streaming snapshot into Elastic SIEM (`logs-ai.health-*`). |

---

## ⚙️ Environment Configuration

Set the following in `mcp-server/.env`:

```ini
# Elastic SIEM & Kibana (Least-Privilege API Key + Verified TLSv1.3)
ELASTIC_HOST=10.0.0.20
ELASTIC_PORT=9200
ELASTIC_API_KEY=your_scoped_jarvis_mcp_agent_api_key
ELASTIC_USE_SSL=true
ELASTIC_VERIFY_SSL=true
ELASTIC_CA_CERT=certs/ca.crt
KIBANA_PORT=5601
KIBANA_USE_SSL=true
KIBANA_VERIFY_SSL=true
KIBANA_CA_CERT=certs/ca.crt

# Proxmox VE REST API
PROXMOX_HOST=10.0.0.10
PROXMOX_PORT=8006
PROXMOX_VERIFY_SSL=false
PROXMOX_TOKEN_ID=secops-agent@pve!jarvis-token
PROXMOX_TOKEN_SECRET=00000000-0000-0000-0000-000000000000

# Ollama GPU Compute Node
OLLAMA_HOST=10.0.0.20
OLLAMA_PORT=11434
```

---

## 🚀 Running Locally & Antigravity IDE Integration

### 1. Install & Test
```bash
pip install -e .
python -m pytest
python -m src.server
```

### 2. Antigravity IDE MCP Config (`~/.gemini/config/mcp_config.json`)
```json
{
  "mcpServers": {
    "jarvis-siem": {
      "command": "/opt/jarvis/mcp-server/.venv/Scripts/python.exe",
      "args": ["-m", "src.server"],
      "cwd": "/opt/jarvis/mcp-server"
    }
  }
}
```
*(All environment variables are loaded directly from `mcp-server/.env`)*.
