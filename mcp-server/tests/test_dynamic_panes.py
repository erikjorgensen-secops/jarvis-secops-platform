"""Unit tests for Jarvis Dynamic Security Panes, Raindrop Baseline & Self-Healing, and Jarvis Pulse Daemon."""

from datetime import datetime
from unittest.mock import AsyncMock, MagicMock
import pytest

from src.jarvis_pulse import JarvisPulseDaemon
from src.server import JARVIS_PANE_META, JARVIS_PANE_URI, jarvis_dynamic_pane_html
from src.vuln_scanner import is_version_affected_by_nvd_configurations
from src.workspace_state import GOLDEN_BASELINES, JarvisWorkspaceStateManager


def _build_mock_state_manager():
    es_manager = MagicMock()
    es_client = AsyncMock()
    async def _mock_count(index="", query=None):
        if "vulnerabilities" in index:
            return {"count": 0}
        return {"count": 135000}

    es_client.count.side_effect = _mock_count
    es_client.cluster.health.return_value = {"status": "yellow", "active_primary_shards": 46}
    es_client.search.return_value = {
        "hits": {"total": {"value": 0}, "hits": []},
        "aggregations": {
            "by_model": {
                "buckets": [
                    {"key": "llama3.2:3b", "avg_tps": {"value": 108.4}},
                    {"key": "qwen3.5:9b", "avg_tps": {"value": 11.8}},
                ]
            },
            "top_ips": {
                "buckets": [
                    {
                        "key": "185.220.101.42",
                        "doc_count": 94,
                        "country": {"buckets": [{"key": "Germany"}]},
                        "asn": {"buckets": [{"key": "AS205100"}]},
                        "ports": {"buckets": [{"key": 22}, {"key": 3389}]},
                    }
                ]
            },
            "linux_hosts": {
                "buckets": [
                    {"key": "orchestrator", "doc_count": 75200},
                    {"key": "pve", "doc_count": 5258},
                    {"key": "fileshare", "doc_count": 70},
                ]
            },
        },
    }
    es_client.index.return_value = {"_id": "test-doc-id"}
    es_manager.get_client.return_value = es_client

    proxmox_manager = MagicMock()
    proxmox_manager.is_configured.return_value = True
    proxmox_manager.get_nodes = AsyncMock(return_value=[{"node": "pve", "status": "online", "cpu": 0.14, "mem": 16 * 1024**3, "maxmem": 32 * 1024**3}])
    proxmox_manager.get_node_status = AsyncMock(
        return_value={
            "pveversion": "pve-manager/9.2.2",
            "cpu": 0.142,
            "memory": {"used": 16 * 1024**3, "total": 32 * 1024**3},
        }
    )
    proxmox_manager.get_cluster_resources = AsyncMock(
        return_value=[
            {
                "storage": "JarvisRAID",
                "maxdisk": int(11.03 * (1024**4)),
                "disk": int(0.53 * (1024**4)),
            }
        ]
    )

    ollama_manager = MagicMock()
    ollama_manager.get_running_models = AsyncMock(
        return_value=[{"name": "llama3.2:3b", "size_vram_mb": 2150.0}]
    )
    ollama_manager.get_installed_models = AsyncMock(
        return_value=[
            {"name": "llama3.2:3b", "size_gb": 2.0},
            {"name": "qwen3.5:9b", "size_gb": 6.55},
        ]
    )
    ollama_manager.get_version = AsyncMock(return_value="0.40.6")
    ollama_manager.unload_model = AsyncMock(return_value={"status": "unloaded"})

    ai_harness = MagicMock()
    ai_harness.execute_and_audit = AsyncMock(
        return_value={
            "status": "success",
            "completion": "07:00 AM Brief: All 4 Raindrop subsystems nominal at 100%.",
            "tokens_per_second": 108.4,
        }
    )

    soar_engine = MagicMock()
    soar_engine.list_soar_actions = AsyncMock(
        return_value={
            "status": "success",
            "actions": [
                {
                    "action_id": "soar-unifi-blk-111",
                    "playbook": "unifi_wan_ip_block",
                    "status": "pending_approval",
                    "severity": "MEDIUM",
                    "target": "45.148.10.92",
                    "reason": "Staged medium-risk WAN scanner",
                }
            ],
        }
    )
    soar_engine.unblock_wan_ip = AsyncMock(return_value={"status": "rolled_back"})
    soar_engine.run_autonomous_wan_soar_sweep = AsyncMock(
        return_value={"status": "success", "auto_blocked_count": 2, "staged_for_approval_count": 1}
    )

    mgr = JarvisWorkspaceStateManager(
        es_manager=es_manager,
        proxmox_manager=proxmox_manager,
        ollama_manager=ollama_manager,
        ai_harness=ai_harness,
        soar_engine=soar_engine,
        rule_curator=MagicMock(),
        asset_inventory=MagicMock(),
        vuln_scanner=MagicMock(),
        identity_monitor=MagicMock(),
    )
    return mgr, ollama_manager, soar_engine


def test_workstation_night_mode_window():
    """Verify Workstation-01 (.10) Night-Mode detection between 22:00 and 07:00 local time."""
    night_dt = datetime(2026, 11, 27, 2, 30)
    day_dt = datetime(2026, 11, 27, 11, 15)
    assert JarvisWorkspaceStateManager.is_workstation_night_window(night_dt) is True
    assert JarvisWorkspaceStateManager.is_workstation_night_window(day_dt) is False


@pytest.mark.asyncio
async def test_raindrop_baseline_and_vram_auto_heal():
    """Verify Raindrop Health evaluation and autonomous self-healing when GPU VRAM spills > 90%."""
    mgr, ollama_manager, _ = _build_mock_state_manager()

    # Simulate 3 co-loaded models consuming 11,500 MB / 12,288 MB (> 93% VRAM)
    ollama_manager.get_running_models = AsyncMock(
        return_value=[
            {"name": "llama3.2:3b", "size_vram_mb": 2150.0},
            {"name": "qwen3.5:9b", "size_vram_mb": 6800.0},
            {"name": "qwen3.5:2b", "size_vram_mb": 2550.0},
        ]
    )

    raindrop = await mgr.evaluate_raindrop_health(auto_heal=True)
    assert raindrop["auto_heal_executed_count"] == 2
    assert ollama_manager.unload_model.await_count == 2
    assert "logs" in raindrop["drops"]
    assert "ai" in raindrop["drops"]
    assert "infra" in raindrop["drops"]
    assert "patch" in raindrop["drops"]
    assert raindrop["drops"]["ai"]["llama3_2_3b_tok_s"] >= GOLDEN_BASELINES["llama3_2_3b_min_tok_s"]


@pytest.mark.asyncio
async def test_workspace_state_and_0700_morning_brief():
    """Verify full workspace state payload across all 5 Lenses and 07:00 AM Morning Brief compilation."""
    mgr, _, _ = _build_mock_state_manager()

    brief = await mgr.compile_morning_brief(hours_back=24, generate_ai_synthesis=True)
    assert brief["target_schedule"] == "07:00 AM Local"
    assert "07:00 AM Brief" in brief["ai_executive_summary"]

    state = await mgr.get_full_workspace_state(requested_mode="health", auto_heal=True)
    assert state["active_mode"] == "health"
    assert state["hud"]["raindrop_score_pct"] >= 75.0
    assert state["raindrop"]["drops"]["logs"]["status"] == "ok"
    assert state["raindrop"]["drops"]["logs"]["linux_epm_current"] > 0
    assert state["raindrop"]["drops"]["logs"]["linux_active_hosts"] == ["orchestrator", "pve", "fileshare"]
    assert any("Linux & Proxmox Fleet" in r["name"] for r in state["raindrop"]["drops"]["logs"]["rows"])
    assert state["raindrop"]["drops"]["ai"]["status"] == "ok"
    assert state["raindrop"]["drops"]["infra"]["status"] == "ok"
    assert len(state["incident"]["top_attackers"]) == 1
    assert state["incident"]["top_attackers"][0]["ip"] == "185.220.101.42"


@pytest.mark.asyncio
async def test_jarvis_pulse_daemon_single_cycle():
    """Verify JarvisPulseDaemon executes Tier 1, Tier 2 SOAR sweep, and Tier 4 07:00 AM brief compilation."""
    mgr, _, soar_engine = _build_mock_state_manager()
    daemon = JarvisPulseDaemon(state_manager=mgr)
    daemon.soar = soar_engine

    report = await daemon.run_single_cycle(
        run_soar_if_due=True,
        run_hygiene_if_due=False,
        force_morning_brief=True,
    )
    assert "tier1_fast_health_and_state" in report["tiers_executed"]
    assert "tier2_perimeter_soar_sweep" in report["tiers_executed"]
    assert "tier4_0700_morning_brief_compiler" in report["tiers_executed"]
    assert report["soar_auto_blocked"] == 2


def test_mcp_app_pane_html_resource():
    """Verify the self-contained MCP App HTML resource and Antigravity entrypoint metadata."""
    assert JARVIS_PANE_URI == "ui://jarvis/pane.html"
    entrypoints = JARVIS_PANE_META["com.google.antigravity/ui"]["entrypoints"]
    assert any(ep["type"] == "aux_pane" for ep in entrypoints)
    assert any(ep["type"] == "global" for ep in entrypoints)

    html = jarvis_dynamic_pane_html()
    assert "Jarvis Dynamic Security Panes" in html
    assert "ui/initialize" in html
    assert "pond-canvas" in html


def test_cpe_semantic_version_filtering_eliminates_legacy_false_positives():
    """Verify NVD CPE range and legacy CVE year filtering eliminates Elasticsearch 1.x false positives on 8.17.0."""
    nvd_cfg_es1x = [
        {
            "nodes": [
                {
                    "cpeMatch": [
                        {
                            "vulnerable": True,
                            "criteria": "cpe:2.3:a:elastic:elasticsearch:*:*:*:*:*:*:*:*",
                            "versionStartIncluding": "1.3.0",
                            "versionEndExcluding": "1.4.3",
                        }
                    ]
                }
            ]
        }
    ]
    affected, reason = is_version_affected_by_nvd_configurations("8.17.0", nvd_cfg_es1x, "CVE-2015-1427")
    assert affected is False
    assert "outside NVD CPE vulnerable bounds" in reason

    # Verify an active range covering 8.17.0 is retained
    nvd_cfg_es8 = [
        {
            "nodes": [
                {
                    "cpeMatch": [
                        {
                            "vulnerable": True,
                            "criteria": "cpe:2.3:a:elastic:elasticsearch:*:*:*:*:*:*:*:*",
                            "versionStartIncluding": "8.0.0",
                            "versionEndExcluding": "8.18.0",
                        }
                    ]
                }
            ]
        }
    ]
    affected_8, _ = is_version_affected_by_nvd_configurations("8.17.0", nvd_cfg_es8, "CVE-2026-9999")
    assert affected_8 is True


@pytest.mark.asyncio
async def test_purple_team_atomic_drill_triggers_incident_mode():
    """Verify Purple-Team Atomic Red Team drill injects signal and resets mode override to incident."""
    mgr, _, _ = _build_mock_state_manager()
    res = await mgr.run_purple_team_atomic_drill(technique_id="T1003.001", cleanup_previous=False)
    assert res["status"] == "triggered"
    assert res["auto_morphed_to"] == "incident"
    assert "T1003.001" in res["rule_name"]

    clean_res = await mgr.run_purple_team_atomic_drill(cleanup_previous=True)
    assert clean_res["status"] == "cleaned"


@pytest.mark.asyncio
async def test_kibana_dotted_alert_parsing_and_deep_link():
    """Verify flat dotted Kibana 8.17 alert fields parse accurately and generate a direct Kibana alert URL."""
    mgr, _, _ = _build_mock_state_manager()
    es_client = mgr.es.get_client()

    async def _mock_search(index="", **kwargs):
        if ".alerts-security.alerts" in index:
            return {
                "hits": {
                    "total": {"value": 1},
                    "hits": [
                        {
                            "_id": "596e9c7322b1971bc28841e3fe24d7879ab43bb6",
                            "_source": {
                                "@timestamp": "2026-12-02T01:16:52.049Z",
                                "kibana.alert.uuid": "596e9c7322b1971bc28841e3fe24d7879ab43bb6",
                                "kibana.alert.rule.name": "[Jarvis] First Time Seen Removable Device",
                                "kibana.alert.severity": "low",
                                "kibana.alert.reason": "configuration, registry event by SYSTEM on Workstation-01 created low alert.",
                                "kibana.alert.rule.threat": [
                                    {"tactic": {"name": "Initial Access"}},
                                    {"tactic": {"name": "Exfiltration"}},
                                ],
                                "host": {"name": "Workstation-01"},
                                "rule": {"name": "Context,DeviceConnectedOrUpdated"},
                                "registry": {"data": {"strings": ["HL-DT-ST BD-RE BU40N USB Device"]}},
                            },
                        }
                    ],
                }
            }
        return {"hits": {"total": {"value": 0}, "hits": []}, "aggregations": {}}

    es_client.search.side_effect = _mock_search
    state = await mgr.get_full_workspace_state(requested_mode="incident", auto_heal=False)
    alerts = state["incident"]["detection_alerts"]
    assert len(alerts) == 1
    al = alerts[0]
    assert al["rule_name"] == "[Jarvis] First Time Seen Removable Device"
    assert al["severity"] == "LOW"
    assert al["mitre_tactic"] == "Initial Access / Exfiltration"
    assert "/app/security/alerts" in al["kibana_url"]
    assert "596e9c7322b1971bc28841e3fe24d7879ab43bb6" in al["kibana_url"]
    assert state["hud"]["p0_p1_count"] == 1


def test_native_kibana_threat_match_rule_payload():
    """Verify native Kibana threat_match detection rule joins all 4 telemetry streams against CTI indicators."""
    from src.detection_rules import DetectionRuleCurator

    payload = DetectionRuleCurator.build_threat_intel_match_rule_payload()
    assert payload["type"] == "threat_match"
    assert payload["rule_id"] == "jarvis-threat-intel-ip-indicator-match"
    assert payload["threat_index"] == ["logs-threat_intel.indicators-*"]
    assert payload["threat_indicator_path"] == "threat.indicator"
    for idx in ("logs-network.unifi-*", "winlogbeat-*", "filebeat-*", "auditbeat-*"):
        assert idx in payload["index"]
    mapped_fields = {
        entry["field"]
        for m in payload["threat_mapping"]
        for entry in m["entries"]
    }
    assert mapped_fields == {"source.ip", "destination.ip"}


def test_elastic_client_least_privilege_api_key_and_tls():
    """Verify ElasticClientManager prefers least-privilege API Key auth for ES & Kibana and supports TLS."""
    from src.client import ElasticClientManager

    mgr = ElasticClientManager(
        host="10.0.0.20",
        port=9200,
        api_key="keyid123:supersecret",
        use_ssl=True,
        verify_ssl=True,
    )
    assert mgr.url == "https://10.0.0.20:9200"
    headers, basic_auth = mgr.get_kibana_auth_headers()
    assert basic_auth is None
    assert headers["Authorization"].startswith("ApiKey ")
    assert headers["kbn-xsrf"] == "true"


@pytest.mark.asyncio
async def test_expired_soar_block_auto_heal_uses_rollback_action_id():
    """Verify expired WAN blocks are closed via rollback_soar_action(action_id) to prevent repeat self-heal loops."""
    mgr, _, soar_engine = _build_mock_state_manager()
    soar_engine.rollback_soar_action = AsyncMock(return_value={"status": "rolled_back"})
    soar_engine.list_soar_actions = AsyncMock(
        return_value={
            "status": "success",
            "actions": [
                {
                    "action_id": "soar-unifi-blk-expired99",
                    "playbook": "unifi_wan_ip_block",
                    "status": "executed",
                    "severity": "HIGH",
                    "target": "198.51.100.99",
                    "expires_at": "2025-01-01T00:00:00+00:00",
                }
            ],
        }
    )

    raindrop = await mgr.evaluate_raindrop_health(auto_heal=True)
    assert raindrop["drops"]["patch"]["expired_blocks_healed"] == 1
    soar_engine.rollback_soar_action.assert_awaited_once()
    call_kwargs = soar_engine.rollback_soar_action.await_args.kwargs
    assert call_kwargs["action_id"] == "soar-unifi-blk-expired99"
    soar_engine.unblock_wan_ip.assert_not_awaited()


@pytest.mark.asyncio
async def test_upgraded_dynamic_panes_all_five_lenses():
    """Verify NetFlow, Central DNS, Purple-Team Scorecard, CTI IOC count, Identity & CT 101/102 across all 5 Lenses."""
    mgr, _, _ = _build_mock_state_manager()

    state = await mgr.get_full_workspace_state(requested_mode="engineering", auto_heal=False)

    # Lens 5: Drop 1 includes NetFlow & Central DNS rows
    drop_logs = state["raindrop"]["drops"]["logs"]
    row_names = [r["name"] for r in drop_logs["rows"]]
    assert any("UniFi NetFlow / IPFIX" in n for n in row_names)
    assert any("Central DNS — AdGuard Home" in n for n in row_names)
    assert drop_logs["netflow_24h_count"] > 0
    assert drop_logs["dns_24h_count"] > 0

    # Lens 1: Morning Brief & SOAR metadata + HTTPS Kibana URLs
    assert "beacon_netflow" in state["kibana_urls"]
    assert "central_dns" in state["kibana_urls"]
    assert "unifi_api_live" in state["soar"]
    assert state["soar"]["unifi_blocklist_group"] == "Jarvis_SOAR_Blocklist"
    assert "dns_24h_count" in state["morning_brief"]
    assert "netflow_24h_count" in state["morning_brief"]

    # Lens 2: DNS block watch + CTI IOC counter
    assert "dns_blocks" in state["incident"]
    assert state["incident"]["active_cti_iocs"] > 0

    # Lens 3: Purple-Team 26-rule Coverage Scorecard & deployed count
    eng = state["engineering"]
    assert eng["deployed_count"] >= 26
    sc = eng["purple_team_scorecard"]
    assert sc["status"] == "verified"
    assert sc["total_rules"] == 26
    assert sc["logic_valid_count"] == 26
    assert sc["pass_count"] == 24
    assert sc["blind_spot_count"] == 2
    assert len(sc["blind_spots"]) == 2

    # Lens 4: Fleet posture includes CT 101 & CT 102 + Identity exposures list
    asset_ips = {a["ip"] for a in state["posture"]["assets"]}
    assert "10.0.0.201" in asset_ips
    assert "10.0.0.202" in asset_ips
    assert "identity_exposures" in state["posture"]

    # Photon HTML includes all upgraded controls & 8GB GTX 1070 VRAM baseline
    html = jarvis_dynamic_pane_html()
    assert "HUNT DNS TUNNELING" in html
    assert "validate_detection_coverage" in html
    assert "CHECK IDENTITY" in html
    assert "SYNC CTI" in html
    assert "8,192 MB" in html




