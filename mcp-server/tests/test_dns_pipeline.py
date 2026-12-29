"""Unit & integration tests for Phase 2 Central DNS (AdGuard Home) pipeline & ILM setup."""

from __future__ import annotations

import json
from pathlib import Path
import sys
from unittest.mock import AsyncMock, MagicMock
import pytest

ROOT_DIR = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = ROOT_DIR / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import setup_dns_ilm_and_template as dns_setup  # noqa: E402
from src.beacon_hunter import BeaconHunter  # noqa: E402


def test_logstash_dns_filter_and_sysmon_guard():
    dns_conf = (ROOT_DIR / "docker" / "core-siem" / "pipeline" / "16-dns-filter.conf").read_text(encoding="utf-8")
    sysmon_conf = (ROOT_DIR / "docker" / "core-siem" / "pipeline" / "20-sysmon-filter.conf").read_text(encoding="utf-8")

    # 16-dns-filter.conf must decode Base64 RFC 1035 wire-format DNS Answer and route to logs-network.dns-default
    assert '"adguard_dns" in [tags]' in dns_conf
    assert "Resolv::DNS::Message.decode" in dns_conf
    assert "Base64.decode64" in dns_conf
    assert "[source][ip]" in dns_conf
    assert "[dns][question][name]" in dns_conf
    assert "[dns][question][type]" in dns_conf
    assert "[dns][resolved_ip]" in dns_conf
    assert "[dns][response_code]" in dns_conf
    assert 'remove_tag => ["endpoint"]' in dns_conf
    assert '"[@metadata][target_index]" => "logs-network.dns-default"' in dns_conf

    # 20-sysmon-filter.conf must exclude adguard_dns so shared Beats :5044 never double-routes target_index
    assert '"adguard_dns" not in [tags]' in sysmon_conf
    assert '[event][dataset] != "adguard.dns"' in sysmon_conf


def test_dns_ilm_policy_template_and_kibana_ndjson(tmp_path: Path):
    payloads = dns_setup.get_dns_ilm_and_template_payloads()

    # 30-day ILM policy
    ilm = payloads["ilm_policy"]["policy"]["phases"]
    assert ilm["hot"]["actions"]["rollover"]["max_age"] == "7d"
    assert ilm["delete"]["min_age"] == "30d"

    # Composable data-stream template
    tmpl = payloads["dns_template"]
    assert tmpl["index_patterns"] == ["logs-network.dns-*"]
    assert "data_stream" in tmpl
    settings = tmpl["template"]["settings"]
    assert settings["index.lifecycle.name"] == "jarvis-dns-30d-policy"
    assert settings["index.number_of_shards"] == 1
    assert settings["index.number_of_replicas"] == 0

    props = tmpl["template"]["mappings"]["properties"]
    assert props["source"]["properties"]["ip"]["type"] == "ip"
    assert props["dns"]["properties"]["resolved_ip"]["type"] == "ip"
    assert props["dns"]["properties"]["question"]["properties"]["name"]["type"] == "keyword"
    assert props["adguard"]["properties"]["is_filtered"]["type"] == "boolean"

    # Export NDJSON and validate saved object references
    out_file = dns_setup.export_ndjson(tmp_path / "central-dns-adguard.ndjson")
    lines = [json.loads(line) for line in out_file.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(lines) == 2
    by_id = {obj["id"]: obj for obj in lines}
    assert "data-view-jarvis-dns" in by_id
    assert "search-central-dns-queries" in by_id
    for ref in by_id["search-central-dns-queries"]["references"]:
        assert ref["id"] in by_id


def test_dns_lxc_installer_script_sanity():
    raw_bytes = (ROOT_DIR / "deploy-agents" / "install-jarvis-dns-lxc.sh").read_bytes()
    # Must be pure LF so Linux bash executes without CRLF errors
    assert b"\r\n" not in raw_bytes, "install-jarvis-dns-lxc.sh must use Unix LF line endings"

    text = raw_bytes.decode("utf-8")
    assert "DNSStubListener=no" in text
    assert "file_enabled: true" in text
    assert "size_memory: 100" in text
    assert "0.0.10.in-addr.arpa" in text
    assert "20.0.10.in-addr.arpa" in text
    assert 'BEAT_VERSION="8.17.0"' in text
    assert 'tags: ["adguard_dns", "network", "dns"]' in text
    assert "output.logstash:" in text


@pytest.mark.asyncio
async def test_beacon_hunter_consumes_central_dns_ecs_documents():
    """Verify logs-network.dns-* ECS docs (IoT VLAN client) trigger hunt_dns_tunneling cleanly."""
    import hashlib
    import base64

    # Simulate 60 high-entropy base64url subdomain tunneling queries from an IoT VLAN device (10.0.20.51)
    dns_hits = []
    for i in range(60):
        digest = hashlib.sha256(f"jarvis-exfil-chunk-{i}".encode()).digest()
        label = base64.urlsafe_b64encode(digest).decode().rstrip("=")
        hour = 18 + (i // 60)
        minute = i % 60
        dns_hits.append(
            {
                "_source": {
                    "@timestamp": f"2026-12-28T{hour:02d}:{minute:02d}:00.000Z",
                    "source": {"ip": "10.0.20.51"},
                    "dns": {
                        "question": {
                            "name": f"{label}.exfil-c2.eviltest.xyz",
                            "type": "TXT",
                        },
                        "resolved_ip": ["198.51.100.99"],
                    },
                }
            }
        )

    mock_client = MagicMock()

    async def fake_search(index: str, **kwargs):
        if index == "logs-network.dns-*":
            return {"hits": {"hits": dns_hits}}
        return {"hits": {"hits": []}}

    mock_client.search = AsyncMock(side_effect=fake_search)
    mock_es_manager = MagicMock()
    mock_es_manager.get_client.return_value = mock_client

    hunter = BeaconHunter(es_manager=mock_es_manager)
    # Bypass flow cross-check ES calls by mocking _collect_flow_and_endpoint_events -> empty (no direct connection!)
    hunter._collect_flow_and_endpoint_events = AsyncMock(return_value=({}, {}))

    result = await hunter.hunt_dns_tunneling(hours_back=24, min_queries=15)

    assert result["status"] == "completed"
    assert result["telemetry_events_scanned"]["central_dns"] == 60
    assert len(result["findings"]) == 1

    finding = result["findings"][0]
    assert finding["source_entity"] == "10.0.20.51"
    assert finding["registered_domain"] == "eviltest.xyz"
    assert finding["severity"] in ("HIGH", "CRITICAL")
    assert finding["tunneling"]["score"] >= 0.70
    assert finding["tunneling"]["no_direct_connection"] is True
