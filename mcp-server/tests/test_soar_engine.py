"""Unit tests for the Jarvis Hybrid Deterministic + Agentic FastMCP SOAR Engine."""

from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch
import pytest

from src.soar_engine import SOAREngine, UniFiFirewallClient


def test_zero_lockout_ip_guardrails(tmp_path: Path):
    """Verify internal LAN hosts, loopback, and public DNS resolvers can never be WAN-blocked."""
    engine = SOAREngine(edl_path=tmp_path / "edl.txt")

    # 1. Internal RFC 1918 & Known Homelab Assets
    for protected_ip in ("10.0.0.1", "10.0.0.15", "10.0.0.10", "10.0.0.20", "10.0.0.15", "127.0.0.1"):
        ok, msg = engine.validate_ip_for_blocking(protected_ip)
        assert ok is False
        assert "GUARDRAIL BLOCKED" in msg

    # 2. Public Root DNS Resolvers
    for dns_ip in ("1.1.1.1", "8.8.8.8", "9.9.9.9"):
        ok, msg = engine.validate_ip_for_blocking(dns_ip)
        assert ok is False
        assert "NEVER_BLOCK_ALLOWLIST" in msg

    # 3. Valid external attacker IP
    ok, msg = engine.validate_ip_for_blocking("198.51.100.42")
    assert ok is True


def test_zero_lockout_proxmox_vm_guardrails(tmp_path: Path):
    """Verify critical SIEM infrastructure VM 100 cannot have its virtual NIC isolated."""
    engine = SOAREngine(edl_path=tmp_path / "edl.txt")

    ok_iso_100, msg_100 = engine.validate_vm_for_action(100, "isolate_vm_nic")
    assert ok_iso_100 is False
    assert "GUARDRAIL BLOCKED" in msg_100

    # Non-protected VM (e.g. VM 105) is eligible for two-phase NIC isolation proposal
    ok_iso_105, _ = engine.validate_vm_for_action(105, "isolate_vm_nic")
    assert ok_iso_105 is True


@pytest.mark.asyncio
async def test_soar_wan_ip_block_and_unblock(tmp_path: Path):
    """Verify Playbook 1: UniFi WAN IP blocking, EDL file sync, guardrail rejection, and unblocking."""
    mock_es = MagicMock()
    mock_client = AsyncMock()
    mock_client.index.return_value = {"_id": "soar-doc-1", "result": "created"}
    mock_es.get_client.return_value = mock_client

    edl_file = tmp_path / "jarvis_soar_blocklist.txt"
    engine = SOAREngine(es_manager=mock_es, edl_path=edl_file)

    # 1. Guardrail rejection on internal IP
    rejected = await engine.block_wan_ip("10.0.0.15", reason="Test internal IP")
    assert rejected["status"] == "blocked_by_guardrail"
    assert not edl_file.exists()

    # 2. Active block on external IP
    blocked = await engine.block_wan_ip(
        ip="198.51.100.55",
        reason="QakBot C2 beacon",
        severity="CRITICAL",
        risk_score=95,
        ttl_hours=24,
    )
    assert blocked["status"] == "executed"
    assert blocked["target_ip"] == "198.51.100.55"
    assert blocked["active_edl_count"] == 1
    assert "198.51.100.55" in edl_file.read_text(encoding="utf-8")

    # 3. Unblock / rollback removes IP from EDL
    unblocked = await engine.unblock_wan_ip("198.51.100.55", reason="False positive")
    assert unblocked["status"] == "rolled_back"
    assert unblocked["active_edl_count"] == 0
    assert "198.51.100.55" not in edl_file.read_text(encoding="utf-8")


@pytest.mark.asyncio
async def test_proxmox_forensic_snapshot_and_two_phase_nic_isolation(tmp_path: Path):
    """Verify Playbook 2: Forensic ZFS snapshot and two-phase Proxmox virtual NIC isolation + rollback."""
    mock_es = MagicMock()
    mock_client = AsyncMock()
    mock_client.index.return_value = {"_id": "soar-doc-2", "result": "created"}
    mock_es.get_client.return_value = mock_client

    mock_pve = AsyncMock()
    mock_pve.resolve_vm_node.return_value = "pve"
    mock_pve.create_vm_snapshot.return_value = "UPID:pve:00001234:snapshot"
    mock_pve.get_vm_config.return_value = {"net0": "virtio=AA:BB:CC:DD:EE:FF,bridge=vmbr0"}
    mock_pve.set_vm_nic_link_state.side_effect = [
        {
            "vmid": 102,
            "node": "pve",
            "interface": "net0",
            "previous_spec": "virtio=AA:BB:CC:DD:EE:FF,bridge=vmbr0",
            "new_spec": "virtio=AA:BB:CC:DD:EE:FF,bridge=vmbr0,link_down=1",
            "link_down": True,
        },
        {
            "vmid": 102,
            "node": "pve",
            "interface": "net0",
            "previous_spec": "virtio=AA:BB:CC:DD:EE:FF,bridge=vmbr0,link_down=1",
            "new_spec": "virtio=AA:BB:CC:DD:EE:FF,bridge=vmbr0",
            "link_down": False,
        },
    ]

    engine = SOAREngine(es_manager=mock_es, proxmox_manager=mock_pve, edl_path=tmp_path / "edl.txt")

    # 1. Protected VM 100 must be rejected by guardrail
    rejected_vm = await engine.propose_vm_network_isolation(vmid=100, reason="Test protected SIEM VM")
    assert rejected_vm["status"] == "blocked_by_guardrail"

    # 2. Propose NIC isolation on VM 102 (stages pending_approval + takes forensic snapshot)
    proposal = await engine.propose_vm_network_isolation(
        vmid=102,
        reason="Active ransomware encryption detected",
        take_forensic_snapshot=True,
    )
    assert proposal["status"] == "pending_approval"
    assert proposal["forensic_snapshot"]["status"] == "executed"
    action_id = proposal["action_id"]

    # 3. Approve the pending action -> executes set_vm_nic_link_state(link_down=True)
    mock_client.search.return_value = {
        "hits": {
            "hits": [
                {
                    "_id": "soar-doc-2",
                    "_source": {
                        "soar": {
                            "action_id": action_id,
                            "playbook": "proxmox_vm_nic_isolation",
                            "target_vmid": 102,
                            "target_node": "pve",
                            "net_interface": "net0",
                            "status": "pending_approval",
                            "severity": "CRITICAL",
                        }
                    },
                }
            ]
        }
    }
    approved = await engine.approve_soar_action(action_id=action_id, approver="SecOps Admin")
    assert approved["status"] == "executed"
    assert approved["execution_details"]["link_down"] is True

    # 4. Rollback the action -> executes set_vm_nic_link_state(link_down=False)
    mock_client.search.return_value["hits"]["hits"][0]["_source"]["soar"]["status"] = "executed"
    rolled_back = await engine.rollback_soar_action(action_id=action_id, operator="SecOps Admin")
    assert rolled_back["status"] == "rolled_back"
    assert rolled_back["rollback_details"]["link_down"] is False


@pytest.mark.asyncio
async def test_autonomous_wan_soar_sweep(tmp_path: Path):
    """Verify Tier-1 autonomous WAN SOAR sweep auto-blocks high-scoring attackers."""
    mock_es = MagicMock()
    mock_client = AsyncMock()
    mock_client.search.return_value = {
        "aggregations": {
            "top_ips": {
                "buckets": [
                    {"key": "198.51.100.99", "doc_count": 1500},
                    {"key": "10.0.0.15", "doc_count": 500},  # Internal LAN ignored
                ]
            }
        }
    }
    mock_client.index.return_value = {"_id": "soar-sweep-1", "result": "created"}
    mock_es.get_client.return_value = mock_client

    mock_ti = MagicMock()
    mock_ti.is_internal_lan_ip.side_effect = lambda ip: ip.startswith(("192.168.", "10.0."))
    mock_ti.evaluate_indicator = AsyncMock(
        return_value={
            "indicator": "198.51.100.99",
            "verdict": {
                "combined_score": 85,
                "severity": "Critical",
                "profile": "Horizontal Port Scanner / Recon Bot",
            },
            "local_heuristics": {
                "telemetry": {
                    "firewall_drops": 1500,
                    "ports": [22, 23, 445, 3389],
                    "country": "Netherlands",
                    "as_org": "Test Hosting ASN",
                }
            },
        }
    )

    engine = SOAREngine(
        es_manager=mock_es,
        threat_intel=mock_ti,
        edl_path=tmp_path / "edl.txt",
    )
    res = await engine.run_autonomous_wan_soar_sweep(
        hours_back=24,
        top_n=3,
        min_auto_block_score=75,
        generate_ai_summary=False,
    )
    assert res["status"] == "success"
    assert res["evaluated_count"] == 1
    assert res["auto_blocked_count"] == 1
    assert res["auto_blocked"][0]["target_ip"] == "198.51.100.99"


@pytest.mark.asyncio
async def test_autonomous_wan_soar_sweep_skips_already_active_blocks(tmp_path: Path):
    """Verify Tier-1 SOAR sweep skips IPs that already have an active, unexpired block in the ledger."""
    from datetime import datetime, timedelta, timezone

    future_exp = (datetime.now(timezone.utc) + timedelta(hours=12)).isoformat()

    mock_es = MagicMock()
    mock_client = AsyncMock()
    mock_client.search.return_value = {
        "aggregations": {
            "top_ips": {
                "buckets": [
                    {"key": "198.51.100.50", "doc_count": 200},
                    {"key": "198.51.100.60", "doc_count": 300},
                ]
            }
        }
    }
    mock_client.index.return_value = {"_id": "soar-sweep-2", "result": "created"}
    mock_es.get_client.return_value = mock_client

    mock_ti = MagicMock()
    mock_ti.is_internal_lan_ip.return_value = False
    mock_ti.evaluate_indicator = AsyncMock(
        side_effect=lambda ip, hours_back=720: {
            "indicator": ip,
            "verdict": {"combined_score": 90, "severity": "Critical", "profile": "Botnet C2"},
            "local_heuristics": {"telemetry": {"firewall_drops": 200, "ports": [443]}},
        }
    )

    engine = SOAREngine(es_manager=mock_es, threat_intel=mock_ti, edl_path=tmp_path / "edl.txt")
    with patch.object(
        engine,
        "list_soar_actions",
        new=AsyncMock(
            return_value={
                "status": "success",
                "actions": [
                    {
                        "action_id": "soar-unifi-blk-existing",
                        "playbook": "unifi_wan_ip_block",
                        "status": "executed",
                        "target": "198.51.100.50",
                        "expires_at": future_exp,
                    }
                ],
            }
        ),
    ):
        res = await engine.run_autonomous_wan_soar_sweep(
            hours_back=24,
            top_n=5,
            min_auto_block_score=75,
            generate_ai_summary=False,
        )

    assert res["auto_blocked_count"] == 1
    assert res["auto_blocked"][0]["target_ip"] == "198.51.100.60"
    assert res["already_blocked_skipped_count"] == 1
    assert res["already_blocked_skipped"][0]["ip"] == "198.51.100.50"
    assert res["already_blocked_skipped"][0]["existing_action_id"] == "soar-unifi-blk-existing"
