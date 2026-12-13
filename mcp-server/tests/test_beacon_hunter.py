"""Unit & Synthetic Signal Benchmark Tests for Jarvis Beacon Hunter.

Verifies mathematical precision/recall across:
  1. Strict 60s C2 beacon (Bowley Skewness + MADM + Data Size + Histogram)
  2. Jittered C2 beacon (60s +/- 30% uniform random jitter recovered by FFT + CV)
  3. Slow 15-minute beacon over 24 hours
  4. Exfiltration byte asymmetry & rolling baseline volume surge
  5. Bursty human HTTPS web browsing rejection (low false positives)
  6. Scoped allowlist enforcement (OneDrive.exe suppressed, powershell.exe NOT suppressed)
  7. First-Seen novelty boost vs. high LAN prevalence dampening
  8. Long connections & strobes detection
  9. DNS tunneling (high-entropy Base32 subdomains + no-direct-connection modifier)
 10. End-to-end BeaconHunter mocked Elastic/Ollama + JarvisPulseDaemon + FastMCP tools
"""

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import random
from unittest.mock import AsyncMock, MagicMock

import pytest

from src.beacon_hunter import (
    BeaconAllowlistManager,
    BeaconHunter,
    compute_bowley_madm,
    compute_fft_jitter_score,
    compute_shannon_entropy,
    extract_registered_domain,
    score_beacon_series,
    score_dns_tunneling_group,
)
from src.jarvis_pulse import JarvisPulseDaemon


def test_strict_60s_beacon_scores_critical():
    rng = random.Random(101)
    t0 = 1_765_000_000.0
    ts = [t0 + i * 60.0 for i in range(720)]  # 12 hours every 60s
    b_out = [256 + rng.randint(-4, 4) for _ in ts]
    b_in = [128 + rng.randint(-4, 4) for _ in ts]

    res = score_beacon_series(
        ts,
        bytes_out=b_out,
        bytes_in=b_in,
        window_hours=24.0,
        first_seen_hours_ago=2.0,
        host_prevalence=1,
    )
    assert res["final_score"] >= 0.85
    assert res["severity"] == "CRITICAL"
    assert res["has_byte_telemetry"] is True
    assert res["subscores"]["interval_bowley_madm"]["score"] >= 0.95
    assert res["subscores"]["jitter_fft_cv"]["fft_snr"] >= 10.0


def test_jittered_30pct_beacon_detected_by_fft_and_cv():
    rng = random.Random(202)
    t0 = 1_765_000_000.0
    ts = [t0]
    for _ in range(719):
        # Cobalt Strike / Sliver style 60s sleep with +/- 30% uniform jitter
        ts.append(ts[-1] + 60.0 * rng.uniform(0.70, 1.30))
    b_out = [320 + rng.randint(-25, 25) for _ in ts]
    b_in = [180 + rng.randint(-20, 20) for _ in ts]

    res = score_beacon_series(
        ts,
        bytes_out=b_out,
        bytes_in=b_in,
        window_hours=24.0,
        first_seen_hours_ago=6.0,
        host_prevalence=1,
    )
    assert res["final_score"] >= 0.72
    assert res["severity"] in {"HIGH", "CRITICAL"}
    assert res["pattern"] == "jittered_beacon"
    assert res["subscores"]["jitter_fft_cv"]["cv"] < 0.25
    assert res["subscores"]["jitter_fft_cv"]["score"] >= 0.55


def test_slow_15min_beacon_over_24h_scores_high():
    t0 = 1_765_000_000.0
    # 96 check-ins spaced 15 minutes apart (900s) over 24h without byte telemetry (Sysmon-only mode)
    ts = [t0 + i * 900.0 for i in range(96)]

    res = score_beacon_series(
        ts,
        bytes_out=None,
        bytes_in=None,
        window_hours=24.0,
        first_seen_hours_ago=12.0,
        host_prevalence=1,
    )
    assert res["has_byte_telemetry"] is False
    assert res["final_score"] >= 0.80
    assert res["severity"] in {"HIGH", "CRITICAL"}


def test_bursty_human_web_browsing_rejected():
    rng = random.Random(303)
    t0 = 1_765_000_000.0
    # Irregular bursts separated by long idle gaps + wildly varying payload sizes
    ts = []
    for burst_hr in (0.0, 4.7, 11.2):
        base = t0 + burst_hr * 3600.0
        for _ in range(30):
            ts.append(base + rng.expovariate(1.0 / 15.0))
    b_out = [rng.randint(150, 25000) for _ in ts]
    b_in = [rng.randint(4000, 600000) for _ in ts]

    res = score_beacon_series(
        ts,
        bytes_out=b_out,
        bytes_in=b_in,
        window_hours=24.0,
        first_seen_hours_ago=400.0,
        host_prevalence=4,
    )
    assert res["final_score"] < 0.45
    assert res["severity"] in {"INFO", "LOW"}


def test_short_interactive_ide_session_does_not_false_positive_on_fft_envelope():
    """Regression test: 1-hour interactive IDE/API traffic with irregular intervals must stay LOW/INFO."""
    t0 = 1_765_000_000.0
    # Mirrors real interactive IDE session (15 irregular bursts over ~1 hour, high rel_madm & CV > 1.2)
    offsets = [0, 3, 7, 19, 420, 424, 429, 1080, 1085, 1690, 1694, 2410, 2415, 3100, 3650]
    ts = [t0 + o for o in offsets]
    res = score_beacon_series(
        ts,
        bytes_out=None,
        bytes_in=None,
        window_hours=24.0,
        first_seen_hours_ago=0.0,
        host_prevalence=1,
    )
    assert res["final_score"] < 0.45
    assert res["severity"] in {"INFO", "LOW"}


def test_exfiltration_asymmetry_and_volume_surge_escalate():
    t0 = 1_765_000_000.0
    ts = [t0 + i * 120.0 for i in range(180)]  # 6 hours every 2m
    # Heavy outbound upload (50 KB per check-in = 9 MB total) vs tiny ACK inbound
    b_out = [50_000 for _ in ts]
    b_in = [500 for _ in ts]

    res = score_beacon_series(
        ts,
        bytes_out=b_out,
        bytes_in=b_in,
        window_hours=24.0,
        baseline_bytes_out=200_000.0,  # 45x surge over baseline
        first_seen_hours_ago=500.0,    # Even on an older destination, surge escalates!
        host_prevalence=1,
    )
    assert res["potential_exfiltration"] is True
    assert res["exfil_ratio"] >= 0.95
    assert res["volume_surge_ratio"] >= 10.0
    assert res["severity"] == "CRITICAL"


def test_first_seen_novelty_vs_prevalence_modifiers():
    t0 = 1_765_000_000.0
    ts = [t0 + i * 300.0 for i in range(120)]

    novel_single = score_beacon_series(ts, first_seen_hours_ago=4.0, host_prevalence=1)
    established_common = score_beacon_series(ts, first_seen_hours_ago=720.0, host_prevalence=6)
    assert novel_single["final_score"] > established_common["final_score"] + 0.20


def test_scoped_allowlist_blocks_abuse_by_unexpected_process(tmp_path):
    allow_file = tmp_path / "allowlist.json"
    mgr = BeaconAllowlistManager(path=allow_file)
    mgr.add_scoped_rule(
        destination_patterns=["*.live.com"],
        process_patterns=["OneDrive.exe"],
        host_patterns=["*"],
        reason="Expected OneDrive sync",
        rule_id="test-onedrive",
    )

    # Expected OneDrive.exe -> suppressed
    assert mgr.match(
        source_ip="10.0.0.15",
        process_name="OneDrive.exe",
        destination_domain="sync.live.com",
    ) is not None

    # Malicious powershell.exe abusing the exact same domain -> NOT suppressed!
    assert mgr.match(
        source_ip="10.0.0.15",
        process_name="powershell.exe",
        destination_domain="sync.live.com",
    ) is None

    # Unattributed NetFlow (empty process_name) -> NOT suppressed by process-scoped rule!
    assert mgr.match(
        source_ip="10.0.0.20",
        process_name="",
        destination_domain="sync.live.com",
    ) is None

    # NTP UDP/123 ignored port -> suppressed
    assert mgr.match(
        source_ip="10.0.0.20",
        destination_ip="162.159.200.1",
        destination_port=123,
        transport="udp",
    ) is not None

    assert mgr.remove_scoped_rule("test-onedrive") is True
    assert mgr.remove_scoped_rule("nonexistent") is False


def test_dns_tunneling_detection_vs_benign_dns():
    rng = random.Random(404)
    b32 = "abcdefghijklmnopqrstuvwxyz234567"
    tunnel_queries = [
        {
            "query_name": f"{''.join(rng.choice(b32) for _ in range(42))}.c2-exfil.example",
            "query_type": "TXT",
        }
        for _ in range(110)
    ]
    tunnel_res = score_dns_tunneling_group(tunnel_queries, has_direct_connection=False)
    assert tunnel_res["score"] >= 0.85
    assert tunnel_res["severity"] == "CRITICAL"
    assert tunnel_res["no_direct_connection"] is True
    assert tunnel_res["p95_entropy"] >= 3.8

    benign_queries = [
        {"query_name": name, "query_type": "A"}
        for name in (["www.example.com", "api.example.com", "cdn.example.com"] * 30)
    ]
    benign_res = score_dns_tunneling_group(benign_queries, has_direct_connection=True)
    assert benign_res["score"] < 0.35
    assert benign_res["severity"] == "INFO"

    sub, reg = extract_registered_domain("a8f9c2d1.sub.evil.co.uk")
    assert sub == "a8f9c2d1.sub"
    assert reg == "evil.co.uk"
    assert compute_shannon_entropy("aaaaaaaa") == 0.0
    assert compute_shannon_entropy("a1b2c3d4e5f6g7h8") >= 3.5


@pytest.mark.asyncio
async def test_beacon_hunter_end_to_end_netflow_sysmon_and_long_conns(tmp_path):
    now = datetime.now(timezone.utc)
    start = now - timedelta(hours=10)

    # Synthetic NetFlow hits:
    # 1) Unmanaged IoT device (10.0.0.55) beaconing every 60s to 198.51.100.77:443
    # 2) Persistent 3-hour reverse shell from 10.0.0.15 to 203.0.113.99:4444
    # 3) Benign NTP from 10.0.0.55 to 162.159.200.1:123 (must be allowlist-suppressed)
    netflow_hits = []
    for i in range(120):
        ts = (start + timedelta(seconds=i * 60)).isoformat()
        netflow_hits.append({
            "_source": {
                "@timestamp": ts,
                "source": {"ip": "10.0.0.55", "mac": "aa:bb:cc:dd:ee:ff", "bytes": 240},
                "destination": {"ip": "198.51.100.77", "port": 443, "bytes": 120},
                "network": {"transport": "tcp"},
                "event": {"duration": 500_000_000},
            }
        })
        netflow_hits.append({
            "_source": {
                "@timestamp": ts,
                "source": {"ip": "10.0.0.55", "bytes": 48},
                "destination": {"ip": "162.159.200.1", "port": 123, "bytes": 48},
                "network": {"transport": "udp"},
                "event": {"duration": 10_000_000},
            }
        })

    # Long connection (3 hours = 10,800s)
    netflow_hits.append({
        "_source": {
            "@timestamp": (now - timedelta(hours=1)).isoformat(),
            "source": {"ip": "10.0.0.15", "bytes": 15000},
            "destination": {"ip": "203.0.113.99", "port": 4444, "bytes": 40000},
            "network": {"transport": "tcp"},
            "event": {"duration": 10_800 * 1_000_000_000},
        }
    })

    # Mock Elastic client returning index-appropriate payloads
    mock_client = AsyncMock()

    async def fake_search(index="", **kwargs):
        if "netflow" in index:
            return {"hits": {"hits": netflow_hits}}
        if "threat_intel.indicators" in index:
            return {"hits": {"hits": []}}
        if "beacon_baselines" in index:
            return {"hits": {"hits": []}}
        return {"hits": {"hits": []}}

    mock_client.search = AsyncMock(side_effect=fake_search)
    mock_client.index = AsyncMock(return_value={"result": "created"})

    mock_es = MagicMock()
    mock_es.get_client.return_value = mock_client

    mock_ai = AsyncMock()
    mock_ai.execute_and_audit = AsyncMock(
        return_value={"completion": "Investigate unmanaged IoT host 10.0.0.55 beaconing to 198.51.100.77."}
    )

    hunter = BeaconHunter(
        es_manager=mock_es,
        ai_harness=mock_ai,
        allowlist_path=tmp_path / "beacon_allowlist.json",
    )

    res = await hunter.hunt_beacons(hours_back=24, generate_ai_triage=True, persist_results=True)
    assert res["status"] == "completed"
    assert res["suppressed_by_allowlist"] == 1  # NTP udp/123 suppressed
    assert res["high_or_critical_count"] >= 1
    assert res["findings"][0]["source_ip"] == "10.0.0.55"
    assert res["findings"][0]["source_mac"] == "aa:bb:cc:dd:ee:ff"
    assert res["findings"][0]["destination_ip"] == "198.51.100.77"
    assert "10.0.0.55" in (res["ai_triage_summary"] or "")
    # Verify baseline writes use op_type="create" (Elasticsearch Data Stream safe)
    bl_calls = [c for c in mock_client.index.call_args_list if c.kwargs.get("index") == "logs-analytics.beacon_baselines-default"]
    assert len(bl_calls) >= 1
    assert all(c.kwargs.get("op_type") == "create" for c in bl_calls)

    long_res = await hunter.hunt_long_connections(hours_back=24)
    assert long_res["long_connections_count"] == 1
    assert long_res["long_connections"][0]["destination_ip"] == "203.0.113.99"
    assert long_res["long_connections"][0]["max_single_duration_sec"] == 10800.0


@pytest.mark.asyncio
async def test_jarvis_pulse_executes_hourly_beacon_tier():
    mock_state = MagicMock()
    mock_state.es = MagicMock()
    mock_state.proxmox = MagicMock()
    mock_state.ollama = MagicMock()
    mock_state.ai_harness = MagicMock()
    mock_state.soar = MagicMock()
    mock_state.rule_curator = MagicMock()
    mock_state.asset_inventory = MagicMock()
    mock_state.vuln_scanner = MagicMock()
    mock_state.identity_monitor = MagicMock()
    mock_state.get_full_workspace_state = AsyncMock(
        return_value={"active_mode": "morning", "raindrop": {"overall_score_pct": 100.0, "auto_heal_executed_count": 0}}
    )

    mock_beacon = AsyncMock()
    mock_beacon.hunt_beacons = AsyncMock(return_value={"high_or_critical_count": 2})
    mock_beacon.hunt_dns_tunneling = AsyncMock(return_value={"findings": [{"severity": "HIGH"}]})

    daemon = JarvisPulseDaemon(
        state_manager=mock_state,
        threat_feeds=MagicMock(),
        beacon_hunter=mock_beacon,
        beacon_interval_sec=3600,
    )
    report = await daemon.run_single_cycle(run_soar_if_due=False, run_beacon_if_due=True)
    assert "tier2b_beacon_and_dns_hunt" in report["tiers_executed"]
    assert report["beacon_high_crit_count"] == 2
    assert report["dns_tunnel_domains_flagged"] == 1


def test_kibana_beacon_netflow_dashboard_ndjson_valid():
    ndjson_path = (
        Path(__file__).resolve().parent.parent.parent
        / "docker"
        / "core-siem"
        / "dashboards"
        / "beacon-hunter-netflow.ndjson"
    )
    assert ndjson_path.exists()
    objs = [json.loads(line) for line in ndjson_path.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(objs) == 6
    summary = objs[-1]
    assert summary["missingRefCount"] == 0
    assert summary["exportedCount"] == 5

    ids = {o.get("id") for o in objs if o.get("id")}
    assert "data-view-jarvis-netflow" in ids
    assert "data-view-jarvis-beacons" in ids
    assert "jarvis-beacon-hunter-netflow" in ids


def test_dynamic_pane_ui_includes_beacon_watch_controls():
    pane_html = (Path(__file__).resolve().parent.parent / "src" / "ui" / "pane.html").read_text(encoding="utf-8")
    assert "beacon_leads" in pane_html
    assert "hunt_beacons" in pane_html
    assert "allowlistBeaconLead" in pane_html
    assert "manage_beacon_allowlist" in pane_html

