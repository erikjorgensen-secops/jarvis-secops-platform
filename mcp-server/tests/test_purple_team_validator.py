"""Unit tests for the Jarvis Purple-Team Raw ECS Detection Validator."""

from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock
import pytest

from src.purple_team_validator import (
    DEFAULT_DEPLOYED_RULES_DIR,
    PurpleTeamDetectionValidator,
    _build_scenario_events,
    kql_to_lucene_query_string,
    render_markdown_scorecard,
)


def test_every_deployed_rule_has_valid_tp_and_tn_scenarios():
    """Verify all 26 deployed Kibana detection rules have paired TP + TN synthetic ECS scenarios."""
    validator = PurpleTeamDetectionValidator(es_manager=MagicMock(), rules_dir=DEFAULT_DEPLOYED_RULES_DIR)
    rules = validator.load_deployed_rules()
    assert len(rules) >= 26

    now_utc = datetime(2026, 12, 28, 12, 0, 0, tzinfo=timezone.utc)
    for rule_file, _ in rules:
        tp_docs, tn_docs, reqs = _build_scenario_events(
            rule_file=rule_file,
            run_id="testrun1",
            now_utc=now_utc,
            active_cti_ip="198.51.100.250",
        )
        assert len(tp_docs) >= 1, f"{rule_file} missing TP docs"
        assert len(tn_docs) >= 1, f"{rule_file} missing TN docs"
        assert reqs.get("required_event_codes"), f"{rule_file} missing required_event_codes"
        assert reqs.get("required_fields"), f"{rule_file} missing required_fields"
        for d in tp_docs:
            assert d["host"]["name"] == "purple-team-sim"
            assert d["purple_team"]["bucket"] == f"{rule_file}:tp"
        for d in tn_docs:
            assert d["host"]["name"] == "purple-team-sim"
            assert d["purple_team"]["bucket"] == f"{rule_file}:tn"


def test_kql_to_lucene_preserves_quoted_strings():
    """Verify boolean keywords outside quotes are uppercased while quoted phrases stay intact."""
    kql = 'event.category:process and host.os.type:windows and powershell.file.script_block_text:("copy and paste" or "not this") and not user.id:"S-1-5-18"'
    lucene = kql_to_lucene_query_string(kql)
    assert "AND" in lucene and "OR" in lucene and "NOT" in lucene
    assert '"copy and paste"' in lucene
    assert '"not this"' in lucene


@pytest.mark.asyncio
async def test_validator_classifies_verdicts_and_guarantees_teardown(tmp_path: Path):
    """Verify PASS, TELEMETRY_BLIND_SPOT, FAIL, FP_RISK classification and guaranteed index teardown."""
    # Stage 4 real rules from deployed/ into tmp_path
    selected = [
        "execution_via_hidden_shell_conhost.json",          # EQL -> PASS (EID 1 present)
        "credential_access_credential_dumping_msbuild.json", # EQL sequence -> TELEMETRY_BLIND_SPOT (EID 7 missing)
        "collection_posh_audio_capture.json",                # KQL -> FP_RISK (simulate TN also hitting)
        "command_and_control_rdp_tunnel_plink.json",         # EQL -> FAIL (simulate TP miss)
    ]
    for name in selected:
        src_file = DEFAULT_DEPLOYED_RULES_DIR / name
        (tmp_path / name).write_text(src_file.read_text(encoding="utf-8"), encoding="utf-8")

    mock_es = MagicMock()
    mock_client = AsyncMock()
    mock_client.options = MagicMock(return_value=mock_client)
    mock_client.indices = AsyncMock()
    mock_client.eql = AsyncMock()

    # Live telemetry has EID 1 and 4104, but NOT EID 7 (ImageLoad)
    async def _mock_search(index="", **kwargs):
        if index == "winlogbeat-*":
            return {
                "aggregations": {
                    "codes": {"buckets": [{"key": "1", "doc_count": 500}, {"key": "4104", "doc_count": 20}]}
                }
            }
        if index == "logs-threat_intel.indicators-*":
            return {"hits": {"hits": []}}
        # KQL query check for collection_posh_audio_capture -> simulate both TP & TN matching (FP_RISK)
        return {"hits": {"total": {"value": 1}, "hits": [{"_source": {}}]}}

    async def _mock_eql_search(index="", query="", filter=None):
        bucket = (filter or {}).get("term", {}).get("purple_team.bucket", "")
        if bucket == "command_and_control_rdp_tunnel_plink.json:tp":
            return {"hits": {"events": [], "sequences": []}}  # simulate FAIL
        if bucket.endswith(":tp"):
            return {"hits": {"events": [{"_id": "1"}], "sequences": []}}
        return {"hits": {"events": [], "sequences": []}}

    mock_client.search.side_effect = _mock_search
    mock_client.eql.search.side_effect = _mock_eql_search
    mock_client.field_caps.return_value = {
        "fields": {
            "process.name": {"keyword": {}},
            "process.parent.name": {"keyword": {}},
            "process.args": {"keyword": {}},
            "process.entity_id": {"keyword": {}},
            "powershell.file.script_block_text": {"text": {}},
            # dll.name intentionally absent -> TELEMETRY_BLIND_SPOT for MSBuild sequence
        }
    }
    mock_es.get_client.return_value = mock_client

    validator = PurpleTeamDetectionValidator(es_manager=mock_es, rules_dir=tmp_path)
    report = await validator.run_validation(days_back=7, use_kibana_preview=False, cleanup=True)

    assert report["total_rules_tested"] == 4
    assert report["teardown_completed"] is True
    assert mock_client.indices.create.await_count == 2
    assert mock_client.indices.delete.await_count >= 2

    by_file = {r["rule_file"]: r["verdict"] for r in report["results"]}
    assert by_file["execution_via_hidden_shell_conhost.json"] == "PASS"
    assert by_file["credential_access_credential_dumping_msbuild.json"] == "TELEMETRY_BLIND_SPOT"
    assert by_file["collection_posh_audio_capture.json"] == "FP_RISK"
    assert by_file["command_and_control_rdp_tunnel_plink.json"] == "FAIL"

    md = render_markdown_scorecard(report)
    assert "Purple-Team MITRE ATT&CK Detection Coverage Scorecard" in md
    assert "✅ PASS" in md
    assert "⚠️ BLIND SPOT" in md
    assert "🟠 FP RISK" in md
    assert "❌ FAIL" in md
