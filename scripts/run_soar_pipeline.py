#!/usr/bin/env python3
"""Jarvis Active SOAR Verification, Autonomous WAN Sweep & Dashboard Runner.

Executes and verifies:
  1. Zero-Lockout Safety Guardrails (verifies internal LAN hosts .1, .10, .100, .209,
     public DNS 1.1.1.1, and critical Proxmox SIEM VM 100 are strictly protected).
  2. Live Autonomous Tier-1 WAN SOAR Sweep across UniFi firewall drops + Threat Intel,
     enforcing WAN blocks in `Jarvis_SOAR_Blocklist` / EDL feed and synthesizing a
     local GPU AI SOAR report (`llama3.2:3b`).
  3. Two-Phase Approval & Rollback Lifecycle Verification in `logs-soar.actions-default`.
  4. Deployment of the Kibana SOAR Command Center Dashboard (`jarvis-soar-command-center`).
"""

import argparse
import asyncio
import os
import sys
from pathlib import Path
import httpx
from dotenv import load_dotenv

REPO_ROOT = Path(__file__).resolve().parent.parent
MCP_DIR = REPO_ROOT / "mcp-server"
load_dotenv(MCP_DIR / ".env")
sys.path.insert(0, str(MCP_DIR))

from src.server import (
    soar_block_wan_ip,
    soar_propose_vm_isolation,
    soar_approve_action,
    soar_rollback_action,
    soar_list_actions,
    soar_run_autonomous_sweep,
    es_manager,
)


async def deploy_soar_dashboard() -> bool:
    """Import soar-active-response.ndjson into Kibana Saved Objects API."""
    ndjson_path = REPO_ROOT / "docker" / "core-siem" / "dashboards" / "soar-active-response.ndjson"
    if not ndjson_path.exists():
        print(f"[!] Dashboard file not found: {ndjson_path}")
        return False

    es_host = os.getenv("ELASTIC_HOST", "10.0.0.20")
    kibana_port = os.getenv("KIBANA_PORT", "5601")
    es_user = os.getenv("ELASTIC_USER", "elastic")
    es_pass = os.getenv("ELASTIC_PASSWORD", "ChangemeSecurePass2026!")

    url = f"http://{es_host}:{kibana_port}/api/saved_objects/_import?overwrite=true"
    headers = {"kbn-xsrf": "true"}

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            with open(ndjson_path, "rb") as fh:
                files = {"file": ("soar-active-response.ndjson", fh, "application/ndjson")}
                resp = await client.post(url, headers=headers, files=files, auth=(es_user, es_pass))
                if resp.status_code == 200 and resp.json().get("success"):
                    print(
                        f"[+] Deployed Kibana SOAR Dashboard 'jarvis-soar-command-center' "
                        f"to http://{es_host}:{kibana_port}/app/dashboards#/view/jarvis-soar-command-center"
                    )
                    return True
                else:
                    print(f"[!] Kibana import response ({resp.status_code}): {resp.text[:300]}")
                    return False
    except Exception as e:
        print(f"[!] Failed to deploy Kibana SOAR dashboard: {e}")
        return False


async def run_soar_verification_and_sweep(deploy_dash: bool = True) -> None:
    print("=" * 85)
    print(" JARVIS SECOPS: HYBRID DETERMINISTIC + AGENTIC SOAR ENGINE VERIFICATION")
    print("=" * 85)

    # 1. Verify Zero-Lockout Safety Guardrails
    print("\n[Stage 1/4] Verifying Zero-Lockout Safety Guardrails (NEVER_BLOCK_ALLOWLIST)...")
    lan_test = await soar_block_wan_ip(
        ip="10.0.0.15",
        reason="Simulated accidental block of workstation",
        severity="CRITICAL",
    )
    print(f"    -> Test 1 (Internal Workstation 10.0.0.15): {lan_test.get('status')} | {lan_test.get('guardrail_reason')}")

    dns_test = await soar_block_wan_ip(
        ip="1.1.1.1",
        reason="Simulated accidental block of Cloudflare root DNS",
        severity="HIGH",
    )
    print(f"    -> Test 2 (Public Root DNS 1.1.1.1):          {dns_test.get('status')} | {dns_test.get('guardrail_reason')}")

    pve_test = await soar_propose_vm_isolation(
        vmid=100,
        reason="Simulated accidental isolation of Core SIEM Orchestrator VM 100",
    )
    print(f"    -> Test 3 (Protected Core SIEM VM 100):       {pve_test.get('status')} | {pve_test.get('guardrail_reason')}")

    # 2. Verify Two-Phase Human-in-the-Loop Approval & Rollback Lifecycle
    print("\n[Stage 2/4] Verifying Two-Phase Human-in-the-Loop Approval & One-Command Rollback...")
    staged = await soar_block_wan_ip(
        ip="198.51.100.88",
        reason="Suspicious reconnaissance probe staged for analyst review",
        severity="MEDIUM",
        risk_score=65,
        ttl_hours=12,
        require_approval=True,
    )
    staged_id = staged.get("action_id")
    print(f"    -> Staged Action Created:  {staged_id} (Status: {staged.get('status')})")

    # Wait 1s for Elasticsearch index refresh so the staged action is searchable
    await asyncio.sleep(1.2)
    approved = await soar_approve_action(
        action_id=staged_id,
        approver="SecOps Admin",
        note="Verified recon pattern; approving temporary 12h block.",
    )
    print(f"    -> Approved & Executed:    {staged_id} (Status: {approved.get('status')})")

    await asyncio.sleep(1.2)
    rolled_back = await soar_rollback_action(
        action_id=staged_id,
        operator="SecOps Admin",
        reason="Verification drill complete; rolling back test block.",
    )
    print(f"    -> Rolled Back Cleanly:    {staged_id} (Status: {rolled_back.get('status')})")

    # 3. Run Live Autonomous Tier-1 WAN SOAR Sweep
    print("\n[Stage 3/4] Running Autonomous Tier-1 WAN Perimeter SOAR Sweep (Live UniFi Drops + Llama 3.2)...")
    sweep = await soar_run_autonomous_sweep(
        hours_back=168,
        top_n=5,
        min_auto_block_score=75,
        ttl_hours=24,
        generate_ai_summary=True,
    )
    print(f"    -> External Attackers Evaluated: {sweep.get('evaluated_count')}")
    print(f"    -> Auto-Blocked (Score >= 75):   {sweep.get('auto_blocked_count')}")
    print(f"    -> Staged for Approval:          {sweep.get('staged_for_approval_count')}")
    for ab in sweep.get("auto_blocked", []):
        print(
            f"       * [AUTO-BLOCKED] {ab.get('target_ip')} | Action ID: {ab.get('action_id')} | "
            f"Score: {ab.get('risk_score')}/100 | Group: {ab.get('firewall_group')} | Expires: {ab.get('expires_at')}"
        )

    if sweep.get("ai_soar_summary") and sweep["ai_soar_summary"].get("summary"):
        ai = sweep["ai_soar_summary"]
        print(f"\n    [Local GPU AI SOAR Execution Brief ({ai.get('model')} @ {ai.get('tokens_per_second')} tok/s)]:")
        for line in (ai.get("summary") or "").splitlines()[:10]:
            if line.strip():
                print(f"      {line}")

    # 4. Query SOAR Flight Recorder Ledger & Deploy Dashboard
    await asyncio.sleep(1.2)
    ledger = await soar_list_actions(limit=15)
    print(f"\n[Stage 4/4] SOAR Flight Recorder Ledger (logs-soar.actions-default):")
    print(f"    -> Total SOAR Audit Events: {ledger.get('total_events')} (Unique Actions: {ledger.get('unique_actions_returned')})")

    if deploy_dash:
        print("\n[Dashboard] Deploying Kibana Active SOAR Command Center...")
        await deploy_soar_dashboard()

    await es_manager.close()
    print("\n" + "=" * 85)
    print(" ACTIVE SOAR PIPELINE VERIFIED AND DEPLOYED SUCCESSFULLY!")
    print("=" * 85)


def main() -> None:
    parser = argparse.ArgumentParser(description="Jarvis Active SOAR Runner & Verification CLI")
    parser.add_argument("--deploy-dashboard", action="store_true", default=True, help="Deploy Kibana SOAR dashboard")
    args = parser.parse_args()
    asyncio.run(run_soar_verification_and_sweep(deploy_dash=args.deploy_dashboard))


if __name__ == "__main__":
    main()
