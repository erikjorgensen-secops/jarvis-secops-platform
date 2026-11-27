#!/usr/bin/env python3
"""Purple-Team / Atomic Red Team Verification Runner for Jarvis SecOps.

Safely emulates endpoint detection signals (e.g. T1003.001 Credential Access via
Invoke-NinjaCopy/Mimikatz or T1059.001 Hidden Conhost Execution) to verify:
1. Signal ingestion into Elasticsearch (`logs-soar.detections-default`).
2. Pinned Telemetry HUD `P0/P1` alert counter increment.
3. Automatic Dynamic Pane morphing to Lens 2 (Tactical Incident Workbench).
4. Clean teardown (`--cleanup`) after verification.
"""

import argparse
import asyncio
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "mcp-server"))

from src.workspace_state import JarvisWorkspaceStateManager


async def run_drill(technique: str, cleanup: bool) -> None:
    mgr = JarvisWorkspaceStateManager()
    res = await mgr.run_purple_team_atomic_drill(
        technique_id=technique,
        cleanup_previous=cleanup,
    )
    print(f"[*] Drill Action Result: {res}")
    state = await mgr.get_full_workspace_state(auto_heal=False)
    print(f"[*] Active Pane Mode: {state['active_mode']} ({state['mode_reason']})")
    print(f"[*] HUD P0/P1 Alert Count: {state['hud']['p0_p1_count']}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Jarvis Purple-Team / Atomic Red Team Verification Runner")
    parser.add_argument("--technique", default="T1003.001", help="MITRE technique ID (T1003.001 or T1059.001)")
    parser.add_argument("--cleanup", action="store_true", help="Clean up synthetic drill alerts and reset HUD")
    args = parser.parse_args()
    asyncio.run(run_drill(args.technique, args.cleanup))


if __name__ == "__main__":
    main()
