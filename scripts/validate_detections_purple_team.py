#!/usr/bin/env python3
"""Jarvis SecOps — Purple-Team Attack Surface Detection Validation CLI.

Replays realistic raw ECS attack telemetry (True Positives + benign True Negatives)
into ephemeral isolated indices (`winlogbeat-purple-tp-*` / `winlogbeat-purple-tn-*`)
matching `winlogbeat-*` without polluting production logs, validates all 26 deployed
Kibana rules (EQL, KQL query, threshold, new_terms, threat_match), cross-checks live
endpoint Event IDs & `_field_caps` for telemetry blind spots, cleans up ephemeral
indices automatically, and outputs a MITRE ATT&CK Detection Coverage Scorecard.

Usage:
    # Run against live Elastic SIEM using elastic superuser password (keeps MCP API key read-only):
    python scripts/validate_detections_purple_team.py --elastic-password "<ELASTIC_PASSWORD>"

    # Also validate via Kibana native /api/detection_engine/rules/preview & export scorecard:
    python scripts/validate_detections_purple_team.py --elastic-password "<ELASTIC_PASSWORD>" --kibana-preview --out-md docs/detection-coverage-scorecard.md
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT_DIR / "mcp-server"))

from dotenv import load_dotenv

load_dotenv(ROOT_DIR / "mcp-server" / ".env", override=True)

from src.client import ElasticClientManager
from src.purple_team_validator import (
    DEFAULT_DEPLOYED_RULES_DIR,
    PurpleTeamDetectionValidator,
    render_markdown_scorecard,
)


async def _run(args: argparse.Namespace) -> int:
    password = args.elastic_password or os.getenv("ELASTIC_PASSWORD", "").strip()
    api_key = "" if password else os.getenv("ELASTIC_API_KEY", "").strip()

    es_mgr = ElasticClientManager(
        username=args.elastic_user or os.getenv("ELASTIC_USER", "elastic"),
        password=password,
        api_key=api_key,
    )
    validator = PurpleTeamDetectionValidator(
        es_manager=es_mgr,
        rules_dir=Path(args.rules_dir),
    )

    try:
        report = await validator.run_validation(
            days_back=args.days_back,
            use_kibana_preview=args.kibana_preview,
            cleanup=not args.keep_index,
        )
    finally:
        await es_mgr.close()

    md = render_markdown_scorecard(report)

    if args.out_md:
        out_md = Path(args.out_md)
        out_md.parent.mkdir(parents=True, exist_ok=True)
        out_md.write_text(md, encoding="utf-8")
        print(f"[+] Wrote Markdown scorecard -> {out_md}")

    if args.out_json:
        out_json = Path(args.out_json)
        out_json.parent.mkdir(parents=True, exist_ok=True)
        out_json.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"[+] Wrote JSON report -> {out_json}")

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(md)

    return 0 if report["summary"]["FAIL"] == 0 and report["summary"]["FP_RISK"] == 0 else 1


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Jarvis Purple-Team Raw ECS Detection Validation & MITRE Coverage Scorecard"
    )
    parser.add_argument(
        "--elastic-user",
        default=None,
        help="Elasticsearch username when using Basic Auth (default: ELASTIC_USER / elastic)",
    )
    parser.add_argument(
        "--elastic-password",
        default=None,
        help="Elasticsearch password for ephemeral winlogbeat-purple-* index create/delete",
    )
    parser.add_argument(
        "--rules-dir",
        default=str(DEFAULT_DEPLOYED_RULES_DIR),
        help="Directory containing deployed Kibana rule JSONs",
    )
    parser.add_argument(
        "--days-back",
        type=int,
        default=7,
        help="Lookback window (days) for live endpoint Event ID reality check (default: 7)",
    )
    parser.add_argument(
        "--kibana-preview",
        action="store_true",
        help="Also execute Kibana native /api/detection_engine/rules/preview per rule",
    )
    parser.add_argument(
        "--keep-index",
        action="store_true",
        help="Keep ephemeral winlogbeat-purple-* indices for manual inspection (default: auto-delete)",
    )
    parser.add_argument("--out-md", default=None, help="Optional path to save Markdown scorecard")
    parser.add_argument("--out-json", default=None, help="Optional path to save JSON report")
    parser.add_argument("--json", action="store_true", help="Print JSON instead of Markdown to stdout")
    args = parser.parse_args()
    raise SystemExit(asyncio.run(_run(args)))


if __name__ == "__main__":
    main()
