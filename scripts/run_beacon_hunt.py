#!/usr/bin/env python3
"""Jarvis SecOps - Standalone C2 Beaconing, Jitter (FFT), Long Connections & DNS Tunneling CLI.

Usage:
    # Run live 24h hunt against Elastic SIEM (NetFlow + Sysmon + Auditbeat)
    python scripts/run_beacon_hunt.py --hours 24

    # Include local Ollama AI triage on top anomalies
    python scripts/run_beacon_hunt.py --hours 24 --ai-triage

    # Run offline synthetic benchmark (strict beacon, 30% jitter beacon, DNS tunnel, benign noise)
    python scripts/run_beacon_hunt.py --benchmark
"""

from __future__ import annotations

import argparse
import asyncio
import json
import random
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
MCP_DIR = ROOT_DIR / "mcp-server"
if str(MCP_DIR) not in sys.path:
    sys.path.insert(0, str(MCP_DIR))

from src.ai_harness import AITaskHarness
from src.beacon_hunter import (
    BeaconHunter,
    score_beacon_series,
    score_dns_tunneling_group,
)
from src.client import ElasticClientManager
from src.ollama import OllamaClientManager


def run_synthetic_benchmark() -> None:
    """Evaluate mathematical precision/recall on synthetic C2 beacons vs. benign noise."""
    rng = random.Random(42)
    t0 = 1_765_000_000.0

    # 1. Strict 60s C2 beacon over 12 hours (uniform small 256B heartbeat)
    strict_ts = [t0 + i * 60.0 for i in range(720)]
    strict_b_out = [256 + rng.randint(-4, 4) for _ in strict_ts]
    strict_b_in = [128 + rng.randint(-4, 4) for _ in strict_ts]
    strict_res = score_beacon_series(
        strict_ts,
        bytes_out=strict_b_out,
        bytes_in=strict_b_in,
        first_seen_hours_ago=2.0,
        host_prevalence=1,
    )

    # 2. Jittered C2 beacon (60s +/- 30% uniform random jitter) over 12 hours
    jit_ts = [t0]
    for _ in range(719):
        jit_ts.append(jit_ts[-1] + 60.0 * rng.uniform(0.70, 1.30))
    jit_b_out = [320 + rng.randint(-30, 30) for _ in jit_ts]
    jit_b_in = [160 + rng.randint(-20, 20) for _ in jit_ts]
    jit_res = score_beacon_series(
        jit_ts,
        bytes_out=jit_b_out,
        bytes_in=jit_b_in,
        first_seen_hours_ago=6.0,
        host_prevalence=1,
    )

    # 3. Bursty human HTTPS web browsing (short 10-min bursts separated by irregular hours)
    human_ts = []
    for burst_hr in (0, 3.4, 9.1):
        base = t0 + burst_hr * 3600.0
        for _ in range(35):
            human_ts.append(base + rng.expovariate(1.0 / 12.0))
    human_b_out = [rng.randint(200, 15000) for _ in human_ts]
    human_b_in = [rng.randint(5000, 500000) for _ in human_ts]
    human_res = score_beacon_series(
        human_ts,
        bytes_out=human_b_out,
        bytes_in=human_b_in,
        first_seen_hours_ago=500.0,
        host_prevalence=4,
    )

    # 4. DNS Tunneling (120 unique Base32-encoded subdomains, 0 direct connections)
    alphabet = "abcdefghijklmnopqrstuvwxyz234567"
    tunnel_queries = [
        {
            "query_name": f"{''.join(rng.choice(alphabet) for _ in range(44))}.exfil-c2.example",
            "query_type": "TXT",
        }
        for _ in range(120)
    ]
    dns_res = score_dns_tunneling_group(tunnel_queries, has_direct_connection=False)

    print("=== Jarvis Beacon Hunter Synthetic Signal Benchmark ===")
    print(f"1. Strict 60s Beacon       : score={strict_res['final_score']:.3f} ({strict_res['severity']}) | pattern={strict_res['pattern']} | fft_snr={strict_res['subscores']['jitter_fft_cv']['fft_snr']}")
    print(f"2. Jittered 60s +/-30% C2  : score={jit_res['final_score']:.3f} ({jit_res['severity']}) | pattern={jit_res['pattern']} | cv={jit_res['subscores']['jitter_fft_cv']['cv']} | fft_snr={jit_res['subscores']['jitter_fft_cv']['fft_snr']}")
    print(f"3. Bursty Human Browsing   : score={human_res['final_score']:.3f} ({human_res['severity']}) | pattern={human_res['pattern']} | cv={human_res['subscores']['jitter_fft_cv']['cv']}")
    print(f"4. Base32 DNS Tunneling    : score={dns_res['score']:.3f} ({dns_res['severity']}) | unique_subs={dns_res['unique_subdomains']} | p95_entropy={dns_res['p95_entropy']}")


async def run_live_hunt(args: argparse.Namespace) -> None:
    es = ElasticClientManager()
    ai = AITaskHarness(ollama_manager=OllamaClientManager(), es_manager=es) if args.ai_triage else None
    hunter = BeaconHunter(es_manager=es, ai_harness=ai)
    try:
        beacons = await hunter.hunt_beacons(
            hours_back=args.hours,
            min_connections=args.min_connections,
            include_internal=args.include_internal,
            include_suppressed=args.include_suppressed,
            top_n=args.top,
            generate_ai_triage=args.ai_triage,
            persist_results=not args.dry_run,
        )
        long_conns = await hunter.hunt_long_connections(
            hours_back=args.hours,
            include_internal=args.include_internal,
            top_n=args.top,
        )
        dns_tunnels = await hunter.hunt_dns_tunneling(
            hours_back=args.hours,
            top_n=args.top,
        )
        output = {
            "beacons": beacons,
            "long_connections": long_conns,
            "dns_tunneling": dns_tunnels,
        }
        print(json.dumps(output, indent=2, default=str))
    finally:
        await es.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Jarvis C2 Beacon, Jitter & DNS Tunneling Hunter")
    parser.add_argument("--hours", type=int, default=24, help="Rolling lookback window in hours (default 24)")
    parser.add_argument("--min-connections", type=int, default=10, help="Minimum connections per pair")
    parser.add_argument("--top", type=int, default=15, help="Top findings to display")
    parser.add_argument("--include-internal", action="store_true", help="Include RFC 1918 east-west flows")
    parser.add_argument("--include-suppressed", action="store_true", help="Show allowlist-suppressed pairs")
    parser.add_argument("--ai-triage", action="store_true", help="Run local Ollama triage on top leads")
    parser.add_argument("--dry-run", action="store_true", help="Do not persist findings or baselines to Elastic")
    parser.add_argument("--benchmark", action="store_true", help="Run offline synthetic beacon benchmark")
    args = parser.parse_args()

    if args.benchmark:
        run_synthetic_benchmark()
    else:
        asyncio.run(run_live_hunt(args))


if __name__ == "__main__":
    main()
