"""Jarvis Pulse 24/7 Autonomous Background Service (Hosted on Proxmox VM 100 / 10.0.0.20).

Runs continuously on the Core SIEM / GPU Orchestrator node so perimeter defense,
SOAR TTL management, AI baseline self-healing, and the 07:00 AM Morning Brief
continue uninterrupted while the Windows 11 workstation (Workstation-01, 10.0.0.15)
is powered off overnight.

4-Tier Autonomous Cadence:
- Tier 1 (Every 60s): Fast Telemetry HUD + Raindrop Health Baseline + Night-Mode Guard
  + Safe Auto-Healing (VRAM spill model unload & expired WAN block TTL pruning).
- Tier 2 (Every 15m): Autonomous Tier-1 Perimeter SOAR Sweep (auto-blocks external
  attackers scoring >= 75 in UniFi Jarvis_SOAR_Blocklist, stages 55-74 for approval).
- Tier 3 (Every 6h): Threat Intel Feed Ingestion (Abuse.ch + CTI RSS) & Asset Inventory Sync.
- Tier 4 (Daily @ 06:45 AM Local): Deep Posture & Vulnerability Scan (CISA KEV + NVD)
  + Ollama executive synthesis pre-compiled for the 07:00 AM Morning Brief.
"""

import argparse
import asyncio
from datetime import datetime
import logging
import time
from typing import Any, Dict, Optional

from src.ai_harness import AITaskHarness
from src.asset_inventory import AssetInventoryManager
from src.beacon_hunter import BeaconHunter
from src.client import ElasticClientManager
from src.detection_rules import DetectionRuleCurator
from src.identity_osint import IdentityExposureMonitor
from src.ollama import OllamaClientManager
from src.proxmox import ProxmoxClientManager
from src.soar_engine import SOAREngine
from src.threat_feeds import ThreatFeedPipeline
from src.threat_intel import ThreatIntelManager
from src.vuln_scanner import AssetVulnerabilityScanner
from src.workspace_state import JarvisWorkspaceStateManager

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [JARVIS-PULSE] %(levelname)s: %(message)s",
)
logger = logging.getLogger("jarvis-pulse")


class JarvisPulseDaemon:
    """24/7 Autonomous SecOps & Platform Baseline Daemon for Proxmox VM 100 (10.0.0.20)."""

    def __init__(
        self,
        state_manager: Optional[JarvisWorkspaceStateManager] = None,
        threat_feeds: Optional[ThreatFeedPipeline] = None,
        beacon_hunter: Optional[BeaconHunter] = None,
        fast_interval_sec: int = 60,
        soar_interval_sec: int = 900,
        beacon_interval_sec: int = 3600,
        hygiene_interval_sec: int = 21600,
        morning_compile_hour: int = 6,
        morning_compile_minute: int = 45,
    ):
        if state_manager is not None:
            self.state_manager = state_manager
            self.es = state_manager.es
            self.proxmox = state_manager.proxmox
            self.ollama = state_manager.ollama
            self.ai_harness = state_manager.ai_harness
            self.soar = state_manager.soar
            self.rule_curator = state_manager.rule_curator
            self.asset_inventory = state_manager.asset_inventory
            self.vuln_scanner = state_manager.vuln_scanner
            self.identity_monitor = state_manager.identity_monitor
            self.threat_feeds = threat_feeds or ThreatFeedPipeline(
                es_manager=self.es,
                inventory_manager=self.asset_inventory,
            )
        else:
            self.es = ElasticClientManager()
            self.proxmox = ProxmoxClientManager()
            self.ollama = OllamaClientManager()
            self.ai_harness = AITaskHarness(
                ollama_manager=self.ollama,
                es_manager=self.es,
                proxmox_manager=self.proxmox,
            )
            self.threat_intel = ThreatIntelManager(es_manager=self.es)
            self.soar = SOAREngine(
                es_manager=self.es,
                proxmox_manager=self.proxmox,
                threat_intel=self.threat_intel,
                ai_harness=self.ai_harness,
            )
            self.rule_curator = DetectionRuleCurator(
                es_manager=self.es,
                ai_harness=self.ai_harness,
            )
            self.asset_inventory = AssetInventoryManager(
                es_manager=self.es,
                proxmox_manager=self.proxmox,
            )
            self.vuln_scanner = AssetVulnerabilityScanner(
                es_manager=self.es,
                inventory_manager=self.asset_inventory,
                ai_harness=self.ai_harness,
            )
            self.identity_monitor = IdentityExposureMonitor(es_manager=self.es)
            self.threat_feeds = threat_feeds or ThreatFeedPipeline(
                es_manager=self.es,
                inventory_manager=self.asset_inventory,
            )
            self.state_manager = JarvisWorkspaceStateManager(
                es_manager=self.es,
                proxmox_manager=self.proxmox,
                ollama_manager=self.ollama,
                ai_harness=self.ai_harness,
                soar_engine=self.soar,
                rule_curator=self.rule_curator,
                asset_inventory=self.asset_inventory,
                vuln_scanner=self.vuln_scanner,
                identity_monitor=self.identity_monitor,
            )

        self.beacon_hunter = beacon_hunter or BeaconHunter(
            es_manager=self.es,
            ai_harness=self.ai_harness,
        )
        self.fast_interval_sec = fast_interval_sec
        self.soar_interval_sec = soar_interval_sec
        self.beacon_interval_sec = beacon_interval_sec
        self.hygiene_interval_sec = hygiene_interval_sec
        self.morning_compile_hour = morning_compile_hour
        self.morning_compile_minute = morning_compile_minute

        self._last_soar_ts = -float("inf")
        self._last_beacon_ts = -float("inf")
        self._last_hygiene_ts = -float("inf")
        self._last_morning_brief_date: Optional[str] = None

    async def run_single_cycle(
        self,
        run_soar_if_due: bool = True,
        run_beacon_if_due: bool = False,
        run_hygiene_if_due: bool = False,
        force_morning_brief: bool = False,
    ) -> Dict[str, Any]:
        """Execute one deterministic heartbeat cycle of Jarvis Pulse."""
        now_mono = time.monotonic()
        now_local = datetime.now().astimezone()
        cycle_report: Dict[str, Any] = {
            "timestamp": now_local.isoformat(),
            "tiers_executed": ["tier1_fast_health_and_state"],
        }

        # Tier 1 (Every 60s): Evaluate Raindrop Baseline, Auto-Heal, and Sync Workspace State
        state = await self.state_manager.get_full_workspace_state(auto_heal=True)
        cycle_report["active_mode"] = state.get("active_mode")
        cycle_report["raindrop_score_pct"] = state.get("raindrop", {}).get("overall_score_pct")
        cycle_report["auto_heal_count"] = state.get("raindrop", {}).get("auto_heal_executed_count", 0)

        # Tier 2 (Every 15m): Autonomous Perimeter SOAR Sweep
        if run_soar_if_due and (now_mono - self._last_soar_ts >= self.soar_interval_sec):
            try:
                soar_res = await self.soar.run_autonomous_wan_soar_sweep(
                    hours_back=168,
                    top_n=5,
                    min_auto_block_score=75,
                    ttl_hours=24,
                    generate_ai_summary=True,
                )
                self._last_soar_ts = now_mono
                cycle_report["tiers_executed"].append("tier2_perimeter_soar_sweep")
                cycle_report["soar_auto_blocked"] = soar_res.get("auto_blocked_count", 0)
                cycle_report["soar_staged"] = soar_res.get("staged_for_approval_count", 0)
            except Exception as e:
                logger.warning("Tier 2 SOAR sweep warning: %s", e)

        # Tier 2B (Every 60m): Rolling 24h C2 Beaconing & DNS Tunneling Hunt
        if run_beacon_if_due and (now_mono - self._last_beacon_ts >= self.beacon_interval_sec):
            try:
                bcn_res = await self.beacon_hunter.hunt_beacons(
                    hours_back=24,
                    min_connections=10,
                    generate_ai_triage=True,
                    persist_results=True,
                )
                dns_res = await self.beacon_hunter.hunt_dns_tunneling(hours_back=24)
                self._last_beacon_ts = now_mono
                cycle_report["tiers_executed"].append("tier2b_beacon_and_dns_hunt")
                cycle_report["beacon_high_crit_count"] = bcn_res.get("high_or_critical_count", 0)
                cycle_report["dns_tunnel_domains_flagged"] = sum(
                    1 for d in dns_res.get("findings", []) if d.get("severity") in {"HIGH", "CRITICAL"}
                )
            except Exception as e:
                logger.warning("Tier 2B Beacon hunt warning: %s", e)

        # Tier 3 (Every 6h): Threat Intel Feeds & Asset Inventory Sync
        if run_hygiene_if_due and (now_mono - self._last_hygiene_ts >= self.hygiene_interval_sec):
            try:
                await self.asset_inventory.sync_asset_inventory(run_active_scan=False)
                await self.threat_feeds.ingest_all_feeds(feed_set="starter", include_abuse_ch=True, lookback_days=90)
                self._last_hygiene_ts = now_mono
                cycle_report["tiers_executed"].append("tier3_cti_and_asset_hygiene")
            except Exception as e:
                logger.warning("Tier 3 Hygiene loop warning: %s", e)

        # Tier 4 (Daily @ 06:45 AM Local -> Ready for 07:00 AM Morning Brief)
        today_str = now_local.strftime("%Y-%m-%d")
        is_compile_window = (
            now_local.hour == self.morning_compile_hour
            and now_local.minute >= self.morning_compile_minute
            and self._last_morning_brief_date != today_str
        )
        if force_morning_brief or is_compile_window:
            try:
                brief = await self.state_manager.compile_morning_brief(
                    hours_back=24,
                    generate_ai_synthesis=True,
                )
                self._last_morning_brief_date = today_str
                cycle_report["tiers_executed"].append("tier4_0700_morning_brief_compiler")
                cycle_report["morning_brief_id"] = brief.get("brief_id")
            except Exception as e:
                logger.warning("Tier 4 Morning Brief compiler warning: %s", e)

        return cycle_report

    async def serve_forever(self) -> None:
        """Continuously run the 4-tier Jarvis Pulse loop on Proxmox VM 100 (.209)."""
        logger.info(
            "Starting Jarvis Pulse 24/7 Service (Fast=%ds, SOAR=%ds, Hygiene=%ds, MorningBrief=%02d:%02d -> 07:00 AM)",
            self.fast_interval_sec,
            self.soar_interval_sec,
            self.hygiene_interval_sec,
            self.morning_compile_hour,
            self.morning_compile_minute,
        )
        while True:
            try:
                report = await self.run_single_cycle(
                    run_soar_if_due=True,
                    run_beacon_if_due=True,
                    run_hygiene_if_due=True,
                )
                logger.info(
                    "Pulse OK | Mode=%s | Raindrop=%s%% | AutoHeal=%d | Tiers=%s",
                    report.get("active_mode"),
                    report.get("raindrop_score_pct"),
                    report.get("auto_heal_count", 0),
                    ",".join(report.get("tiers_executed", [])),
                )
            except Exception as e:
                logger.error("Jarvis Pulse cycle error: %s", e)
            await asyncio.sleep(self.fast_interval_sec)


def main() -> None:
    parser = argparse.ArgumentParser(description="Jarvis Pulse 24/7 SecOps & Baseline Service")
    parser.add_argument("--once", action="store_true", help="Run a single heartbeat cycle and exit")
    parser.add_argument("--compile-brief", action="store_true", help="Force compile the 07:00 AM Morning Brief now")
    parser.add_argument("--interval", type=int, default=60, help="Fast loop heartbeat interval in seconds (default: 60)")
    args = parser.parse_args()

    daemon = JarvisPulseDaemon(fast_interval_sec=args.interval)
    if args.once or args.compile_brief:
        res = asyncio.run(
            daemon.run_single_cycle(
                run_soar_if_due=not args.compile_brief,
                force_morning_brief=args.compile_brief,
            )
        )
        print(res)
    else:
        asyncio.run(daemon.serve_forever())


if __name__ == "__main__":
    main()
