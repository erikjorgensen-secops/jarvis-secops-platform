"""Hybrid Deterministic + Agentic FastMCP SOAR Engine for Jarvis SecOps.

Provides active Security Orchestration, Automation, and Response (SOAR) playbooks
with strict zero-lockout safety guardrails:
1. Zero-Lockout Safety Guardrails (`NEVER_BLOCK_ALLOWLIST` & `PROTECTED_INFRA_VMIDS`):
   Hardcoded protection for RFC 1918 LAN (.1, .10, .100, .209), loopback, link-local,
   public root DNS resolvers (1.1.1.1, 8.8.8.8, 9.9.9.9), and critical SIEM/orchestrator
   infrastructure VMs (VM 100).
2. Playbook 1 — Perimeter Active WAN Blocking (UniFi Dream Router REST API + EDL Feed):
   Dynamically manages external attacker IPs in the `Jarvis_SOAR_Blocklist` Firewall
   Address Group on UniFi OS (`/proxy/network/api/s/default/rest/firewallgroup`) with
   configurable TTL auto-expiration and local External Dynamic List (EDL) sync.
3. Playbook 2 — Hypervisor Forensic Snapshotting & Two-Phase NIC Containment (Proxmox VE):
   Triggers instant ZFS VM snapshots (`/nodes/{node}/qemu/{vmid}/snapshot`) and stages
   virtual NIC disconnection (`net0 link_down=1`) with `status="pending_approval"`,
   requiring explicit human approval (`approve_soar_action`) and supporting one-command
   rollback (`rollback_soar_action`).
4. Out-of-Band Rich Incident Webhooks (Discord / Slack) & SIEM Audit Ledger
   (`logs-soar.actions-default`).
"""

import asyncio
import ipaddress
import os
import re
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
import httpx
from dotenv import load_dotenv

from src.ai_harness import AITaskHarness
from src.client import ElasticClientManager
from src.proxmox import ProxmoxClientManager
from src.threat_intel import INTERNAL_PRIVATE_NETWORKS, KNOWN_INTERNAL_ASSETS, ThreatIntelManager

load_dotenv(Path(__file__).resolve().parent.parent / ".env")
load_dotenv()

SOAR_ACTIONS_INDEX = "logs-soar.actions-default"
DEFAULT_EDL_PATH = Path(__file__).resolve().parent.parent / "config" / "jarvis_soar_blocklist.txt"

# Public DNS & Critical Internet Infrastructure IPs that must NEVER be auto-blocked
CRITICAL_PUBLIC_INFRA_IPS: Set[str] = {
    "1.1.1.1",
    "1.0.0.1",
    "8.8.8.8",
    "8.8.4.4",
    "9.9.9.9",
    "149.112.112.112",
    "208.67.222.222",
    "208.67.220.220",
}

# Critical homelab Proxmox VMIDs protected from network isolation (e.g., VM 100 = Core SIEM / Orchestrator)
DEFAULT_PROTECTED_VMIDS: Set[int] = {100}


class UniFiFirewallClient:
    """Asynchronous client for managing UniFi OS (UDR/UDM) Firewall Address Groups."""

    def __init__(
        self,
        host: Optional[str] = None,
        site: Optional[str] = None,
        username: Optional[str] = None,
        password: Optional[str] = None,
        api_key: Optional[str] = None,
        group_name: Optional[str] = None,
        verify_ssl: bool = False,
    ):
        self.host = host or os.getenv("UNIFI_HOST", "10.0.0.1")
        self.site = site or os.getenv("UNIFI_SITE", "default")
        self.username = username or os.getenv("UNIFI_USER")
        self.password = password or os.getenv("UNIFI_PASSWORD")
        self.api_key = api_key or os.getenv("UNIFI_API_KEY")
        self.group_name = group_name or os.getenv("UNIFI_BLOCK_GROUP_NAME", "Jarvis_SOAR_Blocklist")
        self.verify_ssl = verify_ssl or (os.getenv("UNIFI_VERIFY_SSL", "false").lower() == "true")
        self.base_url = f"https://{self.host}"

    def is_configured(self) -> bool:
        """Return True if UniFi API key or local admin credentials are configured."""
        return bool(self.api_key or (self.username and self.password))

    async def _get_authenticated_session(self, client: httpx.AsyncClient) -> Dict[str, str]:
        """Authenticate against UniFi OS (`/api/auth/login` or `X-API-KEY`) and return headers."""
        headers: Dict[str, str] = {"Accept": "application/json", "Content-Type": "application/json"}
        if self.api_key:
            headers["X-API-KEY"] = self.api_key
            return headers

        resp = await client.post(
            f"{self.base_url}/api/auth/login",
            json={"username": self.username, "password": self.password},
        )
        resp.raise_for_status()
        csrf = resp.headers.get("x-csrf-token") or resp.headers.get("X-CSRF-Token")
        if csrf:
            headers["X-CSRF-Token"] = csrf
        return headers

    async def sync_ip_to_firewall_group(
        self, ip: str, action: str = "add"
    ) -> Dict[str, Any]:
        """Add or remove an IP in the UniFi `Jarvis_SOAR_Blocklist` address group (`rest/firewallgroup`)."""
        if not self.is_configured():
            return {
                "mode": "edl_and_siem_ledger",
                "unifi_api_configured": False,
                "group_name": self.group_name,
                "message": (
                    f"IP {ip} recorded in SIEM SOAR ledger and synced to local EDL blocklist feed "
                    "(configure UNIFI_API_KEY or UNIFI_USER/UNIFI_PASSWORD in .env for direct UDR REST push)."
                ),
            }

        group_endpoint = f"{self.base_url}/proxy/network/api/s/{self.site}/rest/firewallgroup"
        try:
            async with httpx.AsyncClient(verify=self.verify_ssl, timeout=10.0) as client:
                headers = await self._get_authenticated_session(client)
                resp = await client.get(group_endpoint, headers=headers)
                resp.raise_for_status()
                groups = resp.json().get("data", [])

                target_group = next(
                    (g for g in groups if g.get("name") == self.group_name),
                    None,
                )

                if not target_group:
                    if action == "remove":
                        return {
                            "mode": "unifi_rest_api",
                            "status": "noop",
                            "group_name": self.group_name,
                            "message": f"Group {self.group_name} does not exist; nothing to remove.",
                        }
                    # Auto-create the IPv4 address group
                    create_payload = {
                        "name": self.group_name,
                        "group_type": "address-group",
                        "group_members": [ip],
                    }
                    c_resp = await client.post(group_endpoint, headers=headers, json=create_payload)
                    c_resp.raise_for_status()
                    created_data = c_resp.json().get("data", [{}])[0]
                    return {
                        "mode": "unifi_rest_api",
                        "status": "created_group_and_added",
                        "group_id": created_data.get("_id"),
                        "group_name": self.group_name,
                        "member_count": 1,
                        "members": [ip],
                    }

                group_id = target_group.get("_id")
                members = list(target_group.get("group_members", []))
                if action == "add" and ip not in members:
                    members.append(ip)
                elif action == "remove" and ip in members:
                    members.remove(ip)

                update_payload = {
                    "_id": group_id,
                    "name": self.group_name,
                    "group_type": target_group.get("group_type", "address-group"),
                    "group_members": members,
                }
                u_resp = await client.put(f"{group_endpoint}/{group_id}", headers=headers, json=update_payload)
                u_resp.raise_for_status()
                return {
                    "mode": "unifi_rest_api",
                    "status": "updated",
                    "group_id": group_id,
                    "group_name": self.group_name,
                    "member_count": len(members),
                    "members": members[:25],
                }
        except Exception as e:
            return {
                "mode": "edl_fallback_on_api_error",
                "status": "fallback",
                "group_name": self.group_name,
                "error": str(e),
                "message": f"UniFi API unreachable ({str(e)[:80]}); synced {ip} to local EDL feed & SIEM ledger.",
            }


class SOAREngine:
    """Hybrid Deterministic + Agentic SOAR Engine for Jarvis SecOps."""

    def __init__(
        self,
        es_manager: Optional[ElasticClientManager] = None,
        proxmox_manager: Optional[ProxmoxClientManager] = None,
        threat_intel: Optional[ThreatIntelManager] = None,
        ai_harness: Optional[AITaskHarness] = None,
        unifi_client: Optional[UniFiFirewallClient] = None,
        edl_path: Optional[Path] = None,
    ):
        self.es = es_manager or ElasticClientManager()
        self.proxmox = proxmox_manager or ProxmoxClientManager()
        self.threat_intel = threat_intel or ThreatIntelManager(es_manager=self.es)
        self.ai_harness = ai_harness
        self.unifi = unifi_client or UniFiFirewallClient()
        self.edl_path = edl_path or DEFAULT_EDL_PATH
        self.webhook_url = os.getenv("SOAR_WEBHOOK_URL", "").strip()

    def get_protected_ips(self) -> Set[str]:
        """Return the set of explicitly protected IPs that can never be blocked."""
        protected = set(CRITICAL_PUBLIC_INFRA_IPS) | set(KNOWN_INTERNAL_ASSETS.keys())
        wan_ip = os.getenv("IDENTITY_WATCH_WAN_IP", "").strip()
        if wan_ip:
            protected.add(wan_ip)
        extra = os.getenv("SOAR_ALLOWLIST_IPS", "")
        for ip in extra.split(","):
            if ip.strip():
                protected.add(ip.strip())
        return protected

    def get_protected_vmids(self) -> Set[int]:
        """Return the set of critical infrastructure Proxmox VMIDs protected from NIC isolation."""
        protected = set(DEFAULT_PROTECTED_VMIDS)
        extra = os.getenv("SOAR_PROTECTED_VMIDS", "")
        for val in extra.split(","):
            if val.strip().isdigit():
                protected.add(int(val.strip()))
        return protected

    def validate_ip_for_blocking(self, ip: str) -> Tuple[bool, str]:
        """Verify an IP address is a valid external public IP and not on any safety allowlist."""
        clean_ip = (ip or "").strip()
        try:
            addr = ipaddress.ip_address(clean_ip)
        except ValueError:
            return False, f"Invalid IP address format: '{clean_ip}'."

        if clean_ip in self.get_protected_ips():
            label = KNOWN_INTERNAL_ASSETS.get(clean_ip, "Protected Critical Infrastructure / DNS")
            return False, f"GUARDRAIL BLOCKED: IP {clean_ip} ({label}) is on the immutable NEVER_BLOCK_ALLOWLIST."

        if any(addr in net for net in INTERNAL_PRIVATE_NETWORKS) or addr.is_loopback or addr.is_link_local or addr.is_multicast:
            return False, f"GUARDRAIL BLOCKED: IP {clean_ip} belongs to private/RFC 1918/loopback space and cannot be WAN-blocked."

        return True, "Valid external public IP eligible for WAN perimeter blocking."

    def validate_vm_for_action(self, vmid: int, action_type: str) -> Tuple[bool, str]:
        """Verify whether a Proxmox VMID is eligible for the requested SOAR action."""
        if action_type == "isolate_vm_nic" and int(vmid) in self.get_protected_vmids():
            return (
                False,
                f"GUARDRAIL BLOCKED: Proxmox VM {vmid} is a protected critical infrastructure host "
                "(Core SIEM / Orchestrator) and cannot have its virtual NIC disconnected.",
            )
        return True, f"VM {vmid} is eligible for {action_type}."

    def _sync_edl_file(self, ip: str, action: str = "add") -> List[str]:
        """Maintain local plaintext External Dynamic List (`jarvis_soar_blocklist.txt`)."""
        self.edl_path.parent.mkdir(parents=True, exist_ok=True)
        existing: List[str] = []
        if self.edl_path.exists():
            existing = [
                line.strip()
                for line in self.edl_path.read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.strip().startswith("#")
            ]
        if action == "add" and ip not in existing:
            existing.append(ip)
        elif action == "remove" and ip in existing:
            existing = [x for x in existing if x != ip]

        header = (
            "# Jarvis SecOps SOAR External Dynamic Blocklist (EDL)\n"
            f"# Updated: {datetime.now(timezone.utc).isoformat()}\n"
        )
        self.edl_path.write_text(header + "\n".join(existing) + ("\n" if existing else ""), encoding="utf-8")
        return existing

    async def send_soar_webhook(
        self,
        title: str,
        action_id: str,
        playbook: str,
        target: str,
        status: str,
        severity: str,
        reason: str,
        details: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Dispatch an out-of-band rich SecOps alert card to Discord or Slack if SOAR_WEBHOOK_URL is set."""
        if not self.webhook_url:
            return {
                "configured": False,
                "status": "skipped",
                "message": "SOAR_WEBHOOK_URL not set in .env (logged to Elasticsearch SOAR Flight Recorder).",
            }

        color_map = {
            "executed": 0xE74C3C if severity.upper() in {"CRITICAL", "HIGH"} else 0x2ECC71,
            "pending_approval": 0xF39C12,
            "rolled_back": 0x2ECC71,
            "blocked_by_guardrail": 0x95A5A6,
        }
        color = color_map.get(status, 0x3498DB)

        # Auto-detect Discord vs Slack / generic webhook format
        is_discord = "discord.com/api/webhooks" in self.webhook_url or "discordapp.com" in self.webhook_url
        if is_discord:
            payload: Dict[str, Any] = {
                "username": "Jarvis SecOps SOAR",
                "embeds": [
                    {
                        "title": f"🛡️ {title}",
                        "color": color,
                        "fields": [
                            {"name": "Action ID", "value": f"`{action_id}`", "inline": True},
                            {"name": "Playbook", "value": f"`{playbook}`", "inline": True},
                            {"name": "Status", "value": f"**{status.upper()}**", "inline": True},
                            {"name": "Target", "value": f"`{target}`", "inline": True},
                            {"name": "Severity", "value": severity.upper(), "inline": True},
                            {"name": "Reason / Context", "value": reason[:900], "inline": False},
                        ],
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                    }
                ],
            }
        else:
            payload = {
                "text": (
                    f"*[Jarvis SecOps SOAR]* *{title}*\n"
                    f"• *Action ID*: `{action_id}` | *Playbook*: `{playbook}` | *Status*: `{status.upper()}`\n"
                    f"• *Target*: `{target}` | *Severity*: `{severity.upper()}`\n"
                    f"• *Reason*: {reason}"
                ),
                "action_id": action_id,
                "playbook": playbook,
                "target": target,
                "status": status,
                "severity": severity,
                "details": details or {},
            }

        try:
            async with httpx.AsyncClient(timeout=6.0) as client:
                resp = await client.post(self.webhook_url, json=payload)
                return {
                    "configured": True,
                    "status": "delivered" if resp.status_code in {200, 204} else f"http_{resp.status_code}",
                }
        except Exception as e:
            return {"configured": True, "status": "error", "error": str(e)}

    async def _record_soar_action(self, doc: Dict[str, Any]) -> Tuple[bool, Optional[str], Optional[str]]:
        """Write an ECS-compliant SOAR action audit record into `logs-soar.actions-default`."""
        try:
            client = self.es.get_client()
            res = await client.index(
                index=SOAR_ACTIONS_INDEX,
                document=doc,
                op_type="create",
            )
            return True, res.get("_id"), None
        except Exception as e:
            return False, None, str(e)

    async def block_wan_ip(
        self,
        ip: str,
        reason: str = "High-risk WAN perimeter attack / Threat Intel C2 match",
        severity: str = "HIGH",
        risk_score: int = 85,
        ttl_hours: int = 24,
        require_approval: bool = False,
        actor_profile: str = "External Threat Actor",
        mitre_techniques: Optional[List[str]] = None,
        initiated_by: str = "jarvis-soar-engine",
    ) -> Dict[str, Any]:
        """Playbook 1: Block an external attacker IP on the UniFi Dream Router (`Jarvis_SOAR_Blocklist`) with TTL."""
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()
        expires_iso = (now_dt + timedelta(hours=max(1, ttl_hours))).isoformat()
        action_id = f"soar-unifi-blk-{uuid.uuid4().hex[:10]}"

        allowed, guardrail_msg = self.validate_ip_for_blocking(ip)
        if not allowed:
            audit_doc = {
                "@timestamp": now_iso,
                "event": {
                    "kind": "alert",
                    "category": ["network", "intrusion_detection"],
                    "type": ["denied"],
                    "action": "soar_wan_ip_block_rejected",
                    "outcome": "failure",
                    "dataset": "soar.actions",
                },
                "soar": {
                    "action_id": action_id,
                    "playbook": "unifi_wan_ip_block",
                    "target_type": "ipv4",
                    "target_ip": ip,
                    "status": "blocked_by_guardrail",
                    "severity": severity.upper(),
                    "risk_score": risk_score,
                    "reason": guardrail_msg,
                    "initiated_by": initiated_by,
                },
            }
            await self._record_soar_action(audit_doc)
            return {
                "status": "blocked_by_guardrail",
                "action_id": action_id,
                "target_ip": ip,
                "guardrail_reason": guardrail_msg,
            }

        if require_approval:
            status = "pending_approval"
            unifi_res = {"mode": "staged_for_approval", "group_name": self.unifi.group_name}
            edl_list: List[str] = []
            title = f"Approval Required: UniFi WAN Block for {ip}"
        else:
            status = "executed"
            unifi_res = await self.unifi.sync_ip_to_firewall_group(ip, action="add")
            edl_list = self._sync_edl_file(ip, action="add")
            title = f"Executed UniFi WAN Perimeter Block: {ip} (TTL: {ttl_hours}h)"

        webhook_res = await self.send_soar_webhook(
            title=title,
            action_id=action_id,
            playbook="unifi_wan_ip_block",
            target=ip,
            status=status,
            severity=severity,
            reason=f"{reason} (Score: {risk_score}/100, Profile: {actor_profile})",
            details=unifi_res,
        )

        audit_doc = {
            "@timestamp": now_iso,
            "event": {
                "kind": "event",
                "category": ["network", "configuration"],
                "type": ["change"],
                "action": "soar_wan_ip_block",
                "outcome": "success",
                "dataset": "soar.actions",
            },
            "source": {"ip": ip},
            "soar": {
                "action_id": action_id,
                "playbook": "unifi_wan_ip_block",
                "target_type": "ipv4",
                "target_ip": ip,
                "firewall_group": self.unifi.group_name,
                "status": status,
                "severity": severity.upper(),
                "risk_score": risk_score,
                "actor_profile": actor_profile,
                "mitre_techniques": mitre_techniques or ["T1595"],
                "reason": reason,
                "ttl_hours": ttl_hours,
                "expires_at": expires_iso,
                "initiated_by": initiated_by,
                "enforcement": unifi_res,
                "active_edl_count": len(edl_list),
                "webhook": webhook_res,
            },
        }
        es_ok, es_id, es_err = await self._record_soar_action(audit_doc)

        return {
            "status": status,
            "action_id": action_id,
            "playbook": "unifi_wan_ip_block",
            "target_ip": ip,
            "firewall_group": self.unifi.group_name,
            "severity": severity.upper(),
            "risk_score": risk_score,
            "ttl_hours": ttl_hours,
            "expires_at": expires_iso,
            "enforcement": unifi_res,
            "active_edl_count": len(edl_list),
            "webhook": webhook_res,
            "es_indexed": es_ok,
            "es_doc_id": es_id,
            "es_error": es_err,
        }

    async def unblock_wan_ip(
        self,
        ip: str,
        reason: str = "Analyst rollback or TTL expiration",
        initiated_by: str = "jarvis-soar-engine",
    ) -> Dict[str, Any]:
        """Remove an IP address from the UniFi `Jarvis_SOAR_Blocklist` group and local EDL feed."""
        now_iso = datetime.now(timezone.utc).isoformat()
        action_id = f"soar-unifi-unblk-{uuid.uuid4().hex[:10]}"

        unifi_res = await self.unifi.sync_ip_to_firewall_group(ip, action="remove")
        edl_list = self._sync_edl_file(ip, action="remove")

        webhook_res = await self.send_soar_webhook(
            title=f"Removed UniFi WAN Block: {ip}",
            action_id=action_id,
            playbook="unifi_wan_ip_unblock",
            target=ip,
            status="rolled_back",
            severity="LOW",
            reason=reason,
            details=unifi_res,
        )

        audit_doc = {
            "@timestamp": now_iso,
            "event": {
                "kind": "event",
                "category": ["network", "configuration"],
                "type": ["change"],
                "action": "soar_wan_ip_unblock",
                "outcome": "success",
                "dataset": "soar.actions",
            },
            "source": {"ip": ip},
            "soar": {
                "action_id": action_id,
                "playbook": "unifi_wan_ip_unblock",
                "target_type": "ipv4",
                "target_ip": ip,
                "firewall_group": self.unifi.group_name,
                "status": "rolled_back",
                "severity": "LOW",
                "reason": reason,
                "initiated_by": initiated_by,
                "enforcement": unifi_res,
                "active_edl_count": len(edl_list),
                "webhook": webhook_res,
            },
        }
        es_ok, es_id, _ = await self._record_soar_action(audit_doc)
        return {
            "status": "rolled_back",
            "action_id": action_id,
            "target_ip": ip,
            "firewall_group": self.unifi.group_name,
            "reason": reason,
            "enforcement": unifi_res,
            "active_edl_count": len(edl_list),
            "es_indexed": es_ok,
            "es_doc_id": es_id,
        }

    async def snapshot_vm_for_forensics(
        self,
        vmid: int,
        node: Optional[str] = None,
        reason: str = "SOAR Forensic Preservation Snapshot",
        include_ram: bool = False,
        initiated_by: str = "jarvis-soar-engine",
    ) -> Dict[str, Any]:
        """Playbook 2A: Trigger an immediate online ZFS snapshot on Proxmox VE to preserve forensic state."""
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()
        snap_name = f"jarvis_forensic_{now_dt.strftime('%Y%m%d_%H%M%S')}"
        action_id = f"soar-pve-snap-{uuid.uuid4().hex[:10]}"

        target_node = await self.proxmox.resolve_vm_node(vmid, node) or "pve"
        try:
            upid = await self.proxmox.create_vm_snapshot(
                node=target_node,
                vmid=vmid,
                snapname=snap_name,
                description=f"{reason} (Action ID: {action_id})",
                vmstate=include_ram,
            )
            status = "executed"
            err_msg = None
        except Exception as e:
            upid = None
            status = "failed"
            err_msg = str(e)

        webhook_res = await self.send_soar_webhook(
            title=f"Proxmox Forensic Snapshot: VM {vmid} ({snap_name})",
            action_id=action_id,
            playbook="proxmox_forensic_snapshot",
            target=f"VM {vmid} ({target_node})",
            status=status,
            severity="HIGH",
            reason=reason,
            details={"snapname": snap_name, "upid": upid, "include_ram": include_ram},
        )

        audit_doc = {
            "@timestamp": now_iso,
            "event": {
                "kind": "event",
                "category": ["host", "configuration"],
                "type": ["creation"],
                "action": "soar_proxmox_forensic_snapshot",
                "outcome": "success" if status == "executed" else "failure",
                "dataset": "soar.actions",
            },
            "soar": {
                "action_id": action_id,
                "playbook": "proxmox_forensic_snapshot",
                "target_type": "proxmox_vm",
                "target_vmid": vmid,
                "target_node": target_node,
                "snapshot_name": snap_name,
                "include_ram": include_ram,
                "proxmox_upid": upid,
                "status": status,
                "severity": "HIGH",
                "reason": reason,
                "initiated_by": initiated_by,
                "error": err_msg,
                "webhook": webhook_res,
            },
        }
        es_ok, es_id, _ = await self._record_soar_action(audit_doc)
        return {
            "status": status,
            "action_id": action_id,
            "playbook": "proxmox_forensic_snapshot",
            "vmid": vmid,
            "node": target_node,
            "snapshot_name": snap_name,
            "include_ram": include_ram,
            "proxmox_task_upid": upid,
            "error": err_msg,
            "es_indexed": es_ok,
            "es_doc_id": es_id,
        }

    async def propose_vm_network_isolation(
        self,
        vmid: int,
        node: Optional[str] = None,
        net_iface: str = "net0",
        reason: str = "Suspected active endpoint compromise or C2 callback",
        severity: str = "CRITICAL",
        take_forensic_snapshot: bool = True,
        initiated_by: str = "jarvis-soar-engine",
    ) -> Dict[str, Any]:
        """Playbook 2B: Two-Phase Proxmox VM Virtual NIC Isolation (`link_down=1`).

        Always enforces human-in-the-loop approval (`status='pending_approval'`) and blocks
        isolation of protected critical infrastructure VMs (VM 100).
        """
        now_iso = datetime.now(timezone.utc).isoformat()
        action_id = f"soar-pve-iso-{uuid.uuid4().hex[:10]}"

        allowed, guardrail_msg = self.validate_vm_for_action(vmid, "isolate_vm_nic")
        if not allowed:
            audit_doc = {
                "@timestamp": now_iso,
                "event": {
                    "kind": "alert",
                    "category": ["host", "intrusion_detection"],
                    "type": ["denied"],
                    "action": "soar_vm_isolation_rejected",
                    "outcome": "failure",
                    "dataset": "soar.actions",
                },
                "soar": {
                    "action_id": action_id,
                    "playbook": "proxmox_vm_nic_isolation",
                    "target_type": "proxmox_vm",
                    "target_vmid": vmid,
                    "status": "blocked_by_guardrail",
                    "severity": severity.upper(),
                    "reason": guardrail_msg,
                    "initiated_by": initiated_by,
                },
            }
            await self._record_soar_action(audit_doc)
            return {
                "status": "blocked_by_guardrail",
                "action_id": action_id,
                "vmid": vmid,
                "guardrail_reason": guardrail_msg,
            }

        target_node = await self.proxmox.resolve_vm_node(vmid, node) or "pve"
        current_net_spec = ""
        try:
            vm_cfg = await self.proxmox.get_vm_config(target_node, vmid)
            current_net_spec = str(vm_cfg.get(net_iface, ""))
        except Exception:
            pass

        snapshot_result = None
        if take_forensic_snapshot:
            snapshot_result = await self.snapshot_vm_for_forensics(
                vmid=vmid,
                node=target_node,
                reason=f"Pre-isolation forensic snapshot for {action_id}: {reason}",
                include_ram=False,
                initiated_by=initiated_by,
            )

        webhook_res = await self.send_soar_webhook(
            title=f"⚠️ APPROVAL REQUIRED: Isolate Proxmox VM {vmid} NIC ({net_iface})",
            action_id=action_id,
            playbook="proxmox_vm_nic_isolation",
            target=f"VM {vmid} on {target_node} ({net_iface})",
            status="pending_approval",
            severity=severity,
            reason=f"{reason} | Run approve_soar_action('{action_id}') to disconnect virtual NIC.",
        )

        audit_doc = {
            "@timestamp": now_iso,
            "event": {
                "kind": "alert",
                "category": ["host", "configuration"],
                "type": ["change"],
                "action": "soar_vm_isolation_proposed",
                "outcome": "success",
                "dataset": "soar.actions",
            },
            "soar": {
                "action_id": action_id,
                "playbook": "proxmox_vm_nic_isolation",
                "target_type": "proxmox_vm",
                "target_vmid": vmid,
                "target_node": target_node,
                "net_interface": net_iface,
                "previous_net_spec": current_net_spec,
                "status": "pending_approval",
                "severity": severity.upper(),
                "reason": reason,
                "initiated_by": initiated_by,
                "forensic_snapshot": snapshot_result,
                "webhook": webhook_res,
            },
        }
        es_ok, es_id, _ = await self._record_soar_action(audit_doc)

        return {
            "status": "pending_approval",
            "action_id": action_id,
            "playbook": "proxmox_vm_nic_isolation",
            "vmid": vmid,
            "node": target_node,
            "net_interface": net_iface,
            "previous_net_spec": current_net_spec,
            "forensic_snapshot": snapshot_result,
            "next_step": f"Call approve_soar_action(action_id='{action_id}') to execute virtual NIC disconnection.",
            "webhook": webhook_res,
            "es_indexed": es_ok,
            "es_doc_id": es_id,
        }

    async def _find_soar_action(self, action_id: str) -> Optional[Dict[str, Any]]:
        """Retrieve the most recent SOAR action document matching `action_id` from Elasticsearch."""
        client = self.es.get_client()
        res = await client.search(
            index=SOAR_ACTIONS_INDEX,
            size=1,
            sort=[{"@timestamp": {"order": "desc"}}],
            query={
                "bool": {
                    "should": [
                        {"term": {"soar.action_id.keyword": action_id}},
                        {"match": {"soar.action_id": action_id}},
                    ],
                    "minimum_should_match": 1,
                }
            },
        )
        hits = res.get("hits", {}).get("hits", [])
        if not hits:
            return None
        return hits[0]

    async def approve_soar_action(
        self,
        action_id: str,
        approver: str = "SecOps Admin",
        note: str = "Approved via FastMCP SOAR gate",
    ) -> Dict[str, Any]:
        """Approve and execute a staged `pending_approval` SOAR action (`unifi_wan_ip_block` or `proxmox_vm_nic_isolation`)."""
        hit = await self._find_soar_action(action_id)
        if not hit:
            return {"status": "error", "error": f"SOAR Action ID '{action_id}' not found in {SOAR_ACTIONS_INDEX}."}

        soar_data = hit.get("_source", {}).get("soar", {})
        current_status = soar_data.get("status")
        if current_status != "pending_approval":
            return {
                "status": "error",
                "action_id": action_id,
                "error": f"Action '{action_id}' has status '{current_status}' (only 'pending_approval' actions can be approved).",
            }

        playbook = soar_data.get("playbook")
        now_iso = datetime.now(timezone.utc).isoformat()
        execution_details: Dict[str, Any] = {}

        if playbook == "proxmox_vm_nic_isolation":
            vmid = int(soar_data.get("target_vmid"))
            node = soar_data.get("target_node") or "pve"
            net_iface = soar_data.get("net_interface", "net0")
            execution_details = await self.proxmox.set_vm_nic_link_state(
                node=node, vmid=vmid, net_iface=net_iface, link_down=True
            )
            target_label = f"VM {vmid} ({node}:{net_iface})"
        elif playbook == "unifi_wan_ip_block":
            ip = soar_data.get("target_ip")
            execution_details = await self.unifi.sync_ip_to_firewall_group(ip, action="add")
            self._sync_edl_file(ip, action="add")
            target_label = ip
        else:
            return {"status": "error", "error": f"Unsupported playbook for approval: {playbook}"}

        webhook_res = await self.send_soar_webhook(
            title=f"✅ Approved & Executed SOAR Action: {action_id}",
            action_id=action_id,
            playbook=playbook,
            target=target_label,
            status="executed",
            severity=soar_data.get("severity", "HIGH"),
            reason=f"Approved by {approver}: {note}",
            details=execution_details,
        )

        # Record new state event in data stream
        updated_soar = dict(soar_data)
        updated_soar["status"] = "executed"
        updated_soar["approved_by"] = approver
        updated_soar["approval_note"] = note
        updated_soar["approved_at"] = now_iso
        updated_soar["execution_details"] = execution_details

        audit_doc = {
            "@timestamp": now_iso,
            "event": {
                "kind": "event",
                "category": ["host", "network", "configuration"],
                "type": ["change"],
                "action": "soar_action_approved_and_executed",
                "outcome": "success",
                "dataset": "soar.actions",
            },
            "soar": updated_soar,
        }
        await self._record_soar_action(audit_doc)

        return {
            "status": "executed",
            "action_id": action_id,
            "playbook": playbook,
            "target": target_label,
            "approved_by": approver,
            "approved_at": now_iso,
            "execution_details": execution_details,
            "webhook": webhook_res,
        }

    async def rollback_soar_action(
        self,
        action_id: str,
        operator: str = "SecOps Admin",
        reason: str = "Incident resolved / Rollback requested",
    ) -> Dict[str, Any]:
        """Roll back an executed SOAR action (reconnect a Proxmox VM's virtual NIC or unblock a UniFi WAN IP)."""
        hit = await self._find_soar_action(action_id)
        if not hit:
            return {"status": "error", "error": f"SOAR Action ID '{action_id}' not found in {SOAR_ACTIONS_INDEX}."}

        soar_data = hit.get("_source", {}).get("soar", {})
        playbook = soar_data.get("playbook")
        now_iso = datetime.now(timezone.utc).isoformat()
        rollback_details: Dict[str, Any] = {}

        if playbook == "proxmox_vm_nic_isolation":
            vmid = int(soar_data.get("target_vmid"))
            node = soar_data.get("target_node") or "pve"
            net_iface = soar_data.get("net_interface", "net0")
            rollback_details = await self.proxmox.set_vm_nic_link_state(
                node=node, vmid=vmid, net_iface=net_iface, link_down=False
            )
            target_label = f"VM {vmid} ({node}:{net_iface})"
        elif playbook == "unifi_wan_ip_block":
            ip = soar_data.get("target_ip")
            rollback_details = await self.unifi.sync_ip_to_firewall_group(ip, action="remove")
            self._sync_edl_file(ip, action="remove")
            target_label = ip
        else:
            return {"status": "error", "error": f"Playbook '{playbook}' does not support automated rollback."}

        webhook_res = await self.send_soar_webhook(
            title=f"↩️ Rolled Back SOAR Action: {action_id}",
            action_id=action_id,
            playbook=playbook,
            target=target_label,
            status="rolled_back",
            severity="LOW",
            reason=f"Rolled back by {operator}: {reason}",
            details=rollback_details,
        )

        updated_soar = dict(soar_data)
        updated_soar["status"] = "rolled_back"
        updated_soar["rolled_back_by"] = operator
        updated_soar["rollback_reason"] = reason
        updated_soar["rolled_back_at"] = now_iso
        updated_soar["rollback_details"] = rollback_details

        audit_doc = {
            "@timestamp": now_iso,
            "event": {
                "kind": "event",
                "category": ["host", "network", "configuration"],
                "type": ["change"],
                "action": "soar_action_rolled_back",
                "outcome": "success",
                "dataset": "soar.actions",
            },
            "soar": updated_soar,
        }
        await self._record_soar_action(audit_doc)

        return {
            "status": "rolled_back",
            "action_id": action_id,
            "playbook": playbook,
            "target": target_label,
            "rolled_back_by": operator,
            "rolled_back_at": now_iso,
            "rollback_details": rollback_details,
            "webhook": webhook_res,
        }

    async def list_soar_actions(
        self,
        status_filter: Optional[str] = None,
        limit: int = 25,
    ) -> Dict[str, Any]:
        """List recent SOAR actions, pending approvals, active WAN blocks, and rollbacks from Elasticsearch."""
        try:
            client = self.es.get_client()
            must_clauses: List[Dict[str, Any]] = []
            if status_filter:
                must_clauses.append({"match": {"soar.status": status_filter}})

            query = {"bool": {"must": must_clauses}} if must_clauses else {"match_all": {}}
            res = await client.search(
                index=SOAR_ACTIONS_INDEX,
                size=min(limit, 100),
                sort=[{"@timestamp": {"order": "desc"}}],
                query=query,
            )
            hits = res.get("hits", {}).get("hits", [])
            actions = []
            seen_action_ids: Set[str] = set()
            for h in hits:
                src = h.get("_source", {})
                soar = src.get("soar", {})
                aid = soar.get("action_id")
                if aid and aid not in seen_action_ids:
                    seen_action_ids.add(aid)
                    actions.append(
                        {
                            "timestamp": src.get("@timestamp"),
                            "action_id": aid,
                            "playbook": soar.get("playbook"),
                            "status": soar.get("status"),
                            "severity": soar.get("severity"),
                            "target": soar.get("target_ip") or f"VM {soar.get('target_vmid')}",
                            "reason": soar.get("reason"),
                            "expires_at": soar.get("expires_at"),
                        }
                    )
            return {
                "status": "success",
                "total_events": res.get("hits", {}).get("total", {}).get("value", 0),
                "unique_actions_returned": len(actions),
                "actions": actions,
            }
        except Exception as e:
            return {"status": "empty_or_uninitialized", "actions": [], "message": str(e)}

    async def run_autonomous_wan_soar_sweep(
        self,
        hours_back: int = 168,
        top_n: int = 5,
        min_auto_block_score: int = 75,
        ttl_hours: int = 24,
        generate_ai_summary: bool = True,
    ) -> Dict[str, Any]:
        """Deterministic + Agentic Tier-1 SOAR Sweep:

        1. Scans top external attacker IPs from UniFi firewall drops over `hours_back`.
        2. Evaluates each attacker via `ThreatIntelManager` (local heuristics + AbuseIPDB + VirusTotal).
        3. Automatically enforces a UniFi WAN block (`Jarvis_SOAR_Blocklist` + EDL) for any
           external attacker scoring `>= min_auto_block_score`, while staging medium-risk
           actors (`55 <= score < min_auto_block_score`) as `pending_approval`.
        4. Synthesizes an executive SOAR execution report via local GPU `llama3.2:3b`.
        """
        client = self.es.get_client()
        unifi_res = await client.search(
            index="logs-network.unifi-*",
            size=0,
            query={
                "bool": {
                    "must": [
                        {"term": {"event.action": "firewall-drop"}},
                        {"range": {"@timestamp": {"gte": f"now-{hours_back}h", "lte": "now"}}},
                    ]
                }
            },
            aggs={"top_ips": {"terms": {"field": "source.ip", "size": top_n * 3}}},
        )
        buckets = unifi_res.get("aggregations", {}).get("top_ips", {}).get("buckets", [])

        # Fallback to historical UniFi drops if current window has 0 external drops
        if not buckets:
            try:
                hist_res = await client.search(
                    index="logs-network.unifi-*",
                    size=0,
                    query={"term": {"event.action": "firewall-drop"}},
                    aggs={"top_ips": {"terms": {"field": "source.ip", "size": top_n * 3}}},
                )
                buckets = hist_res.get("aggregations", {}).get("top_ips", {}).get("buckets", [])
            except Exception:
                pass

        external_ips: List[str] = []
        for b in buckets:
            cand_ip = b["key"]
            if not self.threat_intel.is_internal_lan_ip(cand_ip) and cand_ip not in external_ips:
                external_ips.append(cand_ip)

        # Also pull active Botnet C2 IPv4 indicators from logs-threat_intel.indicators-default
        cti_c2_map: Dict[str, Dict[str, Any]] = {}
        try:
            cti_res = await client.search(
                index="logs-threat_intel.indicators-default",
                size=top_n,
                sort=[{"threat.scoring.priority_score": {"order": "desc"}}],
                query={"term": {"threat.indicator.type": "ipv4"}},
            )
            for hit in cti_res.get("hits", {}).get("hits", []):
                t_obj = hit.get("_source", {}).get("threat", {})
                c2_ip = t_obj.get("indicator", {}).get("value")
                if c2_ip and not self.threat_intel.is_internal_lan_ip(c2_ip):
                    cti_c2_map[c2_ip] = t_obj
                    if c2_ip not in external_ips:
                        external_ips.append(c2_ip)
        except Exception:
            pass

        external_ips = external_ips[:top_n]

        # Fetch currently active (unexpired) WAN blocks / pending proposals to prevent 15m re-block spam
        now_utc = datetime.now(timezone.utc)
        active_blocked_ips: Dict[str, Dict[str, Any]] = {}
        try:
            existing_ledger = await self.list_soar_actions(limit=100)
            for act in existing_ledger.get("actions", []):
                if act.get("playbook") != "unifi_wan_ip_block":
                    continue
                act_status = act.get("status")
                target_ip = act.get("target")
                if not target_ip or target_ip in active_blocked_ips:
                    continue
                if act_status == "pending_approval":
                    active_blocked_ips[target_ip] = act
                elif act_status == "executed":
                    exp_raw = act.get("expires_at")
                    if not exp_raw:
                        active_blocked_ips[target_ip] = act
                    else:
                        try:
                            exp_dt = datetime.fromisoformat(str(exp_raw).replace("Z", "+00:00"))
                            if exp_dt > now_utc:
                                active_blocked_ips[target_ip] = act
                        except Exception:
                            active_blocked_ips[target_ip] = act
        except Exception:
            pass

        evaluations = await asyncio.gather(
            *(self.threat_intel.evaluate_indicator(ip, hours_back=max(hours_back, 720)) for ip in external_ips)
        )

        auto_blocked: List[Dict[str, Any]] = []
        staged_for_approval: List[Dict[str, Any]] = []
        monitored_only: List[Dict[str, Any]] = []
        already_blocked_skipped: List[Dict[str, Any]] = []

        for ev in evaluations:
            ip = ev.get("indicator", "")
            verdict = ev.get("verdict", {})
            local = ev.get("local_heuristics", {})
            telemetry = local.get("telemetry", {})
            score = int(verdict.get("combined_score", 0))
            severity = verdict.get("severity", "Low")
            profile = verdict.get("profile", "External Scanner")
            drops = telemetry.get("firewall_drops", 0)
            ports = telemetry.get("ports", [])
            country = telemetry.get("country") or "Unknown"
            as_org = telemetry.get("as_org") or "Unknown ASN"

            # Enrich with CTI feed score if indicator came from Feodo Tracker / Threat Intel
            if ip in cti_c2_map:
                cti_info = cti_c2_map[ip]
                cti_prio = int(cti_info.get("scoring", {}).get("priority_score", 0))
                cti_conf = int(cti_info.get("feed", {}).get("confidence", 0))
                score = max(score, cti_prio, cti_conf)
                malware_fam = cti_info.get("report", {}).get("malware_family", "Botnet C2")
                feed_name = cti_info.get("feed", {}).get("name", "CTI Feed")
                profile = f"{feed_name} ({malware_fam})"
                if score >= 80:
                    severity = "Critical"

            reason = (
                f"Autonomous SOAR Perimeter Sweep: {ip} ({country} / {as_org}) classified as "
                f"'{profile}' (Score: {score}/100, Drops: {drops}, Ports: {ports[:6]})."
            )

            if score >= 55 and ip in active_blocked_ips:
                prior = active_blocked_ips[ip]
                already_blocked_skipped.append(
                    {
                        "ip": ip,
                        "score": score,
                        "profile": profile,
                        "existing_action_id": prior.get("action_id"),
                        "existing_status": prior.get("status"),
                        "expires_at": prior.get("expires_at"),
                    }
                )
                continue

            if score >= min_auto_block_score:
                blk = await self.block_wan_ip(
                    ip=ip,
                    reason=reason,
                    severity=severity,
                    risk_score=score,
                    ttl_hours=ttl_hours,
                    require_approval=False,
                    actor_profile=profile,
                    initiated_by="autonomous-soar-sweep",
                )
                auto_blocked.append(blk)
            elif score >= 55:
                prop = await self.block_wan_ip(
                    ip=ip,
                    reason=reason,
                    severity=severity,
                    risk_score=score,
                    ttl_hours=ttl_hours,
                    require_approval=True,
                    actor_profile=profile,
                    initiated_by="autonomous-soar-sweep",
                )
                staged_for_approval.append(prop)
            else:
                monitored_only.append({"ip": ip, "score": score, "profile": profile, "drops": drops})

        ai_summary = None
        if generate_ai_summary and self.ai_harness and (auto_blocked or staged_for_approval):
            prompt_lines = [
                f"You are the Jarvis Autonomous SOAR Orchestrator. Summarize the active perimeter response actions executed over the last {hours_back} hours (Auto-block threshold: {min_auto_block_score}/100, TTL: {ttl_hours}h):"
            ]
            for b in auto_blocked:
                prompt_lines.append(
                    f"- AUTO-BLOCKED: {b.get('target_ip')} | Action ID: {b.get('action_id')} | "
                    f"Score: {b.get('risk_score')}/100 | Group: {b.get('firewall_group')} | Expires: {b.get('expires_at')}"
                )
            for s in staged_for_approval:
                prompt_lines.append(
                    f"- STAGED FOR APPROVAL: {s.get('target_ip')} | Action ID: {s.get('action_id')} | "
                    f"Score: {s.get('risk_score')}/100"
                )
            prompt_lines.append(
                "\nProvide a concise 3-part SOAR Execution Summary:\n"
                "1. Active Blocks Enforced & Perimeter Impact\n"
                "2. Pending Approvals & Recommended Analyst Action\n"
                "3. TTL Expiration & Rollback Posture."
            )
            ai_res = await self.ai_harness.execute_and_audit(
                prompt="\n".join(prompt_lines),
                task_type="soar-active-response",
                model="llama3.2:3b",
                agent_id="autonomous-soar-subagent",
                temperature=0.3,
                max_tokens=400,
            )
            ai_summary = {
                "status": ai_res.get("status"),
                "model": ai_res.get("model"),
                "latency_ms": ai_res.get("latency_ms"),
                "tokens_per_second": ai_res.get("tokens_per_second"),
                "summary": ai_res.get("completion"),
                "audit_id": ai_res.get("audit_id"),
            }

        return {
            "status": "success",
            "time_window_hours": hours_back,
            "min_auto_block_score": min_auto_block_score,
            "ttl_hours": ttl_hours,
            "evaluated_count": len(evaluations),
            "auto_blocked_count": len(auto_blocked),
            "staged_for_approval_count": len(staged_for_approval),
            "already_blocked_skipped_count": len(already_blocked_skipped),
            "monitored_only_count": len(monitored_only),
            "auto_blocked": auto_blocked,
            "staged_for_approval": staged_for_approval,
            "already_blocked_skipped": already_blocked_skipped,
            "monitored_only": monitored_only,
            "ai_soar_summary": ai_summary,
        }
