#!/usr/bin/env python3
"""Jarvis SecOps - Phase 2 Central DNS (AdGuard Home) 30-Day ILM, ECS Template & Kibana Setup.

Capabilities:
  1. Exports self-contained Kibana 8.17 NDJSON saved objects:
     `docker/core-siem/dashboards/central-dns-adguard.ndjson`
     (1 Data View for `logs-network.dns-*`, 1 Saved Search for live DNS queries & blocks).
  2. Applies 30-day Elasticsearch ILM retention policy (`jarvis-dns-30d-policy`)
     and composable ECS data-stream index template (`jarvis-dns-template`) for `logs-network.dns-*`.
  3. Ensures the active `jarvis_mcp_agent` API key has read access to `logs-network.dns-*`
     so `hunt_dns_tunneling` and `jarvis-pulse` can query Central DNS telemetry immediately.
  4. Imports the Kibana Data View & Saved Search via `/api/saved_objects/_import?overwrite=true`.

Usage:
    # Export / regenerate NDJSON locally (offline, no cluster calls)
    python scripts/setup_dns_ilm_and_template.py --export-only

    # Apply ILM + Index Template + MCP API Key read grant + Kibana Saved Objects
    python scripts/setup_dns_ilm_and_template.py --apply --elastic-password <ELASTIC_PASSWORD>
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import ssl
from typing import Any, Dict, List
import httpx
from dotenv import load_dotenv

ROOT_DIR = Path(__file__).resolve().parent.parent
DNS_DASHBOARD_NDJSON = ROOT_DIR / "docker" / "core-siem" / "dashboards" / "central-dns-adguard.ndjson"

load_dotenv(ROOT_DIR / "mcp-server" / ".env")
load_dotenv(ROOT_DIR / "docker" / "core-siem" / ".env")


def build_dns_kibana_ndjson() -> List[Dict[str, Any]]:
    """Build Kibana 8.17 Data View + Saved Search NDJSON objects for logs-network.dns-*."""
    data_view_id = "data-view-jarvis-dns"
    data_view = {
        "id": data_view_id,
        "type": "index-pattern",
        "attributes": {
            "title": "logs-network.dns-*",
            "name": "Jarvis Central DNS (AdGuard Home)",
            "timeFieldName": "@timestamp",
        },
        "references": [],
    }

    search_dns = {
        "id": "search-central-dns-queries",
        "type": "search",
        "attributes": {
            "title": "Central DNS Queries & Blocks (AdGuard Home — Default + IoT VLANs)",
            "description": "Live ECS DNS query log from Proxmox AdGuard Home LXC (CT 102) with decoded resolved IPs and blocklist verdicts.",
            "columns": [
                "source.ip",
                "dns.question.name",
                "dns.question.type",
                "dns.response_code",
                "dns.resolved_ip",
                "event.action",
                "rule.name",
                "adguard.upstream",
                "adguard.elapsed_ms",
            ],
            "sort": [["@timestamp", "desc"]],
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps(
                    {
                        "query": {"query": "", "language": "kuery"},
                        "filter": [],
                        "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index",
                    }
                )
            },
        },
        "references": [
            {
                "id": data_view_id,
                "name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                "type": "index-pattern",
            }
        ],
    }

    return [data_view, search_dns]


def export_ndjson(out_path: Path = DNS_DASHBOARD_NDJSON) -> Path:
    objects = build_dns_kibana_ndjson()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    lines = [json.dumps(obj, separators=(",", ":")) for obj in objects]
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out_path


def get_dns_ilm_and_template_payloads() -> Dict[str, Any]:
    """Return 30-day ILM policy and composable ECS data-stream template for logs-network.dns-*."""
    ilm_policy = {
        "policy": {
            "phases": {
                "hot": {
                    "min_age": "0ms",
                    "actions": {
                        "rollover": {
                            "max_primary_shard_size": "10gb",
                            "max_age": "7d",
                        }
                    },
                },
                "delete": {
                    "min_age": "30d",
                    "actions": {"delete": {}},
                },
            }
        }
    }

    dns_template = {
        "index_patterns": ["logs-network.dns-*"],
        "data_stream": {},
        "priority": 500,
        "template": {
            "settings": {
                "index.number_of_shards": 1,
                "index.number_of_replicas": 0,
                "index.lifecycle.name": "jarvis-dns-30d-policy",
            },
            "mappings": {
                "properties": {
                    "@timestamp": {"type": "date"},
                    "source": {
                        "properties": {
                            "ip": {"type": "ip"},
                        }
                    },
                    "client": {
                        "properties": {
                            "ip": {"type": "ip"},
                        }
                    },
                    "dns": {
                        "properties": {
                            "type": {"type": "keyword"},
                            "response_code": {"type": "keyword"},
                            "resolved_ip": {"type": "ip"},
                            "question": {
                                "properties": {
                                    "name": {"type": "keyword", "ignore_above": 512},
                                    "type": {"type": "keyword"},
                                    "class": {"type": "keyword"},
                                    "registered_domain": {"type": "keyword"},
                                    "subdomain": {"type": "keyword", "ignore_above": 512},
                                    "top_level_domain": {"type": "keyword"},
                                }
                            },
                            "answers": {
                                "properties": {
                                    "type": {"type": "keyword"},
                                    "data": {"type": "keyword", "ignore_above": 512},
                                    "ttl": {"type": "long"},
                                }
                            },
                        }
                    },
                    "adguard": {
                        "properties": {
                            "is_filtered": {"type": "boolean"},
                            "reason": {"type": "keyword"},
                            "reason_code": {"type": "integer"},
                            "cached": {"type": "boolean"},
                            "upstream": {"type": "keyword"},
                            "client_proto": {"type": "keyword"},
                            "elapsed_ms": {"type": "float"},
                        }
                    },
                    "rule": {
                        "properties": {
                            "name": {"type": "keyword", "ignore_above": 512},
                        }
                    },
                    "network": {
                        "properties": {
                            "protocol": {"type": "keyword"},
                            "transport": {"type": "keyword"},
                        }
                    },
                    "observer": {
                        "properties": {
                            "vendor": {"type": "keyword"},
                            "product": {"type": "keyword"},
                            "type": {"type": "keyword"},
                        }
                    },
                    "event": {
                        "properties": {
                            "duration": {"type": "long"},
                            "kind": {"type": "keyword"},
                            "category": {"type": "keyword"},
                            "type": {"type": "keyword"},
                            "action": {"type": "keyword"},
                            "outcome": {"type": "keyword"},
                            "dataset": {"type": "keyword"},
                        }
                    },
                }
            },
        },
    }

    return {
        "ilm_policy": ilm_policy,
        "dns_template": dns_template,
    }


def _build_ssl_context(ca_cert: str | None) -> Any:
    """Build verified SSLContext compatible with Python 3.13+/OpenSSL 3 internal Elastic CA certs."""
    if not ca_cert or not Path(ca_cert).exists():
        return False
    ctx = ssl.create_default_context(cafile=str(ca_cert))
    strict_flag = getattr(ssl, "VERIFY_X509_STRICT", 0)
    if strict_flag:
        ctx.verify_flags &= ~strict_flag
    return ctx


def _ensure_mcp_api_key_dns_read(client: httpx.Client, es_url: str, key_name: str = "jarvis_mcp_agent") -> None:
    """Ensure active jarvis_mcp_agent API key has read/monitor privilege on logs-network.dns-*."""
    resp = client.get(f"{es_url}/_security/api_key", params={"name": key_name, "with_limited_by": "true"})
    if resp.status_code != 200:
        print(f"[API KEY] Could not inspect {key_name} (HTTP {resp.status_code}); skipping privilege check.")
        return
    keys = [k for k in resp.json().get("api_keys", []) if not k.get("invalidated")]
    if not keys:
        print(f"[API KEY] No active API key named '{key_name}' found; skipping.")
        return

    active = keys[0]
    role_descriptors = active.get("role_descriptors") or {}
    already_covered = False
    for role in role_descriptors.values():
        for idx_entry in role.get("indices", []):
            names = idx_entry.get("names", [])
            privs = set(idx_entry.get("privileges", []))
            if any(p in names for p in ("logs-network.dns-*", "logs-network.*", "*")) and (
                "read" in privs or "all" in privs
            ):
                already_covered = True
                break

    if already_covered:
        print(f"[API KEY] '{key_name}' already has read access to logs-network.dns-*.")
        return

    first_role = next(iter(role_descriptors.values()), None)
    if first_role is None:
        return
    first_role.setdefault("indices", []).append(
        {
            "names": ["logs-network.dns-*"],
            "privileges": ["read", "monitor", "view_index_metadata"],
            "allow_restricted_indices": False,
        }
    )
    put_resp = client.put(
        f"{es_url}/_security/api_key/{active['id']}",
        json={"role_descriptors": role_descriptors},
    )
    print(f"[API KEY] Updated '{key_name}' with logs-network.dns-* read -> HTTP {put_resp.status_code}: {put_resp.text}")


def apply_to_live_siem(
    es_url: str,
    kibana_url: str,
    username: str,
    password: str,
    ca_cert: str | None,
    ndjson_path: Path,
) -> None:
    verify: Any = _build_ssl_context(ca_cert)
    payloads = get_dns_ilm_and_template_payloads()

    with httpx.Client(auth=(username, password), verify=verify, timeout=20.0) as client:
        # 1. Put 30-day ILM policy
        r1 = client.put(f"{es_url}/_ilm/policy/jarvis-dns-30d-policy", json=payloads["ilm_policy"])
        print(f"[ILM] jarvis-dns-30d-policy -> HTTP {r1.status_code}: {r1.text}")
        r1.raise_for_status()

        # 2. Put composable ECS data-stream template
        r2 = client.put(f"{es_url}/_index_template/jarvis-dns-template", json=payloads["dns_template"])
        print(f"[TEMPLATE] jarvis-dns-template -> HTTP {r2.status_code}: {r2.text}")
        r2.raise_for_status()

        # 3. Ensure jarvis_mcp_agent API key can read logs-network.dns-*
        _ensure_mcp_api_key_dns_read(client, es_url)

        # 4. Import Kibana Data View & Saved Search
        with ndjson_path.open("rb") as fh:
            r3 = client.post(
                f"{kibana_url}/api/saved_objects/_import?overwrite=true",
                headers={"kbn-xsrf": "true"},
                files={"file": (ndjson_path.name, fh, "application/ndjson")},
            )
        print(f"[KIBANA IMPORT] {ndjson_path.name} -> HTTP {r3.status_code}: {r3.text}")
        r3.raise_for_status()
        print(f"\n[+] Central DNS Discover view live at: {kibana_url}/app/discover#/view/search-central-dns-queries")


def main() -> None:
    parser = argparse.ArgumentParser(description="Setup Jarvis Central DNS 30d ILM, ECS Template & Kibana View")
    parser.add_argument("--export-only", action="store_true", help="Export NDJSON file only (no cluster API calls)")
    parser.add_argument("--apply", action="store_true", help="Apply ILM, index template, MCP key grant & Kibana view")
    parser.add_argument("--es-host", default=os.getenv("ELASTIC_HOST", "10.0.0.20"))
    parser.add_argument("--es-port", default=os.getenv("ELASTIC_PORT", "9200"))
    parser.add_argument("--kibana-port", default=os.getenv("KIBANA_PORT", "5601"))
    parser.add_argument("--scheme", default="https" if os.getenv("ELASTIC_USE_SSL", "true").lower() == "true" else "http")
    parser.add_argument("--user", default="elastic")
    parser.add_argument("--elastic-password", default=os.getenv("ELASTIC_PASSWORD", ""))
    parser.add_argument("--ca-cert", default=str(ROOT_DIR / "mcp-server" / "certs" / "ca.crt"))
    args = parser.parse_args()

    out = export_ndjson()
    print(f"[+] Exported Kibana 8.17 Central DNS NDJSON -> {out}")

    if args.apply and not args.export_only:
        if not args.elastic_password:
            raise SystemExit("[!] Provide --elastic-password or set ELASTIC_PASSWORD in .env to apply ILM & template.")
        es_url = f"{args.scheme}://{args.es_host}:{args.es_port}"
        kibana_url = f"{args.scheme}://{args.es_host}:{args.kibana_port}"
        apply_to_live_siem(
            es_url=es_url,
            kibana_url=kibana_url,
            username=args.user,
            password=args.elastic_password,
            ca_cert=args.ca_cert,
            ndjson_path=out,
        )


if __name__ == "__main__":
    main()
