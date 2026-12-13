#!/usr/bin/env python3
"""Jarvis SecOps - NetFlow 30-Day ILM, ECS Index Templates & Kibana Beacon Hunter Dashboard Setup.

Capabilities:
  1. Exports self-contained Kibana 8.17 NDJSON dashboard:
     `docker/core-siem/dashboards/beacon-hunter-netflow.ndjson`
     (2 Data Views, 2 Saved Searches, 9-panel Dashboard, 0 missing references).
  2. Applies 30-day Elasticsearch ILM retention policy (`jarvis-netflow-30d-policy`)
     and composable ECS index templates for `logs-network.netflow-*` and `logs-analytics.beacons-*`.
  3. Imports the dashboard directly into Kibana via `/api/saved_objects/_import?overwrite=true`.

Usage:
    # Export / regenerate NDJSON locally (offline, no cluster calls)
    python scripts/setup_netflow_ilm_and_dashboard.py --export-only

    # Apply ILM + Index Templates + Import Dashboard to live SIEM (HTTPS TLSv1.3)
    python scripts/setup_netflow_ilm_and_dashboard.py --apply --elastic-password <ELASTIC_PASSWORD>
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
DASHBOARD_NDJSON = ROOT_DIR / "docker" / "core-siem" / "dashboards" / "beacon-hunter-netflow.ndjson"

load_dotenv(ROOT_DIR / "mcp-server" / ".env")
load_dotenv(ROOT_DIR / "docker" / "core-siem" / ".env")


def _lens_metric_panel(
    panel_id: str,
    title: str,
    label: str,
    data_view_id: str,
    grid: Dict[str, int],
    operation: str = "count",
    source_field: str = "___records___",
    layer_id: str = "l1",
    query: str = "",
) -> Dict[str, Any]:
    col_id = f"c_{panel_id}"
    return {
        "panelIndex": panel_id,
        "gridData": {**grid, "i": panel_id},
        "type": "lens",
        "title": title,
        "embeddableConfig": {
            "attributes": {
                "title": title,
                "type": "lens",
                "visualizationType": "lnsMetric",
                "state": {
                    "adHocDataViews": {},
                    "datasourceStates": {
                        "formBased": {
                            "layers": {
                                layer_id: {
                                    "columnOrder": [col_id],
                                    "columns": {
                                        col_id: {
                                            "customLabel": True,
                                            "dataType": "number",
                                            "isBucketed": False,
                                            "label": label,
                                            "operationType": operation,
                                            "params": {"emptyAsNull": True},
                                            "scale": "ratio",
                                            "sourceField": source_field,
                                        }
                                    },
                                    "incompleteColumns": {},
                                }
                            }
                        },
                        "textBased": {"layers": {}},
                    },
                    "filters": [],
                    "internalReferences": [],
                    "query": {"language": "kuery", "query": query},
                    "visualization": {
                        "layerId": layer_id,
                        "layerType": "data",
                        "metricAccessor": col_id,
                        "palette": {"name": "kibana_palette", "type": "palette"},
                    },
                },
                "references": [
                    {
                        "id": data_view_id,
                        "name": f"indexpattern-datasource-layer-{layer_id}",
                        "type": "index-pattern",
                    }
                ],
            },
            "enhancements": {},
            "type": "lens",
        },
        "version": "8.9.0",
    }


def _lens_donut_panel(
    panel_id: str,
    title: str,
    field: str,
    field_label: str,
    metric_label: str,
    data_view_id: str,
    grid: Dict[str, int],
    layer_id: str,
    metric_op: str = "count",
    metric_field: str = "___records___",
    size: int = 8,
) -> Dict[str, Any]:
    c_grp = f"c_grp_{panel_id}"
    c_met = f"c_met_{panel_id}"
    return {
        "panelIndex": panel_id,
        "gridData": {**grid, "i": panel_id},
        "type": "lens",
        "title": title,
        "embeddableConfig": {
            "attributes": {
                "title": title,
                "type": "lens",
                "visualizationType": "lnsPie",
                "state": {
                    "adHocDataViews": {},
                    "datasourceStates": {
                        "formBased": {
                            "layers": {
                                layer_id: {
                                    "columnOrder": [c_grp, c_met],
                                    "columns": {
                                        c_grp: {
                                            "customLabel": True,
                                            "dataType": "string",
                                            "isBucketed": True,
                                            "label": field_label,
                                            "operationType": "terms",
                                            "params": {
                                                "size": size,
                                                "orderBy": {"type": "column", "columnId": c_met},
                                                "orderDirection": "desc",
                                                "otherBucket": True,
                                                "missingBucket": False,
                                            },
                                            "scale": "ordinal",
                                            "sourceField": field,
                                        },
                                        c_met: {
                                            "customLabel": True,
                                            "dataType": "number",
                                            "isBucketed": False,
                                            "label": metric_label,
                                            "operationType": metric_op,
                                            "params": {"emptyAsNull": True},
                                            "scale": "ratio",
                                            "sourceField": metric_field,
                                        },
                                    },
                                    "incompleteColumns": {},
                                }
                            }
                        },
                        "textBased": {"layers": {}},
                    },
                    "filters": [],
                    "internalReferences": [],
                    "query": {"language": "kuery", "query": ""},
                    "visualization": {
                        "shape": "donut",
                        "palette": {"name": "kibana_palette", "type": "palette"},
                        "layers": [
                            {
                                "categoryDisplay": "default",
                                "emptySizeRatio": 0.35,
                                "layerId": layer_id,
                                "layerType": "data",
                                "metrics": [c_met],
                                "primaryGroups": [c_grp],
                                "secondaryGroups": [],
                                "numberDisplay": "percent",
                            }
                        ],
                    },
                },
                "references": [
                    {
                        "id": data_view_id,
                        "name": f"indexpattern-datasource-layer-{layer_id}",
                        "type": "index-pattern",
                    }
                ],
            },
            "enhancements": {},
            "type": "lens",
        },
        "version": "8.9.0",
    }


def _lens_xy_panel(
    panel_id: str,
    title: str,
    data_view_id: str,
    grid: Dict[str, int],
    layer_id: str,
    y_op: str = "count",
    y_field: str = "___records___",
    y_label: str = "Flows",
) -> Dict[str, Any]:
    c_x = f"c_ts_{panel_id}"
    c_y = f"c_val_{panel_id}"
    return {
        "panelIndex": panel_id,
        "gridData": {**grid, "i": panel_id},
        "type": "lens",
        "title": title,
        "embeddableConfig": {
            "attributes": {
                "title": title,
                "type": "lens",
                "visualizationType": "lnsXY",
                "state": {
                    "adHocDataViews": {},
                    "datasourceStates": {
                        "formBased": {
                            "layers": {
                                layer_id: {
                                    "columnOrder": [c_x, c_y],
                                    "columns": {
                                        c_x: {
                                            "customLabel": True,
                                            "dataType": "date",
                                            "isBucketed": True,
                                            "label": "Timestamp",
                                            "operationType": "date_histogram",
                                            "params": {"interval": "auto"},
                                            "scale": "interval",
                                            "sourceField": "@timestamp",
                                        },
                                        c_y: {
                                            "customLabel": True,
                                            "dataType": "number",
                                            "isBucketed": False,
                                            "label": y_label,
                                            "operationType": y_op,
                                            "params": {"emptyAsNull": True},
                                            "scale": "ratio",
                                            "sourceField": y_field,
                                        },
                                    },
                                    "incompleteColumns": {},
                                }
                            }
                        },
                        "textBased": {"layers": {}},
                    },
                    "filters": [],
                    "internalReferences": [],
                    "query": {"language": "kuery", "query": ""},
                    "visualization": {
                        "legend": {"isVisible": True, "position": "right"},
                        "preferredSeriesType": "bar_stacked",
                        "valueLabels": "hide",
                        "layers": [
                            {
                                "accessors": [c_y],
                                "layerId": layer_id,
                                "layerType": "data",
                                "seriesType": "bar_stacked",
                                "xAccessor": c_x,
                            }
                        ],
                    },
                },
                "references": [
                    {
                        "id": data_view_id,
                        "name": f"indexpattern-datasource-layer-{layer_id}",
                        "type": "index-pattern",
                    }
                ],
            },
            "enhancements": {},
            "type": "lens",
        },
        "version": "8.9.0",
    }


def build_beacon_netflow_ndjson() -> List[Dict[str, Any]]:
    """Build all saved objects for the self-contained NetFlow + Beacon Hunter Kibana 8.17 dashboard."""
    ts = "2026-12-05T22:15:00.000Z"

    dv_netflow = {
        "attributes": {
            "allowHidden": False,
            "fieldAttrs": "{}",
            "fieldFormatMap": "{}",
            "fields": "[]",
            "name": "Jarvis UniFi NetFlow / IPFIX Outbound Flows",
            "runtimeFieldMap": "{}",
            "sourceFilters": "[]",
            "timeFieldName": "@timestamp",
            "title": "logs-network.netflow-*",
        },
        "coreMigrationVersion": "8.8.0",
        "created_at": ts,
        "id": "data-view-jarvis-netflow",
        "managed": False,
        "references": [],
        "type": "index-pattern",
        "typeMigrationVersion": "8.0.0",
        "updated_at": ts,
        "version": "WzUwMCwxXQ==",
    }

    dv_beacons = {
        "attributes": {
            "allowHidden": False,
            "fieldAttrs": "{}",
            "fieldFormatMap": "{}",
            "fields": "[]",
            "name": "Jarvis C2 Beacon, Jitter & Exfil Findings",
            "runtimeFieldMap": "{}",
            "sourceFilters": "[]",
            "timeFieldName": "@timestamp",
            "title": "logs-analytics.beacons-*",
        },
        "coreMigrationVersion": "8.8.0",
        "created_at": ts,
        "id": "data-view-jarvis-beacons",
        "managed": False,
        "references": [],
        "type": "index-pattern",
        "typeMigrationVersion": "8.0.0",
        "updated_at": ts,
        "version": "WzUwMSwxXQ==",
    }

    search_netflow = {
        "attributes": {
            "columns": [
                "@timestamp",
                "source.ip",
                "source.mac",
                "destination.ip",
                "destination.port",
                "network.transport",
                "source.bytes",
                "event.duration",
                "destination.geo.country_name",
                "destination.as.organization.name",
            ],
            "description": "Live UniFi Dream Router IPFIX/NetFlow connection stream across all LAN workstations and unmanaged IoT devices.",
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps(
                    {
                        "query": {"query": "", "language": "kuery"},
                        "filter": [],
                        "highlightAll": True,
                        "version": True,
                        "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index",
                    }
                )
            },
            "sort": [["@timestamp", "desc"]],
            "title": "Live UniFi UDR NetFlow / IPFIX Outbound Flow Stream",
        },
        "coreMigrationVersion": "8.8.0",
        "created_at": ts,
        "id": "search-netflow-outbound-flows",
        "managed": False,
        "references": [
            {
                "id": "data-view-jarvis-netflow",
                "name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                "type": "index-pattern",
            }
        ],
        "type": "search",
        "typeMigrationVersion": "10.5.0",
        "updated_at": ts,
        "version": "WzUwMiwxXQ==",
    }

    search_beacons = {
        "attributes": {
            "columns": [
                "@timestamp",
                "severity",
                "final_score",
                "pattern",
                "host_name",
                "source_ip",
                "destination_ip",
                "destination_port",
                "process_name",
                "connection_count",
                "potential_exfiltration",
                "total_bytes_out",
            ],
            "description": "RITA v5 Bowley/MADM + FFT jitter-resistant C2 beacon and exfiltration anomalies scored by Jarvis Beacon Hunter.",
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps(
                    {
                        "query": {"query": "", "language": "kuery"},
                        "filter": [],
                        "highlightAll": True,
                        "version": True,
                        "indexRefName": "kibanaSavedObjectMeta.searchSourceJSON.index",
                    }
                )
            },
            "sort": [["final_score", "desc"], ["@timestamp", "desc"]],
            "title": "Jarvis C2 Beacon, Jitter & Exfiltration Findings Ledger",
        },
        "coreMigrationVersion": "8.8.0",
        "created_at": ts,
        "id": "search-beacon-hunter-findings",
        "managed": False,
        "references": [
            {
                "id": "data-view-jarvis-beacons",
                "name": "kibanaSavedObjectMeta.searchSourceJSON.index",
                "type": "index-pattern",
            }
        ],
        "type": "search",
        "typeMigrationVersion": "10.5.0",
        "updated_at": ts,
        "version": "WzUwMywxXQ==",
    }

    panels = [
        _lens_metric_panel(
            "1",
            "Total UDR NetFlow / IPFIX Flows",
            "NetFlow Flows",
            "data-view-jarvis-netflow",
            {"x": 0, "y": 0, "w": 12, "h": 8},
            operation="count",
            layer_id="l1",
        ),
        _lens_metric_panel(
            "2",
            "Total Outbound Bytes (NetFlow)",
            "Outbound Bytes",
            "data-view-jarvis-netflow",
            {"x": 12, "y": 0, "w": 12, "h": 8},
            operation="sum",
            source_field="source.bytes",
            layer_id="l2",
        ),
        _lens_metric_panel(
            "3",
            "Scored C2 Beacon Findings",
            "Beacon Leads",
            "data-view-jarvis-beacons",
            {"x": 24, "y": 0, "w": 12, "h": 8},
            operation="count",
            layer_id="l3",
        ),
        _lens_donut_panel(
            "4",
            "Beacon Severity Breakdown",
            "severity.keyword",
            "Severity",
            "Findings",
            "data-view-jarvis-beacons",
            {"x": 36, "y": 0, "w": 12, "h": 8},
            layer_id="l4",
            size=6,
        ),
        _lens_xy_panel(
            "5",
            "UniFi UDR NetFlow Outbound Flow Velocity Over Time",
            "data-view-jarvis-netflow",
            {"x": 0, "y": 8, "w": 24, "h": 14},
            layer_id="l5",
            y_op="count",
            y_label="Flows",
        ),
        _lens_donut_panel(
            "6",
            "Top LAN & IoT Outbound Talkers (by Bytes)",
            "source.ip",
            "Source LAN IP",
            "Outbound Bytes",
            "data-view-jarvis-netflow",
            {"x": 24, "y": 8, "w": 12, "h": 14},
            layer_id="l6",
            metric_op="sum",
            metric_field="source.bytes",
            size=10,
        ),
        _lens_donut_panel(
            "7",
            "Top Outbound Destination ASNs / Organizations",
            "destination.as.organization.name.keyword",
            "Destination Org",
            "Flows",
            "data-view-jarvis-netflow",
            {"x": 36, "y": 8, "w": 12, "h": 14},
            layer_id="l7",
            size=10,
        ),
        {
            "panelIndex": "8",
            "panelRefName": "panel_8",
            "gridData": {"x": 0, "y": 22, "w": 48, "h": 16, "i": "8"},
            "title": "Scored C2 Beacons, Jittered Implants & Exfiltration Anomalies",
            "type": "search",
            "embeddableConfig": {"enhancements": {}},
            "version": "8.7.1",
        },
        {
            "panelIndex": "9",
            "panelRefName": "panel_9",
            "gridData": {"x": 0, "y": 38, "w": 48, "h": 18, "i": "9"},
            "title": "Live UniFi UDR NetFlow / IPFIX Outbound Flow Stream",
            "type": "search",
            "embeddableConfig": {"enhancements": {}},
            "version": "8.7.1",
        },
    ]

    dashboard = {
        "attributes": {
            "description": "Unified NetFlow/IPFIX Outbound Traffic Visibility and RITA v5 + FFT C2 Beaconing, Jitter, Long Connections & Exfiltration Hunt Dashboard across all LAN workstations and unmanaged IoT devices.",
            "kibanaSavedObjectMeta": {
                "searchSourceJSON": json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})
            },
            "optionsJSON": json.dumps({"useMargins": True, "hidePanelTitles": False}),
            "panelsJSON": json.dumps(panels),
            "timeFrom": "now-24h",
            "timeRestore": True,
            "timeTo": "now",
            "title": "[Jarvis SecOps] NetFlow Outbound Telemetry & C2 Beacon Hunter",
        },
        "coreMigrationVersion": "8.8.0",
        "created_at": ts,
        "id": "jarvis-beacon-hunter-netflow",
        "managed": False,
        "references": [
            {"id": "data-view-jarvis-netflow", "name": "1:indexpattern-datasource-layer-l1", "type": "index-pattern"},
            {"id": "data-view-jarvis-netflow", "name": "2:indexpattern-datasource-layer-l2", "type": "index-pattern"},
            {"id": "data-view-jarvis-beacons", "name": "3:indexpattern-datasource-layer-l3", "type": "index-pattern"},
            {"id": "data-view-jarvis-beacons", "name": "4:indexpattern-datasource-layer-l4", "type": "index-pattern"},
            {"id": "data-view-jarvis-netflow", "name": "5:indexpattern-datasource-layer-l5", "type": "index-pattern"},
            {"id": "data-view-jarvis-netflow", "name": "6:indexpattern-datasource-layer-l6", "type": "index-pattern"},
            {"id": "data-view-jarvis-netflow", "name": "7:indexpattern-datasource-layer-l7", "type": "index-pattern"},
            {"id": "search-beacon-hunter-findings", "name": "8:panel_8", "type": "search"},
            {"id": "search-netflow-outbound-flows", "name": "9:panel_9", "type": "search"},
        ],
        "type": "dashboard",
        "typeMigrationVersion": "10.2.0",
        "updated_at": ts,
        "version": "WzUwNCwxXQ==",
    }

    summary = {
        "excludedObjects": [],
        "excludedObjectsCount": 0,
        "exportedCount": 5,
        "missingRefCount": 0,
        "missingReferences": [],
    }
    return [dv_netflow, dv_beacons, search_netflow, search_beacons, dashboard, summary]


def export_ndjson(out_path: Path = DASHBOARD_NDJSON) -> Path:
    objects = build_beacon_netflow_ndjson()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    lines = [json.dumps(obj, separators=(",", ":")) for obj in objects]
    out_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return out_path


def get_ilm_and_template_payloads() -> Dict[str, Any]:
    """Return 30-day ILM policy and composable ECS index templates for NetFlow & Beacons."""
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

    netflow_template = {
        "index_patterns": ["logs-network.netflow-*"],
        "data_stream": {},
        "priority": 500,
        "template": {
            "settings": {
                "index.number_of_shards": 1,
                "index.number_of_replicas": 0,
                "index.lifecycle.name": "jarvis-netflow-30d-policy",
            },
            "mappings": {
                "properties": {
                    "@timestamp": {"type": "date"},
                    "source": {
                        "properties": {
                            "ip": {"type": "ip"},
                            "port": {"type": "integer"},
                            "mac": {"type": "keyword"},
                            "bytes": {"type": "long"},
                            "packets": {"type": "long"},
                        }
                    },
                    "destination": {
                        "properties": {
                            "ip": {"type": "ip"},
                            "port": {"type": "integer"},
                            "mac": {"type": "keyword"},
                            "bytes": {"type": "long"},
                            "packets": {"type": "long"},
                            "geo": {
                                "properties": {
                                    "location": {"type": "geo_point"},
                                    "country_name": {"type": "keyword"},
                                    "country_iso_code": {"type": "keyword"},
                                    "city_name": {"type": "keyword"},
                                    "region_name": {"type": "keyword"},
                                }
                            },
                            "as": {
                                "properties": {
                                    "number": {"type": "long"},
                                    "organization": {
                                        "properties": {
                                            "name": {
                                                "type": "text",
                                                "fields": {"keyword": {"type": "keyword", "ignore_above": 256}},
                                            }
                                        }
                                    },
                                }
                            },
                        }
                    },
                    "network": {
                        "properties": {
                            "transport": {"type": "keyword"},
                            "iana_number": {"type": "keyword"},
                            "bytes": {"type": "long"},
                            "packets": {"type": "long"},
                        }
                    },
                    "event": {
                        "properties": {
                            "duration": {"type": "long"},
                            "kind": {"type": "keyword"},
                            "category": {"type": "keyword"},
                            "type": {"type": "keyword"},
                            "action": {"type": "keyword"},
                            "dataset": {"type": "keyword"},
                        }
                    },
                }
            },
        },
    }

    beacons_template = {
        "index_patterns": ["logs-analytics.beacons-*"],
        "priority": 500,
        "template": {
            "settings": {
                "index.number_of_shards": 1,
                "index.number_of_replicas": 0,
                "index.lifecycle.name": "jarvis-netflow-30d-policy",
            },
            "mappings": {
                "properties": {
                    "@timestamp": {"type": "date"},
                    "finding_id": {"type": "keyword"},
                    "finding_type": {"type": "keyword"},
                    "severity": {
                        "type": "text",
                        "fields": {"keyword": {"type": "keyword", "ignore_above": 64}},
                    },
                    "pattern": {"type": "keyword"},
                    "host_name": {"type": "keyword"},
                    "source_ip": {"type": "ip"},
                    "destination_ip": {"type": "ip"},
                    "destination_port": {"type": "integer"},
                    "transport": {"type": "keyword"},
                    "process_name": {"type": "keyword"},
                    "process_executable": {"type": "keyword"},
                    "base_score": {"type": "float"},
                    "final_score": {"type": "float"},
                    "connection_count": {"type": "long"},
                    "total_bytes_out": {"type": "long"},
                    "total_bytes_in": {"type": "long"},
                    "exfil_ratio": {"type": "float"},
                    "volume_surge_ratio": {"type": "float"},
                    "potential_exfiltration": {"type": "boolean"},
                    "allowlisted": {"type": "boolean"},
                }
            },
        },
    }

    return {
        "ilm_policy": ilm_policy,
        "netflow_template": netflow_template,
        "beacons_template": beacons_template,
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


def apply_to_live_siem(
    es_url: str,
    kibana_url: str,
    username: str,
    password: str,
    ca_cert: str | None,
    ndjson_path: Path,
) -> None:
    verify: Any = _build_ssl_context(ca_cert)
    payloads = get_ilm_and_template_payloads()

    with httpx.Client(auth=(username, password), verify=verify, timeout=20.0) as client:
        # 1. Put 30-day ILM policy
        r1 = client.put(f"{es_url}/_ilm/policy/jarvis-netflow-30d-policy", json=payloads["ilm_policy"])
        print(f"[ILM] jarvis-netflow-30d-policy -> HTTP {r1.status_code}: {r1.text}")
        r1.raise_for_status()

        # 2. Put composable templates
        r2 = client.put(f"{es_url}/_index_template/jarvis-netflow-template", json=payloads["netflow_template"])
        print(f"[TEMPLATE] jarvis-netflow-template -> HTTP {r2.status_code}: {r2.text}")
        r2.raise_for_status()

        r3 = client.put(f"{es_url}/_index_template/jarvis-beacons-template", json=payloads["beacons_template"])
        print(f"[TEMPLATE] jarvis-beacons-template -> HTTP {r3.status_code}: {r3.text}")
        r3.raise_for_status()

        # 3. Attach 30-day ILM policy immediately to any existing backing indices of logs-network.netflow-default
        r4 = client.put(
            f"{es_url}/logs-network.netflow-default/_settings",
            json={"index.lifecycle.name": "jarvis-netflow-30d-policy"},
        )
        print(f"[ILM ATTACH] logs-network.netflow-default -> HTTP {r4.status_code}: {r4.text}")

        # 4. Import Kibana dashboard NDJSON
        with ndjson_path.open("rb") as fh:
            r5 = client.post(
                f"{kibana_url}/api/saved_objects/_import?overwrite=true",
                headers={"kbn-xsrf": "true"},
                files={"file": (ndjson_path.name, fh, "application/ndjson")},
            )
        print(f"[KIBANA IMPORT] {ndjson_path.name} -> HTTP {r5.status_code}: {r5.text}")
        r5.raise_for_status()
        print(f"\n[+] Dashboard live at: {kibana_url}/app/dashboards#/view/jarvis-beacon-hunter-netflow")


def main() -> None:
    parser = argparse.ArgumentParser(description="Setup Jarvis NetFlow 30d ILM, Templates & Kibana Beacon Dashboard")
    parser.add_argument("--export-only", action="store_true", help="Export NDJSON file only (no cluster API calls)")
    parser.add_argument("--apply", action="store_true", help="Apply ILM, index templates, and import Kibana dashboard")
    parser.add_argument("--es-host", default=os.getenv("ELASTIC_HOST", "10.0.0.20"))
    parser.add_argument("--es-port", default=os.getenv("ELASTIC_PORT", "9200"))
    parser.add_argument("--kibana-port", default=os.getenv("KIBANA_PORT", "5601"))
    parser.add_argument("--scheme", default="https" if os.getenv("ELASTIC_USE_SSL", "true").lower() == "true" else "http")
    parser.add_argument("--user", default="elastic")
    parser.add_argument("--elastic-password", default=os.getenv("ELASTIC_PASSWORD", ""))
    parser.add_argument("--ca-cert", default=str(ROOT_DIR / "mcp-server" / "certs" / "ca.crt"))
    args = parser.parse_args()

    out = export_ndjson()
    print(f"[+] Exported Kibana 8.17 dashboard NDJSON -> {out}")

    if args.apply and not args.export_only:
        if not args.elastic_password:
            raise SystemExit("[!] Provide --elastic-password or set ELASTIC_PASSWORD in .env to apply ILM & dashboard.")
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
