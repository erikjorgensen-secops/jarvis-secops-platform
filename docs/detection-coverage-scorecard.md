# Jarvis SecOps — Purple-Team MITRE ATT&CK Detection Coverage Scorecard

- **Run ID:** `eab261da` | **Timestamp:** `2026-12-28T19:34:54.630962+00:00`
- **Replay Isolation:** Ephemeral indices `winlogbeat-purple-tp-eab261da, winlogbeat-purple-tn-eab261da` | **Teardown Clean:** `True`
- **Synthetic Events Replayed:** `37` True Positive + `28` True Negative raw ECS events

## Executive Summary

| Metric | Count / Rate |
| :--- | :--- |
| **Total Deployed Rules Tested** | `26` |
| **PASS (Rule Valid + Live Telemetry Active)** | `24` (`92.3%`) |
| **TELEMETRY BLIND SPOT (Rule Valid, Host Event ID/Field Missing)** | `2` |
| **Rule Logic Valid Rate (TP=Hit, TN=Miss)** | `26 / 26` (`100.0%`) |
| **FAIL (Rule Logic / Mapping Mismatch)** | `0` |
| **FP RISK (Benign Lookalike Triggered)** | `0` |

## Rule-by-Rule Validation Matrix

| Verdict | Rule Name | Type | Sev | MITRE Tactic | Techniques | TP | TN | Missing Live Telemetry |
| :--- | :--- | :--- | :--- | :--- | :--- | :---: | :---: | :--- |
| ✅ PASS | [Jarvis] PowerShell Suspicious Script with Audio Capture Capabilities | `query` | `high` | Collection, Execution, Discovery | `T1123, T1059, T1106, T1120` | HIT | MISS | None |
| ✅ PASS | [Jarvis] PowerShell Keylogging Script | `query` | `high` | Collection, Execution | `T1056, T1059, T1106` | HIT | MISS | None |
| ✅ PASS | [Jarvis] PowerShell Suspicious Script with Screenshot Capabilities | `query` | `high` | Collection, Execution | `T1113, T1059` | HIT | MISS | None |
| ✅ PASS | [Jarvis] Network Activity to a Suspicious Top Level Domain | `eql` | `high` | Command and Control, Defense Evasion | `T1071, T1127, T1218` | HIT | MISS | None |
| ✅ PASS | [Jarvis] Potential File Download via a Headless Browser | `eql` | `high` | Command and Control | `T1105` | HIT | MISS | None |
| ✅ PASS | [Jarvis] Outlook Home Page Registry Modification | `eql` | `high` | Command and Control, Persistence | `T1071, T1112, T1137` | HIT | MISS | None |
| ✅ PASS | [Jarvis] Potential Remote Desktop Tunneling Detected | `eql` | `high` | Command and Control, Lateral Movement | `T1572, T1021` | HIT | MISS | None |
| ✅ PASS | [Jarvis] Potential REMCOS Trojan Execution | `eql` | `high` | Command and Control, Defense Evasion, Persistence | `T1219, T1070, T1547` | HIT | MISS | None |
| ✅ PASS | [Jarvis] NetSupport Manager Execution from an Unusual Path | `eql` | `high` | Command and Control | `T1219` | HIT | MISS | None |
| ✅ PASS | [Jarvis] Attempt to Establish VScode Remote Tunnel | `eql` | `medium` | Command and Control | `T1219` | HIT | MISS | None |
| ✅ PASS | [Jarvis] Browser Process Spawned from an Unusual Parent | `eql` | `high` | Credential Access, Collection | `T1539, T1555, T1185` | HIT | MISS | None |
| ✅ PASS | [Jarvis] Potential Credential Access via Windows Utilities | `eql` | `high` | Credential Access, Defense Evasion | `T1003, T1218` | HIT | MISS | None |
| ✅ PASS | [Jarvis] NTDS or SAM Database File Copied | `eql` | `high` | Credential Access | `T1003` | HIT | MISS | None |
| ⚠️ BLIND SPOT | [Jarvis] Potential Credential Access via Trusted Developer Utility | `eql` | `high` | Credential Access, Defense Evasion | `T1003, T1555, T1127` | HIT | MISS | EID: 7 |
| ⚠️ BLIND SPOT | [Jarvis] Untrusted DLL Loaded by Azure AD Connect Authentication Agent | `eql` | `high` | Credential Access, Defense Evasion | `T1003, T1556, T1574` | HIT | MISS | EID: 7 |
| ✅ PASS | [Jarvis] Mimikatz Memssp Log File Detected | `eql` | `high` | Credential Access, Persistence | `T1003, T1556, T1547` | HIT | MISS | None |
| ✅ PASS | [Jarvis] Potential Invoke-Mimikatz PowerShell Script | `query` | `critical` | Credential Access, Defense Evasion, Lateral Movement | `T1003, T1555, T1649, T1558, T1550` | HIT | MISS | None |
| ✅ PASS | [Jarvis] Modification of WDigest Security Provider | `eql` | `high` | Credential Access, Defense Evasion | `T1003, T1112` | HIT | MISS | None |
| ✅ PASS | [Jarvis] PowerShell Invoke-NinjaCopy script | `query` | `high` | Credential Access, Execution, Defense Evasion | `T1003, T1059, T1006` | HIT | MISS | None |
| ✅ PASS | [Jarvis] Potential Local NTLM Relay via HTTP | `eql` | `high` | Credential Access, Defense Evasion | `T1187, T1212, T1557, T1218` | HIT | MISS | None |
| ✅ PASS | [Jarvis] Unusual Executable File Creation by a System Critical Process | `eql` | `high` | Defense Evasion, Execution, Privilege Escalation | `T1211, T1203, T1068` | HIT | MISS | None |
| ✅ PASS | [Jarvis] Conhost Spawned By Suspicious Parent Process | `eql` | `high` | Execution, Defense Evasion, Privilege Escalation | `T1059, T1036, T1055` | HIT | MISS | None |
| ✅ PASS | [Jarvis] High Number of Process and/or Service Terminations | `threshold` | `medium` | Impact, Defense Evasion | `T1489, T1562` | HIT | MISS | None |
| ✅ PASS | [Jarvis] First Time Seen Removable Device | `new_terms` | `low` | Initial Access, Exfiltration | `T1091, T1052` | HIT | MISS | None |
| ✅ PASS | [Jarvis] Microsoft Exchange Worker Spawning Suspicious Processes | `eql` | `high` | Initial Access, Execution, Persistence | `T1190, T1059, T1505` | HIT | MISS | None |
| ✅ PASS | [Jarvis] Threat Intel IP Indicator Match (UniFi, Sysmon & Linux Fleet) | `threat_match` | `high` | Command and Control | `T1071` | HIT | MISS | None |

## Actionable Telemetry Blind Spots

- **[Jarvis] Potential Credential Access via Trusted Developer Utility** (`credential_access_credential_dumping_msbuild.json`): Requires Sysmon Event ID 7 (ImageLoad) for MSBuild.exe loading vaultcli.dll/SAMLib.dll (often disabled in default SwiftOnSecurity Sysmon configs).
- **[Jarvis] Untrusted DLL Loaded by Azure AD Connect Authentication Agent** (`credential_access_imageload_azureadconnectauthsvc.json`): Requires Sysmon Event ID 7 (ImageLoad); note Azure AD Connect is only relevant if deployed in your environment.
