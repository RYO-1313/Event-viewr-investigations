# Event Viewer Investigations

> **Personal SOC L1 Learning Project** — Attack simulations I run in an isolated lab, written up as investigation case files.

---

## Purpose

I'm a student learning **SOC Level 1 investigation**. This repository is where I keep that practice work. For each case I:
- Run an attack simulation against an isolated lab target (Windows/FlareVM)
- Pull the telemetry from Event Viewer, Sysmon, and other logs on the victim
- Write up what I looked at, how I reasoned through it, and where I got stuck or corrected myself
- Map the observed behavior to **MITRE ATT&CK** techniques
- Note what I'd check next time and what logging gaps still need fixing

---

## Lab Environment

| Component | Details |
|-----------|---------|
| **Attacker** | Kali Linux (VM) |
| **Target** | FlareVM (Windows 10/11, hardened for malware analysis) |
| **Network** | Isolated host-only / NAT network (192.168.57.0/24) |
| **Telemetry** | Windows Event Logs (Security, System, Application), Sysmon (v14+), PowerShell Operational |

---

## Case Files

| # | Case Folder | Attack Chain | Key Techniques |
|---|-------------|--------------|----------------|
| 01 | [`brute force + reg key persistence`](./brute%20force%20%2B%20reg%20key%20persistence/) | RDP brute force → Registry RunOnce persistence | T1110.001, T1021.001, T1547.001 |
| 02 | [`ssh brute force + schtask persistence`](./ssh%20brute%20force%20%2B%20schtask%20persistence/) | SSH brute force → PowerShell discovery → SYSTEM scheduled task | T1110.001, T1021.004, T1059.001, T1053.005 |
| 03 | [`Local Account creation + priv escalaton`](./Local%20Account%20creation%20%2B%20priv%20escalaton/) | Insider creates admin account → Startup folder persistence | T1136.001, T1098, T1078.003, T1547.001 |

> Each case contains:
> - **`readme.md`** — Personal investigation write-up (first-person, evidence inline)
> - **`report.md`** — Formal case report (timeline, MITRE mapping, containment, detection improvements)
> - **`screenshots/`** — Evidence with descriptive, ordered filenames

---

## Investigation Methodology

Every case follows a consistent SOC L1 workflow:

1. **Alert Triage** — What triggered attention? (failed logons, anomalous process, etc.)
2. **Timeline Reconstruction** — Correlate Event IDs across Security, Sysmon, PowerShell logs
3. **Attribution** — Identify compromised account, source IP, workstation name, auth protocol
4. **Impact Assessment** — What did the attacker *do* after access? (persistence, discovery, collection)
5. **MITRE Mapping** — Tag each observed behavior to ATT&CK tactic + technique
6. **Containment & Eradication Notes** — Recommended immediate actions
7. **Detection Improvement** — Sigma/Elastic/KQL rules or logging gaps to address

---

## MITRE ATT&CK Reference

All mappings use **MITRE ATT&CK v16** (Enterprise Matrix). Technique IDs are linked to their official pages.

---

## Disclaimer

> **All activities were performed in a fully isolated, controlled lab environment owned and operated by me.**  
> No production systems, third-party networks, or unauthorized targets were involved.  
> This repository is for educational and portfolio purposes only.

---

## Contact

Built as part of my SOC analyst skill development. Feedback, corrections, or collaboration ideas welcome.