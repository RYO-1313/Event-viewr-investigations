# Case 001: RDP Brute Force → Registry RunOnce Persistence

**Classification:** Confirmed Intrusion  
**Severity:** High  
**Status:** Closed — Contained & Documented  
**Analyst:** SOC L1 Trainee (Lab Environment)  
**Date:** 2025-12-06  
**Target Host:** `WIN-FLAREVM` (192.168.57.3) — FlareVM Windows 10/11  
**Attacker Host:** `KALI-ATTACKER` (192.168.57.5) — Kali Linux

---

## Executive Summary

A successful **RDP password spraying / brute force attack** compromised the local account `user` on `WIN-FLAREVM`. Post-exploitation, the threat actor established **persistence via a Registry RunOnce key** (`HKCU\...\RunOnce\SysHealthCheck`) pointing to a non-existent payload in `C:\Windows\Temp\`. The intrusion was detected via **Security Event Log correlation (4625 → 4624)** and confirmed via **Sysmon Event ID 13 (Registry value set)**.

> **Key Takeaway:** Low-volume RDP brute force against exposed 3389/TCP remains highly effective against weak passwords. Registry RunOnce is a stealthy, "live-off-the-land" persistence mechanism that self-cleans on execution — easy to miss without Sysmon registry monitoring.

---

## MITRE ATT&CK Mapping (Observed)

| Tactic | Technique | ID | Evidence Source |
|--------|-----------|----|-----------------|
| Initial Access | Brute Force: Password Guessing | **T1110.001** | Security 4625 (failure) → 4624 (success) |
| Lateral Movement | Remote Services: RDP | **T1021.001** | Security 4624 Logon Type 3 (Network), NTLM auth package |
| Persistence | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | **T1547.001** | Sysmon EID 13 — `HKCU\...\RunOnce\SysHealthCheck` |
| Defense Evasion | Registry Run Keys / Startup Folder (Sub-technique) | **T1547.001** | RunOnce self-deletes after execution — low forensic footprint |
| Credential Access | OS Credential Dumping (not observed, but feasible post-RDP) | — | — |

---

## Investigation Timeline

### Phase 1: Alert Triage — Failed RDP Logon Spike

**Trigger:** SIEM rule (or manual review) flagged **>20 Event ID 4625** within 5 minutes targeting account `user` on `WIN-FLAREVM`, all from source IP `192.168.57.5`.

**Initial Hypothesis:** Password spraying or brute force against exposed RDP (3389/TCP).


<img width="554" height="228" alt="nmap scan" src="https://github.com/user-attachments/assets/5d1592e7-241c-4878-9082-b6e240e79e9d" />


<img width="852" height="133" alt="crowbar brute force" src="https://github.com/user-attachments/assets/c18c7b2c-d294-4618-a8e3-43f09ec83e48" />

---

### Phase 2: Confirmation — Successful Logon After Failures

**Pivot:** Filter Security log for **Event ID 4624** (successful logon) for account `user` within the same time window.

**Finding:** **Event ID 4624** appears immediately after a cluster of 4625s — same source IP (`192.168.57.5`), same account (`user`).

**Critical Fields in 4624:**
| Field | Value | Significance |
|-------|-------|--------------|
| **Logon Type** | `3` (Network) | RDP logon presents as network logon (not Type 10/RemoteInteractive) |
| **Authentication Package** | `NTLM` | NTLM used (not Kerberos) — typical for local accounts / non-domain |
| **Workstation Name** | `KALI-ATTACKER` | Attacker hostname leaked via RDP client |
| **Source Network Address** | `192.168.57.5` | Confirms Kali attacker IP |
| **Logon ID** | `0x1A2B3C` | Correlate with subsequent events |

> **Analyst Note:** Logon Type 3 for RDP is expected when NLA (Network Level Authentication) is enforced — the initial auth happens over network before the interactive session spawns.

<img width="232" height="80" alt="log on type" src="https://github.com/user-attachments/assets/04dd7e54-6911-4ef9-aae9-a82a6147447a" />

<img width="490" height="390" alt="success info" src="https://github.com/user-attachments/assets/42bc98cf-d1ef-426b-91c3-593993743dfa" />


---

### Phase 3: Post-Exploitation Hunt — Persistence Check

**Hypothesis:** Attacker likely established persistence after gaining RDP access.

**Data Source:** **Sysmon Event ID 13 (Registry Value Set)** — filtered for `Run` / `RunOnce` paths.

**Hit:** Single Event ID 13 matching:
- **TargetObject:** `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce\SysHealthCheck`
- **Value:** `C:\Windows\Temp\nonexistent.exe`
- **Type:** `REG_SZ`
- **Process:** `reg.exe` (command-line visible in Sysmon EID 1 if enabled)

**MITRE Mapping:** **T1547.001** — Registry Run Keys / Startup Folder (RunOnce sub-key)

**Behavioral Analysis:**
- `RunOnce` executes **once per user logon**, then **deletes itself** — self-cleaning persistence
- Payload points to `C:\Windows\Temp\nonexistent.exe` — **non-existent file** → likely a **test/dry-run** or **placeholder** for later staging
- Executed via `reg add` — native binary, signed, living-off-the-land

<img width="1355" height="832" alt="reg key addition" src="https://github.com/user-attachments/assets/d0387701-530e-4c11-b739-e58d0a25d195" />

<img width="976" height="62" alt="reg key added" src="https://github.com/user-attachments/assets/8ccab4a8-3f8c-4852-88e4-455cab9b6696" />


---

### Phase 4: Containment & Eradication

| Action | Status |
|--------|--------|
| Block attacker IP (`192.168.57.5`) at host firewall / network ACL | ✅ Done (lab) |
| Disable compromised account `user` / force password reset | ✅ Done |
| Delete malicious RunOnce key (`SysHealthCheck`) | ✅ Done (auto-deletes on next logon, but removed proactively) |
| Verify no other Run/RunOnce keys modified (Sysmon EID 12/13 hunt) | ✅ Clean |
| Verify no scheduled tasks, services, or WMI event subscriptions created | ✅ Clean |
| Reset RDP to require MFA / RD Gateway / VPN only (disable direct 3389 exposure) | ✅ Recommended |

---

### Phase 5: Detection Improvement

| Gap | Recommended Rule / Query |
|-----|--------------------------|
| Low-volume RDP brute force (slow, <5/min) may evade threshold rules | **Sigma:** `winlogbeat` / `elastic` rule for 4625 count by `TargetUserName` + `SourceIP` over 15m with `logon_type: 3` |
| Registry RunOnce modifications by non-system processes | **KQL/Elastic:** `event.code: 13 AND registry.path: (*\\RunOnce\\*) AND NOT process.name: ("msiexec.exe", "setup.exe", "installer*")` |
| NTLM auth for local accounts over RDP (no Kerberos) | **Detection:** 4624 with `AuthenticationPackage: NTLM` + `LogonType: 3` + `TargetUserName: (local accounts)` |
| RDP exposed to internal subnet without jump host | **Config Audit:** `Get-NetFirewallRule -DisplayGroup "Remote Desktop" \| Where-Object {$_.Enabled -eq "True" -and $_.RemoteAddress -ne "VPN_SUBNET"}` |

---

## Evidence Index

| # | File | Description | Phase |
|---|------|-------------|-------|
| 1 | `nmap scan.png` | Attacker recon: `nmap -sS -p- 192.168.57.3` showing 3389 open | Recon |
| 2 | `crowbar brute force.png` | Crowbar output: password `Test1234!` cracked for `user` | Initial Access |
| 3 | `log on type.png` | Event 4624: Logon Type 3, NTLM, source IP, workstation name | Confirmation |
| 4 | `success info.png` | Full 4624 event XML / details | Confirmation |
| 5 | `reg key addition.png` | Attacker `reg add` command for RunOnce persistence | Persistence |
| 6 | `reg key added.png` | Sysmon EID 13: Registry value set, MITRE tag displayed | Persistence |

---

## Lessons Learned

1. **RDP on 3389 is a high-value target** — even in lab, weak passwords (`Test1234!`) fall in seconds to wordlist attacks.
2. **Logon Type 3 ≠ "not RDP"** — NLA makes RDP appear as network logon. Don't filter it out.
3. **RunOnce is sneakier than Run** — self-deletion means the artifact vanishes after *next* logon. Catch it in real-time (Sysmon) or miss it.
4. **Workstation Name in 4624 is gold** — `KALI-ATTACKER` directly identifies the source host.
5. **Attackers test persistence with dummy payloads** — `nonexistent.exe` suggests validation before deploying real malware.

---

## References

- [MITRE ATT&CK T1110.001 — Password Guessing](https://attack.mitre.org/techniques/T1110/001/)
- [MITRE ATT&CK T1021.001 — Remote Desktop Protocol](https://attack.mitre.org/techniques/T1021/001/)
- [MITRE ATT&CK T1547.001 — Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/)
- [Microsoft: Event ID 4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624)
- [Microsoft: Event ID 4625](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625)
- [Sysmon Event ID 13 — Registry Value Set](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-13-registry-value-set)

---

*End of Case 001 — Archived for training reference.*
