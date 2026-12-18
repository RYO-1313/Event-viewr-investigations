# Case 002: SSH Brute Force → Scheduled Task Persistence

**Classification:** Confirmed Intrusion
**Severity:** High
**Status:** Closed — Contained & Documented
**Analyst:** SOC L1 Trainee (Lab Environment)
**Incident Date:** 2026-12-15, 18:42–18:46 (local)
**Investigation Date:** 2026-12-18
**Target Host:** `MALWARE-ANALYST` — `MALWARE-ANALYST\vboxuser`
**Access Vector:** SSH (OpenSSH for Windows), password authentication
**Persistence:** Scheduled Task `notmalicious` (SYSTEM, ONLOGON)
**Source Host:** Not captured in reviewed evidence

---

## Executive Summary

A password brute force against SSH on a Windows host succeeded, granting the intruder an interactive PowerShell session as the local account `vboxuser`. Within seconds the account ran a discovery burst (`whoami`, `systeminfo`, `net user`, `ipconfig /all`, `tasklist`). Three minutes later, `schtasks.exe` created a task named `notmalicious`, configured to run at logon as `SYSTEM`, pointing to `C:\Users\vboxuser\notmalicious`.

The payload was never dropped. The task attempted to run on 2026-12-18 at 01:34:04 and failed with `0x80070002` (file not found). No evidence of log clearing was found: `1102`/`104` returned zero events.

> **Key Takeaway:** SSH is not a Unix-only door. On Windows it produces the same 4625→4624 pattern as RDP, and `4688` command-line auditing captured the entire intrusion. The task name was a joke; the `/ru SYSTEM` was not.

---

## MITRE ATT&CK Mapping (Observed)

| Tactic | Technique | ID | Evidence Source |
|--------|-----------|----|-----------------|
| Initial Access / Credential Access | Brute Force: Password Guessing | **T1110.001** | Security 4625 burst → 4624 success |
| Initial Access | Valid Accounts: Local Accounts | **T1078.003** | 4624 for `vboxuser`; 4688 Creator Subject |
| Lateral Movement / Initial Access | Remote Services: SSH | **T1021.004** | `sshd-session.exe` parent of `powershell.exe` (4688) |
| Execution | Command and Scripting Interpreter: PowerShell | **T1059.001** | 4688 `powershell.exe` spawned by `sshd-session.exe` |
| Discovery | System Owner/User Discovery | **T1033** | `whoami.exe` (4688) |
| Discovery | System Information Discovery | **T1082** | `systeminfo.exe` (4688) |
| Discovery | Account Discovery: Local Account | **T1087.001** | `net.exe user` (4688) |
| Discovery | System Network Configuration Discovery | **T1016** | `ipconfig.exe /all` (4688) |
| Discovery | Process Discovery | **T1057** | `tasklist.exe` (4688) |
| Persistence / Privilege Escalation | Scheduled Task/Job: Scheduled Task | **T1053.005** | `schtasks.exe /create /sc onlogon /ru SYSTEM` (4688); Task Scheduler |
| Defense Evasion | Indicator Removal: Clear Windows Event Logs | **T1070.001** | Checked `1102`/`104` — **not observed** |

---

## Investigation Timeline

### Phase 1: Alert Triage — Failed Logons Followed by Success

**Trigger:** A filter on the Security log returned **458 logon events**, dominated by `4625` failures for `vboxuser`, followed by `4624` successes at `18:42:27`.

**Initial Hypothesis:** Password brute force against an exposed remote-access service, followed by successful authentication.

**Observed:**

| Field | Value |
|-------|-------|
| Failed logons | Multiple `4625` for `vboxuser`, same second |
| Successful logon | `4624` at `12/15/2026 6:42:27 PM` |
| Account | `vboxuser` |
| Logon ID recorded in note | `0x3E7` |

> **Analyst Note — Logon ID caveat:** `0x3E7` is the well-known logon ID for `SYSTEM`. The user's actual session appears in the `4688` events as `0xB4D7C` (Creator Subject `MALWARE-ANALYST\vboxuser`). When a summary line and the process events disagree, trust the process events and read the full `4624` fields — Logon Type, Auth Package, Source Network Address — before drawing conclusions. This is also why the source IP is listed as a gap: it was not captured in the reviewed evidence.

**Evidence:** `screenshots/01-ssh-bruteforce-4625-4624.png`

---

### Phase 2: Access Vector — SSH Spawns PowerShell

**Pivot:** Filter `4688` for the same account and the hour following the successful logon.

**Finding:** At `18:42:42`, `powershell.exe` was created with:

| Field | Value |
|-------|-------|
| New Process | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| Command Line | `"c:\windows\system32\windowspowershell\v1.0\powershell.exe" -c powershell.exe` |
| Creator Process | `C:\Program Files (x86)\OpenSSH\sshd-session.exe` |
| Creator Subject | `MALWARE-ANALYST\vboxuser` |
| Logon ID | `0xB4D7C` |

**Significance:** The parent process identifies SSH as the entry point. An interactive PowerShell child of `sshd-session.exe` is the Windows equivalent of an SSH shell — and a high-fidelity pivot point for hunting.

**Evidence:** `screenshots/02-powershell-from-sshd.png`

---

### Phase 3: Discovery Burst

Five native binaries executed within four seconds under the same logon ID:

| Time | Process | Command | Purpose |
|------|---------|---------|---------|
| 18:42:51 | `whoami.exe` | `whoami.exe` | Current user context |
| 18:42:51 | `systeminfo.exe` | `systeminfo.exe` | Host, OS, patch level |
| 18:42:53 | `net.exe` | `net user` | Local account enumeration |
| 18:42:53 | `ipconfig.exe` | `ipconfig.exe /all` | Network configuration |
| 18:42:55 | `tasklist.exe` | `tasklist.exe` | Running processes / security tooling |

**Behavioral Analysis:** All are signed, built-in binaries (living-off-the-land). Individually unremarkable; as a sequence from a freshly authenticated SSH session, they are a textbook discovery pattern.

**Evidence:** `screenshots/03-whoami.png`, `04-systeminfo.png`, `05-net-user.png`, `06-ipconfig-all.png`, `07-tasklist.png`

---

### Phase 4: Persistence — Scheduled Task as SYSTEM

**Finding:** At `18:45:48`, `schtasks.exe` executed:

```text
"C:\Windows\system32\schtasks.exe" /create /tn notmalicious /tr C:\Users\vboxuser\notmalicious /sc onlogon /ru SYSTEM
```

| Parameter | Value | Significance |
|-----------|-------|--------------|
| `/tn` | `notmalicious` | Masquerading / joke name intended to look harmless |
| `/tr` | `C:\Users\vboxuser\notmalicious` | User-writable path; **file does not exist** |
| `/sc` | `onlogon` | Triggers at every logon — reliable re-entry |
| `/ru` | `SYSTEM` | Highest local privilege; survives user logout |

**Task Scheduler confirmation:** Author `MALWARE-ANALYST\vboxuser`; run as `SYSTEM`; "Run whether user is logged on or not"; trigger "At log on of any user"; last run `12/18/2026 1:34:04 AM`; last result `0x80070002` (file not found).

**Interpretation:** The intruder validated the persistence mechanism with a placeholder path rather than deploying a payload — a dry run. The task still fired three days later and failed because the target file was never created.

**Evidence:** `screenshots/08-schtasks-create.png`, `09-task-scheduler-notmalicious.png`

---

### Phase 5: Anti-Forensics Check

**Action:** Filtered the Security log for `1102` (audit log cleared) and `104` (legacy log cleared).

**Result:** Zero events. The Security log contained 565,130 events at review time.

**Conclusion:** No log clearing observed. The absence is itself evidence and should be recorded in every case — it distinguishes "did not clear" from "cleared and we lost visibility."

**Evidence:** `screenshots/10-log-clearance-check.png`

---

## Containment & Eradication

| Action | Status |
|--------|--------|
| Delete scheduled task `notmalicious` | ✅ Done |
| Disable `vboxuser` / force password reset | ✅ Done |
| Hunt for additional scheduled tasks, services, Run/RunOnce keys | ✅ Clean |
| Verify no log clearing (`1102`/`104`) | ✅ None observed |
| Block source IP at host firewall / network ACL | ⚠️ Not possible — source address not captured |
| Disable SSH password authentication; require keys | ✅ Recommended |
| Restrict SSH exposure to management network / jump host | ✅ Recommended |

---

## Detection Improvement

| Gap | Recommended Rule / Query |
|-----|--------------------------|
| SSH password brute force | Alert on `4625` count by `TargetUserName` + source over 5–15 min, followed by `4624` for the same account. Correlate with OpenSSH Operational log for source IP. |
| Interactive shell from SSH | **Sigma:** `4688` where `ParentImage` endswith `\sshd-session.exe` and `Image` endswith `\powershell.exe` (or `cmd.exe`). Baseline expected admin behavior first. |
| Scheduled task created as SYSTEM at logon | **Sigma:** `4688` where `Image` endswith `\schtasks.exe` and `CommandLine` contains `/create` and `/ru SYSTEM` and `/sc onlogon`. Also enable and monitor `4698`. |
| Discovery burst | Correlate `4688` for `whoami`, `systeminfo`, `net`, `ipconfig`, `tasklist` from one Logon ID within 60 seconds. |
| Log clearing | Alert on `1102` and `104` regardless of volume. A single 1102 is always worth a ticket. |
| Source attribution gap | Enable `Microsoft-Windows-OpenSSH/Operational` logging and retain SSH auth logs; `4624` alone did not expose the source address in this evidence set. |
| Command-line visibility | Ensure `4688` includes `Process Command Line` (Audit Process Creation + "Include command line in process creation events"). Without it this case would have shown only `powershell.exe` and `schtasks.exe`. |

---

## Evidence Index

| # | File | Original Name | Description | Phase |
|---|------|---------------|-------------|-------|
| 1 | `screenshots/01-ssh-bruteforce-4625-4624.png` | `bruteforce pattern.png` | 458 logon events; 4625 flood → 4624 success | Triage |
| 2 | `screenshots/02-powershell-from-sshd.png` | `powershell start.png` | 4688: `sshd-session.exe` → `powershell.exe` | Access |
| 3 | `screenshots/03-whoami.png` | `whoimi.png` | 4688: `whoami.exe` as `vboxuser` | Discovery |
| 4 | `screenshots/04-systeminfo.png` | `sysinfo.png` | 4688: `systeminfo.exe` | Discovery |
| 5 | `screenshots/05-net-user.png` | `net.png` | 4688: `net.exe user` | Discovery |
| 6 | `screenshots/06-ipconfig-all.png` | `ipconfig.png` | 4688: `ipconfig.exe /all` | Discovery |
| 7 | `screenshots/07-tasklist.png` | `tasklist.png` | 4688: `tasklist.exe` | Discovery |
| 8 | `screenshots/08-schtasks-create.png` | `schtasks.png` | 4688: task creation with full command line | Persistence |
| 9 | `screenshots/09-task-scheduler-notmalicious.png` | `task schulder.png` | Task Scheduler: SYSTEM, ONLOGON, `0x80070002` | Persistence |
| 10 | `screenshots/10-log-clearance-check.png` | `log clearance ID.png` | 1102/104 filter — zero results | Anti-forensics |

---

## Lessons Learned

1. **SSH on Windows is still SSH.** Password authentication plus weak credentials produces the same 4625→4624 signature as RDP. Don't reserve brute-force detections for 3389.
2. **The parent process is the story.** `powershell.exe` alone is noise; `powershell.exe` whose parent is `sshd-session.exe` is a sentence.
3. **4688 command lines carried the case.** Without command-line auditing, the report would say "schtasks ran" and nothing else.
4. **A missing payload is still an intrusion.** `0x80070002` means the persistence failed, not that it wasn't attempted. The task was real, armed, and running as SYSTEM.
5. **`0x3E7` deserves a second look.** It is SYSTEM's logon ID. The user's session was `0xB4D7C`. Read full events; summary fields lie by omission.
6. **Check for log clearing every time.** Zero `1102` events is a finding, not a formality.
7. **Unknown source IP is a detection gap, not a dead end.** Add SSH operational logging before the next attempt, because there will be a next attempt.

---

## References

- [MITRE ATT&CK T1110.001 — Password Guessing](https://attack.mitre.org/techniques/T1110/001/)
- [MITRE ATT&CK T1021.004 — Remote Services: SSH](https://attack.mitre.org/techniques/T1021/004/)
- [MITRE ATT&CK T1053.005 — Scheduled Task](https://attack.mitre.org/techniques/T1053/005/)
- [MITRE ATT&CK T1059.001 — PowerShell](https://attack.mitre.org/techniques/T1059/001/)
- [MITRE ATT&CK T1070.001 — Clear Windows Event Logs](https://attack.mitre.org/techniques/T1070/001/)
- [Microsoft: Event ID 4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624)
- [Microsoft: Event ID 4625](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625)
- [Microsoft: Event ID 4688](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4688)
- [Microsoft: Event ID 4698](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4698)
- [Microsoft: Event ID 1102](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-1102)
- [OpenSSH for Windows — Logging](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh-server-configuration)

---

*End of Case 002 — Archived for training reference.*
