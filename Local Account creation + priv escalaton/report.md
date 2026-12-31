# Case 003: Local Account Creation → Privilege Escalation and Startup Folder Persistence

**Classification:** Confirmed Intrusion — Insider Threat (Unauthorized Local Account & Persistence)
**Severity:** High
**Status:** Open — L1 documented; containment recommended and script analysis escalated to L2
**Analyst:** SOC L1 student (Lab Environment)
**Incident Date:** 2026-12-29, 14:46–14:50 (local)
**Investigation Date:** 2026-12-29
**Target Host:** `MALWARE-ANALYST` — local Windows host
**Account Used:** `MALWARE-ANALYST\vboxuser` (legitimate local account)
**Created Account:** `MALWARE-ANALYST\IT` (added to `BUILTIN\Administrators`)
**Persistence:** Startup folder script `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\Log.bat` (owner `IT`)
**Access Vector:** Local interactive access / insider with physical access. No external initial access or stolen credentials observed in the reviewed evidence.

---

## Executive Summary

At `14:46` on 2026-12-29 an alert reported that a new account named `IT` had been added to the Administrators group on `MALWARE-ANALYST`. The Security log shows the full chain in 14 seconds: the legitimate local account `vboxuser` (Subject Logon ID `0x27FCA`) created account `IT` at `14:46:29` (`4720`), enabled it the same second (`4722`), updated its account name/display name (`4738`), and added it to `BUILTIN\Administrators` at `14:46:43` (`4732`).

The new account was then used locally: `4624` events show `IT` logging on at `14:47:44` and three more times at `14:49:38`, with the first reviewed logon showing Logon Type `2` (local interactive) and `Elevated Token: Yes`. At `14:50`, a 79-byte batch file `Log.bat` was present in the all-users Startup folder, created and modified at `14:50`, owned by `MALWARE-ANALYST\IT`, with `Everyone` granted Read & execute and Read. This matches Startup Folder persistence (`T1547.001`). The script's contents were not reviewed and no execution was observed.

Because `vboxuser` is a legitimate local account and the activity came from an interactive local session with physical access, this is treated as an insider threat case rather than external credential compromise.

> **Key Takeaway:** Creating a new admin account and dropping a batch file in the all-users Startup folder leaves clues across Security logs and the filesystem. Correlate account creation with group changes and logons by Subject Logon ID, and check the Startup folder even when the Event Log shows no persistence. Two key unknowns remain: what `Log.bat` contains and whether `IT`'s session did anything else — both require `IT`'s actual New Logon ID and L2 analysis of the script.

---

## MITRE ATT&CK Mapping (Observed)

| Tactic | Technique | ID | Evidence Source |
|--------|-----------|----|-----------------|
| Persistence | Create Account: Local Account | **T1136.001** | `4720` at `14:46:29` — `vboxuser` (Logon ID `0x27FCA`) creates account `IT`; `4722` enables it |
| Persistence / Privilege Escalation | Account Manipulation | **T1098** | `4732` at `14:46:43` — `vboxuser` adds `IT` to `BUILTIN\Administrators` |
| Initial Access / Persistence / Privilege Escalation / Defense Evasion | Valid Accounts: Local Accounts | **T1078.003** | `4624` for `IT` at `14:47:44` (Logon Type `2`, Elevated Token `Yes`) and `14:49:38` |
| Persistence / Privilege Escalation | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | **T1547.001** | `Log.bat` in `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup`, owner `IT`, created/modified `14:50` |
| Defense Evasion | Indicator Removal: Clear Windows Event Logs | **T1070.001** | Checked `1102` — **not observed** (zero events) |

**Notes:**
- `Log.bat` contents were not reviewed, so command execution (`T1059.003` or other) is **not confirmed** and is not mapped as observed.
- Legacy `104` log-clear event was not listed in the notes; only `1102` was checked.

---

## Investigation Timeline

### Phase 1: Alert Triage — New Account Added to Administrators

**Trigger:** Alert at `12/29/2026 2:46 PM`: a new account named `IT` was added to the Administrators group.

**Initial Query:** Search all Security events whose event data contains `IT`:

```xml
<QueryList>
  <Query Id="0" Path="Security">
    <Select Path="Security">*[EventData[Data='IT']]</Select>
  </Query>
</QueryList>
```

**Finding:** The query returned 164 events. The account-management events clustered at `14:46:29`–`14:46:43`:

| Time (local) | Event ID | Meaning | Key fields |
|--------------|----------|---------|------------|
| 14:46:29 | `4720` | User account created | Subject: `MALWARE-ANALYST\vboxuser`, Logon ID `0x27FCA`; New Account: `MALWARE-ANALYST\IT` |
| 14:46:29 | `4722` | User account enabled | Account `IT` |
| 14:46:29 | `4738` (x2) | User account changed | Account name / display name fields updated |
| 14:46:43 | `4732` | Member added to security-enabled local group | Subject: `vboxuser`, Logon ID `0x27FCA`; Member: `MALWARE-ANALYST\IT`; Group: `BUILTIN\Administrators` |

**Interpretation:** All four actions share the same Subject Logon ID (`0x27FCA`), tying them to one `vboxuser` session. The sequence — create, enable, rename, add to Administrators — completed in 14 seconds. `vboxuser` is a legitimate local account, and the session reflects local access by the account owner (insider threat), not an external compromise.

**Evidence:** `screenshots/01-account-created-enabled-modified.png`, `screenshots/02-account-added-to-admins.png`

---

### Phase 2: Confirming the Group Addition

**Query:**

```xml
<QueryList>
  <Query Id="0" Path="Security">
    <Select Path="Security">*[System[(EventID=4732)]]
and *[EventData[Data[@Name='SubjectLogonId']='0x27FCA']]
</Select>
  </Query>
</QueryList>
```

**Finding:** One `4732` event at `12/29/2026 2:46:43 PM`.

| Field | Value |
|-------|-------|
| **Subject** | `MALWARE-ANALYST\vboxuser` |
| **Subject Logon ID** | `0x27FCA` |
| **Member** | `MALWARE-ANALYST\IT` |
| **Group** | `BUILTIN\Administrators` |
| **Additional Info / Privileges** | `-` |

**Significance:** The new account was placed in the local Administrators group 14 seconds after creation, giving it full local privileges.

**Evidence:** `screenshots/02-account-added-to-admins.png`

---

### Phase 3: New Account Logon

**Query:**

```xml
<QueryList>
  <Query Id="0" Path="Security">
    <Select Path="Security">*[System[(EventID=4624)]]
and *[EventData[Data[@Name='TargetUserName']='IT']]
</Select>
  </Query>
</QueryList>
```

**Finding:** Four `4624` events for account `IT`: one at `12/29/2026 2:47:44 PM` and three at `12/29/2026 2:49:38 PM`.

Details from the `2:47:44 PM` event:

| Field | Value | Significance |
|-------|-------|--------------|
| **Subject** | `MALWARE-ANALYST$` / `SYSTEM` | The logon was processed by SYSTEM |
| **Subject Logon ID** | `0x3E7` | SYSTEM's well-known logon ID — **not** `IT`'s new session ID |
| **New Logon Account** | `MALWARE-ANALYST\IT` | Newly created admin account |
| **Logon Type** | `2` | Local interactive logon at the machine (RDP would be Type `10`) |
| **Elevated Token** | `Yes` | Account had elevated/admin privileges |
| **Impersonation Level** | `Impersonation` | — |
| **New Logon ID** | Not visible in screenshot / not recorded in notes | **Gap** — needed to trace `IT`'s own activity |

**Analyst Note — Logon ID correction:** The note initially recorded the logon's ID as `0x3E7`. In event `4624`, `0x3E7` is the **Subject** Logon ID belonging to `SYSTEM`; the New Logon ID for `IT` appears further down the event and was below the visible part of the screenshot. This is the same pitfall seen in Case 002. To trace activity initiated by `IT`, use `IT`'s New Logon ID (or `TargetLogonId`), not `SubjectLogonId = 0x3E7`.

**Insider assessment:** `vboxuser` is a real local account belonging to someone with physical access to the machine. The local interactive (Type `2`) logon pattern supports an insider using legitimate access rather than an external attacker using stolen credentials.

**Evidence:** `screenshots/03-account-logon-4624.png`

---

### Phase 4: Session Activity Hunt and Query Correction

**Objective:** Find what `IT` did after logging on, including any persistence.

**Queries attempted:**

1. `SubjectLogonId = 0x3E7` + `AccountName = IT` — no results.
2. `SubjectLogonId = 0x3E7` + `SubjectUserName = IT` — no results.
3. `SubjectLogonId = 0x3E7` + `TargetUserName = IT` — **81 events**.

```xml
<QueryList>
  <Query Id="0" Path="Security">
    <Select Path="Security">*[EventData[Data[@Name='SubjectLogonId']='0x3E7']]
and *[EventData[Data[@Name='TargetUserName']='IT']]</Select>
  </Query>
</QueryList>
```

**Result:** The 81 events were not activity initiated by `IT`. Because the query fixed `SubjectLogonId = 0x3E7` (`SYSTEM`), it returned events where SYSTEM acted on or referenced `IT`. No persistence indicator appeared in them. This is a direct consequence of using the Subject Logon ID instead of `IT`'s New Logon ID.

**Log clearing check:**

```xml
<QueryList>
  <Query Id="0" Path="Security">
    <Select Path="Security">*[System[(EventID=1102)]]
</Select>
  </Query>
</QueryList>
```

**Finding:** Zero events. No audit log clearing observed. (Legacy `104` was not queried in the notes.)

**Telemetry gaps:** File creation in the Startup folder and process execution for `IT`'s session were not covered in the reviewed evidence. `IT`'s New Logon ID was not captured. Sysmon file-create (EID 11) and process-create (EID 1 / `4688`) events would have helped confirm what `IT` ran and when `Log.bat` was written.

---

### Phase 5: Persistence Discovery — Startup Folder Script

**Pivot:** Other persistence locations. The Startup folder is part of MITRE **T1547.001**, the same technique as Registry Run keys. Checked the machine-wide Startup folder:

`C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup`

**Finding:** `Log.bat` (alongside default `desktop.ini`).

| Property | Value |
|----------|-------|
| **Name** | `Log.bat` |
| **Type** | Windows Batch File |
| **Path** | `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup\Log.bat` |
| **Size** | 79 bytes |
| **Created / Modified** | `12/29/2026 2:50 PM` |
| **Owner** | `MALWARE-ANALYST\IT` |
| **Permissions** | `Everyone`: Read & execute, Read (Write/Modify not granted; no Deny entries visible) |
| **Contents** | **Not reviewed / unknown** |
| **Execution** | **No evidence observed** |

**Behavioral Analysis:**
- The all-users Startup folder runs entries automatically when any user logs on, making it a persistence location under `T1547.001`.
- The owner (`IT`) and timestamp (`14:50`, after `IT`'s logons at `14:47:44` and `14:49:38`) link the script to the newly created account.
- The permissions allow any user to run the script but not modify it.
- The file contents were not opened or captured. What the 79-byte script does is unknown and should be analyzed by L2.
- No execution evidence is present in the reviewed material.

**Evidence:** `screenshots/04-startup-folder-log-bat.png`, `screenshots/05-log-bat-permissions.png`, `screenshots/06-log-bat-owner.png`

---

## Containment & Eradication (Recommended — Not Performed)

| Action | Status |
|--------|--------|
| Escalate to L2/insider-threat process; preserve host/logs and a copy of `Log.bat` before any deletion | ⚠️ Recommended |
| Analyze `Log.bat` contents (79 bytes, unknown) and check for execution traces on subsequent logons | ⚠️ Recommended — L2 |
| Remove `IT` from `BUILTIN\Administrators`; disable and delete account `IT` | ⚠️ Recommended |
| Secure/disable `vboxuser`, reset its credentials, and involve the account owner's manager / HR/legal per insider-threat policy | ⚠️ Recommended |
| Delete `Log.bat` from Startup folder after evidence preservation | ⚠️ Recommended |
| Check other Startup locations (per-user Startup folders, Run/RunOnce keys, scheduled tasks, services, WMI subscriptions) | ⚠️ Recommended |
| Retrieve `IT`'s actual New Logon ID from the full `4624` events and review all activity from the `14:47:44` and `14:49:38` sessions | ⚠️ Recommended |
| Verify the `4738` changes to `IT` and inspect all four `4624` events in full | ⚠️ Recommended |

---

## Detection Improvement

| Gap | Recommended Rule / Query |
|-----|--------------------------|
| New account immediately added to Administrators | **Sigma:** Alert on `4720` followed within minutes by `4732` for the same new account, or any `4732` adding a member to `BUILTIN\Administrators` outside an approved change window. Correlate on `SubjectLogonId`. |
| Account creation chain | **Hunt:** `4720` → `4722` → `4738` → `4732` sharing the same `SubjectLogonId` within one minute — high-confidence account-backdoor pattern. |
| Newly created account logging on interactively | **Correlate:** `4624` where `TargetUserName` matches an account created by `4720` in the last 24h, especially Logon Type `2`, `Elevated Token: Yes`. |
| Startup folder persistence (file creation not in Security log) | **Sysmon EID 11:** `TargetFilename` under `*\Start Menu\Programs\Startup\*`; alert on `.bat`, `.cmd`, `.ps1`, `.exe`, `.lnk` created outside software installation. Also monitor `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup` and each user's Startup folder. |
| Tracking created account's activity | **Detection note:** `0x3E7` is `SYSTEM`'s logon ID. Pivot on `TargetLogonId`/New Logon ID from `4624`, or `4688` Creator Subject, not `SubjectLogonId = 0x3E7`. |
| Batch script execution | **Enable/collect:** `4688` with command line, Sysmon EID 1 with parent/command line for `cmd.exe` launched from `explorer.exe` or the Startup path; audit process creation. |
| Log clearing | Alert on `1102` and legacy `104` regardless of volume. |
| File contents unknown | Enable file auditing or EDR script-block/command-line capture; explicitly hand unknown Startup files to L2 for review. |

---

## Evidence Index

| # | File | Original Name | Description | Phase |
|---|------|---------------|-------------|-------|
| 1 | `screenshots/01-account-created-enabled-modified.png` | `Account creation (Event ID 4720-4722-4738).png` | Security log: `4720` (`vboxuser` creates `IT`), `4722` enabled, `4738` account fields at `14:46:29`; list includes subsequent events | Account creation |
| 2 | `screenshots/02-account-added-to-admins.png` | `Account added to admin group(Event ID 4732).png` | `4732` at `14:46:43`: `vboxuser` (Logon ID `0x27FCA`) adds `IT` to `BUILTIN\Administrators` | Privilege escalation |
| 3 | `screenshots/03-account-logon-4624.png` | `Account logon (Event ID 4624).png` | `4624` for `IT` at `14:47:44`: Logon Type `2`, Elevated Token `Yes`, Subject `SYSTEM` (`0x3E7`), New Logon `IT`; three more `4624` at `14:49:38` | Account use |
| 4 | `screenshots/04-startup-folder-log-bat.png` | `The presistance script.png` | File Explorer: `Log.bat` in `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup`, modified `14:50` | Persistence |
| 5 | `screenshots/05-log-bat-permissions.png` | `Script premissions.png` | `Log.bat` Security tab: `Everyone` allowed Read & execute and Read | Persistence |
| 6 | `screenshots/06-log-bat-owner.png` | `Script owner.png` | `Log.bat` properties: 79 bytes, created/modified `12/29/2026 2:50 PM`, owner `MALWARE-ANALYST\IT` | Persistence |

---

## Lessons Learned

1. **A single string query is a starting point, not the answer.** Searching for `IT` returned 164 events; Event IDs and the shared Subject Logon ID `0x27FCA` isolated the real account-creation chain.
2. **Creating a new account and making it admin takes seconds.** `4720` → `4722` → `4738` → `4732` all completed between `14:46:29` and `14:46:43` from one session. Correlating on Subject Logon ID exposes the pattern immediately.
3. **`0x3E7` is SYSTEM, not the new user — again.** In both Case 002 and Case 003 the visible logon ID was SYSTEM's. Always pull the New Logon ID / `TargetLogonId` from the full `4624` if you need to trace the account's actions.
4. **Persistence can live on the filesystem, not in Event Logs.** The Security log has no Startup-folder file-creation event by default. Checking `C:\ProgramData\...\Startup` (all users) and per-user Startup folders is a necessary hunt step.
5. **File metadata is evidence, but it isn't the whole story.** Owner `IT` and the `2:50 PM` timestamp tie `Log.bat` to the new account; permissions show anyone can execute it. Neither tells you what the script does or whether it ran.
6. **State what you don't know.** `Log.bat` contents (79 bytes), script execution, and `IT`'s actual New Logon ID were not captured. Recording these as gaps and handing the script to L2 is part of the investigation, not a failure of it.
7. **Legitimate account + local logon = insider question.** With `vboxuser` being a real local account and Logon Type `2` on `IT`, this is an insider/misuse case with physical access, not an external credential compromise.
8. **Check log clearing every case.** `1102` returned zero events; the absence is still a finding. Add legacy `104` next time.

---

## References

- [MITRE ATT&CK T1136.001 — Create Account: Local Account](https://attack.mitre.org/techniques/T1136/001/)
- [MITRE ATT&CK T1098 — Account Manipulation](https://attack.mitre.org/techniques/T1098/)
- [MITRE ATT&CK T1078.003 — Valid Accounts: Local Accounts](https://attack.mitre.org/techniques/T1078/003/)
- [MITRE ATT&CK T1547.001 — Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/)
- [MITRE ATT&CK T1070.001 — Clear Windows Event Logs](https://attack.mitre.org/techniques/T1070/001/)
- [Microsoft: Event ID 4720](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4720)
- [Microsoft: Event ID 4722](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4722)
- [Microsoft: Event ID 4732](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4732)
- [Microsoft: Event ID 4738](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4738)
- [Microsoft: Event ID 4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624)
- [Microsoft: Event ID 1102](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-1102)
- [Sysmon Event ID 11 — FileCreate](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-11-filecreate)

---

*End of Case 003 — Archived for training reference.*
