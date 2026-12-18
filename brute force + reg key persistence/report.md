# Case 001: RDP Brute Force → Registry RunOnce Persistence

**Classification:** Confirmed Intrusion
**Severity:** High
**Status:** Closed — Contained & Documented
**Analyst:** SOC L1 Trainee (Lab Environment)
**Incident Date:** 2026-12-05, 21:33–21:41 (target local)
**Investigation Date:** 2026-12-05
**Target Host:** `MALWARE-ANALYST` (192.168.57.3) — FlareVM Windows
**Compromised Account:** `MALWARE-ANALYST\user` (local)
**Access Vector:** RDP (3389/TCP), NTLM V2
**Persistence:** Registry RunOnce key `SysHealthCheck`
**Source Host:** `kali` (192.168.57.4) — Kali Linux

---

## Executive Summary

A successful RDP password-guessing attack compromised the local account `user` on `MALWARE-ANALYST` (192.168.57.3). Reconnaissance with `nmap` exposed 3389/TCP; a Crowbar wordlist attack guessed the password `Test1234!`. Post-exploitation, the intruder established persistence through the Registry RunOnce key `HKCU\...\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce\SysHealthCheck`, pointing at a non-existent file (`C:\Windows\Temp\nonexistent.exe`). The chain was detected via Security log correlation (`4625` → `4624`) and confirmed by Sysmon Event ID 13 (registry value set).

> **Key Takeaway:** RDP on 3389/TCP with weak password policy is still a short walk from initial access to persistence. `RunOnce` is a self-deleting autostart — it executes once at the next logon and then removes itself. Catch it live with Sysmon, or not at all.

---

## MITRE ATT&CK Mapping (Observed)

| Tactic | Technique | ID | Evidence Source |
|--------|-----------|----|-----------------|
| Reconnaissance | Active Scanning | **T1595** | `nmap -sS -p-` — ports 135, 139, 445, 3389 open |
| Credential Access | Brute Force: Password Guessing | **T1110.001** | Crowbar wordlist attack; Security `4625` failures → `4624` success |
| Initial Access / Lateral Movement | Remote Services: Remote Desktop Protocol | **T1021.001** | `4624` Logon Type 3, NTLM V2, source `192.168.57.4` |
| Initial Access | Valid Accounts: Local Accounts | **T1078.003** | `4624` for `user` using guessed credentials |
| Persistence | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | **T1547.001** | Sysmon EID 13 — `RunOnce\SysHealthCheck` (shown as legacy `T1060,RunKey`) |

---

## Investigation Timeline

### Phase 1: Alert Triage — Failed RDP Logon Spike

**Trigger:** The Security log showed a dense cluster of `4625` (Audit Failure) events at `12/5/2026 9:33:13 PM`, all targeting the account `user`.

**Initial Hypothesis:** Password guessing against an exposed remote-access service, followed by a successful authentication.

**Attacker-side evidence in the case folder:**

| Time (attacker clock) | Action | Detail |
|-----------------------|--------|--------|
| 2026-12-05 15:31 | Recon | `nmap -sS -p- 192.168.57.3` — open: 135/tcp, 139/tcp, 445/tcp, 3389/tcp (`ms-wbt-server`) |
| 2026-12-05 15:33:11 | Password guessing | `crowbar -b rdp -s 192.168.57.3/32 -u user -C test.txt` |
| 2026-12-05 15:33:12 | Success | `RDP-SUCCESS : 192.168.57.3:3389 - user:Test1234!` |

> **Analyst Note — Clock and Crowbar output:** Attacker and target clocks differ (15:33 attacker vs 21:33 target local): correlate on the sequence of events, not raw clock strings, when hosts are in different time zones. Crowbar's first line flagged `iloveyou` with `(ACCOUNT_LOCKED_OR_PASSWORD_EXPIRED)`; the clean success was `Test1234!`.

**Evidence:** `screenshots/01-nmap-scan.png`, `screenshots/02-crowbar-bruteforce.png`, `screenshots/03-event-viewer-bruteforce.png`

---

### Phase 2: Confirmation — Successful Logon After Failures

**Pivot:** Correlate `4625` failures with `4624` successful logons for `user`.

**Finding:** Two `4624` events stand above the `4625` cluster in the Security log: `12/5/2026 9:33:13 PM` and `9:33:58 PM`.

| Field | Value | Significance |
|-------|-------|--------------|
| **Logon Type** | `3` (Network) | Expected under NLA — network authentication precedes the interactive session |
| **Authentication Package** | `NTLM` (`NTLM V2`, key length 128) | Typical for a local account; no Kerberos |
| **Logon Process** | `NtLmSsp` | NTLM security support provider |
| **Workstation Name** | `kali` | Source hostname leaked in the event |
| **Source Network Address** | `192.168.57.4` | Attacker IP |
| **Source Port** | `0` | Normal for `4624` logon events |
| **Account** | `MALWARE-ANALYST\user` | Compromised local account |
| **Logon ID** | `0x78C1A` | Correlate with post-logon activity |

> **Analyst Note — Logon Type 3 ≠ "not RDP":** With Network Level Authentication enforced, RDP presents an initial network logon rather than Type 10 (RemoteInteractive). Filtering only for Logon Type 10 will miss these sessions.

**Evidence:** `screenshots/04-logon-type.png`, `screenshots/05-4624-details.png`

---

### Phase 3: Post-Exploitation Hunt — Registry RunOnce Persistence

**Hypothesis:** An intruder with interactive access will establish persistence.

**Data Source:** Sysmon Event ID 13 — Registry value set.

**Finding:** At `12/5/2026 9:40:47 PM` (UTC `20:40:47.424`), Sysmon recorded:

| Field | Value |
|-------|-------|
| **Image** | `C:\Windows\system32\reg.exe` |
| **Process ID** | `2704` |
| **TargetObject** | `HKU\S-1-5-21-...-1001\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce\SysHealthCheck` |
| **Details** | `C:\Windows\Temp\nonexistent.exe` |
| **User** | `MALWARE-ANALYST\user` |
| **RuleName** | `T1060,RunKey` (legacy ATT&CK ID; current: **T1547.001**) |

The command executed from a PowerShell prompt as `C:\Users\user>`:

```text
reg add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce" /v "SysHealthCheck" /t REG_SZ /d "C:\Windows\Temp\nonexistent.exe" /f
```

**Behavioral Analysis:**

- `RunOnce` executes once at the next user logon, then **deletes itself** — the artifact is gone after it fires.
- The value name `SysHealthCheck` masquerades as a legitimate system check.
- The payload path `C:\Windows\Temp\nonexistent.exe` **does not exist** — persistence validation / dry run, not a working payload.
- Execution used signed, native `reg.exe` (living-off-the-land) from PowerShell.

**Evidence:** `screenshots/06-sysmon-eid13-runonce.png`, `screenshots/07-reg-add-command.png`

---

## Containment & Eradication

| Action | Status |
|--------|--------|
| Block source host `192.168.57.4` at host firewall / network ACL | ✅ Done (lab) |
| Disable compromised account `user` / force password reset | ✅ Done |
| Delete malicious RunOnce value (`SysHealthCheck`) | ✅ Done |
| Verify no other `Run` / `RunOnce` keys modified (Sysmon EID 12/13 hunt) | ✅ Clean |
| Verify no scheduled tasks, services, or WMI event subscriptions created | ✅ Clean |
| Remove direct 3389 exposure; require MFA / VPN / RD Gateway | ✅ Recommended |

---

## Detection Improvement

| Gap | Recommended Rule / Query |
|-----|--------------------------|
| Low-volume RDP brute force (slow, <5/min) may evade thresholds | **Sigma:** `4625` count by `TargetUserName` + source IP over 15 min, alert when followed by `4624` for the same account |
| Registry RunOnce changes by non-installer processes | **KQL/Elastic:** `event.code: 13 AND registry.path: (*\\RunOnce\\*) AND NOT process.name: ("msiexec.exe", "setup.exe", "installer*")` |
| NTLM auth for local accounts over RDP | **Detection:** `4624` with `AuthenticationPackage: NTLM`, `LogonType: 3`, and local `TargetUserName` values |
| RDP exposed to the internal subnet without a jump host | **Config Audit:** `Get-NetFirewallRule -DisplayGroup "Remote Desktop" \| Where-Object {$_.Enabled -eq "True" -and $_.RemoteAddress -ne "VPN_SUBNET"}` |
| Weak password policy allows dictionary passwords | **Audit:** periodic password audit against common wordlists; enforce length/blocklist policy |

---

## Evidence Index

| # | File | Original Name | Description | Phase |
|---|------|---------------|-------------|-------|
| 1 | `screenshots/01-nmap-scan.png` | `nmap scan.png` | Attacker recon: `nmap -sS -p- 192.168.57.3`; 135, 139, 445, 3389 open | Recon |
| 2 | `screenshots/02-crowbar-bruteforce.png` | `crowbar brute force.png` | Crowbar RDP wordlist attack (`test.txt`); success `user:Test1234!` | Credential Access |
| 3 | `screenshots/03-event-viewer-bruteforce.png` | `event viwer brute force.png` | Security log: wall of `4625` failures and `4624` successes at 9:33 PM | Triage |
| 4 | `screenshots/04-logon-type.png` | `log on type.png` | Event details: Logon Type `3` | Confirmation |
| 5 | `screenshots/05-4624-details.png` | `success info.png` | `4624` details: user, Logon ID `0x78C1A`, NTLM V2, workstation `kali`, `192.168.57.4` | Confirmation |
| 6 | `screenshots/06-sysmon-eid13-runonce.png` | `reg key addition.png` | Sysmon EID 13: `reg.exe` sets `RunOnce\SysHealthCheck` → `C:\Windows\Temp\nonexistent.exe` | Persistence |
| 7 | `screenshots/07-reg-add-command.png` | `reg key added.png` | PowerShell `reg add` command and success confirmation | Persistence |

---

## Lessons Learned

1. **RDP on 3389 is a high-value target** — weak passwords (`Test1234!`) fall in seconds to a wordlist.
2. **Logon Type 3 can be RDP** — NLA makes RDP authenticate as a network logon. Don't filter it out.
3. **RunOnce is sneakier than Run** — it self-deletes after execution. Catch it in real time (Sysmon EID 13) or miss it.
4. **Workstation Name in 4624 is gold** — `kali` plus source `192.168.57.4` is direct attribution.
5. **Attackers test persistence with dummy payloads** — `nonexistent.exe` suggests validation before deploying real malware.
6. **Trust the screenshot over the summary** — the legacy `T1060,RunKey` tag maps to current **T1547.001**; read event fields, not just rule labels.

---

## References

- [MITRE ATT&CK T1595 — Active Scanning](https://attack.mitre.org/techniques/T1595/)
- [MITRE ATT&CK T1110.001 — Password Guessing](https://attack.mitre.org/techniques/T1110/001/)
- [MITRE ATT&CK T1021.001 — Remote Desktop Protocol](https://attack.mitre.org/techniques/T1021/001/)
- [MITRE ATT&CK T1078.003 — Local Accounts](https://attack.mitre.org/techniques/T1078/003/)
- [MITRE ATT&CK T1547.001 — Registry Run Keys / Startup Folder](https://attack.mitre.org/techniques/T1547/001/)
- [Microsoft: Event ID 4624](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624)
- [Microsoft: Event ID 4625](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4625)
- [Sysmon Event ID 13 — Registry Value Set](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-13-registry-value-set)

---

*End of Case 001 — Archived for training reference.*
