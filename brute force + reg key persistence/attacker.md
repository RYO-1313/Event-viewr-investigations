# Attacker Recreation — Case 001: RDP Brute Force → Registry RunOnce Persistence

**Perspective:** Red Team / Adversary Emulation  
**Objective:** Gain initial access via RDP, establish low-footprint persistence, validate telemetry gaps  
**Environment:** Kali Linux (`kali`, 192.168.57.4) → MALWARE-ANALYST (192.168.57.3) over isolated lab network

---

## Attack Chain Overview

```mermaid
flowchart LR
    A[Recon: nmap -sS] --> B[Credential Access: Crowbar RDP Brute Force]
    B --> C[Initial Access: xfreerdp RDP Session]
    C --> D[Persistence: reg add HKCU\\RunOnce]
    D --> E[Validation: Sysmon EID 13 visibility check]
```

---

## Step-by-Step Execution with MITRE Mapping

### 1. Reconnaissance — Port Scan (T1595)

**Command:**
```bash
nmap -sS -p- 192.168.57.3
```

**Result:** Port 3389/tcp (RDP) open.

**MITRE ATT&CK:**
| Tactic | Technique | ID | Notes |
|--------|-----------|----|-------|
| Reconnaissance | Active Scanning: TCP SYN Scan | **T1595** | Stealth SYN scan (`-sS`), full port range (`-p-`) |

> 📸 **Screenshot:** `screenshots/01-nmap-scan.png`

---

### 2. Credential Access — RDP Password Guessing (T1110.001)

**Tool:** `crowbar` (chosen over Hydra due to RDP protocol stability issues)

**Command:**
```bash
crowbar -b rdp -s 192.168.57.3/32 -u user -C test.txt
```

**Wordlist:** `test.txt`, containing `Test1234!` (weak password policy simulation)

**Result:** Password cracked — `Test1234!`

**MITRE ATT&CK:**
| Tactic | Technique | ID | Notes |
|--------|-----------|----|-------|
| Credential Access | Brute Force: Password Guessing | **T1110.001** | Online attack against RDP; low volume, targeted user |

> 📸 **Screenshot:** `screenshots/02-crowbar-bruteforce.png`

> **Tooling Note:** Hydra (`-M rdp`) frequently fails with "protocol mismatch" or segmentation faults against modern Windows RDP (NLA + CredSSP). Crowbar uses FreeRDP under the hood and handles negotiation more reliably.

---

### 3. Initial Access — RDP Session Establishment (T1021.001)

**Tool:** `xfreerdp` (FreeRDP client)

**Command:**
```bash
xfreerdp /u:user /p:'Test1234!' /v:192.168.57.3 /cert:ignore /sec:nla /gdi:sw
```

**Parameter Breakdown:**
| Flag | Purpose |
|------|---------|
| `/u:user` | Username |
| `/p:'Test1234!'` | Password (quoted for special chars) |
| `/v:192.168.57.3` | Target IP |
| `/cert:ignore` | Bypass certificate validation (self-signed lab cert) |
| `/sec:nla` | **Force NLA (Network Level Authentication)** — critical for FlareVM |
| `/gdi:sw` | **Force software rendering (GDI)** — avoids GPU/driver issues in VM |

**Why `/sec:nla` and `/gdi:sw` were required:**
- FlareVM is a hardened analysis VM, not a standard Windows build
- FreeRDP auto-negotiates security protocol; mismatch causes "Security layer negotiation failed"
- Forcing NLA aligns with target's enforced NLA policy
- Software rendering (`/gdi:sw`) prevents black-screen/freeze from virtual GPU incompatibility

**Result:** Interactive RDP session as `user` on `MALWARE-ANALYST`

**MITRE ATT&CK:**
| Tactic | Technique | ID | Notes |
|--------|-----------|----|-------|
| Initial Access / Lateral Movement | Remote Services: Remote Desktop Protocol | **T1021.001** | Valid credentials, NLA-authenticated session |

> 📸 **Screenshot:** `screenshots/03-event-viewer-bruteforce.png` (Victim side: 4625 cluster and 4624 successes)  
> 📸 **Screenshot:** `screenshots/04-logon-type.png` (Victim side: 4624 Logon Type 3)  
> 📸 **Screenshot:** `screenshots/05-4624-details.png` (Victim side: full 4624 with workstation name `kali`, source `192.168.57.4`, Logon ID `0x78C1A`)

---

### 4. Persistence — Registry RunOnce Key (T1547.001)

**Command:**
```cmd
reg add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce" /v "SysHealthCheck" /t REG_SZ /d "C:\Windows\Temp\nonexistent.exe" /f
```

**Parameter Breakdown:**
| Parameter | Value | Rationale |
|-----------|-------|-----------|
| `HKCU\...\RunOnce` | Current user, executes once at next logon, then **self-deletes** | Stealthier than `Run` — artifact disappears after trigger |
| `/v "SysHealthCheck"` | Legitimate-sounding name | Masquerades as health/telemetry task |
| `/t REG_SZ` | String value | Standard for command paths |
| `/d "C:\Windows\Temp\nonexistent.exe"` | **Non-existent payload** | **Dry-run / validation** — confirms persistence works without dropping malware |
| `/f` | Force overwrite | No prompt |

**Why RunOnce over Run?**
- `Run` persists across reboots — higher detection surface
- `RunOnce` executes **once**, then **registry key is deleted by Windows** — "self-cleaning"
- Ideal for: "smash-and-grab" ops, validation, or staging a one-time loader

**MITRE ATT&CK:**
| Tactic | Technique | ID | Notes |
|--------|-----------|----|-------|
| Persistence | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | **T1547.001** | RunOnce sub-technique; self-deleting |
| Defense Evasion | Same technique — hides in legitimate autostart area, uses signed binary (`reg.exe`) | **T1547.001** | Living-off-the-land, minimal forensic residue |

> 📸 **Screenshot:** `screenshots/06-sysmon-eid13-runonce.png` — Sysmon EID 13 capture (TargetObject, Value, MITRE tag)  
> 📸 **Screenshot:** `screenshots/07-reg-add-command.png` — PowerShell `reg add` command execution

> **Note on MITRE ID in Sysmon screenshot:** The tool displays `T1060` (legacy/pre-ATT&CK v8 ID for "Registry Run Keys"). Current mapping is **T1547.001**. Both reference the same behavior.

---

### 5. Validation — Telemetry Check

**Objective:** Confirm what the defender sees.

**Actions:**
- Open Event Viewer on victim → Filter 4625/4624 → Observe correlation
- Open Sysmon → Filter EID 13 → Observe registry modification with MITRE tag

**Finding:** Both Security and Sysmon logs capture the attack chain **fully**.

**Implication for Red Team:** In environments with Sysmon + proper Security auditing, this chain is **highly detectable**. Evasion would require:
- Disabling Sysmon (tampering — noisy)
- Using alternate persistence (WMI, scheduled tasks, services — different telemetry)
- Living-off-the-land binaries that don't trigger EID 13 (e.g., `schtasks.exe` → EID 1 process create)

---

## Complete MITRE ATT&CK Summary (Attacker View)

| Phase | Tactic | Technique | ID | Command / Action |
|-------|--------|-----------|----|------------------|
| Recon | Reconnaissance | Active Scanning: TCP SYN Scan | **T1595** | `nmap -sS -p- 192.168.57.3` |
| Credential Access | Credential Access | Brute Force: Password Guessing | **T1110.001** | `crowbar -b rdp -u user -C test.txt` |
| Initial Access | Initial Access / Lateral Movement | Remote Services: RDP | **T1021.001** | `xfreerdp /u:user /p:'Test1234!' /v:192.168.57.3 /sec:nla /gdi:sw` |
| Persistence | Persistence | Boot/Logon Autostart: Registry Run Keys / Startup Folder | **T1547.001** | `reg add HKCU\...\RunOnce /v SysHealthCheck /d "C:\Windows\Temp\nonexistent.exe"` |
| Defense Evasion | Defense Evasion | Same as above (sub-technique) | **T1547.001** | RunOnce self-deletion, signed binary, masqueraded name |

---

## Detection Surface Analysis (What Blue Sees)

| Data Source | Event | Detection Confidence | Notes |
|-------------|-------|---------------------|-------|
| Security Log | 4625 (failure) × N → 4624 (success) | **High** | Logon Type 3, NTLM, source IP, workstation name all present |
| Security Log | 4624 (Logon Type 3, NTLM) | **High** | Workstation name `kali` is strong attribution |
| Sysmon | EID 13 (Registry Value Set) | **High** | RunOnce path, value, process (`reg.exe`) all logged |
| Sysmon | EID 1 (Process Create) | **Medium** | `reg.exe` command line visible if command-line logging enabled |
| Network | RDP (3389) flow | **Medium** | Source/dest IP, duration — but encrypted payload |

---

## Red Team Improvements (For Future Emulation)

| Gap | Improvement |
|-----|-------------|
| Password spray too fast / single account | Use `--delay` in crowbar; rotate usernames from AD dump |
| NTLM auth leaves strong artifacts | Target Kerberos-enabled domain accounts; use `runas /netonly` for PTH |
| RunOnce visible in Sysmon EID 13 | Test alternate: `HKCU\Environment\UserInitMprLogonScript` (EID 12/13), WMI event subscription (EID 19/20), or `schtasks /create /sc ONLOGON` |
| Dummy payload (`nonexistent.exe`) | Stage real loader (e.g., Cobalt Strike artifact, Sliver, or custom) — but only in authorized scope |
| No cleanup of Security 4624 | Impossible to purge — focus on not generating it (valid creds, pass-the-hash) |

---

## Artifacts for Blue Team Correlation

| Artifact | Value |
|----------|-------|
| Attacker IP | `192.168.57.4` |
| Attacker Hostname | `kali` (seen in 4624) |
| Compromised Account | `user` (local) |
| Cracked Password | `Test1234!` |
| RDP Client | FreeRDP / xfreerdp (User-Agent not logged in 4624, but NTLM + workstation name gives it away) |
| Persistence Key | `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce\SysHealthCheck` |
| Persistence Payload | `C:\Windows\Temp\nonexistent.exe` (non-existent — validation artifact) |
| Tooling | `nmap`, `crowbar`, `xfreerdp`, `reg.exe` (LOLBIN) |

---

## References

- [Crowbar GitHub](https://github.com/galkan/crowbar)
- [FreeRDP / xfreerdp Documentation](https://github.com/FreeRDP/FreeRDP)
- [MITRE ATT&CK T1547.001](https://attack.mitre.org/techniques/T1547/001/)
- [Sysmon Event ID 13](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon#event-id-13-registry-value-set)
- [Windows Logon Types](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4624#logon-types)

---

*End of Attacker Recreation — For authorized lab use only.*