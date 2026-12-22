# Case 001: RDP Brute Force → Registry RunOnce Persistence

*How a wordlist got into an RDP session, and a self-deleting RunOnce key I almost missed.*

**Analyst:** SOC L1 student (lab environment)
**Incident window:** 2026-12-05, 21:33–21:41 (target local)
**Target:** `MALWARE-ANALYST\user`
**Verdict:** Confirmed intrusion — contained

---

I'm a student learning SOC investigation, and this was one of my first full cases in the lab. I ran the attack myself on an isolated network, then went to the victim's Event Viewer to see what evidence it left behind and whether I could follow the chain from the first alert to persistence. The short version: an RDP password guess succeeded, and seven minutes later `reg.exe` wrote a RunOnce key pointing to a file that didn't exist.

I started with the Security log. At 9:33:13 PM on December 5, I found a dense cluster of `4625` failures, all stamped the same second and all aimed at `user`. Above them were two `4624` successes — 9:33:13 and 9:33:58.

![Event Viewer: a cluster of 4625 failures with 4624 successes above them](screenshots/03-event-viewer-bruteforce.png)

That pattern — many failures, then a success — is what I expected from a brute force. The same-second timing looked automated rather than someone typing guesses by hand.

Earlier that afternoon, at 3:31 PM on the attacker's clock, an `nmap -sS -p-` scan had swept the target. The open ports were `135`, `139`, `445`, and `3389` — `ms-wbt-server`. Remote Desktop.

![nmap SYN scan: ports 135, 139, 445, and 3389 open on 192.168.57.3](screenshots/01-nmap-scan.png)

Two minutes later, at 3:33:11 PM, Crowbar ran with a wordlist called `test.txt` and one username — `user`. It tried `iloveyou` first and got `ACCOUNT_LOCKED_OR_PASSWORD_EXPIRED`. Then it tried `Test1234!`. `RDP-SUCCESS`.

`Test1234!` is a weak password: a dictionary word with a capital letter and a symbol at the end. That's exactly the kind of password a wordlist is built to guess.

![Crowbar: wordlist attack against RDP, success with user:Test1234!](screenshots/02-crowbar-bruteforce.png)

Once the login succeeded, the `4624` recorded Logon Type `3`, NTLM, NTLM V2, workstation name `kali`, source address `192.168.57.4`, source port `0`, and Logon ID `0x78C1A`.

A Logon Type `3` is a network logon, not Type `10` (RemoteInteractive). That's something I had to get straight: with NLA enforced, RDP authenticates over the network first, before the interactive session starts. If I had filtered only for Type `10`, I would have missed this session. The NTLM V2 also fits a local account — there was no domain controller handing out a Kerberos ticket.

![Logon Information: Logon Type 3](screenshots/04-logon-type.png)

![4624 details: user, Logon ID 0x78C1A, workstation kali, source 192.168.57.4, NTLM V2](screenshots/05-4624-details.png)

Seven minutes after the `4624`, at 9:40:47 PM, Sysmon recorded Event ID `13` — registry value set. The process was `C:\Windows\system32\reg.exe`, running as `MALWARE-ANALYST\user`. It wrote:

`HKCU\...\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce\SysHealthCheck`

with the value `C:\Windows\Temp\nonexistent.exe`.

The Sysmon rule tag read `T1060,RunKey`. That confused me at first. `T1060` is the old ATT&CK ID for registry Run keys; the current mapping is `T1547.001`. What helped was reading the event fields instead of trusting the rule label. The long `HKU\S-1-5-21-...` path is also just the machine's way of writing the current user's hive — the same place as `HKCU` when you're logged in as that user.

![Sysmon Event ID 13: reg.exe writing RunOnce\SysHealthCheck pointing to C:\Windows\Temp\nonexistent.exe](screenshots/06-sysmon-eid13-runonce.png)

The PowerShell command was:

```text
reg add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce" /v "SysHealthCheck" /t REG_SZ /d "C:\Windows\Temp\nonexistent.exe" /f
```

`The operation completed successfully.`

![PowerShell: reg add writing the SysHealthCheck RunOnce value](screenshots/07-reg-add-command.png)

`RunOnce` is different from a normal `Run` key. A `Run` value stays across reboots; a `RunOnce` value runs at the next logon and Windows deletes it afterward. That means the evidence can remove itself. If I had checked the registry later, the key might have been gone. The name `SysHealthCheck` looks like a legitimate health-check task, and the path it points to doesn't exist — `nonexistent.exe` was never in `C:\Windows\Temp`. From the logs alone I can't know intent, but the evidence fits a dry run to validate persistence rather than a working payload.

For cleanup, I blocked `192.168.57.4`, disabled `user`, reset the password, and deleted the RunOnce value. I also checked other Run and RunOnce keys, scheduled tasks, services, and WMI event subscriptions — all clean. Then I recommended removing direct exposure to 3389 and requiring MFA, a VPN, or an RD Gateway. Not glamorous changes, but they're the ones that stop the next wordlist from working.

What I took from this case:

- Logon Type `3` can be RDP when NLA is enforced. Don't filter it out.
- `RunOnce` deletes itself after it fires, so catch the registry write (Sysmon EID 13) while it exists.
- Legacy rule tags like `T1060` map to `T1547.001`. Read the event fields first.
- A missing payload doesn't cancel the persistence attempt.

---

*Personal write-up. For the formal case file — timeline, MITRE mapping, containment, and detection rules — see [`report.md`](report.md).*
