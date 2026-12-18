# Case 001: The Key That Erased Itself

*An RDP brute force, a registry key on a one-night lease, and a payload that was never there.*

**Analyst:** SOC L1 Trainee (lab environment)
**Incident window:** 2026-12-05, 21:33–21:41 (target local)
**Target:** `MALWARE-ANALYST\user`
**Verdict:** Confirmed intrusion — contained

---

The Security log didn't whisper. It brought a crowd.

December 5th, 9:33:13 PM. Failure after failure, all stamped the same second, all aimed at one account: `user`. A wall of `4625`. Then, sitting above the pile, `4624`. Success. Twice — 9:33:13 and 9:33:58.

A "yes" after a hundred "no"s is never just a "yes". It's the sound of a lock giving up.

Nobody types a hundred passwords in a second. The failures at 9:33:13 were a script with a wordlist and no reason to stop — the same logic that makes a dictionary attack boring, and boring is exactly what gets people.

![Event Viewer: a cluster of 4625 failures with 4624 successes above them](screenshots/03-event-viewer-bruteforce.png)

Somebody had knocked. Before they knocked, they had read the outside of the house. Earlier that afternoon — 3:31 PM on the attacker's clock — an `nmap -sS -p-` swept the target from top to bottom. Windows answered with the usual small talk: `135`, `139`, `445`, and then `3389` — `ms-wbt-server`. Remote Desktop.

Four open ports. One of them was a door.

![nmap SYN scan: ports 135, 139, 445, and 3389 open on 192.168.57.3](screenshots/01-nmap-scan.png)

Two minutes later, at 3:33:11 PM, Crowbar came knocking. A wordlist called `test.txt` and one username — `user`. It tried `iloveyou` first and got a strange `ACCOUNT_LOCKED_OR_PASSWORD_EXPIRED` flag. Then it tried `Test1234!`. `RDP-SUCCESS`.

The password wasn't a fortress. It was a dictionary word with a capital letter and a punctuation mark on the end — the kind of secret people pick because it's easy to type.

![Crowbar: wordlist attack against RDP, success with user:Test1234!](screenshots/02-crowbar-bruteforce.png)

Once the door was open, Windows wrote down the guest's description. `4624`, Logon Type `3`, NTLM, NTLM V2. Workstation name: `kali`. Source address: `192.168.57.4`. Source port: `0`. Logon ID: `0x78C1A`.

A Logon Type `3` is a network logon, not a console seat at the desk. That trips people up: RDP isn't always Type `10` — with NLA enforced, Windows authenticates over the network first, before the interactive session ever spawns. Don't let the `3` talk you into filtering RDP out of your query.

The NTLM V2 is a tell as well. This was a local account, so there was no domain controller standing by to hand out a Kerberos ticket. The event didn't just say someone got in; it told me what kind of door it was.

![Logon Information: Logon Type 3](screenshots/04-logon-type.png)

![4624 details: user, Logon ID 0x78C1A, workstation kali, source 192.168.57.4, NTLM V2](screenshots/05-4624-details.png)

Seven minutes after that 4624, at 9:40:47 PM, Sysmon filed a `Event ID 13` — registry value set. The process holding the pen was `C:\Windows\system32\reg.exe`, running as `MALWARE-ANALYST\user`.

The key it wrote:

`HKCU\...\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce\SysHealthCheck`

The value: `C:\Windows\Temp\nonexistent.exe`.

The Sysmon rule tag reads `T1060,RunKey` — that's the old ATT&CK number for registry Run keys. The current mapping is `T1547.001`. And that long `HKU\S-1-5-21-...` in the target path is just the machine's formal way of saying "this user's hive" — the same place as `HKCU` if you're the one sitting in it.

![Sysmon Event ID 13: reg.exe writing RunOnce\SysHealthCheck pointing to C:\Windows\Temp\nonexistent.exe](screenshots/06-sysmon-eid13-runonce.png)

The PowerShell window that did it is a plain as a signed receipt:

```text
reg add "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce" /v "SysHealthCheck" /t REG_SZ /d "C:\Windows\Temp\nonexistent.exe" /f
```

`The operation completed successfully.`

![PowerShell: reg add writing the SysHealthCheck RunOnce value](screenshots/07-reg-add-command.png)

`RunOnce` is the clever part. A normal `Run` key is a squatter — it stays for good. `RunOnce` has a one-night lease: Windows runs the value at the next logon, then deletes the key on its way out. A self-cleaning key. It fires, and the evidence wipes itself off the board.

He named it `SysHealthCheck` — a name that sounds like something a helpdesk would install. The payload it pointed at didn't exist. No file named `nonexistent.exe` ever sat in `C:\Windows\Temp`. There was nothing to execute.

Either he was sloppy, or he wanted to know the door would open before he carried anything through it. I know which one I'd bet on.

The cleanup was short, because the footprint was. Blocked `192.168.57.4`, disabled `user`, reset the password, deleted the key. I hunted the rest of the house too — other Run and RunOnce values, scheduled tasks, services, WMI event subscriptions. Clean. Then I recommended retiring password authentication for RDP, pulling direct exposure to 3389 off the network, and standing the service behind MFA or a VPN gateway. None of those are glamorous fixes. They're the kind that keep the next wordlist from working.

`RunOnce` was built to leave no forwarding address. We got to it before it got to move.

The scan gave me a port. The failures gave me an account. The 4624 gave me a name and an address. The registry key gave me intent. And the empty path gave me the only mercy in the file: this time, there was no payload behind the door.

---

*Story version. For the formal case file — timeline, MITRE mapping, containment, and detection rules — see [`report.md`](report.md).*
