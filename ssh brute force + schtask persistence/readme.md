# Case 002: SSH Brute Force → Scheduled Task Persistence

*How an SSH password guess led to a SYSTEM scheduled task, and why the parent process mattered.*

**Analyst:** SOC L1 student (lab environment)
**Incident window:** 2026-12-15, 18:42–18:46
**Target:** `MALWARE-ANALYST\vboxuser`
**Verdict:** Confirmed intrusion — contained

---

This was my second full case in the lab. I ran the simulation on an isolated network and investigated it from the victim's logs. The main thing I learned here was to check the parent process, and to read full events instead of relying on summary fields.

I filtered the Security log to logon events and got **458 events**, mostly `4625` failures for `vboxuser` at `12/15/2026 6:42:27 PM`, followed by a `4624` success. My note for the success recorded logon ID `0x3E7`, which is the well-known logon ID for `SYSTEM`, while the account was `vboxuser`. That didn't match, and I didn't have an answer for it yet.

![458 logon events: a wall of 4625 failures followed by 4624 successes](screenshots/01-ssh-bruteforce-4625-4624.png)

I had associated SSH with Linux, so seeing it on a Windows host was the first thing that made me slow down. It produced the same `4625` → `4624` pattern I had seen with RDP in the first case.

I widened the filter to `4688` — process creation — for the hour after the login. At `6:42:42 PM`, `powershell.exe` was created with the command line:

```text
"c:\windows\system32\windowspowershell\v1.0\powershell.exe" -c powershell.exe
```

Its parent process was `C:\Program Files (x86)\OpenSSH\sshd-session.exe`, and the creator subject was `MALWARE-ANALYST\vboxuser` with logon ID `0xB4D7C`.

![4688: sshd-session.exe spawning powershell.exe as vboxuser](screenshots/02-powershell-from-sshd.png)

This was the real learning moment for me. A `powershell.exe` event by itself doesn't tell you much. The parent process is what shows how the session got there. `powershell.exe` spawned by `sshd-session.exe` means someone authenticated over SSH and got a shell. The `0xB4D7C` logon ID in the process events also gave me the user's actual session, unlike the `0x3E7` in my earlier note. The lesson I wrote down was: when a summary line and the process events disagree, trust the process events and read the full `4624` fields — logon type, authentication package, source address — before drawing conclusions.

Four seconds later, under the same logon ID, five built-in Windows tools ran:

| Time | Process | Command |
|------|---------|---------|
| 6:42:51 PM | `whoami.exe` | `whoami.exe` |
| 6:42:51 PM | `systeminfo.exe` | `systeminfo.exe` |
| 6:42:53 PM | `net.exe` | `net user` |
| 6:42:53 PM | `ipconfig.exe` | `ipconfig.exe /all` |
| 6:42:55 PM | `tasklist.exe` | `tasklist.exe` |

All of them are signed Microsoft binaries that ship with Windows. Individually they're ordinary; as a sequence right after an SSH login, they match a standard discovery burst. A detection tool watching only for malicious files would have seen nothing unusual.

![whoami: MALWARE-ANALYST\vboxuser](screenshots/03-whoami.png)

![systeminfo: host and OS reconnaissance](screenshots/04-systeminfo.png)

![net user: local account enumeration](screenshots/05-net-user.png)

![ipconfig /all: network configuration discovery](screenshots/06-ipconfig-all.png)

![tasklist: running process discovery](screenshots/07-tasklist.png)

At `6:45:48 PM`, `schtasks.exe` ran with this command line:

```text
"C:\Windows\system32\schtasks.exe" /create /tn notmalicious /tr C:\Users\vboxuser\notmalicious /sc onlogon /ru SYSTEM
```

Reading the arguments: the task is named `notmalicious`, the trigger is `onlogon`, the target path is inside the user's folder, and `/ru SYSTEM` runs it as the highest local privilege. The name looks like a joke, but the `/ru SYSTEM` part is serious.

![4688: schtasks.exe creating the notmalicious task as SYSTEM](screenshots/08-schtasks-create.png)

Task Scheduler confirmed the task: author `MALWARE-ANALYST\vboxuser`, run as `SYSTEM`, "Run whether user is logged on or not", trigger at log on of any user, last run `12/18/2026 1:34:04 AM`, last result `0x80070002` — the system cannot find the file specified.

Three days later, the task fired and failed because `C:\Users\vboxuser\notmalicious` was never created. The payload was never dropped, but the task itself was real and armed to run as SYSTEM at every logon. A failed result doesn't mean nothing happened; this looks like a persistence validation attempt. If a payload had existed at that path, it would have run with SYSTEM privileges and re-armed itself every time anyone signed in.

![Task Scheduler: notmalicious, run as SYSTEM, last result 0x80070002](screenshots/09-task-scheduler-notmalicious.png)

Before closing the case, I checked for log clearing: `1102` and the older `104`. Zero events. The Security log held 565,130 events at review time. That absence is still a finding worth recording — it separates "did not clear the logs" from "cleared the logs and we lost visibility."

![Event Viewer: log-clear events filtered, zero results](screenshots/10-log-clearance-check.png)

For cleanup, I deleted the task, disabled `vboxuser`, and reset the password. I also checked for other scheduled tasks, services, and Run keys — nothing else was changed. Then I recommended disabling SSH password authentication and requiring keys, and restricting SSH exposure to a management network or jump host.

One thing I couldn't find was the source IP address. It wasn't captured in the evidence I pulled, which is a gap in the logging rather than a dead end. The fix would be to enable `Microsoft-Windows-OpenSSH/Operational` logging and keep SSH auth logs.

What I took from this case:

- The parent process is the pivot. `powershell.exe` alone is noise; `sshd-session.exe` → `powershell.exe` tells you how the attacker got in.
- `0x3E7` is SYSTEM's logon ID. Check the full `4624` fields and the `4688` events for the actual user session (`0xB4D7C`).
- `4688` command-line auditing carried this case. Without it, I would only have seen that `schtasks.exe` ran.
- A failed task (`0x80070002`) is still a real persistence attempt.
- Check for log clearing (`1102`/`104`) every time.
- An unknown source IP is a detection gap to fix before the next investigation.

---

*Personal write-up. For the formal case file — timeline, MITRE mapping, containment, and detection rules — see [`report.md`](report.md).*
