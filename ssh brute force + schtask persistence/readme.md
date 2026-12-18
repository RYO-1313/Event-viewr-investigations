# Case 002: The Tenant Who Never Left

*An SSH brute force, a scheduled task, and a log that kept its mouth shut.*

**Analyst:** SOC L1 Trainee (lab environment)
**Incident window:** 2026-12-15, 18:42–18:46
**Target:** `MALWARE-ANALYST\vboxuser`
**Verdict:** Confirmed intrusion — contained

---

The call came at 6:42 PM, the way these things always do: not a scream, just a number.

The lab was quiet. The kind of quiet that makes a fan spin sound like a knock at the door. I pulled the Security log onto the second monitor and let it talk.

Four hundred fifty-eight of them, to be exact. I had the Security log filtered down to logon events, and there they were, stacked like cars in fog — `4625`, `4625`, `4625` — a queue of failed passwords all stamped `12/15/2026 6:42:27 PM`. Then, near the top of the pile, a `4624`. Success.

The account was `vboxuser`. The logon ID was `0x3E7`.

That last part bothered me. `0x3E7` is the ID Windows hands to SYSTEM, not to a person. But the name in the event was a person's. Somewhere inside that contradiction was the story, and I hadn't found it yet.

Brute force isn't a clever crime. It's someone standing at the door trying every key on a ring until the lock gives — and it only gives because somebody picked a password that belonged on a wordlist. Four hundred fifty-eight attempts is not patience. It's automation with a clock.

![458 logon events: a wall of 4625 failures followed by 4624 successes](screenshots/01-ssh-bruteforce-4625-4624.png)

A brute force is a loud thing. The quiet part is what comes after.

I widened the filter to `4688` — process creation — and gave the intruder an hour. If they had done anything with that login, Windows would have written it down. It did.

At `6:42:42 PM`, `powershell.exe` was born. Its parent was not Explorer. It was not `cmd.exe`. It was `C:\Program Files (x86)\OpenSSH\sshd-session.exe`.

The front door wasn't RDP. It was SSH.

On a Windows box, that's the servant's entrance. Port 22, OpenSSH, password authentication — the door everyone forgets to lock because they're watching 3389.

![4688: sshd-session.exe spawning powershell.exe as vboxuser](screenshots/02-powershell-from-sshd.png)

Then the tour began.

`6:42:51 PM` — `whoami`. Same second — `systeminfo`. `6:42:53 PM` — `net user`. `6:42:53 PM` — `ipconfig /all`. `6:42:55 PM` — `tasklist`. Five tools, four seconds, one logon ID: `0xB4D7C`, the one that actually belonged to `vboxuser`.

He wasn't stealing anything. He was measuring the house.

Look at what he measured it with. Every one of those binaries is signed by Microsoft and ships with Windows. Not one of them is malware. That's the point — he didn't bring a toolkit, he used the house's own tools. A product watching for bad files would have seen nothing but good ones.

![whoami: MALWARE-ANALYST\vboxuser](screenshots/03-whoami.png)

![systeminfo: host and OS reconnaissance](screenshots/04-systeminfo.png)

![net user: local account enumeration](screenshots/05-net-user.png)

![ipconfig /all: network configuration discovery](screenshots/06-ipconfig-all.png)

![tasklist: running process discovery](screenshots/07-tasklist.png)

Then the noise stopped. For three minutes the log sat still — long enough to wonder if he'd left. He hadn't. He was writing a note.

At `6:45:48 PM` came the real move. The command line sat in the event like a signed confession:

```text
"C:\Windows\system32\schtasks.exe" /create /tn notmalicious /tr C:\Users\vboxuser\notmalicious /sc onlogon /ru SYSTEM
```

Read it slowly. A task named `notmalicious` — a wink from someone who thinks you won't look. A trigger of `onlogon` — every time anyone signs in. A payload in the user's own folder. And `/ru SYSTEM` — run as the highest authority on the box.

![4688: schtasks.exe creating the notmalicious task as SYSTEM](screenshots/08-schtasks-create.png)

Task Scheduler confirmed it. Author: `MALWARE-ANALYST\vboxuser`. Run as: `SYSTEM`. Trigger: at log on of any user. Last run: `12/18/2026 1:34:04 AM`. Last result: `0x80070002` — the system cannot find the file specified.

Three days later, the task had woken up, reached for `C:\Users\vboxuser\notmalicious`, and closed its hand on nothing. The intruder never dropped the payload. They just wanted to know the door would open.

`/ru SYSTEM` is the part that turns a prank into a problem. A task running as SYSTEM at every logon is a key to the whole house: it survives reboots, ignores the user being logged off, and runs with more authority than the account that created it. If a payload had been sitting at that path, the intruder would have had a SYSTEM-level foothold that re-armed itself every time anyone signed in.

![Task Scheduler: notmalicious, run as SYSTEM, last result 0x80070002](screenshots/09-task-scheduler-notmalicious.png)

Before I closed the case, I checked the one thing that makes a bad night worse: `1102`, and its older brother `104`. Zero events. He hadn't swept the floor.

A man who doesn't clear the logs is either confident or careless. On the night of, the difference doesn't matter much.

![Event Viewer: log-clear events filtered, zero results](screenshots/10-log-clearance-check.png)

So I did the cleanup. Deleted the task. Disabled the account. Checked for other scheduled tasks, services, and Run keys — nothing else moved. One footprint, no luggage. Then I recommended killing password authentication on SSH entirely and restricting it to keys, because a password is only a secret until someone guesses it.

The logs told me what he did, minute by minute. They never told me where he came from. The source address wasn't in the evidence I pulled — a gap I'd fix before the next one.

Somewhere out there, a key is still under the mat. It just doesn't fit anything yet.

---

*Story version. For the formal case file — timeline, MITRE mapping, containment, and detection rules — see [`report.md`](report.md).*
