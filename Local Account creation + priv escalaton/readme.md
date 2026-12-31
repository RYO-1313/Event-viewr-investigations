# Case 003: Local Account Creation → Privilege Escalation and Startup Folder Persistence

*A legitimate local account created an admin account called `IT`, logged into it, and left a batch script in the all-users Startup folder.*

**Analyst:** SOC L1 student (lab environment)
**Incident window:** 2026-12-29, 14:46–14:50 (local)
**Target:** `MALWARE-ANALYST\vboxuser` → newly created `MALWARE-ANALYST\IT`
**Verdict:** Confirmed intrusion — insider misuse of a legitimate local account (containment recommended)

---

This case was different from the first two because there was no outside initial access to find. At 2:46 PM on December 29 I got an alert that a new account named `IT` had been added to the Administrators group. `vboxuser` is a real local account on the machine, and the activity fits someone with physical access to the host — an insider using their own account — rather than credentials stolen from outside.

I started with an XML query for every Security event containing the string `IT` in its event data:

```xml
<QueryList>
  <Query Id="0" Path="Security">
    <Select Path="Security">*[EventData[Data='IT']]</Select>
  </Query>
</QueryList>
```

That returned 164 events, but the account-management sequence was easy to pick out. At `2:46:29 PM`, `vboxuser` created the account `IT` (`4720`), enabled it in the same second (`4722`), and changed the account name/display name fields (`4738`, two events at `2:46:29 PM`). The Subject Logon ID on the creation event was `0x27FCA`.

![Security log: 4720 account IT created by vboxuser, 4722 enabled, 4738 account changes](screenshots/01-account-created-enabled-modified.png)

Then I filtered for `4732` and the same logon ID `0x27FCA`:

```xml
<QueryList>
  <Query Id="0" Path="Security">
    <Select Path="Security">*[System[(EventID=4732)]]
and *[EventData[Data[@Name='SubjectLogonId']='0x27FCA']]
</Select>
  </Query>
</QueryList>
```

At `2:46:43 PM`, 14 seconds after creation, `vboxuser` added `IT` to `BUILTIN\Administrators`. Same Subject Logon ID `0x27FCA`, so the creation, changes, and group addition were all done from the same `vboxuser` session.

![Event 4732: vboxuser adds IT to BUILTIN\Administrators](screenshots/02-account-added-to-admins.png)

Next I wanted to know whether the new account was actually used:

```xml
<QueryList>
  <Query Id="0" Path="Security">
    <Select Path="Security">*[System[(EventID=4624)]]
and *[EventData[Data[@Name='TargetUserName']='IT']]
</Select>
  </Query>
</QueryList>
```

There were four `4624` events for `IT`: one at `2:47:44 PM` and three at `2:49:38 PM`. The full details for the `2:47:44 PM` logon showed Logon Type `2`, Elevated Token `Yes`, Subject `SYSTEM` with logon ID `0x3E7`, and New Logon account `IT`.

![Event 4624: logon for account IT, Logon Type 2, elevated token](screenshots/03-account-logon-4624.png)

Here I made the same mistake I had made in Case 002. I read `0x3E7` as the logon ID for `IT`. It isn't — in this event `0x3E7` is the **Subject** Logon ID, which belongs to `SYSTEM`. The New Logon ID for `IT` is further down in the event, below the visible part of the screenshot, and I didn't capture it in my notes. That mattered later when I tried to find what the account did.

Logon Type `2` is a local interactive logon, consistent with someone sitting at the machine. RDP logons show up as Type `10`. Combined with `vboxuser` being a legitimate local account, that points to an insider with physical access, not a remote attacker.

I tried to pull the activity from that session using the logon ID from my notes and different account fields — `AccountName`, `SubjectUserName`, and finally `TargetUserName`:

```xml
<QueryList>
  <Query Id="0" Path="Security">
    <Select Path="Security">*[EventData[Data[@Name='SubjectLogonId']='0x3E7']]
and *[EventData[Data[@Name='TargetUserName']='IT']]</Select>
  </Query>
</QueryList>
```

That returned 81 events, but none of them showed persistence. The reason is the same `0x3E7` issue: with Subject Logon ID `0x3E7`, I was looking at events where `SYSTEM` acted on or referenced the `IT` account, not events initiated by `IT`'s own session. To see `IT`'s activity I would need its actual New Logon ID from the `4624`, which I didn't have.

I also checked for log clearing with event ID `1102` — query returned nothing.

So I stepped back and thought about other persistence methods I had learned about. The Startup folder is part of **T1547.001**, the same ATT&CK technique as Registry Run keys. I checked the machine-wide Startup folder:

`C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup`

![File Explorer: Log.bat in the all-users Startup folder](screenshots/04-startup-folder-log-bat.png)

There it was: `Log.bat`, next to the default `desktop.ini`. Its properties showed it was created and modified at `12/29/2026 2:50 PM`, 79 bytes, owned by `MALWARE-ANALYST\IT`.

![Log.bat properties: 79 bytes, created/modified 2:50 PM, owner MALWARE-ANALYST\IT](screenshots/06-log-bat-owner.png)

The Security tab showed `Everyone` has Read & execute and Read permissions, with Write and Modify not allowed.

![Log.bat permissions: Everyone Read & execute and Read](screenshots/05-log-bat-permissions.png)

The timestamp places the script right after the `IT` logons at `2:47:44 PM` and `2:49:38 PM`, and the owner is `IT`. But I never opened the file, so I don't know what those 79 bytes do. I also found no evidence that the script ever ran. I left both as open questions in the report — the script contents should go to L2 for analysis.

I didn't do cleanup in this case, so the report lists recommended containment actions only: preserve the evidence, analyze `Log.bat`, remove `IT` from Administrators and disable/delete the account, secure `vboxuser` through the insider-threat process, and check the other Startup locations.

What I took from this case:

- One string query (`IT`) gives context but also noise — 164 events. Use Event IDs and Subject Logon IDs to connect the real chain.
- `4720` → `4722` → `4738` → `4732` all tied by Subject Logon ID `0x27FCA` is a clear account-creation and admin-escalation sequence.
- `0x3E7` is `SYSTEM`'s logon ID, not the new user's. That's the second case in a row where I tripped on this. Use the `4624` New Logon ID (or target fields) to track the account's own activity.
- Startup folder persistence lives on the filesystem, not in the Event Log. File owner, timestamps, and permissions are useful evidence, but they don't tell you what the script does or whether it ran.
- Unknowns belong in the report: `Log.bat` contents, execution, and `IT`'s actual New Logon ID were not captured. That's a handover to L2.
- A legitimate local account with an interactive Type `2` logon changes the question from "how did someone break in?" to "who had access to this machine?"

---

*Personal write-up. For the formal case file — timeline, MITRE mapping, containment, and detection rules — see [`report.md`](report.md).*
