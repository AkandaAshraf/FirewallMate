# FirewallMate

[![tests](https://github.com/AkandaAshraf/FirewallMate/actions/workflows/tests.yml/badge.svg)](https://github.com/AkandaAshraf/FirewallMate/actions/workflows/tests.yml)

Website: [firewallmate.com](https://firewallmate.com)

A small Windows program that shows who is reaching into your PC and what your
PC connects to, checks your firewall, and tells you when something looks wrong.

It watches every network the PC is on: the home network, the internet, VPNs,
and [ZeroTier](https://www.zerotier.com/) if you use it. A ZeroTier network is
like one big home network over the internet, so every member can try your file
shares and Remote Desktop; that is where this program started. You do not need
ZeroTier to use it.

> **Not a finished product. Use it at your own risk.** We do not advise you to
> simply install it and rely on it as it is. Review the code first, or ask
> someone you trust to: most of it was written with the help of AI, directed
> and tested by the maintainer, and it runs with administrator rights. Nobody
> takes responsibility for what it does.
>
> **How you can help:** review the code, [report what is
> wrong](https://github.com/AkandaAshraf/FirewallMate/issues), or send a fix.
> Companies and other organisations [ask first](CONTRIBUTING.md#companies-and-other-organisations);
> public or non-profit universities, schools and research groups may test it for
> security holes without asking.

*FirewallMate was called ZeroTier Sentinel up to version 1.6.0.
[Updating from it](#updating-from-zerotier-sentinel) keeps your data.*

It runs entirely on your PC. It goes online for three things only. One is on from the start:
once a day it looks on the project's page on GitHub for newer
[detection patterns](#detection-patterns-updated-without-a-new-version), and every two hours after
a check that failed or while those it has are out of date. You can switch that
off. The other two are off until you switch them on: the [AI advisor](#optional-ai-advisor),
which is told what was found and which programs here use the network, with identities stripped
first, and the daily [threat lists](#threat-lists-renewed-every-day), which are downloaded and
compared here. Which addresses your PC talks to is never sent for the patterns or the lists.
With the yes to the lists it also asks GitHub for the number of the newest version.

| Dashboard | Port | What it answers |
|---|---|---|
| **FirewallMate** | 5055 | Is anyone trying to reach into this machine, and what does it connect to? |
| **Active Sessions** | 5056 | Who is signed in, what is connected, what is listening? |

![The FirewallMate dashboard showing invented demo data: four critical findings, three of them with Trust and Block buttons](docs/dashboard.png)

*The FirewallMate dashboard, showing invented data from the demo server (`tests/demo.py`).*

> **It is a second layer, not a firewall to rely on alone.** Keep a working
> firewall underneath: Windows Firewall, or the one in your antivirus suite.
> FirewallMate looks at what got past it, and can block single addresses for a
> while with the help of an AI, if you want that. It tries its best to point out
> remote access and suspicious connections, but no program can point out every
> attack.

Made for Windows 11 and 10 (64-bit); it has been tried on 11, not yet on 10.
This is an independent project and is not affiliated with ZeroTier, Inc.

Private use on your own computer is free under
[The Robot Shrug License 1.2](LICENSE). Every company, public office or other
organisation needs written permission first. The one exception: public or
non-profit universities, schools and research groups may test it for security
holes and teach with it (section 5A).

---

## What it detects

- **critical**: a ZeroTier or other-VPN peer, or an internet address,
  connected to a remote-control or administration service (Remote Desktop,
  file sharing, WinRM, SSH, VNC, remote-desktop tools, Docker API, databases);
  a successful Remote Desktop sign-in, including one arriving through a
  tunnel on this PC itself; any successful sign-in with an account over ZeroTier; a burst of
  failed sign-ins from one source, or guessing spread over many sources, also slowly
  over a day (three addresses from outside your home network, or eight in all); any failed
  sign-in over ZeroTier; a file-share session opened by a ZeroTier peer; a flood of
  connections held by one address; FirewallMate itself being unable to see for three
  passes in a row; an OpenVPN server running on this PC that checks nobody, or whose
  control port is open to the network
- **warning**: a ZeroTier or VPN peer connected to any other port, or to a
  port nothing listens on; a LAN host connected to a remote-control service;
  somebody on the internet connected to any other program here;
  a program that starts to accept connections, once the first three days are over, from a
  folder of a Windows account (such as Downloads or Temp), from `C:\ProgramData` or from a
  folder inside the Windows folder that is open to all (from any other folder, such as
  `C:\Temp` or one on another drive, it is only a note, unless it waits at the port of a
  remote-control or administration service);
  any other successful sign-in over the network, or a file-share session,
  from another machine, also when Windows kept no address of it; a session
  opened without an account (Windows calls it `ANONYMOUS LOGON`) over ZeroTier,
  another VPN or the internet; two to four failed sign-ins from elsewhere, or a
  single one for which Windows kept no address; a burst
  from a trusted address; five or more failed sign-ins at the keyboard or by a
  local program, or so many from this PC's own address, or one there under the name of
  another machine, that something here may be passing them on; a trusted account signing in from an address it has not
  used before; a cleartext sign-in; a sensitive port the firewall really lets
  through over ZeroTier; a firewall
  rule that admits unsolicited traffic from anyone on public networks; the firewall off for a
  profile or for one network adapter, letting everything in by default, or
  its service stopped; another security product that has taken over the
  firewall but does not say it is on; another VPN connected; an OpenVPN server running on this PC or
  set to start with Windows; a port forwarder set in Windows (`netsh interface portproxy`); Windows not recording
  sign-ins; more sign-in failures than could be read, or so many sign-ins between
  two checks that some may have been missed; a ZeroTier address that belongs to another
  device than before, a ZeroTier device or network that was not here before, and settings of a
  ZeroTier network that changed (see *Who is on ZeroTier* under [How detection works](#how-detection-works))
- **info**: a sensitive port that is listening for a ZeroTier network but is firewall-blocked or
  unconfirmed (without ZeroTier see *What can be reached?* on the Firewall card); another security product in charge of the firewall; another VPN installed but not connected; an OpenVPN server
  that is set up but not running; fewer sign-in failures than that from this
  PC itself, at the keyboard, or by a local program; one failed sign-in from an address
  elsewhere, if not over ZeroTier; a web browser
  checking whether your Windows password is blank (Edge and Chrome do this
  when a browser profile is first used, and Windows logs it as a failed
  sign-in with no account name)

A remote-control or administration service is known by its usual port, and at any
other port by its program: SSH, Telnet and VNC servers, Docker, SQL Server, MySQL,
PostgreSQL, MongoDB, Redis and Memcached by the name of their file, Remote Desktop by the
port that is set in Windows. Oracle, Elasticsearch and FTP servers are known at their
usual port only.

That the internet reached some other program is told once for each program and port,
because a game or file sharing that you opened looks the same as a back door. The next
time that day it is on the page only, from the next day on it is a note, and after 90
days it is told again. A program is known by the name of its file here, and all its
temporary ports (49152 and up on most PCs) count as one, unless its name could not be
read. A web server at port 80 or 443 is left out if it is Windows' own or runs from the
Windows folder or Program Files, unless it is a shell or another program that runs what it is handed, such as
PowerShell. The folders inside the Windows folder that are open to
all do not count as that. Whether a folder inside Program Files is open to all is not checked.

A program that lets somebody else see and control this PC (see
[below](#when-a-remote-control-program-starts)) is **critical** when it starts, a
**warning** when it was already running and is properly installed, and **info** once
you said that you use it yourself.

If you switched the threat lists on, a connection with a listed address is a **warning**
or an **info**, depending on the list (see [below](#threat-lists-renewed-every-day)).

New critical and warning findings raise a Windows notification. A finding about one
other machine gets a **Trust** button (fewer alerts about it; a Remote Desktop sign-in or a
burst of wrong passwords is still told) and, if that machine came in, a **Block until I
undo it** button (add an inbound Windows Firewall block for it). A finding that a program
here can be reached from the internet, or one that counts many addresses, has neither. A sign-in you recognise gets **This was me, hide it**: it leaves the page
until it happens again or gets worse, while the history, the notifications and the
AI firewall carry on as before. If it happened again just before you clicked, nothing
is hidden and the page says so. **What happened** lists the last seven days.
Before a change that makes FirewallMate watch less or lets something in, it asks you once more, in a window of
its own: **"FirewallMate: was that you?"** Press OK only if you pressed the button for it just now. If the window comes
by itself, press Cancel: another program on this PC pressed the button. Without an answer nothing is changed. Everything
you change on the page is in the history. [SECURITY.md](SECURITY.md#was-that-you) says what it asks before and where it
does not help.

Notifications can be switched off and on at the bottom of the page. What FirewallMate has to say about itself comes
in any case: that it cannot see or check something, that it did not watch for a while, that it does not run and
cannot be started again, or that it cannot show its page because the port or its key is not to be had.

**Check again after** at the bottom of the page sets how long FirewallMate rests after
each check: 5, 10, 20 (the default) or 60 seconds. It counts at once, two checks never
overlap, and the page shows how often one is really made on your PC, because the check
itself takes time. On the PC this was written on it took 17 to 24 seconds and about 15
seconds of one processor core. So even with a pause of 5 seconds there was one about
every 22 to 29 seconds, and it kept that core busy more than half of the time. The Active
Sessions page looks on its own and follows the same choice while it is open. After its
window is closed it goes on checking until you sign out, with a rest of at least 20 seconds.

---

## Install

You need Windows 11 or 10 (64-bit), and the Windows account you sign in with must itself be
an administrator. If you only type an administrator's password at the prompt, FirewallMate is
installed but runs without those rights: it sees no sign-ins and no file-share sessions and
cannot block, and after a new install its page does not open. Windows 10 is
intended to work but has not been tried yet. Nothing else is needed:
Python comes with it, and setup downloads nothing.

1. Download `FirewallMate-Setup-<version>.exe` from the
   [latest release](https://github.com/AkandaAshraf/FirewallMate/releases/latest).
2. Check the file (below), then double-click it.
3. Answer the Windows prompt for administrator rights.
4. Read the notice and the licence, and accept them if you agree. Nothing is
   installed before that.

**Windows will warn you.** The installer is not signed, because signing costs
money, so Windows shows "Windows protected your PC" and an *unknown
publisher*. Your antivirus may hold a new file back too, or block it. Do not
switch either of them off for this. The warning is right that Windows cannot
tell who made the file, so check that yourself: it must have the SHA-256 that
the release page shows, and GitHub can confirm that it was built from this
source. If the file does not match, or you are not sure, do not run it.
From 2.0.1 on, each release is also scanned with ClamAV before it is published;
the result is a text file beside it. One scan cannot prove that a file is safe.

```powershell
Get-FileHash FirewallMate-Setup-<version>.exe -Algorithm SHA256
gh attestation verify FirewallMate-Setup-<version>.exe --repo AkandaAshraf/FirewallMate `
  --signer-workflow AkandaAshraf/FirewallMate/.github/workflows/release.yml `
  --source-ref refs/tags/v<version>
```

Setup puts the program and its own Python in `C:\Program Files\FirewallMate`,
where only administrators can change it, keeps the alert history in
`C:\ProgramData\FirewallMate`, registers four scheduled tasks (one
downloads the detection patterns once a day unless you switch that off, and the threat lists
if you switch those on; one starts FirewallMate again if it was ended) and adds shortcuts
to the desktop and the Start menu. The program starts at sign-in and keeps
watching in the background; open a dashboard from its shortcut. Each has one window:
if it is open already, the shortcut brings it to the front. A window that is signed out,
as after a restart, says so, and the shortcut puts a new one in its place. This needs
Brave, Chrome, Chromium or Edge; with another browser each click opens a new tab.

If FirewallMate is ended, or stands still as a whole, the task `FirewallMate Guard` starts it again within five
minutes, or within twelve if it stood still. If it was ended just after you signed in, or did not start then, that can
take until eight minutes after the sign-in. The page, the history and a notification then say from when to when
nobody watched. A restart of the PC, a sign-out and an update are not told. To stop FirewallMate for good, uninstall
it; to stop it for a while, disable the tasks `FirewallMate Guard` and `FirewallMate` in Windows Task Scheduler, the
guard first, and end the second one.

To update, run the newer installer. It closes the open windows of the dashboards, and no
other window of your browser; those of version 1.6.0 and older you close yourself. The new version is copied
beside the one that is there and takes its place only when all of it is on the disk. If the update is cut off
before that, by a power cut for example, the version before is still whole and starts when you next sign in. Run
the installer again then. If the update fails for another reason, FirewallMate is started again at once.
There is one exception: a file in the program's folder that ordinary programs can change could give them
administrator rights. The installer names it and switches FirewallMate off, and nothing watches this PC until you
have deleted that file and run the installer again. FirewallMate stays with the Windows account it
was installed for, whoever is signed in when you update; to give it to another
account, uninstall it first and install it again there. To uninstall, use **Installed apps** in
Windows Settings. It asks whether to delete the alert history, the trusted
list, the settings of the dashboards and the blocks you added as well. If you say no, the blocks go on working in
Windows Firewall without FirewallMate. A block whose rule you gave another name in Windows is not deleted: you are told
what it is called. Your settings for the AI, and the Claude API
key if you stored one, always stay: in `%APPDATA%\FirewallMate`, or in
`%APPDATA%\ZeroTierSentinel` if you made them before version 2.0. Delete that folder
yourself if you want them gone.

### Updating from ZeroTier Sentinel

Run the installer. It replaces ZeroTier Sentinel (the tests
do this with 1.5.0 and 1.6.0; older versions keep their data in the same places) and keeps the alert history,
the trusted list, the access key, your settings for the AI and the blocks you
added. The old tasks and the program folder are removed, so only one copy runs.
Old shortcuts on your own desktop go when you first open a dashboard from a new one. What changes for you:

- The folders are now `C:\Program Files\FirewallMate` and
  `C:\ProgramData\FirewallMate`. If you made an exception in your antivirus
  for the old folder, it no longer applies.
- The scheduled tasks are now called `FirewallMate`, `FirewallMate Active
  Sessions` and `FirewallMate Advisor`; `FirewallMate Lists` and `FirewallMate Guard` are new. A script of yours that starts or stops
  the old ones needs the new names.
- New blocks are Windows Firewall rules called `FirewallMate Block <address>`.
  Older ones keep the name `ZTSentinel Block <address>` and can still be
  removed on the dashboard. FirewallMate gives its rules a mark that Windows keeps, so a rule
  of yours with such a name is not replaced or removed. Rules made by 2.2.0 and earlier have no
  mark; they count as long as they still block that one address.
- If you pinned the old shortcuts to the taskbar or Start, unpin them and pin the
  new ones: the old ones point to a folder that is gone.
- The dashboard window has a new browser profile. The old one stays in
  `%LOCALAPPDATA%\ZeroTierSentinel`; you can delete it.
- The licence changed: organisations now have to ask, and there is no free trial
  for them. Only public or non-profit universities, schools and research groups
  may test it for security holes and teach with it without asking. Copies up to
  1.6.0 stay under version 1.0 of the licence.

**Going back:** uninstall FirewallMate *without* deleting the history, then
install ZeroTier Sentinel 1.6.0 again. Its state folder was left as it was on
the day you updated. Remove blocks you added with FirewallMate first, because
the older version does not list them. Do not run the old installer while
FirewallMate is installed: it does not know the new name, so you would have two.
If you update again later, the history and settings of the program you used last count. The
others are kept, and the last page of the installer says where.

### From the source

The zip on the release page holds the same source files you see here, nothing
compiled. It needs [Python 3.11 or newer](https://www.python.org/downloads/)
installed **for all users** (a *Windows installer*, not the *Python install
manager*; tick "Install for all users" under *Customize installation*). The tests
run on Python 3.11 to 3.14. Setup takes a newer one only if it finds none of these,
and says so. Unpack all of it and double-click **`Install.cmd`**, or run setup from a
checkout. Any program of yours can change the unpacked files until setup has copied them, so do it right
after you compared the checksum, or take the one-file installer, which can be changed only until you start it:

```powershell
powershell -ExecutionPolicy Bypass -File setup.ps1
```

This downloads the pinned dependencies and builds a Python environment in
`C:\Program Files\FirewallMate`. Setup stops if the only Python it finds is a
per-user one, because the dashboards run with administrator rights and would
load it. If you cannot install one for all users, this accepts the risk, with a
warning:

```powershell
powershell -ExecutionPolicy Bypass -File setup.ps1 -AllowUserPython
```

If `C:\ProgramData\FirewallMate` already exists and is not locked down
(something other than setup created it), setup moves it aside to
`FirewallMate.set-aside-<date>` and starts with a new folder. The alert
history is carried over, each line marked as unverified; the access key and the trusted list are not.

To uninstall, use the copy of setup that was installed. (If you ran the one-file installer since, that
copy is gone: use **Installed apps** in Windows Settings.) The first line keeps
your alert history; the second also deletes it, with the trusted list, the settings of the
dashboards and the firewall blocks you added with **Block**:

```powershell
powershell -ExecutionPolicy Bypass -File "C:\Program Files\FirewallMate\setup.ps1" -Uninstall
powershell -ExecutionPolicy Bypass -File "C:\Program Files\FirewallMate\setup.ps1" -Uninstall -Purge
```

(Windows does not run a script by its name alone unless you have allowed that,
so the commands here start PowerShell with `-ExecutionPolicy Bypass`, for that
one run.)

However you installed it, three things stay even after everything else is
deleted; delete them yourself if you want: `%APPDATA%\FirewallMate` (settings
for the AI, and your Claude API key if you stored one),
`%LOCALAPPDATA%\FirewallMate` (the browser profiles of the dashboard windows), and any
`FirewallMate.set-aside-<date>` folder in `C:\ProgramData`. If the AI was just
answering, a `FirewallMate-ai-<letters and digits>` folder can stay there too, if
it is not empty. If ZeroTier Sentinel
was installed before, look for the same names with `ZeroTierSentinel`. If you
used `harden.ps1`, run its `-Undo` **before** deleting everything, because the
list of rules it switched off goes too.

### Why it needs administrator rights

Windows only shows the important signals to an elevated program:

| Signal | Needs admin | Used for |
|---|---|---|
| Security log (events 4624 / 4625) | yes | successful and failed sign-ins |
| `Get-SmbSession` | yes | who has your file shares open |
| Firewall rule details | yes | whether a listening port is really reachable |
| Adding a firewall block | yes | the Block button |
| Switching a firewall rule off or on | yes | the Firewall card |
| Connection events | yes | who comes in between two checks, and the All connections card |
| Temporary blocks (Windows Filtering Platform) | yes | the AI firewall and its test |
| Closing a remote-control program, and keeping it closed | yes | the button **Stop it now** |
| ZeroTier local API | no | networks and peers |
| `Get-NetTCPConnection` | no | live connections |

If your Windows account is an administrator, the scheduled task carries the privilege, so you
are **not** asked for permission every time you open a dashboard. Started by hand without it, as from a
checkout, both dashboards still work and say plainly which parts are blind.

### Antivirus

`ztmon/collect.ps1` reads the Security log, firewall rules and file-share
sessions on a timer from a background process. Behaviour-based antivirus can
mistake that for malware and quarantine the file; the dashboard then shows
"bad JSON from collector". Such a report is a guess from behaviour (the name
usually says "heuristic", "behaviour" or "IDP"), not a match against known
malware. The script only reads: it downloads nothing and writes nothing, and
the only programs it starts are Windows' own `netsh` and `auditpol` and, if you have it,
WireGuard's `wg.exe`. You can check that yourself in a few minutes. If your antivirus flags it, choose to
allow it rather than quarantine it, or add an exception for
`C:\Program Files\FirewallMate`; if the file is already gone, run
the installer again.

It can also stop at the installer itself, with words like "needs a closer look" or
"unknown publisher". That mostly means that few people have used this file and that it is not
signed; it says nothing about what is in it. Do not switch your antivirus off. Compare the
file's SHA-256 with the one on the release page (see [Install](#install)), and only then
choose to open it.

---

## How detection works

`ztmon/collect.ps1` takes one snapshot of the machine per pass, and rests after it
(20 seconds unless you chose otherwise); `ztmon/threat.py` applies rules to it. Every probe is guarded, so
one permission failure never blanks the rest.

Between two passes Windows tells FirewallMate of each connection as a program here
accepts it. The same rules judge it at once, so a visit of half a second raises
its alert too, and stays on the page for ten minutes.

Three distinctions do most of the work. Each exists because without it the
tool raised false alarms about the very PC it was watching.

**Inbound vs outbound.** A connection counts as inbound only when its *local*
port is one this PC listens on. An SSH session you opened gets a temporary
local port and is never reported as an intrusion.

**Which door.** Each connection is classed by the local address it arrived
on: ZeroTier, another VPN, a virtual-machine switch, or the local network.
Over ZeroTier or a VPN every inbound connection is reported, except on four
ports Windows uses for its own chatter (7680, 5357, 2869, 5040); from the local
network only those to remote-control and administration services are, and from
the internet also which program was reached. A virtual switch without a way out
is your own software and is skipped, except for internet addresses; one that
carries the PC's own network (a Hyper-V external switch) counts as the local
network.

**Ours vs someone else's.** The collector reports every address this PC owns,
and any sign-in event whose source is one of them, or was at that time, is filed as
self-originated (addresses it had lately are kept in `own_addresses.json`, with
when they were in a public network). Windows reaches its own file-sharing
endpoint through the LAN address whenever something enumerates the network, and
a refused attempt lands in the Security log looking exactly like a remote
sign-in failure. It is the PC talking to itself.

**Listening vs reachable.** A listening port is not an exposure: the firewall
decides. Each listener is checked against the effective inbound policy of its
network profile and any enabled inbound Allow rule for that port. Two traps:

- `Get-NetFirewallProfile` reports `NotConfigured` when no policy sets the
  default action, which reads as "unknown" but means block. `netsh` reports
  the effective policy, so the collector asks it too, and the registry where
  `netsh` does not answer in English.
- A Store app's firewall rule has `Program = Any` and `LocalPort = Any` and
  looks as if it opens the whole machine. It is confined to that app by its
  `Owner`; reading it as unscoped marks every port as exposed.

Rules can open a port by number or range, by program, or by a keyword Windows
resolves at run time. Reachability is **open**, **blocked**, or
**unconfirmed**; "blocked" is said only when the rules were read and none of
them could apply to the program that owns the listener. Unconfirmed says so
rather than guessing.

**New firewall rules.** What the inbound Allow rules open is written down at the first look (marks
only, in `baseline.json`). A program or port that a new rule lets in, or an old one that is switched
on or lets in from more or other places than before, is told for a day, also if it is made
narrower meanwhile: as a warning if the program
is outside the Windows and Program Files folders, or if the rule opens a port for remote control or
file access, a port for whatever program takes it, more than a thousand ports, the ports over which
Windows is managed (RPC), or lets in Windows itself, a service of Windows that others sign in to at
any port, or a program of Windows that runs what others hand it (such as `powershell`); otherwise as
a note. Those of that kind that were there at the first look are named together, as a warning once in
90 days. The rules are read about every 30 minutes, so one that was there for a shorter time can be
missed. Rules that Windows makes for one app from its store, and that name no program, are left
out. Of a program outside
Program Files that has a rule already, a newer version is not told if only the numbers in its folder
are others.

**Who is on ZeroTier.** Trust goes by address, and whoever manages a ZeroTier network gives out its
addresses, also somebody who got into that person's account. So FirewallMate keeps which ZeroTier
device had which address, which devices and networks there were, and what the settings of each
network were (in `zerotier.json`), and tells you what is different:

- **Another device behind a known address** is a warning. If you trusted that address, trust is on
  hold: it raises alerts like a stranger until you press **The new device is mine** on the
  **Trusted** card, or the device before is back. If that one has the address on another of your networks, it is
  enough that the other device is gone: not seen for a day on its network, or this PC left that network. If
  two devices have an address, on two networks, when you trust it, trust is on hold in the same way, and the one
  that was here first counts as the one before. It is still never blocked automatically.
- **A device that was not here before,** or is on a network where it was not, is a warning with its number,
  which you can compare with the list of members where you manage the network. The first day only learns:
  whoever is there then is named once, in a note that asks whether they are all yours.
- **A network this PC was not on before,** or that it had left, is a warning.
- **Other settings of a network** are a warning with what they were and what they are: routes,
  addresses of this PC, DNS servers and domain, who may join, and what this PC lets the network do. If
  only the name changed, it is a note.

These are warnings and not critical, because a device on which ZeroTier was set up anew looks the same.
On a network that anybody may join, new devices are only a note. Each is told for a day and then
counts as known, except behind a trusted address, which waits for you.

Addresses are compared in one canonical form, so `10.0.0.5` and
`::ffff:10.0.0.5` are the same peer. Whether a source is "on my ZeroTier
network" is decided from the real subnet size Windows reports for the
adapter, not an assumed /24, and from the routes of that network. An address on the
internet is compared with the threat lists and the detection patterns also if such a route leads to it.

A finding alerts once while it stays present, and is forgotten ten minutes
after it goes. Sign-ins are tracked by event record: a new sign-in after ten
quiet minutes, or more failed attempts ten minutes after the last alert,
alerts again. Sessions without an account alert once a day for each address,
sign-ins without an address under this PC's own name once a day for each account, those of
a trusted account without an address, or from a new one that you have not confirmed, once a day as well, and
guessing that is spread over a whole day once a day, and at once when it becomes fast. **Remind me again** clears that memory at once,
three times within an hour at most. When several findings are new in
one pass, critical ones are notified first and are never dropped in favour of
lesser ones, and one notification is always left for the warnings. Alerts are appended to `alerts.jsonl` and notes to `events.jsonl` in
the state folder (about 10 MB each), so a flood of notes cannot push alerts out.
Some alerts are easy to cause by the thousand: those about connections, about something
unusual here, about listed addresses, about failed sign-ins from other addresses, about
sessions without an account and about a remote-control program that starts for more than the third time within an
hour. Of each kind 40 an hour are written one by one and the rest
are counted, so that a flood of those cannot push out what came before. If one check brings
more than five new notes, they are counted in one line instead.
Successful sign-ins with an account and file shares are always written one by one.
Addresses a trusted account has signed in from are kept in `trusted_sources.json`.

Faults of FirewallMate itself are written to `C:\ProgramData\FirewallMate\faults.log`,
which only administrators and you can read, and those of the AI helper, which has no
administrator rights, to `%APPDATA%\FirewallMate\faults.log`, beside its settings. A line
has the time, the version, the kind of error and the lines of our own files it came
through, never its message, an address, an account name or a key, so you can put it into a
report as it is. A fault that goes on is written the 1st, the 10th and the 100th time. At
128 KB the file becomes `faults.log.1` and a new one begins.

**Trust has limits.** It opens nothing in the firewall. A trusted address still warns if it produces a burst of
failed sign-ins, and so do three or more that fail within the same hour, and a trusted account is quiet only from the addresses it was
signed in from in the 24 hours before you trusted it, and from those that you confirmed since: look at
the list before you trust one. A new address is told, and again each day that it is used, until you
press **This is mine** for it. One that was there before is marked "not told" in the **Trusted** card,
until you press **This is mine** or **Not mine**. A sign-in for which Windows kept no address, over SSH for
example, can have come from any machine, so it is told also for a trusted account: once a day,
and at once if the caller gives the name of another PC. Trust does not cover a
Remote Desktop sign-in, nor going back to a session that was only disconnected,
which Windows records as an unlock from another address. A ZeroTier address is trusted only
while the same device has it. Any other address is trusted on every network this PC
is on, though another machine may have the same one elsewhere, as in a cafe: one of
your home network, such as `192.168.1.20`, and one that starts with `fe80:` or `169.254.`. The **Trusted** card
lists where your trusted accounts signed in from. Press **This is mine** for
the ones you know: only those are safe from a temporary block. One you do not
know may be somebody with the password.

If the collector fails three passes in a row FirewallMate says so with a
notification ("FirewallMate cannot see"), and again when it recovers, instead
of quietly showing old findings. It does so too when a pass does not end, or the
next one does not begin, for about six minutes, and when only the sign-ins, the
connections, the file shares, this PC's addresses or the firewall cannot be
read. If one of its own checks stops with an error, the others go on, and a
finding names the one that stopped. Once an hour it asks Windows whether its
notifications are switched off, and the page says so. What it has to say about itself then comes in a window
of its own. Do Not Disturb hides the notifications too, and that it cannot see.

### Other VPNs

ZeroTier is not the only door. Any other VPN or overlay network on the PC is
listed in the **VPNs on this PC** card: the product, the adapter or profile
name, whether it is connected, its addresses, and whether it is a full tunnel
(it holds the default route that Windows uses, so all traffic goes through it;
a default route that Windows passes over for a better one does not count). It recognises
WireGuard, OpenVPN, Tailscale, NordVPN, Proton VPN, Mullvad, ExpressVPN,
Surfshark, Private Internet Access, Windscribe, CyberGhost, hide.me,
Cloudflare WARP, Cisco AnyConnect / Secure Client, GlobalProtect, FortiClient,
Pulse Secure / Ivanti, Check Point, SonicWall, OpenConnect, SoftEther, Hamachi,
NetBird, Twingate and Windows' own VPN profiles, plus any adapter in use that
describes itself as a VPN or tunnel.

A connected VPN raises a warning; one that is only installed raises a note.
A running SoftEther VPN Server or Bridge counts as connected and has a row of its
own, because others can connect in through it. How it is set up is not read.
Click **Mark as expected** on a row to mark it as expected; it then raises nothing
until you click again. Marking a VPN as expected does not silence inbound
connections that arrive over it: those are reported like ZeroTier ones.
Detection is by adapter, service and profile names, so a VPN that runs
entirely inside a browser or an app, or has been renamed to look like
something else, is not seen. Most product signatures come from documentation,
not from test installs; please report misses.

### OpenVPN and WireGuard, looked at closely

For these two FirewallMate also reads their own configuration, because it
answers the question that matters for incoming connections: does this PC
wait for other machines to connect in through a tunnel?

**OpenVPN.** It reads the `.ovpn` files (and the other extension the
installer was set to use, if any) in OpenVPN's `config` and `config-auto`
folders, your own `OpenVPN\config` folder and OpenVPN Connect's profiles, and
in the folders inside those, two levels down.
Only a fixed list of settings is taken from each file. Keys and certificates between tags
such as `<key>`, `<cert>` and `<tls-crypt>` are skipped by the collector and passed on
nowhere, so they do not reach the page, the history or an AI. Links inside those
folders are not followed; if a config file itself is one, the page says that OpenVPN
could not be checked. A config behind a linked folder or further down is mentioned
only while it runs. Files are read the way OpenVPN itself reads them
(its white space, quoting and comments, its tags, its 255-byte lines, a setting
given twice or with too many words), so that a config does not read as a client
here and as a server to OpenVPN. For each file the card shows whether it
connects out (and to where) or waits for clients, whether it is running, and whether it starts
when Windows starts (`config-auto` with the OpenVPN service set to
Automatic: it runs before anyone signs in).

A config that cannot be checked is never taken for a client: one that could
not be opened, is over 256 KB, has a tag without its end or characters that do
not belong in such a file, or pulls in another file with `config` gets
a row of its own and a finding that says why, and so does a running OpenVPN
whose config is in none of those folders, with the ports it is waiting on.
OpenVPN's own window passes only a config's name, without the folder. The file of that
name in your folder is then taken for the running one, unless the program waits on a
port that this file does not explain.
What a running OpenVPN was given on its command line counts too: it can turn a
client into a server. A command that is too long to read in full, or can be
read in two ways, is said to be so. If Windows does not say which OpenVPN
programs run, or with which command, or if more than 64 of them run, the finding
says that it is not known whether a config is running, and counts it as if it were.
It is a warning while it runs or if it starts with Windows, a note
otherwise, and marking it as expected silences it.

A config that waits for others to connect in (a server, any other tunnel
with no address to call, or one that waits although it names an address, as
with `proto tcp-server` or `float`) gets its own row and its own finding: a
warning while it runs or if it starts with Windows, a note otherwise. At most 128
rows are made of OpenVPN's configs and their ports, beside at most 64 for all other VPNs. The
finding (one for each port, if it waits on several: the last eight that its settings name) says which port
it waits on, whether Windows Firewall lets that
port in (UDP rules are now read as well as TCP), whether strangers get an
answer (they do not when a `tls-crypt` or `tls-auth` key is set), how
clients are checked, and whether clients can reach each other. Marking the
server as expected silences that finding. Two settings are reported
whatever you mark, critical while the tunnel runs and a warning otherwise:

- the **management interface** on an address other than loopback: whoever
  reaches it controls the tunnel;
- a **server that checks nobody**: no client certificate, no password check
  and no shared key. A server whose clients a plugin or the program on its
  control port checks is not counted as one, but its finding says that 
  FirewallMate cannot tell what that check does.

**WireGuard.** Every tunnel is listed, up or not, with whether it starts
with Windows. For a tunnel that is up, the card shows the UDP port it
listens on and its peers: a shortened key, the address each was last seen
at, which addresses it may send from, and when it last connected. WireGuard
answers only peers whose key is listed, so those peers are the complete list
of machines that can come in through it; a peer allowed to send from any
address (as a VPN server is) can pass on traffic from anywhere. Reading the
peers needs the elevated collector and runs only the `wg.exe` in Program
Files, asking for one field at a time, never for the private keys. When a
tunnel is not up, or its peers could not be read, the card says so: that is not
the same as having none.

What is not covered: OpenVPN Connect's imported profiles are listed only when
they are stored as `.ovpn` files below your own account's folder, which is the usual place; whether an OpenVPN Connect profile is
running is not known (its adapter still shows as connected); and OpenVPN or
WireGuard set up by another program under its own name (a commercial VPN
app) is shown under that product, without these details.

### Blocking an address

**Block until I undo it** adds an inbound Windows Firewall rule named `FirewallMate Block <ip>`
on all profiles. The **Blocked** card lists every rule the app created, with
an ✕ to remove it. If Windows Firewall is not filtering (another product has
taken over, or it is off), the dashboard says that the block has no effect.

These rules stay until you remove them, so making one is always an explicit
click. (The [AI firewall](#the-ai-firewall) makes blocks of another kind, which
end by themselves.) It refuses loopback, multicast, any address this PC owns, and
with the first click this PC's router, DNS and DHCP servers. If you are sure, for example
because a machine that you do not know calls itself your router, a second button blocks it all the
same; this PC can then lose its network, until you undo it. While FirewallMate cannot tell which those
are, it refuses every block. Rules are inbound only: an
outbound block would also cut sessions you opened yourself.

**A block covers one address, not one device.** A device that has both an IPv4
and an IPv6 address can still come in by the other one. With IPv6, most devices
change their address by themselves and can pick from a very large range, so a
block on an IPv6 address from the internet may stop working within a day, or as
soon as somebody wants it to. To keep a service closed, switch off the firewall
rule that lets it in.

### The AI firewall

A second layer behind the firewall you already have. It works in three steps.

**1. It learns what is normal here.** For the first three days it only
watches: who connects in, to which ports, at what hours, and which programs
accept connections. After that it points out what does not fit: an address
that never connected before, a known one using a new port, one seen on at least
seven different days that comes at an unusual hour, and a program that starts
listening. Those are notes, or warnings for a remote-control service and for a program
in a folder of a Windows account, in `C:\ProgramData` or in an open folder inside the
Windows folder. A program is known by its name together with its folder: another file with
the name of a known one counts as new. Of a program that makes itself a new folder in Temp at each
start that is told once a day, and when more than three such programs start to listen at once,
they share a card that names each. Three more need no learning: one address at five or more ports
within a day, even if each visit was over before a check, failed sign-ins from one address on
several days, and a program that uses the network under the name of one of Windows' own, such
as `svchost`, but is not where Windows keeps that one. So is a program whose name is easily read as
one of those, in whatever folder: a letter more, less or different, letters of another
alphabet, or another ending, such as `svchost.scr`. What it learns stays in `baseline.json` on
your PC. An address that
tries port after port is not learned for a day after that. Somebody who
is already inside and quiet during those days is learned as normal; the fixed
rules above still apply to them.

**2. An AI suggests one of four words**: `nothing`, `notify`, `block_hour` or
`block_day`. This needs the [AI advisor](#optional-ai-advisor) (Claude, agy or
another), and sends it what "Ask AI" sends: labels, never addresses. Only the
word is acted on. The one sentence of reason that comes with it is shown on the page as
text and changes nothing. The AI cannot name an address, choose a time or write a
rule, and an answer that is not exactly one of the four words is ignored. It is
asked about one threat at a time, at most 6 an hour and 30 a day. The last 3 of an
hour and 10 of a day are kept for alerts, so that mere notes cannot use them up,
and the last 2 of an hour and 5 of a day for critical alerts, so that warnings
cannot either. One neighbour can take many addresses that are close to each other
(the same first three numbers, or with IPv6 the same first three groups), so the AI is asked about
those at most 5 times an hour and 25 a day, and the rest is kept for addresses from elsewhere.
A threat that waits for one of these reasons says so on the page.
Somebody with many addresses in different places that each cause a critical alert can still use up
all of them; the page then says so, and when the AI is asked again. An
answer that does not say, in so many words, that it is sure never blocks: you are
told instead.

**3. FirewallMate decides**, by the mode you choose on the dashboard:

| Mode | When the AI would block |
|---|---|
| Advice only | you are told; nothing is blocked |
| Ask first (the default) | you are asked, and one click within the hour blocks |
| Automatic | the address is blocked and you are told, at most 5 an hour. Past that, for an address whose block you lifted in the last day, and for a connection that this PC may have opened itself, you are asked, as in Ask first |

A suggested block waits one hour for your click. After that nothing is blocked, and as a rule
the AI is not asked about the same finding again for a day, unless it gets worse. What you stopped, and
what the AI would have blocked in Advice only, is looked at again when you choose Ask first or Automatic,
but not for an address whose block you lifted in the last day.
A program can also call out from the port it listens on, as some that share files with strangers
do. If Windows did not tell who opened such a connection, it counts as a visitor, and Automatic
does not ask first.

Whatever the mode, the AI or your click says, it refuses to block this PC, a
trusted address, an address you confirmed for a trusted account, and your
router,
DNS and DHCP servers. It also refuses when it could not read which those are.
If the AI is slow, offline or out of usage, nothing is blocked and the alerts
carry on.

A block is **inbound only and temporary**. It ends after its hour or day, when
you press **Unblock now**, or when FirewallMate stops or the PC restarts. Windows
removes it then, even after a crash. An address that comes back after its hour or day is judged again,
within the same limits. **Lift all temporary blocks and stop blocking** (two clicks) lifts all of them and
goes back to advice only.

**Automatic is only offered** where a working firewall was found underneath
*and* a block has been shown to hold on that PC. The second part matters,
because the blocks go through the Windows Filtering Platform, beside whatever
firewall is in charge, and that firewall can be made so that its "allow" is
final. **Test that blocks hold** finds out: you open a small page on your
phone or another computer, FirewallMate blocks that device for ten seconds, and the
page counts how often it tried and got no answer. A device that simply went
quiet proves nothing, and the result says so. The test uses IPv4. Blocks on IPv6 addresses
are made in the same way, but the test does not cover them. The test never switches Automatic
on, and has to be done again if another firewall takes over. In Ask first, your click adds
the block even if no test has shown that blocks hold here. FirewallMate then says so. Do the
test once, so that you know. If Automatic was on and
its limits are lost, for example on a full disk, it is off after a restart and
FirewallMate tells you.

While the test runs, and for no more than about five minutes, that page is
reachable from the network you pick. It is the only thing FirewallMate ever opens to
a network. Windows or your firewall may ask whether to allow it, and a yes can leave
a rule behind that you may want to remove. If your firewall refuses the page, the test cannot be done from that
device; FirewallMate changes no rule to make it work.

### When a remote-control program starts

False call centres phone people, say that something is wrong with their PC or their
bank account, and have them install AnyDesk, TeamViewer or a program like it. So
FirewallMate says so within a few seconds when one starts: in a notification and
in a box at the top of the page. **If somebody phoned you and asked you to open it, hang up.**

- It knows about 26 such programs, among them AnyDesk, TeamViewer, RustDesk,
  ScreenConnect, UltraViewer, Quick Assist, Chrome Remote Desktop, NoMachine and
  VNC. It recognises them by the publisher in the file's signature, the details in the
  file, and its name, so a renamed copy is noticed too. What the file says counts before its
  name: the part of such a program that only looks at other computers is left alone, but not
  one that merely has its name.
- **Stop it now** closes the program and keeps it closed until you undo it, as long as
  FirewallMate runs: also when it is downloaded again, and after a restart from about half a
  minute after you sign in. The page then lists what to do if somebody was in your PC.
  **It does not uninstall the program.** One that starts with Windows can let somebody in
  before you sign in and after you sign out, so uninstall it as well: disconnect from the
  internet, press **Undo** or **Let it run again** on the page, and then uninstall it under
  **Installed apps** in Windows. Before that, its uninstaller can be closed too.
- The first three starts of each such program within an hour are told one by one and at once. What comes on top
  is told together, at most every ten minutes, so that copies started by the hundred hide nothing else.
- **It asks once more** when somebody is, or may be, connected through that program.
  If that is you, working on your PC from somewhere else, you lose the connection and
  can only undo it at the PC itself.
- A program that only has the name, such as a file called `anydesk-something.exe` that
  says nothing about itself, is warned about and not closed. The page says how to end it
  in Task Manager.
- **I use this myself** ends the warning for that installed program, or for that one
  downloaded file: another one that is saved under the same name later is warned about again.
  **Warn me again**, shown while that program runs, brings it back.
- Nothing is ever closed without your click, and no AI can do it.

The same programs are used for honest help every day. FirewallMate cannot see which it
is, and it does not say that it is a fraud.

### Every connection, with a verdict

The **All connections** card lists what goes in and out of the PC: TCP and
UDP, IPv4 and IPv6, on every network. *Outgoing* means that this PC opened the
connection, *incoming* that another device did. Connections are grouped by that way, by
program, kind of network and port, because one browser makes hundreds a
minute. Each group shows up to two of its addresses and how many more there were, when it was
last seen, which file the program is and who made it, and a verdict: *safe*, *unusual* or *suspicious*, with a reason
and who said so.

- **Where it comes from.** Windows reports each connection as it happens
  (event tracing, provider `Microsoft-Windows-Kernel-Network`), so short ones
  are seen too. It needs no driver and changes no setting. Nothing of what was
  sent is read. If the events cannot be had, the card says so and shows the
  connections found on each pass.
- **Whose connection it is.** Windows names the program only by a number, and gives the number
  of a program that ended to the next one. So FirewallMate also hears when programs start and
  end (provider `Microsoft-Windows-Kernel-Process`), and shows the program that had the number
  at that moment. Where this is not certain, the row says *Name not confirmed*, and the AI is
  told. Connections noted by 2.1.1 or an earlier version were not checked like this, so their
  rows say it too until the same program is seen again. An unusual or suspicious row goes on
  saying for how many connections the name is not confirmed.
- **What started the program.** A command line shell or a download tool does what it is told, so
  its own name says little. Each row that is not *safe*, or whose verdict is from before,
  therefore names what started the program,
  what started that, and one step more, with folder and maker, and for `svchost` the Windows
  service. This is noted at the moment of the connection, because a second later all of them may
  have ended. A program that started itself again is named once. If a program was started in
  different ways, the latest three are kept, those that the AI has judged only if there is room, and the
  AI is told all of them. Two limits: a
  program can name another one as what started it, and Windows believes it, so this is a hint and
  no proof. And *What started it is not known* stands where Windows did not say, for example
  because the starter had ended before FirewallMate began to listen.
- **What the program was told to do.** An unusual or suspicious row also shows the command line of
  the program and of what started it, the latest one known. Windows gives it only while a program
  runs, so for one that ended at once it is missing. A command line can hold a password. So it is
  kept in memory only, never written to the disk and never told to an AI. What looks like a
  password, a key, a long code, an account or the name of this PC is replaced by `***` or by the
  number of characters. No such rule finds everything: look before you show a picture of the page
  to somebody.
- **Who gives the verdict.** A few kinds of traffic Windows makes all day are
  marked *checked by rules*. The rest go to your AI, if you turned one on: up
  to 20 groups at a time, at most 12 times a day. What nobody has judged yet comes first, and of
  that what came in; the last 4 times of a day are kept for it.
  After two weeks the AI is asked again. Until it answers, the old verdict stays, with its
  age beside it. Until the first one it says *waiting for the AI*, or *not judged, no AI* if
  you use none.
  If a file of another maker turns up under the same name, or something else starts the program, the
  AI is asked again, once for each maker and each way of starting it, and the old verdict stays on the
  page, marked as one from before, until the new one is there. If the AI thought worse of one of the
  earlier ones, that counts on.
- **Who made a program** comes from the file itself: the signature and whether Windows
  finds it good, the product and the company, and the Windows service behind it (not for
  `svchost`, the one file that most of Windows' own services share). A good
  signature says who made a file and that nobody changed it since. It does not say that you
  want the program: remote-control tools are signed too. Whether the certificate behind it was
  withdrawn is not looked up, because that would need a request to the internet. A signature counts
  only if the program really runs from that file. Where that cannot be told, because the program had
  ended already, say, or its file was moved, the card says that its maker is not known. In a folder
  that only an administrator can change, Windows' own and most of Program Files, it always counts.
- **What the AI is told:** direction, protocol, port and what that port is usually
  for, the program's file name, the kind of folder it is in, the kind of network
  at the other end, how many different machines (from five up only roughly), how
  often it was seen, whether the program's name is confirmed, whether it was first seen today, this week or earlier, and
  whether it is new for this PC. Of the program's file: whether the signature is good and, only
  then, the signer, product, company and description in it; under Program Files also the folders
  the file is in, by name where only an administrator can have named them, and its Windows
  service; and whether it is a known remote-control program. Of what started the program, and what
  started that: the file name, the kind of folder, the signer if the signature is good, the
  service of a Windows program, and whether it is a known remote-control program. Of a
  file elsewhere the folder is not told, because it can hold your name. No addresses, and so
  no way for it to know that an address is a bad one.
- **What a verdict does:** a Windows notification tells you about a suspicious one, with who opened
  it, what started the program, and whether the program's name is certain, three at
  most for one answer of the AI. It is not among the findings at the top of the page and not in
  the history, so with notifications off you see it only in this card, where the suspicious
  ones come first. When the list is full, the group unseen for longest makes room, one that is
  unusual or suspicious only if there is no other, and the card says how many of those had to go
  since the program started. A verdict blocks nothing. It is an
  opinion and can be wrong, in both directions. A known remote-control program, a file whose
  signature is not valid and one that has the name of a program of Windows in another place of the Windows folder
  are never called *safe*, whatever the AI says. Neither is a program that
  could not be compared with its file, nor one whose file without a good signature gave its place to a better
  one, or a known remote-control program to another program, before the AI had judged it, nor one whose name cannot be seen in full, mixes the
  letters of two alphabets in one word, or reads like instructions to an AI, which goes for the
  folders it is in too. The card lists up to four files of one name. For another one the least
  worrying of them gives way.
- **Ask AI** on an unusual or suspicious group asks what the program most likely is, how worried to
  be and how to check it. The AI is told the same of the group as above, and the summary that goes
  with every question.

Addresses are kept in memory only. The groups, the paths of the programs and of what started them,
and the verdicts are kept in `flows.json` on your PC.

### Threat lists, renewed every day

FirewallMate can compare the addresses this PC talks to with public lists of known bad
ones. The page asks once whether you want that. Until you say yes, no list is downloaded.

| List | What is on it | A connection with one |
|---|---|---|
| [Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) | whole networks that criminals took over or rent | a warning |
| [Emerging Threats](https://rules.emergingthreats.net/) compromised hosts | single machines seen attacking others, many of them hacked themselves | a note; a warning if it came in at a remote-control, file or administration service |

- **When.** Once a day, at 12:00 or the hour you choose in the card *Threat lists*, or up to a
  quarter of an hour later, so that not every PC asks at the same minute. If the PC is off then,
  soon after the next start. If a download fails, it is tried a few times more that day. **Download
  now** works about once an hour, because one of the owners asks for that pause.
- **What it tells you.** Which program it was, which address, which list, and when. If a program
  meets more than three listed addresses, that is one finding. Those it meets later are counted in
  it, and the history gets a new line within the hour. Both name five of the addresses, new ones
  first. A notification comes again when many are new or when one is on the worse list and none was
  there in the last day, and seldom more than twice a day for one program in one direction, on the first
  day after a start about five times. Up to 20 addresses a day are kept for each program and
  direction; the finding then says "or more". Those after them are only counted: they are not
  named and bring no new line and no notification. One that is a warning takes the place of one
  that is only a note.
- **Your DNS server and router.** If an address on a list is set as this PC's DNS server or
  router, that is a warning of its own, because somebody may have changed the setting. In most
  homes the PC asks the router for names. Which DNS server the router itself asks cannot be seen
  from the PC.
- **What it does not do.** It blocks nothing by itself, and no AI blocks because of a list alone.
- **What the owners of the lists see.** What every website sees: the internet address of your
  PC and the time. They also see that FirewallMate is asking. They are not told about your
  connections. If you use an AI, it is told that a program met a listed address, never which one.
- **A newer FirewallMate.** With each download it asks GitHub for the number of the newest
  release and tells you if yours is older. GitHub sees the same as the owners of the lists. It
  downloads and installs nothing of it.
- **When something is wrong with a list,** such as an entry that cannot be right or a list
  suddenly less than a third as long, the one before stays in use and the card says why. After two
  weeks without a good one it is no longer used, because addresses get new owners, and that is a
  warning. So is a list that never came, three days after the first try, and a file with the lists or
  the settings that FirewallMate cannot read for more than a minute.

A hit is a reason to look, not proof. Lists have mistakes, and many good websites share an
address with a bad one. How the download is kept apart from the part with administrator
rights is in [SECURITY.md](SECURITY.md).

### Detection patterns, updated without a new version

Which tunnels, remote-control programs and intruders' tools FirewallMate knows by name is a
file of data, apart from the program. The card *Detection patterns* shows its version and
date. **Update now** fetches a newer one from the project's page on GitHub, and only that:
the program itself is not touched. The card then says from which version to which it went,
or that yours is the newest, or that the download failed and why. A daily check does the
same by itself. It is on unless you switch it off in the card.

- **Signed.** A file counts only if it carries the signature of FirewallMate's maker, and
  only if it is newer than everything this PC has had. Otherwise the one before stays.
- **It can only add.** A pattern gives a note or a warning with its reason. It cannot trust,
  hide or block anything, and no AI blocks because of a pattern alone.
- **Out of date.** A database is good for about a month. After that it stays in use, and
  the card says that it is old.
- **What GitHub sees.** What every website sees: the internet address of your PC and the
  time. It also sees that FirewallMate is asking. It is told nothing about your PC or its
  connections. With the daily check off, nothing is asked until you press **Update now**.

How it is checked, and how the keys are kept, is in [docs/patterns.md](docs/patterns.md).

### Closing the door: `harden.ps1`

While Windows Firewall is in charge, it blocks inbound traffic by default and
lets replies to your own connections back in. The other way in is an enabled inbound *Allow*
rule, and a rule that names neither a program nor a port lets anything
listening accept unsolicited traffic. One for the ports 0-65535 or 1-65535 counts as such a rule.
(If a profile is off, or set to allow what no rule
blocks, everything gets in there. FirewallMate warns about both, and so does the script.)

FirewallMate reports those rules where they apply to the **Public** profile
(where ZeroTier adapters sit unless you made that network *Private* in Windows), graded by
how narrowly each is scoped:

- limited by `RemoteAddress` to hosts outside your ZeroTier subnet, and to no more than 65,536
  addresses on the internet (for IPv6 a /32): `info`
- ICMP only (a peer can ping you, nothing more): `info`
- confined to one app or one Windows service: `info`
- open to any address, for every program or for every program of one user: `warning`

A rule for Private networks only is not reported here, and `harden.ps1` does not touch it. If
you made a ZeroTier network Private, look at *Which rules let in too much?* on the Firewall
card: that also covers the networks in use.

`harden.ps1` switches off the widest of them, those open to every program. It does not close the
PC: what a rule for one program or one port lets in still gets in.

```powershell
cd "C:\Program Files\FirewallMate"
powershell -ExecutionPolicy Bypass -File harden.ps1 -List          # show what would change, touch nothing
powershell -ExecutionPolicy Bypass -File harden.ps1                # disable them
powershell -ExecutionPolicy Bypass -File harden.ps1 -Undo          # re-enable exactly what was disabled
powershell -ExecutionPolicy Bypass -File harden.ps1 -IncludePing   # also close ICMP rules
```

Nothing is deleted. Rules are disabled and their names logged so `-Undo` can
restore that exact set. Rules for a port, a program, one Store app, one user or one
Windows service are never touched, nor is a rule whose program, port or service could
not be read, and outbound is untouched entirely. A rule that Group Policy set or a Windows feature added is not
switched either; when the script finds nothing to close, it names those that are as wide.
A rule that is only limited to certain addresses is
switched off like the others, so look at `-List` first: it shows from which addresses each rule
lets traffic in.

### The Firewall card

FirewallMate is not a firewall: Windows Firewall is, unless another
security product has taken over from it. The **Firewall** card at the bottom of the dashboard shows Windows
Firewall's enabled inbound *Allow* rules. While the firewall is on and set to
block the rest, as is normal, only they let in a connection this PC did not
ask for. For each one it shows what it lets in
(protocol and ports), for which program, from where, and on which kind of
network. Rules a finding points at come first, with that finding next to
them.

By default the card shows the rules worth a look: those a finding points
at, and those that apply on public networks (where ZeroTier is, unless you made its network
Private), can be switched from the card and name no program, no Store app, no account and no
Windows service. A rule that could not be read is not among them; the full check lists it. Tick **show every rule** for all of them, or search by
name, program or port.

**Switch off** takes two clicks: the first one asks, and a second click within
a few seconds does it. The rule is switched off, not deleted, and appears
under **Switched off here** with a **switch on** button. The
*Inbound allowed without a request* findings have a **Switch off this rule…**
button that brings that rule up in the card, ready for its second click.

#### The full check

At the top of the card, one line per question says whether the firewall is
doing its job, and **Show rules** lists the rules behind an answer:

| Question | What is looked at |
|---|---|
| Who is filtering? | An antivirus suite can take over the firewall. Windows Firewall then still says it is on and lists its rules, but applies none of them; Block and Switch off have no effect. |
| Is it running? | The two Windows services it needs. |
| Is it on everywhere? | All three kinds of network, the default for incoming connections, and network adapters it is switched off for. |
| What can be reached? | Every TCP port a program listens on for other machines: open, limited to certain addresses, blocked or not certain, with the reason. |
| Which rules let in too much? | Sensitive ports open to anyone or to the whole local network; rules with no program and no port; programs allowed on every port; programs any app could replace or add files beside; traffic tunnelled past a router. |
| What is left over? | Rules for programs that are no longer there. |

What could not be read is shown as *not known*, never as fine. What the check
cannot do:

- **Try the door from outside.** A connection from this PC to itself does not
  pass the firewall, so only another device can prove that a port is closed.
  From a second PC: `Test-NetConnection <address> -Port <port>`.
- **See another product's rules.** Where one has taken over, what it lets in
  can only be seen in that product.
- **UDP ports and Block rules** are not looked at. A Block rule can close a
  port the check calls open, never the other way round.

#### Rules that are not switched from here

Some rules are shown but cannot be switched from the card:

- Windows' own **Core Networking** rules (DHCP, IPv6 neighbour discovery and
  so on), because the network itself needs them.
- Rules set by **Group Policy or device management**. Windows puts those
  back, and they are your organisation's decision.
- Rules that a **Windows feature** adds while it runs (Internet Connection
  Sharing, Hyper-V). They are not in the saved settings, and come back.
- A rule that shares its name with another rule, or whose name holds a
  character Windows reads as a wildcard, because no switch could be sure of
  touching that one rule only.
- A rule whose name is very long or holds a character that cannot be seen.
  It is listed and checked like the others.

What was switched off is recorded in `firewall-off.json` in the state folder,
which only administrators can change. **Switch on** works only for a rule in
that record, and only while the rule still lets in exactly what it did when it was
switched off (what is compared, and that it is less for a rule switched off with 2.0.0, is
in [SECURITY.md](SECURITY.md)). If it has been changed since, the card says so and leaves it to
you in Windows Defender Firewall. If the record cannot be read, because it is damaged or another
program holds the file, the card says that too: it goes on showing and checking the rules that are on,
and switches none until the record can be read. Uninstalling never switches a rule on; it
leaves them off and names the first 15 of them (30 if you installed from the zip), so switch
back on what you want first.

Like Block, this only ever happens on a click. FirewallMate never switches a
rule by itself, and never touches outbound rules.

---

## Optional: AI advisor

`advisor.py` asks a language model for a second opinion on the findings: what
to look at first, and whether the alert history shows a pattern (the same
source returning, activity at odd hours, an escalation). Its note appears in
the **AI second opinion** card near the top of the dashboard.

On the dashboard you can also:

- press **Ask AI** on any finding. The AI gets that finding, a fixed
  description of what that kind of finding means, and everything else 
  FirewallMate sees as context (the other findings, the alert history, what is
  exposed). It answers in four parts: what it means, how worried to be, what
  to check and what to do. The answer appears under the finding;
- press one of the fixed questions, also when nothing is wrong: **Is anything
  wrong right now?**, **What should I improve first?**, **Explain the newest
  finding** and **Review everything now**. There is no box to type in: the page
  only ever sends the name of a question, so nothing you or a web page types can
  reach an AI;
- open **Set up the AI**. It has one row for each choice: what it is, what it
  costs, where the data goes, the steps to set it up, and whether it is on this
  PC. **Test** asks it one fixed sentence that says nothing about your PC; only
  a test that came back right is shown as *Works*. **Use this** switches to it,
  and **Use no AI** switches all of them off.

**No AI is a full choice.** Watching, alerts, blocking and the firewall check
never need one. If you already use one of these AIs, take that one; if nothing may
leave your PC, take Ollama, and choose no other AI [for when it cannot
answer](#when-ollama-cannot-answer); otherwise stay without.

It is **off by default**:

- **It cannot change anything itself.** It reads findings and posts back
  text, which the dashboard shows as plain text. Only for the
  [AI firewall](#the-ai-firewall) does an answer lead to anything: one word
  from a fixed list, which FirewallMate checks, and in the default mode you
  approve.
- **Identities are removed before anything is sent.** Addresses, account
  names, host names, network ids and firewall rule names are replaced with
  labels such as `zt-peer-1` and `account-2`. Before sending, FirewallMate looks once
  more for anything with the form of an address, an id, an e-mail address or a path,
  and sends nothing if it finds one. The reply is translated back on
  your PC; names that a stranger may have chosen then stand in quotation marks.
  What does leave: counts, ports, service names, severity, dates and
  hours of alerts, firewall profile state (and whether its service is
  stopped, it is off for an adapter, or another product has taken over and
  says it is on; this names neither the adapter nor the product), the names of local programs
  that own a connection (yours too, if you gave one a personal name; also the program of such a
  product, which can be named like any other by its file name, signer, product, folder and
  service), and for
  other VPNs such as WireGuard, OpenVPN and Tailscale the product's name, whether
  it is connected, and settings like ports and the number of peers, never their
  names, servers, keys or addresses. For a remote-control program such as AnyDesk:
  the product's name, whether it is installed, whether it has connected to the
  internet, and whether you said that you use it yourself. Also without a connection, the
  file name of a program that waits for connections, that a firewall rule lets in, that a
  [detection pattern](#detection-patterns-updated-without-a-new-version) matches (with the id of the pattern), that has or
  resembles the name of one of Windows' own, or that is a browser behind a failed sign-in.
  For each ZeroTier network, under a label: its status, its type, whether it may route all
  traffic or global addresses and whether it is bridged, and which of its settings changed,
  never to what; and how many ZeroTier devices there are. How many addresses are blocked and how many entries are trusted, and which of
  FirewallMate's own checks failed. For a connection with an
  address on a [threat list](#threat-lists-renewed-every-day): its direction and port, the
  program's file name, which kind of list, how many such addresses, and whether one is this
  PC's router or DNS server, never the address.
- **The AI's own program may add more.** Antigravity, Claude Code and Codex
  are separate programs that talk to their maker under your account.
  What they send along with our text is up to them: it can be the folder they
  run in, the version of Windows, or a file with your personal instructions.
  FirewallMate starts them in an empty folder without your account's name in it (for Codex and
  Antigravity it holds the mark of an empty Git project, so that they do not look in the folders above).
  They still run as you, so they can find out that name by themselves, and
  FirewallMate cannot see or limit what they send. The Claude API and Ollama have no such
  program in between.
- **What somebody else may write into the prompt is the name of a program on this
  PC, and nothing a stranger outside can choose.** Account and workstation names in the
  Security log are picked by whoever is knocking; they are replaced by labels, so nobody can write
  instructions by failing a sign-in with a crafted name. The file name of a
  program is passed on, if it is short and made of letters, digits,
  dots, dashes and underscores, and does not look like an address or an id. With a
  question about connections go the maker, product, company and description in a file whose signature
  Windows finds good, and for a program under Program Files its folders and its Windows
  service. Two kinds of names are replaced: one that holds the name of this PC or your
  account, and one that reads like instructions to an AI, such as `ignore.rules`, or like an
  approval that nobody gave, such as `owner.approved`. The page
  calls a program of that second kind unusual, and an answer of the AI that nothing needs to be done
  is then shown to you as *worth a look* all the same: with every warning, and for mere notes once a
  day for each such name.
- **It runs without administrator rights**, as a separate process with a key of
  its own, so the model's command-line tool is never elevated. With that key it
  can read the findings and post answers; blocking, approving, trusting and
  switching rules or modes are refused. The dashboard never runs a
  model: it keeps the questions asked on the page, and the AI helper checks in
  every few seconds to answer them. Choosing an AI on the page passes the
  helper only the name of one of its built-in setups below, never a command.

See what a review would send before you send anything:

```powershell
cd "C:\Program Files\FirewallMate"
python\python.exe -E -s advisor.py --preview    # prints the prompt of a review, sends nothing
```

The lists of connections and the questions about one finding, connection or threat are prompts of
their own, and this does not show them. What the lists hold is under
*What the AI is told* [above](#every-connection-with-a-verdict).

That is for the installer, which brings its own Python. **If you installed from
the zip**, write `.venv\Scripts\python.exe` instead of `python\python.exe`, here
and in every command below.

You can choose an AI on the dashboard, or here, and try one review:

```powershell
python\python.exe -E -s advisor.py --init agy   # or: claude, claude-api, codex, ollama
python\python.exe -E -s advisor.py --once
```

| Provider | What it runs | Data goes to |
|---|---|---|
| `agy` | Google Antigravity CLI: `agy --sandbox --mode plan --print-timeout 150s -p "<prompt>"` | Google |
| `claude` | Claude Code CLI: `claude -p --tools "" --strict-mcp-config --safe-mode` (prompt on standard input) | Anthropic |
| `claude-api` | nothing: it calls the Claude API with your own key, and **costs money** (see below) | Anthropic |
| `codex` | OpenAI Codex CLI: `codex exec --sandbox read-only --ignore-user-config --ephemeral --skip-git-repo-check -` (prompt on standard input) | OpenAI |
| `ollama` | a model on your own PC at `127.0.0.1:11434` | nowhere, unless you choose another AI [for when it cannot answer](#when-ollama-cannot-answer) |

`agy`, `claude` and `codex` are coding agents, not plain chat
programs: on their own they can read and write files and run commands under
your account. The advisor only wants text back, so it starts them in an empty
folder that is deleted afterwards, and limits them with their own switches:
plan mode and the sandbox for `agy`; for `claude` none of its built-in tools, and
none of the connected servers (MCP), hooks and plugins you may have set up; for
`codex` the read-only sandbox, without your own settings file. The read-only
sandbox stops it from changing files, not from reading them. These tools keep
their own local history of what they were asked (`codex` is told not to). `agy`
and `claude` have been tried for real; `codex`, `ollama` and `claude-api` only
against stand-ins, so test those first.

They use their own sign-in. Variables of your account that hold a key, token or
password by their name (such as `ANTHROPIC_API_KEY` or `MYSQL_PWD`), or an address with a password in it (other than
that of a proxy), are not passed on to these three. They are left out because
with one of those every question would be billed to that key and not to your
plan. This goes by a list of words, which is not complete: a variable that holds a password
under some other name, such as `DB_LOGIN`, is passed on. One is passed on, to `claude` only: `CLAUDE_CODE_OAUTH_TOKEN`, if you have
set it, because it is the sign-in of your plan. A key written into the tool's own
settings is out of our reach.

Ollama has to run under your own Windows account, as it does when you install it the
usual way. FirewallMate checks that each time before it sends anything, because any account
on this PC can answer at that address; one that runs as a Windows service is refused.
For a long question, such as the one about connections, FirewallMate asks Ollama for room for
12,288 tokens (its setting `num_ctx`). On most PCs Ollama takes 4,096 by itself and cuts off
what does not fit without saying so. The model then takes more memory and is loaded again, so
such an answer can take longer. This has not been tried with a real Ollama yet.

Gemini CLI was offered up to version 2.0.0 and no longer is. It has no switch
that forbids its tools, and in the way FirewallMate has to start it, its plan
mode [can end by itself and then approves
everything](https://github.com/google-gemini/gemini-cli/blob/main/docs/cli/plan-mode.md).
If you had chosen it, no question is sent until you choose another AI.

The tool you choose must already be installed and signed in (`agy` is also
found in the folder its installer uses, even when that is not on your PATH,
and has been tested with version 1.5). `--init` writes
`%APPDATA%\FirewallMate\advisor.json` (with settings from before version 2.0 it is
in `%APPDATA%\ZeroTierSentinel`); edit `command` there to use any other tool that
takes a prompt as an argument (`{prompt}`) or on standard input. An AI helper that is
running in the background reads this file only when it starts. So after `--init`, or a
change in the file, it goes on with the AI it uses until you sign in to Windows again. If
nothing more may go to that AI, choose on the dashboard: that counts at once. Do it after
you have signed in again if you changed a time in the file, or the old time is written
over yours. If the file has a typing error or cannot be opened, no AI is used and nothing is
sent; the page says so. Repair the file and sign in again, or choose an AI on the dashboard: a
file made by hand is then kept beside the new one, as `advisor.json.bak`. To keep it running
in the background, run the installer again and tick the AI helper, or, if you
installed from the zip, run
`powershell -ExecutionPolicy Bypass -File "C:\Program Files\FirewallMate\setup.ps1" -Advisor`;
after that you can choose or change the AI from the dashboard. To be rid of the helper, run the installer
again and take the tick away. If you installed from the zip, delete the task `FirewallMate Advisor` in Windows
Task Scheduler.

While an AI is switched on, it is asked without a click in three cases: a review
of all findings when the AI helper starts, when they change (at most once per
`interval_minutes`, default 30), and once a day even if nothing changed; the [AI
firewall](#the-ai-firewall)'s threats, at most 6 an hour and 30 a day; and new
groups of connections, at most every 10 minutes and 12 times a day. The last four of those
are kept for groups that nobody has judged, and the last two for what another machine
reached or whose file nobody may call safe; the very last one is for a program that no
question of the day was about. When groups are left out, the card says how many, why and
for how long. Questions you ask on the page are answered straight away. With `claude-api`
each of these costs money, up to [your limits](#using-the-claude-api-with-your-own-key).

### When Ollama cannot answer

Ollama runs on your own PC, so it can be stopped, lack its model or be too slow. If
you want, choose another AI for that in its row, under **If it cannot answer, use**:
Claude Code, Antigravity or Codex. **No other AI is chosen unless you do it**, because
it changes where your data goes. With Ollama alone, no question leaves your PC. With
another AI chosen, what is asked is sent to that AI's company whenever Ollama
cannot answer: the same labelled data, also for the reviews, threats and connections
that are asked about without a click. Claude Code then uses your Claude plan. The
Claude API is not on the list, because it costs money for each question.

Ollama is asked first. The other AI is asked when Ollama is not there or not
running, does not have the model, reports an error, does not answer in time, or
gives an answer that is empty or not in the form asked for. The next question goes to
Ollama first again, with one exception: after it did not answer in time, the other AI
is asked straight away for ten minutes, so that not every question has to wait. The
card says when another AI answers, why, and who gets what is asked, and each answer
names the AI that gave it (`claude, for Ollama`). **Test** in the row of Ollama tests
Ollama and nothing else.

Each of the two gets three minutes for an answer. You can change that in `advisor.json`
(`timeout_seconds`, default 180), but with another AI chosen Ollama gets at most six
minutes and the other AI three, because the dashboard gives up on a question after ten.
Antigravity is told to take at most two and a half minutes, also if you set a longer time.
If you wrote an Ollama model of your own into that file, add `"backup": "claude"` (or
`"agy"`, `"codex"`) there to choose another AI for it.

### Using the Claude API with your own key

The other choices use a program you already have. `claude-api` calls Anthropic's
API directly and **is billed to your own Claude Console account for each
call**. It is off until you store a key and choose it.

1. In the [Claude Console](https://platform.claude.com/), make a **workspace
   only for this**, give it its own spend limit, turn auto-reload off if you do
   not want credit bought for you, and create an ordinary API key in it (not an
   admin key, which is refused).
2. Store the key. It is asked for, and nothing shows while you paste it:

   ```powershell
   cd "C:\Program Files\FirewallMate"
   python\python.exe -E -s advisor.py --set-key
   python\python.exe -E -s advisor.py --limits 5 150   # optional: change the limits
   ```
   Use an ordinary PowerShell window, not one opened as administrator. The
   dashboard shows the same commands, with a button to copy each.
3. On the dashboard, under **Set up the AI**, press **Test** in the Claude API row,
   then **Use this**.

**What it asks which model.** Reviews of all findings, also when you press **Review
everything now**, and lists of connections go to Haiku 5.5, threats and your other
questions to Sonnet 5.6, and Opus 5.6 is asked
only when Sonnet's answer on a threat cannot be used or says it is unsure. The
AI firewall asks about at most 6 threats an hour and 30 a day, and several
findings about one machine are one question.

**The spending limit** is $5 in any 24 hours and $150 in any 31 days unless you
change it. FirewallMate keeps to it itself: before each call it writes down the
most that call could cost, refuses if that would pass a limit, and corrects the
amount when the answer comes. The record survives restarts; if it is missing or
damaged, nothing is sent. Because it counts the last 31 days and not a calendar
month, it holds whatever day your billing month starts on. Prices are written
into the program (read on 23 December 2026), so if Anthropic raises them the
real bill can be higher than the count: keep the workspace's own limit as well.

**At a limit** the AI is not asked, the card says so, and the alerts carry on
by their own rules. Threats wait until it can be asked again. If you want, choose another
AI under **If it cannot answer, use**. It is asked at a limit, and also when the Claude API has
no usable key or spending record, cannot be reached, does not answer in time or returns an
error. It is not asked when Claude declines a question. At a limit, or when the key or the
spending record is the reason, the card shows that it is standing in and why; each answer
always names the AI that gave it. This sends the same
labelled data to that AI's company, so it is off unless you choose it. Your
Claude plan (`claude`) never stands in for the Claude API. `agy` has its own weekly
limits; check in its settings whether going over them can cost you credits.

**The key** is kept in `%APPDATA%\FirewallMate\claude-key.bin` (in
`%APPDATA%\ZeroTierSentinel` if your settings are from before version 2.0), encrypted
by Windows for your account. No command shows it again, and it is not in the
dashboard, the logs or any message. That protects it in a copied file or a
backup. It does **not** protect it from a program already running under your
Windows account, which can ask Windows to decrypt it just as FirewallMate does.
`python\python.exe -E -s advisor.py --forget-key` deletes it; if you think it has leaked, delete it in
the Console at once. Anthropic's own terms decide how long it keeps what it is
sent; Opus 5.6 needs an account that allows 30 days.

---

## Security

The dashboards run elevated and can change firewall rules, so the design
assumes they will be attacked. The full threat model is in
[SECURITY.md](SECURITY.md). In short:

- **Loopback only.** Both dashboards listen on `127.0.0.1` (the block test
  opens one small page of its own, see above). There is no
  option to serve them to the network.
- **Access key.** Every request for data or a change must be signed in with a key
  that only your Windows account and administrators can read. The key itself is
  never sent to the browser: the desktop shortcut first makes whatever is listening
  on the port prove it holds the key, then opens the browser with a one-time ticket.
  Other accounts on the PC, and web pages you visit, cannot read or drive the
  dashboards, and a program squatting on the port is told nothing.
- **Installed where it cannot be tampered with.** The program runs from
  Program Files, which ordinary programs cannot modify, so nothing running as
  you can rewrite it to borrow its administrator rights. For the same reason
  the Python that comes with it lives there too (from the zip, setup only uses
  one installed for all users) and is started so that your environment variables
  do not change what it loads, and PowerShell loads modules only from folders
  that administrators alone can write.
- **Dependencies are checked.** Every library is a fixed version, checked by SHA-256
  when the installer is built (`tools/build_installer.py`, `requirements.txt`) or, from
  the zip, when setup downloads it. The Python in the installer is a fixed version too,
  checked the same way. From the zip, setup uses the Python installed on your PC (3.11 or
  newer) and does not check its SHA-256.
- **Outside text is never executed.** Account names and other strings from
  logs are passed to PowerShell as data and shown in the page as text.

What it does not protect against: software already running under your own
account can read the access key, as it can read anything else of yours. With it, it can read what the
page shows. Before a change that makes FirewallMate watch less or lets something in, FirewallMate asks
you in a window of its own, "Was that you?", which such software cannot press. It can draw something over that
window, though: read what stands in it, and press Cancel if you did not ask for anything.

Please report security problems privately: see [SECURITY.md](SECURITY.md).

---

## Known limits

- **The AI firewall acts after the event.** It looks at what each check found
  and then waits for an AI, so whoever it blocks has been connected already.
  It may also not hold beside every firewall product (see above).
- **Who comes in is told within seconds only if Windows reports connections to
  FirewallMate.** That needs administrator rights, which the installed version
  has. Where it does not work, the bottom of the page says so. Then alerts see
  only what is open during a check, and a connection that opens and closes
  between two checks raises none and is not counted as part of a port scan, though a
  sign-in it made still shows up from the Security log. Sign-ins, shares and VPNs
  always wait for the next check: one takes several seconds, then comes the
  pause you chose. Firewall rules, port forwarders and whether Windows records sign-ins
  are read at the start and then about every 30 minutes.
- **A service at another port can go unrecognised** if its program was also renamed,
  or runs inside a virtual machine, or if it is file sharing or WinRM, which belong to
  Windows itself. If you change the port of Remote Desktop, FirewallMate goes by the
  new one at once, although Windows may use the old one until the next restart.
- **On your home network an ordinary port is no alert.** A machine at home that connects
  to a program here, other than a remote-control or administration service, is noticed if
  it tries five ports within a day. A note that it is new here, uses a new port or comes at
  an unusual hour is made only if it is still connected at a check. Of visits that are
  over before the next check, those at the temporary ports of one program count as one
  port. Of more than 5,000 addresses in a day, those that tried the fewest ports are
  forgotten first.
- **UDP is mostly not alerted on.** A UDP packet raises an alert only at the
  ports of known services such as Remote Desktop or, with the threat lists on, when this
  PC sends one to a listed address, unless it answers one that came in. It never leads to a block by
  itself, because its sender can be forged. For the same reason the lists do not tell of one
  that comes in, and a port scan over UDP is noticed only at the ports of known services. The rest is on the All connections card only.
- **In a flood not every address is named.** One device that reached more than six
  ports within ten minutes is one alert. Of many devices, 40 that came and went
  are listed and the rest are counted.
- **Very many sign-ins at once.** One check reads the newest 400 network sign-ins of the
  last 24 hours. If that many came since the check before, some may never be read, and
  a warning says so. Remote Desktop sign-ins are read separately, and so are the newest
  400 sessions without an account, and the newest 400 without an address that a service of this PC
  asked for, such as those with an SSH key. Where other services fill those 400, a sign-in with a key
  beyond them is not read, and no warning says so.
- **Sessions without an account** (`ANONYMOUS LOGON`) are not reported from your own network,
  because Windows PCs open them there all day when they look for shared folders. A neighbour in a
  network that Windows has as a public one, such as in a cafe, counts as a stranger: such a session
  is reported, and slow guessing from several addresses is told at 3 of them instead of 8. At home that
  can be another PC of yours, and the warning says how to tell. An address
  that starts with `fe80::` counts as your own network, also over another VPN, unless Windows has it
  as a neighbour on the ZeroTier adapter, or has every network that this PC is in as a public one.
  A session for which Windows kept no address is not reported either.
- **What it cannot see of a ZeroTier network.** Only devices that this PC exchanged something with are
  seen, not one that keeps silent, nor one behind another device that passes its traffic on. The rules
  that a network has for its traffic are not visible here. Somebody who controls the network itself can let
  a device use the number of another one, and that is not noticed. What was there at the first look
  counts as right. FirewallMate cannot remove a device from a network: you do that where you manage it.
  If one that you removed is let in again within 90 days, it is not told as new a second time.
  These warnings need the ZeroTier service to run, and they were tested with made-up answers of
  ZeroTier, written after its published source, never on a real ZeroTier network.
- **A listener that is gone.** Over ZeroTier or a VPN, a connection to a port
  nothing listens on any more is reported only below the temporary ports
  (49152 on most PCs), unless FirewallMate heard it being accepted. Above that it
  looks like one your PC opened.
- **Virtual switches.** A Hyper-V external switch on a second network card,
  one without a route to the internet, is still taken for a private one: of
  what arrives there only internet addresses are reported.
- **What the connections card cannot see:** ping and other ICMP, IGMP, GRE and
  ESP, attempts your firewall turned away, and traffic inside a virtual
  machine that does not pass through Windows. In a flood it lists the first
  few thousand a second and counts the rest; what Windows itself dropped is
  counted as "at least". One program gets at most 100 lines in each direction,
  and its other ports share one line. A program can give itself any
  name, and an answer from the AI is an opinion.
- **The threat lists know what was reported, not what is new.** An attacker with a fresh
  address is not on them. Behind a proxy, or a VPN that is only in the browser,
  FirewallMate sees the address of that service only, so nothing is found. If your antivirus passes on web traffic, a hit names the
  antivirus and not the browser. File-sharing programs meet listed addresses all the time.
- **A block is for one address.** The same device can come back by another one,
  above all with IPv6 (see [Blocking an address](#blocking-an-address)).
- **A machine that acts as your router is not blocked by itself.** On a local network any
  machine can announce itself as a router or a DNS server. Once this PC uses it, the AI firewall
  refuses its address, and Block asks you twice. A temporary block on it stays while this PC is in the
  same network, and is lifted in another one. FirewallMate knows a network again by its router, or by
  this PC's own address where it had no router. You are warned
  both times. A lasting block stays, and the Blocked card says so.
- **Trusting an address does not lift a lasting block on it.** It ends a temporary
  one. For a lasting block the page says that both are there, and you decide.
- **A PC managed by a company** may be set to ignore rules made on it. Blocks and
  switched-off rules then change nothing. The page says so where Windows reports it;
  that was tested with stand-ins for Windows' answer, not on such a PC.
- **If Windows' filtering service restarts,** temporary blocks are gone until
  FirewallMate notices and makes them again, which takes up to about half a minute.
- **It sees arrivals, not actions.** It reports a peer reaching a service; it
  does not inspect what the peer did once connected.
- **Exposure findings are ZeroTier-scoped.** Findings that a sensitive port is
  open are made for ZeroTier-facing listeners only. The full check on the Firewall
  card looks at every network, and live connections and sign-ins are reported from
  every door.
- **Sign-ins without an address.** Windows sometimes records no source; those
  are reported as "source not recorded", and the workstation name shown is
  whatever the caller claimed. A program on this PC that signs in to the PC itself
  looks the same as somebody who gives this PC's own name or none. So both are a
  warning, once a day at most for each account, and five or more failed ones are critical. Those as this PC's own machine account
  come from Windows all day and are not reported. A sign-in over SSH with a key is
  told only for the SSH server that comes with Windows (OpenSSH), by the name of its
  program, and was tested with made-up log entries only. With a key at another SSH
  server you are told of the connection, and not of the account.
- **Audit policy.** If Windows is not auditing sign-ins there is nothing to
  read, except of Remote Desktop, which has a log of its own, and a warning says so. On a Windows in another language this and the
  second look at the firewall rest on answers without words. That was tested
  with pretended answers only, never on such a Windows.
- **Only while you are signed in.** FirewallMate starts when you sign in. A
  PC that is on but signed out is not watched, and on the next start only the
  last 24 hours of sign-ins are read back.
- **Remote-control programs are noticed, not their sessions.** TeamViewer, AnyDesk,
  Quick Assist and similar bring somebody in over a connection your PC opened. The page
  says that the program runs and whether it connected to the internet; whether
  somebody is in cannot be seen. A program that is not on the list, or one whose
  signature, details and name were all changed, is not noticed. A remote control
  inside another program, such as a meeting or a web browser, is not either.
- **Closing one is not a cure.** What somebody did or installed while they were in
  stays. *Stop it now* works while FirewallMate runs, and it was tried with stand-ins
  only, not with each of these programs.
- **Windows Home.** `quser.exe` is not shipped on Home editions, so session
  names and idle times are unavailable; sign-ins come from
  `Win32_LogonSession`.
- **Firewall verdicts.** Rules for one service inside svchost and keyword
  ports are reported as unconfirmed. Another product that has taken over the
  firewall is noticed and named, but its rules cannot be read. Rule
  detail needs an elevated collector.
- **The block test and Windows' own question.** During the test Windows may ask
  whether Python may accept connections. *Allow* leaves a lasting rule for that
  program file, which FirewallMate does not remove, and which then lets in whatever that Python
  runs, not only the test; refusing makes the test fail.
- **Where User Account Control is switched off,** the installer may refuse to install,
  because Windows then gives the new folder to your account and not to the
  administrators. This was not tried.
- **Alerts carried over from an old version** are only as good as the old folder: a
  program that could write to it could have added false ones. From such a folder each line says
  "Unverified" in the history, and to the AI. Lines carried over by 2.2.0 or earlier do not say so.
- **Checked by its authors, not independently.** The security review that
  shaped this version was done by AI agents attacking the code; several of
  the defences that only matter with two Windows accounts, or with
  administrator rights, were tested on CI machines and by reasoning, not on a
  range of real PCs.
- **Tested on few machines.** The rules were tuned on a small number of PCs.
  If it raises a false alarm on yours, please open an issue with the finding's
  title and kind.

---

## Development

```powershell
python -m venv .venv
$env:PIP_CONFIG_FILE = 'nul'                           # no settings of this PC: any account can write them
.venv\Scripts\python.exe -m pip install --require-hashes -r requirements.txt
.venv\Scripts\python.exe -m pip install --require-hashes --only-binary :all: -r requirements-dev.txt
.venv\Scripts\python.exe sentinel_app.py               # prints a one-time sign-in link (valid for a minute)
.venv\Scripts\python.exe sessions_app.py
```

Run from a checkout, state goes in `data/` beside the code (ignored by git). Keep the
checkout inside your user profile: elsewhere, other accounts on the PC may be able to
read the access key in it.
Without elevation the dashboards run with reduced visibility, and say so.

To see both dashboards with invented data, run
`.venv\Scripts\python.exe tests\demo.py`. It reads nothing from the PC and
changes nothing on it; the Block and Trust buttons work against a list kept in
memory and a temporary folder.

### Tests

```powershell
.venv\Scripts\python.exe -m pytest                          # everything, about an hour
.venv\Scripts\python.exe -m pytest -m "not integration"     # the fast ones, about 20 minutes
.venv\Scripts\python.exe -m pytest --cov                    # with a coverage report
.venv\Scripts\python.exe -m ruff check .                    # lint
.venv\Scripts\python.exe -m mypy                            # type check
.venv\Scripts\python.exe tools\check_private.py --history   # no key or private detail in any commit
```

There are three layers, described in [tests/README.md](tests/README.md):

- **Unit tests** for every rule, the access checks, the redaction and both
  dashboards' APIs. Statement and branch coverage is about 98%, and the run
  fails below 97%.
- **PowerShell tests** that parse every script, run the installer's
  permission code against a real folder, and check the real collector's
  output.
- **End-to-end tests** that start both dashboards as real processes, talk to
  them over HTTP, and render the pages in a headless browser, including an
  attack test that stores markup and script through the API and checks that
  none of it runs.

No test needs administrator rights, raises a notification or contacts a
language model. Run as administrator, two more tests each make one firewall
rule of their own (named `ZTSentinelTest-...`) and remove it again, and a third
blocks an address that belongs to nobody (192.0.2.7) for a moment.

### Tested on

| Where | Python | What ran |
|---|---|---|
| Windows 11 Home, not elevated | 3.14 | everything except 3 tests that need administrator rights and those that open a page in a browser |
| Linux (Ubuntu, on GitHub) | 3.11, 3.14 | the portable tests, with most of the page tests; Windows-only tests skip |

Windows PowerShell 5.1 runs the scripts; the page tests use a Chromium browser.
The workflow in `.github/workflows/tests.yml` runs the suite on Windows Server
2022 and 2025 with Python 3.11 to 3.14 on every push. Only new detection patterns,
which are data, get a [shorter check](docs/patterns.md#the-short-way-on-github).
Windows 10, and Windows 11 Pro and Enterprise, have not been tried yet; reports
are welcome.

### Project layout

```
sentinel_app.py     perimeter dashboard: threat rules, trust list, blocking
sessions_app.py     sessions dashboard: sign-ins, connections, shares
advisor.py          optional AI advisor (separate, unelevated process)
ztmon/collect.ps1   one-pass collector, emits a single JSON object
ztmon/core.py       paths, PowerShell bridge, background poller, event log
ztmon/threat.py     detection rules and Windows notifications
ztmon/block.py      firewall block / unblock
ztmon/novelty.py    learns what is normal on this PC and points out what is not
ztmon/names.py      programs that borrow the name of one of Windows' own
ztmon/respond.py    the AI firewall: modes, limits, and who is never blocked
ztmon/remote.py     remote-control programs: noticed as they start, closed on a click
ztmon/etw.py        hears of every TCP and UDP connection from Windows
ztmon/flows.py      groups the connections and keeps the verdicts on them
ztmon/calls.py      what the page may show of a program's command line
ztmon/makers.py     who made a program: its folder, its signature and the names in its file
ztmon/arrivals.py   who came in between two checks, for the alerts
ztmon/wfp.py        temporary blocks through the Windows Filtering Platform
ztmon/vpn.py        which adapters are a VPN, a virtual switch or the local network
ztmon/firewall.py   the Firewall card: inbound Allow rules, switching one off or on
ztmon/fwcheck.py    the Firewall card's full check: who filters, what is open, risky rules
ztmon/web.py        access control and security headers for the local API
ztmon/prove.py      the test that shows whether a temporary block holds
ztmon/measure.py    what a trial run counts: alerts, false alarms, processor, memory
ztmon/claude_api.py the Claude API with your own key, and its spending limit
ztmon/loopback.py   whose program answers at a port of this PC: asked before Ollama is told anything
fetch_lists.py      downloads the threat lists (separate, unelevated process)
guard.py            starts FirewallMate again if it was ended or stands still
ztmon/alive.py      the sign of life that the guard goes by, and what it does
ztmon/lists.py      checks the threat lists, and what this PC talks to against them
ztmon/patterns.py   the pattern database: signature, form, version, and what matches it
ztmon/ed25519.py    checks an Ed25519 signature
ztmon/patterns.shipped  the pattern database that comes with this version
patterns/           the pattern database as written and as published (see docs/patterns.md)
ztmon/redact.py     what the AI advisor is allowed to see
ztmon/faults.py     writes its own faults down: kind and line, never what they held
ztmon/again.py      asks Windows again when it had no port for a connection
ztmon/mesh.py       which devices and networks there are on ZeroTier, and what changed
ztmon/statefile.py  opens the files of the state folder, and waits for no other program that holds one
ztmon/plain.py      reads JSON so that no odd form of it can stop a page or a check
ztmon/install.py    what the installer does after copying the files
ztmon/open.py       what the shortcuts start: opens a dashboard
ztmon/clean_start.py    runs first in every program: drops variables that could make it load other code
ztmon/news.py       what is new in this version, for the part About of the page
ztmon/window.py     which windows are the dashboards': one is left of each, an update closes them
installer/          the one-file installer (Inno Setup) and the notice it shows
setup.ps1           install / update / uninstall, from the zip or a checkout
Install.cmd         double-click starter for setup.ps1 (in the release zip)
tools/              build the installer and the zip; refresh the dependency hashes; run a trial
Trial.cmd           try a checkout beside the installed copy (see CONTRIBUTING.md)
launch.ps1          the shortcuts of an install from the zip: starts a dashboard, then ztmon/open.py
restart.ps1         stop and restart both dashboards, with a health check
harden.ps1          disable unscoped inbound firewall rules (reversible)
tests/              unit, PowerShell and end-to-end tests (see tests/README.md)
tests/demo.py       demo server: both dashboards with invented data (not installed)
ruff.toml, mypy.ini, .coveragerc, pytest.ini    lint, type-check and test settings
```

The dashboard window uses Brave, Chrome, Chromium or Edge (first one found),
with a separate profile for each dashboard in `%LOCALAPPDATA%\FirewallMate`. If none is
found, your default browser is used, without a separate profile (what that means for
security stands in [SECURITY.md](SECURITY.md), "Another Windows account on the same PC"). A shortcut
started as administrator opens nothing and says so: use a double-click. (Where every
program of your account has those rights anyway, it does open one, from Program Files.)

## Contributing

Reviews, bug reports, false-alarm reports and fixes are welcome; open an issue
or a pull request. Changes written with AI help are fine. By sending a change
you agree to section 6 of the [licence](LICENSE), which lets the maintainer
include it and license it onward. If you do it for a company or another
organisation, ask for a contributor permission first: see
[CONTRIBUTING.md](CONTRIBUTING.md#companies-and-other-organisations). Report
security problems privately, as described in [SECURITY.md](SECURITY.md).
[REWARDS.md](REWARDS.md) is about the thank-you for people who help.

## License

[The Robot Shrug License 1.2](LICENSE). The source is public, but this is not
an open-source license in the formal sense, because its use is restricted. In
short:

- The code was written largely by AI agents, and it is not a finished product.
  Nobody takes responsibility for what it does: not the maintainer, not
  contributors, not the AI agents or the companies behind them.
- If you accept that, you may use, read, change and share it for private,
  non-commercial purposes, free of charge, under the same license.
- Every company, public office, school, charity, club or other organisation
  needs written permission first, and so does every commercial use. There is no
  free trial for them; reading the source to decide whether to ask is allowed.
- The one exception: public or non-profit universities, schools and research
  groups may test it for security holes and teach with it without asking.
  Companies ask first. Section 5A of the license has the rules.
- An organisation that wants to help build it can ask for a contributor
  permission.
- Anything the license does not clearly allow needs permission. To ask, open
  an [issue](https://github.com/AkandaAshraf/FirewallMate/issues/new/choose).

Versions up to 1.6.0, released as ZeroTier Sentinel, stay under version 1.0 of
the license, which is in those releases.

The license text is the authority; this summary is not. Python, Flask, waitress
and the other programs and libraries it comes with keep their own licenses. The
installer puts them all in `C:\Program Files\FirewallMate\licenses`.
