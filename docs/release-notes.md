## FirewallMate 2.0.0: a new name, and one file to install

**Not a finished product: use it at your own risk, and review the code first.**

ZeroTier Sentinel is now called **FirewallMate**. It does what it did, and it
no longer needs ZeroTier: a PC without it is watched like any other.

Download `FirewallMate-Setup-2.0.0.exe` below and double-click it. Python comes
with it and nothing is downloaded during setup. It is **not signed**, so Windows
warns about an unknown publisher. Do not switch off that warning or your
antivirus; check the file instead:

```powershell
Get-FileHash FirewallMate-Setup-2.0.0.exe -Algorithm SHA256      # compare with the .sha256 file
gh attestation verify FirewallMate-Setup-2.0.0.exe --repo AkandaAshraf/FirewallMate
```

`FirewallMate-2.0.0.zip` holds the source, for those who bring their own
Python 3.10 or newer, installed for all users.

## If you have ZeroTier Sentinel

Run the installer. It replaces the old program and keeps the alert history,
trusted list, access key, AI settings and blocks. What changes:

- folders, scheduled tasks and new firewall rules carry the new name; an
  antivirus exception or a script of yours that names the old ones needs changing
- the old state folder stays, so that you can go back; the README says how
- the dashboard window starts with a new browser profile

## A new licence

[The Robot Shrug License 1.1](https://github.com/AkandaAshraf/FirewallMate/blob/main/LICENSE).
Private use stays free. Every company, public office and other organisation has
to ask first, whatever the purpose, and there is no free trial for them any
more. Organisations that want to help build it can ask for a contributor
permission. Versions up to 1.6.0 stay under version 1.0.

## Also new

- The dashboard no longer waits for Windows' list of block rules. On a slow PC
  that could hold up the page for many seconds. Until the list has been read
  the page says so, instead of saying that nothing is blocked.
- Uninstall is in Windows Settings, under Installed apps.
- From the installer, setup and the shortcuts start no PowerShell.

## Known limits

The installer was tried on Windows Server 2022 and 2025, over 1.5.0 and 1.6.0.
It has not been tried on Windows 10 or on a PC with an ARM processor.

The firewall check reads settings. It cannot try a port from outside: only
another device can prove that one is closed. It does not see the rules of
another firewall product, UDP ports, or Block rules.

Switching a rule was tried on a test rule on the build machines and in the
demo; the card reads this PC's own rules with administrator rights only, so
it is empty when a dashboard runs without them. The Codex AI setup has still
not been tried against a real Codex install. Connections
shorter than about 20 seconds, and UDP traffic in general, raise no alert; the
All connections card lists them. There, unasked UDP from port 443 can be shown
as outgoing. Blocks have not been tried from a phone or another PC by us yet:
the test on the dashboard does that for your own setup. The Claude API was
tried against a stand-in only, never the real service. FirewallMate used about
2% of a 16-thread PC in a trial of five and a half hours. Python 3.15 has not
been tried on Windows.
Remote-control tools that connect outward (TeamViewer, AnyDesk and similar)
are not detected. The PC is watched only while you are signed in. See "Known
limits" in the README, and SECURITY.md for what the reviews could and could
not verify.
