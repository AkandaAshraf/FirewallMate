## FirewallMate 2.0.1: a page that says what it knows

**Not a finished product: use it at your own risk, and review the code first.**

Download `FirewallMate-Setup-2.0.1.exe` below and double-click it, also to update.
It is **not signed**, so Windows warns about an unknown publisher. Do not switch
off that warning or your antivirus; check the file instead:

```powershell
Get-FileHash FirewallMate-Setup-2.0.1.exe -Algorithm SHA256      # compare with the .sha256 file
gh attestation verify FirewallMate-Setup-2.0.1.exe --repo AkandaAshraf/FirewallMate
```

`FirewallMate-2.0.1.zip` holds the source, for those who bring their own
Python 3.10 or newer, installed for all users. `FirewallMate-2.0.1-clamav.txt`
says what a ClamAV scan of these files gave; one scan cannot prove that a file is safe.

## Fixed

- When the program stopped, an open page kept its last all-clear. It now says
  *Not connected* and turns grey. Every button reports when it did not work.
- A Remote Desktop sign-in from a **trusted address** raised no alert, although
  the README said it would. It does now.
- A block that Windows Firewall is not applying, because another product is in
  charge, was shown as a working one. The page now says so for as long as it is true.
- The Block box refuses this PC's router, DNS and DHCP server.
- A second click just after the list moved could hit the next threat. It is ignored.
- The page keeps the keyboard's place and selected text when it refreshes, and
  fits a narrow window.
- The commands for the AI helper were wrong for everybody who used the installer.
- Uninstall says that blocks you keep stay active, and where a Claude API key stays.

## New

- **Set up the AI**: a row for each choice with its cost, where the data goes, the
  steps, and a **Test** button. *Works* is shown only after a real test. **No AI**
  is the first choice, and a full one.
- Fixed questions for the AI, also when nothing is wrong. There is no text box.
- **This was me, hide it** for a sign-in you recognise; it comes back if it
  happens again. **What happened** shows the last seven days.
- Notifications carry the name FirewallMate, and can be switched off on the page.
- Plainer words everywhere, and no empty ZeroTier parts on a PC without ZeroTier.

## Known limits

The installer was tried on Windows Server 2022 and 2025, over 1.5.0 and 1.6.0.
It has not been tried on Windows 10 or on a PC with an ARM processor.

The firewall check reads settings. It cannot try a port from outside: only
another device can prove that one is closed. It does not see the rules of
another firewall product, UDP ports, or Block rules.

Switching a rule was tried on a test rule on the build machines and in the
demo; the card reads this PC's own rules with administrator rights only, so
it is empty when a dashboard runs without them. Of the AI choices,
Codex, Gemini CLI, Ollama and the Claude API have not been tried for real. Connections
shorter than about 20 seconds, and UDP traffic in general, raise no alert; the
All connections card lists them. There, unasked UDP from port 443 can be shown
as outgoing. Blocks have not been tried from a phone or another PC by us yet:
the test on the dashboard does that for your own setup. FirewallMate used about
2% of a 16-thread PC in a trial of five and a half hours. Python 3.15 has not
been tried on Windows.
Remote-control tools that connect outward (TeamViewer, AnyDesk and similar)
are not detected. The PC is watched only while you are signed in. See "Known
limits" in the README, and SECURITY.md for what the reviews could and could
not verify.
