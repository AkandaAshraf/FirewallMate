## FirewallMate 2.0.1: a page that says what it knows

**Not a finished product: use it at your own risk, and review the code first.**

Download `FirewallMate-Setup-2.0.1.exe` below and double-click it, also to update.
It is **not signed**, so Windows warns about an unknown publisher. Do not switch
off that warning or your antivirus; check the file instead:

```powershell
Get-FileHash FirewallMate-Setup-2.0.1.exe -Algorithm SHA256      # compare with the .sha256 file
gh attestation verify FirewallMate-Setup-2.0.1.exe --repo AkandaAshraf/FirewallMate `
  --signer-workflow AkandaAshraf/FirewallMate/.github/workflows/release.yml `
  --source-ref refs/tags/v2.0.1
```

`FirewallMate-2.0.1.zip` holds the source, for those who bring their own
Python 3.11 or newer, installed for all users. `FirewallMate-2.0.1-clamav.txt`
says what a ClamAV scan of these files gave; one scan cannot prove that a file is safe.

## Fixed

- **A security fault, in every earlier version.** To learn which Windows it runs on,
  Python can start `cmd.exe`, and that first runs a command that any program on your
  account can plant. FirewallMate and its setup are administrators, so the command was
  one too. With Python 3.10 or 3.11, which only an install from the zip can have, it
  happened at every start; otherwise only when Windows gave no answer. Python is no
  longer let start it. If you installed from the zip, please update.
- **The zip no longer accepts Python 3.10.** With it, a program on your account could get
  its own code loaded as administrator, and FirewallMate cannot prevent that. Its support
  ended in October 2026. **If you installed from the zip on 3.10, you stay exposed until
  you update:** install Python 3.11 or newer for all users and run setup again, or use the
  one-file installer, which brings its own. Without one of these, setup changes nothing.
- When the program stopped, an open page kept its last all-clear. It now says
  *Not connected* and turns grey. Every button reports when it did not work.
- A Remote Desktop sign-in from a **trusted address** raised no alert, although
  the README said it would. It does now.
- A block that Windows Firewall is not applying, because another product is in
  charge, was shown as a working one. The page now says so for as long as it is true.
- The Block box refuses this PC's router, DNS and DHCP server.
- A click on a button that had just moved under the mouse could hit something else, such
  as the next threat. Nothing is done then, whatever made the page move, and it says so.
- **This was me, hide it** hides what you saw. If it happened again in that moment,
  nothing is hidden.
- What was found stands above what an AI says about it.
- The sessions page stays quick when somebody opens thousands of connections: it draws
  the first 300 rows of a list, what came in first, and says how many more there are.
- The page keeps the keyboard's place and selected text when it refreshes, and
  fits a narrow window.
- The commands for the AI helper were wrong for everybody who used the installer.
- Uninstall says that blocks you keep stay active, and where a Claude API key stays.
- **No more all-clear after a check that failed.** If anything could not be read, or
  the last look failed, the top of the page is not green and says what is missing.
- **Stop holds**, also when the disk is full: a restart no longer goes back to
  Automatic. Temporary blocks also end on time after the PC slept, and one that
  Windows refuses to lift stays listed.
- Block refuses every address while this PC's router and DNS servers are unknown,
  or were read before a look that failed. Unblock always works.
- A temporary block ends when you trust its address, or when that address is this PC's
  router, DNS or DHCP server in another network. A blocked machine that announces itself
  as a router beside the one you have stays blocked, and you are warned. A lasting block
  on such an address is pointed out.
- Temporary blocks lost in a restart of Windows' filtering service are made again.
  Until then the page says that they are not in force. Before, they stayed listed.
- A rule switched off on the page is switched on again only if nothing about it
  changed meanwhile. If any part of it cannot be read, no rule is switched.
- The page says when a policy makes Windows ignore the rules made on this PC.
- When the very first look fails, both pages say so. Before, they showed zeros and
  "no administrator rights", which nobody had checked.
- A failed test of an AI no longer turns back into *Works* after a restart.
- A damaged list of switched-off rules is kept and reported, not overwritten. Uninstall
  says so too, instead of keeping quiet about rules that may still be off.
- A history file that another program holds open no longer grows without end, and the
  page says that it is held.
- Choosing an AI with a full disk no longer empties its settings.
- A file that a virus scanner or a backup holds for a moment is written a moment later.
  Before, a question to the Claude API could fail for that reason alone.

## You choose how often it checks

- **Check again after** 5, 10, 20 or 60 seconds, at the bottom of the page. It counts at
  once, and two checks never overlap. The page says how long a check takes on your PC and
  how often there really is one. The README used to say every 20 seconds, but the time of
  the check itself came on top. Checking more often uses more of the processor.
- The Active Sessions page follows it while it is open.
- The firewall rules are read again every 30 minutes, whatever you choose.

## A remote-control program is told about as it starts

- False call centres have people install AnyDesk, TeamViewer and the like. When one of
  about 26 such programs starts, a notification and a box at the top of the page say
  so, and what to do if somebody phoned you about it.
- **Stop it now** closes it and keeps it closed until you undo it. **I use this myself**
  ends the warning. Nothing is closed without your click.
- When somebody is or may be connected through it, it asks once more, because that may be
  you. A program that only has the name of one of these is warned about and not closed.
- Whether it is a fraud, and whether somebody is in, cannot be seen from here. The page
  does not claim it. It was tried with stand-ins, not with each of these programs.

## Who comes in is told within seconds

- A connection raises its alert as it is accepted, also when it is over before the next
  check. It stays on the page for ten minutes. Before, only what was open during a check
  was seen.
- A UDP packet at the port of a known service, such as Remote Desktop, raises a warning.
  Its sender can be forged, so the warning says that, and it never leads to a block.
- One device that tries many ports is one alert, and a flood is counted, not listed.
- It works from Windows' own connection events, as the All connections card does. If
  Windows does not give them, the bottom of the page says so.

## It sees more, and says when it does not

- Connections were not reported on a PC whose network card is shared with virtual
  machines (a Hyper-V external switch), nor once the other side had closed its half,
  nor to a port nothing listens on any more if the other side chose a low port.
- An account trusted by typing its name was quiet from any address the first time.
  Now only the addresses it signed in from in the last 24 hours are known. An account
  you trusted long ago may be reported once more after the update.
- Losing sight of the sign-ins, connections, file shares or the firewall alone is now
  an alert, and earlier sign-in findings stay on the page meanwhile.
- If Windows has notifications switched off, the page and the test button say so.
- A finding that gets worse is reported again, also when it was known as a note.
- A flood of connection alerts no longer pushes older alerts out of the history.
- A key file that another program holds open no longer keeps FirewallMate from watching.
- What it learned as normal, and the list of connections, are no longer begun again
  because the file was busy at the start. A damaged one is kept aside, and the page
  says so. The same now holds for the response mode: until its file can be read it
  only advises, and what you chose is not overwritten.
- Going back to a disconnected Remote Desktop session counts as a Remote Desktop
  sign-in, also for a trusted account or address.
- Many failed sign-ins from one of this PC's own network addresses are a warning if they
  do not look like Windows trying its own shares: something here may be passing them on
  for somebody else. Before, that was said only for 127.0.0.1.
- A machine that has the same link-local address (`fe80::`) as another network card of
  this PC is no longer taken for the PC itself.
- An address that tries one port after another is not learned as normal for a day.
- An OpenVPN client that its command line turns into a server is shown as a server, and
  a config of the same name in another folder is no longer taken for the one that runs.
- The All connections card: a sender can no longer choose to be listed as outgoing, one
  program can no longer fill the list, an address that ends in .255 is not taken for
  everybody on the network, and what Windows itself dropped is counted.
- The block test refuses a virtual machine on this PC, which proves nothing about
  another device.

- A rule for one Windows service that names no program and no port was counted as open
  to everybody. It is a note now, and the page says which service it is for.
- A rule that names its program by a short path (`C:\PROGRA~1\...`) is matched to it.
- `harden.ps1` leaves rules for one Store app, one user or one Windows service alone, and
  any rule it could not read in full. Its list for `-Undo` is written before a rule goes off.
- The history also shows what is in the older of its two files, and when you blocked an
  address, undid that, or switched a firewall rule on the page.
- The page shows which mode of the AI firewall is in use, and says when a list of
  past alerts is cut short.
- Setup and restart stop with a clear message in 32-bit PowerShell.

## Safer

The first rule for this program is that it must not become a way into your PC.

- **The AI helper has a key of its own.** With it, blocking, approving, trusting and
  switching rules or modes are refused. SECURITY.md says what that cannot stop.
- AI programs start in an empty folder without your account's name in it. The page
  says what they may still add by themselves.
- PowerShell gets a small environment built from what Windows says.
- **An open dashboard cannot be taken over through its cookie.** Browsers send a cookie
  to every port of this PC, so another program here could receive it. It no longer
  opens anything alone. Open the dashboard from its shortcut once after the update.
- Setup no longer deletes or writes shortcuts on a desktop that ordinary programs can
  change, and makes new keys when another account could have read the old ones.
- **Gemini CLI is no longer offered**: it has no switch that reliably forbids its
  tools. If you had chosen it, no question is sent until you choose another AI.
- Claude Code and Codex start without your connected servers, plugins and settings.
  The built-in choices do not get variables that are a key or password by their name;
  a command you wrote yourself gets everything.
- An answer from the AI blocks only if it says that it is sure; else you are told instead.
  Part of the allowance of questions is kept for alerts. When it is used up, the page
  says so and when the AI is asked again.
- The AI is told when a list it gets was cut short, and that this PC's other addresses
  are this PC. Before, it took them for other machines.
- Account names and the like stand in quotation marks in an answer: a stranger can use
  a whole sentence as a name, and it must not read as the AI's own words.
- One more look before anything is sent to an AI: nothing with the form of an address,
  an id, an e-mail address or a path leaves.
- Holding a key down no longer counts as the second click.
- The tools used to build and test a release are locked by hash, and the files are
  compared with what the building job reported before they are published.

## Licence

- Version 1.2: public or non-profit universities, schools and research groups may
  test FirewallMate for security holes and teach with it without asking. Companies
  and all other organisations still ask first.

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

The installer was tried on Windows Server 2022 and 2025, over 1.5.0, 1.6.0 and 2.0.0.
It has not been tried on Windows 10 or on a PC with an ARM processor.

**A block covers one address.** A device with both IPv4 and IPv6 can come in by the
other one, and an IPv6 address from the internet changes easily.

The firewall check reads settings. It cannot try a port from outside: only
another device can prove that one is closed. It does not see the rules of
another firewall product, UDP ports, or Block rules.

Switching a rule was tried on a test rule on the build machines and in the
demo; the card reads this PC's own rules with administrator rights only, so
it is empty when a dashboard runs without them. Of the AI choices,
Codex, Ollama and the Claude API have not been tried for real. Claude Code with
the two limits added in this version was: it answered the Test button. The alerts
between two checks were tried with invented events, not yet with a real visitor. UDP at ports of no known service raises
no alert; the All connections card lists it. There, what arrives in the first two minutes and
looks like an answer is shown as probably outgoing. Blocks have not been tried from a phone or another PC by us yet:
the test on the dashboard does that for your own setup. FirewallMate used about
2% of a 16-thread PC in a trial of five and a half hours. Python 3.15 has not
been tried on Windows.
That a remote-control program runs is noticed, not whether somebody is in. The PC is watched only while you are signed in. See "Known
limits" in the README, and SECURITY.md for what the reviews could and could
not verify.
