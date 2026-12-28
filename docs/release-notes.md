## FirewallMate 2.2.0: it tells you what changes on ZeroTier, and learns new patterns by itself

**Not a finished product: use it at your own risk, and review the code first.**

**Please update.** Several faults in 2.1.1 could name the wrong program or leave something out.
Versions 2.0.0 and 2.0.1 from the one-file installer also have a serious security fault, which
2.1.0 closed.

**New from this version on: once a day FirewallMate looks on this project's GitHub page for newer
detection patterns.** You can switch that off in the card *Detection patterns*. More on it below.

Download `FirewallMate-Setup-2.2.0.exe` below and double-click it, also to update.
It is **not signed**, so Windows warns about an unknown publisher, and an antivirus may
hold it back for a closer look, because few people have downloaded it yet. Do not switch
off either of them; check the file instead:

```powershell
Get-FileHash FirewallMate-Setup-2.2.0.exe -Algorithm SHA256      # compare with the .sha256 file
gh attestation verify FirewallMate-Setup-2.2.0.exe --repo AkandaAshraf/FirewallMate `
  --signer-workflow AkandaAshraf/FirewallMate/.github/workflows/release.yml `
  --source-ref refs/tags/v2.2.0
```

`FirewallMate-2.2.0.zip` holds the source, for those who bring their own
Python 3.11 or newer, installed for all users. `FirewallMate-2.2.0-clamav.txt`
says what a ClamAV scan of these files gave; one scan cannot prove that a file is safe.

## New: what changes on your ZeroTier network

Whoever can manage a ZeroTier network decides who is on it and which address each device has. If
somebody gets into that account, they can let in a device of theirs, also under the address of one you
trust. FirewallMate now tells you:

- **when an address belongs to another ZeroTier device than before.** Up to now trust went by the
  address alone, so a stranger with a trusted address raised no alert for connections and shared
  folders. Now trust in that address is on hold until you say that the new device is yours.
- **when a ZeroTier device appears that was not here before,** with its number, so that you can compare it with
  the list of members where you manage the network. Those that are there at the first look are named
  once, for you to go through.
- **when this PC is on a ZeroTier network it was not on before,** or that it had left.
- **when the settings of a network change:** routes, addresses, DNS servers and who may join, with what they
  were and what they are.

These are warnings, not critical alerts, because a device on which you set up ZeroTier anew looks the
same. If you do not use ZeroTier, nothing changes for you.

**What this does not do.** It cannot remove a device from your network or undo a setting: you do that
where you manage the network. It sees only devices that this PC exchanged something with, not the network's own
rules for its traffic, and somebody who controls the network can also get round the first of these
warnings. It is one more chance to notice, and the firewall is still what keeps strangers out.
**It was tested with made-up answers of ZeroTier, written after its published source, and never on a real
ZeroTier network.** If it says something wrong on yours, please open an issue.

## New: detection patterns that are renewed without a new version

FirewallMate knows some tunnels, remote-control programs, tools of intruders, ports and folders by name.
That knowledge is now a file of data of its own, and a newer one is fetched once a day, or when you press
**Update now**. The program itself is not touched: a new version of FirewallMate you still install
yourself.

- **It can only add notes and warnings.** A pattern cannot trust, hide or block anything. A name alone proves
  nothing: some of these programs are used by honest people every day, and the warning says so.
- **It counts only with the signature of FirewallMate's maker,** and only if it is newer than what your PC has
  had. The key is not on GitHub.
- **What GitHub sees:** the internet address of your PC, the time, and that FirewallMate asks. Nothing about your
  PC or its connections is sent. With the daily look switched off, nothing is asked.
- **Nobody outside this project has reviewed the code that checks the signature.** It is this project's own,
  tested against the published examples of the standard and against OpenSSL, and was read a second time by
  another AI.

## Connections: the right program, and what started it

- **The name of a program is that of the one that had its number at that moment.** Windows gives a number to
  another program once the first has ended, so 2.1.1 could name the wrong one. Where it is not certain, the
  page says so. The same goes for the button that stops a service.
- Each connection says what started the program, and what started that. For an unusual or suspicious
  one you also see the command lines, with what looks like a password taken out. They are kept in memory
  only and never given to an AI.
- Each row says in plain words whether this PC opened the connection or another device did.

## Fixed

- The history is in the order in which things happened, also in the hour that comes twice in autumn. An
  alert with a time that cannot be right stays in the list and says so.
- A line or a kept file of an odd form no longer hides what is beside it.
- On a Windows that does not speak English, whether sign-ins are recorded and whether the firewall is
  on is found out without reading words. This was tested with made-up answers, never on such a Windows.
- Names with any letter are read and shown rightly, also by the installer on its last page.
- When Windows refuses a port for a moment, FirewallMate asks again instead of giving up.
- If the first request for the firewall rules failed, the Firewall card stayed empty for up to a minute
  without a word. It says so now and asks again after three seconds.
- If ZeroTier is installed and only switched off, an AI is told so.
- When Ollama takes too long, that is always told as too long. Windows can end a wait a moment early, and then
  it could be told as another error.

## Known limits

**No independent person has reviewed this version.** It was checked by its own tests and by scanners. The
changes since 2.1.1 were written by an AI and read again by the same one. Only the code that checks the
signature of the patterns had a second reader, which was an AI too.

The installer is tried on Windows Server 2022 and 2025, also as an update of 1.5.0, 1.6.0, 2.0.0,
2.0.1, 2.1.0 and 2.1.1. It has not been tried on Windows 10 or on a PC with an ARM processor.

**A list helps only a little.** Most bad addresses are on no list. A block covers one address: a
device with both IPv4 and IPv6 can come in by the other one. That a remote-control program runs is
noticed, not whether somebody is in. The PC is watched only while you are signed in. See "Known
limits" in the README, and SECURITY.md for what the reviews could and could not verify.

What came with 2.1.1 is in [its own notes](https://github.com/AkandaAshraf/FirewallMate/releases/tag/v2.1.1),
and the lists of known bad addresses are in
[those of 2.1.0](https://github.com/AkandaAshraf/FirewallMate/releases/tag/v2.1.0).
