## FirewallMate 2.3.1: strangers in the same network, and warnings that say what they mean

**Not a finished product: use it at your own risk, and review the code first.**

**Please update, above all on a laptop, or if the AI firewall is on Automatic.** Up to 2.3.0 another device in the
network of a cafe or a hotel counted like one in your own home, so you were not told of some of what it did, or later
than you should have been. And Automatic could still block an address that your own PC had connected to.
Versions 2.0.0 and 2.0.1 from the one-file installer also have a serious security fault, which 2.1.0 closed.

Download `FirewallMate-Setup-2.3.1.exe` below and double-click it, also to update.
It is **not signed**, so Windows warns about an unknown publisher, and an antivirus may
hold it back for a closer look, because few people have downloaded it yet. Do not switch
off either of them; check the file instead:

```powershell
Get-FileHash FirewallMate-Setup-2.3.1.exe -Algorithm SHA256      # compare with the .sha256 file
gh attestation verify FirewallMate-Setup-2.3.1.exe --repo AkandaAshraf/FirewallMate `
  --signer-workflow AkandaAshraf/FirewallMate/.github/workflows/release.yml `
  --source-ref refs/tags/v2.3.1
```

`FirewallMate-2.3.1.zip` holds the source, for those who bring their own
Python 3.11 or newer, installed for all users. `FirewallMate-2.3.1-clamav.txt`
says what a ClamAV scan of these files gave; one scan cannot prove that a file is safe.

## In a network with strangers

- **In a network that Windows has as a public one, the other devices count as strangers.** You are told when one opens
  a session on this PC without an account, once a day for each address. Slow guessing of passwords is told when three
  of them take part. In a private network it stays at eight.
- The warning says first what to do in a cafe or a hotel, and then what to do at home.
- **At home you may see this warning too.** Windows takes a new network for a public one until you say otherwise, and
  then another PC of yours looks like a stranger. The warning says how to tell. If you change your home to a private
  network, this warning ends, but Windows then also lets more through from every device in it.
- What happened earlier is judged by the network this PC was in at that time, for two days back.

## Also new or corrected

- **On Automatic, the AI firewall asks you first when this PC may have opened the connection itself, now also after the
  first days.** 2.3.0 promised that, but a second note about the same connection, that its address or port is new here,
  said nothing of the doubt, and so Automatic could block without asking.
- **A firewall rule that lets in a very large part of the internet counts as open,** also when it has a limit. More than
  65,536 addresses are more than anybody can know. The page names ZeroTier in such a line only where there is one.
- Several trusted devices with a mistyped password each are one warning a day that says so. Before, it was called
  guessing from many sources, as if strangers did it. A stranger among them counts as before.
- A PC with a program that meets many addresses of the threat lists keeps its lists up to date. Before, a new copy could
  be refused there, because it named too many of the addresses this PC had talked to.
- If a renewed file of detection patterns is out of date already, the page says so, and FirewallMate looks again after
  two hours instead of a day.
- A program that meets many addresses named by detection patterns no longer keeps the others from being compared. No
  list so far has held such addresses.
- The patterns that come with this version are the same as in 2.3.0: those of 30 December 2026, with 31 entries.

## Known limits

**No independent person has reviewed this version.** Another AI read parts of 2.2.0 and of this version and named most
of the faults above. Each was found in the code of 2.3.0 too before it was repaired. The repairs were written by an AI.
Another AI session read most of them and tried some; the one for Automatic, the page and the tests had no second reader.

The installer is tried on Windows Server 2022 and 2025, also as an update of 1.5.0, 1.6.0, 2.0.0,
2.0.1, 2.1.0, 2.1.1, 2.2.0 and 2.3.0. It has not been tried on Windows 10 or on a PC with an ARM processor. What
FirewallMate says about public networks and about ZeroTier was tested with made-up answers of Windows, never in a real
cafe or on a real ZeroTier network.

A program can also call out from the port it listens on, as some that share files with strangers do. If Windows did not
tell FirewallMate who opened such a connection, it counts as a visitor, and Automatic does not ask you first.

Whether a network is a public one is what Windows says. If it has the network of a cafe as a private one, the devices
there still count as those of your home.

**A list helps only a little.** Most bad addresses are on no list. A block covers one address: a
device with both IPv4 and IPv6 can come in by the other one. That a remote-control program runs is
noticed, not whether somebody is in. The PC is watched only while you are signed in. See "Known
limits" in the README, and SECURITY.md for what the reviews could and could not verify.

What came with 2.3.0, safer updates and blocks that claim no more than they do, is in
[its own notes](https://github.com/AkandaAshraf/FirewallMate/releases/tag/v2.3.0).
