## FirewallMate 2.3.2: strangers in the same network, and warnings that say what they mean

**Not a finished product: use it at your own risk, and review the code first.**

**Please update, above all on a laptop, or if the AI firewall is on Automatic.** Up to 2.3.0 another device in the
network of a cafe or a hotel counted like one in your own home, so you were not told of some of what it did, or later
than you should have been. And Automatic could still block an address that your own PC had connected to.
**All versions up to 2.3.0 also have a serious security fault, which this one closes:** a program that already runs in
your account could misuse FirewallMate to get administrator rights. Versions 2.0.0 and 2.0.1 from the one-file installer
have another one, which 2.1.0 closed.

Download `FirewallMate-Setup-2.3.2.exe` below and double-click it, also to update.
It is **not signed**, so Windows warns about an unknown publisher, and an antivirus may
hold it back for a closer look, because few people have downloaded it yet. Do not switch
off either of them; check the file instead:

```powershell
Get-FileHash FirewallMate-Setup-2.3.2.exe -Algorithm SHA256      # compare with the .sha256 file
gh attestation verify FirewallMate-Setup-2.3.2.exe --repo AkandaAshraf/FirewallMate `
  --signer-workflow AkandaAshraf/FirewallMate/.github/workflows/release.yml `
  --source-ref refs/tags/v2.3.2
```

`FirewallMate-2.3.2.zip` holds the source, for those who bring their own
Python 3.11 or newer, installed for all users. `FirewallMate-2.3.2-clamav.txt`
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

## FirewallMate itself

- **FirewallMate is started again if it is ended or stands still,** within five to twelve minutes, by a small scheduled
  task of its own. The page, the history and a notification then say from when to when nobody watched. If it cannot be
  started again, a notification says that.
- **If another program holds one of FirewallMate's own files, the watch goes on.** It waits for a few seconds, works
  with what it knows, and the page says which file it is. It also starts while a file is held.
- What FirewallMate has to say about itself is notified also when you switched the notifications off on its page: that
  it did not watch, that it cannot see, that another program answers in its place, or that its history, the trusted
  list or the settings for blocking cannot be read or written. If Windows shows none from FirewallMate, each of these
  comes once a day in a window with an OK.
- If the settings for blocking are lost, you are told, and Automatic is off until you choose it again.
- The shortcuts open a page only if it comes from the FirewallMate that runs with administrator rights. Another program
  of your account that knows the access key is named instead.
- **"Was that you?"** Before a change that makes FirewallMate watch less or lets something in, it asks you in a window of
  its own, which other programs cannot press unless they have administrator rights too. No answer changes nothing. What
  you change on the page is now in the history, and while that cannot be written no such change is made. SECURITY.md
  says what it asks before and where it does not help.
- Once a day an installed FirewallMate looks whether only administrators can change its files, and tells you if not.
- A server that answers very slowly no longer keeps the other threat lists waiting, and a list with an impossible date
  is refused like any other that is wrong.
- `setup.ps1`, `harden.ps1` and `restart.ps1` look at the settings of your account before they ask for administrator
  rights, and start nothing if one of them does not belong there. These three and `launch.ps1` take their commands and
  folders from Windows alone.
- The PowerShell that FirewallMate starts takes no setting from your account that could make it load other code.
- If a setting of your account can keep FirewallMate from starting again, you are told while it still runs.
- Each of the two dashboards has a browser profile of its own, and its page opens only where the browser has nothing
  stored from before this start.
- Setup takes a scheduled task for its own only if an administrator made it.
- If the AI is changed, and not on FirewallMate's page, you are told.
- You can block a machine that calls itself this PC's router, with a second click.
- The questions that the AI may be asked are shared out among networks: one an hour and 5 a day are kept for addresses
  from elsewhere.
- In a network without a router, a temporary block now stays as long as it was meant to.

## The pages say what is not known

- A card no longer says that nobody is connected, that nobody is trusted, or that there is no other VPN, when that could
  not be read. It says so instead, and from when the list is that it shows.
- When a firewall rule was switched, or an address blocked, and Windows answered too late, the page and the history say
  what came of it, or that it is not known.
- Two firewall rules with the same name can be told apart, and a warning about a rule stands next to that rule only.
- An AI cannot call a program safe whose file is not known.
- If lines for the history found no place while its file could not be written, the history says how many.
- "Safe" from the AI holds for the file that it judged and for what started it. If one of them is another one, the page
  says that the word is from before, and the AI is asked again.
- A program that uses the name of one of Windows' own in another place has a row of its own and is never called safe.

## Sign-ins, ZeroTier and VPNs

- **A sign-in with a key at Windows' SSH server is told,** with the account. A sign-in by Remote Desktop is also told
  when only the log of Remote Desktop has it.
- A new device on a ZeroTier network is named by itself, and one that was seen before is told when it comes to another
  of your networks. A trusted ZeroTier address is trusted on another network only if the same device has it there.
- Networks and devices of ZeroTier that came while FirewallMate was off are told at the next start.
- A running OpenVPN is found however many config files and settings there are, and what could not be read is named. An
  OpenVPN server that runs without a config file is told as a server.

## Installing and uninstalling

- An update that fails starts the version before again, and says so if it cannot. It no longer waits without end for a
  file that another program holds.
- An uninstall goes on when a file is in use, lifts the blocks first, and names what it could not delete and which
  firewall rules stay off.
- Without the tick for the AI helper, the helper is removed. An update that asks nothing keeps it as it is.

## Also new or corrected

- **A remote-control program that runs under the name of another one is told as the one that it is,** and Stop closes it
  and keeps it closed.
- A name that a caller or somebody else's network chose stands in quotation marks in a warning.
- A shell, such as PowerShell, that waits for calls at the port of a web server is told too.
- Some security programs pass the end of a large answer on late. The AI helper could then miss what the dashboard told
  it, and the question failed. The dashboard now lets the one that asked close the connection first.
- Trust in an account that you take away and give again begins anew.
- More passwords in command lines are replaced by `***`.
- **When a trusted account signs in from a new address, you are told each day until you say that it is yours.** An
  address that an earlier version already knew stays quiet: look once at that list, in the card Trusted. If there is
  one that you do not know, change the password of that account.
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
- **The detection patterns have 14 new entries,** 45 in all, those of 31 December 2026. They name programs and folders
  that government offices reported as seen in real attacks: two spywares that are sent over messengers, a folder that
  imitates the one of Windows, and tools of ransomware groups and other attackers. 15 older entries have a clearer text.
  A match says that a name fits, not that the program is a bad one. Versions 2.2.0 and 2.3.0 fetch the same list.

## Known limits

**No independent person has reviewed this version.** Another AI read parts of 2.2.0 and of this version and named most
of the first faults, also of those of FirewallMate itself. Then other AI sessions went through the whole program, file by
file, and looked for faults and for ways to attack it, and two audits by AI searched the whole code once more. What was
confirmed is repaired, apart from two suggestions about the installation and about 100 other points, most of them small,
that are left for a later version. Many of these faults are in 2.3.0 too. The repairs were written by AIs as well. Other
AI sessions read them again before the release; what they found is repaired too, or small and left for later. Scanners
for code, for the packages that come along and for secrets found nothing that called for a repair.

**There is a tag v2.3.1, but that version was never published.** Two checks on GitHub failed for it, one of them in both
tries. What was found points to the checks and not to the program: one could count a program of somebody else as started
by the installer, and the other needed a finer clock than Python 3.11 and 3.12 have on Windows. Both are repaired here.
Apart from the version number the program is the same as 2.3.1.

**Two checks were not done for 2.3.2:** a deep security scan of the code after the last repairs, and a list of tries by
hand on a Windows test machine, among them the uninstall.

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
