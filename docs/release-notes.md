## FirewallMate 2.1.0: lists of known bad addresses, and a repair everybody needs

**Not a finished product: use it at your own risk, and review the code first.**

**Please update.** Versions 2.0.0 and 2.0.1 from the one-file installer have a serious
security fault, see *Fixed*.

Download `FirewallMate-Setup-2.1.0.exe` below and double-click it, also to update.
It is **not signed**, so Windows warns about an unknown publisher, and an antivirus may
hold it back for a closer look, because few people have downloaded it yet. Do not switch
off either of them; check the file instead:

```powershell
Get-FileHash FirewallMate-Setup-2.1.0.exe -Algorithm SHA256      # compare with the .sha256 file
gh attestation verify FirewallMate-Setup-2.1.0.exe --repo AkandaAshraf/FirewallMate `
  --signer-workflow AkandaAshraf/FirewallMate/.github/workflows/release.yml `
  --source-ref refs/tags/v2.1.0
```

`FirewallMate-2.1.0.zip` holds the source, for those who bring their own
Python 3.11 or newer, installed for all users. `FirewallMate-2.1.0-clamav.txt`
says what a ClamAV scan of these files gave; one scan cannot prove that a file is safe.

## Fixed

- **A security fault in the one-file installer of 2.0.0 and 2.0.1.** A program running on
  your account, without administrator rights, could get its own code run as administrator
  through FirewallMate, without a prompt. It had to be on your PC already; nobody could use
  it from the network. An install from the zip did not have this fault. The update closes it.
- Each check now stands alone: if one fails, the others go on, and the page names it.
- **Several ways to stop the watch, to hide something from the checks, or to get around their
  limits, are closed.**
- **Automatic does not block, and does not go on after a restart, when its limits could not be saved.**
  The last questions of an hour and a day are kept for critical alerts.
- A temporary block is shown as *added* until the test on the page has shown that blocks hold on your PC.
- One card that cannot be drawn no longer takes the rest of the page with it. The page names it.
- The page shows only the newest answer, says so when connections or rules do not come, and a
  button that failed can be pressed again. A selected text stays selected.
- A screen reader hears what changed, not every check.
- **False alarms from this PC's own connections.** A connection this PC opened itself could be
  taken for one that came in, because some program listened on the same port number of another
  address. One result was "is trying one port after another" about a well-known DNS server.
- After this PC gets a new address, its own earlier sign-in attempts are no longer reported as
  another machine's.
- One moment in which a file is held by another program, or the clock is wrong, no longer
  throws away what was learned as normal or which addresses a trusted account uses.
- Programs whose names only resemble a VNC server no longer count as one.
- In the list of connections, a program that has just ended is named more reliably.
- The Firewall card shows and checks every rule that Windows lists. The full check calls a port
  blocked only if it knows the rules as they are now.
- A block in Windows Firewall holds the address and a fixed note, no longer the title of the
  finding: every account on the PC can read such a rule. Blocks made before keep theirs until
  you undo them.
- The finding about port forwarders says that its command removes all of them, also those you made.
- Signing in works at once after Windows sets the clock back.
- A finding you hid with **This was me** is still judged by the AI firewall, as the README says.
- Ollama is asked only if the program that answers belongs to your account. **If you run Ollama
  as a Windows service or under another account, it is refused now**, and the page says so.
- A shortcut started as administrator no longer opens a browser with those rights. It says so
  instead. (Where every program of your account has them anyway, it does open one.)
- Reading OpenVPN configs has a time limit. What was not read is said on the page.
- If you went back to ZeroTier Sentinel and now update again, the history and settings of the
  program you used last count. The others are kept, and the installer's last page says where.
- After an update from ZeroTier Sentinel, its old program folder could stay behind. Setup now waits up to
  ten seconds for programs that still use it, and names the file if it cannot be deleted.
- Uninstall removes the helper's empty working folders, and an update no longer gives
  FirewallMate to another account. **To move it to another account, uninstall it first.**

## It misses less

When in doubt, it now tells you. That brings a false alarm now and then; every one of
them says why it is there, and can be put to an AI if you use one.

- SSH, VNC, Telnet, Docker and most databases are known on another port too, by their program,
  and Remote Desktop by the port that is set in Windows.
- A port scan is noticed also when each visit is over before the next check, and also from the
  home network and the internet.
- Guessing of passwords that is spread over many addresses and a whole day is counted together.
- A sign-in for which Windows kept no address is a warning, whatever name the caller gave.
- A session without an account from ZeroTier, another VPN or the internet is a warning.
- Remote Desktop that comes through a tunnel on this PC is told in more cases: also when somebody
  goes back to a session that was still open, and when the password was wrong.
- Wrong passwords that an SSH or web server on this PC was given are told as that, and they count
  towards guessing from many addresses.
- An OpenVPN config that waits for others counts as a server also if it names an address, and each
  port it waits on is told. A running SoftEther VPN server has a row of its own.
- Another program at a port that Windows uses with its neighbours is no longer taken for Windows.
- A remote-control program is known by what its file says of itself, also under another name.
  After a long check, FirewallMate looks for new ones again within seconds.
- A program that the internet can reach is told of again after 90 days, also one that calls itself
  a web server, unless it belongs to Windows or was installed for all users.
- If there are more warnings of a kind than the page lists, it says how many.
- A fault in one part of the watch no longer stops the parts behind it, and the page says so. If the
  regular check itself stops, it begins again. Everything that watches also runs while the access key
  cannot be read.
- An alert is shown first and written to the history after that, so a disk that does not answer
  cannot hold it back. Among those equally bad, who got in comes first.
- A set of made-up attacks now runs with every change, with the number of false alarms beside it.

## A connection you do not know

- **Ask AI** stands beside every connection that looks unusual or suspicious, if you set up an AI.
  The answer can be wrong, and the page says so.
- The page and the AI now get facts about the program's file: where it is, who signed it,
  whether the signature is valid, and what the file calls itself. A valid signature says who
  made a program, not that it is safe. No row is hidden because of one.
- Many files of one maker cost one question a day, not one each, and four questions of the day
  are kept for what nobody has judged yet.
- What FirewallMate sends to an AI leaves out the name of your PC and of your Windows account,
  unless that is an everyday word or a well-known maker, such as admin, home or Dell. Claude
  Code, Antigravity and Codex run under your account and can find it out by themselves. A program name that reads like an
  instruction to it is not passed on, and one with invisible or mixed letters is never called safe.
- Codex and Antigravity start in a folder that is marked as a project of its own, so that they do not
  look for instructions in the folders above it.
- What an AI said before it had these facts is shown as an old answer until it is asked again.
- Another file in the place of a judged one is noticed within minutes. A program that keeps starting
  from new files is asked about all the same, and no VPN config can keep the questions from being sent.
- A warning is told also if the AI says that nothing has to be done.
- Old alarms about ports that came from the fault with this PC's own connections are marked as
  mistaken in the history.

## One window

- Each dashboard has one window. The shortcut brings it to the front, and an update closes the old ones.
- A window that is signed out, as after a restart, says so and says how to get back.

## Threat lists, if you want them

- The page asks once whether FirewallMate may download public lists of known bad addresses
  every day and compare them with what this PC talks to. **Off until you say yes.**
- A connection with a listed address is a warning or a note. **Nothing is blocked because of a
  list.** Lists have mistakes, so a hit is a reason to look, not proof.
- The comparison happens on your PC. The owners of the lists see its internet address, the time,
  and that FirewallMate is asking.
- If you use an AI, it is told that a program met a listed address, with the program's name, the
  port and the kind of list, never which address. A question whose answer can block somebody
  says nothing of the lists.
- With the same yes it asks GitHub, usually once a day, whether there is a newer FirewallMate, and
  tells you. GitHub sees the same as the owners of the lists. It never updates itself.
- If your PC's DNS server or router is on a list, you get a warning of its own, because somebody
  may have changed that setting.

## Another AI for when Ollama cannot answer

- If your own PC is too small or too busy for Ollama, you can choose Claude Code, Antigravity or
  Codex to answer instead. **None is chosen unless you do it**, because your data then goes to
  that company. The page says who answered.

## Quieter

- Rules that several apps made for themselves share one note.
- A browser asking Windows whether an account has a password is described calmly, without a count.
- A ZeroTier that is switched off is no longer shown as a fault.
- After a restart, the line that counts many notes is not written again if nothing changed.
- If the program itself has a fault, a small file on your PC keeps its kind and place, nothing else
  (`faults.log`). It is sent nowhere.
- A slow PC gets more time for a check. If it is short of memory, the page says that this is why.

## Known limits

No independent expert has tested this version. It was checked by its own tests, by scanners
and by AI reviewers. The last repairs had one such reading instead of two.

The installer is tried on Windows Server 2022 and 2025, also as an update of 1.5.0, 1.6.0, 2.0.0
and 2.0.1.
It has not been tried on Windows 10 or on a PC with an ARM processor.

**A list helps only a little.** Most bad addresses are on no list, and what goes through a proxy, or
a VPN that is only in the browser, shows only the address of that. A file-sharing program meets listed addresses all the
time. It can bring about five notifications on the first day after a start, and up to two a
day after that, for each direction.

**A block covers one address.** A device with both IPv4 and IPv6 can come in by the
other one, and an IPv6 address from the internet changes easily.

The other AIs, as a second choice for Ollama, were tried with stand-ins, not with every version of
their programs. That a remote-control program runs is noticed, not whether somebody is in. The PC
is watched only while you are signed in. See "Known limits" in the README, and SECURITY.md for
what the reviews could and could not verify.
