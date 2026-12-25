## FirewallMate 2.1.1: repairs, and three things it now tells you

**Not a finished product: use it at your own risk, and review the code first.**

**Please update.** Several faults in 2.1.0 could keep a warning from you. Versions 2.0.0 and
2.0.1 from the one-file installer also have a serious security fault, which 2.1.0 closed.

Download `FirewallMate-Setup-2.1.1.exe` below and double-click it, also to update.
It is **not signed**, so Windows warns about an unknown publisher, and an antivirus may
hold it back for a closer look, because few people have downloaded it yet. Do not switch
off either of them; check the file instead:

```powershell
Get-FileHash FirewallMate-Setup-2.1.1.exe -Algorithm SHA256      # compare with the .sha256 file
gh attestation verify FirewallMate-Setup-2.1.1.exe --repo AkandaAshraf/FirewallMate `
  --signer-workflow AkandaAshraf/FirewallMate/.github/workflows/release.yml `
  --source-ref refs/tags/v2.1.1
```

`FirewallMate-2.1.1.zip` holds the source, for those who bring their own
Python 3.11 or newer, installed for all users. `FirewallMate-2.1.1-clamav.txt`
says what a ClamAV scan of these files gave; one scan cannot prove that a file is safe.

## Fixed

- **An automatic block that could not be made was closed without a word.** You are told now. If
  Windows refused the block, it stays on the page as a suggestion you can approve.
- **One program file that takes long to open held up the watch for remote-control programs.** The
  others are looked at meanwhile now, and the page names the file.
- If the regular check did not begin again after a pass, nobody was told. You hear of it now after
  about six minutes, as you did before of a pass that does not end.
- Many critical alerts at once could use up all notifications. One is always left for the warnings now.
- If the file with your response settings is damaged or gone, a notification says so once, and the
  page says it until you choose a mode again.
- A program file that somebody wrote into is read again at the next look, also if its size and all
  its times are the old ones. It counts from when Windows has written the change to the disk. In our
  tests that was at the latest when Windows loaded the file to start it.

## It misses less

When in doubt, it tells you. That brings a false alarm now and then; every one of them says why
it is there, and can be put to an AI if you use one.

- **New: firewall rules that let more in than before** are told for a day, as a warning if they open
  much. Rules that open much and were there already are named once, together.
- **New: a program that uses the network under the name of one of Windows' own**, such as svchost, or
  under one that is easily misread as that, is a warning, unless it is the real one.
- **New: a trusted account that signs in without an address**, over SSH for example, is told once a
  day, and at once if the caller gives the name of another PC. Nobody can tell from which machine it came.
- Failed sign-ins for which Windows kept no address are a warning from the first and critical from
  five, whatever name the caller gave. If a program on your PC can look the same, the message says so.
- A program that starts to listen is known by its name together with its folder, so another file
  with a known name counts as new.
- If the other side of a connection uses a server's port, the message says that the program here may
  have called itself. It stays as serious as before.

## If you use an AI

- A signature counts only if the program really runs from the file that is there. Where that cannot
  be told, because the program has ended or its file was moved, the page says that the maker is not
  known, and the program is never called simply safe.
- Of the 12 questions a day about connections, the last two are kept for what is serious, and the
  very last for a program nobody asked about that day. When some have to wait, the page says why and
  how long.
- The number of questions is kept in two places, so a full disk, a damaged file or a restart does not
  begin the limit again.
- Ollama gets room for long questions, which its usual setting could have cut without saying so. An
  answer that is too long to show says that it was cut.
- More names of variables that hold a password are not passed on to Claude Code, Antigravity and
  Codex, and neither is an address with a password in it, other than that of a proxy.
- A folder or program whose name reads like instructions to an AI counts as unusual, and the name is
  not passed on. The names of folders under Program Files are passed on only where only an
  administrator can have chosen them.

## Known limits

**No independent person has reviewed this version.** It was checked by its own tests and by scanners. The
changes since 2.1.0 were written by an AI and read again by the same one, not by a second reader.

The installer is tried on Windows Server 2022 and 2025, also as an update of 1.5.0, 1.6.0, 2.0.0,
2.0.1 and 2.1.0. It has not been tried on Windows 10 or on a PC with an ARM processor.

The room for long questions was not tried with a real Ollama, only with a stand-in.

**A list helps only a little.** Most bad addresses are on no list. A block covers one address: a
device with both IPv4 and IPv6 can come in by the other one. That a remote-control program runs is
noticed, not whether somebody is in. The PC is watched only while you are signed in. See "Known
limits" in the README, and SECURITY.md for what the reviews could and could not verify.

What came with 2.1.0, such as the lists of known bad addresses, is in
[its own notes](https://github.com/AkandaAshraf/FirewallMate/releases/tag/v2.1.0).
