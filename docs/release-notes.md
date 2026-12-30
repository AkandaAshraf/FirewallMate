## FirewallMate 2.3.0: safer updates, and blocks that claim no more than they do

**Not a finished product: use it at your own risk, and review the code first.**

**Please update.** In 2.2.0 the AI firewall, set to Automatic, could block an address that your own PC had connected
to, and a firewall rule of yours with the same name as a block of FirewallMate could be replaced or removed.
Versions 2.0.0 and 2.0.1 from the one-file installer also have a serious security fault, which 2.1.0 closed.

Download `FirewallMate-Setup-2.3.0.exe` below and double-click it, also to update.
It is **not signed**, so Windows warns about an unknown publisher, and an antivirus may
hold it back for a closer look, because few people have downloaded it yet. Do not switch
off either of them; check the file instead:

```powershell
Get-FileHash FirewallMate-Setup-2.3.0.exe -Algorithm SHA256      # compare with the .sha256 file
gh attestation verify FirewallMate-Setup-2.3.0.exe --repo AkandaAshraf/FirewallMate `
  --signer-workflow AkandaAshraf/FirewallMate/.github/workflows/release.yml `
  --source-ref refs/tags/v2.3.0
```

`FirewallMate-2.3.0.zip` holds the source, for those who bring their own
Python 3.11 or newer, installed for all users. `FirewallMate-2.3.0-clamav.txt`
says what a ClamAV scan of these files gave; one scan cannot prove that a file is safe.

## Updates

- **The new version is copied beside the one that is there** and takes its place only when all of it is on the disk.
  In earlier installers the old files went first, so a power cut or a full disk could leave nothing that starts, and
  nobody was told.
- **If an update fails, FirewallMate is started again at once,** and so is the AI helper. The list of installed
  apps in Windows then names the version that is really there.
- **If ordinary programs can change a file in the program's folder, the installer refuses,** because such a file could
  give them administrator rights. It names the file, switches FirewallMate off, and says that nothing watches this
  PC until you have deleted that file and run the installer again.
- The setup from the zip does the same with its copying. It also no longer gives a new file the permissions that
  somebody once gave the old one.

## Blocks

- **On Automatic, the AI firewall asks you first when this PC may have opened the connection itself.** Some
  connections look the same from both sides. If Windows saw the visitor come in, or a remote shell holds the
  connection, there is no such doubt, and it is blocked as before.
- **FirewallMate knows its own rules by a mark now, not by their name.** A rule of yours with the same name is neither
  replaced nor removed, and the page says that it stays. Blocks you made with an earlier version still count.
- **After a block the page says that a rule was added,** and no longer that nothing comes in any more: another rule, or
  another address of the same device, may still let somebody in.
- The list of blocks shows whether a rule still blocks. One that somebody changed since may not.

## Also new or corrected

- `harden.ps1` says what it closes and what stays open. It warns when a network profile lets in everything that no
  rule blocks, or when the firewall is off there.
- Alerts that were carried over from a folder that other programs could write to are marked as unverified, on the
  page and for the AI, and no longer keep a new notice quiet.
- The card *Detection patterns* says what the last update changed. An AI is told the short name of a pattern, and no
  longer its description.
- The patterns that come with this version are those of 30 December 2026, with 31 entries. ClamAV scans every new
  list on GitHub before it goes out.
- If another program held the kept patterns or threat lists while FirewallMate started, *Update now* could say
  "Updated" and the old ones came back soon after. Now it waits until those files can be read, and says so.
- Each page shows its version beside the name, and a small part *About* says what is new. It needs no internet.
- A window left open during an update no longer goes on saying that a newer version is out.

## Known limits

**No independent person has reviewed this version.** Most of the faults above were named by other AIs that read
2.2.0, and each was checked in the code before it was repaired. The repairs were written by an AI. Another AI
session then read the parts for the installer, the blocks and the visitors, and what it found was repaired too.
It has read those last repairs and the tools for new patterns as well. The page, the part About and the tests had no
second reader.

The installer is tried on Windows Server 2022 and 2025, also as an update of 1.5.0, 1.6.0, 2.0.0,
2.0.1, 2.1.0, 2.1.1 and 2.2.0. It has not been tried on Windows 10 or on a PC with an ARM processor. What
FirewallMate says about ZeroTier was tested with made-up answers, never on a real ZeroTier network.

If the power goes in the moment in which the new files take the place of the old ones, a part can still be missing.
Running the installer again repairs that.

**A list helps only a little.** Most bad addresses are on no list. A block covers one address: a
device with both IPv4 and IPv6 can come in by the other one. That a remote-control program runs is
noticed, not whether somebody is in. The PC is watched only while you are signed in. See "Known
limits" in the README, and SECURITY.md for what the reviews could and could not verify.

What came with 2.2.0, ZeroTier changes and patterns that are renewed each day, is in
[its own notes](https://github.com/AkandaAshraf/FirewallMate/releases/tag/v2.2.0).
