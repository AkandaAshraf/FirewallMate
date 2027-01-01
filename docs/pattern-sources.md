# Where the detection patterns come from

`tools/pattern_round.py` takes facts from public sources: that a tool exists, how its program file is
called, and who was seen misusing it. The words in the database are our own. No text, rule or
list is copied from a source.

Each entry since version 3 has at least two sources on different sites, and at least one from the list
below. They are in the message of the commit that brought it, with the day they were read: `git log
patterns/patterns.signed`. **The 25 entries of versions 1 and 2 had no such record.** They were
written from general knowledge of these tools and tested like all others. Three of them have one since
version 3 and 15 more since version 4, with their new texts. The other seven, four about ports and three
about folders, still have none.

## Used

| Source | What for | Licence, as read on 29 December 2026 |
|---|---|---|
| [CISA advisories](https://www.cisa.gov/news-events/cybersecurity-advisories) and those of the [FBI IC3](https://www.ic3.gov/CSA) | which tools were found in real break-ins | work of the US government, marked TLP:CLEAR |
| [NCSC](https://www.ncsc.gov.uk) (United Kingdom) | the same | [Open Government Licence 3.0](https://www.nationalarchives.gov.uk/doc/open-government-licence/version/3/), which asks to name the source |
| [MITRE ATT&CK](https://attack.mitre.org) | which tools attackers use, and for what | free to use with its copyright line, see below |
| [LOLRMM](https://lolrmm.io) | which remote-management programs exist, and their file names | Apache-2.0 |
| [winget packages](https://github.com/microsoft/winget-pkgs) | that a program is ordinary software with a maker | MIT |
| The maker's own page | how the program file is really called | a fact that is looked up, nothing is copied |

© 2026 The MITRE Corporation. This work is reproduced and distributed with the permission of The
MITRE Corporation.

## Not used

- **Sigma's rules** (Detection Rule License 1.1): every message of a rule has to name its author.
- **LOLBAS** (GPL-3.0): it does not go together with the licence of this project.
- **Anything without a licence**, and lists that cost money or want an account.
- **Names from a catalogue without a second source.** Catalogues also name programs that every PC has.

## What an entry looks for

- **A general word is not enough as the name of a file.** Any program can be called `agent.exe` or
  `netscan.exe`, and FirewallMate would then name the wrong one. Such an entry matches what the file says
  about its product, or who signed it. The tool leaves out names made of general words, also when they are
  written together.
- **The product or signer is read from a real file of the maker**, not from a website that lists files.
- **Before a name goes in, the web is searched for other programs of the same name**, because the tool does not
  know every word. If there is one, the entry waits until its product or signer is known.
- **In doubt an entry waits.** It comes with a later list, or not at all.
- **A text never takes a program for certain when only a name was matched.** It says "A program with the name of
  X runs", and not "X runs". The tool refuses an entry whose text does not leave that open.

The 25 entries of versions 1 and 2 were not chosen by these rules. `client32` and `nc` are general or short, and
a tool for Solidity developers is called `chisel` too. They stay, because taking them out would miss real tools.
Since version 3 their texts say that another program can have the name, and how to tell.

## Before it goes out

- The tool checks the form, the names and the sources, and tries the list on the recorded clean PC of the tests.
- A person reads what changed and clicks, or does not. Only that signs a list.
- ClamAV scans the files of the list on GitHub, because they name tools that antivirus programs look for. If it finds
  something, or does not read them to the end, the list does not go out. One scan that finds nothing does not prove
  that every other program will say the same.

## A warning or a note

An entry is a **warning** only if one of its sources reports who misuses the thing. Without that it is
a **note**, or it is left out. A name proves nothing by itself: most of these tools are honest ones
that intruders like too, and somebody can rename a file. The text of each entry says so in a few
words, and says what to do.
