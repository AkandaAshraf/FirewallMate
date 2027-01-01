# The pattern database

FirewallMate knows some programs, ports and folders by name: tunnels, remote-control
programs, tools an intruder brings along. That knowledge is a file of data,
`patterns/patterns.json`, apart from the program. One copy comes with each version
(`ztmon/patterns.shipped`). A newer one can be fetched with **Update now** in the card
*Detection patterns*, or by the daily check, without installing anything.

The public halves of the two keys that count are in `ztmon/patterns.py` (`KEYS`). A copy of the
program where that list is empty tries no download, says so in the card, and uses the database
that came with it.

## What a database can and cannot do

- It is data. Every entry is compared with the lower-cased name, signer, product, folder or
  port by "is equal", "begins with" or "contains". Nothing in it is run, and it holds no
  pattern language.
- It can add a note or a warning. It cannot trust, hide, lower or switch off anything, it
  cannot block, and it is never the reason for a question to an AI that can block. What the
  program knows itself wins.
- An entry's text holds no link and no telephone number, does not tell anybody to switch a
  protection off, and its name cannot pass for Windows or FirewallMate. Beyond that the
  meaning of the words cannot be checked by a program: the owner of the keys reads them.
- At most 400 entries and 256 KiB, and at most 20 findings at a time, 3 for one entry.
- **No limit makes a later, different warning silent.** One entry notifies once a day. Three
  warnings a day get a notification each; what is more is told together in one, at most
  once an hour, and what waited is told also after a restart. The program's own findings get
  their notifications first, and their places on a full page and in a question to an AI.
  The history takes 20 warnings and 20 notes of the patterns a day, 3 of one entry, and
  names the rest in one line now and then.
- What it finds starts no review by an AI.
- Its words reach the page and the history cleaned, cut, and marked as words from the
  database. An AI gets none of them: only the entry's id, what kind of thing it is about, and
  whether it is a note or a warning. What that means is said by FirewallMate itself.
- The card says what the last update changed: which entries are new, changed or taken out.

## The file that is published

`patterns/patterns.signed`: a first line `firewallmate-patterns signed 1`, a line
`key <id> <signature>`, an empty line, then the bytes of the database. The signature is
Ed25519 (RFC 8032) over a fixed line and exactly those bytes. The fixed line says what the
signature is for and in which form (`firewallmate-patterns signature 1`), so nothing else that
a key ever signed passes as a database. After a key was replaced, one line stands before it,
`switch <epoch> <new key> <signature>`: see [below](#if-the-key-is-stolen-or-lost).
`.gitattributes` keeps git from changing its line ends.

Inside the signed bytes: the name `firewallmate-patterns`, the number of the form, `epoch`,
`version`, `made`, `expires`, `needs` (the oldest FirewallMate that may read it) and the
entries.

## What is checked, and in which order

The download is done by `fetch_lists.py`, without administrator rights, from one address
(`URL` in `ztmon/patterns.py`) over https, with no redirect followed, at most 256 KiB and
two minutes for the whole of it. It hands the text to the dashboard, which takes it as
hostile and checks:

1. the size, and that it is plain text;
2. the signature over the exact bytes, before anything in them is read;
3. the form: every field known, none missing, none too many, the count right, no text
   that is empty or too wide, no port or program that every PC has;
4. the dates, and that `epoch` and `version` are higher than everything this PC
   has had, also after a restart and if the kept file was deleted or damaged.

`needs` and the number of the form are looked at right after the signature. A file that is made for a
newer FirewallMate is not judged by the form of this one: the card says that the program has to be
updated.

All of that happens on a copy. Only a file that passed is put in place, and the one before
stays if anything fails. The page then says why, in plain words. If the newest file that this PC
has had cannot be used after a start, an older one is, and a check fetches it again. Where that does
not help, a warning and one notification say so.

## Why there is no waiting day

Some programs take new data only after it has been public for a day, so that a bad file
can be noticed first. Here a new warning helps most on its first day, and a database can
only add notes and warnings, so it is taken at once. **A bad database is withdrawn by
publishing the content from before under a higher version number.** A lower number is
never accepted, so do not try to put the old file back.

## Out of date

`sign_patterns.py` sets an end date 30 days ahead. After it, the entries stay in use, and the card and
one notification say that the database is old, with what the last check found: that it
failed, that there was no newer one, that the daily check is off, that the newer one
needs a newer FirewallMate, or that none can be made because what this PC has had cannot be read. The reason: whoever controls the network or
the place of download cannot forge a file, but can hold a new one back, and this is how that
becomes visible. A real newer file that is already past its date is taken and shown as old.
So a fresh date is needed about every four weeks, also when nothing changed: that is `refresh`.

## The keys

Whoever has the key can put warnings on every PC that runs FirewallMate. So it is **never in
the repository, never in a GitHub secret, never in a cloud folder**, and nothing is signed on
GitHub. A stolen GitHub account must not be enough to publish a database.

```
python tools/sign_patterns.py setup C:\keys\patterns.key C:\keys\patterns-copy.key
```

This is one sitting of a few minutes, for the person who owns the project. It makes:

- **The working key,** which signs databases and nothing else. Windows locks its file to your
  account on this PC, so there is nothing to type when you sign, and the file is of no use
  anywhere else.
- **A copy of it,** for the day this PC is gone. It is locked with a passphrase that the tool
  makes and shows once, in a window of its own. Put the passphrase in your password manager and
  type it back. The copy may lie on another machine or a stick, because without the passphrase
  it is of no use. The passphrase may not lie beside it.
- **The reserve key,** 24 letters and digits. It is no file: write it on paper and type it back.
  It signs no database. All it can say is "from now on, that other key signs".

The tool prints the two public halves. Put them into `KEYS` in `ztmon/patterns.py`, the working
key first, and release that version of the program. The tool signs only with a key that a
program with these `KEYS` listens to.

Another copy, or the key for a new PC:

```
python tools/sign_patterns.py copy C:\keys\patterns.key C:\keys\another-copy.key
python tools/sign_patterns.py restore C:\keys\patterns-copy.key C:\keys\restored.key
```

Beside the key file the tool keeps a note of what it signed last and a log with a line for
each run.

## A new database

**The tool, the tests it runs and the checks it makes are code of this repository.** Whoever
can change the repository can change them. So sign only from a checkout whose changes since
the last signing you know, all of them and not only `patterns/patterns.json`: `git log -p`
from the commit of the last signing to now. If something is there that nobody can explain, do
not sign.

1. Edit `patterns/patterns.json`, or let the [daily round](#the-daily-round) do it. Every entry needs a reason that a stranger can follow. It
   holds nothing private: no address, name or path of a real PC. For now no entry of the kind `address` goes out:
   the versions in use do not count enough of them for one program.
2. `python tools/sign_patterns.py check`
3. `python tools/sign_patterns.py sign C:\keys\patterns.key`. It sets the dates, checks the file
   as the program will, runs `tests/test_patterns_database.py` on it (among them the clean PC
   of the tests, where it may raise no alarm), and then shows in a window, in plain words, each
   entry that is new, changed or taken out. **Only a click on "Sign this" signs it**, and that
   button works after the end of the list was in view.
4. Commit `patterns/patterns.json`, `patterns/patterns.signed` and `ztmon/patterns.shipped`,
   look through the commit for private data (`tools/check_private.py`), and push. The tool goes
   nowhere itself.

**The numbers are counted by the tool, not by you and not by the repository.** The version is
one more than the last one that your key signed. What `patterns.json` says about epoch and
version counts for nothing. If the signed file in the repository is not what your key signed
last, the window says so and shows every entry as new. If the copy that goes out with the
program names a number far above, the tool refuses: a version that is too high cannot be taken
back, only answered with the reserve key.

## The daily round

New patterns can go out every day, and only on days that have some. A day without a good one gets
no update. The work before the signature is in `tools/pattern_round.py`:

```
python tools/pattern_round.py collect
python tools/pattern_round.py looked KEY... --why "left out: one source only"
python tools/pattern_round.py ready batch.json
```

1. **`collect`** reads public sources over https and lists what they name and nobody looked at
   yet. Which sources, and under which licence, is in [pattern-sources.md](pattern-sources.md).
   Nothing goes from there into the database by itself: a name in a catalogue is a hint and no
   proof. `looked` notes what was used or left out, so it does not come up again until its
   source changes it.
2. **Somebody writes a batch** for the good ones: each entry in words of our own, a reason that a
   stranger can follow, and at least two sources on different sites with the day they were read.
   The form is at the top of the tool.
3. **`ready`** checks each entry and leaves out every one with a doubt, and says which: a name that
   could be anybody's, a program that many people have (`tests/common_programs.txt`) or that is
   on this PC, something FirewallMate knows already, too few sources, a warning without a report
   that says who misuses the thing. The rest goes through the tests of the database with their clean PC.
   Then `patterns/patterns.json` is as it would be signed, and the message for the commit is
   written. Nothing is signed.
4. **`sign_patterns.py sign`**, as above: a person reads the changes and clicks, or does not.
5. **The commit** has the three files of the database and nothing else, with the message that
   `ready` wrote. That message is the record of where each entry comes from. There is no field for
   it in the database, because older versions of FirewallMate refuse a file with a field they do not know.

**Pushing to `main` is publishing.** Every PC with the daily check on fetches the file from there
within a day, whether GitHub's tests have ended or not. So push to another branch first, and to `main`
when that is green.

### The short way on GitHub

All the tests take more than half an hour. A push that changes the three files of the database, or
the signed file alone, and nothing else, gets a short check instead (`tools/patterns_only.py`): the
signature, the form, the number, the dates, the same content in all three files, the record in the
message, the tests of the database, and the search for private data. **One other file in any of
the commits, and everything is tested.** The same goes for a pull request, a release, a new branch,
a merge, a replaced commit, and a push onto a commit whose own tests did not pass. The
question is answered by the tool as it was before the push. On both ways ClamAV scans the files of the list
(job `patterns-scan`), and what it finds or cannot read to the end stops them. `tools/local_ci.py` has no short way: on
your own PC every commit gets every test.

### Taking patterns back

If a pattern turns out to be wrong or too loud:

```
python tools/pattern_round.py withdraw 3 --why "the new entry names an honest program"
```

This finds version 3 in the history by its signature and writes its patterns to
`patterns/patterns.json` once more. Sign that like a new database. It gets the next number, because a PC
never goes back to a lower one. PCs take it with their next daily check. To take out a single
entry, name it under `out` in a batch.

### How much fits

400 entries and 256 KiB. An entry takes about 400 bytes, so the number of entries is the limit. A
file with more than 400 is refused whole by the versions of FirewallMate that are out, so the limit can
only be raised by a new version, and `needs` then has to name it. One entry holds up to eight names,
so related tools can also share one. Each entry notifies once a day for itself, and more than three
warnings a day are told together.

## A fresh date for the same patterns

```
python tools/sign_patterns.py refresh C:\keys\patterns.key
```

This asks nobody, so the tool decides by itself whether it may. It takes the file that was
signed last, and signs it again with the next number and a new date only if:

- it is, byte for byte, the file that this key signed last (the note beside the key holds its
  hash, out of reach of whoever can only change the repository), and its patterns are those
  that were signed after a click;
- `patterns.json` and `patterns.shipped` hold the same patterns, so nothing that waits to be
  looked at is passed over;
- the last date is 21 to 60 days old, and the tests of the database pass.

Otherwise it refuses and says why. It writes `patterns/patterns.signed` and nothing else in the
repository, so a commit of a refresh has that one file. Do it about every four weeks.

## If the key is stolen or lost

1. Make a new key with the paper. It asks for the 24 letters of the reserve key, and then goes
   on like `setup`, with a new passphrase and a new reserve key for a new paper:

   ```
   python tools/sign_patterns.py replace C:\keys\patterns2.key C:\keys\patterns2-copy.key
   ```

   If the PC itself was broken into, do this on another one.

2. Sign with it, and read every entry in the window: the thief may have changed more than a
   key. Commit and push.

   ```
   python tools/sign_patterns.py sign C:\keys\patterns2.key
   ```

   The file now carries the line of the reserve key that puts the new key in. Every PC that
   fetches it refuses from then on everything the old key signed, whatever its number, and
   says that the key was replaced. No new version of the program is needed for that. Versions
   begin again at 1 in the new epoch.

3. For the next version of the program, put the two new public halves into `KEYS` in place of
   the old ones, and set `KEYS_EPOCH` to the number that `replace` printed. Go on signing as
   always. The line stays in the file, for PCs that still run an older version.

**Until a PC has fetched the file with that line, or a program with the new keys, it still takes
what the stolen key signs.** Nobody can tell it sooner, so publish quickly. A PC that got a
thief's file shows its warnings until it fetches yours. It cannot be made to trust or to block
anything by it.

If the paper is stolen or lost as well, only a new version of the program helps: new keys from
`setup`, a `KEYS_EPOCH` one higher, the old `patterns.signed` moved away, and a request to
everybody to update.

If only the paper is gone, make a new one before it is needed. The tool prints its public half,
which takes the second place in `KEYS` in the next version of the program:

```
python tools/sign_patterns.py paper
```

## Limits

- **A click is a bump in the road, not a wall.** Any program that runs under your Windows account
  can use the key without asking, or click in the window. The signature says that a file came
  from your account, not that a person read it. For more than that the key would have to be on a
  device that asks for a finger.
- The signature code is this project's own, in plain Python. It is tested against the vectors of
  RFC 8032, against forged signatures and keys, and against OpenSSL in both directions. It was not
  reviewed by anybody outside.
- A program running under your own Windows account can hand the dashboard a file, like the
  downloader. It needs a signed one, so it can only hand over what was really published.
- Whoever controls the network can hold a new database back. You see that when the card
  says the database is old.
- The tool checks the form of the words in a database, not their meaning. A sentence that
  is false or that gives bad advice is signed like any other: read every entry before you
  click.
- If you copy the passphrase instead of typing it, the clipboard history of Windows keeps it
  until the next restart, if you switched that on. The tool empties only the clipboard itself.
