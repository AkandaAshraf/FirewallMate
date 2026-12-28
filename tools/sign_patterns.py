"""Make the keys for the pattern database, and sign a new database. For the owner of the project only.

    python tools/sign_patterns.py setup C:\\keys\\patterns.key E:\\patterns-copy.key
    python tools/sign_patterns.py check
    python tools/sign_patterns.py sign C:\\keys\\patterns.key
    python tools/sign_patterns.py refresh C:\\keys\\patterns.key
    python tools/sign_patterns.py copy C:\\keys\\patterns.key E:\\patterns-copy.key
    python tools/sign_patterns.py restore E:\\patterns-copy.key C:\\keys\\patterns.key
    python tools/sign_patterns.py replace C:\\keys\\patterns2.key E:\\patterns2-copy.key
    python tools/sign_patterns.py paper

`sign` reads patterns/patterns.json, sets its dates (made today, good for 30
days unless --days says otherwise), checks it as the program will check it,
runs the tests of the database on it (tests/test_patterns_database.py: among
them the clean PC of the tests, on which it may raise no alarm), and shows in a
window what changed since the last signed file. Only a click there signs it.
Then it writes patterns/patterns.signed, and puts the same database in
ztmon/patterns.shipped, which goes out with the next version of the program.

`refresh` gives the last signed database a fresh date and asks nobody. It does
that only if not one byte of the patterns differs from what was signed after a
click, and it writes patterns/patterns.signed and nothing else in this folder.

Publishing is a commit and a push of yours; this tool goes nowhere.

THE KEY IS THE WHOLE PROTECTION. Whoever has it can sign a database that every
PC with FirewallMate takes. So:
- A key file is made only outside this folder, and this tool refuses any other
  place. Never in the repository, never in a GitHub secret, never in a cloud
  folder. A stolen GitHub account must not be enough.
- Windows locks the key file to your account on this PC: the file is of no use
  anywhere else. The copy, for the day this PC is gone, is locked with a
  passphrase that is made here and shown to you once. The copy may lie on
  another machine or a stick; the passphrase may not lie beside it.
- The reserve key is no file at all. It is 24 letters on paper, and all it can
  sign is "from now on that other key signs": see `replace` and docs/patterns.md.
- This tool never prints a secret. It shows them in windows of its own.
- What the windows cannot do: a program that runs under your account can click
  in them, or use the key without this tool.

THIS TOOL, AND THE TESTS IT RUNS, ARE CODE OF THE REPOSITORY. Sign only from a
checkout whose changes since the last signing you have read. The version is
counted here, on from the last file that your key signed.

Beside the key file lie two more: what was signed last (its content as a hash,
and its number), and a log with one line for each run.

Signing is Ed25519 after RFC 8032 with the arithmetic of ztmon/ed25519.py. That
is slow and takes no care to hide how long a step takes, which matters only if
somebody can measure this PC while you sign: sign on a PC you trust.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import secrets
import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any, NamedTuple

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]

import owner_window  # noqa: E402

from ztmon import claude_api, ed25519, patterns, plain  # noqa: E402


class Files(NamedTuple):
    """The files of the repository that belong to the database."""
    source: Path                # what a person edits
    signed: Path                # what PCs fetch
    shipped: Path               # what goes out with the program


FILES = Files(ROOT / "patterns" / "patterns.json", ROOT / "patterns" / "patterns.signed",
              ROOT / "ztmon" / "patterns.shipped")
KEY_FILE = "firewallmate-patterns-key"
DAYS = 30
DAY = 86400.0
# What a new signature changes although the patterns stay the same.
MOVING = ("epoch", "version", "made", "expires")
NOT_YET = 21                    # days: a refresh before that would only use up numbers
TOO_LATE = 60                   # days: after that a person looks whether the clock of this PC is right
LEAP = 100                      # a number that only the repository names is at most so far above what was signed


class Refused(Exception):
    """Something is not as it must be; the message says what."""


# ------------------------------------------------------------------ signing
def _secret_number(seed: bytes) -> tuple[int, bytes]:
    """RFC 8032, 5.1.5: the number and the prefix that a 32-byte seed stands for."""
    digest = hashlib.sha512(seed).digest()
    number = int.from_bytes(digest[:32], "little")
    number &= (1 << 254) - 8
    number |= 1 << 254
    return number, digest[32:]


def public_of(seed: bytes) -> bytes:
    return ed25519.written(ed25519.times(_secret_number(seed)[0], ed25519.BASE))


def sign(seed: bytes, message: bytes) -> bytes:
    """RFC 8032, 5.1.6. What comes out is checked with the program's own check before it is used."""
    number, prefix = _secret_number(seed)
    public = ed25519.written(ed25519.times(number, ed25519.BASE))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % ed25519.ORDER
    first = ed25519.written(ed25519.times(r, ed25519.BASE))
    k = int.from_bytes(hashlib.sha512(first + public + message).digest(), "little") % ed25519.ORDER
    signature = first + ((r + k * number) % ed25519.ORDER).to_bytes(32, "little")
    if not ed25519.verify(public, message, signature):
        raise Refused("the signature that was made does not check: nothing was written")
    return signature


def signed_file(seed: bytes, switch: str, payload: bytes) -> bytes:
    """The file that PCs fetch. The working key signs this and nothing else: a fixed line that says what the
    signature is for and in which form, and then the database."""
    public = public_of(seed)
    lines = (f"{switch}\n" if switch else "") + (
        f"key {patterns.key_id(public)} {sign(seed, patterns.SIGNED_AS + payload).hex()}\n")
    return patterns.FIRST_LINE + lines.encode("ascii") + b"\n" + payload


def switch_line(reserve: bytes, epoch: int, public: bytes) -> str:
    """The one thing that the reserve key signs: from this epoch on, this key signs the databases."""
    return f"switch {epoch} {public.hex()} {sign(reserve, patterns.switch_message(epoch, public)).hex()}"


# ------------------------------------------------------------------ key files
# Folders that are copied to somebody else's computers by themselves.
CLOUD = ("onedrive", "dropbox", "google drive", "googledrive", "my drive", "icloud drive", "iclouddrive",
         "icloud", "box", "box sync", "mega", "megasync", "nextcloud", "owncloud", "pcloud", "pclouddrive",
         "creative cloud files", "syncthing")
# Letters and digits of a passphrase: none that is taken for another when it is read from paper.
LETTERS = "0123456789abcdefghjkmnpqrstvwxyz"
GROUPS, IN_GROUP = 6, 4                 # 24 of them, 5 bits each: nobody tries 2**120
RESERVE_AS = b"firewallmate-patterns reserve 1"


class Key(NamedTuple):
    seed: bytes
    public: bytes
    switch: str                 # the line with which the reserve key put this key in, or ''


def outside(path: Path) -> Path:
    """The path, if a key may be there: not in this folder, in no checkout of git and in no folder that a
    cloud service copies. A key in a repository is one commit away from everybody."""
    path = Path(os.path.abspath(path))
    for place in (path, path.resolve()):
        for folder in (ROOT, ROOT.resolve()):
            if place == folder or folder in place.parents:
                raise Refused(f"{path} is inside the project folder. A key is never kept there: name another place.")
        for above in place.parents:
            if (above / ".git").exists():
                raise Refused(f"{path} is inside a git checkout ({above}). A key is never kept where a commit "
                              "can take it along: name another place.")
            name = above.name.casefold()
            if name in CLOUD or name.startswith(("onedrive -", "onedrive-", "dropbox (", "googledrive-")):
                raise Refused(f"{path} is inside a folder that a cloud service copies ({above.name}). A key is "
                              "never kept there: name another place.")
    return path


def _free(path: Path) -> Path:
    """The path, if a key file may be made there."""
    path = outside(path)
    if path.exists():
        raise Refused(f"{path} is there already. A key is never written over.")
    if not path.parent.is_dir():
        raise Refused(f"the folder {path.parent} is not there")
    return path


def new_letters() -> str:
    """Made here and not thought up by a person: a copy may lie where others can take it and guess."""
    return "-".join("".join(secrets.choice(LETTERS) for _ in range(IN_GROUP)) for _ in range(GROUPS))


def _as_made(typed: str) -> str:
    """What was typed, without what people change when they copy from paper."""
    return "".join(typed.casefold().replace("-", " ").split()).translate(str.maketrans("oil", "011"))


def _stretched(letters: str, salt: bytes) -> bytes:
    """32 bytes out of the letters, at 128 MB and a third of a second for each guess."""
    return hashlib.scrypt(_as_made(letters).encode("utf-8"), salt=salt, n=2**17, r=8, p=1, maxmem=2**28, dklen=32)


def reserve_seed(letters: str) -> bytes:
    """The reserve key is these letters and nothing more, so paper is enough to keep it."""
    return _stretched(letters, RESERVE_AS)


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b, strict=True))


class _Locked(NamedTuple):
    """A key file as it lies on the disk."""
    by: str                     # "windows" or "passphrase"
    public: bytes
    switch: str
    locked: bytes
    salt: bytes


def _locked(path: Path) -> _Locked:
    path = outside(path)
    try:
        data = plain.loads(path.read_text(encoding="ascii"))
        found = _Locked(data["lock"], bytes.fromhex(data["public"]), data["switch"], bytes.fromhex(data["locked"]),
                        bytes.fromhex(data.get("salt", "")))
        if (data["what"] != KEY_FILE or found.by not in ("windows", "passphrase") or len(found.public) != 32
                or (found.switch and not patterns._SWITCH.fullmatch(found.switch.encode("ascii")))
                or (found.by == "passphrase" and (len(found.locked), len(found.salt)) != (32, 16))):
            raise ValueError
    except FileNotFoundError:
        raise Refused(f"{path} is not there. Is the disk or the stick with it plugged in?") from None
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        raise Refused(f"{path} is not a key file of this tool") from None
    return found


def _opened(path: Path, file: _Locked, seed: bytes, wrong: str) -> Key:
    if len(seed) != 32 or public_of(seed) != file.public:
        raise Refused(f"{path}: {wrong}")
    return Key(seed, file.public, file.switch)


def open_key(path: Path) -> Key:
    """The key of this PC, which Windows opens for this account."""
    file = _locked(path)
    if file.by != "windows":
        raise Refused(f"{path} is a copy, which signs nothing. Make a key for this PC out of it, with `restore`.")
    wrong = ("Windows does not open it. It was locked for another account or another PC, or it is damaged. Make a "
             "new one from the copy, with `restore`.")
    try:
        seed = claude_api.windows_unlock(file.locked)
    except claude_api.ApiError:
        raise Refused(f"{path}: {wrong}") from None
    return _opened(path, file, seed, wrong)


def open_copy(path: Path, passphrase: str) -> Key:
    file = _locked(path)
    if file.by != "passphrase":
        raise Refused(f"{path} is no copy: it is locked by Windows, for one account on one PC")
    return _opened(path, file, _xor(file.locked, _stretched(passphrase, file.salt)),
                   "wrong passphrase, or the file is damaged")


def _put(path: Path, key: Key, passphrase: str | None) -> None:
    """Write a key file, locked by Windows or with this passphrase. It is read back and opened: a key that
    did not reach the disk whole is no key.

    Two rules hold the lock of a copy up, because the key is only combined with what comes out of the passphrase
    and the salt. The passphrase is always one that this tool made, never one that a person chose: whoever has the
    file can try passphrases without end. And the salt is new for each file: with the same passphrase and the
    same salt, two files would show what their keys have in common."""
    data = {"what": KEY_FILE, "public": key.public.hex(), "switch": key.switch}
    if passphrase is None:
        try:
            data |= {"lock": "windows", "locked": claude_api.windows_lock(key.seed).hex()}
        except claude_api.ApiError as exc:
            raise Refused(f"{exc}. No key was made.") from None
    else:
        salt = os.urandom(16)
        data |= {"lock": "passphrase", "salt": salt.hex(), "locked": _xor(key.seed, _stretched(passphrase, salt)).hex()}
    try:
        file = path.open("x", encoding="ascii", newline="\n")
    except OSError as exc:                  # above all: somebody else's file is not removed below
        raise Refused(f"{path} cannot be written ({exc.strerror or exc}). No key was made there.") from None
    try:
        with file:
            json.dump(data, file, indent=1)
            file.write("\n")
            file.flush()
            os.fsync(file.fileno())
        if (open_key(path) if passphrase is None else open_copy(path, passphrase)) != key:
            raise Refused("it reads back as another key")
    except (OSError, Refused) as exc:
        with contextlib.suppress(OSError):
            path.unlink()
        raise Refused(f"the key did not reach {path} whole ({exc}). It was removed: do it again.") from None


# ------------------------------------------------------- the person at the PC
def _kept(person: Any, title: str, words: str, letters: str) -> None:
    if not person.keep(title, words, letters, lambda typed: _as_made(typed) == _as_made(letters)):
        raise Refused("it was stopped in the window: no key was made")


def _copied(path: Path, key: Key, person: Any, title: str) -> str:
    passphrase = new_letters()
    _kept(person, title, "This passphrase opens the copy of the key. You need it only if this PC is lost or broken.\n\n"
          "Keep it in your password manager. Not beside the copy, and not in a file on this PC.", passphrase)
    return passphrase


def new_reserve(person: Any = owner_window, title: str = "The reserve key, for paper") -> bytes:
    """The reserve key: shown for paper, asked for again, and kept nowhere. Returns its public half."""
    letters = new_letters()
    _kept(person, title,
          "This is the reserve key itself. It is needed only if the other key is stolen or lost, and it is kept "
          "nowhere but where you write it now.\n\nWrite it on paper, with today's date and the words "
          "\"FirewallMate reserve key\", and put it with your documents. Not into a file, and no photo.", letters)
    return public_of(reserve_seed(letters))


def setup(path: Path, copy: Path, person: Any = owner_window, former: Callable[[bytes], str] | None = None,
          ) -> tuple[bytes, bytes]:
    """The one sitting: the working key for this PC, its copy, and the reserve key for paper. Nothing is
    written before both were kept. Returns the two public halves. `former`: see `replace`."""
    path, copy = _free(path), _free(copy)
    if path == copy:
        raise Refused("the copy needs a place of its own")
    seed = os.urandom(32)
    public = public_of(seed)
    key = Key(seed, public, former(public) if former else "")
    passphrase = _copied(copy, key, person, "1 of 2: the passphrase of the copy")
    reserve = new_reserve(person, "2 of 2: the reserve key, for paper")
    _put(path, key, None)
    try:
        _put(copy, key, passphrase)
    except Refused:
        path.unlink()                       # a key without its copy is not left behind as if all were well
        raise
    return public, reserve


def replace(path: Path, copy: Path, person: Any = owner_window, files: Files | None = None) -> tuple[bytes, bytes, int]:
    """After a theft or a loss: a new working key, put in by the reserve key on paper, and a new reserve key
    for the next version of the program. Returns their public halves and the epoch that begins."""
    keys = patterns.usable_keys(patterns.KEYS)
    if len(keys) != 2:
        raise Refused("KEYS in ztmon/patterns.py holds no reserve key, so no program would listen to one")
    files = files or FILES
    epoch = 1 + max([patterns.KEYS_EPOCH, *(d.epoch for d in (_last(files), _came(files)) if d)])
    if epoch > patterns.MAX_EPOCH:
        raise Refused(f"epoch {epoch} is more than a program reads: somebody changed the repository")

    def former(public: bytes) -> str:
        letters = person.ask("The reserve key from the paper", "Type the 24 letters and digits of the FirewallMate "
                             "reserve key from the paper. With them the new key takes the place of the old one.",
                             lambda typed: public_of(reserve_seed(typed)) == keys[1])
        if letters is None:
            raise Refused("it was stopped in the window: no key was made")
        return switch_line(reserve_seed(letters), epoch, public)
    return *setup(path, copy, person, former), epoch


def copy_key(path: Path, copy: Path, person: Any = owner_window) -> None:
    """One more copy, with a passphrase of its own."""
    copy = _free(copy)
    key = open_key(path)
    _put(copy, key, _copied(copy, key, person, "The passphrase of the copy"))


def restore(copy: Path, path: Path, person: Any = owner_window) -> bytes:
    """The key out of a copy, locked by Windows for this account on this PC. Returns the public half."""
    path = _free(path)
    if _locked(copy).by != "passphrase":            # said now, and not after somebody typed for nothing
        raise Refused(f"{copy} is no copy: it is locked by Windows, for one account on one PC")

    def good(typed: str) -> bool:
        try:
            open_copy(copy, typed)
        except Refused:
            return False
        return True
    passphrase = person.ask("The passphrase of the copy", f"Paste the passphrase of {copy.name} from your password "
                            "manager.", good)
    if passphrase is None:
        raise Refused("it was stopped in the window: no key was made")
    key = open_copy(copy, passphrase)
    _put(path, key, None)
    return key.public


# ------------------------------------------------- what was signed, and the log
def _beside(path: Path, what: str) -> Path:
    return path.with_name(f"{path.stem}-{what}")


def content(data: dict) -> str:
    """The hash of everything in a database but its number and its dates."""
    return hashlib.sha256(written({k: v for k, v in data.items() if k not in MOVING})).hexdigest()


def _note(path: Path) -> dict:
    """What this key signed last after somebody looked at it: {} if there is no note. It lies beside the key,
    out of reach of whoever can only change the repository."""
    note = _beside(path, "last.json")
    try:
        data = plain.loads(note.read_text(encoding="ascii"))
        if (not all(type(data[name]) is int and data[name] >= 0 for name in ("epoch", "version"))
                or not all(isinstance(data[name], str) and len(data[name]) == 64 for name in ("content", "payload"))):
            raise ValueError
    except FileNotFoundError:
        return {}
    except (OSError, ValueError, KeyError, TypeError):
        raise Refused(f"{note} cannot be read. It says what was signed last. If it is damaged, move it away: the "
                      "next signing then shows every entry.") from None
    return data


def _log(path: Path, line: str = "") -> None:
    """One line for each run. Without a line: see whether the log can be written, before anything is signed."""
    log = _beside(path, "log.txt")
    try:
        with log.open("a", encoding="utf-8", newline="\n") as file:
            if line:
                file.write(time.strftime("%Y-%m-%d %H:%M UTC  ", time.gmtime()) + " ".join(line.split()) + "\n")
    except OSError as exc:
        raise Refused(f"the log {log} cannot be written ({exc.strerror or exc})") from None


# ------------------------------------------------------------------ the database
def written(data: dict) -> bytes:
    """The database as it is signed and kept: always the same bytes for the same content."""
    return (json.dumps(data, indent=1, ensure_ascii=True) + "\n").encode("ascii")


def _once(pairs: list[tuple[str, object]]) -> dict:
    found: dict = {}
    for name, value in pairs:
        if name in found:
            raise ValueError(f'"{name}" is written twice in one place')
        found[name] = value
    return found


def load(source: Path) -> dict:
    try:
        data = plain.loads(source.read_text(encoding="ascii"), object_pairs_hook=_once)
    except (OSError, ValueError) as exc:
        raise Refused(f"{source} cannot be read ({exc})") from None
    if not isinstance(data, dict):
        raise Refused(f"{source} is not a database")
    return data


def checked(payload: bytes) -> patterns.Database:
    """Read it as the program will. What is refused here would be refused on every PC."""
    try:
        return patterns.read(payload)
    except patterns.PatternError as exc:
        raise Refused(f"the program would not take it: {exc}") from None


def tried(payload: bytes) -> None:
    """Run the tests of the database on these bytes, among them the clean PC, in a process of their own."""
    folder = ROOT / "tests"
    if not (folder / "test_patterns_database.py").is_file():
        raise Refused("the tests are not here, so the database cannot be tried before it is signed")
    trial = Path(os.environ.get("TEMP") or folder) / f"patterns-under-test-{os.getpid()}.json"
    trial.write_bytes(payload)
    try:
        done = subprocess.run(
            [sys.executable, "-m", "pytest", "-q", "-x", "--tb=short", "-p", "no:cacheprovider",
             str(folder / "test_patterns_database.py")], cwd=ROOT, capture_output=True, text=True, timeout=1800,
            encoding="utf-8", errors="replace",
            env={**os.environ, "PATTERNS_UNDER_TEST": str(trial), "PYTHONDONTWRITEBYTECODE": "1",
                 "PYTHONIOENCODING": "utf-8"}, check=False)
    finally:
        trial.unlink(missing_ok=True)
    if done.returncode != 0:
        raise Refused("the tests of the database failed, so it is not signed:\n" + done.stdout[-3000:])


def _signed_before(files: Files) -> bytes | None:
    """The bytes that were signed last, as the repository has them; None if there is no signed file."""
    try:
        return patterns.signed_by(files.signed.read_bytes(), patterns.usable_keys(patterns.KEYS))[0]
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise Refused(f"{files.signed} cannot be read ({exc})") from None
    except patterns.PatternError as exc:
        raise Refused(f"{files.signed} is there, but no key of ztmon/patterns.py signed it as it is ({exc}). Somebody "
                      "changed it, or the keys. Find out which, and move it away only if you know.") from None


def _last(files: Files) -> patterns.Database | None:
    payload = _signed_before(files)
    return None if payload is None else checked(payload)


def _came(files: Files) -> patterns.Database | None:
    """The copy that goes out with the program, as the repository has it. Nobody signed it."""
    try:
        return patterns.read(files.shipped.read_bytes())
    except FileNotFoundError:
        return None
    except (OSError, patterns.PatternError) as exc:
        raise Refused(f"{files.shipped} cannot be read ({exc}). Put it right first: it is what PCs have.") from None


def _epoch_of(key: Key, path: Path) -> int:
    """The epoch for which this key signs. Refused if no program would take what it signs."""
    keys, since = patterns.usable_keys(patterns.KEYS), patterns.KEYS_EPOCH
    _, number, _, by = key.switch.split() if key.switch else ("", str(since), "", "")
    epoch = int(number)
    if keys and key.public == keys[0]:
        if epoch != since:
            raise Refused(f"{path} signs for epoch {epoch}, and KEYS_EPOCH in ztmon/patterns.py is {since}. With this "
                          f"key in KEYS it has to be {epoch}.")
        return since
    if key.switch and len(keys) > 1 and epoch > since and ed25519.verify(
            keys[1], patterns.switch_message(epoch, key.public), bytes.fromhex(by)):
        return epoch
    raise Refused(f"{path} is not the working key in KEYS of ztmon/patterns.py, and the reserve key there did not put "
                  "it in, so no PC would take what it signs. Put its public half there first.")


def in_words(entry: patterns.Entry) -> list[str]:
    """An entry for somebody who does not read the file."""
    looks = [words + ", ".join(map(str, values)) for words, values in (
        ("a program file named ", entry.files), ("a program file whose name begins with ", entry.starts),
        ("a program signed by ", entry.signers), ("a program that calls itself ", entry.products),
        ("something that waits on port ", entry.ports), ("a connection with an address in ", entry.networks),
        ("a program with this in the path of its folder: ", entry.contains)) if values]
    return [f"{'A warning' if entry.severity == 'warning' else 'A note'}: {entry.name}", *(
        f"   when it finds {line}" for line in looks), f"   It tells the user: {entry.text}"]


def changes(old: patterns.Database | None, new: patterns.Database) -> list[str]:
    then = {e.id: e for e in old.entries} if old else {}
    now = {e.id: e for e in new.entries}
    lines: list[str] = []
    for words, idents in (("NEW", [i for i in now if i not in then]),
                          ("CHANGED", [i for i in now if i in then and now[i] != then[i]]),
                          ("TAKEN OUT", [i for i in then if i not in now])):
        for ident in idents:
            lines += [f"{words} ({ident})"]
            if ident in then:
                lines += (["   Before:"] if ident in now else []) + ["   " + line for line in in_words(then[ident])]
            if ident in now:
                lines += (["   Now:"] if ident in then else []) + ["   " + line for line in in_words(now[ident])]
            lines += [""]
    if old and old.needs != new.needs:
        lines += [f"It needs FirewallMate {new.needs} or newer (before: {old.needs}). Older ones keep what they have "
                  "and say so.", ""]
    return lines


def _all_or_nothing(parts: list[tuple[Path, bytes]]) -> None:
    """Write these files, or none of them: each beside its place first, then put in place."""
    waiting = []
    try:
        for path, data in parts:
            tmp = path.with_name(path.name + ".new")
            waiting.append((tmp, path))
            with tmp.open("wb") as file:
                file.write(data)
                file.flush()
                os.fsync(file.fileno())
        for tmp, path in waiting:
            os.replace(tmp, path)
    except OSError as exc:
        for tmp, _ in waiting:
            with contextlib.suppress(OSError):
                tmp.unlink()
        raise Refused(f"the files could not be written ({exc.strerror or exc}). Sign again when the disk is in "
                      "order: until then commit none of them.") from None


def _finish(path: Path, key: Key, data: dict, new: patterns.Database, payload: bytes, files: Files, all_three: bool,
            ) -> None:
    whole = signed_file(key.seed, key.switch, payload)
    try:                                    # as the program does it
        patterns.opened(whole, patterns.usable_keys(patterns.KEYS), patterns.KEYS_EPOCH)
    except patterns.PatternError as exc:
        raise Refused(f"what was made would not be taken ({exc}): nothing was written") from None
    note = {"epoch": new.epoch, "version": new.version, "content": content(data), "payload": new.digest}
    _all_or_nothing([(files.signed, whole), *([(files.source, payload), (files.shipped, payload)] if all_three else []),
                     (_beside(path, "last.json"), written(note))])


def _dated(data: dict, epoch: int, version: int, days: int, now: float) -> dict:
    return {**data, "epoch": epoch, "version": version, "made": time.strftime("%Y-%m-%d", time.gmtime(now)),
            "expires": time.strftime("%Y-%m-%d", time.gmtime(now + days * DAY))}


def _said(what: str, new: patterns.Database, words: str) -> str:
    return (f"{what}: version {new.version}, epoch {new.epoch}, made {new.made_on}, good until {new.expires_on}, "
            f"{len(new.entries)} entries, {words}, SHA-256 {new.digest}")


def sign_database(path: Path, days: int = DAYS, version: int | None = None, person: Any = owner_window,
                  files: Files | None = None, today: float | None = None,
                  try_it: Callable[[bytes], None] | None = None) -> str:
    """Sign the database after a click of the person at the PC. Returns the line for the log.

    The number is counted here, on from what this key signed. What patterns.json says about epoch and
    version counts for nothing, and a number that only the repository names is said in the window."""
    files, path = files or FILES, outside(path)
    if not 1 <= days <= patterns.LONGEST_DAYS:
        raise Refused(f"--days is between 1 and {patterns.LONGEST_DAYS}")
    data, key = load(files.source), open_key(path)
    epoch, note, last, came = _epoch_of(key, path), _note(path), _last(files), _came(files)
    beyond = [f"{name} says epoch {reached}" for name, reached in (
        (files.signed.name, last.epoch if last else 0), (files.shipped.name, came.epoch if came else 0),
        ("the note beside the key", note.get("epoch", 0))) if reached > epoch]
    if beyond:
        raise Refused(f"this key signs for epoch {epoch}, and {' and '.join(beyond)}. Either a newer key took its "
                      "place, or somebody changed the repository.")
    look = []
    signed_last = last.version if last and last.epoch == epoch else 0
    noted = note["version"] if note.get("epoch") == epoch else 0
    known = max(signed_last, noted)
    old = last if last and note and note["payload"] == last.digest else None
    if noted > signed_last:
        look.append(f"This key signed version {noted} last, and {files.signed.name} in this folder is "
                    f"{f'version {signed_last}' if signed_last else 'not there'}. Either that version was never "
                    "published, or this folder is old, or somebody put an old file back.")
    elif not note:
        look.append("There is no note beside the key of what it signed before. That is right if it is new or was "
                    "restored.")
    if last and not old:
        look.append(f"What is in {files.signed.name} now is not what this key signed last, so nothing is taken from it "
                    "and every entry is shown as new.")
    unsigned = came.version if came and came.epoch == epoch else 0
    if unsigned > known + LEAP:
        raise Refused(f"{files.shipped.name} says version {unsigned}, and this key signed no more than {known}. No PC "
                      "could ever go back from such a number. Somebody changed the repository.")
    highest = max(known, unsigned)
    if version is None:
        version = highest + 1
    elif not highest < version <= highest + LEAP:
        raise Refused(f"version {version} is not above the last one, {highest}, or more than {LEAP} above it")
    data = _dated(data, epoch, version, days, time.time() if today is None else today)
    payload = written(data)
    new = checked(payload)
    newest = max((d for d in (last, came) if d), key=lambda d: d.made, default=None)
    if newest and new.made < newest.made:
        raise Refused(f"today is {new.made_on} on this PC, and the last database was made on {newest.made_on}: "
                      "put the clock of this PC right")
    if newest and new.made - newest.made > TOO_LATE * DAY:
        look.append(f"The last database was made on {newest.made_on}. Is today really {new.made_on}? If not, do not "
                    "sign, and put the clock of this PC right.")
    if new.known:
        look.append(f"Left out, because the program names these ports itself: {', '.join(map(str, new.known))}.")
    (try_it or tried)(payload)
    differs = changes(old, new)
    count = f"{sum(line.startswith(('NEW', 'CHANGED', 'TAKEN OUT')) for line in differs)} entries differ"
    if not person.approve(
            "Sign new patterns for FirewallMate?",
            f"Version {new.version}, good until {new.expires_on}. Every PC with FirewallMate takes this within a day "
            "after it is published. Read it to the end: the button to sign works after that.",
            [*(f"LOOK: {line}\n" for line in look), *(differs or ["No entry has changed."])]):
        raise Refused("nobody clicked \"Sign this\" in the window: not signed")
    _finish(path, key, data, new, payload, files, all_three=True)
    return _said("signed after a click", new, count)


def refresh(path: Path, files: Files | None = None, today: float | None = None,
            try_it: Callable[[bytes], None] | None = None) -> str:
    """The last signed database once more, with the next number and a fresh date. Nobody is asked, so this
    decides by itself whether it may: only if the patterns are, byte for byte, those that this key signed
    last after somebody looked at them. Returns the line for the log."""
    files, path = files or FILES, outside(path)
    key, note = open_key(path), _note(path)
    epoch, payload = _epoch_of(key, path), _signed_before(files)
    if not note or payload is None:
        raise Refused("nothing was signed with a click yet, so there is nothing to renew: use `sign`")
    if hashlib.sha256(payload).hexdigest() != note["payload"] or note["epoch"] != epoch:
        raise Refused(f"{files.signed.name} in this folder is not the file that this key signed last: use `sign`, and "
                      "read what the window says")
    data = plain.loads(payload.decode("ascii"))
    before = {name: data[name] for name in MOVING}
    if written(data) != payload or content(data) != note["content"]:
        raise Refused("the patterns in the signed file are not those that were looked at: use `sign`")
    for other in (files.source, files.shipped):
        if content(load(other)) != note["content"]:
            raise Refused(f"the patterns in {other.name} are not those that were signed last. New or changed patterns "
                          "need a click: use `sign`")
    last = checked(payload)
    data = _dated(data, epoch, last.version + 1, DAYS, time.time() if today is None else today)
    fresh = written(data)
    new = checked(fresh)
    age = (new.made - last.made) / DAY
    if age < 0:
        raise Refused(f"today is {new.made_on} on this PC, and the last database was made on {last.made_on}: put the "
                      "clock of this PC right")
    if age < NOT_YET:
        raise Refused(f"the last one is {age:.0f} days old: there is nothing to renew before {NOT_YET}")
    if age > TOO_LATE:
        raise Refused(f"the last one is {age:.0f} days old. Either that is so, or the clock of this PC is wrong: "
                      "somebody has to look, use `sign`")
    if content(data) != note["content"] or written({**data, **before}) != payload:
        raise Refused("more than the number and the dates would change")        # cannot be, and is looked at anyway
    (try_it or tried)(fresh)
    _finish(path, key, data, new, fresh, files, all_three=False)
    return _said("date renewed without a click", new, "no byte of the patterns changed")


# --------------------------------------------------------------- the commands
def _halves(public: bytes, reserve: bytes) -> str:
    return (f"The public halves, for ztmon/patterns.py:\nKEYS: tuple[str, ...] = (\n    \"{public.hex()}\",\n"
            f"    \"{reserve.hex()}\")")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="FirewallMate - keys and signatures for the pattern database")
    sub = ap.add_subparsers(dest="what", required=True)
    for name, words in (("setup", "make the key of this PC, its copy, and the reserve key for paper"),
                        ("replace", "after a theft or a loss: a new key in place of the old one, with the paper"),
                        ("copy", "one more copy of the key"), ("restore", "make the key of this PC out of a copy")):
        made = sub.add_parser(name, help=words)
        for part in ("copy", "file") if name == "restore" else ("file", "copy"):
            made.add_argument(part, type=Path, help="the key file" if part == "file" else "the copy of it")
    sub.add_parser("paper", help="a new reserve key for paper, if the old paper is gone")
    sub.add_parser("check", help="check patterns/patterns.json and try it on the clean PC of the tests")
    do = sub.add_parser("sign", help="show what changed in patterns/patterns.json, and sign it after a click")
    do.add_argument("file", type=Path, help="the key file")
    do.add_argument("--days", type=int, default=DAYS, help="how long it is good for (30)")
    do.add_argument("--version", type=int, help="the number, if not the next one")
    again = sub.add_parser("refresh", help="a fresh date for patterns that did not change; asks nobody")
    again.add_argument("file", type=Path, help="the key file")
    args = ap.parse_args(argv)
    # A folder can have a name that this console has no letters for. The public halves are shown once.
    sys.stdout.reconfigure(errors="backslashreplace")       # type: ignore[union-attr]
    try:
        if args.what == "setup":
            print(f"Made {args.file} and {args.copy}.\n" + _halves(*setup(args.file, args.copy)))
        elif args.what == "replace":
            public, reserve, epoch = replace(args.file, args.copy)
            print(f"Made {args.file} and {args.copy}. Sign with it now. For the next version of the program:\n"
                  f"{_halves(public, reserve)}\nKEYS_EPOCH = {epoch}")
        elif args.what == "copy":
            copy_key(args.file, args.copy)
            print(f"Made {args.copy}.")
        elif args.what == "restore":
            print(f"Made {args.file}, for this Windows account on this PC. Its public half: "
                  f"{restore(args.copy, args.file).hex()}")
        elif args.what == "paper":
            print("For the next version of the program, the second of KEYS in ztmon/patterns.py: "
                  f"{new_reserve().hex()}")
        elif args.what == "check":
            payload = written(load(FILES.source))
            found = checked(payload)
            tried(payload)
            print(f"Good: version {found.version}, {len(found.entries)} entries, and no alarm on the clean PC.")
        else:
            if not args.file.exists():
                raise Refused(f"{args.file} is not there. Is the disk or the stick with it plugged in?")
            _log(outside(args.file))
            try:
                line = sign_database(args.file, args.days, args.version) if args.what == "sign" else refresh(args.file)
            except (Refused, owner_window.NoWindow) as exc:
                _log(outside(args.file), f"{args.what} refused: {str(exc).splitlines()[0]}")
                raise
            _log(outside(args.file), line)
            print(line)
    except (Refused, owner_window.NoWindow) as exc:
        print(f"Not done: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
