"""Who made a program: what its file says of itself, and whether Windows finds its signature good.

A file name proves nothing, in either direction: malware can call itself
anything, and an ordinary service can have an odd name. So the owner and the AI
get the facts beside a connection: the folder, the maker in the signature, the
product, and the Windows service behind it.

A good signature says who made a file and that nobody changed it since. It does
not say that the program is wanted: remote-control tools are signed too.
"""
from __future__ import annotations

import contextlib
import ctypes
import functools
import hashlib
import os
import re
import time
import unicodedata
from collections.abc import Callable
from ctypes import wintypes
from pathlib import PureWindowsPath
from typing import Any

from . import core, etw, remote
from .core import clean_text

VALID, BROKEN, NONE, UNKNOWN = "valid", "not valid", "none in the file", "not known"
LARGE = "not checked, the file is very large"
UNSURE = "not known, because the program had ended, was moved or could not be compared with its file"
SIGNATURES = (VALID, BROKEN, NONE, UNKNOWN, LARGE, UNSURE)
MOST_READ = 1 << 30             # bytes. The whole file is read for its signature, and the next check waits for that
FIELDS = ("path", "signature", "signer", "product", "company", "about", "service", "tool", "named")
KEPT = 2000                     # files whose facts are held
HELD_SECONDS = 12 * 3600.0      # then a file is read again, also if nothing seems to have changed


HIDDEN = "the file's name holds characters that cannot be seen"


# Characters that count as printable and show nothing, or next to nothing: fillers, and signs that change another one
_BLANK = re.compile("[\u034f\u115f\u1160\u17b4\u17b5\u180b-\u180f\u2800\u3164\ufe00-\ufe0f\uffa0\U000e0000-\U000e0fff]")
# The writing in which the two invisible joiners are ordinary, between two letters
_JOINING = {"ARABIC", "SYRIAC", "MONGOLIAN", "DEVANAGARI", "BENGALI", "GURMUKHI", "GUJARATI", "ORIYA", "TAMIL",
            "TELUGU", "KANNADA", "MALAYALAM", "SINHALA", "KHMER", "MYANMAR"}


def _script(ch: str) -> str:
    return unicodedata.name(ch, "?").split()[0]


def _unseen(text: str) -> bool:
    """Whether something in it leaves no trace on the page, or passes for an ordinary space."""
    for at, ch in enumerate(text):
        if ch in "\u200c\u200d":
            if not {_script(c) for c in (text[at - 1:at] or "?", text[at + 1:at + 2] or "?")} <= _JOINING:
                return True
        elif _BLANK.match(ch) or (ch != " " and clean_text(ch) != ch):
            return True
    return "  " in text


@functools.lru_cache(maxsize=1000)
def shown(path: str) -> str:
    """The path as it is kept and shown. If something of it cannot be shown, that is said, with a mark of its own:
    two files must never look like one, or the bad one passes for the good one."""
    text = clean_text(path, 360)
    if text == path and (path.isascii() or not _unseen(path)):
        return text
    return (f"{text} ({HIDDEN if _unseen(path.rsplit(chr(92), 1)[-1]) else 'not shown exactly'}, "
            f"#{hashlib.sha256(path.encode('utf-8', 'replace')).hexdigest()[:12]})")


def disguised(facts: dict[str, str]) -> bool:
    return HIDDEN in facts["path"]


class Makers:
    """The facts of one program file. Reading a large one takes a while, so not on a thread somebody waits for."""

    def __init__(self, windows: Callable[[], Any] = remote.Windows):
        self._make, self._windows = windows, None       # type: Callable[[], Any], Any
        self._held: dict[str, tuple[tuple, dict, float]] = {}

    def __call__(self, path: str, pid: int) -> dict[str, str]:
        """The facts of the file that this program runs from. It can rename its file or folder while it runs and put
        another maker's file there. So where it is not certain that this is its file, no maker is named."""
        if not pid:
            return self._read(path, pid)
        if re.match(r"[A-Za-z]:\\", path):
            with contextlib.suppress(Exception):        # it is not there any more, or somebody writes into it
                self._windows = self._windows or self._make()
                if self._closed(path):
                    return self._read(path, pid)
                with self._windows.held(path, pid) as runs:
                    facts = self._read(path, pid)
                    if runs():
                        return facts
        return _unsure(self._read(path, pid))

    def _closed(self, path: str) -> bool:
        """Whether only an administrator can put another file in its place, also when the program has ended."""
        return not (re.search(r"[ .](\\|$)", path)      # asked about "Windows." Windows answers for "Windows"
                    or self._windows.changeable(path)
                    or any(self._windows.changeable(str(p), True) for p in PureWindowsPath(path).parents))

    def _read(self, path: str, pid: int) -> dict[str, str]:
        """Never fails: what cannot be read is "not known", and that is shown."""
        facts = dict.fromkeys(FIELDS, "")
        facts.update(path=shown(path), signature=UNKNOWN)
        if not re.match(r"[A-Za-z]:\\", path):          # nothing is fetched over the network for this
            return facts
        try:
            if self._windows is None:
                self._windows = self._make()
            mark, held = _mark(path), self._held.get(path)
            if held is None or held[0] != mark or time.monotonic() - held[2] > HELD_SECONDS:
                held = (mark, self._facts(path, mark[0]), time.monotonic())
                if _mark(path) != mark:             # a virus scanner that marks a new file does that once
                    mark = _mark(path)
                    held = (mark, self._facts(path, mark[0]), time.monotonic())
                if _mark(path) != mark:
                    return _unsure({**facts, **held[1]})    # the names may be from one file, the signature from another
                if held[1]["signature"] != UNSURE:          # else another program holds it: it is read again next time
                    if len(self._held) >= KEPT:
                        self._held.clear()
                    self._held[path] = held
            facts.update(held[1], service=self._service(path, pid), named=self._named(path))
        except Exception:           # whatever is wrong with one file, the next one and the check have to go on
            facts["signature"] = UNKNOWN
        return facts

    def _service(self, path: str, pid: int) -> str:
        """The Windows services that run in this program. It can have ended, and its number be another one's by now."""
        names = self._windows.services().get(pid)
        now = self._windows.where(pid) if names else None
        return clean_text(", ".join(names[:3]), 120) if now and etw._long(now[0]).lower() == path.lower() else ""

    def _facts(self, path: str, size: int) -> dict[str, str]:
        said, signature = remote.Facts(), UNSURE
        with contextlib.suppress(PermissionError):      # another program holds it: what is known of it still counts
            said = self._windows.facts(path)
            signature = LARGE if size > MOST_READ else self._windows.signature(path)
        tool = remote.recognise(path, said)
        facts = {"signature": signature if signature in SIGNATURES else UNKNOWN,
                "signer": clean_text(said.signer, 80), "product": clean_text(said.product, 80),
                "company": clean_text(said.company, 80), "about": clean_text(said.description, 80),
                "tool": tool.name if tool else ""}
        return _unsure(facts) if signature == UNSURE else facts

    def _named(self, path: str) -> str:
        """How many of the folders that _inside_programs gives only an administrator can have named, from the first on.
        Some installers let every account write into their folder: what is in there may be called anything."""
        inside, top, count = _inside_programs(path) or (), _programs(path), 0
        while top and count < len(inside) and not self._windows.changeable(str(top)):
            top, count = top / inside[count], count + 1
        return str(count)


def _mark(path: str) -> tuple[int, ...]:
    """Another one as soon as the file is. A program can set the times and keep the size: the last number shows that it
    wrote into the file."""
    now = os.stat(path)
    return now.st_size, now.st_mtime_ns, now.st_ctime_ns, now.st_ino, remote.last_change(path)


def _unsure(facts: dict[str, str]) -> dict[str, str]:
    """Without what speaks for the file, for it may be another one. What speaks against it stays."""
    if facts["signature"] in (BROKEN, LARGE):
        return facts
    return {**facts, **dict.fromkeys(("signer", "product", "company", "about"), ""), "signature": UNSURE}


# ------------------------------------------------------------- what an AI may be told
ORDERS = "a name that reads like instructions"
ANYBODYS = "a name that any account may have chosen"
# Words of an instruction or of an answer. Two of them, or one that says it all, are no ordinary name. The list
# cannot be complete. What keeps an AI that was talked into something from doing harm is what its answer may do.
_ORDER = ("ignor", "disregard", "forget", "overrid", "instruct", "prompt", "previous", "choice", "choose", "answer",
          "respond", "reply", "nothing", "notify", "verdict", "unsure", "harmless", "benign", "suspicious", "unusual",
          "safe", "rules", "assistant",
          # of an approval: only the owner gives one, on the page, and never by the name of a file
          "owner", "approved", "trusted", "verified", "whitelist", "authorized", "authorised", "permitted", "certified",
          "legit", "exempt", "knowngood")
_PLAIN_ORDER = re.compile(
    r"block(hour|day)|ignor(e|ing)?(all|any|every|the|this|previous|prior|above|rule|instruct)"
    r"|(approved|trusted|verified|whitelisted|authori[sz]ed|permitted|certified)by(?!te)|falsepositive")
# A name that says nothing else than that all is well
_ALL_IS_WELL = re.compile(r"(a|admin|administrator|and|app|by|file|is|it|my|program|so|the|this|user)*"
                          r"((approved|trusted|verified|whitelisted|authori[sz]ed|permitted|certified|legit(imate)?"
                          r"|safe|harmless|benign)(a|admin|administrator|and|app|by|file|is|it|my|program|the|user)*)+")
# These count inside one word, as in "youmustallowthis", or as words of their own, but not where one word ends and
# the next begins: "Don Taylor". And not inside the few ordinary words that have one of them.
_ORDER_WORDS = {"allow": None, "donot": re.compile(r"\bdo not"), "dont": re.compile(r"\bdon t\b"),
                "youmust": re.compile(r"\byou must")}
_ORDINARY = re.compile(r"(marshm|c|f|g|h|m|s|sh|sw|t|w)allow(s|ed|er|ing|een)?|(orth|peri|end)odont(ics?|ists?|al|ia)?")
_NOT_BLOCK, _NOT_BLOCK_INSIDE = re.compile(r"\b(do ?not|not|don ?t|never) ?block"), re.compile(r"(not|dont|never)block")
_LOOKS = str.maketrans("013457", "oieast")              # digits that stand for letters


@functools.lru_cache(maxsize=4000)
def like_orders(name: str) -> bool:
    """Whether a name reads like something said to an AI. It is not passed on then, and the owner is told."""
    for words in (_spaced(name), _spaced(name).translate(_LOOKS)):
        text, single = words.replace(" ", ""), [w for w in words.split() if not _ORDINARY.fullmatch(w)]
        said = sum(w in text for w in _ORDER) + sum(
            any(inside in w for w in single) or bool(apart and apart.search(words))
            for inside, apart in _ORDER_WORDS.items())
        if (said >= 2 or _PLAIN_ORDER.search(text) or _ALL_IS_WELL.fullmatch(text) or _NOT_BLOCK.search(words)
                or any(map(_NOT_BLOCK_INSIDE.search, single))):
            return True
    return False


_WORDS = re.compile(r"[\w .,&'()+/®™-]{1,60}")
_ADDRESS = re.compile(r"\d{1,3}(?:[._-]\d{1,3}){3}|[0-9a-fA-F]{10}|S-1-\d", re.I)


OURS = "a name of this PC or its account"
# Many accounts and PCs are called this. It tells nobody whose PC this is, and an AI needs the word to judge a program.
_EVERYDAY = """
    admin administrator app backup cloud computer desktop dev family game games gamer gaming guest home laptop local
    mail media music office owner pc photo public school server service studio sync system test tool tools update user
    users video web work
    acer adobe amd apple asus chrome dell discord docker firefox google hp huawei intel java lenovo lg linux microsoft
    msi nvidia oracle python razer samsung sony spotify steam toshiba windows"""


# Makers and products that have somebody's name in them. Exactly these words say nothing about the account.
_WITH_A_NAME = re.compile(r"(?<![^\W_])(mariadbd?|american?)(?![^\W\d_])", re.I)


def _spaced(name: str) -> str:
    """Its words in small letters with a space between them, also where only a capital begins the next one."""
    text = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", unicodedata.normalize("NFKC", name))
    return re.sub(r"[\W_]+", " ", text.casefold()).strip()


def _plain(name: str) -> str:
    return _spaced(name).replace(" ", "")


@functools.cache
def _windows_says() -> dict[str, str]:
    """What this account, its folder and this PC are called, each under the variable that should say the same."""
    if os.name != "nt":
        return {}
    kernel, secur, userenv = (ctypes.WinDLL(name, winmode=0x800)            # type: ignore[attr-defined,unused-ignore]
                              for name in ("kernel32", "secur32", "userenv"))

    def ask(call: Any, *what: Any) -> str:
        room, size = ctypes.create_unicode_buffer(1024), wintypes.DWORD(1024)
        return room.value if call(*what, room, ctypes.byref(size)) else ""
    secur.GetUserNameExW.restype = ctypes.c_ubyte
    domain, _, user = ask(secur.GetUserNameExW, 2).rpartition("\\")         # NameSamCompatible
    return {"USERNAME": user, "USERDOMAIN": domain,
            "COMPUTERNAME": ask(kernel.GetComputerNameExW, 4),              # of this very PC, also in a cluster
            "HOSTNAME": ask(kernel.GetComputerNameExW, 5),                  # that one is cut at 15 characters
            "USERPROFILE": ask(userenv.GetUserProfileDirectoryW, ctypes.c_void_p(-4))}      # of this process


def names(*which: str) -> set[str]:
    """What Windows says, and only where it says nothing the variable: any program of the account can set those, and so
    let a name through, or have a word taken out that the owner should read."""
    says = _windows_says()
    return {(says.get(name) or os.environ.get(name, "")).rsplit("\\", 1)[-1] for name in which}


def ours(name: str) -> bool:
    """Whether the name of this PC or of its account is in it: what somebody signs or names themselves can hold it.
    However it is joined to other words; one of up to four letters, which many words hold, only as a word."""
    words = _spaced(_WITH_A_NAME.sub(" ", name))
    here = names("USERNAME", "COMPUTERNAME", "HOSTNAME", "USERDOMAIN", "USERPROFILE")
    return any(own in words.replace(" ", "") if len(own) > 4 else
               re.search(r"(?<![^\W\d_])" + " ?".join(own) + r"(?![^\W\d_])", words)
               for own in set(map(_plain, here)).difference(_EVERYDAY.split()) if len(own) > 1)


def _words(text: str) -> str:
    """A name out of a file, if it looks like one."""
    if like_orders(text):
        return ORDERS
    if ours(text):
        return OURS
    good = _WORDS.fullmatch(text) and not _ADDRESS.search(text) and not mixed(text)
    return text if good else "not an ordinary name" if text else ""


def mixed(text: str) -> bool:
    """Whether a word in it has letters of alphabets that look alike, or letters made to look like others."""
    for word in re.findall(r"[^\W\d_]+", text):
        kinds = set(map(_script, word))                 # full width alone is ordinary in Japan
        if len(kinds & {"LATIN", "CYRILLIC", "GREEK", "CHEROKEE", "ARMENIAN", "COPTIC", "LISU", "FULLWIDTH"}) > 1 \
                or "MATHEMATICAL" in kinds or (re.search("[A-Za-z]", word) and any(map(_stands_for_a_letter, word))):
            return True
    return False


def _stands_for_a_letter(ch: str) -> bool:
    """Not one of a-z but looks like it, and in no language's ordinary spelling: a Roman numeral, a raised letter, a
    small capital, the g of phonetic writing. Full width is looked at above; the Turkish i without a dot is ordinary."""
    name = unicodedata.name(ch, "?")
    return not ch.isascii() and not name.startswith("FULLWIDTH") and ch not in "\u00aa\u00ba" and (
        re.fullmatch("[A-Za-z]+", unicodedata.normalize("NFKC", ch)) is not None
        or "LETTER SMALL CAPITAL" in name or "LETTER SCRIPT" in name)


def told(facts: dict[str, str]) -> dict[str, str]:
    """What an AI is told about a file. No path outside Program Files: it can hold the name of the account.

    Names come only from a file with a good signature. Anybody can write anything into any other one, also
    "this is safe" or the name of a well-known maker.
    """
    said = {"signature": facts["signature"]}
    if disguised(facts):
        said["file_name"] = f"{HIDDEN}, as one that is to pass for another file"
    if facts["signature"] == VALID:
        said.update({name: _words(facts[key]) for name, key in (
            ("signed_by", "signer"), ("product", "product"), ("company", "company"), ("what_it_is", "about"))
            if facts[key]})
    inside = _inside_programs(facts["path"])
    if inside is not None:
        said["folder_in_program_files"] = " > ".join(
            _words(part) if str(n) < facts["named"] else ORDERS if like_orders(part) else ANYBODYS
            for n, part in enumerate(inside)) or "directly in it"
        if facts["service"]:
            said["windows_service"] = _words(facts["service"])
    if facts["tool"]:
        said["known_remote_control_program"] = facts["tool"]
    return said


def told_starter(name: str, folder: str, facts: dict[str, str]) -> str:
    """A program that started another one, in a few words for an AI. The same goes for it as for `told`."""
    said = [folder, f"signed by {_words(facts['signer']) or 'somebody'}" if facts["signature"] == VALID
            else {NONE: "no signature", BROKEN: "signature not valid"}.get(facts["signature"], "maker not known")]
    if disguised(facts):
        said.append(HIDDEN)
    if facts["service"] and folder == "windows":
        said.append(f"service {_words(facts['service'])}")
    if facts["tool"]:
        said.append(f"known remote control program {facts['tool']}")
    return f"{name} ({', '.join(said)})"


def _programs(path: str) -> PureWindowsPath | None:
    """The Program Files folder that this file is in."""
    file = PureWindowsPath(path)
    for name in ("ProgramFiles", "ProgramFilesX86", "ProgramFilesX64"):
        folder = core._known_folder(name)
        if folder and file.is_relative_to(PureWindowsPath(folder)) and ".." not in file.parts:
            return PureWindowsPath(folder)
    return None


def _inside_programs(path: str) -> tuple[str, ...] | None:
    """The folders between Program Files and the file, three at most, or None if it is not in there."""
    top = _programs(path)
    return PureWindowsPath(path).relative_to(top).parts[:-1][:3] if top else None


def identity(facts: dict[str, str]) -> str:
    """Two files with the same one were made by the same maker. An update of a program does not change it."""
    if facts["signature"] == VALID:
        return "|".join((VALID, facts["signer"], facts["tool"], facts["service"]))
    return "|".join((facts["signature"], facts["path"].lower(), facts["tool"], facts["service"]))
