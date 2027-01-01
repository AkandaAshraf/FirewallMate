"""Programs that carry the name of one of Windows' own, and are not.

Windows keeps its own programs in its own folder, where only administrators
can put a file. A program called svchost that runs from Downloads has borrowed
the name so that nobody looks twice, and so has one called scvhost, svchost.scr
or svchost with a letter of another alphabet in it.
"""
from __future__ import annotations

import functools
import ntpath
import re
import unicodedata

from .etw import _folders, describe

# Programs that every Windows has, in System32 (explorer: in the Windows folder), and that nobody else ships.
OF_WINDOWS = frozenset({
    "audiodg", "cmd", "conhost", "cscript", "csrss", "ctfmon", "dashost", "dllhost", "dwm", "explorer", "fontdrvhost",
    "logonui", "lsaiso", "lsass", "lsm", "msdtc", "mshta", "msiexec", "powershell", "registry", "regsvr32", "rundll32",
    "runtimebroker", "schtasks", "searchindexer", "services", "sihost", "smss", "spoolsv", "svchost", "system",
    "taskeng", "taskhost", "taskhostw", "userinit", "wininit", "winlogon", "wmiprvse", "wscript", "wudfhost"})
# Those that are imitated with a letter changed. Not "services": a program may well be called service.
IMITATED = ("conhost", "csrss", "dllhost", "explorer", "lsass", "rundll32", "runtimebroker", "spoolsv", "svchost",
            "taskhostw", "wininit", "winlogon")
_KEPT_IN = ("system32", "syswow64", "sysarm32", "sychpe32", "winsxs")
# A sort of folder besides those of etw.describe: in the Windows folder, but not where the real one is
MISPLACED = "another place in windows"

# What can stand behind the name: Windows runs a file whatever its ending is, two endings make one of them look like
# the real one, and a browser numbers a second download.
_ENDINGS = frozenset((
    "exe", "scr", "com", "pif", "tmp", "temp", "cpl", "bat", "cmd", "dll", "bin", "dat", "msi", "ocx", "sys", "drv",
    "ax", "mui", "old", "bak", "lnk", "pdf", "doc", "docx", "xls", "xlsx", "txt", "jpg", "jpeg", "png", "gif", "zip",
    "rar"))
# Letters of other alphabets that look like one of ours. Accents and full width are taken off before.
_ALIKE = str.maketrans(dict(zip(
    # Cyrillic, small and capital
    "\u0430\u0432\u0435\u0455\u0456\u0458\u043a\u043c\u043d\u043e\u0440\u0441\u0442\u0443\u0445\u0433\u043f\u044c"
    "\u0501\u04bb\u051b\u051d\u04cf\u0475\u0438"
    "\u0410\u0412\u0415\u0405\u0406\u0408\u041a\u041c\u041d\u041e\u0420\u0421\u0422\u0423\u0425\u051a\u051c\u04c0"
    # Greek, small and capital
    "\u03b1\u03b2\u03b5\u03b7\u03b9\u03ba\u03bd\u03bf\u03c1\u03c3\u03c4\u03c5\u03c7\u03c9"
    "\u0391\u0392\u0395\u0396\u0397\u0399\u039a\u039c\u039d\u039f\u03a1\u03a4\u03a5\u03a7"
    # Armenian
    "\u0570\u0578\u057d\u0585\u056c",
    "abesijkmhopctyxrnb" "dhqwlvu" "abesijkmhopctyxqwl"
    "abenikvopotuxw" "abezhikmnoptyx" "hnuol", strict=True)))
# Digits that stand for letters, letters that pass for each other, and pairs that look like one letter
_READ_AS = str.maketrans("0134578$@i", "oleastbsal")


def _letter(ch: str) -> str:
    if ch.isascii():
        return ch
    if unicodedata.category(ch) in ("Mn", "Cf"):
        return ""
    # what remains of Latin has a stroke, no dot or another shape, and says in its name which letter it is
    latin = re.fullmatch(r"LATIN .*\b([A-Z])(?: WITH .*)?", unicodedata.name(ch, ""))
    return latin[1] if latin else ch.translate(_ALIKE)


def _as_written(program: str) -> str:
    """The name in small letters, without what stands behind it.

    Step by step from the end, not with one pattern for all of it: whoever writes a program chooses its name,
    and the time this takes must not depend on what is in it.
    """
    name = program.lower()
    end = len(name)
    while end:
        last = name[end - 1]
        if last in "._-" or last.isspace():
            end -= 1
            continue
        start = name.rfind("(" if last == ")" else ".", 0, end)
        if start < 0 or not (name[start + 1:end - 1].isdecimal() if last == ")" else name[start + 1:end] in _ENDINGS):
            break
        end = start
    return name[:end].strip(" ._-")


def _as_read(name: str) -> str:
    return name.translate(_READ_AS).replace("rn", "m").replace("vv", "w")


# Of three letters nearly every one is the name of something
_READ = {_as_read(real): real for real in sorted(OF_WINDOWS) if len(real) > 3}


def _one_step(name: str, real: str) -> bool:
    """One letter more, less or different, or two neighbours that changed places."""
    if abs(len(name) - len(real)) > 1 or name == real:
        return False
    at = next((n for n, (a, b) in enumerate(zip(name, real, strict=False)) if a != b), min(len(name), len(real)))
    a, b = name[at:], real[at:]
    return a[1:] == b[1:] or a[1:] == b or a == b[1:] or (a[:2] == b[:2][::-1] and a[2:] == b[2:])


@functools.lru_cache(maxsize=2000)
def _looks_like(program: str) -> str:
    """The program of Windows whose name somebody reads there."""
    name = _as_written("".join(map(_letter, unicodedata.normalize("NFKD", program[:200]))))
    if name in OF_WINDOWS:
        return name
    read = _as_read(name)
    return _READ.get(read) or next(
        (real for real in IMITATED if _one_step(name, real) or _one_step(read, _as_read(real))), "")


def has_the_name(program: str, real: str) -> bool:
    """Whether it is called just that, and not only almost."""
    return _as_written(program) == real


def false_name(program: str, folder: str, path: str | None = None) -> str:
    """The program of Windows that this one is easily taken for, or "".

    `folder` is what sort of folder holds it (etw.describe). With its whole
    `path` it must also be where Windows keeps that program: not beside it.
    """
    name = program.lower().removesuffix(".exe")
    if name not in OF_WINDOWS:                      # no program of Windows is called that, in whatever folder
        return _looks_like(program)
    if path == "System":                            # what the collector has for Windows itself: no file
        return ""
    if not path:
        return "" if folder in ("windows", "unknown") else name
    windows, low = _folders()[0].lower() + "\\", ntpath.normpath(path).lower()
    if describe(path)[1] == "windows" and (
            low.startswith(tuple(f"{windows}{kept}\\" for kept in _KEPT_IN))
            or low == f"{windows}explorer.exe"):
        return ""
    return name
