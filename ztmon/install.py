"""What the one-file installer does after it has put the files in place.

    python.exe -m ztmon.install --install | --stop | --close | --uninstall [--purge]

The installer (installer/FirewallMate.iss) copies the program and its own
Python to Program Files and then runs this, with administrator rights and from
there. It does what setup.ps1 does for an install from the zip: lock down the
state folder, carry over an older version, register the tasks, start the
program. No PowerShell and nothing from a temporary folder is involved.

Everything here runs elevated, so it asks Windows where its folders are, starts
only Windows' own tools by full path, and trusts a folder only if nobody but
administrators can have put anything into it.
"""
from __future__ import annotations

from ztmon import clean_start  # noqa: F401 - before anything that loads OpenSSL or opens a socket

# isort: split
import argparse
import contextlib
import ctypes
import ipaddress
import os
import re
import shutil
import stat
import subprocess
import sys
import threading
import time
import uuid
from collections.abc import Callable
from ctypes import wintypes
from datetime import datetime
from pathlib import Path
from typing import Any, NamedTuple, TypeVar
from xml.sax.saxutils import escape

# Of this program only what imports nothing more of it: ztmon.core makes the state
# folder as soon as it is loaded, and here that has to be done locked down.
from . import alive, plain, window

NAME, OLD_NAME = "FirewallMate", "ZeroTierSentinel"
KEY = "api.key"
KEYS = (KEY, "helper.key", "lists.key")
# The Python environment of an install from the zip, and the one before it if its setup was cut off
ZIP_PYTHON = (".venv", ".venv-old")
SYSTEM, ADMINS = "SY", "BA"
TRUSTED_INSTALLER = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"
CODE_OWNERS = {SYSTEM, ADMINS, TRUSTED_INSTALLER}
STATE_OWNERS = {SYSTEM, ADMINS}
RULE_NAMES = ("FirewallMate Block ", "ZTSentinel Block ")
RULE_MARK = "FirewallMate-Block-"       # ztmon/block.py
STAYS = "FirewallMate stays with "      # a line that begins so is on the installer's last page
MOVED = "An earlier state folder was set aside: "                   # and so is this one
WORKPLACES = f"{NAME}-ai-" + "[0-9a-f]" * 16        # the folders advisor.py makes in ProgramData


class SetupError(Exception):
    """Why the installation stopped. The message is shown to the owner."""


class Held(SetupError):
    """Another program has a file open so that whoever wants to open it as well has to wait."""

    def __init__(self, path: Path) -> None:
        super().__init__(f"another program holds {path}, so it could not be opened. Close that program, or restart "
                         "the PC, and try again")
        self.path = path


class Loose(SetupError):
    """Ordinary programs can change something that would run as administrator: none of it may be started."""


class App(NamedTuple):
    task: str
    script: str
    arguments: str
    delay: str | None           # how long after sign-in it starts; None: on demand, or `every` so often
    elevated: bool
    about: str
    limit: str = "PT0S"         # when Windows ends it: never
    every: str = ""


APPS = (
    App("FirewallMate", "sentinel_app.py", "--port 5055", "PT30S", True,
        "Tells you who is reaching into this PC, and what this PC connects to"),
    App("FirewallMate Active Sessions", "sessions_app.py", "--port 5056", None, True,
        "Shows every sign-in, share and network session on this PC"),
)
ADVISOR = App("FirewallMate Advisor", "advisor.py", "", "PT2M", False,
              "Optional AI second opinion on FirewallMate findings (runs without admin rights)")
LISTS = App("FirewallMate Lists", "fetch_lists.py", "--port 5055", None, False,
            "Downloads the threat lists when FirewallMate asks for them (runs without admin rights)", "PT15M")
GUARD = App("FirewallMate Guard", "guard.py", "", None, True,
            "Starts FirewallMate again if it was ended or stands still, and does nothing else", "PT4M", "PT5M")
WATCHED = (*APPS, LISTS, GUARD)     # what every install has
EVERY = (*WATCHED, ADVISOR)
OLD_TASKS = ("ZeroTier Sentinel", "Active Sessions Monitor", "ZeroTier Sentinel Advisor")


def say(text: str) -> None:
    # an account's name can have letters that the output has no code for
    code = getattr(sys.stdout, "encoding", None) or "utf-8"
    print(text.encode(code, "replace").decode(code), flush=True)


# ------------------------------------------------------------- who may write
_RIGHTS = {"CC": 0x1, "DC": 0x2, "LC": 0x4, "SW": 0x8, "RP": 0x10, "WP": 0x20, "DT": 0x40, "LO": 0x80,
           "CR": 0x100, "SD": 0x10000, "RC": 0x20000, "WD": 0x40000, "WO": 0x80000,
           "GA": 0x10000000, "GX": 0x20000000, "GW": 0x40000000, "GR": 0x80000000,
           "FA": 0x1F01FF, "FR": 0x120089, "FW": 0x120116, "FX": 0x1200A0}
# The same two masks as in setup.ps1: any kind of write, and only the rights
# that let somebody replace what is there with something of the same name.
WRITE = 0x500D0046
SWAP = 0x100D0040


class Ace(NamedTuple):
    allow: bool
    inherit_only: bool
    mask: int
    who: str


def parse_sddl(text: str) -> tuple[str, bool, list[Ace]]:
    """Owner, whether inheritance is off, and the entries of a permission list.

    Raises ValueError for anything not understood, which callers take as unsafe.
    """
    found = re.fullmatch(r"O:(S-[\d-]+|[A-Z]{2})(?:G:(?:S-[\d-]+|[A-Z]{2}))?"
                         r"D:([A-Z_]*)((?:\([^()]*\))*)(?:S:.*)?", text)
    if not found or "NO_ACCESS_CONTROL" in found[2]:
        raise ValueError("no usable permission list")
    aces = []
    for entry in re.findall(r"\(([^()]*)\)", found[3]):
        parts = entry.split(";")
        if len(parts) != 6 or parts[0] not in ("A", "D"):
            raise ValueError("an entry of an unknown kind")
        flags, rights = parts[1], parts[2]
        if rights.lower().startswith("0x"):
            mask = int(rights, 16)
        else:
            mask = 0
            for i in range(0, len(rights), 2):
                if rights[i:i + 2] not in _RIGHTS:
                    raise ValueError("an unknown right")
                mask |= _RIGHTS[rights[i:i + 2]]
        aces.append(Ace(parts[0] == "A", "IO" in re.findall("..", flags), mask, parts[5]))
    return found[1], "P" in found[2].replace("AI", "").replace("AR", ""), aces


def can_be_changed(sddl: str, swap_only: bool = False) -> bool:
    """Could an ordinary program change what is in the folder? True if unsure."""
    try:
        owner, _, aces = parse_sddl(sddl)
    except ValueError:
        return True
    if owner not in CODE_OWNERS:
        return True
    for ace in aces:
        # CO stands for whoever makes a file later; who can is settled above
        if not ace.allow or ace.who in CODE_OWNERS or ace.who == "CO" or (swap_only and ace.inherit_only):
            continue
        if ace.mask & (SWAP if swap_only else WRITE):
            return True
    return False


def is_locked(sddl: str) -> bool:
    """Owned by Windows or administrators, nothing inherited, nobody else writes."""
    try:
        owner, protected, aces = parse_sddl(sddl)
    except ValueError:
        return False
    return owner in STATE_OWNERS and protected and not any(
        ace.allow and ace.who not in STATE_OWNERS and ace.mask & WRITE for ace in aces)


def locked_sddl(sid: str) -> str:
    """Administrators and SYSTEM: everything. The owner of the PC: read. Nobody else."""
    if not re.fullmatch(r"S-1-[\d-]+", sid):
        raise SetupError("Windows gave no usable account")
    return f"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;{sid})"


# ----------------------------------------------------------- asking Windows
def _dll(name: str) -> Any:
    return ctypes.WinDLL(name, use_last_error=True, winmode=0x800)     # type: ignore[attr-defined,unused-ignore]


def _failed(what: str, code: int | None = None) -> SetupError:
    number = ctypes.get_last_error() if code is None else code     # type: ignore[attr-defined,unused-ignore]
    return SetupError(f"{what} (Windows error {number})")


_OWNER, _DACL, _UNPROTECTED = 0x1, 0x4, 0x20000000


def sddl_of(path: Path) -> str:
    """The owner and permissions of `path`; empty if they cannot be read."""
    _next(path)
    advapi, kernel = _dll("advapi32"), _dll("kernel32")
    descriptor, text = ctypes.c_void_p(), ctypes.c_void_p()
    if advapi.GetNamedSecurityInfoW(ctypes.c_wchar_p(str(path)), 1, _OWNER | _DACL, None, None, None, None,
                                    ctypes.byref(descriptor)):
        return ""
    try:
        if not advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW(
                descriptor, 1, _OWNER | _DACL, ctypes.byref(text), None):
            return ""
        return ctypes.wstring_at(text.value or 0)
    finally:
        kernel.LocalFree(descriptor)
        kernel.LocalFree(text)


def readers(sddl: str) -> set[str]:
    """Who may read, besides Windows and administrators. Raises ValueError if that cannot be told."""
    return {ace.who for ace in parse_sddl(sddl)[2] if ace.allow and ace.who not in STATE_OWNERS}


def read_by_others(path: Path, sid: str) -> bool:
    """May an account other than `sid` read `path`, and so have kept a copy of a key in it?"""
    try:
        # by way of Windows, which has short names for some accounts
        return bool(readers(sddl_of(path)) - readers(_same_words(locked_sddl(sid))))
    except ValueError:
        return True


def _same_words(sddl: str) -> str:
    """A permission list the way Windows writes it."""
    advapi, kernel = _dll("advapi32"), _dll("kernel32")
    descriptor, text = _descriptor(sddl), ctypes.c_void_p()
    try:
        advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor, 1, _OWNER | _DACL,
                                                                    ctypes.byref(text), None)
        return ctypes.wstring_at(text.value or 0) if text.value else ""
    finally:
        kernel.LocalFree(descriptor)
        kernel.LocalFree(text)


def _descriptor(sddl: str) -> ctypes.c_void_p:
    out = ctypes.c_void_p()
    if not _dll("advapi32").ConvertStringSecurityDescriptorToSecurityDescriptorW(
            ctypes.c_wchar_p(sddl), 1, ctypes.byref(out), None):
        raise _failed("could not prepare the permissions")
    return out


class _Attributes(ctypes.Structure):
    _fields_ = [("length", wintypes.DWORD), ("descriptor", ctypes.c_void_p), ("inherit", wintypes.BOOL)]


# Administrators, SYSTEM and whoever makes the folder: everything. Nobody else.
PRIVATE = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;OW)"


def make_locked(path: Path, sid: str) -> None:
    make_folder(path, locked_sddl(sid))


def make_folder(path: Path, sddl: str) -> None:
    """Create `path` with its permissions in one step. Fails if it is there."""
    descriptor = _descriptor(sddl)
    try:
        attributes = _Attributes(ctypes.sizeof(_Attributes), descriptor, False)
        if not _dll("kernel32").CreateDirectoryW(ctypes.c_wchar_p(str(path)), ctypes.byref(attributes)):
            raise _failed(f"could not create {path}")
    finally:
        _dll("kernel32").LocalFree(descriptor)


def set_locked(path: Path, sid: str) -> None:
    _next(path)
    descriptor = _descriptor(locked_sddl(sid))
    try:
        if not _dll("advapi32").SetFileSecurityW(ctypes.c_wchar_p(str(path)), _OWNER | _DACL, descriptor):
            raise _failed(f"could not lock down {path}")
    finally:
        _dll("kernel32").LocalFree(descriptor)


def inherit(path: Path) -> None:
    """Drop the entry's own permissions, so that it has those of its folder."""
    _next(path)
    advapi, kernel = _dll("advapi32"), _dll("kernel32")
    descriptor = _descriptor("O:BAD:")
    owner, acl = ctypes.c_void_p(), ctypes.c_void_p()
    given = wintypes.BOOL()
    try:
        advapi.GetSecurityDescriptorOwner(descriptor, ctypes.byref(owner), ctypes.byref(given))
        advapi.GetSecurityDescriptorDacl(descriptor, ctypes.byref(given), ctypes.byref(acl), ctypes.byref(given))
        code = advapi.SetNamedSecurityInfoW(ctypes.c_wchar_p(str(path)), 1, _OWNER | _DACL | _UNPROTECTED,
                                            owner, None, acl, None)
        if code:
            raise _failed(f"could not reset the permissions of {path}", code)
    finally:
        kernel.LocalFree(descriptor)


def _own_account() -> str:
    """DOMAIN\\name of the account this runs as, from Windows and not from variables."""
    buffer, size = ctypes.create_unicode_buffer(512), wintypes.ULONG(512)
    if not _dll("secur32").GetUserNameExW(2, buffer, ctypes.byref(size)):       # NameSamCompatible
        raise _failed("could not ask Windows which account this is")
    return buffer.value


def desktop_account() -> tuple[str, str]:
    """(name, SID) of whoever is signed in at this desktop.

    The installer may have been approved with another administrator's password,
    but the program must belong to the person who will use it.
    """
    wts, advapi, kernel = _dll("wtsapi32"), _dll("advapi32"), _dll("kernel32")
    parts = []
    for what in (7, 5):                                   # WTSDomainName, WTSUserName
        text, size = ctypes.c_void_p(), wintypes.DWORD()
        if not wts.WTSQuerySessionInformationW(None, -1, what, ctypes.byref(text), ctypes.byref(size)):
            raise _failed("could not ask Windows who is signed in")
        parts.append(ctypes.wstring_at(text.value or 0))
        wts.WTSFreeMemory(text)
    name = "\\".join(part for part in parts if part)
    if not parts[1]:                                      # no desktop, as in a scripted install
        name = _own_account()
    sid = ctypes.create_string_buffer(256)
    size, domain_size, kind = wintypes.DWORD(256), wintypes.DWORD(256), wintypes.DWORD()
    domain = ctypes.create_unicode_buffer(256)
    text = ctypes.c_void_p()
    if not advapi.LookupAccountNameW(None, ctypes.c_wchar_p(name), sid, ctypes.byref(size), domain,
                                     ctypes.byref(domain_size), ctypes.byref(kind)) \
            or not advapi.ConvertSidToStringSidW(sid, ctypes.byref(text)):
        raise _failed("could not look up the signed-in account")
    try:
        return name, ctypes.wstring_at(text.value or 0)
    finally:
        kernel.LocalFree(text)


def look_up(who: str) -> tuple[str, str] | None:
    """(name, SID) of an account that a permission list names, in full or with one of
    Windows' two-letter names. None if it is a group, or an account that is gone."""
    advapi, kernel = _dll("advapi32"), _dll("kernel32")
    sid, text = ctypes.c_void_p(), ctypes.c_void_p()
    if not advapi.ConvertStringSidToSidW(ctypes.c_wchar_p(who), ctypes.byref(sid)):
        return None
    try:
        name, domain = ctypes.create_unicode_buffer(256), ctypes.create_unicode_buffer(256)
        size, domain_size, kind = wintypes.DWORD(256), wintypes.DWORD(256), wintypes.DWORD()
        if not advapi.LookupAccountSidW(None, sid, name, ctypes.byref(size), domain, ctypes.byref(domain_size),
                                        ctypes.byref(kind)) or kind.value != 1 \
                or not advapi.ConvertSidToStringSidW(sid, ctypes.byref(text)):
            return None
        return f"{domain.value}\\{name.value}", ctypes.wstring_at(text.value or 0)
    finally:
        kernel.LocalFree(sid)
        kernel.LocalFree(text)


def owner_of(state: Path) -> tuple[str, str] | None:
    """(name, SID) of the account a state folder belongs to: the one that may read it.

    Only if the folder is locked down, so that an administrator has said so. The
    tasks name an account too, but any account can make a task with our name.
    """
    if not locked(state):
        return None
    found = {account for account in map(look_up, readers(sddl_of(state))) if account}
    return found.pop() if len(found) == 1 else None


_FOLDERS = {"ProgramData": 0x23, "System": 0x25, "ProgramFiles": 0x26}


def _folder(name: str) -> Path:
    """One of Windows' own folders, as Windows says and not as a variable does."""
    buffer = ctypes.create_unicode_buffer(260)
    if _dll("shell32").SHGetFolderPathW(None, _FOLDERS[name], None, 0, buffer) or not buffer.value:
        raise SetupError(f"Windows did not say where its {name} folder is")
    return Path(buffer.value)


def _tool(*args: str) -> subprocess.CompletedProcess[str]:
    """One of Windows' own programs, by its full path. They write in the code page of the command prompt."""
    return subprocess.run([str(_folder("System") / args[0]), *args[1:]], capture_output=True, encoding="oem",
                          errors="replace", timeout=120, stdin=subprocess.DEVNULL, creationflags=0x08000000,
                          check=False)


# ------------------------------------------------------------- files, safely
HELD_SECONDS = 30.0             # so long one step with a file may take
_WAITS = "held-file"
_work = threading.local()
_Got = TypeVar("_Got")


class _Steps:
    """The file that a piece of work is at. Once nobody waits for the work any more it takes no further step."""

    def __init__(self, first: Path) -> None:
        self.at, self.taken, self.given_up = first, 0, False


def _next(path: Path) -> None:
    """Said before each step that a program which holds `path` could let wait. See in_time."""
    steps: _Steps | None = getattr(_work, "steps", None)
    if steps:
        if steps.given_up:
            raise Held(steps.at)
        steps.at, steps.taken = path, steps.taken + 1


def in_time(work: Callable[[Path], _Got], path: Path) -> _Got:
    """What `work` makes of `path`. Another program can hold a file so that whoever opens it, asks for its permissions,
    copies or deletes it waits until it lets go. FirewallMate is stopped meanwhile, so it is not waited for without
    end: Held names the file. A slow PC is no reason: only one step without an end is."""
    if sum(thread.name == _WAITS for thread in threading.enumerate()) >= 8:
        raise Held(path)                                  # so many wait already
    steps, got, problem = _Steps(path), list[_Got](), list[Exception]()

    def run() -> None:
        _work.steps = steps
        try:
            got.append(work(path))
        except Exception as exc:
            problem.append(exc)
    thread = threading.Thread(target=run, name=_WAITS, daemon=True)        # one that still waits ends with us
    thread.start()
    while thread.is_alive():
        before = steps.taken
        thread.join(HELD_SECONDS)
        if thread.is_alive() and steps.taken == before:
            steps.given_up = True
            raise Held(steps.at)
    if problem:
        raise problem[0]
    return got[0]


def is_link(path: Path) -> bool:
    """A symbolic link or a junction: neither is followed or trusted."""
    try:
        info = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & 0x400)


def locked(path: Path) -> bool:
    # Here and below the link first: whoever asks whether it is a folder goes where it leads, and that can be another
    # computer
    return not is_link(path) and path.is_dir() and is_locked(sddl_of(path))


def admin_only(path: Path) -> bool:
    """Only administrators can change `path`, or swap it or a folder above it."""
    return not is_link(path) and not can_be_changed(sddl_of(path)) and not any(
        can_be_changed(sddl_of(parent), swap_only=True) for parent in path.parents)


def changeable(folder: Path) -> Path | None:
    """The first thing in the program's folder that ordinary programs can change: a file can have permissions of its
    own, whatever those of its folder are. A link counts, because what it points to is not looked at."""
    safe: set[str] = set()                                # nearly all of them have the same
    # not used where the installer's own Python runs, and deleted later
    unused = [folder / name for name in ZIP_PYTHON] if Path(sys.prefix) != folder / ZIP_PYTHON[0] else []
    pending = [folder]
    while pending:
        _next(pending[-1])
        for entry in pending.pop().iterdir():
            if entry in unused:
                continue
            rights = sddl_of(entry)
            if is_link(entry) or (rights not in safe and can_be_changed(rights)):
                return entry
            safe.add(rights)
            if entry.is_dir():
                pending.append(entry)
    return None


def remove_tree(path: Path) -> None:
    """Delete a folder that only administrators can write. A link inside is
    removed as a link; what it points to is left alone."""
    _next(path)
    if is_link(path):
        os.rmdir(path) if path.is_dir() else path.unlink()
        return
    if not path.is_dir():
        return
    for entry in list(path.iterdir()):
        if entry.is_dir() or is_link(entry):
            remove_tree(entry)
        else:
            _next(entry)
            os.chmod(entry, stat.S_IWRITE)
            entry.unlink()
    _next(path)
    path.rmdir()


def move_aside(path: Path) -> Path:
    aside = path.with_name(f"{path.name}.set-aside-{datetime.now():%Y%m%d-%H%M%S}-{uuid.uuid4().hex[:8]}")
    _next(path)
    path.rename(aside)
    return aside


def copy_old_state(old: Path, new: Path) -> int:
    """Carry the state kept under the old name over; the old folder stays as it is.

    Both must be locked down. The key goes last: a copy that was cut short has
    none, which is how the next run knows to finish it.
    """
    if is_link(old) or not locked(old) or not locked(new):
        return 0
    copied = 0
    files = [f for f in old.iterdir() if f.is_file() and not is_link(f)]
    for file in sorted(files, key=lambda f: (f.name == KEY, f.name)):
        target = new / file.name
        if target.exists():
            continue
        half = new / (file.name + ".copying")
        _next(file)
        shutil.copyfile(file, half)
        _next(half)
        half.rename(target)
        copied += 1
    return copied


# What others could write to may hold lines that they made up. Each one says so from now on: at its end, because
# of two values with the same name the last one counts.
UNVERIFIED = ', "unverified": true}'
_ALERT = re.compile(r'\{(?=.*"ts": ?")(?=.*"kind": ?")(?=.*"severity": ?"(critical|warning|info)").*\}')


MOST_COPIED = 16 * 2**20


def copy_history(old: Path, new: Path) -> bool:
    """Only the alerts, as data and marked, from a folder that others could write."""
    copied = False
    if is_link(old):
        return copied
    for name in ("events.jsonl", "alerts.jsonl"):
        source, target = old / name, new / name
        with contextlib.suppress(OSError):
            if target.exists() or is_link(source):
                continue
            _next(source)
            with source.open("rb") as history:          # what is read counts: it can grow after somebody asked its size
                read = history.read(MOST_COPIED + 1)
            if len(read) > MOST_COPIED:
                continue
            lines = read.decode("utf-8", "replace").splitlines()
            marked = [line[:-1] + UNVERIFIED for line in lines if _ALERT.fullmatch(line)]
            kept = [line for line in marked if plain.row(line) is not None]
            if kept:
                _next(target)
                target.write_text("\n".join(kept) + "\n", encoding="utf-8", newline="\n")
                copied = True
    return copied


# --------------------------------------------------------------------- tasks
def task_xml(app: App, folder: Path, sid: str) -> str:
    trigger = "" if app.delay is None else (
        f"<LogonTrigger><Enabled>true</Enabled><UserId>{escape(sid)}</UserId><Delay>{app.delay}</Delay></LogonTrigger>")
    if app.every:                   # for as long as the account is signed in
        trigger = (f"<TimeTrigger><Repetition><Interval>{app.every}</Interval></Repetition>"
                   "<StartBoundary>2026-01-01T00:00:00</StartBoundary><Enabled>true</Enabled></TimeTrigger>")
    # what does its work and ends says itself what went wrong: it is not to be started again
    again = "" if app.limit != "PT0S" else (
        "\n    <RestartOnFailure><Interval>PT1M</Interval><Count>3</Count></RestartOnFailure>")
    # -E -s: the PYTHON* variables and the per-user packages are not ours
    arguments = f'-E -s "{folder / app.script}" {app.arguments}'.strip()
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>{escape(app.about)}</Description></RegistrationInfo>
  <Triggers>{trigger}</Triggers>
  <Principals><Principal id="Author"><UserId>{escape(sid)}</UserId><LogonType>InteractiveToken</LogonType>
    <RunLevel>{"HighestAvailable" if app.elevated else "LeastPrivilege"}</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <ExecutionTimeLimit>{app.limit}</ExecutionTimeLimit>{again}
  </Settings>
  <Actions Context="Author"><Exec>
    <Command>{escape(str(folder / "python" / "pythonw.exe"))}</Command>
    <Arguments>{escape(arguments)}</Arguments>
    <WorkingDirectory>{escape(str(folder))}</WorkingDirectory>
  </Exec></Actions>
</Task>
"""


def task_runs(name: str) -> str:
    """The definition of a task, or nothing if there is no such task."""
    answer = _tool("schtasks.exe", "/Query", "/TN", "\\" + name, "/XML")
    return answer.stdout if answer.returncode == 0 else ""


def our_task(name: str) -> bool:
    """Whether there is such a task and an administrator made it. Any account can make a task with one of our names,
    and stays in charge of it. What it starts says nothing about that: anybody can write the same into it."""
    said = in_time(sddl_of, _folder("System") / "Tasks" / name) if task_runs(name) else ""
    made_by = re.match(r"O:(S-[\d-]+|[A-Z]{2})", said)
    if not made_by or made_by[1] in STATE_OWNERS:
        return bool(made_by)
    account = look_up(made_by[1])
    return account is not None and account[1] == maker()


def _maybe_ours(name: str) -> bool:
    """The same, for what is to go on watching if something fails: a task that cannot be asked just now is no
    stranger's for that."""
    try:
        return our_task(name)
    except Held:
        return True


def maker() -> str:
    """To whom belongs what this process makes, as a SID. Those are the administrators; where Windows asks nobody for
    a yes, it can be the account itself, and then its tasks are not a stranger's."""
    advapi, token, text = _dll("advapi32"), wintypes.HANDLE(), ctypes.c_void_p()
    if not advapi.OpenProcessToken(ctypes.c_void_p(-1), 0x8, ctypes.byref(token)):      # to ask
        return ""
    try:
        found, size = (ctypes.c_void_p * 16)(), wintypes.DWORD()        # where the SID is, and then the SID
        if not (advapi.GetTokenInformation(token, 4, found, ctypes.sizeof(found), ctypes.byref(size))   # TokenOwner
                and advapi.ConvertSidToStringSidW(ctypes.c_void_p(found[0]), ctypes.byref(text))):
            return ""
        return ctypes.wstring_at(text.value or 0)
    finally:
        _dll("kernel32").CloseHandle(token)
        _dll("kernel32").LocalFree(text)


def old_tasks() -> list[str]:
    """The old program's tasks that are really its own: "Active Sessions
    Monitor" is a name something else could have."""
    return [name for name in OLD_TASKS if re.search(r"(sentinel_app|sessions_app|advisor)\.py", task_runs(name))]


def last_used(folder: Path, state: Path) -> float:
    """When `folder` was made or a file in `state` last written, whichever is
    later. A state folder that others could write says nothing."""
    info = folder.stat()
    last = float(getattr(info, "st_birthtime", info.st_ctime))
    _next(state)
    for file in state.iterdir() if locked(state) else ():
        with contextlib.suppress(OSError):                # a dashboard that still runs may replace it just now
            if file.is_file() and not is_link(file):
                last = max(last, file.stat().st_mtime)
    return last


def old_in_use(old: Path, old_data: Path, data: Path) -> bool:
    """The old program is the one that was used until now.

    Its tasks do not say so: any account can make a task with that name. Asked
    is only what administrators alone can make, its program folder and the locked
    state folders. A program folder that was left behind is older than the
    state of FirewallMate.
    """
    if not admin_only(old) or not (old / "sentinel_app.py").is_file():
        return False
    if not locked(data) or not (data / KEY).exists():
        return True                                       # FirewallMate was never used here
    return last_used(old, old_data) > last_used(data, data)


def register(app: App, folder: Path, sid: str) -> None:
    if task_runs(app.task) and not our_task(app.task):
        # Who made it could go on switching it off or deleting it. One of ours stays, for the way back after a failure.
        if not delete_task(app.task):
            raise SetupError(f"another account on this PC made a task named {app.task}, and it could not be deleted. "
                             "Delete it in Windows Task Scheduler and run the installer again")
        say(f"removed a task {app.task} that another account had made")
    definition = folder / "task.xml"
    definition.write_text(task_xml(app, folder, sid), encoding="utf-16")
    try:
        answer = _tool("schtasks.exe", "/Create", "/F", "/TN", "\\" + app.task, "/XML", str(definition))
        if answer.returncode:
            why = (answer.stderr or answer.stdout).strip()[:300]
            raise SetupError(f"could not register the task {app.task}: {why}")
    finally:
        definition.unlink(missing_ok=True)
    if not our_task(app.task):
        raise SetupError(f"the task {app.task} does not belong to the administrators of this PC, so another account "
                         "could switch FirewallMate off. Delete it in Windows Task Scheduler and run the installer "
                         "again")


def delete_task(name: str) -> bool:
    _tool("schtasks.exe", "/Delete", "/F", "/TN", "\\" + name)
    return not task_runs(name)


def start(name: str) -> bool:
    return _tool("schtasks.exe", "/Run", "/TN", "\\" + name).returncode == 0


def switch_off(tasks: list[str]) -> None:
    """Else they would start at the next sign-in. An installation that goes well registers them anew, switched on."""
    if not tasks:
        return
    say("FirewallMate was switched off. It does not watch this PC until it is installed again.")
    for name in tasks:
        if _tool("schtasks.exe", "/Change", "/TN", "\\" + name, "/DISABLE").returncode:
            say(f"NOT switched off: the task {name}. Switch it off in Windows Task Scheduler.")


# ----------------------------------------------------------------- processes
class _Process(ctypes.Structure):
    _fields_ = [("size", wintypes.DWORD), ("usage", wintypes.DWORD), ("pid", wintypes.DWORD),
                ("heap", ctypes.c_size_t), ("module", wintypes.DWORD), ("threads", wintypes.DWORD),
                ("parent", wintypes.DWORD), ("priority", wintypes.LONG), ("flags", wintypes.DWORD),
                ("name", wintypes.WCHAR * 260)]


class Program(NamedTuple):
    pid: int
    parent: int
    path: Path
    started: int


def _programs() -> list[Program]:
    """Every running Python and PowerShell, except this one."""
    kernel = _dll("kernel32")
    kernel.CreateToolhelp32Snapshot.restype = kernel.OpenProcess.restype = wintypes.HANDLE
    snapshot = wintypes.HANDLE(kernel.CreateToolhelp32Snapshot(0x2, 0))
    row, found = _Process(size=ctypes.sizeof(_Process)), []
    try:
        more = kernel.Process32FirstW(snapshot, ctypes.byref(row))
        while more:
            handle = None
            if row.name.lower() in ("python.exe", "pythonw.exe", "powershell.exe") and row.pid != os.getpid():
                handle = kernel.OpenProcess(0x1000, False, row.pid)
            if handle:
                buffer, size = ctypes.create_unicode_buffer(32768), wintypes.DWORD(32768)
                times = [wintypes.FILETIME() for _ in range(4)]
                if kernel.QueryFullProcessImageNameW(wintypes.HANDLE(handle), 0, buffer, ctypes.byref(size)) \
                        and kernel.GetProcessTimes(wintypes.HANDLE(handle), *map(ctypes.byref, times)):
                    began = times[0].dwHighDateTime << 32 | times[0].dwLowDateTime
                    found.append(Program(row.pid, row.parent, Path(buffer.value), began))
                kernel.CloseHandle(wintypes.HANDLE(handle))
            more = kernel.Process32NextW(snapshot, ctypes.byref(row))
    finally:
        kernel.CloseHandle(snapshot)
    return found


def is_ours(program: Path, folders: tuple[Path, ...]) -> bool:
    """A Python out of one of our own folders. (An environment's pythonw.exe
    starts a second one from elsewhere, which ends together with it.)"""
    where = str(program).lower()
    return any(where.startswith(str(folder / part).lower() + os.sep)
               for folder in folders for part in ("python", *ZIP_PYTHON))


def family(programs: list[Program], folders: tuple[Path, ...]) -> list[Program]:
    """Our Pythons and what they started. The PowerShell that reads the
    firewall outlives a dashboard that is ended, and its current folder, the
    program's, cannot be deleted until it is gone too. A process number can be
    used again, so a child must be younger than its parent."""
    found = [p for p in programs if is_ours(p.path, folders)]
    for parent in found:                                  # grows while it is walked
        found += [p for p in programs if p.parent == parent.pid and p.started >= parent.started and p not in found]
    return found


def _privilege(name: str, on: bool) -> bool:
    """Switch a right on or off that this process was given: Windows leaves most of an administrator's off."""
    advapi, token = _dll("advapi32"), wintypes.HANDLE()
    if not advapi.OpenProcessToken(ctypes.c_void_p(-1), 0x28, ctypes.byref(token)):     # to ask, and to switch
        return False
    try:
        wanted = (wintypes.DWORD * 4)(1, 0, 0, 2 if on else 0)          # one right, its number in two halves, its state
        return bool(advapi.LookupPrivilegeValueW(None, ctypes.c_wchar_p(name), ctypes.byref(wanted, 4))
                    and advapi.AdjustTokenPrivileges(token, False, wanted, 0, None, None)
                    and not ctypes.get_last_error())      # type: ignore[attr-defined,unused-ignore]
    finally:
        _dll("kernel32").CloseHandle(token)


def _still_there(program: Program) -> str:
    """What to close, for the owner: this one, and what started it if that still runs."""
    said = f"{program.path} (process {program.pid})"
    if 0 < alive.began(program.parent) <= program.started:
        by = window.Desktop().program(program.parent) or "a program that Windows does not name"
        said += f", started by {by} (process {program.parent})"
    return "".join(letter if letter.isprintable() else "?" for letter in said[:600])


def said_on_purpose(why: str = alive.SETUP) -> None:
    """Else the guard would start it again in the middle of an update, and the next start would say it was ended.
    With STARTED the update is over: what ends FirewallMate from then on is told."""
    with contextlib.suppress(OSError):                    # no version with a guard ran since the PC started
        alive.say_stopped(why)


def close_windows() -> None:
    """The dashboards' windows: a restart signs them out for good, and nobody wants to find them there after
    an update. They are asked to close and no more, and nothing about it may stop an update."""
    try:
        left = window.close_all()
        problem = f"{left} did not close" if left else ""
    except Exception as exc:
        problem = str(exc)
    if problem:                                           # for the installer's log, not for its last page
        print(f"the windows of the dashboards: {problem!a}", file=sys.stderr, flush=True)


def stop(folder: Path, old: Path) -> None:
    """End what runs. An update does it twice: the version before, just before its files are replaced, and then
    the new one, because older versions did not close their windows."""
    said_on_purpose()
    close_windows()
    kernel = _dll("kernel32")
    kernel.OpenProcess.restype = wintypes.HANDLE
    held: dict[int, tuple[Program, Any]] = {}             # a handle keeps the number from being used again

    def running() -> list[Program]:
        refused = []
        for program in family(_programs(), (folder, old)):
            if program.pid not in held:
                handle = kernel.OpenProcess(0x100001, False, program.pid)
                if handle:
                    held[program.pid] = program, wintypes.HANDLE(handle)
                else:
                    refused.append(program)
        return refused + [program for program, handle in held.values() if kernel.WaitForSingleObject(handle, 0)]
    # without it whoever starts a copy can say that nobody may end it
    _privilege("SeDebugPrivilege", True)
    try:
        running()                                         # who belongs together is known only while they all run
        for name in [app.task for app in EVERY] + old_tasks():
            _tool("schtasks.exe", "/End", "/TN", "\\" + name)
        for attempt in range(20):
            left = running()
            if not left:
                break
            if attempt >= 4:                              # two seconds to end by themselves
                for _, handle in held.values():
                    kernel.TerminateProcess(handle, 1)
            time.sleep(0.5)
        else:
            raise SetupError("the running copy could not be stopped; restart the PC and try again. "
                             f"Still running: {'; '.join(map(_still_there, left[:3]))}")
    finally:
        _privilege("SeDebugPrivilege", False)
        for _, handle in held.values():
            kernel.CloseHandle(handle)
    # Windows keeps an event session after the program that opened it has ended.
    for name in (NAME, OLD_NAME):
        _tool("logman.exe", "stop", f"{name}-connections-5055", "-ets")


# ------------------------------------------------------------------- install
def prepare_state(data: Path, old_data: Path, sid: str, in_use: bool) -> None:
    """`in_use`: what old_in_use() says. A folder of the old program that was left
    behind does not count, or each update would bring its old state back."""
    if in_use and locked(old_data) and locked(data) and (data / KEY).exists():
        # both have been used, and the old program was the one in use until now
        kept = move_aside(data)
        say(f"{MOVED}ZeroTier Sentinel was the one used last, so its history, trusted list and settings count now. "
            f"Those of FirewallMate are kept in {kept.parent} as {kept.name}")
    aside = None
    if not locked(data):
        if is_link(data) or data.exists():
            aside = move_aside(data)
            say(f"{MOVED}others could have written to {data}, so nothing in it can be trusted. "
                f"It is now called {aside.name}")
        make_locked(data, sid)
        if not locked(data) or any(data.iterdir()):
            raise SetupError(f"{data} could not be created as a new, empty, locked-down folder")
    used = (data / KEY).exists()        # asked before the keys go: a folder in use takes nothing old over
    if read_by_others(data, sid):
        new_keys(data)
    if not used:
        count = copy_old_state(old_data, data)
        if count:
            say(f"carried over {count} file(s) from ZeroTier Sentinel: history, trusted list, access key and settings")
            if read_by_others(old_data, sid):
                new_keys(data)
    sources = [aside] if aside else []
    if in_use and not is_link(old_data) and old_data.is_dir() and not locked(old_data):
        sources.append(old_data)
    for source in sources:
        if copy_history(source, data):
            say(f"carried over the alert history from {source}, marked as unverified: others could write there")
    set_locked(data, sid)
    _same_as_its_folder(data)


def _same_as_its_folder(data: Path) -> None:
    """Everything in the state folder has the permissions of the folder, and can be read."""
    pending = [data]
    while pending:
        _next(pending[-1])
        for entry in list(pending.pop().iterdir()):
            if is_link(entry):
                say(f"NOTE: {entry} is a link; it was left alone and is not used")
                continue
            inherit(entry)
            if entry.is_dir():
                pending.append(entry)
            else:
                _next(entry)
                with entry.open("rb"):                    # unreadable state would be lost state
                    pass


def new_keys(data: Path) -> None:
    """Another account may have kept a copy of the keys here: they must open nothing any more."""
    for name in KEYS:
        _next(data / name)
        (data / name).unlink(missing_ok=True)
    say("another Windows account could read the access key until now, so a new one is made at the next start")


def remove_old_program(old: Path) -> None:
    for name in old_tasks():
        say(f"removed the task {name}" if delete_task(name) else
            f"NOT removed: the task {name}. Delete it in Task Scheduler, or two copies will start.")
    # Its shortcuts are on the desktop of the account, a folder that ordinary
    # programs control: ztmon/open.py removes them, without administrator rights.
    if old.is_dir():                                      # FirewallMate is in place: nothing here must stop it
        try:
            if not in_time(admin_only, old):
                say(f"NOT removed: ordinary programs can change {old}. Delete it yourself.")
                return
        except Held as exc:
            say(f"NOT removed: {old} (another program holds {exc.path}). Delete it yourself.")
            return
        problem = _removed_soon(old)
        say(f"NOT removed completely: {old} ({problem}). Delete it yourself." if problem else f"removed {old}")


def _removed_soon(path: Path) -> str:
    """Delete a folder, with patience: the small programs that the old dashboard had started outlive it for a
    moment, and a folder that is somebody's current one cannot be deleted. Says what was in the way at the end."""
    for wait in (0.5,) * 20 + (0,):                       # ten seconds
        try:
            in_time(remove_tree, path)
            return ""
        except Held as exc:                               # that took long enough
            return f"another program holds {exc.path}"
        except OSError as exc:
            problem = f"{exc.strerror}: {exc.filename}" if exc.filename else str(exc.strerror)
        time.sleep(wait)
    return problem


def must_be_ours(folder: Path) -> None:
    """Nothing that ordinary programs can change may run as administrator."""
    for part in (folder, folder / "python", folder / "python" / "pythonw.exe"):
        if not admin_only(part):
            raise Loose(f"ordinary programs can change {part}, so it must not run as administrator")
    loose = changeable(folder)
    if loose:
        raise Loose(f"ordinary programs can change {loose}, and FirewallMate, which runs as administrator, could "
                    "load it. Delete it and run the installer again.")


def install(folder: Path, advisor: bool | None = None) -> None:
    """`advisor`: whether the owner wants the AI helper. None if nobody was asked, then it stays as it is."""
    data = _folder("ProgramData")
    old = _folder("ProgramFiles") / OLD_NAME
    if folder != _folder("ProgramFiles") / NAME:
        raise SetupError(f"FirewallMate must be in {_folder('ProgramFiles') / NAME}")
    before = [app.task for app in EVERY if _maybe_ours(app.task)]
    old_alone = APPS[0].task not in before and bool(old_tasks())          # only for what is started after a failure
    in_use = False
    # The installer has stopped the version before by now, so whatever fails from here on has to start it again.
    try:
        in_use = in_time(lambda path: old_in_use(path, data / OLD_NAME, data / NAME), old)
        in_time(must_be_ours, folder)
        account, sid = desktop_account()
        # An update stays with whom the program belongs to, whoever is at the desktop now
        owner = in_time(owner_of, data / OLD_NAME) if in_use else None
        if not owner and APPS[0].task in before:
            owner = in_time(owner_of, data / NAME)
        if owner and owner[1] != sid:
            say(f"{STAYS}{owner[0]}: it watches while that account is signed in, and only that account can open it. "
                f"To give it to {account}, uninstall it first and then install it again.")
            account, sid = owner
        say(f"for account {account}")
        if advisor is None:
            advisor = our_task(OLD_TASKS[2]) or our_task(ADVISOR.task)
        stop(folder, old)
        in_time(lambda path: prepare_state(path, data / OLD_NAME, sid, in_use), data / NAME)
        for app in EVERY if advisor else WATCHED:
            register(app, folder, sid)
            say(f"task {app.task}: "
                f"{'every five minutes' if app.every else 'on demand' if app.delay is None else 'starts at sign-in'}")
    except BaseException as why:
        # What watched until now goes on watching, and only that: tasks of both
        # would start two copies at the next sign-in.
        loose = isinstance(why, Loose)
        if loose:
            switch_off(before)
        for app in EVERY:
            if app.task not in before and task_runs(app.task):
                delete_task(app.task)
        if in_use or old_alone:
            helper = _maybe_ours(OLD_TASKS[2])
            if _maybe_ours(OLD_TASKS[0]) and start(OLD_TASKS[0]):
                say("ZeroTier Sentinel was started again")
            if helper:
                start(OLD_TASKS[2])
        elif not loose and APPS[0].task in before:
            said_on_purpose(alive.STARTED)
            if start(APPS[0].task):
                say("FirewallMate was started again")
            if ADVISOR.task in before:                    # it was stopped too, and stayed off until the next sign-in
                start(ADVISOR.task)
        raise
    remove_old_program(old)
    if not advisor and task_runs(ADVISOR.task):
        say(f"removed the task {ADVISOR.task}" if delete_task(ADVISOR.task) else
            f"NOT removed: the task {ADVISOR.task}. Delete it in Task Scheduler if you do not want the AI helper.")
    for unused in [folder / name for name in ZIP_PYTHON]:
        problem = _removed_soon(unused) if unused.is_dir() else ""         # this must not stop it either
        if problem:
            say(f"NOT removed completely: {unused} ({problem}). Delete it yourself.")
    # Its setup.ps1 too: an old one uninstalls this version without a word about what stays on the PC
    earlier = folder / "setup.ps1"
    with contextlib.suppress(OSError, Held):
        in_time(lambda path: path.unlink(missing_ok=True), earlier)
    if earlier.exists():
        say(f"NOT removed: {earlier}. Delete it yourself.")
    said_on_purpose(alive.STARTED)
    if not start(APPS[0].task):
        say("it could not be started now; it starts when you next sign in")
    elif advisor:
        start(ADVISOR.task)
    say("installed")


# ----------------------------------------------------------------- uninstall
def _our_block(ident: str, name: str, parts: list[str]) -> bool:
    """The same question as Test-OurBlock in ztmon/block.py, asked of a rule as Windows writes it down."""
    if ident.startswith(RULE_MARK):
        return True
    there = [part[4:] for part in parts if part.startswith(("RA4=", "RA6="))]
    numbered = re.fullmatch(r"\{[0-9A-Fa-f-]{36}\}", ident)
    if not numbered or not {"Dir=In", "Action=Block"} <= set(parts) or len(there) != 1:
        return False
    try:
        return ipaddress.ip_address(there[0]) == ipaddress.ip_address(name.rpartition(" ")[2])
    except ValueError:
        return False


def block_rules(rules: list[tuple[str, str]]) -> tuple[list[str], list[str]]:
    """What the block rules of this program are called, out of Windows' list. Then what others with such a name
    are called, also if there is one of ours with the same: what deletes rules here goes by that name alone."""
    names: dict[str, bool] = {}
    for ident, value in rules:
        parts = value.split("|")
        name = next((part[5:] for part in parts if part.startswith("Name=")), "")
        if name.startswith(RULE_NAMES):
            names[name] = _our_block(ident, name, parts) and names.get(name, True)
    return sorted(name for name in names if names[name]), sorted(name for name in names if not names[name])


def renamed_blocks(rules: list[tuple[str, str]]) -> list[str]:
    """What block rules of this program are called now that somebody gave another name. They still block. They are
    only named to the owner: what deletes rules here goes by the name, and by now that can be the name of any rule."""
    names = []
    for ident, value in rules:
        name = next((part[5:] for part in value.split("|") if part.startswith("Name=")), "")
        if ident.startswith(RULE_MARK) and not name.startswith(RULE_NAMES):
            names.append(re.sub(r"[^\x20-\x7e]", "?", name)[:100] or ident)
    return sorted(names)


def _firewall_rules() -> list[tuple[str, str]]:
    import winreg
    path = r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules"
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
        rows = [winreg.EnumValue(key, i) for i in range(winreg.QueryInfoKey(key)[1])]
    return [(str(row[0]), str(row[1])) for row in rows]


def switched_off(state: Path) -> list[str]:
    """What to tell the owner about firewall rules that were switched off with
    this program. They stay off: nothing is let in here unchecked."""
    names, unread = [], []
    for file, key in (("firewall-off.json", "off"), ("harden-log.json", "disabled")):
        try:
            for row in plain.loads(in_time(lambda path: path.read_text(encoding="utf-8-sig"), state / file))[key]:
                names.append(re.sub(r"[^\x20-\x7e]", "?", str(row.get("displayName") or row.get("name")))[:100])
        except FileNotFoundError:
            pass
        except (Held, OSError, ValueError, AttributeError, TypeError, LookupError):
            unread.append(file)
    said = [f"The record of firewall rules switched off with FirewallMate ({' and '.join(unread)}) could not be read.",
            "Some may still be off. Look for them in Windows Defender Firewall."] if unread else []
    if not names:
        return said
    more = [f"  and {len(names) - 15} more"] if len(names) > 15 else []
    return [f"{len(names)} firewall rule(s) switched off with FirewallMate stay off:",
            *(f"  {name}" for name in names[:15]), *more,
            "Switch them on in Windows Defender Firewall if you want them.", *said]


def remove_workplaces(data: Path) -> None:
    """Folders of the AI helper that are there because it was ended while it was answering. Any account can make such
    a folder there, so what is in one is not ours to delete."""
    held = False                                          # one is enough: there may be many, each with its wait
    for work in sorted(data.glob(WORKPLACES)):
        try:
            if not held:
                in_time(os.rmdir, work)                   # only if it is empty; of a link only the link
                continue
        except Held:
            held = True
        except OSError:
            pass
        say(f"NOT removed: {work}, a folder that the AI helper worked in. Delete it yourself.")


def uninstall(folder: Path, purge: bool) -> None:
    """Everything except the program's own files, which the uninstaller removes.
    What it prints is shown to the owner."""
    old, data = _folder("ProgramFiles") / OLD_NAME, _folder("ProgramData")
    stop(folder, folder)                                  # an old copy is not ours to stop here
    for app in EVERY:
        if task_runs(app.task) and not delete_task(app.task):
            raise SetupError(f"could not remove the task {app.task}")
    alive.Board().remove()
    for line in switched_off(data / NAME):
        say(line)
    say("If you used the AI helper: its settings, and the Claude API key if you stored one, stay in "
        rf"%APPDATA%\{NAME} (before 2.0: %APPDATA%\{OLD_NAME}) of your Windows account. Delete that folder "
        "if you want them gone, and delete the key in the Claude Console as well.")
    say(rf"The dashboards' own browser profile, if there is one, stays in %LOCALAPPDATA%\{NAME} (before 2.0: "
        rf"%LOCALAPPDATA%\{OLD_NAME}) of your Windows account. Delete that folder if you want it gone.")
    if not purge:
        rules = _firewall_rules()
        blocks, _ = block_rules(rules)
        for name in renamed_blocks(rules):
            say(f"The firewall rule {name} stays as well. It is a block that you added, and was given this name since.")
        if blocks:
            say(f"{len(blocks)} block(s) you added stay ACTIVE in Windows Firewall. To lift them, delete the rules "
                "called 'FirewallMate Block' or 'ZTSentinel Block' in Windows Defender Firewall.")
        say(f"The alert history and the trusted list stay in {data / NAME}.")
        remove_workplaces(data)
        return
    for state in (data / NAME, data / OLD_NAME):
        if state.name == OLD_NAME and old.is_dir():
            continue                                      # that program is still installed
        try:
            safe = in_time(locked, state)
        except Held as exc:                               # nothing watches any more, so the rest must still be done
            say(f"NOT removed: {state} (another program holds {exc.path}). Delete it yourself.")
            continue
        if safe:
            problem = _removed_soon(state)
            if problem:
                say(f"NOT removed completely: {state} ({problem}). Delete it yourself.")
        elif is_link(state) or state.exists():
            say(f"NOT removed: {state} is not locked down, so what is in it may be links. Delete it yourself.")
    for name in block_rules(_firewall_rules())[0]:
        _tool("netsh.exe", "advfirewall", "firewall", "delete", "rule", f"name={name}")
    left, others = block_rules(_firewall_rules())
    for name in left:
        say(f"NOT removed: the firewall rule {name}. Delete it in Windows Defender Firewall.")
    for name in others:
        say(f"NOT removed: the firewall rule {name}. FirewallMate did not make every rule with this name, or one was "
            "changed since. Look at it in Windows Defender Firewall.")
    for name in renamed_blocks(_firewall_rules()):
        say(f"NOT removed: the firewall rule {name}. It is a block that you added, and was given this name since. "
            "Delete it in Windows Defender Firewall.")
    for aside in sorted(data.glob("*.set-aside-*")):
        if aside.name.startswith((NAME + ".", OLD_NAME + ".")):
            say(f"NOT removed: {aside}, an earlier state folder. Delete it yourself.")
    remove_workplaces(data)


def main() -> int:
    parser = argparse.ArgumentParser(description="Used by the FirewallMate installer. Not for running by hand.")
    what = parser.add_mutually_exclusive_group(required=True)
    for name in ("install", "stop", "close", "uninstall"):
        what.add_argument(f"--{name}", action="store_true")
    parser.add_argument("--purge", action="store_true", help="with --uninstall: also the history, settings and blocks")
    parser.add_argument("--advisor", action="store_true", help="with --install: also the AI helper")
    parser.add_argument("--no-advisor", action="store_true",
                        help="with --install: not the AI helper, even if it is there")
    args = parser.parse_args()
    folder = Path(__file__).resolve().parent.parent
    try:
        if not ctypes.windll.shell32.IsUserAnAdmin():     # type: ignore[attr-defined,unused-ignore]
            raise SetupError("this needs administrator rights")
        if args.install:
            install(folder, True if args.advisor else False if args.no_advisor else None)
        elif args.stop:
            stop(folder, _folder("ProgramFiles") / OLD_NAME)
        elif args.close:                                  # setup.ps1, which stops the rest by itself
            said_on_purpose()
            close_windows()
        else:
            uninstall(folder, args.purge)
    except (SetupError, OSError, subprocess.SubprocessError) as exc:
        say(f"stopped: {exc}")
        return 1
    return 0


if __name__ == "__main__":
    for output in (sys.stdout, sys.stderr):         # Inno Setup reads UTF-8, whatever the code page of this PC is
        output.reconfigure(encoding="utf-8", errors="backslashreplace")     # type: ignore[union-attr]
    sys.exit(main())
