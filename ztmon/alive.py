"""Does FirewallMate run? So that it is started again when it does not, and says when it did not watch.

Two programs use this. The dashboard gives a sign of life every few seconds. The guard, a task that Windows starts
every five minutes and that ends at once if all is well, starts the dashboard if it does not run, and ends it first if
it runs but has given no sign for minutes: a program can stand still as a whole, and then nothing in it can notice.

The signs are kept in a key of the registry that only administrators can write. Not in a file: any program may open a
file that it may read, and while it holds it nobody else can write to it. It could make a FirewallMate that is well look
like one that stands still. Windows keeps the key in memory only, so a restart of the PC leaves nothing of it.
"""
from __future__ import annotations

import contextlib
import ctypes
import os
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from ctypes import wintypes
from typing import IO, Any, NamedTuple

if sys.platform == "win32":
    import winreg

KEY = r"SOFTWARE\FirewallMate running"
TASK = "FirewallMate"
# SYSTEM and administrators: everything. Every account: read. Whoever made the key: no more than that.
RIGHTS = "D:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;BU)(A;;KR;;;OW)"
BEAT = 20.0                     # seconds between two signs of life
STILL = 300.0                   # without one for so long it may stand still...
GRACE = 100.0                   # ...and does if none comes in this time either. A PC that slept needs a moment
SIGN_IN = 180.0                 # so long after the sign-in it is Windows that starts it
BY_SETUP = 900.0                # the longest that an update takes
AGAIN = 86_400.0                # that it cannot be started is told again after so long
MOST_GAPS = 5                   # that were not told yet
SETUP, OWNER = "setup", "owner"         # who stopped it on purpose
STARTED = "started"                     # an update or a restart is over, and has just started it
# That it does not run then is no surprise for so long. After the owner stopped it: until the next sign-in
MEANT = {SETUP: BY_SETUP, STARTED: SIGN_IN}


class Gap(NamedTuple):
    """From when to when nobody watched, as Unix times, and whether it stood still instead of being stopped.
    `never`: there was no sign of it since the owner signed in."""
    since: float
    until: float
    stood: bool
    never: bool = False

    def __str__(self) -> str:
        return f"{self.since} {self.until} {self.stood:d} {self.never:d}"


# ----------------------------------------------------------------- the key
class _Attributes(ctypes.Structure):
    _fields_ = [("length", wintypes.DWORD), ("descriptor", ctypes.c_void_p), ("inherit", wintypes.BOOL)]


def _dll(name: str) -> Any:
    return ctypes.WinDLL(name, use_last_error=True, winmode=0x800)      # type: ignore[attr-defined,unused-ignore]


class Board:
    """The few words that are kept. Where the key cannot be had, for want of rights, there are none."""

    def __init__(self, root: int | None = None, path: str = KEY, rights: str = RIGHTS) -> None:
        self.root, self.path, self.rights = winreg.HKEY_LOCAL_MACHINE if root is None else root, path, rights

    def read(self) -> dict[str, str]:
        found = {}
        with contextlib.suppress(OSError), winreg.OpenKey(self.root, self.path) as key:
            for n in range(winreg.QueryInfoKey(key)[1]):
                name, value, kind = winreg.EnumValue(key, n)
                if kind == winreg.REG_SZ:
                    found[name] = value
        return found

    def make(self) -> None:
        """The key, if there is none, with its rights in one step and in memory only."""
        api, descriptor, key = _dll("advapi32"), ctypes.c_void_p(), wintypes.HKEY()
        if not api.ConvertStringSecurityDescriptorToSecurityDescriptorW(self.rights, 1, ctypes.byref(descriptor), None):
            raise OSError(f"the rights could not be prepared (error {ctypes.get_last_error()})")
        try:
            given = _Attributes(ctypes.sizeof(_Attributes), descriptor, False)
            problem = api.RegCreateKeyExW(wintypes.HKEY(self.root), self.path, 0, None, 1, winreg.KEY_SET_VALUE,
                                          ctypes.byref(given), ctypes.byref(key), None)
        finally:
            _dll("kernel32").LocalFree(descriptor)
        if problem:
            raise OSError(f"the registry key could not be made (error {problem})")
        api.RegCloseKey(key)

    def write(self, **values: str | None) -> None:
        """Set these, and take away those that are None. Fails if there is no key."""
        with winreg.OpenKey(self.root, self.path, 0, winreg.KEY_SET_VALUE) as key:
            for name, value in values.items():
                if value is not None:
                    winreg.SetValueEx(key, name, 0, winreg.REG_SZ, value)
                    continue
                with contextlib.suppress(FileNotFoundError):
                    winreg.DeleteValue(key, name)

    def remove(self) -> None:
        with contextlib.suppress(OSError):
            winreg.DeleteKey(self.root, self.path)


# ---------------------------------------------------------- asking Windows
def signed_in() -> float:
    """When the account signed in here, as a Unix time. 0 if Windows does not say."""
    api, answer, size = _dll("wtsapi32"), ctypes.c_void_p(), wintypes.DWORD()
    if not api.WTSQuerySessionInformationW(None, wintypes.DWORD(0xFFFFFFFF), 24, ctypes.byref(answer),
                                           ctypes.byref(size)):
        return 0.0
    try:
        at = _Session.from_address(answer.value or 0).signed_in if size.value >= ctypes.sizeof(_Session) else 0
    finally:
        api.WTSFreeMemory(answer)
    return unix(at) if at > 0 else 0.0


class _Session(ctypes.Structure):
    _fields_ = [("numbers", wintypes.DWORD * 8), ("station", wintypes.WCHAR * 32), ("domain", wintypes.WCHAR * 17),
                ("user", wintypes.WCHAR * 21), ("connected", ctypes.c_int64), ("disconnected", ctypes.c_int64),
                ("last_input", ctypes.c_int64), ("signed_in", ctypes.c_int64), ("now", ctypes.c_int64)]


def unix(filetime: int) -> float:
    return filetime / 1e7 - 11644473600


def began(pid: int, end: bool = False, started: int = 0) -> int:
    """When this process started, 0 if it does not run. A number is used again, so `end` ends it only if it is the
    one that started then. One that has ended does not run, also while another program still has hold of it."""
    kernel = _dll("kernel32")
    kernel.OpenProcess.restype = wintypes.HANDLE
    handle = kernel.OpenProcess(0x101001 if end else 0x101000, False, pid)
    if not handle:
        return 0
    try:
        times = [wintypes.FILETIME() for _ in range(4)]
        if (kernel.WaitForSingleObject(wintypes.HANDLE(handle), 0) != 0x102
                or not kernel.GetProcessTimes(wintypes.HANDLE(handle), *map(ctypes.byref, times))):
            return 0
        at = times[0].dwHighDateTime << 32 | times[0].dwLowDateTime
        if end and at == started:
            kernel.TerminateProcess(wintypes.HANDLE(handle), 1)
            kernel.WaitForSingleObject(wintypes.HANDLE(handle), 10_000)
        return at
    finally:
        kernel.CloseHandle(wintypes.HANDLE(handle))


def put_here() -> float:
    """When this program was installed or updated, as a Unix time."""
    try:
        info = os.stat(__file__)
    except OSError:
        return 0.0
    return float(getattr(info, "st_birthtime", info.st_ctime))


def _number(words: dict[str, str], name: str) -> float:
    try:
        return float(words.get(name, ""))
    except ValueError:
        return 0.0


def _untold(words: dict[str, str]) -> list[Gap]:
    found = []
    for one in words.get("untold", "").split(";"):
        with contextlib.suppress(ValueError):
            since, until, stood, never = one.split()
            found.append(Gap(float(since), float(until), stood == "1", never == "1"))
    return found


def _runs(words: dict[str, str]) -> bool:
    pid, started = int(_number(words, "pid")), words.get("started", "")
    return pid > 0 and str(began(pid)) == started


# ---------------------------------------------------- what the dashboard does
class Sign:
    """The dashboard's sign of life."""

    def __init__(self, board: Board | None = None, clock: Callable[[], float] = time.time) -> None:
        self.board, self._clock = board or Board(), clock
        self._over = threading.Event()
        self._thread: threading.Thread | None = None
        self._where: IO[str] | None = None      # for the lines at which it stands still

    def begin(self, where: IO[str] | None = None) -> list[Gap]:
        """Give it from now on. Says when nobody watched, if that was not on purpose: since the last one, and earlier
        if the owner may not have been told. They stay written down until `told`: whoever ends it while it is about to
        say so would have only the last seconds told."""
        old, self._where = self.board.read(), where
        gaps = self._gaps(old)
        untold = {} if _runs(old) else {"untold": ";".join(map(str, gaps[-MOST_GAPS:])) or None}
        try:
            self.board.make()
            self.board.write(**self._mine(), seen=str(self._clock()), stopped=None, why=None, stood=None, **untold)
        except OSError:             # no administrator rights. The guard cannot tell either then, and only starts it
            return []
        self._where_it_stands()
        self._thread = threading.Thread(target=self._beat, name="sign-of-life", daemon=True)
        self._thread.start()
        return gaps

    def told(self) -> None:
        """The owner knows what `begin` said."""
        with contextlib.suppress(OSError):
            self.board.write(untold=None)

    def write_where(self, where: IO[str] | None) -> None:
        """Where it stands still goes into this file, begun anew. For one that `begin` could not wait for."""
        self._where = where
        if not self._over.is_set():
            self._where_it_stands()

    def _mine(self) -> dict[str, str]:
        return {"pid": str(os.getpid()), "started": str(began(os.getpid())), "signedIn": str(signed_in())}

    def _gaps(self, old: dict[str, str]) -> list[Gap]:
        if _runs(old):
            return []               # a second copy
        came, gap = signed_in(), self._gap(old)
        gaps = _untold(old) if old.get("signedIn") == str(came) else []
        if gap and gaps and gap.since - gaps[-1].until < STILL:         # it watched for a moment between the two
            before = gaps.pop()
            gap = Gap(min(before.since, gap.since), gap.until, before.stood and gap.stood, before.never)
        return [*gaps, *([gap] if gap else [])]

    def _gap(self, old: dict[str, str]) -> Gap | None:
        came, now = signed_in(), self._clock()
        seen = _number(old, "seen") if old.get("signedIn") == str(came) else 0.0
        if seen:
            # An update that took longer did not end well, or something ended the first start after it.
            why = old.get("why", "")
            meant = why != "" and now - _number(old, "stopped") < MEANT.get(why, float("inf"))
            return None if meant else Gap(seen, max(seen, now), "stood" in old)
        # Not one sign since the sign-in, and it is later than Windows starts it, or the guard had to: it was ended
        # before the first one, or did not start. Not told of the first start after it was installed, nor if it was
        # stopped on purpose since then, nor if Windows does not say when the sign-in was (0).
        if (max(put_here(), _number(old, "stopped")) < came
                and (came < _number(old, "tried") or now - came >= SIGN_IN)):
            return Gap(came, max(came, now), False, True)
        return None

    def _beat(self) -> None:
        mine = self._mine()
        while not self._over.wait(BEAT):
            with contextlib.suppress(Exception):        # a key that was deleted is made again
                self.beat(mine)

    def beat(self, mine: dict[str, str]) -> None:
        now, words = self._clock(), self.board.read()
        self._where_it_stands()
        if not words:
            self.board.make()
        if any(words.get(name) != value for name, value in mine.items()):       # a second copy was here
            self.board.write(**mine, why=None, stopped=None)
        elif words.get("why") and not 0 <= now - _number(words, "stopped") < BY_SETUP:
            self.board.write(why=None, stopped=None)    # it was to be stopped, and still runs
        # not in `begin`: one that ends again before its second sign of life does not count as started
        self.board.write(seen=str(now), tried=None, told=None)

    def _where_it_stands(self) -> None:
        """If this is not called again in time, Python writes down what every thread is at. It needs none of them."""
        import faulthandler
        if self._where is None:
            return
        with contextlib.suppress(OSError, ValueError, RuntimeError):
            self._where.seek(0)
            self._where.truncate()                      # it goes on after all: the PC slept
            faulthandler.dump_traceback_later(STILL - BEAT, file=self._where)

    def end(self, on_purpose: bool = False) -> None:
        import faulthandler
        faulthandler.cancel_dump_traceback_later()
        self._over.set()
        if self._thread:
            self._thread.join(BEAT)
            self._thread = None
            if on_purpose:
                with contextlib.suppress(OSError):
                    say_stopped(OWNER, self.board, self._clock())


def holds(port: int, board: Board | None = None) -> None:
    """This process is the one that answers at this port of 127.0.0.1. Only an administrator can say so."""
    board, pid = board or Board(), os.getpid()
    with contextlib.suppress(OSError):
        board.make()
        board.write(**{f"port {port}": f"{pid} {began(pid)}"})


def holder(port: int, board: Board | None = None) -> int:
    """The number of the process that said so, if it still runs. Else 0."""
    pid, _, started = (board or Board()).read().get(f"port {port}", "").partition(" ")
    if not (pid.isascii() and pid.isdigit() and len(pid) < 11):
        return 0
    return int(pid) if str(began(int(pid))) == started != "0" else 0


def living(board: Board | None = None, clock: Callable[[], float] = time.time) -> str:
    """"watching", "still" if it runs and has given no sign of life for a while, "ended" if it does not run. Nothing
    if it is not known: without administrator rights FirewallMate gives no signs."""
    words = (board or Board()).read()
    if not words.get("pid"):
        return ""
    if not _runs(words):
        return "ended"
    return "watching" if 0 <= clock() - _number(words, "seen") <= 3 * BEAT else "still"


def say_stopped(why: str, board: Board | None = None, now: float | None = None) -> None:
    """It is stopped on purpose. For an update the guard waits a while, for the owner until the next sign-in.
    What it noted about starts that came to nothing was about the one before. Also: it was STARTED after that."""
    (board or Board()).write(why=why, stopped=str(time.time() if now is None else now), tried=None, told=None)


# --------------------------------------------------------- what the guard does
def needed(words: dict[str, str], now: float, came: float) -> str:
    """Nothing if all is well, "start" if it does not run, "still" if it may stand still.

    `came`: when the owner signed in."""
    if 0 <= now - came < SIGN_IN:
        return ""
    why = words.get("why")
    if why == OWNER and words.get("signedIn") == str(came):
        return ""
    if 0 <= now - _number(words, "stopped") < MEANT.get(why or "", 0.0):
        return ""
    if not _runs(words):
        return "start"
    return "still" if now - _number(words, "seen") > STILL else ""


def start() -> bool:
    folder = ctypes.create_unicode_buffer(260)
    if not _dll("kernel32").GetSystemDirectoryW(folder, 260):
        return False
    # one that runs already is not started twice: the task is set so
    with contextlib.suppress(OSError, subprocess.TimeoutExpired):       # the next look says so
        return subprocess.run([rf"{folder.value}\schtasks.exe", "/Run", "/TN", "\\" + TASK], check=False, timeout=60,
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              creationflags=0x08000000).returncode == 0
    return False


def guard(say: Callable[[], bool], board: Board | None = None, clock: Callable[[], float] = time.time,
          wait: Callable[[float], None] = time.sleep, run: Callable[[], bool] = start) -> str:
    """One look. Returns what was needed, or "in vain" if that did not help. Then `say` tells the owner."""
    board = board or Board()
    words, came = board.read(), signed_in()
    what = needed(words, clock(), came)
    if what == "still":
        wait(GRACE)
        later = board.read()
        if later.get("seen") != words.get("seen") or needed(later, clock(), came) != "still":
            return ""
        began(int(_number(later, "pid")), end=True, started=int(later["started"]))
        with contextlib.suppress(OSError):
            board.write(stood="yes")
    if not what:
        return ""
    now, vain = clock(), "tried" in words               # one that runs takes that away
    with contextlib.suppress(OSError):                  # no administrator rights: then it claims nothing either
        board.make()
        board.write(tried=str(now))
    run()
    if not vain:
        return what
    if not 0 <= now - _number(words, "told") < AGAIN and say():         # else at the next look
        with contextlib.suppress(OSError):
            board.write(told=str(now))
    return "in vain"
