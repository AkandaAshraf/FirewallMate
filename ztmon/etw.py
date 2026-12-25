"""Hears about every TCP and UDP connection from Windows, as it happens.

Windows' own list of connections is a snapshot: a connection shorter than the
gap between two looks is never in it, and it has no UDP traffic at all. The
Microsoft-Windows-Kernel-Network event provider reports both, IPv4 and IPv6,
in and out, with the process behind each. Listening needs administrator rights
and nothing else: no driver, no changed setting. What arrives is who, where
and which port; never what was sent.

Not reported by it: ICMP (ping), IGMP, GRE, ESP and other protocols, and
attempts that a firewall turned away.

An event session outlives the program that started it if that program is
killed, so the session has a fixed name and a new start replaces an old one.
"""
from __future__ import annotations

import atexit
import ctypes
import functools
import ipaddress
import ntpath
import os
import struct
import threading
import time
import uuid
from collections.abc import Callable
from ctypes import wintypes
from pathlib import PureWindowsPath
from typing import Any, NamedTuple

from . import core, faults
from .core import to_itself

PROVIDER = "7dd42a49-5329-4832-8dfd-43d979153a88"
# Event id -> (protocol, what happened). Data moving over an open TCP
# connection (10, 11, 18 and their IPv6 twins) is left out on purpose.
EVENTS: dict[int, tuple[str, str]] = {
    12: ("tcp", "out"), 15: ("tcp", "in"), 16: ("tcp", "out"),      # 16: tried again, or refused
    28: ("tcp", "out"), 31: ("tcp", "in"), 32: ("tcp", "out"),
    42: ("udp", "out"), 43: ("udp", "in"), 58: ("udp", "out"), 59: ("udp", "in"),
}
_V6 = {28, 31, 32, 58, 59}
ENDED = "Windows stopped the connection events"
REPEAT_SECONDS = 20.0           # the same flow again within this says nothing new
MAX_RECENT = 20_000
# Different flows looked at in one second; the rest are counted only. Of each
# kind (TCP or UDP, in or out), so that many of one do not hide another.
MAX_PER_SECOND = 3_000

# on_flow(protocol, direction, pid, local address, local port, remote address, remote port)
OnFlow = Callable[[str, str, int, str, int, str, int], None]


def decode(ident: int, raw: bytes) -> tuple[str, str, int, tuple[str, int], tuple[str, int]] | None:
    """(protocol, direction, process id, destination, source), or None if it is not one of ours."""
    if ident not in EVENTS:
        return None
    protocol, direction = EVENTS[ident]
    size = 16 if ident in _V6 else 4
    if len(raw) < 12 + 2 * size:
        return None
    pid = struct.unpack_from("<I", raw)[0]
    to, by = raw[8:8 + size], raw[8 + size:8 + 2 * size]
    to_port, by_port = struct.unpack_from(">HH", raw, 8 + 2 * size)
    return protocol, direction, pid, (_text(to), to_port), (_text(by), by_port)


def _text(raw: bytes) -> str:
    addr = ipaddress.ip_address(raw)
    return str(getattr(addr, "ipv4_mapped", None) or addr)


def sides(direction: str, first: tuple[str, int], second: tuple[str, int],
          mine: set[str]) -> tuple[tuple[str, int], tuple[str, int]] | None:
    """(this PC's end, the other end), or None for a PC talking to itself.

    The event names a destination and a source. For something received either
    can be this PC, so its own addresses decide, and a group address (which
    is never the other machine) counts as this end.
    """
    one, two = (_here(first[0], mine), _here(second[0], mine))
    if one and two:
        # a link-local address of ours at both ends can still be two machines
        local, remote = (second, first) if direction == "out" else (first, second)
        return None if to_itself(local[0], remote[0], mine | {remote[0]}) else (local, remote)
    if two:
        return second, first
    if one:
        return first, second
    if direction == "in" and ipaddress.ip_address(first[0]).is_multicast:
        return first, second
    return second, first


def _here(address: str, mine: set[str]) -> bool:
    addr = ipaddress.ip_address(address)
    return address in mine or addr.is_loopback or addr.is_unspecified


# ------------------------------------------------------- the Windows structures
class _Guid(ctypes.Structure):
    _fields_ = [("raw", ctypes.c_ubyte * 16)]


class _Wnode(ctypes.Structure):
    _fields_ = [("size", ctypes.c_uint32), ("provider", ctypes.c_uint32), ("context", ctypes.c_uint64),
                ("stamp", ctypes.c_int64), ("guid", _Guid), ("clock", ctypes.c_uint32), ("flags", ctypes.c_uint32)]


class _Properties(ctypes.Structure):                       # EVENT_TRACE_PROPERTIES and room for the name
    _fields_ = [("wnode", _Wnode), ("buffer_kb", ctypes.c_uint32), ("least", ctypes.c_uint32),
                ("most", ctypes.c_uint32), ("file_size", ctypes.c_uint32), ("mode", ctypes.c_uint32),
                ("flush", ctypes.c_uint32), ("enable", ctypes.c_uint32), ("age", ctypes.c_int32),
                ("buffers", ctypes.c_uint32), ("free", ctypes.c_uint32), ("lost", ctypes.c_uint32),
                ("written", ctypes.c_uint32), ("log_lost", ctypes.c_uint32), ("live_lost", ctypes.c_uint32),
                ("thread", ctypes.c_void_p), ("file_at", ctypes.c_uint32), ("name_at", ctypes.c_uint32),
                ("name", ctypes.c_wchar * 128)]


class _Header(ctypes.Structure):                           # EVENT_HEADER
    _fields_ = [("size", ctypes.c_uint16), ("kind", ctypes.c_uint16), ("flags", ctypes.c_uint16),
                ("prop", ctypes.c_uint16), ("thread", ctypes.c_uint32), ("process", ctypes.c_uint32),
                ("stamp", ctypes.c_int64), ("provider", _Guid), ("ident", ctypes.c_uint16),
                ("rest", ctypes.c_ubyte * 14), ("times", ctypes.c_uint64), ("activity", _Guid)]


class _Record(ctypes.Structure):                           # EVENT_RECORD
    _fields_ = [("header", _Header), ("buffer", ctypes.c_uint32), ("extra", ctypes.c_uint16),
                ("length", ctypes.c_uint16), ("extended", ctypes.c_void_p), ("data", ctypes.c_void_p),
                ("context", ctypes.c_void_p)]


_CALLBACK = getattr(ctypes, "WINFUNCTYPE", ctypes.CFUNCTYPE)(None, ctypes.POINTER(_Record))


class _Logfile(ctypes.Structure):                          # EVENT_TRACE_LOGFILEW on 64-bit Windows
    _fields_ = [("file", ctypes.c_wchar_p), ("logger", ctypes.c_wchar_p), ("time", ctypes.c_int64),
                ("read", ctypes.c_uint32), ("mode", ctypes.c_uint32), ("event", ctypes.c_ubyte * 88),
                ("header", ctypes.c_ubyte * 280), ("on_buffer", ctypes.c_void_p), ("size", ctypes.c_uint32),
                ("filled", ctypes.c_uint32), ("lost", ctypes.c_uint32), ("on_event", _CALLBACK),
                ("kernel", ctypes.c_uint32), ("context", ctypes.c_void_p)]


class _FilterDescriptor(ctypes.Structure):
    _fields_ = [("at", ctypes.c_uint64), ("size", ctypes.c_uint32), ("kind", ctypes.c_uint32)]


class _Enable(ctypes.Structure):                           # ENABLE_TRACE_PARAMETERS
    _fields_ = [("version", ctypes.c_uint32), ("prop", ctypes.c_uint32), ("flags", ctypes.c_uint32),
                ("source", _Guid), ("filters", ctypes.POINTER(_FilterDescriptor)), ("count", ctypes.c_uint32)]


def _library() -> Any:
    """advapi32.dll from the Windows folder, with its signatures declared."""
    if os.name != "nt":
        raise OSError("connection events need Windows")
    if ctypes.sizeof(ctypes.c_void_p) != 8:
        raise OSError("connection events need a 64-bit Python")     # the structures above are laid out for it
    dll = ctypes.WinDLL("advapi32.dll", winmode=0x800)     # System32 only
    u32, u64, point = ctypes.c_uint32, ctypes.c_uint64, ctypes.POINTER
    for name, args, result in (
            ("StartTraceW", [point(u64), ctypes.c_wchar_p, point(_Properties)], u32),
            ("ControlTraceW", [u64, ctypes.c_wchar_p, point(_Properties), u32], u32),
            ("EnableTraceEx2", [u64, point(_Guid), u32, ctypes.c_ubyte, u64, u64, u32, point(_Enable)], u32),
            ("OpenTraceW", [point(_Logfile)], u64),
            ("ProcessTrace", [point(u64), u32, ctypes.c_void_p, ctypes.c_void_p], u32),
            ("CloseTrace", [u64], u32)):
        fn = getattr(dll, name)
        fn.argtypes, fn.restype = args, result
    return dll


def _properties() -> _Properties:
    made = _Properties()
    made.wnode.size, made.wnode.flags, made.wnode.clock = ctypes.sizeof(_Properties), 0x20000, 1
    made.buffer_kb, made.least, made.most = 64, 8, 32      # at most 2 MB, whatever arrives
    made.mode, made.flush = 0x100, 1                       # real time, handed over every second
    made.name_at = _Properties.name.offset
    return made


class Listener:
    """One event session, from start() to stop()."""

    def __init__(self, on_flow: OnFlow, mine: Callable[[], set[str]], name: str = "FirewallMate-connections"):
        self.name, self._on_flow, self._mine = name, on_flow, mine
        self.problem: str | None = "not started"
        self.skipped = 0                                   # flows not looked at, in a flood
        self.failed, self.fault = 0, ""                    # events that could not be taken in, and the first reason
        self.lost = 0                                      # events Windows dropped before they got here, at least
        self._lost_now = 0                                 # of those, in the session that is running
        self._recent: dict[bytes, float] = {}
        self._second = 0
        self._in_second: dict[tuple[str, str], int] = {}   # of each kind of event
        self._dll: Any = None
        self._session, self._trace = ctypes.c_uint64(), ctypes.c_uint64()
        self._callback = _CALLBACK(self._event)            # kept: Windows holds only a pointer
        self._thread: threading.Thread | None = None

    def start(self) -> bool:
        try:
            self._start()
            return True
        except OSError as exc:
            self.stop()
            self.problem = str(exc)
            return False

    def _start(self) -> None:
        self._dll = _library()
        code = self._dll.StartTraceW(ctypes.byref(self._session), self.name, ctypes.byref(_properties()))
        if code == 183:                                    # left by an earlier run that was killed
            self._dll.ControlTraceW(0, self.name, ctypes.byref(_properties()), 1)
            code = self._dll.StartTraceW(ctypes.byref(self._session), self.name, ctypes.byref(_properties()))
        self._check(code)
        atexit.register(self.stop)
        provider = _Guid.from_buffer_copy(uuid.UUID(PROVIDER).bytes_le)
        # Have Windows leave out the events not used here, so that a big
        # download costs nothing. If it will not, `_event` skips them.
        ids = struct.pack(f"<BBH{len(EVENTS)}H", 1, 0, len(EVENTS), *EVENTS)
        held = ctypes.create_string_buffer(ids, len(ids))
        only = _FilterDescriptor(ctypes.addressof(held), len(ids), 0x80000200)
        wanted = _Enable(version=2, filters=ctypes.pointer(only), count=1)
        code = 1
        for parameters in (ctypes.byref(wanted), None):
            code = self._dll.EnableTraceEx2(self._session, ctypes.byref(provider), 1, 5, 0x30, 0, 0, parameters)
            if code == 0:
                break
        self._check(code)
        log = _Logfile(logger=self.name, mode=0x100 | 0x10000000, on_event=self._callback)
        self._trace.value = self._dll.OpenTraceW(ctypes.byref(log))
        if self._trace.value in (2**64 - 1, 2**32 - 1):
            self._trace.value = 0
            raise OSError("Windows did not open the connection events")
        self.problem = None                                # before the thread, which may set it again
        self._thread = threading.Thread(target=self._run, name="connection-events", daemon=True)
        self._thread.start()

    @staticmethod
    def _check(code: int) -> None:
        if code == 5:
            raise OSError("connection events need administrator rights")
        if code:
            raise OSError(f"Windows did not start the connection events (error {code})")

    def _run(self) -> None:
        self._dll.ProcessTrace(ctypes.byref(self._trace), 1, None, None)
        if self.problem is None:                           # it returns only when the session ends
            self.problem = ENDED

    def count_lost(self) -> None:
        """Ask Windows what it had to drop: when more arrives than is taken
        away in time, it throws events out and tells nobody who does not ask."""
        if self._dll is None or not self._session.value:
            return
        asked = _properties()
        if self._dll.ControlTraceW(self._session, None, ctypes.byref(asked), 0) != 0:
            return
        now = asked.lost + asked.live_lost + asked.log_lost
        self.lost += max(0, now - self._lost_now)
        self._lost_now = now

    def stop(self) -> None:
        self.count_lost()
        self._lost_now = 0
        self.problem = "stopped"
        if self._session.value:
            self._dll.ControlTraceW(self._session, None, ctypes.byref(_properties()), 1)
            self._session.value = 0
        if self._thread is not None:
            self._thread.join(5)
            self._thread = None
        if self._trace.value:
            self._dll.CloseTrace(self._trace)
            self._trace.value = 0
        atexit.unregister(self.stop)

    def _event(self, record: Any) -> None:
        try:
            entry = record.contents
            if entry.header.ident in EVENTS:
                self.take(entry.header.ident, ctypes.string_at(entry.data, entry.length))
        except Exception as exc:                           # an error must not reach Windows' caller
            self.failed, self.fault = self.failed + 1, self.fault or faults.note(exc)

    def take(self, ident: int, raw: bytes) -> None:
        """One event. Called for every UDP packet, so the common case comes first."""
        kind = EVENTS.get(ident)
        if kind is None:
            return
        now = time.monotonic()
        # Who and where. Not the size, nor what follows the ports: that differs from packet to packet.
        same = bytes((ident,)) + raw[:4] + raw[8:44 if ident in _V6 else 20]
        if now - self._recent.get(same, -REPEAT_SECONDS) < REPEAT_SECONDS:
            return
        if int(now) != self._second:
            self._second, self._in_second = int(now), {}
        self._in_second[kind] = self._in_second.get(kind, 0) + 1
        if self._in_second[kind] > MAX_PER_SECOND:
            self.skipped += 1
            return
        found, mine = decode(ident, raw), self._mine()
        if found and not mine and found[:2] == ("udp", "in"):
            return                          # which end is this PC is not known yet: said when it is
        ends = found and sides(found[1], found[3], found[4], mine)
        if found and ends:
            (local, lport), (remote, rport) = ends
            self._on_flow(found[0], found[1], found[2], local, lport, remote, rport)
        if len(self._recent) >= MAX_RECENT:
            self._recent.clear()
        self._recent[same] = now            # last: one that failed is tried again when it is heard again


# ------------------------------------------------------------- who is behind it
class _Held:
    """A program held open. Its number is given to no other program until close()."""

    def __init__(self, kernel, handle: int):
        self._kernel, self._handle = kernel, handle

    def ended(self) -> bool:
        code = wintypes.DWORD()
        ask = self._kernel["GetExitCodeProcess"]
        ask.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.DWORD)]
        return not ask(self._handle, ctypes.byref(code)) or code.value != 259       # STILL_ACTIVE

    def close(self) -> None:
        handle, self._handle = self._handle, 0
        if handle:
            close = self._kernel["CloseHandle"]
            close.argtypes = [ctypes.c_void_p]
            close(handle)


def _hold(pid: int) -> _Held | None:
    windll = getattr(ctypes, "windll", None)
    if windll is None:
        return None
    opened = windll.kernel32["OpenProcess"]
    opened.argtypes, opened.restype = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32], ctypes.c_void_p
    handle = opened(0x1000, 0, pid)                        # PROCESS_QUERY_LIMITED_INFORMATION
    return _Held(windll.kernel32, handle) if handle else None


class _Known(NamedTuple):
    at: float           # when Windows last said it
    name: str
    folder: str
    path: str
    held: _Held | None


class Programs:
    """Process id -> (file name without .exe, the kind of folder it is in).

    An event is heard up to a second after it happened, so its program may have
    ended by then, and Windows gives the number of an ended program to a new one.
    Windows does not do that while somebody holds the program open. So each one
    known here is held, for `keep` seconds after its end too, and a number that
    is not held is never answered from memory: another program's name would be
    worse than none.
    """

    def __init__(self, keep: float = 10.0):
        self._keep, self._tidied, self._lock = keep, 0.0, threading.RLock()
        self._known: dict[int, _Known] = {}
        self._ended: dict[int, float] = {}                  # when that was noticed

    def _look(self, pid: int) -> _Known:
        now = time.monotonic()
        with self._lock:
            known = self._known.get(pid)
            if known and known.held and now - known.at <= self._keep:
                return known
            if now - self._tidied > self._keep or len(self._known) > 2000:
                self._tidy(now)
                known = self._known.get(pid)
            held = known.held if known else _hold(pid)      # first, so that the number stays with this program
            path = _image(pid)
            if known and known.held and not path:           # it has ended: what it was still holds
                return known
            found = _Known(now, *describe(path), path, held)
            if path:
                self._known[pid] = found
            else:
                self._known.pop(pid, None)
                if held:
                    held.close()
            return found

    def _tidy(self, now: float) -> None:
        """Let go of what ended a while ago, and of all when they are too many."""
        self._tidied, crowd = now, len(self._known) > 2000
        for pid, known in list(self._known.items()):
            over = known.held is None or known.held.ended()
            if crowd or (over and now - self._ended.setdefault(pid, now) > self._keep):
                del self._known[pid]
                self._ended.pop(pid, None)
                if known.held:
                    known.held.close()

    def __call__(self, pid: int) -> tuple[str, str]:
        if pid in (0, 4):
            return "System", "windows"
        return self._look(pid)[1:3]

    def path(self, pid: int) -> str:
        """Its whole path, or '' if Windows does not say."""
        return "" if pid in (0, 4) else self._look(pid).path


# Folders inside the Windows folder where an ordinary account can put a program
# and start it. What runs from one is not one of Windows' own programs.
_OPEN_IN_WINDOWS = (
    "Temp", "Tasks", "Tracing", "Debug\\WIA", "Registration\\CRMLog",
    *(f"{system}\\{folder}" for system in ("System32", "SysWOW64") for folder in (
        "Tasks", "FxsTmp", "Com\\dmp", "spool\\drivers\\color", "spool\\PRINTERS", "spool\\SERVERS",
        "Microsoft\\Crypto\\RSA\\MachineKeys")))


@functools.lru_cache(maxsize=1)
def _folders() -> tuple[str, tuple[str, ...], str]:
    """The Windows folder, the Program Files folders and ProgramData. Asked of
    Windows: the variables of those names can be set by any program running as
    this account, which could then pass its own folder off as Windows'."""
    system = core._system_directory()
    programs = {str(core._known_folder(n) or "") for n in ("ProgramFiles", "ProgramFilesX86", "ProgramFilesX64")}
    return (str(system.parent) if system else "C:\\Windows",
            tuple(sorted(programs - {""})) or ("C:\\Program Files", "C:\\Program Files (x86)"),
            str(core._known_folder("ProgramData") or "C:\\ProgramData"))


def describe(path: str) -> tuple[str, str]:
    """The name to show for a program's file, and what sort of folder holds it."""
    if not path:
        return "unknown", "unknown"
    low = ntpath.normpath(path).lower()             # ".." can lead out of a folder again
    name = PureWindowsPath(path).name
    name = name[:-4] if name.lower().endswith(".exe") else name

    def inside(*folders: str) -> bool:
        return any(low.startswith(folder.lower().rstrip("\\") + "\\") for folder in folders if folder)
    windows, programs, data = _folders()
    if inside(*(windows + "\\" + folder for folder in _OPEN_IN_WINDOWS)):
        return name, "user-writable folder"
    if inside(windows):
        return name, "windows"
    if inside(*programs):
        return name, "program files"
    if "\\users\\" in low or inside(data, os.environ.get("TEMP", "")):
        return name, "user-writable folder"
    return name, "another folder"


def _image(pid: int) -> str:
    windll = getattr(ctypes, "windll", None)
    if windll is None:
        return ""
    kernel = windll.kernel32
    opened, ask, close = kernel["OpenProcess"], kernel["QueryFullProcessImageNameW"], kernel["CloseHandle"]
    opened.argtypes, opened.restype = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32], ctypes.c_void_p
    ask.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_wchar_p, ctypes.POINTER(wintypes.DWORD)]
    close.argtypes = [ctypes.c_void_p]
    handle = opened(0x1000, 0, pid)                        # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return ""
    try:
        room = wintypes.DWORD(1024)
        text = ctypes.create_unicode_buffer(room.value)
        return _long(text.value) if ask(handle, 0, text, ctypes.byref(room)) else ""
    finally:
        close(handle)


def _long(path: str) -> str:
    """C:\\PROGRA~1\\... in full: a program started that way is in the same folder all the same."""
    if "~" not in path:
        return path
    whole = ctypes.windll.kernel32["GetLongPathNameW"]
    whole.argtypes, whole.restype = [ctypes.c_wchar_p, ctypes.c_wchar_p, wintypes.DWORD], wintypes.DWORD
    text = ctypes.create_unicode_buffer(1024)
    return text.value if 0 < whole(path, text, 1024) < 1024 else path
