"""Hears about every TCP and UDP connection from Windows, as it happens.

Windows' own list of connections is a snapshot: a connection shorter than the
gap between two looks is never in it, and it has no UDP traffic at all. The
Microsoft-Windows-Kernel-Network event provider reports both, IPv4 and IPv6,
in and out, with the process behind each. Listening needs administrator rights
and nothing else: no driver, no changed setting. What arrives is who, where
and which port; never what was sent.

Not reported by it: ICMP (ping), IGMP, GRE, ESP and other protocols, and
attempts that a firewall turned away.

An event names a program only by its number, and is heard up to a second after
it happened. By then the program may have ended and its number may belong to
another one. So the same session also hears when a program starts and ends
(Microsoft-Windows-Kernel-Process), and the name is that of the program which
had the number at the moment of the connection (see Programs).

An event session outlives the program that started it if that program is
killed, so the session has a fixed name and a new start replaces an old one.
"""
from __future__ import annotations

import atexit
import contextlib
import ctypes
import functools
import ipaddress
import ntpath
import os
import re
import struct
import threading
import time
import uuid
from collections.abc import Callable, Iterator
from ctypes import wintypes
from dataclasses import dataclass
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
PROCESSES = "22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716"
STARTED, OVER = 1, 2            # its events for a program that starts and one that ended
ENDED = "Windows stopped the connection events"
NO_RIGHTS = "connection events need administrator rights"
NOT_HERE = "connection events need Windows"
TOO_NARROW = "connection events need a 64-bit Python"
NOT_TO_BE_HAD = (NO_RIGHTS, NOT_HERE, TOO_NARROW)       # trying again changes nothing about these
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


def decode_start(version: int, raw: bytes) -> tuple[int, int, int, str] | None:
    """(process id, when it was made, process id of its parent, its file as Windows itself calls it) from the event
    of a program that starts, or None if it cannot be read. Windows has written it in two forms so far; what a newer
    version adds comes after what is read here."""
    try:
        if version < 3:
            pid, born, parent = struct.unpack_from("<IQI", raw)
            at = 24 if version else 20
        else:
            pid, _, born, parent = struct.unpack_from("<IQQI", raw)
            if raw[48] != 1:                                # a security id, whose length is in it
                return None
            at = 56 + 4 * raw[49]
        name = raw[at:].decode("utf-16-le", "surrogatepass")
    except (struct.error, IndexError, UnicodeDecodeError):
        return None
    name = name.partition("\0")[0]
    return (pid, born, parent, name) if pid and name.startswith("\\") else None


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


_OF_PROCESSES = uuid.UUID(PROCESSES).bytes_le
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
        raise OSError(NOT_HERE)
    if ctypes.sizeof(ctypes.c_void_p) != 8:
        raise OSError(TOO_NARROW)         # the structures above are laid out for it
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

    def __init__(self, on_flow: OnFlow, mine: Callable[[], set[str]], name: str = "FirewallMate-connections",
                 programs: Programs | None = None):
        self.name, self._on_flow, self._mine, self._programs = name, on_flow, mine, programs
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
        # Have Windows leave out the events not used here, so that a big
        # download costs nothing. If it will not, `_event` skips them.
        self._check(self._enable(PROVIDER, 0x30, tuple(EVENTS)) and self._enable(PROVIDER, 0x30, ()))
        self._hear_programs()
        log = _Logfile(logger=self.name, mode=0x100 | 0x10000000, on_event=self._callback)
        self._trace.value = self._dll.OpenTraceW(ctypes.byref(log))
        if self._trace.value in (2**64 - 1, 2**32 - 1):
            self._trace.value = 0
            raise OSError("Windows did not open the connection events")
        self.problem = None                                # before the thread, which may set it again
        self._thread = threading.Thread(target=self._run, name="connection-events", daemon=True)
        self._thread.start()

    def _enable(self, provider: str, keywords: int, only: tuple[int, ...]) -> int:
        """Have this provider's events sent here, or `only` those. Returns 0, or why Windows does not."""
        guid = _Guid.from_buffer_copy(uuid.UUID(provider).bytes_le)
        ids = struct.pack(f"<BBH{len(only)}H", 1, 0, len(only), *only)
        held = ctypes.create_string_buffer(ids, len(ids))
        chosen = _FilterDescriptor(ctypes.addressof(held), len(ids), 0x80000200)
        wanted = _Enable(version=2, filters=ctypes.pointer(chosen), count=1)
        return self._dll.EnableTraceEx2(self._session, ctypes.byref(guid), 1, 5, keywords, 0, 0,
                                        ctypes.byref(wanted) if only else None)

    def _hear_programs(self) -> None:
        """Without these events a name may be that of a later program, and then it is not called certain."""
        before = _count_now()
        if self._programs is not None and self._enable(PROCESSES, 0x10, (STARTED, OVER)) == 0:
            self._programs.look_around(before)              # after that, so that none starts in between unnoticed

    @staticmethod
    def _check(code: int) -> None:
        if code == 5:
            raise OSError(NO_RIGHTS)
        if code:
            raise OSError(f"Windows did not start the connection events (error {code})")

    def _run(self) -> None:
        self._dll.ProcessTrace(ctypes.byref(self._trace), 1, None, None)
        self._no_more_programs()
        if self.problem is None:                           # it returns only when the session ends
            self.problem = ENDED

    def _no_more_programs(self) -> None:
        if self._programs is not None:
            self._programs.forget()

    def count_lost(self) -> None:
        """Ask Windows what it had to drop: when more arrives than is taken
        away in time, it throws events out and tells nobody who does not ask."""
        if self._dll is None or not self._session.value:
            return
        asked = _properties()
        if self._dll.ControlTraceW(self._session, None, ctypes.byref(asked), 0) != 0:
            return
        now = asked.lost + asked.live_lost + asked.log_lost
        more, self._lost_now = now - self._lost_now, now
        self.lost += max(0, more)
        if more > 0 and self._programs is not None:
            self._programs.look_around()                    # a start or an end can be among them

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
        self._no_more_programs()
        atexit.unregister(self.stop)

    def _event(self, record: Any) -> None:
        try:
            entry = record.contents
            ident = entry.header.ident
            # Both providers have a number 15. Only then is it worth a look whose event it is: most are UDP packets.
            of_a_program = ident < 16 and bytes(entry.header.provider.raw) == _OF_PROCESSES
            if of_a_program:
                if ident in (STARTED, OVER) and self._programs is not None:
                    self._programs.hear(ident, entry.header.rest[0], ctypes.string_at(entry.data, entry.length),
                                        entry.header.stamp)
            elif ident in EVENTS:
                self.take(ident, ctypes.string_at(entry.data, entry.length), entry.header.stamp)
        except Exception as exc:                           # an error must not reach Windows' caller
            self.failed, self.fault = self.failed + 1, self.fault or faults.note(exc)

    def take(self, ident: int, raw: bytes, moment: int = 0) -> None:
        """One event, and when it happened. Called for every UDP packet, so the common case comes first."""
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
            with self._programs.at(moment) if self._programs else contextlib.nullcontext():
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

    def born(self) -> int:
        """When it was made, in Windows' own count, or 0. With the number, this is said of one program only."""
        times = [ctypes.c_uint64() for _ in range(4)]
        ask = self._kernel["GetProcessTimes"]
        ask.argtypes = [ctypes.c_void_p] + [ctypes.POINTER(ctypes.c_uint64)] * 4
        return times[0].value if ask(self._handle, *map(ctypes.byref, times)) else 0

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
    born: int = 0
    sure: bool = False  # it had this number when the connection was made


@dataclass(eq=False, slots=True)
class _Run:
    """One program from its start to its end, as Windows told it."""
    born: int                       # when it was made, by the clock
    began: int                      # the same in the time of the events; 0 if it ran before they did
    path: str
    by: tuple[tuple[int, str], ...] = ()    # what started it, what started that, and so on: number and path
    ended: int = 0
    vague: bool = False             # its start was not heard: another one may have had the number until just before


_NOBODY = _Known(0.0, "unknown", "unknown", "", None)
_SECOND = 10_000_000                # in the time of the events, and in Windows' count of when a program was made
AFTER_END = 10 * _SECOND            # the last events of a program can come after its end
KEEP_RUNS = 60 * _SECOND            # how long a program that ended is remembered
MAX_RUNS = 20_000
STARTERS = 3                        # how far back it is kept what started a program
SURE_AFTER = 60 * _SECOND           # one that has run for so long had its number when the event was made


class Programs:
    """Process id -> (file name without .exe, the kind of folder it is in).

    An event is heard up to a second after it happened, so its program may have
    ended by then, and Windows gives the number of an ended program to a new one.
    Another program's name would be worse than none: a harmless one is accused,
    or a bad one passes for it.

    So Windows' own word on every start and end is kept here (`hear`), and the
    name is that of the program which had the number `at` the moment of the
    connection. One that Windows named and that still runs is asked for its
    path; for one that ended the path is in the event.

    Where that word is missing, because the events cannot be had or some were
    lost, Windows is asked who has the number now. It does not give a number
    away while somebody holds its program open. So each one known here is held,
    for `keep` seconds after its end too, and a number that is not held is never
    answered from memory. A program that has only just started may still be the
    next owner of the number: then `sure` says no, and the page says so.
    """

    def __init__(self, keep: float = 10.0):
        self._keep, self._tidied, self._lock = keep, 0.0, threading.RLock()
        self._known: dict[int, _Known] = {}
        self._ended: dict[int, float] = {}                  # when that was noticed
        self._runs: dict[int, list[_Run]] = {}              # of each number, the newest last
        self._told, self._many = False, 0                   # whether Windows tells of every start; how many are kept
        self._latest = self._cleared = 0                    # in the time of the events
        self._when = threading.local()

    # ------------------------------------------------------- what Windows tells
    def hear(self, ident: int, version: int, raw: bytes, moment: int) -> None:
        """A program started or ended."""
        if len(raw) < 4:
            return
        pid = struct.unpack_from("<I", raw)[0]              # first in every form of both events
        with self._lock:
            if not self._told:
                return
            self._latest = max(self._latest, moment)
            if ident == OVER:
                run = self._run(pid, moment)
                if run and not run.ended:
                    run.ended = moment
                return
            said = decode_start(version, raw)
            # unreadable: but it is another one from now on
            born, path = (said[1], _long(_dos(said[3]))) if said else (0, "")
            parent = self._run(said[2], moment) if said else None
            if said and parent and not (parent.vague and parent.born > born):
                by = self._line(said[2], parent, path)
            else:
                by = ()
            runs = self._runs.setdefault(pid, [])
            if born and runs and runs[-1].born == born:     # found by looking around before this was heard
                runs[-1].began, runs[-1].by, runs[-1].vague = moment, by, False
                return
            if runs and not runs[-1].ended:
                runs[-1].ended = moment
            runs.append(_Run(born, moment, path, by))
            self._many += 1
            if self._many > MAX_RUNS or moment - self._cleared > KEEP_RUNS:
                self._clear(moment)

    def look_around(self, before: int = 0) -> None:
        """Note what runs now, as the events do not tell all of it. They began after the time `before`, by the clock,
        and say nothing of the programs from before that. Without it, some of the events were lost."""
        if not before and not self._told:
            return
        looked, running, found = _count_now(), _running(), {}
        for pid in running:
            held = _hold(pid)
            if held:
                try:
                    found[pid] = held.born(), _image(pid)
                finally:
                    held.close()
        with self._lock:
            self._told = True
            for pid, (born, path) in found.items():
                runs = self._runs.setdefault(pid, [])
                if not runs or (runs[-1].born != born and runs[-1].born < looked):
                    since = (runs[-1].ended or self._latest) if runs else 0
                    if runs:
                        runs[-1].ended = since
                    runs.append(_Run(born, since, path, vague=born >= before))
                    self._many += 1
            for pid in sorted(found, key=lambda pid: found[pid][0]):    # what started a program is older than it
                run, parents = self._runs[pid][-1], self._runs.get(running[pid])
                # one that is younger has only got the number since
                if not run.by and parents and parents[-1].born <= run.born:
                    run.by = self._line(running[pid], parents[-1], run.path)
            for pid, runs in self._runs.items():            # its end was lost
                if pid not in running and not runs[-1].ended and runs[-1].born < looked:
                    runs[-1].ended = self._latest

    def forget(self) -> None:
        """The events ended: from now on nobody says when a number gets another owner."""
        with self._lock:
            self._told, self._runs, self._many, self._latest, self._cleared = False, {}, 0, 0, 0

    @staticmethod
    def _line(pid: int, parent: _Run, path: str) -> tuple[tuple[int, str], ...]:
        """What started a program of this path, and what started that. One that starts itself again counts once."""
        if not parent.path:
            return ()
        line = ((pid, parent.path), *parent.by)
        return tuple(row for before, row in zip((path, *(p for _, p in line)), line, strict=False)
                     if row[1].lower() != before.lower())[:STARTERS]

    def _run(self, pid: int, moment: int) -> _Run | None:
        """Who had this number then."""
        return next((run for run in reversed(self._runs.get(pid, ())) if run.began <= moment), None)

    def _clear(self, now: int) -> None:
        """Let go of what ended a while ago, and of the older half when they are too many."""
        self._cleared = now
        rows = [(run.began, n, pid, run) for n, (pid, runs) in enumerate(self._runs.items()) for run in runs
                if not run.ended or run.ended > now - KEEP_RUNS]
        if len(rows) > MAX_RUNS:
            rows = sorted(rows, key=lambda row: row[0])[-MAX_RUNS // 2:]
        self._runs, self._many = {}, len(rows)
        for _, _, pid, run in rows:
            self._runs.setdefault(pid, []).append(run)

    # ------------------------------------------------------------ who it is
    @contextlib.contextmanager
    def at(self, moment: int) -> Iterator[None]:
        """In here, a number means the program that had it at this moment."""
        self._when.moment = moment
        try:
            yield
        finally:
            self._when.moment = 0

    def _who(self, pid: int) -> _Known:
        moment = getattr(self._when, "moment", 0)
        with self._lock:
            run = self._run(pid, moment or self._latest)
            if run is None and pid in self._runs:
                return _NOBODY                              # its owner of then ended before anybody said who it was
            if run and run.ended and (moment or self._latest) - run.ended > AFTER_END:
                run = None                                  # it has another owner by now, of whom nothing was heard
            known = self._look(pid)
            if run is None or not run.path:
                return known._replace(sure=_ran_long(known.born))
            sure = not run.vague or _ran_long(run.born)
            if known.path and known.born == run.born:
                return known._replace(sure=sure)
            return _Known(0.0, *describe(run.path), run.path, None, run.born, sure)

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
            found = _Known(now, *describe(path), path, held, held.born() if held else 0)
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
        return self._who(pid)[1:3]

    def path(self, pid: int) -> str:
        """Its whole path, or '' if Windows does not say."""
        return "" if pid in (0, 4) else self._who(pid).path

    def started_by(self, pid: int) -> list[tuple[int, str]]:
        """What started this program, what started that, and so on: number and path. Empty where nobody said."""
        with self._lock:
            run = self._run(pid, getattr(self._when, "moment", 0) or self._latest)
            return list(run.by) if run else []

    def call(self, pid: int, started: int = 0) -> str:
        """Its command line, as long as it runs and it is certain that the number is its own; '' otherwise. If it
        `started` another program: not where it is younger than that one, for then it only got the number since."""
        if pid in (0, 4):
            return ""
        with self._lock:                                    # while it is held here, the number stays with it
            known = self._who(pid)
            if started and not known.born <= self._who(started).born:
                return ""
            return _command(pid) if known.held and known.sure else ""

    def owner(self, pid: int) -> int:
        """Tells one program that has this number from another that had it. 0 where Windows did not say so by itself:
        nobody is asked here, for this is wanted for every single event."""
        with self._lock:
            run = self._run(pid, getattr(self._when, "moment", 0) or self._latest)
            return run.born if run else 0

    def sure(self, pid: int) -> bool:
        """Whether it is certain that the number was this program's own when the connection was made."""
        return pid in (0, 4) or self._who(pid).sure


def _count_now() -> int:
    """The time now, as Windows counts when a program was made: in steps of 100 nanoseconds since 1601."""
    return time.time_ns() // 100 + 116_444_736_000_000_000


def _ran_long(born: int) -> bool:
    """Whether a program made then had its number already when an event was made that is heard now."""
    return 0 < born < _count_now() - SURE_AFTER


class _Entry(ctypes.Structure):                            # PROCESSENTRY32W
    _fields_ = [("size", ctypes.c_uint32), ("usage", ctypes.c_uint32), ("pid", ctypes.c_uint32),
                ("heap", ctypes.c_void_p), ("module", ctypes.c_uint32), ("threads", ctypes.c_uint32),
                ("parent", ctypes.c_uint32), ("priority", ctypes.c_int32), ("flags", ctypes.c_uint32),
                ("name", ctypes.c_wchar * 260)]


def _running() -> dict[int, int]:
    """All programs that run now: number -> the number of what started it, which can have another owner since."""
    windll = getattr(ctypes, "windll", None)
    if windll is None:
        return {}
    kernel, row, found = windll.kernel32, _Entry(size=ctypes.sizeof(_Entry)), dict[int, int]()
    listed, first, following, close = (kernel[name] for name in (
        "CreateToolhelp32Snapshot", "Process32FirstW", "Process32NextW", "CloseHandle"))
    listed.argtypes, listed.restype = [ctypes.c_uint32, ctypes.c_uint32], ctypes.c_void_p
    first.argtypes = following.argtypes = [ctypes.c_void_p, ctypes.POINTER(_Entry)]
    close.argtypes = [ctypes.c_void_p]
    shot = listed(0x2, 0)
    if shot in (None, 2**64 - 1):
        return {}
    try:
        more = first(shot, ctypes.byref(row))
        while more:
            if row.pid not in (0, 4):
                found[row.pid] = row.parent
            more = following(shot, ctypes.byref(row))
    finally:
        close(shot)
    return found


def _dos(path: str) -> str:
    """The path of a file as people write it: Windows' kernel says \\Device\\HarddiskVolume3\\... for C:\\...
    One on a disk without a letter stays as it is."""
    parts = path.split("\\", 3)
    if len(parts) < 4 or parts[0] or parts[1].lower() != "device":
        return path
    if parts[2].lower() == "mup":                           # of another computer
        return f"\\\\{parts[3]}"
    windll = getattr(ctypes, "windll", None)
    if windll is None:
        return path
    ask, room = windll.kernel32["QueryDosDeviceW"], ctypes.create_unicode_buffer(1024)
    ask.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint32]
    device = "\\".join(parts[:3]).lower()
    letter = next((c for c in "CDEFGHIJKLMNOPQRSTUVWXYZAB"
                   if ask(f"{c}:", room, 1024) and room.value.lower() == device), None)
    return f"{letter}:\\{parts[3]}" if letter else path


# Folders inside the Windows folder where an ordinary account can put a program
# and start it. What runs from one is not one of Windows' own programs.
_OPEN_IN_WINDOWS = (
    "Temp", "Tasks", "Tracing", "Debug\\WIA", "Registration\\CRMLog",
    *(f"{system}\\{folder}" for system in ("System32", "SysWOW64") for folder in (
        "Tasks", "Tasks_Migrated", "FxsTmp", "Com\\dmp", "spool\\drivers\\color", "spool\\PRINTERS", "spool\\SERVERS",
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


_SHORT = re.compile(r"\\[^\\.~]{1,6}~[0-9]+(?:\.[^\\.]{1,3})?(?![^\\])")     # REGIST~1, MICROS~1.NET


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
    # With a colon in its name it is kept on a folder or on another file. No program is installed that way.
    if ":" in low.rpartition("\\")[2]:
        return name, "user-writable folder"
    if inside(*(windows + "\\" + folder for folder in _OPEN_IN_WINDOWS)):
        return name, "user-writable folder"
    if inside(windows):
        # A short name that Windows did not say in full, or not in time: it can stand for one of those above
        return name, "another folder" if _SHORT.search(low.rpartition("\\")[0]) else "windows"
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


def _command(pid: int) -> str:
    """The command line of a program that runs. Windows gives it to whoever may ask for its path."""
    windll = getattr(ctypes, "windll", None)
    if windll is None:
        return ""
    opened, close, ask = (windll.kernel32["OpenProcess"], windll.kernel32["CloseHandle"],
                          windll.ntdll["NtQueryInformationProcess"])
    opened.argtypes, opened.restype = [ctypes.c_uint32, ctypes.c_int, ctypes.c_uint32], ctypes.c_void_p
    ask.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)]
    ask.restype, close.argtypes = ctypes.c_int32, [ctypes.c_void_p]
    handle = opened(0x1000, 0, pid)                        # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return ""
    try:
        room, need = ctypes.create_string_buffer(66_000), ctypes.c_uint32()     # it has at most 32,767 characters
        if ask(handle, 60, room, len(room), ctypes.byref(need)) != 0:           # ProcessCommandLineInformation
            return ""
        size, begin = struct.unpack_from("<H6xQ", room)     # how long it is and where, as Windows writes a text
        begin -= ctypes.addressof(room)
        return room.raw[begin:begin + size].decode("utf-16-le", "replace") if 0 < begin < len(room) else ""
    finally:
        close(handle)


class _InFull:
    """C:\\PROGRA~1\\... in full: a program started that way is in the same folder all the same. No other computer is
    asked for this: a path that begins with its name says enough.

    Windows opens every folder on the way for that, and whoever holds one of them can let it wait without end. The
    events and all other lookups would wait too. So a thread of its own asks; one answer that takes too long is waited
    for a moment, and for a while after it none. What comes later is there when the same path is asked about again.
    """

    WAIT, REST, KEEP, MOST = 0.25, 10.0, 60.0, 8       # seconds; and how many may be waiting for Windows

    def __init__(self) -> None:
        self._asked: dict[str, tuple[float, list[str]]] = {}        # path -> when, and the answer once it is there
        self._hurry = 0.0                                           # until then nothing is waited for
        self._lock = threading.Lock()

    def __call__(self, path: str) -> str:
        if "~" not in path or path.startswith("\\") or not hasattr(ctypes, "windll"):
            return path
        with self._lock:
            now = time.monotonic()
            when, answer = self._asked.get(path, (now, None))
            if answer and now - when > self.KEEP:
                answer = None                                       # that folder may be another one by now
            if answer is not None:
                return answer[0] if answer else path
            waiting = {short: row for short, row in self._asked.items() if not row[1]}
            if len(waiting) >= self.MOST:
                return path
            if len(self._asked) > 500:
                self._asked = waiting
            thread, answer = self._ask(path)
            self._asked[path] = now, answer
        if now >= self._hurry:
            thread.join(self.WAIT)
            if not answer:
                self._hurry = time.monotonic() + self.REST
        return answer[0] if answer else path

    @staticmethod
    def _ask(path: str) -> tuple[threading.Thread, list[str]]:
        answer = list[str]()
        thread = threading.Thread(target=lambda: answer.append(_full(path)), name="long-path", daemon=True)
        thread.start()
        return thread, answer


_long = _InFull()


def _full(path: str) -> str:
    whole = ctypes.windll.kernel32["GetLongPathNameW"]
    whole.argtypes, whole.restype = [ctypes.c_wchar_p, ctypes.c_wchar_p, wintypes.DWORD], wintypes.DWORD
    text = ctypes.create_unicode_buffer(1024)
    return text.value if 0 < whole(path, text, 1024) < 1024 else path
