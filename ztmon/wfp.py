"""Temporary inbound blocks that work beside another firewall.

Windows Firewall applies none of its rules while another product has taken
over, so a rule made there (see block.py) does nothing. Underneath both is the
Windows Filtering Platform, which lets several programs filter side by side:
each has its own sublayer, all of them are asked, and a block from one is not
undone by an ordinary allow from another. This module adds such blocks from
user mode. It needs administrator rights and no driver.

What Microsoft documents as the limit: a product placed higher can make its
allow final ("hard"), and then a block below it does not count. Whether that
happens on a given PC can only be found out by trying, so a block added here
is not proof that the address is shut out.

Everything lives in one *dynamic* session. Windows deletes all of it when this
process ends, however it ends, so nothing outlives FirewallMate and a restart
always clears it. Each block also has a deadline of its own.

A connection already open is judged again at its next packet.
"""
from __future__ import annotations

import contextlib
import ctypes
import ipaddress
import os
import threading
import time
import uuid
from ctypes import wintypes
from typing import Any

MAX_SECONDS = 24 * 3600
MAX_BLOCKS = 64
NAME = "FirewallMate temporary block"

_ACCESS_DENIED = 5
_NOT_FOUND = 0x80320003              # FWP_E_FILTER_NOT_FOUND
# The filtering service went away or was restarted: its dynamic filters are gone with it.
_GONE = frozenset({6, 1702, 1722, 1723, 1726, 1753, 1775, 0x80320010})
WATCH_SECONDS = 30.0
_AUTHN_WINNT = 10
_SESSION_DYNAMIC = 0x1
_ACTION_BLOCK = 0x1001               # FWP_ACTION_BLOCK | FWP_ACTION_FLAG_TERMINATING
_CLEAR_ACTION_RIGHT = 0x8            # the block is final
_MATCH_EQUAL = 0
_UINT8, _UINT16, _UINT32, _BYTE_ARRAY16 = 1, 2, 3, 11
_RECV_ACCEPT_V4 = "e1cd9fe7-f4b5-4273-96c0-592e487b8650"
_RECV_ACCEPT_V6 = "a3b42c97-9f04-4672-b87e-cee9c483257f"
_REMOTE_ADDRESS = "b235ae9a-1d64-49b8-a44c-5ff3d9095045"
_LOCAL_PORT = "0c1ba1af-5765-453f-af22-a8f791ac775b"


class WfpError(Exception):
    """A temporary block could not be added or removed; the message is user-facing."""


class _SessionGone(WfpError):
    """The filtering service went away, and every filter of this session with it."""


class _Guid(ctypes.Structure):
    _fields_ = [("a", ctypes.c_uint32), ("b", ctypes.c_uint16), ("c", ctypes.c_uint16),
                ("d", ctypes.c_ubyte * 8)]

    @classmethod
    def of(cls, text: str | uuid.UUID) -> _Guid:
        return cls.from_buffer_copy(uuid.UUID(str(text)).bytes_le)


class _Display(ctypes.Structure):
    _fields_ = [("name", ctypes.c_wchar_p), ("description", ctypes.c_wchar_p)]


class _Blob(ctypes.Structure):
    _fields_ = [("size", ctypes.c_uint32), ("data", ctypes.c_void_p)]


class _Session(ctypes.Structure):
    _fields_ = [("key", _Guid), ("display", _Display), ("flags", ctypes.c_uint32),
                ("wait", ctypes.c_uint32), ("process", ctypes.c_uint32), ("sid", ctypes.c_void_p),
                ("user", ctypes.c_wchar_p), ("kernel", ctypes.c_int32)]


class _Sublayer(ctypes.Structure):
    _fields_ = [("key", _Guid), ("display", _Display), ("flags", ctypes.c_uint32),
                ("provider", ctypes.c_void_p), ("data", _Blob), ("weight", ctypes.c_uint16)]


class _ValueUnion(ctypes.Union):
    _fields_ = [("uint8", ctypes.c_uint8), ("uint16", ctypes.c_uint16), ("uint32", ctypes.c_uint32),
                ("pointer", ctypes.c_void_p)]


class _Value(ctypes.Structure):
    _fields_ = [("type", ctypes.c_uint32), ("value", _ValueUnion)]


class _Condition(ctypes.Structure):
    _fields_ = [("field", _Guid), ("match", ctypes.c_uint32), ("value", _Value)]


class _Action(ctypes.Structure):
    _fields_ = [("type", ctypes.c_uint32), ("callout", _Guid)]


class _Context(ctypes.Union):
    _fields_ = [("raw", ctypes.c_uint64), ("key", _Guid)]


class _Filter(ctypes.Structure):
    _fields_ = [("key", _Guid), ("display", _Display), ("flags", ctypes.c_uint32),
                ("provider", ctypes.c_void_p), ("data", _Blob), ("layer", _Guid),
                ("sublayer", _Guid), ("weight", _Value), ("count", ctypes.c_uint32),
                ("conditions", ctypes.POINTER(_Condition)), ("action", _Action),
                ("context", _Context), ("reserved", ctypes.c_void_p), ("id", ctypes.c_uint64),
                ("effective", _Value)]


def _library():
    """fwpuclnt.dll from the Windows folder, with its signatures declared."""
    if os.name != "nt":
        raise WfpError("temporary blocks need Windows")
    dll = ctypes.WinDLL("fwpuclnt.dll", winmode=0x800)       # System32 only
    handle, u64 = wintypes.HANDLE, ctypes.c_uint64
    for name, args in {
        "FwpmEngineOpen0": [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_void_p,
                            ctypes.POINTER(_Session), ctypes.POINTER(handle)],
        "FwpmEngineClose0": [handle],
        "FwpmSubLayerAdd0": [handle, ctypes.POINTER(_Sublayer), ctypes.c_void_p],
        "FwpmFilterAdd0": [handle, ctypes.POINTER(_Filter), ctypes.c_void_p, ctypes.POINTER(u64)],
        "FwpmFilterDeleteById0": [handle, u64],
        "FwpmFilterGetById0": [handle, u64, ctypes.POINTER(ctypes.c_void_p)],
    }.items():
        fn = getattr(dll, name)
        fn.argtypes, fn.restype = args, ctypes.c_uint32
    dll.FwpmFreeMemory0.argtypes, dll.FwpmFreeMemory0.restype = [ctypes.POINTER(ctypes.c_void_p)], None
    return dll


def _check(code: int, what: str) -> None:
    if code == _ACCESS_DENIED:
        raise WfpError("temporary blocks need administrator rights")
    if code:
        raise (_SessionGone if code in _GONE else WfpError)(f"{what} failed (Windows error 0x{code:08X})")


def _address(ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """One remote host. The last line of defence: callers check far more."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        raise WfpError("that is not a valid IP address") from None
    addr = getattr(addr, "ipv4_mapped", None) or addr
    if (addr.is_loopback or addr.is_unspecified or addr.is_multicast
            or str(addr) == "255.255.255.255"):
        raise WfpError(f"{addr} is not a single remote host")
    return addr


class Blocks:
    """This process's temporary blocks. Closing it, or dying, removes them all.

    With `port`, only that local port is closed to the address; this is for
    trying out whether blocks work here without cutting anything else off.
    """

    def __init__(self, clock=time.monotonic, port: int | None = None):
        self._clock = clock
        self._port = port
        self._lock = threading.RLock()
        self._dll: Any = None
        self._engine: Any = None
        self._sublayer: Any = None
        self._held: dict[str, tuple[int, float]] = {}      # address -> (filter id, deadline)
        # Blocks Windows dropped by itself, with their deadlines: not in force until made again
        self._lost: dict[str, float] = {}
        self._restored: set[str] = set()
        self._timer: threading.Timer | None = None
        self._stuck = ""                                   # why something is still blocked that should not be

    def __enter__(self) -> Blocks:
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    @property
    def problem(self) -> str:
        """What is wrong with the blocks for as long as it is, or ''."""
        with self._lock:
            lost = sorted(ip for ip, deadline in self._lost.items() if deadline > self._clock())
        if not lost:
            return self._stuck
        names = ", ".join(lost[:5]) + (f" and {len(lost) - 5} more" if len(lost) > 5 else "")
        return " ".join(filter(None, (self._stuck, (
            f"Windows' filtering service was restarted or is not running, so {names} "
            f"{'is' if len(lost) == 1 else 'are'} not blocked at the moment. "
            "FirewallMate keeps trying to block it again."))))

    def waiting(self) -> list[str]:
        """The addresses that should be blocked, but are not at the moment."""
        with self._lock:
            return list(self._lost)

    def restored(self) -> list[str]:
        """The addresses that were blocked again since this was last asked."""
        with self._lock:
            again, self._restored = sorted(self._restored), set()
            return again

    def _open(self) -> None:
        if self._engine is not None:
            return
        dll = self._dll or _library()
        session = _Session(display=_Display(NAME, None), flags=_SESSION_DYNAMIC)
        engine = wintypes.HANDLE()
        _check(dll.FwpmEngineOpen0(None, _AUTHN_WINNT, None, ctypes.byref(session),
                                   ctypes.byref(engine)), "opening the Windows filtering engine")
        key = _Guid.of(uuid.uuid4())
        sublayer = _Sublayer(key=key, display=_Display(NAME, None), weight=0xFFFF)
        code = dll.FwpmSubLayerAdd0(engine, ctypes.byref(sublayer), None)
        if code:
            dll.FwpmEngineClose0(engine)
            _check(code, "preparing temporary blocks")
        self._dll, self._engine, self._sublayer = dll, engine, key

    def add(self, ip: str, seconds: float, fresh: bool = False) -> float:
        """Block `ip` inbound for `seconds`. Again: only the deadline changes.

        `fresh`: only if it is not blocked yet. Returns how long the block will last.
        """
        addr = _address(ip)
        if not 0 < seconds <= MAX_SECONDS:
            raise WfpError("a temporary block lasts from a moment to a day")
        with self._lock:
            self.check()                                    # a longer deadline for a block that is gone is no block
            text = str(addr)
            if fresh and (text in self._held or text in self._lost):
                raise WfpError(f"{text} is blocked already")
            deadline = self._clock() + seconds
            if text in self._held:
                self._held[text] = (self._held[text][0], deadline)
            else:
                if len(self._held) + len(self._lost.keys() - {text}) >= MAX_BLOCKS:
                    raise WfpError("too many temporary blocks already")
                self._open()
                try:
                    number = self._add(addr)
                except _SessionGone:                        # the service was restarted since: once more, from the start
                    self._drop()
                    self._open()
                    number = self._add(addr)
                self._held[text] = (number, deadline)
                self._lost.pop(text, None)
                self._restore()
            self._watch()
            return seconds

    def check(self) -> None:
        """Ask Windows whether every block is still there, and make again what is not.

        A restart of the filtering service takes them all away without a word,
        and until this has run they would be listed and not be in force.
        """
        with self._lock:
            self.expire()
            for ip, (number, deadline) in list(self._held.items()):
                row = ctypes.c_void_p()
                code = self._dll.FwpmFilterGetById0(self._engine, number, ctypes.byref(row))
                if code == 0:
                    self._dll.FwpmFreeMemory0(ctypes.byref(row))
                elif code == _NOT_FOUND:
                    del self._held[ip]
                    self._lost[ip] = deadline
                elif code in _GONE:
                    with contextlib.suppress(WfpError):     # `problem` says so, and it is tried again
                        self._drop()
                    break
            self._restore()

    def _drop(self) -> None:
        """The session is gone. What was held is not in force now, and is to be made again."""
        lost = {ip: deadline for ip, (_, deadline) in self._held.items()}
        self._end()
        self._lost.update(lost)

    def _restore(self) -> None:
        """Make lost blocks again, each until the moment it had. What fails stays lost, and is tried again."""
        now = self._clock()
        self._lost = {ip: deadline for ip, deadline in self._lost.items() if deadline > now}
        try:
            for ip, deadline in list(self._lost.items()):
                self._open()
                self._held[ip] = (self._add(_address(ip)), deadline)
                del self._lost[ip]
                self._restored.add(ip)
        except WfpError as exc:
            if isinstance(exc, _SessionGone):
                with contextlib.suppress(WfpError):
                    self._drop()

    def _watch(self) -> None:
        """Look again at the next deadline, and at least every half minute.

        A timer does not count the time this PC sleeps, the clock does: one long
        wait would keep an hour's block for an hour after waking up.
        """
        if self._timer is not None:
            self._timer.cancel()
            self._timer = None
        deadlines = [deadline for _, deadline in self._held.values()] + list(self._lost.values())
        if not deadlines:
            return
        left = min(deadlines) - self._clock()
        self._timer = threading.Timer(min(max(left, 0.0) + 0.05, WATCH_SECONDS) if left > 0 else WATCH_SECONDS,
                                      self._again)
        self._timer.daemon = True
        self._timer.start()

    def _again(self) -> None:
        with self._lock:
            self.check()
            self._watch()

    def _add(self, addr) -> int:
        conditions = (_Condition * 2)()
        condition = conditions[0]
        condition.field, condition.match = _Guid.of(_REMOTE_ADDRESS), _MATCH_EQUAL
        packed = (ctypes.c_ubyte * 16)()                    # must outlive the call
        if addr.version == 4:
            condition.value.type = _UINT32
            condition.value.value.uint32 = int(addr)        # host byte order
        else:
            packed[:] = addr.packed
            condition.value.type = _BYTE_ARRAY16
            condition.value.value.pointer = ctypes.addressof(packed)
        if self._port is not None:
            conditions[1].field, conditions[1].match = _Guid.of(_LOCAL_PORT), _MATCH_EQUAL
            conditions[1].value.type = _UINT16
            conditions[1].value.value.uint16 = self._port
        row = _Filter(display=_Display(NAME, None), flags=_CLEAR_ACTION_RIGHT,
                      layer=_Guid.of(_RECV_ACCEPT_V4 if addr.version == 4 else _RECV_ACCEPT_V6),
                      sublayer=self._sublayer, count=1 if self._port is None else 2,
                      conditions=ctypes.cast(conditions, ctypes.POINTER(_Condition)))
        row.weight.type = _UINT8
        row.weight.value.uint8 = 15
        row.action.type = _ACTION_BLOCK
        found = ctypes.c_uint64()
        _check(self._dll.FwpmFilterAdd0(self._engine, ctypes.byref(row), None, ctypes.byref(found)),
               "adding the temporary block")
        return found.value

    def remove(self, ip: str, unless_over: float | None = None) -> bool:
        """Lift the block on `ip` now. False if there was none, or if it lasts for more than `unless_over`
        seconds yet: then somebody else needs it for longer."""
        text = str(_address(ip))
        with self._lock:
            held = self._held.get(text)
            until = held[1] if held else self._lost.get(text)
            if unless_over is not None and until is not None and until - self._clock() > unless_over:
                return False
            if held is None:
                return self._lost.pop(text, None) is not None
            code = self._dll.FwpmFilterDeleteById0(self._engine, held[0])
            if code != _NOT_FOUND and code not in _GONE:
                _check(code, "lifting the temporary block")
            del self._held[text]
            if code in _GONE:                               # this one is lifted, and so are all the others
                self._drop()
                self._restore()
            if not self._held:
                self._stuck = ""
            return True

    def expire(self) -> None:
        """Lift what is past its deadline. If that fails, end the session: a
        block must never last longer than was said. That takes the others away
        too, so those are made again."""
        with self._lock:
            now = self._clock()
            self._lost = {ip: deadline for ip, deadline in self._lost.items() if deadline > now}
            late = [ip for ip, (_, deadline) in self._held.items() if deadline <= now]
            try:
                for ip in late:
                    self.remove(ip)
            except WfpError:
                others = {ip: deadline for ip, (_, deadline) in self._held.items() if deadline > now}
                with contextlib.suppress(WfpError):     # it is tried again, and `problem` says so
                    self._end()
                    self._lost.update(others)
                    self._restore()

    def active(self) -> dict[str, float]:
        """The blocked addresses and the seconds each has left."""
        with self._lock:
            self.expire()
            now = self._clock()
            return {ip: max(0.0, deadline - now) for ip, (_, deadline) in self._held.items()}

    def close(self) -> None:
        """Lift every block at once by ending the session.

        If Windows refuses, the blocks are still there and stay listed.
        """
        with self._lock:
            self._lost.clear()
            self._end()

    def _end(self) -> None:
        if self._engine is not None and self._dll is not None:
            code = self._dll.FwpmEngineClose0(self._engine)
            if code and code not in _GONE:
                self._stuck = ("Windows refused to lift temporary blocks, so what is listed is still blocked. "
                               "Restarting this PC lifts them.")
                raise WfpError(f"{self._stuck} (Windows error 0x{code:08X})")
        self._engine = None
        self._held.clear()
        self._stuck = ""
