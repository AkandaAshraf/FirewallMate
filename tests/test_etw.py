"""Windows' connection events (ztmon/etw.py). The events here are made up, byte by byte."""
import ctypes
import ipaddress
import os
import struct
import sys

import pytest

from ztmon import etw

MINE, FRIEND, SERVER = "192.168.50.20", "192.168.50.9", "203.0.113.80"
MINE6, SERVER6 = "2001:db8::20", "2001:db8::80"


def event(to, to_port, by, by_port, pid=77, size=100):
    raw = struct.pack("<II", pid, size) + ipaddress.ip_address(to).packed + ipaddress.ip_address(by).packed
    return raw + struct.pack(">HH", to_port, by_port) + bytes(16)


@pytest.fixture
def heard():
    seen = []
    listener = etw.Listener(lambda *flow: seen.append(flow), lambda: {MINE, MINE6})
    listener.seen = seen
    return listener


@pytest.mark.parametrize("ident, raw, flow", [
    (12, event(SERVER, 443, MINE, 50001), ("tcp", "out", 77, MINE, 50001, SERVER, 443)),
    (15, event(FRIEND, 50100, MINE, 3389), ("tcp", "in", 77, MINE, 3389, FRIEND, 50100)),
    (28, event(SERVER6, 443, MINE6, 50001), ("tcp", "out", 77, MINE6, 50001, SERVER6, 443)),
    (31, event(SERVER6, 50001, MINE6, 22), ("tcp", "in", 77, MINE6, 22, SERVER6, 50001)),
    (42, event(SERVER, 443, MINE, 50002), ("udp", "out", 77, MINE, 50002, SERVER, 443)),
    # received: whichever way round Windows names the two ends
    (43, event(MINE, 53, FRIEND, 50003), ("udp", "in", 77, MINE, 53, FRIEND, 50003)),
    (43, event(FRIEND, 50003, MINE, 53), ("udp", "in", 77, MINE, 53, FRIEND, 50003)),
    (43, event("224.0.0.251", 5353, FRIEND, 5353), ("udp", "in", 77, "224.0.0.251", 5353, FRIEND, 5353)),
    (58, event(SERVER6, 443, MINE6, 50002), ("udp", "out", 77, MINE6, 50002, SERVER6, 443)),
    (59, event(MINE6, 53, SERVER6, 50003), ("udp", "in", 77, MINE6, 53, SERVER6, 50003)),
    (28, event("::ffff:203.0.113.80", 443, "::ffff:192.168.50.20", 50001),
     ("tcp", "out", 77, MINE, 50001, SERVER, 443)),
])
def test_each_kind_of_event(heard, ident, raw, flow):
    heard.take(ident, raw)
    assert heard.seen == [flow]


@pytest.mark.parametrize("ident, raw", [
    (12, event("127.0.0.1", 9, "127.0.0.1", 50001)), (12, event(MINE, 9, MINE, 50001)),     # to itself
    (12, b""), (12, event(SERVER, 1, MINE, 2)[:15]), (28, event(SERVER, 1, MINE, 2)),       # cut short
    (10, event(SERVER, 443, MINE, 50001)), (200, event(SERVER, 443, MINE, 50001))])         # not ours
def test_what_is_left_out(heard, ident, raw):
    heard.take(ident, raw)
    assert heard.seen == []


def test_packets_of_one_flow_are_reported_once_in_a_while(heard, monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(etw.time, "monotonic", lambda: now[0])
    for size in range(500):
        heard.take(42, event(SERVER, 443, MINE, 50002, size=size))
    assert len(heard.seen) == 1
    now[0] += etw.REPEAT_SECONDS + 1
    heard.take(42, event(SERVER, 443, MINE, 50002))
    assert len(heard.seen) == 2


def test_what_follows_the_ports_makes_no_new_flow(heard):
    v4 = event(MINE, 50000, "203.0.113.9", 443)
    v6 = event(MINE6, 50000, "2001:db8::9", 443)
    for n in range(5):
        tail = n.to_bytes(4, "little") + b"\0" * 20                 # a sequence number and a connection id
        heard.take(43, v4[:20] + tail)
        heard.take(59, v6[:44] + tail)
    assert len(heard.seen) == 2
    heard.take(43, event(MINE, 50001, "203.0.113.9", 443))           # another port is another flow
    assert len(heard.seen) == 3


def test_a_flood_is_counted_and_does_not_grow(heard, monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(etw.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(etw, "MAX_PER_SECOND", 50)
    monkeypatch.setattr(etw, "MAX_RECENT", 60)
    for port in range(1, 201):
        heard.take(43, event(MINE, port, FRIEND, 50000))
    assert len(heard.seen) == 50 and heard.skipped == 150
    now[0] += 1                             # and it is not blind afterwards
    heard.take(12, event(SERVER, 443, MINE, 50001))
    assert len(heard.seen) == 51 and len(heard._recent) <= 60


def test_an_error_never_reaches_windows(heard):
    heard._event(None)
    assert heard.skipped == 1


class Library:
    """advapi32 as far as this module uses it, with chosen results."""

    def __init__(self, start=(0,), enable=(0,), opened=5):
        self.start, self.enable, self.opened, self.calls = list(start), list(enable), opened, []

    def StartTraceW(self, session, name, properties):
        self.calls.append("start")
        code = self.start.pop(0)
        if code == 0:
            session._obj.value = 9
        return code

    def ControlTraceW(self, session, name, properties, what):
        if what == 1:
            self.calls.append(f"stop {name}" if name else "stop")
        return 0

    def EnableTraceEx2(self, *args):
        self.calls.append("filtered" if args[-1] else "unfiltered")
        return self.enable.pop(0)

    def OpenTraceW(self, log):
        return self.opened

    def ProcessTrace(self, *args):
        self.calls.append("process")
        return 0

    def CloseTrace(self, trace):
        self.calls.append("close")
        return 0


def begin(heard, monkeypatch, **results):
    library = Library(**results)
    monkeypatch.setattr(etw, "_library", lambda: library)
    ok = heard.start()
    if heard._thread:
        heard._thread.join(5)
    return ok, library


def test_a_session_starts_and_stops(heard, monkeypatch):
    ok, library = begin(heard, monkeypatch)
    assert ok and heard.problem == "Windows stopped the connection events"      # this one ends at once
    heard.stop()
    heard.stop()
    assert library.calls == ["start", "filtered", "process", "stop", "close"]


def test_a_session_left_by_a_killed_run_is_replaced(heard, monkeypatch):
    ok, library = begin(heard, monkeypatch, start=(183, 0))
    assert ok and library.calls[:3] == ["start", f"stop {heard.name}", "start"]
    heard.stop()


def test_without_the_filter_it_works_too(heard, monkeypatch):
    ok, library = begin(heard, monkeypatch, enable=(87, 0))
    assert ok and library.calls[1:3] == ["filtered", "unfiltered"]
    heard.stop()


@pytest.mark.parametrize("results, why", [
    ({"start": (5,)}, "administrator rights"), ({"start": (1450,)}, "error 1450"),
    ({"enable": (5, 5)}, "administrator rights"), ({"opened": 2**64 - 1}, "did not open")])
def test_a_start_that_fails_says_why_and_leaves_nothing(heard, monkeypatch, results, why):
    ok, library = begin(heard, monkeypatch, **results)
    assert not ok and why in heard.problem
    assert ("stop" in library.calls) == ("start" not in results)


def test_only_windows_has_these_events(heard, monkeypatch):
    monkeypatch.setattr(etw.os, "name", "posix")
    assert not heard.start() and "need Windows" in heard.problem


@pytest.mark.skipif(sys.platform != "win32" or ctypes.sizeof(ctypes.c_void_p) != 8, reason="64-bit Windows structures")
def test_the_structures_are_the_size_windows_expects():
    assert [ctypes.sizeof(s) for s in (etw._Logfile, etw._Record, etw._Properties, etw._Enable)] == [448, 112, 376, 48]
    assert etw._library().StartTraceW


@pytest.mark.parametrize("path, name, folder", [
    ("C:\\Windows\\System32\\svchost.exe", "svchost", "windows"),
    ("C:\\Program Files\\A\\b.exe", "b", "program files"),
    ("C:\\Users\\sam\\AppData\\c.exe", "c", "user-writable folder"),
    ("D:\\tools\\d.com", "d.com", "another folder"), ("C:\\WindowsFake\\e.exe", "e", "another folder"),
    ("", "unknown", "unknown")])
def test_what_is_said_about_a_program(monkeypatch, path, name, folder):
    monkeypatch.setenv("SystemRoot", "C:\\Windows")
    monkeypatch.setenv("ProgramFiles", "C:\\Program Files")
    for other in ("ProgramFiles(x86)", "ProgramW6432", "TEMP", "ProgramData"):
        monkeypatch.delenv(other, raising=False)
    assert etw.describe(path) == (name, folder)


def test_programs_are_remembered_for_a_while(monkeypatch):
    now, paths = [0.0], {7: "D:\\x\\seven.exe"}
    monkeypatch.setattr(etw.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(etw, "_image", lambda pid: paths.get(pid, ""))
    who = etw.Programs()
    assert who(4) == ("System", "windows") and who(7)[0] == "seven" and who(8) == ("unknown", "unknown")
    paths[7] = "D:\\x\\other.exe"
    assert who(7)[0] == "seven"
    now[0] = 61
    assert who(7)[0] == "other"             # the number was given to another program
    del paths[7]
    now[0] = 200
    assert who(7)[0] == "other"             # it has ended


@pytest.mark.skipif(sys.platform != "win32", reason="Windows processes")
def test_the_real_name_of_a_real_process():
    assert etw.Programs()(os.getpid())[0].lower().startswith("python")
    assert etw._image(0xFFFFFFF0) == ""
