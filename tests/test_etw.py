"""Windows' connection events (ztmon/etw.py). The events here are made up, byte by byte."""
import ctypes
import ipaddress
import os
import shutil
import struct
import subprocess
import sys

import pytest

from ztmon import core, etw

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


TCP_OUT, TCP_IN, UDP_OUT, UDP_IN = 12, 15, 42, 43


@pytest.mark.parametrize("many, one", [
    (UDP_IN, TCP_IN), (UDP_IN, TCP_OUT), (UDP_OUT, TCP_IN), (TCP_OUT, TCP_IN), (28, TCP_IN), (59, 31),
    (TCP_IN, TCP_OUT), (TCP_IN, UDP_IN)])
def test_many_events_of_one_kind_do_not_hide_another_in_the_same_second(heard, monkeypatch, many, one):
    monkeypatch.setattr(etw.time, "monotonic", lambda: 1000.0)
    monkeypatch.setattr(etw, "MAX_PER_SECOND", 50)

    def flow(ident, port):
        return event(MINE6, port, SERVER6, 50000) if ident in etw._V6 else event(MINE, port, FRIEND, 50000)
    for port in range(1, 201):
        heard.take(many, flow(many, port))
    assert len(heard.seen) == 50 and heard.skipped == 150
    heard.take(one, flow(one, 3389))
    assert len(heard.seen) == 51 and heard.seen[-1][:2] == etw.EVENTS[one] and heard.skipped == 150


def test_ip_version_4_and_6_share_the_places_of_their_kind(heard, monkeypatch):
    monkeypatch.setattr(etw.time, "monotonic", lambda: 1000.0)
    monkeypatch.setattr(etw, "MAX_PER_SECOND", 50)
    for port in range(1, 41):
        heard.take(43, event(MINE, port, FRIEND, 50000))
        heard.take(59, event(MINE6, port, SERVER6, 50000))
    assert len(heard.seen) == 50 and heard.skipped == 30


def test_an_error_never_reaches_windows_and_is_not_called_a_flood(heard):
    assert (heard.failed, heard.fault) == (0, "")
    heard._event(None)
    heard._event(None)
    assert heard.skipped == 0 and heard.failed == 2 and heard.fault.startswith("AttributeError at etw.py:")


def test_an_event_that_failed_is_taken_when_it_is_heard_again(heard):
    raw, works = event(FRIEND, 50100, MINE, 3389), []

    def on_flow(*flow):
        if not works:
            raise ValueError("odd")
        works.append(flow)
    heard._on_flow = on_flow
    with pytest.raises(ValueError):
        heard.take(15, raw)
    works.append("now")
    heard.take(15, raw)
    heard.take(15, raw)
    assert works[1:] == [("tcp", "in", 77, MINE, 3389, FRIEND, 50100)]


def test_which_end_is_this_pc_not_known_yet_is_no_reason_to_forget_the_flow():
    seen, mine = [], set()
    listener = etw.Listener(lambda *flow: seen.append(flow), lambda: mine)
    listener.take(43, event(MINE, 3389, FRIEND, 50003))
    assert not seen
    mine.add(MINE)
    listener.take(43, event(MINE, 3389, FRIEND, 50003))
    assert len(seen) == 1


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


class Numbers:
    """Windows' process numbers: one is free for another program when its program has ended and nobody holds it."""

    def __init__(self):
        self.paths, self.holds = {}, {}             # what runs; pid -> how many hold it

    def hold(self, pid):
        if pid not in self.paths:
            return None
        self.holds[pid] = self.holds.get(pid, 0) + 1
        numbers = self

        class Held:
            def ended(self):
                return pid not in numbers.paths

            def close(self):
                numbers.holds[pid] -= 1
        return Held()

    def start(self, pid, path):
        assert pid not in self.paths
        if self.holds.get(pid):
            return False                            # Windows gives the new program another number
        self.paths[pid] = path
        return True


@pytest.fixture
def numbers(monkeypatch):
    numbers, numbers.now = Numbers(), [100.0]
    monkeypatch.setattr(etw.time, "monotonic", lambda: numbers.now[0])
    monkeypatch.setattr(etw, "_image", lambda pid: numbers.paths.get(pid, ""))
    monkeypatch.setattr(etw, "_hold", numbers.hold)
    return numbers


def test_a_program_that_ended_is_known_for_a_while_and_its_number_is_no_other_programs(numbers):
    who = etw.Programs()
    assert numbers.start(7, "D:\\x\\seven.exe")
    assert who(4) == ("System", "windows") and who(7)[0] == "seven" and who(8) == ("unknown", "unknown")
    del numbers.paths[7]
    for later in (0, 5, 9):                         # the last events of a program come after its end
        numbers.now[0] = 100 + later
        assert who(7)[0] == "seven" and who.path(7) == "D:\\x\\seven.exe"
        assert not numbers.start(7, "D:\\x\\other.exe")
    numbers.now[0] = 150
    assert who(7)[0] == "seven"                     # its end is noticed only now
    numbers.now[0] = 200
    who(8)                                          # anything that is asked tidies up
    assert not numbers.holds[7] and numbers.start(7, "D:\\x\\other.exe")
    assert who(7)[0] == "other" and who.path(7) == "D:\\x\\other.exe"
    numbers.now[0] = 5000                           # one that still runs stays held, whether it is asked for or not
    who(8)
    assert numbers.holds[7] == 1 and who(7)[0] == "other"


def test_a_number_that_is_not_held_is_never_answered_from_memory(numbers, monkeypatch):
    monkeypatch.setattr(etw, "_hold", lambda pid: None)
    who = etw.Programs()
    numbers.start(7, "C:\\Windows\\System32\\svchost.exe")
    assert who(7) == ("svchost", "windows")
    del numbers.paths[7]
    assert who(7) == ("unknown", "unknown") and who.path(7) == ""
    numbers.start(7, "D:\\x\\other.exe")
    assert who(7)[0] == "other"


def test_a_crowd_of_programs_leaves_nothing_held(numbers):
    who = etw.Programs()
    for pid in range(5, 5005):
        numbers.start(pid, f"D:\\x\\{pid}.exe")
        assert who(pid)[0] == str(pid)
        assert sum(numbers.holds.values()) == len(who._known) <= 2001


@pytest.mark.skipif(sys.platform != "win32", reason="Windows processes")
def test_a_real_program_that_ended_is_still_known_and_is_let_go():
    who = etw.Programs(keep=-1.0)
    with subprocess.Popen([sys.executable, "-c", "input()"], stdin=subprocess.PIPE) as child:
        name = who(child.pid)[0]
        assert name.lower().startswith("python") and not who._known[child.pid].held.ended()
        child.communicate(b"\n")
    assert who._known[child.pid].held.ended()
    who(os.getpid())                        # with no time to keep them, whatever is asked next lets go of it
    assert child.pid not in who._known and who(child.pid)[0] != name


@pytest.mark.skipif(sys.platform != "win32", reason="Windows processes")
def test_the_real_name_of_a_real_process():
    assert etw.Programs()(os.getpid())[0].lower().startswith("python")
    assert etw._image(0xFFFFFFF0) == ""


@pytest.mark.skipif(sys.platform != "win32", reason="Windows processes")
def test_a_program_started_by_the_short_name_of_its_folder_is_known_by_the_long_one(tmp_path):
    folder = tmp_path / "a folder with a long name"
    folder.mkdir()
    shutil.copyfile(core._system_directory() / "PING.EXE", folder / "tool.exe")
    text = ctypes.create_unicode_buffer(1024)
    ctypes.windll.kernel32.GetShortPathNameW(str(folder), text, 1024)
    if "~" not in text.value.rsplit("\\", 1)[-1]:
        pytest.skip("this disk makes no short names")
    child = subprocess.Popen([f"{text.value}\\tool.exe", "-n", "60", "127.0.0.1"], stdout=subprocess.DEVNULL,
                             creationflags=subprocess.CREATE_NO_WINDOW)
    try:
        assert etw._image(child.pid).lower().endswith("\\a folder with a long name\\tool.exe")
    finally:
        child.kill()
        child.wait()
