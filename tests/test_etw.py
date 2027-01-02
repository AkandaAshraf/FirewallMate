"""Windows' connection events (ztmon/etw.py). The events here are made up, byte by byte."""
import contextlib
import ctypes
import ipaddress
import os
import shutil
import struct
import subprocess
import sys
import threading
import time
import uuid
from collections import defaultdict
from types import SimpleNamespace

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
        heard._thread.join(60)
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


SECOND = 10_000_000


# ------------------------------------------------------------- when a program starts
SID = bytes((1, 1)) + bytes(6) + struct.pack("<I", 8192)
DISK = "\\Device\\HarddiskVolume9"                       # no letter leads there


def start_event(pid, path, born=5, parent=99, version=4, sid=SID):
    """The event of a program that starts, in each form that Windows has given it."""
    name, more = path.encode("utf-16-le") + bytes(2), bytes(16)
    if version < 3:
        flags = bytes(4) if version else b""
        return struct.pack("<IQII", pid, born, parent, 1) + flags + name + (more if version > 1 else b"")
    return struct.pack("<IQQIQIIII", pid, 900, born, parent, 901, 1, 0, 1, 0) + sid + name + more


@pytest.mark.parametrize("version", range(6))               # 5: one that is still to come and adds something at the end
def test_the_event_of_a_start_is_read_in_every_form(version):
    path = DISK + "\\Zoë Łu\\a b.exe"
    raw = start_event(4711, path, born=2**57, version=version)
    assert etw.decode_start(version, raw) == (4711, 2**57, 99, path)
    longer = SID[:1] + bytes((5,)) + SID[2:] + bytes(16)
    if version >= 3:
        assert etw.decode_start(version, start_event(7, path, version=version, sid=longer)) == (7, 5, 99, path)
    for size in range(len(raw)):                            # cut short anywhere: a shorter name at most, never an error
        said = etw.decode_start(version, raw[:size])
        assert said is None or (said[:3] == (4711, 2**57, 99) and path.startswith(said[3]))


@pytest.mark.parametrize("raw", [b"", bytes(200), b"\xff" * 200, start_event(0, DISK + "\\a.exe"),
                                 start_event(7, "Registry"), start_event(7, ""), start_event(7, DISK, sid=bytes(12))])
def test_what_is_no_start_of_a_program_is_not_read_as_one(raw):
    assert etw.decode_start(4, raw) is None


@pytest.mark.skipif(sys.platform != "win32", reason="Windows' own description of its events")
def test_the_event_of_a_start_has_the_form_that_this_windows_describes():
    """Each version that this Windows knows, put together from its own description and then read."""
    script = """$e = (Get-WinEvent -ListProvider Microsoft-Windows-Kernel-Process).Events | ? Id -eq 1
    $e | % { "$($_.Version) " + ((([xml]$_.Template).template.data | % { "$($_.name):$($_.inType)" }) -join ' ') }"""
    shell = core._system_directory() / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    said = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-Command", script], capture_output=True,
                          timeout=120, creationflags=subprocess.CREATE_NO_WINDOW).stdout.decode("ascii")
    kinds = {"win:UInt32": bytes(4), "win:UInt64": bytes(8), "win:FILETIME": bytes(8), "win:SID": SID,
             "win:UnicodeString": bytes(2)}
    known = {"ProcessID": struct.pack("<I", 4711), "CreateTime": struct.pack("<Q", 2**57),
             "ParentProcessID": struct.pack("<I", 99), "ImageName": (DISK + "\\a.exe\0").encode("utf-16-le")}
    forms = [line.split() for line in said.splitlines() if line.strip()]
    assert forms
    for version, *fields in forms:
        raw = b"".join(known.get(name) or kinds[kind] for name, kind in (f.split(":", 1) for f in fields))
        assert etw.decode_start(int(version), raw) == (4711, 2**57, 99, DISK + "\\a.exe"), version


@pytest.mark.skipif(sys.platform != "win32", reason="Windows' names of its disks")
def test_the_path_that_windows_itself_uses_is_shown_as_people_write_it():
    room = ctypes.create_unicode_buffer(1024)
    assert ctypes.windll.kernel32.QueryDosDeviceW("C:", room, 1024)
    assert etw._dos(room.value + "\\Windows\\a.exe") == "C:\\Windows\\a.exe"
    assert etw._dos(room.value.upper() + "\\a.exe") == "C:\\a.exe"


@pytest.mark.parametrize("path, shown", [
    ("\\Device\\Mup\\server\\share\\a.exe", "\\\\server\\share\\a.exe"), (DISK + "\\x\\a.exe",) * 2,
    ("C:\\x\\a.exe",) * 2, ("",) * 2, (DISK,) * 2])
def test_a_path_without_a_letter_stays_as_it_is(path, shown):
    assert etw._dos(path) == shown


class Numbers:
    """Windows' process numbers: one is free for another program when its program has ended and nobody holds it."""

    def __init__(self):
        self.paths, self.holds = {}, {}             # what runs; pid -> how many hold it
        self.born, self.count = {}, 1000 * SECOND   # when each was made, and the time now, as Windows counts
        self.parents = {}

    def hold(self, pid):
        if pid not in self.paths:
            return None
        self.holds[pid] = self.holds.get(pid, 0) + 1
        numbers = self

        class Held:
            def ended(self):
                return pid not in numbers.paths

            def born(self):
                return numbers.born[pid]

            def close(self):
                numbers.holds[pid] -= 1
        return Held()

    def start(self, pid, path, parent=0):
        assert pid not in self.paths
        self.parents[pid] = parent
        if self.holds.get(pid):
            return False                            # Windows gives the new program another number
        self.paths[pid], self.born[pid] = path, self.count
        return True

    def later(self, seconds):
        self.now[0] += seconds
        self.count += int(seconds * SECOND)
        return self.count


@pytest.fixture
def numbers(monkeypatch):
    numbers, numbers.now = Numbers(), [100.0]
    monkeypatch.setattr(etw.time, "monotonic", lambda: numbers.now[0])
    monkeypatch.setattr(etw, "_image", lambda pid: numbers.paths.get(pid, ""))
    monkeypatch.setattr(etw, "_hold", numbers.hold)
    monkeypatch.setattr(etw, "_running", lambda: {pid: numbers.parents.get(pid, 0) for pid in numbers.paths})
    monkeypatch.setattr(etw, "_count_now", lambda: numbers.count)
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


# ------------------------------------------- a number that has had more than one owner
CURL, CHROME = "C:\\Windows\\System32\\curl.exe", "D:\\x\\chrome.exe"


@pytest.fixture
def told(numbers):
    """The program with Windows' events of starts and ends. They are heard later than they happen."""
    who = etw.Programs()
    who.look_around(numbers.count)
    who.those_from_before = lambda: who.look_around(numbers.count + 1)      # as if the events began only now

    def start(pid, path, heard=True, parent=0):
        assert numbers.start(pid, path, parent)
        event = etw.STARTED, 4, start_event(pid, DISK + path[2:], numbers.born[pid], parent), numbers.count
        return who.hear(*event) if heard else event

    def end(pid, heard=True):
        del numbers.paths[pid]
        event = etw.OVER, 2, struct.pack("<I", pid) + bytes(80), numbers.count
        return who.hear(*event) if heard else event

    def name(pid, moment):
        with who.at(moment):
            return who(pid)[0], who.sure(pid)
    def line(pid, moment):
        with who.at(moment):
            return [path.rsplit("\\", 1)[1] for _, path in who.started_by(pid)]
    who.start, who.end, who.name, who.line = start, end, name, line
    return who


def test_a_number_given_away_before_the_connection_was_heard_names_the_program_of_then(told, numbers):
    """What went wrong on 25 December 2026: a browser's first connections were told as those of curl."""
    told.start(7, CURL)
    called = numbers.later(0.1)
    ended = told.end(7, heard=False)
    numbers.later(0.2)
    begun = told.start(7, CHROME, heard=False)              # Windows has given the number away already
    browsed = numbers.later(0.1)
    assert told.name(7, called) == ("curl", True)           # the two events of it are still to come
    told.hear(*ended)
    told.hear(*begun)
    assert told.name(7, called) == ("curl", True)           # heard late: still the program of then
    assert told.name(7, browsed) == ("chrome", True)
    with told.at(called):
        assert told.path(7) == DISK + CURL[2:]              # from the event, for it has ended
    with told.at(browsed):
        assert told.path(7) == CHROME                       # from the program itself


def test_a_number_that_changes_hands_many_times_never_gives_a_wrong_name(told, numbers):
    moments, waiting = [], []
    for n in range(60):                                     # every third event is heard only at the end
        waiting.append(told.start(7, f"D:\\x\\p{n}.exe", heard=False))
        moments.append((numbers.later(0.05), f"p{n}"))
        waiting.append(told.end(7, heard=False))
        numbers.later(0.05)
        for event in waiting[:-3]:
            told.hear(*event)
        del waiting[:-3]
    for event in waiting:
        told.hear(*event)
    recent = [(at, name) for at, name in moments if numbers.count - at < etw.KEEP_RUNS]
    assert len(recent) == 60 and all(told.name(7, at) == (name, True) for at, name in recent)


def test_whose_the_number_was_is_not_known_and_no_other_name_is_given(told, numbers):
    """It ran before the events began, was not found by looking around, and has ended since."""
    called = numbers.later(1)
    numbers.later(0.5)
    told.start(7, CHROME)
    assert told.name(7, called) == ("unknown", False)
    assert told.name(7, numbers.count) == ("chrome", True)


def test_a_program_from_before_the_events_is_known_by_its_own_name_also_after_its_end(told, numbers):
    numbers.start(8, "D:\\x\\old.exe")
    told.those_from_before()
    called = numbers.later(5)
    told.end(8)
    numbers.later(0.2)
    told.start(8, CHROME)
    assert told.name(8, called) == ("old", True) and told.name(8, numbers.count) == ("chrome", True)


def test_what_started_a_program_is_known_also_when_all_of_them_have_ended(told, numbers):
    numbers.start(20, "D:\\x\\desk.exe")
    numbers.later(100)
    numbers.start(21, "D:\\x\\editor.exe", parent=20)
    told.those_from_before()
    numbers.later(100)
    told.start(22, "D:\\x\\bash.exe", parent=21)
    told.start(23, "D:\\x\\bash.exe", parent=22)            # a shell that starts itself again: said once
    told.start(24, CURL, parent=23)
    called = numbers.later(0.1)
    for pid in (24, 23, 22, 21):
        told.end(pid)
    numbers.later(0.2)
    for pid in (24, 23, 22, 21):
        told.start(pid, CHROME, parent=20)
    assert told.line(24, called) == ["bash.exe", "editor.exe", "desk.exe"]
    assert told.line(24, numbers.count) == ["desk.exe"]
    assert told.line(20, called) == [] and told.line(99, called) == []
    with told.at(called):
        assert [pid for pid, _ in told.started_by(24)] == [23, 21, 20]


def test_a_program_that_ran_before_the_events_and_starts_itself_again_is_said_once(told, numbers, monkeypatch):
    monkeypatch.setattr(etw, "_dos", lambda path: path.replace(DISK, "D:"))         # as on a disk with a letter
    numbers.start(20, "D:\\x\\desk.exe")
    numbers.later(1)
    numbers.start(21, CHROME, parent=20)
    told.those_from_before()                                # Windows gives these paths in another form than the events
    told.start(22, CHROME, parent=21)
    assert told.line(22, numbers.count) == ["desk.exe"]
    assert told._runs[22][-1].path == told._runs[21][-1].path == CHROME


def test_a_command_line_is_only_read_from_the_program_that_made_the_connection(told, numbers, monkeypatch):
    monkeypatch.setattr(etw, "_command", lambda pid: f"{numbers.paths[pid]} --now" if pid in numbers.paths else "")
    told.start(7, CURL)
    called = numbers.later(0.1)
    with told.at(called):
        assert told.call(7) == CURL + " --now" and told.call(4) == told.call(0) == told.call(99) == ""
    told.end(7)
    assert told.call(7) == ""
    for _ in range(2):                                      # then nothing holds the number any more
        numbers.later(20)
        told(99)
    told.start(7, CHROME)
    with told.at(called):
        assert told.call(7) == ""                           # that of another program would be worse than none
    assert told.call(7) == CHROME + " --now"
    told.forget()
    assert told.call(7) == ""                               # not certain without the events


def test_each_program_that_had_a_number_is_told_from_the_others_without_asking_windows(told, numbers, monkeypatch):
    assert told.owner(7) == 0
    told.start(7, CURL)
    first = numbers.count
    numbers.later(1)
    told.end(7)
    numbers.later(1)
    told.start(7, CHROME)
    second = numbers.later(1)
    monkeypatch.setattr(etw, "_hold", None)
    monkeypatch.setattr(etw, "_image", None)
    assert told.owner(7) == numbers.born[7] == second - etw._SECOND
    with told.at(first):
        assert told.owner(7) == first
    told.forget()
    assert told.owner(7) == 0


@pytest.mark.parametrize("second", [CURL, CHROME])
def test_the_command_line_of_a_starter_is_not_that_of_a_later_program_with_its_number(
        told, numbers, monkeypatch, second):
    monkeypatch.setattr(etw, "_command", lambda pid: f"{numbers.paths[pid]} --now" if pid in numbers.paths else "")
    monkeypatch.setattr(etw, "_ran_long", lambda born: True)            # so late that nothing else is in doubt
    numbers.start(20, CHROME)
    numbers.later(1)
    numbers.start(7, CURL, parent=20)
    told.those_from_before()
    assert told.started_by(7) == [(20, CHROME)] and told.call(20, 7) == CHROME + " --now"
    del numbers.paths[20]
    told._runs.pop(20)                                      # and its end was so long ago that it is forgotten
    for _ in range(2):
        numbers.later(20)
        told(99)
    assert numbers.start(20, second)
    assert told.started_by(7) == [(20, CHROME)] and told.call(20) == second + " --now"
    assert told.call(20, 7) == "" and told.call(7) == CURL + " --now"


@pytest.mark.skipif(sys.platform != "win32", reason="Windows processes")
def test_windows_gives_the_command_line_of_a_program_while_it_runs():
    asked = [sys._base_executable, "-I", "-S", "-c", "input()", "Zoë Łu ü", 'with "quotes"', "x" * 20_000]
    with subprocess.Popen(asked, stdin=subprocess.PIPE, creationflags=subprocess.CREATE_NO_WINDOW) as child:
        assert etw._command(child.pid) == subprocess.list2cmdline(asked)
        child.communicate(b"\n")
        assert etw._command(child.pid) == ""                # it has ended, and is still held here
    assert etw._command(0) == etw._command(4) == ""


def test_no_other_computer_is_asked_for_the_long_form_of_a_path(monkeypatch):
    def ask(short, text, room):
        assert short.startswith("C:")
        text.value = "C:\\Program Files\\a.exe"
        return len(text.value)
    monkeypatch.setattr(etw, "ctypes", SimpleNamespace(
        windll=SimpleNamespace(kernel32={"GetLongPathNameW": ask}), c_wchar_p=None,
        create_unicode_buffer=lambda room: SimpleNamespace(value="")))
    monkeypatch.setattr(etw._long, "WAIT", 60)
    assert etw._long("C:\\PROGRA~1\\a.exe") == "C:\\Program Files\\a.exe"
    for path in ("\\\\server\\share\\PROGRA~1\\a.exe", "C:\\x\\a.exe", "", DISK + "\\PROGRA~1\\a.exe"):
        assert etw._long(path) == path


def test_the_line_of_starts_does_not_grow_without_end(told, numbers):
    for n in range(50):
        told.start(100 + n, f"D:\\x\\p{n}.exe", parent=99 + n)
        numbers.later(0.01)
    assert told.line(149, numbers.count) == ["p48.exe", "p47.exe", "p46.exe"]
    assert all(len(run.by) <= etw.STARTERS for runs in told._runs.values() for run in runs)


def test_a_later_owner_of_the_parents_number_is_not_called_the_parent(numbers):
    numbers.start(30, CURL, parent=31)                      # what started it has ended,
    numbers.later(5)
    numbers.start(31, CHROME)                               # and its number was given to another one
    numbers.start(32, CURL, parent=32)
    who = etw.Programs()
    who.look_around(numbers.count + 1)
    assert who.started_by(30) == [] and who.started_by(32) == []


def test_what_started_a_program_is_the_one_that_had_the_number_when_it_did(told, numbers):
    told.start(20, "D:\\x\\desk.exe")
    late = told.start(21, CURL, heard=False, parent=20)
    numbers.later(0.1)
    told.end(20)
    told.start(20, CHROME)
    told.hear(*late)
    assert told.line(21, numbers.count) == ["desk.exe"]


def test_a_program_found_after_events_were_lost_is_not_called_the_one_that_started_an_older_one(told, numbers):
    late = told.start(21, CURL, heard=False, parent=20)     # who had the number 20 then was never heard
    numbers.later(0.1)
    numbers.start(20, CHROME)
    told.look_around()
    told.hear(*late)
    assert told.line(21, numbers.count) == []
    told.start(22, CURL, parent=20)
    assert told.line(22, numbers.count) == ["chrome.exe"]


def test_a_start_that_was_found_by_looking_first_is_one_program_and_not_two(told, numbers):
    event = told.start(7, CURL, heard=False)
    told.look_around()
    assert told.name(7, numbers.count) == ("curl", False)   # until just before it can have been another one's number
    told.hear(*event)
    assert len(told._runs[7]) == 1 and told.name(7, numbers.count) == ("curl", True)


def test_a_start_that_cannot_be_read_is_another_program_all_the_same(told, numbers):
    told.start(7, CURL)
    called = numbers.later(0.1)
    told.end(7)
    numbers.later(0.1)
    numbers.start(7, CHROME)
    told.hear(etw.STARTED, 4, struct.pack("<I", 7) + bytes(60), numbers.count)
    assert told.name(7, called) == ("curl", True)
    assert told.name(7, numbers.count) == ("chrome", False)         # asked of Windows: so it can be the next one's
    told.hear(etw.STARTED, 4, b"\x07", numbers.count)               # not even a number in it
    told.hear(etw.OVER, 2, b"", numbers.count)


def test_events_that_were_lost_are_made_up_for_by_looking_again(told, numbers):
    told.start(7, CURL)
    told.start(9, "D:\\x\\nine.exe")
    called = numbers.later(1)
    for pid in (7, 9):
        told.end(pid, heard=False)
    numbers.later(1)
    told.start(7, CHROME, heard=False)
    told.start(11, "D:\\x\\eleven.exe")                    # the next event that does arrive
    numbers.later(1)
    told.look_around()
    assert told.name(7, called) == ("curl", True) and told.name(7, numbers.count) == ("chrome", False)
    assert told.name(9, called) == ("nine", True)
    assert told.name(9, numbers.later(20)) == ("unknown", False)
    assert told.name(11, numbers.count) == ("eleven", True)
    numbers.later(41)
    assert told.name(7, numbers.count) == ("chrome", True)  # it has had the number for so long


def test_when_the_events_end_nothing_is_answered_from_memory(told, numbers):
    told.start(7, CURL)
    told.end(7)
    told.forget()
    numbers.start(7, CHROME)
    assert told.name(7, numbers.count) == ("chrome", False)         # it can have begun after the connection
    numbers.later(61)
    assert told.name(7, numbers.count) == ("chrome", True)          # by now it cannot
    told.hear(etw.STARTED, 4, start_event(7, DISK + "\\late.exe"), numbers.count)
    told.look_around()
    assert not told._runs


def test_a_flood_of_programs_does_not_fill_the_memory(told, numbers, monkeypatch):
    monkeypatch.setattr(etw, "MAX_RUNS", 200)
    numbers.start(5, "D:\\x\\five.exe")
    told.those_from_before()
    for n in range(3000):                                   # none of them ends
        told.hear(etw.STARTED, 4, start_event(1000 + n, DISK + f"\\p{n}.exe", born=n + 1), numbers.later(0.001))
        assert sum(map(len, told._runs.values())) == told._many <= 201
    assert told.name(3999, numbers.count)[0] == "p2999"
    numbers.later(100)
    assert told.name(5, numbers.count) == ("five", True)    # no longer in the list, but asked of Windows


def test_programs_that_ended_are_forgotten_after_a_while(told, numbers):
    for pid in range(10, 200):
        told.start(pid, CURL)
        told.end(pid)
    numbers.later(130)
    told.start(9, CHROME)
    assert set(told._runs) == {9} and told._many == 1


def record(provider, ident, raw, stamp, version=0):
    held = ctypes.create_string_buffer(raw, max(1, len(raw)))
    made = etw._Record(length=len(raw), data=ctypes.addressof(held))
    made.header.ident, made.header.stamp, made.header.rest[0], made.held = ident, stamp, version, held
    ctypes.memmove(made.header.provider.raw, uuid.UUID(provider).bytes_le, 16)
    return ctypes.pointer(made)


def test_the_events_of_both_kinds_as_windows_hands_them_over(told, numbers):
    seen = []
    listener = etw.Listener(lambda *flow: seen.append((told(flow[2])[0], told.sure(flow[2]))), lambda: {MINE},
                            programs=told)
    for pid, path in ((77, CURL), (78, CHROME)):
        numbers.start(pid, path)
        listener._event(record(etw.PROCESSES, 1, start_event(pid, DISK + path[2:], numbers.born[pid]),
                               numbers.count, version=4))
    called = numbers.later(0.1)
    del numbers.paths[77]
    listener._event(record(etw.PROCESSES, 2, struct.pack("<I", 77) + bytes(80), numbers.later(0.1), version=2))
    numbers.start(77, CHROME)
    listener._event(record(etw.PROCESSES, 1, start_event(77, DISK + CHROME[2:], numbers.born[77]), numbers.later(0.1),
                           version=4))
    listener._event(record(etw.PROVIDER, 12, event(SERVER, 443, MINE, 50001), called))      # when it happened counts
    assert seen == [("curl", True)]
    # a number that both have: of the other one it is no connection, and nothing else of it is read
    for ident in (12, 15, 1, 2, 3):
        listener._event(record(etw.PROCESSES, ident if ident > 2 else 9, event(FRIEND, 50100, MINE, 3389), called))
    assert len(seen) == 1 and not listener.failed
    listener._event(record(etw.PROVIDER, 15, event(FRIEND, 50100, MINE, 3389, pid=78), numbers.count))
    assert seen[1:] == [("chrome", True)]


def test_a_session_hears_of_programs_too_and_forgets_them_at_its_end(heard, monkeypatch, told):
    calls, enabled = [], []
    heard._programs = told
    told.look_around = lambda before=0: calls.append(before)
    told.forget = lambda: calls.append("forget")
    real = Library.EnableTraceEx2

    def enable(self, session, provider, *rest):
        enabled.append(str(uuid.UUID(bytes_le=bytes(provider._obj.raw))))
        return real(self, session, provider, *rest)
    monkeypatch.setattr(Library, "EnableTraceEx2", enable)
    ok, library = begin(heard, monkeypatch, enable=(0, 0))
    assert ok and enabled == [etw.PROVIDER, etw.PROCESSES] and library.calls[1:3] == ["filtered"] * 2
    assert calls[0] > 0 and calls[1] == "forget"
    library.ControlTraceW = lambda session, name, properties, what: setattr(properties._obj, "lost", 3) or 0
    heard.count_lost()
    assert calls[-1] == 0
    before = len(calls)
    heard.count_lost()                                      # nothing more was lost
    assert len(calls) == before
    heard.stop()
    assert calls[-1] == "forget"


def test_without_the_events_of_programs_the_connections_are_heard_all_the_same(heard, monkeypatch, told):
    heard._programs = told
    told.forget()
    ok, library = begin(heard, monkeypatch, enable=(0, 87))
    assert ok and library.calls[1:3] == ["filtered"] * 2 and not told._told       # so that no name is called certain
    heard.stop()


@pytest.mark.skipif(sys.platform != "win32", reason="Windows processes")
def test_a_real_program_is_the_same_one_however_it_is_asked_for():
    who = etw.Programs()
    who.look_around(etw._count_now())
    run = who._runs[os.getpid()][-1]
    assert run.born == etw._hold(os.getpid()).born() > 0 and run.path == etw._image(os.getpid())
    assert abs(etw._count_now() - run.born) < 86400 * 30 * SECOND
    assert who.sure(os.getpid()) and who(os.getpid())[0].lower().startswith("python")
    with subprocess.Popen([sys._base_executable, "-I", "-S", "-c", "input()"], stdin=subprocess.PIPE,
                          creationflags=subprocess.CREATE_NO_WINDOW) as child:
        who.look_around()
        line = who._runs[child.pid][-1].by
        child.communicate(b"\n")
    mine = who._runs[os.getpid()][-1]                       # one that starts itself again is not named twice
    assert line == (mine.by if mine.path.lower() == etw._long(sys._base_executable).lower()
                    else ((os.getpid(), mine.path), *mine.by)[:etw.STARTERS])


ONE_PACKET = ("import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); "
              "s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 0); s.sendto(b'x', ('239.255.77.77', {port}))")


def _through_the_shell(shell: str, port: int) -> subprocess.CompletedProcess:
    """One line and not a list: cmd.exe reads quotation marks in its own way, and Python writes those of a list in
    another."""
    packet = [sys._base_executable, "-I", "-S", "-c", ONE_PACKET.format(port=port)]
    return subprocess.run(f'"{shell}" /d /s /c "{subprocess.list2cmdline(packet)}"', check=False, capture_output=True,
                          creationflags=subprocess.CREATE_NO_WINDOW)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows processes")
def test_the_program_that_the_next_test_starts_does_start():
    """That one needs rights that a developer's PC mostly does not give, and would be wrong unnoticed there."""
    done = _through_the_shell(str(core._system_directory() / "cmd.exe"), 47000)
    assert (done.returncode, done.stdout, done.stderr) == (0, b"", b"")


@pytest.mark.skipif(sys.platform != "win32" or not ctypes.windll.shell32.IsUserAnAdmin(),
                    reason="Windows' events need administrator rights (GitHub's tests have them)")
def test_real_programs_that_live_for_a_moment_are_named_by_windows_own_events():
    """Each sends one packet that does not leave this PC, and has ended before anybody hears of it."""
    who, seen, port, shell = etw.Programs(), {}, 47000, str(core._system_directory() / "cmd.exe")

    def heard(protocol, direction, pid, local, lport, remote, rport):
        seen.setdefault(rport, (who(pid), who.path(pid), who.sure(pid), who.started_by(pid)))
    listener = etw.Listener(heard, set, name="FirewallMate-connections-test", programs=who)
    assert listener.start(), listener.problem
    try:
        for n in range(20):
            done = _through_the_shell(shell, port + n)
            assert done.returncode == 0, (n, done.stderr)
        end = time.monotonic() + 30
        while time.monotonic() < end and len({p for p in seen if port <= p < port + 20}) < 20:
            time.sleep(0.2)
        assert who._told and not listener.failed, listener.fault
        assert not (missing := [n for n in range(20) if port + n not in seen]), (missing, len(seen), listener.lost)
        for n in range(20):
            (name, _), path, sure, line = seen[port + n]
            assert name.lower().startswith("python") and sure, (n, name, path)
            assert os.path.samefile(path, sys._base_executable)
            assert line and line[0][1].lower() == shell.lower(), line
        started = [run for runs in who._runs.values() for run in runs if run.began and run.ended]
        assert len(started) >= 20                           # so both events were heard and could be read
    finally:
        listener.stop()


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


class Slow:
    """Windows' answers about short names, each only once the test lets it come."""

    def __init__(self, monkeypatch):
        self.asked, self.let = [], defaultdict(threading.Event)
        monkeypatch.setattr(etw, "_full", self.answer)
        monkeypatch.setattr(etw.ctypes, "windll", None, raising=False)      # on every system
        self.full, self.now = etw._InFull(), 1000.0
        self.full.WAIT = 0.01
        monkeypatch.setattr(etw.time, "monotonic", lambda: self.now)

    def answer(self, path):
        self.asked.append(path)
        assert self.let[path].wait(60)
        return path.replace("~1", " in full")

    def arrived(self, path):
        self.let[path].set()
        until = time.perf_counter() + 60
        while not self.full._asked[path][1]:
            assert time.perf_counter() < until
            time.sleep(0.001)


def test_who_lets_everybody_wait_that_asks_for_a_long_name_holds_up_nothing(monkeypatch):
    slow, joined, real = Slow(monkeypatch), [], threading.Thread.join
    monkeypatch.setattr(threading.Thread, "join",
                        lambda self, timeout=None: joined.append(timeout) or real(self, timeout))
    full, paths = slow.full, [f"C:\\a{n}~1\\x.exe" for n in range(20)]
    try:
        assert [full(path) for path in paths] == paths and joined == [full.WAIT]    # one was waited for, a moment
        assert len(slow.asked) == full.MOST                 # and the others do not even ask
        assert full(paths[0]) == paths[0] and joined == [full.WAIT] and len(slow.asked) == full.MOST
        slow.arrived(paths[0])
        assert full(paths[0]) == "C:\\a0 in full\\x.exe" and len(slow.asked) == full.MOST
        assert full(paths[9]) == paths[9] and joined == [full.WAIT]         # there is room for one more, not for time
        slow.now += full.REST
        slow.arrived(paths[1])
        slow.let[paths[10]].set()
        full.WAIT = 60
        assert full(paths[10]) == "C:\\a10 in full\\x.exe" and joined == [0.01, 60]
        slow.now += full.KEEP + 1                           # the name may stand for another folder by now
        slow.let[paths[0]].set()
        assert full(paths[0]) == "C:\\a0 in full\\x.exe" and slow.asked.count(paths[0]) == 2
    finally:
        for path in paths:
            slow.let[path].set()


def test_the_long_names_of_many_paths_are_not_kept_for_good(monkeypatch):
    slow = Slow(monkeypatch)
    slow.full.WAIT = 60
    for n in range(1100):
        path = f"C:\\a{n}~1\\x.exe"
        slow.let[path].set()
        assert slow.full(path) == f"C:\\a{n} in full\\x.exe"
    assert len(slow.full._asked) < 600


@pytest.mark.parametrize("path, folder", [
    (r"C:\Windows\REGIST~1\CRMLog\x.exe", "another folder"), (r"C:\Windows\MICROS~1.NET\x.exe", "another folder"),
    (r"C:\Windows\System32\TASKS_~12\x.exe", "another folder"), (r"C:\Windows\System32\MALWAR~1.EXE", "windows"),
    (r"C:\Windows\a longer name~1\x.exe", "windows"), (r"C:\Windows\tool~x\x.exe", "windows"),
    (r"C:\Program Files\TOOL~1\x.exe", "program files")])
def test_a_folder_of_windows_known_by_its_short_name_only_is_not_called_windows_own(monkeypatch, path, folder):
    monkeypatch.setattr(etw, "_folders", lambda: ("C:\\Windows", ("C:\\Program Files",), "C:\\ProgramData"))
    monkeypatch.delenv("TEMP", raising=False)
    assert etw.describe(path)[1] == folder


@contextlib.contextmanager
def folder_held(path):
    """Held so that whoever wants to look into it has to wait. Nothing else on the disk is touched."""
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.restype = kernel.CreateEventW.restype = ctypes.c_void_p

    class Later(ctypes.Structure):
        _fields_ = [("a", ctypes.c_void_p), ("b", ctypes.c_void_p), ("c", ctypes.c_uint64), ("event", ctypes.c_void_p)]
    later, room = Later(event=kernel.CreateEventW(None, 1, 0, None)), ctypes.create_string_buffer(24)
    folder = ctypes.c_void_p(kernel.CreateFileW(str(path), 1, 0, None, 3, 0x42000000, None))    # list it; not shared
    kernel.DeviceIoControl(folder, 0x90240, struct.pack("<HHII", 1, 12, 3, 1), 12, room, 24, None, ctypes.byref(later))
    waits = ctypes.get_last_error() == 997
    try:
        if not waits:
            pytest.skip("this disk does not let a folder be held like that")
        yield
    finally:
        kernel.CloseHandle(folder)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows' files")
def test_a_folder_that_is_held_does_not_hold_up_the_look_at_other_programs(tmp_path, monkeypatch):
    """Both answers are there while somebody else still waits for that folder. Windows can end the waiting by itself
    after some seconds, so a PC that stood still for so long is tried again, with nothing known from before."""
    held = tmp_path / "held"
    (held / "a~1").mkdir(parents=True)
    shutil.copyfile(core._system_directory() / "PING.EXE", held / "a~1" / "tool.exe")
    child = subprocess.Popen([str(held / "a~1" / "tool.exe"), "-n", "600", "127.0.0.1"], stdout=subprocess.DEVNULL,
                             creationflags=subprocess.CREATE_NO_WINDOW)
    try:
        for _ in range(3):
            seen = etw.Programs()
            monkeypatch.setattr(etw, "_long", etw._InFull())
            with folder_held(held):
                waits = threading.Thread(target=etw._full, args=(str(held / "a~1" / "tool.exe"),), daemon=True)
                waits.start()
                waits.join(0.5)
                keeps = waits.is_alive()
                assert seen.path(child.pid).lower().endswith("\\a~1\\tool.exe")
                assert seen.path(os.getpid()).lower() == etw._image(os.getpid()).lower() != ""
                still = waits.is_alive()
            waits.join(60)
            if still or not keeps:
                break
        assert still or not keeps               # without the limit: not before it is let go
    finally:
        child.kill()
        child.wait()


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
