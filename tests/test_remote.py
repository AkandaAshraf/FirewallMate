"""Programs that let somebody else control this PC (ztmon/remote.py): noticed, explained, closed on a click only.

No such program is installed or started here. A pretend Windows says which
programs run and what their files say about themselves.
"""
import contextlib
import copy
import ctypes
import json
import os
import shutil
import subprocess
import threading
import time
from ctypes import wintypes
from pathlib import Path
from types import SimpleNamespace

import pytest

import sentinel_app as app
from conftest import LAN_IP, PEER, ZT_IP
from ztmon import core, makers, redact, remote
from ztmon.remote import Facts, RemoteTools, recognise

DOWNLOADS = "C:\\Users\\someone\\Downloads\\"
INSTALLED = "C:\\Program Files\\"
ANYDESK = Facts("AnyDesk", "AnyDesk", "", "AnyDesk Software GmbH")
NX = Facts("", "", "", "NoMachine S.a.r.l.")


def test_waiting_to_tell_does_not_put_off_the_next_look():
    looks, over = [], threading.Event()

    class Tools:
        problem = ""

        def scan(self):
            looks.append(time.monotonic())
            if len(looks) == 2:
                over.set()
            return len(looks) == 1

    watcher = remote.Watcher(Tools(), lambda: time.sleep(0.6))      # the regular check has the lock that long
    watcher.PAUSE = 0.01
    watcher.start()
    assert over.wait(30)
    watcher.stop()
    assert looks[1] - looks[0] < 5.0                                # it was more than ten times the wait


class Pretend:
    def __init__(self):
        self.programs, self.files, self.stopped, self.holds, self.clock = {}, {}, [], set(), 100
        self.fails = None
        self.start(4000, "C:\\Windows\\explorer.exe", Facts("Microsoft Windows", "Explorer", "", "Microsoft Windows"))

    def start(self, pid, path, facts=ANYDESK):
        self.clock += 1
        self.programs[pid] = (path, self.clock)
        self.files[path] = facts

    def running(self):
        if self.fails:
            raise OSError(self.fails)
        return {pid: path.rsplit("\\", 1)[-1] for pid, (path, _) in self.programs.items()}

    def where(self, pid):
        return self.programs.get(pid)

    def facts(self, path):
        return self.files[path]

    def end(self, pid, path, started):
        if self.programs.get(pid) != (path, started):
            return True
        if pid in self.holds:
            return False
        del self.programs[pid]
        return True

    def stop_services(self, pids):
        self.stopped.append(set(pids))


@pytest.fixture
def pc():
    (core.DATA / "remote-tools.json").unlink(missing_ok=True)
    yield Pretend()
    (core.DATA / "remote-tools.json").unlink(missing_ok=True)


def watched(pc):
    tools = RemoteTools(pc, folders=("c:\\program files\\", "c:\\windows\\"))
    tools.scan()
    return tools


def test_only_what_runs_now_is_compared_with_the_pattern_database(pc):
    tools, seen, real = watched(pc), [], pc.facts
    pc.start(5000, DOWNLOADS + "AnyDesk.exe")
    pc.start(5001, DOWNLOADS + "tool.exe", Facts(product="Tool"))
    tools.scan()
    assert {(pid, path) for pid, path, _ in tools.programs()} == {
        (4000, "C:\\Windows\\explorer.exe"), (5000, DOWNLOADS + "AnyDesk.exe"), (5001, DOWNLOADS + "tool.exe")}
    tools.stop("anydesk")                                       # closed by this program itself
    assert {pid for pid, _, _ in tools.programs()} == {4000, 5001}
    pc.start(5001, DOWNLOADS + "other.exe", Facts(product="Other"))     # the number belongs to another one now

    def facts(path):                                            # its file can take seconds to be read
        seen.append({pid for pid, _, _ in tools.programs()})
        return real(path)
    pc.facts = facts
    tools.scan()
    assert seen == [{4000}]
    assert (5001, DOWNLOADS + "other.exe", Facts(product="Other")) in tools.programs()


@pytest.fixture
def page(sentinel, snap, pc, monkeypatch):
    """The dashboard beside a PC where nothing of the kind runs yet."""
    client, headers = sentinel
    page = type("Page", (), {})()
    page.told, page.pc, page.tools = [], pc, watched(pc)
    monkeypatch.setattr(app.listener, "problem", None)          # connections are told as they happen
    monkeypatch.setattr(app, "tools", page.tools)
    monkeypatch.setattr(app.threat, "_toast_async", lambda title, text: page.told.append((title, text)))
    monkeypatch.setattr(app.poller, "_snapshot", snap)

    def look():
        if page.tools.scan():
            app._on_tool()
    page.look = look
    page.state = lambda: client.get("/api/state", headers=headers).get_json()
    page.found = lambda: [e for e in page.state()["events"] if e["kind"] == "remote-tool"]

    def say(action, tool="anydesk", place=None, **more):
        got = client.post("/api/remote", json={"action": action, "tool": tool, "place": place, **more}, headers=headers)
        return got.status_code, got.get_json()
    page.say = say
    return page


# ----------------------------------------------------------------- which program it is
@pytest.mark.parametrize("path,facts,tool", [
    (DOWNLOADS + "AnyDesk.exe", Facts(), "anydesk"),                                    # says nothing but its name
    (DOWNLOADS + "invoice.exe", ANYDESK, "anydesk"),                                    # renamed
    (DOWNLOADS + "bank-help.exe", Facts(signer="philandro Software GmbH"), "anydesk"),  # renamed, details removed
    (DOWNLOADS + "x.exe", Facts(original="TeamViewer.exe"), "teamviewer"),
    (DOWNLOADS + "x.exe", Facts(product="RustDesk"), "rustdesk"),
    (DOWNLOADS + "x.exe", Facts(description="UltraViewer Desktop"), "ultraviewer"),
    (DOWNLOADS + "support.client.exe", Facts(signer="ConnectWise, LLC"), "screenconnect"),
    (INSTALLED + "NoMachine\\bin\\nxexec.exe", NX, "nomachine"),
    (INSTALLED + "NoMachine\\bin\\nxd.exe", Facts("NoMachine NX Server", signer=NX.signer), "nomachine"),
    (INSTALLED + "WindowsApps\\MicrosoftCorporationII.QuickAssist_2.0.69.0_x64__8wekyb3d8bbwe\\"
     "Microsoft.RemoteAssistance.QuickAssist\\QuickAssist.exe",
     Facts("Quick Assist", "Quick Assist Component", "QuickAssist.exe"), "quickassist"),
    (DOWNLOADS + "help.exe", Facts("Microsoft® Windows® Operating System", "Windows Remote Assistance", "msra.exe.mui"),
     "msra"),                                                                           # as Windows' own file says it
    (INSTALLED + "Google\\Chrome Remote Desktop\\remoting_host.exe", Facts(signer="Google LLC"), "chrome-remote"),
    (DOWNLOADS + "Supremo.exe", Facts(signer="Nanosystems S.r.l."), "supremo"),
    (DOWNLOADS + "a.exe", Facts(product="LogMeIn Rescue"), "goto"),
    (INSTALLED + "LogMeIn Hamachi\\hamachi-2-ui.exe", Facts("LogMeIn Hamachi", "Hamachi Client"), None),    # a VPN
    (INSTALLED + "Splashtop\\strwinclt.exe", Facts("Splashtop Business", signer="Splashtop Inc."), None),
    *((INSTALLED + f"VNC\\{name}.exe", Facts(), "vnc") for name in (
        "tvnserver", "winvnc", "winvnc4", "uvnc_service", "vncserver", "vncserverui", "vncservice")),
    # and what is none
    (INSTALLED + "Acme\\WinService.exe", Facts("Acme Backup", "Acme Backup", "WinService.exe", "Acme"), None),
    (INSTALLED + "Acme\\updater.exe", Facts("Acme Backup", "", "WinServiceHost.exe"), None),
    (DOWNLOADS + "WinServer.exe", Facts(), None), (DOWNLOADS + "winservices_helper.exe", Facts(), None),
    (INSTALLED + "NoMachine\\bin\\nxplayer.exe", Facts("NoMachine Player", signer=NX.signer), None),   # looks at others
    # as the real files say it
    (INSTALLED + "NoMachine\\bin\\nxplayer.exe",
     Facts("NoMachine Player", "NoMachine Player", "nxplayer.exe", NX.signer), None),
    (INSTALLED + "NoMachine\\bin\\nxrunner.exe",
     Facts("NoMachine Client", "NoMachine Client", "nxrunner.exe", NX.signer), None),
    (DOWNLOADS + "x.exe", Facts("NoMachine Player", "NoMachine Player", "nxplayer.exe", NX.signer), None),  # renamed
    (INSTALLED + "Remote Utilities - Viewer\\rutview.exe",
     Facts("Remote Utilities", "Remote Utilities - Viewer", signer="Remote Utilities LLC"), None),
    (INSTALLED + "Remote Utilities - Viewer\\rutview.exe", Facts(), None),            # not read yet, or never
    # the part that lets others in, under the name of the one that only looks
    (DOWNLOADS + "nxplayer.exe", NX, "nomachine"),                      # nxserver.exe says no more than that
    (DOWNLOADS + "nxplayer.exe", Facts("NoMachine NX Server", "NoMachine NX Server", "nxd.exe", NX.signer),
     "nomachine"),
    (DOWNLOADS + "nxrunner.exe", Facts("NoMachine Display Monitor", "", "nxdisplay.exe", NX.signer), "nomachine"),
    (DOWNLOADS + "nxserver.exe", Facts("NoMachine NX Server", original="nxplayer.exe"), "nomachine"),   # says both
    (DOWNLOADS + "strwinclt.exe", Facts("Splashtop Streamer", signer="Splashtop Inc."), "splashtop"),
    (DOWNLOADS + "strwinclt.exe", Facts(signer="Splashtop Inc."), "splashtop"),
    (DOWNLOADS + "rutview.exe", Facts("Remote Utilities", "Remote Utilities - Host"), "remoteutilities"),
    (DOWNLOADS + "rutview.exe", Facts(original="rutserv.exe"), "remoteutilities"),
    (INSTALLED + "Google\\Chrome\\Application\\chrome.exe", Facts("Google Chrome", signer="Google LLC"), None),
    ("C:\\Windows\\System32\\notepad.exe", Facts(signer="Microsoft Corporation"), None),
    (INSTALLED + "Zoom\\bin\\Zoom.exe", Facts("Zoom Workplace", signer="Zoom Communications, Inc."), None),
    (INSTALLED + "GoTo\\GoTo.exe", Facts("GoTo", signer="GoTo Technologies USA, LLC"), None),          # meetings
    ("C:\\dev\\nxd-server.exe", Facts(), None), ("", Facts(), None)])
def test_a_program_is_known_by_its_publisher_its_details_or_its_name(path, facts, tool):
    found = recognise(path, facts)
    assert (found.id if found else None) == tool


# ------------------------------------------------------------------- the warning
@pytest.mark.parametrize("path", [DOWNLOADS + "AnyDesk.exe", DOWNLOADS + "invoice.exe"])
def test_a_copy_from_downloads_is_told_about_as_it_starts_in_plain_words(page, path):
    assert page.found() == [] and page.state()["remote"]["running"] == []
    page.pc.start(10, path)
    page.look()
    title, text = page.told[0]
    assert "AnyDesk has just started" in title and "someone else see and control this PC" in text and "Hang up" in text
    assert "open FirewallMate" in text and len(text) < 200          # what to do is not cut off
    assert "scam" not in (title + text).lower()                     # that cannot be known here
    [event] = page.found()
    assert event["severity"] == "critical" and page.state()["threatLevel"] == "critical"
    row = page.state()["remote"]["running"][0]
    assert row["fresh"] and not row["installed"] and not row["out"] and row["inside"] == []
    assert page.pc.programs.get(10), "nothing is closed without a click"
    for _ in range(3):
        page.look()
        app._on_snapshot(copy.deepcopy(app.poller._snapshot))
    assert len(page.told) == 1 and len(page.found()) == 1


def test_the_warning_comes_also_when_this_pc_could_not_be_read(page, monkeypatch):
    monkeypatch.setattr(app.poller, "_snapshot", {"ok": False, "fatal": "timed out", "errors": {}})
    page.pc.start(10, DOWNLOADS + "AnyDesk.exe")
    page.look()
    assert len(page.told) == 1 and page.found()
    app._on_snapshot({"ok": False, "fatal": "timed out", "errors": {}})
    assert page.found()


def test_a_program_that_ran_before_firewallmate_is_not_called_new(sentinel, snap, pc, page, monkeypatch):
    pc.start(10, INSTALLED + "AnyDesk\\AnyDesk.exe")
    tools = watched(pc)
    monkeypatch.setattr(app, "tools", tools)
    app._on_tool()
    [event] = page.found()
    assert (event["title"], event["severity"]) == ("AnyDesk is running", "warning") and "just" not in page.told[0][0]


def test_many_parts_of_one_program_are_one_warning_and_a_second_copy_is_another(page):
    for pid in (10, 11, 12):
        page.pc.start(pid, INSTALLED + "AnyDesk\\AnyDesk.exe")
    page.look()
    assert len(page.found()) == 1
    page.pc.start(13, DOWNLOADS + "help.exe")
    page.look()
    assert len(page.found()) == 2


def test_connected_out_is_said_and_nothing_more_is_claimed(page, snap):
    page.pc.start(10, DOWNLOADS + "AnyDesk.exe")
    page.look()
    app._heard("tcp", "out", 10, LAN_IP, 50000, "192.168.50.1", 80)
    app._heard("tcp", "out", 99, LAN_IP, 50000, "8.8.8.8", 443)         # another program
    assert page.state()["remote"]["running"][0]["out"] is False
    app._heard("tcp", "out", 10, LAN_IP, 50000, "8.8.8.8", 443)
    assert page.state()["remote"]["running"][0]["out"] is True


def test_the_regular_look_finds_the_connection_out_when_the_events_are_missing(page, snap):
    page.pc.start(10, DOWNLOADS + "AnyDesk.exe")
    page.look()
    snap["tcp"] = [{"local": LAN_IP, "lport": 50000, "remote": "8.8.8.8", "rport": 443, "state": "Established",
                    "pid": 10}]
    app._on_snapshot(snap)
    assert page.state()["remote"]["running"][0]["out"] is True


# --------------------------------------------------------------- honest use
def test_i_use_this_myself_ends_the_warning_for_that_program_only(page):
    page.pc.start(10, INSTALLED + "AnyDesk\\AnyDesk.exe")
    page.look()
    place = page.state()["remote"]["running"][0]["place"]
    assert page.say("mine", place=place)[0] == 200
    assert [e["severity"] for e in page.found()] == ["info"] and page.state()["threatLevel"] == "info"
    del page.pc.programs[10]
    page.look()
    assert page.found() == []
    for pid in (11, 12):                                            # again, also after a restart
        page.pc.start(pid, INSTALLED + "AnyDesk\\AnyDesk.exe")
        page.look()
    assert [e["title"] for e in page.found()] == ["AnyDesk is running"] and len(page.told) == 1
    assert watched(page.pc).view()["running"][0]["mine"] is True
    page.pc.start(13, DOWNLOADS + "AnyDesk.exe")                    # not the one that was meant
    page.look()
    assert len(page.told) == 2 and {e["severity"] for e in page.found()} == {"info", "critical"}
    assert page.say("notmine", place=place)[0] == 200
    assert "info" not in {e["severity"] for e in page.found()}


def test_an_update_of_a_store_program_is_still_the_same_one(pc):
    tools = watched(pc)
    where = INSTALLED + "WindowsApps\\MicrosoftCorporationII.QuickAssist_{}_x64__8wekyb3d8bbwe\\QuickAssist.exe"
    assert tools._place(where.format("2.0.69.0")) == tools._place(where.format("2.1.0.0"))


# ------------------------------------------------------------------- stop and undo
def test_stop_closes_it_keeps_it_closed_and_undo_ends_that(page):
    page.pc.start(10, DOWNLOADS + "AnyDesk.exe")
    page.pc.start(11, INSTALLED + "AnyDesk\\AnyDesk.exe")
    page.look()
    code, said = page.say("stop")
    assert code == 200 and said["left"] == 0 and list(page.pc.programs) == [4000]
    assert page.pc.stopped and page.pc.stopped[0] == {10, 11}       # a service is asked first
    state = page.state()["remote"]
    assert state["running"] == [] and state["stopped"][0]["read"] is False and page.found() == []
    page.pc.start(12, DOWNLOADS + "another-name.exe")               # "download it again", says the voice
    page.look()
    assert 12 not in page.pc.programs
    assert [e["title"] for e in page.found()] == ["AnyDesk started again and was closed"]
    assert watched(page.pc).view()["stopped"][0]["tool"] == "anydesk"       # also after a restart
    assert page.say("read")[0] == 200 and page.state()["remote"]["stopped"][0]["read"] is True
    assert page.say("undo")[0] == 200 and page.state()["remote"]["stopped"] == []
    page.pc.start(13, DOWNLOADS + "AnyDesk.exe")
    page.look()
    assert 13 in page.pc.programs and "AnyDesk has just started" in page.told[-1][0]


def test_other_programs_are_left_alone_and_so_is_one_that_took_over_the_number(page):
    page.pc.start(10, DOWNLOADS + "AnyDesk.exe")
    page.pc.start(20, DOWNLOADS + "TeamViewer.exe", Facts(product="TeamViewer"))
    page.look()
    page.pc.start(10, "C:\\Windows\\notepad.exe", Facts("Notepad"))         # AnyDesk ended; its number is used again
    page.say("stop")
    assert sorted(page.pc.programs) == [10, 20, 4000]


def test_the_service_that_got_the_number_of_an_ended_program_is_not_stopped(page):
    page.pc.start(10, INSTALLED + "AnyDesk\\AnyDesk.exe")
    page.pc.start(11, INSTALLED + "AnyDesk\\AnyDesk.exe")
    page.look()
    page.pc.start(10, "C:\\Windows\\System32\\svchost.exe", Facts("Microsoft Windows"))       # since the last look
    code, said = page.say("stop")
    assert code == 200, said
    assert page.pc.stopped == [{11}] and set(page.pc.programs) == {4000, 10}


def test_what_cannot_be_closed_is_said(page):
    page.pc.start(10, DOWNLOADS + "AnyDesk.exe")
    page.pc.holds.add(10)
    page.look()
    assert page.say("stop")[1]["left"] == 1
    assert page.state()["remote"]["stopped"][0]["left"] == 1
    assert ("AnyDesk could not be closed", "critical") in [(e["title"], e["severity"]) for e in page.found()]


def test_a_program_whose_file_cannot_be_named_is_warned_about_but_not_closed(page, monkeypatch):
    page.pc.start(10, DOWNLOADS + "AnyDesk.exe")
    monkeypatch.setattr(page.pc, "where", lambda pid: None)
    page.look()
    assert page.found() and page.say("stop")[0] == 409 and 10 in page.pc.programs


# ------------------------------------------------------- not locking out its owner
@pytest.fixture
def arrived(page, monkeypatch):
    """Nobody came in yet, whatever other tests did."""
    visitors = app.arrivals.Arrivals(lambda pid: ("AnyDesk", "installed"))
    visitors.remote_control = page.tools.tool_of
    monkeypatch.setattr(app, "visitors", visitors)
    return visitors


def nobody(page, snap):
    pass


def a_connection(page, snap):
    snap["tcp"] = [{"local": "0.0.0.0", "lport": 7070, "state": "Listen", "pid": 10},
                   {"local": LAN_IP, "lport": 7070, "remote": "192.168.50.9", "rport": 5, "state": "Established",
                    "pid": 10}]


def through_the_internet(page, snap):
    app._heard("tcp", "out", 10, LAN_IP, 50000, "8.8.8.8", 443)


def since_the_last_check(page, snap):
    app._heard("tcp", "in", 10, LAN_IP, 7070, "192.168.50.9", 50000)


def an_old_reading(page, snap):
    snap["stale"] = True


def no_reading(page, snap):
    snap["ok"] = False


def deaf(page, snap):
    app.listener.problem = "Windows ended it"


@pytest.mark.parametrize("state,asks", [
    (nobody, ""), (a_connection, "yes"), (through_the_internet, "maybe"), (since_the_last_check, "maybe"),
    (an_old_reading, "maybe"), (no_reading, "maybe"), (deaf, "maybe")])
def test_with_somebody_connected_or_not_known_it_is_closed_on_a_second_yes_only(page, snap, arrived, state, asks):
    page.pc.start(10, INSTALLED + "AnyDesk\\AnyDesk.exe")
    page.look()
    state(page, snap)
    if asks:
        for sure in ({}, {"sure": False}, {"sure": "true"}, {"sure": 1}):
            code, said = page.say("stop", **sure)
            assert (code, said["ask"]) == (409, asks) and "only undo this at the PC itself" in said["error"]
        assert 10 in page.pc.programs and page.pc.stopped == [] and page.state()["remote"]["stopped"] == []
    assert page.say("stop", **({"sure": True} if asks else {}))[0] == 200 and 10 not in page.pc.programs


def test_a_connection_to_another_program_or_from_this_pc_asks_nothing(page, snap, arrived):
    page.pc.start(10, DOWNLOADS + "AnyDesk.exe")
    page.pc.start(20, INSTALLED + "TeamViewer\\TeamViewer.exe", Facts(product="TeamViewer"))
    page.look()
    arrived.add("tcp", "in", 20, LAN_IP, 7070, "192.168.50.9", 50000)
    arrived.add("tcp", "in", 10, "127.0.0.1", 7070, "127.0.0.1", 50000)
    assert {(c["pid"], c["remote"]) for c in arrived.recent()[0]} == {(20, "192.168.50.9"), (10, "127.0.0.1")}
    assert page.say("stop")[0] == 200 and page.say("stop", "teamviewer")[0] == 409


# ---------------------------------------------------------- an undo at the worst moment
@pytest.mark.parametrize("moment", ["before the first", "between two"])
@pytest.mark.parametrize("by", ["stop", "a later look"])
def test_an_undo_while_it_is_being_closed_counts_from_that_moment(page, monkeypatch, moment, by):
    if by == "a later look":
        page.pc.start(9, DOWNLOADS + "AnyDesk.exe")
        page.look()
        page.say("stop")
        page.pc.stopped.clear()
    page.pc.start(10, DOWNLOADS + "AnyDesk.exe")
    page.pc.start(11, DOWNLOADS + "AnyDesk.exe")
    ask, end = page.pc.stop_services, page.pc.end

    def undone_first(pids):
        ask(pids)
        page.tools.undo("anydesk")

    def undone_after(pid, path, started):
        done = end(pid, path, started)
        page.tools.undo("anydesk")
        return done
    if moment == "between two":
        monkeypatch.setattr(page.pc, "end", undone_after)
    else:
        monkeypatch.setattr(page.pc, "stop_services", undone_first)
    if by == "stop":
        page.tools.scan()
        assert page.say("stop")[0] == 200
    else:
        page.look()
    assert len({10, 11} & set(page.pc.programs)) == (1 if moment == "between two" else 2)
    assert page.state()["remote"]["stopped"] == [] and page.state()["remote"]["running"]


def test_an_undo_just_before_the_first_step_leaves_its_services_alone_too(page, monkeypatch):
    page.pc.start(10, DOWNLOADS + "AnyDesk.exe")
    page.look()
    listed = page.tools._closable

    def undone(ident):
        found = listed(ident)
        page.tools.undo(ident)
        return found
    monkeypatch.setattr(page.tools, "_closable", undone)
    page.tools.stop("anydesk")
    assert page.pc.stopped == [] and 10 in page.pc.programs


# ------------------------------------------------------------- known by its name only
@pytest.mark.parametrize("name,facts", [
    ("anydesk-export-tool.exe", Facts()), ("vncserver.exe", Facts("Acme Suite", "Acme Helper", "helper.exe", "Acme")),
    ("AnyDesk.exe", Facts(signer="Somebody Else Ltd"))])
def test_a_program_that_only_has_the_name_is_warned_about_and_never_closed(page, name, facts):
    page.pc.start(10, DOWNLOADS + name, facts)
    for _ in range(5):                              # its details are looked for a few times
        page.look()
    [row] = page.state()["remote"]["running"]
    [event] = page.found()
    assert row["byName"] and event["severity"] == "critical" and "Only the name of its file" in event["detail"]
    code, said = page.say("stop", row["tool"], sure=True)
    assert code == 409 and "Task Manager" in said["error"]
    assert 10 in page.pc.programs and page.pc.stopped == [] and page.state()["remote"]["stopped"] == []


def test_one_that_only_has_the_name_outlives_the_order_to_keep_the_real_one_closed(page):
    page.pc.start(10, DOWNLOADS + "AnyDesk.exe")
    page.look()
    page.say("stop")
    page.pc.stopped.clear()
    page.pc.start(20, INSTALLED + "Acme\\anydesk-export.exe", Facts("Acme Suite", signer="Acme"))
    page.pc.start(11, DOWNLOADS + "renamed.exe")
    page.look()
    assert 20 in page.pc.programs and 11 not in page.pc.programs and page.pc.stopped == [{11}]
    [row] = page.state()["remote"]["running"]
    assert row["byName"] and not row["stopped"] and "AnyDesk is running" in [e["title"].replace("has just started",
                                                                             "is running") for e in page.found()]
    assert page.say("stop", sure=True)[0] == 409


def test_with_a_full_disk_stop_still_stops_and_says_that_it_is_not_kept(page, monkeypatch):
    page.pc.start(10, DOWNLOADS + "AnyDesk.exe")
    page.look()
    place = page.state()["remote"]["running"][0]["place"]

    def full(*args):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(core, "_atomic_write", full)
    assert page.say("mine", place=place)[0] == 500 and page.found()[0]["severity"] == "critical"
    assert page.say("stop")[0] == 200 and 10 not in page.pc.programs and page.state()["remote"]["unsaved"] is True
    assert page.say("undo")[0] == 500 and page.state()["remote"]["stopped"]


@pytest.mark.parametrize("body", [
    {}, {"action": "stop"}, {"action": "stop", "tool": "explorer"}, {"action": "kill", "tool": "anydesk"},
    {"action": "stop", "tool": ["anydesk"]}, {"action": ["stop"], "tool": "anydesk"},
    {"action": "mine", "tool": "anydesk", "place": 5}, {"action": "mine", "tool": "anydesk", "place": "c:\\elsewhere"}])
def test_nonsense_does_nothing(page, sentinel, body):
    client, headers = sentinel
    page.pc.start(10, DOWNLOADS + "AnyDesk.exe")
    page.look()
    assert client.post("/api/remote", json=body, headers=headers).status_code in (400, 409)
    assert 10 in page.pc.programs and page.found()[0]["severity"] == "critical"


def test_a_trial_copy_closes_nothing(page, monkeypatch):
    page.pc.start(10, DOWNLOADS + "AnyDesk.exe")
    page.look()
    monkeypatch.setattr(app, "trial", object())
    assert app.api_remote.__name__ and page.tools.view()["running"]
    client = app.app.test_client()
    from conftest import SENTINEL_KEY
    from ztmon import web
    got = client.post("/api/remote", json={"action": "stop", "tool": "anydesk"},
                      headers={"Host": "127.0.0.1:5055", web.HEADER: SENTINEL_KEY})
    assert got.status_code == 409 and 10 in page.pc.programs


@pytest.mark.parametrize("held", ["[]", "{", '{"mine": 5}', '{"mine": [["anydesk"], [1, 2], 3], "stopped": [1]}',
                                  '{"stopped": {"anydesk": 1, "nobody": {}}}'])
def test_a_damaged_file_silences_nothing(pc, held):
    (core.DATA / "remote-tools.json").write_text(held, encoding="utf-8")
    pc.start(10, DOWNLOADS + "AnyDesk.exe")
    assert watched(pc).view()["running"][0]["mine"] is False and 10 in pc.programs


KEPT = '{"mine": [["anydesk", "c:\\\\program files\\\\anydesk"]], "stopped": {"teamviewer": {"at": 5, "read": true}}}'


def test_a_damaged_file_is_said_and_kept_aside(pc):
    path = core.DATA / "remote-tools.json"
    path.write_text(KEPT[:60], encoding="utf-8")
    try:
        tools = watched(pc)
        assert "your choices about remote-control programs was damaged" in core.storage_error()
        assert path.with_name("remote-tools.damaged.json").read_text(encoding="utf-8") == KEPT[:60]
        tools.stop("anydesk")                                   # and a new choice can be kept
        assert set(watched(pc)._stopped) == {"anydesk"}
    finally:
        path.with_name("remote-tools.damaged.json").unlink(missing_ok=True)


def test_a_file_held_at_the_start_is_neither_forgotten_nor_overwritten(pc, monkeypatch):
    path, holds, read = core.DATA / "remote-tools.json", [True], Path.read_text
    path.write_text(KEPT, encoding="utf-8")

    def reading(self, *args, **kwargs):
        if holds and self == path:
            raise PermissionError(13, "held")
        return read(self, *args, **kwargs)
    monkeypatch.setattr(Path, "read_text", reading)
    monkeypatch.setattr(core.time, "sleep", lambda seconds: None)
    pc.start(10, INSTALLED + "TeamViewer\\TeamViewer.exe", Facts(product="TeamViewer"))
    pc.start(11, INSTALLED + "AnyDesk\\AnyDesk.exe")
    pc.start(12, DOWNLOADS + "rustdesk.exe", Facts(product="RustDesk"))
    tools = watched(pc)
    assert "cannot read your choices about remote-control programs" in core.storage_error()
    assert {r["tool"]: r["mine"] for r in tools.view()["running"]} == {"teamviewer": False, "anydesk": False,
                                                                       "rustdesk": False}
    with pytest.raises(OSError, match="try again"):
        tools.mine("rustdesk", "x", True)
    tools.stop("rustdesk")                                      # done now, and said not to be kept yet
    assert 12 not in pc.programs and tools.view()["unsaved"] is True
    assert path.read_bytes() == KEPT.encode()
    holds.clear()
    assert tools.scan() is True and core.storage_error() is None
    assert 10 not in pc.programs and 11 in pc.programs          # closed as ordered long ago; the owner's own left alone
    assert [(r["tool"], r["mine"]) for r in tools.view()["running"]] == [("anydesk", True)]
    assert tools.view()["unsaved"] is False
    assert set(json.loads(path.read_text(encoding="utf-8"))["stopped"]) == {"teamviewer", "rustdesk"}


def test_what_was_chosen_while_the_file_was_held_outweighs_what_it_says(pc, monkeypatch):
    path, read = core.DATA / "remote-tools.json", core.read_kept
    path.write_text(KEPT, encoding="utf-8")
    monkeypatch.setattr(core, "read_kept", lambda path, what: (None, False))
    pc.start(11, INSTALLED + "AnyDesk\\AnyDesk.exe")
    tools = watched(pc)
    tools.stop("anydesk")
    monkeypatch.setattr(core, "read_kept", read)
    pc.start(12, INSTALLED + "AnyDesk\\AnyDesk.exe")
    tools.scan()
    assert 12 not in pc.programs and json.loads(path.read_text(encoding="utf-8"))["mine"] == []


def test_reading_the_file_late_is_news_and_a_newer_order_stands(pc, monkeypatch):
    path, read = core.DATA / "remote-tools.json", core.read_kept
    path.write_text(KEPT, encoding="utf-8")
    monkeypatch.setattr(core, "read_kept", lambda path, what: (None, False))
    pc.start(10, INSTALLED + "TeamViewer\\TeamViewer.exe", Facts(product="TeamViewer"))
    tools = watched(pc)
    tools.stop("teamviewer")
    order = dict(tools._stopped["teamviewer"])
    pc.start(11, INSTALLED + "AnyDesk\\AnyDesk.exe")
    assert tools.scan() is True and tools.scan() is False
    monkeypatch.setattr(core, "read_kept", read)
    assert tools.scan() is True and tools.view()["running"][0]["mine"] is True      # nothing else has changed
    assert tools._stopped["teamviewer"] == order != {"at": 5, "read": True}


# ------------------------------------------------------------------- the watcher
def test_a_file_that_is_still_locked_is_read_again(pc):
    tools = watched(pc)
    pc.start(10, DOWNLOADS + "invoice.exe", Facts())                # an antivirus is looking at it
    tools.scan()
    assert tools.view()["running"] == []
    pc.files[DOWNLOADS + "invoice.exe"] = ANYDESK
    assert tools.scan() is True and tools.view()["running"]


def test_one_whose_file_was_locked_at_the_first_look_can_be_closed_after_the_next(page):
    page.pc.start(10, DOWNLOADS + "AnyDesk.exe", Facts())           # known by its name, and an antivirus holds the file
    page.look()
    assert page.state()["remote"]["running"][0]["byName"] and page.say("stop", sure=True)[0] == 409
    page.pc.files[DOWNLOADS + "AnyDesk.exe"] = ANYDESK
    assert page.tools.scan() is True                                # the page gets its button
    app._on_tool()
    [row], [event] = page.state()["remote"]["running"], page.found()
    assert not row["byName"] and "Only the name of its file" not in event["detail"] and len(page.told) == 1
    assert page.tools.scan() is False                               # and that is told once
    assert page.say("stop")[0] == 200 and 10 not in page.pc.programs


def test_keep_it_closed_also_closes_one_whose_file_was_locked_at_first(page):
    page.pc.start(10, DOWNLOADS + "AnyDesk.exe")
    page.look()
    page.say("stop")
    page.pc.start(11, DOWNLOADS + "AnyDesk (1).exe", Facts())       # "download it again", says the voice
    page.look()
    assert 11 in page.pc.programs
    page.pc.files[DOWNLOADS + "AnyDesk (1).exe"] = ANYDESK
    page.look()
    assert 11 not in page.pc.programs and page.state()["remote"]["running"] == []


def test_a_file_that_stays_locked_is_read_a_few_times_and_its_program_leaves_the_list_when_it_ends(pc, monkeypatch):
    tools, reads = watched(pc), []
    monkeypatch.setattr(pc, "facts", lambda path: reads.append(path) or Facts())
    pc.start(10, DOWNLOADS + "AnyDesk.exe")
    for _ in range(8):
        tools.scan()
    assert len(reads) == 4 and tools.view()["running"][0]["byName"]
    pc.start(11, DOWNLOADS + "RustDesk.exe")
    tools.scan()
    del pc.programs[10], pc.programs[11]                            # one of them while it is still being tried
    assert tools.scan() is True and tools.view()["running"] == []
    pc.start(11, DOWNLOADS + "RustDesk.exe")                        # its number is used again: tried from the start
    del reads[:]
    for _ in range(8):
        tools.scan()
    assert len(reads) == 4


@pytest.mark.parametrize("wait", [
    pytest.param(0, marks=pytest.mark.skipif(os.name != "nt", reason="asks Windows"), id="at once"),
    pytest.param(12 * 3600, id="after half a day where Windows keeps no number")])
def test_a_file_that_was_exchanged_and_looks_the_same_is_read_again(pc, tmp_path, monkeypatch, wait):
    if wait:
        monkeypatch.setattr(remote, "last_change", lambda path: 0)
    path, clock = tmp_path / "notes.exe", [1_800_000_000.0]
    path.write_bytes(b"harmless")
    seen = os.stat(path)
    tools = RemoteTools(pc, clock=lambda: clock[0], folders=("c:\\program files\\",))
    pc.start(10, str(path), Facts("Notes", "Notes", "", "Example Ltd"))
    tools.scan()
    assert tools.view()["running"] == []
    del pc.programs[10]
    path.write_bytes(b"anydesk!")                                    # the same size, file number and time
    os.utime(path, ns=(seen.st_atime_ns, seen.st_mtime_ns))
    clock[0] += wait
    pc.start(11, str(path), ANYDESK)
    tools.scan()
    assert [r["tool"] for r in tools.view()["running"]] == ["anydesk"]


@pytest.mark.parametrize("name,says,left", [
    ("teamviewer-setup.exe", ANYDESK, ["anydesk"]),                 # another one than its name says
    ("nxserver.exe", Facts(original="nxplayer.exe"), [])])          # and one that only looks at other computers
def test_what_the_file_says_later_corrects_the_entry(pc, name, says, left):
    tools = watched(pc)
    pc.start(10, DOWNLOADS + name, Facts())
    tools.scan()
    assert len(tools.view()["running"]) == 1
    pc.files[DOWNLOADS + name] = says
    assert tools.scan() is True and [r["tool"] for r in tools.view()["running"]] == left
    del pc.programs[10]
    assert tools.scan() is bool(left) and tools.view()["running"] == []


def test_a_slow_look_does_not_put_off_the_next_one_for_long():
    looks, over = [], threading.Event()

    class Tools:
        problem = ""

        def scan(self):
            looks.append(1)
            if len(looks) == 2:
                over.set()
            time.sleep(1.5)
            return False

    watcher = remote.Watcher(Tools(), lambda: None)
    watcher.LONGEST = 0.01
    watcher.start()
    assert over.wait(12)                                            # it was ten times as long as the look
    watcher.stop()


@pytest.fixture
def reading(pc, monkeypatch):
    """Files are read as they really are, on a pretend PC. Whoever opens held.exe waits until `let_go`."""
    if os.name != "nt":
        pytest.skip("asks Windows")
    windows = remote.Windows()
    windows.WAIT, windows.began, windows.let_go = 0.5, threading.Event(), threading.Event()

    def details(path):
        if path.endswith("held.exe"):
            windows.began.set()
            windows.let_go.wait(120)
        said = pc.files[path]
        return said.product, said.description, said.original, said.company
    monkeypatch.setattr(windows, "_details", details)
    monkeypatch.setattr(windows, "_signer", lambda path: pc.files[path].signer)
    monkeypatch.setattr(pc, "facts", windows.facts)
    yield windows
    windows.let_go.set()


def finishes(work, within=30):
    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    thread.join(within)
    return not thread.is_alive()


def running_after(tools, looks=200):
    """What runs, once a look has found something."""
    for _ in range(looks):
        tools.scan()
        if not tools.view()["problem"]:
            break
        time.sleep(0.05)
    return {r["tool"]: r for r in tools.view()["running"]}


def test_a_file_nobody_can_open_does_not_keep_the_others_from_being_looked_at(pc, reading):
    tools = watched(pc)
    running_after(tools)
    pc.start(5000, DOWNLOADS + "held.exe")
    pc.start(5001, DOWNLOADS + "x.exe", Facts(product="RustDesk"))
    assert finishes(lambda: [tools.scan() or time.sleep(0.2) for _ in range(8)]), "still waiting for the file"
    view = tools.view()
    assert [r["tool"] for r in view["running"]] == ["rustdesk"] and "held.exe" in view["problem"]
    reading.let_go.set()
    found = running_after(tools)                                    # and it is not forgotten
    assert found["anydesk"]["pids"] == [5000] and not found["anydesk"]["byName"] and found["anydesk"]["fresh"]


def test_what_is_known_can_be_asked_for_while_a_file_is_read(pc, reading):
    tools, reading.WAIT = watched(pc), 100
    pc.start(5000, DOWNLOADS + "held.exe")
    threading.Thread(target=tools.scan, daemon=True).start()
    assert reading.began.wait(30)
    assert finishes(tools.view) and finishes(lambda: tools.connected(4000)) and not reading.let_go.is_set()


def test_one_that_ran_before_and_was_read_late_is_not_called_new(pc, reading):
    pc.start(5000, DOWNLOADS + "held.exe")
    tools = watched(pc)
    assert tools.view()["running"] == []
    reading.let_go.set()
    assert running_after(tools)["anydesk"]["fresh"] is False


@pytest.mark.skipif(os.name != "nt", reason="asks Windows")
@pytest.mark.parametrize("asked", ["_details", "_signature", "_rights"])
def test_the_regular_check_does_not_wait_for_such_a_file_either(tmp_path, monkeypatch, asked):
    windows, let_go = remote.Windows(), threading.Event()
    windows.WAIT = 0.05
    monkeypatch.setattr(windows, asked, lambda path: let_go.wait(120), raising=False)
    (tmp_path / "held.exe").write_bytes(b"MZ")
    said = []
    try:
        assert finishes(lambda: said.append(makers.Makers(lambda: windows)(str(tmp_path / "held.exe"), os.getpid())))
        assert said[0]["signature"] in (makers.UNKNOWN, makers.UNSURE)
    finally:
        let_go.set()


class _Later(ctypes.Structure):
    _fields_ = [("a", ctypes.c_void_p), ("b", ctypes.c_void_p), ("at", ctypes.c_uint64), ("event", wintypes.HANDLE)]


@pytest.fixture
def everybody_waits(tmp_path):
    """A real file. Windows lets everybody who opens it wait until `let_go`, for that is what this program asked."""
    if os.name != "nt":
        pytest.skip("asks Windows")
    path = tmp_path / "held.exe"
    shutil.copyfile(core._system_directory() / "where.exe", path)
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.restype = kernel.CreateEventW.restype = wintypes.HANDLE
    file = wintypes.HANDLE(kernel.CreateFileW(str(path), 0x80000000, 0x7, None, 3, 0x40000000, None))
    later, size = _Later(event=kernel.CreateEventW(None, True, False, None)), wintypes.DWORD()
    kernel.DeviceIoControl(file, 0x90008, None, 0, None, 0, ctypes.byref(size), ctypes.byref(later))
    granted, closed = ctypes.get_last_error() == 997, []

    def let_go():
        if not closed:
            closed.append(kernel.CloseHandle(file))
    if not granted:
        let_go()
        pytest.skip("this disk has no such locks")
    yield SimpleNamespace(path=path, let_go=let_go)
    let_go()
    kernel.WaitForSingleObject(wintypes.HANDLE(later.event), 10_000)        # Windows writes into `later` until then
    kernel.CloseHandle(wintypes.HANDLE(later.event))


def test_a_real_file_that_lets_everybody_wait_is_neither_waited_for_nor_kept_open(everybody_waits):
    windows, said, path = remote.Windows(), [], everybody_waits.path
    windows.WAIT = 0.2
    ask = makers.Makers(lambda: windows)
    assert finishes(lambda: said.append(ask(str(path), os.getpid())), 60)
    assert said[0]["signature"] in (makers.UNKNOWN, makers.UNSURE)

    def hold():
        with windows.held(str(path), os.getpid()):
            said.append("held")

    def try_it():
        with contextlib.suppress(TimeoutError):
            hold()
    assert finishes(try_it, 60) and said[1:] == []
    everybody_waits.let_go()
    end = time.monotonic() + 60
    while time.monotonic() < end:                                   # those who waited come now, and close it again
        try:
            path.rename(path.with_name("free.exe"))
            break
        except OSError:
            time.sleep(0.05)
    assert path.with_name("free.exe").exists()
    path.with_name("free.exe").rename(path)
    deadline = time.monotonic() + 60
    while said[-1] != "held" and time.monotonic() < deadline:       # and it can be held like any other
        with contextlib.suppress(OSError):
            hold()
        time.sleep(0.05)
    assert said[-1] == "held"
    path.unlink()


@pytest.mark.parametrize("name", ["AnyDesk.exe", "help.exe"])
@pytest.mark.parametrize("asked", ["where", "facts"])
def test_a_fault_at_the_first_look_hides_neither_that_program_nor_the_others(pc, monkeypatch, asked, name):
    tools, real, failing = watched(pc), getattr(pc, asked), [True]

    def answer(what):
        if failing and what in (5000, DOWNLOADS + name):
            raise MemoryError("no room")
        return real(what)
    monkeypatch.setattr(pc, asked, answer)
    pc.start(5000, DOWNLOADS + name)
    pc.start(5001, DOWNLOADS + "x.exe", Facts(product="RustDesk"))
    for _ in range(6):                                              # however long it lasts
        tools.scan()
        assert "rustdesk" in [r["tool"] for r in tools.view()["running"]]
        assert "MemoryError" in tools.view()["problem"]
    failing.clear()
    assert tools.scan()
    row = next(r for r in tools.view()["running"] if r["tool"] == "anydesk")
    assert row["pids"] == [5000] and not row["byName"] and not tools.view()["problem"]
    assert not tools.scan()


def test_the_warning_comes_within_a_few_seconds_and_a_failed_look_is_said(page):
    watcher = remote.Watcher(page.tools, app._on_tool)
    watcher.PAUSE = 0.05
    page.pc.fails = "no list today"
    watcher.start()
    try:
        end = time.monotonic() + 5
        while not page.tools.problem and time.monotonic() < end:
            time.sleep(0.01)
        assert "no list today" in page.state()["remote"]["problem"]
        page.pc.fails = None
        page.pc.start(10, DOWNLOADS + "AnyDesk.exe")
        while not page.told and time.monotonic() < end:
            time.sleep(0.01)
        assert page.told and page.state()["remote"]["problem"] == ""
    finally:
        watcher.stop()
        watcher.join(5)


# ------------------------------------------------------- somebody connecting to NoMachine and the like
def nomachine(page, snap, port=4000, local="0.0.0.0"):
    page.pc.start(30, INSTALLED + "NoMachine\\bin\\nxd.exe", NX)
    page.look()
    snap["tcp"] = [{"local": local, "lport": port, "state": "Listen", "pid": 30, "proc": "nxd"}]
    app._on_snapshot(copy.deepcopy(snap))


@pytest.mark.parametrize("port", [4000, 24567])
def test_a_connection_to_nomachine_counts_like_remote_desktop_on_any_port(page, snap, monkeypatch, port):
    monkeypatch.setattr(app.poller, "_snapshot", snap)
    visitors = app.arrivals.Arrivals(lambda pid: ("nxd", "installed"))
    visitors.remote_control = page.tools.tool_of
    monkeypatch.setattr(app, "visitors", visitors)
    nomachine(page, snap, port)
    app._heard("tcp", "in", 30, ZT_IP, port, PEER, 50000)
    app._on_arrival()
    [event] = [e for e in app._latest_events if e["source"] == PEER]
    assert event["severity"] == "critical" and "NoMachine (remote control)" in event["title"]
    assert "signed in" not in event["detail"]                       # a connection is all that is known
    app._heard("tcp", "in", 30, LAN_IP, port, "192.168.50.9", 50000)
    app._on_arrival()
    seen = {e["source"]: e for e in app._latest_events if e["source"]}
    assert seen["192.168.50.9"]["severity"] == "warning"


def test_another_program_on_port_4000_stays_a_lesser_matter(page, snap):
    snap["tcp"] = [{"local": "0.0.0.0", "lport": 4000, "state": "Listen", "pid": 77, "proc": "node"},
                   {"local": ZT_IP, "lport": 4000, "remote": PEER, "rport": 5, "state": "Established", "pid": 77,
                    "proc": "node"}]
    app._on_snapshot(snap)
    assert [e["severity"] for e in app._latest_events if e["source"] == PEER] == ["warning"]


def test_it_is_said_when_such_a_program_waits_for_others_and_who_is_connected(page, snap, monkeypatch):
    monkeypatch.setattr(app.poller, "_snapshot", snap)
    nomachine(page, snap, local="127.0.0.1")
    assert "waiting for other computers" not in page.found()[0]["detail"]
    nomachine(page, snap)
    assert "waiting for other computers" in page.found()[0]["detail"]
    snap["tcp"].append({"local": ZT_IP, "lport": 4000, "remote": PEER, "rport": 5, "state": "Established", "pid": 30})
    assert page.state()["remote"]["running"][0]["inside"] == [PEER]


def test_an_ai_is_told_the_name_of_the_program_and_not_where_it_is(page):
    page.pc.start(10, DOWNLOADS + "AnyDesk.exe")
    page.look()
    digest, _ = redact.build_digest(page.state(), [])
    text = json.dumps(digest)
    assert "AnyDesk" in text and "someone" not in text and "Downloads" not in text


# ---------------------------------------------------------------- with the real Windows
@pytest.mark.skipif(os.name != "nt", reason="asks Windows")
def test_a_real_program_is_seen_starting_and_closed(monkeypatch, pc):
    """Windows' own ping plays the part of a remote-control program."""
    monkeypatch.setattr(remote, "TOOLS", (remote.Tool("anydesk", "AnyDesk", "ping"),))     # its file says ping.exe.mui
    tools = RemoteTools()
    tools.scan()
    already = {pid for row in tools.view()["running"] for pid in row["pids"]}
    if already:
        pytest.skip("a ping is running on this PC, and it is not ours to close")
    ping = os.path.join(os.environ["SystemRoot"], "System32", "PING.EXE")
    program = subprocess.Popen([ping, "-n", "60", "127.0.0.1"], stdout=subprocess.DEVNULL)
    try:
        assert tools.scan() is True
        [row] = tools.view()["running"]
        assert row["pids"] == [program.pid] and row["fresh"] and row["installed"]
        path, started = tools._windows.where(program.pid)
        assert tools._windows.end(program.pid, path, started - 1) is True and program.poll() is None    # another one
        assert tools.stop("anydesk")[1] == 0
        assert program.wait(10) == 1 and tools.view()["running"] == []
    finally:
        program.kill()


@pytest.mark.skipif(os.name != "nt", reason="asks Windows")
def test_real_files_name_their_publisher_and_product():
    windows = remote.Windows()
    kernel = windows.facts(os.path.join(os.environ["SystemRoot"], "System32", "kernel32.dll"))
    assert "Windows" in kernel.product
    import sys
    assert windows.facts(sys.base_prefix + "\\python3.dll").signer or windows.facts(sys._base_executable).product
    assert windows.facts("C:\\no\\such.exe") == Facts() == windows.facts("\\\\server\\share\\a.exe")
