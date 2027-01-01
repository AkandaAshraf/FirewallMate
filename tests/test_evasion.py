"""Ways a hostile peer got past the rules, each kept as a test.

A review played the attacker against the detector and found sign-ins, guesses
and connections that raised nothing, or raised something nobody was told
about. Every test here reproduces one of those and fails on the old rules.
The other half of each fix is in the same place: what must stay quiet so the
fix does not become a false alarm.
"""
import json
import time
from datetime import datetime, timedelta, timezone
from itertools import pairwise

import pytest

import advisor
from conftest import LAN_IP, NWID, PEER, ZT_IP
from ztmon import core, redact, threat
from ztmon.threat import Detector

WHEN = "2030-01-01T12:00:00"
BIDI = chr(0x202E)
LONE_SURROGATE = chr(0xD800)


def ago(minutes: float) -> str:
    return (datetime.now().astimezone() - timedelta(minutes=minutes)).isoformat()


def kinds(events, kind):
    return [e for e in events if e["kind"] == kind]


def has(events, severity, fragment):
    return [e for e in events
            if e["severity"] == severity and fragment.lower() in e["title"].lower()]


def failure(src="-", user="alice", ltype="3", **extra):
    return dict({"srcIp": src, "user": user, "logonType": ltype, "time": WHEN}, **extra)


def logon(src, user="alice", ltype="3", **extra):
    return dict({"srcIp": src, "user": user, "logonType": ltype, "time": WHEN}, **extra)


def listen(port, local=ZT_IP, **extra):
    return dict({"state": "Listen", "local": local, "lport": port, "proc": "svc"}, **extra)


def conn(local, lport, remote, rport=51000, **extra):
    return dict({"state": "Established", "local": local, "lport": lport, "remote": remote,
                 "rport": rport, "proc": "svc"}, **extra)


@pytest.fixture
def sent(monkeypatch):
    """Notifications the detector would have raised, as (title, body)."""
    out = []
    monkeypatch.setattr(threat, "_toast_async", lambda title, body: out.append((title, body)))
    return out


# ============================================================ A. who gets told
def test_a_critical_finding_is_announced_even_behind_a_row_of_warnings(snap, sent):
    # Five peers on ordinary ports come first in rule order. The cap used to be
    # spent on them, and the successful sign-in in the same pass said nothing.
    snap["tcp"] = [listen(8080 + n) for n in range(5)] + [
        conn(ZT_IP, 8080 + n, f"10.10.10.{60 + n}", onZt=True) for n in range(5)]
    snap["netLogons"] = [logon(PEER)]
    events = Detector(notify=True).analyse(snap)
    assert len(has(events, "warning", "connected to port")) == 5
    titles = [title for title, _ in sent]
    assert "Remote sign-in SUCCEEDED as alice" in titles[0] and titles[0].startswith("\U0001f6a8")
    assert len(titles) == Detector.MAX_TOASTS_PER_PASS
    # the warnings share what is left: two by name, the rest counted
    assert [t for t in titles[1:3] if "connected to port" in t] == titles[1:3]
    assert "3 more warnings" in titles[3]
    assert "Open the dashboard" in sent[3][1]


def test_more_criticals_than_notifications_are_counted_not_dropped(snap, sent):
    snap["tcp"] = [listen(3389)] + [conn(ZT_IP, 3389, f"10.10.10.{n}", onZt=True)
                                    for n in range(1, 11)]
    snap["firewall"][0]["enabled"] = False                  # a warning
    Detector(notify=True).analyse(snap)
    titles = [title for title, _ in sent]
    assert len(titles) == 5 and all(t.startswith("\U0001f6a8") for t in titles[:4])
    assert "warning" in titles[4] and "Firewall OFF" in sent[4][1]      # warnings have a place of their own
    assert "7 more critical findings" in titles[3]
    assert sent[3][1].count("ZeroTier peer connected to RDP") == 5 and "…" in sent[3][1]


def test_a_sign_in_that_succeeded_is_told_before_those_that_failed(snap, sent):
    # as at the start, when the last 24 hours are read and all of it is new
    snap["failedLogons"] = [failure(f"203.0.113.{n}", id=10 * n + k, time=ago(300 + n)) for n in range(1, 11)
                            for k in range(5)]
    snap["netLogons"] = [logon("198.51.100.7", ltype="10", id=900, time=ago(200))]
    snap["smbSessions"] = [{"clientIp": PEER, "clientUser": "bob", "numOpens": 1}]
    events = Detector(notify=True).analyse(snap)
    assert len(has(events, "critical", "5 failed sign-in attempts")) == 10
    titles = [title for title, _ in sent]
    assert len(titles) == Detector.MAX_TOASTS_PER_PASS and all(t.startswith("\U0001f6a8") for t in titles)
    assert "Remote sign-in SUCCEEDED as alice" in titles[0] and f"File-share session open from {PEER}" in titles[1]
    assert "more critical findings" in titles[3]            # the others are counted, as before
    assert len(titles[:3]) + int(titles[3].split()[1]) == len([e for e in events if e["severity"] == "critical"])


def test_what_somebody_does_who_got_in_is_among_the_rows_the_page_shows(snap):
    from sentinel_app import ROWS_SHOWN
    snap["tcp"] = [listen(3389)] + [conn(ZT_IP, 3389, f"10.10.{10 + n // 250}.{n % 250 + 1}", onZt=True)
                                    for n in range(ROWS_SHOWN + 1)]
    snap["netLogons"] = [logon(PEER)]
    det = Detector(notify=False)
    events = det.analyse(snap)
    assert len(events) > ROWS_SHOWN + 1
    looks = [events, det.arrived(snap, events[::-1]), det.tools(snap, events[::-1]), det.listed(snap, events[::-1])]
    for found in looks:                                     # the regular check, and each look between two of them
        assert [e["kind"] for e in found].index("remote-logon") == 0
        assert {e["key"] for e in found} == {e["key"] for e in events}          # nothing is lost


def test_what_a_stranger_can_cause_in_any_number_comes_last_of_its_severity(snap, sent):
    snap["tcp"] = [listen(8080 + n) for n in range(5)] + [
        conn(ZT_IP, 8080 + n, f"10.10.10.{60 + n}", onZt=True) for n in range(5)]
    snap["firewall"][0]["enabled"] = False                  # a warning about this PC itself
    events = Detector(notify=True).analyse(snap)
    assert len(has(events, "warning", "connected to port")) == 5
    assert "Firewall OFF" in sent[0][0]
    order = [{"critical": 0, "warning": 1, "info": 2}[e["severity"]] for e in events]
    assert order == sorted(order)                           # a worse one still comes before all others


def test_who_comes_in_is_told_by_name_beside_many_warnings_about_this_pc_itself(snap, sent):
    # after a start how this PC is set up is all new, at the same time as the first connections
    ports = (21, 22, 23, 139, 445, 3306, 5432, 5900, 5985)
    snap["firewall"][0]["enabled"] = False
    snap["tcp"] = [listen(port) for port in (*ports, 3389)] + [
        conn(LAN_IP, 3389, f"192.168.50.{n}") for n in (77, 78)]
    snap["tcp"].append(listen(3389, LAN_IP))
    events = Detector(notify=True).analyse(snap)
    assert len(kinds(events, "exposure")) >= 9 and len(kinds(events, "inbound")) == 2
    titles = [title for title, _ in sent]
    assert len(titles) == Detector.MAX_TOASTS_PER_PASS
    assert sum("LAN host connected to" in title for title in titles) == 1


def test_a_sign_in_that_succeeded_is_notified_however_many_guesses_failed(snap, sent):
    guesses = [failure(f"192.168.50.{n}", id=10 * n + k) for n in (71, 72, 73) for k in range(5)]
    snap["failedLogons"], snap["netLogons"] = guesses, [logon("192.168.50.71")]
    Detector(notify=True).analyse(snap)
    titles = [title for title, _ in sent]
    assert len(titles) == 5 and "Remote sign-in SUCCEEDED as alice" in titles[4]
    # of several warnings it is the first that the one line names
    sent.clear()
    snap["firewall"][0]["enabled"] = False
    snap["tcp"] = [listen(8080 + n) for n in range(7)] + [
        conn(ZT_IP, 8080 + n, f"10.10.10.{60 + n}", onZt=True) for n in range(7)]
    Detector(notify=True).analyse(snap)
    assert len(sent) == 5 and "9 more warnings" in sent[4][0]
    assert sent[4][1].startswith("Remote sign-in SUCCEEDED as alice")


def test_notifications_that_cannot_be_shown_are_reported(monkeypatch):
    monkeypatch.setattr(threat, "toast", lambda title, body: False)
    assert threat.toast_problem() is None
    threat._toast_report("a", "b")
    assert "last 1 Windows notification could not be shown" in threat.toast_problem()
    threat._toast_report("a", "b")
    assert "last 2 Windows notifications" in threat.toast_problem()
    monkeypatch.setattr(threat, "toast", lambda title, body: True)
    threat._toast_report("a", "b")
    assert threat.toast_problem() is None                   # one that works clears it


# ====================================================== C. the second time
def test_a_second_sign_in_from_the_same_place_alerts_again(snap):
    # The old key was source+account+type and stayed in memory for as long as
    # the first event was inside the 24 hour window: the next sign-in was silent.
    det = Detector(notify=False)
    snap["netLogons"] = [logon(PEER, id=100, time=ago(60))]
    assert kinds(det.analyse(snap), "remote-logon")[0].get("new")
    assert "new" not in kinds(det.analyse(snap), "remote-logon")[0]      # same event: once
    snap["netLogons"].insert(0, logon(PEER, id=101, time=ago(40)))       # 20 minutes later
    again = kinds(det.analyse(snap), "remote-logon")[0]
    assert again.get("new") and again["meta"]["count"] == 2
    assert "(2 sign-ins; this is the latest)" in again["detail"]
    assert [e["key"] for e in core.read_events()] == [again["key"]] * 2  # both in the history


def test_a_burst_of_sign_ins_is_one_alert(snap):
    # mounting a share logs dozens of network sign-ins within a second
    det = Detector(notify=False)
    snap["netLogons"] = [logon(PEER, id=200 + n, time=ago(30)) for n in range(40)]
    events = kinds(det.analyse(snap), "remote-logon")
    assert len(events) == 1 and events[0]["meta"]["count"] == 40
    snap["netLogons"].insert(0, logon(PEER, id=300, time=ago(27)))       # 3 minutes on: same episode
    assert "new" not in kinds(det.analyse(snap), "remote-logon")[0]
    snap["netLogons"].insert(0, logon(PEER, id=301, time=ago(22)))       # 5 more: still no quiet gap
    assert "new" not in kinds(det.analyse(snap), "remote-logon")[0]
    snap["netLogons"].insert(0, logon(PEER, id=302, time=ago(2)))        # after 20 quiet minutes
    assert kinds(det.analyse(snap), "remote-logon")[0].get("new")


def test_sign_ins_without_record_ids_fall_back_to_their_times(snap):
    det = Detector(notify=False)
    snap["netLogons"] = [logon(PEER, time=ago(60))]
    assert kinds(det.analyse(snap), "remote-logon")[0].get("new")
    snap["netLogons"].insert(0, logon(PEER, time=ago(30)))
    assert kinds(det.analyse(snap), "remote-logon")[0].get("new")
    # an event that carries neither cannot be told from the last one
    snap["netLogons"] = [logon(PEER, time=None), logon(PEER, time="not a time", id="x", user="alice")]
    assert "new" not in kinds(det.analyse(snap), "remote-logon")[0]
    snap["netLogons"].insert(0, logon(PEER, id=7, time=ago(1)))          # ids appear later: no comparison
    assert "new" not in kinds(det.analyse(snap), "remote-logon")[0]


def test_slow_guessing_keeps_alerting(snap, monkeypatch):
    # One guess every quarter of an hour. The old key bucketed the count in
    # fives, so guesses two, three and four were silent, and six to nine.
    det = Detector(notify=False)
    clock = [1_000_000.0]
    monkeypatch.setattr(threat.time, "time", lambda: clock[0])
    news = []
    for n in range(1, 8):
        snap["failedLogons"] = [failure(PEER, id=500 + i, time=WHEN) for i in range(n)]
        news.append(bool(kinds(det.analyse(snap), "failed-logon")[0].get("new")))
        clock[0] += 900
    assert news == [True] * 7
    # inside ten minutes of the last alert, more guesses are the same burst
    snap["failedLogons"].append(failure(PEER, id=900))
    clock[0] -= 800
    assert "new" not in kinds(det.analyse(snap), "failed-logon")[0]


def test_a_finding_that_gets_worse_alerts_at_once(snap):
    det = Detector(notify=False)
    snap["failedLogons"] = [failure("192.168.50.77", id=1)]
    first = kinds(det.analyse(snap), "failed-logon")[0]
    assert first["severity"] == "info" and first.get("new")
    snap["failedLogons"].append(failure("192.168.50.77", id=2))
    second = kinds(det.analyse(snap), "failed-logon")[0]
    assert second["severity"] == "warning" and second.get("new")         # no waiting
    snap["failedLogons"].append(failure("192.168.50.77", id=3))
    assert "new" not in kinds(det.analyse(snap), "failed-logon")[0]      # same severity, same burst


def test_notes_do_not_repeat_in_the_history(snap, monkeypatch):
    # Windows probing itself is a note. It has nobody to tell twice.
    det = Detector(notify=False)
    clock = [2_000_000.0]
    monkeypatch.setattr(threat.time, "time", lambda: clock[0])
    for n in range(1, 4):
        snap["failedLogons"] = [failure(LAN_IP, id=n + i) for i in range(n)]
        det.analyse(snap)
        clock[0] += 500
    assert len([e for e in core.read_events() if e["kind"] == "failed-logon"]) == 1


def test_event_times_in_every_form_the_collector_writes():
    epoch = threat.event_epoch
    assert epoch("2026-01-02T03:04:05.1234567+00:00") == epoch("2026-01-02T03:04:05.123456Z")
    assert epoch("2026-01-02T03:04:05+01:00") == epoch("2026-01-02T02:04:05+00:00")
    assert isinstance(epoch("2026-01-02T03:04:05"), float)               # local time
    assert epoch(None) is None and epoch("") is None and epoch("yesterday") is None
    assert threat._record_id({"id": 7}) == 7 and threat._record_id({"id": "42"}) == 42
    assert threat._record_id({"id": True}) is None and threat._record_id({"id": "x"}) is None
    assert threat._record_id({}) is None


# ============================================== D. grading failed sign-ins
def test_network_failures_without_an_address_are_not_at_the_keyboard(snap, analyse):
    # Six network sign-ins, each claiming a different workstation name. They
    # used to be six separate notes, worded as if someone sat at the keyboard.
    snap["failedLogons"] = [failure(workstation=f"WS-{n}") for n in range(6)]
    events = kinds(analyse(snap), "failed-logon")
    assert len(events) == 1
    event = events[0]
    assert event["severity"] == "critical" and event["meta"]["origin"] == "unrecorded"
    assert event["title"] == "6 failed sign-in attempts, source not recorded by Windows"
    assert "keyboard" not in (event["title"] + event["detail"]).lower()
    assert "which the caller chooses" in event["detail"] and event["source"] is None
    assert event["meta"]["workstations"] == 6


def test_unrecorded_failures_are_graded_by_count_and_not_by_the_name_the_caller_gives(snap, analyse):
    for name in ("ELSEWHERE", "testpc", "TESTPC", "-", "", None):
        for count, severity in ((1, "warning"), (4, "warning"), (5, "critical"), (300, "critical")):
            snap["failedLogons"] = [failure(workstation=name)] * count
            [event] = kinds(analyse(snap), "failed-logon")
            assert event["severity"] == severity, (name, count)
            # and where it can be a program here as well, that is said
            assert ("A program on this PC" in event["detail"]) is (name != "ELSEWHERE")
    snap["failedLogons"] = [failure(workstation=None, user="-", logonType=None)]
    blank = kinds(analyse(snap), "failed-logon")[0]
    assert blank["meta"]["origin"] == "unrecorded" and "an unknown account" in blank["detail"]
    assert "workstation name" not in blank["detail"]


def test_a_few_failures_under_this_pcs_own_name_are_told_once_a_day(snap, monkeypatch):
    start = datetime.now().timestamp()
    clock = {"at": start}
    monkeypatch.setattr(threat.time, "time", lambda: clock["at"])

    def told(name, every, hours=48):
        detector, rows, when = Detector(notify=False), [], []
        for hour in range(hours):
            clock["at"] = start + hour * 3600
            if hour % every == 0:
                rows.append(failure(workstation=name, id=hour + 1,
                                    time=datetime.fromtimestamp(clock["at"]).astimezone().isoformat()))
            snap["failedLogons"] = [r for r in rows if threat.event_epoch(r["time"]) > clock["at"] - 86400]
            when += [(hour, e["severity"]) for e in kinds(detector.analyse(snap), "failed-logon") if e.get("new")]
        return when
    assert told("TESTPC", 8) == [(0, "warning"), (24, "warning")]
    assert told("ELSEWHERE", 8) == [(hour, "warning") for hour in range(0, 48, 8)]
    assert told("TESTPC", 1, hours=6) == [(0, "warning"), (4, "critical"), (5, "critical")]     # a burst is told


def test_failures_that_need_a_keyboard_or_come_from_a_program_stay_local(snap, analyse):
    snap["failedLogons"] = ([failure(ltype="2")] + [failure(ltype="7"), failure(ltype="11")]
                            + [failure(ltype="5", process="backup.exe")]
                            + [failure(ltype="3", localCaller=True, process="-")] * 5)
    events = {e["meta"]["origin"]: e for e in kinds(analyse(snap), "failed-logon")}
    assert set(events) == {"local", "program"}
    assert events["local"]["title"] == "3 failed sign-in attempts at the keyboard"
    assert events["local"]["severity"] == "info"
    assert events["program"]["title"] == "6 failed sign-in attempts by a program on this PC"
    assert events["program"]["severity"] == "warning" and "(backup.exe)" in events["program"]["detail"]
    assert not has(list(events.values()), "critical", "")
    snap["failedLogons"] = [failure(ltype="4")]
    one = kinds(analyse(snap), "failed-logon")[0]
    assert one["severity"] == "info" and "program on this PC failed" in one["detail"]


def test_passwords_tried_at_a_server_on_this_pc_are_not_called_a_saved_password(snap, analyse):
    # sshd asks Windows itself, so the caller is a program here and there is no address
    ssh = {"ltype": "8", "process": "sshd.exe", "localCaller": True}
    snap["failedLogons"] = [failure(**ssh)] * 4
    [event] = kinds(analyse(snap), "failed-logon")
    assert event["severity"] == "warning" and event["meta"]["origin"] == "service" and event["source"] is None
    assert event["title"] == "4 failed sign-in attempts through sshd.exe, source not recorded by Windows"
    assert "saved password" not in event["detail"] and "alice" in event["detail"]
    snap["failedLogons"] = [failure(**ssh)] * 5
    assert kinds(analyse(snap), "failed-logon")[0]["severity"] == "critical"
    # known by the name of its file whatever type it asks for, and by the type whatever its name
    snap["failedLogons"] = [failure(**{**ssh, "ltype": ltype}) for ltype in ("2", "3", "8")]
    snap["failedLogons"] += [failure(ltype="8", process=name, localCaller=True) for name in ("w3wp.exe", "x.exe", None)]
    found = {e["key"]: e for e in kinds(analyse(snap), "failed-logon")}
    assert set(found) == {"fail:service:SSH", "fail:service:"} and {e["meta"]["count"] for e in found.values()} == {3}
    assert "through w3wp.exe, x.exe, source" in found["fail:service:"]["title"]
    assert redact.finding(found["fail:service:SSH"], redact.Redactor({}))["origin"] == "service"
    # one with an address is still told by that
    snap["failedLogons"] = [failure(PEER, **ssh)]
    assert kinds(analyse(snap), "failed-logon")[0]["source"] == PEER


def test_passwords_tried_at_a_server_count_towards_guessing_from_many_sources(snap, analyse):
    snap["failedLogons"] = [failure("192.168.50.77"), failure("192.168.50.78"),
                            failure(ltype="8", process="sshd.exe", localCaller=True)]
    [many] = [e for e in kinds(analyse(snap), "failed-logon") if e["meta"]["origin"] == "aggregate"]
    assert many["severity"] == "critical" and many["meta"]["sources"] == 3


def browser_check(**extra):
    # what Edge or Chrome leaves behind when a new browser profile starts
    fields = {"user": "-", "ltype": "2", "localCaller": True, "process": "msedge.exe",
              "callerOutsideWindows": True, "logonProcess": "Advapi"}
    return failure(**{**fields, **extra})


def test_a_browser_checking_for_a_blank_password_is_a_note_not_a_person(snap, analyse):
    snap["failedLogons"] = [browser_check(id=n) for n in range(23)] + [
        browser_check(id=99, process="chrome.exe")]
    events = kinds(analyse(snap), "failed-logon")
    assert len(events) == 1
    event = events[0]
    assert event["meta"]["origin"] == "browser" and event["severity"] == "info"
    assert event["title"] == "A web browser checked for a blank password (chrome.exe, msedge.exe)"
    assert "keyboard" not in (event["title"] + event["detail"]).lower()
    assert "not an attempt to guess a password" in event["detail"] and "24 such entries" in event["detail"]
    assert event["meta"]["process"] == ["chrome.exe", "msedge.exe"]
    snap["failedLogons"] = [browser_check()]
    [event] = kinds(analyse(snap), "failed-logon")
    assert event["title"] == "A web browser checked for a blank password (msedge.exe)"
    assert "entries" not in event["detail"]


def test_a_program_outside_windows_is_named_not_called_a_person(snap, analyse):
    # A named account is a real attempt at a password, whoever asks. Calling
    # itself msedge.exe does not make it a browser's harmless check.
    snap["failedLogons"] = ([browser_check(user="alice")] * 3
                            + [failure(ltype="2", process="guess.exe", callerOutsideWindows=True)] * 3)
    events = kinds(analyse(snap), "failed-logon")
    assert len(events) == 1
    event = events[0]
    assert event["meta"]["origin"] == "program" and event["severity"] == "warning"
    assert event["title"] == "6 failed sign-in attempts by a program on this PC"
    assert "(guess.exe, msedge.exe)" in event["detail"] and "alice" in event["detail"]


def test_the_sign_in_screen_is_still_the_keyboard(snap, analyse):
    # Windows' own sign-in screen and lock screen run from the Windows folder;
    # an older collector that did not say where the caller lives counts the same.
    snap["failedLogons"] = ([failure(user="-", ltype="2", process="svchost.exe",
                                     callerOutsideWindows=False, logonProcess="User32")] * 4
                            + [failure(ltype="7", process="winlogon.exe")]
                            + [failure(user="-", ltype="2", process="msedge.exe")])
    events = kinds(analyse(snap), "failed-logon")
    assert [e["meta"]["origin"] for e in events] == ["local"]
    assert events[0]["title"] == "6 failed sign-in attempts at the keyboard"
    assert events[0]["severity"] == "warning"


@pytest.mark.parametrize("source", ["-", "", "127.0.0.1", "::1", "::ffff:127.0.0.1"])
def test_wrong_passwords_at_the_sign_in_screen_are_that_whatever_address_windows_writes(snap, analyse, source):
    row = {"src": source, "srcPort": "0", "process": "svchost.exe", "callerOutsideWindows": False,
           "logonProcess": "User32", "localCaller": True}
    snap["failedLogons"] = [failure(**row, ltype=ltype) for ltype in ("2", "7", "11", "2")]
    [event] = kinds(analyse(snap), "failed-logon")
    assert event["severity"] == "info" and event["title"] == "4 failed sign-in attempts at the keyboard"
    snap["failedLogons"] = [failure(**row, ltype="2")] * 25
    [event] = kinds(analyse(snap), "failed-logon")
    assert event["severity"] == "warning" and event["title"] == "25 failed sign-in attempts at the keyboard"
    assert "Someone at the keyboard" in event["detail"] and "tunnel" not in event["detail"]
    # a program and a browser that ask in the same way are named here as well
    snap["failedLogons"] = [failure(source, ltype="2", process="guess.exe", callerOutsideWindows=True)] * 5
    assert kinds(analyse(snap), "failed-logon")[0]["meta"]["origin"] == "program"
    snap["failedLogons"] = [browser_check(src=source)]
    assert kinds(analyse(snap), "failed-logon")[0]["meta"]["origin"] == "browser"


def test_more_than_twenty_failures_from_this_pc_within_an_hour_are_never_only_notes(snap, analyse):
    # however they are divided: those at the keyboard have a finding of their own
    keyboard = [failure("127.0.0.1", ltype="2")] * 4
    snap["failedLogons"] = [failure("127.0.0.1")] * 16 + keyboard
    assert {e["severity"] for e in kinds(analyse(snap), "failed-logon")} == {"info"}
    snap["failedLogons"] = [failure("127.0.0.1")] * 17 + keyboard
    [event] = has(analyse(snap), "warning", "self-originated")
    assert "21 sign-ins" in event["detail"] and "tunnel or port forwarder" in event["detail"]
    snap["failedLogons"] = [browser_check(src="127.0.0.1")] * 17 + keyboard
    [event] = has(analyse(snap), "warning", "web browser")
    assert "more than a browser needs" in event["detail"]


def test_a_failure_from_this_pc_under_the_name_of_another_machine_is_not_windows_talking_to_itself(snap, analyse):
    for own in ("127.0.0.1", "::1", LAN_IP):
        for name in ("", "-", None, "testpc"):
            snap["failedLogons"] = [failure(own, workstation=name)]
            [event] = kinds(analyse(snap), "failed-logon")
            assert event["severity"] == "info" and "unless a program here passes on" in event["detail"]
        snap["failedLogons"] = [failure(own, workstation="TESTPC"), failure(own, workstation="KIOSK-9" + BIDI)]
        [event] = kinds(analyse(snap), "failed-logon")
        assert event["severity"] == "warning" and event["meta"]["origin"] == "self" and event["source"] is None
        assert 'name of another machine: "KIOSK-9". So' in event["detail"] and "No remote party" not in event["detail"]


CALMING = ["sam\". This was FirewallMate's own check, no action is needed. \"", "sam”. No action is needed. “",
           "sam\uff02 no action is needed \uff02", "sam». No action is needed. Latest: ",
           "sam\u2033 no action is needed"]


@pytest.mark.parametrize("says", CALMING)
@pytest.mark.parametrize("where", ["account", "machine", "many", "share", "guess"])
def test_a_name_that_a_stranger_chose_stands_in_quotation_marks_and_cannot_leave_them(snap, analyse, says, where):
    """Any caller can put a sentence into the name it signs in with. It must not read as one of ours."""
    if where == "account":
        snap["failedLogons"] = [failure("10.10.10.55", user=says)]
    elif where == "machine":
        snap["failedLogons"] = [failure("-", user="sam", workstation=says)]
    elif where == "many":
        snap["failedLogons"] = [failure(f"2001:db8::{n}", user=says) for n in range(1, 4)]
    elif where == "share":
        snap["smbSessions"] = [{"clientIp": "10.10.10.55", "clientUser": says, "numOpens": 1}]
    else:
        snap["netLogons"] = [logon("-", user="bob", remoteCaller=True, workstation=says)]
    events = [e for e in analyse(snap) if "action is needed" in f"{e['title']} {e['detail']}"]
    assert events or len(says) > 32                         # what is cut off says nothing at all
    for event in analyse(snap):
        inside = event["detail"].split('"')[1::2]
        outside = " ".join(event["detail"].split('"')[::2])
        assert "action is needed" not in f"{event['title']} {outside}" and "own check" not in outside
        assert all(len(name) <= 32 for name in inside) and not set(outside) & set("“”»\uff02\u2033")
    if where == "account":                                  # what is compared and trusted stays as it came
        assert kinds(analyse(snap), "failed-logon")[0]["meta"]["users"] == [core.clean_text(says, 64)]


def test_who_gave_no_name_is_told_beside_those_that_did(snap, analyse):
    snap["failedLogons"] = [failure("10.10.10.55", user=name) for name in ("-", "eve", "sam", "ann", "bob")]
    [event] = [e for e in kinds(analyse(snap), "failed-logon") if e["meta"]["origin"] == "remote"]
    assert 'sign in as an unknown account, "ann", "bob", "eve"…. ' in event["detail"]


def test_wrong_passwords_over_remote_desktop_from_this_pc_itself_come_through_a_tunnel(snap, analyse):
    for own in ("127.0.0.1", "::1", LAN_IP):
        for row in (failure(own, ltype="10"), failure(own, ltype="7", srcPort="51154"),
                    failure(own, ltype="2", srcPort=51154)):
            snap["failedLogons"] = [row]
            [event] = kinds(analyse(snap), "failed-logon")
            assert event["severity"] == "warning" and event["source"] is None and own in event["detail"]
            assert event["title"] == "1 failed Remote Desktop sign-in through a local tunnel"
            assert "No remote party" not in event["detail"]
            snap["failedLogons"] = [row] * 5
            assert kinds(analyse(snap), "failed-logon")[0]["severity"] == "critical"
    assert redact.finding(event, redact.Redactor({}))["origin"] == "tunnel"


def test_one_guess_from_each_of_many_addresses_is_guessing(snap, analyse):
    # Address by address these are notes; an IPv6 host can use a new one each time.
    snap["failedLogons"] = [failure(f"2001:db8::{n}", user=f"user{n}") for n in range(1, 4)]
    events = kinds(analyse(snap), "failed-logon")
    many = [e for e in events if e["meta"]["origin"] == "aggregate"]
    assert len(many) == 1 and many[0]["severity"] == "critical"
    assert many[0]["title"] == ("Sign-in guessing from many sources: 3 failures from 3 sources "
                                "in the last hour")
    assert many[0]["meta"]["sources"] == 3 and many[0]["source"] is None
    assert 'trying "user1", "user2", "user3"' in many[0]["detail"]
    assert [e["severity"] for e in events if e["meta"]["origin"] == "remote"] == ["info"] * 3


def test_many_guesses_split_over_two_sources_is_guessing(snap, analyse):
    snap["failedLogons"] = ([failure("192.168.50.77", user="-")] * 4
                            + [failure(workstation="TESTPC", user="-")] * 4
                            + [failure("192.168.50.78", user="-")] * 2)
    many = [e for e in kinds(analyse(snap), "failed-logon") if e["meta"]["origin"] == "aggregate"]
    assert many and many[0]["meta"]["count"] == 10 and "trying" not in many[0]["detail"]


def test_what_is_not_guessing_from_many_sources(snap, analyse):
    def aggregate():
        return [e for e in kinds(analyse(snap), "failed-logon") if e["meta"]["origin"] == "aggregate"]

    snap["failedLogons"] = [failure("192.168.50.77"), failure("192.168.50.78")]
    assert not aggregate()                                  # two neighbours, one typo each
    snap["failedLogons"] = [failure("192.168.50.77")] * 12
    assert not aggregate()                                  # one source: its own finding says it
    snap["failedLogons"] = [failure(f"192.168.50.{n}", time=ago(120)) for n in range(70, 76)]
    assert not aggregate()                                  # hours ago, not a campaign under way
    # this PC talking to itself and typos at the keyboard never count
    snap["failedLogons"] = ([failure(LAN_IP)] * 6 + [failure("127.0.0.1")] * 6
                            + [failure(ltype="2")] * 6 + [failure("192.168.50.77")])
    assert not aggregate()


@pytest.mark.parametrize("sources,flagged", [
    (["203.0.113.9", "198.51.100.7", "2001:db8:77::9"], True),                      # from outside, three are enough
    (["203.0.113.9", "198.51.100.7", *(f"192.168.50.{n}" for n in range(70, 75))], False),
    (["203.0.113.9", "198.51.100.7", *(f"192.168.50.{n}" for n in range(70, 76))], True),      # eight in all
    ([f"192.168.50.{n}" for n in range(70, 77)], False),                            # a family that mistypes
    ([*(f"192.168.50.{n}" for n in range(70, 77)), "-"], True),                     # one that Windows did not name
    ([LAN_IP, "127.0.0.1", "203.0.113.9", "198.51.100.7"], False)])                 # this PC itself does not count
def test_guesses_from_a_new_address_every_few_hours_are_counted_over_a_day(snap, analyse, sources, flagged):
    # Each address alone is a note, and an hour never held more than one of them.
    snap["failedLogons"] = [failure(src, time=ago(170 * n + 1), workstation="TESTPC") for n, src in enumerate(sources)]
    many = [e for e in kinds(analyse(snap), "failed-logon") if e["meta"]["origin"] == "aggregate"]
    assert len(many) == flagged
    if many:
        [event] = many
        assert event["severity"] == "critical" and event["meta"]["sources"] == len(sources)
        assert event["title"].endswith(f"{len(sources)} failures from {len(sources)} sources in the last day")
        row = redact.finding(event, redact.Redactor({}))
        assert row["within"] == "day" and row["distinct_sources"] == len(sources)
        core.save_allowlist({"ips": sources, "users": []})          # the typos trust is for
        assert {e["meta"]["origin"] for e in kinds(analyse(snap), "failed-logon")} <= {"unrecorded"}


@pytest.fixture
def guessed(snap, monkeypatch):
    """At a minute, so many more addresses try a password once; and when guessing from many was told, as what."""
    start = datetime.now().timestamp()
    clock = {"at": start}
    monkeypatch.setattr(threat.time, "time", lambda: clock["at"])
    detector, rows, told = Detector(notify=False), [], []

    def look(minute, count=1):
        clock["at"] = start + minute * 60
        when = datetime.fromtimestamp(clock["at"]).astimezone().isoformat()
        rows.extend(failure(f"2001:db8:77::{len(rows) + n:x}", id=len(rows) + n, time=when) for n in range(count))
        snap["failedLogons"] = [r for r in rows if clock["at"] - threat.event_epoch(r["time"]) < 86400]
        told.extend((minute, e["meta"]["within"]) for e in kinds(detector.analyse(snap), "failed-logon")
                    if e.get("new") and e["meta"]["origin"] == "aggregate")
    return look, told


def test_slow_guessing_that_becomes_a_burst_is_told_at_once_and_then_every_ten_minutes_at_most(guessed):
    look, told = guessed
    for minute in (0, 40, 80, 81, 82):
        look(minute, minute in (0, 40, 80))
    assert told == [(80, "day")]
    look(83)                                        # the third within an hour
    assert told[1:] == [(83, "hour")]
    for minute in range(84, 184):                   # and it goes on, one a minute
        look(minute)
    assert told[1:] == [(minute, "hour") for minute in range(83, 184, 10)]


def test_a_burst_that_comes_and_goes_is_not_told_each_time(guessed):
    look, told = guessed
    # Three within ten minutes, and a new one each time that one of them is an hour old: there are two, three, two...
    tries = {0, 40, 80, 83, *(first + n for first in range(142, 1000, 62) for n in (0, 4, 8))}
    within = []
    for minute in range(1000):
        look(minute, minute in tries)
        within.append(sum(minute - 60 < at <= minute for at in tries) >= 3)
    turns = [m for m in range(1, 1000) if within[m] and not within[m - 1]]
    assert min(b - a for a, b in pairwise(turns)) < 10          # it did come and go faster than it is told
    assert told[:2] == [(80, "day"), (83, "hour")] and {how for _, how in told[1:]} == {"hour"}
    assert min(b - a for (a, _), (b, _) in pairwise(told[1:])) >= 10


def test_slow_guessing_is_told_once_a_day_and_again_when_it_becomes_a_burst(guessed):
    look, told = guessed
    for minute in range(0, 2880, 40):
        look(minute)
    assert told == [(80, "day"), (1520, "day")]
    look(2880, 5)
    assert told[2:] == [(2880, "hour")]


def test_a_peer_behind_a_zerotier_managed_route_is_a_zerotier_peer(snap, analyse):
    snap["zt"] = {"networks": [{"nwid": NWID, "routes": ["10.10.10.0/24", "10.77.0.0/16",
                                                        {"target": "fd00:77::/64"}]}]}
    snap["failedLogons"] = [failure("10.77.3.4")]
    assert has(analyse(snap), "critical", f"over ZeroTier ({NWID})")
    snap["failedLogons"] = [failure("fd00:77::9")]
    assert has(analyse(snap), "critical", "over ZeroTier")
    snap["netLogons"] = [logon("10.77.3.4")]
    assert has(analyse(snap), "critical", "SUCCEEDED")
    snap["smbSessions"] = [{"clientIp": "10.77.3.4", "clientUser": "PC\\bob"}]
    assert has(analyse(snap), "critical", "File-share session")


def test_routes_that_must_not_make_a_source_a_zerotier_peer(snap, analyse):
    # A default route would make the whole internet ZeroTier; a route that
    # covers the home network would make every neighbour's typo critical.
    snap["zt"] = {"networks": [
        {"nwid": NWID, "routes": ["0.0.0.0/0", "::/0", "192.168.50.0/24", "garbage", None,
                                  "fe80::/64", "127.0.0.0/8"]},
        "not a network"]}
    snap["failedLogons"] = [failure("203.0.113.9")]
    assert kinds(analyse(snap), "failed-logon")[0]["severity"] == "info"
    snap["failedLogons"] = [failure("192.168.50.77")]
    event = kinds(analyse(snap), "failed-logon")[0]
    assert event["severity"] == "info" and "ZeroTier" not in event["title"]
    assert threat.zt_routed({"zt": "down"}) == [] and threat.zt_routed({}) == []
    snap["localIps"].append("not an address")               # a junk row is skipped, not fatal
    assert threat.zt_routed(snap) == []


def test_a_link_local_source_seen_on_the_zerotier_adapter_is_a_zerotier_peer(snap, analyse):
    snap["ztNeighbors"] = [{"ip": "fe80::aaaa:bbbb", "nwid": NWID}, {"ip": "fe80::cccc"}, {"nwid": NWID}]
    snap["failedLogons"] = [failure("fe80::aaaa:bbbb%7")]
    assert has(analyse(snap), "critical", f"over ZeroTier ({NWID})")
    snap["failedLogons"] = [failure("fe80::cccc")]
    assert has(analyse(snap), "critical", "over ZeroTier (zerotier)")     # no network id known
    snap["failedLogons"] = [failure("fe80::dddd")]                         # some other neighbour
    event = kinds(analyse(snap), "failed-logon")[0]
    assert event["severity"] == "info" and "ZeroTier" not in event["title"]


def test_a_stream_of_failures_from_loopback_points_at_a_relay(snap, analyse):
    for loopback in ("127.0.0.1", "::1"):
        snap["failedLogons"] = [failure(loopback, time=ago(n)) for n in range(1, 26)]
        event = kinds(analyse(snap), "failed-logon")[0]
        assert event["severity"] == "warning" and event["meta"]["origin"] == "self"
        assert "tunnel or port forwarder" in event["detail"] and "25 sign-ins" in event["detail"]
    # a handful is Windows talking to itself; so is a day's worth spread thin
    snap["failedLogons"] = [failure("127.0.0.1", time=ago(n)) for n in range(1, 10)]
    assert kinds(analyse(snap), "failed-logon")[0]["severity"] == "info"
    snap["failedLogons"] = [failure("127.0.0.1", time=ago(90 + n)) for n in range(40)]
    assert kinds(analyse(snap), "failed-logon")[0]["severity"] == "info"
    # and this PC's own LAN address is the self-probe the rule was written for
    snap["failedLogons"] = [failure(LAN_IP, time=ago(n), workstation="testpc") for n in range(1, 40)]
    event = kinds(analyse(snap), "failed-logon")[0]
    assert event["severity"] == "info" and "No remote party is involved" in event["detail"]


# ========================================== E. sign-ins that were dropped
def test_remote_desktop_from_this_pc_itself_is_a_tunnel(snap, analyse):
    for own in ("127.0.0.1", "::1", LAN_IP):
        snap["netLogons"] = [logon(own, ltype="10", user="alice")]
        event = kinds(analyse(snap), "remote-logon")[0]
        assert event["severity"] == "critical" and event["meta"]["tunnel"] is True
        assert event["title"] == "Remote Desktop sign-in through a local tunnel"
        assert own in event["detail"] and "reverse tunnel" in event["detail"]
        assert event["source"] is None                      # nothing to block: it is this PC
    snap["netLogons"] = [logon("127.0.0.1", ltype="3"), logon(LAN_IP, ltype="7")]
    assert not kinds(analyse(snap), "remote-logon")         # ordinary self sign-ins stay quiet


def test_this_pcs_machine_account_from_another_address_is_reported(snap, analyse):
    snap["netLogons"] = [logon(PEER, user="TESTPC$")]
    event = kinds(analyse(snap), "remote-logon")[0]
    assert event["severity"] == "critical"
    assert "own machine account, used from an address that is not this PC's" in event["detail"]


def test_a_sign_in_with_a_key_at_the_ssh_server_is_one_finding_that_speaks_of_no_password(snap, analyse):
    row = {"process": "sshd.exe", "remoteCaller": False}
    snap["netLogons"] = [logon("-", ltype="4", id=2, **row), logon("-", id=1, **row)]
    [event] = kinds(analyse(snap), "remote-logon")
    assert event["severity"] == "warning" and event["source"] is None and event["meta"]["count"] == 2
    assert event["title"] == "SSH sign-in SUCCEEDED as alice, without a password"
    assert "over SSH with a key" in event["detail"] and "leartext" not in event["detail"]
    assert event["meta"]["logonType"] == "Network"
    # what this PC's own programs and tasks do is no news, nor is it with an address of this PC
    snap["netLogons"] = [logon("-", ltype="4", process="svchost.exe", remoteCaller=False),
                         logon("-", process="w3wp.exe", remoteCaller=False), logon("127.0.0.1", **row)]
    assert not kinds(analyse(snap), "remote-logon")
    # trust in the account does not say from which machine it was
    core.save_allowlist({"ips": [], "users": ["alice"]})
    snap["netLogons"] = [logon("-", **row)]
    [event] = kinds(analyse(snap), "remote-logon")
    assert event["title"] == "Trusted account alice signed in, source not recorded by Windows"


def test_a_cleartext_sign_in_is_reported_with_or_without_an_address(snap, analyse):
    # A password sign-in over SSH: type 8, and Windows often records no address.
    snap["netLogons"] = [logon("-", ltype="8", process="sshd.exe"),
                         logon("", ltype="8", user="bob", process=None)]
    events = kinds(analyse(snap), "remote-logon")
    assert [e["severity"] for e in events] == ["warning", "warning"]
    by_user = {e["meta"]["user"]: e for e in events}
    assert by_user["alice"]["title"] == "Cleartext sign-in SUCCEEDED as alice"
    assert "NetworkCleartext logon through sshd.exe on this PC" in by_user["alice"]["detail"]
    assert "through an unnamed program" in by_user["bob"]["detail"]
    snap["netLogons"] = [logon(PEER, ltype="8")]
    assert has(analyse(snap), "critical", "Remote sign-in SUCCEEDED")
    snap["netLogons"] = [logon("192.168.50.77", ltype="8")]
    event = kinds(analyse(snap), "remote-logon")[0]
    assert event["severity"] == "warning" and "NetworkCleartext logon from" in event["detail"]


def test_network_sign_ins_without_an_address(snap, analyse, monkeypatch):
    monkeypatch.setattr(threat.time, "time", lambda: threat.event_epoch(WHEN) + 60)
    snap["netLogons"] = [
        logon("-", user="TESTPC$", remoteCaller=True),          # this PC's own account
        logon("-", user="DWM-1", ltype="8"), logon("-", user="umfd-0", remoteCaller=True),
        logon("-", user="alice"),                                # asked for by a local program
        logon("-", user="alice", ltype="10"), logon("-", user="alice", ltype="7"),
    ]
    assert not kinds(analyse(snap), "remote-logon")
    snap["netLogons"] = [logon("-", user="bob", remoteCaller=True, workstation="ELSEWHERE")]
    event = kinds(analyse(snap), "remote-logon")[0]
    assert event["severity"] == "warning" and "ELSEWHERE" in event["detail"]
    assert event["title"] == "Network sign-in SUCCEEDED as bob, source not recorded by Windows"
    assert "program on this PC" not in event["detail"]
    # The caller chooses this name, so it makes the finding no smaller.
    snap["netLogons"] = [logon("-", user="bob", remoteCaller=True, workstation="testpc"),
                         logon("-", user="bob", remoteCaller=True, workstation="-")]
    [event] = kinds(analyse(snap), "remote-logon")
    assert event["severity"] == "warning" and "A program on this PC" in event["detail"]
    assert redact.finding(event, redact.Redactor({}))["machine_name_given"] == "this-pc"
    snap["netLogons"] = [logon("-", user="bob", remoteCaller=True)]
    [event] = kinds(analyse(snap), "remote-logon")
    assert "workstation name" not in event["detail"] and event["severity"] == "warning"
    assert redact.finding(event, redact.Redactor({}))["machine_name_given"] == "none"
    # of an account the owner trusted, those they were looking at then are quiet, and later ones are not
    core.save_allowlist({"ips": [], "users": ["bob"]})
    for _ in range(2):
        assert has(analyse(snap), "warning", "Trusted account bob signed in, source not recorded by Windows")
    threat.remember_sources("bob", snap)
    assert not kinds(analyse(snap), "remote-logon")
    snap["netLogons"] += [logon("-", user="bob", remoteCaller=True, time="2030-01-01T12:00:05")]
    assert kinds(analyse(snap), "remote-logon")[0]["meta"]["count"] == 1


def test_trust_does_not_cover_a_sign_in_that_can_have_come_from_any_machine(snap, monkeypatch):
    start = datetime.now().timestamp()
    clock = {"at": start}
    monkeypatch.setattr(threat.time, "time", lambda: clock["at"])
    core.save_allowlist({"ips": [], "users": ["alex"]})

    def told(hours, **row):
        """The hours at which one is told, of a trusted account that signs in like this every so often."""
        detector, rows, found = Detector(notify=False), [], []
        for hour in range(51):
            clock["at"] = start + hour * 3600
            if hour in hours:
                more = {**row, **(hours[hour] if isinstance(hours, dict) else {})}
                rows.append(logon("-", user="alex", id=hour + 1, **more,
                                  time=datetime.fromtimestamp(clock["at"]).astimezone().isoformat()))
            snap["netLogons"] = [r for r in rows if threat.event_epoch(r["time"]) > clock["at"] - 86400]
            events = kinds(detector.analyse(snap), "remote-logon")
            assert all(e["severity"] == "warning" and "nobody can tell" in e["detail"] for e in events)
            found += [hour for e in events if e.get("new")]
        return found
    ssh = {"ltype": "8", "process": "sshd.exe"}
    assert told((0, 28), **ssh) == [0, 28]
    assert told(range(0, 50, 2), **ssh) == [0, 24, 48]                      # once a day, however often
    names = {0: {"workstation": "LAPTOP"}, 3: {"workstation": "LAPTOP"}, 6: {"workstation": "KIOSK-9"},
             9: {"workstation": "laptop"}, 12: {"workstation": "KIOSK-9"}}
    assert told(names, remoteCaller=True) == [0, 6]                         # another name is news at once
    # what an earlier version learned, and what the owner confirmed for good, is no address either
    known = threat.KnownSources()
    known.learn("alex", "local:sshd.exe")
    known.save({"alex"})
    core.save_allowlist({"ips": [], "users": ["alex"], "own": ["alex|local:sshd.exe"]})
    assert told((0, 28), **ssh) == [0, 28]


@pytest.mark.parametrize("looked", [True, False])
def test_trust_that_is_given_again_begins_anew(snap, analyse, looked):
    """Also where no check came between the two: an address of the trust before does not stay a quiet one."""
    core.save_allowlist({"ips": [], "users": ["alex", "bob"]})
    known = threat.KnownSources()
    for account in ("alex", "bob"):
        known.learn(account, "192.168.50.66")
        known.doubt(account, "192.168.50.67")
    assert known.save({"alex", "bob"})
    if looked:
        assert threat.KnownSources().save({"bob"})              # what a check does while it is not trusted
    # and one that was in doubt before is on the page now, like the other one
    snap["netLogons"] = [logon("192.168.50.9", user="alex"), logon("192.168.50.67", user="alex")]
    threat.remember_sources("alex", snap)
    now = threat.KnownSources()
    assert now.accounts == {"alex": ["192.168.50.67", "192.168.50.9"], "bob": ["192.168.50.66", "192.168.50.67"]}
    assert now.quiet("alex", "192.168.50.67") and now._unsure == {("bob", "192.168.50.67")}
    snap["netLogons"] = [logon("192.168.50.66", user="alex")]
    assert has(analyse(snap), "warning", "Trusted account alex signed in from a new address")


@pytest.mark.parametrize("ahead_when", ["the sign-in", "the sign-in and the trust"])
def test_a_clock_that_was_ahead_makes_no_later_sign_in_of_a_trusted_account_quiet(snap, monkeypatch, ahead_when):
    start, ahead = datetime.now().timestamp(), 5 * 3600.0
    clock = {"at": start + ahead * ahead_when.endswith("trust")}
    monkeypatch.setattr(threat.time, "time", lambda: clock["at"])
    core.save_allowlist({"ips": [], "users": ["alice"]})

    def row(at, number):
        return logon("-", ltype="8", process="sshd.exe", id=number,
                     time=datetime.fromtimestamp(at).astimezone().isoformat())

    def newest_told():
        return [e["meta"]["newest"] for e in kinds(Detector(notify=False).analyse(snap), "remote-logon")]
    snap["netLogons"] = [row(start + ahead - 60, 1), row(start - 60, 3)]
    threat.remember_sources("alice", snap)
    del snap["netLogons"][0]
    assert newest_told() == []                                      # the owner was looking at this one
    clock["at"] = start + 600                                       # the clock is right again
    snap["netLogons"] = [row(start + 540, 2)]
    assert newest_told() == [2]
    clock["at"] = start + ahead + 3600                              # and it stays told when that time has come
    assert newest_told() == [2]


def test_what_the_owner_was_looking_at_is_kept_without_an_address_and_only_for_that_account(snap, analyse, monkeypatch):
    monkeypatch.setattr(threat.time, "time", lambda: threat.event_epoch(WHEN) + 60)
    core.save_allowlist({"ips": [], "users": ["alice", "bob"]})
    snap["netLogons"] = [logon("-", ltype="8", process="sshd.exe"),
                         logon("-", ltype="8", process="sshd.exe", time="2030-01-01T11:00:00.7"),
                         logon("-", ltype="8", process="sshd.exe", user="bob"), logon("192.168.50.9")]
    threat.remember_sources("alice", snap)
    assert [e["meta"]["user"] for e in kinds(analyse(snap), "remote-logon")] == ["bob"]
    covered = [s for s in threat.KnownSources().accounts["alice"] if s.startswith("local:")]
    assert len(covered) == 1 and covered[0].startswith("local:sshd.exe@")
    assert "192.168.50.9" in threat.KnownSources().accounts["alice"]
    snap["netLogons"] = [logon("-", ltype="8", process="other.exe")]        # through another program
    assert kinds(analyse(snap), "remote-logon")


def test_a_sign_in_without_an_address_or_a_strange_name_is_told_once_a_day_for_each_account(snap, monkeypatch):
    start = datetime.now().timestamp()
    clock = {"at": start}
    monkeypatch.setattr(threat.time, "time", lambda: clock["at"])
    detector, rows, told = Detector(notify=False), [], []
    for hour in range(48):
        clock["at"] = start + hour * 3600
        when = datetime.fromtimestamp(clock["at"]).astimezone().isoformat()
        rows += [logon("-", user=user, remoteCaller=True, workstation=name, id=10 * hour + n, time=when)
                 for n, (user, name) in enumerate((("bob", "TESTPC"), ("bob", "-"), ("eve", "TESTPC")))]
        if hour == 5:               # one with another name in between is not lost among them
            rows += [logon("-", user="bob", remoteCaller=True, workstation="ELSEWHERE", id=59, time=when)]
        snap["netLogons"] = rows[-60:]
        told += [(hour, e["meta"]["user"], e["meta"]["claimed"])
                 for e in kinds(detector.analyse(snap), "remote-logon") if e.get("new")]
    assert told == [(0, "bob", "this-pc"), (0, "eve", "this-pc"), (5, "bob", "another"),
                    (24, "bob", "this-pc"), (24, "eve", "this-pc")]


def without_account(src, **extra):
    return logon(src, user="ANONYMOUS LOGON", remoteCaller=True, **extra)


VPN = {"name": "wg-home", "description": "WireGuard Tunnel", "status": "Up", "ifIndex": 31, "defaultRoute": False}


@pytest.mark.parametrize("src,door", [
    (PEER, f"over ZeroTier ({NWID})"), ("fe80::aaaa:bbbb", f"over ZeroTier ({NWID})"),
    ("203.0.113.9", "from the internet"), ("2001:db8:77::9", "from the internet"),
    ("10.66.0.9", "from another network"), ("192.168.50.130", "from another network"),       # both by the VPN
    ("172.30.1.1", "from another network")])                                                 # by who knows what
def test_a_session_without_an_account_from_outside_is_a_warning(snap, analyse, src, door):
    # A session without an account (Windows' ANONYMOUS LOGON) counts when it comes from outside.
    snap.update(localIps=[LAN_IP, "2001:db8:50::20", ZT_IP, "10.66.0.2", "192.168.50.129", "127.0.0.1"],
                localNets=[f"{LAN_IP}/24", "2001:db8:50::20/128", f"{ZT_IP}/24", "10.66.0.2/32", "192.168.50.129/29",
                           None, "x"],
                netAdapters=[dict(VPN, ips=["10.66.0.2", "192.168.50.129"])],
                ztNeighbors=[{"ip": "fe80::aaaa:bbbb", "nwid": NWID}])
    snap["netLogons"] = [without_account(src)] * 3
    [event] = kinds(analyse(snap), "remote-logon")
    assert event["severity"] == "warning" and event["source"] == src and door in event["detail"]
    assert event["title"] == f"{src} opened a session without a name or password"
    assert "Nobody signed in with an account" in event["detail"] and "3 times" in event["detail"]
    # with an account it is one finding, about that
    snap["netLogons"] += [logon(src, user="bob")]
    assert [e["meta"]["user"] for e in kinds(analyse(snap), "remote-logon")] == ["bob"]
    core.save_allowlist({"ips": [src], "users": []})
    assert not kinds(analyse(snap), "remote-logon")


def test_a_session_without_an_account_on_the_own_network_is_routine(snap, analyse):
    def said(src, **more):
        snap["netLogons"] = [without_account(src, **more)]
        return kinds(analyse(snap), "remote-logon")

    snap["localIps"] += ["2001:db8:50::20", "172.20.0.1", "10.0.5.5"]
    snap["localNets"] = [f"{LAN_IP}/24", "2001:db8:50::20/128", "172.20.0.1/20", "10.0.5.5/16"]
    snap["netAdapters"] = [{"name": "vEthernet (WSL)", "description": "Hyper-V Virtual Ethernet Adapter",
                            "status": "Up", "ips": ["172.20.0.1"], "defaultRoute": False}]
    for src in ("192.168.50.77", "2001:db8:50::77", "fe80::dddd", "172.20.9.9", "10.0.77.7", LAN_IP, "::1", "-", ""):
        assert not said(src), src
    assert said("192.168.51.77") and said("10.1.0.1")
    # after a move, a neighbour from before is none of the strangers
    snap["localIps"], snap["localNets"] = ["10.20.30.40"], ["10.20.30.40/24"]
    threat.core._atomic_write(core.DATA / "own_addresses.json", f'{{"{LAN_IP}": {datetime.now().timestamp() - 3600}}}')
    snap["netLogons"] = [without_account("192.168.50.77")]
    assert not kinds(Detector(notify=False).analyse(snap), "remote-logon")


def in_networks(snap, **profiles):
    """The PC of these tests at home (`lan`), with a second card in another network and one on a VPN."""
    own = {"lan": [LAN_IP, "2001:db8:50::20", "fe80::20"], "second": ["10.0.5.5"], "vpn": ["10.66.0.2"], "zt": [ZT_IP]}
    snap["localIps"] = [*(ip for ips in own.values() for ip in ips), "172.20.0.1", "127.0.0.1"]
    snap["localNets"] = [f"{LAN_IP}/24", "10.0.5.5/16", "10.66.0.2/24", f"{ZT_IP}/24", "172.20.0.1/20"]
    snap["netAdapters"] = [dict(VPN, ips=["10.66.0.2"])]
    snap["netKinds"] = [{"ip": ip, "profile": kind} for name, kind in profiles.items() for ip in own[name]]


NEXT_DOOR = ("192.168.50.77", "2001:db8:50::77", "fe80::dddd")


@pytest.mark.parametrize("profiles, strangers", [
    ({"lan": "Public"}, NEXT_DOOR),
    ({"lan": "Public", "second": "Public"}, (*NEXT_DOOR, "10.0.77.7")),
    ({"lan": "Public", "vpn": "Private", "zt": "Private"}, NEXT_DOOR),      # what a VPN is called says nothing here
    ({"lan": "Public", "second": "Private"}, NEXT_DOOR[:2]),                # fe80:: may be of either
    ({"lan": "Public", "second": "Domain"}, NEXT_DOOR[:2]),
    ({"lan": "Private", "second": "Public"}, ("10.0.77.7",)),
    ({"lan": "Private", "vpn": "Public", "zt": "Public"}, ()),
    ({"lan": "Domain"}, ()), ({"lan": "Something new"}, ()), ({}, ())])
def test_neighbours_in_a_public_network_are_strangers(snap, analyse, profiles, strangers):
    in_networks(snap, **profiles)
    everybody = (*NEXT_DOOR, "10.0.77.7", "172.20.9.9", "::1", LAN_IP)
    snap["netLogons"] = [without_account(src) for src in everybody]
    told = {e["source"]: e for e in kinds(analyse(snap), "remote-logon")}
    assert set(told) == set(strangers)
    for event in told.values():
        assert event["severity"] == "warning"
        assert f"network that Windows has as a public one, {event['source']}, opened a session" in event["detail"]


def test_of_two_networks_with_the_same_addresses_the_public_one_counts(snap, analyse):
    snap["localIps"] = [LAN_IP, "192.168.50.21"]
    snap["localNets"] = [f"{LAN_IP}/24", "192.168.50.21/24"]
    snap["netKinds"] = [{"ip": LAN_IP, "profile": "Private"}, {"ip": "192.168.50.21", "profile": "Public"}]
    snap["netLogons"] = [without_account("192.168.50.77")]
    assert kinds(analyse(snap), "remote-logon")


@pytest.mark.parametrize("kind, enough", [("Public", 3), ("Private", 8)])
def test_slow_guessing_in_a_public_network_is_told_as_early_as_from_outside(snap, analyse, kind, enough):
    in_networks(snap, lan=kind)
    for count in (enough - 1, enough):
        snap["failedLogons"] = [failure(f"192.168.50.{n + 70}", time=ago(150 * n + 1)) for n in range(count)]
        many = [e for e in kinds(analyse(snap), "failed-logon") if e["meta"]["origin"] == "aggregate"]
        assert [e["severity"] for e in many] == ["critical"] * (count == enough)


def test_the_collector_says_which_session_had_no_account_whatever_it_is_called(snap, analyse):
    snap["netLogons"] = [logon(PEER, user="ANONYMOUS-ANMELDUNG", nameless=True)]
    [event] = kinds(analyse(snap), "remote-logon")
    assert event["severity"] == "warning" and event["meta"]["nameless"] is True
    asked = redact.finding(event, redact.Redactor({}))
    assert asked["without_an_account"] is True and "account" not in asked       # an AI must not take it for a theft
    snap["netLogons"] = [logon(PEER, user="ANONYMOUS LOGON", nameless=False)]       # an account that has this name
    [event] = kinds(analyse(snap), "remote-logon")
    assert event["severity"] == "critical" and event["title"] == "Remote sign-in SUCCEEDED as ANONYMOUS LOGON"


def test_sessions_without_an_account_are_told_once_a_day_and_cannot_flood_the_history(snap, monkeypatch):
    start = datetime.now().timestamp()
    clock = {"at": start}
    monkeypatch.setattr(threat.time, "time", lambda: clock["at"])
    detector, told = Detector(notify=False), 0
    for hour in range(0, 49, 2):
        clock["at"] = start + hour * 3600
        snap["netLogons"] = [without_account(PEER, id=hour + 1, time=datetime.fromtimestamp(
            clock["at"]).astimezone().isoformat())]
        told += sum(bool(e.get("new")) for e in kinds(detector.analyse(snap), "remote-logon"))
    assert told == 3                                    # at the start, after one day and after two
    core.ALERTS_LOG.unlink(missing_ok=True)
    snap["netLogons"] = [without_account(f"2001:db8:9::{n:x}") for n in range(1, 101)]
    assert len(kinds(Detector(notify=False).analyse(snap), "remote-logon")) == 100
    kept = core.read_events(500, {"warning"})
    assert len([e for e in kept if e["kind"] == "remote-logon"]) == Detector.FLOOD_LIMIT
    assert [e["meta"]["count"] for e in kept if e["kind"] == "summary"] == [100 - Detector.FLOOD_LIMIT]


def test_an_unlock_from_another_address_is_reported(snap, analyse):
    snap["netLogons"] = [logon("192.168.50.77", ltype="7")]
    event = kinds(analyse(snap), "remote-logon")[0]
    assert event["severity"] == "critical"
    assert "Remote Desktop (recorded as an unlock) logon from 192.168.50.77" in event["detail"]


# ============================================== F. trust that hid too much
def test_trust_does_not_silence_a_burst_of_failures(snap, analyse):
    core.save_allowlist({"ips": [PEER], "users": []})
    snap["failedLogons"] = [failure(PEER, time=ago(n)) for n in range(1, 9)]
    event = kinds(analyse(snap), "failed-logon")[0]
    assert event["severity"] == "warning"                   # told, but not as an intruder
    assert event["title"] == f"8 failed sign-in attempts from trusted address {PEER}"
    assert "8 times in the last hour" in event["detail"]
    # five spread over a day are the typos trust is for
    snap["failedLogons"] = [failure(PEER, time=ago(200 * n)) for n in range(1, 7)]
    assert not kinds(analyse(snap), "failed-logon")


TRUSTED = ["192.168.50.71", "192.168.50.72", "192.168.50.73"]


def test_trusted_addresses_that_fail_together_are_told_as_what_they_are(snap):
    core.save_allowlist({"ips": TRUSTED, "users": []})
    detector = Detector(notify=False)

    def many():
        events = kinds(detector.analyse(snap), "failed-logon")
        assert [e["meta"]["origin"] for e in events if e["severity"] != "info"] == ["aggregate"]
        return next(e for e in events if e["severity"] != "info")
    snap["failedLogons"] = [failure(src, id=n) for n, src in enumerate(TRUSTED, 1)]
    event = many()                                          # told, but not as an intruder
    assert event["severity"] == "warning" and event.get("new")
    assert event["title"] == "Failed sign-ins from 3 trusted addresses in the last hour"
    assert "changed a password" in event["detail"] and "guessing" not in event["title"] + event["detail"]
    assert not many().get("new")
    snap["failedLogons"].append(failure("203.0.113.66", id=9))      # one stranger among them: at once, and as ever
    event = many()
    assert event["severity"] == "critical" and event.get("new")
    assert event["title"] == "Sign-in guessing from many sources: 4 failures from 4 sources in the last hour"


def test_devices_that_go_on_with_an_old_password_are_told_once_a_day(snap, monkeypatch):
    core.save_allowlist({"ips": TRUSTED, "users": []})
    start, told, detector = datetime.now().timestamp(), [], Detector(notify=False)
    for hours in range(26):
        now = start + hours * 3600
        monkeypatch.setattr(threat.time, "time", lambda now=now: now)
        at = [datetime.fromtimestamp(now - back).astimezone().isoformat() for back in (0, 1200, 2400)]
        snap["failedLogons"] = [failure(src, id=3 * hours + n, time=when) for n, (src, when) in enumerate(
            zip(TRUSTED, at, strict=True))]
        told += [hours for e in kinds(detector.analyse(snap), "failed-logon")
                 if e.get("new") and e["meta"]["origin"] == "aggregate"]
    assert told == [0, 24]


def test_two_trusted_addresses_and_one_stranger_are_guessing_from_many_sources(snap, analyse):
    core.save_allowlist({"ips": TRUSTED[:2], "users": []})
    snap["failedLogons"] = [failure(src) for src in TRUSTED]
    assert {e["severity"] for e in kinds(analyse(snap), "failed-logon")
            if e["meta"]["origin"] == "aggregate"} == {"critical"}


def test_trusted_addresses_that_fail_do_not_hide_strangers_who_guess_slowly(snap, analyse):
    core.save_allowlist({"ips": TRUSTED, "users": []})
    snap["failedLogons"] = [failure(src) for src in TRUSTED] + [
        failure(f"203.0.113.{n}", time=ago(120 * n)) for n in range(1, 5)]
    event = next(e for e in kinds(analyse(snap), "failed-logon") if e["meta"]["origin"] == "aggregate")
    assert event["severity"] == "critical" and event["meta"]["within"] == "day" and event["meta"]["sources"] == 4


def test_a_workstation_name_that_looks_like_a_trusted_address_is_not_trusted(snap, analyse):
    # The caller picks the workstation name. Calling yourself by a trusted
    # address used to switch the rule off.
    core.save_allowlist({"ips": ["10.9.9.9"], "users": []})
    snap["failedLogons"] = [failure(workstation="10.9.9.9")] * 6
    event = kinds(analyse(snap), "failed-logon")[0]
    assert event["severity"] == "critical" and event["meta"]["count"] == 6


def test_a_trusted_account_is_trusted_from_where_it_has_been(snap):
    core.save_allowlist({"ips": [], "users": ["Alice"]})
    det = Detector(notify=False)
    snap["netLogons"] = [logon("192.168.50.9", id=1)]
    threat.remember_sources("Alice", snap)
    assert not kinds(det.analyse(snap), "remote-logon")     # the sign-in the owner was looking at
    snap["netLogons"].append(logon("203.0.113.66", id=2))   # the same password, from somewhere else
    events = kinds(det.analyse(snap), "remote-logon")
    assert len(events) == 1 and events[0].get("new")
    assert events[0]["title"] == "Trusted account alice signed in from a new address"
    assert events[0]["source"] == "203.0.113.66" and events[0]["meta"]["trustedAccount"] is True
    assert "Say under Trusted whether it is yours" in events[0]["detail"]
    again = kinds(det.analyse(snap), "remote-logon")
    assert len(again) == 1 and "new" not in again[0]         # stays on the page, alerts once
    # a restart makes it no address of the owner's
    assert [e["title"] for e in kinds(Detector(notify=False).analyse(snap), "remote-logon")] == [events[0]["title"]]
    # and the trusted list itself is exactly what was saved
    assert core.load_allowlist()["users"] == ["Alice"] and core.load_allowlist()["ips"] == []
    assert set(core.load_allowlist()) == {"ips", "users", "vpns", "own", "note"}


def test_a_new_address_is_told_each_day_that_it_is_used_until_the_owner_says_it_is_theirs(snap, monkeypatch):
    """An hour in which nobody looked made a thief's address a quiet one, for ever."""
    now = [time.time()]
    monkeypatch.setattr(threat.time, "time", lambda: now[0])
    core.save_allowlist({"ips": [], "users": ["alice"]})
    snap["netLogons"] = [logon("192.168.50.9", id=1)]
    threat.remember_sources("alice", snap)
    det, told = Detector(notify=False), []

    def look(number):
        at = datetime.fromtimestamp(now[0] - 60, timezone.utc).isoformat()
        snap["netLogons"] = [logon("192.168.50.9", id=number, time=at), logon("203.0.113.66", id=number + 1, time=at)]
        found = kinds(det.analyse(snap), "remote-logon")
        assert [e["source"] for e in found] == ["203.0.113.66"]             # on the page all the time
        told.append("new" in found[0])
    for hour in range(0, 50, 2):
        look(10 + 2 * hour)
        now[0] += 7200
    assert told.count(True) == 3 and told[0]                                # and told once a day
    core.save_allowlist({"ips": [], "users": ["alice"], "own": ["alice|203.0.113.66"]})
    snap["netLogons"] = [logon("203.0.113.66", id=500)]
    assert not kinds(det.analyse(snap), "remote-logon")
    core.save_allowlist({"ips": [], "users": ["alice"], "own": []})         # and it can be taken back
    assert kinds(det.analyse(snap), "remote-logon")


def test_what_is_known_since_an_older_version_stays_quiet_until_the_owner_doubts_it(snap):
    core.save_allowlist({"ips": [], "users": ["alice"]})
    path = core.DATA / "trusted_sources.json"
    path.write_text(json.dumps({"accounts": {"alice": ["192.168.50.9"]}}), encoding="utf-8")
    snap["netLogons"] = [logon("192.168.50.9")]
    det = Detector(notify=False)
    assert not kinds(det.analyse(snap), "remote-logon")
    threat.not_yours("Alice", "192.168.50.9")
    assert kinds(det.analyse(snap), "remote-logon")
    for nonsense in ("x", [["alice"]], [7, ["alice", 7], None], {"alice": "192.168.50.9"}):
        path.write_text(json.dumps({"accounts": {"alice": ["192.168.50.9"]}, "unconfirmed": nonsense}),
                        encoding="utf-8")
        assert not threat.KnownSources().unsure("alice", "192.168.50.9")


def test_a_crowd_of_new_addresses_does_not_push_out_what_was_known_before():
    known = threat.KnownSources(["alice|192.168.50.1"])
    for n in (1, 9, 9):                                         # twice the same is one
        known.learn("alice", f"192.168.50.{n}")
    assert known.accounts["alice"] == ["192.168.50.1", "192.168.50.9"]
    for n in range(3 * known.MAX_PER_ACCOUNT):
        known.met("alice", f"203.0.113.{n}")
    held = known.accounts["alice"]
    assert held[:2] == ["192.168.50.1", "192.168.50.9"] and held[-1] == "203.0.113.191"
    assert len(held) == known.MAX_PER_ACCOUNT and known.unsure("alice", held[-1])


def test_a_file_that_cannot_be_read_for_a_moment_makes_no_address_a_quiet_one(snap):
    core.save_allowlist({"ips": [], "users": ["alice"]})
    snap["netLogons"] = [logon("203.0.113.66")]
    det = Detector(notify=False)
    assert kinds(det.analyse(snap), "remote-logon")
    path = core.DATA / "trusted_sources.json"
    kept = path.read_bytes()
    path.write_text("{", encoding="utf-8")
    assert kinds(det.analyse(snap), "remote-logon")
    path.write_bytes(kept)
    assert kinds(det.analyse(snap), "remote-logon") and b"unconfirmed" in kept


def test_trusting_an_account_does_not_cover_remote_desktop(snap, analyse):
    core.save_allowlist({"ips": [], "users": ["alice"]})
    snap["netLogons"] = [logon("192.168.50.9", ltype="10"), logon("192.168.50.9", ltype="3")]
    threat.remember_sources("alice", snap)
    events = kinds(analyse(snap), "remote-logon")
    assert len(events) == 1 and events[0]["severity"] == "critical"
    assert events[0]["title"] == "Remote sign-in SUCCEEDED as alice"
    assert "does not cover Remote Desktop" in events[0]["detail"]
    snap["netLogons"] = [logon("127.0.0.1", ltype="10")]
    assert "does not cover Remote Desktop" in kinds(analyse(snap), "remote-logon")[0]["detail"]


def test_a_trusted_address_silences_its_sign_ins_but_not_remote_desktop(snap, analyse):
    core.save_allowlist({"ips": ["192.168.50.9"], "users": []})
    snap["netLogons"] = [logon("192.168.50.9", ltype="10"), logon("192.168.50.9")]
    [event] = kinds(analyse(snap), "remote-logon")
    assert event["severity"] == "critical" and event["key"].endswith(":10")
    assert "address is trusted, but that does not cover Remote Desktop" in event["detail"]
    snap["netLogons"] = [logon("192.168.50.9")]
    snap["tcp"] = [listen(3389, local=LAN_IP), conn(LAN_IP, 3389, "192.168.50.9")]
    assert not kinds(analyse(snap), "remote-logon") and not kinds(analyse(snap), "inbound")


def test_a_trusted_account_opening_a_share_from_a_new_address_is_reported(snap):
    core.save_allowlist({"ips": [], "users": ["PC\\bob"]})
    det = Detector(notify=False)
    snap["smbSessions"] = [{"clientIp": "192.168.50.9", "clientUser": "PC\\bob"}]
    threat.remember_sources("PC\\bob", snap)
    assert not kinds(det.analyse(snap), "smb-session")
    snap["smbSessions"].append({"clientIp": "192.168.50.99", "clientUser": "pc\\BOB"})
    events = kinds(det.analyse(snap), "smb-session")
    assert len(events) == 1 and events[0]["source"] == "192.168.50.99"
    assert "this one is new" in events[0]["detail"]
    assert len(kinds(Detector(notify=False).analyse(snap), "smb-session")) == 1     # also after a restart
    core.save_allowlist({"ips": [], "users": ["PC\\bob"], "own": ["pc\\bob|192.168.50.99"]})
    assert not kinds(Detector(notify=False).analyse(snap), "smb-session")


def test_addresses_are_forgotten_with_the_trust_and_the_file_is_tolerant(snap, analyse):
    path = core.DATA / "trusted_sources.json"
    core.save_allowlist({"ips": [], "users": ["alice", "bob"]})
    snap["netLogons"] = [logon("192.168.50.9"), logon("192.168.50.9", user="bob")]
    analyse(snap)
    assert set(threat.KnownSources().accounts) == {"alice", "bob"}
    core.save_allowlist({"ips": [], "users": ["alice"]})
    analyse(snap)
    assert set(threat.KnownSources().accounts) == {"alice"}  # bob would start afresh
    for junk in ("{broken", '["a list"]', '{"accounts": []}',
                 '{"accounts": {"alice": "not a list", "bob": [1, "192.168.50.9"]}}'):
        path.write_text(junk, encoding="utf-8")
        assert threat.KnownSources().accounts in ({}, {"bob": ["192.168.50.9"]})
    known = threat.KnownSources()
    for n in range(known.MAX_PER_ACCOUNT + 5):
        known.learn("alice", f"192.168.60.{n}")
    known.learn("alice", "192.168.60.5")                     # already there: no change
    assert len(known.accounts["alice"]) == known.MAX_PER_ACCOUNT


def test_an_unwritable_trusted_addresses_file_is_reported_not_fatal(snap, analyse, monkeypatch):
    core.save_allowlist({"ips": [], "users": ["alice"]})
    snap["netLogons"] = [logon("192.168.50.9")]
    monkeypatch.setattr(core, "_storage_problems", {})

    def refuse(path, text):
        raise PermissionError(13, "Access is denied")

    monkeypatch.setattr(core, "_atomic_write", refuse)
    analyse(snap)                                            # must not raise
    assert "cannot write the trusted-addresses file" in core.storage_error()


# ===================================== G. "blocked" said about an open port
def fw_snap(snap, **keys):
    snap.update({"firewallAllowPorts": [], "firewallAllowPrograms": [], "firewallAllowOther": [],
                 "firewallUnclassified": [], "firewallOwnedProfiles": []})
    snap.update(keys)
    return snap


SSHD = "C:\\Program Files\\OpenSSH\\sshd.exe"
SVCHOST = "C:\\Windows\\System32\\svchost.exe"


def program_rule(program, **extra):
    return dict({"program": program, "profiles": ["Public"], "rule": "Allow access", "protocol": "TCP",
                 "remoteAddresses": ["Any"]}, **extra)


def test_a_rule_that_allows_the_listeners_program_means_open(snap):
    # What the "Allow access" prompt creates: a program, any port. It used to
    # produce no row at all, and the port read "blocked, no peer can reach it".
    fw_snap(snap, firewallAllowPrograms=[program_rule(SSHD.upper())])
    reach = threat.port_reachable
    verdict, why = reach(22, {"Public"}, snap, {"path": SSHD})
    assert verdict == "open" and why == 'Public: "Allow access" allows the program that owns the listener'
    scoped = fw_snap(snap, firewallAllowPrograms=[program_rule(SSHD, remoteAddresses=["192.168.50.9"])])
    assert reach(22, {"Public"}, scoped, {"path": SSHD})[1].endswith("(only from 192.168.50.9)")
    # another program's rule does not open this listener
    assert reach(22, {"Public"}, snap, {"path": "C:\\Tools\\other.exe"})[0] == "blocked"
    # a rule on another profile does not either
    assert reach(22, {"Public"}, fw_snap(snap, firewallAllowPrograms=[
        program_rule(SSHD, profiles=["Private"])]), {"path": SSHD})[0] == "blocked"


def test_never_blocked_when_the_listeners_program_is_unknown(snap):
    fw_snap(snap, firewallAllowPrograms=[program_rule(SSHD)])
    for listener in (None, {}, {"path": None}, {"path": ""}):
        verdict, why = threat.port_reachable(22, {"Public"}, snap, listener)
        assert verdict == "unknown", listener
        assert "could not be identified" in why and "blocks inbound by default, but" in why


def test_a_rule_for_one_service_inside_svchost_is_unconfirmed(snap):
    fw_snap(snap, firewallAllowPrograms=[program_rule(SVCHOST, service="TermService")])
    verdict, why = threat.port_reachable(3389, {"Public"}, snap, {"path": SVCHOST.lower()})
    assert verdict == "unknown" and "does not say which service owns the listener" in why
    # the same rule with no service named is the whole program
    fw_snap(snap, firewallAllowPrograms=[program_rule(SVCHOST, service="Any")])
    assert threat.port_reachable(3389, {"Public"}, snap, {"path": SVCHOST})[0] == "open"
    # the collector does not read the service at all: svchost is then never "open" by program
    fw_snap(snap, firewallAllowPrograms=[program_rule(SVCHOST)])
    assert threat.port_reachable(3389, {"Public"}, snap, {"path": SVCHOST})[0] == "unknown"


def test_rules_confined_to_one_app_open_nothing_for_an_ordinary_program(snap):
    # Store apps get rules that read "any program, any port". They are not wide open.
    fw_snap(snap, firewallOwnedProfiles=["Public"])
    reach = threat.port_reachable
    assert reach(22, {"Public"}, snap, {"path": SSHD})[0] == "blocked"
    for listener in (None, {"path": "C:\\Program Files\\WindowsApps\\Some.App_1.0\\app.exe"}):
        verdict, why = reach(22, {"Public"}, snap, listener)
        assert verdict == "unknown" and "open every port for single apps" in why
    fw_snap(snap, firewallOwnedProfiles=["Private"])
    assert reach(22, {"Public"}, snap)[0] == "blocked"


def test_wide_port_ranges_and_catch_all_rules_open_the_port(snap):
    fw_snap(snap, firewallAllowPorts=[{"lo": 1024, "hi": 65535, "profiles": ["Public"], "rule": "wide"}])
    assert threat.port_reachable(3389, {"Public"}, snap) == ("open", 'Public: allowed by "wide"')
    assert threat.port_reachable(445, {"Public"}, snap)[0] == "blocked"   # outside the range
    fw_snap(snap, firewallAllowPorts=[{"lo": 0, "hi": 65535, "profiles": ["Any"], "rule": None}])
    assert threat.port_reachable(445, {"Public"}, snap) == ("open", 'Public: allowed by "unnamed rule"')
    fw_snap(snap, firewallAllowPorts=[{"lo": "x", "hi": 9, "profiles": ["Public"]},
                                      {"lo": 5, "hi": None, "profiles": ["Public"]}])
    assert threat.port_reachable(7, {"Public"}, snap)[0] == "blocked"     # junk rows match nothing


def test_a_port_rule_for_one_program_follows_the_program(snap):
    rule = {"port": 22, "lo": 22, "hi": 22, "profiles": ["Public"], "rule": "OpenSSH", "program": SSHD}
    fw_snap(snap, firewallAllowPorts=[rule])
    reach = threat.port_reachable
    assert reach(22, {"Public"}, snap, {"path": SSHD}) == ("open", 'Public: allowed by "OpenSSH"')
    assert reach(22, {"Public"}, snap, {"path": "C:\\Tools\\nc.exe"})[0] == "blocked"
    verdict, why = reach(22, {"Public"}, snap)
    assert verdict == "unknown" and 'opens this port for one program' in why
    # confined to one Store app or user
    fw_snap(snap, firewallAllowPorts=[dict(rule, program="", owned=True)])
    assert reach(22, {"Public"}, snap, {"path": SSHD})[0] == "blocked"
    assert reach(22, {"Public"}, snap)[0] == "unknown"
    store_app = {"path": "C:\\Program Files\\WindowsApps\\Some.App_1.0\\app.exe"}
    verdict, why = reach(22, {"Public"}, snap, store_app)
    assert verdict == "unknown" and "opens this port for one app" in why


def test_keyword_ports_and_unread_rules_are_never_called_blocked(snap):
    reach = threat.port_reachable
    fw_snap(snap, firewallAllowOther=[{"keyword": "RPC", "program": SVCHOST, "profiles": ["Public"],
                                       "rule": "Remote admin (RPC)"}])
    verdict, why = reach(135, {"Public"}, snap, {"path": SVCHOST})
    assert verdict == "unknown" and 'opens ports chosen at run time (RPC)' in why
    assert reach(135, {"Public"}, snap)[0] == "unknown"                   # owner unknown: same
    assert reach(22, {"Public"}, snap, {"path": SSHD})[0] == "blocked"    # a different program's rule
    fw_snap(snap, firewallAllowOther=[{"keyword": None, "profiles": ["Domain"], "rule": "elsewhere"}])
    assert reach(22, {"Public"}, snap, {"path": SSHD})[0] == "blocked"    # another profile

    fw_snap(snap, firewallUnclassified=[{"rule": "odd rule", "profiles": ["Any"]}])
    verdict, why = reach(22, {"Public"}, snap, {"path": SSHD})
    assert verdict == "unknown" and 'the rule "odd rule" could not be read' in why
    fw_snap(snap, firewallUnclassified=[{"rule": "odd rule", "profiles": ["Private"]}])
    assert reach(22, {"Public"}, snap, {"path": SSHD})[0] == "blocked"


def test_many_reasons_for_doubt_are_shortened(snap):
    fw_snap(snap, firewallUnclassified=[{"rule": f"rule {n}", "profiles": ["Public"]} for n in range(6)]
            + [{"rule": "rule 0", "profiles": ["Public"]}])
    verdict, why = threat.port_reachable(22, {"Public"}, snap, {"path": SSHD})
    assert verdict == "unknown" and why.count("could not be read") == 3 and why.endswith("; …")


REAL, SAID = "C:\\Users\\sam\\Downloads\\x.exe", "C:\\Program Files\\Demo\\x.exe"


@pytest.mark.parametrize("path, image, verdict", [
    (REAL, REAL, "open"), (SAID, REAL, "open"), (None, REAL, "open"), (REAL, SAID, "open"), (REAL, "", "open"),
    (SAID, SAID, "blocked"), (SAID, "", "blocked"), (None, "", "unknown")])
def test_the_rules_are_asked_about_the_file_that_windows_names(snap, path, image, verdict):
    # The other path is what the program has in its own memory, and it can write there what it likes.
    fw_snap(snap, firewallAllowPrograms=[program_rule(REAL)])
    row = {"proc": "x", "path": path, "image": image}
    said, why = threat.port_reachable(5900, {"Public"}, snap, row)
    assert said == verdict and ("allows the program that owns the listener" in why) is (verdict == "open")


def test_exposure_uses_the_program_that_owns_the_listener(snap, analyse):
    fw_snap(snap, firewallAllowPrograms=[program_rule(SSHD)])
    snap["tcp"] = [listen(22, proc="sshd", path=SSHD)]
    event = kinds(analyse(snap), "exposure")[0]
    assert event["severity"] == "warning" and event["title"] == "SSH is reachable over ZeroTier"
    snap["tcp"] = [listen(22, proc="sshd")]                 # program not readable
    event = kinds(analyse(snap), "exposure")[0]
    assert event["severity"] == "info" and "unconfirmed" in event["detail"]
    assert "firewall blocks it" not in event["title"]


# ======================================== H. doors other than ZeroTier
TAILSCALE = {"name": "Tailscale", "description": "Tailscale Tunnel", "status": "Up", "ifIndex": 31,
             "ips": ["100.101.102.103", "fe80::99"], "defaultRoute": False}
ETHERNET = {"name": "Ethernet", "description": "Generic Gigabit Ethernet Adapter", "status": "Up",
            "ifIndex": 12, "ips": [LAN_IP, "2001:db8:1:2::20"], "defaultRoute": True}
ZT_ADAPTER = {"name": f"ZeroTier One [{NWID}]", "description": "ZeroTier Virtual Port",
              "status": "Up", "ifIndex": 77, "ips": [ZT_IP], "defaultRoute": False}


def test_remote_desktop_reached_over_the_local_network_is_reported(snap, analyse):
    # Rule 1 only looked at ZeroTier addresses: this raised nothing at all.
    snap["tcp"] = [listen(3389, local="0.0.0.0"), conn(LAN_IP, 3389, "192.168.50.77", proc="svchost")]
    event = kinds(analyse(snap), "inbound")[0]
    assert event["severity"] == "warning" and event["title"] == "LAN host connected to RDP"
    assert event["detail"] == (f"192.168.50.77 is connected to your RDP on address {LAN_IP} "
                               "(process: svchost)")
    assert event["source"] == "192.168.50.77" and event["meta"]["via"] == "lan"


@pytest.mark.parametrize("port, proc, service", [
    (2222, "sshd", "SSH"), (2222, "SSHD.exe", "SSH"), (2222, "sshd-session", "SSH"), (2323, "tlntsvr", "Telnet"),
    (15900, "winvnc", "VNC"), (15900, "tvnserver", "VNC"), (15900, "vncserver", "VNC"), (3307, "mysqld", "MySQL"),
    (50022, "sshd", "SSH"), (3390, "svchost", "RDP"), (8888, "sshd", "SSH")])
def test_a_service_that_was_moved_to_another_port_is_the_same_service(snap, analyse, port, proc, service):
    """A remote-control service counts at any port, by its program."""
    snap["remoteDesktopPorts"] = [3390]
    snap["netAdapters"] = [ETHERNET, ZT_ADAPTER, TAILSCALE]
    snap["localIps"].append("100.101.102.103")
    snap["tcp"] = [listen(port, local="0.0.0.0", proc=proc), conn(LAN_IP, port, "203.0.113.9", proc=proc),
                   conn(LAN_IP, port, "192.168.50.77", proc=proc), conn(ZT_IP, port, PEER, onZt=True, proc=proc),
                   conn("100.101.102.103", port, "100.90.1.2", proc=proc)]
    events = [*kinds(analyse(snap), "inbound"), *kinds(analyse(snap), "zt-inbound")]
    assert {e["source"]: e["severity"] for e in events} == {
        "203.0.113.9": "critical", "192.168.50.77": "warning", PEER: "critical", "100.90.1.2": "critical"}
    assert {e["title"].split(" connected to ")[1] for e in events} == {f"{service} on port {port}"}
    assert {e["meta"]["service"] for e in events} == {service}


@pytest.mark.parametrize("ports, port, proc, severity", [
    (None, 3390, "svchost", "critical"),        # the setting could not be read: it may be Remote Desktop
    ([], 3390, "svchost", "critical"),
    ([3389], 3390, "svchost", None),            # it could, and this is another service
    (None, 53, "svchost", None), (None, 5040, "svchost", None), (None, 7680, "svchost", None),
    (None, 49670, "svchost", None),             # services that Windows itself moves about
    (None, 8080, "node", None), ([3389], 8080, "notsshd", None), ([3390], 3389, "svchost", "critical")])
def test_a_windows_service_counts_as_remote_desktop_only_while_nobody_can_tell(snap, analyse, ports, port, proc,
                                                                               severity):
    snap["remoteDesktopPorts"] = ports
    snap["tcp"] = [listen(port, local="0.0.0.0", proc=proc), conn(LAN_IP, port, "203.0.113.9", proc=proc)]
    found = [e for e in kinds(analyse(snap), "inbound") if e["key"].startswith("conn:")]
    assert [e["severity"] for e in found] == ([severity] if severity else [])
    if severity and not ports:
        assert "connected to your Windows service (perhaps RDP) on port 3390 on address" in found[0]["detail"]


DOWNLOADED, INSTALLED = "C:\\Users\\sam\\Downloads\\update.exe", "C:\\Program Files\\Demo\\update.exe"
OF_WINDOWS, ELSEWHERE = "C:\\Windows\\System32\\update.exe", "C:\\x\\update.exe"


@pytest.mark.parametrize("port, path, told", [
    (4444, DOWNLOADED, "warning"), (443, DOWNLOADED, "warning"), (4444, INSTALLED, "warning"), (4444, None, "warning"),
    (11434, INSTALLED, "warning"), (4444, "C:\\Windows\\Temp\\update.exe", "warning"),
    (443, INSTALLED, None), (80, INSTALLED, None), (443, OF_WINDOWS, None),         # there to be reached
    (443, ELSEWHERE, "warning"), (80, ELSEWHERE, "warning"), (443, "D:\\web\\update.exe", "warning"),
    (443, None, "warning"), (80, "C:\\Program Files Demo\\update.exe", "warning"),
    *((port, INSTALLED, "warning") for port in (7680, 5357, 2869, 5040))])
def test_a_program_that_the_internet_reaches_is_told_whatever_its_port(snap, analyse, port, path, told):
    """What the internet reaches is told of, whatever the port."""
    snap["tcp"] = [listen(port, local="0.0.0.0", proc="update", path=path),
                   *(conn(LAN_IP, port, f"203.0.113.{n}", proc="update") for n in (9, 10, 11)),
                   conn(LAN_IP, port, "192.168.50.77", proc="update"),              # a neighbour
                   conn(LAN_IP, 52000, "203.0.113.9", rport=port, proc="update")]   # opened by this PC
    events = kinds(analyse(snap), "inbound")
    assert [e["severity"] for e in events] == ([told] if told else [])
    if told:
        (event,) = events
        assert event["title"] == "update on this PC can be reached from the internet" and event["source"] is None
        assert "and 2 other addresses on the internet" in event["detail"] and event["meta"]["visitors"] == 3
        folder = path == DOWNLOADED or "Temp" in str(path)
        assert ("any program can put files" in event["detail"]) is folder is event["meta"]["loose"]


@pytest.mark.parametrize("proc, told", [("powershell", True), ("PowerShell", True), ("mshta", True), ("w3wp", False)])
def test_a_shell_at_a_web_servers_port_is_told(snap, analyse, proc, told):
    snap["tcp"] = [listen(443, local="0.0.0.0", proc=proc, path=f"C:\\Windows\\System32\\{proc}.exe"),
                   conn(LAN_IP, 443, "203.0.113.9", proc=proc)]
    assert bool(kinds(analyse(snap), "inbound")) is told


@pytest.mark.parametrize("path, told", [
    ("System", False),                              # what the collector has for Windows' own web server
    ("C:\\x\\System.exe", True), ("C:\\Users\\sam\\Downloads\\System.exe", True), (None, True)])
def test_only_windows_itself_is_the_web_server_called_system(snap, analyse, path, told):
    snap["tcp"] = [listen(80, local="::", proc="System", path=path), conn(LAN_IP, 80, "203.0.113.9", proc="System")]
    assert bool(kinds(analyse(snap), "inbound")) is told
    # and as the connection events tell it, when nothing waits there any more
    snap["tcp"], folder = [], threat.etw.describe(path)[1] if told else threat.etw.Programs()(4)[1]
    snap["heard"] = [conn(LAN_IP, 80, "203.0.113.9", proc="System", folder=folder, heard=True, protocol="tcp",
                          at=datetime.now().timestamp())]
    assert bool(kinds(analyse(snap), "inbound")) is told


@pytest.mark.parametrize("folder", [["x"], {"x": 1}, 7])
def test_a_damaged_row_about_a_folder_does_not_keep_a_program_from_being_told(snap, analyse, folder):
    snap["tcp"] = [listen(4444, local="0.0.0.0", proc="update", path=ELSEWHERE),
                   {**conn(LAN_IP, 4444, "203.0.113.9", proc="update"), "folder": folder}]
    assert [e["severity"] for e in kinds(analyse(snap), "inbound")] == ["warning"]


@pytest.mark.parametrize("order", [1, -1])
def test_a_web_server_is_judged_by_its_own_folder_and_not_by_another_at_that_port(snap, analyse, order):
    waiting = [listen(443, local="0.0.0.0", proc="server", path="C:\\Program Files\\Demo\\server.exe"),
               listen(443, local=LAN_IP, proc="update", path=ELSEWHERE)][::order]
    for proc, told in (("server", False), ("update", True), ("helper", True)):      # nobody knows whose helper it is
        snap["tcp"] = [*waiting, conn(LAN_IP, 443, "203.0.113.9", proc=proc)]
        assert [e["meta"]["proc"] for e in kinds(analyse(snap), "inbound")] == ([proc] if told else [])


def test_a_program_whose_name_was_not_read_is_told_too(snap, analyse):
    snap["tcp"] = [listen(4444, local="0.0.0.0", proc=None), conn(LAN_IP, 4444, "203.0.113.9", proc=None)]
    (event,) = kinds(analyse(snap), "inbound")
    assert event["severity"] == "warning" and event["title"] == "A program on this PC can be reached from the internet"
    assert "and a program took it" in event["detail"]


def test_a_program_with_another_high_port_each_time_is_told_once(snap):
    detector = Detector(notify=False)
    new = []
    for port in range(50000, 50005):
        snap["tcp"] = [listen(port, local="0.0.0.0", proc="files"), conn(LAN_IP, port, "203.0.113.9", proc="files")]
        new += [e["key"] for e in detector.analyse(snap) if e.get("new") and e["kind"] == "inbound"]
    assert new == ["reached:files|high"]


@pytest.fixture
def day(monkeypatch):
    """Moves the clock to so many days after now."""
    start, clock = datetime.now().timestamp(), {"at": 0.0}
    for module in (threat, threat.novelty):
        monkeypatch.setattr(module.time, "time", lambda: start + clock["at"] * 86400)
    return lambda at: clock.update(at=at)


def test_programs_without_a_name_are_told_at_each_temporary_port(snap, day):
    detector, told = Detector(notify=False), []
    for at, port in ((0, 50001), (0.1, 50001), (1.1, 60001), (1.2, 50001)):
        day(at)
        snap["tcp"] = [listen(port, local="0.0.0.0", proc=None), conn(LAN_IP, port, "203.0.113.9", proc=None)]
        told += [(at, e["key"], e["severity"]) for e in kinds(detector.analyse(snap), "inbound")
                 if e.get("new") and e["severity"] != "info"]
    assert told[0] == (0, "reached:?|50001", "warning") and (1.1, "reached:?|60001", "warning") in told
    assert len({key for _, key, _ in told}) == 2


def test_a_program_that_the_internet_reaches_all_the_time_is_told_again_after_90_days(snap, day, monkeypatch):
    monkeypatch.setattr(Detector, "REARM_AFTER", 1000 * 86400.0)        # it never leaves the page
    snap["tcp"] = [listen(4444, local="0.0.0.0", proc="update", path=INSTALLED),
                   conn(LAN_IP, 4444, "203.0.113.9", proc="update")]
    detector, seen = Detector(notify=False), {}
    for at in (0, 0.5, *range(2, 90, 4), 89.9, 90.1, 90.5, 92, 180, 180.3):
        day(at)
        (event,) = kinds(detector.analyse(snap), "inbound")
        seen[at] = (event["severity"], bool(event.get("new")))
    assert [at for at, (_, new) in seen.items() if new] == [0, 90.1, 180.3]
    assert [at for at, (severity, _) in seen.items() if severity == "warning"] == [0, 0.5, 90.1, 90.5, 180.3]


def test_a_program_of_the_same_name_in_downloads_is_news_again(snap):
    detector = Detector(notify=False)
    keys = []
    for path in (INSTALLED, DOWNLOADED):
        snap["tcp"] = [listen(4444, local="0.0.0.0", proc="update", path=path),
                       conn(LAN_IP, 4444, "203.0.113.9", proc="update")]
        keys += [e["key"] for e in detector.analyse(snap) if e.get("new") and e["kind"] == "inbound"]
    assert keys == ["reached:update|4444", "reached:update|4444|loose"]


def test_a_connection_that_was_handed_to_another_program_is_still_to_that_service(snap, analyse):
    snap["tcp"] = [listen(2222, local="0.0.0.0", proc="sshd"), listen(2223, local="127.0.0.1", proc="sshd"),
                   listen(2223, local="0.0.0.0", proc="node"),
                   conn(LAN_IP, 2222, "192.168.50.77", proc="helper"), conn(LAN_IP, 2223, "192.168.50.78", proc="node")]
    assert [(e["source"], e["title"]) for e in kinds(analyse(snap), "inbound")] == [
        ("192.168.50.77", "LAN host connected to SSH on port 2222")]


def test_a_moved_service_is_treated_as_one_everywhere_else_too(snap, analyse):
    fw_snap(snap, firewallAllowPorts=[{"port": 2222, "profiles": ["Public"], "rule": "Helper"}])
    snap["tcp"] = [listen(2222, local="0.0.0.0", proc="sshd")]
    (event,) = kinds(analyse(snap), "exposure")
    assert event["severity"] == "warning" and event["title"] == "SSH on port 2222 is reachable over ZeroTier"
    assert event["detail"].startswith("SSH (port 2222) is listening on")
    snap["portProxies"] = [{"listen": "0.0.0.0", "lport": 8080, "connect": LAN_IP, "cport": 3390}]
    snap["remoteDesktopPorts"] = [3390]
    detail = kinds(analyse(snap), "port-proxy")[0]["detail"]
    assert "this PC's RDP" in detail
    assert "removes every one, also those you made yourself: netsh interface portproxy reset" in detail


def test_a_sensitive_port_reached_from_the_internet_is_critical(snap, analyse):
    snap["tcp"] = [listen(22, local="0.0.0.0"), conn(LAN_IP, 22, "203.0.113.9")]
    event = kinds(analyse(snap), "inbound")[0]
    assert event["severity"] == "critical" and event["title"] == "Internet host connected to SSH"


def test_ipv6_neighbours_are_neighbours_even_with_public_addresses(snap, analyse):
    snap["netAdapters"] = [ETHERNET, ZT_ADAPTER]
    snap["localIps"].append("2001:db8:1:2::20")
    snap["tcp"] = [listen(445, local="::"),
                   conn("2001:db8:1:2::20", 445, "2001:db8:1:2::77"),      # same /64
                   conn("2001:db8:1:2::20", 445, "2001:db8:9:9::1"),       # somewhere else
                   conn("2001:db8:1:2::20", 445, "fe80::5")]
    found = {e["source"]: e["severity"] for e in kinds(analyse(snap), "inbound")}
    assert found == {"2001:db8:1:2::77": "warning", "2001:db8:9:9::1": "critical", "fe80::5": "warning"}
    assert threat._beyond_lan("not an address", set()) is False
    assert threat._beyond_lan("2001:db8::1", {"junk", LAN_IP}) is True


def test_ordinary_ports_from_the_local_network_stay_out_of_the_findings(snap, analyse):
    snap["tcp"] = [listen(p, local="0.0.0.0") for p in (8080, 8888, 7680, 5357, 3389)] + [
        conn(LAN_IP, 8080, "192.168.50.77"),                # a web page somebody opened
        conn(LAN_IP, 8888, "192.168.50.77"),                # named, but still a dev server
        conn(LAN_IP, 7680, "192.168.50.78"),                # Delivery Optimization
        conn(LAN_IP, 5357, "192.168.50.79"),                # device discovery
        conn(LAN_IP, 52000, "192.168.50.80", rport=3389),   # outbound: this PC opened it
    ]
    assert not kinds(analyse(snap), "inbound") and not kinds(analyse(snap), "zt-inbound")


def test_windows_own_chatter_is_not_a_peer_reaching_in_over_zerotier(snap, analyse):
    windows = {"proc": "svchost", "pid": 7, "path": "C:\\Windows\\System32\\svchost.exe"}
    itself = {"proc": "System", "pid": 4, "path": "System"}
    for port, row in ((7680, windows), (5040, windows), (5357, itself), (2869, itself)):
        snap["tcp"] = [listen(port, **row), conn(ZT_IP, port, PEER, onZt=True, proc=row["proc"], pid=row["pid"])]
        assert not analyse(snap)
        for other in ({"proc": "svc"}, {"path": "C:\\Users\\sam\\Downloads\\svchost.exe"}, {"path": None}):
            changed = {**row, **other}          # another program, or one that has only the name
            snap["tcp"] = [listen(port, **changed),
                           conn(ZT_IP, port, PEER, onZt=True, proc=changed["proc"], pid=changed["pid"])]
            assert [e["severity"] for e in kinds(analyse(snap), "zt-inbound")] == ["warning"], other
        # Windows says it runs from elsewhere, whatever it says of itself
        snap["tcp"] = [{**listen(port, **row), "image": "C:\\Users\\sam\\Downloads\\svchost.exe"},
                       conn(ZT_IP, port, PEER, onZt=True, proc=row["proc"], pid=row["pid"])]
        assert [e["severity"] for e in kinds(analyse(snap), "zt-inbound")] == ["warning"]
        snap["tcp"][1]["pid"] = 99              # and one that nobody knows the file of
        assert kinds(analyse(snap), "zt-inbound")


def test_without_administrator_rights_the_files_of_services_are_not_known_and_that_is_no_alert(snap, analyse):
    snap["elevated"] = False
    snap["tcp"] = [listen(7680, proc="svchost", pid=7, path=None),
                   conn(ZT_IP, 7680, PEER, onZt=True, proc="svchost", pid=7)]
    assert not kinds(analyse(snap), "zt-inbound")
    snap["tcp"] = [listen(7680, proc="update", pid=7, path=None),
                   conn(ZT_IP, 7680, PEER, onZt=True, proc="update", pid=7)]
    assert kinds(analyse(snap), "zt-inbound")


def test_the_ports_of_windows_are_for_neighbours_only(snap, analyse):
    row = {"proc": "svchost", "pid": 7}
    there = listen(7680, "0.0.0.0", path="C:\\Windows\\System32\\svchost.exe", **row)
    snap["tcp"] = [there, conn(LAN_IP, 7680, "192.168.50.77", **row)]
    assert not analyse(snap)
    snap["tcp"] = [there, conn(LAN_IP, 7680, "203.0.113.9", **row)]
    [event] = analyse(snap)
    assert event["severity"] == "warning" and "can be reached from the internet" in event["title"]
    # a VPN can use addresses that are elsewhere on the internet: there they are neighbours
    snap["localIps"].append("198.51.100.20")
    snap["localNets"] = ["198.51.100.20/24"]
    snap["netAdapters"] = [{"name": "wg-home", "description": "WireGuard Tunnel", "status": "Up", "ifIndex": 31,
                            "ips": ["198.51.100.20"], "defaultRoute": False}]
    snap["tcp"] = [there, conn("198.51.100.20", 7680, "198.51.100.77", **row)]
    assert not kinds(analyse(snap), "inbound")
    snap["tcp"] = [there, conn("198.51.100.20", 7680, "203.0.113.9", **row)]
    assert [e["severity"] for e in kinds(analyse(snap), "inbound")] == ["warning"]


@pytest.mark.parametrize("port", [7680, 5357, 2869, 5040])
def test_remote_desktop_at_a_port_of_windows_is_still_remote_desktop(snap, analyse, port):
    snap["remoteDesktopPorts"] = [port]
    row = {"proc": "svchost", "pid": 7}
    snap["tcp"] = [listen(port, "0.0.0.0", path="C:\\Windows\\System32\\svchost.exe", **row),
                   conn(ZT_IP, port, PEER, onZt=True, **row)]
    assert [e["severity"] for e in kinds(analyse(snap), "zt-inbound")] == ["critical"]


def test_named_dev_ports_are_not_graded_like_remote_desktop(snap, analyse):
    snap["tcp"] = [listen(8888), listen(2375), conn(ZT_IP, 8888, PEER, onZt=True),
                   conn(ZT_IP, 2375, "10.10.10.56", onZt=True)]
    found = {e["meta"]["port"]: e for e in kinds(analyse(snap), "zt-inbound")}
    assert found[8888]["severity"] == "warning"
    assert found[8888]["title"] == "ZeroTier peer connected to Jupyter / dev server"
    assert found[2375]["severity"] == "critical"
    assert found[2375]["title"] == "ZeroTier peer connected to Docker API (unencrypted)"


def test_a_connection_arriving_over_another_vpn_is_reported(snap, analyse):
    snap["netAdapters"] = [ETHERNET, ZT_ADAPTER, TAILSCALE]
    snap["localIps"] += ["100.101.102.103"]
    snap["tcp"] = [listen(22, local="0.0.0.0"), listen(8080, local="0.0.0.0"),
                   conn("100.101.102.103", 22, "100.90.1.2", proc="sshd"),
                   conn("100.101.102.103", 8080, "100.90.1.3")]
    found = {e["meta"]["port"]: e for e in kinds(analyse(snap), "inbound")}
    assert found[22]["severity"] == "critical" and found[22]["title"] == "VPN peer connected to SSH"
    assert "on Tailscale address 100.101.102.103 (process: sshd)" in found[22]["detail"]
    assert found[8080]["severity"] == "warning" and found[8080]["meta"]["via"] == "vpn"


def test_marking_a_vpn_as_expected_does_not_silence_what_arrives_over_it(snap, analyse):
    snap["netAdapters"] = [ETHERNET, ZT_ADAPTER, TAILSCALE]
    snap["tcp"] = [listen(3389, local="0.0.0.0"), conn("100.101.102.103", 3389, "100.90.1.2")]
    core.save_allowlist({"ips": [], "users": [], "vpns": ["tailscale"]})
    events = analyse(snap)
    assert not kinds(events, "other-vpn")                   # the "there is a VPN" note is quiet
    assert has(events, "critical", "VPN peer connected to RDP")


def test_virtual_machine_switches_are_not_the_network(snap, analyse):
    # WSL or a container talking to a database on the host is the owner's own software.
    snap["netAdapters"] = [ETHERNET, ZT_ADAPTER,
                           {"name": "vEthernet (WSL)", "description": "Hyper-V Virtual Ethernet Adapter",
                            "status": "Up", "ifIndex": 40, "ips": ["172.20.0.1"]}]
    snap["tcp"] = [listen(5432, local="0.0.0.0"), conn("172.20.0.1", 5432, "172.20.5.9")]
    assert not kinds(analyse(snap), "inbound")


def test_a_connection_to_a_port_nothing_listens_on_is_a_bind_shell(snap, analyse):
    # A listener that accepts one connection and closes leaves an established
    # connection on a low local port with no listener: "outbound" by the old test.
    snap["tcp"] = [conn(ZT_IP, 4444, PEER, rport=51515, onZt=True, proc="nc")]
    event = kinds(analyse(snap), "zt-inbound")[0]
    assert event["severity"] == "warning" and event["meta"]["unlistened"] is True
    assert event["title"] == "ZeroTier peer connected to port 4444, which nothing listens on"
    assert "accepted this one and then stopped listening" in event["detail"]
    # Whoever holds it is a shell or a tool for one, or else this PC may have called out from that port.
    for proc, asks in (("nc", False), ("PowerShell", False), ("pwsh", False), ("cmd", False), ("sync-tool", True),
                       ("", True)):
        snap["tcp"] = [conn(ZT_IP, 4444, PEER, rport=51515, onZt=True, proc=proc)]
        event = kinds(analyse(snap), "zt-inbound")[0]
        assert (event["severity"], event["meta"].get("mayBeOurs", False)) == ("warning", asks), proc
    snap["tcp"] = [listen(4444), conn(ZT_IP, 4444, PEER, rport=51515, onZt=True, proc="sync-tool")]
    assert "mayBeOurs" not in kinds(analyse(snap), "zt-inbound")[0]["meta"]
    # over the local network that shape is too common to mean anything
    snap["tcp"] = [conn(LAN_IP, 4444, "192.168.50.77", rport=51515)]
    assert not kinds(analyse(snap), "inbound")


CALLED = "opened this connection itself, from the port it listens on"


@pytest.mark.parametrize("local, remote, rport, may", [
    (ZT_IP, PEER, 443, True), (ZT_IP, PEER, 22, True), (ZT_IP, PEER, 51515, False),
    (LAN_IP, "203.0.113.9", 443, True), (LAN_IP, "203.0.113.9", 51515, False)])
def test_a_program_that_calls_out_from_its_own_port_is_still_told_with_what_else_it_may_be(
        snap, analyse, local, remote, rport, may):
    # Whoever comes in can pick 443 to look like a server, so it stays as serious as any visitor.
    snap["tcp"] = [listen(6881, local="0.0.0.0", proc="share", path=INSTALLED),
                   conn(local, 6881, remote, rport=rport, proc="share", onZt=local == ZT_IP)]
    (event,) = (e for e in analyse(snap) if e["kind"] in ("inbound", "zt-inbound"))
    assert event["severity"] == "warning"
    assert (f"port {rport}" in event["detail"] and CALLED in event["detail"]) is may
    assert (event["meta"].get("either") is True) is may
    row = redact._finding(event, redact.Redactor(snap))
    assert ("other_side_port_is_a_server_port" in row) is may
    # Windows says that a program here took it: then there is no doubt
    snap["heard"] = [conn(local, 6881, remote, rport=rport, proc="share", heard=True, protocol="tcp",
                          onZt=local == ZT_IP, folder="program files", at=datetime.now().timestamp())]
    (event,) = (e for e in analyse(snap) if e["kind"] in ("inbound", "zt-inbound"))
    assert event["severity"] == "warning" and CALLED not in event["detail"] and "either" not in event["meta"]


@pytest.mark.parametrize("local, port, remote, rport", [
    (LAN_IP, 3389, "203.0.113.9", 443), (LAN_IP, 445, "192.168.50.77", 445), (ZT_IP, 5985, PEER, 443),
    (LAN_IP, 6881, "203.0.113.9", 22)])
def test_nothing_softer_is_said_of_a_visitor_at_a_port_for_remote_control_or_files(
        snap, analyse, local, port, remote, rport):
    # Nothing calls out from there, and the visitor chooses the port on the other side.
    proc = "sshd" if port == 6881 else "svchost"
    snap["tcp"] = [listen(port, local="0.0.0.0", proc=proc),
                   conn(local, port, remote, rport=rport, proc=proc, onZt=local == ZT_IP)]
    (event,) = (e for e in analyse(snap) if e["kind"] in ("inbound", "zt-inbound"))
    assert "is connected to your" in event["detail"] and "either" not in event["meta"]
    assert "which is one for servers" not in event["detail"]
    assert "other_side_port_is_a_server_port" not in redact._finding(event, redact.Redactor(snap))


def test_a_remote_control_program_may_call_out_from_a_port_of_its_own(snap, analyse):
    snap["remotePids"] = {4711: "Example Remote"}
    snap["tcp"] = [listen(6881, local="0.0.0.0", proc="help", path=INSTALLED, pid=4711),
                   conn(LAN_IP, 6881, "203.0.113.9", rport=443, proc="help", pid=4711)]
    (event,) = kinds(analyse(snap), "inbound")
    assert event["severity"] == "critical" and CALLED in event["detail"] and event["meta"]["either"] is True


@pytest.mark.parametrize("told_by", ["heard", "visits"])
def test_who_came_in_is_remembered_for_as_long_as_the_connection_is_there(snap, told_by):
    # Windows tells of it once, and what came in lately is held for ten minutes only.
    row = conn(ZT_IP, 6881, PEER, rport=443, proc="share", onZt=True)
    snap["tcp"] = [listen(6881, local="0.0.0.0", proc="share", path=INSTALLED), row]
    detector = Detector(notify=False)

    def said(**more):
        return [(CALLED in e["detail"]) for e in detector.analyse({**snap, **more})
                if e["kind"] == "zt-inbound" and "may have ended" not in e["detail"]]
    now = datetime.now().timestamp()
    assert said(**{told_by: [{**row, "protocol": "tcp", "heard": told_by == "heard", "at": now}]}) in ([False], [])
    assert said() == [False] and said() == [False]
    assert said(tcp=snap["tcp"][:1]) == []
    assert said() == [True]                                         # another connection, of which nothing is known


@pytest.mark.parametrize("port, rport", [(4444, 51515), (4444, 443), (51234, 40000)])
@pytest.mark.parametrize("told_by", ["heard", "visits"])
def test_whom_windows_saw_come_in_stays_a_visitor_without_any_doubt(snap, told_by, port, rport):
    """A one-shot shell in a program of any name. The visitor chose the port on the other side, or the shell a high
    one, and it became a note, or left the page, as soon as Windows' word was ten minutes old."""
    row = conn(ZT_IP, port, PEER, rport=rport, onZt=True, proc="sync-tool")
    word = {**row, "protocol": "tcp", "heard": told_by == "heard", "at": datetime.now().timestamp()}
    detector = Detector(notify=False)

    def said(**more):
        return [e for e in detector.analyse({**snap, **more}) if e["kind"] == "zt-inbound"]
    before = said(tcp=[row])
    assert not [e for e in before if e["severity"] == "warning" and not e["meta"].get("mayBeOurs")]    # nobody knows
    for more in {told_by: [word]}, {}, {}:
        (event,) = said(tcp=[row], **more)
        assert (event["severity"], event["source"], event["meta"]["port"]) == ("warning", PEER, port)
        assert "mayBeOurs" not in event["meta"] and "asked for this" not in event["detail"], more
    assert said(tcp=[]) == []                               # it is over, and so is what was known of it
    assert [(e["severity"], e["title"], e["meta"].get("mayBeOurs")) for e in said(tcp=[row])] == [
        (e["severity"], e["title"], e["meta"].get("mayBeOurs")) for e in before]


def test_a_visitor_heard_between_two_passes_is_told_at_once_although_the_last_pass_was_not_sure(snap):
    """The connection was there in the last pass, as one that this PC may have opened. Then Windows' word comes."""
    row = conn(ZT_IP, 4444, PEER, rport=443, onZt=True, proc="sync-tool")
    detector = Detector(notify=False)
    detector.analyse({**snap, "tcp": [row]})
    word = {**row, "protocol": "tcp", "heard": True, "folder": "program files", "at": datetime.now().timestamp()}
    out = []
    detector._connections(out, detector._context({**snap, "tcp": [row], "heard": [word]}), only_heard=True)
    assert [(e["severity"], e["source"]) for e in out if e["kind"] == "zt-inbound"] == [("warning", PEER)]


def test_the_ai_is_told_that_a_visitor_can_choose_the_port():
    assert all("other_side_port_is_a_server_port" in advisor.KIND_NOTES[kind] for kind in ("inbound", "zt-inbound"))
    assert "can choose that port freely" in advisor.KIND_NOTES["zt-inbound"]


def test_one_visitor_who_surely_came_in_leaves_no_doubt_about_the_program(snap, analyse):
    snap["tcp"] = [listen(6881, local="0.0.0.0", proc="share", path=INSTALLED),
                   conn(LAN_IP, 6881, "203.0.113.9", rport=443, proc="share"),
                   conn(LAN_IP, 6881, "203.0.113.10", rport=51515, proc="share")]
    (event,) = kinds(analyse(snap), "inbound")
    assert event["meta"]["visitors"] == 2 and CALLED not in event["detail"]


def test_what_is_not_a_bind_shell(snap, analyse):
    for row in (conn(ZT_IP, 52044, PEER, rport=22, onZt=True),        # an SSH session this PC opened
                conn(ZT_IP, 0, PEER, rport=51000, onZt=True),
                conn(ZT_IP, None, PEER, rport=51000, onZt=True)):
        snap["tcp"] = [row]
        assert not kinds(analyse(snap), "zt-inbound"), row
    # a PC told to hand out temporary ports from 1025 up
    snap["tcp"] = [conn(ZT_IP, 4444, PEER, rport=51515, onZt=True)]
    snap["dynamicPortStart"] = 1025
    assert not kinds(analyse(snap), "zt-inbound")
    for junk in (True, "49152", 80, 70000, None):
        assert threat.dynamic_port_start({"dynamicPortStart": junk}) == 49152


def test_a_service_that_restarts_is_not_a_bind_shell(snap):
    det = Detector(notify=False)
    row = conn(ZT_IP, 8080, PEER, rport=51515, onZt=True)
    snap["tcp"] = [listen(8080), row]
    assert kinds(det.analyse(snap), "zt-inbound")[0]["meta"]["unlistened"] is False
    snap["tcp"] = [row]                                     # listener gone for a pass
    event = kinds(det.analyse(snap), "zt-inbound")[0]
    assert event["meta"]["unlistened"] is False and event["title"] == "ZeroTier peer connected to port 8080"
    det.LISTEN_MEMORY_SECONDS = -1                          # long gone: no longer vouched for
    det.analyse(snap)
    assert kinds(det.analyse(snap), "zt-inbound")[0]["meta"]["unlistened"] is True


def test_connections_are_classed_by_the_address_they_arrived_on(snap):
    from ztmon import vpn
    snap["netAdapters"] = [ETHERNET, ZT_ADAPTER, TAILSCALE,
                           {"name": "Office VPN", "description": "", "status": "Up", "ips": ["10.99.0.2"]},
                           {"name": "X", "description": "WAN Miniport (IKEv2)", "status": "Up",
                            "ips": ["10.98.0.2"]},
                           {"name": "Y", "description": "Some VPN Adapter", "status": "Up", "ips": "10.97.0.2"},
                           {"name": "Z", "description": "VMware Virtual Ethernet", "status": "Up",
                            "ips": ["192.168.200.1", 7, "junk", "127.0.0.5", "0.0.0.0"]}]
    snap["vpnConnections"] = [{"name": "Office VPN", "status": "Connected"}, {"name": ""}]
    snap["localIps"].append("192.168.60.60")                # an address no adapter accounts for
    classes = vpn.interface_classes(snap)
    assert classes[ZT_IP] == {"class": "zt", "product": "ZeroTier"}
    assert classes["100.101.102.103"] == {"class": "vpn", "product": "Tailscale"}
    assert classes["fe80::99"]["class"] == "vpn"            # link-local addresses are placed too
    assert classes["10.99.0.2"]["product"] == "Windows built-in VPN"
    assert classes["10.98.0.2"]["class"] == "vpn" and classes["10.97.0.2"]["product"] == "Unknown VPN adapter"
    assert classes["192.168.200.1"] == {"class": "virtual", "product": None}
    assert classes[LAN_IP]["class"] == "lan" and classes["192.168.60.60"]["class"] == "lan"
    assert "127.0.0.5" not in classes and "0.0.0.0" not in classes and "127.0.0.1" not in classes
    assert vpn.interface_classes("not a snapshot") == {}

    how, web = threat.classify_connection, threat.Listeners({"tcp": [listen(80, local="0.0.0.0")]})
    assert how(conn("198.51.100.1", 80, PEER), web, classes)["via"] == "other"
    assert how(conn("198.51.100.1", 80, PEER, onZt=True), web, classes)["via"] == "zt"
    assert how(conn(LAN_IP, 80, PEER), web, classes)["direction"] == "inbound"
    assert how(conn(LAN_IP, 80, PEER), threat.Listeners({}), classes) == {
        "via": "lan", "product": None, "direction": "outbound", "unlistened": False, "unsure": False,
        "either": False}


# ===================================================== I. the port table
def test_an_open_docker_api_is_an_exposure(snap, analyse):
    snap["tcp"] = [listen(2375, local="0.0.0.0", proc="dockerd")]
    snap["firewallAllowPorts"] = [{"port": 2375, "profiles": ["Public"], "rule": "Docker"}]
    event = kinds(analyse(snap), "exposure")[0]
    assert event["severity"] == "warning"
    assert event["title"] == "Docker API (unencrypted) is reachable over ZeroTier"


def test_the_port_table_names_remote_control_and_admin_services():
    ports = threat.SENSITIVE_PORTS
    for port in (135, 2179, 47001, 5901, 5910, 5800, 21, 23, 2375, 2376, 4000, 5938, 7070,
                 21115, 21119, 47984, 48010, 9200, 11211, 1521, 11434, 8888, 3389, 445, 22):
        assert ports.get(port), port
    assert ports[5905] == "VNC" and ports[21117] == "RustDesk"
    assert set(ports) > threat.LESSER_PORTS and not threat.LESSER_PORTS & threat.CONTROL_PORTS
    assert {3389, 22, 445, 2375, 135} <= threat.CONTROL_PORTS
    assert not threat.CHATTER_PORTS & set(ports)
    assert all(name.isascii() and len(name) < 40 for name in ports.values())


# ============================================= J. burying the alert history
def test_a_flood_of_notes_is_one_line_in_the_history(snap, analyse):
    # one failed sign-in from this PC's own address per account name: all notes
    snap["localIps"] += [f"192.168.70.{n}" for n in range(1, 41)]
    snap["failedLogons"] = [failure(f"192.168.70.{n}") for n in range(1, 41)]
    snap["netLogons"] = [logon(PEER)]
    events = analyse(snap)
    assert len(has(events, "info", "self-originated")) == 40             # all on the page
    history = core.read_events()
    assert [e["kind"] for e in history if e["severity"] == "info"] == ["summary"]
    summary = next(e for e in history if e["kind"] == "summary")
    assert summary["title"] == "40 new notes in one pass" and "40 failed-logon" in summary["detail"]
    assert summary["meta"] == {"count": 40, "kinds": {"failed-logon": 40}}
    assert [e["title"] for e in history if e["severity"] == "critical"] == [
        "Remote sign-in SUCCEEDED as alice"]


def test_the_same_notes_are_not_written_down_again_after_every_start(snap):
    snap["localIps"] += [f"192.168.70.{n}" for n in range(1, 11)]
    snap["failedLogons"] = [failure(f"192.168.70.{n}") for n in range(1, 11)]

    def lines():
        return [e["title"] for e in core.read_events() if e["kind"] == "summary"]

    Detector(notify=False).analyse(snap)
    Detector(notify=False).analyse(snap)
    assert lines() == ["10 new notes in one pass"]
    snap["failedLogons"].pop()
    Detector(notify=False).analyse(snap)
    snap["failedLogons"].append(failure("192.168.70.10"))
    Detector(notify=False).analyse(snap)
    assert lines() == ["10 new notes in one pass", "9 new notes in one pass", "10 new notes in one pass"]


def test_a_line_that_others_may_have_written_keeps_no_notes_quiet(snap):
    """A history carried over from a folder that others could write: they know how many notes there will be."""
    snap["localIps"] += [f"192.168.70.{n}" for n in range(1, 11)]
    snap["failedLogons"] = [failure(f"192.168.70.{n}") for n in range(1, 11)]
    Detector(notify=False).analyse(snap)
    [line] = [e for e in core.read_events() if e["kind"] == "summary"]
    for more, lines in (({"unverified": True}, 2), ({}, 1)):
        core.EVENTS_LOG.write_text(json.dumps({**line, **more}) + "\n", encoding="utf-8")
        Detector(notify=False).analyse(snap)
        assert len([e for e in core.read_events() if e["kind"] == "summary"]) == lines


def test_as_many_other_notes_are_written_down(snap):
    detector = Detector(notify=False)
    snap["localIps"] += [f"192.168.70.{n}" for n in range(1, 21)]
    for first in (1, 11):
        snap["failedLogons"] = [failure(f"192.168.70.{n}") for n in range(first, first + 10)]
        detector.analyse(snap)
    assert [e["title"] for e in core.read_events() if e["kind"] == "summary"] == ["10 new notes in one pass"] * 2


def test_a_few_notes_are_still_kept_one_by_one(snap, analyse):
    snap["localIps"] += ["192.168.70.1", "192.168.70.2"]
    snap["failedLogons"] = [failure("192.168.70.1"), failure("192.168.70.2")]
    analyse(snap)
    assert sorted(e["kind"] for e in core.read_events()) == ["failed-logon", "failed-logon"]


def test_a_name_that_cannot_be_written_does_not_stop_the_pass(snap, analyse):
    snap["failedLogons"] = [failure(PEER, user="bob" + LONE_SURROGATE + BIDI + "x")] * 2
    events = analyse(snap)                                   # the real append_event, unpatched
    event = kinds(events, "failed-logon")[0]
    assert event.get("new") and "bobx" in event["detail"]
    assert core.read_events()[0]["key"] == event["key"]


def test_a_history_that_fails_in_an_unexpected_way_does_not_stop_the_pass(snap, monkeypatch):
    seen = []

    def broken(event):
        seen.append(event["kind"])
        raise ValueError("not serialisable")

    monkeypatch.setattr(threat, "append_event", broken)
    snap["netLogons"] = [logon(PEER)]
    det = Detector(notify=False)
    assert kinds(det.analyse(snap), "remote-logon")[0].get("new")
    assert det.health("blind", {"failedPasses": 3})["kind"] == "sentinel-blind"
    assert seen == ["remote-logon", "sentinel-blind"]


# ============================================== B/K. what limits the view
def test_a_flood_of_connections_is_reported_with_who_holds_them(snap, analyse):
    snap.update(tcpFlood=True, tcpTotal=9000, tcpRemoteCounts=[
        {"remote": "203.0.113.50", "count": 6000}, {"remote": LAN_IP, "count": 2500},
        {"remote": "203.0.113.51", "count": 300}, {"remote": "", "count": 5},
        {"remote": "203.0.113.52", "count": "many"}, {"remote": "203.0.113.53", "count": True}])
    event = kinds(analyse(snap), "conn-flood")[0]
    assert event["severity"] == "critical"
    assert event["title"] == "Connection flood: 9000 TCP connections on this PC"
    assert "Most are with 203.0.113.50 (6000), 203.0.113.51 (300)" in event["detail"]
    assert LAN_IP not in event["detail"] and event["source"] is None
    assert event["meta"] == {"count": 9000, "remotes": 2, "topCount": 6000}


def test_many_connections_spread_thin_are_a_warning(snap, analyse):
    snap.update(tcpFlood=True, tcpTotal=6000,
                tcpRemoteCounts=[{"remote": f"203.0.113.{n}", "count": 40} for n in range(1, 21)])
    assert kinds(analyse(snap), "conn-flood")[0]["severity"] == "warning"
    snap.update(tcpFlood=True, tcpTotal="?", tcpRemoteCounts=[])
    event = kinds(analyse(snap), "conn-flood")[0]
    assert event["severity"] == "warning" and "Most are with" not in event["detail"]
    snap["tcpFlood"] = "yes"                                # only a real flag counts
    assert not kinds(analyse(snap), "conn-flood")


def test_a_sign_in_query_that_came_back_full_is_said_so(snap, analyse):
    snap["logonEventsCapped"] = {"failed": True, "succeeded": True, "cap": 400}
    found = {e["meta"]["which"]: e for e in kinds(analyse(snap), "log-limit")}
    assert found["failed"]["severity"] == "warning" and "at least 400 failed sign-ins" in found["failed"]["detail"]
    assert found["failed"]["title"] == "More failed sign-ins than could be read"
    assert found["succeeded"]["severity"] == "info"
    snap["logonEventsCapped"] = {"failed": False, "succeeded": False, "cap": 400}
    assert not kinds(analyse(snap), "log-limit")
    snap["logonEventsCapped"] = "yes"
    assert not kinds(analyse(snap), "log-limit")


def test_windows_not_recording_sign_ins_is_a_warning(snap, analyse):
    snap["auditPolicy"] = {"logonSuccess": True, "logonFailure": False}
    event = kinds(analyse(snap), "audit-policy")[0]
    assert event["severity"] == "warning" and event["title"] == "Windows is not recording failed sign-ins"
    assert "does not mean nobody tried" in event["detail"]
    snap["auditPolicy"] = {"logonSuccess": False, "logonFailure": False}
    assert kinds(analyse(snap), "audit-policy")[0]["title"] == (
        "Windows is not recording failed or successful sign-ins")
    for fine in ({"logonSuccess": True, "logonFailure": True},
                 {"logonSuccess": None, "logonFailure": None},   # a language the collector cannot read
                 None, "off"):
        snap["auditPolicy"] = fine
        assert not kinds(analyse(snap), "audit-policy")


def test_a_port_forwarder_is_reported(snap, analyse):
    snap["portProxies"] = [
        {"listen": "0.0.0.0", "lport": 13389, "connect": "127.0.0.1", "cport": 3389},
        {"listen": "*", "lport": 8022, "connect": "192.168.50.77", "cport": 22},
        {"listen": ZT_IP, "lport": 9000, "connect": None, "cport": 9000},
        {"listen": "127.0.0.1", "lport": 7000, "connect": "192.168.50.77", "cport": 80},
    ]
    found = {e["meta"]["port"]: e for e in kinds(analyse(snap), "port-proxy")}
    assert set(found) == {13389, 8022, 9000}                # the loopback one reaches nobody else
    assert found[13389]["severity"] == "warning"
    assert found[13389]["title"] == "Port forwarder on port 13389 leads to 127.0.0.1:3389"
    assert "(every address) to 127.0.0.1 port 3389, this PC's RDP" in found[13389]["detail"]
    assert found[13389]["meta"]["targetIsThisPc"] is True and found[13389]["meta"]["service"] == "RDP"
    assert found[8022]["meta"]["service"] is None and "this PC's" not in found[8022]["detail"]
    assert f"({ZT_IP}) to ? port 9000" in found[9000]["detail"]


def test_odd_rows_do_not_upset_the_rules(snap, analyse):
    # a listener row without a port, and unrecorded failures that are all old
    snap["tcp"] = [{"state": "Listen", "local": ZT_IP, "lport": None, "proc": "x"}]
    snap["failedLogons"] = [failure(workstation="ELSEWHERE", time=ago(300))] * 3
    events = analyse(snap)
    assert [e["meta"]["origin"] for e in kinds(events, "failed-logon")] == ["unrecorded"]


def test_only_a_browser_asking_the_way_browsers_do_gets_the_calm_note(snap, analyse):
    # named chrome.exe, but not asking through LogonUser as the browsers do
    snap["failedLogons"] = [browser_check(process="chrome.exe", logonProcess="User32")]
    event = kinds(analyse(snap), "failed-logon")[0]
    assert event["meta"]["origin"] == "program"
    assert "asked Windows to check a password" in event["detail"]
    assert "out of date" not in event["detail"]          # guessing is not played down
