"""What FirewallMate used to miss, or saw and did not say.

Each test here failed on the code before it.
"""
import inspect
import json
import sys
import threading
from types import SimpleNamespace

import pytest
from test_evasion import conn, failure, kinds, listen, logon

import sentinel_app
from conftest import LAN_IP, PEER, ZT_IP
from ztmon import core, respond, threat, web
from ztmon.threat import Detector

INTERNET = "203.0.113.45"
SWITCH = {"name": "vEthernet (Outside)", "description": "Hyper-V Virtual Ethernet Adapter #2", "status": "Up",
          "ifIndex": 41, "ips": [LAN_IP], "defaultRoute": True}


@pytest.fixture
def sent(monkeypatch):
    out = []
    monkeypatch.setattr(threat, "_toast_async", lambda title, body: out.append((title, body)))
    return out


def history():
    return [json.loads(line) for line in core.ALERTS_LOG.read_text(encoding="utf-8").splitlines()]


# ------------------------------------------------ a virtual switch that leads outside
def test_a_virtual_switch_that_carries_the_pcs_own_network_is_that_network(snap, analyse):
    snap["netAdapters"] = [SWITCH]
    snap["tcp"] = [listen(3389, local="0.0.0.0"), conn(LAN_IP, 3389, INTERNET)]
    assert [e["severity"] for e in kinds(analyse(snap), "inbound")] == ["critical"]
    snap["tcp"][1] = conn(LAN_IP, 3389, "192.168.50.77")
    assert [e["severity"] for e in kinds(analyse(snap), "inbound")] == ["warning"]


def test_an_internet_address_on_a_switch_without_a_way_out_is_not_the_owners_own_software(snap, analyse):
    snap["netAdapters"] = [{**SWITCH, "ips": ["172.20.0.1"], "defaultRoute": False}]
    snap["localIps"].append("172.20.0.1")
    snap["tcp"] = [listen(3389, local="0.0.0.0"), conn("172.20.0.1", 3389, "8.8.4.4")]
    assert [e["severity"] for e in kinds(analyse(snap), "inbound")] == ["critical"]
    snap["tcp"][1] = conn("172.20.0.1", 3389, "172.20.5.9")
    assert not kinds(analyse(snap), "inbound")


# --------------------------------------------------------- half-closed connections
@pytest.mark.parametrize("state", ["CloseWait", "FinWait1", "FinWait2"])
def test_a_connection_closed_on_one_side_only_is_still_a_connection(snap, analyse, state):
    snap["tcp"] = [listen(3389), conn(ZT_IP, 3389, PEER, onZt=True, state=state, pid=900)]
    assert [e["severity"] for e in kinds(analyse(snap), "zt-inbound")] == ["critical"]
    assert [c["remote"] for c in sentinel_app._live_connections(snap)] == [PEER]


@pytest.mark.parametrize("more", [{"state": "TimeWait", "pid": 900}, {"state": "Bound", "pid": 900},
                                  {"state": "CloseWait", "pid": 0}, {"state": "FinWait2"},
                                  {"state": "CloseWait", "pid": 900, "remote": "0.0.0.0"}])
def test_what_no_program_holds_open_any_more_is_not(snap, analyse, more):
    snap["tcp"] = [listen(3389), {**conn(ZT_IP, 3389, PEER, onZt=True), **more}]
    assert not kinds(analyse(snap), "zt-inbound") and sentinel_app._live_connections(snap) == []


def test_the_baseline_sees_a_half_closed_connection_too(snap, monkeypatch):
    seen = []
    det = Detector(notify=False)
    look = det.baseline.look
    monkeypatch.setattr(det.baseline, "look", lambda rows, *more: seen.extend(rows) or look(rows, *more))
    snap["tcp"] = [listen(8080), conn(ZT_IP, 8080, PEER, onZt=True, state="CloseWait", pid=900)]
    det.analyse(snap)
    assert len(seen) == 1


# --------------------------------------------------- the first sign-in of a trusted account
def test_an_account_trusted_by_typing_its_name_is_not_quiet_from_everywhere(snap, analyse):
    core.save_allowlist({"users": ["sam"]})
    snap["netLogons"] = [logon(INTERNET, user="sam")]
    [event] = kinds(analyse(snap), "remote-logon")
    assert event["title"] == "Trusted account sam signed in from a new address"
    assert kinds(analyse(snap), "remote-logon")                     # until the owner says that it is theirs
    core.save_allowlist({"users": ["sam"], "own": [f"sam|{INTERNET}"]})
    assert not kinds(analyse(snap), "remote-logon")


def test_the_sign_ins_on_the_page_when_an_account_is_trusted_are_the_known_ones(sentinel, snap, monkeypatch, analyse):
    client, headers = sentinel
    snap["netLogons"] = [logon("192.168.50.9", user="Sam")]
    snap["smbSessions"] = [{"clientIp": "192.168.50.10", "clientUser": "sam"}]
    monkeypatch.setattr(sentinel_app.poller, "_snapshot", snap)
    body = {"action": "add", "bucket": "users", "value": "sam"}
    assert client.post("/api/allowlist", json=body, headers=headers).status_code == 200
    assert not kinds(analyse(snap), "remote-logon") and not kinds(analyse(snap), "smb-session")
    snap["netLogons"].append(logon(INTERNET, user="sam"))
    assert [e["source"] for e in kinds(analyse(snap), "remote-logon")] == [INTERNET]


def test_after_the_file_was_lost_each_address_that_is_not_confirmed_is_reported_again(snap, analyse):
    core.save_allowlist({"users": ["sam"], "own": ["sam|192.168.50.10"]})
    snap["netLogons"] = [logon("192.168.50.9", user="sam"), logon("192.168.50.10", user="sam")]
    threat.remember_sources("sam", snap)
    assert not kinds(analyse(snap), "remote-logon")
    (core.DATA / "trusted_sources.json").unlink()
    assert [e["source"] for e in kinds(analyse(snap), "remote-logon")] == ["192.168.50.9"]


# ------------------------------------------------------------------ floods
def crowd(port, count, first=0):
    return [conn(ZT_IP, port, f"10.{20 + n // 62500}.{n // 250 % 250}.{n % 250 + 1}", onZt=True)
            for n in range(first, first + count)]


def test_a_flood_of_warnings_does_not_push_the_history_out(snap, sent):
    core.append_event({"key": "old", "severity": "critical", "kind": "remote-logon", "title": "the break-in",
                       "detail": "", "source": INTERNET, "ts": "2030-01-01T00:00:00+00:00", "new": True})
    det = Detector(notify=True)
    for turn in range(6):
        snap["tcp"] = [listen(8080), listen(3389), *crowd(8080, 2500, turn * 5000),
                       *crowd(3389, 2500, turn * 5000 + 2500)]
        snap["netLogons"] = [logon(PEER, user="alice", id=turn + 1)]
        assert len(kinds(det.analyse(snap), "zt-inbound")) == 5000              # the page has them all
    rows = history()
    assert rows[0]["title"] == "the break-in" and len(rows) < 250
    assert [r["title"] for r in rows if r["kind"] == "remote-logon"][1:]          # sign-ins are written one by one
    said = [r for r in rows if r["kind"] == "summary"]
    assert {r["severity"] for r in said} == {"critical", "warning"}
    assert all("zt-inbound" in r["detail"] for r in said)
    assert len([r for r in rows if r["kind"] == "zt-inbound" and r["severity"] == "critical"]) == det.FLOOD_LIMIT


def test_failed_sign_ins_from_ever_new_addresses_are_counted_too(snap, sent):
    det = Detector(notify=True)
    for turn in range(5):
        snap["failedLogons"] = [failure(f"2001:db8::{turn}:{n + 1:x}", id=turn * 200 + n)
                                for n in range(200) for _ in range(2)]
        snap["netLogons"] = [logon(PEER, user=f"user{turn}")]
        assert len(kinds(det.analyse(snap), "failed-logon")) == 201             # the page has them all
    rows = history()
    each = [r for r in rows if r["kind"] == "failed-logon" and r["meta"]["origin"] == "remote"]
    assert len(each) == det.FLOOD_LIMIT
    assert [r["meta"]["count"] for r in rows if r["kind"] == "summary"] == [200 - det.FLOOD_LIMIT]
    assert len([r for r in rows if r["title"].startswith("Sign-in guessing from many")]) == 1
    assert len([r for r in rows if r["kind"] == "remote-logon"]) == 5           # those that succeeded: one by one


def test_what_was_left_out_is_counted_and_the_limit_ends(snap, monkeypatch):
    now = [2_000_000_000.0]
    monkeypatch.setattr(threat.time, "time", lambda: now[0])
    det = Detector(notify=False)
    limit = det.FLOOD_LIMIT

    def passes(count, first):
        snap["tcp"] = [listen(8080), *crowd(8080, count, first)]
        det.analyse(snap)
        return [r for r in history() if r["kind"] == "summary"]

    assert [r["meta"]["count"] for r in passes(limit + 7, 0)] == [7]
    now[0] += 60
    assert len(passes(5, 1000)) == 1                                        # not a line for every pass
    now[0] += det.FLOOD_SAYS_AGAIN
    assert [r["meta"]["count"] for r in passes(0, 0)] == [7, 5]              # but never forgotten
    now[0] += det.FLOOD_WINDOW
    passes(3, 2000)
    assert len([r for r in history() if r["kind"] == "zt-inbound"]) == limit + 3


# ------------------------------------------- a port nothing listens on any more
@pytest.mark.parametrize("rport", [1024, 32768, 40000, 49151, 51000])
def test_the_other_side_cannot_hide_by_choosing_its_port(snap, analyse, rport):
    snap["tcp"] = [conn(ZT_IP, 4444, PEER, rport=rport, onZt=True, proc="nc")]
    [event] = kinds(analyse(snap), "zt-inbound")
    assert event["severity"] == "warning" and event["meta"]["unlistened"] is True


@pytest.mark.parametrize("rport", [443, 22, 3389])
def test_a_service_port_on_the_other_side_leaves_it_a_note(snap, analyse, rport):
    snap["tcp"] = [conn(ZT_IP, 4444, PEER, rport=rport, onZt=True, proc="nc")]
    [event] = kinds(analyse(snap), "zt-inbound")
    assert event["severity"] == "info" and "either side may have opened it" in event["detail"]


# ------------------------------------------------------- one sense that went blind
@pytest.fixture(autouse=True)
def three_passes_took_long_enough(monkeypatch):
    monkeypatch.setattr(Detector, "DARK_SECONDS", 0)            # how long: test_check_after.py


def blind(snap, **errors):
    return {**snap, "errors": errors}


def test_losing_sight_of_the_sign_ins_alone_is_an_alert(snap, sent):
    det = Detector(notify=True)
    snap["netLogons"] = [logon(PEER)]
    det.analyse(snap)
    sent.clear()
    dark = blind({**snap, "netLogons": []}, securityLog="access denied")
    for _ in range(2):
        events = det.analyse(dark)
        assert not kinds(events, "part-blind") and not sent
        assert kinds(events, "remote-logon")                    # the break-in seen before does not leave the page
    events = det.analyse(dark)
    [event] = kinds(events, "part-blind")
    assert event["severity"] == "critical" and event["title"] == "FirewallMate cannot see sign-ins"
    assert "access denied" in event["detail"] and "from before" in event["detail"]
    assert kinds(events, "remote-logon") and len(sent) == 1
    det.analyse(dark)
    assert len(sent) == 1                                       # once, not at every pass
    events = det.analyse(snap)
    assert not kinds(events, "part-blind") and "can see sign-ins again" in sent[1][0]
    assert [r["title"] for r in history()] == [
        "Remote sign-in SUCCEEDED as alice", "FirewallMate cannot see sign-ins"]
    assert "can see sign-ins again" in core.EVENTS_LOG.read_text(encoding="utf-8")


@pytest.mark.parametrize("name,what,severity", [
    ("tcp", "network connections", "critical"), ("smbSessions", "file sharing", "warning"),
    ("localIps", "this PC's addresses", "warning"), ("firewall", "the firewall", "warning"),
    ("rdpLog", "the Remote Desktop log", "warning")])
def test_every_sense_that_matters_is_watched(snap, name, what, severity):
    det = Detector(notify=False)
    det.analyse(snap)
    for _ in range(3):
        events = det.analyse(blind(snap, **{name: "x"}))
    [event] = kinds(events, "part-blind")
    assert (event["title"], event["severity"]) == (f"FirewallMate cannot see {what}", severity)


def test_what_was_never_there_and_what_needs_other_rights_is_no_alarm(snap):
    det = Detector(notify=False)
    for _ in range(4):                                          # no file sharing on this PC
        assert not kinds(det.analyse(blind(snap, smbSessions="service not found")), "part-blind")
    det = Detector(notify=False)
    det.analyse(snap)
    for _ in range(4):
        dark = blind({**snap, "elevated": False}, securityLog="needs an elevated collector")
        assert not kinds(det.analyse(dark), "part-blind")


# ------------------------------------------------- a disk that does not answer
class Disk:
    """Every write waits, as for a file that another program holds, until the test is over."""

    def __init__(self, monkeypatch):
        self.asked, self.answers = threading.Event(), threading.Event()
        for module, name in ((core, "append_event"), (threat, "append_event"), (sentinel_app, "append_event"),
                             (core, "write_waiting"), (core, "_atomic_write")):
            monkeypatch.setattr(module, name, self.write)

    def write(self, *_):
        self.asked.set()
        self.answers.wait(60)

    def told_by_then(self, sent, act):
        """What was notified when the first write began."""
        doing = threading.Thread(target=act, daemon=True)
        doing.start()
        try:
            assert self.asked.wait(30)
            return [title for title, *_ in sent]
        finally:
            self.answers.set()
            doing.join(30)


def finding_of(name, kind):
    def rule(self, out, _):
        self._emit(out, key="k", severity="critical", kind=kind, title="somebody is here", detail="d",
                   meta={"tool": "t", "name": "n"})
    return name, rule


@pytest.mark.parametrize("act", ["pass", "arrived", "tools", "listed", "health", "page", "response"])
def test_a_notification_does_not_wait_for_the_disk(snap, sent, monkeypatch, act):
    det = Detector(notify=True)
    monkeypatch.setattr(sentinel_app, "detector", det)
    monkeypatch.setattr(sentinel_app, "toast", lambda title, body: sent.append((title, body)))
    monkeypatch.setattr(sentinel_app, "_health_event", None)
    peer = {**conn(ZT_IP, 3389, PEER, onZt=True), "heard": True, "at": 0.0}
    responder = respond.Responder(blocks=None, tell=lambda title, text: sent.append((title, text)))
    responder.blocks = SimpleNamespace(active=lambda: {PEER: 60.0}, waiting=dict, remove=lambda ip: None)
    for name, kind in (("_remote_tools", "remote-tool"), ("_on_a_list", "listed")):
        monkeypatch.setattr(Detector, *finding_of(name, kind))
    does, says = {
        "pass": (lambda: det.analyse({**snap, "netLogons": [logon(PEER)]}), "sign-in SUCCEEDED"),
        "arrived": (lambda: det.arrived({**snap, "tcp": [listen(3389)], "heard": [peer]}, []), "peer connected to"),
        "tools": (lambda: det.tools(snap, []), "somebody is here"),
        "listed": (lambda: det.listed(snap, []), "somebody is here"),
        "health": (lambda: sentinel_app._on_health("blind", {"failedPasses": 3}), "cannot see"),
        "page": (lambda: sentinel_app._about_itself("port-taken", "No page", "d", {"port": 1}), "No page"),
        "response": (lambda: responder.release(lambda ip: respond.A_LIFELINE), "check your network")}[act]
    monkeypatch.setattr(sentinel_app, "_silent", False)
    disk = Disk(monkeypatch)
    assert any(says in title for title in disk.told_by_then(sent, does))


def test_that_a_sense_is_back_does_not_hold_up_the_alerts_of_that_pass(snap, sent, monkeypatch):
    det = Detector(notify=True)
    for _ in range(3):
        det.analyse(blind(snap, tcp="x"))
    sent.clear()
    snap["smbSessions"] = [{"clientIp": PEER, "clientUser": "bob", "numOpens": 1}]        # a rule that comes after it
    told = Disk(monkeypatch).told_by_then(sent, lambda: det.analyse(snap))
    assert any("can see network connections again" in title for title in told)
    assert any("File-share session open" in title for title in told)


def test_the_page_knows_that_the_watch_is_blind_before_that_is_written_down(sent, monkeypatch):
    monkeypatch.setattr(sentinel_app, "_health_event", None)
    disk, known = Disk(monkeypatch), []
    monkeypatch.setattr(threat, "append_event", lambda event: known.append(sentinel_app._health_event))
    disk.answers.set()
    sentinel_app._on_health("blind", {"failedPasses": 3})
    assert known == [sentinel_app._health_event] and known[0]["key"] == "health:blind"


# ------------------------------------------------------ one check that fails
def failing(*_):
    raise ValueError("odd \u202e thing")


def needs(method):
    return [p.name for p in inspect.signature(method).parameters.values() if p.default is p.empty]


# a check takes the list of findings and what is known of this pass, and nothing else
CHECKS = [name for name, method in vars(Detector).items()
          if inspect.isfunction(method) and needs(method) in (["self", "out", "ctx"], ["self", "out", "snap"])]


@pytest.mark.parametrize("rule", CHECKS)
def test_a_check_that_fails_stops_no_other(snap, sent, rule):
    det = Detector(notify=True)
    snap["tcp"] = [listen(3389), conn(ZT_IP, 3389, PEER, onZt=True)]
    snap["netLogons"] = [logon(PEER)]
    snap["smbSessions"] = [{"clientIp": PEER, "clientUser": "alice"}]
    setattr(det, rule, failing)
    events = det.analyse(snap)
    expected = {"zt-inbound": "_connections", "remote-logon": "_sign_ins", "smb-session": "_file_shares"}
    for kind, by in expected.items():
        assert bool(kinds(events, kind)) == (by != rule), kind
    [event] = kinds(events, "part-blind")
    assert event["title"].startswith("FirewallMate cannot check ") and "(ValueError at threat.py:" in event["detail"]
    assert {r["kind"] for r in history()} >= {k for k, by in expected.items() if by != rule} | {"part-blind"}
    told = len(sent)
    assert kinds(det.analyse(snap), "part-blind") and len(sent) == told             # shown while it lasts, told once
    assert len([r for r in history() if r["kind"] == "part-blind"]) == 1
    delattr(det, rule)                                                              # it works again
    assert not kinds(det.analyse(snap), "part-blind")


def test_every_check_is_run_on_its_own():
    assert sorted(name for name, _, _ in Detector.RULES) == sorted(CHECKS)


def test_what_a_check_had_found_stays_while_it_fails_and_is_not_told_again(snap, sent, monkeypatch):
    det = Detector(notify=True)
    snap["netLogons"] = [logon(PEER)]
    det.analyse(snap)
    with monkeypatch.context() as broken:
        broken.setattr(det, "_sign_ins", failing)
        events = det.analyse(snap)
        [before] = kinds(events, "remote-logon")
        assert before["source"] == PEER and "new" not in before
    sent.clear()
    assert len(kinds(det.analyse(snap), "remote-logon")) == 1 and not sent


@pytest.mark.parametrize("between", ["arrived", "listed", "tools"])
def test_what_a_check_found_before_it_failed_is_told_also_between_two_passes(snap, sent, monkeypatch, between):
    det = Detector(notify=True)
    rule = {"arrived": "_connections", "listed": "_on_a_list", "tools": "_remote_tools"}[between]

    def half(out, given, **more):
        det._emit(out, key="x:1", severity="critical", kind="inbound", title="Somebody came in", detail="")
        raise ValueError("odd")
    monkeypatch.setattr(det, rule, half)
    with pytest.raises(ValueError, match="odd"):
        getattr(det, between)(snap, [])
    assert [title for title, _ in sent] == ["\U0001f6a8 Somebody came in"]
    assert [r["title"] for r in history()] == ["Somebody came in"]


def test_a_config_with_an_odd_character_hides_no_sign_in(snap, sent, monkeypatch):
    """The whole way: collector's answer, one pass, the findings and the page."""
    odd = {"folder": "user", "name": "x", "file": "x.ovpn", "lines": [["dev", "tun"], ["port", "\u00b2"]]}
    answer = core.normalise_snapshot({**snap, "netLogons": [logon(INTERNET)], "openvpnConfigs": [odd]})
    monkeypatch.setattr(core, "run_collector", lambda **_: answer)
    monkeypatch.setattr(sentinel_app, "detector", Detector(notify=True))
    poller = core.Poller(on_snapshot=lambda s: sentinel_app.detector.analyse(sentinel_app._with_news(s)))
    poller._pass()
    assert "detector" not in poller.snapshot["errors"] and poller.snapshot["failedPasses"] == 0
    assert any("sign-in SUCCEEDED" in title for title, _ in sent)
    assert "remote-logon" in {r["kind"] for r in history()}


def test_a_pass_that_judges_nothing_still_counts_as_blind(snap, monkeypatch):
    monkeypatch.setattr(threat, "_Context", failing)
    monkeypatch.setattr(core, "run_collector", lambda **_: dict(snap))
    poller = core.Poller(on_snapshot=Detector(notify=False).analyse)
    poller._pass()
    assert "odd" in poller.snapshot["errors"]["detector"] and poller.snapshot["failedPasses"] == 1


def test_a_sign_in_with_an_odd_record_number_is_still_one(snap, analyse):
    snap["netLogons"] = [logon(INTERNET, id="\u00b2")]
    assert [e["source"] for e in kinds(analyse(snap), "remote-logon")] == [INTERNET]
    assert threat._record_id({"id": "9" * 5000}) is None and threat._record_id({"id": "17"}) == 17


def test_the_page_stands_without_the_list_of_vpns(sentinel, snap, monkeypatch):
    client, headers = sentinel
    monkeypatch.setattr(sentinel_app.poller, "_snapshot", snap)
    monkeypatch.setattr(sentinel_app, "_latest_events", [])
    monkeypatch.setattr(sentinel_app.vpn, "detect", lambda snap: failing(None, None))
    answer = client.get("/api/state", headers=headers)
    assert answer.status_code == 200
    state = answer.get_json()
    assert state["vpns"] == [] and "ValueError" in state["errors"]["vpns"] and "other VPNs" in state["unchecked"]
    assert state["threatLevel"] == "warning"


# ------------------------------------------------------ notifications nobody sees
def answering(monkeypatch, code, words=""):
    calls = []

    def run(script, values=None, timeout=30):
        calls.append(values)
        return SimpleNamespace(returncode=code, stdout=words, stderr="")
    monkeypatch.setattr(threat, "run_powershell", run)
    return calls


@pytest.mark.parametrize("word,said", [
    ("DisabledForApplication", "switched off for FirewallMate"), ("DisabledForUser", "switched off for your account"),
    ("DisabledByGroupPolicy", "switched off by a policy"), ("Something", "Windows does not show")])
def test_notifications_switched_off_in_windows_are_not_counted_as_shown(monkeypatch, word, said):
    answering(monkeypatch, 3, word + "\r\n")
    assert threat.toast("a", "b") is False
    threat._toast_report("a", "b")
    assert said in threat.toast_problem()


def test_notifications_are_checked_without_waiting_for_an_alert(monkeypatch):
    calls = answering(monkeypatch, 3, "DisabledForUser")
    assert not threat.check_notifications()
    assert calls[0]["ZTS_TOAST_CHECK"] == "1" and "your account" in threat.toast_problem()
    answering(monkeypatch, 0)
    assert threat.check_notifications()
    assert threat.toast_problem() is None


def test_a_check_that_could_not_run_says_nothing(monkeypatch):
    answering(monkeypatch, 1)
    threat.check_notifications()
    assert threat.toast_problem() is None


def test_the_test_button_gives_the_reason(sentinel, monkeypatch):
    client, headers = sentinel
    monkeypatch.setattr(sentinel_app, "toast", threat.toast)
    answering(monkeypatch, 3, "DisabledForApplication")
    answer = client.post("/api/test-toast", headers=headers).get_json()
    assert answer["ok"] is False and "switched off for FirewallMate" in answer["error"]


@pytest.mark.skipif(sys.platform != "win32", reason="needs Windows PowerShell")
@pytest.mark.parametrize("setting,code", [("Enabled", 0), ("", 0), ("DisabledForUser", 3)])
def test_the_script_asks_windows_before_it_shows_anything(tmp_path, setting, code):
    """The real script with a stand-in for Windows' notifier."""
    at = threat._TOAST_SCRIPT.index("$n = ")
    script = ("$ErrorActionPreference='Stop'\n$t = 1\n$n = New-Object psobject -Property @{ Setting = '" + setting
              + "' }\n$n | Add-Member ScriptMethod Show { param($x) 'shown' }\n"
              + threat._TOAST_SCRIPT[at:].split("\n", 1)[1])
    shown = core.run_powershell(script, {"ZTS_TOAST_CHECK": ""}, timeout=60)
    assert shown.returncode == code and ("shown" in shown.stdout) is (code == 0)
    assert setting != "DisabledForUser" or shown.stdout.strip() == setting
    checked = core.run_powershell(script, {"ZTS_TOAST_CHECK": "1"}, timeout=60)
    assert checked.returncode == code and "shown" not in checked.stdout


# ------------------------------------------------------- a key that cannot be read
def held(monkeypatch, *names):
    """Files another program holds open, so that they cannot be read."""
    real = web.Path.read_text

    def read(self, *args, **more):
        if self.name in names:
            raise PermissionError(13, "being used by another process")
        return real(self, *args, **more)
    monkeypatch.setattr(web.Path, "read_text", read)
    monkeypatch.setattr(web.time, "sleep", lambda seconds: None)


def test_a_key_that_is_only_busy_is_never_replaced(monkeypatch):
    web.key_path().write_text("k" * 43, encoding="ascii")
    with monkeypatch.context() as during:
        held(during, web.KEY_FILE_NAME)
        with pytest.raises(OSError):
            web.load_or_create_key()
    assert web.load_or_create_key() == "k" * 43


@pytest.fixture
def starting(monkeypatch):
    """main() with nothing real behind it: what was done, in order."""
    did = []
    monkeypatch.setattr(sys, "argv", ["sentinel_app.py", "--port", "5999"])
    monkeypatch.setattr(sentinel_app.poller, "start", lambda: did.append("watching"))
    monkeypatch.setattr(sentinel_app.listener, "start", lambda: did.append("listening"))
    monkeypatch.setattr(sentinel_app.listener, "stop", lambda: None)
    monkeypatch.setattr(sentinel_app, "_claim_port", lambda port: did.append("port"))
    monkeypatch.setattr(web, "challenge", lambda *a, **k: web.FREE)
    monkeypatch.setattr(web, "protect",
                        lambda app, port, key=None, helper_key=None, lists_key=None:
                        did.append((key, helper_key, lists_key)) or key)
    monkeypatch.setattr(sentinel_app, "toast", lambda title, text: did.append(title))
    monkeypatch.setattr(sentinel_app.detector, "notify", True)
    monkeypatch.setattr(threat, "check_notifications", lambda: None)
    monkeypatch.setattr(sentinel_app, "_watching", False)
    return did


def test_the_wait_for_the_port_outlives_a_key_that_is_busy(monkeypatch, this_program_runs):
    web.key_path().write_text("k" * 43, encoding="ascii")
    held(monkeypatch, web.KEY_FILE_NAME)
    tries = []

    def listen_socket(port):
        tries.append(port)
        if len(tries) < 3:
            raise OSError("taken")
        return "the socket"
    monkeypatch.setattr(web, "listen_socket", listen_socket)
    assert sentinel_app._claim_port(5999) == "the socket"


def test_the_sessions_page_says_why_it_cannot_start(monkeypatch, capsys):
    import sessions_app
    web.key_path().write_text("k" * 43, encoding="ascii")
    held(monkeypatch, web.KEY_FILE_NAME)
    monkeypatch.setattr(sys, "argv", ["sessions_app.py", "--port", "5998"])
    assert sessions_app.main() == 1 and "access key" in capsys.readouterr().err


def test_the_watch_starts_when_the_key_cannot_be_read(starting, monkeypatch):
    web.key_path().write_text("k" * 43, encoding="ascii")
    held(monkeypatch, web.KEY_FILE_NAME)
    tries = []

    def wait(seconds):
        if seconds >= 1:                    # the short ones are between two looks at the same file
            tries.append(seconds)
        if len(tries) == 6:
            monkeypatch.setattr(web, "_stored_key", lambda path: "k" * 43)
    monkeypatch.setattr(sentinel_app.time, "sleep", wait)
    sentinel_app.main()
    assert starting[0] == "watching" and starting.count("watching") == 1        # before anything that needs a key
    assert len([s for s in starting if "cannot show its page" in str(s)]) == 1   # said once
    assert starting[-1] == "port" and starting.index("listening") < starting.index("port")
    assert web.key_path().read_bytes() == b"k" * 43


@pytest.mark.parametrize("copy", [False, True])
def test_everything_that_watches_starts_when_the_key_cannot_be_read(starting, monkeypatch, copy):
    web.key_path().write_text("k" * 43, encoding="ascii")
    held(monkeypatch, web.KEY_FILE_NAME)
    monkeypatch.setattr(sentinel_app, "_is_copy", lambda port: copy)
    for part in (sentinel_app.arrivals, sentinel_app.remote):
        monkeypatch.setattr(part.Watcher, "start", lambda self: starting.append((self, "starts")))
        monkeypatch.setattr(part.Watcher, "stop", lambda self: starting.append((self, "stops")))
    waits = []

    def wait(seconds):
        if seconds < 1:                     # the short ones are between two looks at the same file
            return
        waits.append([type(s[0]) for s in starting if s[1:] == ("starts",)] + ["listening"] * ("listening" in starting))
        if len(waits) == 5:
            monkeypatch.setattr(web, "_stored_key", lambda path: "k" * 43)
    monkeypatch.setattr(sentinel_app.time, "sleep", wait)
    sentinel_app.main()
    # nothing twice, and a copy that runs already keeps its events
    assert waits == [[] if copy else [sentinel_app.arrivals.Watcher, sentinel_app.remote.Watcher,
                                      sentinel_app.arrivals.Watcher, "listening"]] * 5
    assert starting.count("listening") == 1
    began = [s[0] for s in starting if s[1:] == ("starts",)]
    assert len(began) == 3 and began == [s[0] for s in starting if s[1:] == ("stops",)]     # and all of them end


@pytest.mark.parametrize("name, keys, said", [
    (web.HELPER_KEY_FILE_NAME, ("k" * 43, None, "l" * 43), "AI helper"),
    (web.LISTS_KEY_FILE_NAME, ("k" * 43, "h" * 43, None), "threat lists")])
def test_a_helper_key_that_cannot_be_read_switches_off_that_helper_only(starting, monkeypatch, name, keys, said):
    web.key_path().write_text("k" * 43, encoding="ascii")
    web.helper_key_path().write_text("h" * 43, encoding="ascii")
    web.lists_key_path().write_text("l" * 43, encoding="ascii")
    held(monkeypatch, name)
    sentinel_app.main()
    assert keys in starting and starting[-1] == "port"
    assert said in core.storage_error()
    core._storage_problems.clear()
