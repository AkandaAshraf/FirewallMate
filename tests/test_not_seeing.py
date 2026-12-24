"""What FirewallMate used to miss, or saw and did not say.

Each test here failed on the code before it.
"""
import json
import sys
from types import SimpleNamespace

import pytest
from test_evasion import conn, kinds, listen, logon

import sentinel_app
from conftest import LAN_IP, PEER, ZT_IP
from ztmon import core, threat, web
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
    assert not kinds(analyse(snap), "remote-logon")                 # said once, then remembered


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


def test_after_the_file_was_lost_each_address_is_reported_once_more(snap, analyse):
    core.save_allowlist({"users": ["sam"]})
    snap["netLogons"] = [logon("192.168.50.9", user="sam")]
    analyse(snap)
    assert not kinds(analyse(snap), "remote-logon")
    (core.DATA / "trusted_sources.json").unlink()
    assert len(kinds(analyse(snap), "remote-logon")) == 1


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
    ("localIps", "this PC's addresses", "warning"), ("firewall", "the firewall", "warning")])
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
    threat.check_notifications()
    assert calls[0]["ZTS_TOAST_CHECK"] == "1" and "your account" in threat.toast_problem()
    answering(monkeypatch, 0)
    threat.check_notifications()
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
                        lambda app, port, key=None, helper_key=None: did.append((key, helper_key)) or key)
    monkeypatch.setattr(sentinel_app, "toast", lambda title, text: did.append(title))
    monkeypatch.setattr(sentinel_app.detector, "notify", True)
    monkeypatch.setattr(threat, "check_notifications", lambda: None)
    monkeypatch.setattr(sentinel_app, "_watching", False)
    return did


def test_the_wait_for_the_port_outlives_a_key_that_is_busy(monkeypatch):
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


def test_a_helper_key_that_cannot_be_read_switches_off_the_helper_only(starting, monkeypatch):
    web.key_path().write_text("k" * 43, encoding="ascii")
    web.helper_key_path().write_text("h" * 43, encoding="ascii")
    held(monkeypatch, web.HELPER_KEY_FILE_NAME)
    sentinel_app.main()
    assert ("k" * 43, None) in starting and starting[-1] == "port"
    assert "AI helper" in core.storage_error()
    core._storage_problems.clear()
