"""What happens when something fails: a full disk, a sleeping PC, a missing PowerShell, a damaged file.

The rule for all of it: what is not known is not called fine, what the owner
stopped stays stopped, and nothing on file is lost.
"""
import json
import os
import sys
import threading
import time
from pathlib import Path

import pytest
from patience import LONG
from test_respond import BAD, GOOD_LAYER, Rig, finding
from test_wfp import FakeDll

import advisor
import sentinel_app as app
from conftest import PEER
from ztmon import block, core, firewall, fwcheck, respond, wfp


def full(*args, **kwargs):
    raise OSError(28, "No space left on device")


def gone(*args, **kwargs):
    raise FileNotFoundError(2, "The system cannot find the file specified")


def look(client, headers):
    return client.get("/api/state", headers=headers).get_json()


# ------------------------------------------------------- no all-clear after a failed check
@pytest.mark.parametrize("change,missing", [
    ({"errors": {"tcp": "Zugriff verweigert"}}, "network connections"),
    ({"errors": {"failedLogons": "x"}}, "sign-ins"),
    ({"errors": {"netshFirewall": "x"}}, "the firewall"),
    ({"errors": {"firewallAppFilters": "x"}}, "the firewall rules"),
    ({"errors": {"something new": "x"}}, "something new"),
    ({"tcp": None}, "network connections"), ({"firewall": []}, "the firewall"),
    ({"firewallRulesScanned": False}, "the firewall rules"), ({"elevated": False}, "sign-ins"),
    ({"elevated": None}, "file sharing")])
def test_a_check_that_failed_is_named_and_the_page_is_not_green(sentinel, snap, monkeypatch, change, missing):
    snap.update(change)
    monkeypatch.setattr(app.poller, "_snapshot", snap)
    state = look(*sentinel)
    assert missing in state["unchecked"] and state["threatLevel"] == "warning"
    assert state["headline"].startswith("Could not check ")


def test_everything_read_is_green_and_a_note_about_notifications_or_an_absent_program_changes_nothing(snap):
    assert fwcheck.unchecked(snap) == []
    snap["errors"] = {"notifications": "x", "zt": "ZeroTier is not installed, so there is no mesh to watch",
                      "vpnConnections": "this Windows has no built-in VPN client"}
    assert fwcheck.unchecked(snap) == []


def test_an_attack_still_comes_before_what_could_not_be_checked(sentinel, snap, monkeypatch):
    snap["errors"] = {"tcp": "x"}
    monkeypatch.setattr(app.poller, "_snapshot", snap)
    monkeypatch.setattr(app, "_latest_events", [finding()])
    state = look(*sentinel)
    assert state["headline"] == "Something needs your attention now" and state["unchecked"] == ["network connections"]


def test_an_old_reading_is_not_green(sentinel, snap, monkeypatch):
    snap["stale"] = True
    monkeypatch.setattr(app.poller, "_snapshot", snap)
    state = look(*sentinel)
    assert (state["threatLevel"], state["headline"]) == ("warning", "The last look at this PC failed")


def test_what_an_audit_could_not_read_stays_said_until_the_next_audit(monkeypatch, snap):
    passes = iter([dict(snap, auditPass=True, errors={"auditPolicy": "denied", "tcp": "busy"}),
                   dict(snap, auditPass=False, errors={}), dict(snap, auditPass=True, errors={})])
    monkeypatch.setattr(core, "run_collector", lambda **kwargs: next(passes))
    poller = core.Poller()
    for expected in ({"auditPolicy": "denied", "tcp": "busy"}, {"auditPolicy": "denied"}, {}):
        poller._pass()
        assert poller.snapshot["errors"] == expected


# ------------------------------------------------------------------------- Stop holds
def on_disk():
    return respond.Responder(blocks=Rig().blocks).mode


def test_stop_with_a_full_disk_is_still_stopped_after_a_restart(monkeypatch):
    rig = Rig()
    rig.auto()
    rig.r.blocks.held[BAD] = 3600
    assert on_disk() == "auto"
    monkeypatch.setattr(core, "_atomic_write", full)
    rig.r.stop()
    assert rig.r.mode == "advise" and rig.blocks.held == {} and on_disk() == "advise"


def test_stop_deletes_a_file_it_cannot_write_to_and_says_so_when_not_even_that_works(monkeypatch):
    rig = Rig()
    rig.auto()
    with monkeypatch.context() as disk:
        disk.setattr(core, "_atomic_write", full)
        disk.setattr(Path, "open", full)
        with monkeypatch.context() as locked:
            locked.setattr(Path, "unlink", full)
            with pytest.raises(respond.RespondError, match="could be on again after a restart"):
                rig.r.stop()
            assert rig.r.mode == "advise"           # done all the same
        assert rig.r.path.exists()
        rig.r.stop()                                # pressed again
    # everything can be read again from here on, so what counts is what is on the disk
    assert not rig.r.path.exists() and on_disk() == "ask"       # as on a new PC: nothing without a click


def test_what_could_not_be_saved_is_saved_when_there_is_room_again(monkeypatch):
    rig = Rig()
    rig.auto()
    with monkeypatch.context() as disk:
        disk.setattr(core, "_atomic_write", full)
        rig.r.stop()
    rig.r.consider([], lambda ip: "")
    kept = rig.r.path.read_text(encoding="utf-8")
    assert json.loads(kept)["mode"] == "advise" and "asked" in kept
    rig.r.set_mode("advise", GOOD_LAYER)            # nothing to do, and nothing to complain about


def test_a_failed_save_never_leaves_half_a_file(tmp_path, monkeypatch):
    path = tmp_path / "x.json"
    core._atomic_write(path, "old")
    monkeypatch.setattr(os, "fsync", full)
    with pytest.raises(OSError, match="space"):
        core._atomic_write(path, "new")
    assert path.read_text(encoding="utf-8") == "old" and [p.name for p in tmp_path.iterdir()] == ["x.json"]


# ------------------------------------------------------------- the router is not known
def test_nothing_is_blocked_for_good_while_the_router_is_unknown(sentinel, snap, monkeypatch):
    client, headers = sentinel
    made = []
    monkeypatch.setattr(app.blocker, "_apply", lambda script, values: made.append(     # only a new rule has a note
        values["ZTS_IP"] if "ZTS_NOTE" in values else "lifted") or "ok")
    for lifelines in ({"lifelines": [], "lifelinesRead": False}, {"lifelines": [], "lifelinesRead": None}):
        snap.update(lifelines)
        monkeypatch.setattr(app.poller, "_snapshot", snap)
        got = client.post("/api/block", json={"action": "block", "ip": "192.168.50.1"}, headers=headers)
        assert got.status_code == 409 and "router" in got.get_json()["error"] and made == []
    client.post("/api/block", json={"action": "unblock", "ip": "192.168.50.1"}, headers=headers)
    assert made == ["lifted"]                       # a block can always be taken back


@pytest.mark.parametrize("old", [{"stale": True}, {"blind": True}])
def test_nothing_is_blocked_for_good_on_an_old_reading_of_the_router(sentinel, snap, monkeypatch, old):
    client, headers = sentinel
    made = []
    monkeypatch.setattr(app.blocker, "_apply", lambda script, values: made.append(     # only a new rule has a note
        values["ZTS_IP"] if "ZTS_NOTE" in values else "lifted") or "ok")
    snap.update(lifelines=["192.168.50.1"], lifelinesRead=True, stale=old.get("stale", False))
    monkeypatch.setattr(app.poller, "_snapshot", snap)
    monkeypatch.setattr(app.poller, "_blind", old.get("blind", False))
    new_router = {"action": "block", "ip": "10.20.30.1"}            # this PC moved, and the look after that failed
    got = client.post("/api/block", json=new_router, headers=headers)
    assert got.status_code == 409 and "router" in got.get_json()["error"] and made == []
    client.post("/api/block", json={**new_router, "action": "unblock"}, headers=headers)
    assert made == ["lifted"]


# --------------------------------------------------------------------- the very first look
def failed_first(monkeypatch, poller, how):
    def crash(**kwargs):
        raise RuntimeError("boom")
    if how == "crash":
        monkeypatch.setattr(core, "run_collector", crash)
        monkeypatch.setattr(poller, "_stop", type("Once", (), {
            "over": False, "is_set": lambda self: self.over, "wait": lambda self, s: setattr(self, "over", True)})())
        poller._loop()
    else:
        monkeypatch.setattr(core, "run_collector",
                            lambda **kwargs: {"ok": False, "fatal": "collector timed out after 90s", "errors": {}})
        poller._pass()


@pytest.mark.parametrize("how,why", [("fails", "timed out"), ("crash", "boom")])
def test_a_first_look_that_failed_is_said(sentinel, monkeypatch, how, why):
    monkeypatch.setattr(app, "poller", core.Poller())
    failed_first(monkeypatch, app.poller, how)
    state = look(*sentinel)
    assert not state["ok"] and not state["starting"] and why in state["fatal"]
    assert (state["threatLevel"], state["headline"]) == ("warning", app.FIRST_LOOK_FAILED)


def test_old_rules_are_not_called_read_after_an_audit_that_failed(monkeypatch, snap):
    audit, plain = dict(snap, auditPass=True, firewallRulesScanned=True), dict(snap, auditPass=False)
    plain.pop("firewallRulesScanned")
    passes = iter([audit, {"ok": False, "fatal": "timed out", "errors": {}}, plain, plain, audit])
    monkeypatch.setattr(core, "run_collector", lambda **kwargs: json.loads(json.dumps(next(passes))))
    poller, missing = core.Poller(firewall_rules_seconds=3600), []
    for turn in range(5):
        if turn in (1, 4):
            poller._fw_asked, poller._fw_tries = True, poller.RESCAN_TRIES
        poller._pass()
        missing.append(fwcheck.unchecked(poller.snapshot))
    # the failed look itself keeps showing the one before, marked as old
    assert missing == [[], [], ["the firewall rules"], ["the firewall rules"], []]


# ----------------------------------------------------------------------- temporary blocks
class Stubborn(FakeDll):
    refuse = 0

    def FwpmEngineClose0(self, engine):
        return self.refuse or super().FwpmEngineClose0(engine)


@pytest.fixture
def windows(monkeypatch):
    dll = Stubborn()
    monkeypatch.setattr(wfp, "_library", lambda: dll)
    return dll


def test_a_block_ends_on_time_although_the_pc_slept(windows, monkeypatch):
    monkeypatch.setattr(wfp, "WATCH_SECONDS", 0.1)
    slept = [0.0]
    blocks = wfp.Blocks(clock=lambda: time.monotonic() + slept[0])
    blocks.add(PEER, 3600)
    slept[0] = 8 * 3600.0                           # nobody asks: the page is closed
    end = time.monotonic() + LONG
    while windows.filters and time.monotonic() < end:
        time.sleep(0.02)
    assert windows.filters == {}


def test_a_block_that_windows_will_not_lift_stays_listed_and_is_tried_again(windows):
    now = [1000.0]
    blocks = wfp.Blocks(clock=lambda: now[0])
    blocks.add(PEER, 60)
    windows.fail["delete"], windows.refuse = 5, 5
    now[0] += 61
    assert blocks.active() == {PEER: 0.0} and "refused" in blocks.problem and windows.filters
    with pytest.raises(wfp.WfpError, match="still blocked"):
        blocks.close()
    responder = respond.Responder(blocks=blocks)
    with pytest.raises(respond.RespondError, match="refused"):
        responder.stop()
    assert responder.view(GOOD_LAYER)["blockProblem"] == blocks.problem
    windows.fail.clear()
    windows.refuse = 0
    assert blocks.active() == {} and blocks.problem == "" and windows.filters == {}


def test_blocks_of_a_filtering_service_that_went_away_are_gone(windows):
    blocks = wfp.Blocks()
    blocks.add(PEER, 60)
    windows.refuse = 1722                           # the RPC server is unavailable
    blocks.close()
    assert blocks.active() == {} and blocks.problem == ""


# ------------------------------------------------------------------- PowerShell is missing
def test_without_powershell_the_page_says_so_and_nothing_crashes(sentinel, snap, monkeypatch):
    client, headers = sentinel
    monkeypatch.setattr(app.poller, "_snapshot", snap)
    monkeypatch.setattr(block, "run_powershell", gone)
    monkeypatch.setattr(firewall, "run_powershell", gone)
    monkeypatch.setattr(app.blocker, "list_blocks", REAL_LIST)
    died = []
    monkeypatch.setattr(threading, "excepthook", died.append)
    monkeypatch.setattr(app, "_blocks", [{"ip": PEER, "enabled": True}])
    monkeypatch.setattr(app, "_blocks_known", True)
    look(client, headers)
    app._blocks_reader.join(LONG)
    state = look(client, headers)
    assert "could not be started" in state["errors"]["blocks"] and [b["ip"] for b in state["blocked"]] == [PEER]
    got = client.post("/api/block", json={"action": "unblock", "ip": PEER}, headers=headers)
    assert got.status_code == 400 and "nothing was changed" in got.get_json()["error"] and died == []
    monkeypatch.setattr(firewall, "_read_rules", REAL_READ)
    assert "could not be started" in firewall.snapshot(force=True)["error"]
    with pytest.raises(firewall.FirewallError, match="nothing was changed"):
        REAL_SWITCH("Demo-In", False, "")


REAL_LIST, REAL_READ, REAL_SWITCH = block.list_blocks, firewall._read_rules, firewall._switch_rule


# --------------------------------------------------------------- the clock was set back
def test_lists_are_read_again_after_the_clock_was_set_back(sentinel, snap, monkeypatch):
    client, headers = sentinel
    reads = []
    monkeypatch.setattr(app.poller, "_snapshot", snap)
    monkeypatch.setattr(app.blocker, "list_blocks", lambda: reads.append("blocks") or [])
    monkeypatch.setattr(app, "_blocks", [{"ip": PEER, "enabled": True}])
    monkeypatch.setattr(app, "_blocks_at", time.time() + 7200)
    monkeypatch.setattr(app, "_findings_at", time.time() + 7200)
    look(client, headers)
    app._blocks_reader.join(LONG)
    state = look(client, headers)
    assert reads and state["blocked"] == [] and state["findingsAgeSeconds"] == 0
    monkeypatch.setattr(firewall, "_read_rules", lambda names: reads.append("rules") or [])
    firewall._cache["at"] = time.time() + 7200
    firewall.snapshot()
    assert reads[-1] == "rules"


# ------------------------------------------------------------------------ the AI helper
def test_a_full_disk_does_not_empty_the_choice_of_ai(tmp_path, monkeypatch):
    monkeypatch.setattr(advisor, "CONFIG_PATH", tmp_path / "advisor.json")
    cfg = advisor.write_config("ollama")
    before = (tmp_path / "advisor.json").read_bytes()
    monkeypatch.setattr(core, "_atomic_write", full)
    with pytest.raises(advisor.AdvisorError, match="could not be saved"):
        advisor.switch_off(cfg)
    assert (tmp_path / "advisor.json").read_bytes() == before
    loop = advisor.Loop(dict(cfg))
    monkeypatch.setattr(advisor, "_api", lambda *args, **kwargs: {"ok": True, "wanted": advisor.OFF})
    loop.tick(0.0)
    assert loop.cfg["enabled"] is False and "on again after a restart" in loop.error


def test_an_ai_that_says_nothing_ends_in_time_with_everything_it_started(monkeypatch):
    child = "import time; time.sleep(30)"
    code = f"import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', {child!r}]); time.sleep(30)"
    began, used, real = time.monotonic(), [], core._run

    def run(*args, **kwargs):
        used.append(kwargs["cwd"])
        return real(*args, **kwargs)
    monkeypatch.setattr(core, "_run", run)
    with pytest.raises(advisor.AdvisorError, match="in time"):
        advisor._run_command({"command": [sys.executable, "-c", code], "timeout_seconds": 2}, "hi")
    assert time.monotonic() - began < 15
    assert used and not os.path.exists(used[0])     # nothing is left behind either


@pytest.mark.skipif(os.name != "nt", reason="permissions of Windows")
def test_an_ai_starts_in_an_empty_private_folder_that_does_not_name_the_account():
    code = ("import os, subprocess; here = os.getcwd(); print(here); print(os.listdir('.')); "
            "open('left.txt', 'w').close(); "
            "print(subprocess.run(['icacls', here], capture_output=True, text=True).stdout)")
    said = advisor._run_command({"command": [sys.executable, "-c", code], "timeout_seconds": 60}, "hi")
    folder, held, rights = said.split("\n", 2)
    assert held.strip() == "['.git']" and advisor.WORKPLACE in folder and not os.path.exists(folder.strip())
    assert os.environ["USERNAME"].lower() not in folder.lower()
    assert "Users:" not in rights and "Everyone" not in rights and "(I)" not in rights


def test_no_folder_no_question(monkeypatch):
    from ztmon import install

    def refused(*args):
        raise install.SetupError("access denied")
    monkeypatch.setattr(core, "_known_folder", lambda name: core.DATA)
    monkeypatch.setattr(install, "make_folder", refused)
    monkeypatch.setattr(core, "_run", lambda *args, **kwargs: pytest.fail("the AI was started"))
    with pytest.raises(advisor.AdvisorError, match="was not asked"):
        advisor._run_command({"command": [sys.executable], "timeout_seconds": 5}, "hi")


@pytest.mark.parametrize("name", ["info", "critical", "network", "INFO", "warning"])
def test_a_caller_named_like_a_word_of_ours_does_not_keep_the_ai_from_being_asked(monkeypatch, snap, name):
    event = {"key": "k", "severity": "critical", "kind": "failed-logon", "source": name, "detail": f"from {name}",
             "title": f"9 failed sign-in attempts from {name}", "meta": {"origin": "remote", "count": 9}}
    state = {**snap, "events": [event], "threatLevel": "critical", "counts": {"critical": 1}}
    monkeypatch.setattr(advisor, "_api", lambda port, path, *rest: state if path == "/api/state" else {"events": []})
    said, digest, red = advisor._picture(5055, "k")
    prompt = advisor._fit("", advisor._question(said, digest), digest, red)
    assert f"from {name}" not in prompt


# --------------------------------------------------------- a test of an AI nobody answered
def test_a_test_without_an_answer_replaces_the_good_result_from_before(sentinel, snap, monkeypatch):
    client, headers = sentinel
    monkeypatch.setattr(app.poller, "_snapshot", snap)
    yesterday = {"ok": True, "at": int(time.time()) - 86400, "error": ""}
    rows = [{"name": "claude", "state": "ready", "why": "", "test": yesterday}]
    seen = {"enabled": True, "preset": "claude", "ready": True, "choices": rows}
    client.post("/api/advisor/poll", json=seen, headers=headers)
    client.post("/api/advisor/test", json={"preset": "claude"}, headers=headers)
    app._advisor_test["at"] -= app.TEST_SECONDS + 1

    def shown():
        return next(c for c in look(client, headers)["advisor"]["choices"] if c["name"] == "claude")["test"]
    assert shown()["ok"] is False and "no answer" in shown()["error"]
    client.post("/api/advisor/poll", json=seen, headers=headers)            # the helper still tells of yesterday
    assert shown()["ok"] is False
    rows[0]["test"] = {"ok": True, "at": int(time.time()) + 5, "error": ""}
    client.post("/api/advisor/poll", json=seen, headers=headers)
    assert shown()["ok"] is True


@pytest.mark.parametrize("disk", ["works", "is full"])
def test_a_test_that_failed_or_never_ended_leaves_no_good_result_on_file(monkeypatch, disk):
    monkeypatch.setattr(advisor, "_api", lambda *args: {})
    helper = advisor.Loop(dict(advisor.DEFAULTS, port=5055))
    monkeypatch.setattr(advisor, "test_setup", lambda name: None)
    helper._try({"id": 1, "preset": "claude"})
    assert advisor.past_tests()["claude"]["ok"] is True
    if disk == "is full":
        monkeypatch.setattr(core, "_atomic_write", full)
    during = []

    def ends_badly(name):
        during.append(advisor.past_tests().get("claude", {}).get("ok"))
        return "it did not answer"
    monkeypatch.setattr(advisor, "test_setup", ends_badly)
    helper._try({"id": 2, "preset": "claude"})
    shown = next(row for row in helper.choices() if row["name"] == "claude")["test"]
    assert shown["ok"] is False and shown["error"] == "it did not answer"
    assert not during[0] and not advisor.past_tests().get("claude", {}).get("ok")       # what a restart finds


# ---------------------------------------------------------------- thousands at once
def test_thousands_of_connections_do_not_stop_the_watch_or_the_page(sentinel, snap, monkeypatch):
    client, headers = sentinel
    crowd = [finding(f"203.0.{i // 250}.{i % 250 + 1}", severity="warning") for i in range(3000)]
    began = time.process_time()                 # the work in it: a PC that stands still meanwhile is no fault
    app.responder.consider([*crowd, finding("198.51.100.200")], lambda ip: "")
    assert time.process_time() - began < 5
    cases = app.responder.view(GOOD_LAYER)["cases"]
    assert len(cases) <= respond.CASES_KEPT and "198.51.100.200" in {c["source"] for c in cases}
    monkeypatch.setattr(app.poller, "_snapshot", snap)
    monkeypatch.setattr(app, "_latest_events", crowd)
    state = look(client, headers)
    assert len(state["events"]) == app.ROWS_SHOWN and state["eventsLeftOut"] == 3000 - app.ROWS_SHOWN
    assert state["counts"]["warning"] == 3000
