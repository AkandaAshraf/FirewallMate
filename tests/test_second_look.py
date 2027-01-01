"""Faults that an outside check found in the repairs for 2.0.1. Each test fails on the code it checked."""
import json
import re
import subprocess
import sys
import threading
from types import SimpleNamespace

import pytest
from test_evasion import conn, listen, logon
from test_first_use import config  # noqa: F401  (a fixture)
from test_powershell import powershell
from test_rights_keys_and_desktop import ROOT

import advisor
import sentinel_app as app
from conftest import PEER, ZT_IP
from ztmon import block, core, install, threat

windows = pytest.mark.skipif(sys.platform != "win32", reason="runs PowerShell")


# --------------------------------------------------------------- what is news
@windows
def test_nothing_found_is_no_error_in_any_language():
    said = json.loads(powershell("-File", str(ROOT / "tests" / "ps" / "no_events.ps1"), "-Repo", str(ROOT)))
    assert said == {"none": 0, "refused": "said", "real": True}


def test_a_note_that_becomes_a_warning_is_reported_again(snap):
    detector = threat.Detector(notify=False)
    seen = []
    detector._record = lambda fresh: seen.append([e["severity"] for e in fresh])
    snap["dynamicPortStart"] = 49152
    snap["tcp"] = [conn(ZT_IP, 3389, PEER, rport=443)]
    detector.analyse(snap)                          # nothing listens: either side may have opened it
    snap["tcp"].append(listen(3389))
    detector.analyse(snap)
    detector.analyse(snap)
    assert seen[0] == ["info"] and "critical" in seen[1] and seen[2] == []


def test_going_up_and_down_is_reported_once():
    detector, out = threat.Detector(notify=False), []
    for severity in ("warning", "critical", "warning", "critical", "info"):
        detector._emit(out, key="k", severity=severity, kind="x", title="t", detail="d")
    assert [bool(e.get("new")) for e in out] == [True, True, False, False, False]
    detector.forget("k")
    detector._emit(out, key="k", severity="info", kind="x", title="t", detail="d")
    assert out[-1].get("new")


def test_a_second_blindness_is_not_silent(snap, monkeypatch):
    monkeypatch.setattr(threat.Detector, "DARK_SECONDS", 0)
    detector = threat.Detector(notify=False)
    said = []
    detector._record = lambda fresh: said.extend(e["key"] for e in fresh if e["kind"] == "part-blind")
    for errors in ({"securityLog": "x"}, {}, {"securityLog": "x"}):
        snap["errors"] = errors
        for _ in range(detector.DARK_PASSES):
            detector.analyse(snap)
    assert said == ["sense:sign-ins"] * 2


def test_not_knowing_our_own_addresses_from_the_start_is_said(snap, monkeypatch):
    monkeypatch.setattr(threat.Detector, "DARK_SECONDS", 0)
    detector = threat.Detector(notify=False)
    snap["errors"] = {"localIps": "x"}
    for _ in range(detector.DARK_PASSES):
        found = detector.analyse(snap)
    assert "sense:this PC's addresses" in [e["key"] for e in found]


@pytest.mark.parametrize("row", [{"srcIp": "-", "logonType": "3", "remoteCaller": True},
                                 {"srcIp": "-", "logonType": "8", "process": "sshd.exe"}])
def test_trusting_an_account_covers_the_sign_in_on_the_page_without_an_address(snap, row, monkeypatch):
    snap["netLogons"] = [dict(logon("-", "sam"), **row)]
    monkeypatch.setattr(threat.time, "time", lambda: threat.event_epoch(snap["netLogons"][0]["time"]) + 60)
    core.save_allowlist({"ips": [], "users": ["sam"], "vpns": [], "own": []})
    threat.remember_sources("sam", snap)
    assert [e for e in threat.Detector(notify=False).analyse(snap) if e["kind"] == "remote-logon"] == []


def test_notifications_switched_on_again_clear_the_count(monkeypatch):
    monkeypatch.setattr(threat, "run_powershell", lambda *a, **k: SimpleNamespace(returncode=0, stdout=""))
    threat._toast_state.update(failed=3, off="notifications are switched off")
    threat.check_notifications()
    assert threat.toast_problem() is None
    threat._toast_state.update(failed=3, off="")            # failed for another reason: still said
    threat.check_notifications()
    assert "last 3" in threat.toast_problem()


def test_an_older_history_that_cannot_be_read_does_not_hide_the_newer(monkeypatch):
    core.append_event({"key": "a", "severity": "critical", "kind": "x", "title": "newer", "detail": "", "ts": "2026"})
    tail = core._tail

    def held(path, limit):
        if path.name.endswith(".1"):
            raise PermissionError(13, "in use")
        return tail(path, limit)
    with monkeypatch.context() as today:
        today.setattr(core, "_tail", held)
        assert [e["title"] for e in core.read_events()] == ["newer"]
        assert "cannot read the alert history" in core.storage_error()
    core.read_events()


def test_alerts_that_cannot_be_read_are_told_also_when_the_notes_can_be(sentinel, monkeypatch):
    client, headers = sentinel
    for severity in ("critical", "info"):
        core.append_event({"key": severity, "severity": severity, "kind": "x", "title": severity, "detail": "",
                           "ts": "2026"})
    tail = core._tail

    def held(path, limit):
        if path == core.ALERTS_LOG:
            raise PermissionError(13, "in use")
        return tail(path, limit)

    def asked(which):
        got = client.get(f"/api/events?severity={which}", headers=headers).get_json()
        return [e["title"] for e in got["events"]], got["unread"]

    def told():
        return client.get("/api/state", headers=headers).get_json()["errors"].get("storage", "")
    with monkeypatch.context() as today:
        today.setattr(core, "_tail", held)
        assert asked("critical,warning") == ([], ["alerts"])
        assert asked("info") == (["info"], [])                  # as the page asks: one after the other
        assert "cannot read the alert history (alerts.jsonl)" in told()
    assert asked("info") == (["info"], []) and "cannot read" in told()      # nobody has looked at that file again
    assert asked("critical,warning") == (["critical"], []) and "cannot read" not in told()
    page = (core.ROOT / "static" / "sentinel.js").read_text(encoding="utf-8")
    assert "got.unread.forEach((what) => unread.add(what));" in page
    assert '(unread.size ? PAST_UNREAD : `<div class="empty">Nothing was found in the last 7 days.' in page


# -------------------------------------------------------------- the AI's one word
@pytest.mark.parametrize("line,blocks", [
    ("UNSURE: no", True), ("unsure: No.", True), ("**UNSURE:** yes", False), ("UNSURE : yes", False),
    ("UNSURE: maybe", False), ("", False), ("UNSURE: no\nUNSURE: yes", False), ("- UNSURE: yes", False),
    ("UNSURE: no idea", False)])
def test_only_an_answer_that_says_it_is_sure_blocks(line, blocks):
    reply = f"CHOICE: block_day\nWHY: x\n{line}"
    assert advisor.sure(reply) is blocks and advisor.unclear(reply) is not blocks


def test_a_test_counts_only_for_the_command_that_was_tried(config, monkeypatch):  # noqa: F811
    path = advisor._tests_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    old = {"ok": True, "at": 1, "error": None}
    path.write_text(json.dumps({"claude": old, "codex": old, "agy": old}), encoding="utf-8")
    assert set(advisor.past_tests()) == {"agy"}             # the commands of the other two are new
    advisor.Loop(dict(advisor.DEFAULTS))._keep("claude", old)
    assert advisor.past_tests()["claude"]["ok"] is True
    monkeypatch.setitem(advisor.PRESETS, "claude", {"provider": "command", "command": ["claude", "--other"]})
    assert "claude" not in advisor.past_tests()


@pytest.mark.parametrize("name,secret", [
    ("AWS_ACCESS_KEY_ID", True), ("GITHUB_PAT", True), ("API_KEY_WORK", True), ("MY_TOKEN_2", True),
    ("MYSQL_PWD", True), ("DBPWD", True), ("BORG_PASSPHRASE", True), ("REDISCLI_AUTH", True), ("BW_SESSION", True),
    ("DOCKER_AUTH_CONFIG", True), ("NPM_CONFIG__AUTH", True), ("SITE_COOKIE", True), ("COOKIES", True),
    ("SENTRY_DSN", True), ("AZURE_STORAGE_CONNECTION_STRING", True), ("ConnectionStrings__Default", True),
    ("SQLCONNSTR_main", True), ("SESSIONNAME", False), ("GIT_AUTHOR_NAME", False), ("AUTHORITY", False),
    ("HTTPS_PROXY", False), ("NO_PROXY", False), ("CLAUDE_CONFIG_DIR", False), ("CODEX_HOME", False),
    ("APPDATA", False), ("TEMP", False), ("SystemRoot", False), ("ComSpec", False),
    ("PATH", False), ("PATHEXT", False), ("USERPROFILE", False), ("KEYBOARD", False), ("COMPUTERNAME", False)])
def test_what_is_a_key_by_its_name(name, secret):
    assert bool(advisor._SECRET.search(name)) is secret


# ------------------------------------------------------------------- blocks and state
def test_two_changes_to_the_block_rules_never_run_at_once(monkeypatch):
    inside, most, gate = [], [], threading.Event()

    def slow(*args, **kwargs):
        inside.append(1)
        most.append(len(inside))
        gate.wait(0.2)
        inside.pop()
        return SimpleNamespace(returncode=0, stdout="ok", stderr="")
    monkeypatch.setattr(block, "run_powershell", slow)
    threads = [threading.Thread(target=act, args=("203.0.113.9",)) for act in (block.block, block.unblock) * 2]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert most == [1] * 4


def test_the_list_is_read_again_when_a_block_failed_half_way(sentinel, snap, monkeypatch):
    client, headers = sentinel
    monkeypatch.setattr(app.poller, "_snapshot", snap)

    def fail(*args, **kwargs):
        raise block.BlockError("Windows did not keep the block rule as it was made")
    monkeypatch.setattr(app.blocker, "block", fail)
    monkeypatch.setattr(app.blocker, "list_blocks", lambda: [{"ip": "203.0.113.9", "rule": "x", "enabled": True}])
    reply = client.post("/api/block", headers=headers, json={"action": "block", "ip": "203.0.113.9"})
    assert reply.status_code == 400
    assert [b["ip"] for b in app._blocked_cache()] == ["203.0.113.9"]


@windows
@pytest.mark.parametrize("used", [True, False])
def test_keys_made_new_do_not_bring_the_old_state_back(tmp_path, monkeypatch, used):
    data, old = tmp_path / "new", tmp_path / "old"
    data.mkdir()
    old.mkdir()
    if used:
        (data / install.KEY).write_text("k" * 40, encoding="ascii")
    copied = []
    monkeypatch.setattr(install, "locked", lambda path: True)
    monkeypatch.setattr(install, "set_locked", lambda path, sid: None)
    monkeypatch.setattr(install, "read_by_others", lambda path, sid: True)
    monkeypatch.setattr(install, "copy_old_state", lambda a, b: copied.append(1) or 0)
    install.prepare_state(data, old, "S-1-5-21-1-2-3-1001", in_use=False)
    assert bool(copied) is not used and not (data / install.KEY).exists()


def test_setup_asks_whether_the_folder_was_used_before_it_takes_the_keys_away():
    text = (ROOT / "setup.ps1").read_text(encoding="ascii")
    part = text[text.index("# --- state folder"):]
    assert part.index("$used =") < part.index("Remove-Keys $dataDir") < part.index("if (-not $used)")
    assert text.count("\n        Show-WhatStays") == 2       # with and without -Purge


@windows
@pytest.mark.parametrize("name", ["harden.ps1", "restart.ps1"])
def test_an_error_in_a_window_of_its_own_waits_to_be_read(tmp_path, name):
    text = (ROOT / name).read_text(encoding="ascii")
    trap = re.search(r"^trap \{.*?^\}", text, re.S | re.M)[0]
    assert text.count("'-OwnWindow'") == 1
    script = tmp_path / "x.ps1"
    script.write_text("param([switch]$OwnWindow)\n$ErrorActionPreference='Stop'\n"
                      "function Read-Host($text) { 'waited' }\n" + trap.replace("$null = ", "")
                      + "\nthrow 'the reason'\n", encoding="ascii")
    done = subprocess.run([core.POWERSHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script),
                           "-OwnWindow"], capture_output=True, encoding="utf-8", errors="replace", timeout=120)
    assert "the reason" in done.stdout and "waited" in done.stdout and done.returncode == 1
