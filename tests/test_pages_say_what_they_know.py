"""Neither page may give an all-clear, or say "live", about something it has not read."""
import json
import re
import shutil
import sys
import threading
import time
from pathlib import Path

import pytest
import test_integration as e2e
from flask import Flask, jsonify, render_template

import sentinel_app
import sessions_app
from conftest import LAN_IP, ZT_IP
from ztmon import core, web

ROOT = Path(__file__).resolve().parent.parent
OFF, ON = "203.0.113.9", "203.0.113.10"


@pytest.fixture
def sessions(monkeypatch):
    """What /api/sessions answers for a given snapshot."""
    def answer(snap):
        monkeypatch.setattr(sessions_app.poller, "_snapshot", snap)
        with sessions_app.app.test_request_context():       # who may ask is tested elsewhere
            return sessions_app.api_sessions().get_json()
    return answer


# ------------------------------------------------------------------ what is sent to the page
def test_no_all_clear_before_the_first_look(sentinel, snap, monkeypatch):
    client, headers = sentinel
    state = client.get("/api/state", headers=headers).get_json()
    assert state["threatLevel"] == "info" and state["headline"] == "Not checked yet"
    monkeypatch.setattr(sentinel_app.poller, "_snapshot", snap)
    state = client.get("/api/state", headers=headers).get_json()
    assert state["threatLevel"] == "clear" and state["headline"] == "Nothing needs your attention"


def test_the_sessions_page_is_told_that_a_reading_is_old(sessions, snap, monkeypatch):
    now = sessions(snap)
    assert now["stale"] is False and now["staleReason"] is None and now["ageSeconds"] is None
    monkeypatch.setattr(sessions_app.poller, "_last_good", time.time() - 300)
    old = sessions(dict(snap, stale=True, staleReason="collector timed out after 90s"))
    assert old["stale"] is True and "timed out" in old["staleReason"] and 299 <= old["ageSeconds"] <= 330


@pytest.mark.parametrize("local,exposed", [
    (LAN_IP, True), (ZT_IP, True), ("0.0.0.0", True), ("::", True), ("fe80::1%7", True), ("198.51.100.4", True),
    ("127.0.0.1", False), ("127.0.0.53", False), ("::1", False), ("::ffff:127.0.0.1", False)])
def test_only_a_loopback_listener_is_local_only(sessions, snap, local, exposed):
    snap["tcp"] = [{"local": local, "lport": 139, "state": "Listen", "pid": 4}]
    assert sessions(snap)["listening"][0]["exposed"] is exposed


# ------------------------------------------------------------------------------ what is shown
def shown(page: str, answers: dict, tmp_path, monkeypatch) -> str:
    """The page as a real browser draws it, given these answers from the API."""
    if not e2e._browsers():
        found = [b for b in map(shutil.which, ("chromium", "google-chrome", "chrome")) if b]
        monkeypatch.setattr(e2e, "_browsers", lambda: found)
        if sys.platform == "linux":         # in a container the browser cannot make its own sandbox
            monkeypatch.setattr(e2e, "BROWSER_FLAGS", [*e2e.BROWSER_FLAGS, "--no-sandbox"])
    app = Flask(__name__, template_folder=str(ROOT / "templates"), static_folder=str(ROOT / "static"))
    app.add_url_rule("/", "page", lambda: render_template(page))
    for path, answer in answers.items():
        app.add_url_rule(path, path, lambda answer=answer: jsonify(answer))
    sock = web.listen_socket(0)
    port = sock.getsockname()[1]
    threading.Thread(target=web.serve, args=(app, port, sock), daemon=True).start()
    dom, log = e2e.render(f"http://127.0.0.1:{port}/", tmp_path / "profile")
    assert "Uncaught" not in log, log
    return re.sub(r"\s+", " ", dom)


@pytest.mark.integration
def test_the_sentinel_page_before_the_first_look(sentinel, tmp_path, monkeypatch):
    client, headers = sentinel
    state = client.get("/api/state", headers=headers).get_json()
    dom = shown("sentinel.html", {"/api/state": state}, tmp_path, monkeypatch)
    assert "Not checked yet" in dom and "has not been checked yet" in dom
    assert "Nothing suspicious is reaching into this PC" not in dom and "Nothing needs your attention" not in dom
    assert state["vpns"] == [] and "No other VPN detected on this PC." in dom


@pytest.mark.integration
def test_a_block_rule_that_is_off_is_not_shown_as_a_block(sentinel, snap, tmp_path, monkeypatch):
    client, headers = sentinel
    monkeypatch.setattr(sentinel_app.poller, "_snapshot", snap)
    monkeypatch.setattr(sentinel_app, "_latest_events", [
        {"key": ip, "severity": "critical", "kind": "zt-inbound", "title": "t", "detail": "d", "source": ip}
        for ip in (OFF, ON)])
    monkeypatch.setattr(sentinel_app.blocker, "list_blocks",
                        lambda: [{"ip": OFF, "enabled": False}, {"ip": ON, "enabled": True}])
    state = client.get("/api/state", headers=headers).get_json()
    dom = shown("sentinel.html", {"/api/state": state}, tmp_path, monkeypatch)
    assert f'data-block="{OFF}"' in dom and f"{OFF} (rule is off)" in dom
    assert f'data-block="{ON}"' not in dom and f"{ON} (rule is off)" not in dom


@pytest.mark.integration
def test_the_sessions_page_says_that_a_reading_is_old_or_partial(sessions, snap, tmp_path, monkeypatch):
    old = sessions(dict(snap, elevated=True, stale=True, staleReason="collector timed out after 90s",
                        errors={"smb": "access denied"}))
    dom = shown("sessions.html", {"/api/sessions": old}, tmp_path, monkeypatch)
    assert 'id="foot-live">stale<' in dom and "collector timed out after 90s" in dom
    assert "<strong>smb</strong> (access denied)" in dom


@pytest.mark.integration
def test_the_page_asks_which_addresses_of_a_trusted_account_are_yours(sentinel, snap, tmp_path, monkeypatch):
    client, headers = sentinel
    monkeypatch.setattr(sentinel_app.poller, "_snapshot", snap)
    core.save_allowlist({"users": ["dana"], "own": [f"dana|{ON}"]})
    (core.DATA / "trusted_sources.json").write_text(json.dumps({"accounts": {"dana": [OFF, ON]}}), encoding="utf-8")
    state = client.get("/api/state", headers=headers).get_json()
    dom = shown("sentinel.html", {"/api/state": state}, tmp_path, monkeypatch)
    assert "1 to check" in dom and f'data-own="dana|{OFF}" data-own-action="add"' in dom
    assert f'data-own="dana|{ON}" data-own-action="remove"' in dom
