"""Neither page may give an all-clear, or say "live", about something it has not read."""
import json
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest
import test_integration as e2e
from flask import Flask, jsonify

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


@pytest.mark.parametrize("module,view", [("sentinel_app", "api_state"), ("sessions_app", "api_sessions")])
def test_a_program_that_has_just_started_says_so_on_both_pages(module, view):
    """In a process of its own: what the other tests put in place would hide what is really there."""
    code = (f"import json, {module} as m\nwith m.app.test_request_context():\n"
            f"    d = m.{view}().get_json()\nprint(json.dumps([d['starting'], d.get('threatLevel')]))")
    got = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, encoding="utf-8",
                         errors="replace", timeout=120, check=True)
    assert json.loads(got.stdout.splitlines()[-1]) in ([True, "info"], [True, None])


@pytest.mark.parametrize("local,exposed", [
    (LAN_IP, True), (ZT_IP, True), ("0.0.0.0", True), ("::", True), ("fe80::1%7", True), ("198.51.100.4", True),
    ("127.0.0.1", False), ("127.0.0.53", False), ("::1", False), ("::ffff:127.0.0.1", False)])
def test_only_a_loopback_listener_is_local_only(sessions, snap, local, exposed):
    snap["tcp"] = [{"local": local, "lport": 139, "state": "Listen", "pid": 4}]
    assert sessions(snap)["listening"][0]["exposed"] is exposed


# ------------------------------------------------------------------------------ what is shown
# Each page as the program itself gives it, with the version and everything else that it puts in.
INDEX = {"sentinel.html": sentinel_app.index, "sessions.html": sessions_app.index}


def shown(page: str, answers: dict, tmp_path, monkeypatch) -> str:
    """The page as a real browser draws it, given these answers from the API."""
    app = Flask(__name__, template_folder=str(ROOT / "templates"), static_folder=str(ROOT / "static"))
    app.add_url_rule("/", "page", INDEX[page])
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
    assert "No alert right now" not in dom and "Nothing needs your attention" not in dom
    assert state["vpns"] == [] and "No other VPN detected" not in dom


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
    assert f'data-block="{OFF}"' in dom and f"{OFF} (blocks nothing now)" in dom
    assert f'data-block="{ON}"' not in dom and f"{ON} (blocks nothing now)" not in dom


@pytest.mark.integration
def test_the_sessions_page_says_that_a_reading_is_old_or_partial(sessions, snap, tmp_path, monkeypatch):
    old = sessions(dict(snap, elevated=True, stale=True, staleReason="collector timed out after 90s",
                        errors={"smb": "access denied"}))
    dom = shown("sessions.html", {"/api/sessions": old}, tmp_path, monkeypatch)
    assert 'id="foot-live">stale<' in dom and "collector timed out after 90s" in dom
    assert "<strong>smb</strong> (access denied)" in dom


@pytest.mark.integration
def test_the_sessions_page_is_not_green_when_connections_could_not_be_read(sessions, snap, tmp_path, monkeypatch):
    failed = sessions(dict(snap, elevated=False, errors={"tcp": "access denied"}))
    dom = shown("sessions.html", {"/api/sessions": failed}, tmp_path, monkeypatch)
    assert "Could not read the network connections" in dom and 'data-threat="warning"' in dom
    assert "<strong>tcp</strong> (access denied)" in dom        # also without administrator rights


def test_every_list_of_the_sessions_page_names_the_part_of_the_look_it_rests_on():
    """An empty one says something only if that part was read, so each names it as the collector does."""
    page = (ROOT / "static" / "sessions.js").read_text(encoding="utf-8")
    reported = set(re.findall(r"Note '(\w+)'", (ROOT / "ztmon" / "collect.ps1").read_text(encoding="utf-8")))
    empty, counts = re.findall(r'\bnone\((".*?)\)[,})]', page), re.findall(r"= count\((.*?)\);", page)
    set_apart = re.findall(r'\bset\("n-\w+", (.*?)\);', page)
    assert (len(empty), len(counts), len(set_apart)) == (8, 6, 3)
    for call in [*empty, *set_apart, *(c for c in counts if c != "v, part")]:
        assert call.rsplit(", ", 1)[1].strip('"') in reported, call


@pytest.mark.integration
@pytest.mark.parametrize("read", [True, False])
def test_the_sessions_page_says_nobody_only_of_what_was_read(sessions, snap, tmp_path, monkeypatch, read):
    parts = ("tcp", "smbSessions", "smbOpenFiles", "smbShares", "rdpLog", "logonSessions")
    state = sessions(dict(snap, elevated=True, tcp=[], errors={} if read else dict.fromkeys(parts, "busy")))
    dom = shown("sessions.html", {"/api/sessions": state}, tmp_path, monkeypatch)
    for words in ("No outbound connections.", "No established connections.", "Nothing is listening.",
                  "Nobody has a file-share session open.", "No files are held open remotely.",
                  "This PC offers no shares", "No remote desktop activity"):
        assert (words in dom) is read, words
    assert dom.count("Not known: this list could not be read.") == (0 if read else 8)
    for name in ("c-logons", "c-conns", "c-listen", "c-shares", "c-remote", "n-zt", "n-inet", "n-logon"):
        assert re.search(rf'id="{name}">([^<]*)<', dom).group(1) == ("0" if read else "\u2013"), name
    assert ("0 listening ports" in dom) is read and ("listening ports could not be read" in dom) is not read


@pytest.mark.integration
def test_the_page_names_what_it_could_not_check_and_a_notification_that_failed(sentinel, snap, tmp_path, monkeypatch):
    client, headers = sentinel
    snap.update(elevated=False, errors={"tcp": "access denied"})
    monkeypatch.setattr(sentinel_app.threat, "toast", lambda title, message: False)
    sentinel_app.threat._toast_report("t", "m")
    sentinel_app._on_snapshot(snap)
    monkeypatch.setattr(sentinel_app.poller, "_snapshot", snap)
    state = client.get("/api/state", headers=headers).get_json()
    dom = shown("sentinel.html", {"/api/state": state}, tmp_path, monkeypatch)
    assert "Could not check network connections, sign-ins and file sharing" in dom and 'data-threat="warning"' in dom
    assert "Partial" in dom and "not an all-clear" in dom and "No alert right now" not in dom
    assert "Windows notification could not be" in dom


def test_an_open_history_is_read_again_as_the_firewall_card_is():
    page = (ROOT / "static" / "sentinel.js").read_text(encoding="utf-8")
    assert 'pastKeep = () => { if ($("past").open && signedIn.due() && !document.hidden) loadPast(); };' in page
    assert "for (const keep of [fwKeep, pastKeep]) {\n    setInterval(keep, 60000);" in page
    assert "finally {\n      pastAsked = false;" in page            # else the first reading would be the last


def test_each_card_of_connections_is_told_when_they_could_not_be_read():
    page = (ROOT / "static" / "sentinel.js").read_text(encoding="utf-8")
    assert "noConns = unmade.connections || unmade.tcp, noNets = unmade.zerotier || unmade.zt;" in page
    assert "drawSchematic(state, noNets, noConns)" in page and "state.connectionsLeftOut,\n      noConns));" in page
    assert page.count('noConns ? "not known') == 2


def test_the_dashboard_knows_the_words_for_a_list_of_vpns_that_was_not_read_in_full(sentinel, snap, monkeypatch):
    client, headers = sentinel
    page = (ROOT / "static" / "sentinel.js").read_text(encoding="utf-8")
    [words] = re.findall(r"const noVpns = (\[.*?\])\.some", page)
    for part in ("vpnConnections", "netAdapters", "wireguardTunnels", "openvpnConfigs", "openvpnProcesses"):
        monkeypatch.setattr(sentinel_app.poller, "_snapshot", dict(snap, errors={part: "busy"}))
        state = client.get("/api/state", headers=headers).get_json()
        assert set(json.loads(words)) & set(state["unchecked"]), part
    absent = {"vpnConnections": "this edition of Windows has no built-in VPN client to list"}      # no failure
    monkeypatch.setattr(sentinel_app.poller, "_snapshot", dict(snap, errors=absent))
    state = client.get("/api/state", headers=headers).get_json()
    assert not set(json.loads(words)) & set(state["unchecked"])


@pytest.mark.integration
@pytest.mark.parametrize("read", [True, False])
def test_the_dashboard_says_nobody_only_of_what_was_read(sentinel, snap, tmp_path, monkeypatch, read):
    client, headers = sentinel
    snap.update(tcp=[], errors={} if read else {"tcp": "busy", "netAdapters": "busy"})
    monkeypatch.setattr(sentinel_app.poller, "_snapshot", snap)
    state = client.get("/api/state", headers=headers).get_json()
    assert state["zt"]["networks"] and not state["vpns"] and not state["ztConnections"]
    dom = shown("sentinel.html", {"/api/state": state}, tmp_path, monkeypatch)
    for words in ("Nobody is connected over ZeroTier", "quiet: no inbound connections", ">no traffic<",
                  "No other VPN detected on this PC."):
        assert (words in dom) is read, words
    assert ("not known: the connections could not be read" in dom) is not read
    assert dom.count("Not known: this list could not be made.") == (0 if read else 2)


@pytest.mark.integration
@pytest.mark.parametrize("errors, number", [({"zt": "busy"}, "\u2013"), ({}, "0")])
def test_no_number_of_zerotier_devices_where_zerotier_could_not_be_read(sentinel, snap, tmp_path, monkeypatch, errors,
                                                                        number):
    client, headers = sentinel
    snap.update(zt={"ok": False, "installed": True, "stopped": not errors, "networks": [], "peers": []}, errors=errors)
    monkeypatch.setattr(sentinel_app.poller, "_snapshot", snap)
    state = client.get("/api/state", headers=headers).get_json()
    dom = shown("sentinel.html", {"/api/state": state}, tmp_path, monkeypatch)
    assert re.findall(r'id="n-peers"[^>]*>([^<]*)<', dom) == [number]


@pytest.mark.integration
def test_a_zerotier_that_is_switched_off_is_no_fault(sentinel, snap, tmp_path, monkeypatch):
    client, headers = sentinel
    snap["zt"] = {"ok": False, "installed": True, "stopped": True, "networks": [], "peers": []}
    snap["ztInterfaces"] = []
    snap["firewallWideAllows"] = [{"rule": f"App {n}", "name": f"id-{n}", "profiles": ["Public"], "protocol": "Any",
                                   "package": f"S-1-15-2-{n}"} for n in range(3)]
    sentinel_app._on_snapshot(snap)
    monkeypatch.setattr(sentinel_app.poller, "_snapshot", snap)
    state = client.get("/api/state", headers=headers).get_json()
    assert state["zt"]["stopped"] is True and state["errors"] == {}
    dom = shown("sentinel.html", {"/api/state": state}, tmp_path, monkeypatch)
    assert "Partial" not in dom
    # and it says so where it can be seen: the class that hides the whole part is for a PC without ZeroTier
    (body,) = re.findall(r"<body[^>]*>", dom)
    (part,) = re.findall(r'<section class="schematic zt-only">.*?</section>', dom, re.S)
    assert "zt-stopped" in body and "zt-off" not in body and "ZeroTier is installed but switched off" in part
    css = (Path(sentinel_app.__file__).parent / "static" / "app.css").read_text(encoding="utf-8")
    assert ".zt-off .zt-only, .zt-stopped .zt-only:not(.schematic) { display: none; }" in css
    assert "3 firewall rules let one app each" in dom and "one app each</span>" in dom


@pytest.mark.integration
def test_the_page_does_not_say_that_nothing_is_trusted_when_the_list_cannot_be_read(sentinel, snap, tmp_path,
                                                                                    monkeypatch):
    client, headers = sentinel
    monkeypatch.setattr(sentinel_app.poller, "_snapshot", snap)
    core.ALLOWLIST.write_text('{"ips": ["203.0', encoding="utf-8")
    state = client.get("/api/state", headers=headers).get_json()
    dom = shown("sentinel.html", {"/api/state": state}, tmp_path, monkeypatch)
    assert "Not known: the trusted list could not be read" in dom and "Nothing is trusted yet" not in dom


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
    assert f"dana from {OFF}, not told" in dom and f'data-own="dana|{OFF}" data-own-action="deny"' in dom
    assert dom.count('data-own-action="deny"') == 1
