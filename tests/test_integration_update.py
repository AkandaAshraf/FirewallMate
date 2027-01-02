"""End to end, second part: what a user of 2.0.0, 2.1.0, 2.1.1 or 2.3.0 finds after the update, and
what is left of it when files are damaged, held by another program, or the
program is ended in the middle.

The program runs as a real process with its own port and folders, reached over
real HTTP. Windows is a pretend one (tests/staged_app.py), so blocks, firewall
rules, notifications and remote-control programs can be tried without touching
this PC; one test starts the program as it is, on a state folder of 2.0.0.
test_integration_actions.py has what is done on the page, test_integration.py the
rest. They may run side by side.
Skip with:  pytest -m "not integration"
"""
import contextlib
import json
import os
import threading
from pathlib import Path

import demo
import pytest
from patience import says
from staged_app import Stage
from staging import ANYDESK, FOR_THE_AI, KEY, LEFT, OFF_IN_2_0_0, OLD, Staged, leave, leave_2_0_0, leave_old, until
from stand_in import Stranger, http, nonce_of
from test_integration import KEY_HEADER, Dashboard

from ztmon import web

pytestmark = [pytest.mark.integration,
              pytest.mark.skipif(os.name != "nt", reason="the dashboards only run on Windows")]

CHANGES = ("block", "unblock", "switch", "services", "end")
ADDED = {"mistaken", "moment"}


def history_of(dash) -> list[dict]:
    """Its history as it is in the files. What the page adds to a line, its moment and whether it was a false alarm,
    is left out."""
    rows = dash.json("/api/events?limit=500")[1]["events"]
    assert all(row.keys() >= ADDED for row in rows)
    return [{k: v for k, v in row.items() if k not in ADDED} for row in rows]


# ------------------------------------------------------------- after the update
@pytest.mark.parametrize("mode", ["auto", "ask", "advise"])
@pytest.mark.parametrize("version", LEFT)
def test_an_update_loses_nothing_and_switches_nothing_on(start, tmp_path, version, mode):
    old = leave_old(tmp_path, version, respond={"mode": mode})
    dash = start()
    state = dash.ready()
    assert dash.key == KEY and dash.request("/api/state", key=True)[0] == 200
    assert dash.request(dash.sign_in_url().replace(dash.base, ""))[0] == 302
    assert state["errors"] == {} and state["notify"] is True
    # what the owner chose
    later = version != "2.0.0"
    assert state["checkAfter"]["seconds"] == (10 if later else 20)
    assert (state["lists"]["on"], state["lists"]["asked"]) == (later, later)
    assert [(r["tool"], r["read"]) for r in state["remote"]["stopped"]] == ([("anydesk", True)] if later else [])
    assert state["response"]["mode"] == mode and state["response"]["proven"] == old["respond.json"]["proven"]
    assert {k: state["allowlist"][k] for k in ("ips", "users", "vpns", "own")} == {
        k: old["allowlist.json"][k] for k in ("ips", "users", "vpns", "own")}
    assert state["accountAddresses"] == [{"account": "desktop-demo\\sam", "ip": demo.LAN_PEER, "yours": True,
                                          "quiet": False}]
    assert state["hidden"] == [] and state["remote"]["running"] == []
    # what it had learned and written down
    assert state["response"]["baseline"] == {"learning": False, "secondsLeft": 0, "peers": 2}
    history = history_of(dash)
    assert len(old["history"]) > 9 and all(row in history for row in old["history"])
    groups = dash.json("/api/connections")[1]["groups"]
    judged = {(g["direction"], g["program"], g["port"]) for g in groups if (g["verdict"] or {}).get("by") == "Codex"}
    assert judged == {(g["direction"], g["program"], g["port"]) for g in old["flows.json"]["groups"]}
    # the files behind them are still known, so nobody is asked about them once more
    assert {f["product"] for g in groups for f in g["files"]} == ({"Example Program"} if later else set())
    assert not later or not [g for g in groups if g["verdict"]["by"] == "Codex" and g["old"]]
    # nothing was changed in Windows, and the rule the old version switched off can be switched on again
    assert dash.did(*CHANGES) == [] and state["blocked"] == []
    [off] = dash.json("/api/firewall")[1]["off"]
    assert (off["name"], off["canSwitchOn"]) == (OFF_IN_2_0_0, True)
    assert dash.say("/api/firewall", action="on", name=OFF_IN_2_0_0)[0] == 200
    assert [(r["name"], r["on"]) for r in dash.did(*CHANGES)] == [(OFF_IN_2_0_0, True)]
    # every file is still there, beside a key for the AI helper that is not the owner's
    names = {p.name for p in dash.data.iterdir()}
    assert names >= {n for n in LEFT[version] if n not in FOR_THE_AI} and not [n for n in names if "damaged" in n]
    assert web.load_or_create_key(dash.data / "helper.key") != KEY


def test_the_ai_that_was_chosen_in_2_0_0_and_what_it_cost_are_kept(start, tmp_path):
    held = leave_2_0_0(tmp_path)
    dash = start()
    dash.ready()
    path = leave(tmp_path, "advisor.json", json.dumps({**held["advisor.json"], "port": dash.port}))
    start(script="advisor.py")
    seen = until(lambda: (now := dash.state()["advisor"])["spend"] and now, 20, "the AI helper")
    assert (seen["enabled"], seen["preset"], seen["backup"]) == (True, "claude-api", "ollama")
    old = held["claude-spend.json"]
    assert seen["spend"] == {"day": sum(old["hours"].values()), "month": sum(old["hours"].values()),
                             "dayLimit": old["dayLimit"], "monthLimit": old["monthLimit"]}
    assert seen["spend"]["month"] > 0 and "no Claude API key" in seen["standin"]    # the key is not among these files
    assert json.loads(path.read_text(encoding="utf-8")) == {**held["advisor.json"], "port": dash.port}


def test_the_program_as_it_is_starts_on_a_state_folder_of_2_0_0(tmp_path):
    """No pretend Windows here: the real collector, which only reads."""
    old = leave_2_0_0(tmp_path)
    dash = Dashboard("sentinel_app.py", "/api/state", tmp_path / "state")
    try:
        state = dash.wait_until_ready()
        history = history_of(dash)
    finally:
        dash.stop()
    assert dash.key == KEY and "storage" not in state["errors"]
    assert state["allowlist"]["ips"] == old["allowlist.json"]["ips"]
    assert state["allowlist"]["own"] == old["allowlist.json"]["own"]
    assert state["response"]["baseline"]["learning"] is False and state["response"]["mode"] in ("auto", "ask")
    assert all(row in history for row in old["history"])


# ---------------------------------------------------------- how often it checks
def test_the_pause_that_was_chosen_is_kept_across_a_restart_and_followed(start):
    dash = start()
    assert dash.ready()["checkAfter"]["seconds"] == 20
    for wrong in (0, 1, 7, -5, 5.0, 61, 3600, "5", True, None, [5], {"seconds": 5}):
        assert dash.say("/api/check-after", seconds=wrong)[0] == 400, wrong
    assert dash.state()["checkAfter"]["seconds"] == 20 and not (dash.data / "settings.json").exists()

    for seconds in (5, 10):
        assert dash.say("/api/check-after", seconds=seconds)[0] == 200
        dash.end()
        before = len(dash.did("look"))
        dash = start(port=dash.port)                    # the same port, at once
        assert dash.ready()["checkAfter"]["seconds"] == seconds
        dash.checks(2)
        rows = dash.did("look", "looked")[2 * before:]
        rests = [b["at"] - a["at"] for a, b in zip(rows[1::2], rows[2::2], strict=False)]
        # never shorter; on a slow PC longer, but not each time as long as with the next choice
        assert len(rests) >= 2 and min(rests) >= seconds - 0.2 and min(rests) < 2 * seconds, rests
    assert json.loads((dash.data / "settings.json").read_text(encoding="utf-8"))["checkAfter"] == 10


# ------------------------------------------- state that is damaged, or held by another program
BLOCKED = "203.0.113.9"


def leave_everything(folder: Path) -> dict[str, Path]:
    """A state folder with every file this version keeps, each saying what matters. Without the key: name -> file."""
    leave_2_0_0(folder)
    leave(folder, "settings.json", json.dumps({"notify": True, "hidden": {}, "checkAfter": 5}))
    leave(folder, "helper.key", "h" * 43)
    leave(folder, "remote-tools.json", json.dumps({"mine": [], "stopped": {"anydesk": {"at": 5, "read": True}}}))
    Stage(folder).write("blocks.json", {f"FirewallMate Block {BLOCKED}": {"ip": BLOCKED, "note": "by hand"}})
    found = {p.name: p for p in (folder / "state").iterdir() if p.name != "api.key"}
    assert set(found) == {n for n in OLD if n not in FOR_THE_AI} | {"settings.json", "helper.key", "remote-tools.json"}
    return found


@contextlib.contextmanager
def held(*paths: Path):
    """Open them the way no other program can open them meanwhile."""
    import _winapi
    handles = [_winapi.CreateFile(str(path), _winapi.GENERIC_READ, 0, 0, _winapi.OPEN_EXISTING, 0, 0) for path in paths]
    try:
        yield
    finally:
        for handle in handles:
            _winapi.CloseHandle(handle)


def harm(how: str, *paths: Path):
    if how == "held":
        return held(*paths)
    for path in paths:
        path.write_bytes(path.read_bytes()[:path.stat().st_size // 2] if how == "cut off" else b"")
    return contextlib.nullcontext()


def nothing_is_more_open(dash: Staged) -> dict:
    """However little it knows: it watches, answers, blocks and trusts nobody by itself, and changes no rule."""
    state = dash.state()
    assert state["ok"] and state["response"]["mode"] != "auto" and state["response"]["blocks"] == []
    assert not any(state["allowlist"][k] for k in ("ips", "users", "vpns", "own"))
    assert state["notify"] is True and state["hidden"] == []
    assert {"zt-inbound", "failed-logon"} <= {e["kind"] for e in state["events"] if e["severity"] == "critical"}
    assert [b["ip"] for b in state["blocked"]] == [BLOCKED]
    assert dash.did("block", "unblock", "switch") == []
    assert dash.request("/api/state")[0] == 401 and dash.request("/api/state", headers={KEY_HEADER: ""})[0] == 401
    return state


@pytest.mark.parametrize("how", ["cut off", "empty", "held"])
def test_state_that_cannot_be_read_at_the_start_is_said_and_opens_nothing(start, stage, tmp_path, how):
    files = leave_everything(tmp_path)
    stage.write("programs.json", {77: ANYDESK})
    then = {name: path.read_bytes() for name, path in files.items()}
    with harm(how, *files.values()):
        dash = start("--interval", "5")
        dash.ready()
        dash.checks()
        said = nothing_is_more_open(dash)["errors"]
        rules = dash.json("/api/firewall")[1]
        assert rules["off"] == [] and (rules["recordError"] or rules["error"])
        assert dash.say("/api/firewall", action="on", name=OFF_IN_2_0_0)[0] == 400
        # whoever is at the PC hears of a program that was to be kept closed
        assert [r["tool"] for r in dash.state()["remote"]["running"]] == ["anydesk"]
        assert any("AnyDesk" in toast["title"] for toast in dash.did("toast"))
        assert "trusted list" in said["trusted"]
        for what in ("trusted-addresses", "what is normal here", "list of connections", "response settings",
                     "remote-control programs", "the settings", *(["AI helper's key", "alert history"]
                                                                  if how == "held" else [])):
            assert what in said["storage"], what
        # a click still counts, but never as if everything else had been empty
        assert dash.say("/api/allowlist", action="add", bucket="ips", value="203.0.113.77")[0] == 409
        assert dash.say("/api/respond", action="approve", id="x")[0] == 400
        assert dash.did("end") == []
        if how != "held":
            return
    # the other program lets go: what the owner had chosen counts again, and nothing was lost
    until(lambda: dash.state()["response"]["mode"] == "auto", 20, "the response mode")
    until(lambda: dash.did("end"), 20, "the order to keep AnyDesk closed")
    state = until(lambda: (s := dash.state())["response"]["baseline"]["learning"] is False and s, 20, "what is normal")
    assert state["allowlist"]["ips"] == [demo.PEER_WEB] and state["allowlist"]["own"]
    until(lambda: [r["name"] for r in dash.json("/api/firewall?fresh=1")[1]["off"]] == [OFF_IN_2_0_0], 20, "the rule")
    for name in ("allowlist.json", "firewall-off.json", "settings.json", "helper.key"):
        assert files[name].read_bytes() == then[name], name
    old = [json.loads(line) for line in then["alerts.jsonl"].splitlines()]
    history = history_of(dash)
    assert all(row in history for row in old)


@pytest.mark.parametrize("how", ["cut off", "empty", "held"])
def test_state_that_goes_bad_while_it_runs_opens_nothing_either(start, stage, tmp_path, how):
    files = leave_everything(tmp_path)
    dash = start("--interval", "5")
    assert dash.ready()["response"]["mode"] == "auto"
    dash.checks()                                           # everything was read by now
    stage.write("programs.json", {77: ANYDESK})
    with harm(how, *files.values()):
        until(lambda: dash.did("end"), 20, "AnyDesk is still kept closed: that is known without the file")
        state = dash.checks(2)
        assert state["ok"] and not any(state["allowlist"][k] for k in ("ips", "users", "vpns", "own"))
        assert state["notify"] is True and state["response"]["blocks"] == [] and state["errors"]["storage"]
        assert "trusted list" in state["errors"]["trusted"]
        assert dash.did("block", "unblock", "switch") == []
        assert dash.say("/api/allowlist", action="add", bucket="ips", value="203.0.113.77")[0] == 409
        # the button that stops everything works in any case
        assert dash.say("/api/respond", action="stop")[0] in (200, 400) and dash.state()["response"]["mode"] == "advise"
    if how == "held":                                       # and is written down as soon as that can be done
        def written() -> bool:
            with contextlib.suppress(PermissionError):      # just while the new file takes the place of the old one
                return json.loads(files["respond.json"].read_text(encoding="utf-8"))["mode"] == "advise"
            return False
        until(written, 20, "the mode")
        assert dash.state()["allowlist"]["ips"] == [demo.PEER_WEB]
    dash.end()
    again = start("--interval", "5", port=dash.port).ready()
    assert again["response"]["mode"] == "advise" and again["ok"]


@pytest.mark.parametrize("how", ["cut off", "empty", "held"])
def test_an_access_key_that_cannot_be_read_never_leaves_the_page_open(start, tmp_path, how):
    leave_2_0_0(tmp_path)
    key = tmp_path / "state" / "api.key"
    with harm(how, key):
        dash = start("--interval", "5")
        until(lambda: dash.did("looked"), 30, "it watches, with or without a key")
        if how == "held":                                   # no page rather than one without a key
            with pytest.raises(OSError):
                dash.request("/api/state", timeout=3)
    dash.ready()
    assert (dash.key == KEY) is (how == "held") and len(dash.key) >= 43
    for wrong in ("", KEY[:21], "wrong" * 9, *([KEY] if how != "held" else [])):
        assert dash.request("/api/state", headers={KEY_HEADER: wrong})[0] == 401, wrong


# ------------------------------------------------------------- ended in the middle
@pytest.mark.parametrize("name,path,body", [
    ("settings.json", "/api/check-after", {"seconds": 60}),
    ("allowlist.json", "/api/allowlist", {"action": "add", "bucket": "ips", "value": "203.0.113.77"}),
    ("respond.json", "/api/respond", {"action": "mode", "mode": "ask"}),
    ("firewall-off.json", "/api/firewall", {"action": "off", "name": "DemoAllowPing4"}),
    ("remote-tools.json", "/api/remote", {"action": "undo", "tool": "anydesk"})])
def test_ended_in_the_middle_of_a_write_the_old_state_is_whole(start, stage, tmp_path, name, path, body):
    files = leave_everything(tmp_path)
    dash = start()
    dash.ready()
    before = files[name].read_bytes()
    stage.write("hold.json", name)

    def click():
        with contextlib.suppress(OSError, ValueError):          # nobody ever answers
            dash.say(path, **body)
    threading.Thread(target=click, daemon=True).start()
    until(lambda: dash.did("half-written"), 20, "the write")
    dash.end()
    assert files[name].read_bytes() == before
    assert dash.did("switch") == []                             # noted first, then switched: never the other way round
    stage.write("hold.json", None)
    dash = start(port=dash.port)
    state = dash.ready()
    assert state["errors"] == {} and state["response"]["mode"] == "auto" and state["checkAfter"]["seconds"] == 5
    assert state["allowlist"]["ips"] == [demo.PEER_WEB]
    assert dash.say(path, **body)[0] == 200 and files[name].read_bytes() != before


def test_ended_in_the_middle_of_a_check_it_starts_again_at_once_and_only_once(start, stage, tmp_path):
    leave_everything(tmp_path)
    stage.write("look-takes.json", 60)
    dash = start()
    until(lambda: dash.did("look"), 20, "a check that has begun")
    assert dash.did("looked") == []
    dash.end()
    stage.write("look-takes.json", 0)
    again = start(port=dash.port)
    assert again.ready(20)["errors"] == {}
    lookers = {row["pid"] for row in again.did("look")}
    second = start(port=dash.port)
    assert second.proc.wait(20) == 0 and "already running" in second.said()
    # the second one never looked at anything
    assert {row["pid"] for row in again.did("look")} == lookers and again.state()["ok"]


def test_a_program_with_the_key_that_is_at_the_port_first_does_not_end_the_watch(start, tmp_path):
    leave(tmp_path, "api.key", KEY)
    first = Stranger(lambda req: http("200 OK", web.hello_answer(KEY, first.port, nonce_of(req))))
    try:
        assert says(first.port, KEY) == web.OURS
        dash = start(port=first.port)
        until(lambda: dash.did("looked"), 60, "a check")
        [told] = until(lambda: [r for r in dash.did("toast") if "answers as FirewallMate" in r["title"]], 60, "a word")
        assert "do not trust" in told["text"] and dash.proc.poll() is None and "already running" not in dash.said()
        assert "answers as FirewallMate" in (dash.data / "alerts.jsonl").read_text(encoding="utf-8")
    finally:
        first.close()
