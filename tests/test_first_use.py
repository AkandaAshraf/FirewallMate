"""What somebody meets who uses the page for the first time.

Setting up an AI and testing it, the fixed questions, hiding a sign-in of
one's own, notifications on and off, and blocks that would cut off the PC.
"""
import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from test_advisor import Dash, enabled, keyed, state_with
from test_evasion import ago, logon

import advisor
import sentinel_app
from conftest import PEER, next_moment
from ztmon import again, claude_api, core, install, threat

ROOT = Path(__file__).resolve().parent.parent
BAD, ROUTER = "203.0.113.45", "192.168.50.1"


@pytest.fixture
def web(sentinel, snap, monkeypatch):
    client, headers = sentinel
    monkeypatch.setattr(sentinel_app.poller, "_snapshot", snap)

    class Web:
        def post(self, path, **body):
            res = client.post(path, json=body, headers=headers)
            return res.status_code, res.get_json()

        def state(self):
            return client.get("/api/state", headers=headers).get_json()

        def poll(self, **more):
            return self.post("/api/advisor/poll", **{"enabled": True, "preset": "agy", "ready": True, **more})[1]
    return Web()


@pytest.fixture
def config(monkeypatch, tmp_path):
    monkeypatch.setattr(advisor, "CONFIG_PATH", tmp_path / "advisor.json")
    return tmp_path / "advisor.json"


# ------------------------------------------------------------ what each AI still needs
def test_an_ai_program_is_here_or_missing(monkeypatch):
    assert advisor.setup_state("codex") == ("missing", "")
    monkeypatch.setattr(advisor, "_find_tool", lambda name: "C:/tools/" + name)
    assert {advisor.setup_state(n) for n in ("agy", "claude", "codex")} == {("ready", "")}


def test_the_claude_api_needs_a_key_and_then_a_record(monkeypatch):
    assert advisor.setup_state("claude-api")[0] == "key"
    monkeypatch.setattr(claude_api, "has_key", lambda: True)
    monkeypatch.setattr(claude_api, "problem", lambda: "the spending limit is reached")
    assert advisor.setup_state("claude-api") == ("setup", "the spending limit is reached")
    monkeypatch.setattr(claude_api, "problem", lambda: None)
    assert advisor.setup_state("claude-api") == ("ready", "")


@pytest.mark.parametrize("models,tool,state", [
    (None, None, "missing"), (None, "ollama.exe", "setup"), ([], None, "setup"), (["llama3.20:1b"], None, "setup"),
    ([advisor.PRESETS["ollama"]["model"] + ":latest"], None, "ready"),
    ([advisor.PRESETS["ollama"]["model"]], None, "ready")])
def test_ollama_needs_to_run_and_to_have_the_model(monkeypatch, models, tool, state):
    monkeypatch.setattr(advisor, "_ollama_models", lambda: models)
    monkeypatch.setattr(advisor, "_find_tool", lambda name: tool)
    assert advisor.setup_state("ollama")[0] == state


@pytest.mark.parametrize("answer,models", [
    (b'{"models": [{"name": "a:1"}, 5]}', ["a:1"]), (b'{"models": null}', []), (b"[]", None), (b"nonsense", None),
    (b'{"models": 5}', None)])
def test_what_ollama_answers_is_read_with_care(monkeypatch, real_ollama, answer, models):
    class Ollama(BaseHTTPRequestHandler):
        def do_GET(self):
            assert self.path == "/api/tags"
            self.send_response(200)
            self.end_headers()
            self.wfile.write(answer)

        def log_message(self, *args):
            pass
    server = again.ask(lambda: HTTPServer(("127.0.0.1", 0), Ollama))
    threading.Thread(target=server.handle_request, daemon=True).start()
    monkeypatch.setitem(advisor.PRESETS["ollama"], "url", f"http://127.0.0.1:{server.server_port}/api/generate")
    assert advisor._ollama_models() == models
    server.server_close()
    assert advisor._ollama_models() is None                     # nobody there any more


# ------------------------------------------------------------------------- the Test
@pytest.mark.parametrize("reply,works", [
    ("it works", True), ("It works.\n", True), ("**It works**", True), ("Sure! It works", False), ("", False),
    ("I cannot do that", False)])
def test_a_test_sends_one_fixed_sentence_and_wants_two_words_back(monkeypatch, reply, works):
    sent = []
    monkeypatch.setattr(advisor, "ask", lambda cfg, prompt: sent.append((cfg, prompt)) or reply)
    error = advisor.test_setup("codex")
    assert (error is None) is works
    [(cfg, prompt)] = sent
    assert prompt == advisor.TEST and cfg["timeout_seconds"] == advisor.TEST_SECONDS
    assert cfg["command"] == advisor.PRESETS["codex"]["command"]
    if not works:
        assert "not with the words asked for" in error


@pytest.mark.parametrize("why", ["'codex' is not installed or not on PATH", "codex did not answer in time",
                                 "codex failed: please sign in"])
def test_a_test_that_fails_says_why(monkeypatch, why):
    def broken(cfg, prompt):
        raise advisor.AdvisorError(why)
    monkeypatch.setattr(advisor, "ask", broken)
    assert advisor.test_setup("codex") == why


def test_the_claude_api_is_tested_with_its_cheapest_model(monkeypatch):
    asked = []
    monkeypatch.setattr(claude_api, "ask", lambda *args: asked.append(args) or "it works")
    assert advisor.test_setup("claude-api") is None
    assert asked == [(advisor.TEST, claude_api.HAIKU, advisor.TEST_SECONDS)]

    def refused(*args):
        raise claude_api.ApiError("the key was refused")
    monkeypatch.setattr(claude_api, "ask", refused)
    assert advisor.test_setup("claude-api") == "the key was refused"


class Bench(Dash):
    """A dashboard that has one Test to give away."""

    def __init__(self, monkeypatch, job, **kwargs):
        super().__init__(monkeypatch, **kwargs)
        self.job, self.tested = job, []

    def __call__(self, port, path, payload=None, method=None):
        if path == "/api/advisor/tested":
            self.tested.append(payload)
            return {"ok": True}
        reply = super().__call__(port, path, payload, method)
        if path == "/api/advisor/poll":
            reply["test"], self.job = self.job, None
        return reply


def test_the_helper_tests_once_keeps_the_result_and_reports_it(monkeypatch, config):
    dash = Bench(monkeypatch, {"id": "t1", "preset": "codex"})
    monkeypatch.setattr(advisor, "ask", lambda cfg, prompt: "it works")
    loop = advisor.Loop(dict(advisor.DEFAULTS))                 # it works while no AI is switched on, too
    loop.tick(1.0)
    [result] = dash.tested
    assert (result["id"], result["preset"], result["ok"], result["error"]) == ("t1", "codex", True, "")
    row = next(r for r in loop.choices() if r["name"] == "codex")
    assert row["test"] == {"ok": True, "at": result["at"], "error": ""}
    loop.tick(2.0)
    assert len(dash.tested) == 1 and loop.cfg["enabled"] is False       # a Test switches nothing on
    assert advisor.Loop(dict(advisor.DEFAULTS)).choices()[0]["name"] == "agy"
    assert advisor.past_tests()["codex"]["ok"] is True                  # known after a restart


@pytest.mark.parametrize("trouble", [RuntimeError("boom"), KeyboardInterrupt])
def test_a_test_that_breaks_is_reported_too(monkeypatch, config, trouble, capsys):
    dash = Bench(monkeypatch, {"id": "t1", "preset": "codex"})

    def broken(name):
        raise trouble
    monkeypatch.setattr(advisor, "test_setup", broken)
    if trouble is KeyboardInterrupt:
        with pytest.raises(KeyboardInterrupt):
            advisor.Loop(enabled()).tick(1.0)
        return
    advisor.Loop(enabled()).tick(1.0)
    assert dash.tested[0]["ok"] is False and "unexpected error" in dash.tested[0]["error"]
    assert "boom" in capsys.readouterr().err


@pytest.mark.parametrize("job", [
    {"id": "t1", "preset": "calc"}, {"id": 5, "preset": "codex"}, {"preset": "codex"}, "x"])
def test_only_a_built_in_setup_is_ever_tested(monkeypatch, config, job):
    dash = Bench(monkeypatch, job)
    monkeypatch.setattr(advisor, "test_setup", lambda name: pytest.fail("tested " + name))
    advisor.Loop(dict(advisor.DEFAULTS)).tick(1.0)
    assert dash.tested == []


def test_a_test_survives_a_full_disk_and_a_dashboard_that_went_away(monkeypatch, config, capsys):
    Bench(monkeypatch, {"id": "t1", "preset": "codex"})
    monkeypatch.setattr(advisor, "test_setup", lambda name: None)
    config.parent.joinpath("advisor-tests.json").mkdir()                # cannot be written
    loop = advisor.Loop(dict(advisor.DEFAULTS))
    real = advisor._api

    def gone(port, path, payload=None, method=None):
        if path == "/api/advisor/tested":
            raise advisor.AdvisorError("the dashboard did not answer")
        return real(port, path, payload, method)
    monkeypatch.setattr(advisor, "_api", gone)
    loop.tick(1.0)
    err = capsys.readouterr().err
    assert "could not be kept" in err and "did not answer" in err


@pytest.mark.parametrize("text", ["", "[]", '{"codex": 5, "calc": {"ok": true}, "agy": {"ok": "yes"}}'])
def test_a_damaged_record_of_tests_is_no_record(config, text):
    config.with_name("advisor-tests.json").write_text(text, encoding="utf-8")
    assert advisor.past_tests() == {}


# ------------------------------------------------------------- the same, seen by the dashboard
def test_a_test_is_given_out_once_and_its_result_shown(web):
    assert web.post("/api/advisor/test", preset="agy")[0] == 409                    # nobody there
    rows = [{"name": "agy", "state": "ready", "why": "", "test": None}]
    web.poll(choices=rows)
    for odd in ("calc", None, ["agy"], "none"):
        assert web.post("/api/advisor/test", preset=odd)[0] == 400
    assert web.post("/api/advisor/test", preset="agy")[0] == 200
    code, res = web.post("/api/advisor/test", preset="codex")
    assert code == 409 and "still running" in res["error"]
    assert web.state()["advisor"]["testing"] == "agy"
    assert web.poll(busy=True)["test"] is None                                      # it has its hands full
    job = web.poll()["test"]
    assert job["preset"] == "agy" and web.poll()["test"] is None                    # once
    good = {"id": job["id"], "preset": "agy", "ok": True, "at": 5, "error": ""}
    for wrong, code in (({"id": "x"}, 404), ({"preset": "codex"}, 404), ({"ok": "yes"}, 400), ({"at": "now"}, 400)):
        assert web.post("/api/advisor/tested", **{**good, **wrong})[0] == code
    assert web.post("/api/advisor/tested", **good)[0] == 200
    view = web.state()["advisor"]
    assert view["testing"] is None and view["choices"][0]["test"] == {"ok": True, "at": 5, "error": ""}
    assert web.post("/api/advisor/tested", **good)[0] == 404


def test_a_test_nobody_finishes_does_not_block_the_next(web, monkeypatch):
    web.poll()
    web.post("/api/advisor/test", preset="agy")
    later = time.time() + sentinel_app.TEST_SECONDS + 1
    monkeypatch.setattr(sentinel_app.time, "time", lambda: later)
    web.poll()
    assert web.post("/api/advisor/test", preset="codex")[0] == 200


def test_what_the_helper_says_about_the_setups_is_bounded(web):
    good = {"name": "agy", "state": "setup", "why": "a\x1b[2J" + "b" * 900, "test": {"ok": True, "at": "x"}}
    web.poll(choices=[good, {"name": "calc", "state": "ready"}, {"name": "codex", "state": "fine"}, 7])
    [row] = web.state()["advisor"]["choices"]
    assert row["name"] == "agy" and row["test"] is None and len(row["why"]) <= 300 and "\x1b" not in row["why"]
    web.poll(choices="x")
    assert web.state()["advisor"]["choices"] == []


# -------------------------------------------------------------------------------- no AI
def test_no_ai_is_a_choice_like_the_others(web):
    web.poll()
    assert web.post("/api/advisor/choose", preset="none")[0] == 200
    assert web.post("/api/ask", key="summary")[0] == 409                            # already
    assert web.poll()["wanted"] == "none"
    assert web.poll(enabled=False, preset=None)["wanted"] is None                   # it did as asked
    assert web.state()["advisor"]["wanted"] is None


def test_the_helper_switches_off_and_keeps_a_setup_made_by_hand(monkeypatch, config):
    Dash(monkeypatch, wanted="none")
    mine = enabled(command=["C:/mine.exe"])
    config.write_text(json.dumps(mine), encoding="utf-8")
    loop = advisor.Loop(mine)
    loop.tick(1.0)
    kept = json.loads(config.read_text(encoding="utf-8"))
    assert loop.cfg["enabled"] is False and kept["enabled"] is False and kept["command"] == ["C:/mine.exe"]


# ----------------------------------------------------------------------- the questions
def test_without_an_ai_a_question_is_refused_and_not_kept_waiting(web, monkeypatch):
    code, res = web.post("/api/ask", key="summary")
    assert code == 409 and "Set up the AI" in res["error"] and web.state()["questions"] == []
    web.poll()
    assert web.post("/api/ask", key="summary")[0] == 200
    later = time.time() + sentinel_app.ADVISOR_FRESH_SECONDS + 1                    # it stopped meanwhile
    monkeypatch.setattr(sentinel_app.time, "time", lambda: later)
    [question] = web.state()["questions"]
    assert question["state"] == "failed" and "stopped or was switched off" in question["error"]


def test_a_question_that_was_taken_and_never_answered_ends(web, monkeypatch):
    web.poll()
    qid = web.post("/api/ask", key="summary")[1]["question"]["id"]
    web.post("/api/advisor/answer", id=qid, state="working")
    later = time.time() + sentinel_app.STUCK_SECONDS + 1
    monkeypatch.setattr(sentinel_app.time, "time", lambda: later)
    assert "stopped before it answered" in web.state()["questions"][0]["error"]


def test_the_fixed_questions_travel_as_names_only(web):
    web.poll()
    for key in ("ask:wrong", "ask:improve"):
        assert web.post("/api/ask", key=key)[0] == 200
    assert [(q["key"], q["past"]) for q in web.poll()["questions"]] == [("ask:wrong", False), ("ask:improve", False)]
    assert set(advisor.FIXED) | {"summary", "ask:newest"} == set(sentinel_app.FIXED_QUESTIONS)


@pytest.mark.parametrize("key", sorted(advisor.FIXED))
def test_the_helper_holds_the_words_of_a_fixed_question(monkeypatch, key):
    dash = Dash(monkeypatch, state_with(), questions=[{"id": "q1", "key": key}])
    prompts = []
    monkeypatch.setattr(advisor, "ask", lambda cfg, prompt: prompts.append(prompt) or "Yes. See zt-peer-1")
    advisor.Loop(enabled()).tick(1.0)
    assert prompts[0].startswith(advisor.FIXED[key]) and PEER not in prompts[0]
    assert dash.answers[-1]["text"] == f"Yes. See {PEER}" and dash.advice == []


def test_the_newest_finding_may_be_one_that_is_over(web, monkeypatch):
    web.poll()
    code, res = web.post("/api/ask", key="ask:newest")
    assert code == 400 and "nothing has been found yet" in res["error"]
    core.append_event({"key": "old", "severity": "warning", "kind": "inbound", "title": "older", "detail": "d"})
    core.append_event({"key": "new", "severity": "warning", "kind": "inbound", "title": "newer", "detail": "d"})
    core.append_event({"key": "r", "severity": "info", "kind": "response", "title": "a block", "detail": "d"})
    core.append_event({"key": "u", "severity": "critical", "kind": "inbound", "title": "made up?", "detail": "d",
                       "unverified": True})                 # out of a folder that others could write
    assert web.post("/api/ask", key="ask:newest")[1]["question"]["title"] == "Explain the newest finding: newer"
    [question] = web.poll()["questions"]
    assert (question["key"], question["past"]) == ("new", True)
    web.post("/api/advisor/answer", id=question["id"], state="failed")
    # one still on the page comes before one that is over
    monkeypatch.setattr(sentinel_app, "_latest_events", [
        {"key": "old", "severity": "warning", "kind": "inbound", "title": "older", "detail": "d", "source": None}])
    assert web.post("/api/ask", key="ask:newest")[1]["question"]["title"].endswith(": older")


def test_the_helper_finds_a_past_finding_only_when_told_it_is_past(monkeypatch):
    past = keyed(state_with())["events"][0]
    now, before = dict(state_with(), events=[]), {"events": [past]}
    monkeypatch.setattr(advisor, "_api", lambda port, path, *a, **k: now if path == "/api/state" else before)
    with pytest.raises(advisor.AdvisorError, match="no longer on the dashboard"):
        advisor.build_question(5055, past["key"])
    prompt, _ = advisor.build_question(5055, past["key"], past=True)
    assert past["kind"] in prompt and PEER not in prompt


# --------------------------------------------------------------- "This was me, hide it"
@pytest.fixture
def signed_in(web, snap, monkeypatch):
    """One remote sign-in on the page, found by the dashboard's own detector."""
    monkeypatch.setattr(sentinel_app.detector, "notify", False)

    def look():
        monkeypatch.setattr(sentinel_app, "_latest_events", sentinel_app.detector.analyse(snap))
        return web.state()
    snap["netLogons"] = [logon(PEER, id=100, time=ago(60))]
    return look


def shown_as(web, key):
    return next(e["hideAs"] for e in web.state()["events"] if e["key"] == key)


def hide(web, key):
    """The click, as the page sends it."""
    return web.post("/api/hide", key=key, hide=True, **{"as": shown_as(web, key)})


def test_only_the_sign_in_that_was_on_the_page_is_hidden(web, snap, signed_in):
    [event] = [e for e in signed_in()["events"] if e["kind"] == "remote-logon"]
    snap["netLogons"].insert(0, logon(PEER, id=101, time=ago(5)))           # again, before the click arrives
    signed_in()
    for seen in (event["hideAs"], "", None, 101):
        code, res = web.post("/api/hide", key=event["key"], hide=True, **{"as": seen})
        assert code == 409 and "happened again" in res["error"]
    assert core.load_settings()["hidden"] == {} and hide(web, event["key"])[0] == 200


def test_a_look_that_is_still_running_does_not_change_what_is_hidden(web, snap, signed_in):
    [event] = [e for e in signed_in()["events"] if e["kind"] == "remote-logon"]
    sentinel_app.detector._marks[event["key"]][0] = 101                     # it knows more than the page can show yet
    assert web.state()["events"] and shown_as(web, event["key"]) == event["hideAs"]
    assert hide(web, event["key"])[0] == 200
    snap["netLogons"].insert(0, logon(PEER, id=101, time=ago(5)))
    assert event["key"] in [e["key"] for e in signed_in()["events"]]        # the newer one was not hidden with it


def test_a_known_sign_in_is_hidden_until_it_happens_again(web, snap, signed_in):
    [event] = [e for e in signed_in()["events"] if e["kind"] == "remote-logon"]
    next_moment()
    assert event["hideable"] and hide(web, event["key"])[0] == 200
    state = signed_in()
    assert event["key"] not in [e["key"] for e in state["events"]]
    assert [e["key"] for e in state["hidden"]] == [event["key"]]
    done, was = core.read_events()[:2]                                              # the history has it, and in order
    assert done["title"].startswith("Taken off the page") and was["key"] == event["key"]
    snap["netLogons"].insert(0, logon(PEER, id=101, time=ago(5)))
    state = signed_in()
    assert event["key"] in [e["key"] for e in state["events"]] and state["hidden"] == []


def test_a_hidden_sign_in_can_be_shown_again(web, signed_in):
    [key] = [e["key"] for e in signed_in()["events"] if e["kind"] == "remote-logon"]
    hide(web, key)
    assert web.post("/api/hide", key=key, hide=False)[0] == 200
    assert key in [e["key"] for e in signed_in()["events"]] and core.load_settings()["hidden"] == {}


def test_a_hidden_finding_that_gets_worse_comes_back(web, signed_in):
    [key] = [e["key"] for e in signed_in()["events"] if e["kind"] == "remote-logon"]
    hide(web, key)
    core.change_settings(lambda data: data["hidden"][key].update(rank=0))           # hidden when it was only a note
    assert key in [e["key"] for e in signed_in()["events"]]


def test_nothing_else_can_be_hidden(web, monkeypatch):
    monkeypatch.setattr(sentinel_app, "_latest_events", [
        {"key": "open", "severity": "critical", "kind": "exposure", "title": "t", "detail": "d", "source": None}])
    assert web.state()["events"][0]["hideable"] is False
    for body in ({"key": "open", "hide": True}, {"key": "gone", "hide": True}, {"key": 5, "hide": True},
                 {"key": "open", "hide": "yes"}, {}):
        assert web.post("/api/hide", **body)[0] == 400
    assert core.load_settings()["hidden"] == {}


# ----------------------------------------------------------------- notifications on and off
def test_notifications_stay_off_after_a_restart(web, monkeypatch):
    assert web.state()["notify"] is True and web.post("/api/notify", on="no")[0] == 400
    assert web.post("/api/notify", on=False) == (200, {"ok": True, "notify": False})
    assert web.state()["notify"] is False and sentinel_app.detector.notify is False
    assert core.load_settings()["notify"] is False
    monkeypatch.setattr(sentinel_app, "trial", object())
    assert web.post("/api/notify", on=True)[0] == 409


def test_a_choice_that_cannot_be_saved_is_not_claimed(web, signed_in, monkeypatch):
    [key] = [e["key"] for e in signed_in()["events"] if e["kind"] == "remote-logon"]

    def full(change):
        raise OSError(28, "No space left on device", "C:/ProgramData/secret-place")
    monkeypatch.setattr(core, "change_settings", full)
    click = {"key": key, "hide": True, "as": shown_as(web, key)}
    for path, body in (("/api/notify", {"on": False}), ("/api/hide", click)):
        code, res = web.post(path, **body)
        assert code == 500 and "No space left" in res["error"] and "secret-place" not in res["error"]
    assert web.state()["notify"] is False                       # as the fixture left it


@pytest.mark.parametrize("text", ["", "[]", '{"notify": "no", "hidden": 5}', '{"hidden": {"a": 1}}'])
def test_a_damaged_settings_file_hides_nothing_and_notifies(text):
    core.SETTINGS.write_text(text, encoding="utf-8")
    assert core.load_settings() == {"notify": True, "checkAfter": 20, "hidden": {}, "lists": None,
                                    "patternsDaily": True}


@pytest.mark.skipif(threat.sys.platform != "win32", reason="Windows notifications")
def test_a_notification_borrows_a_name_only_while_it_has_none(monkeypatch):
    import winreg

    class Key:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

    def missing(*args):
        raise FileNotFoundError
    monkeypatch.setattr(winreg, "OpenKey", missing)
    assert "powershell" in threat._toast_app()
    asked = []
    monkeypatch.setattr(winreg, "OpenKey", lambda root, path: asked.append((root, path)) or Key())
    assert threat._toast_app() == "FirewallMate"
    assert asked == [(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Classes\AppUserModelId\FirewallMate")]


def test_both_ways_to_install_write_the_notification_name_that_is_looked_for():
    for name in ("installer/FirewallMate.iss", "setup.ps1"):
        assert rf"SOFTWARE\Classes\AppUserModelId\{threat.APP_ID}".lower() in (
            (ROOT / name).read_text(encoding="utf-8").lower()), name


# ------------------------------------------------------------------------------- blocks
@pytest.fixture
def blocks(monkeypatch):
    made = []

    def block(ip, reason="", protected=None):
        made.append(ip)
        return {"ip": ip, "enabled": True}
    monkeypatch.setattr(sentinel_app.blocker, "block", block)
    monkeypatch.setattr(sentinel_app.blocker, "list_blocks", lambda: [{"ip": ip, "enabled": True} for ip in made])
    return made


@pytest.mark.parametrize("ip", [ROUTER, "::ffff:" + ROUTER])
def test_what_the_pc_needs_for_its_network_cannot_be_blocked_by_hand(web, snap, blocks, ip):
    snap.update(lifelines=[ROUTER], lifelinesRead=True)
    code, res = web.post("/api/block", action="block", ip=ip)
    assert code == 400 and "router, DNS or DHCP" in res["error"] and "Nothing was blocked" in res["error"]
    assert blocks == []


def test_a_block_by_hand_settles_what_was_suggested(web, monkeypatch, blocks):
    monkeypatch.setattr(sentinel_app.fwcheck, "not_in_force", lambda snap: "")      # Windows Firewall works here
    event = {"key": "k", "severity": "critical", "kind": "failed-logon", "source": BAD, "title": "t", "detail": "d",
             "meta": {"origin": "remote", "count": 9}}
    responder = sentinel_app.responder
    responder.consider([event], lambda ip: "")
    case = responder.next_case()
    responder.taken(case["id"])
    responder.decide(case["id"], "block_hour", "because", "claude", lambda ip: "", "")
    assert web.state()["response"]["cases"][0]["state"] == "suggested"
    assert web.post("/api/block", action="block", ip=BAD)[0] == 200 and blocks == [BAD]
    [case] = web.state()["response"]["cases"]
    assert case["state"] == "closed" and case["note"] == "you blocked this address"


def test_a_block_that_does_nothing_leaves_the_suggestion_open(web, monkeypatch, blocks):
    """The case was closed as blocked, and the same finding does not open it again."""
    monkeypatch.setattr(sentinel_app.fwcheck, "not_in_force", lambda snap: "Example Security is in charge")
    event = {"key": "k", "severity": "critical", "kind": "failed-logon", "source": BAD, "title": "t", "detail": "d",
             "meta": {"origin": "remote", "count": 9}}
    responder = sentinel_app.responder
    responder.consider([event], lambda ip: "")
    case = responder.next_case()
    responder.taken(case["id"])
    responder.decide(case["id"], "block_hour", "because", "claude", lambda ip: "", "")
    status, answer = web.post("/api/block", action="block", ip=BAD)[:2]
    assert status == 200 and blocks == [BAD] and "Example Security" in str(answer)
    assert web.state()["response"]["cases"][0]["state"] == "suggested"


def test_a_block_that_does_nothing_is_said_for_as_long_as_it_is_true(web, snap, monkeypatch):
    monkeypatch.setattr(sentinel_app.fwcheck, "not_in_force", lambda snap: "Example Security is in charge")
    monkeypatch.setattr(sentinel_app.blocker, "list_blocks", lambda: [{"ip": BAD, "enabled": True}])
    web.state()
    if sentinel_app._blocks_reader:
        sentinel_app._blocks_reader.join(15)
    assert web.state()["blockProblem"] == "Example Security is in charge"
    monkeypatch.setattr(sentinel_app.fwcheck, "not_in_force", lambda snap: "")
    assert web.state()["blockProblem"] == ""


# ------------------------------------------------------------------- the top of the page
@pytest.mark.parametrize("events,headline", [
    ([], "Nothing needs your attention"), ([("info", "firewall")], "Only notes, nothing urgent"),
    ([("warning", "exposure")], "Something is worth a look"),
    ([("critical", "failed-logon")], "Something needs your attention now"),
    ([("critical", "failed-logon"), ("critical", "sentinel-blind")], "FirewallMate cannot see right now")])
def test_the_headline_says_what_was_found_and_no_more(events, headline):
    assert sentinel_app._threat_level([{"severity": s, "kind": k} for s, k in events])[1] == headline


# --------------------------------------------------------------- commands and the account
@pytest.mark.parametrize("python", ["python/pythonw.exe", ".venv/Scripts/pythonw.exe"])
def test_a_command_to_paste_is_right_for_the_installer_and_the_zip(monkeypatch, tmp_path, python):
    root = tmp_path / "O'Brien's Programs"
    monkeypatch.setattr(core, "ROOT", root)
    monkeypatch.setattr(core.sys, "executable", str(root / python))
    quoted = str(root).replace("'", "''")
    folder = str(Path(python).parent)
    assert core.helper_command("--set-key") == " ".join([
        "&", f"'{Path(quoted) / folder / 'python.exe'}'", "-E", "-s", f"'{Path(quoted) / 'advisor.py'}'", "--set-key"])


def test_a_command_to_paste_names_the_python_that_was_installed(monkeypatch, tmp_path):
    # what Python takes for its own place can be set by a variable
    own = tmp_path / "python" / "python.exe"
    own.parent.mkdir()
    own.write_bytes(b"")
    monkeypatch.setattr(core, "ROOT", tmp_path)
    monkeypatch.setattr(core.sys, "executable", str(tmp_path / "elsewhere" / "pythonw.exe"))
    assert core.helper_command("--set-key").startswith(f"& '{own}' -E -s ")


def test_no_message_names_a_command_that_only_one_kind_of_copy_has():
    for name in ("ztmon/claude_api.py", "sentinel_app.py", "static/sentinel.js", "templates/sentinel.html"):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert not re.search(r"(?:\.venv\S*|python(?:\.exe)?) +(?:-\S+ +)*advisor\.py", text), name


def test_messages_tell_nobody_to_run_a_script():
    text = (ROOT / "ztmon" / "threat.py").read_text(encoding="utf-8")
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    assert "restart.ps1" not in code and "harden.ps1" not in code


@pytest.mark.skipif(threat.sys.platform != "win32", reason="Windows accounts")
def test_the_account_is_asked_of_windows_and_not_of_variables(monkeypatch):
    before = install._own_account()
    for name in ("USERNAME", "USERDOMAIN"):
        monkeypatch.setenv(name, "somebody-else")
    assert install._own_account() == before and "\\" in before


def test_an_uninstall_says_what_stays_active(tmp_path, monkeypatch, capsys):
    from test_install_steps import PretendPC
    pc = PretendPC(tmp_path, monkeypatch)
    install.uninstall(pc.new, purge=False)
    out = capsys.readouterr().out
    assert "1 block(s) you added stay ACTIVE" in out and "Claude API key" in out and str(pc.state) in out
    install.uninstall(pc.new, purge=True)
    assert "stay ACTIVE" not in capsys.readouterr().out
