"""Questions for the AI helper, asked on the page and answered by the advisor.

The dashboard runs elevated and never runs an AI tool: it only keeps the
questions, takes the advisor's answers as plain text, and passes the advisor
the name of one of its own built-in setups.
"""
import json
import time

import pytest

import advisor

FINDING = {"key": "fail:remote:203.0.113.45", "severity": "critical", "kind": "failed-logon",
           "title": "8 failed sign-in attempts from 203.0.113.45", "detail": "x", "source": None,
           "meta": {"origin": "remote", "count": 8}}


@pytest.fixture
def page(sentinel, monkeypatch):
    import sentinel_app
    client, headers = sentinel
    monkeypatch.setattr(sentinel_app, "_latest_events", [dict(FINDING)])

    def post(path, body, **extra):
        return client.post(path, json=body, headers={**headers, **extra})

    def state():
        return client.get("/api/state", headers=headers).get_json()
    return post, state


@pytest.fixture
def asking(page):
    """The same with an AI helper that is there and switched on."""
    page[0]("/api/advisor/poll", {"enabled": True, "preset": "agy", "ready": True})
    return page


def test_only_a_finding_on_the_page_or_everything_can_be_asked_about(asking):
    post, state = asking
    for key in ("nope", None, 5, ["summary"], {"key": FINDING["key"]}):
        res = post("/api/ask", {"key": key})
        assert res.status_code == 400 and res.get_json()["error"] == "that finding is no longer on the page"
    asked = post("/api/ask", {"key": FINDING["key"]}).get_json()["question"]
    assert asked["state"] == "waiting" and asked["title"] == FINDING["title"]
    summary = post("/api/ask", {"key": "summary"}).get_json()["question"]
    assert summary["title"] == "Everything on this page"
    assert [q["key"] for q in state()["questions"]] == [FINDING["key"], "summary"]


def test_a_question_waiting_is_not_asked_twice_and_an_answered_one_can_be(asking):
    post, state = asking
    first = post("/api/ask", {"key": "summary"}).get_json()["question"]
    assert post("/api/ask", {"key": "summary"}).get_json()["question"]["id"] == first["id"]
    post("/api/advisor/answer", {"id": first["id"], "state": "working"})
    assert post("/api/ask", {"key": "summary"}).get_json()["question"]["id"] == first["id"]
    post("/api/advisor/answer", {"id": first["id"], "state": "answered", "text": "ok", "provider": "agy"})
    again = post("/api/ask", {"key": "summary"}).get_json()["question"]
    assert again["id"] != first["id"] and again["state"] == "waiting"
    assert len(state()["questions"]) == 1


def test_the_list_of_questions_is_bounded(asking, monkeypatch):
    import sentinel_app
    post, state = asking
    events = [dict(FINDING, key=f"k{n}", title=f"finding {n}") for n in range(20)]
    monkeypatch.setattr(sentinel_app, "_latest_events", events)
    for event in events:
        assert post("/api/ask", {"key": event["key"]}).status_code == 200
    keys = [q["key"] for q in state()["questions"]]
    assert len(keys) == sentinel_app.QUESTION_LIMIT and keys[-1] == "k19" and "k0" not in keys


def test_the_advisor_checks_in_and_gets_the_waiting_questions(page):
    post, state = page
    assert state()["advisor"]["running"] is False and state()["advisor"]["everSeen"] is False
    post("/api/advisor/poll", {"enabled": True, "preset": "claude"})
    asked = post("/api/ask", {"key": FINDING["key"]}).get_json()["question"]
    res = post("/api/advisor/poll", {"enabled": True, "preset": "claude", "provider": "claude",
                                     "error": None}).get_json()
    assert res == {"ok": True, "wanted": None, "backup": "none",
                   "questions": [{"id": asked["id"], "key": FINDING["key"], "past": False}],
                   "test": None, "case": None, "connections": None}
    advisor = state()["advisor"]
    assert advisor["running"] and advisor["enabled"] and advisor["preset"] == "claude"
    assert advisor["choices"] == []                                          # it did not say what is here
    post("/api/advisor/answer", {"id": asked["id"], "state": "working"})
    assert post("/api/advisor/poll", {}).get_json()["questions"] == []       # taken


def test_what_the_advisor_reports_about_itself_is_bounded_text(page):
    post, state = page
    post("/api/advisor/poll", {"enabled": "yes", "preset": "calc.exe", "provider": "x" * 300,
                               "error": "bad\x1b[31m\x00 thing " + "y" * 900})
    advisor = state()["advisor"]
    assert advisor["enabled"] is False and advisor["preset"] is None
    assert len(advisor["provider"]) <= 40 and len(advisor["error"]) <= 300
    assert "\x1b" not in advisor["error"] and "\x00" not in advisor["error"]
    post("/api/advisor/poll", {"preset": "custom", "error": 7})
    assert state()["advisor"]["preset"] == "custom" and state()["advisor"]["error"] is None


def test_a_quiet_advisor_shows_as_not_running(page, monkeypatch):
    import sentinel_app
    post, state = page
    post("/api/advisor/poll", {"enabled": True, "preset": "agy"})
    later = time.time() + 120
    monkeypatch.setattr(sentinel_app.time, "time", lambda: later)
    advisor = state()["advisor"]
    assert advisor["running"] is False and advisor["everSeen"] is True


def test_the_page_can_only_choose_one_of_the_built_in_setups(page):
    post, state = page
    for odd in ("calc", "agy --yolo", "", None, ["agy"], {"command": ["calc"]}):
        assert post("/api/advisor/choose", {"preset": odd}).status_code == 400
    assert state()["advisor"]["wanted"] is None
    assert post("/api/advisor/choose", {"preset": "codex"}).status_code == 200
    assert post("/api/advisor/poll", {"enabled": True, "preset": "agy"}).get_json()["wanted"] == "codex"
    assert state()["advisor"]["wanted"] == "codex"
    assert post("/api/advisor/poll", {"enabled": True, "preset": "codex"}).get_json()["wanted"] is None
    assert state()["advisor"]["wanted"] is None                              # it switched


def test_an_answer_in_one_long_paragraph_arrives_whole_and_a_cut_one_says_so(asking):
    import advisor
    post, state = asking
    qid = post("/api/ask", {"key": FINDING["key"]}).get_json()["question"]["id"]
    for words, whole in ((150, True), (3000, False)):
        said = advisor._tidy("Probably not. " + "word " * words + "The end.")       # as the helper sends it
        for path, body in (("/api/advisor/answer", {"id": qid, "state": "answered", "text": said}),
                           ("/api/advice", {"text": said})):
            assert post(path, body).status_code == 200
        for shown in (state()["questions"][0]["text"], state()["advice"]["text"]):
            assert len(shown) <= 4000
            assert (shown == said and shown.endswith("The end.")) if whole else "answer was longer" in shown[-80:]


def test_answers_are_plain_bounded_text_for_a_known_question(asking):
    post, state = asking
    qid = post("/api/ask", {"key": FINDING["key"]}).get_json()["question"]["id"]
    assert post("/api/advisor/answer", {"id": qid, "state": "done"}).status_code == 400
    assert post("/api/advisor/answer", {"id": qid, "state": "answered", "text": "  "}).status_code == 400
    assert post("/api/advisor/answer", {"id": qid, "state": "answered", "text": 5}).status_code == 400
    assert post("/api/advisor/answer", {"id": "other", "state": "working"}).status_code == 404
    assert post("/api/advisor/answer", {"id": ["x"], "state": "working"}).status_code == 404
    hostile = "<img src=x onerror=alert(1)>\x07\x1b[2J line\n" + "A" * 9000
    assert post("/api/advisor/answer", {"id": qid, "state": "answered", "text": hostile,
                                        "provider": "p" * 99}).status_code == 200
    question = state()["questions"][0]
    assert question["state"] == "answered" and len(question["text"]) <= 4000
    assert "\x07" not in question["text"] and "\x1b" not in question["text"]
    assert question["text"].startswith("<img")       # kept as text; the page escapes it
    assert len(question["provider"]) <= 40 and question["answered"]
    post("/api/advisor/answer", {"id": qid, "state": "failed", "error": None})
    assert state()["questions"][0]["error"] == "the AI did not answer"


def test_another_site_cannot_ask_or_choose(page):
    post, _ = page
    for path, body in (("/api/ask", {"key": "summary"}), ("/api/advisor/choose", {"preset": "agy"}),
                       ("/api/advisor/poll", {}), ("/api/advisor/answer", {"id": "x", "state": "working"}),
                       ("/api/advisor/test", {"preset": "agy"}), ("/api/advisor/tested", {"id": "x"}),
                       ("/api/hide", {"key": FINDING["key"], "hide": True}), ("/api/notify", {"on": False})):
        assert post(path, body, Origin="https://evil.example").status_code == 403
        assert post(path, body, **{"Sec-Fetch-Site": "cross-site"}).status_code == 403


def test_without_the_key_nothing_is_answered(sentinel):
    client, headers = sentinel
    bare = {"Host": headers["Host"]}
    for path in ("/api/ask", "/api/advisor/choose", "/api/advisor/poll", "/api/advisor/answer", "/api/advisor/test",
                 "/api/advisor/tested", "/api/hide", "/api/notify"):
        assert client.post(path, json={}, headers=bare).status_code == 401


def test_a_busy_check_in_takes_no_new_work(asking):
    post, state = asking
    post("/api/ask", {"key": "summary"})
    assert post("/api/advisor/poll", {"enabled": True, "preset": "agy", "busy": True}).get_json()["questions"] == []
    assert state()["advisor"]["running"]
    assert len(post("/api/advisor/poll", {"enabled": True, "preset": "agy"}).get_json()["questions"]) == 1


def test_a_check_in_that_hears_of_another_ai_takes_no_work_with_it(asking, monkeypatch):
    """The helper switches first and lets the rest of that answer lie, so it would be lost."""
    import sentinel_app
    post, state = asking
    batch, case = {"id": "b", "groups": [{"n": 1}]}, {"id": "c", "key": "k"}
    handed = []
    monkeypatch.setattr(sentinel_app.connections, "next_batch", lambda: handed.append("batch") or batch)
    monkeypatch.setattr(sentinel_app.responder, "next_case", lambda: handed.append("case") or (
        case if handed.count("case") == 2 else None))
    assert post("/api/advisor/test", {"preset": "codex"}).status_code == 200
    assert post("/api/advisor/choose", {"preset": "codex"}).status_code == 200
    was, now = ({"enabled": True, "preset": name, "ready": True} for name in ("agy", "codex"))
    for _ in range(2):
        said = post("/api/advisor/poll", was).get_json()
        assert (said["wanted"], said["test"], said["case"], said["connections"]) == ("codex", None, None, None)
    assert not handed and state()["advisor"]["testing"] == "codex"
    said = post("/api/advisor/poll", now).get_json()
    assert said["wanted"] is None and said["test"]["preset"] == "codex" and not handed
    assert post("/api/advisor/poll", now).get_json()["connections"] == batch
    assert post("/api/advisor/poll", now).get_json()["case"] == case and handed == ["case", "batch", "case"]


def test_a_question_left_working_can_be_asked_again_later(asking, monkeypatch):
    import sentinel_app
    post, _ = asking
    first = post("/api/ask", {"key": "summary"}).get_json()["question"]
    post("/api/advisor/answer", {"id": first["id"], "state": "working"})
    assert post("/api/ask", {"key": "summary"}).get_json()["question"]["id"] == first["id"]
    later = time.time() + sentinel_app.STUCK_SECONDS + 1
    monkeypatch.setattr(sentinel_app.time, "time", lambda: later)
    post("/api/advisor/poll", {"enabled": True, "preset": "agy"})
    again = post("/api/ask", {"key": "summary"}).get_json()["question"]
    assert again["id"] != first["id"] and again["state"] == "waiting"


# ------------------------------------------------------- the Claude API, Ollama and their stand-ins
SPEND = {"day": 1, "dayLimit": 5, "month": 1, "monthLimit": 150}


def test_a_stand_in_is_chosen_together_with_its_ai(page):
    post, state = page
    assert post("/api/advisor/choose", {"preset": "claude-api", "backup": "agy"}).status_code == 200
    poll = {"enabled": True, "preset": "claude-api", "provider": "Claude API", "backup": "none"}
    res = post("/api/advisor/poll", poll).get_json()
    assert (res["wanted"], res["backup"]) == ("claude-api", "agy")          # not switched yet: only half is right
    assert post("/api/advisor/poll", {**poll, "backup": "agy"}).get_json()["wanted"] is None
    assert state()["advisor"]["backup"] == "agy" and state()["advisor"]["backupFor"] == "claude-api"
    post("/api/advisor/choose", {"preset": "ollama"})                       # one that is not named is none
    assert post("/api/advisor/poll", poll).get_json()["backup"] == "none"


# Not the Claude plan for the Claude API: it must not be used up behind the owner's back.
# The Claude API for nobody: it costs money.
MAY_STAND_IN = {"claude-api": ["agy", "codex", "ollama"], "ollama": ["agy", "claude", "codex"]}


@pytest.mark.parametrize("preset", ["agy", "claude", "claude-api", "codex", "ollama", "none"])
def test_only_what_is_on_the_list_can_be_chosen_as_a_stand_in(page, preset):
    post, _ = page
    others = ("agy", "claude", "claude-api", "codex", "ollama", "calc", "", None, 5, ["agy"], {"agy": 1})
    taken = [b for b in others if post("/api/advisor/choose", {"preset": preset, "backup": b}).status_code == 200]
    assert taken == MAY_STAND_IN.get(preset, [])
    assert post("/api/advisor/choose", {"preset": preset, "backup": "none"}).status_code == 200


def test_a_refused_stand_in_changes_nothing_and_the_answer_says_what_is_possible(page):
    post, state = page
    said = post("/api/advisor/choose", {"preset": "ollama", "backup": "claude-api"}).get_json()["error"]
    assert said == "the stand-in for ollama is one of none, claude, agy, codex"
    assert post("/api/advisor/choose", {"preset": "codex", "backup": "claude"}).get_json()["error"] == (
        "nothing can stand in for codex")
    assert state()["advisor"]["wanted"] is None


@pytest.mark.parametrize("says, shown", [
    ({"preset": "ollama", "backup": "claude"}, ("claude", "ollama")),
    ({"preset": "custom", "backup": "claude", "backupFor": "ollama"}, ("claude", "ollama")),       # another model
    ({"preset": None, "backup": "agy", "backupFor": "claude-api"}, ("agy", "claude-api")),         # switched off
    ({"preset": "claude-api", "backup": "claude"}, ("none", None)),
    ({"preset": "ollama", "backup": "claude-api"}, ("none", None)),
    ({"preset": "agy", "backup": "codex"}, ("none", None)),
    ({"preset": "custom", "backup": "claude"}, ("none", None)), ({"preset": None, "backup": "agy"}, ("none", None)),
    ({"preset": "ollama", "backup": "claude", "backupFor": ["ollama"]}, ("none", None)),
    ({"preset": "ollama", "backup": ["claude"]}, ("none", None)), ({"preset": "ollama"}, ("none", None))])
def test_what_the_helper_says_about_a_stand_in_is_checked_as_well(page, says, shown):
    post, state = page
    post("/api/advisor/poll", {"enabled": True, **says})
    seen = state()["advisor"]
    assert (seen["backup"], seen["backupFor"]) == shown


def test_from_the_choice_on_the_page_to_an_answer_that_names_the_stand_in(page, monkeypatch, tmp_path):
    """The real helper against the real dashboard: Ollama is chosen with Claude Code behind it, and stops answering."""
    post, state = page
    monkeypatch.setattr(advisor, "CONFIG_PATH", tmp_path / "advisor.json")
    monkeypatch.setattr(advisor, "_api", lambda port, path, payload=None, method=None: (
        state() if path == "/api/state" else {"events": []} if payload is None else post(path, payload).get_json()))
    monkeypatch.setattr(advisor, "_find_tool", lambda name: "C:/tools/" + name)
    monkeypatch.setattr(advisor, "_ollama_models", lambda: ["llama3.2:latest"])
    asked = []

    def silent(cfg, prompt):
        asked.append("ollama")
        raise advisor.TimedOut("ollama did not answer: timed out")
    monkeypatch.setattr(advisor, "_run_ollama", silent)
    monkeypatch.setattr(advisor, "_run_command", lambda cfg, prompt: asked.append(cfg["command"][0]) or "Probably not.")
    loop = advisor.Loop(advisor.load_config())
    loop.next_look = float("inf")                       # no review of its own in between
    loop.tick(1.0)
    assert post("/api/advisor/choose", {"preset": "ollama", "backup": "claude"}).status_code == 200
    loop.tick(2.0)
    stored = json.loads((tmp_path / "advisor.json").read_text(encoding="utf-8"))
    assert (stored["enabled"], stored["provider"], stored["backup"]) == (True, "ollama", "claude")
    loop.next_look = float("inf")
    loop.tick(3.0)
    seen = state()["advisor"]
    assert (seen["wanted"], seen["preset"], seen["backup"], seen["standin"]) == (None, "ollama", "claude", None)
    for n, key in enumerate(("ask:wrong", FINDING["key"], "summary")):
        assert post("/api/ask", {"key": key}).status_code == 200
        loop.tick(4.0 + n)
    loop.tick(9.0)
    assert {(q["state"], q["provider"], q["text"]) for q in state()["questions"]} == {
        ("answered", "claude, for Ollama", "Probably not.")}
    assert state()["advice"]["provider"] == "claude, for Ollama"
    assert asked == ["ollama", "claude", "claude", "claude"]    # not three times the whole time limit
    seen = state()["advisor"]
    assert "Claude Code answers for now, and what is asked goes to Anthropic." in seen["standin"] and not seen["error"]


def test_what_was_spent_is_shown_and_nonsense_is_not(page):
    post, state = page
    post("/api/advisor/poll", {"enabled": True, "preset": "claude-api", "spend": {**SPEND, "extra": "x"}})
    assert state()["advisor"]["spend"] == SPEND
    for wrong in (None, "x", {}, {**SPEND, "day": -1}, {**SPEND, "day": True}, {**SPEND, "day": 1.5}):
        post("/api/advisor/poll", {"enabled": True, "preset": "claude-api", "spend": wrong})
        assert state()["advisor"]["spend"] is None


def test_while_the_ai_cannot_be_used_threats_wait_instead_of_failing(page, monkeypatch):
    import sentinel_app
    post, _ = page
    monkeypatch.setattr(sentinel_app.responder, "next_case", lambda: {"id": "a", "key": "b"})
    poll = {"enabled": True, "preset": "claude-api"}
    assert post("/api/advisor/poll", {**poll, "ready": False}).get_json()["case"] is None
    assert post("/api/advisor/poll", {**poll, "ready": True}).get_json()["case"] == {"id": "a", "key": "b"}
