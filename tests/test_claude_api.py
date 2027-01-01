"""The Claude API with the owner's own key: what it may cost, and where the key may go.

No test talks to the real service or spends anything. A small server on this
PC plays the part of it, and the key is made up.
"""
import copy
import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from stand_in import theirs_to_close

import advisor
from ztmon import again
from ztmon import claude_api as api

ROOT = Path(__file__).resolve().parent.parent
KEY = "sk-ant-" + "test-" + "x1Y2" * 8              # put together here, so no scanner takes it for a real one
NOW = 1_800_000_000
D = api.DOLLAR

windows = pytest.mark.skipif(sys.platform != "win32", reason="the key is encrypted by Windows")


def reply(text="FIRST: quiet", tokens_in=1000, tokens_out=100, **extra):
    return {"content": [{"type": "thinking", "thinking": ""}, {"type": "text", "text": text}],
            "stop_reason": "end_turn", "usage": {"input_tokens": tokens_in, "output_tokens": tokens_out}, **extra}


class Service:
    """The pretend service: hands out `answers` in turn and remembers what it was sent."""

    def __init__(self):
        self.answers: list = []
        self.seen: list = []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                outer.seen.append(({k.lower(): v for k, v in self.headers.items()}, json.loads(body)))
                status, answer = outer.answers.pop(0) if outer.answers else (200, reply())
                data = answer if isinstance(answer, bytes) else json.dumps(answer).encode()
                self.send_response(status)
                if status == 307:
                    self.send_header("Location", f"http://127.0.0.1:{outer.port}/elsewhere")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                if len(data) > 32768:
                    theirs_to_close(self.connection)

            def log_message(self, *args):
                pass

        self.http = again.ask(lambda: HTTPServer(("127.0.0.1", 0), Handler))
        self.port = self.http.server_address[1]
        threading.Thread(target=self.http.serve_forever, daemon=True).start()

    @property
    def models(self):
        return [body["model"] for _, body in self.seen]


@pytest.fixture
def folder(monkeypatch, tmp_path):
    monkeypatch.setattr(api, "FOLDER", tmp_path / "appdata")
    (tmp_path / "appdata").mkdir()
    return tmp_path / "appdata"


@pytest.fixture
def service(monkeypatch, folder):
    fake = Service()
    monkeypatch.setattr(api, "URL", f"http://127.0.0.1:{fake.port}/v1/messages")
    monkeypatch.setattr(api, "_key", lambda: KEY)
    api.Ledger().set_limits()
    yield fake
    fake.http.shutdown()
    fake.http.server_close()


class Clock:
    now = float(NOW)

    def __call__(self):
        return self.now


@pytest.fixture
def book(folder):
    clock = Clock()
    ledger = api.Ledger(clock=clock)
    ledger.set_limits()
    return ledger, clock


# --------------------------------------------------------------------------- the key
@windows
def test_the_key_is_stored_encrypted_and_can_be_forgotten(folder):
    api.save_key(f"  {KEY}\n")
    assert api._key() == KEY
    for path in folder.iterdir():
        assert KEY.encode() not in path.read_bytes() and b"sk-ant" not in path.read_bytes()
    assert api.forget_key() is True and api.forget_key() is False
    with pytest.raises(api.ApiError, match="no Claude API key"):
        api._key()


@windows
def test_a_damaged_key_file_is_explained(folder):
    for junk in (b"", b"not base64 !", b"AAAA"):
        (folder / "claude-key.bin").write_bytes(junk)
        with pytest.raises(api.ApiError):
            api._key()


@pytest.mark.parametrize("text", ["", "hello", "sk-ant-", "sk-ant-admin01-" + "a" * 40, KEY + "\nX: y",
                                  "sk-ant-" + "é" * 30])
def test_what_is_not_an_ordinary_key_is_refused_without_repeating_it(folder, text):
    with pytest.raises(api.ApiError) as err:
        api.save_key(text)
    assert list(folder.iterdir()) == []
    assert len(text) < 8 or text not in str(err.value)


def test_the_key_is_never_kept_in_the_programs_folder(monkeypatch):
    for place in (api.PROGRAM, api.PROGRAM / "ztmon", api.PROGRAM / "tests" / ".." / "x"):
        monkeypatch.setattr(api, "FOLDER", place)
        with pytest.raises(api.ApiError, match="never kept inside"):
            api.save_key(KEY)


def test_the_elevated_dashboards_have_nothing_to_do_with_the_key():
    for name in ("sentinel_app.py", "sessions_app.py", "ztmon/respond.py", "ztmon/flows.py", "ztmon/web.py"):
        text = (ROOT / name).read_text(encoding="utf-8")
        assert "claude_api" not in text and "claude-key" not in text, name


@windows
def test_the_key_is_not_taken_from_a_pipe_or_the_command_line():
    for args, feed in ((["--set-key"], KEY), (["--set-key", KEY], "")):
        done = subprocess.run([sys.executable, str(ROOT / "advisor.py"), *args], input=feed, encoding="utf-8",
                              errors="replace", capture_output=True, timeout=60, check=False)
        assert done.returncode != 0
    assert KEY not in subprocess.run([sys.executable, str(ROOT / "advisor.py"), "--set-key"], input=KEY,
                                     encoding="utf-8", errors="replace",
                                     capture_output=True, timeout=60, check=False).stderr


# --------------------------------------------------------------------------- the limit
def test_prices_are_whole_numbers_rounded_up():
    assert api._price(api.HAIKU, 1_000_000, 0) == D // 10 and api._price(api.HAIKU, 0, 1_000_000) == D // 2
    assert api._price(api.SONNET, 1_000_000, 1_000_000) == 12 * D
    assert api._price(api.OPUS, 1_000_000, 1_000_000) == 24 * D
    assert api._price(api.HAIKU, 1, 0) == 1


def test_the_limits_hold_and_come_back_as_time_passes(book):
    ledger, clock = book
    for _ in range(5):
        ledger.reserve(D)
    with pytest.raises(api.LimitReached, match=r"\$5\.00 in 24 hours"):
        ledger.reserve(1)
    clock.now += 23 * 3600
    with pytest.raises(api.LimitReached):
        ledger.reserve(1)
    clock.now += 2 * 3600
    ledger.reserve(D)


def test_no_31_days_ever_hold_more_than_the_monthly_limit(book):
    ledger, clock = book
    spent = []
    for _ in range(24 * 75):                        # an owner's worst case: it asks all the time
        try:
            ledger.reserve(D)
            spent.append(clock.now)
        except api.LimitReached:
            pass
        clock.now += 3600
    month = 31 * 86400
    assert max(sum(1 for t in spent if start <= t < start + month) for start in spent) <= 150
    assert max(sum(1 for t in spent if start <= t < start + 86400) for start in spent) <= 5
    assert len(spent) > 150                         # and it did start again


def test_what_was_spent_survives_a_restart_and_a_change_of_limits(book, folder):
    ledger, clock = book
    ledger.reserve(4 * D)
    again = api.Ledger(clock=clock)
    assert again.view()["day"] == 4 * D
    again.set_limits(2 * D, 10 * D)
    assert again.view() == {"day": 4 * D, "dayLimit": 2 * D, "month": 4 * D, "monthLimit": 10 * D}
    with pytest.raises(api.LimitReached):
        again.reserve(1)


def test_setting_the_clock_back_does_not_bring_money_back(book):
    ledger, clock = book
    ledger.reserve(5 * D)
    clock.now -= 10 * 86400
    with pytest.raises(api.LimitReached):
        ledger.reserve(1)


@pytest.mark.parametrize("text", ["", "{", "[]", "{}", '{"hours": {}, "dayLimit": -1, "monthLimit": 5}',
                                  '{"hours": {"x": 1}, "dayLimit": 1, "monthLimit": 5}',
                                  '{"hours": {"1": -5}, "dayLimit": 1, "monthLimit": 5}',
                                  '{"hours": {"1": 1.5}, "dayLimit": 1, "monthLimit": 5}'])
def test_a_missing_or_damaged_record_means_no_calls(service, folder, text):
    record = folder / "claude-spend.json"
    record.write_text(text, encoding="utf-8")
    with pytest.raises(api.ApiError, match="nothing is sent"):
        api.ask("x")
    record.unlink()
    with pytest.raises(api.ApiError, match="no spending record"):
        api.ask("x")
    assert service.seen == []


@pytest.mark.parametrize("day,month", [(0, 5), (-1, 5), (6, 5)])
def test_nonsense_limits_are_refused(book, day, month):
    with pytest.raises(api.ApiError):
        book[0].set_limits(day, month)


def test_many_at_once_cannot_slip_past_the_limit(book):
    ledger, _ = book
    done = []

    def spend():
        for _ in range(4):
            try:
                ledger.reserve(D)
                done.append(1)
            except api.LimitReached:
                pass
    threads = [threading.Thread(target=spend) for _ in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(done) == 5


# --------------------------------------------------------------------------- a call
def test_a_call_is_counted_at_its_full_price_first_and_corrected_after(service, monkeypatch):
    held = []
    settle = api.Ledger.settle
    monkeypatch.setattr(api.Ledger, "settle",
                        lambda self, *a: (held.append(self.view()["day"]), settle(self, *a)))
    assert api.ask("hello", api.SONNET) == "FIRST: quiet"
    assert held == [api.worst_cost(api.SONNET, "hello")]
    assert api.Ledger().view()["day"] == 1000 * 2 + 100 * 10
    headers, body = service.seen[0]
    assert headers["x-api-key"] == KEY and headers["anthropic-version"] == api.API_VERSION
    assert body["model"] == api.SONNET and body["max_tokens"] == api.MAX_OUTPUT_TOKENS


def test_nothing_is_sent_once_the_limit_is_reached(service):
    api.Ledger().set_limits(D // 100, D)
    with pytest.raises(api.LimitReached):
        api.ask("hello", api.OPUS)
    assert service.seen == [] and api.Ledger().view()["day"] == 0


@pytest.mark.parametrize("status,free", [(400, True), (401, True), (402, True), (403, True), (404, True), (413, True),
                                         (429, True), (529, True), (500, False), (502, False), (307, False)])
def test_errors_are_explained_never_retried_and_counted_carefully(service, status, free):
    service.answers = [(status, {"error": {"message": f"echo {KEY}"}})]
    with pytest.raises(api.ApiError) as err:
        api.ask("hello")
    assert KEY not in str(err.value) and len(service.seen) == 1     # a redirect is not followed either
    assert api.Ledger().view()["day"] == (0 if free else api.worst_cost(api.HAIKU, "hello"))


@pytest.mark.parametrize("answer", [b"not json", reply(usage=None), reply(usage={"input_tokens": 5}),
                                    reply(usage={"input_tokens": -5, "output_tokens": 1})])
def test_an_answer_without_a_clear_price_counts_in_full(service, answer):
    service.answers = [(200, answer)]
    if answer == b"not json":
        with pytest.raises(api.ApiError):
            api.ask("hello")
    else:
        api.ask("hello")
    assert api.Ledger().view()["day"] == api.worst_cost(api.HAIKU, "hello")


@pytest.mark.parametrize("answer,why", [
    (reply(stop_reason="refusal"), "declined"), (reply(stop_reason="max_tokens"), "cut short"),
    (reply(text=" "), "empty"), (reply(content="x"), "empty"), ([], "could not be read")])
def test_an_answer_that_is_none_is_paid_for_and_reported(service, answer, why):
    service.answers = [(200, answer)]
    with pytest.raises(api.Declined, match=why):
        api.ask("hello")
    assert api.Ledger().view()["day"] > 0


def test_a_service_that_cannot_be_reached_counts_in_full(service, monkeypatch):
    monkeypatch.setattr(api, "URL", "http://127.0.0.1:9/v1/messages")
    with pytest.raises(api.ApiError, match="could not be reached") as err:
        api.ask("hello", timeout=5)
    assert err.value.__cause__ is None and api.Ledger().view()["day"] > 0


def test_an_answer_of_brackets_without_end_is_a_failure_like_any_other(service):
    service.answers = [(200, b"[" * 100_000)]
    with pytest.raises(api.ApiError, match="could not be reached") as err:
        api.ask("hello")
    assert err.value.__cause__ is None and api.Ledger().view()["day"] == api.worst_cost(api.HAIKU, "hello")


def test_an_answer_already_paid_for_is_used_even_if_the_record_is_stuck(service, monkeypatch):
    def stuck(self, *args):
        raise api.ApiError("the spending record is in use")
    monkeypatch.setattr(api.Ledger, "settle", stuck)
    assert api.ask("hello") == "FIRST: quiet"
    assert api.Ledger().view()["day"] == api.worst_cost(api.HAIKU, "hello")


def test_an_oversized_prompt_is_not_sent(service):
    with pytest.raises(api.ApiError, match="too large"):
        api.ask("x" * (api.MAX_PROMPT_BYTES + 1))
    assert service.seen == []


# --------------------------------------------------------------------------- the advisor
def chosen(**extra):
    return {**advisor.DEFAULTS, **copy.deepcopy(advisor.PRESETS["claude-api"]), "enabled": True, **extra}


def test_routine_looks_use_the_small_model_and_threats_a_larger_one(service):
    assert advisor.answer(chosen(), "look") == ("FIRST: quiet", "Claude API (Haiku 5.5)")
    assert advisor.answer(chosen(), "threat", hard=True)[1] == "Claude API (Sonnet 5.6)"
    assert service.models == [api.HAIKU, api.SONNET]


@pytest.mark.parametrize("first,asks_opus", [
    ("CHOICE: notify\nWHY: odd\nUNSURE: no", False), ("CHOICE: notify\nWHY: odd", False),
    ("CHOICE: notify\nWHY: odd\nUNSURE: yes", True), ("I would block it", True)])
def test_the_largest_model_is_asked_only_when_the_answer_is_unclear(service, first, asks_opus):
    service.answers = [(200, reply(first)), (200, reply("CHOICE: block_hour\nWHY: clear"))]
    text, who = advisor.answer(chosen(), "threat", hard=True, check=advisor.unclear)
    assert (who == "Claude API (Opus 5.6)") is asks_opus
    assert advisor.parse_choice(text)[0] == ("block_hour" if asks_opus else "notify")


def test_without_money_for_a_second_opinion_the_first_answer_stands(service):
    first = "CHOICE: notify\nWHY: odd\nUNSURE: yes"
    api.Ledger().set_limits(D // 5, D)
    service.answers = [(200, reply(first, 10, 5000))]
    assert advisor.answer(chosen(), "threat", hard=True, check=advisor.unclear) == (first, "Claude API (Sonnet 5.6)")
    assert service.models == [api.SONNET]


def reach_the_limit():
    api.Ledger().set_limits(D // 100, D)


def test_at_the_limit_nothing_else_is_asked_unless_the_owner_chose_a_stand_in(service, monkeypatch):
    asked = []
    monkeypatch.setattr(advisor, "ask", lambda cfg, prompt: asked.append(cfg["command"][0]) or "ok")
    reach_the_limit()
    with pytest.raises(advisor.AdvisorError, match="spending limit is reached"):
        advisor.answer(chosen(), "look")
    assert asked == [] and service.seen == []
    assert advisor.answer(chosen(backup="agy"), "look") == ("ok", "agy, for the Claude API")
    assert asked == ["agy"] and service.seen == []


def test_after_another_choice_no_second_question_is_paid_for_and_no_stand_in_is_asked(service, monkeypatch):
    said = {"ok": True, "wanted": None}
    monkeypatch.setattr(advisor, "_api", lambda *_: said)
    monkeypatch.setattr(advisor, "ask", lambda cfg, prompt: pytest.fail("something else was asked"))
    first = "CHOICE: notify\nWHY: odd\nUNSURE: yes"
    service.answers = [(200, reply(first)), (200, reply("CHOICE: block_hour\nWHY: clear")), (200, reply(first))]
    loop = advisor.Loop(chosen(backup="agy"))

    def threat():
        with loop._busy():
            return advisor.answer(loop.cfg, "threat", hard=True, check=advisor.unclear, trouble=loop.trouble)[1]
    assert threat() == "Claude API (Opus 5.6)"
    said["wanted"] = "none"
    assert threat() == "Claude API (Sonnet 5.6)" and service.models == [api.SONNET, api.OPUS, api.SONNET]
    reach_the_limit()
    with pytest.raises(advisor.AdvisorError, match="changed on the page meanwhile"):
        threat()


@pytest.mark.parametrize("backup", ["claude", "claude-api", "calc", "AGY", None, 5])
def test_the_owners_claude_plan_is_never_a_stand_in(service, monkeypatch, backup):
    monkeypatch.setattr(advisor, "ask", lambda cfg, prompt: pytest.fail("something else was asked"))
    reach_the_limit()
    with pytest.raises(advisor.AdvisorError):
        advisor.answer(chosen(backup=backup), "look")


def test_an_answer_claude_declined_is_not_taken_elsewhere(service, monkeypatch):
    monkeypatch.setattr(advisor, "ask", lambda cfg, prompt: pytest.fail("something else was asked"))
    service.answers = [(200, reply(stop_reason="refusal"))]
    with pytest.raises(advisor.AdvisorError, match="declined"):
        advisor.answer(chosen(backup="agy"), "look")


def test_when_both_fail_both_reasons_are_given(service, monkeypatch):
    monkeypatch.setattr(advisor, "_find_tool", lambda name: None)
    reach_the_limit()
    with pytest.raises(advisor.AdvisorError, match=r"limit is reached.*'agy' is not installed"):
        advisor.answer(chosen(backup="agy"), "look")


def test_the_status_says_what_was_spent_and_who_answers(service, monkeypatch):
    status = advisor.Loop(chosen())._status()
    assert status["ready"] is True and status["error"] is None and status["preset"] == "claude-api"
    assert status["spend"] == {"day": 0, "dayLimit": 5 * D, "month": 0, "monthLimit": 150 * D}
    reach_the_limit()
    status = advisor.Loop(chosen())._status()
    assert status["ready"] is False and "limit is reached" in status["error"]
    monkeypatch.setattr(advisor, "_find_tool", lambda name: "C:/tools/agy.exe")
    status = advisor.Loop(chosen(backup="agy"))._status()
    assert status["ready"] is True and status["error"] is None and status["standin"].startswith("agy answers for now")
    monkeypatch.setattr(advisor, "_find_tool", lambda name: None)
    status = advisor.Loop(chosen(backup="agy"))._status()
    assert status["ready"] is False and "not installed" in status["error"]


@windows
def test_without_a_key_the_status_says_how_to_store_one(folder):
    status = advisor.Loop(chosen())._status()
    assert status["ready"] is False and "under Set up the AI" in status["error"]


@pytest.fixture
def cli(monkeypatch, folder, tmp_path, capsys):
    monkeypatch.setattr(advisor, "CONFIG_PATH", tmp_path / "advisor.json")

    def run(*args, typed=None):
        monkeypatch.setattr("sys.argv", ["advisor.py", *args])
        if typed is not None:
            monkeypatch.setattr("sys.stdin", type("Console", (), {"isatty": lambda self: True})())
            monkeypatch.setattr(advisor.getpass, "getpass", lambda prompt: typed)
        code = advisor.main()
        out = capsys.readouterr()
        return code, out.out + out.err
    return run


@windows
def test_the_key_commands(cli, tmp_path):
    code, out = cli("--set-key", typed=KEY)
    assert code == 0 and KEY not in out and "$5.00" in out and "$150.00" in out
    assert not (tmp_path / "advisor.json").exists()             # storing a key turns nothing on
    code, out = cli("--limits", "2", "20")
    assert code == 0 and api.Ledger().view()["dayLimit"] == 2 * D
    code, out = cli("--set-key", typed=KEY)
    assert "$2.00" in out                                       # a new key does not reset the limits
    code, out = cli("--set-key", typed="something else " + KEY)
    assert code == 1 and KEY not in out
    for wrong in (("0", "5"), ("9", "5"), ("nan", "5"), ("inf", "inf")):
        assert cli("--limits", *wrong)[0] == 1
    assert "deleted" in cli("--forget-key")[1] and "No key" in cli("--forget-key")[1]


# --------------------------------------------------------------------------- the key leaks nowhere
@windows
def test_the_key_shows_up_nowhere_but_in_the_request_itself(folder, monkeypatch, capfd, sentinel, tmp_path):
    """Store a key, run every kind of round against a service that fails in every
    way and repeats the key back, and look for it in everything that comes out."""
    client, headers = sentinel
    fake = Service()
    monkeypatch.setattr(api, "URL", f"http://127.0.0.1:{fake.port}/v1/messages")
    monkeypatch.setattr(advisor, "CONFIG_PATH", tmp_path / "advisor.json")
    api.save_key(KEY)
    api.Ledger().set_limits()
    said = []

    def dashboard(port, path, payload=None, method=None):
        said.append(json.dumps(payload))
        res = (client.get(path, headers=headers) if payload is None
               else client.post(path, json=payload, headers=headers))
        said.append(res.get_data(as_text=True))
        return res.get_json()
    monkeypatch.setattr(advisor, "_api", dashboard)
    loop = advisor.Loop(chosen())
    try:
        for status in (200, 400, 401, 429, 500, 307):
            fake.answers = [(status, {"error": KEY})]
            client.post("/api/ask", json={"key": "summary"}, headers=headers)
            loop.tick(1000.0)
        monkeypatch.setattr(api, "URL", "http://127.0.0.1:9/")
        client.post("/api/ask", json={"key": "summary"}, headers=headers)
        loop.tick(1000.0)
    finally:
        fake.http.shutdown()
        fake.http.server_close()
    assert fake.seen and all(h["x-api-key"] == KEY for h, _ in fake.seen)
    assert all(KEY not in json.dumps(body) for _, body in fake.seen)
    out = capfd.readouterr()
    assert KEY not in out.out + out.err and not any(KEY in text for text in said)
    from ztmon import core
    for place in (tmp_path, folder, core.DATA):
        for path in place.rglob("*"):
            assert not path.is_file() or KEY.encode() not in path.read_bytes(), path.name


# --------------------------------------------------------------------------- found by the review
def test_a_busy_record_is_not_called_damaged(book, monkeypatch):
    ledger, _ = book

    def busy(self, *args, **kwargs):
        raise PermissionError("in use")
    monkeypatch.setattr(Path, "read_text", busy)
    with pytest.raises(api.ApiError, match="just now") as err:
        ledger.reserve(1)
    assert "delete" not in str(err.value)


def test_a_clock_that_was_wrong_for_a_while_wipes_nothing_out(book):
    ledger, clock = book
    ledger.reserve(5 * D)
    clock.now += 400 * 86400
    ledger.reserve(1)
    clock.now -= 400 * 86400
    with pytest.raises(api.LimitReached):
        ledger.reserve(1)


def test_an_unusable_second_opinion_does_not_replace_a_usable_answer(service):
    first = "CHOICE: block_hour\nWHY: guessing\nUNSURE: yes"
    service.answers = [(200, reply(first)), (200, reply("Well, it depends."))]
    assert advisor.answer(chosen(), "threat", hard=True, check=advisor.unclear) == (first, "Claude API (Sonnet 5.6)")


def test_settings_made_under_the_old_name_are_still_used(tmp_path):
    new, old = tmp_path / "FirewallMate", tmp_path / "ZeroTierSentinel"
    assert api.settings_folder(tmp_path) == new
    old.mkdir()
    (old / "advisor.json").write_text("{}", encoding="utf-8")
    assert api.settings_folder(tmp_path) == old
    new.mkdir()                                 # an empty folder is no reason to forget them
    assert api.settings_folder(tmp_path) == old
    (new / "claude-key.bin").write_bytes(b"x")
    assert api.settings_folder(tmp_path) == new
