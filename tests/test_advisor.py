"""The optional AI advisor: configuration, talking to the dashboard, talking
to a model, and the background loop. No test here contacts a real model."""
import contextlib
import copy
import json
import os
import re
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from types import SimpleNamespace

import pytest

import advisor
import sentinel_app
from ztmon import again, core, flows, loopback, redact, respond, web


# ------------------------------------------------------------------ helpers
class Stub(BaseHTTPRequestHandler):
    """A throwaway local HTTP server standing in for the dashboard or ollama."""
    reply: bytes = b"{}"
    status = 200
    seen: list = []
    challenges: list = []

    def _answer(self):
        if self.path.startswith("/hello?n="):
            # As the dashboard does: prove it holds the key before being sent it.
            # Recorded apart, with what had been asked of it by then.
            nonce, _, which = self.path.split("=", 1)[1].partition("&")
            assert which == "k=helper"
            type(self).challenges.append(len(type(self).seen))
            proof = web.hello_answer(web.helper_key_path().read_text(encoding="ascii"),
                                     self.server.server_address[1], nonce, helper=True).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(proof)))
            self.end_headers()
            self.wfile.write(proof)
            return
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        headers = {name.lower(): value for name, value in self.headers.items()}
        type(self).seen.append((self.command, self.path, headers, body))
        self.send_response(self.status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(self.reply)))
        self.end_headers()
        self.wfile.write(self.reply)

    do_GET = do_POST = do_DELETE = _answer

    def log_message(self, *args):
        pass


@pytest.fixture
def server():
    Stub.reply, Stub.status, Stub.seen, Stub.challenges = b"{}", 200, [], []
    httpd = again.ask(lambda: HTTPServer(("127.0.0.1", 0), Stub))
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield httpd.server_address[1]
    httpd.shutdown()
    httpd.server_close()


@pytest.fixture
def key():
    value = "advisor-test-key-" + "x" * 30
    web.helper_key_path().write_text(value, encoding="ascii")
    yield value
    web.helper_key_path().unlink(missing_ok=True)


def state_with(findings=1):
    return {
        "threatLevel": "warning", "counts": {"critical": 0, "warning": findings, "info": 0},
        "elevated": True, "errors": {},
        "zt": {"ok": True, "peerCount": 1, "directPeers": 1,
               "networks": [{"nwid": "1234567890abcdef", "ips": ["10.10.10.201"],
                             "cidrs": ["10.10.10.201/24"], "status": "OK", "type": "PRIVATE"}]},
        "events": [{"kind": "zt-inbound", "severity": "warning", "source": "10.10.10.55",
                    "meta": {"port": 8080, "proc": "node"}}] * findings,
        "ztConnections": [], "firewall": [], "blocked": [], "allowlist": {"ips": [], "users": []},
    }


# ------------------------------------------------------------ configuration
def test_config_defaults_to_off_and_ignores_unknown_or_broken_files(monkeypatch, tmp_path):
    path = tmp_path / "cfg" / "advisor.json"
    monkeypatch.setattr(advisor, "CONFIG_PATH", path)
    assert advisor.load_config() == advisor.DEFAULTS and advisor.DEFAULTS["enabled"] is False

    path.parent.mkdir()
    path.write_text("{not json", encoding="utf-8")
    assert advisor.load_config() == advisor.DEFAULTS
    path.write_text('["a list"]', encoding="utf-8")
    assert advisor.load_config() == advisor.DEFAULTS
    path.write_text(json.dumps({"enabled": True, "interval_minutes": 60, "surprise": "x"}), encoding="utf-8")
    cfg = advisor.load_config()
    assert cfg["enabled"] is True and cfg["interval_minutes"] == 60 and "surprise" not in cfg


@pytest.mark.parametrize("text,why", [
    (b'{"enabled": true,\n "port": 5055\n "command": ["x"]}', "damaged or has a typing error near line 3"),
    (b'["a list"]', "damaged or has a typing error"), (b"\xff\xfe{\x00}\x00", "damaged or has a typing error")])
def test_settings_that_cannot_be_read_are_off_and_say_why(monkeypatch, tmp_path, text, why):
    monkeypatch.setattr(advisor, "CONFIG_PATH", tmp_path / "advisor.json")
    assert advisor.read_config() == (advisor.DEFAULTS, None, False)         # none yet: off, and nothing is wrong
    advisor.CONFIG_PATH.write_bytes(text)
    cfg, unread, held = advisor.read_config()
    assert cfg == advisor.DEFAULTS and unread.endswith(why) and advisor.UNREAD in unread and not held
    assert advisor.CONFIG_PATH.read_bytes() == text                         # it can be made by hand: left as it is


def test_settings_saved_with_a_mark_in_front_are_read(monkeypatch, tmp_path):
    monkeypatch.setattr(advisor, "CONFIG_PATH", tmp_path / "advisor.json")
    advisor.CONFIG_PATH.write_text(json.dumps(enabled("codex")), encoding="utf-8-sig")
    assert advisor.read_config() == (enabled("codex"), None, False)


class Held:
    """The file with the settings, which another program lets go of after `times` looks."""
    name = "advisor.json"

    def __init__(self, times, text):
        self.times, self.text = times, text

    def read_text(self, encoding):
        self.times -= 1
        if self.times >= 0:
            raise PermissionError(13, "Permission denied")
        return self.text

    def with_name(self, name):
        return advisor.Path(name)


def test_settings_that_are_held_for_a_moment_are_read_again(monkeypatch):
    monkeypatch.setattr(advisor, "past_tests", dict)
    monkeypatch.setattr(advisor.time, "sleep", lambda seconds: None)
    monkeypatch.setattr(advisor, "CONFIG_PATH", Held(2, json.dumps(enabled())))
    assert advisor.read_config() == (enabled(), None, False)

    # and longer at the start: nothing is said to the dashboard until it is known which AI it is
    dash = Dash(monkeypatch)
    monkeypatch.setattr(advisor, "ask", lambda cfg, prompt: "FIRST: quiet")
    monkeypatch.setattr(advisor, "CONFIG_PATH", Held(7, json.dumps(enabled())))
    loop = advisor.Loop(*advisor.read_config())
    assert loop.tick(1.0) == advisor.POLL_SECONDS and not dash.polls
    loop.tick(2.0)
    assert dash.polls[0]["enabled"] is True and dash.polls[0]["preset"] == "claude" and "unread" not in dash.polls[0]


def test_settings_that_stay_held_are_told_until_an_ai_is_chosen(monkeypatch, tmp_path):
    monkeypatch.setattr(advisor, "past_tests", dict)
    monkeypatch.setattr(advisor.time, "sleep", lambda seconds: None)
    dash = Dash(monkeypatch)
    monkeypatch.setattr(advisor, "CONFIG_PATH", Held(10**6, "{}"))
    loop = advisor.Loop(*advisor.read_config())
    loop.tick(1.0)
    assert not dash.polls
    monkeypatch.setattr(advisor, "HELD_SECONDS", 0.0)
    loop = advisor.Loop(*advisor.read_config())
    loop.tick(1.0)
    assert dash.polls[0]["enabled"] is False and dash.polls[0]["unread"] is True
    assert dash.polls[0]["error"] == f"{advisor.UNREAD}: advisor.json cannot be opened (Permission denied)"
    monkeypatch.setattr(advisor, "CONFIG_PATH", tmp_path / "advisor.json")
    dash.wanted = "codex"
    loop.tick(2.0)
    dash.wanted = None
    loop.tick(3.0)
    assert dash.polls[-1]["preset"] == "codex" and "unread" not in dash.polls[-1]
    assert advisor.UNREAD not in str(dash.polls[-1]["error"])


def test_the_page_says_what_is_wrong_while_no_ai_is_used():
    script = (core.ROOT / "static" / "sentinel.js").read_text(encoding="utf-8")
    off = script[script.index("} else if (!adv.enabled) {"):script.index("} else if (adv.error) {")]
    assert "${adv.error}" in off


@pytest.mark.parametrize("preset", sorted(advisor.PRESETS))
def test_init_writes_a_working_config_for_every_preset(monkeypatch, tmp_path, preset):
    monkeypatch.setattr(advisor, "CONFIG_PATH", tmp_path / "deep" / "advisor.json")
    written = advisor.write_config(preset)
    assert written["enabled"] is True and advisor.load_config() == written
    assert written["provider"] in ("command", "ollama", "claude-api")
    if written["provider"] == "command":
        assert isinstance(written["command"], list) and written["command"][0] == preset
    assert advisor.provider_name(written).lower().replace(" ", "-").startswith(preset)


def test_provider_name_is_short_and_safe():
    assert advisor.provider_name({"provider": "command", "command": ["C:\\tools\\agy.exe", "-p"]}) == "agy"
    assert advisor.provider_name({"provider": "command", "command": None}) == "?"
    assert advisor.provider_name({"provider": "ollama", "model": "phi"}) == "ollama (phi)"


# ----------------------------------------------------- talking to the dashboard
def test_dashboard_calls_carry_the_key_and_never_use_a_proxy(server, key, monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://203.0.113.5:9")      # must be ignored for loopback
    Stub.reply = b'{"ok": true, "n": 1}'
    assert advisor._api(server, "/api/state") == {"ok": True, "n": 1}
    assert advisor._api(server, "/api/advice", {"text": "hello"}) == {"ok": True, "n": 1}
    advisor._api(server, "/api/advice", method="DELETE")
    methods = [(m, p) for m, p, _, _ in Stub.seen]
    assert methods == [("GET", "/api/state"), ("POST", "/api/advice"), ("DELETE", "/api/advice")]
    assert all(h.get(advisor.KEY_HEADER.lower()) == key for _, _, h, _ in Stub.seen)
    # each call was preceded by its own challenge: the key is never sent on trust
    assert Stub.challenges == [0, 1, 2]
    assert json.loads(Stub.seen[1][3]) == {"text": "hello"}


def test_dashboard_problems_are_explained(server, key):
    Stub.reply = b"<html>not json</html>"
    with pytest.raises(advisor.AdvisorError, match="did not answer"):
        advisor._api(server, "/api/state")
    Stub.status = 401
    with pytest.raises(advisor.AdvisorError, match="did not answer"):
        advisor._api(server, "/api/state")
    with pytest.raises(advisor.AdvisorError, match="did not answer"):
        advisor._api(1, "/api/state")                               # nothing listens on port 1


def test_no_key_means_start_the_dashboard_first():
    web.helper_key_path().unlink(missing_ok=True)
    with pytest.raises(advisor.AdvisorError, match="start the FirewallMate dashboard"):
        advisor._api(5055, "/api/state")


# ------------------------------------------------------------------- prompt
def fake_dashboard(monkeypatch, state, history=(), unread=()):
    def api(port, path, payload=None, method=None):
        if path.partition("?")[0] == "/api/state":
            return state
        if path.startswith("/api/events"):
            wanted = path.partition("severity=")[2].split(",")
            return {"events": [row for row in history if row.get("severity", "info") in wanted], "unread": list(unread)}
        api.posted.append((path, payload, method))
        return {"ok": True}
    api.posted = []
    monkeypatch.setattr(advisor, "_api", api)
    return api


def test_prompt_is_instructions_plus_a_digest_with_no_identifiers(monkeypatch):
    fake_dashboard(monkeypatch, state_with())
    prompt, red, digest = advisor.build_prompt(5055)
    assert prompt.startswith(advisor.INSTRUCTIONS)
    assert "10.10.10.55" not in prompt and "1234567890abcdef" not in prompt
    assert "zt-peer-1" in prompt and digest["current_findings"][0]["source"] == "zt-peer-1"
    assert red.restore("zt-peer-1 is noisy") == "10.10.10.55 is noisy"
    assert json.loads(prompt[len(advisor.INSTRUCTIONS):])["threat_level"] == "warning"


def test_an_old_alert_is_told_however_many_notes_came_after_it(monkeypatch):
    def told(notes, **more):
        rows = [{"kind": "zt-inbound", "severity": "info", "source": None, "moment": 1000 + n} for n in range(notes)]
        alert = {"kind": "failed-logon", "severity": "critical", "source": None, "moment": 7}
        fake_dashboard(monkeypatch, state_with(), [*rows, alert], **more)
        digest = advisor.build_prompt(5055)[2]
        return {row["severity"] for row in digest["alert_history"]}, "alert_history" in digest["not_complete"]
    assert told(3) == ({"info", "critical"}, False)
    monkeypatch.setattr(advisor, "PAST_ROWS", 40)
    assert told(39) == ({"info", "critical"}, False)
    assert told(40) == ({"info", "critical"}, True)         # it may not take these for all that there are
    assert told(3, unread=["notes"]) == ({"info", "critical"}, True)


def test_the_dashboard_gives_alerts_and_notes_apart(sentinel, monkeypatch):
    client, headers = sentinel
    for n, severity in enumerate(["warning", "info", "info", "critical"]):
        core.append_event({"key": str(n), "severity": severity, "kind": "zt-inbound",
                           "ts": f"2026-01-0{n + 1}T00:00:00Z"})
    asked = []

    def api(port, path):
        asked.append(path)
        return client.get(path, headers=headers).get_json()
    monkeypatch.setattr(advisor, "_api", api)
    rows, cut = advisor._past(5055)
    assert [row["key"] for row in rows] == ["3", "2", "1", "0"] and not cut and len(asked) == 2


def test_an_oversized_summary_is_trimmed_then_refused(monkeypatch):
    history = [{"kind": "zt-inbound", "severity": "warning", "source": f"10.10.10.{n % 250 + 1}",
                "ts": f"2026-01-{n % 28 + 1:02d}T{n % 24:02d}:00:00"} for n in range(600)]
    fake_dashboard(monkeypatch, state_with(findings=60), history)
    full, _, _ = advisor.build_prompt(5055)

    monkeypatch.setattr(advisor, "MAX_PROMPT_CHARS", len(full) - 1)
    trimmed, _, digest = advisor.build_prompt(5055)
    assert len(trimmed) < len(full)
    assert len(digest["alert_history"]) <= 8 and len(digest["current_findings"]) <= 25

    monkeypatch.setattr(advisor, "MAX_PROMPT_CHARS", 200)
    with pytest.raises(advisor.AdvisorError, match="too large"):
        advisor.build_prompt(5055)


def test_a_surviving_identifier_stops_the_send(monkeypatch):
    fake_dashboard(monkeypatch, state_with())
    real = redact.build_digest

    def leaky(state, history):
        digest, red = real(state, history)
        digest["oops"] = "seen from 10.10.10.55"          # a raw address slipped through
        return digest, red

    monkeypatch.setattr(redact, "build_digest", leaky)
    with pytest.raises(advisor.AdvisorError, match="refusing to send"):
        advisor.build_prompt(5055)


@pytest.mark.parametrize("server, program", [("svc.updater", "svc.updater"),
                                             ("COM.docker.Backend", "com.docker.backend")])
def test_a_config_cannot_name_its_server_like_a_program_and_stop_every_question(monkeypatch, server, program):
    """Somebody else writes such a config. Without the program's name the rest is still asked."""
    found = {"key": "exposed:5900", "kind": "exposure", "severity": "warning", "source": "",
             "meta": {"port": 5900, "proc": program, "reachable": "open"}}
    attack = {"key": "fail:x", "kind": "failed-logon", "severity": "critical", "source": "203.0.113.9",
              "meta": {"count": 500, "origin": "remote", "users": ["admin"], "logonType": "Network"}}
    tunnel = {"productId": "openvpn", "status": "idle", "ips": [], "sources": ["config"],
              "details": {"kind": "openvpn", "configs": [{"remotes": [server], "problems": []}]}}
    fake_dashboard(monkeypatch, {**state_with(), "events": [found, attack], "vpns": [tunnel]})
    for prompt in (advisor.build_prompt(5055)[0], advisor.build_question(5055, "fail:x", advisor.DECIDE)[0]):
        assert "500" in prompt and server.lower() not in prompt.lower() and "unnamed" in prompt
    fake_dashboard(monkeypatch, {**state_with(), "events": [found, attack], "vpns": []})
    assert program in advisor.build_prompt(5055)[0]


# ------------------------------------------------------- command providers
class Done:
    def __init__(self, stdout="reply", stderr="", returncode=0):
        self.stdout, self.stderr, self.returncode = stdout, stderr, returncode


def with_tool(monkeypatch, result):
    def fake_run(args, timeout, env, **kwargs):
        if isinstance(result, Exception):
            raise result
        return result
    monkeypatch.setattr(advisor.shutil, "which", lambda name: f"C:\\tools\\{name}.exe")
    monkeypatch.setattr(advisor.core, "_run", fake_run)


def test_reply_is_tidied_and_bounded(monkeypatch):
    noisy = "\x1b[1mFIRST\x1b[0m: fine\r\n\x1b]0;title\x07PATTERNS: none\x00\x08\n" + "x" * 9000
    with_tool(monkeypatch, Done(stdout=noisy))
    reply = advisor.ask({"provider": "command", "command": ["agy", "-p", "{prompt}"]}, "p")
    assert reply.startswith("FIRST: fine\nPATTERNS: none\n") and len(reply) == advisor.MAX_REPLY_CHARS
    assert "\x1b" not in reply and "\x00" not in reply and "\r" not in reply


@pytest.mark.parametrize("result,expected", [
    (Done(stdout="", stderr="not signed in\nrun agy login", returncode=1), "failed (exit 1): not signed in"),
    (Done(stdout="   \n", returncode=0), "no output"),
    (Done(stdout="partial", stderr="", returncode=3), "failed (exit 3): no output"),
])
def test_tool_failures_are_reported_with_their_reason(monkeypatch, result, expected):
    with_tool(monkeypatch, result)
    with pytest.raises(advisor.AdvisorError) as err:
        advisor.ask({"provider": "command", "command": ["agy", "-p", "{prompt}"]}, "p")
    assert expected in str(err.value)


def test_tool_that_hangs_cannot_be_started_or_is_missing(monkeypatch):
    import subprocess
    cfg = {"provider": "command", "command": ["agy", "-p", "{prompt}"], "timeout_seconds": 1}
    with_tool(monkeypatch, subprocess.TimeoutExpired("agy", 1))
    with pytest.raises(advisor.AdvisorError, match="did not answer in time"):
        advisor.ask(cfg, "p")
    with_tool(monkeypatch, PermissionError("blocked by policy"))
    with pytest.raises(advisor.AdvisorError, match="could not run agy"):
        advisor.ask(cfg, "p")
    monkeypatch.setattr(advisor.shutil, "which", lambda name: None)
    monkeypatch.setattr(advisor, "_TOOL_DIRS", {})
    with pytest.raises(advisor.AdvisorError, match="not installed or not on PATH"):
        advisor.ask(cfg, "p")


def test_a_real_child_process_gets_the_prompt_on_stdin_and_an_empty_folder():
    """End to end through a real process (this Python), not a mock."""
    import sys
    script = ("import os, sys; p = sys.stdin.read(); "
              "print('got', len(p), 'chars;', 'files here:', *os.listdir('.'))")
    cfg = {"provider": "command", "command": [sys.executable, "-c", script]}
    assert advisor.ask(cfg, "x" * 1234) == "got 1234 chars; files here: .git"

    script = "import sys; print('arg:', sys.argv[1])"
    cfg = {"provider": "command", "command": [sys.executable, "-c", script, "{prompt}"]}
    tricky = 'a "quoted" & piped | $(thing) %PATH% ^caret'
    assert advisor.ask(cfg, tricky) == f"arg: {tricky}"


# ------------------------------------------------------------------- ollama
def test_ollama_talks_only_to_this_pc_and_returns_the_reply(server):
    Stub.reply = json.dumps({"response": "  FIRST: nothing urgent \n"}).encode()
    cfg = {"provider": "ollama", "url": f"http://127.0.0.1:{server}/api/generate", "model": "phi"}
    assert advisor.ask(cfg, "the prompt") == "FIRST: nothing urgent"
    sent = json.loads(Stub.seen[0][3])
    assert sent == {"model": "phi", "prompt": "the prompt", "stream": False}


@pytest.mark.parametrize("size", [100, 8000, 8001, 13_000, advisor.MAX_PROMPT_CHARS])
def test_ollama_is_given_room_for_every_question_and_its_answer(server, size):
    Stub.reply = json.dumps({"response": "fine"}).encode()
    advisor.ask({"provider": "ollama", "url": f"http://127.0.0.1:{server}/api/generate"}, "x" * size)
    sent = json.loads(Stub.seen[0][3])
    assert len(sent["prompt"]) == size
    # what Ollama takes unless it is asked for more; about three characters a token, and room for twenty verdicts
    assert sent.get("options", {}).get("num_ctx", 4096) >= size // 3 + 1000


def gives_up(*_args, **_named):
    raise RecursionError("Stack overflow while decoding a JSON array")


def test_ollama_problems_are_explained(server, monkeypatch):
    cfg = {"provider": "ollama", "url": f"http://127.0.0.1:{server}/api/generate"}
    Stub.reply = b'{"response": ""}'
    with pytest.raises(advisor.AdvisorError, match="empty reply"):
        advisor.ask(cfg, "p")
    Stub.reply = b"not json"
    with pytest.raises(advisor.AdvisorError, match="did not answer"):
        advisor.ask(cfg, "p")
    # Brackets in brackets: how many Python can take depends on its version and on the PC. Beyond that it gives up in
    # a way of its own, below it they are only broken. Both are said in words. Not sent: some PCs cut off a long answer
    with monkeypatch.context() as held:
        held.setattr("http.client.HTTPResponse.read", lambda *_: b"[" * 100_000)
        with pytest.raises(advisor.AdvisorError,
                           match=r"^ollama did not answer: (Too many brackets inside|Expecting value)"):
            advisor.ask(cfg, "p")
    with monkeypatch.context() as held:                     # and here it gives up on every PC
        held.setattr(advisor.json, "loads", gives_up)
        with pytest.raises(advisor.AdvisorError, match=r"^ollama did not answer: Too many brackets inside brackets"):
            advisor.ask(cfg, "p")
    assert len(Stub.seen) == 4                              # each of them was really asked
    with pytest.raises(advisor.AdvisorError, match="did not answer"):
        advisor.ask({"provider": "ollama", "url": "http://127.0.0.1:1/api/generate"}, "p")


@pytest.mark.skipif(os.name != "nt", reason="asks Windows")
def test_ollama_is_sent_nothing_while_another_account_has_its_port(server, monkeypatch, real_ollama):
    real = loopback.rows
    monkeypatch.setattr(loopback, "rows", lambda family: [      # as if Windows itself, process 4, were listening there
        row._replace(pid=4) if server in (row.here[1], row.there[1]) else row for row in real(family)])
    monkeypatch.setitem(advisor.PRESETS["ollama"], "url", f"http://127.0.0.1:{server}/api/generate")
    Stub.reply = json.dumps({"response": "CHOICE: nothing", "models": [{"name": "llama3.2"}]}).encode()
    with pytest.raises(advisor.AdvisorError, match="nothing was sent to it"):
        advisor.ask({"provider": "ollama"}, "the prompt")
    state, why = advisor.setup_state("ollama")              # and the page does not call it ready
    assert state == "setup" and "nothing was sent to it" in why
    assert Stub.seen == []


@pytest.mark.skipif(os.name != "nt", reason="asks Windows")
@pytest.mark.parametrize("family,address", [(socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")])
def test_only_a_program_of_this_account_counts_as_ours(monkeypatch, family, address):
    try:
        door = again.ask(lambda: socket.create_server((address, 0), family=family))
    except OSError:
        pytest.skip("this PC has no IPv6")
    with door, again.connection(door.getsockname()[:2], 30) as sock:
        assert loopback.is_ours(sock)
        listed = loopback.rows(family)
        for seen in ([], [row._replace(pid=4) for row in listed],
                     [row for row in listed if row.state != 2],     # nobody is said to have taken the port
                     [row._replace(made=1) for row in listed]):     # taken by one that ended and left its number
            monkeypatch.setattr(loopback, "rows", lambda family, seen=seen: seen)
            assert not loopback.is_ours(sock)


def test_an_endless_reply_of_ollama_is_not_read_to_its_end(server, monkeypatch):
    monkeypatch.setattr(advisor, "MAX_OLLAMA_BYTES", 1000, raising=False)
    Stub.reply = json.dumps({"response": "x" * 2000}).encode()
    with pytest.raises(advisor.AdvisorError, match="did not answer"):
        advisor.ask({"provider": "ollama", "url": f"http://127.0.0.1:{server}/api/generate"}, "p")


@pytest.mark.parametrize("start,drop,end", [
    (b"HTTP/1.1 200 OK\r\nX-Slow: ", b"a", b'\r\n\r\n{"response": "late"}'),
    (b"HTTP/1.1 200 OK\r\n\r\n", b" ", b'{"response": "late"}')])
def test_a_reply_of_ollama_that_drips_in_is_given_up_in_time(start, drop, end):
    door, over = again.ask(lambda: socket.create_server(("127.0.0.1", 0))), threading.Event()

    def drip():
        caller, _ = door.accept()
        with caller, contextlib.suppress(OSError):          # it hangs up
            caller.recv(65536)
            caller.sendall(start)
            for _ in range(200):                            # 20 seconds, and never a long silence
                if over.wait(0.1):
                    return
                caller.sendall(drop)
            caller.sendall(end)
    thread = threading.Thread(target=drip, daemon=True)
    thread.start()
    with door, pytest.raises(advisor.AdvisorError, match="not complete after 1 seconds"):
        advisor.ask({"provider": "ollama", "url": f"http://127.0.0.1:{door.getsockname()[1]}/api/generate",
                     "timeout_seconds": 1}, "p")
    over.set()
    thread.join(60)


@pytest.mark.parametrize("drop", [b" ", b""], ids=["drips", "silent"])
@pytest.mark.parametrize("start", [b"HTTP/1.1 200 OK\r\nX-Slow: ", b'HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n{'],
                         ids=["in the head", "in the answer"])
def test_a_wait_that_windows_ends_early_is_still_a_reply_that_came_too_late(monkeypatch, start, drop):
    # Windows ended 114 of 480 waits up to 11 ms before their time, so the clock had not come as far when the reply
    # was cut off. Here it never does. It is "too late" all the same: after that Ollama is left alone for a while.
    monkeypatch.setattr(advisor, "time", SimpleNamespace(**{**vars(time), "monotonic": lambda: 0.0}))
    door, over = again.ask(lambda: socket.create_server(("127.0.0.1", 0))), threading.Event()

    def answer():
        caller, _ = door.accept()
        with caller, contextlib.suppress(OSError):          # it hangs up
            caller.recv(65536)
            caller.sendall(start)
            while not over.wait(0.1):
                caller.sendall(drop)
    thread = threading.Thread(target=answer, daemon=True)
    thread.start()
    with door, pytest.raises(advisor.TimedOut, match="not complete after 1 seconds"):
        advisor.ask({"provider": "ollama", "url": f"http://127.0.0.1:{door.getsockname()[1]}/api/generate",
                     "timeout_seconds": 1}, "p")
    over.set()
    thread.join(60)


# ------------------------------------------------------------------- review
def test_review_posts_the_reply_with_real_names_restored(monkeypatch):
    api = fake_dashboard(monkeypatch, state_with())
    monkeypatch.setattr(advisor, "ask", lambda cfg, prompt: "FIRST: look at zt-peer-1")
    cfg = dict(advisor.DEFAULTS, **advisor.PRESETS["agy"])
    reply, digest = advisor.review(cfg)
    assert reply == "FIRST: look at zt-peer-1"                 # what the model said (labels)
    assert api.posted == [("/api/advice", {"text": "FIRST: look at 10.10.10.55", "provider": "agy"}, None)]
    assert digest["threat_level"] == "warning"


def test_fingerprint_changes_only_when_the_findings_do(monkeypatch):
    def mark(state, history=()):
        fake_dashboard(monkeypatch, state, history)
        return advisor.build_prompt(5055)[1].mark
    one = mark(state_with())
    assert one == mark(state_with()) != mark(state_with(findings=2))
    alert = {"kind": "zt-inbound", "severity": "warning", "source": "10.10.10.55", "ts": "2026-01-01T00:00:00Z"}
    assert one == mark(state_with(), [alert])                  # history alone does not trigger a review


@pytest.mark.parametrize("own", [1, 59, 60, 62])
def test_what_the_patterns_find_changes_no_fingerprint_however_much_there_is(monkeypatch, own):
    marks, lengths = set(), set()
    for patterns in (0, 3, 0, 90):
        state = state_with(findings=own)
        state["events"] += [{"kind": "pattern", "severity": "info", "source": None, "title": "x",
                             "meta": {"text": "a long text " * 20}}] * patterns
        state["counts"]["info"] = patterns
        state["ztConnections"] = [{"remote": f"10.10.10.{n}", "direction": "inbound", "lport": 22, "proc": "a" * 60}
                                  for n in range(20, 60)]
        fake_dashboard(monkeypatch, state)
        _, red, digest = advisor.build_prompt(5055)
        marks.add(red.mark)
        lengths.add(len(digest["live_zerotier_connections"]))
    assert len(marks) == 1, lengths


# ------------------------------------------------------------- command line
@pytest.fixture
def cli(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(advisor, "CONFIG_PATH", tmp_path / "advisor.json")

    def run(*args):
        monkeypatch.setattr("sys.argv", ["advisor.py", *args])
        code = advisor.main()
        out = capsys.readouterr()
        return code, out.out, out.err
    return run


def test_cli_init_preview_and_off_switch(cli, monkeypatch):
    fake_dashboard(monkeypatch, state_with())
    code, out, _ = cli("--once")
    assert code == 0 and "The advisor is off" in out            # nothing is sent until configured

    code, out, _ = cli("--preview")                             # preview works even while off
    assert code == 0 and out.startswith(advisor.INSTRUCTIONS) and "10.10.10.55" not in out

    code, out, _ = cli("--init", "ollama")
    assert code == 0 and "Wrote" in out and advisor.load_config()["enabled"] is True
    assert "until you sign in to Windows again" in out          # one that runs already does not read the file


def test_cli_once_prints_the_reply_and_reports_errors(cli, monkeypatch):
    api = fake_dashboard(monkeypatch, state_with())
    cli("--init", "agy")
    monkeypatch.setattr(advisor, "ask", lambda cfg, prompt: "FIRST: all quiet")
    code, out, _ = cli("--once")
    assert code == 0 and out.strip() == "FIRST: all quiet" and len(api.posted) == 1

    def broken(cfg, prompt):
        raise advisor.AdvisorError("agy did not answer in time")
    monkeypatch.setattr(advisor, "ask", broken)
    code, out, err = cli("--once")
    assert code == 1 and "advisor: agy did not answer in time" in err


def test_the_command_line_says_that_the_settings_cannot_be_read(cli, monkeypatch):
    advisor.CONFIG_PATH.write_text("{not json", encoding="utf-8")
    code, out, err = cli("--once")
    assert code == 1 and advisor.UNREAD in err and "is off" not in out
    given = []
    monkeypatch.setattr(advisor, "run", lambda *args: given.append(args))
    code, out, err = cli()
    assert advisor.UNREAD in err and "is off" not in out
    assert given == [(advisor.DEFAULTS, None, advisor.read_config()[1], False)]


def test_while_off_it_keeps_running_so_the_page_can_turn_it_on(cli, monkeypatch):
    rounds = []

    def tick(self, now):
        rounds.append(self.cfg.get("enabled"))
        raise KeyboardInterrupt
    monkeypatch.setattr(advisor.Loop, "tick", tick)
    with pytest.raises(KeyboardInterrupt):
        cli()
    assert rounds == [False]


# --------------------------------------------------- the check-in loop
class Dash:
    """The dashboard as the loop sees it: check-ins, answers, the picture."""

    def __init__(self, monkeypatch, state=None, questions=(), wanted=None, down=False):
        self.state, self.questions, self.wanted, self.down = state or state_with(), list(questions), wanted, down
        self.polls, self.answers, self.advice = [], [], []
        monkeypatch.setattr(advisor, "_api", self)

    def __call__(self, port, path, payload=None, method=None):
        if self.down:
            raise advisor.AdvisorError("the dashboard on port 5055 did not answer")
        if path == "/api/advisor/poll":
            self.polls.append(payload)
            return {"ok": True, "wanted": self.wanted,
                    "questions": [q for q in self.questions if q not in [a["id"] for a in self.answers]]}
        if path == "/api/advisor/answer":
            self.answers.append(payload)
            if payload["state"] in ("answered", "failed"):
                self.questions = [q for q in self.questions if q["id"] != payload["id"]]
            return {"ok": True}
        if path.partition("?")[0] == "/api/state":
            return self.state
        if path.startswith("/api/events"):
            return {"events": []}
        if path == "/api/advice":
            self.advice.append(payload)
            return {"ok": True}
        raise AssertionError(path)


def keyed(state):
    state["events"] = [dict(e, key=f"zt:10.10.10.55:{n}") for n, e in enumerate(state["events"])]
    return state


def enabled(preset="claude", **extra):
    return {**advisor.DEFAULTS, **copy.deepcopy(advisor.PRESETS[preset]), "enabled": True, **extra}


def test_the_mark_of_a_setup_changes_with_who_is_asked_and_says_nothing_of_it():
    by_hand = {"provider": "command", "command": ["C:/tools/mine.exe", "--key", "s3cret"], "timeout": 60}
    mark = advisor.setup_of(by_hand)
    assert re.fullmatch("[0-9a-f]{16}", mark) and advisor.setup_of({**by_hand, "timeout": 90, "port": 1}) == mark
    others = [{"provider": "ollama"}, {"command": ["C:/tools/other.exe", "--key", "s3cret"]}, {"model": "m"},
              {"url": "http://127.0.0.1:1/"}]
    assert len({mark, *(advisor.setup_of({**by_hand, **other}) for other in others)}) == 5


def test_a_round_reports_status_and_looks_at_the_picture_once_per_interval(monkeypatch):
    dash = Dash(monkeypatch)
    asked = []
    monkeypatch.setattr(advisor, "ask", lambda cfg, prompt: asked.append(prompt) or "FIRST: quiet")
    monkeypatch.setattr(advisor, "_find_tool", lambda name: "C:/tools/" + name)
    loop = advisor.Loop(enabled())
    assert loop.tick(1000.0) == advisor.POLL_SECONDS
    assert dash.polls[0] == {"enabled": True, "preset": "claude", "provider": "claude", "error": None,
                             "setup": advisor.setup_of(loop.cfg),
                             "ready": True, "backup": "none", "backupFor": None, "standin": None,
                             "choices": loop.choices()}
    assert len(asked) == 1 and dash.advice[0]["text"] == "FIRST: quiet"
    loop.tick(1005.0)
    assert len(asked) == 1                                      # not again until the interval is up
    loop.tick(1000.0 + 30 * 60)
    assert len(asked) == 1                                      # the picture has not changed
    dash.state = state_with(findings=2)
    loop.tick(1000.0 + 60 * 60)
    assert len(asked) == 2                                      # it has


def test_a_clock_that_was_ahead_puts_off_no_review(monkeypatch):
    dash, asked = Dash(monkeypatch), []
    monkeypatch.setattr(advisor, "ask", lambda cfg, prompt: asked.append(prompt) or "FIRST: quiet")
    loop, day = advisor.Loop(enabled()), 86400.0
    loop.tick(5000 * day)
    assert len(asked) == 1
    loop.tick(1000 * day)                                       # Windows has set the clock right
    assert len(asked) == 1
    dash.state = state_with(findings=2)
    loop.tick(1000 * day + 30 * 60)
    assert len(asked) == 2                                      # the picture has changed
    loop.tick(999 * day)                                        # set back once more, and nothing changes
    loop.tick(999 * day + 30 * 60)
    assert len(asked) == 2
    loop.tick(1000 * day + 60)
    assert len(asked) == 3                                      # and once a day regardless


def test_the_interval_has_a_floor_and_a_default():
    assert advisor.Loop(enabled(interval_minutes=0)).interval == 30 * 60
    assert advisor.Loop(enabled(interval_minutes=1)).interval == 5 * 60
    assert advisor.Loop(enabled(interval_minutes="x")).interval == 30 * 60


def test_a_question_about_one_finding_gets_that_finding_and_context(monkeypatch):
    state = keyed(state_with(findings=2))
    state["events"][1] = dict(state["events"][1], kind="failed-logon",
                              meta={"origin": "browser", "count": 3, "process": ["msedge.exe"]})
    dash = Dash(monkeypatch, state, questions=[{"id": "q1", "key": state["events"][1]["key"]}])
    prompts = []
    monkeypatch.setattr(advisor, "ask", lambda cfg, prompt: prompts.append(prompt) or "zt-peer-1 is fine")
    advisor.Loop(enabled()).tick(1.0)
    assert [a["state"] for a in dash.answers] == ["working", "answered"]
    assert dash.answers[1]["text"] == "10.10.10.55 is fine" and dash.answers[1]["provider"] == "claude"
    prompt = prompts[0]
    assert prompt.startswith(advisor.QUESTION) and "10.10.10.55" not in prompt
    data = json.loads(prompt[len(advisor.QUESTION):])
    assert data["finding"]["kind"] == "failed-logon" and data["finding"]["browsers"] == ["msedge.exe"]
    assert data["about_this_kind"] == advisor.KIND_NOTES["failed-logon"]
    assert len(data["context"]["current_findings"]) == 2
    assert "zt:" not in prompt                                   # the key names an address; never sent


def test_a_question_about_everything_posts_the_review(monkeypatch):
    dash = Dash(monkeypatch, questions=[{"id": "q1", "key": "summary"}])
    monkeypatch.setattr(advisor, "ask", lambda cfg, prompt: "FIRST: zt-peer-1")
    advisor.Loop(enabled("codex")).tick(1.0)
    assert dash.advice == [{"text": "FIRST: 10.10.10.55", "provider": "codex"}]
    assert dash.answers[-1] == {"id": "q1", "state": "answered", "text": "FIRST: 10.10.10.55",
                                "provider": "codex"}


def test_a_question_fails_politely(monkeypatch):
    state = keyed(state_with())
    dash = Dash(monkeypatch, state, questions=[{"id": "gone", "key": "no-such-finding"},
                                               {"id": "q2", "key": state["events"][0]["key"]}])
    loop = advisor.Loop(enabled())

    def broken(cfg, prompt):
        raise advisor.AdvisorError("'claude' is not installed or not on PATH")
    monkeypatch.setattr(advisor, "ask", broken)
    loop.tick(1.0)
    assert dash.answers[-1] == {"id": "gone", "state": "failed",
                                "error": "that finding is no longer on the dashboard"}
    loop.tick(2.0)
    assert dash.answers[-1]["error"] == "'claude' is not installed or not on PATH"
    loop.tick(3.0)
    assert dash.polls[-1]["error"] == "'claude' is not installed or not on PATH"   # shown on the page

    off = advisor.Loop(dict(advisor.DEFAULTS))
    dash.questions = [{"id": "q3", "key": "summary"}]
    off.tick(4.0)
    assert dash.answers[-1] == {"id": "q3", "state": "failed", "error": "choose an AI on the dashboard first"}


def test_the_page_can_switch_to_a_built_in_setup_by_name_only(monkeypatch, tmp_path):
    monkeypatch.setattr(advisor, "CONFIG_PATH", tmp_path / "advisor.json")
    dash = Dash(monkeypatch, wanted="codex")
    loop = advisor.Loop(enabled("agy", interval_minutes=45, port=5055))
    assert loop.tick(1.0) == 0.0
    saved = advisor.load_config()
    assert saved["command"] == advisor.PRESETS["codex"]["command"] and saved["interval_minutes"] == 45
    assert loop.cfg == saved
    dash.wanted = None
    loop.tick(2.0)
    assert dash.polls[-1]["preset"] == "codex"
    # anything that is not one of ours is ignored, and so is a command
    for odd in ("calc", "../agy", {"command": ["calc"]}, ["claude"]):
        dash.wanted = odd
        loop.tick(3.0)
        assert advisor.load_config()["command"] == advisor.PRESETS["codex"]["command"]
    advisor.PRESETS["codex"]["command"].append("mutated")       # the saved config is a copy
    try:
        assert advisor.load_config()["command"][-1] == "-"
    finally:
        advisor.PRESETS["codex"]["command"].pop()


def test_status_names_the_setup_and_a_missing_tool(monkeypatch):
    monkeypatch.setattr(advisor, "_find_tool", lambda name: None)
    assert advisor.preset_of(dict(advisor.DEFAULTS)) is None
    assert advisor.preset_of(enabled("codex")) == "codex"
    assert advisor.preset_of(enabled("claude", command=["claude", "-p"])) == "custom"
    assert advisor.ready_problem(enabled("codex")) == "'codex' is not installed or not on PATH"
    assert advisor.ready_problem(enabled("ollama")) is None
    assert advisor.ready_problem(dict(advisor.DEFAULTS)) is None


def test_an_unreachable_dashboard_is_retried_slowly_and_errors_do_not_kill_the_loop(monkeypatch):
    Dash(monkeypatch, down=True)
    assert advisor.Loop(enabled()).tick(1.0) == advisor.RETRY_SECONDS
    naps = []

    def tick(self, now):
        if len(naps) == 0:
            raise RuntimeError("unexpected")
        raise KeyboardInterrupt

    monkeypatch.setattr(advisor.Loop, "tick", tick)
    monkeypatch.setattr(advisor.time, "sleep", naps.append)
    with pytest.raises(KeyboardInterrupt):
        advisor.run(enabled())
    assert naps == [advisor.POLL_SECONDS]


def test_codex_reads_its_prompt_from_standard_input_in_a_read_only_sandbox():
    argv = advisor.PRESETS["codex"]["command"]
    assert argv[:2] == ["codex", "exec"] and argv[-1] == "-"
    assert argv[argv.index("--sandbox") + 1] == "read-only"
    assert not any("{prompt}" in a for a in argv)                # never on the command line


def test_state_folder_is_the_throwaway_one():
    assert str(core.DATA) in str(web.key_path())


def test_an_unexpected_failure_still_closes_the_question(monkeypatch):
    state = keyed(state_with())
    dash = Dash(monkeypatch, state, questions=[{"id": "q1", "key": state["events"][0]["key"]}])

    def broken(cfg, prompt):
        raise ValueError("invalid literal for int()")
    monkeypatch.setattr(advisor, "ask", broken)
    loop = advisor.Loop(enabled())
    assert loop.tick(1.0) == advisor.POLL_SECONDS                # the loop goes on
    assert [a["state"] for a in dash.answers] == ["working", "failed"]
    assert re.fullmatch(r"unexpected error: ValueError at advisor\.py:\d+", dash.answers[-1]["error"])


def test_while_the_ai_thinks_the_advisor_keeps_checking_in(monkeypatch):
    state = keyed(state_with())
    dash = Dash(monkeypatch, state, questions=[{"id": "q1", "key": state["events"][0]["key"]}])
    monkeypatch.setattr(advisor, "HEARTBEAT_SECONDS", 0.05)

    def busy():
        return [p for p in dash.polls if p.get("busy")]

    def slow(cfg, prompt):
        end = advisor.time.monotonic() + 20
        while len(busy()) < 2 and advisor.time.monotonic() < end:
            advisor.time.sleep(0.01)
        return "ok"
    monkeypatch.setattr(advisor, "ask", slow)
    advisor.Loop(enabled()).tick(1.0)
    assert len(busy()) >= 2 and busy()[0]["preset"] == "claude"
    assert dash.answers[-1]["state"] == "answered"


def test_no_fault_ends_the_checking_in(monkeypatch):
    """Else the page would call a helper that thinks for long switched off."""
    tried = []

    def fails(*_, **__):
        tried.append(True)
        raise [ValueError, advisor.AdvisorError, MemoryError][len(tried) % 3]
    monkeypatch.setattr(advisor, "HEARTBEAT_SECONDS", 0.02)
    monkeypatch.setattr(advisor, "_api", fails)
    end = advisor.time.monotonic() + 20
    with advisor.Loop(enabled())._busy():
        while len(tried) < 4 and advisor.time.monotonic() < end:
            advisor.time.sleep(0.01)
    assert len(tried) >= 4


def test_answers_in_any_script_are_sent_as_utf8(server, key):
    text = "答" * 4000
    advisor._api(server, "/api/advice", {"text": text})
    _, _, _, body = Stub.seen[-1]
    assert len(body) < 16 * 1024 and json.loads(body.decode("utf-8"))["text"] == text


def test_half_a_character_in_an_answer_does_not_stop_the_helper(server, key, monkeypatch, tmp_path):
    assert advisor._tidy("a\ud800b\udfff \U0001f600\n\ue000") == "ab \U0001f600\n\ue000"
    monkeypatch.setattr(advisor, "CONFIG_PATH", tmp_path / "advisor.json")
    row = {"ok": False, "at": 5, "error": "it said \ud800", "setup": advisor._setup_id("codex")}
    (tmp_path / "advisor-tests.json").write_text(json.dumps({"codex": row}), encoding="utf-8")     # from before
    loop = advisor.Loop(dict(advisor.DEFAULTS, port=server))
    assert loop.tick(1.0) == advisor.POLL_SECONDS
    _, path, _, body = Stub.seen[-1]
    told = {c["name"]: c["test"] for c in json.loads(body.decode("utf-8"))["choices"]}
    assert path == "/api/advisor/poll" and told["codex"]["error"] == "it said ?"


def test_a_hand_made_setup_is_kept_beside_a_chosen_one(monkeypatch, tmp_path):
    monkeypatch.setattr(advisor, "CONFIG_PATH", tmp_path / "advisor.json")
    mine = enabled("ollama", model="my-own-model")
    advisor.CONFIG_PATH.write_text(json.dumps(mine), encoding="utf-8")
    Dash(monkeypatch, wanted="claude")
    advisor.Loop(advisor.load_config()).tick(1.0)
    assert advisor.load_config()["command"] == advisor.PRESETS["claude"]["command"]
    backup = json.loads((tmp_path / "advisor.json.bak").read_text(encoding="utf-8"))
    assert backup["model"] == "my-own-model"


# ------------------------------------------------------- the AI that stands in for Ollama
MAY_STAND_IN = {"claude-api": {"agy", "codex", "ollama"}, "ollama": {"claude", "agy", "codex"}}     # and nothing else
GOOD_CHOICE = "CHOICE: notify\nWHY: odd hour\nUNSURE: no"


class Two:
    """Ollama and the AI that may stand in for it. `ollama` and `other` are what each says or raises."""

    def __init__(self, monkeypatch):
        self.ollama, self.other, self.asked = "from ollama", "from the other", []
        monkeypatch.setattr(advisor, "ask", self.ask)
        monkeypatch.setattr(advisor, "_find_tool", lambda name: "C:/tools/" + name)

    def ask(self, cfg, prompt):
        name = "ollama" if cfg["provider"] == "ollama" else cfg["command"][0]
        self.asked.append((name, cfg, prompt))
        said = self.ollama if name == "ollama" else self.other
        if isinstance(said, Exception):
            raise said
        return said

    def names(self):
        """Who was asked since the last look, in order."""
        found = [name for name, _, _ in self.asked]
        self.asked.clear()
        return found


@pytest.fixture
def two(monkeypatch):
    return Two(monkeypatch)


@pytest.fixture
def clock():
    return SimpleNamespace(now=1000.0)


def late():
    return advisor.TimedOut("ollama did not answer: timed out")


@pytest.mark.parametrize("status, reply", [
    (404, b'{"error": "model \'llama3.2\' not found"}'), (500, b'{"error": "requires more system memory"}'),
    (200, b'{"response": " \\n "}'), (200, b"not json"), (200, b"[]"), (200, b'{"response": 5}'), (200, b"{}")])
def test_whatever_goes_wrong_with_ollama_the_ai_chosen_for_that_answers(server, monkeypatch, status, reply):
    commands = []
    monkeypatch.setattr(advisor, "_run_command",
                        lambda cfg, prompt: commands.append((cfg["command"], prompt)) or "fine")
    cfg = enabled("ollama", backup="claude", url=f"http://127.0.0.1:{server}/api/generate")
    Stub.status, Stub.reply = status, reply
    assert advisor.answer(cfg, "the prompt") == ("fine", "claude, for Ollama")
    assert commands == [(advisor.PRESETS["claude"]["command"], "the prompt")] and len(Stub.seen) == 1
    Stub.status, Stub.reply = 200, b'{"response": "better now"}'
    assert advisor.answer(cfg, "the next one") == ("better now", "ollama (llama3.2)")       # Ollama goes first again
    assert len(commands) == 1


def test_an_ollama_that_is_not_there_or_cut_off_counts_as_no_answer(monkeypatch):
    """Nothing listens, or it ends in the middle of its answer: both quickly, so neither is a time-out."""
    def cut_off():
        conn, _ = listener.accept()
        with conn:
            got = b""
            while not got.endswith(b"}"):       # the whole question, or Windows would report a reset instead
                got += conn.recv(65536)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n{\"response\": \"half")
    monkeypatch.setattr(advisor, "_run_command", lambda cfg, prompt: "fine")
    with again.ask(lambda: socket.create_server(("127.0.0.1", 0))) as listener:
        threading.Thread(target=cut_off, daemon=True).start()
        for port in (listener.getsockname()[1], 1):
            cfg = enabled("ollama", backup="codex", url=f"http://127.0.0.1:{port}/api/generate")
            trouble = advisor.Trouble()
            assert advisor.answer(cfg, "p", trouble=trouble) == ("fine", "codex, for Ollama")
            assert trouble.why.startswith("ollama did not answer") and not trouble.pausing()


def test_an_ollama_that_says_nothing_is_not_asked_again_at_once(monkeypatch):
    """A real wait of a second, for a program that takes the question and stays silent."""
    monkeypatch.setattr(advisor, "_run_command", lambda cfg, prompt: "fine")
    with again.ask(lambda: socket.create_server(("127.0.0.1", 0))) as silent:
        cfg = enabled("ollama", backup="agy", timeout_seconds=1, url=f"http://127.0.0.1:{silent.getsockname()[1]}/")
        trouble = advisor.Trouble()
        assert advisor.answer(cfg, "p", trouble=trouble) == ("fine", "agy, for Ollama")
        assert trouble.pausing()
        with pytest.raises(advisor.AdvisorError, match=r"did not answer: (timed out|its answer)"):  # alone: as it was
            advisor.answer(dict(cfg, backup=None), "p")


def test_after_a_time_out_the_stand_in_is_asked_at_once_until_the_pause_is_over(two, clock):
    cfg, trouble = enabled("ollama", backup="claude"), advisor.Trouble(lambda: clock.now)
    two.ollama = late()
    advisor.answer(cfg, "p", trouble=trouble)
    assert two.names() == ["ollama", "claude"]
    clock.now += advisor.OLLAMA_PAUSE - 1
    assert advisor.answer(cfg, "p", trouble=trouble) == ("from the other", "claude, for Ollama")
    assert two.names() == ["claude"]
    clock.now += 1                              # the pause runs from the time-out, not from the last question
    advisor.answer(cfg, "p", trouble=trouble)
    assert two.names() == ["ollama", "claude"] and trouble.pausing()        # silent again, so a new pause
    clock.now += advisor.OLLAMA_PAUSE
    two.ollama = "back"
    assert advisor.answer(cfg, "p", trouble=trouble)[0] == "back"
    assert two.names() == ["ollama"] and trouble.why == ""


def test_any_other_failure_starts_no_pause(two, clock):
    cfg, trouble = enabled("ollama", backup="claude"), advisor.Trouble(lambda: clock.now)
    two.ollama = advisor.AdvisorError("ollama returned an empty reply")
    for _ in range(3):
        advisor.answer(cfg, "p", trouble=trouble)
        assert two.names() == ["ollama", "claude"]


def test_a_stand_in_that_fails_ends_the_pause_and_both_reasons_are_given(two, clock):
    cfg, trouble = enabled("ollama", backup="claude"), advisor.Trouble(lambda: clock.now)
    two.ollama = late()
    advisor.answer(cfg, "p", trouble=trouble)
    two.names()
    two.other = advisor.AdvisorError("claude failed (exit 1): usage limit reached")
    with pytest.raises(advisor.AdvisorError, match=r"^ollama did not answer: timed out; and claude failed .*limit"):
        advisor.answer(cfg, "p", trouble=trouble)
    assert two.names() == ["claude"]
    two.ollama = "back"                         # nobody else is left, so Ollama gets the next one
    assert advisor.answer(cfg, "p", trouble=trouble) == ("back", "ollama (llama3.2)")
    assert two.names() == ["ollama"]


def test_an_answer_of_ollama_that_can_be_used_goes_nowhere_else(two):
    cfg = enabled("ollama", backup="claude")
    assert advisor.answer(cfg, "p", hard=True) == ("from ollama", "ollama (llama3.2)")
    # to be unsure is an answer: only the Claude API asks a second model then
    two.ollama = "CHOICE: notify\nWHY: odd\nUNSURE: yes"
    assert advisor.answer(cfg, "p", hard=True, check=advisor.unclear, read=advisor.parse_choice)[0] == two.ollama
    assert two.names() == ["ollama", "ollama"]


def test_both_together_are_done_before_the_dashboard_gives_up(two):
    two.ollama = late()

    def limits(seconds):
        two.asked.clear()
        advisor.answer(enabled("ollama", backup="claude", timeout_seconds=seconds), "p")
        return [cfg["timeout_seconds"] for _, cfg, _ in two.asked]
    gives_up = min(sentinel_app.STUCK_SECONDS, respond.ANSWER_WITHIN, flows.ANSWER_WITHIN)
    for high in (181, 400, 9999):
        assert sum(limits(high)) <= gives_up - 60               # a minute for all that is not the AI
    assert limits(180) == [180, 180] and limits(0) == [180, 180] and limits(20) == [20, 20]
    alone = enabled("ollama", timeout_seconds=9999)
    with pytest.raises(advisor.AdvisorError):
        advisor.answer(alone, "p")
    assert two.asked[-1][1]["timeout_seconds"] == 9999          # alone it gets what the owner wrote, as before


@pytest.mark.parametrize("chosen", sorted(advisor.PRESETS))
def test_only_what_is_on_the_list_stands_in_also_in_a_file_edited_by_hand(two, monkeypatch, tmp_path, chosen):
    monkeypatch.setattr(advisor, "CONFIG_PATH", tmp_path / "advisor.json")
    monkeypatch.setattr(advisor, "_ask_claude", at_the_limit)
    two.ollama = two.other = advisor.AdvisorError("no")
    for backup in (*advisor.PRESETS, "none", "calc", "CLAUDE", "", None, 5, True, ["claude"], {"claude": 1}):
        allowed = isinstance(backup, str) and backup in MAY_STAND_IN.get(chosen, set())
        advisor.CONFIG_PATH.write_text(json.dumps(enabled(chosen, backup=backup)), encoding="utf-8")
        cfg = advisor.load_config()
        status = advisor.Loop(cfg)._status()
        assert (status["backup"], status["backupFor"]) == ((backup, chosen) if allowed else ("none", None))
        with pytest.raises(advisor.AdvisorError):
            advisor.answer(cfg, "p")
        first = [] if chosen == "claude-api" else [chosen]
        assert two.names() == first + ([backup] if allowed else []), (chosen, backup)
        # and the same for what comes from the page
        assert advisor.write_config(chosen, backup=backup)["backup"] == (backup if allowed else None)


def at_the_limit(*args):
    raise advisor.claude_api.ApiError("the spending limit is reached")


@pytest.mark.parametrize("provider", [["ollama"], {"ollama": 1}, None, 5, "OLLAMA"])
def test_a_provider_that_is_none_of_ours_has_no_stand_in(two, provider):
    cfg = enabled("ollama", backup="claude", provider=provider)
    assert advisor._backup(cfg) is None and advisor.Loop(cfg)._status()["backup"] == "none"


def test_a_stand_in_has_no_stand_in_of_its_own(two, monkeypatch):
    monkeypatch.setattr(advisor, "_ask_claude", at_the_limit)
    two.ollama = late()
    cfg = enabled("claude-api", backup="ollama")
    assert advisor._backup(advisor._backup(cfg)) is None
    with pytest.raises(advisor.AdvisorError, match="limit is reached; and ollama did not answer"):
        advisor.answer(cfg, "p")
    assert two.names() == ["ollama"]


# As 2.0.1 writes it when Ollama is chosen, and as it was before there were stand-ins
@pytest.mark.parametrize("stored", [{"backup": None}, {}])
def test_without_a_choice_everything_is_as_it_was(two, monkeypatch, tmp_path, stored):
    monkeypatch.setattr(advisor, "CONFIG_PATH", tmp_path / "advisor.json")
    advisor.CONFIG_PATH.write_text(json.dumps({
        "enabled": True, "provider": "ollama", "command": None, "model": "llama3.2",
        "url": "http://127.0.0.1:11434/api/generate", "interval_minutes": 30, "timeout_seconds": 180, "port": 5055,
        **stored}), encoding="utf-8")
    dash = Dash(monkeypatch, questions=[{"id": "q1", "key": "summary"}, {"id": "q2", "key": "ask:wrong"}])
    loop = advisor.Loop(advisor.load_config())
    two.ollama = late()
    loop.tick(1.0)
    loop.tick(2.0)
    loop.tick(3.0)
    assert two.names() == ["ollama"] * 3                        # each time, and nobody else
    assert [a["error"] for a in dash.answers if a["state"] == "failed"] == ["ollama did not answer: timed out"] * 2
    # not running, as the fixtures have it: the status does not hold threats back for that
    status = loop._status()
    assert (status["ready"], status["standin"], status["backup"]) == (True, None, "none")
    assert status["error"] == "ollama did not answer: timed out" and status["preset"] == "ollama"


class Desk(Dash):
    """A dashboard that also hands out a threat and connections, and keeps what is said about them."""

    def __init__(self, monkeypatch, **kwargs):
        super().__init__(monkeypatch, **kwargs)
        self.said = []

    def __call__(self, port, path, payload=None, method=None):
        if path in ("/api/advisor/decision", "/api/advisor/connections", "/api/advisor/tested"):
            self.said.append(payload)
            return {"ok": True}
        return super().__call__(port, path, payload, method)


@pytest.mark.parametrize("why, asked", [
    (advisor.AdvisorError("ollama returned an empty reply"), ["ollama", "claude"] * 6),
    (late(), ["ollama"] + ["claude"] * 6)])                     # the first one waits, and no other of any kind
def test_every_kind_of_answer_names_who_gave_it(two, monkeypatch, why, asked):
    state = keyed(state_with())
    dash = Desk(monkeypatch, state=state)
    loop = advisor.Loop(enabled("ollama", backup="claude"))
    two.ollama, who = why, "claude, for Ollama"
    loop.tick(1.0)                                              # the regular review
    assert [a["provider"] for a in dash.advice] == [who]
    for n, key in enumerate(("summary", "ask:wrong", state["events"][0]["key"])):
        dash.questions = [{"id": str(n), "key": key}]
        loop.tick(2.0)
        assert (dash.answers[-1]["state"], dash.answers[-1]["provider"]) == ("answered", who)
    two.other = GOOD_CHOICE
    loop._decide({"id": "c", "key": state["events"][0]["key"]})
    assert (dash.said[-1]["choice"], dash.said[-1]["provider"]) == ("notify", who)
    two.other = "1 | safe | ordinary"
    loop._judge({"id": "b", "groups": [{"n": 1}]})
    assert (dash.said[-1]["verdicts"][0]["verdict"], dash.said[-1]["provider"]) == ("safe", who)
    assert two.names() == asked


def test_an_answer_in_the_wrong_form_is_no_answer_for_a_threat_and_for_connections(two, monkeypatch):
    state = keyed(state_with())
    dash = Desk(monkeypatch, state=state)
    loop = advisor.Loop(enabled("ollama", backup="codex"))
    two.ollama, two.other = "I would block it, I think.", GOOD_CHOICE
    loop._decide({"id": "c", "key": state["events"][0]["key"]})
    assert (dash.said[-1]["state"], dash.said[-1]["provider"]) == ("decided", "codex, for Ollama")
    two.ollama, two.other = "They all look safe.", "1 | unusual | odd folder"
    loop._judge({"id": "b", "groups": [{"n": 1}, {"n": 2}]})
    assert (dash.said[-1]["state"], dash.said[-1]["provider"]) == ("answered", "codex, for Ollama")
    two.ollama = "2 | safe | ordinary"                          # not all of them, but in the form asked for
    loop._judge({"id": "b", "groups": [{"n": 1}, {"n": 2}]})
    assert dash.said[-1]["provider"] == "ollama (llama3.2)"
    assert two.names() == ["ollama", "codex"] * 2 + ["ollama"]
    two.ollama = "CHOICE: block_day\nWHY: guessing\nUNSURE: yes"     # that is an answer, so nothing leaves the PC
    loop._decide({"id": "c", "key": state["events"][0]["key"]})
    assert (dash.said[-1]["choice"], dash.said[-1]["provider"]) == ("notify", "ollama (llama3.2)")
    assert two.names() == ["ollama"]


def ollama_is(loop, monkeypatch, models):
    monkeypatch.setattr(advisor, "_ollama_models", lambda: models)
    loop._choices_at = float("-inf")


@pytest.mark.parametrize("backup, name, maker", [
    ("claude", "Claude Code", "Anthropic"), ("agy", "Antigravity", "Google"), ("codex", "Codex", "OpenAI")])
def test_while_the_stand_in_answers_the_page_is_told_why_and_who_gets_it(two, monkeypatch, clock, backup, name, maker):
    loop = advisor.Loop(enabled("ollama", backup=backup))
    loop.trouble.clock = lambda: clock.now

    def said():
        status = loop._status()
        assert status["ready"] is True and status["error"] is None and len(status["standin"] or "") <= 300
        return status["standin"]
    now = f"{name} answers for now, and what is asked goes to {maker}."
    ollama_is(loop, monkeypatch, None)
    assert said() == f"Ollama is installed but not running. {now}"
    ollama_is(loop, monkeypatch, ["another:latest"])
    assert said() == f"Ollama runs, but does not have the model llama3.2 yet. {now}"
    ollama_is(loop, monkeypatch, ["llama3.2:latest"])
    assert said() is None                                       # nothing leaves the PC, and nothing else is claimed
    two.ollama = late()
    advisor.answer(loop.cfg, "p", trouble=loop.trouble)
    assert said() == f"Ollama did not answer in time, so it is left alone for 10 minutes. {now}"
    on, loop.cfg = loop.cfg, dict(loop.cfg, enabled=False)
    assert said() is None                                       # switched off in the middle of that: nobody answers
    loop.cfg = on
    clock.now += advisor.OLLAMA_PAUSE
    two.ollama = advisor.AdvisorError("ollama did not answer: " + "x" * 900)
    advisor.answer(loop.cfg, "p", trouble=loop.trouble)
    assert said().endswith(f"{name} was asked instead, and what was asked went to {maker}. "
                           "The next question goes to Ollama first.")
    two.ollama = "back"
    advisor.answer(loop.cfg, "p", trouble=loop.trouble)
    assert said() is None


def test_the_page_is_told_while_the_stand_in_is_still_thinking(two, monkeypatch):
    loop = advisor.Loop(enabled("ollama", backup="claude"))
    ollama_is(loop, monkeypatch, ["llama3.2"])
    two.ollama, seen = late(), []
    asked = two.ask

    def slow(cfg, prompt):
        if cfg["provider"] == "command":
            seen.append(loop._status()["standin"])
        return asked(cfg, prompt)
    monkeypatch.setattr(advisor, "ask", slow)
    advisor.answer(loop.cfg, "p", trouble=loop.trouble)
    assert "what is asked goes to Anthropic" in seen[0]


def test_without_either_the_page_says_both_and_threats_wait(monkeypatch):
    loop = advisor.Loop(enabled("ollama", backup="claude"))     # neither is on this PC, as the fixtures have it
    status = loop._status()
    assert status["error"] == "Ollama is not installed on this PC; and 'claude' is not installed or not on PATH"
    assert status["ready"] is False and status["standin"] is None
    ollama_is(loop, monkeypatch, ["llama3.2"])
    status = loop._status()
    assert (status["ready"], status["error"], status["standin"]) == (True, None, None)      # Ollama alone will do
    off = advisor.Loop(dict(loop.cfg, enabled=False))._status()
    assert (off["enabled"], off["error"], off["standin"]) == (False, None, None)
    assert (off["backup"], off["backupFor"]) == ("claude", "ollama")            # the choice is kept for later


def test_an_ollama_set_up_by_hand_is_not_judged_by_the_model_of_ours(two, monkeypatch):
    loop = advisor.Loop(enabled("ollama", backup="claude", model="my-own-model"))
    ollama_is(loop, monkeypatch, ["my-own-model:latest"])
    status = loop._status()
    assert (status["preset"], status["standin"], status["backupFor"]) == ("custom", None, "ollama")
    two.ollama = late()
    assert advisor.answer(loop.cfg, "p", trouble=loop.trouble)[1] == "claude, for Ollama"
    assert "goes to Anthropic" in loop._status()["standin"]


def test_a_test_of_ollama_asks_ollama_alone_and_a_good_one_ends_the_pause(two, monkeypatch, tmp_path):
    monkeypatch.setattr(advisor, "CONFIG_PATH", tmp_path / "advisor.json")
    dash = Desk(monkeypatch)
    loop = advisor.Loop(enabled("ollama", backup="claude"))
    two.ollama, two.other = late(), "it works"
    advisor.answer(loop.cfg, "p", trouble=loop.trouble)
    two.names()
    loop._try({"id": "t", "preset": "ollama"})
    assert dash.said[-1]["ok"] is False and "timed out" in dash.said[-1]["error"]
    assert two.names() == ["ollama"] and loop.trouble.pausing()
    loop._try({"id": "t", "preset": "claude"})                  # that Claude works says nothing about Ollama
    assert dash.said[-1]["ok"] is True and loop.trouble.pausing()
    two.names()
    two.ollama = "it works"
    loop._try({"id": "t", "preset": "ollama"})
    assert dash.said[-1]["ok"] is True and two.names() == ["ollama"] and not loop.trouble.pausing()


@pytest.mark.parametrize("wanted", ["none", "ollama", "codex", "down"])       # "ollama": the same, without a stand-in
def test_nothing_goes_on_to_a_stand_in_that_was_taken_away_meanwhile(two, monkeypatch, tmp_path, wanted):
    monkeypatch.setattr(advisor, "CONFIG_PATH", tmp_path / "advisor.json")
    state = keyed(state_with())
    dash, key = Desk(monkeypatch, state=state), state["events"][0]["key"]
    loop = advisor.Loop(enabled("ollama", backup="claude"))
    two.ollama = late()

    def meanwhile(cfg, prompt):                                 # the owner chooses while Ollama thinks
        dash.wanted, dash.down = wanted, wanted == "down"
        return two.ask(cfg, prompt)
    monkeypatch.setattr(advisor, "ask", meanwhile)
    for work in (lambda: loop.tick(1.0), lambda: loop._answer({"id": "q", "key": key}, 2.0),
                 lambda: loop._decide({"id": "c", "key": key}), lambda: loop._judge({"id": "b", "groups": [{"n": 1}]})):
        dash.wanted, dash.down = None, False
        work()
        assert two.names() == ["ollama"]
        assert ("did not answer" if wanted == "down" else "changed on the page meanwhile") in loop.error
    assert dash.advice == [] and not loop.trouble.why           # so the page does not say that Claude was asked
    if wanted != "down":
        assert [a["state"] for a in dash.said] == ["asking", "failed", "failed"]
        assert dash.answers[-1]["state"] == "failed"
        loop.tick(3.0)
        assert advisor.preset_of(loop.cfg) == (None if wanted == "none" else wanted) and loop.error is None


def test_a_new_choice_on_the_page_starts_with_ollama_again(two, monkeypatch, tmp_path):
    monkeypatch.setattr(advisor, "CONFIG_PATH", tmp_path / "advisor.json")
    dash = Desk(monkeypatch, wanted="ollama")
    real = Desk.__call__
    monkeypatch.setattr(Desk, "__call__", lambda self, port, path, *a, **k: {
        **real(self, port, path, *a, **k), **({"backup": self.backup} if path == "/api/advisor/poll" else {})})
    dash.backup = "agy"
    loop = advisor.Loop(enabled("ollama", backup="claude"))
    two.ollama = late()
    advisor.answer(loop.cfg, "p", trouble=loop.trouble)
    assert loop.trouble.pausing()
    assert loop.tick(1.0) == 0.0
    assert advisor.load_config()["backup"] == "agy" and loop.cfg["backup"] == "agy" and not loop.trouble.pausing()
    dash.backup = "claude-api"                                  # not on the list: taken as none
    loop.tick(2.0)
    assert advisor.load_config()["backup"] is None


def test_one_review_from_the_command_line_says_who_gave_it(cli, two, monkeypatch):
    fake_dashboard(monkeypatch, state_with())
    advisor.write_config("ollama", backup="claude")
    code, out, err = cli("--once")
    assert code == 0 and out.strip() == "from ollama" and "answered by ollama (llama3.2)" in err
    two.ollama = late()
    code, out, err = cli("--once")
    assert code == 0 and out.strip() == "from the other" and "answered by claude, for Ollama" in err
    advisor.write_config("claude")
    assert cli("--once") == (0, "from the other\n", "")         # without a stand-in, as before
