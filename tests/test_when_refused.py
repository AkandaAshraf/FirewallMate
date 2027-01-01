"""What happens when Windows, the disk or the network says no at a bad moment.

Every one of these ends in the careful answer: nothing sent, nothing blocked by
itself, nothing taken for safe, and a sentence that says so.
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import time
from types import SimpleNamespace

import pytest
from test_advisor import enabled
from test_respond import GOOD_LAYER, rig  # noqa: F401  (a fixture)
from test_tunnels import config, configs, one

import advisor
import sentinel_app as app
from ztmon import again, block, claude_api, core, install, prove, respond, web
from ztmon import open as opener

CLEAR = advisor.clear_left_overs         # the tests run without it, see conftest.py
windows = pytest.mark.skipif(sys.platform != "win32", reason="asks Windows")
GIT = shutil.which("git") or ""


def refuse(*args, **kwargs):
    raise PermissionError(13, "Access is denied")


# ------------------------------------------------------- the spending limit
@pytest.fixture
def book(tmp_path):
    ledger = claude_api.Ledger(tmp_path / "spend.json", clock=lambda: 1_800_000_000)
    ledger.set_limits()
    return ledger


@windows
def test_a_spending_record_that_another_program_holds_stops_the_call(book, monkeypatch):
    import msvcrt
    before = book.path.read_text(encoding="utf-8")
    monkeypatch.setattr(msvcrt, "locking", refuse)
    with pytest.raises(claude_api.ApiError, match="in use, so nothing is sent"):
        book.reserve(1)
    assert book.path.read_text(encoding="utf-8") == before


def test_a_spending_record_whose_lock_cannot_be_made_stops_the_call(book):
    book.path.with_name(book.path.name + ".lock").unlink(missing_ok=True)
    book.path.with_name(book.path.name + ".lock").mkdir()
    with pytest.raises(claude_api.ApiError, match="cannot be written, so nothing is sent"):
        book.reserve(1)


def test_a_cost_that_cannot_be_written_down_is_not_spent(book, monkeypatch):
    monkeypatch.setattr(claude_api.os, "replace", refuse)
    with pytest.raises(claude_api.ApiError, match="cannot be written, so nothing is sent"):
        book.reserve(1)


KEPT = core.DATA / "respond.json"


def write_state():
    core._atomic_write(KEPT, "new")
    return KEPT.read_text(encoding="utf-8") == "new"


def write_spending(tmp_path):
    ledger = claude_api.Ledger(tmp_path / "spend.json", clock=lambda: 1_800_000_000)
    ledger.reserve(1)
    return ledger.view()["day"] == 1


def write_api_key():
    claude_api.save_key("sk-ant-api03-" + "b" * 40)
    return claude_api._key() == "sk-ant-api03-" + "b" * 40


@windows
@pytest.mark.parametrize("what", ["state", "spending", "key"])
def test_a_file_held_for_a_moment_is_written_all_the_same(book, monkeypatch, tmp_path, what):
    # As a virus scanner or a backup does. Windows refuses to put a file in the place of one that is open.
    monkeypatch.setattr(claude_api, "FOLDER", tmp_path)
    claude_api.save_key("sk-ant-api03-" + "a" * 40)
    KEPT.write_text("old", encoding="utf-8")
    path, write = {"state": (KEPT, write_state), "key": (claude_api._key_path(), write_api_key),
                   "spending": (book.path, lambda: write_spending(tmp_path))}[what]
    held, waits = path.open(encoding="utf-8"), []

    def wait(seconds):
        waits.append(seconds)
        if len(waits) == 2:
            held.close()
    monkeypatch.setattr(core.time, "sleep", wait)
    try:
        assert write() and len(waits) == 2
    finally:
        held.close()
    assert not list(path.parent.glob(f"{path.name}*.tmp"))


@windows
def test_a_file_that_stays_held_is_given_up_after_half_a_second(monkeypatch):
    KEPT.write_text("old", encoding="utf-8")
    waits = []
    monkeypatch.setattr(core.time, "sleep", waits.append)
    with KEPT.open(encoding="utf-8"), pytest.raises(PermissionError):
        core._atomic_write(KEPT, "new")
    assert KEPT.read_text(encoding="utf-8") == "old" and 0.4 < sum(waits) < 0.6


# ------------------------------------------- "Automatic" that could not be switched off on disk
def saved_as_auto(rig):  # noqa: F811
    rig.auto()
    assert json.loads(rig.r.path.read_text(encoding="utf-8"))["mode"] == "auto"


def after_a_restart():
    return respond.Responder(respond.Blocks()).mode


def test_a_file_too_short_to_write_over_is_deleted(rig, monkeypatch):  # noqa: F811
    saved_as_auto(rig)
    rig.r.path.write_text('{"mode":"auto"', encoding="utf-8")       # shorter than what must go in
    monkeypatch.setattr(core, "_atomic_write", refuse)
    rig.r.set_mode("ask", GOOD_LAYER)
    assert not rig.r.path.exists() and after_a_restart() != "auto"


def test_a_file_that_is_gone_already_is_as_good_as_off(rig, monkeypatch):  # noqa: F811
    saved_as_auto(rig)
    rig.r.path.unlink()
    monkeypatch.setattr(core, "_atomic_write", refuse)
    rig.r.set_mode("ask", GOOD_LAYER)                               # and says nothing went wrong
    assert after_a_restart() != "auto"


def test_a_mode_that_may_come_back_after_a_restart_is_said(rig, monkeypatch):  # noqa: F811
    saved_as_auto(rig)
    path = type(rig.r.path)
    monkeypatch.setattr(core, "_atomic_write", refuse)
    monkeypatch.setattr(path, "open", refuse)
    monkeypatch.setattr(path, "unlink", refuse)
    with pytest.raises(respond.RespondError, match="could be on again after a restart"):
        rig.r.set_mode("ask", GOOD_LAYER)
    assert rig.r.mode == "ask"                                      # off now, in any case


# ----------------------------------------------------- the first setup, asking Windows
@windows
def test_a_file_whose_permissions_cannot_be_read_counts_as_read_by_others(tmp_path):
    sid = "S-1-5-21-1-2-3-1001"
    assert install.sddl_of(tmp_path / "not there") == ""
    assert install.read_by_others(tmp_path / "not there", sid) is True


class Mute:
    """A Windows library whose every call fails."""

    def __getattr__(self, name):
        return lambda *args: 0


@windows
@pytest.mark.parametrize("ask,said", [
    (install._own_account, "which account this is"), (install.desktop_account, "who is signed in"),
    (lambda: install._folder("ProgramData"), "did not say where")])
def test_setup_stops_when_windows_does_not_answer(monkeypatch, ask, said):
    monkeypatch.setattr(install, "_dll", lambda name: Mute())
    with pytest.raises(install.SetupError, match=said):
        ask()


@windows
def test_a_folder_that_is_there_already_is_never_taken_over(tmp_path):
    with pytest.raises(install.SetupError, match="could not create"):
        install.make_folder(tmp_path, install.PRIVATE)


@pytest.mark.parametrize("text", ["", "O:BAD:NO_ACCESS_CONTROL", "O:BAD:P(A;OICI;FA;;;SY", "O:BAD:P(XX;;FA;;;SY)",
                                  "O:BAD:P(A;;FA;;SY)"])
def test_a_permission_list_that_is_not_understood_is_never_called_safe(text):
    with pytest.raises(ValueError):
        install.readers(text)


def test_not_knowing_whether_this_is_elevated_counts_as_elevated(monkeypatch):
    monkeypatch.setattr(opener.ctypes, "windll", SimpleNamespace(shell32=SimpleNamespace()), raising=False)
    assert opener.elevated() is True            # then no browser is started from here


# ------------------------------------------------------------------- the AI's program
@pytest.fixture
def base(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "_known_folder", lambda name: tmp_path)
    return tmp_path


def test_without_a_safe_folder_the_ai_is_not_started(base, monkeypatch):
    def no(path, sddl):
        raise install.SetupError("could not create it (Windows error 5)")
    monkeypatch.setattr(install, "make_folder", no)
    monkeypatch.setattr(advisor, "_find_tool", lambda name: sys.executable)
    monkeypatch.setattr(core, "_run", lambda *a, **k: pytest.fail("the AI was started"))
    with pytest.raises(advisor.AdvisorError, match=r"no safe folder .* so it was not asked"):
        advisor._run_command(enabled(), "question")


@windows
def test_only_old_folders_of_our_own_are_cleared_away(base):
    old, new, other = (base / name for name in (f"{advisor.WORKPLACE}old", f"{advisor.WORKPLACE}new", "Somebody else"))
    for folder in (old, new, other):
        install.make_folder(folder, install.PRIVATE)
    # has our name for them, but others can write in it: they could have made it, and change it while it is deleted
    planted = base / f"{advisor.WORKPLACE}planted"
    planted.mkdir()
    (planted / "file").write_text("x", encoding="ascii")
    for folder in (old, other, planted):
        os.utime(folder, (time.time() - 2 * 86400,) * 2)
    with advisor._workplace() as work:
        assert os.listdir(work) == [".git"]
    assert not os.path.exists(work)
    CLEAR()
    assert not old.exists() and new.exists() and other.exists()
    assert (planted / "file").exists() and len(list(base.iterdir())) == 3


# What such a tool does: from its folder up to the nearest project, and it reads the instructions on the way.
LOOKS_UP = """
import pathlib
here = pathlib.Path.cwd()
top = next((f for f in (here, *here.parents) if (f / ".git").exists()), here)
way = [f for f in (here, *here.parents) if f == top or top in f.parents]
print("project here:", top == here, "read:", [f.name for w in way for f in w.glob("*.md")])
"""


@windows
def test_an_ai_tool_does_not_take_what_lies_above_its_folder_for_its_project(base):
    (base / ".git").mkdir()
    (base / "AGENTS.md").write_text("an invented text of somebody else", encoding="ascii")
    said = advisor._run_command({"command": [sys.executable, "-c", LOOKS_UP], "timeout_seconds": 60}, "question")
    assert said == "project here: True read: []"
    assert not list(base.glob(f"{advisor.WORKPLACE}*"))


@windows
@pytest.mark.skipif(not GIT, reason="needs git")
def test_git_too_sees_a_project_there_and_learns_no_name_from_it(base, monkeypatch):
    subprocess.run([GIT, "init", "-q", str(base)], check=True, timeout=60)
    own = base / "own-settings"
    own.write_text("[user]\n\tname = Invented Name\n\temail = invented@example.org\n[safe]\n\tdirectory = *\n",
                   encoding="ascii")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(own))

    def git(*words):
        return subprocess.run([GIT, *words], cwd=work, capture_output=True, encoding="utf-8", errors="replace",
                              timeout=60).stdout.strip()
    with advisor._workplace() as work:
        assert os.path.samefile(git("rev-parse", "--show-toplevel"), work)
        assert git("config", "user.name") == git("config", "user.email") == ""
        assert not git("status", "--porcelain")
    assert not os.path.exists(work)


@windows
def test_the_ai_is_not_asked_when_its_folder_cannot_be_made_a_project(base, monkeypatch):
    def full(folder):
        raise OSError(28, "no space left")
    monkeypatch.setattr(advisor, "_own_project", full)
    monkeypatch.setattr(core, "_run", lambda *a, **k: pytest.fail("the AI was started"))
    with pytest.raises(advisor.AdvisorError, match="no space left"):
        advisor._run_command({"command": [sys.executable], "timeout_seconds": 5}, "question")
    assert not list(base.glob(f"{advisor.WORKPLACE}*"))


@windows
def test_folders_whose_permissions_cannot_be_read_are_left_alone(base, monkeypatch):
    old = base / f"{advisor.WORKPLACE}old"
    install.make_folder(old, install.PRIVATE)
    os.utime(old, (time.time() - 2 * 86400,) * 2)
    monkeypatch.setattr(install, "sddl_of", lambda path: "")
    CLEAR()
    assert old.exists()


@pytest.fixture
def crowd(base, monkeypatch):
    """Many old folders with our name for them, made by somebody else, and which of them were looked at."""
    for n in range(40):
        folder = base / f"{advisor.WORKPLACE}{n:016x}"
        folder.mkdir()
        os.utime(folder, (time.time() - 2 * 86400,) * 2)
    looked, sddl_of = [], install.sddl_of
    monkeypatch.setattr(install, "sddl_of", lambda path: looked.append(path) or sddl_of(path))
    return looked


@windows
def test_a_crowd_of_folders_is_not_looked_through_for_a_question(crowd):
    with advisor._workplace():
        pass
    assert len(crowd) <= 1


@windows
def test_the_look_for_left_overs_ends_after_so_many_and_after_so_long(crowd, base, monkeypatch):
    monkeypatch.setattr(advisor, "LEFT_OVERS_MOST", 10)
    CLEAR()
    assert 1 < len(crowd) <= 11                             # and one more, to know what ours look like
    crowd.clear()
    monkeypatch.setattr(advisor, "LEFT_OVERS_MOST", 1000)
    monkeypatch.setattr(advisor, "LEFT_OVERS_SECONDS", -1.0)
    CLEAR()
    assert crowd == [] and len(list(base.iterdir())) == 40


def test_left_overs_are_looked_for_once_an_hour_and_only_when_nothing_is_asked(monkeypatch):
    did, now, waiting = [], [5000.0], [{"id": "q", "key": "status"}]
    monkeypatch.setattr(advisor, "_api", lambda *a, **k: {"ok": True, "questions": list(waiting)})
    monkeypatch.setattr(advisor.Loop, "_status", lambda self: {})
    monkeypatch.setattr(advisor.Loop, "_answer", lambda self, question, now: did.append("answer"))
    monkeypatch.setattr(advisor, "clear_left_overs", lambda: did.append("clear"))
    monkeypatch.setattr(advisor.time, "monotonic", lambda: now[0])
    loop = advisor.Loop({**enabled(), "enabled": False})
    loop.tick(0.0)
    assert did == ["answer"]
    waiting.clear()
    for _ in range(3):
        loop.tick(0.0)
        now[0] += 1700
    assert did == ["answer", "clear"]
    now[0] += 1700
    loop.tick(0.0)
    assert did == ["answer", "clear", "clear"]


@pytest.fixture
def decided(monkeypatch):
    """What the dashboard is told about one threat, when `question` or `reply` go wrong."""
    def go(question=None, reply=None, refuse_asking=False):
        said = []

        def dashboard(port, path, payload=None, method=None):
            if refuse_asking:
                raise advisor.AdvisorError("no answer")
            said.append(payload)
            return {"ok": True}

        def ask(*args, **kwargs):
            if isinstance(question, Exception):
                raise question
            return "prompt", SimpleNamespace(restore=lambda text: text)

        def answer(*args, **kwargs):
            asked.append(1)
            if isinstance(reply, Exception):
                raise reply
            return reply, "claude"

        asked = []
        monkeypatch.setattr(advisor, "_api", dashboard)
        monkeypatch.setattr(advisor, "build_question", ask)
        monkeypatch.setattr(advisor, "answer", answer)
        advisor.Loop(enabled())._decide({"id": "7", "key": "x"})
        return said, len(asked)
    return go


def test_a_threat_that_is_gone_uses_up_no_question(decided):
    said, asked = decided(question=advisor.FindingGone("it is not on the page any more"))
    assert [p["state"] for p in said] == ["failed"] and not asked


@pytest.mark.parametrize("wrong", [{"reply": advisor.AdvisorError("it is offline")}, {"reply": RuntimeError("odd")},
                                   {"question": RuntimeError("odd")}])
def test_a_question_that_fails_in_any_way_is_closed_and_blocks_nobody(decided, wrong):
    said, _ = decided(**wrong)
    assert [p["state"] for p in said] == ["asking", "failed"] and all("choice" not in p for p in said)


def test_the_ai_is_not_asked_when_the_dashboard_did_not_agree(decided):
    assert decided(reply="CHOICE: block_day", refuse_asking=True) == ([], 0)


def test_the_key_is_taken_from_the_keyboard_only(monkeypatch):
    monkeypatch.setattr(sys, "stdin", SimpleNamespace(isatty=lambda: False))
    monkeypatch.setattr(claude_api, "save_key", lambda key: pytest.fail("a key was stored"))
    with pytest.raises(advisor.AdvisorError, match="not read from a file, a pipe or the command line"):
        advisor._set_key()


# ------------------------------------------------------------------ programs that do not end
@windows
def test_a_program_is_ended_even_when_taskkill_does_not_work(monkeypatch):
    proc = subprocess.Popen([sys.executable, "-c", "input()"], stdin=subprocess.PIPE)
    monkeypatch.setattr(core.subprocess, "run", refuse)
    core._end(proc)
    assert proc.poll() is not None
    proc.stdin.close()


def test_a_look_that_just_came_back_is_not_reported_as_stuck():
    poller = core.Poller(on_health=lambda *a: pytest.fail("an alert about nothing"))
    poller._running = 8
    poller._stuck(7, 600)
    assert not poller.snapshot.get("staleReason", "").startswith("a pass has been running")


# ------------------------------------------------------------- strangers on the block test's page
def test_more_callers_than_seats_are_turned_away_and_the_page_goes_on(monkeypatch):
    door = again.ask(lambda: socket.create_server(("127.0.0.1", 0)))
    proof = prove.Proof(respond.Blocks(), lambda ip: "", lambda held: None)
    monkeypatch.setattr(prove, "SEATS", 1)
    monkeypatch.setattr(prove, "WAIT", 60.0)                            # the first one keeps its seat on a slow PC too
    proof._name = "abcdefghij"

    def until(sitting: dict[str, int]) -> None:
        end = time.monotonic() + 30
        while proof._sitting != sitting:
            assert time.monotonic() < end, proof._sitting
            time.sleep(0.01)
    prove.threading.Thread(target=proof._listen, args=(door,), daemon=True).start()
    try:
        first = again.connection(door.getsockname(), 30)        # takes the seat and says nothing
        until({"127.0.0.1": 1})
        with again.connection(door.getsockname(), 30) as second:
            assert second.recv(10) == b""                               # closed at once
        first.close()
        until({})
        with again.connection(door.getsockname(), 30) as third:
            third.sendall(b"GET /abcdefghij HTTP/1.1\r\n\r\n")
            assert third.recv(12) == b"HTTP/1.1 200"
        until({})                                                       # the last one gives its own seat back too
    finally:
        door.close()


def test_a_windows_error_in_the_block_test_proves_nothing(monkeypatch):
    results = []
    proof = prove.Proof(respond.Blocks(), lambda ip: "", results.append)
    monkeypatch.setattr(proof, "_test", refuse)
    proof._run(again.ask(lambda: socket.create_server(("127.0.0.1", 0))))
    assert results == [] and proof.view()["state"] == "unclear" and "Access is denied" in proof.view()["text"]


# ------------------------------------------------------------------------------- the pages
def test_an_answer_that_drips_in_is_given_up_in_time():
    ours, theirs = socket.socketpair()
    with ours, theirs, pytest.raises(TimeoutError):
        web._ask(ours, "/hello", 5055, time.monotonic() - 1)


def test_a_request_too_large_is_refused_in_words(sentinel):
    client, headers = sentinel
    reply = client.post("/api/allowlist", headers=headers, data=b"x" * (app.app.config["MAX_CONTENT_LENGTH"] + 1),
                        content_type="application/json")
    assert reply.status_code == 413 and reply.get_json()["ok"] is False


def test_the_block_test_asks_the_same_question_as_a_block(snap, monkeypatch):
    snap["lifelines"] = ["192.168.50.1"]
    monkeypatch.setattr(app.poller, "_snapshot", snap)
    assert "router" in app._not_for_the_test("192.168.50.1") and not app._not_for_the_test("203.0.113.9")


def test_windows_giving_no_reason_is_still_an_error(monkeypatch):
    def odd(*args, **kwargs):
        raise OSError
    monkeypatch.setattr(block, "run_powershell", odd)
    for ask in (block.list_blocks, lambda: block.block("203.0.113.9")):
        with pytest.raises(block.BlockError, match="a Windows error"):
            ask()


def test_a_script_that_failed_after_saying_ok_has_failed(monkeypatch):
    monkeypatch.setattr(block, "run_powershell",
                        lambda *a, **k: SimpleNamespace(returncode=1, stdout="ok", stderr="Access is denied"))
    with pytest.raises(block.BlockError, match="needs admin rights"):
        block.block("203.0.113.9")


# ------------------------------------------------------------------------------ a VPN's server
def test_an_ipv6_server_is_shown_with_its_port_apart():
    row = one(configs(config(["client", "remote 2001:db8::5 1194", "remote [2001:db8::6] 443"])))
    assert row["remotes"] == ["[2001:db8::5]:1194", "[2001:db8::6]:443"]
