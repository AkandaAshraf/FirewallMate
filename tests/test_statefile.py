"""A file of the state folder that another program holds so that whoever opens it waits."""
from __future__ import annotations

import ast
import contextlib
import json
import os
import sys
import threading
import time
import types

import pytest
from patience import REAL_SECONDS, REAL_WAIT, HeldFiles
from test_fwcheck_windows import hold as really_hold

from ztmon import core, faults, statefile, web
from ztmon.patterns import Patterns
from ztmon.respond import Responder

windows = pytest.mark.skipif(sys.platform != "win32", reason="only Windows has such locks")


@pytest.fixture
def held(monkeypatch):
    return HeldFiles(monkeypatch)


@pytest.fixture
def hold(held):
    """As in test_fwcheck_windows.py, and the time is soon over for whoever wants that file."""
    return lambda path, only_reads=False: held.add(path, really_hold(path, only_reads))


def test_nobody_waits_for_longer_than_a_moment():
    assert 1 <= REAL_SECONDS <= 5 and 1 <= REAL_WAIT <= 5


@pytest.fixture
def state(tmp_path, monkeypatch, held):
    """A state folder with a file for each thing that is tried here."""
    monkeypatch.setattr(core, "DATA", tmp_path)
    monkeypatch.setattr(core, "_waiting", {})
    monkeypatch.setattr(core, "_storage_problems", {})
    for name in ("SETTINGS", "ALLOWLIST", "EVENTS_LOG", "ALERTS_LOG"):
        path = tmp_path / getattr(core, name).name
        path.write_text('{"old": 1}\n', encoding="utf-8")
        monkeypatch.setattr(core, name, path)
    yield tmp_path
    ended()


def ended() -> None:
    """Everybody who waited for a file has gone on by now."""
    for thread in threading.enumerate():
        if thread.name == "state-file":
            thread.join(60)
            assert not thread.is_alive()


def raises(work):
    with pytest.raises(OSError, match=r"held by another program|another program holds the file"):
        work()


NOTE = {"key": "k", "severity": "info", "kind": "test", "title": "t"}
WAYS = {
    "the settings are read": ("SETTINGS", lambda: core.load_settings()["checkAfter"] == core.CHECK_AFTER_USUAL),
    "the pause is read": ("SETTINGS", lambda: core.Poller(core.check_after).every() == core.CHECK_AFTER_USUAL),
    "a choice is written": ("SETTINGS", lambda: raises(lambda: core._atomic_write(core.SETTINGS, "{}"))),
    "a choice is changed": ("SETTINGS", lambda: raises(lambda: core.change_settings(lambda data: None))),
    "the trusted list is read": ("ALLOWLIST", lambda: core.read_allowlist() is None),
    "a kept file is read": ("SETTINGS", lambda: core.read_kept(core.SETTINGS, "it") == (None, False)),
    "a line is written": ("EVENTS_LOG", lambda: raises(lambda: core.append_event(NOTE))),
    "the history is looked at": ("EVENTS_LOG", lambda: core.history_open() is False),
    "the history is read": ("EVENTS_LOG", lambda: raises(lambda: core._tail(core.EVENTS_LOG, 5))),
    "times are noted": ("SETTINGS", lambda: core.note_down(core.SETTINGS, [1.0]) is False),
    "noted times are read": ("SETTINGS", lambda: core.noted(core.SETTINGS, 1.0) is None),
    "a key is read": ("SETTINGS", lambda: raises(lambda: web._stored_key(core.SETTINGS))),
    "a fault is written": ("SETTINGS", lambda: faults._write(core.SETTINGS, "x")),
}


@windows
@pytest.mark.parametrize("way", WAYS)
def test_nobody_waits_for_a_held_file_without_end(state, hold, way):
    name, work = WAYS[way]
    path = getattr(core, name)
    before = path.read_bytes()
    release, done = hold(path), []
    try:
        thread = threading.Thread(target=lambda: done.append(work()), daemon=True)
        thread.start()
        thread.join(30)
        assert done and done[0] is not False, "it still waits, or gave another answer"
    finally:
        release()
    ended()
    assert path.read_bytes() == before          # what was said to have failed is not done later either


@windows
def test_only_the_first_one_waits_and_after_that_all_goes_on(state, held, hold):
    release = hold(core.SETTINGS)
    try:
        raises(lambda: statefile.read_text(core.SETTINGS))
        held.seconds = 60.0
        begun = time.monotonic()
        for _ in range(20):
            raises(lambda: statefile.read_text(core.SETTINGS))
        assert time.monotonic() - begun < 30
        assert statefile.read_text(core.ALLOWLIST)          # another file is not concerned
    finally:
        release()
    ended()
    # who comes at the same moment as another waits for its turn again
    busy = threading.Event()
    threading.Thread(target=statefile._in_time, args=(core.SETTINGS, lambda _given_up: (busy.set(), time.sleep(0.5))),
                     daemon=True).start()
    assert busy.wait(30) and statefile.read_text(core.SETTINGS)
    core._atomic_write(core.SETTINGS, '{"notify": false}')
    assert core.load_settings()["notify"] is False
    assert [p.name for p in state.iterdir() if p.suffix == ".tmp"] == []


@windows
@pytest.mark.parametrize("which", ["new", "settings.json"])
def test_a_file_is_not_put_in_its_place_after_that_was_given_up(state, hold, which):
    new = state / "new"
    new.write_text("new", encoding="utf-8")
    before = core.SETTINGS.read_text(encoding="utf-8")
    release = hold(state / which)
    try:
        raises(lambda: statefile.replace(new, core.SETTINGS))
    finally:
        release()
    ended()
    assert (new.read_text(encoding="utf-8"), core.SETTINGS.read_text(encoding="utf-8")) == ("new", before)


def soon(work) -> None:
    """Does `work`, and fails instead of waiting for ever if it does not end."""
    done = []

    def run():
        try:
            work()
            done.append(None)
        except Exception as exc:
            done.append(exc)
    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    thread.join(30)
    assert done, "it still waits"
    if done[0]:
        raise done[0]


def _signed(path, text):
    Patterns._keep(types.SimpleNamespace(kept=path), text.encode())


def _key(path, text):
    path.write_text("no key", encoding="ascii")
    web.load_or_create_key(path)


@windows
@pytest.mark.parametrize("write", [core._atomic_write, _signed, _key])
def test_a_file_is_never_lost_while_it_is_put_in_its_place(state, monkeypatch, held, hold, write):
    """Windows makes a change that was given up when the file is let go. The new file was then deleted there as the one
    that was left over: neither the old nor the new content was left, and a file that is not there is no error."""
    path, real, holds = core.SETTINGS, core.swap_in, []

    def is_held(tmp, to):
        if not holds:
            holds.append(hold(tmp, only_reads=True))
        real(tmp, to)
    monkeypatch.setattr(core, "swap_in", is_held)
    try:
        with pytest.raises(OSError, match="holds the file, and the change may still come when it lets go"):
            soon(lambda: write(path, '{"new": 1}'))
        held.seconds = 60.0                                 # nobody waits a second time
        with pytest.raises(OSError, match="another program holds the file"):
            soon(lambda: core._atomic_write(path, '{"after": 1}'))      # it does not empty the file on its way
    finally:
        holds[0]()
    ended()
    found = path.read_text(encoding="utf-8")
    assert len(found) >= 32 if write is _key else found == '{"new": 1}'
    core._atomic_write(path, '{"after": 1}')
    assert path.read_text(encoding="utf-8") == '{"after": 1}'
    assert [p.name for p in state.iterdir() if ".tmp" in p.name] == []


@windows
def test_deleting_a_held_file_costs_a_moment_too(state, hold):
    release = hold(core.SETTINGS)
    try:
        raises(lambda: soon(lambda: statefile.unlink(core.SETTINGS)))
    finally:
        release()
    ended()


@windows
@pytest.mark.parametrize("which", ["settings.json", "settings.json.tmp"])
def test_a_change_that_did_not_begin_leaves_nothing_behind(state, hold, which):
    """Neither the file made for it, nor a turn that nobody gives back."""
    tmp = state / "settings.json.tmp"
    tmp.write_text("new", encoding="utf-8")
    before = core.SETTINGS.read_text(encoding="utf-8")
    release = hold(state / which)
    try:
        raises(lambda: core.swap_in(tmp, core.SETTINGS))
        raises(lambda: core.swap_in(tmp, core.SETTINGS))
    finally:
        release()
    ended()
    assert not tmp.exists() and core.SETTINGS.read_text(encoding="utf-8") == before
    core._atomic_write(core.SETTINGS, "{}")
    assert core.SETTINGS.read_text(encoding="utf-8") == "{}"


def test_who_does_not_get_one_of_two_files_gives_the_other_back(tmp_path, held):
    a, b = tmp_path / "a", tmp_path / "b"
    for busy, other in (a, b), (b, a):
        a.write_text("a", encoding="utf-8")
        b.write_text("b", encoding="utf-8")
        with statefile._turns.setdefault(os.path.normcase(busy), threading.Lock()):     # somebody else has its turn
            let_go = held.add(busy)
            raises(lambda: statefile.replace(a, b, finished=True))
            assert statefile.read_text(other) == other.name
            let_go()
        statefile.replace(a, b, finished=True)
        assert statefile.read_text(b) == "a" and not a.exists()


@windows
@pytest.mark.parametrize("only_reads", [False, True])
def test_a_full_history_goes_on_while_the_one_before_is_held(state, monkeypatch, hold, only_reads):
    """It cannot be moved aside then, and lines still find their place in it. In the middle of the change Windows lets
    nobody write to it: then they wait."""
    core.EVENTS_LOG.write_text('{"old": 1}\n' * 40, encoding="utf-8")
    monkeypatch.setattr(core, "EVENTS_MAX_BYTES", 400)
    older = state / "events.jsonl.1"
    older.write_text("older", encoding="utf-8")
    release = hold(older, only_reads)
    try:
        for title in ("first", "second"):
            with pytest.raises(PermissionError) if only_reads else contextlib.nullcontext():
                core.append_event({**NOTE, "title": title})
    finally:
        release()
    ended()
    core.append_event({**NOTE, "title": "third"})
    lines = [file.read_text(encoding="utf-8").splitlines() for file in (older, core.EVENTS_LOG)]
    titles = [[json.loads(line).get("title") for line in part if '"old"' not in line] for part in lines]
    assert titles == ([[], ["first", "second", "third"]] if only_reads else [["first", "second"], ["third"]])
    assert sum('"old"' in line for part in lines for line in part) == 40


@windows
def test_a_line_that_had_to_wait_is_written_once(state, hold):
    release = hold(core.EVENTS_LOG)
    try:
        for title in ("first", "second"):
            raises(lambda title=title: core.append_event({**NOTE, "title": title}))
    finally:
        release()
    ended()
    core.write_waiting()
    core.write_waiting()
    lines = [json.loads(line) for line in core.EVENTS_LOG.read_text(encoding="utf-8").splitlines()]
    assert [line.get("title") for line in lines] == [None, "first", "second"]


@windows
def test_a_held_file_with_the_response_settings_costs_a_moment(state, hold):
    path = state / "respond.json"
    path.write_text('{"mode": "ask"}', encoding="utf-8")
    release = hold(path)
    try:
        assert core.read_kept(path, "the response settings") == (None, False)
        responder = Responder.__new__(Responder)
        responder.path, responder.mode, responder._lost, responder._gone = path, "advise", "", ""
        assert responder._disarm() is False
    finally:
        release()
    ended()
    assert path.read_text(encoding="utf-8") == '{"mode": "ask"}'


def test_what_goes_wrong_is_told_as_it_is(tmp_path):
    with pytest.raises(FileNotFoundError):
        statefile.read_text(tmp_path / "none.json")
    (tmp_path / "odd").write_bytes(b"\xff\xfe")
    with pytest.raises(UnicodeError):
        statefile.read_text(tmp_path / "odd")
    (tmp_path / "new").write_text("new", encoding="utf-8")
    statefile.replace(tmp_path / "new", tmp_path / "odd")
    assert statefile.read_text(tmp_path / "odd") == "new" and not (tmp_path / "new").exists()
    statefile.unlink(tmp_path / "odd")
    assert not (tmp_path / "odd").exists()


@pytest.mark.parametrize("at", ["__init__", "start"])
def test_without_room_for_a_thread_it_is_done_at_once(tmp_path, monkeypatch, at):
    def none(self, *_, **__):
        raise MemoryError if at == "__init__" else RuntimeError("can't start new thread")
    (tmp_path / "a").write_text("a", encoding="utf-8")
    monkeypatch.setattr(threading.Thread, at, none)
    assert [statefile.read_text(tmp_path / "a") for _ in range(3)] == ["a"] * 3


def test_two_at_a_time_take_turns(tmp_path):
    """The page and the watch read the same file at the same moment. Neither is turned away."""
    (tmp_path / "a").write_text("a", encoding="utf-8")
    said = []

    def reads():
        for _ in range(50):
            said.append(statefile.read_text(tmp_path / "a"))
    threads = [threading.Thread(target=reads) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)
    assert said == ["a"] * 200


# Who opens files in another way, and why nobody waits there who watches
ELSEWHERE = {
    "statefile.py": "it is the one that does it",
    "install.py": "the installer, which has a limit of its own",
    "open.py": "the shortcut",
    "claude_api.py": "the AI helper, a program of its own without rights",
    "web.py": {"tmp.write_text"},                       # a file with a name that nobody can guess
}


def test_the_watch_opens_its_files_in_no_other_way():
    found = []
    for path in [core.ROOT / "sentinel_app.py", core.ROOT / "guard.py", *sorted((core.ROOT / "ztmon").glob("*.py"))]:
        allowed = ELSEWHERE.get(path.name, set())
        if isinstance(allowed, str):
            continue
        for call in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if not isinstance(call, ast.Call):
                continue
            name = ast.unparse(call.func)
            last = name.rpartition(".")[2]
            if name in allowed or name.startswith("statefile."):
                continue
            if last in ("read_text", "read_bytes", "write_text", "write_bytes", "unlink", "rename") or name in (
                    "open", "io.open", "os.open", "os.replace", "os.rename", "os.remove", "shutil.copyfile",
                    "shutil.move") or (last == "open" and any(isinstance(arg, ast.Constant) for arg in call.args)):
                found.append(f"{path.name}:{call.lineno} {name}")
    assert found == []
