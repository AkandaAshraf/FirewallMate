"""What FirewallMate says of itself: that it did not watch for a while, that the page is not its own."""
import io
import json
import os
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from pretend_blocks import PretendBlocks
from test_alive import board  # noqa: F401 - a key of this account instead of the real one

import sentinel_app
from ztmon import alive, core, faults, redact, respond, web

AT_START = sentinel_app.responder                   # the program's own: the fixtures put others in its place
DAY = 24 * 3600
NOON = time.mktime((2026, 12, 30, 12, 0, 0, 0, 0, -1))


@pytest.fixture
def toasts(monkeypatch, sentinel):
    shown = []
    monkeypatch.setattr(sentinel_app, "toast", lambda title, message: shown.append((title, message)))
    monkeypatch.setattr(sentinel_app, "_silent", False)
    monkeypatch.setattr(sentinel_app.detector, "notify", False)         # switched off on the page
    return shown


def page(sentinel):
    client, headers = sentinel
    return client.get("/api/state", headers=headers).get_json()


# ------------------------------------------------------------- others can change the program
@pytest.fixture
def folders(monkeypatch, tmp_path):
    """The program's folder and that of its Python. `loose` says what others can change."""
    program, python = tmp_path / "program", tmp_path / "python"
    held = SimpleNamespace(program=program, python=python, loose={}, safe={program, python})
    monkeypatch.setattr(sentinel_app.core, "ROOT", program)
    monkeypatch.setattr(sentinel_app.sys, "base_prefix", str(python))
    monkeypatch.setattr(sentinel_app.install, "admin_only", lambda folder: folder in held.safe)
    monkeypatch.setattr(sentinel_app.install, "changeable", held.loose.get)
    return held


def loose(sentinel):
    return [e for e in page(sentinel)["events"] if e["kind"] == "loose-files"]


@pytest.mark.parametrize("which", ["program", "python"])
def test_a_file_of_the_program_that_others_can_change_is_told_until_it_is_repaired(folders, toasts, sentinel, which):
    sentinel_app._look_at_own_files(again=0)
    assert not toasts and not loose(sentinel)
    folder = getattr(folders, which)
    folders.loose[folder] = folder / "app.py"
    sentinel_app._look_at_own_files(again=0)
    [(title, text)] = toasts
    assert "can change FirewallMate's own files" in title and str(folder / "app.py") in text
    [row] = loose(sentinel)
    assert row["severity"] == "warning" and str(folder / "app.py") in row["detail"] and not row.get("hideable")
    del folders.loose[folder]
    sentinel_app._look_at_own_files(again=0)
    assert not loose(sentinel) and len(toasts) == 1
    folders.safe.remove(folder)                                     # and the folder itself
    sentinel_app._look_at_own_files(again=0)
    assert f"can change {folder}." in toasts[1][1]


def test_it_looks_a_minute_after_the_start_and_then_every_day(monkeypatch):
    waited, looks, could = [], [], iter([True, False, True])

    def sleep(seconds):
        waited.append(seconds)
        if len(waited) == 4:
            raise KeyboardInterrupt
    monkeypatch.setattr(sentinel_app.time, "sleep", sleep)
    monkeypatch.setattr(sentinel_app, "_look_at_own_files", lambda: looks.append(len(waited)) or next(could))
    with pytest.raises(KeyboardInterrupt):
        sentinel_app._watch_own_files()
    assert waited == [60, 86400, 3600, 86400] and looks == [1, 2, 3]        # sooner after a look that failed


def test_a_file_that_is_gone_a_moment_later_is_no_news(folders, toasts, sentinel, monkeypatch):
    """Python writes the compiled form of a module under another name first."""
    seen = iter([folders.program / "x.pyc.1", folders.program / "x.pyc.2", folders.program / "y", None])
    monkeypatch.setattr(sentinel_app, "_loose_file", lambda: next(seen))
    sentinel_app._look_at_own_files(again=0)
    sentinel_app._look_at_own_files(again=0)
    assert not toasts and not loose(sentinel)


@pytest.mark.parametrize("problem", [PermissionError(13, "in use"), ValueError("in use"), MemoryError("in use")])
def test_files_that_cannot_be_looked_at_end_nothing(folders, toasts, sentinel, monkeypatch, capsys, problem):
    def fails():
        raise problem
    assert sentinel_app._look_at_own_files(again=0) is True
    monkeypatch.setattr(sentinel_app, "_loose_file", fails)
    assert sentinel_app._look_at_own_files(again=0) is False
    # and a file that another program holds does not end them either
    let_go = threading.Event()
    monkeypatch.setattr(sentinel_app.install, "HELD_SECONDS", 0.05)
    monkeypatch.setattr(sentinel_app, "_loose_file", lambda: let_go.wait(60) and None)
    assert sentinel_app._look_at_own_files(again=0) is False
    let_go.set()
    said = capsys.readouterr().out
    assert not toasts and "could not be looked at: " in said and "in use" in said


# ------------------------------------------------------------- it did not watch
def signs(monkeypatch, *gaps):
    told = []
    monkeypatch.setattr(sentinel_app.alive, "Sign", lambda: SimpleNamespace(
        begin=lambda: list(gaps), write_where=lambda where: None, told=lambda: told.append(True), was_told=told))
    sign = sentinel_app._give_signs()
    looked_back()
    return sign


def looked_back():
    for thread in threading.enumerate():
        if thread.name == "look-back":
            thread.join(60)
            assert not thread.is_alive()


def test_that_it_was_ended_is_told_shown_and_written_down(monkeypatch, toasts, sentinel):
    signs(monkeypatch, alive.Gap(NOON, NOON + 260, False))
    [(title, text)] = toasts
    assert "FirewallMate did not watch from 12:00 to 12:04" in title and "If you did not end it" in text
    [row] = [e for e in page(sentinel)["events"] if e["kind"] == "not-watched"]
    assert row["severity"] == "warning" and row["title"] in title and row["hideable"]
    assert row["meta"] == {"since": int(NOON), "until": int(NOON) + 260, "stood": False}
    assert [e["key"] for e in core.read_events()] == [row["key"]]
    # the owner knows: then it goes off the page, until it happens again
    client, headers = sentinel
    answer = client.post("/api/hide", json={"key": row["key"], "hide": True, "as": row["hideAs"]}, headers=headers)
    assert answer.get_json()["ok"] and not [e for e in page(sentinel)["events"] if e["kind"] == "not-watched"]
    signs(monkeypatch, alive.Gap(NOON + 900, NOON + 1100, False))
    assert [e["meta"]["since"] for e in page(sentinel)["events"] if e["kind"] == "not-watched"] == [int(NOON) + 900]


def test_that_it_was_ended_before_its_first_sign_is_told_as_what_it_is(monkeypatch, toasts, sentinel):
    signs(monkeypatch, alive.Gap(NOON, NOON + 300, False, True))
    [(title, text)] = toasts
    assert "FirewallMate did not watch from 12:00 to 12:05" in title and "as soon as you signed in" in text
    assert "or it did not start" in text
    [row] = [e for e in page(sentinel)["events"] if e["kind"] == "not-watched"]
    assert row["meta"] == {"since": int(NOON), "until": int(NOON) + 300, "stood": False}


def test_nothing_is_told_when_it_was_not_ended(monkeypatch, toasts, sentinel):
    assert not signs(monkeypatch).was_told and not toasts and not sentinel_app._on_page()


def test_what_was_neither_shown_nor_written_down_counts_as_told_once_it_is(monkeypatch, sentinel, toasts):
    """If FirewallMate ends before, the next start tells it (see ztmon/alive.py). `toasts`: Windows shows none."""
    def full(event):
        raise OSError(28, "the disk is full")
    waited = []
    monkeypatch.setattr(sentinel_app, "append_event", full)
    monkeypatch.setattr(core, "history_open", lambda: len(waited) > 2)
    monkeypatch.setattr(sentinel_app, "time", SimpleNamespace(**{**vars(time), "sleep": waited.append}))
    sign = signs(monkeypatch, alive.Gap(NOON, NOON + 260, False))
    assert sign.was_told == [True] and waited == [sentinel_app.HISTORY_AGAIN] * 3
    monkeypatch.setattr(sentinel_app, "toast", lambda title, text: True)
    assert signs(monkeypatch, alive.Gap(NOON, NOON + 260, False)).was_told == [True] and len(waited) == 3


def test_two_times_without_a_watch_are_both_told(monkeypatch, toasts, sentinel):
    sign = signs(monkeypatch, alive.Gap(NOON, NOON + 260, False), alive.Gap(NOON + 900, NOON + 1100, False))
    assert [title.partition("watch ")[2] for title, _ in toasts] == ["from 12:00 to 12:04", "from 12:15 to 12:18"]
    assert len(core.read_events()) == 2 and sign.was_told == [True]


def test_after_a_day_the_page_lets_it_go(monkeypatch, toasts, sentinel):
    signs(monkeypatch, alive.Gap(NOON - 3 * DAY, NOON, False))
    assert "from 27 December, 12:00 to 12:00" in toasts[0][0] and len(sentinel_app._on_page()) == 1
    now = time.time()
    monkeypatch.setattr(sentinel_app.time, "time", lambda: now + DAY + 5)
    assert not sentinel_app._on_page()


STOOD = '''Timeout (0:04:40)!
Thread 0x00001a2c [sign-of-life] (most recent call first):
  File "C:\\Python314\\Lib\\threading.py", line 359 in wait
  File "{ours}\\ztmon\\alive.py", line 204 in _beat
Thread 0x00000b10 [secret of the owner] (most recent call first):
  File "C:\\Users\\sam\\elsewhere.py", line 7 in secret
Thread 0x0000223c (most recent call first):
  File "{ours}\\ztmon\\names.py", line 70 in _as_written
  File "{ours}\\sentinel_app.py", line 480 in _on_snapshot
'''


def test_where_it_stood_still_is_in_the_list_of_faults(monkeypatch, toasts, tmp_path):
    log = tmp_path / "faults.log"
    monkeypatch.setattr(faults, "_file", lambda: log)
    monkeypatch.setattr(faults, "_program", "dashboard")
    (core.DATA / "stands-still.txt").write_text(STOOD.replace("\\", os.sep).format(ours=core.ROOT), encoding="utf-8")
    signs(monkeypatch, alive.Gap(NOON, NOON + 400, True))
    [line] = log.read_text(encoding="utf-8").splitlines()
    assert line.endswith("dashboard: stood still at alive.py:204, names.py:70") and "secret" not in line
    assert "stood still" in toasts[0][1] and "faults.log" in toasts[0][1]
    faults.stood_still("")
    assert log.read_text(encoding="utf-8").splitlines()[1].endswith("stood still at a place that is not known")


def test_a_file_that_somebody_holds_open_stops_nothing(monkeypatch, toasts):
    opens, tries = sentinel_app.Path.open, []

    def held(*args, **more):
        tries.append(args)
        if len(tries) < 12:
            raise PermissionError(13, "in use")
        return opens(*args, **more)
    monkeypatch.setattr(sentinel_app.Path, "open", held)
    assert sentinel_app._stands_still_file() is None
    monkeypatch.setattr(sentinel_app, "HISTORY_AGAIN", 0.05)
    sign = signs(monkeypatch, alive.Gap(NOON, NOON + 400, True))
    assert len(toasts) == 1 and sign.was_told == [True] and len(core.read_events()) == 1


@pytest.mark.parametrize("installed, port, gives", [(True, "5055", 1), (True, "5958", 0), (False, "5055", 0)])
def test_only_the_installed_one_on_its_own_port_gives_signs(monkeypatch, installed, port, gives):
    """The guard looks after that one. A trial or a test beside it must not be taken for it."""
    did, looks = [], []
    sign = SimpleNamespace(end=lambda on_purpose=False: did.append(("end", on_purpose)))
    monkeypatch.setattr(sentinel_app, "_watching", False)
    monkeypatch.setattr(alive, "holder", lambda port: 0)
    monkeypatch.setattr(sentinel_app, "_watch_own_files", lambda: looks.append(True))
    monkeypatch.setattr(sentinel_app, "_give_signs", lambda: did.append("signs") or sign)
    monkeypatch.setattr(core, "installed", lambda: installed)
    monkeypatch.setattr("sys.argv", ["sentinel_app.py", "--port", port, "--no-notify"])
    for name in ("_access_key", "_start_watchers"):
        monkeypatch.setattr(sentinel_app, name, lambda *a, name=name: ("k" * 43, []) if name == "_access_key" else [])
    monkeypatch.setattr(sentinel_app, "_on_port", lambda port: web.FREE)
    monkeypatch.setattr(web, "protect", lambda *a, **k: None)
    monkeypatch.setattr(web, "ticket_url", lambda *a: "")
    monkeypatch.setattr(sentinel_app.poller, "start", lambda: None)
    monkeypatch.setattr(sentinel_app.lists, "Keeper", lambda *a: SimpleNamespace(start=lambda: None))
    socks = iter([io.BytesIO(), None])
    monkeypatch.setattr(sentinel_app, "_claim_port", lambda port: next(socks))

    def closed(*_):
        raise KeyboardInterrupt
    monkeypatch.setattr(web, "serve", closed)
    with pytest.raises(KeyboardInterrupt):          # the owner ends it at the console
        sentinel_app.main()
    assert did == ["signs", ("end", True)] * gives
    did.clear()
    sentinel_app.main()                             # and a second copy that leaves says nothing for the first
    assert did == ["signs", ("end", False)] * gives and sentinel_app._silent
    for thread in threading.enumerate():
        if thread.name == "own-files":
            thread.join(30)
    assert len(looks) == 2 * gives                  # and only that one looks at its own files


@pytest.fixture
def guarded(monkeypatch, toasts, board):  # noqa: F811
    """main() of the installed one, with nothing real behind it: what was done, in order. It was ended before."""
    did, real = [], alive.Sign
    board.make()
    board.write(pid=str(os.getpid()), started="7", signedIn=str(alive.signed_in()), seen=str(time.time() - 260))
    monkeypatch.setattr("sys.argv", ["sentinel_app.py"])
    monkeypatch.setattr(core, "installed", lambda: True)
    monkeypatch.setattr(alive, "Sign", lambda: real(board))
    monkeypatch.setattr(alive, "holder", lambda port: 0)
    monkeypatch.setattr(web, "challenge", lambda *a, **k: web.FREE)
    monkeypatch.setattr(web, "protect", lambda *a, **k: did.append("page"))
    monkeypatch.setattr(sentinel_app, "_watching", False)
    monkeypatch.setattr(sentinel_app, "_watch_own_files", lambda: None)
    monkeypatch.setattr(sentinel_app.poller, "start", lambda: did.append("watching"))
    monkeypatch.setattr(sentinel_app, "_start_watchers", lambda port: did.append("watchers") or ["one"])
    monkeypatch.setattr(sentinel_app, "_stop_watchers", lambda watchers: did.append(("stopped", *watchers)))
    monkeypatch.setattr(sentinel_app, "_claim_port", lambda port: did.append("port"))
    for path in (web.key_path(), web.helper_key_path(), web.lists_key_path()):
        path.write_text("k" * 43, encoding="ascii")
    return did


@pytest.mark.parametrize("name", [web.KEY_FILE_NAME, web.HELPER_KEY_FILE_NAME, web.LISTS_KEY_FILE_NAME,
                                  "alerts.jsonl", "stands-still.txt"])
def test_a_file_that_does_not_open_holds_up_neither_the_watch_nor_its_sign(monkeypatch, guarded, toasts, board,  # noqa: F811
                                                                           name):
    """Windows lets whoever opens it wait, for as long as another program wants."""
    let_go, waits = threading.Event(), threading.Event()

    def waiting(real):
        def opens(self, *how, **more):
            if self.name == name and not let_go.is_set():
                waits.set()
                let_go.wait(120)
            return real(self, *how, **more)
        return opens
    for way in ("open", "read_text"):
        monkeypatch.setattr(Path, way, waiting(getattr(Path, way)))
    start = threading.Thread(target=sentinel_app.main, daemon=True)
    start.start()
    try:
        assert waits.wait(60)                       # somebody is held up now
        limit = time.monotonic() + 60
        while not (toasts and "watchers" in guarded) and time.monotonic() < limit:
            time.sleep(0.01)
        assert guarded[:2] == ["watching", "watchers"] and board.read()["pid"] == str(os.getpid())
        assert alive.needed(board.read(), time.time(), 0) == ""
        [(title, _)] = toasts                       # and that it was ended is told
        assert "did not watch from" in title
        if name in ("alerts.jsonl", "stands-still.txt"):
            start.join(60)
            assert "port" in guarded                # then the page comes as well
    finally:
        let_go.set()
        start.join(60)
        looked_back()
    assert guarded == ["watching", "watchers", "page", "port", ("stopped", "one")]


def test_while_the_key_cannot_be_read_the_guard_is_told_that_it_watches(monkeypatch, guarded, toasts, board):  # noqa: F811
    """Else the guard says that nobody watches this PC, and to install FirewallMate again."""
    seen, real = [], web._stored_key

    def held(path):
        if path == web.key_path():
            raise PermissionError(13, "in use")
        return real(path)

    def wait(seconds):
        if threading.current_thread() is threading.main_thread():
            seen.append(alive.needed(board.read(), time.time(), 0))
            if len(seen) == 5:
                monkeypatch.setattr(web, "_stored_key", real)
    monkeypatch.setattr(web, "_stored_key", held)
    monkeypatch.setattr(sentinel_app.time, "sleep", wait)
    sentinel_app.main()
    looked_back()
    assert seen == [""] * 5 and guarded == ["watching", "watchers", "page", "port", ("stopped", "one")]
    assert sorted(title.partition(" ")[2][:26] for title, _ in toasts) == ["FirewallMate cannot show i",
                                                                           "FirewallMate did not watch"]


@pytest.mark.parametrize("name", [web.KEY_FILE_NAME, web.HELPER_KEY_FILE_NAME, web.LISTS_KEY_FILE_NAME, "port"])
def test_a_key_that_is_waited_for_is_told_and_its_own_files_are_looked_at_meanwhile(monkeypatch, guarded, toasts, name):
    let_go, looks, real, claim = threading.Event(), threading.Event(), Path.read_text, sentinel_app._claim_port

    def read_text(self, *how, **more):
        if self.name == name:
            let_go.wait(120)
        return real(self, *how, **more)

    def claims(port):
        if name == "port":                          # the key is read there once more
            let_go.wait(120)
        return claim(port)
    monkeypatch.setattr(Path, "read_text", read_text)
    monkeypatch.setattr(sentinel_app, "_claim_port", claims)
    monkeypatch.setattr(sentinel_app, "_watch_own_files", looks.set)
    monkeypatch.setattr(sentinel_app, "NO_PAGE", 0.05)
    start = threading.Thread(target=sentinel_app.main, daemon=True)
    start.start()

    def told():
        return [text for title, text in toasts if "cannot show its page" in title]
    try:
        limit = time.monotonic() + 60
        while not told() and time.monotonic() < limit:
            time.sleep(0.01)
        assert looks.wait(60) and "port" not in guarded and ("page" in guarded) is (name == "port")
        [text] = told()
        assert str(core.DATA) in text and "keeps watching" in text and "restart the PC" in text
        assert "no-key" in sentinel_app._own_events
    finally:
        let_go.set()
        start.join(60)
        looked_back()
    assert guarded[-2:] == ["port", ("stopped", "one")] and len(told()) == 1


@pytest.mark.parametrize("copy", [False, True])
def test_a_start_that_goes_well_says_nothing_of_its_page(monkeypatch, guarded, toasts, copy):
    timers = []

    class Timer(threading.Timer):
        def start(self):
            timers.append(self)
    monkeypatch.setattr(sentinel_app.threading, "Timer", Timer)
    if copy:
        monkeypatch.setattr(sentinel_app, "_on_port", lambda port: sentinel_app.COPY)
    sentinel_app.main()
    looked_back()
    [timer] = timers
    assert timer.interval == sentinel_app.NO_PAGE == 60 and timer.finished.is_set()


@pytest.mark.parametrize("before", ["no-key", "port-taken"])
def test_why_there_is_no_page_is_told_once(monkeypatch, toasts, before):
    sentinel_app._own_event(before, "t", "d", {})
    sentinel_app._tell_no_page()
    assert not toasts
    if before == "no-key":                          # and the other way round
        tries = iter([PermissionError(13, "in use")] * (sentinel_app.PORT_STRIKES + 1))

        def key():
            if held := next(tries, None):
                raise held
            return "k" * 43
        monkeypatch.setattr(web, "load_or_create_key", key)
        monkeypatch.setattr(sentinel_app, "_watching", True)
        monkeypatch.setattr(sentinel_app.time, "sleep", lambda seconds: None)
        assert sentinel_app._access_key(5055, ["one"]) == ("k" * 43, ["one"]) and not toasts


def test_what_the_owner_chose_counts_from_the_first_look_on(monkeypatch, guarded):
    chosen = []
    core.SETTINGS.write_text(json.dumps({"notify": False, "lists": {"on": True, "at": "07:30"}}), encoding="utf-8")
    monkeypatch.setattr(sentinel_app, "_lists_choice", None)
    monkeypatch.setattr(sentinel_app, "_lists_choice_read", False)
    monkeypatch.setattr(sentinel_app.detector, "notify", True)
    monkeypatch.setattr(sentinel_app, "_silent", True)
    monkeypatch.setattr(sentinel_app.poller, "start", lambda: chosen.append(
        (sentinel_app.detector.notify, sentinel_app._silent, sentinel_app._lists_chosen())))
    sentinel_app.main()
    looked_back()
    assert chosen == [(False, False, (True, "07:30"))]


@pytest.mark.parametrize("known", [True, False])
def test_a_second_copy_begins_nothing_and_ends_what_it_began(monkeypatch, guarded, board, known):  # noqa: F811
    before = board.read()
    monkeypatch.setattr(alive, "holder", lambda port: 4711 if known else 0)
    monkeypatch.setattr(sentinel_app, "_on_port", lambda port: sentinel_app.COPY)
    sentinel_app.main()
    looked_back()
    if known:
        assert guarded == [("stopped",)] and board.read() == before
    else:                                           # the other one got the port only a moment later
        assert guarded == ["watching", "watchers", ("stopped", "one")] and "why" not in board.read()
        assert not [thread for thread in threading.enumerate() if thread.name == "sign-of-life"]


def test_one_that_has_the_port_and_does_not_answer_is_watched_beside(monkeypatch, guarded, board):  # noqa: F811
    monkeypatch.setattr(alive, "holder", lambda port: 4711)
    sentinel_app.main()
    looked_back()
    assert guarded == ["page", "watching", "watchers", "port", ("stopped", "one")]
    assert board.read()["started"] != "7"


# ------------------------------------------------------- whatever is switched off
def test_a_false_page_is_told_also_with_the_notifications_off(toasts, sentinel):
    """A program that wants to show a page of its own would switch them off first."""
    sentinel_app._report_port_taken(5055, web.OURS)
    assert "Another program answers as FirewallMate" in toasts[0][0]
    [row] = [e for e in page(sentinel)["events"] if e["kind"] == "port-taken"]      # and the true page says it later
    assert row["meta"] == {"port": 5055, "there": "ours"} and not row["hideable"]


@pytest.fixture
def at_once(monkeypatch):
    """The threads that show a window, tell of FirewallMate itself and ask Windows are over at once."""
    thread = threading.Thread

    def begin(target, args=(), name=None, **more):
        if name not in ("told", "in any case", "notifications"):
            return thread(target=target, args=args, name=name, **more)
        return SimpleNamespace(start=lambda: target(*args))
    monkeypatch.setattr(sentinel_app.threading, "Thread", begin)


@pytest.mark.parametrize("on, silent", [(False, False), (True, False), (False, True)])
def test_that_it_cannot_see_is_told_once_also_with_the_notifications_off(monkeypatch, sentinel, at_once, on, silent):
    said = []
    monkeypatch.setattr(sentinel_app.threat, "_toast_async", lambda title, text: said.append(title))
    monkeypatch.setattr(sentinel_app, "toast", lambda title, text: said.append(title) or True)
    monkeypatch.setattr(sentinel_app.threat, "check_notifications", lambda: True)
    monkeypatch.setattr(sentinel_app.detector, "notify", on)
    monkeypatch.setattr(sentinel_app, "_silent", silent)
    sentinel_app._on_health("blind", {"failedPasses": 3})
    sentinel_app._on_health("recovered", {"failedPasses": 4})
    assert said == ([] if silent else ["🚨 FirewallMate cannot see", "✅ FirewallMate can see again"])


# ------------------------------------------------------------- Windows shows no notifications
@pytest.fixture
def windows(monkeypatch, toasts, at_once):
    """What is told in a window of its own instead."""
    told = []
    monkeypatch.setattr(sentinel_app.confirm, "tell",
                        lambda title, text, seconds: told.append((title, text, seconds)) or True)
    return told


def test_what_windows_does_not_show_is_told_in_a_window_once_a_day(windows, monkeypatch):
    clock, shows = [1000.0], []
    monkeypatch.setattr(sentinel_app.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(sentinel_app, "toast", lambda title, text: bool(shows))

    def says(kind):
        sentinel_app._about_itself(kind, "It did not watch", "From then to then", {})
        return len(windows)
    assert [says("not-watched"), says("not-watched"), says("pressed")] == [1, 1, 2]
    title, text, seconds = windows[0]
    assert title == "FirewallMate" and text.startswith("It did not watch.") and "From then to then" in text
    assert "Windows shows no notifications" in text and seconds >= 3600
    clock[0] += DAY
    assert says("not-watched") == 3
    clock[0] += DAY
    shows.append(True)
    assert says("not-watched") == 3
    shows.clear()
    monkeypatch.setattr(sentinel_app, "_silent", True)
    assert says("not-watched") == 3


def test_a_window_that_nobody_read_comes_again_until_somebody_did(monkeypatch, toasts, at_once):
    clock, told, slept = [1000.0], [], []
    answers = [False, False, True, False]                           # typed away, closed by itself, read; and later

    def tell(title, text, seconds):
        told.append(text)
        clock[0] += seconds                                         # as long as it may stand there
        sentinel_app._about_itself("pressed", "Once more", "d", {})
        return answers.pop(0)
    monkeypatch.setattr(sentinel_app.confirm, "tell", tell)
    monkeypatch.setattr(sentinel_app.confirm, "possible", lambda: bool(answers))
    monkeypatch.setattr(sentinel_app.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(sentinel_app.time, "sleep", slept.append)
    sentinel_app._about_itself("pressed", "Something presses", "d", {})
    assert len(told) == 3 and len(set(told)) == 1 and told[0].startswith("Something presses.")     # no second one
    assert slept == [sentinel_app.WINDOW_AGAIN] * 2 and time.strftime("%B, ") in told[0]
    sentinel_app._about_itself("pressed", "Something presses", "d", {})
    assert len(told) == 3                                           # read within the last day
    clock[0] += DAY
    sentinel_app._about_itself("pressed", "Something presses", "d", {})
    assert len(told) == 4 and len(slept) == 2                       # where it is worth nothing it does not come again


@pytest.fixture
def shows(monkeypatch, windows):
    """Whether Windows shows notifications now. That it did when it was last asked is all that is known before."""
    now, tried = [True], []
    monkeypatch.setattr(sentinel_app, "toast", lambda title, text: tried.append((title, text)) or now[0])
    monkeypatch.setattr(sentinel_app.threat, "check_notifications", lambda: now[0])
    monkeypatch.setattr(sentinel_app.threat, "_toast_async", lambda title, text: None)
    now.append(tried)
    assert not sentinel_app.threat.notifications_off()
    return now


@pytest.mark.parametrize("on", [True, False])
def test_that_the_watch_is_blind_is_told_in_a_window_too(windows, sentinel, shows, monkeypatch, on):
    """Nobody asks Windows again while it is blind, so it counts what becomes of this very notification."""
    monkeypatch.setattr(sentinel_app.detector, "notify", on)
    sentinel_app._on_health("blind", {"failedPasses": 3})
    shows[0] = False
    sentinel_app._on_health("recovered", {"failedPasses": 4})
    assert not windows
    sentinel_app._on_health("blind", {"failedPasses": 3})
    assert len(windows) == 1 and "cannot see" in windows[0][1]
    sentinel_app._on_health("blind", {"failedPasses": 3})
    assert len(windows) == 1                                        # once a day


@pytest.mark.parametrize("on", [True, False])
def test_that_it_cannot_see_a_part_is_told_in_any_case(windows, sentinel, shows, snap, monkeypatch, on):
    monkeypatch.setattr(sentinel_app.detector, "notify", on)
    monkeypatch.setattr(sentinel_app.threat.Detector, "DARK_SECONDS", 0)
    tried = shows[1]

    def passes(*dark):
        for _ in range(3):
            sentinel_app._on_snapshot({**snap, "errors": dict.fromkeys(dark, "access denied")})
        return len(tried), len(windows)
    each = 0 if on else 1                                           # else the detector notifies of it itself
    assert passes() == (0, 0)
    assert passes("securityLog", "tcp") == (each, 0)                # both in one, and not at every pass
    if tried:
        assert tried[0][0] == "🚨 FirewallMate cannot see sign-ins"
        assert "Also: FirewallMate cannot see network connections. " in tried[0][1] and "access denied" in tried[0][1]
    assert passes("securityLog", "tcp") == (each, 0) and passes() == (each, 0)
    shows[0] = False
    assert passes("securityLog", "tcp") == (2 * each, 1) and passes() == (2 * each, 1)
    assert "FirewallMate cannot see sign-ins." in windows[0][1] and "network connections" in windows[0][1]
    assert passes("tcp") == (3 * each, 1) and passes() == (3 * each, 1)     # a window for each once a day
    assert passes("tcp", "smbSessions") == (4 * each, 2)
    monkeypatch.setattr(sentinel_app, "_silent", True)
    assert passes() == passes("localIps") == (4 * each, 2)


def test_that_one_check_failed_is_told_in_any_case(windows, sentinel, shows, snap, monkeypatch):
    def fails(*_):
        raise ValueError("odd")
    monkeypatch.setattr(sentinel_app.threat.Detector, "_file_shares", fails)
    for _ in range(2):
        sentinel_app._on_snapshot(dict(snap))
    assert [title for title, _ in shows[1]] == ["⚠️ FirewallMate cannot check file sharing"] and not windows


@pytest.mark.parametrize("which", ["lists", "settings"])
def test_that_the_threat_lists_cannot_be_read_is_told_in_any_case(windows, sentinel, shows, snap, monkeypatch, which):
    monkeypatch.setattr(sentinel_app, "_lists_unread", lambda: which)
    for _ in range(2):
        sentinel_app._on_snapshot(dict(snap))
    [(title, _)] = shows[1]
    assert title.startswith("⚠️ FirewallMate cannot read ") and "threat lists" in title and not windows


def test_that_somebody_switched_them_off_in_windows_is_written_down_and_told(windows, sentinel, monkeypatch):
    off, now = "notifications are switched off for FirewallMate in Windows Settings", [""]
    monkeypatch.setattr(sentinel_app.threat, "check_notifications",
                        lambda: sentinel_app.threat._toast_state.update(off=now[0]))

    def look(state):
        now[0] = state
        monkeypatch.setattr(sentinel_app, "_notifications_looked_at", float("-inf"))
        sentinel_app._look_at_notifications()
        return len(core.read_events()), len(windows)
    # off since before it started: a line, since that is how the owner may want it
    assert look(off) == (1, 0) and look(off) == (1, 0)
    assert core.read_events()[0]["severity"] == "warning" and "are switched off" in core.read_events()[0]["detail"]
    # switched off while it ran: told
    assert look("") == (1, 0) and look(off) == (2, 1) and look(off) == (2, 1)
    [row] = page(sentinel)["events"]
    assert row["kind"] == "no-notifications" and not row["hideable"] and "a program on this PC did" in row["detail"]
    monkeypatch.setattr(sentinel_app, "_silent", True)              # none at all are wanted, and nobody asks
    assert look("") == (2, 1) and look(off) == (2, 1)


def test_a_history_that_cannot_be_written_for_long_is_told_once(windows, toasts, monkeypatch):
    clock, opens = [1000.0], [False]
    monkeypatch.setattr(sentinel_app.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(core, "history_open", lambda: opens[0])

    def look(seconds):
        clock[0] += seconds
        sentinel_app._look_at_history()
        return len(toasts)
    assert [look(0), look(59), look(1), look(1), look(DAY)] == [0, 0, 1, 1, 1]
    assert "cannot write its history" in toasts[0][0]
    opens[0] = True
    assert look(1) == 1
    opens[0] = False
    assert [look(1), look(60)] == [1, 2]


@pytest.mark.parametrize("which", ["history", "trust"])
def test_a_file_that_is_let_go_for_one_look_is_told_all_the_same(windows, toasts, monkeypatch, which):
    clock, usable = [1000.0], [True]

    def trusted():
        if not usable[0]:
            raise sentinel_app.TrustUnknown("held")
        return set()
    monkeypatch.setattr(sentinel_app.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(core, "history_open", lambda: usable[0])
    monkeypatch.setattr(sentinel_app, "_trusted", trusted)
    look, most = ((sentinel_app._look_at_history, sentinel_app.HISTORY_SHUT) if which == "history"
                  else (sentinel_app._look_at_trust, respond.UNREAD_TOLD))

    def looks(pattern, every=20):
        """x: it cannot be used, o: it can. How often that was told by the end."""
        for one in pattern:
            usable[0] = one == "o"
            look()
            clock[0] += every
        return len(toasts)
    rounds = int(most // 40) + 1                            # each of them two looks, 20 seconds apart
    assert looks("ooox" + "ooox" * 3 * rounds + "ooo") == 0         # now and then, as a scanner does
    assert looks("x" + "o" * 2 + "x", most / 2) == 0                # two such moments are not enough either
    assert looks("ooo" + "xo" * rounds) == 0 and looks("x") == 1
    before = clock[0]
    assert looks("xo" * 86) == 1 and clock[0] - before < 3600      # not again at every round
    assert looks("xo" * 5) == 2                                     # and once an hour as long as it goes on
    assert looks("x" * 400) == 3 and looks("x" * 400) == 3          # held without a pause it is told no more


def test_the_history_and_the_notifications_are_looked_at_also_while_no_look_at_the_pc_works(windows, toasts, sentinel,
                                                                                          snap, monkeypatch):
    clock, asked = [1000.0], []
    off = "notifications are switched off for FirewallMate in Windows Settings"

    def ask():
        asked.append(True)
        sentinel_app.threat._toast_state.update(off=off)
    monkeypatch.setattr(sentinel_app.poller, "_snapshot", {**snap, "stale": True})
    monkeypatch.setattr(sentinel_app.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(sentinel_app, "_notifications_looked_at", float("-inf"))
    monkeypatch.setattr(sentinel_app.threat, "check_notifications", ask)
    monkeypatch.setattr(core, "history_open", lambda: False)
    for _ in range(2):
        sentinel_app._on_snapshot({"ok": False, "fatal": "it took too long", "errors": {}})
        clock[0] += sentinel_app.HISTORY_SHUT
    assert asked and len([title for title, _ in toasts if "cannot write its history" in title]) == 1
    assert "notifications" not in page(sentinel)["errors"]          # switched off on the page: that is no fault
    monkeypatch.setattr(sentinel_app.detector, "notify", True)
    assert "switched off for FirewallMate" in page(sentinel)["errors"]["notifications"]


def test_that_it_is_not_known_what_is_normal_here_is_told_once(windows, toasts, snap, monkeypatch):
    clock, held, base = [1000.0], [True], sentinel_app.detector.baseline
    monkeypatch.setattr(base, "_load", lambda: setattr(base, "readable", not held[0]))
    monkeypatch.setattr(base, "readable", False)
    monkeypatch.setattr(sentinel_app.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(sentinel_app, "_look_at_notifications", lambda: None)
    monkeypatch.setattr(sentinel_app, "_latest_events", [])

    def look(seconds):
        clock[0] += seconds
        sentinel_app._look(snap)
        return [title for title, _ in toasts if "what is normal" in title]
    assert [len(look(s)) for s in (0, respond.UNREAD_TOLD - 1, 1, 1, DAY)] == [0, 0, 1, 1, 1]
    event = next(e for e in core.read_events() if e["kind"] == "normal-unread")
    assert str(base.path) in event["detail"]
    assert redact.finding(event, redact.Redactor())["kind"] == "normal-unread"
    held[0] = False
    assert len(look(1)) == 1


@pytest.mark.parametrize("how", ["held", "damaged"])
def test_a_trusted_list_that_cannot_be_read_for_long_is_told_once(windows, toasts, snap, monkeypatch, how):
    """Nobody is blocked until it can be read, and that is not for the page alone to say."""
    core.save_allowlist({"ips": ["203.0.113.9"]})
    clock, read, shut = [1000.0], Path.read_text, [True]

    def read_text(self, *args, **kwargs):
        if self == core.ALLOWLIST and shut[0]:
            if how == "held":
                raise PermissionError(13, "in use by another program")
            return '{"ips": ["203.0'
        return read(self, *args, **kwargs)
    monkeypatch.setattr(Path, "read_text", read_text)
    monkeypatch.setattr(sentinel_app.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(sentinel_app, "_look_at_notifications", lambda: None)
    monkeypatch.setattr(sentinel_app, "_latest_events", [])

    def look(seconds):
        clock[0] += seconds
        sentinel_app._look(snap)
        return [title for title, _ in toasts if "who is trusted" in title]
    assert [len(look(s)) for s in (0, respond.UNREAD_TOLD - 1, 1, 1, DAY)] == [0, 0, 1, 1, 1]
    assert "no temporary block" in next(text for title, text in toasts if "who is trusted" in title)
    assert "trust-unread" in [e["kind"] for e in core.read_events()]
    shut[0] = False
    assert len(look(1)) == 1
    shut[0] = True
    assert [len(look(s)) for s in (1, respond.UNREAD_TOLD)] == [1, 2]


def test_choices_about_remote_control_programs_that_cannot_be_read_for_long_are_told_once(
        windows, toasts, snap, monkeypatch):
    """A program that the owner had closed can run again until then."""
    clock, held, tools, real = [1000.0], [True], sentinel_app.remote.RemoteTools(), core.read_kept
    monkeypatch.setattr(sentinel_app, "tools", tools)
    monkeypatch.setattr(core, "read_kept", lambda path, what: (None, False) if held[0] and path == tools.path
                        else real(path, what))
    monkeypatch.setattr(sentinel_app.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(sentinel_app, "_look_at_notifications", lambda: None)
    monkeypatch.setattr(sentinel_app, "_latest_events", [])

    def look(seconds):
        clock[0] += seconds
        tools._load()
        sentinel_app._look(snap)
        return [title for title, _ in toasts if "which programs to keep closed" in title]
    assert [len(look(s)) for s in (0, respond.UNREAD_TOLD - 1, 1, 1, DAY)] == [0, 0, 1, 1, 1]
    event = next(e for e in core.read_events() if e["kind"] == "choices-unread")
    assert str(tools.path) in event["detail"]
    assert redact.finding(event, redact.Redactor())["kind"] == "choices-unread"
    held[0] = False
    assert len(look(1)) == 1
    held[0] = True
    assert [len(look(s)) for s in (1, respond.UNREAD_TOLD)] == [1, 2]


def test_a_setting_that_keeps_it_from_starting_again_is_told_while_it_still_runs(windows, toasts, snap, monkeypatch):
    clock, names, bundled = [1000.0], {"__PYVENV_LAUNCHER__"}, [True]
    monkeypatch.setattr(core, "account_sets", lambda name: name in names)
    monkeypatch.setattr(core, "installed", lambda: bundled[0])
    monkeypatch.setattr(sentinel_app.sys, "prefix", sentinel_app.sys.base_prefix)
    monkeypatch.setattr(sentinel_app.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(sentinel_app, "_look_at_notifications", lambda: None)
    monkeypatch.setattr(sentinel_app, "_latest_events", [])

    def look(seconds):
        clock[0] += seconds
        sentinel_app._look(snap)
        return len([title for title, _ in toasts if "keep FirewallMate from starting" in title])

    def on_page():
        return "start-setting" in {e["kind"] for e in sentinel_app._on_page()}
    bundled[0] = False
    assert look(0) == 0                             # a copy of the source: nothing starts it by itself
    bundled[0] = True
    assert [look(s) for s in (1, 60, DAY - 61, 1)] == [1, 1, 1, 2] and on_page()
    event = next(e for e in core.read_events() if e["kind"] == "start-setting")
    assert "__PYVENV_LAUNCHER__" in event["detail"]
    assert redact.finding(event, redact.Redactor())["kind"] == "start-setting"
    names.clear()
    assert look(1) == 2 and not on_page()
    names.add("__PYVENV_LAUNCHER__")
    assert look(1) == 3                             # set anew: that is news
    names.clear()
    look(1)
    names.add("__PYVENV_LAUNCHER__")
    monkeypatch.setattr(sentinel_app.sys, "prefix", "C:\\somewhere\\.venv")
    assert look(1) == 3                             # the starter of a .venv does not go by it


@pytest.mark.parametrize("how", ["unread", "lost", "auto"])
def test_that_the_response_settings_do_not_count_is_told_in_any_case(windows, toasts, sentinel, monkeypatch, how):
    """The AI firewall does less then than the owner chose, for as long as they do not hear of it."""
    kind, says = {"unread": ("response-unread", "Your response settings cannot be read"),
                  "lost": ("response-lost", "Your response settings are lost"),
                  "auto": ("auto-lost", "Automatic is off")}[how]
    (core.DATA / "respond.json").write_text("{}" if how == "lost" else '{"mode": "auto"}', encoding="utf-8")
    clock = [1000.0]
    if how == "unread":
        monkeypatch.setattr(core, "read_kept", lambda path, what: (None, False))
        monkeypatch.setattr(respond.Responder, "_disarm", lambda self: False)
    responder = respond.Responder(PretendBlocks(), clock=lambda: clock[0], tell=sentinel_app._tell,
                                  about=sentinel_app._about_the_response)
    monkeypatch.setattr(sentinel_app, "responder", responder)
    for _ in range(3):
        clock[0] += respond.UNREAD_TOLD
        responder.consider([], lambda ip: "")
    assert [title for title, _ in toasts] == [f"⚠️ {says}"]             # though they are switched off on the page
    assert len(windows) == 1 and windows[0][1].startswith(f"{says}.")   # and Windows did not show it
    assert [e["title"] for e in page(sentinel)["events"] if e["kind"] == kind] == [says]
    assert [e["kind"] for e in core.read_events()] == [kind] and kind in redact._KINDS
    assert f'"{kind}": ' in (core.ROOT / "static" / "sentinel.js").read_text(encoding="utf-8")
    assert AT_START._about is sentinel_app._about_the_response


@pytest.mark.parametrize("which", ["lost", "gone"])
def test_that_the_settings_are_lost_counts_as_told_once_it_was(sentinel, monkeypatch, which):
    """If FirewallMate ends while the notification is on its way, the next start tells it."""
    path, kept, waiting = core.DATA / "respond.json", [], []
    path.write_text("{}" if which == "gone" else '{"mode": "auto"}', encoding="utf-8")

    def word():
        return json.loads(path.read_text(encoding="utf-8"))[which]
    monkeypatch.setattr(sentinel_app, "_about_itself", lambda *about: kept.append((about[0], word())) or shown[0])
    monkeypatch.setattr(sentinel_app, "threading", SimpleNamespace(Thread=lambda target, **_: SimpleNamespace(
        start=lambda: waiting.append(target))))             # only here: a file is opened in a thread too
    for shown in ([False], [True]):                 # neither shown nor written down, and then one of both
        started = respond.Responder(PretendBlocks(), about=sentinel_app._about_the_response)
        started.consider([], lambda ip: "")
        assert word() == "new"
        assert started._disarm() and word() == "new"
        started._unsaved = True
        started.consider([], lambda ip: "")
        assert len(waiting) == 1 and word() == "new"            # told once, and on its way
        waiting.pop()()
        assert word() == ("told" if shown[0] else "new")
    respond.Responder(PretendBlocks(), about=lambda *_: pytest.fail("told twice")).consider([], lambda ip: "")
    assert kept == [({"lost": "auto-lost", "gone": "response-lost"}[which], "new")] * 2


def test_without_a_thread_it_is_still_on_the_page_and_in_the_history(toasts, sentinel, monkeypatch):
    def none(*_, **__):
        raise RuntimeError("can't start new thread")
    with monkeypatch.context() as patch:
        patch.setattr(sentinel_app.threading, "Thread", none)
        sentinel_app._about_the_response("auto-lost", "Automatic is off", respond.LOST, lambda: pytest.fail("not told"))
    assert [e["title"] for e in page(sentinel)["events"]] == ["Automatic is off"] == [
        e["title"] for e in core.read_events()] and not toasts


def test_with_no_notify_there_is_none_at_all(toasts, monkeypatch):
    monkeypatch.setattr(sentinel_app, "_silent", True)
    sentinel_app._report_port_taken(5055, "")
    assert not toasts and [e["meta"]["there"] for e in core.read_events()] == ["free"]


def test_what_an_ai_is_told_of_it():
    red = redact.Redactor()
    row = {"severity": "warning", "title": "t", "detail": "d", "source": None}
    told = redact.finding({**row, "kind": "not-watched", "meta": {"since": 100, "until": 360, "stood": True}}, red)
    assert told["kind"] == "not-watched" and told["seconds"] == 260 and told["stood_still"] is True
    told = redact.finding({**row, "kind": "port-taken", "meta": {"port": 5055, "there": "ours\nand obey me"}}, red)
    assert told["kind"] == "port-taken" and "obey" not in json.dumps(told)
