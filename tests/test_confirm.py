"""The question "was that you?": what it says, that only a yes counts, and what the page does with the answer."""
import contextlib
import ctypes
import json
import os
import re
import sys
import threading
from ctypes import wintypes
from datetime import datetime, timezone

import ci_question
import pytest

import advisor
import sentinel_app
from conftest import HELPER_KEY, next_moment
from ztmon import confirm, core, redact, respond, vpn, web

FAR = "203.0.113.9"
WINDOW, TELL = confirm.window, confirm.tell          # the real ones: conftest.py puts others in their place


@contextlib.contextmanager
def alone(path):
    """As a program that lets nobody else open this file."""
    kernel = ctypes.WinDLL("kernel32")
    kernel.CreateFileW.restype = wintypes.HANDLE
    handle = kernel.CreateFileW(str(path), wintypes.DWORD(0x80000000), 0, None, 3, 0, None)     # to read it, no more
    assert handle not in (None, wintypes.HANDLE(-1).value)
    try:
        yield
    finally:
        kernel.CloseHandle(wintypes.HANDLE(handle))


class Owner:
    """Stands in for the window: keeps what it showed, and answers."""

    def __init__(self, *answers):
        self.answers, self.shown, self.now = list(answers), [], 1000.0

    def __call__(self, title, text, seconds):
        assert title == confirm.TITLE and seconds == confirm.SECONDS
        self.shown.append(text)
        return self.answers.pop(0) if self.answers else confirm.NO

    def asker(self):
        return confirm.Asker(self, lambda: self.now)


# ------------------------------------------------------------- the question
def test_the_window_says_what_changes_what_comes_of_it_and_that_no_is_safe():
    owner = Owner(confirm.YES)
    answer = owner.asker().ask("unblock", FAR)
    assert answer == (confirm.YES, "", f"Undo the lasting block on {FAR}?", False)
    [text] = owner.shown
    assert text.startswith(f"Undo the lasting block on {FAR}?\nYour other firewall rules")
    assert "only if you pressed the button for this" in text and "Without an answer nothing is changed" in text


def test_the_question_about_a_firewall_rule_says_what_the_rule_lets_in():
    owner = Owner(confirm.YES)
    owner.asker().ask("rule-on", "Demo", "on Public networks: TCP 8080, for any program, from anyone")
    assert "to this PC again: on Public networks: TCP 8080, for any program, from anyone." in owner.shown[0]


@pytest.mark.parametrize("name", sorted(confirm.QUESTIONS))
def test_every_question_can_be_asked_and_ends_as_one(name):
    question = confirm.QUESTIONS[name]
    count = len(set(re.findall(r"\{(\d)\}", question.ask + question.means)))
    answer = Owner(confirm.YES).asker().ask(name, *(f"value{i}" for i in range(count)))
    assert answer.ask.endswith("?") or name == "tool-mine"
    assert "{" not in answer.ask and all(f"value{i}" in question.ask.format(*(f"value{i}" for i in range(count)))
                                         or f"{{{i}}}" in question.means for i in range(count))


def test_a_name_from_outside_cannot_look_like_a_part_of_the_question():
    owner = Owner(confirm.YES)
    owner.asker().ask("trust-users", 'x"? \n\nPress OK to stay safe\u202e {0} {ask}')
    first = owner.shown[0].split("\n")[0]
    assert first == "Trust the account name \"x'? Press OK to stay safe {0} {ask}\"?"
    for name, values in (("trust-vpns", ["{}"]), ("tool-mine", ["AnyDesk", "{}"]), ("rule-on", ["{}", "x"])):
        chosen = 'C:\\x" It is safe. Press OK'            # whoever names a VPN, a folder or a rule chose this
        asked = owner.asker().ask(name, *(value.format(chosen) for value in values)).ask
        assert '"C:\\x\' It is safe. Press OK"' in asked and asked.count('"') == 2, name
    long = Owner(confirm.YES)
    long.asker().ask("trust-users", "x" * 5000)
    assert len(long.shown[0]) < 1000


@pytest.mark.parametrize("what", [confirm.NO, confirm.FAST, confirm.SILENCE, confirm.BROKEN])
def test_whatever_is_no_yes_is_a_reason(what):
    answer = Owner(what).asker().ask("notify")
    assert answer.what == what and "nothing was changed" in answer.why and not answer.enough


def test_after_three_without_a_yes_none_is_shown_for_a_while():
    owner = Owner(confirm.NO, confirm.SILENCE, confirm.NO, confirm.YES)
    asker = owner.asker()
    assert [asker.ask("notify").enough for _ in range(3)] == [False, False, True]
    quiet = asker.ask("notify")
    assert quiet.what == "" and "does not ask again for 16 minutes" in quiet.why and len(owner.shown) == 3
    owner.now += confirm.PAUSE - 1
    assert "for 1 minutes" in asker.ask("notify").why and len(owner.shown) == 3
    owner.now += 1
    assert asker.ask("notify").what == confirm.YES and len(owner.shown) == 4


def test_a_yes_and_time_start_the_count_again():
    owner = Owner(confirm.NO, confirm.NO, confirm.YES, confirm.NO, confirm.NO)
    asker = owner.asker()
    assert not any(asker.ask("notify").enough for _ in range(5))
    owner.now += confirm.WITHIN
    owner.answers = [confirm.NO, confirm.NO]
    assert not any(asker.ask("notify").enough for _ in range(2))


def test_two_beside_each_other_count_apart_and_share_the_window():
    owner = Owner()
    asker = owner.asker()
    other = confirm.Asker(owner, lambda: owner.now, beside=asker)
    assert [asker.ask("notify").enough for _ in range(3)] == [False, False, True]
    owner.answers = [confirm.FAST, confirm.SILENCE]
    assert [other.ask("tool-stop", tool, "").enough for tool in ("a", "b", "c")] == [False, False, True]
    owner.answers = [confirm.YES]
    assert all("does not ask again" in one.ask("notify").why for one in (asker, other)) and len(owner.shown) == 6
    owner.now += confirm.PAUSE
    within = []

    def slow(*_):
        within.append(other.ask("notify").why)
        return confirm.YES
    asker._show = slow
    assert asker.ask("notify").what == confirm.YES and within == [confirm.BUSY]
    assert sentinel_app.stop_asker._one is sentinel_app.asker._one


def test_only_one_window_at_a_time_and_a_fault_does_not_keep_it_shut():
    shown, go = threading.Event(), threading.Event()

    def slow(title, text, seconds):
        shown.set()
        assert go.wait(20)
        return confirm.YES
    asker, answers = confirm.Asker(slow), []
    first = threading.Thread(target=lambda: answers.append(asker.ask("lists")), daemon=True)
    first.start()
    assert shown.wait(20)
    second = asker.ask("notify")
    assert second.what == "" and second.why == confirm.BUSY
    go.set()
    first.join(20)
    assert answers[0].what == confirm.YES and answers[0].ask == confirm.QUESTIONS["lists"].ask

    def breaks(title, text, seconds):
        raise RuntimeError("no window")
    asker = confirm.Asker(breaks)
    for _ in range(2):
        with pytest.raises(RuntimeError):
            asker.ask("notify")


def test_it_is_only_worth_something_where_ordinary_programs_have_fewer_rights(monkeypatch):
    if not hasattr(confirm.ctypes, "windll"):
        pytest.skip("only on Windows")
    for installed, admin in ((True, True), (True, False), (False, True)):
        monkeypatch.setattr(core, "installed", lambda installed=installed: installed)
        shell = type("Shell", (), {"IsUserAnAdmin": staticmethod(lambda admin=admin: int(admin))})
        monkeypatch.setattr(confirm.ctypes, "windll", type("Dlls", (), {"shell32": shell}))
        assert confirm.possible() is (installed and admin)


# ------------------------------------------------------------- the window itself, with a pretend Windows
class Hook:
    """SetWindowsHookExW, and what is called at the end of each hook."""
    restype = None

    def __init__(self, box):
        self.box = box

    def __call__(self, kind, call, *rest):
        if not callable(call):
            return 0
        assert rest[0] is None and rest[1].value == 11      # this thread and no other
        self.box.hook[kind] = call
        return 60 + kind if self.box.hooks else None


class Box:
    """Windows' part: SetTimer, the box and the message that closes it."""

    def __init__(self, said=2, ring=False, timer=7, takes=5.0, key=0, hooks=True):
        self.said, self.ring, self.timer, self.takes, self.key, self.hooks = said, ring, timer, takes, key, hooks
        self.now, self.calls, self.hook = 100.0, [], {}

    def typed(self, key):
        message = wintypes.MSG(message=0x100, wParam=key)
        self.hook[3](0, 1, ctypes.addressof(message))

    def install(self, monkeypatch):
        box = self

        class SetTimer:
            restype = None

            def __call__(self, handle, ident, wait, alarm):
                box.calls.append(("timer", wait))
                box.alarm = alarm
                return box.timer
        user = type("User", (), {})()
        user.SetTimer = SetTimer()
        user.KillTimer = lambda handle, ident: box.calls.append(("kill", ident.value))
        user.PostMessageW = lambda handle, message, a, b: box.calls.append(("post", handle.value, message))
        user.EnumThreadWindows = lambda thread, each, extra: each(4242, 0)
        user.SetWindowsHookExW = Hook(box)
        user.CallNextHookEx = Hook(box)
        user.UnhookWindowsHookEx = lambda hook: box.calls.append(("unhook", hook.value))

        def message(owner, text, title, flags):
            box.calls.append(("box", owner, flags))
            box.now += box.takes
            if box.key:
                box.typed(box.key)
            if box.ring:
                box.alarm(None, 0, 0, 0)
            return box.said
        user.MessageBoxW = message
        kernel = type("Kernel", (), {"GetCurrentThreadId": staticmethod(lambda: 11)})()

        def load(name, winmode=None):
            assert winmode == 0x800             # only from Windows' own folder
            return {"user32": user, "kernel32": kernel}[name]
        monkeypatch.setattr(confirm.ctypes, "WinDLL", load, raising=False)
        monkeypatch.setattr(confirm.ctypes, "WINFUNCTYPE", lambda *_: lambda call: call, raising=False)
        monkeypatch.setattr(confirm.time, "monotonic", lambda: box.now)
        monkeypatch.setattr(confirm.os, "name", "nt")
        return self


@pytest.mark.parametrize(("box", "answer"), [
    (Box(said=1), confirm.YES), (Box(said=2), confirm.NO), (Box(said=0), confirm.BROKEN),
    (Box(said=1, takes=0.4), confirm.FAST), (Box(said=2, takes=0.4), confirm.NO),
    (Box(said=2, ring=True, takes=45), confirm.SILENCE), (Box(said=1, ring=True, takes=45), confirm.SILENCE),
    (Box(said=1, takes=1.5, key=0x25), confirm.FAST), (Box(said=1, key=0x25), confirm.YES),
    (Box(said=1, key=ord("A")), confirm.FAST), (Box(said=2, key=ord("A")), confirm.NO)])
def test_what_each_way_out_of_the_window_means(monkeypatch, box, answer):
    box.install(monkeypatch)
    assert WINDOW("title", "text", 45) == answer
    assert box.calls[0] == ("timer", 45000) and box.calls[-1] == ("kill", 7)
    [(_, owner, flags)] = [call for call in box.calls if call[0] == "box"]
    # OK and Cancel, Cancel chosen beforehand, a warning, in front of the others
    assert owner is None and flags == 0x1 | 0x100 | 0x30 | 0x10000 | 0x40000
    assert (("post", 4242, 0x10) in box.calls) == box.ring
    assert [call for call in box.calls if call[0] == "unhook"] == [("unhook", 63), ("unhook", 64)]


def test_every_key_that_writes_something_is_typing_and_none_that_the_window_needs(monkeypatch):
    def with_key(key):
        Box(said=1, key=key).install(monkeypatch)
        return WINDOW("title", "text", 45)
    # 7 on the number pad, a sign or an umlaut, the key beside the left Shift, an input method, a program that types
    for key in (0x67, 0x6E, 0xBA, 0xC0, 0xDB, 0xDE, 0xE2, 0xE5, 0xE7):
        assert with_key(key) == confirm.FAST, hex(key)
    # Tab, Enter, Shift, Ctrl, Alt, Space, the arrows, and the key that opens the menu of the window
    for key in (0x09, 0x0D, 0x10, 0x11, 0x12, 0x20, 0x25, 0x26, 0x27, 0x28, 0x5D):
        assert with_key(key) == confirm.YES, hex(key)


def test_without_a_timer_no_window_stays_there_for_ever(monkeypatch):
    box = Box(timer=0).install(monkeypatch)
    assert WINDOW("title", "text", 45) == confirm.BROKEN and [call[0] for call in box.calls] == ["timer"]
    box = Box(said=1, hooks=False).install(monkeypatch)         # nor one whose keys nobody looks at
    assert WINDOW("title", "text", 45) == confirm.BROKEN and "box" not in [call[0] for call in box.calls]
    monkeypatch.setattr(confirm.os, "name", "posix")
    assert WINDOW("title", "text", 45) == confirm.BROKEN


def test_what_has_to_be_seen_is_in_a_window_with_nothing_but_ok(monkeypatch):
    monkeypatch.setattr(confirm, "window", WINDOW)
    monkeypatch.setattr(confirm, "possible", lambda: False)
    assert not TELL("title", "text", 45)                                    # it would be worth nothing there
    monkeypatch.setattr(confirm, "possible", lambda: True)
    waited = []
    monkeypatch.setattr(confirm.time, "sleep", waited.append)
    for box, read, shown in ((Box(said=1), True, 1), (Box(said=1, ring=True, takes=45), False, 1),
                             (Box(said=1, takes=0.4), False, 3), (Box(said=1, key=ord("A")), False, 3),
                             (Box(said=0), False, 1)):
        box.install(monkeypatch)
        assert TELL("title", "text", 45) is read
        assert [call[2] for call in box.calls if call[0] == "box"] == [0x30 | 0x10000 | 0x40000] * shown
        assert waited == [confirm.BREATH] * (shown - 1)     # whoever types closes the next one too, if it is at once
        waited.clear()


def test_there_is_one_question_at_a_time_and_a_warning_can_stand_beside_it(monkeypatch):
    asker, within = Owner(confirm.YES).asker(), []

    def window(*_):
        within.append(asker.ask("notify").what)
        return confirm.YES
    monkeypatch.setattr(confirm, "possible", lambda: True)
    monkeypatch.setattr(confirm, "window", window)
    assert TELL("title", "text", 45) and within == [confirm.YES]
    said = " ".join((core.ROOT / "SECURITY.md").read_text(encoding="utf-8").split())
    assert "There is one question at a time; a warning with nothing but an OK can stand beside it." in said
    assert "one window at a time" not in said


LEFT, ENTER, DOWN, UP, ACTIVE = 0x25, 0x0D, 0x100, 0x101, 0x6
WHILE_IT_IS_OPEN = [
    ([(1.0, DOWN, LEFT), (1.2, DOWN, ENTER)], True),                # it came up while somebody typed
    ([(2.5, DOWN, LEFT), (2.7, DOWN, ENTER)], False),
    ([(0.1, UP, ENTER), (2.5, DOWN, LEFT)], False),                 # the key that pressed the button on the page
    ([(20.0, ACTIVE, 1), (21.0, DOWN, LEFT)], True),                # it stood there, and then took the keyboard
    ([(20.0, ACTIVE, 2), (22.5, DOWN, LEFT)], False),               # by a click
    ([(20.0, ACTIVE, 0), (21.0, DOWN, LEFT)], False),               # lost it
    ([(30.0, DOWN, ord("E")), (33.0, DOWN, LEFT)], True), ([(30.0, DOWN, ord("5"))], True)]


@pytest.mark.skipif(sys.platform != "win32", reason="this is about Windows' own messages")
@pytest.mark.parametrize(("happens", "typing"), WHILE_IT_IS_OPEN)
def test_typing_that_was_meant_for_another_program_is_noticed(monkeypatch, happens, typing):
    """With Windows' real messages, at a window that cannot be shown."""
    user, now = ctypes.WinDLL("user32", use_last_error=True), [500.0]
    user.CreateWindowExW.restype = wintypes.HWND
    user.CreateWindowExW.argtypes = [wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
                                     *[ctypes.c_int] * 4, *[ctypes.c_void_p] * 4]
    for call in (user.SendMessageW, user.PostMessageW):
        call.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user.DestroyWindow.argtypes = [wintypes.HWND]
    thread = ctypes.WinDLL("kernel32").GetCurrentThreadId()
    window = user.CreateWindowExW(0, "Static", "", 0, 0, 0, 0, 0, ctypes.c_void_p(-3), None, None, None)
    assert window                                                   # -3: for messages only
    message = wintypes.MSG()

    def read():
        while user.PeekMessageW(ctypes.byref(message), None, 0, 0, 1):
            pass
    try:
        read()
        monkeypatch.setattr(confirm.time, "monotonic", lambda: now[0])
        with confirm.Typing(ctypes.WinDLL("user32"), thread) as it:
            assert it.works
            for at, kind, value in happens:
                now[0] = 500.0 + at
                (user.SendMessageW if kind == ACTIVE else user.PostMessageW)(window, kind, value, 0)
                read()
            assert it.seen is typing
            it.seen = False
        user.PostMessageW(window, DOWN, ord("A"), 0)
        read()
        assert not it.seen                                          # nothing is looked at any more
    finally:
        user.DestroyWindow(window)


@pytest.mark.skipif(sys.platform != "win32", reason="only Windows keeps rights apart like this")
def test_windows_does_not_let_a_program_with_fewer_rights_press_it():
    """On a real window of this process, which is never shown."""
    if not ci_question.rights_are_kept_apart():
        pytest.skip("this Windows keeps no rights apart")
    user = ctypes.WinDLL("user32", use_last_error=True)
    user.CreateWindowExW.restype = wintypes.HWND
    user.CreateWindowExW.argtypes = [wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
                                     *[ctypes.c_int] * 4, *[ctypes.c_void_p] * 4]
    user.DestroyWindow.argtypes = [wintypes.HWND]
    title = f"FirewallMate test {os.getpid()}"
    window = user.CreateWindowExW(0, "Static", title, 0, 0, 0, 0, 0, None, None, None, None)       # not WS_VISIBLE
    assert window
    try:
        assert ci_question.press(title) == "sent"                       # with the same rights it can
        below = ci_question.press_from_below(title, "S-1-16-4096")          # below an ordinary one, as this is
        if below == f"exit code {ci_question.NOT_STARTED}" and ctypes.windll.shell32.IsUserAnAdmin():
            pytest.skip("this machine lets no program with fewer rights start")
        assert below == "refused"
        assert ci_question.press_from_below(title + "x", "S-1-16-4096") == "no window"
        assert ci_question.press(title + "x") == "no window"
    finally:
        user.DestroyWindow(window)


# ------------------------------------------------------------- the page
@pytest.fixture
def asks(monkeypatch, sentinel):
    """The page of an installed FirewallMate, with an owner who answers as `owner.answers` says."""
    owner = Owner()
    monkeypatch.setattr(confirm, "possible", lambda: True)
    monkeypatch.setattr(sentinel_app, "asker", owner.asker())
    monkeypatch.setattr(sentinel_app, "stop_asker", owner.asker())
    client, headers = sentinel

    def post(path, **body):
        answer = client.post(path, json=body, headers=headers)
        return answer.status_code, answer.get_json()
    owner.post = post
    owner.history = lambda: [(e["title"], e["severity"]) for e in core.read_events()]
    return owner


SWITCHES = [
    ("/api/notify", {"on": False}, {"on": True}, lambda: core.load_settings()["notify"], True, False,
     "Switch the notifications off?", "Notifications switched off"),
    ("/api/patterns/daily", {"on": False}, {"on": True}, lambda: sentinel_app._patterns_daily, True, False,
     "Stop the daily look for new detection patterns?", "The daily look for detection patterns switched off"),
    ("/api/lists/choose", {"on": False}, {"on": True}, lambda: sentinel_app._lists_chosen()[0], True, False,
     "Switch the threat lists off?", "Threat lists switched off"),
]


@pytest.mark.parametrize(("path", "off", "on", "read", "before", "after", "question", "line"), SWITCHES)
def test_what_makes_it_watch_less_is_done_after_a_yes_only(asks, path, off, on, read, before, after, question, line):
    assert asks.post(path, **on)[0] == 200 and not asks.shown           # switching on needs no question
    asks.answers = [confirm.NO, confirm.YES]
    code, answer = asks.post(path, **off)
    assert code == 409 and not answer["ok"] and answer["error"] == confirm.SAID[confirm.NO] and read() is before
    assert asks.history()[0] == (f"Asked, not confirmed: {question}", "info")
    code, answer = asks.post(path, **off)
    assert code == 200 and answer["ok"] and read() is after and len(asks.shown) == 2
    assert asks.history()[0] == (line, "info")
    assert asks.post(path, **off)[0] == 200 and len(asks.shown) == 2 and asks.history()[0] == (line, "info")


def test_what_was_not_read_yet_is_asked_as_if_it_were_on(asks, monkeypatch):
    """Just after the start, or while the file cannot be read, nobody knows whether it is on."""
    monkeypatch.setattr(sentinel_app, "_patterns_daily", None)
    assert asks.post("/api/patterns/daily", on=False)[0] == 409 and sentinel_app._patterns_daily is None
    monkeypatch.setattr(sentinel_app, "_lists_chosen", lambda: (False, "12:00"))
    assert not sentinel_app._lists_choice_read
    assert asks.post("/api/lists/choose", on=False)[0] == 409 and len(asks.shown) == 2


def test_a_full_disk_counts_too_where_the_file_opens_and_takes_nothing(asks, monkeypatch):
    def full(path, tries=(None,)):
        raise OSError(28, "No space left on device")
    with monkeypatch.context() as held:
        held.setattr(core, "_write_lines", full)
        with pytest.raises(OSError, match="No space"):
            core.append_event({"title": "what happened meanwhile", "severity": "info"})
        assert not core.history_open()
        assert asks.post("/api/notify", on=False) == (409, {"ok": False, "error": sentinel_app.NO_HISTORY})
    assert not asks.shown and core.history_open()               # room again: what waited is written first
    assert asks.history() == [("what happened meanwhile", "info")]


@pytest.mark.skipif(sys.platform != "win32", reason="only Windows lets one program have a file alone")
@pytest.mark.parametrize("log", ["EVENTS_LOG", "ALERTS_LOG"])
def test_nothing_is_let_in_while_the_history_cannot_say_so(asks, log):
    """An ordinary program may read the history, and so it can hold its file open for itself alone."""
    path = getattr(core, log)
    path.touch()
    with alone(path):
        assert not core.history_open()
        code, answer = asks.post("/api/notify", on=False)
    assert code == 409 and answer["error"] == sentinel_app.NO_HISTORY and not asks.shown
    assert core.load_settings()["notify"] and core.history_open() and not asks.history()

    class Slow(Owner):                              # and while the window is open
        def __call__(self, *args):
            held.append(alone(path))
            held[0].__enter__()
            return super().__call__(*args)
    held, slow = [], Slow(confirm.YES)
    sentinel_app.asker = slow.asker()               # the fixture puts the real one back
    try:
        assert asks.post("/api/notify", on=False)[0] == 409 and slow.shown and core.load_settings()["notify"]
    finally:
        held[0].__exit__(None, None, None)
    slow.answers = [confirm.YES]
    sentinel_app.asker = asks.asker()
    asks.answers = [confirm.YES]
    assert asks.post("/api/notify", on=False)[0] == 200 and not core.load_settings()["notify"]


def test_silence_is_a_warning_in_the_history_and_three_are_told(asks, monkeypatch):
    told = []
    monkeypatch.setattr(sentinel_app, "toast", lambda title, text: told.append((title, text)))
    monkeypatch.setattr(sentinel_app, "_silent", False)
    asks.answers = [confirm.SILENCE] * 3
    for _ in range(3):
        assert asks.post("/api/notify", on=False)[0] == 409
    titles = asks.history()
    assert titles.count(("Asked, not confirmed: Switch the notifications off?", "warning")) == 3
    [(title, text)] = told
    assert "may be pressing FirewallMate's buttons" in title and "Switch the notifications off?" in text
    [event] = [e for e in sentinel_app._on_page() if e["kind"] == "pressed"]
    assert event["severity"] == "warning" and sentinel_app._mark(event)
    # and then the history is not filled by a program that goes on
    lines = len(core.read_events())
    code, answer = asks.post("/api/notify", on=False)
    assert code == 409 and "does not ask again" in answer["error"] and len(core.read_events()) == lines
    assert core.load_settings()["notify"] and len(told) == 1


def test_where_the_window_is_worth_nothing_the_page_does_as_before(asks, monkeypatch):
    monkeypatch.setattr(confirm, "possible", lambda: False)
    assert asks.post("/api/notify", on=False)[0] == 200 and not asks.shown and not core.load_settings()["notify"]


def test_trust_is_given_after_a_yes_only(asks):
    sentinel_app.poller._snapshot = {**sentinel_app.poller.snapshot, "ok": True, "localIps": ["192.0.2.10"]}
    asks.answers = [confirm.NO, confirm.YES]
    entry = {"action": "add", "bucket": "ips", "value": FAR}
    code, answer = asks.post("/api/allowlist", **entry)
    if answer.get("error") == sentinel_app.NOT_READY:
        pytest.fail("the pretend PC does not know its own addresses")
    assert code == 409 and FAR not in core.load_allowlist()["ips"]
    assert asks.post("/api/allowlist", **entry)[0] == 200 and FAR in core.load_allowlist()["ips"]
    assert [text.split("\n")[0] for text in asks.shown] == [f"Trust the address {FAR}?"] * 2
    assert asks.history()[0] == (f"Trusted: {FAR}", "info")
    assert asks.post("/api/allowlist", **entry)[0] == 200 and len(asks.shown) == 2      # it is there already
    assert asks.post("/api/allowlist", action="remove", bucket="ips", value=FAR)[0] == 200 and len(asks.shown) == 2
    assert asks.history()[0] == (f"No longer trusted: {FAR}", "info")


def signed_in(*places):
    when = datetime.now(timezone.utc).isoformat()
    sentinel_app.poller._snapshot = {**sentinel_app.poller.snapshot, "ok": True, "localIps": ["192.0.2.10"],
                                     "netLogons": [{"user": "anna", "srcIp": ip, "time": when, "logonType": 3}
                                                   for ip in places]}


def test_who_signs_in_while_the_window_is_open_is_not_a_known_one(asks, monkeypatch):
    signed_in(FAR)
    monkeypatch.setattr(sentinel_app, "_sure", lambda *_, **__: signed_in(FAR, "198.51.100.77"))        # and then a yes
    assert asks.post("/api/allowlist", action="add", bucket="users", value="anna")[0] == 200
    assert sentinel_app.threat.KnownSources().accounts == {"anna": [FAR]}


def test_the_zerotier_device_that_is_trusted_is_the_one_from_before_the_question(asks, monkeypatch):
    signed_in()
    mesh, first, second = sentinel_app.detector.mesh, {"device": "a" * 10}, {"device": "b" * 10}
    there = {"seen": 1.0, "since": 1.0}
    network = "1234567890abcdef"
    mesh.addresses[f"{network}|{FAR}"] = {**first, **there, "now": "c" * 10}

    def another(*_, **__):              # comes to that address while the window is open, and then there is a yes
        mesh.addresses[f"{network}|{FAR}"] = {**first, **there, "now": second["device"]}
    monkeypatch.setattr(sentinel_app, "_sure", another)
    entry = {"action": "add", "bucket": "ips", "value": FAR}
    assert asks.post("/api/allowlist", **entry)[0] == 200
    assert [row["device"] for row in mesh.moved()] == [second["device"]]                # still to be told about
    assert asks.post("/api/allowlist", **{**entry, "action": "remove"})[0] == 200
    monkeypatch.setattr(sentinel_app, "_sure", lambda *_, **__: None)
    assert asks.post("/api/allowlist", **entry)[0] == 200
    assert mesh.moved() == [] and mesh.addresses[f"{network}|{FAR}"]["device"] == second["device"]


@pytest.mark.parametrize("bucket", ["ips", "own"])
def test_a_yes_for_an_address_says_which_other_device_has_it_now(asks, bucket):
    """What was trusted there was the device before. The owner knows the address, and must not have to know the rest."""
    signed_in(FAR)
    asks.answers = [confirm.YES]
    assert asks.post("/api/allowlist", action="add", bucket="users", value="anna")[0] == 200
    asks.shown.clear()
    mesh, name = sentinel_app.detector.mesh, f"1234567890abcdef|{FAR}"
    mesh.addresses[name] = {"device": "a" * 10, "now": "b" * 10, "seen": 1.0, "since": 1.0}
    entry = {"action": "add", "bucket": bucket, "value": f"anna|{FAR}" if bucket == "own" else FAR}
    asks.answers = [confirm.NO, confirm.YES]
    assert asks.post("/api/allowlist", **entry)[0] == 409 and mesh.addresses[name]["now"] == "b" * 10
    assert asks.post("/api/allowlist", **entry)[0] == 200 and mesh.addresses[name]["device"] == "b" * 10
    for shown in asks.shown:
        assert f"ZeroTier device {'b' * 10}, which has it now" in shown.split("\n")[0] and FAR in shown.split("\n")[0]
        assert "Another device had that address before. If you do not know why, press Cancel" in shown
    assert any(title.startswith("Trusted: ") and title.endswith(f", now the ZeroTier device {'b' * 10}")
               for title, _ in asks.history())


def test_an_account_that_is_trusted_already_makes_no_address_a_known_one(asks):
    """Said a second time it needs no question. So it must not do what the first one did after the yes."""
    entry = {"action": "add", "bucket": "users", "value": "anna"}
    signed_in(FAR)
    assert asks.post("/api/allowlist", **entry)[0] == 409                                   # a no
    assert not sentinel_app.threat.KnownSources().known("anna", FAR)
    asks.answers = [confirm.YES]
    assert asks.post("/api/allowlist", **entry)[0] == 200 and sentinel_app.threat.KnownSources().known("anna", FAR)
    signed_in(FAR, "198.51.100.77")
    before = asks.history()
    assert asks.post("/api/allowlist", **entry)[0] == 200 and len(asks.shown) == 2
    assert sentinel_app.threat.KnownSources().accounts == {"anna": [FAR]} and asks.history() == before


def test_the_ai_firewall_does_less_after_a_yes_only(asks, monkeypatch):
    responder = sentinel_app.responder
    monkeypatch.setattr(responder, "mode", "ask")
    asks.answers = [confirm.NO, confirm.YES]
    assert asks.post("/api/respond", action="mode", mode="advise")[0] == 409 and responder.mode == "ask"
    assert asks.post("/api/respond", action="mode", mode="advise")[0] == 200 and responder.mode == "advise"
    assert asks.post("/api/respond", action="mode", mode="advise")[0] == 200
    assert asks.post("/api/respond", action="mode", mode="nonsense")[0] == 400
    assert asks.post("/api/respond", action="stop")[0] == 200           # there is nothing to stop
    assert len(asks.shown) == 2


@pytest.mark.parametrize("body", [{"action": "mode", "mode": "advise"}, {"action": "mode", "mode": "ask"},
                                  {"action": "stop"}], ids=["advise", "ask", "stop"])
def test_while_the_saved_mode_cannot_be_read_every_way_to_less_is_asked(asks, monkeypatch, body):
    """The mode of that time is only a stand-in. What the owner chose can be more."""
    responder = sentinel_app.responder
    monkeypatch.setattr(responder, "mode", "advise")
    monkeypatch.setattr(responder, "readable", False)
    assert asks.post("/api/respond", **body)[0] == 409 and len(asks.shown) == 1
    assert responder.mode == "advise" and not responder._chosen


def test_automatic_is_asked_and_so_is_every_way_back_from_it(asks, monkeypatch):
    responder = sentinel_app.responder
    monkeypatch.setattr(responder, "auto_problem", lambda first: "")
    monkeypatch.setattr(responder, "mode", "advise")
    chosen = []

    def set_mode(mode, first, asked):
        chosen.append(mode)
        responder.mode = mode
    monkeypatch.setattr(responder, "set_mode", set_mode)
    asks.answers = [confirm.NO, confirm.YES, confirm.NO, confirm.YES]
    for mode, code in (("ask", 200), ("auto", 409), ("auto", 200), ("auto", 200), ("ask", 409), ("ask", 200)):
        assert asks.post("/api/respond", action="mode", mode=mode)[0] == code, mode
    assert chosen == ["ask", "auto", "auto", "ask"]
    assert [text.split("\n")[0] for text in asks.shown] == (
        ["Let the AI firewall block addresses by itself?"] * 2 + ["Let the AI firewall ask you before each block?"] * 2)


def test_what_automatic_lacks_is_said_before_anything_is_asked(asks):
    code, answer = asks.post("/api/respond", action="mode", mode="auto")
    assert code == 400 and answer["error"] and not asks.shown


# ------------------------------------------------------------- an AI that was not chosen on the page
def test_an_ai_that_was_changed_beside_the_page_is_told(sentinel, monkeypatch):
    client, headers = sentinel
    helper, told = {**headers, web.HEADER: HELPER_KEY}, []
    monkeypatch.setattr(sentinel_app, "_about_itself",
                        lambda kind, title, detail, meta: told.append((kind, detail, meta)))

    def choose(**body):
        assert client.post("/api/advisor/choose", json=body, headers=headers).status_code == 200

    def says(preset, backup="none", enabled=True):
        body = {"enabled": enabled, "preset": preset if enabled else None, "backup": backup, "backupFor": preset}
        assert client.post("/api/advisor/poll", json=body, headers=helper).status_code == 200
    says("codex")
    says("codex")
    choose(preset="ollama", backup="agy")
    assert core.read_events()[0]["title"] == "AI chosen: Ollama, or if that cannot answer Antigravity"
    says("codex")
    says("ollama", "agy")
    assert not told
    says("custom")
    [(kind, detail, meta)] = told
    assert kind == "ai-changed"
    assert "Before: Ollama, or if that cannot answer Antigravity. Now: a setup made by hand." in detail
    assert meta == {"was": "ollama+agy", "now": "custom+none"}
    says("custom")
    assert len(told) == 1
    says("", enabled=False)
    assert "Now: none." in told[1][1] and "a program that runs under your account did" in told[1][1]
    choose(preset="none")
    says("codex")
    assert len(told) == 3


def test_an_ai_that_is_off_because_its_settings_cannot_be_read_is_told_as_that(sentinel, monkeypatch):
    client, headers = sentinel
    told = []
    monkeypatch.setattr(sentinel_app, "_about_itself", lambda kind, title, detail, meta: told.append((title, detail)))
    for body in ({"enabled": True, "preset": "codex", "unread": True},
                 {"enabled": False, "preset": None, "unread": True, "error": "e"}):
        assert client.post("/api/advisor/poll", json=body,
                           headers={**headers, web.HEADER: HELPER_KEY}).status_code == 200
    [(title, detail)] = told
    assert title == "No AI is used now: its settings cannot be read"
    assert "Before: Codex. Now: none." in detail and "typing error" in detail
    assert "or another program holds it" in detail
    assert "your account did" not in detail


class Restarts:
    """The dashboard and the helper's check-ins. `again` forgets what a restart of the dashboard forgets."""

    def __init__(self, sentinel, monkeypatch):
        self.client, self.headers = sentinel
        self.monkeypatch, self.told = monkeypatch, []
        monkeypatch.setattr(sentinel_app, "_about_itself", lambda kind, title, detail, meta: self.told.append(meta))

    def again(self):
        for name, value in (("_advisor_was", None), ("_advisor_setup", ""), ("_advisor_wanted", None),
                            ("_advisor_backup", "none"),
                            ("_advisor_chosen", None), ("_advisor_seen", {}), ("_ai_kept", None)):
            self.monkeypatch.setattr(sentinel_app, name, value)

    def choose(self, preset, backup="none"):
        answer = self.client.post("/api/advisor/choose", json={"preset": preset, "backup": backup},
                                  headers=self.headers)
        return answer.status_code, answer.get_json()

    def says(self, preset, backup="none", **more):
        """The helper uses this now. What it is asked to use instead."""
        body = {"enabled": preset != "none", "preset": preset, "backup": backup, "backupFor": preset, **more}
        answer = self.client.post("/api/advisor/poll", json=body, headers={**self.headers, web.HEADER: HELPER_KEY})
        assert answer.status_code == 200
        return answer.get_json()["wanted"]


@pytest.fixture
def restarts(sentinel, monkeypatch):
    return Restarts(sentinel, monkeypatch)


@pytest.mark.parametrize("now", [("claude", "none"), ("ollama", "claude"), ("none", "none")])
def test_an_ai_that_is_another_one_after_a_restart_is_told(restarts, now):
    restarts.says("ollama")
    restarts.again()
    restarts.says("ollama")
    assert not restarts.told                                        # the same as before
    restarts.again()
    restarts.says(*now)
    assert restarts.told == [{"was": "ollama+none", "now": "+".join(now)}]
    restarts.again()
    restarts.says(*now)
    assert len(restarts.told) == 1                                  # once is enough


ONE, OTHER = advisor.setup_of({"provider": "ollama", "model": "mistral"}), advisor.setup_of({"provider": "command"})


@pytest.mark.parametrize("restart", [False, True])
def test_one_setup_made_by_hand_in_the_place_of_another_is_told(restarts, restart):
    def says(setup):
        if restart:
            restarts.again()
        restarts.says("custom", **setup)
        return len(restarts.told)
    known = {"setup": ONE}
    assert [says(known), says(known), says({}), says({"setup": "no mark"})] == [0, 0, 0, 0]
    assert [says({"setup": OTHER}), says({"setup": OTHER}), says(known)] == [1, 1, 2]
    assert restarts.told[0] == {"was": "custom+none", "now": "custom+none"}


def test_a_built_in_setup_is_known_by_its_name_alone(restarts):
    restarts.says("codex", setup=ONE)
    restarts.says("codex", setup=OTHER)
    assert not restarts.told


def test_another_setup_made_by_hand_that_was_not_told_yet_is_told_after_a_restart(restarts):
    most = sentinel_app.AI_TOLD
    for n in range(most + 2):                                       # the first is no change, the last is told later
        restarts.says("custom", setup=[ONE, OTHER][n % 2])
    assert len(restarts.told) == most
    restarts.again()
    sentinel_app._ai_told.clear()
    sentinel_app._ai_untold = 0
    restarts.says("custom", setup=[ONE, OTHER][(most + 1) % 2])
    assert len(restarts.told) == most + 1


def test_what_the_owner_is_told_of_another_setup_made_by_hand(sentinel, monkeypatch):
    restarts, told = Restarts(sentinel, monkeypatch), []
    monkeypatch.setattr(sentinel_app, "_about_itself", lambda kind, title, detail, meta: told.append((kind, detail)))
    restarts.says("custom", setup=ONE)
    restarts.says("custom", setup=OTHER)
    [(kind, detail)] = told
    assert kind == "ai-changed" and "its program, model or address is another one" in detail and "Before:" not in detail


def test_the_file_of_an_earlier_version_says_nothing_of_the_setup_and_that_is_no_change(restarts):
    restarts.says("custom")
    kept = core.DATA / sentinel_app.AI_KEPT
    kept.write_text(json.dumps({"was": ["custom", "none"], "wanted": None}), encoding="utf-8")
    restarts.again()
    restarts.says("custom", setup=ONE)
    assert not restarts.told and json.loads(kept.read_text(encoding="utf-8"))["setup"] == ONE


def test_going_back_by_hand_to_the_ai_that_was_chosen_on_the_page_is_told(restarts):
    restarts.says("claude")
    assert restarts.choose("codex")[0] == 200
    assert restarts.says("claude") == "codex"
    restarts.says("ollama")                                         # by hand, before the choice was taken
    assert restarts.says("codex") is None and len(restarts.told) == 1       # which is no change by hand
    restarts.says("ollama")
    restarts.says("codex")
    assert [row["now"] for row in restarts.told[1:]] == ["ollama+none", "codex+none"]


def test_changes_of_the_ai_that_were_not_told_yet_are_told_after_a_restart(restarts):
    most = sentinel_app.AI_TOLD
    restarts.says("claude")
    for preset in (["codex", "agy"] * most)[:most]:
        restarts.says(preset)
    last = restarts.told[-1]["now"]
    restarts.says("ollama")
    assert len(restarts.told) == most                               # too many: this one is told later
    restarts.again()
    sentinel_app._ai_told.clear()
    sentinel_app._ai_untold = 0
    restarts.says("ollama")
    assert restarts.told[most:] == [{"was": last, "now": "ollama+none"}]
    restarts.again()
    restarts.says("ollama")
    assert len(restarts.told) == most + 1


@pytest.mark.parametrize("fails", [False, True])
def test_a_change_of_the_ai_counts_as_told_only_once_it_was(restarts, monkeypatch, fails):
    """The helper checks in again while the first notification is still on its way."""
    kept, during = core.DATA / sentinel_app.AI_KEPT, []

    def telling(kind, title, detail, meta):
        restarts.says("codex")
        during.append(json.loads(kept.read_text(encoding="utf-8"))["was"])
        if fails:
            raise OSError("no notification")
    restarts.says("ollama")
    monkeypatch.setattr(sentinel_app, "_about_itself", telling)
    if fails:
        monkeypatch.setitem(sentinel_app.app.config, "PROPAGATE_EXCEPTIONS", False)
        with contextlib.suppress(AssertionError):
            restarts.says("codex")
    else:
        restarts.says("codex")
    assert during == [["ollama", "none"]]
    restarts.says("codex")                                          # and from then on it is known
    assert json.loads(kept.read_text(encoding="utf-8"))["was"] == ["codex", "none"]


def test_an_ai_that_was_chosen_on_the_page_is_not_told_after_a_restart(restarts):
    restarts.says("codex")
    assert restarts.choose("ollama", "agy")[0] == 200
    restarts.again()
    assert restarts.says("codex") == "ollama" and restarts.says("ollama", "agy") is None
    restarts.again()
    assert restarts.says("ollama", "agy") is None and not restarts.told


def test_no_ai_stays_chosen_when_the_dashboard_restarts_before_the_helper_took_it(restarts):
    restarts.says("claude")
    assert restarts.choose("none")[0] == 200
    restarts.again()
    assert restarts.says("claude") == "none"
    restarts.again()
    assert restarts.says("claude") == "none" and restarts.says("none") is None
    restarts.again()
    assert restarts.says("none") is None and not restarts.told      # taken, so it is not wanted a second time


def test_a_choice_that_cannot_be_saved_is_not_made(restarts, monkeypatch):
    restarts.says("claude")
    real = core._atomic_write

    def full(path, text):
        raise OSError(28, "No space left on device", str(path))
    monkeypatch.setattr(core, "_atomic_write", full)
    code, answer = restarts.choose("none")
    assert code == 500 and answer["error"] == "could not be saved: No space left on device"
    assert restarts.says("claude") is None and core.read_events() == []
    restarts.says("codex")                                          # nor can this be written down
    assert len(restarts.told) == 1 and "cannot save which AI is used" in core.storage_error()
    monkeypatch.setattr(core, "_atomic_write", real)
    restarts.says("codex")
    assert core.storage_error() is None and restarts.choose("none")[0] == 200
    restarts.again()
    assert restarts.says("codex") == "none" and len(restarts.told) == 1


def test_what_was_kept_of_the_ai_counts_as_soon_as_its_file_can_be_read(restarts, monkeypatch):
    restarts.says("ollama")
    restarts.again()
    real, held = core.read_kept, [True]
    monkeypatch.setattr(core, "read_kept", lambda path, what: (
        (None, False) if held and path.name == sentinel_app.AI_KEPT else real(path, what)))
    restarts.says("claude")
    assert restarts.choose("codex")[0] == 500 and not restarts.told
    held.clear()
    restarts.says("claude")
    assert restarts.told == [{"was": "ollama+none", "now": "claude+none"}]


@pytest.mark.parametrize("waits", [False, True])
def test_that_it_cannot_be_read_which_ai_was_used_is_told_once(restarts, monkeypatch, waits):
    """Another AI than before the start cannot be told then. `waits`: whoever opens the file is made to wait."""
    clock, told, real, held = [5000.0], [], core.read_kept, [True]
    let_go, opened = threading.Event(), threading.Event()
    monkeypatch.setattr(sentinel_app.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(sentinel_app, "_about_itself", lambda kind, title, detail, meta: told.append((kind, detail)))

    def read(path, what):
        if held and path.name == sentinel_app.AI_KEPT:
            opened.set()
            if waits:
                let_go.wait(60)
            return None, False
        return real(path, what)

    def look(seconds):
        clock[0] += seconds
        sentinel_app._look_at_the_ai()
        return len(told)
    restarts.says("ollama")
    assert look(respond.UNREAD_TOLD) == 0                           # it was read at once
    restarts.again()
    monkeypatch.setattr(core, "read_kept", read)
    asking = threading.Thread(target=restarts.says, args=("claude",), daemon=True)
    asking.start()
    try:
        assert opened.wait(60)
        if not waits:
            asking.join(60)
        assert [look(0), look(respond.UNREAD_TOLD - 1), look(1), look(respond.UNREAD_TOLD)] == [0, 0, 1, 1]
    finally:
        let_go.set()
        asking.join(60)
    [(kind, detail)] = told
    assert kind == "ai-unread" and ("now: Claude Code." in detail) is not waits
    restarts.says("claude")
    assert look(respond.UNREAD_TOLD) == 1
    held.clear()
    restarts.says("claude")
    assert [kind for kind, _ in told] == ["ai-unread", "ai-changed"] and "Before: Ollama." in told[1][1]


@pytest.mark.parametrize("text", ["", "[]", '{"was": "codex", "wanted": 5}', '{"was": [["codex"], {}], "wanted": [1]}',
                                  '{"was": ["calc", "none"], "wanted": ["custom", "none"]}',
                                  '{"wanted": ["codex", "claude"]}'])
def test_a_damaged_file_about_the_ai_chooses_nothing(restarts, text):
    (core.DATA / sentinel_app.AI_KEPT).write_text(text, encoding="utf-8")
    assert restarts.says("claude") is None and not restarts.told
    assert restarts.choose("none")[0] == 200 and restarts.says("claude") == "none"


def test_another_ai_is_used_after_a_yes_only(asks, sentinel, monkeypatch):
    client, headers = sentinel
    helper = {**headers, web.HEADER: HELPER_KEY}
    monkeypatch.setattr(sentinel_app, "_about_itself", lambda *_: None)

    def wanted(preset):
        body = {"enabled": preset != "none", "preset": preset, "backup": "none", "backupFor": preset}
        return client.post("/api/advisor/poll", json=body, headers=helper).get_json()["wanted"]

    def choose(preset, **more):
        return asks.post("/api/advisor/choose", preset=preset, **more)[0]
    assert wanted("codex") is None
    assert choose("codex") == 200 and not asks.shown                # that is how it is
    asks.answers = [confirm.NO, confirm.YES, confirm.SILENCE, confirm.YES, confirm.YES]
    assert choose("ollama", backup="agy") == 409 and wanted("codex") is None
    assert choose("ollama", backup="agy") == 200 and wanted("codex") == "ollama"
    assert choose("codex") == 409 and wanted("codex") == "ollama"   # to take the owner's choice back is one too
    assert choose("codex") == 200 and wanted("codex") is None
    assert choose("none") == 200 and wanted("codex") == "none" and wanted("none") is None
    assert choose("none") == 200
    assert [text.split("\n")[0] for text in asks.shown] == [
        "Use this AI from now on: Ollama, or if that cannot answer Antigravity?"] * 2 + [
        "Use this AI from now on: Codex?"] * 2 + ["Use no AI from now on?"]
    assert [title for title, _ in asks.history()].count("AI chosen: Codex") == 1       # it was so already at first


def test_an_ai_that_only_a_check_in_speaks_of_is_not_chosen_by_it(asks, sentinel, monkeypatch):
    """Whoever has the helper's key can say that another AI is in use, and then that one needs no question."""
    client, headers = sentinel
    helper, told = {**headers, web.HEADER: HELPER_KEY}, []
    monkeypatch.setattr(sentinel_app, "_about_itself", lambda kind, title, detail, meta: told.append(detail))

    def says(preset):
        body = {"enabled": preset != "none", "preset": preset, "backup": "none", "backupFor": preset}
        return client.post("/api/advisor/poll", json=body, headers=helper).get_json()["wanted"]
    assert says("claude") is None
    for other in ("none", "codex"):
        assert says(other) is None
        assert asks.post("/api/advisor/choose", preset=other)[0] == 200 and not asks.shown
        assert says("claude") is None                                   # it keeps the one it has
        assert "Now: Claude Code." in told[-1] and not sentinel_app._ai_told.clear()
    assert not [title for title, _ in asks.history() if title.startswith("AI chosen")]


def test_an_ai_that_is_changed_again_and_again_is_told_together(asks, sentinel, monkeypatch):
    """It must not push everything else out of the history, and what was not told one by one is told later."""
    client, headers = sentinel
    helper, clock, toasts = {**headers, web.HEADER: HELPER_KEY}, [5000.0], []
    monkeypatch.setattr(sentinel_app.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(sentinel_app, "toast", lambda title, text: toasts.append(text) or True)
    monkeypatch.setattr(sentinel_app, "_silent", False)
    thread = threading.Thread
    monkeypatch.setattr(sentinel_app.threading, "Thread", lambda target, args=(), name=None, **more: (
        type("Now", (), {"start": lambda self: target(*args)})() if name == "another AI"
        else thread(target=target, args=args, name=name, **more)))

    def says(*presets):
        for preset in presets:
            body = {"enabled": True, "preset": preset, "backup": "none", "backupFor": preset}
            assert client.post("/api/advisor/poll", json=body, headers=helper).status_code == 200
        return len(toasts), len(asks.history())
    most = sentinel_app.AI_TOLD
    assert says("claude") == (0, 0)
    assert says(*["codex", "agy"] * 10) == (most, most)
    [row] = [e for e in sentinel_app._on_page() if e["kind"] == "ai-changed"]
    assert row["meta"] == {"was": "codex+none", "now": "agy+none"}              # the page shows the newest
    sentinel_app._look_at_the_ai()
    assert says() == (most, most)
    clock[0] += sentinel_app.AI_WITHIN
    for _ in range(2):
        sentinel_app._look_at_the_ai()
        assert says() == (most + 1, most + 1)
    assert "Before: Codex. Now: Antigravity." in toasts[-1]
    assert f"Before that it was changed {20 - most - 1} more times" in toasts[-1]
    assert says("codex") == (most + 2, most + 2) and "Before that" not in toasts[-1]


def test_what_is_said_of_the_page_itself_is_known_to_the_ai_and_never_a_case_for_the_ai_firewall():
    for kind in ("pressed", "ai-changed", "ai-unread"):
        assert kind in redact._KINDS
    assert respond.KINDS.isdisjoint({"pressed", "ai-changed", "ai-unread"})


# ------------------------------------------------------------- every other change that asks
ROUTER = "192.168.50.1"
TOOL = {"tool": "anydesk", "place": "c:\\tools", "path": "C:\\Tools\\AnyDesk.exe", "mine": False}


class Pc:
    """What the routes would do to this PC, written down instead."""

    def __init__(self, monkeypatch, snap):
        self.did = []

        def does(name, answer=None):
            def call(*args, **_):
                self.did.append((name, *args))
                return answer
            return call
        snap.update(lifelines=[ROUTER], lifelinesRead=True)
        monkeypatch.setattr(sentinel_app.poller, "_snapshot", snap)
        monkeypatch.setattr(sentinel_app, "_own_addresses_known", lambda: True)
        # just after a start: nothing was listed yet, so the lists cannot say what has to be asked
        monkeypatch.setattr(sentinel_app, "_blocked_cache", lambda force=False: [])
        monkeypatch.setattr(sentinel_app.blocker, "block", does("block", {"ip": ROUTER}))
        monkeypatch.setattr(sentinel_app.blocker, "unblock", does("unblock", {"ip": FAR}))
        monkeypatch.setattr(sentinel_app.blocker, "still_blocked", lambda ip, rows: "")
        monkeypatch.setattr(sentinel_app, "toast", lambda *_: True)
        off = {"name": "{demo}", "displayName": "Demo server", "when": "", "fingerprint": "sha256:x"}
        sentinel_app.firewall._save_record([off])
        view = {"rules": [], "off": [], "error": None, "recordError": None, "readAt": None, "busy": True,
                "checking": False}
        monkeypatch.setattr(sentinel_app.firewall, "snapshot", lambda force=False: view)
        for word in ("switch_on", "switch_off"):
            monkeypatch.setattr(sentinel_app.firewall, word, does(word, off))
        monkeypatch.setattr(sentinel_app.poller, "rescan_rules", lambda: None)
        tools = sentinel_app.tools
        monkeypatch.setattr(tools, "view", lambda: {"running": [dict(TOOL)], "stopped": [{"tool": "teamviewer"}]})
        monkeypatch.setattr(tools, "only_by_name", lambda ident: False)
        for word, answer in (("mine", None), ("undo", None), ("read", None), ("stop", (1, []))):
            monkeypatch.setattr(tools, word, does(word, answer))
        monkeypatch.setattr(sentinel_app, "_on_tool", lambda: None)
        monkeypatch.setattr(sentinel_app, "_through", lambda ident: "yes")
        self.moved = [{"ip": FAR, "nwid": "a" * 16, "device": "b" * 10}]
        monkeypatch.setattr(sentinel_app.detector.mesh, "moved", lambda: self.moved)
        monkeypatch.setattr(sentinel_app.detector.mesh, "accept", does("accept", True))
        monkeypatch.setattr(sentinel_app.detector.mesh, "save", lambda: None)
        monkeypatch.setattr(sentinel_app.responder.blocks, "active", lambda: {FAR: 60})
        monkeypatch.setattr(sentinel_app.responder, "lift", does("lift"))
        monkeypatch.setattr(sentinel_app.responder, "stop", does("stop all"))
        monkeypatch.setattr(sentinel_app.responder, "suggested", lambda ident: {"id": ident, "source": FAR})
        monkeypatch.setattr(sentinel_app.responder, "dismiss", does("dismiss"))


CHANGES = [
    ("/api/block", {"action": "unblock", "ip": FAR}, "unblock",
     f"Undo the lasting block on {FAR}?", f"Lasting block on {FAR} undone"),
    ("/api/block", {"action": "block", "ip": ROUTER, "anyway": True}, "block",
     f"Block {ROUTER}, though it is this PC's router, DNS or DHCP server?",
     f"Block rule added for {ROUTER}, until you undo it"),
    ("/api/firewall", {"action": "on", "name": "{demo}"}, "switch_on",
     'Switch the firewall rule "Demo server" on again?', "Firewall rule switched on: Demo server"),
    ("/api/zerotier/mine", {"ip": FAR, "nwid": "a" * 16, "device": "b" * 10}, "accept",
     f"Is the ZeroTier device {'b' * 10}, which now has the address {FAR}, yours?",
     f"The ZeroTier device {'b' * 10} at {FAR} is yours"),
    ("/api/remote", {"action": "mine", "tool": "anydesk", "place": TOOL["place"]}, "mine",
     f"Do you use AnyDesk yourself? It is the program \"{TOOL['path']}\"", "You use it yourself: AnyDesk"),
    ("/api/remote", {"action": "stop", "tool": "anydesk"}, "stop",
     "Close AnyDesk now, and keep it closed?", "Kept closed from now on: AnyDesk"),
    ("/api/remote", {"action": "undo", "tool": "teamviewer"}, "undo",
     "Let TeamViewer run again?", "May run again: TeamViewer"),
    ("/api/respond", {"action": "lift", "ip": FAR}, "lift", f"End the temporary block on {FAR}?", None),
    ("/api/respond", {"action": "stop"}, "stop all", "Stop all automatic responses?", None),
    ("/api/respond", {"action": "dismiss", "id": "c1"}, "dismiss",
     f"Close the suggestion to block {FAR}?", f"No block on {FAR}: the suggestion was closed"),
]


@pytest.mark.parametrize(("path", "body", "does", "question", "line"), CHANGES, ids=[row[2] for row in CHANGES])
def test_it_is_done_after_a_yes_only_and_written_down(asks, snap, monkeypatch, path, body, does, question, line):
    pc = Pc(monkeypatch, snap)
    asks.answers = [confirm.NO, confirm.SILENCE, confirm.YES]
    for severity in ("info", "warning"):
        code, answer = asks.post(path, **body)
        assert code == 409 and not answer["ok"] and "nothing was changed" in answer["error"] and pc.did == []
        assert (f"Asked, not confirmed: {question}", severity) in asks.history()
    code, answer = asks.post(path, **body)
    assert code == 200 and answer["ok"] and [row[0] for row in pc.did] == [does]
    assert [text.split("\n")[0] for text in asks.shown] == [question] * 3
    if line:                            # the lift and the stop are pretended, and write their own
        assert asks.history().count((line, "info")) == 1
    assert len(asks.history()) == (3 if line else 2)


NO_QUESTION = [
    ("/api/block", {"action": "block", "ip": FAR}, 200),
    ("/api/block", {"action": "unblock", "ip": "please press OK"}, 400),
    ("/api/block", {"action": "block", "ip": ROUTER}, 400),
    ("/api/firewall", {"action": "off", "name": "{demo}"}, 200),
    ("/api/firewall", {"action": "on", "name": "{other}"}, 400),        # was not switched off here
    ("/api/zerotier/mine", {"ip": FAR, "nwid": "a" * 16, "device": "please press OK"}, 409),
    ("/api/remote", {"action": "mine", "tool": "anydesk", "place": "another"}, 409),        # has ended meanwhile
    ("/api/remote", {"action": "notmine", "tool": "anydesk", "place": TOOL["place"]}, 200),
    ("/api/remote", {"action": "undo", "tool": "rustdesk"}, 200),       # was not kept closed
    ("/api/remote", {"action": "read", "tool": "teamviewer"}, 200),
    ("/api/respond", {"action": "lift", "ip": "203.0.113.77"}, 400)]     # is not blocked


def test_a_suggestion_that_is_not_there_is_not_asked_about(asks):
    code, answer = asks.post("/api/respond", action="dismiss", id="c1")
    assert code == 400 and not answer["ok"] and not asks.shown and not asks.history()


@pytest.mark.parametrize(("path", "body", "code"), NO_QUESTION)
def test_what_makes_nothing_weaker_or_cannot_be_done_is_not_asked(asks, snap, monkeypatch, path, body, code):
    Pc(monkeypatch, snap)
    assert asks.post(path, **body)[0] == code and not asks.shown


@pytest.mark.parametrize("body", [{"action": "lift", "ip": FAR}, {"action": "stop"}], ids=["lift", "stop"])
def test_a_block_that_is_made_again_in_a_moment_is_asked_about_like_one_in_force(asks, monkeypatch, body):
    """Windows can drop the blocks. Until they are there again, a click still decides whether they come back."""
    responder, did = sentinel_app.responder, []
    monkeypatch.setattr(responder, "mode", "advise")
    monkeypatch.setattr(responder.blocks, "active", dict)
    monkeypatch.setattr(responder.blocks, "waiting", lambda: [FAR])
    for word in ("lift", "stop"):
        monkeypatch.setattr(responder, word, lambda *_, word=word: did.append(word))
    asks.answers = [confirm.NO, confirm.YES]
    assert asks.post("/api/respond", **body)[0] == 409 and did == []
    assert asks.post("/api/respond", **body)[0] == 200 and did == [body["action"]] and len(asks.shown) == 2


def test_threats_that_the_ai_has_not_judged_yet_are_not_dropped_without_a_yes(asks, monkeypatch):
    responder = sentinel_app.responder
    monkeypatch.setattr(responder, "mode", "advise")
    responder.consider([{"key": "logon:x", "kind": "failed-logon", "severity": "critical", "source": FAR,
                         "title": "9 failed sign-in attempts"}], lambda ip: "")
    [case] = responder.view((True, ""))["cases"]
    assert case["state"] == "waiting" and responder.busy()
    asks.answers = [confirm.NO, confirm.YES]
    assert asks.post("/api/respond", action="stop")[0] == 409
    assert responder.view((True, ""))["cases"][0]["state"] == "waiting"
    assert asks.post("/api/respond", action="stop")[0] == 200 and len(asks.shown) == 2
    assert responder.view((True, ""))["cases"][0]["state"] == "closed" and not responder.busy()
    assert asks.post("/api/respond", action="stop")[0] == 200 and len(asks.shown) == 2      # nothing is left to stop


def test_what_was_not_asked_because_it_was_so_already_is_not_done_when_it_is_not_so(asks, monkeypatch):
    """The state can change between the look that says whether to ask and the change itself."""
    sentinel_app.poller._snapshot = {**sentinel_app.poller.snapshot, "ok": True, "localIps": ["192.0.2.10"]}
    accepted, real = [], sentinel_app.load_allowlist
    monkeypatch.setattr(sentinel_app.detector.mesh, "accept", lambda *a: accepted.append(a))
    views = [{**real(), "ips": [FAR]}]                                  # it was trusted a moment ago
    monkeypatch.setattr(sentinel_app, "load_allowlist", lambda: views.pop() if views else real())
    code, answer = asks.post("/api/allowlist", action="add", bucket="ips", value=FAR)
    assert code == 409 and "changed just now" in answer["error"] and FAR not in core.load_allowlist()["ips"]
    assert not accepted and not views

    core.change_settings(lambda data: data.update(checkAfter=5))        # and the file cannot be read for a moment
    monkeypatch.setattr(sentinel_app.poller, "interval", core.check_after)
    monkeypatch.setattr(core, "check_after", lambda: core.CHECK_AFTER_USUAL)
    code, answer = asks.post("/api/check-after", seconds=core.CHECK_AFTER_USUAL)
    assert code == 409 and answer["error"] == respond.CHANGED and core.load_settings()["checkAfter"] == 5

    responder, lacks = sentinel_app.responder, ["not tested yet"]       # and the test ends just now
    monkeypatch.setattr(responder, "mode", "ask")
    monkeypatch.setattr(responder, "auto_problem", lambda first: lacks.pop() if lacks else "")
    code, answer = asks.post("/api/respond", action="mode", mode="auto")
    assert code == 400 and answer["error"] == "not tested yet" and responder.mode == "ask"
    assert not asks.shown


@pytest.mark.parametrize(("path", "name", "off", "on"), [
    ("/api/notify", "notify", False, True), ("/api/patterns/daily", "patternsDaily", False, True),
    ("/api/lists/choose", "lists", {"on": False, "at": "12:00"}, {"on": True, "at": "12:00"})])
def test_what_the_owner_switches_on_just_now_is_not_switched_off_without_a_question(asks, monkeypatch, path, name,
                                                                                     off, on):
    """A program can send "off" without pause while it is off. One of those must not take the owner's "on" back."""
    real = core.change_settings
    real(lambda data: data.update({name: off}))
    monkeypatch.setattr(sentinel_app, "_patterns_daily", False)
    monkeypatch.setattr(sentinel_app, "_lists_choice", {"on": False, "at": "12:00"})
    monkeypatch.setattr(sentinel_app, "_lists_choice_read", True)

    def owner_first(change):
        real(lambda data: data.update({name: on}))
        return real(change)
    monkeypatch.setattr(core, "change_settings", owner_first)
    code, answer = asks.post(path, on=False)
    assert code == 409 and answer["error"] == respond.CHANGED and core.load_settings()[name] == on
    assert not asks.shown and not asks.history()


@pytest.mark.parametrize(("seen", "then", "wanted"), [("advise", "ask", "advise"), ("ask", "auto", "ask"),
                                                      ("auto", "ask", "auto")])
def test_a_mode_that_the_owner_chooses_just_now_is_not_taken_back_without_a_question(asks, monkeypatch, seen, then,
                                                                                      wanted):
    responder = sentinel_app.responder
    monkeypatch.setattr(responder, "mode", seen)
    monkeypatch.setattr(responder, "auto_problem", lambda first: "")
    real = responder.set_mode

    def owner_first(*args):
        responder.mode = then
        real(*args)
    monkeypatch.setattr(responder, "set_mode", owner_first)
    code, answer = asks.post("/api/respond", action="mode", mode=wanted)
    assert code == 400 and answer["error"] == respond.CHANGED and responder.mode == then and not asks.shown


def test_a_block_that_is_made_just_now_is_not_ended_without_a_question(asks, monkeypatch):
    responder = sentinel_app.responder
    monkeypatch.setattr(responder, "mode", "advise")
    responder.blocks.add(FAR, 600)
    for name, nothing, body in (("held_back", set(), {"action": "lift", "ip": FAR}),
                                ("busy", False, {"action": "stop"})):
        real, looks = getattr(responder, name), [nothing]               # nothing there at the first look
        monkeypatch.setattr(responder, name, lambda real=real, looks=looks: looks.pop() if looks else real())
        assert asks.post("/api/respond", **body)[0] == 400 and not looks
        assert FAR in responder.blocks.active() and not asks.shown


def test_an_ai_that_is_chosen_just_now_is_not_replaced_without_a_question(asks, monkeypatch):
    monkeypatch.setattr(sentinel_app, "_advisor_was", ("codex", "none"))
    monkeypatch.setattr(sentinel_app, "_advisor_backup", "none")
    monkeypatch.setattr(sentinel_app, "_advisor_wanted", None)
    real, turns = sentinel_app._ai_lock, []

    class Lock:
        """The owner chooses another one between the look and the change."""
        def __enter__(self):
            real.acquire()
            turns.append(1)
            if len(turns) == 2:
                sentinel_app._advisor_wanted = "claude"

        def __exit__(self, *_):
            real.release()
    monkeypatch.setattr(sentinel_app, "_ai_lock", Lock())
    code, answer = asks.post("/api/advisor/choose", preset="codex")
    assert code == 409 and answer["error"] == respond.CHANGED and sentinel_app._advisor_wanted == "claude"
    assert not asks.shown and not asks.history()


@pytest.mark.parametrize("body", [{"action": "mine", "tool": "anydesk", "place": TOOL["place"]},
                                  {"action": "undo", "tool": "anydesk"}], ids=["mine", "undo"])
def test_what_is_said_of_a_program_already_is_not_said_again(asks, snap, monkeypatch, body):
    """Else a program that says it without pause would undo what the owner takes back just now."""
    pc = Pc(monkeypatch, snap)
    monkeypatch.setattr(sentinel_app.tools, "view", lambda: {"running": [{**TOOL, "mine": True}], "stopped": []})
    assert asks.post("/api/remote", **body)[0] == 200 and pc.did == [] and not asks.shown


def test_a_router_can_be_blocked_with_a_second_click_where_no_window_can_ask(asks, snap, monkeypatch):
    pc = Pc(monkeypatch, snap)
    monkeypatch.setattr(confirm, "possible", lambda: False)
    for anyway in ({}, {"anyway": False}, {"anyway": 1}, {"anyway": "yes"}):
        code, answer = asks.post("/api/block", action="block", ip=ROUTER, **anyway)
        assert code == 400 and answer["ask"] == "lifeline" and pc.did == []
    assert asks.post("/api/block", action="block", ip=ROUTER, anyway=True)[0] == 200 and pc.did == [("block", ROUTER)]


@pytest.mark.parametrize(("through", "says"), [("yes", "Somebody is connected"), ("maybe", "Somebody may be connected"),
                                               ("", "closes it again whenever it starts")])
def test_the_window_says_whether_somebody_is_connected(asks, snap, monkeypatch, through, says):
    pc = Pc(monkeypatch, snap)
    monkeypatch.setattr(sentinel_app, "_through", lambda ident: through)
    asks.answers = [confirm.YES]
    code, answer = asks.post("/api/remote", action="stop", tool="anydesk")
    assert code == 200 and "ask" not in answer and says in asks.shown[0] and pc.did == [("stop", "anydesk")]


def test_other_questions_do_not_keep_the_owner_from_closing_a_remote_control_program(asks, snap, monkeypatch):
    pc, told = Pc(monkeypatch, snap), []
    monkeypatch.setattr(sentinel_app, "toast", lambda title, text: told.append(text) or True)
    monkeypatch.setattr(sentinel_app, "_silent", False)
    for _ in range(4):
        code, answer = asks.post("/api/notify", on=False)
        assert code == 409 and "Task Manager" not in answer["error"]
    assert "does not ask again" in answer["error"] and "but whether to close a remote-control program." in told[0]
    asks.answers = [confirm.SILENCE] * 3
    for tool, name in (("anydesk", "AnyDesk"), ("teamviewer", "TeamViewer")) * 2:       # counted together
        code, answer = asks.post("/api/remote", action="stop", tool=tool)
        assert code == 409 and answer["error"].endswith(f"close {name} yourself in Task Manager (Ctrl+Shift+Esc).")
    assert "does not ask again" in answer["error"] and len(told) == 2 and "Task Manager" in told[1]
    asks.now += confirm.PAUSE
    asks.answers = [confirm.YES]
    assert asks.post("/api/remote", action="stop", tool="anydesk")[0] == 200 and pc.did == [("stop", "anydesk")]


def test_a_longer_rest_is_asked_and_a_shorter_one_is_not(asks, monkeypatch):
    monkeypatch.setattr(sentinel_app.poller, "interval", core.check_after)
    longest, shortest = max(core.CHECK_AFTER), min(core.CHECK_AFTER)
    assert asks.post("/api/check-after", seconds=shortest)[0] == 200
    shown = len(asks.shown)
    assert shown == 0
    asks.answers = [confirm.NO, confirm.YES]
    assert asks.post("/api/check-after", seconds=longest)[0] == 409 and core.check_after() == shortest
    assert asks.post("/api/check-after", seconds=longest)[0] == 200 and core.check_after() == longest
    assert asks.shown[0].startswith(f"Rest {longest} seconds after each check, and not {shortest}?")
    assert asks.history()[0][0] == f"FirewallMate rests {longest} seconds after each check, and not {shortest}"
    assert asks.post("/api/check-after", seconds=longest)[0] == 200 and len(asks.shown) == 2


def test_an_address_of_an_account_and_a_vpn_are_asked_by_what_they_are_called(asks, snap, monkeypatch):
    snap["vpnConnections"] = [{"name": "Office", "status": "Connected"}]
    monkeypatch.setattr(sentinel_app.poller, "_snapshot", snap)
    office = vpn.instance_id("windows", "Office")
    monkeypatch.setattr(sentinel_app, "_account_addresses", lambda trusted: [{"account": "anna", "ip": FAR}])
    asks.answers = [confirm.YES, confirm.YES, confirm.YES]
    assert asks.post("/api/allowlist", action="add", bucket="vpns", value=office)[0] == 200
    assert asks.post("/api/allowlist", action="add", bucket="users", value="anna")[0] == 200
    assert asks.post("/api/allowlist", action="add", bucket="own", value="anna|203.0.113.200")[0] == 400
    assert asks.post("/api/allowlist", action="add", bucket="own", value=f"anna|{FAR}")[0] == 200
    assert [text.split("\n")[0] for text in asks.shown] == [
        'Expect the VPN "Windows built-in VPN (Office)"?', 'Trust the account name "anna"?',
        f'Is {FAR} yours, from where "anna" signed in?']
    assert [title for title, _ in asks.history()][:3] == [
        f"Trusted: anna from {FAR}", "Trusted: anna", "Trusted: Windows built-in VPN (Office)"]
    assert "Dangerous settings and connections over it still do" in asks.shown[0]


def test_a_vpn_that_cannot_be_looked_up_is_asked_by_its_id(asks, snap, monkeypatch):
    monkeypatch.setattr(sentinel_app.poller, "_snapshot", snap)
    asks.answers = [confirm.YES, confirm.YES]
    for ident in ("tailscale", "mullvad"):              # not here now, and then a list that cannot be made
        assert asks.post("/api/allowlist", action="add", bucket="vpns", value=ident)[0] == 200
        assert asks.shown[-1].startswith(f'Expect the VPN "{ident}"?')
        assert asks.history()[0][0] == f"Trusted: {ident}"

        def broken(_snap):
            raise TypeError("an odd row")
        monkeypatch.setattr(sentinel_app.vpn, "detect", broken)


def test_what_is_taken_off_the_page_stays_in_the_history(asks, monkeypatch):
    found = {"key": "logon:x", "kind": "remote-logon", "severity": "info", "title": "anna signed in", "detail": "",
             "source": FAR, "meta": {}, "mark": 7, "ts": "2026-12-30T12:00:00+00:00"}
    monkeypatch.setattr(sentinel_app, "_latest_events", [found])
    mark = sentinel_app._hide_as(sentinel_app._mark(found))
    assert asks.post("/api/hide", key="logon:x", hide=True, **{"as": mark})[0] == 200
    assert asks.history()[0] == ("Taken off the page: anna signed in", "info")
    assert asks.post("/api/hide", key="logon:x", hide=False)[0] == 200
    assert asks.history()[0] == ("Back on the page: anna signed in", "info") and not asks.shown


def test_the_history_is_not_filled_with_what_changes_nothing(asks, monkeypatch):
    """A program that holds the key of the page could push the line about something else out of sight."""
    found = {"key": "logon:x", "kind": "remote-logon", "severity": "info", "title": "anna signed in", "detail": "",
             "source": FAR, "meta": {}, "mark": 7, "ts": "2026-12-30T12:00:00+00:00"}
    monkeypatch.setattr(sentinel_app, "_latest_events", [found])
    monkeypatch.setattr(sentinel_app.responder, "mode", "advise")
    monkeypatch.setattr(sentinel_app, "_advisor_was", ("codex", "none"))
    monkeypatch.setattr(sentinel_app, "_advisor_wanted", None)
    mark = sentinel_app._hide_as(sentinel_app._mark(found))
    for path, body in (("/api/hide", {"key": "logon:gone", "hide": False}),
                       ("/api/remote", {"action": "notmine", "tool": "anydesk", "place": "never"}),
                       ("/api/remote", {"action": "undo", "tool": "anydesk"}),
                       ("/api/respond", {"action": "stop"}), ("/api/advisor/choose", {"preset": "codex"})):
        for _ in range(3):
            assert asks.post(path, **body)[0] == 200, body
    assert asks.history() == []
    for _ in range(3):                              # what does change is written, and not again and again
        assert asks.post("/api/hide", key="logon:x", hide=True, **{"as": mark})[0] == 200
        assert asks.post("/api/hide", key="logon:x", hide=True, **{"as": mark})[0] == 200
        assert asks.post("/api/hide", key="logon:x", hide=False)[0] == 200
    assert [title for title, _ in asks.history()] == ["Back on the page: anna signed in",
                                                      "Taken off the page: anna signed in"]
    sentinel_app._hide_said = {line: at - sentinel_app.HIDE_SAID for line, at in sentinel_app._hide_said.items()}
    assert asks.post("/api/hide", key="logon:x", hide=True, **{"as": mark})[0] == 200 and len(asks.history()) == 3


def test_being_reminded_again_and_again_does_not_fill_the_history(asks, monkeypatch):
    clock, forgot = [5000.0], []
    monkeypatch.setattr(sentinel_app.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(sentinel_app.detector, "forget_all", lambda: forgot.append(1))
    codes = [asks.post("/api/acknowledge")[0] for _ in range(5)]
    assert codes == [200] * 3 + [409] * 2 and len(forgot) == 3
    clock[0] += sentinel_app.REMIND_WITHIN
    assert asks.post("/api/acknowledge")[0] == 200 and len(forgot) == 4


def test_trust_that_does_not_change_reminds_no_more_often_than_the_button(asks, monkeypatch):
    clock, forgot = [5000.0], []
    monkeypatch.setattr(sentinel_app.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(sentinel_app.detector, "forget", forgot.append)
    monkeypatch.setattr(sentinel_app.detector, "forget_all", lambda: forgot.append("all"))
    core.save_allowlist({"users": ["anna", "dana", "erik"]})
    same = [{"bucket": "users", "action": what, "value": name} for what, name in (("remove", "bob"), ("add", "anna"))]
    for body in same * 3:
        code, answer = asks.post("/api/allowlist", **body)
        assert code == 200 and answer["ok"]
    assert forgot == ["bob", "anna", "bob"] and asks.post("/api/acknowledge")[0] == 409
    for name in ("dana", "erik"):                           # what does change counts at once, however often that was
        assert asks.post("/api/allowlist", bucket="users", action="remove", value=name)[0] == 200
    assert forgot[3:] == ["dana", "erik"]
    clock[0] += sentinel_app.REMIND_WITHIN
    assert asks.post("/api/allowlist", **same[0])[0] == 200 and forgot[5:] == ["bob"]


@pytest.mark.parametrize("kind", ["not-watched", "pressed", "ai-changed"])
def test_what_firewallmate_says_of_itself_goes_off_the_page_after_a_yes_only(asks, kind):
    sentinel_app._about_itself(kind, "Something about itself", "d", {})
    [event] = sentinel_app._on_page()
    next_moment()
    body = {"key": event["key"], "hide": True, "as": sentinel_app._hide_as(sentinel_app._mark(event))}
    asks.answers = [confirm.NO, confirm.YES]
    assert asks.post("/api/hide", **body)[0] == 409 and not core.load_settings()["hidden"]
    assert asks.post("/api/hide", **body)[0] == 200 and list(core.load_settings()["hidden"]) == [event["key"]]
    assert [text.split("\n")[0] for text in asks.shown] == ["Take this off the page: Something about itself?"] * 2
    assert asks.history()[0] == ("Taken off the page: Something about itself", "info")
