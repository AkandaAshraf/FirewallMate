"""tools/owner_window.py: the windows in which the person at the PC sees a secret or says yes. Real windows,
made off the screen; the test does what a hand would do."""
import re
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from pretend_patterns import tool

window = tool.owner_window
pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="the owner signs on Windows")
LINES = [f"line {n}" for n in range(400)]


def spin(w, seconds=0.15):
    """Let the window live for a moment."""
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        w.root.update()
        time.sleep(0.005)


def can(widget) -> bool:
    return not widget.instate(["disabled"])


def test_yes_is_only_there_after_the_end_was_in_view_and_a_moment_has_passed():
    seen = []

    def person(w):
        sign, text = w.parts["sign"], w.parts["text"]
        spin(w, 0.3)
        seen.append(can(sign))                          # the time has passed, the end was not in view
        sign.invoke()
        text.yview_moveto(0.5)
        spin(w)
        seen.append(can(sign))
        text.yview_moveto(1.0)
        spin(w)
        seen.append(can(sign))
        sign.invoke()
    assert window.approve("t", "w", LINES, person, look_first=100) is True and seen == [False, False, True]


def test_a_click_meant_for_another_window_signs_nothing():
    seen = []

    def person(w):
        spin(w)
        seen.append((w.parts["text"].yview()[1], can(w.parts["sign"])))
        w.parts["sign"].invoke()
        spin(w)
        w.close()
    assert window.approve("t", "w", ["one line"], person, look_first=60_000) is False and seen == [(1.0, False)]


@pytest.mark.parametrize("how", ["button", "cross", "escape"])
def test_every_other_way_out_is_a_no(how):
    def person(w):
        spin(w)
        assert can(w.parts["sign"])
        if how == "button":
            next(b for b in w.buttons.winfo_children() if b.cget("text") == "Do not sign").invoke()
        elif how == "cross":
            w.root.tk.call(*w.root.tk.splitlist(w.root.protocol("WM_DELETE_WINDOW")))
        else:                                           # what is bound to the key: a real one needs the focus
            w.root.tk.call(re.search(r"\[(\S+) ", w.root.bind("<Escape>"))[1], "an event")
    assert window.approve("t", "w", ["one line"], person, look_first=0) is False


def test_a_key_pressed_a_moment_too_late_decides_nothing():
    """Neither by a binding of the window nor by a button that has the focus."""
    def person(w):
        spin(w)
        assert w.root.bind() == ("<Key-Escape>",)
        buttons = w.buttons.winfo_children()
        assert [str(b.cget("takefocus")) for b in buttons] == ["0", "0"] and w.root.focus_lastfor() not in buttons
        w.close()
    window.approve("t", "w", ["one line"], person, look_first=0)


def test_what_is_shown_cannot_be_typed_into():
    def person(w):
        spin(w)
        w.parts["text"].insert("1.0", "other words")
        assert w.parts["text"].get("1.0", "end").strip() == "one line"
        w.close()
    window.approve("t", "w", ["one line"], person, look_first=0)


def test_a_secret_is_taken_away_and_asked_for_again():
    def person(w):
        p = w.parts
        spin(w)
        assert p["shown"].get() == "the secret" and p["shown"].winfo_ismapped() and not p["typed"].winfo_ismapped()
        p["kept"].invoke()
        spin(w)
        assert not p["shown"].winfo_ismapped() and p["typed"].winfo_ismapped() and not p["kept"].winfo_ismapped()
        p["typed"].insert(0, "something else")
        p["check"].invoke()
        spin(w)
        assert "not it" in p["said"].cget("text")
        p["back"].invoke()                              # shown again, and what was typed is gone
        spin(w)
        assert p["shown"].winfo_ismapped() and not p["typed"].get() and not p["said"].cget("text")
        p["kept"].invoke()
        spin(w)
        p["typed"].insert(0, "THE SECRET")
        p["check"].invoke()
    assert window.keep("t", "w", "the secret", lambda s: s.lower() == "the secret", person) is True


def test_a_secret_that_nobody_kept_is_a_no():
    def person(w):
        spin(w)
        w.parts["kept"].invoke()
        spin(w)
        w.parts["check"].invoke()                       # nothing typed
        spin(w)
        w.close()
    assert window.keep("t", "w", "the secret", lambda s: s == "the secret", person) is False


def test_asking_goes_on_until_it_is_right_or_was_stopped():
    def person(w):
        spin(w)
        w.parts["typed"].insert(0, "wrong")
        w.parts["check"].invoke()
        spin(w)
        assert "not it" in w.parts["said"].cget("text")
        w.parts["typed"].delete(0, "end")
        w.parts["typed"].insert(0, "right")
        w.parts["check"].invoke()
    assert window.ask("t", "w", lambda s: s == "right", person) == "right"
    assert window.ask("t", "w", lambda s: True, lambda w: w.close()) is None


def test_the_two_windows_of_the_sitting_hold_all_they_say():
    """The real words in the real windows: nothing is cut off, and no window is an empty hall."""
    seen = []

    def person(w):
        def whole():
            spin(w)
            high, wide = w.root.winfo_height(), w.root.winfo_width()
            for widget in (*w.frame.winfo_children(), *w.buttons.winfo_children()):
                if widget.winfo_ismapped():
                    down = widget.winfo_rooty() - w.root.winfo_rooty()
                    right = widget.winfo_rootx() - w.root.winfo_rootx()
                    assert widget.winfo_height() >= widget.winfo_reqheight(), widget
                    assert 0 <= down <= high - widget.winfo_height(), widget
                    assert 0 <= right <= wide - widget.winfo_width(), widget
            asked = w.frame.winfo_reqheight()
            assert high <= asked + 2, (high, asked)
        whole()
        secret = w.parts["shown"].get()
        seen.append(secret)
        w.parts["kept"].invoke()
        whole()
        w.parts["typed"].insert(0, secret)
        w.parts["check"].invoke()

    hand = SimpleNamespace(keep=lambda *said: window.keep(*said, person))
    made = tool.new_reserve(hand)
    tool._copied(Path("a.key"), None, hand, "the passphrase")
    assert made == tool.public_of(tool.reserve_seed(seen[0])) and len(set(seen)) == 2


def test_a_window_that_a_test_leaves_open_does_not_hang():
    with pytest.raises(RuntimeError, match="left open"):
        window.approve("t", "w", ["one line"], lambda w: None)


def test_without_a_desktop_it_says_so(monkeypatch):
    import tkinter
    tries = []

    def none():
        tries.append(1)
        raise tkinter.TclError("no display name")
    monkeypatch.setattr(tkinter, "Tk", none)
    monkeypatch.setattr(window, "PAUSES", (0, 0))
    with pytest.raises(window.NoWindow, match="no display name"):
        window.approve("t", "w", [])
    assert len(tries) == 3                              # and it does not try for ever


def test_a_file_that_cannot_be_read_for_a_moment_does_not_keep_the_window_away(monkeypatch):
    import tkinter
    real, tries = tkinter.Tk, []

    def twice_not():
        tries.append(1)
        if len(tries) < 3:
            raise tkinter.TclError("Can't find a usable init.tcl")
        return real()
    monkeypatch.setattr(tkinter, "Tk", twice_not)
    monkeypatch.setattr(window, "PAUSES", (0, 0, 0))

    def person(w):
        spin(w)
        w.parts["sign"].invoke()
    assert window.approve("t", "w", ["one line"], person, look_first=0) is True and len(tries) == 3
