"""One window for each dashboard: what the shortcut does with those that are open, and what an update closes.

The windows are made up (pretend_windows.py). The last tests ask the real Windows, about windows made here on a
desktop of their own that nobody sees.
"""
import contextlib
import ctypes
import os
import secrets
import sys
import threading
import time
import types
from pathlib import Path

import pytest
from pretend_windows import BRAVE

from ztmon import open as opener
from ztmon import window

windows = pytest.mark.skipif(sys.platform != "win32", reason="asks Windows")
REAL = window.Desktop               # conftest.py puts a stand-in in its place
FORGET, SIGNED_IN = opener.forget, opener.web.signed_in     # and one for this; the board below has the last
NUMBER, BEFORE = "0a1b2c3d", "ffffffff"
IN, OLD_RUN = window.mark(NUMBER), window.mark(BEFORE)


class Board:
    """The shortcut on a pretend PC. A new window first has the plain title, and its mark after another look."""

    def __init__(self, screen, tmp_path):
        self.screen, self.shown, self.marked = screen, [], True
        self.exe, self.folder = tmp_path / "brave.exe", tmp_path / "Profile"
        self.exe.write_text("x", encoding="ascii")
        self.process = screen.browser(self.folder, str(self.exe))
        self.lock, self.loading = threading.Lock(), {}
        looked = screen.windows

        def look():
            with self.lock:
                for handle in [h for h, looks in self.loading.items() if looks == 0]:
                    del self.loading[handle]
                    if handle in screen.shown:
                        screen.shown[handle][1] += IN
                self.loading = {handle: looks - 1 for handle, looks in self.loading.items()}
            return looked()
        screen.windows = look

    def show(self, url):
        self.shown.append(url)
        self.screen.did.append(("new", url))
        handle = self.screen.open(self.process, window.PAGES["sentinel" if ":5055/" in url else "sessions"])
        if self.marked:
            self.loading[handle] = 2


@pytest.fixture
def board(screen, monkeypatch, tmp_path):
    made = Board(screen, tmp_path)
    for name, stand_in in {"listening": lambda port, key: opener.web.OURS, "read_key": lambda: "k" * 43,
                           "lent": lambda: False, "show": made.show, "browsers": lambda: iter([made.exe]),
                           "profile": lambda: made.folder}.items():
        monkeypatch.setattr(opener, name, stand_in)
    monkeypatch.setattr(opener.web, "signed_in", lambda port, key: NUMBER)
    monkeypatch.setattr(window, "OPEN_SECONDS", 120)        # the new window is there at once; this is never waited
    monkeypatch.setattr(window, "END_SECONDS", 0.05)        # nor this, by a browser that ends
    monkeypatch.setattr(window, "CLOSE_SECONDS", 0.05)
    monkeypatch.setattr(window.time, "sleep", lambda seconds, real=time.sleep: real(0.001))
    return made


# ------------------------------------------------------------- the shortcut
@pytest.mark.parametrize("title", ["FirewallMate", "(3) ⚠ FirewallMate", "Not connected - FirewallMate",
                                   "Out of date - FirewallMate"])
def test_a_signed_in_window_comes_to_the_front_and_no_other_is_opened(board, screen, title):
    mine = screen.open(board.process, title + IN)
    assert opener.open_board("sentinel") == ""
    assert screen.did == [("front", mine)] and not board.shown and list(screen.shown) == [mine]


@pytest.mark.parametrize("title", [
    "FirewallMate", "(2) ⚠ FirewallMate", "Signed out - FirewallMate", "Not connected - FirewallMate",
    "FirewallMate - locked",
    "FirewallMate" + OLD_RUN, "Not connected - FirewallMate" + OLD_RUN,       # signed in before the restart
])
def test_a_window_that_is_signed_out_or_may_be_makes_room_for_a_new_one(board, screen, title):
    old = screen.open(board.process, title)
    assert opener.open_board("sentinel") == ""
    assert len(board.shown) == 1 and board.shown[0].startswith("http://127.0.0.1:5055/?t=")
    assert [what for what, _ in screen.did] == ["close", "forget", "new"] and screen.did[0] == ("close", old)
    assert screen.titles() == ["FirewallMate" + IN]
    assert opener.open_board("sentinel") == "" and len(board.shown) == 1        # and the next click finds that one


def test_a_page_that_only_knows_what_every_answer_says_is_not_the_one_to_show(board, screen, monkeypatch):
    monkeypatch.setattr(opener.web, "signed_in", SIGNED_IN)
    monkeypatch.setattr(opener.web, "_greet", lambda *_: (opener.web.OURS, BEFORE))     # as X-ZTS-Run says it
    strange = screen.open(board.process, "FirewallMate" + window.mark(BEFORE))
    mine = screen.open(board.process, "FirewallMate" + window.mark(opener.web.window_number("k" * 43, 5055, BEFORE)))
    assert opener.open_board("sentinel") == ""
    assert screen.did == [("front", mine), ("close", strange)] and not board.shown


def test_of_several_windows_one_is_left(board, screen):
    for title in ("Signed out - FirewallMate", "FirewallMate", "FirewallMate - locked"):
        screen.open(board.process, title)
    opener.open_board("sentinel")
    assert screen.titles() == ["FirewallMate" + IN] and len(board.shown) == 1
    screen.open(board.process, "FirewallMate")
    screen.open(board.process, "(1) ⚠ FirewallMate" + IN)
    opener.open_board("sentinel")
    assert len(screen.shown) == 1 and screen.titles()[0].endswith(IN) and len(board.shown) == 1


@pytest.mark.parametrize("folder, program", [
    (None, r"C:\Temp\strange.exe"),                 # just a title
    ("ours", r"C:\Temp\strange.exe"),               # says it is the browser with our folder, and is none
    ("ours", ""),                                   # Windows does not say what it is
    ("everyday", "the browser"),                    # the browser, with the everyday profile
])
def test_a_window_of_a_strange_program_does_not_count(board, screen, folder, program):
    process = screen.browser(board.folder if folder == "ours" else folder,
                             str(board.exe) if program == "the browser" else program)
    its = [screen.open(process, "FirewallMate" + IN), screen.open(process, "Signed out - FirewallMate")]
    assert opener.open_board("sentinel") == "" and len(board.shown) == 1
    assert set(its) < set(screen.shown) and len(screen.shown) == 3
    assert not [what for what in screen.did if what[1] in its]


@pytest.mark.parametrize("title", ["FirewallMate - Brave", "How to use FirewallMate", "firewallmate", "", "New Tab",
                                   "FirewallMate" + IN + "x", "Active Sessions" + IN])
def test_other_windows_of_the_same_browser_stay(board, screen, title):
    other = screen.open(board.process, title)
    opener.open_board("sentinel")
    assert len(board.shown) == 1 and other in screen.shown
    assert [what for what, _ in screen.did] == ["new"]      # and nothing is removed under a browser that runs


@pytest.mark.parametrize("title", ["New Tab", "Active Sessions" + IN])
def test_where_the_browser_goes_on_the_new_window_comes_first(board, screen, title):
    old, other = screen.open(board.process, "Signed out - FirewallMate"), screen.open(board.process, title)
    opener.open_board("sentinel")
    assert [what for what, _ in screen.did] == ["new", "close"] and screen.did[1] == ("close", old)
    assert other in screen.shown and len(screen.shown) == 2


# ---------------------------------------------- what the browser has stored
def test_before_the_first_window_the_browser_forgets_the_pages_it_stored(board, screen):
    opener.open_board("sentinel")
    assert [what for what, _ in screen.did] == ["forget", "new"]
    opener.open_board("sessions")                           # the other one is signed in now, and the browser runs
    assert [what for what, _ in screen.did] == ["forget", "new", "new"]


@pytest.mark.parametrize("title", ["Signed out - Active Sessions", "Not connected - Active Sessions" + OLD_RUN])
def test_a_window_of_the_other_dashboard_that_is_of_no_use_does_not_keep_them(board, screen, title):
    old = screen.open(board.process, title)
    opener.open_board("sentinel")
    assert screen.did[:2] == [("close", old), ("forget", None)] and screen.titles() == ["FirewallMate" + IN]


@pytest.mark.parametrize("what", ["the browser stays", "a window does not close", "a window hangs", "not our turn",
                                  "a strange program says it has the profile"])
def test_nothing_is_removed_while_the_browser_runs_and_the_window_opens_all_the_same(board, screen, monkeypatch, what):
    old = screen.open(board.process, "Signed out - FirewallMate")
    if what == "the browser stays":
        screen.staying.add(board.process)
    elif what == "a window does not close":
        screen.stubborn.add(old)
    elif what == "a window hangs":
        screen.hanging.add(old)
    elif what == "not our turn":
        monkeypatch.setattr(screen, "turn", lambda name: contextlib.nullcontext(False))
    else:
        screen.staying.add(screen.browser(board.folder, r"C:\Temp\strange.exe"))
    assert opener.open_board("sentinel") == ""
    assert len(board.shown) == 1 and ("forget", None) not in screen.did


def test_what_cannot_be_removed_is_tried_again_and_does_not_keep_the_window_from_opening(board, screen, monkeypatch):
    tried = []
    monkeypatch.setattr(opener, "forget", lambda: bool(tried.append(1)) or len(tried) == 3)
    monkeypatch.setattr(window, "CLOSE_SECONDS", 120)
    opener.open_board("sentinel")
    assert len(tried) == 3 and len(board.shown) == 1
    screen.shown.clear()
    monkeypatch.setattr(opener, "forget", lambda: False)
    monkeypatch.setattr(window, "CLOSE_SECONDS", 0.05)
    opener.open_board("sentinel")
    assert len(board.shown) == 2


def profile_folder(where):
    """What a browser puts into its folder, a little of it: (what goes, what stays)."""
    goes = ["Default/Cache/Cache_Data/data_1", "Default/Cache/No_Vary_Search/journal.baj",
            "Default/Code Cache/js/index", "Default/Service Worker/Database/LOG",
            "Default/Service Worker/ScriptCache/index", "Default/WebStorage/QuotaManager",
            "Profile 1/Cache/Cache_Data/data_1"]
    stays = ["Local State", "Default/Preferences", "Default/Network/Cookies", "Default/Local Storage/leveldb/LOG",
             "ShaderCache/data_1", "Default/Extensions/Cache/1.js", "../other/Cache/data_1", "../../Cache/data_1"]
    gone, kept = ([Path(os.path.normpath(where / name)) for name in names] for names in (goes, stays))
    for file in gone + kept:
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text("x", encoding="ascii")
    return gone, kept


@pytest.fixture
def stored(monkeypatch, tmp_path):
    folder = tmp_path / "local" / "FirewallMate" / "browser"
    monkeypatch.setattr(opener, "profile", lambda: folder)
    return folder


def test_pages_the_browser_stored_are_removed_and_nothing_else(stored):
    assert FORGET() is True and not stored.exists()         # the first time there is nothing
    goes, stays = profile_folder(stored)
    assert FORGET() is True
    assert not [file for file in goes if file.exists()] and all(file.is_file() for file in stays)
    assert not (stored / "Default" / "Service Worker").exists() and FORGET() is True


def test_it_is_done_before_the_new_window_is_asked_for(board, monkeypatch):
    goes, stays = profile_folder(board.folder)
    there, show = [], opener.show
    monkeypatch.setattr(opener, "forget", FORGET)
    monkeypatch.setattr(opener, "show", lambda url: there.extend(f for f in goes if f.exists()) or show(url))
    assert opener.open_board("sentinel") == "" and len(board.shown) == 1
    assert not there and all(file.is_file() for file in stays)


def link(place, to):
    if os.name == "nt":
        import _winapi
        _winapi.CreateJunction(str(to), str(place))
    else:
        place.symlink_to(to, target_is_directory=True)


@pytest.mark.parametrize("where", ["", "..", "Default", "Default/Cache", "Default/Cache/Cache_Data"])
def test_nothing_is_removed_through_a_link(stored, tmp_path, where):
    goes, stays = profile_folder(stored)
    place = Path(os.path.normpath(stored / where))
    real = tmp_path / "somewhere else"
    place.rename(real)
    link(place, real)
    behind = [file for file in goes + stays if file.is_relative_to(place)]
    FORGET()
    assert behind and all(file.is_file() for file in (real / f.relative_to(place) for f in behind))


@windows
def test_nothing_is_removed_while_a_browser_has_the_folder(stored):
    goes, _ = profile_folder(stored)
    kernel32 = ctypes.WinDLL("kernel32")
    kernel32.CreateFileW.restype = ctypes.c_void_p
    # as a browser made from Chromium does it: to write, others may only read, and it goes when closed
    held = kernel32.CreateFileW(str(stored / "lockfile"), 0x40000000, 1, None, 2, 0x04000080, None)
    assert held not in (None, ctypes.c_void_p(-1).value)
    try:
        assert FORGET() is False and all(file.is_file() for file in goes)
    finally:
        kernel32.CloseHandle(ctypes.c_void_p(held))
    with goes[0].open("rb"):                                # one that ends has a file open a little longer
        assert FORGET() is False and goes[0].exists()
    assert FORGET() is True and not [file for file in goes if file.exists()]


def test_each_dashboard_has_its_own_window(board, screen):
    opener.open_board("sentinel")
    opener.open_board("sessions")
    opener.open_board("sentinel")
    opener.open_board("sessions")
    assert screen.titles() == ["FirewallMate" + IN, "Active Sessions" + IN] and len(board.shown) == 2


def test_a_window_that_goes_as_it_is_looked_at_is_replaced(board, screen):
    mine = screen.open(board.process, "FirewallMate" + IN)
    screen.front = screen.shown.pop
    opener.open_board("sentinel")
    assert len(board.shown) == 1 and mine not in screen.shown and len(screen.shown) == 1


def test_a_window_that_hangs_is_not_the_one_to_show(board, screen):
    mine = screen.open(board.process, "FirewallMate" + IN)
    screen.hanging.add(mine)
    opener.open_board("sentinel")
    assert len(board.shown) == 1 and ("front", mine) not in screen.did


def test_an_old_window_beside_others_stays_until_there_is_a_new_one(board, screen, monkeypatch):
    monkeypatch.setattr(window, "OPEN_SECONDS", 0.05)
    monkeypatch.setattr(opener, "show", board.shown.append)         # the browser does nothing
    both = [screen.open(board.process, title) for title in ("Signed out - FirewallMate", "New Tab")]
    assert opener.open_board("sentinel") == ""
    assert len(board.shown) == 1 and list(screen.shown) == both


def test_a_dashboard_that_does_not_say_which_start_it_is_opens_a_new_window(board, screen, monkeypatch):
    monkeypatch.setattr(opener.web, "signed_in", lambda port, key: "")
    board.marked = False
    screen.open(board.process, "FirewallMate")
    opener.open_board("sentinel")
    assert len(board.shown) == 1 and screen.titles() == ["FirewallMate"]


def test_two_quick_double_clicks_open_one_window(board, screen):
    clicks = [threading.Thread(target=opener.open_board, args=("sentinel",)) for _ in range(4)]
    for click in clicks:
        click.start()
    for click in clicks:
        click.join(60)
    assert len(board.shown) == 1 and screen.titles() == ["FirewallMate" + IN]


def test_a_browser_in_a_language_from_right_to_left_adds_marks_around_the_title(board, screen):
    mine = screen.open(board.process, f"\u202aFirewallMate{IN}\u202c")
    opener.open_board("sentinel")
    assert screen.did == [("front", mine)]


def test_without_a_browser_for_it_no_window_is_looked_for(board, screen, monkeypatch):
    monkeypatch.setattr(opener, "browsers", lambda: iter(()))
    monkeypatch.setattr(opener, "elevated", lambda: False)
    monkeypatch.setattr(window, "Desktop", lambda: pytest.fail("looked at the screen"))
    assert opener.open_board("sentinel") == "" and len(board.shown) == 1


# --------------------------------------------------------------- an update
def test_an_update_closes_the_windows_of_both_dashboards_and_no_other(screen):
    # as another account's administrator sees them: a folder and a browser of the account at the desktop
    folder = r"D:\Users\sam\AppData\Local\firewallmate\Browser"
    mine = screen.browser(folder, r"D:\Users\sam\AppData\Local\Google\Chrome\Application\chrome.exe")
    for title in ("FirewallMate", "Signed out - FirewallMate", "(1) ⚠ FirewallMate" + IN, "Active Sessions",
                  "FirewallMate - locked"):
        screen.open(mine, title)
    stay = [screen.open(mine, "New Tab - Google Chrome"),
            screen.open(screen.browser(r"D:\Users\sam\AppData\Local\Google\Chrome\User Data"), "FirewallMate"),
            screen.open(screen.browser(r"D:\Users\sam\AppData\Local\NotFirewallMate\browser"), "FirewallMate"),
            screen.open(screen.browser(None, r"C:\Windows\explorer.exe"), "FirewallMate"),
            screen.open(screen.browser(folder, r"C:\Temp\strange.exe"), "FirewallMate")]
    assert window.close_all() == 0
    assert list(screen.shown) == stay and {what for what, _ in screen.did} == {"close"} and len(screen.did) == 5


def test_a_window_that_does_not_close_is_asked_once_and_not_waited_for_long(screen, monkeypatch):
    monkeypatch.setattr(window, "CLOSE_SECONDS", 0.3)
    screen.stubborn.add(screen.open(screen.browser(r"C:\x\FirewallMate\browser", BRAVE), "FirewallMate"))
    assert window.close_all() == 1 and len(screen.did) == 1


def test_the_installer_and_the_shortcut_mean_the_same_browsers():
    assert opener.BROWSERS is window.BROWSERS and all(window.ANYBODYS.program("X:\\" + b) for b in window.BROWSERS)
    assert window.ANYBODYS.profile(str(Path("C:/x") / window.PROFILE)) or os.name != "nt"


# ------------------------------------------------------------ the real thing
@windows
def test_only_one_at_a_time_and_nobody_can_hold_it_up_for_long(monkeypatch):
    name, inside, seen = f"test-{secrets.token_hex(8)}", threading.Event(), []

    def second():
        inside.wait(60)
        with REAL().turn(name) as its:
            seen.append(("second", its))
    other = threading.Thread(target=second)
    other.start()
    monkeypatch.setattr(window, "TURN_SECONDS", 120)
    with REAL().turn(name) as its:
        inside.set()
        time.sleep(0.5)
        seen.append(("first", its))
    other.join(60)
    assert seen == [("first", True), ("second", True)]
    inside.clear()
    monkeypatch.setattr(window, "TURN_SECONDS", 0.1)
    other = threading.Thread(target=second)
    with REAL().turn(name):             # and this one never lets go
        inside.set()
        other.start()
        other.join(60)
        assert seen[2:] == [("second", False)]


class Class(ctypes.Structure):
    """WNDCLASSW"""
    _fields_ = [("style", ctypes.c_uint), ("proc", ctypes.c_void_p), ("extra", ctypes.c_int), ("more", ctypes.c_int),
                ("instance", ctypes.c_void_p), ("icon", ctypes.c_void_p), ("cursor", ctypes.c_void_p),
                ("brush", ctypes.c_void_p), ("menu", ctypes.c_wchar_p), ("name", ctypes.c_wchar_p)]


def on_a_desktop_of_its_own(test):
    """Run test(make, pump) where nobody sees it, and where there are no windows but the ones it makes."""
    user32, name, came = ctypes.WinDLL("user32"), f"fm-test-{secrets.token_hex(8)}", []
    user32.CreateDesktopW.restype = user32.CreateWindowExW.restype = ctypes.c_void_p

    def make(kind, title, style=0, parent=None):
        handle = user32.CreateWindowExW(0, kind, title, style, 0, 0, 300, 200, ctypes.c_void_p(parent), None,
                                       None, None)
        assert handle
        return handle

    def pump():
        message = ctypes.create_string_buffer(64)
        while user32.PeekMessageW(message, None, 0, 0, 1):
            user32.DispatchMessageW(message)

    def run():
        desktop = user32.CreateDesktopW(name, None, None, 0, 0x10000000, None)
        if not desktop or not user32.SetThreadDesktop(ctypes.c_void_p(desktop)):
            came.append("skip")
            return
        proc = ctypes.cast(user32.DefWindowProcW, ctypes.c_void_p).value
        user32.RegisterClassW(ctypes.byref(Class(proc=proc, name="Chrome_MessageWindow")))
        user32.RegisterClassW(ctypes.byref(Class(proc=proc, name="fm-test")))
        try:
            test(make, pump)
        except BaseException as exc:
            came.append(exc)
    thread = threading.Thread(target=run)
    thread.start()
    thread.join(120)
    assert not thread.is_alive()
    if came == ["skip"]:
        pytest.skip("no desktop can be made here")
    if came:
        raise came[0]


@windows
def test_looking_for_browsers_ends_when_the_windows_change_order_meanwhile(monkeypatch):
    desktop, asked = REAL(), []

    def next_one(_parent, last, _kind, _title):
        asked.append(last.value)
        assert len(asked) < 10, "it goes round and round"
        return {None: 5, 5: 6, 6: 5}[last.value]
    monkeypatch.setattr(desktop, "user32", types.SimpleNamespace(FindWindowExW=next_one))
    monkeypatch.setattr(desktop, "_process", lambda handle: handle * 10)
    monkeypatch.setattr(desktop, "_title", lambda handle: f"folder {handle}")
    assert desktop.browsers() == [(50, "folder 5"), (60, "folder 6")]


@windows
def test_windows_answers_as_the_stand_in_does(tmp_path):
    def test(make, pump):
        user32, desktop, me = ctypes.WinDLL("user32"), REAL(), os.getpid()
        user32.IsWindow.argtypes = user32.IsIconic.argtypes = [ctypes.c_void_p]
        folder = str(tmp_path / window.PROFILE)
        make("Chrome_MessageWindow", r"C:\somebody else", parent=-3)
        make("Chrome_MessageWindow", folder, parent=-3)
        visible, minimised = 0x10CF0000, 0x30CF0000
        first = make("fm-test", "FirewallMate" + IN, visible)
        second = make("fm-test", "Signed out - FirewallMate", minimised)
        hidden = make("fm-test", "FirewallMate", 0x00CF0000)
        other = make("fm-test", "Something else", visible)
        assert sorted(desktop.browsers()) == sorted([(me, r"C:\somebody else"), (me, folder)])
        assert sorted(desktop.windows()) == sorted([
            (first, me, "FirewallMate" + IN), (second, me, "Signed out - FirewallMate"), (other, me, "Something else")])
        assert os.path.samefile(desktop.program(me), sys._base_executable) and desktop.program(0) == ""
        assert not desktop.hangs(first)
        ours = window.Ours(lambda said: said == folder, lambda program: "python" in program.lower())
        assert window.find(desktop, "sentinel", ours) == {first: IN, second: ""}
        assert window.find(desktop, "sentinel", window.ANYBODYS) == {}              # this Python is no browser

        assert user32.IsIconic(second)
        desktop.front(second)
        pump()
        assert not user32.IsIconic(second)
        desktop.close(second)
        pump()
        assert not user32.IsWindow(second) and user32.IsWindow(first) and user32.IsWindow(hidden)
        desktop.close(second)                               # gone already: nothing happens
        assert window.find(desktop, "sentinel", ours) == {first: IN}
    on_a_desktop_of_its_own(test)
