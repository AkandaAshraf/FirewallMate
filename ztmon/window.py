"""The windows the dashboards are in: finding them, bringing one to the front, closing them.

The shortcut (ztmon/open.py) uses this to leave one window for each dashboard, and
the installer (ztmon/install.py) to close them all before the program is replaced
or removed. A window is only ever asked to close, as by its X; no browser is ended.

A title is not enough to know one by, because a page in the everyday browser may have
the same. The window has to belong to a browser that runs with a profile folder these
dashboards have for themselves. That keeps out mistakes, not a program that runs as the
same user: it can start that browser too, with a page of its own.
Windows shows a program only the windows of its own session, so those of another
account that is signed in at the same time stay.

Nothing else of this program is imported here: see ztmon/install.py.
"""
from __future__ import annotations

import contextlib
import ctypes
import re
import time
from collections.abc import Callable, Iterator
from typing import Any, NamedTuple, TypeVar

BROWSERS = (r"BraveSoftware\Brave-Browser\Application\brave.exe", r"Google\Chrome\Application\chrome.exe",
            r"Chromium\Application\chrome.exe", r"Microsoft\Edge\Application\msedge.exe")
# The folder the browser keeps for each board, in the LocalAppData of the account: one each, so that one can be
# emptied while the other board is open. Behind it may stand "-" and eight letters or digits (open.folder_for).
PROFILES = {"sentinel": r"FirewallMate\browser", "sessions": r"FirewallMate\browser-sessions"}
A_PROFILE = re.compile(rf"(?:{'|'.join(map(re.escape, PROFILES.values()))})(?:-[0-9a-f]{{8}})?", re.IGNORECASE)
# What the page of each board calls itself, and the titles it can have. At the end of the title of a page that
# is signed in stand letters without a width (static/signed-in.js). Pages of older versions have none.
PAGES = {"sentinel": "FirewallMate", "sessions": "Active Sessions"}
TITLE = r"(?:\([0-9]+\) \u26a0 |Signed out - |Not connected - |Out of date - )?%s(?: - locked)?([\u200b\u200c]*)"
AROUND = "\u200e\u200f\u202a\u202b\u202c\u2066\u2067\u2068\u2069"     # a browser in Arabic or Hebrew adds such
OPEN_SECONDS = 30.0         # for a browser that has to start first, on a slow PC
TURN_SECONDS = 10.0         # then the other double-click is not waited for any longer
CLOSE_SECONDS = 3.0         # an update does not wait longer for a window to go
END_SECONDS = 8.0           # for the browser to end after its last window has been asked to close
Where = TypeVar("Where")


class Desktop:
    """The windows on the screen and what can be done with them. The tests have a stand-in for it."""

    def __init__(self) -> None:
        self.user32: Any = ctypes.WinDLL("user32", winmode=0x800)       # type: ignore[attr-defined,unused-ignore]
        self.kernel32: Any = ctypes.WinDLL("kernel32", winmode=0x800)   # type: ignore[attr-defined,unused-ignore]
        self.kernel32.OpenProcess.restype = self.kernel32.CreateMutexW.restype = ctypes.c_void_p
        self.user32.FindWindowExW.restype = ctypes.c_void_p

    def browsers(self) -> list[tuple[int, str]]:
        """(process, profile folder) of every program that says it is a browser.

        Whatever is made from Chromium has a hidden window with the name of the folder. By that a second start
        finds the first one.
        """
        found, last = dict[int, tuple[int, str]](), None
        while last := self.user32.FindWindowExW(ctypes.c_void_p(-3), ctypes.c_void_p(last),       # HWND_MESSAGE
                                                "Chrome_MessageWindow", None):
            if last in found:       # the order changed meanwhile, and it would go round and round
                break
            found[last] = self._process(last), self._title(last)
        return list(found.values())

    def windows(self) -> list[tuple[int, int, str]]:
        """(window, process, title) of all that can be seen, or could if they were not minimised."""
        handles: list[int] = []
        kind = ctypes.WINFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p)   # type: ignore[attr-defined,unused-ignore]

        def each(handle: int, _: object) -> int:
            handles.append(handle)
            return 1
        self.user32.EnumWindows(kind(each), None)
        return [(handle, self._process(handle), self._title(handle)) for handle in handles
                if self.user32.IsWindowVisible(ctypes.c_void_p(handle))]

    def _process(self, handle: int) -> int:
        number = ctypes.c_uint32()
        self.user32.GetWindowThreadProcessId(ctypes.c_void_p(handle), ctypes.byref(number))
        return number.value

    def _title(self, handle: int) -> str:
        # Windows answers this, not the program: one that hangs does not hold it up
        text = ctypes.create_unicode_buffer(1024)
        self.user32.GetWindowTextW(ctypes.c_void_p(handle), text, len(text))
        return text.value

    def program(self, process: int) -> str:
        """The file it was started from, or "" if Windows does not say."""
        handle = self.kernel32.OpenProcess(0x1000, False, process)      # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return ""
        text, size = ctypes.create_unicode_buffer(32768), ctypes.c_uint32(32768)
        try:
            known = self.kernel32.QueryFullProcessImageNameW(ctypes.c_void_p(handle), 0, text, ctypes.byref(size))
            return text.value if known else ""
        finally:
            self.kernel32.CloseHandle(ctypes.c_void_p(handle))

    def hangs(self, handle: int) -> bool:
        return bool(self.user32.IsHungAppWindow(ctypes.c_void_p(handle)))

    def front(self, handle: int) -> None:
        if self.user32.IsIconic(ctypes.c_void_p(handle)):
            self.user32.ShowWindowAsync(ctypes.c_void_p(handle), 9)     # SW_RESTORE, without waiting for the program
        self.user32.SetForegroundWindow(ctypes.c_void_p(handle))

    def close(self, handle: int) -> None:
        self.user32.PostMessageW(ctypes.c_void_p(handle), 0x10, None, None)     # WM_CLOSE

    @contextlib.contextmanager
    def turn(self, name: str) -> Iterator[bool]:
        """One after the other. Any program can take this and keep it, so it is not waited for long.
        Says whether it is our turn, or was not waited for any longer."""
        handle = self.kernel32.CreateMutexW(None, False, f"Local\\FirewallMate.open.{name}")
        mine = handle and self.kernel32.WaitForSingleObject(ctypes.c_void_p(handle),
                                                            int(TURN_SECONDS * 1000)) in (0, 0x80)
        try:
            yield bool(mine)
        finally:
            if mine:
                self.kernel32.ReleaseMutex(ctypes.c_void_p(handle))
            if handle:
                self.kernel32.CloseHandle(ctypes.c_void_p(handle))


class Ours(NamedTuple):
    """Which browser the dashboards are in."""
    profile: Callable[[str], bool]
    program: Callable[[str], bool]


# For the installer. It has administrator rights, perhaps those of another account, so neither the folder nor a
# browser in an account's own folder is where they are for the account at the desktop. How they end is the same.
ANYBODYS = Ours(lambda folder: bool(re.fullmatch(r".*\\" + A_PROFILE.pattern, folder, re.IGNORECASE)),
                lambda program: program.lower().endswith(tuple("\\" + browser.lower() for browser in BROWSERS)))


def find(desktop: Desktop, name: str, ours: Ours) -> dict[int, str]:
    """The windows of this board, each with the letters at the end of its title: "" if it has none."""
    processes = {process for process, folder in desktop.browsers()
                 if ours.profile(folder) and ours.program(desktop.program(process))}
    found = {}
    for handle, process, title in desktop.windows() if processes else []:
        page = re.fullmatch(TITLE % re.escape(PAGES[name]), title.strip(AROUND)) if process in processes else None
        if page:
            found[handle] = page[1]
    return found


def mark(number: str) -> str:
    """How this number (web.window_number) stands at the end of the title of a page."""
    return f"{int(number, 16):032b}".translate({ord("0"): "\u200b", ord("1"): "\u200c"}) if number else ""


def start_afresh(desktop: Desktop, folder: str, ours: Ours, forget: Callable[[], bool]) -> bool:
    """Have the browser forget the pages it stored in this profile folder. Says whether that is done.

    It can be done only while no browser has the folder, so the windows of the dashboards in it close first: none
    of them is of use any more. If something else is open in it, all of it stays, that window too.
    """
    its = {process for process, has in desktop.browsers() if has.lower() == folder.lower()}
    there = {handle for handle, process, title in desktop.windows() if process in its and title}
    if there - {handle for board in PAGES for handle in find(desktop, board, ours)} or any(map(desktop.hangs, there)):
        return False
    for handle in there:
        desktop.close(handle)
    end = time.monotonic() + (END_SECONDS if there else CLOSE_SECONDS)
    while any(has.lower() == folder.lower() for _, has in desktop.browsers()) or not forget():
        if time.monotonic() >= end:
            return False
        time.sleep(0.1)
    return True


def only_one(desktop: Desktop, name: str, ours: Ours, number: str, choose: Callable[[bool], Where],
             open_new: Callable[[Where], None]) -> None:
    """Leave one window of this board, and a signed-in one.

    `number` is what the dashboard that answers now gives to a signed-in page and to nobody else (web.signed_in).
    Such a page stays signed in until the dashboard ends. One that has none or another one is signed out, or
    nobody can know better. `choose` says where the new window goes; it is told whether it may close others for it.
    """
    with desktop.turn("window") as mine:    # a second double-click waits here, and then finds the window of the first
        now_in = mark(number)
        before = find(desktop, name, ours)
        good = sorted(handle for handle, said in before.items()
                      if now_in and said == now_in and not desktop.hangs(handle))
        if good:
            desktop.front(good[0])
            before = find(desktop, name, ours)
            if good[0] in before:                       # it may have been closed just then
                for handle in before.keys() - {good[0]}:
                    desktop.close(handle)
                return
        where = choose(mine)
        before = find(desktop, name, ours)
        open_new(where)
        # First the new one, then the old ones go: a browser without a window ends, just as it is asked for one.
        end, closed = time.monotonic() + OPEN_SECONDS, False
        while time.monotonic() < end:
            now = find(desktop, name, ours)
            new = now.keys() - before.keys()
            if new and not closed:
                closed = True
                for handle in now.keys() & before.keys():
                    desktop.close(handle)
            if new and (not now_in or any(now[handle] == now_in for handle in new)):
                return
            time.sleep(0.1)


def close_all(desktop: Desktop | None = None) -> int:
    """Close the windows of all boards. Returns how many are still there after CLOSE_SECONDS."""
    desktop, asked, end = desktop or Desktop(), set[int](), time.monotonic() + CLOSE_SECONDS
    while True:
        there = {handle for name in PAGES for handle in find(desktop, name, ANYBODYS)}
        for handle in there - asked:
            desktop.close(handle)
        asked |= there
        if not there or time.monotonic() >= end:
            return len(there)
        time.sleep(0.1)
