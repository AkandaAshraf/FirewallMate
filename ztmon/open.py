"""Opens a dashboard: what the installer's shortcuts start.

    pythonw.exe -m ztmon.open [sentinel | sessions]

The same steps as launch.ps1, which the shortcuts of an install from the zip
use. It runs without administrator rights. The access key never leaves this
program: whatever is listening first has to prove that it holds the same key,
and the browser is given a ticket that works once, for a minute.

Each dashboard has one window. If that is open and signed in it comes to the
front; if not, a new one takes its place (ztmon/window.py). It opens only where
the browser has nothing stored that another program may have sent.
"""
from __future__ import annotations

from ztmon import clean_start  # noqa: F401 - before anything that loads OpenSSL or opens a socket

# isort: split
import argparse
import contextlib
import ctypes
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import time
import webbrowser
from collections.abc import Iterator
from pathlib import Path

from . import alive, core, loopback, web, window

BOARDS = {"sentinel": (5055, "FirewallMate"), "sessions": (5056, "FirewallMate Active Sessions")}
BROWSERS = window.BROWSERS
WAIT_SECONDS = 45.0


def tell(text: str) -> None:
    ctypes.windll.user32.MessageBoxW(None, text, "FirewallMate", 0x30)     # type: ignore[attr-defined,unused-ignore]


def read_key() -> str:
    try:
        return web._stored_key(web.key_path()) or ""
    except OSError:
        return ""


def start_task(name: str) -> bool:
    system = core._system_directory() or Path(r"C:\Windows\System32")
    with contextlib.suppress(OSError, subprocess.TimeoutExpired):       # the caller tells the owner
        return subprocess.run([str(system / "schtasks.exe"), "/Run", "/TN", "\\" + name], capture_output=True,
                              stdin=subprocess.DEVNULL, creationflags=0x08000000, timeout=60,
                              check=False).returncode == 0
    return False


def listening(port: int, key: str) -> str:
    # without the key nothing can be proved, so whoever answers is a stranger:
    # it is asked for a key that nobody has
    return web.challenge(port, key or secrets.token_urlsafe(32))


def browsers() -> Iterator[Path]:
    """The browsers here that can show the page as a window of its own, the best one first.

    Where to look is asked of Windows, not of variables that any program can
    set. Somebody may start the shortcut as administrator: then a browser in
    the account's own folder, which any program of theirs can replace, is not used.
    """
    places = ["ProgramFiles", "ProgramFilesX86"] + ([] if elevated() else ["LocalAppData"])
    for folder in filter(None, map(core._known_folder, places)):
        for program in BROWSERS:
            if (folder / program).is_file():
                yield folder / program


def find_browser() -> Path | None:
    return next(browsers(), None)


def elevated() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())      # type: ignore[attr-defined,unused-ignore]
    except (AttributeError, OSError):
        return True


def lent() -> bool:
    """Whether somebody gave these administrator rights to this program alone ("Run as administrator").

    The account's other programs then do not have them, and must not get them through a browser: it takes
    its settings and extensions from places they can write to. Where every program of the account has them,
    as without Windows' prompts, there is nothing to keep from them.
    """
    kind = _token_kind()
    return kind == 2 if kind else elevated()        # TokenElevationTypeFull: there is a second token without them


def administrator() -> bool:
    """Whether this account can have administrator rights, now or after Windows' question. A standard account
    cannot, and then FirewallMate runs without them too."""
    return _token_kind() != 1 or elevated()         # TokenElevationTypeDefault: there is no question to answer


def _token_kind() -> int:
    kind, size = ctypes.c_uint32(), ctypes.c_uint32()
    try:
        ask = ctypes.WinDLL("advapi32", winmode=0x800).GetTokenInformation  # type: ignore[attr-defined,unused-ignore]
        ask.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p]
        if not ask(ctypes.c_void_p(-4), 18, ctypes.byref(kind), 4, ctypes.byref(size)):     # this process; its kind
            return 0
    except (AttributeError, OSError):
        return 0
    return kind.value


def profile(board: str) -> Path:
    """The folder in which the browser keeps what belongs to the window of this board."""
    return (core._known_folder("LocalAppData") or Path.home()) / window.PROFILES[board]


# What a browser keeps of pages so as not to ask for them again, in the folder of each profile
STORED = ("Cache", "Code Cache", "Service Worker", "WebStorage")
# In a folder: the start of the dashboard (web.signed_in) since which all pages stored there are its own. As long
# as it runs nobody else has its port, so the folder can be used as it is.
CLEAN_SINCE = "FirewallMate.txt"


def _is_folder(path: Path) -> bool:
    """A folder itself, not a link to one: what is behind a link is not ours to remove."""
    try:
        said = path.lstat()
    except OSError:
        return False
    return stat.S_ISDIR(said.st_mode) and not (
        getattr(said, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def _in_use(folder: Path) -> bool:
    """Whether a browser has this profile folder. It has the lockfile for itself alone until it ends."""
    try:
        (folder / "lockfile").open("r+b").close()
    except FileNotFoundError:
        return False
    except OSError:
        return True
    return False


def forget(folder: Path) -> bool:
    """Remove what the browser has stored of pages in this profile folder, and nothing else there.

    Another program may have had the port of a dashboard for a while, and what it sent is stored under the same
    address. False: a browser has the folder now, or something could not be removed, or is behind a link.
    """
    if not os.path.lexists(folder):
        return True
    if not (_is_folder(folder.parent) and _is_folder(folder)) or _in_use(folder):
        return False
    left = False
    try:
        for place in list(folder.iterdir()):
            for stored in (place / name for name in STORED):
                if _is_folder(place) and _is_folder(stored):
                    shutil.rmtree(stored, ignore_errors=True)       # does not go through links either
                left = left or os.path.lexists(stored)
    except OSError:
        return False
    return not left


def _spare(board: str) -> list[Path]:
    """The folders made because the first one could not be emptied."""
    first = profile(board)
    named = re.compile(re.escape(first.name) + "-[0-9a-f]{8}")
    try:
        return [folder for folder in first.parent.iterdir() if named.fullmatch(folder.name) and _is_folder(folder)]
    except OSError:
        return []


def folder_for(desktop: window.Desktop, board: str, number: str, ours: window.Ours, alone: bool) -> Path:
    """The profile folder to open this board in: one in which the browser has nothing stored that another program
    may have sent. The first one, emptied, or if that cannot be done now a new one, so that nobody is kept out by a
    window that stays, a slow PC or a file that something holds. `alone`: no other double-click is at it."""
    first, spare = profile(board), _spare(board)
    for folder in [first, *spare]:
        with contextlib.suppress(OSError, ValueError):
            if number and (folder / CLEAN_SINCE).read_text(encoding="ascii") == number:
                return folder
    for old in spare if alone else ():
        if not _in_use(old):
            shutil.rmtree(old, ignore_errors=True)
    done = alone and window.start_afresh(desktop, str(first), ours, lambda: forget(first))
    folder = first if done else first.with_name(f"{first.name}-{secrets.token_hex(4)}")
    folder.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):          # then the next window is looked at anew
        (folder / CLEAN_SINCE).write_text(number, encoding="ascii")
    return folder


def _known(program: str) -> bool:
    for browser in browsers():
        with contextlib.suppress(OSError):
            if program and os.path.samefile(program, browser):
                return True
    return False


def _our_folder(folder: str) -> bool:
    """Whether this is a profile folder of the dashboards of this account, of either one: up to 2.3.0 both were
    in the same."""
    home = str(profile("sentinel").parent.parent).lower() + "\\"
    return folder.lower().startswith(home) and bool(window.A_PROFILE.fullmatch(folder[len(home):]))


OURS = window.Ours(_our_folder, _known)


def show(url: str, folder: Path) -> None:
    browser = find_browser()
    if browser is None:
        if not webbrowser.open(url):    # the ticket in it is spent by this first visit
            raise OSError("Windows could not start your browser")
        return
    subprocess.Popen([str(browser), f"--user-data-dir={folder}", f"--app={url}", "--no-first-run",
                      "--no-default-browser-check", "--disable-background-networking", "--window-size=1500,980"],
                     close_fds=True, cwd=str(browser.parent))       # not in our folder: it could not be deleted


# What setup.ps1 and ZeroTier Sentinel put on the desktop of the account, up to 2.0.0
OLD_LINKS = ("ZeroTier Sentinel.lnk", "Active Sessions.lnk", "FirewallMate.lnk")


def tidy_desktop() -> None:
    """Remove the shortcuts of an earlier version from this account's own desktop.

    Here and not in the installer: any program of the account can say where its
    desktop is, and must not get to point a delete made with administrator
    rights. Only once the ones on the shared desktop are there, and only those
    that start launch.ps1: a shortcut somebody made themselves stays.
    """
    mine, shared = core._known_folder("Desktop"), core._known_folder("CommonDesktop")
    if elevated() or not mine or not shared or not (shared / "FirewallMate.lnk").is_file():
        return
    for name in OLD_LINKS:
        with contextlib.suppress(OSError):
            made = (mine / name).read_bytes()[:65536].lower()
            if b"launch.ps1" in made or "launch.ps1".encode("utf-16-le") in made:
                (mine / name).unlink()


# What the signs of life say about the alerts, for a message that says why no page is opened
ALERTS = {
    "watching": "\n\nFirewallMate itself still runs, and its alerts are not affected.",
    "still": "\n\nFirewallMate has given no sign of life for a while. If it stands still, nobody watches this PC and "
             "no alerts come until it is started again by itself, within twelve minutes.",
    "ended": "\n\nFirewallMate does not run now, so nobody watches this PC and no alerts come. It is started again by "
             "itself within minutes, unless its tasks were switched off."}


def alerts() -> str:
    """Whether alerts still come, as the end of a message. Nothing if that is not known: it must not be promised."""
    return ALERTS.get(alive.living(), "") if core.installed() else ""


def open_board(name: str) -> str:
    """Open it, or return what to tell the owner."""
    port, task = BOARDS[name]
    key = read_key()
    state = listening(port, key)
    if state == web.FREE:
        if not start_task(task):
            return (f"The dashboard is not running and the task '{task}' could not be started.\n\n"
                    "Run the installer again to repair it. If it belongs to another Windows account, "
                    "sign in as that one.")
        deadline = time.monotonic() + WAIT_SECONDS
        while state != web.OURS and time.monotonic() < deadline:
            time.sleep(0.5)
            key = key or read_key()     # written when the program first starts
            state = listening(port, key)
    if state == web.FREE:
        return (f"The dashboard did not start within {int(WAIT_SECONDS)} seconds. Restart the PC and try again.\n\n"
                f"If this comes again, Windows may have set port {port} aside for Hyper-V, WSL or Docker.")
    if state != web.OURS and not key:
        return ("The access key could not be read, so nothing was opened. If FirewallMate belongs to a different "
                "Windows account, sign in as that one. To change whose it is, uninstall it and install it again.")
    known = core.installed() and administrator()    # whether FirewallMate could write down that the port is its own
    if state != web.OURS:
        other = loopback.other_at(port) if known else ""
        if other is None:
            return (f"{task} has port {port}, but does not answer now. Nothing was opened. It may be busy, or be kept "
                    "busy by another program.\n\nUse this shortcut again in a minute. If it does not help after a "
                    "quarter of an hour, restart the PC." + alerts())
        if not other:
            return (f"Another program is using port {port}, or {task} itself has it and does not answer now. "
                    "Nothing was opened.\n\nUse this shortcut again in a minute. If this comes again, find out which "
                    "program has the port and close it, or restart the PC." + alerts())
        return (f"Another program is using port {port} and could not prove that it is FirewallMate. "
                "Nothing was opened, and nothing was sent to it.\n\n"
                "Close that program, then use this shortcut again." + alerts())
    # The key alone does not show who answers: every program of this account can read it
    if known and (other := loopback.other_at(port)) is not None:
        return (f"The program that answers on port {port} knows FirewallMate's access key, but it is not the "
                "FirewallMate that runs with administrator rights on this PC. So nothing was opened. Do not trust a "
                f"page that looks like FirewallMate's now.\n\nIt is: {other or 'not known'}\n\n"
                "It runs under your account or as administrator. Find out what it is and close it, then use this "
                "shortcut again." + alerts())
    if lent():
        return ("FirewallMate is running, but this was started with administrator rights, and a browser must not have "
                "those. So nothing was opened.\n\nOpen FirewallMate with a double-click on its shortcut.")
    if elevated() and find_browser() is None:
        # the usual browser is whatever a variable or a setting of the account says, and any program can set those
        return ("No browser was found that is safe to start with administrator rights, so nothing was opened. "
                "Use the shortcut without administrator rights.")
    if find_browser() is None:              # a tab of the usual browser, which has no window of its own to look for
        show(web.ticket_url(key, port), profile(name))
        return ""
    number, desktop = web.signed_in(port, key), window.Desktop()
    window.only_one(desktop, name, OURS, number, lambda alone: folder_for(desktop, name, number, OURS, alone),
                    lambda folder: show(web.ticket_url(key, port), folder))
    return ""


def main() -> int:
    parser = argparse.ArgumentParser(description="Open a FirewallMate dashboard")
    parser.add_argument("board", nargs="?", default="sentinel", choices=sorted(BOARDS))
    board = parser.parse_args().board
    tidy_desktop()
    try:
        problem = open_board(board)
    except (OSError, subprocess.SubprocessError) as exc:        # a shortcut has no other place to say it
        problem = f"The page could not be opened: {exc}.\n\nRestart the PC and try again." + alerts()
    if problem:
        tell(problem)
    return 1 if problem else 0


if __name__ == "__main__":
    sys.exit(main())
