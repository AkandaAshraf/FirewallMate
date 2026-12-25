"""Opens a dashboard: what the installer's shortcuts start.

    pythonw.exe -m ztmon.open [sentinel | sessions]

The same steps as launch.ps1, which the shortcuts of an install from the zip
use. It runs without administrator rights. The access key never leaves this
program: whatever is listening first has to prove that it holds the same key,
and the browser is given a ticket that works once, for a minute.

Each dashboard has one window. If that is open and signed in it comes to the
front; if not, a new one takes its place (ztmon/window.py). Before the first
window, what the browser has stored of pages is removed.
"""
from __future__ import annotations

from ztmon import clean_start  # noqa: F401 - before anything that loads OpenSSL or opens a socket

# isort: split
import argparse
import contextlib
import ctypes
import os
import secrets
import shutil
import stat
import subprocess
import sys
import time
import webbrowser
from collections.abc import Iterator
from pathlib import Path

from . import core, web, window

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
    return subprocess.run([str(system / "schtasks.exe"), "/Run", "/TN", "\\" + name], capture_output=True,
                          stdin=subprocess.DEVNULL, creationflags=0x08000000, timeout=60, check=False).returncode == 0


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
    kind, size = ctypes.c_uint32(), ctypes.c_uint32()
    try:
        ask = ctypes.WinDLL("advapi32", winmode=0x800).GetTokenInformation  # type: ignore[attr-defined,unused-ignore]
        ask.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p]
        if not ask(ctypes.c_void_p(-4), 18, ctypes.byref(kind), 4, ctypes.byref(size)):     # this process; its kind
            return elevated()
    except (AttributeError, OSError):
        return elevated()
    return kind.value == 2          # TokenElevationTypeFull: there is a second token without them


def profile() -> Path:
    return (core._known_folder("LocalAppData") or Path.home()) / window.PROFILE


# What a browser keeps of pages so as not to ask for them again, in the folder of each profile
STORED = ("Cache", "Code Cache", "Service Worker", "WebStorage")


def _is_folder(path: Path) -> bool:
    """A folder itself, not a link to one: what is behind a link is not ours to remove."""
    try:
        said = path.lstat()
    except OSError:
        return False
    return stat.S_ISDIR(said.st_mode) and not (
        getattr(said, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def forget() -> bool:
    """Remove what the browser has stored of pages in the profile of the dashboards, and nothing else there.

    Another program may have had the port of a dashboard for a while, and what it sent is stored under the same
    address. False: a browser has the profile now, or something could not be removed, and it is worth another try.
    """
    folder, left = profile(), False
    if not (_is_folder(folder.parent) and _is_folder(folder)):
        return True
    try:
        with contextlib.suppress(FileNotFoundError):
            (folder / "lockfile").open("r+b").close()       # a browser has it for itself alone until it ends
        for place in filter(_is_folder, list(folder.iterdir())):
            for stored in filter(_is_folder, [place / name for name in STORED]):
                shutil.rmtree(stored, ignore_errors=True)   # does not go through links either
                left = left or stored.exists()
    except OSError:
        return False
    return not left


def _known(program: str) -> bool:
    for browser in browsers():
        with contextlib.suppress(OSError):
            if program and os.path.samefile(program, browser):
                return True
    return False


def show(url: str) -> None:
    browser = find_browser()
    if browser is None:
        webbrowser.open(url)            # the ticket in it is spent by this first visit
        return
    subprocess.Popen([str(browser), f"--user-data-dir={profile()}", f"--app={url}", "--no-first-run",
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
    if state != web.OURS:
        return (f"Another program is using port {port} and could not prove that it is FirewallMate. "
                "Nothing was opened, and nothing was sent to it.\n\n"
                "Close that program, then use this shortcut again. Alerts are not affected.")
    if lent():
        return ("FirewallMate is running, but this was started with administrator rights, and a browser must not have "
                "those. So nothing was opened.\n\nOpen FirewallMate with a double-click on its shortcut.")
    if elevated() and find_browser() is None:
        # the usual browser is whatever a variable or a setting of the account says, and any program can set those
        return ("No browser was found that is safe to start with administrator rights, so nothing was opened. "
                "Use the shortcut without administrator rights.")
    if find_browser() is None:
        show(web.ticket_url(key, port))     # a tab of the usual browser, which has no window of its own to look for
        return ""
    ours = window.Ours(lambda folder: folder.lower() == str(profile()).lower(), _known)
    window.only_one(window.Desktop(), name, ours, lambda board: web.signed_in(BOARDS[board][0], key),
                    lambda: show(web.ticket_url(key, port)), forget)
    return ""


def main() -> int:
    parser = argparse.ArgumentParser(description="Open a FirewallMate dashboard")
    parser.add_argument("board", nargs="?", default="sentinel", choices=sorted(BOARDS))
    board = parser.parse_args().board
    tidy_desktop()
    problem = open_board(board)
    if problem:
        tell(problem)
    return 1 if problem else 0


if __name__ == "__main__":
    sys.exit(main())
