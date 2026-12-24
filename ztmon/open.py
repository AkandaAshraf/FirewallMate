"""Opens a dashboard: what the installer's shortcuts start.

    pythonw.exe -m ztmon.open [sentinel | sessions]

The same steps as launch.ps1, which the shortcuts of an install from the zip
use. It runs without administrator rights. The access key never leaves this
program: whatever is listening first has to prove that it holds the same key,
and the browser is given a ticket that works once, for a minute.
"""
from __future__ import annotations

import argparse
import contextlib
import ctypes
import subprocess
import sys
import time
import webbrowser
from pathlib import Path

from . import core, web

BOARDS = {"sentinel": (5055, "FirewallMate"), "sessions": (5056, "FirewallMate Active Sessions")}
BROWSERS = (r"BraveSoftware\Brave-Browser\Application\brave.exe", r"Google\Chrome\Application\chrome.exe",
            r"Chromium\Application\chrome.exe", r"Microsoft\Edge\Application\msedge.exe")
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
    # without the key nothing can be proved, so whoever answers is a stranger
    return web.challenge(port, key or "0" * 32)


def find_browser() -> Path | None:
    """A browser that can show the page as a window of its own.

    Where to look is asked of Windows, not of variables that any program can
    set. Somebody may start the shortcut as administrator: then a browser in
    the account's own folder, which any program of theirs can replace, is not used.
    """
    places = ["ProgramFiles", "ProgramFilesX86"] + ([] if elevated() else ["LocalAppData"])
    for folder in filter(None, map(core._known_folder, places)):
        for program in BROWSERS:
            if (folder / program).is_file():
                return folder / program
    return None


def elevated() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())      # type: ignore[attr-defined,unused-ignore]
    except (AttributeError, OSError):
        return True


def show(url: str) -> None:
    browser = find_browser()
    if browser is None:
        webbrowser.open(url)            # the ticket in it is spent by this first visit
        return
    profile = (core._known_folder("LocalAppData") or Path.home()) / "FirewallMate" / "browser"
    subprocess.Popen([str(browser), f"--user-data-dir={profile}", f"--app={url}", "--no-first-run",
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
                    "Run the installer again to repair it. If another Windows account installed it, "
                    "sign in as that one.")
        deadline = time.monotonic() + WAIT_SECONDS
        while state != web.OURS and time.monotonic() < deadline:
            time.sleep(0.5)
            key = key or read_key()     # written when the program first starts
            state = listening(port, key)
    if state == web.FREE:
        return f"The dashboard did not start within {int(WAIT_SECONDS)} seconds. Restart the PC and try again."
    if state != web.OURS and not key:
        return ("The access key could not be read, so nothing was opened. If FirewallMate was installed by "
                "a different Windows account, sign in as that account or run the installer again.")
    if state != web.OURS:
        return (f"Another program is using port {port} and could not prove that it is FirewallMate. "
                "Nothing was opened, and nothing was sent to it.\n\n"
                "Close that program, then use this shortcut again. Alerts are not affected.")
    show(web.ticket_url(key, port))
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
