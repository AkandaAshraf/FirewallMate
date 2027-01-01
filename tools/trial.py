"""Try this version beside the installed one, on this PC's real connections.

Double-click Trial.cmd, or:

    .venv\\Scripts\\python.exe tools\\trial.py            # start it, or open it if it runs
    .venv\\Scripts\\python.exe tools\\trial.py --stop     # stop it and show what was measured
    .venv\\Scripts\\python.exe tools\\trial.py --report   # what was measured so far
    .venv\\Scripts\\python.exe tools\\trial.py --check    # is everything ready? starts nothing

Windows asks once for administrator rights, for Python: seeing every connection
needs them. The trial has its own port, its own folder and its own settings for
the AI, which starts switched off. It shows no Windows notifications, and it
refuses to change Windows Firewall rules, because the installed copy would not
know about that. A temporary block can still be made, by your click only.

It runs code from this folder with administrator rights, again on every look at
the PC. Any program running as you can change this folder, and would then have
those rights too. So use it on a spare PC, or for a short while only; the
installed program runs from a folder that only administrators can change. It
stops by itself after a day, when you sign out, or when the PC restarts. Start
it again to go on.
"""
from __future__ import annotations

import argparse
import ctypes
import json
import os
import secrets
import subprocess
import sys
import threading
import time
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PORT = 5455
FOLDER = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "FirewallMate-trial"
LONGEST = 86400.0             # it runs code that other programs of the account can change: no longer than that
_NO_WINDOW = 0x08000000


def _prepare(folder: Path) -> None:
    """Choose the trial's own state folder. Must come before the program is imported."""
    folder.mkdir(parents=True, exist_ok=True)
    os.environ["ZTSENTINEL_DATA"] = str(folder)
    if str(ROOT) not in sys.path:
        sys.path.insert(0, str(ROOT))
    from ztmon import core
    if folder != core.DATA:
        sys.exit("This is not a checkout: the trial only runs from the project's folder.")


# ------------------------------------------------------------ with administrator rights
def serve(folder: Path, port: int, longest: float = LONGEST) -> None:
    _prepare(folder)
    import sentinel_app
    from ztmon import measure
    trial = sentinel_app.trial = measure.Trial()
    stop = folder / "stop"
    began = time.monotonic()

    def sample() -> None:
        ear = sentinel_app.listener
        trial.sample(ear.problem is None, ear.skipped + ear.failed + ear.lost)

    def watch() -> None:
        sampled = time.monotonic()
        while time.monotonic() - began < longest and not stop.exists():
            time.sleep(1.0)
            if time.monotonic() - sampled >= measure.SAMPLE_EVERY:
                sampled = time.monotonic()
                sample()
        sample()
        sentinel_app.proof.cancel()
        sentinel_app.responder.blocks.close()
        sentinel_app.connections.save(always=True)
        sentinel_app.listener.stop()
        os._exit(0)

    stop.unlink(missing_ok=True)
    threading.Thread(target=watch, name="trial", daemon=True).start()
    sys.argv = ["sentinel_app.py", "--port", str(port), "--no-notify"]
    sentinel_app.main()


# ----------------------------------------------------------- without administrator rights
def _state(port: int) -> str:
    """free, ours or stranger: what is on the port."""
    from ztmon import web
    try:
        key = web.key_path().read_text(encoding="ascii").strip()
    except OSError:
        key = ""
    return web.challenge(port, key or secrets.token_urlsafe(32))        # an answer to the empty key proves nothing


def _elevate(folder: Path, port: int) -> bool:
    # -E and -s, as in setup.ps1: with administrator rights, Python takes nothing from the user's settings
    args = subprocess.list2cmdline(["-E", "-s", str(Path(__file__).resolve()), "--serve", str(folder),
                                    "--port", str(port)])
    return ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, args, str(ROOT), 0) > 32


def _start_ai(folder: Path, port: int) -> None:
    """The AI helper for the trial, as an ordinary program. Off until you choose an AI on its page."""
    config = folder / "advisor.json"
    if not config.exists():
        config.write_text(json.dumps({"enabled": False, "port": port}), encoding="utf-8")
    with open(folder / "advisor.log", "a", encoding="utf-8") as log:
        subprocess.Popen([sys.executable, str(ROOT / "advisor.py"), "--config", str(config), "--while",
                          str(folder / "run")], cwd=ROOT, stdout=log, stderr=log, stdin=subprocess.DEVNULL,
                         creationflags=_NO_WINDOW)


def _open(port: int) -> None:
    from ztmon import web
    webbrowser.open(web.ticket_url(web.load_or_create_key(), port))


def check(port: int) -> list[str]:
    """What would keep the trial from starting."""
    from ztmon import web
    problems = []
    if sys.platform != "win32":
        problems.append("it needs Windows")
    if _state(port) == web.STRANGER:
        problems.append(f"another program is using port {port}; choose another with --port")
    if not (ROOT / "ztmon" / "collect.ps1").is_file():
        problems.append("the project's files are not complete")
    return problems


def start(folder: Path, port: int) -> int:
    from ztmon import web
    if _state(port) == web.OURS:
        print("The trial is already running. Opening its page.")
        _open(port)
        return 0
    problems = check(port)
    if problems:
        print("The trial was not started: " + "; ".join(problems) + ".")
        return 1
    # Made here, without administrator rights, so that this side can read it too
    web.load_or_create_key()
    print("Starting the trial. Windows now asks once for administrator rights, for Python.\n"
          "While it runs, any program of yours that changes this folder gets those rights too.\n"
          "Best on a spare PC; stop it when you have seen enough.")
    # A new word for each run: an AI helper left over from an earlier one stops
    (folder / "run").write_text(secrets.token_hex(8), encoding="ascii")
    if not _elevate(folder, port):
        print("Not started: administrator rights were not given. Nothing was changed.")
        return 1
    end = time.monotonic() + 60
    while _state(port) != web.OURS:
        if time.monotonic() > end:
            print("The trial did not answer within a minute. Run this again to look once more.")
            return 1
        time.sleep(0.5)
    _start_ai(folder, port)
    _open(port)
    print(f"The trial is running on http://127.0.0.1:{port}, beside your installed copy.\n"
          "On its page, mark each alert Right or False alarm. To stop it and see the numbers, run:\n"
          "  Trial.cmd --stop")
    return 0


def show(folder: Path) -> int:
    from ztmon import measure
    try:
        text = measure.report(json.loads((folder / "trial.json").read_text(encoding="utf-8")))
    except (OSError, ValueError, KeyError, TypeError):
        print("Nothing has been measured yet.")
        return 1
    (folder / "report.txt").write_text(text + "\n", encoding="utf-8")
    print(text)
    print(f"\nSaved in {folder / 'report.txt'}")
    return 0


def stop(folder: Path, port: int) -> int:
    from ztmon import web
    if _state(port) != web.OURS:
        print("The trial is not running.\n")
        return show(folder)
    (folder / "run").write_text("over", encoding="ascii")
    (folder / "stop").write_text("stop", encoding="ascii")
    end = time.monotonic() + 20
    while _state(port) == web.OURS and time.monotonic() < end:
        time.sleep(0.3)
    if _state(port) == web.OURS:
        print("The trial has not stopped yet. Try again in a moment.")
        return 1
    print("The trial has stopped. Its temporary blocks, if any, are lifted.\n")
    return show(folder)


def main() -> int:
    ap = argparse.ArgumentParser(description="Try this version beside the installed one")
    what = ap.add_mutually_exclusive_group()
    what.add_argument("--stop", action="store_true", help="stop it and show what was measured")
    what.add_argument("--report", action="store_true", help="what was measured so far")
    what.add_argument("--check", action="store_true", help="say whether it could start; starts nothing")
    what.add_argument("--serve", metavar="FOLDER", help=argparse.SUPPRESS)
    ap.add_argument("--port", type=int, default=PORT)
    args = ap.parse_args()
    if args.port in (5055, 5056):
        ap.error("that port belongs to the installed copy")
    if args.serve:
        serve(Path(args.serve), args.port)
        return 0
    _prepare(FOLDER)
    if args.check:
        problems = check(args.port)
        print("Not ready: " + "; ".join(problems) if problems else "Ready. Nothing was started.")
        return 1 if problems else 0
    if args.report:
        return show(FOLDER)
    return stop(FOLDER, args.port) if args.stop else start(FOLDER, args.port)


if __name__ == "__main__":
    sys.stdout.reconfigure(errors="backslashreplace")       # type: ignore[union-attr]
    sys.exit(main())
