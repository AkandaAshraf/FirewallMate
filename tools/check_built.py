"""Build what the installer would install, start it from there, and see that it answers.

    python tools/check_built.py [--iscc PATH\\TO\\ISCC.exe] [--downloads DIR]

local_ci.py runs this for every commit. The other tests start the program with
the Python of the checkout; this one starts it with the Python it comes with,
in the layout it is installed in, where a file or package that was left out
shows. With Inno Setup's compiler it makes the installer too, but never runs it.

Nothing is installed: everything goes in a temporary folder, and the programs
get spare ports and a state folder there. An installed copy is not touched. The
first time it fetches Python and the packages, each by its SHA-256, and keeps
them in --downloads.
"""
from __future__ import annotations

import argparse
import csv
import ctypes
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_installer
import build_release
import local_ci

from ztmon import again

NO_WINDOW = 0x08000000
PATIENCE = 300          # seconds for the first look at the PC, on a busy one
PROGRAMS = {"sentinel_app.py": ("/api/state", ["--no-notify"]), "sessions_app.py": ("/api/sessions", [])}


def check(what: str, fine: object) -> None:
    if not fine:
        raise SystemExit(f"FAILED: {what}")
    print(f"ok: {what}", flush=True)


def packages(downloads: Path) -> Path:
    """The packages for the bundled Python, fetched again only when requirements.txt or that Python changed."""
    pinned = (build_release.ROOT / "requirements.txt").read_bytes() + build_installer.PYTHON_SHORT.encode()
    folder = downloads / f"packages-{hashlib.sha256(pinned).hexdigest()[:16]}"
    if not folder.is_dir():
        new = folder.with_name(f"{folder.name}.new")
        shutil.rmtree(new, ignore_errors=True)
        build_installer.pip("download", "--index-url", build_installer.PYPI, "--dest", str(new))
        new.rename(folder)      # only now, so that half of them never pass for all
    return folder


def not_there(stage: Path) -> list[str]:
    """What a package lists as a file of its own and the installer would not install."""
    site = stage / "python" / "Lib" / "site-packages"
    return [row[0] for record in sorted(site.glob("*.dist-info/RECORD"))
            for row in csv.reader(record.read_text(encoding="utf-8").splitlines()) if not (site / row[0]).is_file()]


def python_in(stage: Path) -> str:
    return str(stage / "python" / "python.exe")


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        again.ask(lambda: sock.bind(("127.0.0.1", 0)))
        return sock.getsockname()[1]


def ask(port: int, path: str, key: str = "") -> tuple[int, str]:
    request = urllib.request.Request(f"http://127.0.0.1:{port}{path}", headers={"X-ZTS-Key": key} if key else {})
    try:
        with again.opener(urllib.request.ProxyHandler({})).open(request, timeout=60) as reply:
            return reply.status, reply.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8", "replace")


class Program:
    """One of the dashboards, started the way its task starts it (ztmon/install.py)."""

    def __init__(self, stage: Path, name: str, work: Path) -> None:
        self.name, self.port, self.state = name, free_port(), work / "state"
        self.path, more = PROGRAMS[name]
        self.log = work / f"{name}.txt"
        env = {**os.environ, "ZTSENTINEL_DATA": str(self.state), "APPDATA": str(work / "appdata")}
        # On a slow PC it would look for new patterns before this is over. Nothing goes online from here.
        self.state.mkdir(exist_ok=True)
        (self.state / "settings.json").write_text('{"patternsDaily": false}', encoding="utf-8")
        with self.log.open("wb") as log:
            self.process = subprocess.Popen(
                [python_in(stage), "-E", "-s", str(stage / name), "--port", str(self.port), *more],
                cwd=stage, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                creationflags=NO_WINDOW)
        self.job = local_ci.Job()                           # with the PowerShell that looks at the PC for it
        self.job.add(int(self.process._handle))             # type: ignore[attr-defined,unused-ignore]

    def first_answer(self) -> dict:
        """What the page shows once it has looked at the PC. Fails if that never comes."""
        end, last = time.monotonic() + PATIENCE, "no answer"
        while time.monotonic() < end and self.process.poll() is None:
            try:
                key = (self.state / "api.key").read_text(encoding="ascii").strip()
                code, body = ask(self.port, self.path, key)
                state = json.loads(body)
                if code == 200 and state.get("ok"):
                    return state
                last = str(state.get("fatal") or f"HTTP {code}")
            except (OSError, ValueError) as exc:
                last = repr(exc)
            time.sleep(1)
        said = self.log.read_text(encoding="utf-8", errors="replace")[-3000:]
        raise SystemExit(f"FAILED: {self.name} never showed this PC ({last}). It said:\n{said}")


def try_out(stage: Path, work: Path) -> None:
    running: list[Program] = []
    try:
        for name in PROGRAMS:
            running.append(Program(stage, name, work))
        for one in running:
            state = one.first_answer()
            check(f"{one.name} answers with what it sees, from the built folder", True)
            code, page = ask(one.port, "/")
            check(f"{one.name}: the page without the key is locked", code == 401 and "locked" in page)
            check(f"{one.name}: so is what it knows, without a key and with a wrong one",
                  [ask(one.port, one.path, key)[0] for key in ("", "wrong" * 9)] == [401, 401])
            if one.name == "sentinel_app.py":
                check("it says the version it was built as", state.get("version") == build_release.version())
                lists = subprocess.run(
                    [python_in(stage), "-E", "-s", str(stage / "fetch_lists.py"), "--port", str(one.port)], cwd=stage,
                    env={**os.environ, "ZTSENTINEL_DATA": str(one.state)}, stdin=subprocess.DEVNULL,
                    capture_output=True, encoding="utf-8", errors="replace", timeout=120, check=False,
                    creationflags=NO_WINDOW)
                check("the part that downloads lists gets in with its own key and is told to do nothing",
                      lists.returncode == 0 and "Nothing is wanted" in lists.stdout)
    finally:
        for one in running:
            one.job.close()
            one.process.wait()


def main() -> None:
    parser = argparse.ArgumentParser(description="Try the program as the installer would install it")
    parser.add_argument("--iscc", type=Path, help="Inno Setup's command-line compiler, to make the installer too")
    parser.add_argument("--downloads", type=Path, default=build_release.ROOT / "build" / "downloads")
    args = parser.parse_args()
    if ctypes.windll.shell32.IsUserAnAdmin():               # type: ignore[attr-defined,unused-ignore]
        raise SystemExit("not as administrator: there the program would act on the real firewall")
    work = Path(tempfile.mkdtemp(prefix="fm-built-"))
    try:
        licence = args.iscc.parent / "license.txt" if args.iscc else None
        stage = build_installer.stage(work / "stage", args.downloads, licence, packages(args.downloads))
        check("the files for the installer are put together", True)
        missing = not_there(stage)
        check(" ".join(["every file that a package lists is there", *missing[:5]]), not missing)
        if args.iscc:
            made = build_installer.compile_setup(args.iscc.resolve(), stage, work / "out")
            check("Inno Setup makes the installer", made.stat().st_size > 5_000_000)
        try_out(stage, work)
    finally:
        local_ci.delete(work)


if __name__ == "__main__":
    sys.stdout.reconfigure(errors="backslashreplace")       # type: ignore[union-attr]
    main()
