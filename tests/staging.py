"""For the integration tests in front of a pretend Windows: the dashboard as a
process (Staged; the pretend Windows is staged_app.py), and state folders as
2.0.0 and 2.1.0 left them."""
import contextlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

import demo
from staged_app import Stage
from test_integration import NO_WINDOW, ROOT, Dashboard, free_port

HERE = Path(__file__).resolve().parent
LEFT = {version: json.loads((HERE / f"state_{version.replace('.', '_')}.json").read_text(encoding="utf-8"))["files"]
        for version in ("2.0.0", "2.1.0")}
OLD = LEFT["2.0.0"]
FOR_THE_AI = ("advisor.json", "claude-spend.json")
KEY = "k" * 43                      # an access key as 2.0.0 would have made it, and plainly no real one
OFF_IN_2_0_0 = "DemoGameServer-In"


def until(true, seconds: float = 20.0, what: str = ""):
    """What `true` returns, as soon as it is something. The limit is only for what never comes: on a PC
    that is short of memory everything takes several times as long, and that is no fault."""
    deadline = time.monotonic() + max(seconds, 60.0)
    while True:
        found = true()
        if found:
            return found
        assert time.monotonic() < deadline, f"not within {seconds} s: {what or true}"
        time.sleep(0.1)


class Staged(Dashboard):
    """The dashboard, in front of a pretend Windows."""

    def __init__(self, folder: Path, *args: str, script: str = "sentinel_app.py", port: int | None = None):
        self.folder, self.data, self.stage = folder, folder / "state", Stage(folder)
        self.data.mkdir(exist_ok=True)
        for name, first in (("snap.json", demo.build_snapshot()), ("rules.json", demo.DEMO_RULES)):
            if not (folder / name).exists():
                self.stage.write(name, first)
        self.port, self.key, self.script = port or free_port(), "", script
        self.base = f"http://127.0.0.1:{self.port}"
        self.env = dict(os.environ, ZTSENTINEL_DATA=str(self.data), APPDATA=str(folder / "appdata"),
                        PYTHONUNBUFFERED="1", PYTHONIOENCODING="utf-8")
        if script == "sentinel_app.py":
            args = ("--port", str(self.port), *args)
        with (folder / f"said-{script}.txt").open("ab") as said:
            self.proc = subprocess.Popen(
                [sys.executable, str(HERE / "staged_app.py"), str(folder), script, *args], env=self.env,
                cwd=str(ROOT), stdout=said, stderr=subprocess.STDOUT, creationflags=NO_WINDOW)

    def said(self) -> str:
        return (self.folder / f"said-{self.script}.txt").read_text(encoding="utf-8", errors="replace")

    def did(self, *what: str) -> list[dict]:
        with contextlib.suppress(FileNotFoundError):
            rows = (self.folder / "did.jsonl").read_text(encoding="utf-8").split("\n")[:-1]
            return [row for row in map(json.loads, rows) if not what or row["did"] in what]
        return []

    def state(self) -> dict:
        status, state = self.json("/api/state")
        assert status == 200
        return state

    def ready(self, seconds: float = 150.0) -> dict:
        """The state after the first check of this start."""
        def look():
            assert self.proc.poll() is None, f"it ended by itself:\n{self.said()}"
            with contextlib.suppress(OSError, ValueError):
                self.key = (self.data / "api.key").read_text(encoding="ascii").strip()
                state = self.state() if self.key else {}
                return state if state.get("ok") and state.get("pollCount") else None
        return until(look, seconds, "a first check")

    def checks(self, more: int = 1, seconds: float = 150.0) -> dict:
        """The state after so many more checks."""
        goal = self.state()["pollCount"] + more
        until(lambda: self.state()["pollCount"] >= goal, seconds, "another check")
        return self.state()

    def say(self, path: str, **body) -> tuple[int, dict]:
        return self.json(path, method="POST", body=body)

    def end(self) -> None:
        """As the Task Manager does it: at once, without a word."""
        self.proc.kill()
        self.proc.wait(15)


def leave(folder: Path, name: str, text: str) -> Path:
    path = folder / ("appdata/FirewallMate" if name in FOR_THE_AI else "state") / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    return path


def leave_2_0_0(folder: Path, **changed: dict) -> dict:
    return leave_old(folder, "2.0.0", **changed)


def leave_old(folder: Path, version: str, **changed: dict) -> dict:
    """The files of that version, used until an hour ago. Returns what they hold."""
    old = LEFT[version]
    then = time.time() - 3600
    held = {}
    for name, kept in {**old, "api.key": KEY}.items():
        text = re.sub(r"@(-?\d+)/(\d+)@", lambda m: str(int((then + int(m[1])) // int(m[2]))), kept)
        if name.endswith(".json"):
            data = {**json.loads(text), **changed.get(name.partition(".")[0], {})}
            held[name], text = data, json.dumps({**data, "from a later version": {"mode": "auto", "on": True}})
        leave(folder, name, text)
    held["history"] = [json.loads(line) for name in ("events.jsonl", "alerts.jsonl")
                       for line in old[name].splitlines()]
    (folder / "state").mkdir(exist_ok=True)
    Stage(folder).write("rules.json", [{**r, "enabled": r["name"] != OFF_IN_2_0_0} for r in demo.DEMO_RULES])
    return held


# -------------------- what a test may put on the stage
ANYDESK = ["C:\\Program Files\\AnyDesk\\AnyDesk.exe", 5, ["AnyDesk", "AnyDesk", "", "AnyDesk Software GmbH"]]
