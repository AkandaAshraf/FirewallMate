"""The real program, started as a real process, in front of a pretend Windows.

    python tests/staged_app.py STAGE sentinel_app.py --port 5123
    python tests/staged_app.py STAGE advisor.py

For the integration tests (see staging.py). The program itself has no switch for this: this
file puts the stand-ins in from outside, inside its own process, and then calls
the program's own main(). Everything else is real: arguments, state files, keys,
HTTP, pages, threads, and the way it is ended.

STAGE is a folder both sides write to: what the test puts there is what Windows
says, and `did.jsonl` is everything the program asked Windows to do, with times.
Three things stand in: PowerShell (`core._run`, where every start of it goes
through), the filtering platform, and the programs and connections Windows tells
about. As a backstop this process refuses to start any program, to load the
firewall's library, and to connect to anything but this PC, or to an Ollama
that may run on it.

A development tool. setup.ps1 does not install the tests folder.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent


class Stage:
    def __init__(self, folder: Path):
        self.folder = folder
        self._lock = threading.Lock()

    def read(self, name: str, default):
        for _ in range(50):
            try:
                return json.loads((self.folder / name).read_text(encoding="utf-8"))
            except FileNotFoundError:
                return default
            except (OSError, ValueError):       # the other side is writing it
                time.sleep(0.01)
        raise OSError(f"{name} on the stage cannot be read")

    def write(self, name: str, value) -> None:
        tmp = self.folder / f"{name}.{os.getpid()}.new"
        tmp.write_text(json.dumps(value), encoding="utf-8")
        for _ in range(50):
            try:
                os.replace(tmp, self.folder / name)
                return
            except OSError:
                time.sleep(0.01)
        raise OSError(f"{name} on the stage cannot be written")

    def did(self, what: str, **more) -> None:
        with self._lock, (self.folder / "did.jsonl").open("a", encoding="utf-8") as fh:
            fh.write(json.dumps({"at": time.time(), "did": what, **more}) + "\n")


class PretendPowerShell:
    """Answers the program's own scripts. `refuse.json` holds {"block": "what Windows says"}."""

    def __init__(self, stage: Stage):
        from ztmon import block, firewall, threat
        self.stage = stage
        self.scripts = {block._LIST: self.list, block._BLOCK: self.block, block._UNBLOCK: self.unblock,
                        firewall._LIST: self.rules, firewall._PROGRAMS: self.programs, firewall._SWITCH: self.switch,
                        threat._TOAST_SCRIPT: self.toast}

    def __call__(self, cmd, timeout, env, cwd=None, feed=None) -> subprocess.CompletedProcess:
        refuse = self.stage.read("refuse.json", {})
        if "-File" in cmd:
            name, answer = "look", lambda _: self.look("-IncludeFirewallRules" in cmd)
        else:
            answer = next((a for script, a in self.scripts.items() if cmd[-1].endswith(script)), None)
            if answer is None:
                self.stage.did("unknown", script=str(cmd[-1])[-400:])
                raise OSError("this script is not known to the pretend PowerShell")
            name = answer.__name__
            if name == "switch" and not (env or {}).get("ZTS_ON"):
                name = "limits"                     # the same script, only reading what the rule allows
        if refuse.get(name):
            self.stage.did(f"{name} refused")
            return subprocess.CompletedProcess(cmd, 1, "", refuse[name])
        return subprocess.CompletedProcess(cmd, 0, answer(env or {}), "")

    def look(self, rules: bool) -> str:
        self.stage.did("look", rules=rules, pid=os.getpid())
        time.sleep(self.stage.read("look-takes.json", 0))
        snap = self.stage.read("snap.json", {})
        snap.update(ts=datetime.now().astimezone().isoformat(), auditPass=rules, firewallRulesScanned=rules)
        self.stage.did("looked")
        return json.dumps(snap)

    def list(self, env) -> str:
        return json.dumps([{"ip": r["ip"], "rule": name, "enabled": True, "description": r["note"]}
                           for name, r in self.stage.read("blocks.json", {}).items()])

    def block(self, env) -> str:
        self.stage.did("block", ip=env["ZTS_IP"])
        self.stage.write("blocks.json", {**self.stage.read("blocks.json", {}),
                                         env["ZTS_RULE"]: {"ip": env["ZTS_IP"], "note": env["ZTS_NOTE"]}})
        return "ok"

    def unblock(self, env) -> str:
        self.stage.did("unblock", rule=env["ZTS_RULE"])
        self.stage.write("blocks.json", {name: r for name, r in self.stage.read("blocks.json", {}).items()
                                         if name not in (env["ZTS_RULE"], env["ZTS_OLD_RULE"])})
        return "ok"

    def rules(self, env) -> str:
        asked = "".join(env.get(f"ZTS_NAMES{n}", "") for n in range(9)).split("\t")
        return json.dumps([r for r in self.stage.read("rules.json", []) if r["enabled"] or r["name"] in asked])

    def programs(self, env) -> str:
        paths = "".join(env.get(f"ZTS_PATHS{n}", "") for n in range(9)).split("\t")
        return "\n".join(["started", *(f"{n} ok" for n, _ in enumerate(paths))])

    def switch(self, env) -> str:
        limits = "sha256:" + "0" * 64
        if not env.get("ZTS_ON"):
            return f"limits {limits}"
        self.stage.did("switch", name=env["ZTS_NAME"], on=env["ZTS_ON"] == "1")
        self.stage.write("rules.json", [{**r, "enabled": env["ZTS_ON"] == "1"} if r["name"] == env["ZTS_NAME"] else r
                                        for r in self.stage.read("rules.json", [])])
        return "ok"

    def toast(self, env) -> str:
        if not env.get("ZTS_TOAST_CHECK"):
            self.stage.did("toast", title=env["ZTS_TOAST_TITLE"], text=env["ZTS_TOAST_BODY"])
        return ""


class PretendPrograms:
    """What runs, for ztmon/remote.py. `programs.json`: number -> [file, start time, what the file says of itself]."""

    def __init__(self, stage: Stage):
        self.stage = stage

    def _all(self) -> dict[int, list]:
        return {int(pid): row for pid, row in self.stage.read("programs.json", {}).items()}

    def running(self) -> dict[int, str]:
        return {pid: row[0].rsplit("\\", 1)[-1] for pid, row in self._all().items()}

    def where(self, pid: int):
        row = self._all().get(pid)
        return (row[0], row[1]) if row else None

    def path(self, pid: int) -> str:
        return (self._all().get(pid) or [""])[0]

    def facts(self, path: str):
        from ztmon.remote import Facts
        return Facts(*next(row[2] for row in self._all().values() if row[0] == path))

    def stop_services(self, pids) -> None:
        self.stage.did("services", pids=sorted(pids))

    def end(self, pid: int, path: str, started: int) -> bool:
        self.stage.did("end", pid=pid, path=path)
        self.stage.write("programs.json", {p: row for p, row in self._all().items()
                                           if (p, row[0], row[1]) != (pid, path, started)})
        return True


def refuse_the_real_thing(stage: Stage) -> None:
    """The backstop. Nothing above should ever get this far."""
    def watch(event: str, args) -> None:
        wrong = (event in ("subprocess.Popen", "os.system", "os.startfile", "_winapi.CreateProcess")
                 or (event == "ctypes.dlopen" and "fwpuclnt" in str(args[0]).lower())
                 or (event == "socket.connect" and isinstance(args[1], tuple)
                     and (args[1][0] not in ("127.0.0.1", "localhost", "::1") or args[1][1] == 11434)))
        if wrong:
            stage.did("escaped", event=event, args=repr(args)[:300])
            raise PermissionError(f"staged_app.py refuses this: {event}")
    sys.addaudithook(watch)


def hold_a_write(stage: Stage) -> None:
    """`hold.json` names a state file: the next write of it stops half-way, for the test to end the process there."""
    from ztmon import core
    real = core.swap_in

    def swap_in(tmp: Path, path: Path) -> None:
        if path.name == stage.read("hold.json", None):
            text = tmp.read_bytes()
            tmp.write_bytes(text[:len(text) // 2])
            stage.did("half-written", file=path.name)
            time.sleep(600)
        real(tmp, path)
    core.swap_in = swap_in


def stage_dashboard(stage: Stage) -> None:
    from test_wfp import FakeDll

    import sentinel_app as app
    from ztmon import etw, threat, wfp

    # shown at once, not by a thread of its own: what a check has to tell is told when the check is over
    threat._toast_async = threat._toast_report

    class Filters(FakeDll):
        """The temporary blocks. Windows forgets them with the process, and so does this."""

        def FwpmFilterAdd0(self, *args):
            stage.did("filter", on=True)
            return super().FwpmFilterAdd0(*args)

        def FwpmFilterDeleteById0(self, *args):
            stage.did("filter", on=False)
            return super().FwpmFilterDeleteById0(*args)
    programs, dll = PretendPrograms(stage), Filters()
    wfp._library = lambda: dll
    etw._image = programs.path
    app.tools._windows = programs

    def hear() -> None:
        """Connections as Windows would tell them: a line in `heard.jsonl` each."""
        told = 0
        while True:
            try:
                lines = (stage.folder / "heard.jsonl").read_text(encoding="utf-8").split("\n")[:-1]
            except OSError:
                lines = []
            for line in lines[told:]:
                app._heard(*json.loads(line))
            told = max(told, len(lines))
            time.sleep(0.05)

    def start() -> bool:
        app.listener.problem = None
        threading.Thread(target=hear, name="pretend-events", daemon=True).start()
        return True
    app.listener.start, app.listener.stop = start, lambda: None

    def fetch() -> str:
        stage.did("fetch")
        return "nothing goes online from the stage"
    app._start_fetching = fetch


def main() -> None:
    stage, script = Stage(Path(sys.argv[1])), sys.argv[2]
    sys.argv = sys.argv[2:]
    sys.path[:0] = [str(HERE.parent), str(HERE)]
    refuse_the_real_thing(stage)
    from ztmon import claude_api, core
    if Path(os.environ["ZTSENTINEL_DATA"]) != core.DATA or not claude_api.FOLDER.is_relative_to(stage.folder):
        sys.exit("refusing to start: the program does not use the folders of the test")
    core._run = PretendPowerShell(stage)
    hold_a_write(stage)
    if script == "advisor.py":
        import advisor
        claude_api.URL = stage.read("claude.json", "http://127.0.0.1:9/nothing-is-here")
        advisor._ollama_models = lambda: None
        advisor.PRESETS["ollama"]["url"] = "http://127.0.0.1:9/nothing-is-here"
        sys.exit(advisor.main())
    stage_dashboard(stage)
    import sentinel_app
    sentinel_app.main()


if __name__ == "__main__":
    main()
