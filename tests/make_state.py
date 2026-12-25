"""How tests/state_2_0_0.json and state_2_1_0.json were made: the state folder as that version leaves it.

    git archive v2.1.0 | tar -x -C SOMEWHERE
    python tests/make_state.py SOMEWHERE 2.1.0

The files are written by the real old program, imported from SOMEWHERE, with
the demo's invented PC and a pretend Windows. So what an update has to read is
what that version writes, and not what somebody remembers of it. Times are kept as
@seconds@ from the moment it was made; test_integration_update.py puts them back.
Not here, because they belong to one Windows account: the access key and the
Claude API key.
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent


def make(source: Path, folder: Path, version: str) -> dict[str, str]:
    os.environ["ZTSENTINEL_DATA"] = str(folder / "state")
    os.environ["APPDATA"] = str(folder)
    sys.path[:0] = [str(source), str(source / "tests")]
    import demo

    import advisor
    import sentinel_app as app
    from ztmon import claude_api, core, firewall, threat, web
    assert Path(core.__file__).is_relative_to(source)
    assert version in (source / "docs/release-notes.md").read_text("utf-8")

    rules = [dict(r) for r in demo.DEMO_RULES]

    def pretend(script, values=None, timeout=30):
        values = values or {}
        if script == firewall._SWITCH and "ZTS_ON" not in values:       # from 2.1.0 on it reads the rule first
            return subprocess.CompletedProcess([], 0, "limits sha256:" + "0" * 64, "")
        if script == firewall._SWITCH:
            next(r for r in rules if r["name"] == values["ZTS_NAME"])["enabled"] = values["ZTS_ON"] == "1"
        said = json.dumps(rules) if script == firewall._LIST else "ok"
        return subprocess.CompletedProcess([], 0, said, "")
    firewall.run_powershell = threat.run_powershell = app.blocker.run_powershell = pretend
    app.detector.notify = False

    client, host = app.app.test_client(), {"Host": "127.0.0.1:5055"}
    host[web.HEADER] = web.protect(app.app, 5055)

    def say(path, **body):
        got = client.post(path, json=body, headers=host)
        assert got.status_code == 200, (path, got.get_data(as_text=True))
        return got.get_json()
    if version != "2.0.0":
        what_came_with_2_1_0(app, folder, say)
    for event in demo.history_events():
        core.append_event(event)
    snap = core.normalise_snapshot(demo.build_snapshot())
    app.poller._snapshot = snap
    say("/api/allowlist", action="add", bucket="users", value=f"{demo.HOST}\\sam".lower())
    say("/api/allowlist", action="add", bucket="ips", value=demo.PEER_WEB)
    say("/api/allowlist", action="add", bucket="vpns", value="tailscale")
    app._on_snapshot(snap)
    for kept in (app.detector.baseline, app.connections):       # it has run for a while, and learned what is normal
        kept.started, kept._dirty = time.time() - 20 * 86400, True
    app.detector.baseline.save()
    say("/api/allowlist", action="add", bucket="own", value=f"{demo.HOST}\\sam|{demo.LAN_PEER}".lower())
    batch = app.connections.next_batch()
    app.connections.answered(batch["id"], [{"n": g["n"], "verdict": "safe", "why": "an ordinary web server"}
                                           for g in batch["groups"]], "Codex")
    say("/api/firewall", action="off", name="DemoGameServer-In")
    app.responder.tested(True, (True, "Windows Firewall is on."))
    app.responder.mode = "auto"
    case = app.responder.next_case()
    app.responder.taken(case["id"])
    app.responder._spared[demo.LAN_PEER] = app.responder._clock()
    app.responder._save()
    app.connections.save(always=True)
    advisor.write_config("claude-api", backup="ollama")
    ledger = claude_api.Ledger()
    ledger.set_limits()
    with ledger._alone():
        data = ledger._read()
        data["hours"][str(int(time.time() // 3600))] = 2 * claude_api.DOLLAR
        ledger._write(data)
    found = {p.name: p.read_text("utf-8") for p in [*(folder / "state").iterdir(), *claude_api.FOLDER.iterdir()]
             if p.suffix in (".json", ".jsonl")}
    return found


def what_came_with_2_1_0(app, folder: Path, say) -> None:
    from staged_app import PretendPrograms, Stage

    from ztmon import makers

    def facts(path: str, pid: int) -> dict:
        said = {"signature": makers.VALID, "signer": "Example Software Ltd", "company": "Example Software Ltd",
                "product": "Example Program", "path": makers.shown(path)}
        return {**dict.fromkeys(makers.FIELDS, ""), **said}
    app.programs.path = lambda pid: f"C:\\Program Files\\Example\\program{pid}.exe"
    app.connections._look = facts
    app._start_fetching = lambda: "nothing is downloaded here"
    say("/api/check-after", seconds=10)
    say("/api/lists/choose", on=True, at="12:00")
    stage = Stage(folder)
    stage.write("programs.json", {77: ["C:\\Program Files\\AnyDesk\\AnyDesk.exe", 5, ["AnyDesk", "AnyDesk", "", ""]]})
    app.tools._windows = PretendPrograms(stage)
    app.tools.scan()
    say("/api/remote", action="stop", tool="anydesk", sure=True)
    say("/api/remote", action="read", tool="anydesk")


def with_ages(text: str, now: float) -> str:
    """1767225600.5 -> "@-12.5@", and the numbers of days and hours that are stored as such."""
    def age(match: re.Match) -> str:
        value = float(match.group())
        for unit in (1, 3600, 86400):
            if abs(value * unit - now) < 90 * 86400:
                return f"@{round(value * unit - now)}/{unit}@"
        return match.group()
    return re.sub(r"(?<![\w.:-])\d{5,10}(?:\.\d+)?(?![\w.:-])", age, text)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as made:
        began = time.time()
        files = make(Path(sys.argv[1]).resolve(), Path(made), sys.argv[2])
    target = HERE / f"state_{sys.argv[2].replace('.', '_')}.json"
    target.write_text(json.dumps({"made": time.strftime("%Y-%m-%d"), "files": {
        name: with_ages(text, began) for name, text in sorted(files.items())}}, indent=1), "utf-8", newline="\n")
