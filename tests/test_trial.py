"""The trial run: what it measures, what it leaves alone, and how it starts and stops."""
import importlib.util
import inspect
import json
import subprocess
import sys
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

import advisor
from ztmon import measure

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("trial", ROOT / "tools" / "trial.py")
trial = importlib.util.module_from_spec(spec)
spec.loader.exec_module(trial)


class Pretend:
    cpu, complete, used = 0.0, True, 50 * 1024 * 1024

    def seconds(self):
        return self.cpu

    def memory(self):
        return self.used


def event(key, severity="warning", kind="zt-inbound", **more):
    return {"key": key, "severity": severity, "kind": kind, "title": f"{key} did it", "source": "203.0.113.45", **more}


@pytest.fixture
def run(tmp_path):
    class Run:
        now, usage = 0.0, Pretend()

        def __init__(self):
            self.usage.cpu = 0.0
            self.begin()

        def begin(self):
            self.t = measure.Trial(tmp_path / "trial.json", self.usage, clock=lambda: 1000.0, ticks=lambda: self.now)

        def on(self, seconds, cpu=0.0, live=True, skipped=0):
            self.now += seconds
            self.usage.cpu += cpu
            self.t.sample(live, skipped)
    return Run()


def test_an_alert_counts_once_and_its_mark_is_kept(run):
    for new in (True, False, True):
        run.t.events([event("fail:203.0.113.45", new=new), event("b", "info"), {"key": 5, "severity": "warning"}])
    run.t.mark("fail:203.0.113.45", "false")
    run.on(86400)
    run.begin()
    assert run.t.marks_for([event("fail:203.0.113.45"), event("b"), {}]) == {"fail:203.0.113.45": "false"}
    text = measure.report(run.t.data, 8)
    assert "1 in all; 1 marked false, 0 marked right, 0 not judged" in text and "false alarms a day: 1.0" in text


def test_what_was_not_judged_is_not_called_right(run):
    run.t.events([event("a"), event("b"), event("c")])
    run.t.mark("a", "false")
    run.t.mark("b", "right")
    run.on(2 * 86400)
    assert "false alarms a day: 0.5 (up to 1.0 if everything not judged was false)" in measure.report(run.t.data, 8)


def test_load_is_measured_over_the_time_it_ran(run):
    run.on(1800, cpu=36, skipped=5)
    run.usage.used *= 3
    run.on(1800, cpu=36, live=False, skipped=7)
    run.now += 99999                        # the time between two runs does not count
    run.begin()
    text = measure.report(run.t.data, 8)
    assert "Watched for 1.0 hours" in text and "0.25% of this PC (2.0% of one of its 8" in text
    assert "100 MB on average, 150 MB at most" in text and "live 50% of the time; 7 events" in text
    assert "too short for a figure per day" in text


def test_neither_the_file_nor_the_report_names_anybody(run):
    run.t.events([event("fail:203.0.113.45")])
    run.on(3600)
    assert "203.0.113" not in run.t.path.read_text(encoding="utf-8") + measure.report(run.t.data)


@pytest.mark.parametrize("key,mark", [("a", "maybe"), ("a", None), ("unknown", "right"), (5, "right")])
def test_only_known_marks_on_known_alerts(run, key, mark):
    run.t.events([event("a")])
    with pytest.raises(ValueError):
        run.t.mark(key, mark)


def test_a_flood_is_counted_but_not_listed(run, monkeypatch):
    monkeypatch.setattr(measure, "MAX_ALARMS", 3)
    run.t.events([event(str(n)) for n in range(10)])
    run.on(3600)
    assert "and 7 more that did not fit" in measure.report(run.t.data)


def test_nothing_measured_yet(run):
    assert "not run long enough" in measure.report(run.t.data)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows adds up the time")
def test_the_programs_it_starts_are_counted():
    code = ("import subprocess, sys; from ztmon import measure; u = measure.Usage(); a = u.seconds();"
            "subprocess.run([sys.executable, '-c', 'import time\\nwhile time.process_time() < 0.6: pass']);"
            "print(u.complete, u.seconds() - a > 0.5, u.memory() > 1e6)")
    done = subprocess.run([sys.executable, "-c", code], cwd=ROOT, capture_output=True, encoding="utf-8",
                          errors="replace", timeout=60, check=True)
    assert done.stdout.split() == ["True", "True", "True"]


# ---------------------------------------------------------------------------- the dashboard
def test_a_trial_marks_alerts_and_leaves_windows_firewall_alone(sentinel, monkeypatch, run):
    import sentinel_app
    client, headers = sentinel

    def post(path, **body):
        return client.post(path, json=body, headers=headers)
    assert post("/api/trial/mark", key="a", mark="right").status_code == 404
    assert client.get("/api/state", headers=headers).get_json()["trial"] is None

    def never(*args, **kwargs):
        raise AssertionError("a trial reached Windows Firewall")
    for name in ("block", "unblock"):
        monkeypatch.setattr(sentinel_app.blocker, name, never)
    for name in ("switch_off", "switch_on"):
        monkeypatch.setattr(sentinel_app.firewall, name, never)
    monkeypatch.setattr(sentinel_app, "trial", run.t)
    run.t.events([event("a")])
    monkeypatch.setattr(sentinel_app, "_latest_events", [event("a")])
    assert post("/api/trial/mark", key="a", mark="false").status_code == 200
    assert post("/api/trial/mark", key="zzz", mark="false").status_code == 400
    assert client.get("/api/state", headers=headers).get_json()["trial"] == {"hours": 0.0, "marks": {"a": "false"}}
    for action in ("block", "unblock"):
        assert post("/api/block", action=action, ip="203.0.113.45").status_code == 409
    for action in ("off", "on"):
        assert post("/api/firewall", action=action, name="x").status_code == 409


# ------------------------------------------------------------------------ starting and stopping
@pytest.fixture
def starter(monkeypatch, tmp_path):
    from ztmon import web

    class Starter:
        port, elevated, opened, ai, agree = [web.FREE], [], [], [], True
    s = Starter()
    s.port, s.elevated, s.opened, s.ai = [web.FREE], [], [], []

    def elevate(folder, port):
        s.elevated.append(port)
        if s.agree:
            s.port[0] = web.OURS
        return s.agree
    monkeypatch.setattr(trial.sys, "platform", "win32")
    monkeypatch.setattr(trial, "_state", lambda port: s.port[0])
    monkeypatch.setattr(trial, "_elevate", elevate)
    monkeypatch.setattr(trial, "_open", s.opened.append)
    monkeypatch.setattr(trial, "_start_ai", lambda folder, port: s.ai.append(port))
    return s


def test_it_asks_once_and_opens_the_page(starter, tmp_path):
    assert trial.start(tmp_path, 5455) == 0
    first = (tmp_path / "run").read_text(encoding="utf-8")
    assert (starter.elevated, starter.opened, starter.ai) == ([5455], [5455], [5455])
    assert trial.start(tmp_path, 5455) == 0             # a second click only opens it
    assert (starter.elevated, starter.opened) == ([5455], [5455, 5455])
    assert (tmp_path / "run").read_text(encoding="utf-8") == first


def test_a_no_to_windows_changes_nothing(starter, tmp_path, capsys):
    starter.agree = False
    assert trial.start(tmp_path, 5455) == 1 and starter.opened == [] and starter.ai == []
    assert "Nothing was changed" in capsys.readouterr().out


def test_with_administrator_rights_python_ignores_the_users_settings(monkeypatch, tmp_path):
    asked = []

    class Shell:
        def ShellExecuteW(self, *args):
            asked.append(args)
            return 42
    monkeypatch.setattr(trial.ctypes, "windll", type("W", (), {"shell32": Shell()}), raising=False)
    assert trial._elevate(tmp_path, 5455)
    assert asked[0][1] == "runas" and asked[0][3].startswith("-E -s ")


def test_a_port_in_use_is_said_before_windows_asks(starter, tmp_path, capsys):
    from ztmon import web
    starter.port[0] = web.STRANGER
    assert trial.start(tmp_path, 5455) == 1 and starter.elevated == []
    assert "another program" in capsys.readouterr().out


def test_stopping_shows_the_numbers(starter, tmp_path, monkeypatch, capsys, run):
    from ztmon import web
    run.on(3600)
    starter.port[0] = web.OURS
    monkeypatch.setattr(trial.time, "sleep", lambda s: starter.port.__setitem__(0, web.FREE))
    assert trial.stop(tmp_path, 5455) == 0 and (tmp_path / "stop").exists()
    assert (tmp_path / "run").read_text(encoding="utf-8") == "over"
    assert "Watched for 1.0 hours" in capsys.readouterr().out
    assert "Watched" in (tmp_path / "report.txt").read_text(encoding="utf-8")


def test_the_installed_copys_ports_are_refused(monkeypatch):
    for port in ("5055", "5056"):
        monkeypatch.setattr("sys.argv", ["trial.py", "--port", port])
        with pytest.raises(SystemExit):
            trial.main()


def test_without_a_key_nothing_on_the_port_is_taken_for_the_trial(monkeypatch, tmp_path):
    from stand_in import Stranger, http, nonce_of

    from ztmon import web
    monkeypatch.setattr(web, "key_path", lambda: tmp_path / "none")
    listener = Stranger(lambda req: http("200 OK", web.hello_answer("", listener.port, nonce_of(req))))
    try:
        assert trial._state(listener.port) == web.STRANGER
        (tmp_path / "none").write_text("", encoding="ascii")
        assert trial._state(listener.port) == web.STRANGER
    finally:
        listener.close()


def test_the_ai_helper_ends_with_the_trial(monkeypatch, tmp_path):
    word, rounds = tmp_path / "run", []

    def tick(self, now):
        rounds.append(1)
        if len(rounds) == 3:
            word.write_text("another run", encoding="utf-8")
        return 0.0
    monkeypatch.setattr(advisor.Loop, "tick", tick)
    word.write_text("this run", encoding="utf-8")
    advisor.run(dict(advisor.DEFAULTS), word)
    assert len(rounds) == 3
    advisor.run(dict(advisor.DEFAULTS), tmp_path / "missing")
    assert len(rounds) == 3


def test_the_helper_uses_the_trials_own_settings(monkeypatch, tmp_path):
    mine, trials = tmp_path / "mine.json", tmp_path / "advisor.json"
    monkeypatch.setattr(advisor, "CONFIG_PATH", mine)
    monkeypatch.setattr(advisor, "run", lambda cfg, while_, *more: rounds.append(cfg))
    rounds: list = []
    trials.write_text(json.dumps({"enabled": False, "port": 5455}), encoding="utf-8")
    monkeypatch.setattr("sys.argv", ["advisor.py", "--config", str(trials)])
    assert advisor.main() == 0
    assert rounds[0]["port"] == 5455 and rounds[0]["enabled"] is False and not mine.exists()


def test_it_ends_after_a_day_at_most(monkeypatch, tmp_path):
    """It runs with administrator rights out of a folder that any program of the account can change."""
    assert inspect.signature(trial.serve).parameters["longest"].default == trial.LONGEST <= 86400
    for file in ("CONTRIBUTING.md", "tools/trial.py"):
        assert "after a day" in " ".join((ROOT / file).read_text(encoding="utf-8").split())
    ended, over = [], threading.Event()

    def leave(code):
        ended.append(code)
        over.set()
    nothing = SimpleNamespace(cancel=lambda: None, close=lambda: None, save=lambda always: None, stop=lambda: None,
                              problem=None, skipped=0, failed=0, lost=0)
    monkeypatch.setitem(sys.modules, "sentinel_app", SimpleNamespace(
        proof=nothing, responder=SimpleNamespace(blocks=nothing), connections=nothing, listener=nothing,
        main=lambda: over.wait(60)))
    monkeypatch.setattr(measure.core, "DATA", tmp_path)
    monkeypatch.setattr(trial, "_prepare", lambda folder: None)
    monkeypatch.setattr(trial.os, "_exit", leave)
    monkeypatch.setattr(sys, "argv", ["trial"])
    trial.serve(tmp_path, 5455, longest=0.2)
    assert ended == [0]


def test_it_is_not_part_of_the_release():
    text = (ROOT / "tools" / "build_release.py").read_text(encoding="utf-8")
    assert "Trial.cmd" not in text and "trial" not in text


@pytest.mark.parametrize("change", [
    {"alarms": []}, {"alarms": {"a": 1}},
    {"alarms": {"a": {"kind": "x", "severity": "info", "again": "x", "mark": None}}},
    {"counts": []}, {"counts": {"a": "x"}}, {"salt": 5}, {"cpu": "x"}, {"watched": -1}, {"began": "x"},
    {"wholeCpu": 1}])
def test_a_damaged_file_starts_a_new_count_instead_of_an_error(tmp_path, change):
    path = tmp_path / "trial.json"
    good = measure.Trial(path)
    good.count("blocks")
    good.events([{"key": "k", "severity": "warning", "kind": "x"}])
    good.save()
    assert measure.Trial(path).data["counts"] == {"blocks": 1}
    path.write_text(json.dumps({**json.loads(path.read_text(encoding="utf-8")), **change}), encoding="utf-8")
    trial = measure.Trial(path)
    assert trial.data["counts"] == {} and trial.data["passes"] == 0
    trial.events([{"key": "k", "severity": "warning", "kind": "x"}])
    trial.sample(True, 0)
    measure.report(trial.data)
