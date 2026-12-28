"""Faults of the program itself: written down, small, and without anything about this PC."""
import json
import os
import re
import subprocess
import sys
import threading
from pathlib import Path

import pytest
from flask import Flask

from ztmon import core, faults, lists, web
from ztmon.threat import Detector

ROOT = Path(__file__).resolve().parent.parent
SECRET = "dana 198.51.100.7"
AT = r"\d{4}-\d\d-\d\d \d\d:\d\d:\d\d \d+\.\d+\.\d+\w* test: "


@pytest.fixture
def log(tmp_path, monkeypatch):
    """The file of this test. What begin() changes in Python is put back after it."""
    monkeypatch.setattr(sys, "excepthook", lambda *a: None)
    monkeypatch.setattr(threading, "excepthook", lambda args: None)
    for name, value in (("_file", None), ("_program", ""), ("_times", {})):
        monkeypatch.setattr(faults, name, value)
    file = tmp_path / "faults.log"
    faults.begin("test", lambda: file)
    return file


def fault(make):
    try:
        make()
    except Exception as exc:
        return exc
    raise AssertionError("nothing went wrong")


def test_a_fault_is_named_by_kind_and_line_and_never_by_what_it_held(log):
    assert faults.note(fault(lambda: {}[SECRET])) == "KeyError"         # none of our own files was on its way
    said = faults.note(fault(lambda: core._allowed([SECRET])))
    assert re.fullmatch(r"\w+Error at core\.py:\d+", said)
    first, second = log.read_text(encoding="utf-8").splitlines()
    assert re.fullmatch(AT + "KeyError", first) and re.fullmatch(AT + r"\w+Error at core\.py:\d+.*", second)
    assert "dana" not in second and "198.51" not in second


def test_a_fault_that_goes_on_does_not_push_the_others_out(log):
    for _ in range(1000):
        faults.note(fault(lambda: {}["x"]))
    lines = log.read_text(encoding="utf-8").splitlines()
    assert [line.partition("KeyError")[2] for line in lines] == ["", " (10 times)", " (100 times)", " (1000 times)"]


def test_the_file_stays_small(log, monkeypatch):
    monkeypatch.setattr(faults, "MAX_BYTES", 2000)
    kinds = [type(f"Odd{n}Error", (Exception,), {}) for n in range(200)]
    for kind in kinds:
        faults.note(kind(SECRET))
    older = log.with_name("faults.log.1")
    assert log.stat().st_size < 2200 and older.stat().st_size < 2200
    assert "Odd199Error" in log.read_text(encoding="utf-8")
    assert sorted(p.name for p in log.parent.iterdir()) == ["faults.log", "faults.log.1"]


def test_a_file_that_cannot_be_written_stops_nothing(log):
    log.mkdir()
    assert faults.note(KeyError(SECRET)) == "KeyError"


def test_a_thread_that_ends_with_a_fault_leaves_a_line(log):
    thread = threading.Thread(target=core._allowed, args=([SECRET],))
    thread.start()
    thread.join()
    assert re.search(r"\w+Error at core\.py:\d+", log.read_text(encoding="utf-8"))


def test_a_page_that_cannot_be_made_leaves_a_line(log):
    app = Flask(__name__)
    app.add_url_rule("/", view_func=lambda: core._allowed([SECRET]))
    web.protect(app, 5055, key="k" * 43)
    got = app.test_client().get("/", base_url="http://127.0.0.1:5055", headers={web.HEADER: "k" * 43})
    assert got.status_code == 500 and "dana" not in got.get_data(as_text=True)
    assert re.search(r"\w+Error at core\.py:\d+", log.read_text(encoding="utf-8"))


def test_a_rule_a_check_and_a_loop_that_fail_say_where(log, snap, monkeypatch):
    monkeypatch.setattr(Detector, Detector.RULES[0][0], lambda self, out, ctx: core._allowed([SECRET]))
    rule = next(e for e in Detector(notify=False).analyse(snap) if e["kind"] == "part-blind")
    assert re.search(r"Error at core\.py:\d+", rule["detail"])

    poller = core.Poller(20, on_snapshot=lambda snap: core._allowed([SECRET]))
    monkeypatch.setattr(core, "run_collector", lambda **more: dict(snap))
    poller._pass()
    assert re.search(r"Error at core\.py:\d+", poller.snapshot["errors"]["detector"])

    keeper = lists.Keeper(lambda: keeper.stop() or core._allowed([SECRET]))
    keeper.FIRST = 0.0
    keeper.run()
    text = log.read_text(encoding="utf-8")
    assert text.count("Error at core.py:") == 3 and "threat.py:" in text and "lists.py:" in text and "dana" not in text


@pytest.mark.parametrize("program", ["sentinel_app.py", "sessions_app.py", "advisor.py"])
def test_each_program_writes_down_what_ended_it(tmp_path, program):
    """With a port there cannot be, each ends before it looks at anything."""
    (tmp_path / "advisor.json").write_text(json.dumps({"port": "99999x"}), encoding="utf-8")
    (tmp_path / "helper.key").write_text("h" * 43, encoding="utf-8")
    more = {"advisor.py": ["--config", str(tmp_path / "advisor.json"), "--preview"],
            "sentinel_app.py": ["--port", "99999", "--no-notify"]}.get(program, ["--port", "99999"])
    got = subprocess.run([sys.executable, str(ROOT / program), *more], capture_output=True, encoding="utf-8",
                         errors="replace", timeout=120,
                         env={**os.environ, "ZTSENTINEL_DATA": str(tmp_path)}, check=False)
    assert got.returncode == 1, got.stderr
    line = (tmp_path / "faults.log").read_text(encoding="utf-8")
    assert re.search(r"(Overflow|Value)Error at \w+\.py:\d+", line) and f"{program}:" in line and "99999" not in line
