"""The guard of the tests themselves: none may show a real notification on the PC it runs on.

Here every program that would be started has a name that does not exist, so nothing is shown if the guard fails.
"""
import subprocess
import sys
from pathlib import Path

import nothing_real
import pytest

from ztmon import core, threat

TESTS = Path(__file__).resolve().parent


@pytest.fixture(autouse=True)
def no_such_program(monkeypatch):
    monkeypatch.setattr(core, "POWERSHELL", "no-such-program-of-the-tests")
    assert nothing_real.told() == []


def test_a_real_notification_is_refused_and_noted():
    assert threat.toast("A made-up attack", "text") is False
    threat._toast_async("Another", "text")          # in its own thread, which is waited for
    assert nothing_real.told() == ["would have shown a real notification: A made-up attack",
                                   "would have shown a real notification: Another"]


def test_only_asking_whether_one_would_be_shown_is_no_notification():
    threat.check_notifications()
    assert nothing_real.told() == []


def test_what_a_test_leaves_running_ends_with_it(tmp_path):
    done = run(tmp_path, """
import threading
import time
from ztmon import arrivals, flows, lists
rung = []

def running():
    return [t for t in threading.enumerate() if t.name == "arrivals" or isinstance(t, (lists.Keeper, threading.Timer))]

def test_that_starts_three_and_stops_none(monkeypatch):
    monkeypatch.setattr(lists.Keeper, "FIRST", 0.5)
    lists.Keeper(lambda: rung.append("keeper")).start()
    arrivals.Watcher(arrivals.Arrivals(lambda pid: ("", "")), lambda: rung.append("watcher")).start()
    threading.Timer(0.5, rung.append, ["timer"]).start()
    assert len(running()) == 3

def test_after_it():
    assert running() == []
    time.sleep(0.7)
    assert rung == []

def test_that_starts_one_that_does_not_end(monkeypatch):
    monkeypatch.setattr(threading.Thread, "join", lambda self, timeout=None: None)
    monkeypatch.setattr(lists.Keeper, "stop", lambda self: None)
    lists.Keeper(lambda: None).start()
""")
    assert done.returncode == 1 and "3 passed, 1 error" in done.stdout, done.stdout + done.stderr
    assert "left something running that does not end: threat-lists" in done.stdout


@pytest.mark.parametrize("command, refused", [
    (["schtasks.exe", "/Run", "/TN", "\\FirewallMate"], True),
    (["schtasks.exe", "/Query"], False),
    (["browser", "--app=http://127.0.0.1:5055/"], True),
    (["browser", "--headless=new", "--app=http://127.0.0.1:5055/"], False),
    (["python", "C:\\there\\sentinel_app.py", "--port", "5123"], True),
    (["python", "/there/sentinel_app.py", "--port", "5123", "--no-notify"], False),
    (["python", "/there/tests/staged_app.py", "STAGE", "sentinel_app.py", "--port", "5123"], False),
])
def test_other_things_that_whoever_uses_the_pc_would_see_are_refused(command, refused):
    command = ["no-such-program-of-the-tests", *command]
    with pytest.raises(PermissionError if refused else FileNotFoundError):
        subprocess.run(command, check=False)
    assert len(nothing_real.told()) == refused


FORGOTTEN = """
from ztmon import core, threat
core.POWERSHELL = "no-such-program-of-the-tests"

def test_that_replaced_nothing(snap):
    snap["firewall"][0]["enabled"] = False
    assert threat.Detector().analyse(snap)

def test_that_did_nothing_wrong():
    pass
"""


def run(folder, text):
    """A run of its own with these tests in it."""
    (folder / "test_forgotten.py").write_text(text, encoding="utf-8")
    code = f"import sys; sys.path[:0] = [{str(TESTS)!r}, {str(TESTS.parent)!r}]; import pytest; " \
           "sys.exit(pytest.main(['-q', '-p', 'conftest', '-p', 'no:cacheprovider', 'test_forgotten.py']))"
    return subprocess.run([sys.executable, "-c", code], cwd=folder, capture_output=True, encoding="utf-8",
                          errors="replace", timeout=120, check=False)


def test_a_test_that_forgot_to_replace_it_fails(tmp_path):
    """The whole way, as in a run: the test itself is content, and the run is red all the same."""
    done = run(tmp_path, FORGOTTEN)
    assert done.returncode == 1 and "2 passed, 1 error" in done.stdout, done.stdout + done.stderr
    assert "This test would have shown a real notification" in done.stdout
