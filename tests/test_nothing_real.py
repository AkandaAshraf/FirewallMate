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


def test_a_test_that_forgot_to_replace_it_fails(tmp_path):
    """The whole way, as in a run: the test itself is content, and the run is red all the same."""
    (tmp_path / "test_forgotten.py").write_text(FORGOTTEN, encoding="utf-8")
    code = f"import sys; sys.path[:0] = [{str(TESTS)!r}, {str(TESTS.parent)!r}]; import pytest; " \
           "sys.exit(pytest.main(['-q', '-p', 'conftest', '-p', 'no:cacheprovider', 'test_forgotten.py']))"
    done = subprocess.run([sys.executable, "-c", code], cwd=tmp_path, capture_output=True, encoding="utf-8",
                          errors="replace", timeout=120, check=False)
    assert done.returncode == 1 and "2 passed, 1 error" in done.stdout, done.stdout + done.stderr
    assert "This test would have shown a real notification" in done.stdout
