"""Asked which Windows this is, Python starts cmd.exe: up to 3.11 always, later when WMI gives no answer.

waitress and pip ask. cmd.exe first runs what AutoRun in the account's registry says, which any program of
that account can write, and the dashboards and setup are administrators. ci_install.ps1 tries it for real.
"""
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
WATCH = """
import sys
started = []
def watch(event, args):
    if event in ("subprocess.Popen", "os.system", "os.startfile"):
        started.append(args[:2])
        raise PermissionError("this test starts nothing")
sys.addaudithook(watch)
import platform
def silent(*asked): raise OSError("WMI gives no answer")
platform._wmi_query = silent
"""
ASK = """
import waitress
assert not started, started
assert platform.system() == "Windows" and platform.release() and platform.version().count(".") == 2, platform.uname()
assert platform.win32_ver()[1] == platform.version() and "Windows" in platform.platform()
assert not started, started
print("asked")
"""


def run(code: str, folder: Path) -> subprocess.CompletedProcess:
    env = dict(os.environ, ZTSENTINEL_DATA=str(folder), APPDATA=str(folder))
    return subprocess.run([sys.executable, "-c", WATCH + code + ASK], capture_output=True, encoding="utf-8",
                          errors="replace", timeout=60, env=env, cwd=ROOT)


@pytest.mark.skipif(os.name != "nt", reason="only Windows is asked this way")
@pytest.mark.parametrize("first", ["import sentinel_app", "import sessions_app", "import advisor", "import ztmon.open",
                                   "import runpy; runpy.run_path('ztmon/clean_start.py')"])
def test_no_command_prompt_is_started_to_learn_which_windows_this_is(first, tmp_path):
    done = run(first, tmp_path)
    assert done.stdout.strip() == "asked", done.stderr[-600:]


@pytest.mark.skipif(os.name != "nt", reason="only Windows is asked this way")
def test_without_that_python_would_start_one(tmp_path):
    done = run("", tmp_path)      # if this ever fails, Python has changed and the two places can go
    assert "cmd.exe" in done.stderr and "asked" not in done.stdout
