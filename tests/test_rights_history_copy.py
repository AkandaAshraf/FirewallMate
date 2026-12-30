"""Setup carries the alert history over from folders that ordinary programs can
write, with administrator rights, into a folder the installing account can
read. A link planted there must not turn that into a way to read other files.
"""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from ztmon import core

ROOT = Path(__file__).resolve().parent.parent
SHELL = core.POWERSHELL if os.name == "nt" else shutil.which("pwsh")
SECRET = "only administrators may read this"

pytestmark = pytest.mark.skipif(not SHELL, reason="needs PowerShell")


def copy_history(source, target):
    script = (". (& $env:ZTS_LOADER -ScriptPath $env:ZTS_SETUP -Names 'Copy-History'); "
              "[string](Copy-History $env:ZTS_FROM $env:ZTS_TO)")
    env = dict(os.environ, ZTS_LOADER=str(ROOT / "tests" / "ps" / "Import-Functions.ps1"),
               ZTS_SETUP=str(ROOT / "setup.ps1"), ZTS_FROM=str(source), ZTS_TO=str(target))
    proc = subprocess.run([SHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script],
                          capture_output=True, encoding="utf-8", errors="replace", timeout=60, env=env)
    assert proc.returncode == 0, proc.stderr
    return proc.stdout.strip() == "True"


@pytest.fixture
def folders(tmp_path):
    made = [tmp_path / name for name in ("secret", "download", "state")]
    for folder in made:
        folder.mkdir()
    (made[0] / "events.jsonl").write_text(SECRET + "\n" + json.dumps({"password": SECRET}) + "\n", encoding="utf-8")
    return made


def link_folder(link, target):
    if os.name == "nt":                                     # a junction: any account can make one
        subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], check=True,  # noqa: S607
                       capture_output=True)
    else:
        link.symlink_to(target, target_is_directory=True)


def test_a_linked_folder_does_not_hand_over_another_file(folders):
    secret, download, state = folders
    link_folder(download / "data", secret)
    assert copy_history(download / "data", state) is False
    assert list(state.iterdir()) == []


def test_a_second_name_for_another_file_does_not_either(folders):
    secret, download, state = folders
    os.link(secret / "events.jsonl", download / "events.jsonl")       # a hard link does not look like a link
    assert copy_history(download, state) is False
    assert list(state.iterdir()) == []


def test_real_history_is_carried_over_as_the_program_wrote_it(folders, monkeypatch):
    _, download, state = folders
    monkeypatch.setattr(core, "EVENTS_LOG", download / "events.jsonl")
    monkeypatch.setattr(core, "ALERTS_LOG", download / "alerts.jsonl")
    for severity in ("critical", "warning", "info"):
        core.append_event({"key": "k", "severity": severity, "kind": "failed-logon", "title": "Zo\u00eb \u65e5\u672c",
                           "detail": 'a "quoted" {word}', "ts": "2026-01-01T00:00:00+00:00", "new": True})
    with (download / "alerts.jsonl").open("a", encoding="utf-8") as log:
        log.write(SECRET + "\n")
        log.write('{"ts": "1", "kind": "x", "severity": "info", "title": "Zo\u00eb \u65e5\u672c", '
                  '"unverified": false}\n')
    assert copy_history(download, state) is True
    kept = [json.loads(line) for name in ("alerts.jsonl", "events.jsonl")
            for line in (state / name).read_text(encoding="utf-8").splitlines()]
    assert [row["severity"] for row in kept] == ["critical", "warning", "info", "info"]
    assert all(row["unverified"] is True for row in kept)   # also the one that says that it is not
    assert {row["title"] for row in kept} == {"Zo\u00eb \u65e5\u672c"}
    assert copy_history(download, state) is False           # never over what is there
