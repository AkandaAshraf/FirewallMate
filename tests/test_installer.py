"""The one-file installer: what goes in it, and what its script promises.

The installer itself is only run on throwaway machines: see ci_installer.ps1.
"""
import hashlib
import importlib.util
import re
import sys
import zipfile
from pathlib import Path

import pytest

from ztmon import core

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = (ROOT / "installer" / "FirewallMate.iss").read_text(encoding="ascii")


@pytest.fixture
def builder(monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / "tools"))
    spec = importlib.util.spec_from_file_location("build_installer", ROOT / "tools" / "build_installer.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def staged(builder, monkeypatch, tmp_path):
    """The layout, with a made-up Python and one made-up package."""
    package = tmp_path / "python.zip"
    with zipfile.ZipFile(package, "w") as archive:
        archive.writestr("python.exe", "x")
        archive.writestr("LICENSE.txt", "python licence")
        archive.writestr("python314._pth", "python314.zip\n.\n#import site\n")
    monkeypatch.setattr(builder, "fetch", lambda url, sha256, folder: package)

    def packages(site):
        info = site / "thing-1.0.dist-info"
        (info / "licenses").mkdir(parents=True)
        (info / "METADATA").write_text("Name: Thing\nVersion: 1.0\n", encoding="utf-8")
        (info / "licenses" / "LICENSE.txt").write_text("thing licence", encoding="utf-8")
    monkeypatch.setattr(builder, "add_packages", packages)
    return builder.stage(tmp_path / "stage", tmp_path)


def test_the_installed_python_looks_only_in_the_program_folder(staged):
    lines = (staged / "python" / "python314._pth").read_text(encoding="ascii").splitlines()
    assert lines == ["python314.zip", ".", "Lib\\site-packages", "..", "import site"]
    site = staged / "python" / "Lib" / "site-packages"
    assert (site / "zts_clean_start.py").read_bytes() == (ROOT / "ztmon" / "clean_start.py").read_bytes()
    assert (site / "zts_clean_start.pth").read_text(encoding="ascii") == "import zts_clean_start\n"


def test_the_program_and_every_licence_are_there(staged):
    for name in ("sentinel_app.py", "sessions_app.py", "advisor.py", "ztmon/install.py", "ztmon/open.py",
                 "ztmon/collect.ps1", "static/sentinel.ico", "templates/sentinel.html", "LICENSE", "README.md"):
        assert (staged / name).read_bytes() == (ROOT / name).read_bytes()
    assert not (staged / "setup.ps1").exists() and not list(staged.rglob("__pycache__"))
    assert (staged / "licenses" / "Python.txt").read_text(encoding="utf-8") == "python licence"
    assert (staged / "licenses" / "Thing - LICENSE.txt").read_text(encoding="utf-8") == "thing licence"
    assert "Thing 1.0" in (staged / "licenses" / "README.txt").read_text(encoding="utf-8")


def test_a_package_without_a_licence_stops_the_build(builder, staged):
    (staged / "python/Lib/site-packages/thing-1.0.dist-info/licenses/LICENSE.txt").unlink()
    for file in (staged / "licenses").iterdir():
        file.unlink()
    (staged / "licenses").rmdir()
    with pytest.raises(SystemExit, match="Thing came without"):
        builder.add_licences(staged, None)


def test_a_download_that_is_not_the_tested_file_is_refused(builder, tmp_path):
    (tmp_path / "a.zip").write_bytes(b"other")
    with pytest.raises(SystemExit, match="not the file that was tested"):
        builder.fetch("https://example.invalid/a.zip", builder.PYTHON_SHA256, tmp_path)
    assert not (tmp_path / "a.zip").exists()
    (tmp_path / "a.zip").write_bytes(b"right")
    assert builder.fetch("https://example.invalid/a.zip", hashlib.sha256(b"right").hexdigest(), tmp_path).is_file()


def test_downloads_are_fixed_versions_over_https(builder):
    for url in (builder.PYTHON_URL, builder.INNO_URL):
        assert url.startswith("https://") and "latest" not in url
    assert re.fullmatch(r"[0-9a-f]{64}", builder.PYTHON_SHA256) and re.fullmatch(r"[0-9a-f]{64}", builder.INNO_SHA256)
    text = (ROOT / "tools" / "build_installer.py").read_text(encoding="utf-8")
    assert '"--require-hashes"' in text and '":all:"' in text and '"--isolated"' in text


def test_the_script_starts_only_the_installed_python():
    code = "\n".join(line for line in SCRIPT.splitlines() if not line.lstrip().startswith((";", "//")))
    assert "powershell" not in code.lower() and "cmd.exe" not in code.lower()
    started = re.findall(r'(?<!Icon)Filename: "([^"]+)"', code) + re.findall(r"ExpandConstant\('([^']+\.exe)'\)", code)
    assert set(started) <= {r"{app}\python\pythonw.exe", r"{app}\python\python.exe", r"{app}\licenses"}
    assert "PrivilegesRequired=admin" in code and "DisableDirPage=yes" in code
    assert "AllowCancelDuringInstall=no" in code
    # what install.py prints when it refuses; a Python that cannot start prints nothing
    assert "Pos('stopped: ', Output) > 0" in code
    assert 'say(f"stopped: {exc}")' in (ROOT / "ztmon" / "install.py").read_text(encoding="utf-8")
    # only the notice is unpacked to the temporary folder
    assert re.findall(r"Source: \"([^\"]+)\"; Flags: dontcopy", code) == ["notice.txt"]


def test_the_notice_comes_before_the_licence():
    assert "CreateOutputMsgMemoPage(wpWelcome" in SCRIPT and r"LicenseFile={#Stage}\LICENSE" in SCRIPT
    notice = (ROOT / "installer" / "notice.txt").read_text(encoding="ascii")
    for said in ("not a finished product", "at your own risk", "Review the code first", "written with the help of AI"):
        assert said in " ".join(notice.split())


# ------------------------------------------------------------ the shortcuts
@pytest.fixture
def opener(monkeypatch):
    from ztmon import open as opener
    seen = {"states": [], "shown": [], "started": []}
    monkeypatch.setattr(opener, "listening", lambda port, key: seen["states"].pop(0) if len(seen["states"]) > 1
                        else seen["states"][0])
    monkeypatch.setattr(opener, "read_key", lambda: "k" * 43)
    monkeypatch.setattr(opener, "start_task", lambda name: bool(seen["started"].append(name)) or True)
    monkeypatch.setattr(opener, "show", seen["shown"].append)
    monkeypatch.setattr(opener.time, "sleep", lambda s: None)
    monkeypatch.setattr(opener, "WAIT_SECONDS", 0.05)
    return opener, seen


def test_a_running_dashboard_is_opened_with_a_ticket_and_not_the_key(opener):
    module, seen = opener
    seen["states"] = [module.web.OURS]
    assert module.open_board("sessions") == "" and not seen["started"]
    assert seen["shown"][0].startswith("http://127.0.0.1:5056/?t=") and "k" * 43 not in seen["shown"][0]


def test_a_stopped_dashboard_is_started_first(opener):
    module, seen = opener
    seen["states"] = [module.web.FREE, module.web.FREE, module.web.OURS]
    assert module.open_board("sentinel") == ""
    assert seen["started"] == ["FirewallMate"] and len(seen["shown"]) == 1


@pytest.mark.parametrize("state, key, task, says", [
    ("stranger", "k" * 43, True, "Another program is using port 5055"),
    ("stranger", "", True, "access key could not be read"),
    ("", "k" * 43, True, "did not start within"),
    ("", "k" * 43, False, "could not be started"),
])
def test_nothing_is_opened_unless_it_is_proved_to_be_ours(opener, monkeypatch, state, key, task, says):
    module, seen = opener
    seen["states"] = [state]
    monkeypatch.setattr(module, "read_key", lambda: key)
    monkeypatch.setattr(module, "start_task", lambda name: task)
    assert says in module.open_board("sentinel") and not seen["shown"]
    told = []
    monkeypatch.setattr(module, "tell", told.append)
    monkeypatch.setattr(sys, "argv", ["open"])
    assert module.main() == 1 and says in told[0]


def test_the_browser_gets_a_profile_of_its_own(monkeypatch, tmp_path):
    from ztmon import open as opener
    started, opened = [], []
    monkeypatch.setattr(opener.subprocess, "Popen", lambda args, **k: started.append(args))
    monkeypatch.setattr(opener.webbrowser, "open", opened.append)
    monkeypatch.setattr(core, "_known_folder", lambda name: tmp_path / name)
    monkeypatch.setattr(opener, "elevated", lambda: False)
    opener.show("http://127.0.0.1:5055/?t=x")
    assert opened == ["http://127.0.0.1:5055/?t=x"] and not started
    browser = (tmp_path / "ProgramFiles").joinpath(*opener.BROWSERS[3].split("\\"))
    browser.parent.mkdir(parents=True)
    browser.write_text("x", encoding="ascii")
    monkeypatch.setattr(opener, "BROWSERS", ("/".join(opener.BROWSERS[3].split("\\")),))
    opener.show("http://127.0.0.1:5055/?t=x")
    assert started[0][0] == str(browser) and "--app=http://127.0.0.1:5055/?t=x" in started[0]
    assert f"--user-data-dir={tmp_path / 'LocalAppData' / 'FirewallMate' / 'browser'}" in started[0]


def test_an_administrator_never_starts_a_browser_that_anybody_can_replace(monkeypatch, tmp_path):
    from ztmon import open as opener
    monkeypatch.setattr(core, "_known_folder", lambda name: tmp_path / name)
    for name in ("ProgramFiles", "ProgramFiles(x86)", "LOCALAPPDATA"):      # nor one a variable names
        monkeypatch.setenv(name, str(tmp_path / "LocalAppData"))
    monkeypatch.setattr(opener, "BROWSERS", ("/".join(opener.BROWSERS[0].split("\\")),))     # for Linux too
    own = tmp_path / "LocalAppData" / opener.BROWSERS[0]
    own.parent.mkdir(parents=True)
    own.write_text("x", encoding="ascii")
    monkeypatch.setattr(opener, "elevated", lambda: True)
    assert opener.find_browser() is None
    monkeypatch.setattr(opener, "elevated", lambda: False)
    assert opener.find_browser() == own


def test_the_key_the_task_and_the_answer_come_from_the_right_places(monkeypatch, tmp_path):
    from ztmon import open as opener
    asked, ran = [], []

    def unreadable(path):
        raise PermissionError(path)
    monkeypatch.setattr(opener.web, "_stored_key", unreadable)
    assert opener.read_key() == ""
    monkeypatch.setattr(opener.web, "_stored_key", lambda path: "k" * 43)
    assert opener.read_key() == "k" * 43
    monkeypatch.setattr(opener.web, "challenge", lambda port, key: asked.append(key) or "stranger")
    assert opener.listening(5055, "") == "stranger" and asked == ["0" * 32]
    monkeypatch.setattr(opener.core, "_system_directory", lambda: tmp_path)
    monkeypatch.setattr(opener.subprocess, "run", lambda args, **k: ran.append(args) or
                        opener.subprocess.CompletedProcess(args, 0))
    assert opener.start_task("FirewallMate") is True
    assert ran == [[str(tmp_path / "schtasks.exe"), "/Run", "/TN", "\\FirewallMate"]]
