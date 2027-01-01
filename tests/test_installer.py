"""The one-file installer: what goes in it, and what its script promises.

The installer itself is only run on throwaway machines: see ci_installer.ps1.
"""
import hashlib
import importlib.util
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import zipfile
from pathlib import Path

import pytest

from ztmon import again, core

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

    def packages(site, wheels):
        info = site / "thing-1.0.dist-info"
        (info / "licenses").mkdir(parents=True)
        (info / "METADATA").write_text("Name: Thing\nVersion: 1.0\n", encoding="utf-8")
        (info / "licenses" / "LICENSE.txt").write_text("thing licence", encoding="utf-8")
    monkeypatch.setattr(builder, "add_packages", packages)
    return builder.stage(tmp_path / "stage", tmp_path)


def test_two_builds_of_one_commit_have_the_same_contents(builder, monkeypatch, tmp_path):
    """pip puts the time into the starters it makes, and their checksum into the list of a package's files."""
    made = []

    def pip(what, *more):
        site = Path(more[more.index("--target") + 1])
        made.append(site)
        (site / "bin").mkdir(parents=True)
        (site / "bin" / "thing.exe").write_bytes(b"made at %d" % len(made))
        (site / "thing").mkdir()
        (site / "thing" / "bin.py").write_bytes(b"x")
        (site / "thing-1.0.dist-info").mkdir()
        (site / "thing-1.0.dist-info" / "RECORD").write_bytes(
            b"../../bin/thing.exe,sha256=%d,9\nthing/bin.py,sha256=ab,1\r\nthing-1.0.dist-info/RECORD,," % len(made))
    monkeypatch.setattr(builder, "pip", pip)
    for name in ("one", "two"):
        builder.add_packages(tmp_path / name)
    one, two = ({path.relative_to(site).as_posix(): path.read_bytes() for path in site.rglob("*") if path.is_file()}
                for site in made)
    assert one == two == {"thing/bin.py": b"x", "thing-1.0.dist-info/RECORD":
                          b"thing/bin.py,sha256=ab,1\r\nthing-1.0.dist-info/RECORD,,"}


def test_the_installed_python_looks_only_in_the_program_folder(staged):
    lines = (staged / "python" / "python314._pth").read_text(encoding="ascii").splitlines()
    assert lines == ["python314.zip", ".", "Lib\\site-packages", ".."]       # and nothing else
    assert not list(staged.rglob("*.pth"))                                 # nothing would read one


# Every program that something starts, and how it is started
STARTED = [["sentinel_app.py"], ["sessions_app.py"], ["advisor.py"], ["fetch_lists.py"],
           ["-m", "ztmon.install"], ["-m", "ztmon.open"]]


@pytest.fixture
def installed(staged):
    """The same layout, but with the Python that runs this test in it, so that it can be started."""
    base, tag = Path(sys._base_executable).parent, f"python3{sys.version_info.minor}"
    if os.name != "nt" or not (base / f"{tag}.dll").is_file():
        pytest.skip("needs a Python for Windows with its library beside it")
    python = staged / "python"
    for name in ("python.exe", f"{tag}.dll", "python3.dll", "vcruntime140.dll", "vcruntime140_1.dll"):
        if (base / name).is_file():
            shutil.copyfile(base / name, python / name)
    import flask
    # the standard library and the packages from where they are; the other lines as the installer has them
    lines = (python / "python314._pth").read_text(encoding="ascii").replace("python314.zip", "")
    (python / f"{tag}._pth").write_text(
        f"{base}\\Lib\n{base}\\DLLs\n{Path(flask.__file__).parent.parent}\n{lines}", encoding="utf-8")
    return staged


def test_every_program_starts_with_the_installed_python_and_only_its_own_modules(installed, tmp_path):
    marker, other = tmp_path / "ran.txt", tmp_path / "other"
    other.mkdir()
    (other / "sitecustomize.py").write_text(
        f"import pathlib; pathlib.Path({str(marker)!r}).write_text('ran')\n", encoding="utf-8")
    env = dict(os.environ, ZTSENTINEL_DATA=str(tmp_path / "state"), APPDATA=str(tmp_path), PYTHONPATH=str(other))
    for args in STARTED:
        done = subprocess.run([str(installed / "python" / "python.exe"), "-E", "-s", *args, "--help"], env=env,
                              cwd=installed, capture_output=True, encoding="utf-8", errors="replace", timeout=120)
        assert done.returncode == 0 and "usage:" in done.stdout, done.stderr[-600:]
        assert not marker.exists(), args


@pytest.mark.parametrize("args", STARTED, ids=lambda args: args[-1])
def test_every_program_cleans_its_start_before_it_loads_openssl(args, tmp_path):
    # nothing else does it for a copy from the installer: see ztmon/clean_start.py
    code = f"""
import runpy, sys
seen = []
class Notes:
    def find_spec(self, name, path=None, target=None):
        if name in ("ztmon.clean_start", "_hashlib", "_ssl", "_socket"):
            seen.append(name)
sys.meta_path.insert(0, Notes())
runpy.{"run_module" if len(args) > 1 else "run_path"}({args[-1]!r}, run_name="only imported")
print(seen[0])
"""
    env = dict(os.environ, ZTSENTINEL_DATA=str(tmp_path), APPDATA=str(tmp_path))
    done = subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=env, capture_output=True, encoding="utf-8",
                          errors="replace", timeout=120)
    assert done.stdout.strip() == "ztmon.clean_start", done.stderr[-600:]


def test_setup_starts_python_with_a_clean_environment():
    steps = SCRIPT[SCRIPT.index("function Steps("):SCRIPT.index("procedure InitializeWizard")]
    assert steps.index("SetEnvironmentVariable('__PYVENV_LAUNCHER__', 0)") < steps.index("ExecAndCaptureOutput(")
    code = SCRIPT[SCRIPT.index("[Code]"):]
    # The only other program that is started: Windows' own, for the task of an update that did not come about.
    started = re.findall(r"\b(?:Exec\w*|ShellExec\w*)\(([^,]*),", code)
    assert started == [r"ExpandConstant('{app}\python\python.exe')"] + [r"ExpandConstant('{sys}\schtasks.exe')"] * 2


def test_the_program_and_every_licence_are_there(staged):
    for name in ("sentinel_app.py", "sessions_app.py", "advisor.py", "fetch_lists.py", "ztmon/install.py",
                 "ztmon/open.py", "ztmon/collect.ps1", "static/sentinel.ico", "templates/sentinel.html", "LICENSE",
                 "README.md"):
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


def test_an_installer_is_built_only_from_what_was_tested(builder, monkeypatch, tmp_path, capsys):
    asked, built = [], []
    monkeypatch.setattr(builder.local_ci, "refusal", lambda **how: asked.append(how) or why)
    monkeypatch.setattr(builder, "build", lambda *args: built.append(args))
    monkeypatch.setattr(builder, "stage", lambda *args: built.append(args))
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)

    def run(*args):
        monkeypatch.setattr(sys, "argv", ["build_installer.py", *args])
        builder.main()
        return capsys.readouterr().out
    why = "commit 1234567890 is red"
    for how in (["--iscc", "ISCC.exe"], ["--stage-only", str(tmp_path / "stage")]):
        with pytest.raises(SystemExit, match="1234567890 is red"):
            run(*how)
        assert not built and asked.pop() == {"committed": True}
        assert "UNTESTED" in run(*how, "--untested") and built.pop()
        # on GitHub the workflow itself runs the tests, and there is no result to ask for
        asked.clear()
        with monkeypatch.context() as there:
            there.setenv("GITHUB_ACTIONS", "true")
            assert "UNTESTED" not in run(*how) and built.pop() and not asked
    why = ""
    names = [f.as_posix() for f in builder.build_release.package_files()]
    monkeypatch.setattr(builder.local_ci, "git", lambda *args, **how: "\0".join(names))
    assert "UNTESTED" not in run("--iscc", "ISCC.exe") and built.pop()
    stranger = names.pop()          # as if git ignored it: then git status does not name it
    with pytest.raises(SystemExit, match=f"in no commit: {re.escape(stranger)}"):
        run("--iscc", "ISCC.exe")
    assert not built and "UNTESTED" in run("--iscc", "ISCC.exe", "--untested") and built


def test_the_script_starts_only_the_installed_python():
    code = "\n".join(line for line in SCRIPT.splitlines() if not line.lstrip().startswith((";", "//")))
    assert "powershell" not in code.lower() and "cmd.exe" not in code.lower()
    started = re.findall(r'(?<!Icon)Filename: "([^"]+)"', code) + re.findall(r"ExpandConstant\('([^']+\.exe)'\)", code)
    windows_own = r"{sys}\schtasks.exe"                    # starts the version before again, if the update failed
    assert set(started) <= {r"{app}\python\pythonw.exe", r"{app}\python\python.exe", r"{app}\licenses", windows_own}
    assert "PrivilegesRequired=admin" in code and "DisableDirPage=yes" in code
    assert "AllowCancelDuringInstall=no" in code
    # what install.py prints when it refuses; a Python that cannot start prints nothing
    assert "Pos('stopped: ', Output) > 0" in code
    assert 'say(f"stopped: {exc}")' in (ROOT / "ztmon" / "install.py").read_text(encoding="utf-8")
    # only the notice is unpacked to the temporary folder
    assert re.findall(r"Source: \"([^\"]+)\"; Flags: dontcopy", code) == ["notice.txt"]


SETUP_EXE, SETUP_TMP = "FirewallMate-Setup-9.9.9.exe", "FirewallMate-Setup-9.9.9.tmp"
WITHOUT_SHELL = [(1000, 7, SETUP_EXE), (1100, 1000, SETUP_TMP), (1200, 1100, "python.exe"),
                 (1300, 1200, "schtasks.exe"), (1301, 1300, "conhost.exe")]
NAMES = [name for _, _, name in WITHOUT_SHELL[1:]]


@pytest.mark.skipif(not (os.name == "nt" or shutil.which("pwsh")), reason="needs PowerShell")
@pytest.mark.parametrize("starts, counted", [
    (WITHOUT_SHELL, NAMES),
    # its own PowerShell is found, also below a program whose number was the installer's before
    ([*WITHOUT_SHELL, (1400, 1200, "powershell.exe")], [*NAMES, "powershell.exe"]),
    ([*WITHOUT_SHELL, (1300, 1200, "logman.exe"), (1400, 1300, "cmd.exe")], [*NAMES, "logman.exe", "cmd.exe"]),
    # the task starts FirewallMate, which has a PowerShell: not the installer's, whatever number Windows gives it
    ([*WITHOUT_SHELL, (1400, 7, "pythonw.exe"), (1500, 1400, "powershell.exe")], NAMES),
    ([*WITHOUT_SHELL, (1300, 7, "pythonw.exe"), (1500, 1300, "powershell.exe")], NAMES),
    ([*WITHOUT_SHELL, (1000, 7, "pythonw.exe"), (1500, 1000, "powershell.exe")], NAMES),
    # a program that had the installer's number before it, and what that one started
    ([(1000, 7, "notepad.exe"), (900, 1000, "cmd.exe"), *WITHOUT_SHELL], NAMES),
    # its own start was not seen: nothing is counted, and the check that python.exe was seen fails
    (WITHOUT_SHELL[1:], []),
], ids=["as it is", "a shell", "a shell below a number given again", "another number", "a number given again",
        "its own number given again", "its number was another's before", "own start not seen"])
def test_the_installer_check_counts_what_the_installer_started(tmp_path, starts, counted):
    """2.3.1 was held back by this check: it counted a program that Windows had given the number of an ended one."""
    rows = ", ".join(f"@({number}, {parent}, '{name}')" for number, parent, name in starts)
    script = tmp_path / "count.ps1"
    here = ROOT / "tests"
    script.write_text(f"""$ErrorActionPreference = 'Stop'
. (& '{here / "ps" / "Import-Functions.ps1"}' -ScriptPath '{here / "ci_installer.ps1"}' -Names 'Get-InstallerStarts')
$at = 100
$started = foreach ($row in {rows}) {{
    $at--       # not in the order of their time
    [pscustomobject]@{{ TIME_CREATED = [uint64](200 - $at); ProcessID = [uint32]$row[0]
                       ParentProcessID = [uint32]$row[1]; ProcessName = $row[2]; Line = '' }}
}}
[array]::Reverse($started)
'counted: ' + (@(Get-InstallerStarts $started 1000 '{SETUP_EXE}') -join ',')
""", encoding="utf-8-sig")
    shell = core.POWERSHELL if os.name == "nt" else shutil.which("pwsh")
    done = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script)],
                          capture_output=True, encoding="utf-8", errors="replace", timeout=60, check=False)
    said = re.findall(r"^counted: (.*?)\r?$", done.stdout, re.MULTILINE)
    assert said == [",".join(counted)], done.stdout + done.stderr


def test_an_update_leaves_the_version_before_whole_until_all_of_the_new_one_is_there(staged):
    """An update that was cut off left tasks that point to a program that is gone, and nobody was told.
    What the installer really does then is tried in tests/ci_installer.ps1."""
    parts = dict(re.findall(r"^\[(\w+)\]\n(.*?)(?=^\[|\Z)", SCRIPT, re.MULTILINE | re.DOTALL))
    rows = {name: [line for line in text.splitlines() if line and not line.startswith(";")]
            for name, text in parts.items()}
    # what one leaves that was cut off: Inno Setup keeps the new uninstaller under such a name until the end
    assert rows["InstallDelete"] == [r'Type: filesandordirs; Name: "{app}\new"', r'Type: files; Name: "{app}\is-*.tmp"']
    *_, everything, last, notice = rows["Files"]
    assert len(rows["Files"]) == 3 and "dontcopy" in notice
    assert everything.startswith(r'Source: "{#Stage}\*"; DestDir: "{app}\new"; ') and "AfterInstall" not in everything
    # only after everything else has been copied
    assert r'DestDir: "{app}\new"; ' in last and last.endswith("; AfterInstall: PutInPlace")
    # the two names it uses beside the program must not be those of a part of it
    assert not {"new", "old"} & {path.name.lower() for path in staged.iterdir()}
    code = SCRIPT[SCRIPT.index("[Code]"):]
    done = code[code.index("procedure CurStepChanged("):code.index("procedure CurPageChanged(")]
    assert re.search(r"if Placed then begin\s+//[^\n]*\s+Stopped := False;\s+Failed := not Steps\(What\);\s+"
                     r"end else begin\s+Failed := True;", done)
    # what could not be put in its place goes back, the last one first, and the program that was stopped starts again
    placing = code[code.index("procedure PutInPlace;"):code.index("procedure InitializeWizard;")]
    back = placing[placing.index("if not Placed then"):placing.index("finally\n    Parts.Free")]
    assert "for I := Done - 1 downto 0 do begin" in back
    assert back.index("App + 'new\\' + Parts[I]) and Whole;") < back.index(
        "Whole := MoveSoon(App + 'old\\' + Parts[I], App + Parts[I]) and Whole;")
    # and nothing of the copying stays, whether it worked or not
    worked, not_worked = placing[placing.index("finally\n    Parts.Free"):].split("end else begin")
    assert worked.index("if Placed then begin") < worked.index("DelTree(App + 'old', True, True, True);")
    assert worked.count("App + ") == 2 and "RemoveDir(App + 'new');" in worked
    assert not_worked.count("App + ") == 2 and "DelTree(App + 'new', True, True, True);" in not_worked
    assert "RemoveDir(App + 'old');" in not_worked      # never with what is in it: that could not be put back
    again = code[code.index("procedure StartAgain;"):code.index("procedure DeinitializeSetup;")]
    # also if the new files are in their place and something after them failed: only the last step starts it by itself
    assert again.count("Exec(") == 2 and re.search(r"\bif Stopped then begin\s+Exec\(", again)
    assert SCRIPT.count("Stopped := False;") == 2 and SCRIPT.count("Stopped := True;") == 1
    assert "'/Run /TN \"\\FirewallMate\"'" in again and "'/Run /TN \"\\FirewallMate Advisor\"'" in again
    assert re.search(r"\bend;\s+Stopped := False;", again)
    end = code[code.index("procedure DeinitializeSetup;"):code.index("procedure CurStepChanged(")]
    assert re.search(r"\bStartAgain;", end)
    # at once, before a message or the last page waits for somebody
    assert done.index("else if Stopped then") < done.index("StartAgain;") < done.index("SuppressibleMsgBox(")
    # also when it could not be stopped completely
    asked = code[code.index("function PrepareToInstall("):code.index("procedure DeinitializeSetup;")]
    assert asked.index("Stopped := True;") < asked.index("Steps('--stop')") < asked.index("StartAgain;")


def test_the_box_for_the_ai_helper_shows_what_is_so_and_is_obeyed():
    """Whoever took the tick away got the helper all the same. What the box shows is seen only in a real installer."""
    from ztmon import install
    code = SCRIPT[SCRIPT.index("[Code]"):]
    there = code[code.index("function HelperThere:"):code.index("procedure StartAgain;")]
    assert re.findall(r"FileExists\(ExpandConstant\('\{sys\}\\Tasks\\([^']+)'\)\)", there) == [
        install.ADVISOR.task, install.OLD_TASKS[2]]
    page = code[code.index("procedure CurPageChanged("):code.index("function GetCustomSetupExitCode")]
    shown = page[:page.index("if CurPageID <> wpFinished then Exit;")]
    assert "if (CurPageID = wpSelectTasks) and not WizardSilent and not HelperShown then" in shown
    assert shown.index("if HelperThere then begin") < shown.index("WizardSelectTasks('advisor');") \
        < shown.index("HelperShown := True;")
    # nor does the box take over an old tick for a helper that was removed since
    assert "\nUsePreviousTasks=no\n" in SCRIPT[SCRIPT.index("[Setup]"):SCRIPT.index("[Tasks]")]
    # a silent update is asked nothing, and so takes nothing away
    assert code.count("HelperShown := ") == 1 and code.count("--no-advisor") == 1
    done = code[code.index("procedure CurStepChanged("):code.index("procedure CurPageChanged(")]
    assert re.search(r"if WizardIsTaskSelected\('advisor'\) then What := What \+ ' --advisor'\n +//[^\n]*\n +"
                     r"else if HelperShown then What := What \+ ' --no-advisor';", done)


def test_an_uninstall_that_stops_says_that_nothing_may_be_watching():
    """What was removed before that is not put back, and it said only that FirewallMate could not be removed."""
    failed = SCRIPT[SCRIPT.index("  if not Steps(What) then begin"):]
    failed = failed[:failed.index("    Abort;")]
    said = "'FirewallMate could not be removed:' + #13#10#13#10 + Output"
    # a Python that cannot start prints nothing, and then the owner would read no reason and no way out
    assert re.search(r"if Output = '' then\s+Output := '[^']+ Run the FirewallMate installer first, which repairs it",
                     failed[:failed.index(said)])
    assert "FirewallMate may not be watching this PC now. Fix the problem and uninstall it again." in failed


def test_windows_list_of_apps_names_the_version_that_is_there():
    """Windows is told of the new version before the installer knows whether that could be put in its place."""
    [ident] = re.findall(r"^AppId=\{(\{[0-9A-F-]+\})$", SCRIPT, re.MULTILINE)
    assert rf"Listed = 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{ident}_is1';" in SCRIPT
    code = SCRIPT[SCRIPT.index("[Code]"):]
    asked = code[code.index("function PrepareToInstall("):code.index("procedure DeinitializeSetup;")]
    assert "RegQueryStringValue(HKLM64, Listed, 'DisplayVersion', VersionBefore);" in asked
    done = code[code.index("procedure CurStepChanged("):code.index("procedure CurPageChanged(")]
    kept = "RegWriteStringValue(HKLM64, Listed, 'DisplayVersion', VersionBefore);"
    # only where the new one was not put in its place
    assert done.index("else begin") < done.index("if VersionBefore <> '' then") < done.index(kept)
    assert done.index(kept) < done.index("if Failed then")


def test_the_last_page_says_whose_it_is_when_the_update_ran_elsewhere():
    from ztmon import install
    assert f"Pos('{install.STAYS}', Lines.StdOut[I]) = 1" in SCRIPT
    last = SCRIPT[SCRIPT.index("procedure CurPageChanged("):SCRIPT.index("function GetCustomSetupExitCode")]
    assert "FinishedLabel.Caption := Stays" in last
    # and does not offer to open what this account cannot open
    assert re.search(r'Description: "Open FirewallMate".*; Check: OpensHere$', SCRIPT, re.MULTILINE)
    assert "Result := not Failed and (Stays = '') and (Moved = '');" in SCRIPT
    # and that what is shown now is not what was there before
    assert f"Pos('{install.MOVED}', Lines.StdOut[I]) = 1" in SCRIPT
    assert "if (Stays <> '') or (Moved <> '') then" in last and "FinishedLabel.Caption := Moved" in last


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
    monkeypatch.setattr(opener, "show", lambda url, folder: seen["shown"].append(url))
    monkeypatch.setattr(opener.web, "signed_in", lambda port, key: "")
    monkeypatch.setattr(opener, "lent", lambda: False)             # the build machines run as administrator
    monkeypatch.setattr(opener, "find_browser", lambda: Path("C:/Program Files/browser.exe"))     # on every machine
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
    ("", "k" * 43, True, "Windows may have set port 5055 aside"),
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


def test_without_the_key_no_listener_can_prove_anything(monkeypatch):
    # one that answers with every key somebody could know, so with the one a program would fall back to
    from ztmon import open as opener
    door = again.ask(lambda: socket.create_server(("127.0.0.1", 0)))
    port, tried, shown = door.getsockname()[1], [], []

    def answer():
        for key in ("0" * 32, ""):
            conn, _ = door.accept()
            with conn:
                nonce = re.search(rb"n=([0-9a-f]+)", conn.recv(4096))[1].decode()
                said = opener.web.hello_answer(key, port, nonce)
                tried.append(key)
                conn.sendall(f"HTTP/1.1 200 OK\r\nContent-Length: {len(said)}\r\n\r\n{said}".encode())
    threading.Thread(target=answer, daemon=True).start()
    monkeypatch.setattr(opener, "BOARDS", {"sessions": (port, "FirewallMate Active Sessions")})
    monkeypatch.setattr(opener, "read_key", lambda: "")
    monkeypatch.setattr(opener, "show", lambda url, folder: shown.append(url))
    with door:
        for _ in range(2):
            assert "access key could not be read" in opener.open_board("sessions")
    assert tried == ["0" * 32, ""] and not shown


def test_an_administrator_without_a_safe_browser_is_told_and_nothing_is_started(opener, monkeypatch):
    module, seen = opener
    seen["states"] = [module.web.OURS]
    monkeypatch.setattr(module, "find_browser", lambda: None)
    monkeypatch.setattr(module, "elevated", lambda: True)
    assert "without administrator rights" in module.open_board("sentinel") and not seen["shown"]
    monkeypatch.setattr(module, "elevated", lambda: False)
    assert module.open_board("sentinel") == "" and len(seen["shown"]) == 1


def test_with_administrator_rights_of_its_own_no_browser_is_started_at_all(opener, monkeypatch):
    module, seen = opener
    seen["states"] = [module.web.OURS]
    monkeypatch.setattr(module, "find_browser", lambda: Path("C:/Program Files/browser.exe"))
    monkeypatch.setattr(module, "elevated", lambda: True)
    monkeypatch.setattr(module, "lent", lambda: True)
    assert "double-click" in module.open_board("sentinel") and not seen["shown"]
    monkeypatch.setattr(module, "lent", lambda: False)          # every program of the account has them
    assert module.open_board("sentinel") == "" and len(seen["shown"]) == 1


@pytest.mark.skipif(os.name != "nt", reason="needs Windows PowerShell")
def test_the_setup_of_the_zip_keeps_no_permission_that_an_old_file_had(tmp_path):
    """Written into the old file, the new one had the permissions somebody once gave that."""
    src, dest = tmp_path / "src", tmp_path / "dest"
    for folder, what in (src, "new"), (dest, "old"):
        folder.mkdir()
        (folder / "restart.ps1").write_text(what, encoding="ascii")
    tools = core._system_directory()
    subprocess.run([str(tools / "icacls.exe"), str(dest / "restart.ps1"), "/grant", "*S-1-1-0:(M)"],
                   check=True, capture_output=True, timeout=60)
    ask = "(Get-Acl -LiteralPath (Join-Path $dest 'restart.ps1')).Sddl\n"
    done = install_parts(src, dest, "'restart.ps1'", before=ask, after=ask)
    before, after = done.stdout.split()
    assert ";;;WD)" in before and ";;;WD)" not in after, done.stderr
    assert (dest / "restart.ps1").read_text(encoding="ascii") == "new"


def install_parts(src, dest, parts, before="", after=""):
    """What setup.ps1 does with the files of the zip. It does not wait here before it tries again."""
    return core.run_powershell(
        "$ErrorActionPreference = 'Stop'\n$src, $dest = $env:ZTS_SRC, $env:ZTS_DEST\n"
        ". (& $env:ZTS_LOADER -ScriptPath $env:ZTS_SETUP -Names 'Install-Parts', 'Move-Soon', 'Remove-Tree')\n"
        "function Start-Sleep { }\n" + before + f"Install-Parts $src $dest ({parts})\n" + after,
        {"ZTS_SRC": str(src), "ZTS_DEST": str(dest), "ZTS_SETUP": str(ROOT / "setup.ps1"),
         "ZTS_LOADER": str(ROOT / "tests" / "ps" / "Import-Functions.ps1")}, timeout=60)


def tree(folder):
    return {path.relative_to(folder).as_posix(): path.read_text(encoding="ascii")
            for path in folder.rglob("*") if path.is_file()}


@pytest.fixture
def two_versions(tmp_path):
    src, dest = tmp_path / "src", tmp_path / "dest"
    for folder, what in (src, "new"), (dest, "old"):
        for name in ("ztmon/core.py", f"ztmon/{what}.py", "static/x.js", "setup.ps1", "README.md"):
            (folder / name).parent.mkdir(parents=True, exist_ok=True)
            (folder / name).write_text(what, encoding="ascii")
    (src / "ztmon" / "__pycache__").mkdir()
    (src / "ztmon" / "__pycache__" / "core.pyc").write_text("new", encoding="ascii")
    (dest / ".venv").mkdir()
    (dest / ".venv" / "python.exe").write_text("old", encoding="ascii")
    # what an earlier setup that was cut off left there
    for left in ("new", "old"):
        (dest / left).mkdir()
        (dest / left / "setup.ps1").write_text("half", encoding="ascii")
    return src, dest


PARTS = "'ztmon', 'static', 'setup.ps1', 'README.md'"


@pytest.mark.skipif(os.name != "nt", reason="asks Windows")
def test_the_setup_of_the_zip_replaces_whole_folders(two_versions):
    src, dest = two_versions
    done = install_parts(src, dest, PARTS)
    assert done.returncode == 0, done.stderr
    assert tree(dest) == {"ztmon/core.py": "new", "ztmon/new.py": "new", "static/x.js": "new", "setup.ps1": "new",
                          "README.md": "new", ".venv/python.exe": "old"}
    assert not (dest / "new").exists() and not (dest / "old").exists()
    # what it is told to replace is everything that runs
    text = (ROOT / "setup.ps1").read_text(encoding="ascii")
    files = text[text.index("    $files = 'sentinel_app.py'"):text.index("    Install-Parts $src $dest (")]
    assert set(re.findall(r"'([^']+)'", files)) >= {
        path.name for path in ROOT.iterdir() if path.suffix in (".py", ".ps1")} - {"conftest.py", "make_icons.py"}
    assert "Install-Parts $src $dest (@('ztmon', 'static', 'templates') + $files)" in text


@pytest.mark.skipif(os.name != "nt", reason="asks Windows")
@pytest.mark.parametrize("fails", ["a copy", "a file in use", "a folder in use"])
def test_a_setup_of_the_zip_that_fails_half_way_leaves_the_version_before_whole(two_versions, fails):
    """Each script was deleted before the new one was copied: after a failed copy there was none."""
    src, dest = two_versions
    was = {name: text for name, text in tree(dest).items() if not name.startswith(("new/", "old/"))}
    parts, hold = PARTS, ""
    if fails == "a copy":
        parts += ", 'not there.ps1'"
    else:
        held = "README.md" if fails == "a file in use" else r"static\x.js"
        hold = f"$held = [IO.File]::Open((Join-Path $dest '{held}'), 'Open', 'Read', 'None')\n"
    done = install_parts(src, dest, parts, before=hold)
    assert done.returncode != 0 and done.stderr.strip()
    # what an earlier one could not put back goes only when all of the new version is there
    left = {"old/setup.ps1": "half"} if fails == "a copy" else {}
    assert tree(dest) == {**was, **left}
    assert not (dest / "new").exists() and (dest / "old").exists() is bool(left)


@pytest.mark.skipif(os.name != "nt", reason="asks Windows")
def test_what_the_setup_of_the_zip_cannot_put_back_is_kept_and_named(two_versions):
    src, dest = two_versions
    # the last part cannot be moved, and from then on nothing else either
    broken = ("$real = ${function:Move-Soon}\nfunction Move-Soon($from, $to) {\n"
              "  if ($script:stuck -or $from -like '*README.md') { $script:stuck = $true; throw 'in use' }\n"
              "  & $real $from $to\n}\n")
    done = install_parts(src, dest, PARTS, before=broken)
    assert done.returncode != 0 and "could not be put back" in done.stdout
    assert (dest / "old" / "ztmon" / "core.py").read_text(encoding="ascii") == "old"


@pytest.mark.skipif(os.name != "nt", reason="asks Windows")
def test_windows_is_asked_whether_the_rights_are_this_programs_alone():
    from ztmon import open as opener
    said = subprocess.run([str(core._system_directory() / "whoami.exe"), "/groups", "/fo", "csv"],
                          capture_output=True, encoding="utf-8", errors="replace", timeout=60).stdout
    high = "S-1-16-12288" in said or "S-1-16-16384" in said
    assert opener.elevated() is high
    assert high or opener.lent() is False


# launch.ps1, from where it chooses the browser to its end. Only what is said to exist exists.
LAUNCH = """
function Test-Path($LiteralPath) {{ $LiteralPath -like '{exists}' }}
function Start-Process($FilePath, $ArgumentList) {{ "started $FilePath $ArgumentList" }}
function Show-Message($text) {{ "told $text" }}
$App = 'sessions'
$env:LOCALAPPDATA = $env:ProgramFiles = ${{env:ProgramFiles(x86)}} = 'C:\\planted'
$isAdmin = {admin}; $lent = {lent}; $url = 'http://127.0.0.1:5055/?t=x'
"""


@pytest.mark.skipif(os.name != "nt", reason="needs Windows PowerShell")
@pytest.mark.parametrize("exists, admin, does", [
    ("*", "lent", "told .*double-click"),
    (r"*\AppData\Local\*", "$false", r"started [A-Z]:\\.*\\AppData\\Local\\.*brave\.exe --user-data-dir=.*"
                                      r"\\AppData\\Local\\FirewallMate\\browser-sessions-[0-9a-f]{8}. --app="),
    (r"*\AppData\Local\*", "$true", "told .*without administrator rights"),
    (r"C:\planted\*", "$true", "told .*without administrator rights"),
    ("nothing", "$false", r"started http://127\.0\.0\.1:5055/"),
    ("*msedge.exe", "$true", r"started [A-Z]:\\Program Files.*msedge\.exe"),
])
def test_launch_starts_no_program_as_administrator_that_anybody_can_replace(tmp_path, exists, admin, does):
    text = (ROOT / "launch.ps1").read_text(encoding="ascii")
    script = tmp_path / "launch-end.ps1"
    lent, admin = ("$true", "$true") if admin == "lent" else ("$false", admin)
    start = LAUNCH.format(exists=exists, admin=admin, lent=lent)
    script.write_text(start + text[text.index("# 4. open in a browser"):], encoding="ascii")
    done = subprocess.run([core.POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File",
                           str(script)], capture_output=True, encoding="utf-8", errors="replace", timeout=120)
    assert re.match(does, done.stdout.replace("\n", " ")), done.stdout + done.stderr


@pytest.mark.skipif(os.name != "nt", reason="needs Windows PowerShell")
@pytest.mark.parametrize("python, lent, starts, does", [
    (True, "$false", "'started'", r"^started .*\.venv\\Scripts\\pythonw\.exe -E -s -m ztmon\.open sessions in .*home$"),
    (True, "$true", "'started'", "^went on$"),              # it says why nothing is opened
    (False, "$false", "'started'", "^went on$"),
    (True, "$false", "throw 'no'", "^went on$"),
])
def test_launch_leaves_the_window_to_the_same_program_as_the_installers_shortcut(tmp_path, python, lent, starts, does):
    text, home = (ROOT / "launch.ps1").read_text(encoding="ascii"), tmp_path / "home"
    if python:
        (home / ".venv" / "Scripts").mkdir(parents=True)
        (home / ".venv" / "Scripts" / "pythonw.exe").write_text("x", encoding="ascii")
    script = tmp_path / "launch-hand-over.ps1"
    script.write_text(f"""function Start-Process($FilePath, $ArgumentList, $WorkingDirectory) {{
    $how = {starts}; "$how $FilePath $ArgumentList in $WorkingDirectory" }}
$ErrorActionPreference = 'Stop'; $root = '{home}'; $App = 'sessions'; $lent = {lent}
""" + text[text.index("# ztmon/open.py does the rest"):text.index("# 3. sign the browser in")] + "'went on'\n",
                      encoding="utf-8-sig")       # Windows PowerShell reads a folder's name rightly only with the mark
    done = subprocess.run([core.POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File",
                           str(script)], capture_output=True, encoding="utf-8", errors="replace", timeout=120)
    assert re.search(does, done.stdout.strip()), done.stdout + done.stderr
    assert "$key" not in text[text.index("# ztmon/open.py does the rest"):text.index("# 3. sign the browser in")]


def test_launch_knows_whether_it_has_rights_of_its_own_before_it_starts_anything():
    text = (ROOT / "launch.ps1").read_text(encoding="ascii")
    known = text.index("\n$lent = $isAdmin")
    assert known < min(at.start() for at in re.finditer(r"^\s*Start-Process", text, re.MULTILINE))


@pytest.mark.skipif(os.name != "nt", reason="needs Windows PowerShell")
@pytest.mark.parametrize("python, no_browser, lent, starts, does", [
    (True, "$false", "$false", "'started'",
     r"^started .*\.venv\\Scripts\\pythonw\.exe -E -s -m ztmon\.open sentinel in .*home$"),
    (True, "$true", "$false", "'started'", "^told "),
    (True, "$false", "$true", "'started'", "^told "),
    (False, "$false", "$false", "'started'", "^told "),
    (True, "$false", "$false", "throw 'no'", "^told "),
])
def test_launch_leaves_it_to_the_same_program_to_say_who_has_the_port(tmp_path, python, no_browser, lent, starts, does):
    text, home = (ROOT / "launch.ps1").read_text(encoding="ascii"), tmp_path / "home"
    if python:
        (home / ".venv" / "Scripts").mkdir(parents=True)
        (home / ".venv" / "Scripts" / "pythonw.exe").write_text("x", encoding="ascii")
    script = tmp_path / "launch-stranger.ps1"
    script.write_text(f"""function Start-Process($FilePath, $ArgumentList, $WorkingDirectory) {{
    $how = {starts}; "$how $FilePath $ArgumentList in $WorkingDirectory" }}
function Show-Message($text) {{ "told $text" }}
$ErrorActionPreference = 'Stop'; $root = '{home}'; $App = 'sentinel'; $NoBrowser = [switch]{no_browser}
$port = 5055; $cfg = @{{ Title = 'FirewallMate' }}; $state = 'stranger'; $lent = {lent}
""" + text[text.index("if ($state -ne 'ours') {"):text.index("if ($NoBrowser) { exit 0 }")] + "'went on'\n",
                      encoding="utf-8-sig")
    done = subprocess.run([core.POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File",
                           str(script)], capture_output=True, encoding="utf-8", errors="replace", timeout=120)
    said = " ".join(done.stdout.split())
    assert re.search(does, said) and "went on" not in said, done.stdout + done.stderr
    # by itself it does not know who has the port, nor whether alerts still come
    assert said.startswith("started") or "or FirewallMate itself, if it does not answer now" in said
    assert "lerts" not in said


def test_the_build_takes_no_settings_of_pip_from_this_pc(builder, monkeypatch):
    ran = []
    monkeypatch.setenv("PIP_CONFIG_FILE", "C:\\somewhere\\pip.ini")
    monkeypatch.setattr(builder.subprocess, "run", lambda args, **more: ran.append((args, more)))
    builder.pip("download")
    [(args, more)] = ran
    assert more["env"]["PIP_CONFIG_FILE"] == os.devnull and more["check"] is True and "--isolated" in args
    assert {**more["env"], "PIP_CONFIG_FILE": ""} == {**os.environ, "PIP_CONFIG_FILE": ""}


def test_the_browser_gets_a_profile_of_its_own(monkeypatch, tmp_path):
    from ztmon import open as opener
    started, opened = [], []
    monkeypatch.setattr(opener.subprocess, "Popen", lambda args, **k: started.append(args))
    monkeypatch.setattr(opener.webbrowser, "open", lambda url: opened.append(url) or True)
    monkeypatch.setattr(core, "_known_folder", lambda name: tmp_path / name)
    monkeypatch.setattr(opener, "elevated", lambda: False)
    opener.show("http://127.0.0.1:5055/?t=x", opener.profile("sentinel"))
    assert opened == ["http://127.0.0.1:5055/?t=x"] and not started
    browser = (tmp_path / "ProgramFiles").joinpath(*opener.BROWSERS[3].split("\\"))
    browser.parent.mkdir(parents=True)
    browser.write_text("x", encoding="ascii")
    monkeypatch.setattr(opener, "BROWSERS", ("/".join(opener.BROWSERS[3].split("\\")),))
    opener.show("http://127.0.0.1:5055/?t=x", opener.profile("sentinel"))
    assert started[0][0] == str(browser) and "--app=http://127.0.0.1:5055/?t=x" in started[0]
    own = (tmp_path / "LocalAppData" / "FirewallMate" / "browser").as_posix()
    assert f"--user-data-dir={own}" in [part.replace("\\", "/") for part in started[0]]           # for Linux too


@pytest.mark.parametrize("browser", [True, False])
def test_a_browser_that_does_not_start_is_told(monkeypatch, tmp_path, browser):
    """A shortcut has no console: whoever double-clicked it saw nothing at all."""
    from ztmon import open as opener
    told = []

    def refused(*args, **kwargs):
        raise PermissionError(13, "refused by a rule")
    for name, stand_in in {"listening": lambda port, key: opener.web.OURS, "read_key": lambda: "k" * 43,
                           "tidy_desktop": lambda: None, "lent": lambda: False, "elevated": lambda: False,
                           "find_browser": lambda: tmp_path / "browser.exe" if browser else None,
                           "tell": told.append}.items():
        monkeypatch.setattr(opener, name, stand_in)
    monkeypatch.setattr(opener.web, "signed_in", lambda port, key: "")
    monkeypatch.setattr(opener.subprocess, "Popen", refused)
    monkeypatch.setattr(opener.webbrowser, "open", lambda url: False)
    monkeypatch.setattr(sys, "argv", ["open"])
    assert opener.main() == 1 and len(told) == 1 and "The page could not be opened: " in told[0]
    assert ("refused by a rule" if browser else "could not start your browser") in told[0] and "?t=" not in told[0]


def test_a_task_that_windows_does_not_start_in_time_is_told(monkeypatch, tmp_path):
    from ztmon import open as opener
    monkeypatch.setattr(opener.core, "_system_directory", lambda: tmp_path)
    monkeypatch.setattr(opener, "listening", lambda port, key: opener.web.FREE)
    monkeypatch.setattr(opener, "read_key", lambda: "k" * 43)
    for problem in subprocess.TimeoutExpired("schtasks.exe", 60), FileNotFoundError(2, "no such file"):
        def run(*args, problem=problem, **kwargs):
            raise problem
        monkeypatch.setattr(opener.subprocess, "run", run)
        assert "could not be started" in opener.open_board("sentinel")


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
    assert opener.listening(5055, "k" * 43) == "stranger" and asked == ["k" * 43]
    monkeypatch.setattr(opener.core, "_system_directory", lambda: tmp_path)
    monkeypatch.setattr(opener.subprocess, "run", lambda args, **k: ran.append(args) or
                        opener.subprocess.CompletedProcess(args, 0))
    assert opener.start_task("FirewallMate") is True
    assert ran == [[str(tmp_path / "schtasks.exe"), "/Run", "/TN", "\\FirewallMate"]]
