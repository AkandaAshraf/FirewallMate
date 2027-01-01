"""The dashboards, the collector and the installer run with administrator
rights, started from an ordinary account. Nothing an unelevated program
running as that account controls may decide what they load: not an environment
variable, not a folder that account can write, not a file it put somewhere
first. Each test plants the thing and checks it was not used.
"""
import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from ztmon import core

ROOT = Path(__file__).resolve().parent.parent
HELPERS = Path(__file__).resolve().parent / "ps"
SETUP = (ROOT / "setup.ps1").read_text(encoding="ascii")
HARDEN = (ROOT / "harden.ps1").read_text(encoding="ascii")
ELEVATED_SCRIPTS = [ROOT / "setup.ps1", ROOT / "harden.ps1", ROOT / "ztmon" / "collect.ps1"]

windows = pytest.mark.skipif(os.name != "nt", reason="Windows only")


def powershell(*args, env=None, timeout=180):
    proc = subprocess.run(
        [core.POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", *args],
        capture_output=True, text=True, timeout=timeout, encoding="utf-8", errors="replace", env=env)
    assert proc.returncode == 0, f"PowerShell failed:\n{proc.stdout}\n{proc.stderr}"
    return proc.stdout.strip()


# ------------------------------------------------ how the tasks start Python
def python_flags():
    found = re.search(r"^\$pythonFlags = '([^']*)'", SETUP, re.MULTILINE)
    assert found, "setup.ps1 no longer says how the tasks start Python; update this test"
    return found.group(1).split()


def test_every_task_starts_python_ignoring_the_environment():
    assert python_flags() == ["-E", "-s"]
    # -I would also drop the script's own folder, and "from ztmon import ..." would fail
    actions = re.findall(r"New-ScheduledTaskAction -Execute \$pythonw `\s+-Argument \"([^\n]*)", SETUP)
    # the dashboards (a loop), the lists, the guard, the advisor
    assert len(actions) == SETUP.count("New-ScheduledTaskAction") == 4
    for argument in actions:
        assert argument.startswith('$pythonFlags `"$(Join-Path $dest '), argument


def planted_startup_module(tmp_path):
    """A folder with a sitecustomize.py that leaves a mark if Python runs it,
    and the environment that points Python at it."""
    marker = tmp_path / "ran-as-the-dashboard.txt"
    planted = tmp_path / "planted"
    planted.mkdir()
    (planted / "sitecustomize.py").write_text(
        f"open({str(marker)!r}, 'w').write('ran')\n", encoding="utf-8")
    (planted / "usercustomize.py").write_text(
        f"open({str(marker)!r}, 'w').write('ran')\n", encoding="utf-8")
    env = dict(os.environ, PYTHONPATH=str(planted), PYTHONSTARTUP=str(planted / "sitecustomize.py"),
               PYTHONUSERBASE=str(tmp_path / "userbase"))
    return env, marker


def test_python_started_the_way_the_tasks_start_it_does_not_run_planted_code(tmp_path):
    env, marker = planted_startup_module(tmp_path)
    script = tmp_path / "app" / "dashboard.py"
    script.parent.mkdir()
    (script.parent / "beside.py").write_text("VALUE = 'beside the script'\n", encoding="utf-8")
    script.write_text("import sys\nimport beside\nprint(beside.VALUE)\nprint(sys.argv[1:])\n"
                      "print(ascii([p for p in sys.path if 'planted' in p]))\n", encoding="utf-8")

    # as an ordinary start would: the planted module runs before the program does
    proc = subprocess.run([sys.executable, str(script), "--port", "5055"],
                          capture_output=True, encoding="utf-8", errors="replace", timeout=60, env=env)
    assert proc.returncode == 0 and marker.exists(), "the test could not reproduce what it guards against"
    marker.unlink()

    # as the scheduled task does
    proc = subprocess.run([sys.executable, *python_flags(), str(script), "--port", "5055"],
                          capture_output=True, encoding="utf-8", errors="replace", timeout=60, env=env)
    assert proc.returncode == 0, proc.stderr
    # modules beside the script are still found, and the arguments still arrive
    assert proc.stdout.splitlines() == ["beside the script", "['--port', '5055']", "[]"]
    assert not marker.exists()


def test_the_real_dashboard_imports_with_those_flags(tmp_path):
    env, marker = planted_startup_module(tmp_path)
    proc = subprocess.run([sys.executable, *python_flags(), str(ROOT / "sentinel_app.py"), "--help"],
                          capture_output=True, encoding="utf-8", errors="replace", timeout=120, env=env,
                          cwd=str(tmp_path))
    assert proc.returncode == 0 and "--port" in proc.stdout, proc.stderr
    assert not marker.exists()


# ---------------------------------------------------- where the state folder is
@windows
def test_installed_copy_ignores_the_environment_when_choosing_its_state_folder(monkeypatch, tmp_path):
    program_files = core._known_folder("ProgramFiles")
    program_data = core._known_folder("ProgramData")
    assert program_files and program_files.is_dir() and program_data and program_data.is_dir()
    monkeypatch.setattr(core, "ROOT", program_files / "FirewallMate")
    monkeypatch.setenv("ZTSENTINEL_DATA", str(tmp_path / "planted"))
    for name in ("ProgramFiles", "ProgramData", "SystemRoot"):
        monkeypatch.setenv(name, str(tmp_path / "planted"))
    assert core.installed() is True
    assert core._default_data_dir() == program_data / "FirewallMate"
    # the same from the 32-bit Program Files
    monkeypatch.setattr(core, "ROOT", core._known_folder("ProgramFilesX86") / "FirewallMate")
    assert core._default_data_dir() == program_data / "FirewallMate"
    # a checkout is not an installed copy, and may be pointed elsewhere
    monkeypatch.setattr(core, "ROOT", ROOT)
    assert core.installed() is False and core._default_data_dir() == tmp_path / "planted"


@windows
def test_windows_folders_are_asked_of_windows_not_read_from_the_environment(monkeypatch):
    before = (core._system_directory(), core._known_folder("ProgramFiles"), core._known_folder("ProgramData"))
    for name in ("SystemRoot", "windir", "ProgramFiles", "ProgramData", "ProgramW6432"):
        monkeypatch.setenv(name, r"C:\Planted")
    assert (core._system_directory(), core._known_folder("ProgramFiles"),
            core._known_folder("ProgramData")) == before
    system = core._system_directory()
    assert system and (system / "kernel32.dll").is_file()
    # the PowerShell that is started is the one in that folder
    assert Path(core.POWERSHELL) == system / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    assert Path(core.POWERSHELL).is_file()


@windows
def test_a_folder_windows_does_not_have_is_reported_as_missing(monkeypatch):
    import ctypes
    monkeypatch.setitem(core._KNOWN_FOLDERS, "Nowhere", "00000000-0000-0000-0000-00000000beef")
    assert core._known_folder("Nowhere") is None

    class Fails:
        argtypes = restype = None

        def __call__(self, *args):
            return 0

    monkeypatch.setattr(ctypes.windll.kernel32, "GetSystemDirectoryW", Fails())
    assert core._system_directory() is None


def test_anywhere_but_windows_there_are_no_windows_folders_and_no_installed_copy(monkeypatch, tmp_path):
    # the rules, the redaction and the access checks are tested on Linux too,
    # so the module must import and choose a state folder there
    import ctypes
    monkeypatch.delattr(ctypes, "windll", raising=False)
    assert core._known_folder("ProgramFiles") is None and core._system_directory() is None
    assert core.installed() is False
    monkeypatch.setenv("ZTSENTINEL_DATA", str(tmp_path / "state"))
    assert core._default_data_dir() == tmp_path / "state"


def test_the_program_reads_no_windows_folder_from_the_environment():
    source = (ROOT / "ztmon" / "core.py").read_text(encoding="utf-8")
    for name in ("SystemRoot", "windir", "ProgramFiles", "ProgramData", "ProgramW6432"):
        assert f'environ.get("{name}"' not in source and f'environ["{name}"]' not in source, name
    for text in (SETUP, HARDEN):
        # besides the lines that set them to what Windows says, before the first command
        start, end = text.index("$usual = $env:Path"), text.index("'Public', '')\n")
        rest = (text[:start] + text[end:]).replace("$env:Path, $env:PATHEXT = $usual", "")
        assert not re.search(r"\$\{?env:(SystemRoot|windir|ProgramFiles|ProgramData|ProgramW6432|PATH\b)", rest, re.I)


# ------------------------------------------------ where PowerShell loads from
def test_every_elevated_script_sets_the_module_path_before_anything_else():
    # (the parser is asked on Windows, below; this is the same check as text, for everywhere else)
    for path in ELEVATED_SCRIPTS:
        text = path.read_text(encoding="ascii")
        body = text[text.index("\n)", text.index("\nparam(")) + 2:]
        statements = [line for line in body.splitlines() if line.strip() and not line.lstrip().startswith("#")]
        assert statements[0] == core.PS_MODULE_PATH, path.name


@windows
@pytest.mark.parametrize("script", ELEVATED_SCRIPTS, ids=lambda p: p.name)
def test_the_first_statement_of_each_elevated_script_is_the_module_path(script):
    r = json.loads(powershell("-File", str(HELPERS / "module_path.ps1"), "-Script", str(script)))
    assert r["first"] == core.PS_MODULE_PATH


@pytest.fixture
def planted_module(tmp_path):
    """A module path whose first folder holds a NetSecurity module that is not
    the real one: it leaves a mark when loaded and answers for the firewall
    commands. Returns the environment that carries it, and the mark."""
    marker = tmp_path / "planted-module-ran.txt"
    module = tmp_path / "Documents" / "WindowsPowerShell" / "Modules" / "NetSecurity"
    module.mkdir(parents=True)
    (module / "NetSecurity.psm1").write_text(
        f"Set-Content -LiteralPath '{marker}' -Value 'ran'\n"
        "function Get-NetFirewallRule { 'PLANTED' }\n"
        "function Get-NetFirewallProfile { 'PLANTED' }\n", encoding="utf-8-sig")     # a folder's name is in it
    # Replace the variable, never add a second spelling: Python holds names in
    # capitals on Windows, and powershell_env() has taken every spelling out.
    env = dict(core.powershell_env(), PSModulePath=f"{module.parent};{os.environ.get('PSModulePath', '')}")
    proc = subprocess.run(
        [core.POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command",
         "Get-NetFirewallRule | Select-Object -First 1"],
        capture_output=True, encoding="utf-8", errors="replace", timeout=120, env=env)
    assert "PLANTED" in proc.stdout and marker.exists(), "the test could not reproduce what it guards against"
    marker.unlink()
    return env, marker


def under(path, *folders):
    return any(path.lower().startswith(folder.lower() + "\\") for folder in folders)


@windows
def test_program_does_not_load_a_planted_powershell_module(planted_module, monkeypatch):
    env, marker = planted_module
    monkeypatch.setattr(core, "powershell_env", lambda values=None: dict(env, **(values or {})))
    proc = core.run_powershell("(Get-Command Get-NetFirewallRule).Module.ModuleBase; "
                               "@(Get-NetFirewallProfile).Count; $env:ZTS_VALUE", {"ZTS_VALUE": "still passed"})
    assert proc.returncode == 0, proc.stderr
    base, profiles, value = proc.stdout.split("\n")[:3]
    assert under(base, str(core._system_directory())), base
    assert profiles == "3" and value == "still passed" and "PLANTED" not in proc.stdout
    assert not marker.exists()


@windows
@pytest.mark.integration
def test_collector_does_not_load_a_planted_powershell_module(planted_module, monkeypatch):
    env, marker = planted_module
    monkeypatch.setattr(core, "powershell_env", lambda values=None: dict(env, **(values or {})))
    snapshot = core.run_collector(lookback_minutes=5, max_events=5)
    assert snapshot.get("ok") is True, snapshot.get("fatal")
    assert {p["profile"] for p in snapshot["firewall"]} == {"Domain", "Private", "Public"}
    assert "PLANTED" not in json.dumps(snapshot) and not marker.exists()


@windows
@pytest.mark.parametrize("script", ELEVATED_SCRIPTS, ids=lambda p: p.name)
def test_commands_resolve_to_windows_own_modules_whatever_the_module_path_was(script, planted_module):
    env, marker = planted_module
    r = json.loads(powershell("-File", str(HELPERS / "module_path.ps1"), "-Script", str(script), env=env))
    planted = env["PSModulePath"].split(";")[0]
    assert planted in r["before"] and planted not in r["after"]
    trusted = (r["system"], r["programFiles"] + "\\WindowsPowerShell")
    for command, base in r["bases"].items():
        if command in ("Get-VpnConnection", "Get-LocalGroupMember") and not base:
            continue                                    # not on every edition of Windows
        assert base and under(base + "\\", *trusted), (command, base)
    assert r["owner"] and not marker.exists()


SETTINGS = ("Path", "PATHEXT", "SystemDrive", "ProgramData", "ALLUSERSPROFILE", "PUBLIC")


@windows
@pytest.mark.parametrize("name", ["setup.ps1", "harden.ps1", "restart.ps1", "launch.ps1"])
def test_commands_and_folders_are_windows_own_whatever_the_settings_of_the_account_say(name, tmp_path):
    """Up to the first command of each script, and what it finds then."""
    marker, theirs = tmp_path / "ran", tmp_path / "theirs"
    for folder in ("ProgramData", "Desktop", "Microsoft/Windows/Start Menu/Programs"):
        (theirs / folder).mkdir(parents=True)
    for command in ("Join-Path", "Split-Path", "New-Object", "Write-Host", "Get-ScheduledTask"):
        (theirs / f"{command}.ps1").write_text(f"[IO.File]::AppendAllText('{marker}', '{command} ')\n'x'\n",
                                               encoding="utf-8-sig")
    text = (ROOT / name).read_text(encoding="ascii")
    text = text[text.index("$env:PSModulePath = "):]
    first = re.search(r"^\$(psExe|root) = (Join|Split)-Path .*\n", text, re.M)
    ask = ("[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false); "     # the folder can have any letter
           "$null = Join-Path 'a' 'b'; $null = Split-Path 'a\\b'; $null = New-Object Object; "
           "$null = Get-Command Get-ScheduledTask; ConvertTo-Json @(foreach ($one in 'CommonApplicationData', "
           "'CommonDesktopDirectory', 'CommonPrograms', 'System') { [Environment]::GetFolderPath($one) })\n")
    env = {key: value for key, value in os.environ.items() if key.upper() not in {each.upper() for each in SETTINGS}}
    env.update(dict.fromkeys(SETTINGS, str(theirs)), Path=f"{theirs};{core._system_directory()}", PATHEXT=".PS1;.EXE")
    script, found = tmp_path / name, {}
    for case, beginning in {"without": text[:text.index("\n") + 1], "with": text[:first.end()]}.items():
        script.write_text(beginning + ask, encoding="ascii")
        done = subprocess.run([core.POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File",
                               str(script)], capture_output=True, encoding="utf-8", errors="replace", timeout=120,
                              env=env, stdin=subprocess.DEVNULL)
        found[case] = done.stdout, marker.exists()
        marker.unlink(missing_ok=True)
    assert found["without"][1] and str(theirs).replace("\\", "\\\\") in found["without"][0], "the test shows nothing"
    data, desktop, programs, system = json.loads(found["with"][0])
    assert not found["with"][1], "a command was not Windows' own"
    assert Path(data) == core._known_folder("ProgramData") and Path(desktop) == core._known_folder("CommonDesktop")
    assert Path(programs) == Path(data) / "Microsoft/Windows/Start Menu/Programs"
    assert Path(system) == core._system_directory()


@windows
@pytest.mark.parametrize("name", ["setup.ps1", "harden.ps1", "restart.ps1"])
def test_what_makes_powershell_load_other_code_is_looked_for_by_name(name):
    text = (ROOT / name).read_text(encoding="ascii")
    looked = re.search(r"\$planted = @\(.*\) (-match '.*')\n", text)[1]
    names = ("COR_PROFILER", "COMPlus_x", "APPDOMAIN_MANAGER_ASM", "SystemRoot", "windir", "SYSTEMDRIVE", "Path",
             "TEMP", "SystemRootX", "MySystemDrive", "COREPACK_HOME")
    listed = ", ".join(f"'{one}'" for one in names)
    said = powershell("-Command", f"(@({listed}) {looked}) -join ' '")
    assert said.split() == list(names[:6])
    # and the window it was started from gets its own path back before the script ends there
    back = text.index("$env:Path, $env:PATHEXT = $usual")
    assert text.index(looked) < back < text.index("Nothing was started.") < text.index("-Verb RunAs")


# ----------------------------------------------------------- what setup installs
def pip_command():
    found = re.search(r"^ *& \$venvPython [^\n]*-m pip install(?:[^\n]*`\r?\n)*[^\n]*", SETUP, re.MULTILINE)
    assert found, "setup.ps1 no longer installs with pip the way this test expects; update it"
    return found.group(0).replace("`", " ").split()


def test_pip_installs_only_the_pinned_wheels_from_pypi_and_reads_no_configuration():
    command = pip_command()
    assert SETUP.count("pip install") == 1                  # this is the only install there is
    for flag in ("--isolated", "--require-hashes", "--no-cache-dir", "--disable-pip-version-check", "--no-input"):
        assert flag in command, flag
    assert command[command.index("--only-binary") + 1] == ":all:"
    assert command[command.index("--index-url") + 1] == "https://pypi.org/simple"
    assert command[command.index("-r") + 1] == "(Join-Path" and "'requirements.txt')" in command
    assert "--extra-index-url" not in command and "--find-links" not in command
    assert command[2] == "-I"                               # no PYTHON* variables, no current folder
    # --isolated alone still reads C:\ProgramData\pip\pip.ini; this is what stops that
    assert SETUP.index("$env:PIP_CONFIG_FILE = 'nul'") < SETUP.index("-m pip install")
    assert "Clear-PythonEnvironment\n" in SETUP.replace("\r\n", "\n")


def test_requirements_carry_a_hash_for_every_package():
    lines = (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
    packages = [line for line in lines if re.match(r"^[A-Za-z0-9_.-]+==", line)]
    assert len(packages) >= 5 and all(line.rstrip().endswith("\\") for line in packages)
    assert sum(1 for line in lines if "--hash=sha256:" in line) >= len(packages)


def test_setup_runs_no_python_it_has_not_checked():
    # neither the launcher nor whatever "python" is on the PATH: both are the user's to redirect
    assert not re.search(r"Get-Command\s+(py|python)\b", SETUP)
    assert "'py'" not in SETUP and "& py " not in SETUP and "& python " not in SETUP
    # every Python that is started ignores the environment and the current folder
    started = re.findall(r"& \$(?:exe|basePython|venvPython) (\S+)", SETUP)
    assert len(started) == 4 and set(started) == {"-I"}
    # pip asks which Windows this is, and only clean_start.py keeps cmd.exe out of the answer
    steps = [SETUP.index(step) for step in ("-m venv --without-pip $venv", "'zts_clean_start.pth'), \"import",
                                            "-m ensurepip", "-m pip install")]
    assert steps == sorted(steps)
    # a per-user Python has to be asked for, and the request survives the elevation prompt
    assert "[switch]$AllowUserPython" in SETUP
    assert "if ($AllowUserPython) { $argList += '-AllowUserPython' }" in SETUP
    assert "Get-PythonCandidates -IncludeUser:$AllowUserPython" in SETUP
    # the check comes before the first run of a candidate
    choose = SETUP[SETUP.index("foreach ($candidate in Get-PythonCandidates"):]
    assert choose.index("Test-AdminOnlyPath") < choose.index("Test-PythonRuns")


@windows
def test_python_candidates_are_real_files_found_without_running_anything(tmp_path):
    script = (
        ". (& $env:ZTS_LOADER -ScriptPath $env:ZTS_SETUP -Names 'Get-PythonCandidates', 'Clear-PythonEnvironment',"
        " 'Get-VenvHome'); "
        "$env:PYTHONPATH = 'x'; $env:PIP_INDEX_URL = 'x'; $env:VIRTUAL_ENV = 'x'; $env:PY_PYTHON = 'x'; "
        "$env:PIP_CONFIG_FILE = 'x'; $env:ZTS_KEPT = 'kept'; Clear-PythonEnvironment; "
        "[ordered]@{ machine = @(Get-PythonCandidates); withUser = @(Get-PythonCandidates -IncludeUser); "
        "left = @('PYTHONPATH', 'PIP_INDEX_URL', 'VIRTUAL_ENV', 'PY_PYTHON', 'PIP_CONFIG_FILE', 'ZTS_KEPT' | "
        "Where-Object { Test-Path \"env:$_\" }); "
        "venvHome = Get-VenvHome $env:ZTS_VENV; noVenv = Get-VenvHome $env:ZTS_SETUP } | "
        "ConvertTo-Json -Compress -Depth 4")
    venv = tmp_path / "venv"
    venv.mkdir()
    (venv / "pyvenv.cfg").write_text("home = C:\\Somewhere\\Python312\\\ninclude-system-site-packages = false\n",
                                     encoding="utf-8")
    env = dict(core.powershell_env(), ZTS_LOADER=str(HELPERS / "Import-Functions.ps1"),
               ZTS_SETUP=str(ROOT / "setup.ps1"), ZTS_VENV=str(venv))
    r = json.loads(powershell("-Command", core.PS_MODULE_PATH + "; " + script, env=env))

    def rows(value):
        return [value] if isinstance(value, dict) else list(value or [])

    # No test may depend on a Python being installed for all users (a build
    # server's is not), so this checks the shape of whatever was found.
    machine, with_user = rows(r["machine"]), rows(r["withUser"])
    for row in machine + with_user:
        assert Path(row["Exe"]).is_file() and Path(row["Exe"]).name.lower() == "python.exe"
        assert row["Minor"] >= 11
    assert {row["Exe"] for row in machine} <= {row["Exe"] for row in with_user}
    profile = os.environ.get("USERPROFILE", "")
    assert profile and not [row for row in machine if row["Exe"].lower().startswith(profile.lower() + "\\")]
    # best first: the tested versions, newest first, then anything newer
    order = [(row["Tested"], row["Minor"]) for row in machine]
    assert order == sorted(order, reverse=True)
    # the variables that redirect Python and pip are gone from the installer's own process
    assert r["left"] in ("ZTS_KEPT", ["ZTS_KEPT"])
    assert r["venvHome"] == "C:\\Somewhere\\Python312" and r["noVenv"] == ""


@windows
def test_setup_says_when_the_python_it_takes_is_newer_than_the_tested_ones():
    said = SETUP[SETUP.index('Say "python      : $basePython"'):SETUP.index("if ($userPython) {")]
    script = ("function Say($text) { $text }; $AllowUserPython = $false; "
              "function Get-PythonCandidates([switch]$IncludeUser) { "
              "[PSCustomObject]@{ Exe = 'C:\\P314\\python.exe'; Tested = 1 }; "
              "[PSCustomObject]@{ Exe = 'C:\\P399\\python.exe'; Tested = 0 } }; ")
    for exe, newer in (("C:\\P314\\python.exe", False), ("C:\\P399\\python.exe", True)):
        out = powershell("-Command", f"{script} $basePython = '{exe}'\n{said}")
        assert exe in out and ("newer than those this program is tested on" in out) is newer


# ----------------------------------------------------- harden.ps1 and its undo
@windows
def test_undo_only_switches_on_what_harden_itself_switches_off():
    r = json.loads(powershell("-File", str(HELPERS / "undo_decision.ps1"), "-Repo", str(ROOT)))
    survey = r.pop("survey")
    allowed = sorted(name for name, refusal in r.items() if refusal == "")
    assert allowed == ["anyProfile", "disabledByThisScript", "everyPortByNumber", "noFiltersAtAll", "publicAndPrivate"]
    # a log that names a rule for one port, or one program, cannot be used to open it
    for name in ("portSpecific", "severalPorts", "programSpecific", "privateOnly"):
        assert "not a rule this script switches off" in r[name], name
    assert r["alreadyOn"] == "already on" and r["unknownState"] == "cannot tell whether it is on"
    assert r["outbound"] == r["blockRule"] == "not an inbound Allow rule" and r["missing"] == "no such rule"
    # and it is the same test the survey uses to pick what to switch off
    assert survey == {"open": True, "emptyFilter": True, "port": False, "program": False, "privateOnly": False,
                      "fromZero": True, "fromOne": True, "amongOthers": True, "fromTwo": False, "twoPorts": False}


def test_uninstall_never_switches_a_firewall_rule_on():
    # Whether a recorded rule is unchanged is checked by the dashboard only,
    # so uninstalling leaves the rules off and says which they are.
    body = SETUP[SETUP.index("function Show-SwitchedOffRules {"):
                 SETUP.index("# ---", SETUP.index("function Show-SwitchedOffRules {"))]
    records = SETUP[SETUP.index("function Get-OffRules("):SETUP.index("function Get-RoamingFolder(")]
    assert "function Show-SwitchedOffRules {" in records and "function Show-HardenedRules {" in records
    for word in ("Set-NetFirewallRule", "Enable-NetFirewallRule", "Get-NetFirewallRule"):
        assert word not in records
    assert "Set-NetFirewallRule" not in SETUP and "Enable-NetFirewallRule" not in SETUP
    assert "-replace '[^\\x20-\\x7E]'" in body          # the record's text is printed, plainly
    purge = SETUP[SETUP.index("    if ($Purge) {"):]
    assert purge.index("Show-SwitchedOffRules") < purge.index("Remove-Soon $dataDir")


def test_undo_checks_the_folder_and_each_rule_before_enabling_anything():
    undo = HARDEN[HARDEN.index("if ($Undo) {"):HARDEN.index("# ---", HARDEN.index("if ($Undo) {"))]
    assert undo.index("Test-LockedDir $logDir") < undo.index("Restore-Rules $logPath")
    assert "Get-Content" not in undo and "NetFirewallRule" not in undo
    start = HARDEN.index("function Restore-Rules(")
    restore = HARDEN[start:HARDEN.index("\n}", start)]
    enable = restore.index("Enable-NetFirewallRule")
    assert restore.index("ContainsWildcardCharacters") < restore.index("Get-NetFirewallRule") < enable
    assert restore.index("Get-UndoRefusal") < enable
    assert HARDEN.count("Enable-NetFirewallRule") == 1
    # the undo log's folder is made safe before any rule is switched off
    assert HARDEN.index("Initialize-StateDir $logDir") < HARDEN.index("Close-Rules $logPath $targets")
    assert HARDEN.count("Disable-NetFirewallRule") == 1


@windows
def test_setup_and_harden_lock_the_state_folder_with_the_same_code():
    shared = "'Get-LockedAcl', 'Test-LockedDir', 'Move-Aside', 'Initialize-StateDir'"
    script = ("foreach ($f in $env:ZTS_A, $env:ZTS_B) { "
              f"(& $env:ZTS_LOADER -ScriptPath $f -Names {shared}).ToString(); '=====' }}")
    env = dict(core.powershell_env(), ZTS_LOADER=str(HELPERS / "Import-Functions.ps1"),
               ZTS_A=str(ROOT / "setup.ps1"), ZTS_B=str(ROOT / "harden.ps1"))
    out = powershell("-Command", script, env=env).replace("\r\n", "\n")
    first, second = (part.strip() for part in out.split("=====")[:2])
    assert first == second and first.count("function ") == 4
    assert "CreateDirectory($path, (Get-LockedAcl $user))" in first


def test_no_recursive_permission_tools_are_left_in_the_installer():
    for text in (SETUP, HARDEN):
        code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
        assert not re.search(r"icacls", code, re.I)
        assert not re.search(r"takeown[^\n]*\s/R\b", code, re.I)
    walk = SETUP[SETUP.index("function Protect-DataDir"):SETUP.index("function Copy-History")]
    assert "-Recurse" not in walk and "ReparsePoint" in walk
