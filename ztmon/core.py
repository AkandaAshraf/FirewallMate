"""Shared plumbing: paths, PowerShell bridge, background poller, event log."""
from __future__ import annotations

import contextlib
import ctypes
import errno
import functools
import ipaddress
import itertools
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
import unicodedata
import uuid
from collections.abc import Callable, Iterable
from datetime import datetime, timezone
from pathlib import Path

from . import __version__, faults, plain, statefile

ROOT = Path(__file__).resolve().parent.parent


def helper_command(*args: str) -> str:
    """What to paste into PowerShell to run the AI helper of this very copy.

    With full paths, because the installer brings its own Python and the zip
    makes a .venv: no one short command is right for both. The installer's is
    looked for in the program's folder.
    """
    python = ROOT / "python" / "python.exe"
    if not python.is_file():
        python = Path(sys.executable).with_name("python.exe")

    def quoted(path: Path) -> str:
        return "'" + str(path).replace("'", "''") + "'"
    return " ".join(["&", quoted(python), "-E", "-s",
                     quoted(ROOT / "advisor.py"), *args])


# The dashboards run elevated, in an environment an ordinary program running as
# the same user can set (HKCU\Environment). Where Windows keeps its own folders
# is therefore asked of Windows, never read from %SystemRoot%, %ProgramFiles%
# or %ProgramData%.
_KNOWN_FOLDERS = {
    "ProgramFiles": "905e63b6-c1bf-494e-b29c-65b732d3d21a",
    "ProgramFilesX86": "7c5a40ef-a0fb-4bfc-874a-c0f2e0b9fa8e",
    "ProgramFilesX64": "6d809377-6af0-444b-8957-a3773f02200e",
    "LocalAppData": "f1b32785-6fba-4fcf-9d55-7b8e7f157091",
    "ProgramData": "62ab5d82-fdc1-4dc3-a9dd-070d1d495d97",
    "Windows": "f38bf404-1d43-42f2-9305-67de0b28fc23",
    "Profile": "5e6c858f-0e22-4760-9afe-ea3317b67173",
    "RoamingAppData": "3eb685db-65f9-4cf6-a03a-e3ef65729f3d",
    "CommonFiles": "f7f1ed05-9f6d-47a2-aaae-29d317c6f066",
    "Desktop": "b4bfcc3a-db2c-424c-b029-7fe99a87c641",
    "CommonDesktop": "c4aa340d-f20f-4863-afef-f87ef2e6ba25",
}


def _known_folder(name: str) -> Path | None:
    """A Windows known folder (SHGetKnownFolderPath), or None where there is none."""
    windll = getattr(ctypes, "windll", None)
    if windll is None:
        return None     # not Windows: the portable tests still import this module
    folder_id = (ctypes.c_ubyte * 16).from_buffer_copy(uuid.UUID(_KNOWN_FOLDERS[name]).bytes_le)
    found = ctypes.c_void_p()
    get_path = windll.shell32.SHGetKnownFolderPath
    get_path.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p,
                         ctypes.POINTER(ctypes.c_void_p)]
    get_path.restype = ctypes.c_long
    free = windll.ole32.CoTaskMemFree
    free.argtypes = [ctypes.c_void_p]
    free.restype = None
    try:
        if get_path(ctypes.byref(folder_id), 0, None, ctypes.byref(found)) != 0 or not found.value:
            return None     # for example ProgramFilesX64 asked from a 32-bit Python
        return Path(ctypes.wstring_at(found.value))
    finally:
        free(found)


def _system_directory() -> Path | None:
    """Windows' own System32 folder (GetSystemDirectoryW), or None where there is none."""
    windll = getattr(ctypes, "windll", None)
    if windll is None:
        return None     # not Windows
    buf = ctypes.create_unicode_buffer(32768)
    get_dir = windll.kernel32.GetSystemDirectoryW
    get_dir.argtypes = [ctypes.c_wchar_p, ctypes.c_uint]
    get_dir.restype = ctypes.c_uint
    size = get_dir(buf, len(buf))
    return Path(buf.value) if 0 < size < len(buf) else None


def account_sets(name: str) -> bool:
    """Whether a variable of this name is set for the account, so that each program it starts from now on has it."""
    if sys.platform != "win32":
        return False
    import winreg
    places = ["Environment", "Volatile Environment"]
    with contextlib.suppress(OSError), winreg.OpenKey(winreg.HKEY_CURRENT_USER, places[1]) as key:
        places += [f"{places[1]}\\{winreg.EnumKey(key, n)}" for n in range(winreg.QueryInfoKey(key)[0])]  # by session
    for place in places:
        with contextlib.suppress(OSError), winreg.OpenKey(winreg.HKEY_CURRENT_USER, place) as key:
            if name.upper() in {winreg.EnumValue(key, n)[0].upper() for n in range(winreg.QueryInfoKey(key)[1])}:
                return True
    return False


def installed() -> bool:
    """True if this copy runs from under the real Program Files folder."""
    for name in ("ProgramFiles", "ProgramFilesX86", "ProgramFilesX64"):
        base = _known_folder(name)
        if base is None:
            continue
        try:
            ROOT.relative_to(base.resolve())
        except ValueError:
            continue
        return True
    return False


def _default_data_dir() -> Path:
    """Where state lives.

    An installed copy sits under Program Files, which only administrators can
    write, so its state goes to ProgramData (setup.ps1 locks that folder down).
    Nothing in the environment can move it: the installed dashboards run with
    administrator rights, and their environment is not theirs alone.

    A checkout run in place keeps state beside the code, unless
    ZTSENTINEL_DATA names another folder (the tests do that).
    """
    if installed():
        return (_known_folder("ProgramData") or Path(r"C:\ProgramData")) / "FirewallMate"
    env = os.environ.get("ZTSENTINEL_DATA")
    if env:
        return Path(env)
    return ROOT / "data"


DATA = _default_data_dir()
DATA.mkdir(parents=True, exist_ok=True)

COLLECT_PS1 = ROOT / "ztmon" / "collect.ps1"
EVENTS_LOG = DATA / "events.jsonl"
# Critical and warning findings get a file and a size cap of their own. Notes
# are cheap for a peer to cause in bulk; kept in the same file, a flood of
# them rotated the real alerts out of the history within the hour.
ALERTS_LOG = DATA / "alerts.jsonl"
ALLOWLIST = DATA / "allowlist.json"

# Both logs are append-only; cap each so months of uptime cannot fill the disk.
EVENTS_MAX_BYTES = 5 * 1024 * 1024

POWERSHELL = str((_system_directory() or Path(r"C:\Windows\System32"))
                 / "WindowsPowerShell" / "v1.0" / "powershell.exe")

# Windows PowerShell looks for modules in the user's Documents folder first,
# and loads one by name the first time a command of that name is used. Run
# elevated, a "NetSecurity" module planted there would stand in for the real
# Get-NetFirewallRule. Setting the variable in the child's environment does
# not help (PowerShell puts the Documents folder back while starting), so
# every script sets it itself, as its first statement: PowerShell's own folder
# and the all-users one, both writable only by administrators. This also keeps
# out the folders PowerShell 7 hands down, which Windows PowerShell cannot
# load its built-in modules from. collect.ps1 starts with the same line.
#
# PowerShell's own comes first. It looks through the folders in this order for
# the module a command is in, reading each one it passes, and short runs like
# ours end before it has saved what it learned. Where many modules are
# installed for all users, every run took some 14 seconds longer.
PS_MODULE_PATH = ("$env:PSModulePath = $PSHOME + '\\Modules;' + "
                  "[Environment]::GetFolderPath('ProgramFiles') + '\\WindowsPowerShell\\Modules'")

# Rule, account and share names are not always ASCII. Without this Windows
# PowerShell writes a piped stdout in the console's old code page, which reads
# back as mojibake (or not at all). collect.ps1 does the same.
UTF8_OUTPUT = ("try { [Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false } "
               "catch { }")

# What a PowerShell we start may keep of our own environment: names and numbers,
# never a place to load something from. Everything else is left out.
_KEPT = ("COMPUTERNAME", "USERNAME", "USERDOMAIN", "NUMBER_OF_PROCESSORS", "OS",
         "PROCESSOR_ARCHITECTURE", "PROCESSOR_ARCHITEW6432", "PROCESSOR_IDENTIFIER",
         "PROCESSOR_LEVEL", "PROCESSOR_REVISION", "SESSIONNAME", "LOGONSERVER")
# Its folders, by the name Windows knows them under.
_FOLDER_VARIABLES = {
    "ProgramFiles": "ProgramFiles", "ProgramW6432": "ProgramFilesX64", "ProgramFiles(x86)": "ProgramFilesX86",
    "CommonProgramFiles": "CommonFiles", "ProgramData": "ProgramData", "ALLUSERSPROFILE": "ProgramData",
    "SystemRoot": "Windows", "windir": "Windows", "USERPROFILE": "Profile",
    "LOCALAPPDATA": "LocalAppData", "APPDATA": "RoamingAppData",
}


def _windows_env() -> dict[str, str]:
    """A small environment whose folders come from Windows, not from ours."""
    env = {name: value for name, value in os.environ.items() if name.upper() in _KEPT}
    system = _system_directory()
    if system is None:
        return env                      # not Windows: nothing is started there
    folders = {folder: _known_folder(folder) for folder in dict.fromkeys(_FOLDER_VARIABLES.values())}
    env.update({name: str(folders[folder]) for name, folder in _FOLDER_VARIABLES.items() if folders[folder]})
    env.update({"SystemDrive": system.drive, "ComSpec": str(system / "cmd.exe"), "PATHEXT": ".COM;.EXE;.BAT;.CMD",
                "Path": ";".join(map(str, (system, system.parent, system / "Wbem",
                                           system / "WindowsPowerShell" / "v1.0")))})
    if folders["LocalAppData"]:
        env["TEMP"] = env["TMP"] = str(folders["LocalAppData"] / "Temp")
    return env

# Windows: don't flash a console window for each poll. (The flag does not
# exist elsewhere, and passing it there is an error.)
_NO_WINDOW = 0x08000000 if os.name == "nt" else 0

_events_lock = threading.Lock()
_allowlist_lock = threading.Lock()


def _end(proc: subprocess.Popen) -> None:
    """End a program and everything it started."""
    system = _system_directory()
    if system:
        try:
            subprocess.run([str(system / "taskkill.exe"), "/PID", str(proc.pid), "/T", "/F"],
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=10, creationflags=_NO_WINDOW, check=False)
        except (OSError, subprocess.TimeoutExpired):
            pass                                    # the program itself is ended below in any case
    proc.kill()
    try:
        proc.wait(5)
    except subprocess.TimeoutExpired:
        pass                                        # nothing more can be done about it here


def _run(cmd: list[str], timeout: float, env: dict[str, str] | None, cwd: str | None = None,
         feed: str | None = None) -> subprocess.CompletedProcess:
    """subprocess.run() with a time limit that holds.

    After its limit, that function ends the program it started and then waits
    for the output to close. What that program had started in turn can keep it
    open, for ever if need be, and the watch would stand still meanwhile.
    """
    proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL if feed is None else subprocess.PIPE, cwd=cwd,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, creationflags=_NO_WINDOW)
    said: tuple[list[bytes], list[bytes]] = ([], [])

    def read(stream, into: list[bytes]) -> None:
        kept = 0
        with stream:
            while part := stream.read1(65536):      # to the end, or the program would wait for ever
                if kept < MAX_OUTPUT:
                    into.append(part)
                kept += len(part)
    readers = [threading.Thread(target=read, args=pair, daemon=True)
               for pair in zip((proc.stdout, proc.stderr), said, strict=True)]
    if feed is not None:
        def write(stream, data: bytes) -> None:
            with contextlib.suppress(OSError, ValueError), stream:      # it may end without reading it all
                stream.write(data)
        threading.Thread(target=write, args=(proc.stdin, feed.encode("utf-8")), daemon=True).start()
    for reader in readers:
        reader.start()
    try:
        proc.wait(timeout)
    except subprocess.TimeoutExpired as exc:
        _end(proc)
        for reader in readers:
            reader.join(1.0)
        exc.output, exc.stderr = (b"".join(parts) for parts in said)      # what it had said by then, as run() does
        raise
    except BaseException:
        _end(proc)
        raise
    for reader in readers:
        reader.join(OUTPUT_CLOSES_WITHIN)
    out, err = (b"".join(parts).decode("utf-8", "replace").replace("\r\n", "\n") for parts in said)
    return subprocess.CompletedProcess(cmd, proc.returncode, out, err)


# More than any program started from here has to say. What comes after that is read and dropped.
MAX_OUTPUT = 64 * 2**20
# After a program has ended, what it said is there; this is for a child of it that keeps the output open.
OUTPUT_CLOSES_WITHIN = 5.0


def run_powershell(script: str, values: dict[str, str] | None = None,
                   timeout: int = 30) -> subprocess.CompletedProcess:
    """Run a constant PowerShell script, handing it data through the environment.

    Nothing that originates outside this program - an address, a user name from
    the Security log, a rule description - is ever spliced into script text.
    The script reads `$env:NAME` instead, so no value can change what runs.
    The only things put in front of it are constants: PS_MODULE_PATH, and
    UTF8_OUTPUT so that what it prints is read back as UTF-8.
    """
    return _run(
        [POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
         "-Command", PS_MODULE_PATH + "; " + UTF8_OUTPUT + "; " + script],
        timeout, powershell_env(values))


def _own_temp() -> Path | None:
    """A folder for temporary files that only administrators can write to. None where this program is not one
    itself, or is not installed: then the one of the account serves, as for any other program of it."""
    try:
        if not (installed() and ctypes.windll.shell32.IsUserAnAdmin()):     # type: ignore[attr-defined,unused-ignore]
            return None
        (DATA / "temp").mkdir(exist_ok=True)
    except (AttributeError, OSError):
        return None
    return DATA / "temp"


def powershell_env(values: dict[str, str] | None = None) -> dict[str, str]:
    """The environment for a Windows PowerShell child process.

    It is built from a short list. An ordinary program can set variables for
    this account, and we run elevated: one could make the .NET runtime inside
    PowerShell load a profiler or another runtime, name the file PowerShell
    writes its list of modules to, lead a program name to another folder, or
    look like the values our scripts read (ZTS_...). None of them is passed on.

    PSModulePath is not on the list either. What PowerShell works out for
    itself is still not safe to load from, which is why every script begins
    with PS_MODULE_PATH.
    """
    env = _windows_env()
    # It keeps no list of modules. Left to itself it would write one to a folder of the account. In the state folder,
    # any program that may read it can hold it open, and every PowerShell that starts then waits for it.
    env["PSModuleAnalysisCachePath"] = "nul"
    # The same for .NET's own settings: said here, so that no other place is asked whether to load a profiler
    env["COR_ENABLE_PROFILING"] = "0"
    temporary = _own_temp()             # and what it writes for a moment
    if temporary:
        env["TEMP"] = env["TMP"] = str(temporary)
    for name, value in (values or {}).items():
        # Environment values cannot hold NUL; other control characters only
        # garble what is shown, so drop them too.
        env[name] = "".join(ch for ch in str(value) if ch >= " " or ch == "\t")
    return env


def norm_ip(value) -> str:
    """Canonical text form of an address, or the stripped input if it is not one.

    Windows logs the same peer as `10.0.0.5`, `::ffff:10.0.0.5` or with a zone
    suffix depending on the code path. Comparing raw strings lets a peer slip
    past the allowlist, the block guard and the "is this our own address" test.
    """
    raw = str(value or "").strip()
    return _canonical(raw) if raw else ""


# A check asks about the same few addresses thousands of times. Limited, because some come from outside.
@functools.lru_cache(maxsize=8192)
def _canonical(raw: str) -> str:
    try:
        # the file-sharing tools write an IPv6 client as [address]
        addr = ipaddress.ip_address(raw.strip("[]").split("%")[0])
    except ValueError:
        return raw
    mapped = getattr(addr, "ipv4_mapped", None)
    return str(mapped or addr)


class _Memory(ctypes.Structure):
    """MEMORYSTATUSEX"""
    _fields_ = [("size", ctypes.c_uint32), ("load", ctypes.c_uint32),
                *((name, ctypes.c_uint64) for name in ("total", "free", "commit", "commit_free", "virtual",
                                                       "virtual_free", "extended"))]


def short_of_memory() -> str:
    """Words for it when this PC has hardly any memory left, else "": then everything here takes minutes."""
    windll = getattr(ctypes, "windll", None)
    now = _Memory(size=ctypes.sizeof(_Memory))
    if windll is None or not windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(now)):
        return ""
    if now.free > max(now.total * 0.06, 0.6 * 2**30) and now.commit_free > now.commit * 0.05:
        return ""
    return (f"this PC is short of memory ({now.free / 2**30:.1f} of {now.total / 2**30:.0f} GB free), "
            "so close programs you do not need")


def run_collector(lookback_minutes: int = 1440, max_events: int = 400,
                  timeout: int | None = None, include_firewall_rules: bool = False) -> dict:
    """Invoke collect.ps1 and parse its JSON payload.

    A plain pass takes around 8s. A pass that audits firewall rules enumerates
    every inbound rule and its filters, which can take a minute or more, so it
    gets a much larger budget - a timeout here means no snapshot at all.
    """
    if timeout is None:
        timeout = 240 if include_firewall_rules else 90
    cmd = [
        POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
        "-File", str(COLLECT_PS1),
        "-LogonLookbackMinutes", str(int(lookback_minutes)),
        "-MaxEvents", str(int(max_events)),
    ]
    if include_firewall_rules:
        cmd.append("-IncludeFirewallRules")
    try:
        proc = _run(cmd, timeout, powershell_env())
    except subprocess.TimeoutExpired:
        short = short_of_memory()
        return {"ok": False, "slow": True, "errors": {},
                "fatal": f"the check did not finish in {timeout} seconds" + (f": {short}" if short else "")}
    except OSError as exc:
        return {"ok": False, "fatal": f"could not start the collector: {exc}", "errors": {}}

    out = (proc.stdout or "").strip()
    if not out:
        err = (proc.stderr or "").strip()[:600] or "collector produced no output"
        return {"ok": False, "fatal": err, "errors": {}}
    try:
        data = plain.loads(out)
    except json.JSONDecodeError as exc:
        return {"ok": False, "fatal": f"bad JSON from collector: {exc}", "errors": {}}
    if not isinstance(data, dict):
        return {"ok": False, "fatal": "collector returned something other than an object",
                "errors": {}}
    snap = {**normalise_snapshot(data), "remoteDesktopPorts": remote_desktop_ports()}
    if include_firewall_rules and snap.get("elevated"):
        _sign_ins_recorded(snap)
    return snap


class _AuditSetting(ctypes.Structure):              # AUDIT_POLICY_INFORMATION
    _fields_ = [("subcategory", ctypes.c_ubyte * 16), ("records", ctypes.c_uint32), ("category", ctypes.c_ubyte * 16)]


SIGN_INS = "0CCE9215-69AE-11D9-BED3-505054503030"   # what the audit policy calls "Logon"


def audit_setting(subcategory: str = SIGN_INS) -> dict | None:
    """Whether Windows writes down what succeeds and what fails, asked of Windows itself: no words, so in any language.

    None if it does not say. It tells administrators only.
    """
    windll = getattr(ctypes, "WinDLL", None)
    if windll is None:
        return None
    dll = windll("advapi32", winmode=0x800)                     # System32 only
    ask, free = dll.AuditQuerySystemPolicy, dll.AuditFree
    ask.argtypes, ask.restype = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p], ctypes.c_ubyte
    free.argtypes, free.restype = [ctypes.c_void_p], None
    which = (ctypes.c_ubyte * 16).from_buffer_copy(uuid.UUID(subcategory).bytes_le)
    found = ctypes.POINTER(_AuditSetting)()
    if not ask(ctypes.byref(which), 1, ctypes.byref(found)) or not found:
        return None
    try:
        records = found[0].records                              # 1: what succeeds, 2: what fails, 0 or 4: neither
    finally:
        free(found)
    return {"logonSuccess": bool(records & 1), "logonFailure": bool(records & 2)}


def _sign_ins_recorded(snap: dict) -> None:
    """auditpol answers in the language of Windows. Where that was not English, Windows itself is asked."""
    said, errors = snap.get("auditPolicy"), snap.setdefault("errors", {})
    if isinstance(said, dict) and isinstance(said.get("logonFailure"), bool):
        return
    asked = audit_setting()
    if asked is None:
        errors.setdefault("auditPolicy", "Windows did not say whether it records sign-ins")
    else:
        snap["auditPolicy"] = asked
        errors.pop("auditPolicy", None)


def remote_desktop_ports() -> list[int] | None:
    """The ports Windows' own Remote Desktop is set to wait on. None if that could not be read.

    It runs inside svchost, as many services do, so once it was moved away from
    port 3389 nothing in the list of connections says what it is.
    """
    if sys.platform != "win32":
        return None
    import winreg
    found = set()
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations") as stations:
            for n in range(winreg.QueryInfoKey(stations)[0]):       # usually one, but there can be more
                with contextlib.suppress(OSError), winreg.OpenKey(stations, winreg.EnumKey(stations, n)) as one:
                    port = winreg.QueryValueEx(one, "PortNumber")[0]
                    if isinstance(port, int) and 0 < port <= 65535:
                        found.add(port)
    except OSError:
        return None
    return sorted(found) or None


def to_itself(local: str, remote: str, mine: set[str]) -> bool:
    """Whether a connection is this PC talking to itself.

    Its own address at the other end says so, except for a link-local one
    (fe80::, 169.254.): that is unique on one network only, so on another a
    different machine may have the same. There, both ends must be the same.
    """
    if remote not in mine:
        return False
    return local == remote or not remote.startswith(("fe8", "fe9", "fea", "feb", "169.254."))


def clean_text(value, limit: int = 96) -> str:
    """Make a string from the outside world safe to show and store.

    Account, workstation and share names come from whoever is knocking. Strip
    control and bidirectional-override characters (which can make a log line
    read as something else) and lone surrogates (which cannot be written to a
    file), and cap the length so one event cannot bloat the log or the page.
    """
    text = "".join(ch for ch in str(value if value is not None else "")
                   if ch.isprintable() and unicodedata.category(ch) not in ("Cf", "Cs"))
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def quoted(value, limit: int = 32) -> str:
    """A name that somebody else chose, inside a sentence of ours. It stands between quotation marks, has none itself
    with which it could end them, and is too short for a sentence of its own. Only for what is shown: two different
    names can look the same here."""
    text = "".join("'" if re.search("QUOTATION MARK|DOUBLE PRIME", unicodedata.name(ch, "")) else ch
                   for ch in clean_text(value, LEAF_LIMIT))
    return f'"{clean_text(text, limit)}"'


# Longer than any address, account or rule name; a file path or a Remote
# Desktop log message can run to a few hundred characters.
LEAF_LIMIT = 512
COMMAND_LIMIT = 2000    # what the collector keeps of a command line


def _clean_command(value: str) -> str:
    """A command line, still with every word it had. What clean_text() leaves out
    is marked here: without a tab two words are one, and a wrong name can become a right one."""
    marked = (ch if ch.isprintable() and unicodedata.category(ch) not in ("Cf", "Cs")
              else " " if ch == "\t" else "\ufffd" for ch in value)
    return clean_text("".join(marked), COMMAND_LIMIT)


def clean_leaves(value, limit: int = LEAF_LIMIT):
    """Every string inside a snapshot, cleaned in place of the original.

    The rules clean what they quote, but the dashboards also pass whole rows
    (file-share sessions, sign-in sessions, Remote Desktop history) straight
    to the page. Cleaning once, here, means no row reaches anything unclean.
    """
    if isinstance(value, str):
        return clean_text(value, limit)
    if isinstance(value, list):
        return [clean_leaves(item, limit) for item in value]
    if isinstance(value, dict):
        return {key: _clean_command(item) if key == "commandLine" and isinstance(item, str)
                else clean_leaves(item, limit) for key, item in value.items()}
    return value


_ROW_LISTS = ("ztInterfaces", "tcp", "udp", "failedLogons", "netLogons",
              "rdpEvents", "smbSessions", "smbOpenFiles", "smbShares",
              "userSessions", "logonSessions", "firewall", "firewallOwners",
              "firewallAllowPorts", "firewallWideAllows", "firewallAllowPrograms",
              "firewallAllowOther", "firewallUnclassified",
              "netAdapters", "vpnConnections", "runningServices",
              "ztNeighbors", "ztCards", "netKinds", "tcpRemoteCounts", "portProxies",
              "firewallUdpAllowPorts", "firewallUdpAllowPrograms", "firewallUdpAllowOther",
              "openvpnConfigs", "openvpnProcesses", "wireguardTunnels")
_FIREWALL_RULE_LISTS = ("firewallAllowPorts", "firewallWideAllows", "firewallAllowPrograms",
                        "firewallAllowOther", "firewallUnclassified",
                        "firewallUdpAllowPorts", "firewallUdpAllowPrograms", "firewallUdpAllowOther")


def normalise_snapshot(data: dict) -> dict:
    """Coerce PowerShell's JSON quirks into the shapes the rules expect."""
    data = clean_leaves(data)
    for key in (*_ROW_LISTS, "localIps", "localNets", "firewallOwnedProfiles", "firewallUdpOwnedProfiles",
                "firewallActiveProfiles", "lifelines", "routers"):
        data[key] = _as_list(data.get(key))
    for key in _ROW_LISTS:
        # every row must be an object; anything else would crash a rule
        data[key] = [row for row in data[key] if isinstance(row, dict)]
    for key in ("errors", "firewallServices"):
        if not isinstance(data.get(key), dict):
            data[key] = {}
    found = data.get("zt")
    zt: dict = found if isinstance(found, dict) else {}
    for key in ("networks", "peers"):
        zt[key] = [row for row in _as_list(zt.get(key)) if isinstance(row, dict)]
    # Nested lists need the same treatment: a one-element array arrives as a
    # bare string, and iterating that yields characters, not addresses.
    for net in zt["networks"]:
        for key in ("assignedAddresses", "routes"):
            net[key] = _as_list(net.get(key))
    for profile in data["firewall"]:
        profile["disabledInterfaces"] = _as_list(profile.get("disabledInterfaces"))
    for iface in data["ztInterfaces"]:
        iface["ips"] = _as_list(iface.get("ips"))
        iface["nets"] = _as_list(iface.get("nets"))
    for adapter in data["netAdapters"]:
        adapter["ips"] = _as_list(adapter.get("ips"))
    for key in _FIREWALL_RULE_LISTS:
        for rule in data[key]:
            rule["profiles"] = _as_list(rule.get("profiles"))
            rule["remoteAddresses"] = _as_list(rule.get("remoteAddresses"))
    for config in data["openvpnConfigs"]:
        config["lines"] = _as_list(config.get("lines"))
        config["blocks"] = _as_list(config.get("blocks"))
    show = data.get("wgShow")
    data["wgShow"] = ({field: _as_list(lines) for field, lines in show.items()}
                      if isinstance(show, dict) else {})
    data["zt"] = zt
    return data


def one_service(value) -> str:
    """The one Windows service a rule is for. "" if it is for any, or Windows did not say."""
    name = clean_text(value or "", 80).strip()
    return "" if name.lower() in ("any", "*") else name


def _as_list(val):
    """Normalise PowerShell's JSON quirks into a plain list.

    PowerShell serialises an empty array as `{}` and a single-element array as
    a bare object, so both need coercing or callers see a phantom blank record.
    """
    if val is None:
        return []
    if isinstance(val, list):
        return val
    if isinstance(val, dict):
        return [] if not val else [val]
    return [val]


class Poller:
    """Runs the collector on a background thread; serves the newest snapshot."""

    # This many failed passes in a row and the watch is blind, not just late:
    # one slow pass is ordinary. With a short pause between them three are over
    # in no time, so they must also have lasted this many seconds.
    BLIND_AFTER = 3
    BLIND_SECONDS = 35.0
    # A pass still running after this many seconds is stuck. The longest honest
    # one, an audit of every rule, is stopped after four minutes. Without this
    # a collector that never returns would leave an old reading on the page as
    # if it were new, because only a pass that ends can be counted as failed.
    STUCK_AFTER = 360.0
    WATCH_EVERY = 15.0
    # A pause is taken in steps, so that a shorter one chosen meanwhile counts at once.
    PAUSE_STEP = 2.0
    # A rule scan asked for is tried this many times before it waits for the
    # regular one: often enough for one bad pass, never on every pass.
    RESCAN_TRIES = 3
    # After a pass that ran out of time the next ones get twice as long, until one is quick
    # again. On a PC short of memory the usual time ends every pass just before its result.
    PATIENT_SECONDS = 180
    QUICK_MS = 45_000
    # What an audit pass collects and the plain passes in between reuse. The
    # first group is only valid once the rules were really read. What it could
    # not read stays unread until the next one, so that is kept as well.
    _RULE_KEYS = ("firewallAllowPorts", "firewallWideAllows", "firewallAllowPrograms",
                  "firewallAllowOther", "firewallUnclassified", "firewallOwnedProfiles",
                  "firewallUdpAllowPorts", "firewallUdpAllowPrograms", "firewallUdpAllowOther",
                  "firewallUdpOwnedProfiles", "firewallRulesTotal")
    # Without one of these the rules were read, but not all that they say
    _RULES_IN_PART = ("firewallAppFilters", "firewallAddressFilters", "firewallServiceFilters")
    _POSTURE_KEYS = ("portProxies", "auditPolicy", "dynamicPortStart")
    _AUDIT_ERRORS = ("firewallPolicyStore", "firewallPortFilters", "firewallWideAllows", "firewallAppFilters",
                     "firewallAddressFilters", "firewallServiceFilters", "firewallRules", "portProxies",
                     "dynamicPorts", "auditPolicy")

    def __init__(self, interval: float | Callable[[], float] = 20.0, lookback_minutes: int = 1440,
                 on_snapshot=None, firewall_rules_seconds: float = 1800.0, on_health=None):
        # The pause after each pass, not the time from one to the next: so two
        # never run at once, and there is always a rest in between.
        self.interval = interval
        self._begun: list[float] = []           # when the last few passes began, with this pause
        self._took: list[int] = []              # and how long each took
        self._begun_with = 0.0
        self._last_pause = 0.0                  # what the pause was when last read: the watch reads no file for it
        self.lookback_minutes = lookback_minutes
        self.on_snapshot = on_snapshot
        # Called as on_health("blind" | "recovered", info) once per change, so
        # the owner hears that the watch stopped seeing and that it is back.
        self.on_health = on_health
        # Auditing every firewall rule is by far the slowest part of a pass.
        # Rules change rarely, so scan on the first pass and periodically
        # after, and carry the last result forward in between. Counted in time,
        # not in passes: the pause between those can be chosen. 0 disables it
        # for callers that never look at firewall state.
        self.firewall_rules_seconds = firewall_rules_seconds
        self._fw_carry: dict = {}
        self._fw_lacks: dict = {}       # why the rules carried on do not say all
        self._posture_carry: dict = {}
        self._audit_errors: dict = {}
        self._old_rules: dict = {}      # said until the rules could be read again
        self._fw_rules_seen = False
        self._fw_last_try: float | None = None
        self._fw_asked = False
        self._fw_tries = 0
        self._lock = threading.Lock()
        self._snapshot: dict = {"ok": False, "fatal": "starting up…", "errors": {}}
        self._poll_count = 0
        self._failed_passes = 0
        self._patient = False
        self._failing_since = 0.0
        self._blind = False
        self._last_good: float | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._watcher: threading.Thread | None = None
        self._running = 0           # counts passes; odd while one is running

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._begin()
        self._watcher = threading.Thread(target=self._watch, name="ztmon-poller-watch", daemon=True)
        self._watcher.start()

    def _begin(self) -> None:
        self._thread = threading.Thread(target=self._loop, name="ztmon-poller", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def rescan_rules(self) -> None:
        """Read the firewall rules again on the next pass: one was just switched."""
        self._fw_tries = 0
        self._fw_asked = True

    def every(self) -> float:
        """The pause after a pass, in seconds, as it is chosen now."""
        try:
            pause = max(float(self.interval() if callable(self.interval) else self.interval), 1.0)
        except Exception as exc:        # short of memory, say: asked in every pause, it must not end the watch
            faults.note(exc)
            pause = float(CHECK_AFTER_USUAL)
        self._last_pause = pause
        return pause

    def reached(self) -> dict:
        """What this PC really does: how long a pass takes and how often one begins.

        None until it was measured with the pause that is chosen now. The
        middle one of the last few, so that one slow pass does not count.
        """
        every = self.every()
        with self._lock:
            begun, took = list(self._begun), sorted(self._took)
            if self._begun_with != every:
                begun = []
        gaps = sorted(b - a for a, b in itertools.pairwise(begun))
        return {"passSeconds": round(took[len(took) // 2] / 1000, 1) if took else None,
                "everySeconds": round(gaps[len(gaps) // 2]) if gaps else None}

    def _note_begin(self) -> None:
        every = self.every()
        with self._lock:
            if every != self._begun_with:
                self._begun, self._begun_with = [], every
            self._begun = [*self._begun, time.monotonic()][-6:]

    def _pause(self) -> None:
        waited = 0.0
        while waited < self.every() and not self._stop.is_set():
            step = min(self.PAUSE_STEP, self.every() - waited)
            self._stop.wait(step)
            waited += step

    def _loop(self) -> None:
        while not self._stop.is_set():
            self._note_begin()
            self._running += 1
            try:
                self._pass()
            except Exception as exc:  # nothing may kill the watch loop
                reason = f"internal error: {faults.note(exc)}: {exc}"
                with self._lock:
                    broken = dict(self._snapshot)
                    broken["stale"] = True
                    broken["staleReason"] = reason
                    if not broken.get("ok"):
                        broken["fatal"] = reason        # there is no good reading from before
                    self._snapshot = broken
                    self._poll_count += 1
                self._health(False, reason)
            finally:
                self._running += 1
            self._pause()

    def _watch(self) -> None:
        """Say so when a pass does not come back or the next one does not begin, or when their thread has ended.

        Between two passes the settings are read, for the pause: whoever holds that file could hold up the watch.
        Time is counted in wake-ups, not read from a clock: a PC that slept in
        the middle of a pass has not been stuck all night.
        """
        pass_seen, waited = 0, 0.0
        while not self._stop.wait(self.WATCH_EVERY):
            try:
                if self._thread and not self._thread.is_alive() and not self._stop.is_set():
                    self._ended()
                running = self._running
                if running != pass_seen:
                    pass_seen, waited = running, 0.0
                    continue
                waited += self.WATCH_EVERY
                late = waited - (0 if running % 2 else max(self._begun_with, self._last_pause))
                if late >= self.STUCK_AFTER:
                    self._stuck(running, int(late))
            except Exception as exc:    # nobody watches this one: it looks again the next time
                with contextlib.suppress(Exception):
                    faults.note(exc)

    def _ended(self) -> None:
        """Nothing should end that thread. If something did, say so and begin again."""
        try:
            self._cannot_see(self._running, "the regular check had ended by itself and is begun again")
            with self._lock:
                self._failed_passes += 1
        finally:
            self._begin()

    def _stuck(self, running: int, seconds: int) -> None:
        minutes = seconds // 60
        self._cannot_see(running, f"a pass has been running for {minutes} minutes and has not come back" if running % 2
                         else f"the next pass is {minutes} minutes late")

    def _cannot_see(self, running: int, reason: str) -> None:
        with self._lock:
            if self._running != running:
                return                      # it came back a moment ago
            self._snapshot = {**self._snapshot, "stale": True, "staleReason": reason}
            if not self._snapshot.get("ok"):
                self._snapshot["fatal"] = reason
            if self._blind:
                return
            self._blind = True
            since = self._last_good
            info = {"failedPasses": self._failed_passes + 1, "stopped": True, "reason": reason,
                    "blindSeconds": int(time.time() - since) if since else None}
        self._tell("blind", info)

    def _health(self, good: bool, reason: str = "") -> None:
        """Track failed passes in a row; report once on going blind and on recovery."""
        change: tuple[str, dict] | None = None
        every = 0.0 if good else self.every()       # reads a file, so not while the page waits for this lock
        with self._lock:
            now = time.time()
            if good:
                was_blind, failed = self._blind, self._failed_passes
                since = self._last_good
                self._failed_passes, self._blind, self._last_good = 0, False, now
                if was_blind:
                    change = ("recovered", {"failedPasses": failed,
                                            "blindSeconds": int(now - since) if since else None})
            else:
                self._failed_passes += 1
                if self._failed_passes == 1:
                    self._failing_since = time.monotonic()
                long_enough = every >= 15 or time.monotonic() - self._failing_since >= self.BLIND_SECONDS
                if self._failed_passes >= self.BLIND_AFTER and long_enough and not self._blind:
                    self._blind = True
                    since = self._last_good
                    change = ("blind", {"failedPasses": self._failed_passes, "reason": reason,
                                        "blindSeconds": int(now - since) if since else None})
        if change:
            self._tell(*change)

    def _tell(self, change: str, info: dict) -> None:
        if not self.on_health:
            return
        try:
            self.on_health(change, info)
        except Exception as exc:  # telling the owner must not stop the watch
            said = f"{faults.note(exc)}: {exc}"
            with self._lock:
                self._snapshot.setdefault("errors", {})["health"] = said

    def _pass(self) -> None:
        started = time.time()
        # An audit pass costs far more than a plain one. Retrying it on *every*
        # pass until it first succeeds is a trap: if it times out (a loaded
        # machine, or an unelevated run that cannot read rule detail), the flag
        # never gets set, so every pass stays an audit pass and the dashboard
        # never gets a usable snapshot again. Space the retries out exactly
        # like the periodic rescan.
        scan_fw, asked = False, self._fw_asked
        if self.firewall_rules_seconds > 0:
            now = time.monotonic()
            scan_fw = (self._fw_asked or self._fw_last_try is None
                       or now - self._fw_last_try >= self.firewall_rules_seconds)
            self._fw_asked = False
            if scan_fw:
                self._fw_last_try = now
        more = {"timeout": self.PATIENT_SECONDS} if self._patient and not scan_fw else {}
        snap = run_collector(lookback_minutes=self.lookback_minutes,
                             include_firewall_rules=scan_fw, **more)
        if asked and scan_fw and not snap.get("firewallRulesScanned"):
            self._fw_tries += 1
            if self._fw_tries < self.RESCAN_TRIES:
                self._fw_asked = True
        if snap.get("firewallRulesScanned"):
            self._fw_carry = {key: snap[key] for key in self._RULE_KEYS if key in snap}
            self._fw_lacks = {k: v for k, v in (snap.get("errors") or {}).items() if k in self._RULES_IN_PART}
            self._fw_rules_seen = True
            self._old_rules = {}
        elif self._fw_rules_seen:
            # Carry the last scan forward, or the findings that depend on it
            # would flap between "closed" and "unknown" every other poll.
            snap.update(self._fw_carry)
            snap["firewallRulesScanned"] = True
            snap["errors"] = {**self._fw_lacks, **(snap.get("errors") or {})}
            if scan_fw:
                self._old_rules = {"firewallRules": "the last try to read the rules failed, so what was changed in "
                                                    "them since the time before is not known"}
        if snap.get("auditPass"):
            self._posture_carry = {key: snap[key] for key in self._POSTURE_KEYS if key in snap}
            self._audit_errors = {k: v for k, v in (snap.get("errors") or {}).items() if k in self._AUDIT_ERRORS}
        elif snap.get("ok"):
            # a plain pass does not read these (normalising gives it an empty
            # port-forwarder list): the last audit's answer stands until the next
            snap.update(self._posture_carry)
            snap["errors"] = {**self._audit_errors, **(snap.get("errors") or {})}
        if self._old_rules:
            snap["errors"] = {**self._old_rules, **(snap.get("errors") or {})}
        snap["pollDurationMs"] = int((time.time() - started) * 1000)
        if snap.get("slow"):
            self._patient = True
        elif snap.get("ok") and snap["pollDurationMs"] < self.QUICK_MS:
            self._patient = False
        if not scan_fw and snap.get("ok"):
            with self._lock:                    # an audit takes longer and is rare
                self._took = [*self._took, snap["pollDurationMs"]][-5:]
        if self.on_snapshot:
            try:
                self.on_snapshot(snap)
            except Exception as exc:  # a detector bug must not kill the poller
                snap.setdefault("errors", {})["detector"] = f"{faults.note(exc)}: {exc}"
        with self._lock:
            if not snap.get("ok") and self._snapshot.get("ok"):
                # Keep serving the last good reading rather than blanking the
                # dashboard, but say plainly that it is stale.
                stale = dict(self._snapshot)
                stale["stale"] = True
                stale["staleReason"] = snap.get("fatal") or "the last pass failed"
                stale["pollDurationMs"] = snap.get("pollDurationMs")
                self._snapshot = stale
            else:
                self._snapshot = snap
            self._poll_count += 1
        # A pass whose rules crashed read the machine and then judged nothing,
        # which leaves the owner exactly as blind as a pass that never ran.
        problem = snap.get("fatal") if not snap.get("ok") else (
            (snap.get("errors") or {}).get("detector"))
        self._health(not problem and bool(snap.get("ok")),
                     str(problem or "the last pass failed"))

    @property
    def snapshot(self) -> dict:
        with self._lock:
            snap = dict(self._snapshot)
            snap["pollCount"] = self._poll_count
            snap["failedPasses"] = self._failed_passes
            snap["blind"] = self._blind
            snap["sinceGoodSeconds"] = (int(time.time() - self._last_good)
                                        if self._last_good is not None else None)
            return snap


# ------------------------------------------------------------------ allowlist
_ALLOW_DEFAULT = {"ips": [], "users": [], "vpns": [], "own": [],
                  "note": "Trusted IP addresses and accounts, and VPNs marked as expected. "
                          "Entries here raise no alert. Under own: account|address, an address the "
                          "owner confirmed for a trusted account, which is then never blocked for a while."}
_ALLOW_BUCKETS = ("ips", "users", "vpns", "own")

# How an expected VPN is named: a product id from the table in ztmon/vpn.py,
# optionally followed by a label derived from an adapter or profile name. The
# shape is checked wherever an id enters, so nothing else can be stored.
VPN_ID = re.compile(r"[a-z0-9][a-z0-9-]{0,31}(?::[a-z0-9][a-z0-9-]{0,47})?")


# A state file that cannot be read or written must not stop the watch, but it
# must not pass unnoticed either: the dashboard shows these as a banner.
_storage_problems: dict[str, str] = {}
_storage_notes: dict[str, str] = {}         # what was lost, and is being made again


def _storage(what: str, exc: OSError | None) -> None:
    if exc is None:
        _storage_problems.pop(what, None)
    else:
        _storage_problems[what] = f"{what}: {exc.strerror or str(exc) or exc.__class__.__name__}"


def storage_error() -> str | None:
    """Which of the files kept here is unusable right now, or was lost, if any."""
    said = sorted(_storage_notes.values())
    if _storage_problems:
        said.insert(0, "; ".join(sorted(_storage_problems.values())) + " - run the installer again to repair")
    return ". ".join(said) or None


def read_kept(path: Path, what: str) -> tuple[dict | None, bool]:
    """(what a file kept from run to run holds or None, whether it may be written).

    A file that is held for a moment by a scanner or a backup is not an empty
    one: it is tried again, and until it can be read nothing may be written
    over it. A damaged one is moved aside, and the page says so.
    """
    for wait in (0.05, 0.2, 0.0):
        try:
            found = plain.loads(statefile.read_text(path))
            if not isinstance(found, dict):
                raise ValueError("not what was written")
            _storage(f"cannot read {what}", None)
            return found, True
        except FileNotFoundError:
            _storage(f"cannot read {what}", None)
            return None, True
        except ValueError:
            aside = path.with_name(f"{path.stem}.damaged{path.suffix}")
            try:
                statefile.replace(path, aside)
            except OSError as exc:
                _storage(f"cannot read {what}", exc)
                return None, False
            _storage(f"cannot read {what}", None)
            _storage_notes[what] = (f"The file with {what} was damaged, so it was begun again "
                                    f"(the old one: {aside.name})")
            return None, True
        except OSError as exc:
            _storage(f"cannot read {what}", exc)
            time.sleep(wait)
    return None, False


def swap_in(tmp: Path, path: Path) -> None:
    """Put a finished file in the place of `path`. One that a scanner or a
    backup holds for a moment is tried again for half a second, no longer."""
    for wait in (0.05, 0.15, 0.3):
        try:
            statefile.replace(tmp, path, finished=True)
            return
        except PermissionError:
            time.sleep(wait)
    statefile.replace(tmp, path, finished=True)


def _atomic_write(path: Path, text: str) -> None:
    """Replace `path` in one step so a crash or a full disk never leaves half a file."""
    tmp = path.with_name(path.name + ".tmp")
    try:
        with statefile.opened(tmp, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())       # or a power cut could leave the new name on empty content
        swap_in(tmp, path)
    except OSError:
        with contextlib.suppress(OSError):
            statefile.unlink(tmp)       # it takes room on a disk that may be full
        raise


NOTE_SIZE = 1024


def note_down(path: Path, times: list[float]) -> bool:
    """Keep the times of questions to the AI a second time, beside the file that they belong to. Whether it worked.

    This file is small, always of one size and written over in place. So it works on a full disk, and while another
    program holds the other file: a restart must not begin a limit again.
    """
    text = json.dumps({"asked": [round(t) for t in times]}).ljust(NOTE_SIZE).encode()
    for mode in ("r+b", "xb"):
        try:
            with statefile.opened(path, mode) as fh:
                fh.write(text)
                fh.flush()
                os.fsync(fh.fileno())
            return True
        except FileNotFoundError:
            continue
        except OSError:
            break
    return False


def noted(path: Path, now: float) -> list[float] | None:
    """Those of the last day, or None if there are none to read. Later than now means that the clock was set back since:
    that counts as now, and is written down as that, or it would be now again after each start."""
    try:
        found = plain.loads(statefile.read_text(path))
        times = [t for t in found["asked"] if isinstance(t, (int, float)) and now - 86400 < t < 1e12]
    except (OSError, ValueError, KeyError, TypeError):
        return None
    counted = [min(t, now) for t in times]
    if counted != times:
        note_down(path, counted)
    return counted


def both(one: Iterable[float], other: Iterable[float]) -> list[float]:
    """The times in either list. Two that are nearly the same are one question, which each file wrote in its own way."""
    found, left = [*one], [*one]
    for at in other:
        twin = next((t for t in left if abs(t - at) < 2), None)
        if twin is None:
            found.append(at)
        else:
            left.remove(twin)
    return sorted(found)


def load_allowlist() -> dict:
    """The allowlist, with anything malformed dropped; nobody if it cannot be read.

    A corrupt or hand-edited file must not silence alerts by accident or crash
    the detector, so only plain strings survive.
    """
    return read_allowlist() or _allowed({})


def read_allowlist() -> dict | None:
    """The same, or None if it cannot be read: held by another program for longer
    than a moment, or damaged. That is not the same as an empty one."""
    for wait in (0.05, 0.2, 0.0):
        try:
            text = statefile.read_text(ALLOWLIST)
            _storage("cannot read the trusted list", None)
            loaded = plain.loads(text)
            return _allowed(loaded) if isinstance(loaded, dict) else None
        except FileNotFoundError:
            _storage("cannot read the trusted list", None)   # nothing trusted yet
            return _allowed({})
        except OSError as exc:
            _storage("cannot read the trusted list", exc)
            time.sleep(wait)
        except ValueError:
            return None
    return None


def _allowed(data: dict) -> dict:
    out = dict(_ALLOW_DEFAULT)
    for key in _ALLOW_BUCKETS:
        items = data.get(key)
        out[key] = [s.strip() for s in items if isinstance(s, str) and s.strip()] \
            if isinstance(items, list) else []
    out["ips"] = [norm_ip(ip) for ip in out["ips"]]
    out["vpns"] = [v for v in out["vpns"] if VPN_ID.fullmatch(v)]
    return out


def save_allowlist(data: dict) -> None:
    clean = dict(_ALLOW_DEFAULT)
    for key in _ALLOW_BUCKETS:
        clean[key] = [s for s in (data.get(key) or []) if isinstance(s, str)]
    clean["vpns"] = [v for v in clean["vpns"] if VPN_ID.fullmatch(v)]
    with _allowlist_lock:
        _atomic_write(ALLOWLIST, json.dumps(clean, indent=2))


# ------------------------------------------------------- choices made on the page
# {"notify": bool, "hidden": {finding key: {"mark", "rank", "at"}}, "lists": {"on", "at"}}.
# A file that cannot be read means: notify, hide nothing, and download nothing.
SETTINGS = DATA / "settings.json"
_settings_lock = threading.Lock()


# How long to rest after a check, in seconds: what the page offers. Nothing else is accepted.
CHECK_AFTER = (5, 10, 20, 60)
CHECK_AFTER_USUAL = 20


def check_after() -> int:
    """The pause between two checks that the owner chose. Read each time, so both pages follow it."""
    return load_settings()["checkAfter"]


TIME_OF_DAY = re.compile(r"([01][0-9]|2[0-3]):[0-5][0-9]")


def lists_choice(value) -> dict | None:
    """What the owner chose about the threat lists; None as long as they were not asked, or did not answer."""
    if not isinstance(value, dict) or not isinstance(value.get("on"), bool):
        return None
    at = value.get("at")
    if not (isinstance(at, str) and TIME_OF_DAY.fullmatch(at)):
        return None
    return {"on": value["on"], "at": at}


def load_settings() -> dict:
    data, problem = {}, None
    try:
        data = plain.loads(statefile.read_text(SETTINGS))
        if not isinstance(data, dict):
            raise ValueError("not what was written")
    except FileNotFoundError:
        pass                            # nothing was chosen yet
    except OSError as exc:
        problem = exc
    except ValueError:
        data = {}
        _storage_notes["the settings"] = ("The file with the settings is damaged, so the usual ones count "
                                          "until you choose again")
    _storage("cannot read the settings", problem)
    return _settings(data)


def _settings(data: dict) -> dict:
    """What the file with the settings holds, with the usual in the place of whatever is missing or odd."""
    hidden, pause = data.get("hidden"), data.get("checkAfter")
    return {"notify": data.get("notify") is not False,
            "checkAfter": pause if type(pause) is int and pause in CHECK_AFTER else CHECK_AFTER_USUAL,
            "lists": lists_choice(data.get("lists")),
            "patternsDaily": data.get("patternsDaily") is not False,
            "hidden": {k: v for k, v in hidden.items() if isinstance(v, dict)} if isinstance(hidden, dict) else {}}


def change_settings(change: Callable[[dict], None]) -> dict:
    """Read, change and write in one step, so two clicks cannot undo each other.

    Raises OSError also when the file cannot be read just now: what it holds
    would be lost with the next choice. It is read once: a second time it could
    be held, and the usual settings would be taken for those of the owner.
    """
    with _settings_lock:
        found, readable = read_kept(SETTINGS, "the settings")
        if not readable:
            raise OSError(errno.EBUSY, "the settings are held by another program, try again")
        data = _settings(found or {})       # read once: at a second time the file could be held, and look empty
        change(data)
        _atomic_write(SETTINGS, json.dumps(data))
        return data


# ------------------------------------------------------------------ event log
_ALERT_SEVERITIES = ("critical", "warning")


def _log_for(event: dict) -> Path:
    return ALERTS_LOG if event.get("severity") in _ALERT_SEVERITIES else EVENTS_LOG


def _last_byte(path: Path) -> bytes:
    with statefile.opened(path, "rb") as fh:
        fh.seek(-1, os.SEEK_END)
        return fh.read(1)


# Lines that could not be written, for each file, oldest first. They go out before
# the next one, or at the next check. If there are too many, the critical ones and
# the newest, and a line says how many were lost.
_waiting: dict[Path, list[bytes]] = {}
_lost: dict[Path, int] = {}
MAX_WAITING = 200
_CRITICAL = b'"severity": "critical"'       # as json.dumps writes it: no text in a line can hold these quotation marks


def _line(event: dict) -> bytes:
    text = json.dumps({**event, "version": __version__}, ensure_ascii=False, default=str) + "\n"
    return text.encode("utf-8", "replace")


def _gap(path: Path, lost: int) -> bytes:
    """The line about those that found no place while the file could not be written."""
    return _line({"key": "no-history:lost", "severity": "warning" if path == ALERTS_LOG else "info",
                  "kind": "no-history", "title": f"{lost} line{'s are' if lost > 1 else ' is'} missing in the history",
                  "detail": "The history could not be written for a while, and more happened than FirewallMate can "
                            "keep in memory until then. The oldest were dropped, critical ones last.",
                  "source": None, "meta": {"lost": lost}, "ts": datetime.now(timezone.utc).astimezone().isoformat()})


def _write_lines(path: Path, tries: tuple = (None,)) -> None:
    """Write what waits for this file. `tries`: how long to pause after each one that fails, None for the last."""
    lines = _waiting.get(path) or []
    for pause in tries if lines else ():
        try:
            with statefile.opened(path, "ab") as fh:
                # Half a line, left by a full disk or a power cut, must not
                # take the next alert with it.
                if fh.tell() and _last_byte(path) != b"\n":
                    fh.write(b"\n")
                if lost := _lost.get(path):
                    fh.write(_gap(path, lost))
                    fh.flush()
                    del _lost[path]
                while lines:
                    fh.write(lines[0])
                    fh.flush()
                    del lines[0]
            break
        except OSError as exc:
            if pause is None or not isinstance(exc, PermissionError):
                _storage("cannot write the alert history", exc)
                raise
            time.sleep(pause)
    if not any(_waiting.values()):
        _storage("cannot write the alert history", None)


def write_waiting() -> None:
    """Write what could not be written before, if it can be now."""
    with _events_lock:
        for path, lines in _waiting.items():
            if lines:
                with contextlib.suppress(OSError):
                    _make_room(path)
                    _write_lines(path)


def _make_room(path: Path, most: int = 2) -> None:
    """Begin a new file if this one is large. Raises OSError if that cannot be done and it has grown to more than
    `most` times the usual size: then nothing is added to it."""
    size = 0
    try:
        size = path.stat().st_size if path.exists() else 0
        if size > EVENTS_MAX_BYTES:
            # keep one previous generation; older history is dropped
            statefile.replace(path, path.with_name(path.name + ".1"))
        _storage(f"cannot begin a new {path.name}", None)
    except OSError as exc:
        _storage(f"cannot begin a new {path.name}", exc)
        if size > EVENTS_MAX_BYTES * most:
            raise OSError(exc.errno, "the history is full and cannot be moved aside") from exc


DISK_LEFT = 1024 * 1024         # with less than that, a file on the disk opens and may take no line


def history_open() -> bool:
    """Whether a line would be in the history if it were written now. What waits for that is written first."""
    write_waiting()
    with _events_lock:
        for path in (ALERTS_LOG, EVENTS_LOG):
            if _waiting.get(path):
                return False
            for pause in (0.05, 0.15, 0.3, None):       # a scanner or a backup holds a file for a moment
                try:
                    _make_room(path)
                    if shutil.disk_usage(path.parent).free < DISK_LEFT:
                        return False
                    with statefile.opened(path, "ab"):
                        break
                except OSError:
                    if pause is None:
                        return False
                    time.sleep(pause)
    return True


def append_event(event: dict) -> None:
    """Append one line to the history: alerts to their own file, notes to the other.

    Raises OSError if the file cannot be written now, or is far too big and
    cannot be moved aside. The line then waits in memory. A name with a
    character that cannot be encoded is written with that character replaced,
    never refused.
    """
    path, line = _log_for(event), _line(event)
    with _events_lock:
        lines = _waiting.setdefault(path, [])
        lines.append(line)
        while len(lines) > MAX_WAITING:
            del lines[next((n for n, old in enumerate(lines) if _CRITICAL not in old), 0)]
            _lost[path] = _lost.get(path, 0) + 1
        # If another program holds the file open, it goes on growing, but not without
        # end: then notes and warnings have to wait first, critical ones last.
        _make_room(path, 4 if event.get("severity") == "critical" else 2)
        # A scanner or a backup holds a file for a moment. If others wait already, it is held for longer.
        _write_lines(path, (0.05, 0.15, 0.3, None) if len(lines) == 1 else (None,))


def _tail(path: Path, limit: int) -> list[dict]:
    """The newest `limit` rows of one log, newest first. Raises OSError."""
    with _events_lock, statefile.opened(path, "rb") as fh:
        fh.seek(0, os.SEEK_END)
        size = fh.tell()
        # An event line is usually under 1 KB. Read generously from the
        # tail so a few long lines cannot leave the result short or empty.
        want = min(size, max(limit * 4096, 256 * 1024))
        fh.seek(size - want)
        chunk = fh.read().decode("utf-8", errors="replace")
    # Only where a line was ended: splitlines() also cuts at U+2028 and the like, which a file's name can hold.
    lines = chunk.rstrip("\n").split("\n")
    if want < size and lines:
        lines = lines[1:]  # the first line of a partial read is cut short
    out = []
    for raw_line in lines[-limit:]:
        line = raw_line.strip()
        if not line:
            continue
        row = plain.row(line)
        if row is not None:
            out.append(row)
    out.reverse()  # newest first
    return out


def mistaken(event: dict) -> str:
    """Why a line of the history is most likely a false alarm, or "". Only for what is known of earlier versions.

    2.0.1 and older, which wrote no version into the line, could take a
    connection this PC had opened itself for one that came in. Somebody on the
    home network who tried several ports is not meant: that was found rightly.
    """
    meta = event.get("meta")
    if (event.get("kind") == "unusual" and "version" not in event
            and isinstance(meta, dict) and meta.get("problem") == "slow-scan"):
        with contextlib.suppress(ValueError):
            if ipaddress.ip_address(norm_ip(event.get("source"))).is_global:
                return ("Most likely a false alarm: the version of then could take connections this PC opened itself "
                        "for visits from outside.")
    return ""


_CLOCK_SET = 86400.0            # a clock that is set right goes back by hours at most, as after another system ran here
_FRACTION = re.compile(r"(\.\d{6})\d+")


def event_epoch(value) -> float | None:
    """When an event happened, as seconds since 1970, or None if unreadable.

    The collector writes times with seven decimal places and an offset. A time
    without an offset is this PC's local time.
    """
    text = _FRACTION.sub(r"\1", str(value or "").strip())
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        when = datetime.fromisoformat(text)
        return (when if when.tzinfo else when.astimezone()).timestamp()
    except (ValueError, OSError, OverflowError):
        return None


def _with_moments(rows: list[dict]) -> list[tuple[float, dict]]:
    """Rows of one log, newest first, each with its moment. They stay in the order they were written in. One whose time
    cannot be right, because it is unreadable, still to come or long before that of an earlier row, counts as written
    just before the next good one, and as new if there is none: a wrong clock must not hide an alert."""
    moments: list[float | None] = []
    latest, now = 0.0, time.time()
    for row in reversed(rows):                              # the oldest first
        when = event_epoch(row.get("ts"))
        good = when is not None and latest - _CLOCK_SET <= when <= now
        if when is not None and good:
            latest = max(latest, when)
        moments.append(latest if good else None)
    found, at = [], now
    for row, moment in zip(rows, reversed(moments), strict=True):
        at = at if moment is None else moment
        found.append((at, row))
    return found


def read_events(limit: int = 500, severities=None) -> list[dict]:
    """The newest `limit` events, newest first."""
    return [row for _, row in dated_events(limit, severities)]


def dated_events(limit: int = 500, severities=None, unread: list[str] | None = None) -> list[tuple[float, dict]]:
    """The newest `limit` events, newest first, from the tails of both logs, each with its moment (`_with_moments`).

    `severities` keeps only those severities, and is applied before the
    limit: asking for the 300 newest alerts returns 300 alerts however many
    notes were written since. What could not be read in full, "alerts" or
    "notes", is added to `unread`: what is returned is then not everything.
    """
    limit = max(1, min(int(limit), 5000))
    wanted = {s for s in (severities or ()) if isinstance(s, str)}
    alerts: list[tuple[float, dict]] = []
    notes: list[tuple[float, dict]] = []
    for path in (ALERTS_LOG, EVENTS_LOG):
        if wanted and path == ALERTS_LOG and not wanted & set(_ALERT_SEVERITIES):
            continue    # alerts only live in this file; nothing asked for is in it
        rows: list[dict] = []
        problem: OSError | None = None
        try:
            rows = _tail(path, limit)
            if len(rows) < limit:       # just started afresh: the rest is in the file before it
                try:
                    rows += _tail(path.with_name(path.name + ".1"), limit - len(rows))
                except FileNotFoundError:
                    pass
                except OSError as exc:
                    problem = exc       # what the newer file holds is still shown
        except FileNotFoundError:
            pass        # nothing written yet
        except OSError as exc:
            problem = exc
        # Each file has its own: that the notes can be read says nothing about the alerts.
        _storage(f"cannot read the alert history ({path.name})", problem)
        if problem and unread is not None:
            unread.append("alerts" if path == ALERTS_LOG else "notes")
        if wanted:
            rows = [row for row in rows if str(row.get("severity")) in wanted]      # a list there is no word
        if path == ALERTS_LOG:
            alerts = _with_moments(rows)
        else:
            notes = _with_moments(rows)
    # By the moment and not by the text of the time: an hour is written twice when summer time ends
    return sorted([*alerts, *notes], key=lambda row: row[0], reverse=True)[:limit]
