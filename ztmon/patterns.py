"""Detection patterns: a signed file of data that is renewed apart from the program.

Like the database of a virus scanner. It names programs, ports, addresses and
folders that are worth a warning, and nothing else. What it can do is little,
on purpose, because whoever can change it reaches every PC that runs this:

- It is data. Nothing of it is run, loaded, used as a pattern language, opened
  as a file, fetched, or put into a page as anything but text. It is compared
  with lower-cased text: the same, begins with, or contains.
- It is signed (Ed25519, ed25519.py), and the signature is checked over the
  bytes as they came, before anything reads them. The keys are in KEYS below.
  Without a key nothing is downloaded and nothing but the file that came with
  the program is used.
- It can only add findings of a kind of its own, "pattern", a note or a
  warning. It trusts nothing, lowers nothing, switches nothing off, and where
  the program knows something itself the program's word counts. Such a finding
  never blocks and never reaches a question whose answer can block.
- Its version only goes up. What is in use stays in use until a newer good
  file is there; a bad, old or missing one changes nothing.

Nothing here goes online. fetch_lists.py brings the bytes, without
administrator rights, and what it brings is taken as a stranger's.
"""
from __future__ import annotations

import calendar
import contextlib
import hashlib
import ipaddress
import json
import os
import re
import secrets
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from . import __version__, core, ed25519, faults, lists, plain, statefile
from .core import clean_text, norm_ip
from .remote import Facts, _stem

NAME = "firewallmate-patterns"
FORMAT = 1
# Where the newest signed file is. One address; the host can be another one day, the checks stay.
URL = "https://raw.githubusercontent.com/AkandaAshraf/FirewallMate/main/patterns/patterns.signed"
# The public keys, as 64 hexadecimal digits each: first the working key, which signs the databases, then
# the reserve key. That one signs no database: all it can say is "from this epoch on, that other key signs"
# (see docs/patterns.md). Without them pattern updates are not set up, and nothing is asked of the internet.
KEYS: tuple[str, ...] = (
    "781c39fef83ecfee2668a719534185fe8ebbc7d38323d0a7b28d1df7dcb8059f",
    "2b7e0d8c875bef9efed0958dd4380e6cad4271fc8d6a4878ac0728e308626fe8")
# The epoch in which these keys began. A key signs for one epoch only; a file of an earlier one is from
# before the key was replaced and is refused. It changes only together with KEYS.
KEYS_EPOCH = 0

FIRST_LINE = b"firewallmate-patterns signed 1\n"
# What a signature is for, and in which form, stands before the bytes in what is signed: no signature made
# for one of these two, or for anything else, fits the other.
SIGNED_AS = b"firewallmate-patterns signature 1\n"
SWITCH_AS = b"firewallmate-patterns new key 1\n"
_SIGNATURE = re.compile(rb"key ([0-9a-f]{16}) ([0-9a-f]{128})")
_SWITCH = re.compile(rb"switch ([1-9][0-9]{0,3}) ([0-9a-f]{64}) ([0-9a-f]{128})")
MAX_BYTES = 256 * 1024
MAX_ENTRIES = 400
MAX_EACH = 8                    # names, ports or folders in one entry
MAX_NETWORKS = 256              # in all
MAX_VERSION = 2**31 - 1
MAX_EPOCH = 1000
LONGEST_DAYS = 366              # between made and expires
PART_CHARS = 8000               # of the file in one message; web.MAX_BODY limits it

DAY = 86400.0
AHEAD = 2 * DAY                 # a file from further on than this is dated wrong, or this PC's clock is
EVERY = DAY                     # between two checks
AGAIN = 2 * 3600.0              # after one that failed, and while the database in use is out of date
BY_HAND = 60.0                  # between two that the owner asked for
FIRST_CHECK = AGAIN + 3600.0    # so long a warning waits for the first check of a start, and no longer
RUN_SECONDS = 300.0             # a download that has not ended by then has failed
AT_MOST = 0.3                   # seconds that the watch and the page wait for file work of this one
FAILING_DAYS = 7                # no check got through for so long: the page and a note say so
# What one database can put on the page at once, whatever it holds.
ROWS = 20
ROWS_EACH = 3                   # of one entry
NAMED = 6                       # of what an update brought, on the card

SEVERITIES = ("info", "warning")        # "critical" is the program's own word: see _entry
KINDS = ("program", "port", "address", "path")
_FIELDS = {"program": ("files", "starts", "signers", "products"), "port": ("ports",), "address": ("networks",),
           "path": ("contains",)}
_TOP = ("what", "format", "epoch", "version", "made", "expires", "needs", "entries")
_ID = re.compile(r"[a-z][a-z0-9-]{2,39}")
# An entry's name of its own is words. A long run of hexadecimal digits has the form of a network id,
# and what has that form is held back from an AI together with everything around it (redact.py).
_ID_LIKE = re.compile(r"(?<![a-z0-9])[0-9a-f]{9,}(?![a-z0-9])")
_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9 .+()/-]{1,39}")
_TEXT = re.compile(r"[A-Za-z0-9 .,;:()'/+-]{20,300}")
_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
_FILE = re.compile(r"[a-z0-9][a-z0-9._ -]{1,39}")      # compared as a whole, so two letters can be a name
_WORDS = re.compile(r"[a-z0-9][a-z0-9 .,&()+_-]{4,59}")
_FOLDER = re.compile(r"[a-z0-9 .:$()_\\-]{10,80}")
# A text of the database tells what something is. It names no place to go to and nobody to call: no
# link (a dot inside a word, as in a.example or a.example/x), no telephone number, and it
# does not tell anybody to switch a protection off. What the words mean cannot be checked beyond that.
_NO_TEXT = re.compile(
    r"[0-9]{5}|(?:[0-9][^0-9]*){9}|(?:[0-9][ .()/+-]*){7}|[0-9]{3}[ .()/+-]+[0-9]{3}|www\.|http|://"
    r"|[A-Za-z0-9]\.[A-Za-z0-9]"
    r"|\b(?:switch(?:ed|ing)? off|turn(?:ed|ing)? off|disabl|deactivat|uninstall|paus|exclu|allow)[^.]*"
    r"\b(?:antivirus|anti-virus|firewall|defender|protection|firewallmate|security)", re.I)
# An entry's name stands before the finding. It may not pass for Windows or for this program.
_NO_NAME = re.compile(r"windows|firewallmate|firewall mate|defender|antivirus|anti-virus|security|system|update", re.I)
# Ports that are busy on every PC, or that the program's own lists hold already.
_EVERYDAY_PORTS = frozenset({20, 25, 53, 67, 68, 80, 88, 110, 123, 137, 138, 143, 389, 443, 465, 587, 636, 853, 993,
                             995, 1900, 2869, 5040, 5353, 5355, 5357, 7680, 8080, 8443})
HIGHEST_PORT = 49151            # above it Windows hands ports out at random
_NARROWEST = {4: 24, 6: 48}     # an entry names an address or a small network, not a part of the internet


def differs(old: Database, new: Database) -> str:
    """What an update brought, in one line for the owner: which entries are new, changed or taken out."""
    was, now = ({e.id: e for e in database.entries} for database in (old, new))
    groups = (("New", [now[i] for i in now if i not in was]),
              ("Changed", [now[i] for i in now if i in was and now[i] != was[i]]),
              ("Taken out", [was[i] for i in was if i not in now]))
    said = [f"{words}: {', '.join(e.name for e in some[:NAMED])}"
            + (f" and {len(some) - NAMED} more" if len(some) > NAMED else "") for words, some in groups if some]
    return "; ".join(said) or "The same patterns with a newer date"


# Why nothing newer is fetched while another program holds the file
HELD = ("what this PC has had before cannot be read now, because another program holds the file, so something newer "
        "could not be kept. Try again in a minute")


class PatternError(Exception):
    """A file that is not taken; the message is user-facing. `kind` says which sort of no it is."""

    def __init__(self, text: str, kind: str = "refused"):
        super().__init__(text)
        self.kind = kind


class NotAsked(PatternError):
    """Nobody waits for this download."""


# What is on every PC. A database that names one of these is wrong about something that everybody
# has, and is refused whole. The same comparison is used as for what really runs.
_SYSTEM, _FILES, _FILES86 = "c:\\windows\\system32\\", "c:\\program files\\", "c:\\program files (x86)\\"
_HOME = "c:\\users\\someone\\"
_WINDOWS = Facts("Microsoft® Windows® Operating System", "Host Process for Windows Services", "", "Microsoft Windows",
                 "Microsoft Corporation")
EVERYDAY: tuple[tuple[str, Facts], ...] = (
    *((f"{_SYSTEM}{name}.exe", Facts(_WINDOWS.product, what, f"{name}.exe", "Microsoft Windows",
                                     "Microsoft Corporation")) for name, what in (
        ("svchost", "Host Process for Windows Services"), ("lsass", "Local Security Authority Process"),
        ("services", "Services and Controller app"), ("csrss", "Client Server Runtime Process"),
        ("winlogon", "Windows Logon Application"), ("dwm", "Desktop Window Manager"),
        ("taskhostw", "Host Process for Windows Tasks"), ("conhost", "Console Window Host"),
        ("cmd", "Windows Command Processor"), ("spoolsv", "Spooler SubSystem App"),
        ("searchindexer", "Microsoft Windows Search Indexer"), ("runtimebroker", "Runtime Broker"),
        ("dllhost", "COM Surrogate"), ("rundll32", "Windows host process (Rundll32)"), ("notepad", "Notepad"),
        ("taskmgr", "Task Manager"), ("mstsc", "Remote Desktop Connection"), ("wuauclt", "Windows Update"),
        ("smss", "Windows Session Manager"), ("wininit", "Windows Start-Up Application"),
        ("sihost", "Shell Infrastructure Host"), ("ctfmon", "CTF Loader"), ("fontdrvhost", "Usermode Font Driver Host"),
        ("audiodg", "Windows Audio Device Graph Isolation"), ("msiexec", "Windows installer"),
        ("openssh\\ssh", "OpenSSH for Windows"), ("windowspowershell\\v1.0\\powershell", "Windows PowerShell"))),
    ("c:\\windows\\explorer.exe", Facts(_WINDOWS.product, "Windows Explorer", "EXPLORER.EXE", "Microsoft Windows",
                                        "Microsoft Corporation")),
    ("c:\\windows\\systemapps\\microsoft.windows.search_cw5n1h2txyewy\\searchapp.exe", Facts(
        "Microsoft Windows", "Search application", "SearchApp.exe", "Microsoft Windows", "Microsoft Corporation")),
    ("c:\\programdata\\microsoft\\windows defender\\platform\\4.18\\msmpeng.exe", Facts(
        "Microsoft Malware Protection", "Antimalware Service Executable", "MsMpEng.exe",
        "Microsoft Windows Publisher", "Microsoft Corporation")),
    (f"{_FILES86}microsoft\\edge\\application\\msedge.exe", Facts(
        "Microsoft Edge", "Microsoft Edge", "msedge.exe", "Microsoft Corporation", "Microsoft Corporation")),
    (f"{_FILES86}microsoft\\edgewebview\\application\\msedgewebview2.exe", Facts(
        "Microsoft Edge WebView2", "Microsoft Edge WebView2", "msedgewebview2.exe", "Microsoft Corporation",
        "Microsoft Corporation")),
    (f"{_FILES}google\\chrome\\application\\chrome.exe", Facts(
        "Google Chrome", "Google Chrome", "chrome.exe", "Google LLC", "Google LLC")),
    (f"{_FILES}mozilla firefox\\firefox.exe", Facts("Firefox", "Firefox", "firefox.exe", "Mozilla Corporation",
                                                   "Mozilla Corporation")),
    (f"{_FILES}mozilla thunderbird\\thunderbird.exe", Facts("Thunderbird", "Thunderbird", "thunderbird.exe",
                                                           "Mozilla Corporation", "Mozilla Corporation")),
    (f"{_FILES}microsoft office\\root\\office16\\winword.exe", Facts(
        "Microsoft Office", "Microsoft Word", "WinWord.exe", "Microsoft Corporation", "Microsoft Corporation")),
    (f"{_FILES}microsoft office\\root\\office16\\outlook.exe", Facts(
        "Microsoft Outlook", "Microsoft Outlook", "Outlook.exe", "Microsoft Corporation", "Microsoft Corporation")),
    (f"{_FILES}microsoft onedrive\\onedrive.exe", Facts(
        "Microsoft OneDrive", "Microsoft OneDrive", "OneDrive.exe", "Microsoft Corporation", "Microsoft Corporation")),
    (f"{_FILES}windowsapps\\msteams_8wekyb3d8bbwe\\ms-teams.exe", Facts(
        "Microsoft Teams", "Microsoft Teams", "ms-teams.exe", "Microsoft Corporation", "Microsoft Corporation")),
    (f"{_FILES}microsoft vs code\\code.exe", Facts("Visual Studio Code", "Visual Studio Code", "electron.exe",
                                                  "Microsoft Corporation", "Microsoft Corporation")),
    (f"{_FILES}git\\cmd\\git.exe", Facts("Git", "Git for Windows", "git.exe", "Johannes Schindelin", "")),
    (f"{_FILES}git\\usr\\bin\\ssh.exe", Facts()),
    (f"{_FILES}7-zip\\7zfm.exe", Facts("7-Zip", "7-Zip File Manager", "7zFM.exe", "", "Igor Pavlov")),
    (f"{_FILES}videolan\\vlc\\vlc.exe", Facts("VLC media player", "VLC media player", "vlc.exe", "VideoLAN",
                                             "VideoLAN")),
    (f"{_FILES}nodejs\\node.exe", Facts("Node.js", "Node.js JavaScript Runtime", "node.exe", "OpenJS Foundation",
                                       "Node.js")),
    (f"{_FILES}python311\\python.exe", Facts("Python", "Python", "python.exe", "Python Software Foundation",
                                            "Python Software Foundation")),
    (f"{_FILES}firewallmate\\.venv\\scripts\\pythonw.exe", Facts("Python", "Python", "pythonw.exe",
                                                                "Python Software Foundation", "")),
    (f"{_FILES}java\\jre\\bin\\java.exe", Facts("Java Platform SE", "Java Platform SE binary", "java.exe",
                                               "Oracle America, Inc.", "Oracle Corporation")),
    (f"{_FILES}zerotier\\one\\zerotier-one_x64.exe", Facts("ZeroTier One", "ZeroTier One", "", "ZeroTier, Inc.",
                                                          "ZeroTier, Inc.")),
    (f"{_FILES}openvpn\\bin\\openvpn.exe", Facts("OpenVPN", "OpenVPN Daemon", "openvpn.exe", "OpenVPN Inc.", "")),
    (f"{_FILES}wireguard\\wireguard.exe", Facts("WireGuard", "WireGuard", "wireguard.exe", "WireGuard LLC", "")),
    (f"{_FILES86}steam\\steam.exe", Facts("Steam", "Steam", "steam.exe", "Valve Corp.", "Valve Corporation")),
    (f"{_FILES86}steam\\steamapps\\common\\a game\\game.exe", Facts()),
    (f"{_FILES}docker\\docker\\resources\\com.docker.backend.exe", Facts("Docker Desktop", "", "", "Docker Inc", "")),
    (f"{_HOME}appdata\\local\\discord\\app-1.0\\discord.exe", Facts("Discord", "Discord", "Discord.exe",
                                                                  "Discord Inc.", "Discord Inc.")),
    (f"{_HOME}appdata\\roaming\\spotify\\spotify.exe", Facts("Spotify", "Spotify", "Spotify.exe", "Spotify AB",
                                                            "Spotify Ltd")),
    (f"{_HOME}appdata\\roaming\\zoom\\bin\\zoom.exe", Facts("Zoom", "Zoom Meetings", "Zoom.exe",
                                                           "Zoom Video Communications, Inc.", "")),
    (f"{_HOME}appdata\\local\\programs\\microsoft vs code\\code.exe", Facts("Visual Studio Code")),
    (f"{_HOME}appdata\\local\\microsoft\\windowsapps\\python.exe", Facts()),
    (f"{_HOME}appdata\\local\\temp\\is-abc12.tmp\\setup.tmp", Facts("", "Setup/Uninstall")),
    (f"{_HOME}downloads\\setup.exe", Facts()),
    (f"{_HOME}downloads\\installer.exe", Facts()),
    (f"{_HOME}desktop\\tool.exe", Facts()),
    (f"{_HOME}documents\\program.exe", Facts()),
    (f"{_HOME}onedrive\\documents\\program.exe", Facts()),
    ("c:\\programdata\\a program\\update.exe", Facts()),
    ("c:\\users\\public\\desktop\\a program.exe", Facts()),
    ("c:\\users\\public\\documents\\a program\\helper.exe", Facts()),
    ("d:\\games\\a game\\game.exe", Facts()),
    ("c:\\tools\\a tool.exe", Facts()),
    ("system", Facts()),
    ("registry", Facts()),
)


@dataclass(frozen=True)
class Entry:
    id: str
    kind: str
    severity: str
    name: str
    text: str
    files: tuple[str, ...] = ()
    starts: tuple[str, ...] = ()
    signers: tuple[str, ...] = ()
    products: tuple[str, ...] = ()
    ports: tuple[int, ...] = ()
    networks: tuple[lists.IPNetwork, ...] = ()
    contains: tuple[str, ...] = ()


@dataclass(frozen=True)
class Database:
    version: int
    epoch: int
    made: int                   # seconds, the beginning of that day
    expires: int
    made_on: str
    expires_on: str
    needs: str
    entries: tuple[Entry, ...]
    known: tuple[int, ...] = ()         # ports that were left out, because the program names them itself
    digest: str = ""                    # of the bytes it was read from: the same number is the same content


EMPTY = Database(0, 0, 0, 0, "", "", "0.0.0", ())


# ------------------------------------------------------------------ comparing
def program_match(entry: Entry, path: str, facts: Any) -> str:
    """How this entry knows the program, in words for the owner, or '' if it does not."""
    low = path.casefold()
    if entry.kind == "path":
        return "the folder it runs from" if any(part in low for part in entry.contains) else ""
    if entry.kind != "program":
        return ""
    names = [n for n in (_stem(path), _stem(str(facts.original))) if n]
    if any(n in entry.files or n.startswith(entry.starts) for n in names if entry.files or entry.starts):
        return "the name of its file"
    if entry.signers and str(facts.signer).casefold() in entry.signers:
        return "the publisher in its signature"
    if entry.products and any(str(t).casefold().startswith(entry.products)
                              for t in (facts.product, facts.description) if t):
        return "what its file says it is"
    return ""


class _Networks:
    """Is an address in one of an entry's networks? Asked for every connection."""

    def __init__(self, entries: Iterable[Entry]):
        self._by: dict[int, list[tuple[int, dict[int, str]]]] = {4: [], 6: []}
        for version, size in ((4, 32), (6, 128)):
            lengths: dict[int, dict[int, str]] = {}
            for entry in entries:
                for net in entry.networks:
                    if net.version == version:
                        cut = size - net.prefixlen
                        lengths.setdefault(cut, {}).setdefault(int(net.network_address) >> cut, entry.id)
            self._by[version] = sorted(lengths.items())
        self._known: dict[str, tuple[str, str] | None] = {}
        self.any = any(self._by.values())

    def find(self, address: str) -> tuple[str, str] | None:
        """(the entry's id, the network), or None."""
        if not self.any:
            return None
        known = self._known
        if address in known:
            return known[address]
        try:
            addr = ipaddress.ip_address(norm_ip(address))
        except ValueError:
            return None
        if addr in lists._NAT64:
            addr = ipaddress.IPv4Address(int(addr) & 0xffffffff)
        number, size, found = int(addr), addr.max_prefixlen, None
        for cut, held in self._by[addr.version]:
            ident = held.get(number >> cut)
            if ident:
                found = ident, str(ipaddress.ip_network((number >> cut << cut, size - cut)))
                break
        if len(known) >= lists.CACHED:
            self._known = known = {}
        known[address] = found
        return found


# ------------------------------------------------------------- reading a file
def _no(text: str) -> PatternError:
    return PatternError(f"it is not in the form this program knows ({text})", "form")


def _once(pairs: list[tuple[str, Any]]) -> dict:
    found = dict(pairs)
    if len(found) != len(pairs):
        raise _no("a field is there twice")
    return found


def _none(text: str) -> Any:
    raise _no("a number that is not a whole one")


def _day(value: Any, what: str) -> int:
    if not isinstance(value, str) or not _DATE.fullmatch(value):
        raise _no(f"{what} is not a date")
    try:
        return calendar.timegm(time.strptime(value, "%Y-%m-%d"))
    except (ValueError, OverflowError):
        raise _no(f"{what} is not a date") from None


def _texts(row: dict, field: str, shape: re.Pattern[str], ident: str) -> tuple[str, ...]:
    value = row.get(field, [])
    if not isinstance(value, list) or len(value) > MAX_EACH:
        raise _no(f"{ident}: {field} is not a short list")
    for text in value:
        if not isinstance(text, str) or not shape.fullmatch(text) or text != text.strip():
            raise _no(f"{ident}: {field} holds something too short, too long, or not in small letters")
    if len(set(value)) != len(value):
        raise _no(f"{ident}: {field} names something twice")
    return tuple(value)


def _entry(row: Any) -> Entry:
    if not isinstance(row, dict):
        raise _no("an entry is not an entry")
    ident, kind = row.get("id"), row.get("kind")
    if not isinstance(ident, str) or not _ID.fullmatch(ident) or _ID_LIKE.search(ident):
        raise _no("an entry has no name of its own, or one that looks like a number of something")
    if kind not in KINDS:
        raise _no(f"{ident}: a kind this version does not know")
    unknown = set(row) - {"id", "kind", "severity", "name", "text", *_FIELDS[kind]}
    if unknown:
        raise _no(f"{ident}: a field this version does not know")
    severity, name, text = row.get("severity"), row.get("name"), row.get("text")
    # Critical is refused, not made milder: with it the program says "act now" of what it has seen
    # itself, and such findings are notified before all others. A file of data can be wrong.
    if severity not in SEVERITIES:
        raise _no(f"{ident}: a pattern can be a note or a warning, nothing else")
    if not isinstance(name, str) or not _NAME.fullmatch(name) or name != name.strip():
        raise _no(f"{ident}: its name is not plain text of 2 to 40 letters")
    if (not isinstance(text, str) or not _TEXT.fullmatch(text) or text != text.strip()
            or _NO_TEXT.search(text) or _NO_TEXT.search(name)):
        raise _no(f"{ident}: its text is not plain text of 20 to 300 letters, or holds a link, a long number or "
                  "the advice to switch a protection off")
    if _NO_NAME.search(name):
        raise _no(f"{ident}: its name could pass for Windows or for FirewallMate")
    if kind == "program":
        files, starts = _texts(row, "files", _FILE, ident), _texts(row, "starts", _WORDS, ident)
        signers, products = _texts(row, "signers", _WORDS, ident), _texts(row, "products", _WORDS, ident)
        if not (files or starts or signers or products):
            raise _no(f"{ident}: it names nothing")
        return Entry(ident, kind, severity, name, text, files, starts, signers, products)
    if kind == "path":
        contains = _texts(row, "contains", _FOLDER, ident)
        if not contains or not all(part.count("\\") >= 2 and "\\\\" not in part and ".." not in part
                                   for part in contains):
            raise _no(f"{ident}: it names no folder")
        return Entry(ident, kind, severity, name, text, contains=contains)
    if kind == "port":
        ports = row.get("ports")
        if (not isinstance(ports, list) or not 0 < len(ports) <= MAX_EACH or len(set(map(repr, ports))) != len(ports)
                or not all(type(p) is int and 0 < p <= HIGHEST_PORT for p in ports)):
            raise _no(f"{ident}: its ports are not a short list of numbers up to {HIGHEST_PORT}")
        if _EVERYDAY_PORTS.intersection(ports):
            raise PatternError(f"it names a port that is busy on every PC ({ident})", "wide")
        return Entry(ident, kind, severity, name, text, ports=tuple(ports))
    return Entry(ident, kind, severity, name, text, networks=_networks(row.get("networks"), ident))


def _networks(value: Any, ident: str) -> tuple[lists.IPNetwork, ...]:
    if not isinstance(value, list) or not 0 < len(value) <= MAX_NETWORKS:
        raise _no(f"{ident}: its networks are not a list")
    found: list[lists.IPNetwork] = []
    for version in (4, 6):
        mine = [n for n in value if isinstance(n, str) and (":" in n) == (version == 6)]
        if mine:        # the same check as for a threat list, and no network wider than this
            source = lists.Source(ident, "", "", 0, version, _NARROWEST[version], 1, MAX_NETWORKS)
            try:
                found += lists.checked(source, mine)
            except lists.ListError as exc:
                raise PatternError(f"{exc} ({ident})", "wide") from None
    if len(found) != len(value):
        raise _no(f"{ident}: its networks hold something that is not an address, or one twice")
    return tuple(found)


def read(payload: bytes, builtin_ports: Iterable[int] | None = None) -> Database:
    """The database in these bytes, or PatternError. Call it only on bytes whose signature was checked,
    or on the file that came with the program."""
    if len(payload) > MAX_BYTES:
        raise PatternError("it is larger than it can be", "form")
    if any(byte != 10 and not 32 <= byte < 127 for byte in payload):
        raise _no("it holds something that is not plain text")
    try:
        data = plain.loads(payload.decode("ascii"), object_pairs_hook=_once, parse_float=_none, parse_constant=_none)
    except ValueError:
        raise _no("it cannot be read") from None
    if not isinstance(data, dict) or set(data) != set(_TOP):
        raise _no("a field is missing, or there is one this version does not know")
    if data["what"] != NAME:
        raise _no("it is a file for something else")
    form, version, epoch, needs = data["format"], data["version"], data["epoch"], data["needs"]
    if type(form) is not int or form < 1:
        raise _no("it does not say which form it has")
    if form != FORMAT:
        raise PatternError("it is in a newer form than this version of FirewallMate reads", "program")
    if type(version) is not int or not 0 < version <= MAX_VERSION or type(epoch) is not int \
            or not 0 <= epoch <= MAX_EPOCH:
        raise _no("its version is not a whole number")
    if not isinstance(needs, str) or not lists._VERSION.fullmatch(needs):
        raise _no("it does not say which FirewallMate it needs")
    made, expires = _day(data["made"], "made"), _day(data["expires"], "expires")
    if not 0 < expires - made <= LONGEST_DAYS * DAY:
        raise _no(f"it does not expire within {LONGEST_DAYS} days of the day it was made")
    rows = data["entries"]
    if not isinstance(rows, list) or len(rows) > MAX_ENTRIES:
        raise _no(f"it has more than {MAX_ENTRIES} entries")
    entries = [_entry(row) for row in rows]
    if len({e.id for e in entries}) != len(entries):
        raise _no("two entries have the same name")
    if sum(len(e.networks) for e in entries) > MAX_NETWORKS:
        raise _no("it has too many networks")
    for entry in entries:
        for path, facts in EVERYDAY:
            if program_match(entry, path, facts):
                raise PatternError(f"it names {_stem(path)}, which every PC has ({entry.id})", "wide")
    if builtin_ports is None:
        from .threat import SENSITIVE_PORTS  # here, because threat.py is read after this file
        builtin_ports = SENSITIVE_PORTS
    own = frozenset(builtin_ports)
    # What the program names itself stays as the program has it: an entry cannot rename a port or make it milder.
    known = sorted({p for e in entries for p in e.ports if p in own})
    kept = [replace(e, ports=tuple(p for p in e.ports if p not in own)) for e in entries]
    kept = [e for e in kept if e.kind != "port" or e.ports]
    return Database(version, epoch, made, expires, data["made"], data["expires"], needs, tuple(kept), tuple(known),
                    hashlib.sha256(payload).hexdigest())


def key_id(key: bytes) -> str:
    return hashlib.sha256(key).hexdigest()[:16]


def usable_keys(keys: Iterable[str] = KEYS) -> tuple[bytes, ...]:
    """The keys of this version as bytes: the working key, then the reserve key if there is a good one.
    Each has its own place: the reserve key never takes that of a working key that cannot be one."""
    found = []
    for text in tuple(keys)[:2]:
        try:
            key = bytes.fromhex(text)
        except (ValueError, TypeError):
            break
        if not ed25519.good_key(key) or key in found:
            break
        found.append(key)
    return tuple(found)


def switch_message(epoch: int, key: bytes) -> bytes:
    """The one thing that a reserve key signs: from this epoch on, this key signs the databases."""
    return SWITCH_AS + f"{epoch} {key.hex()}\n".encode("ascii")


def signed_by(data: bytes, keys: tuple[bytes, ...]) -> tuple[bytes, int | None]:
    """(the bytes that were signed, the epoch for which the reserve key put in the key that signed them;
    None if it is the working key of this version).

    Size first, then the few lines before the bytes, then the signature. Nothing of the bytes
    themselves is looked at here.
    """
    if not isinstance(data, bytes) or len(data) > MAX_BYTES:
        raise PatternError("it is larger than it can be", "form")
    if not data.startswith(FIRST_LINE):
        raise _no("it does not begin as a signed pattern file does")
    head, gap, payload = data[len(FIRST_LINE):].partition(b"\n\n")
    *before, last = head.split(b"\n")
    signature = _SIGNATURE.fullmatch(last)
    switch = _SWITCH.fullmatch(before[0]) if len(before) == 1 else None
    if not gap or not signature or (before and not switch):
        raise _no("its signatures cannot be read")
    ident, made = signature[1].decode(), bytes.fromhex(signature[2].decode())

    def by(key: bytes) -> bool:
        return ident == key_id(key) and ed25519.verify(key, SIGNED_AS + payload, made)

    if keys and by(keys[0]):
        return payload, None
    if switch and len(keys) > 1:
        epoch, new = int(switch[1]), bytes.fromhex(switch[2].decode())
        if ed25519.verify(keys[1], switch_message(epoch, new), bytes.fromhex(switch[3].decode())) \
                and by(new):
            return payload, epoch
    raise PatternError("its signature is not that of FirewallMate's maker", "signature")


def _ahead(payload: bytes) -> tuple[Database, str] | None:
    """(its number and nothing else, why this version cannot use it), if the file says that it was made for a
    newer FirewallMate. It may hold what this version does not know, so the rest of it is not judged: the owner
    is to hear that an update of the program helps, and not that the file is faulty."""
    try:
        data = plain.loads(payload.decode("ascii"))
    except ValueError:
        return None
    if not isinstance(data, dict) or data.get("what") != NAME:
        return None
    form, version, epoch, needs = (data.get(name) for name in ("format", "version", "epoch", "needs"))
    if type(version) is not int or not 0 < version <= MAX_VERSION or type(epoch) is not int \
            or not 0 <= epoch <= MAX_EPOCH:
        return None
    number = replace(EMPTY, version=version, epoch=epoch)
    if lists.newer(needs, __version__):
        return number, f"it needs FirewallMate {needs} or newer, and this is {__version__}"
    if type(form) is int and form > FORMAT:
        return number, "it is in a newer form than this version of FirewallMate reads"
    return None


def _looked_at(data: bytes, keys: tuple[bytes, ...], since: int) -> tuple[Database, str]:
    """(what a signed file holds, why this version of the program cannot use it or ''), or PatternError.
    The signature comes before everything else."""
    payload, switched = signed_by(data, keys)
    found, why = _ahead(payload) or (read(payload), "")
    if found.epoch < since:
        raise PatternError("it is from before the keys of FirewallMate were replaced", "old")
    if found.epoch != (since if switched is None else switched) or (switched is not None and switched <= since):
        # Each key counts for its own epoch only. On a PC that has a file with the switch line, the key that was
        # stolen signs nothing any more, whatever epoch it writes into its file. A PC that has none yet, and
        # whose program has the old keys, cannot know of the switch and still takes what that key signs.
        raise PatternError("it is signed with a key that does not count for its row of versions", "signature")
    return found, why


def opened(data: bytes, keys: tuple[bytes, ...], since: int | None = None) -> Database:
    """A signed file as a database, or PatternError.
    `since`: the epoch in which these keys began (KEYS_EPOCH)."""
    found, why = _looked_at(data, keys, KEYS_EPOCH if since is None else since)
    if why:
        raise PatternError(why, "program")
    return found


def shipped(path: Path | None = None) -> tuple[Database, str]:
    """(the database that came with the program, why it could not be read or '')."""
    path = path or core.ROOT / "ztmon" / "patterns.shipped"
    try:
        with statefile.opened(path, "rb") as file:
            return read(file.read(MAX_BYTES + 1)), ""
    except FileNotFoundError:
        return EMPTY, ""
    except OSError as exc:
        return EMPTY, f"the patterns that came with the program cannot be read ({exc.strerror or 'disk error'})"
    except PatternError as exc:
        return EMPTY, f"the patterns that came with the program are not used: {exc}"


# ------------------------------------------------------------------ what is held
class Patterns:
    """The database in use, when a check for a newer one is due, and the download that is going on.

    `daily` says whether the owner wants the daily check. What is compared is
    always the newest good database: the one that came with the program, or a
    downloaded one that is newer.
    """

    def __init__(self, daily: Callable[[], bool] = lambda: True, keys: Iterable[str] | None = None, clock=time.time,
                 came_with: Path | None = None, since: int | None = None):
        self._since = KEYS_EPOCH if since is None else since
        self.kept, self.state = core.DATA / "patterns.signed", core.DATA / "patterns-state.json"
        self._daily, self._clock, self._came_with = daily, clock, came_with
        self._keys = usable_keys(KEYS if keys is None else keys)
        self._lock = threading.RLock()
        self._run: dict | None = None
        self._base, self._no_base = shipped(came_with)
        self.fault = self._no_base
        self._held = False                      # the downloaded file is there, and another program has it open
        self._use(self._base, False)
        # (epoch, version) of what came with the program, and never below the epoch of its keys
        self._came = max((self._base.epoch, self._base.version), (self._since, 0))
        self._floor = self._came                # nothing at or below it is taken
        self._gone = False                      # a file was taken once and is not there any more
        self._seen: dict[str, Any] = {}         # what is kept from run to run: see _save
        self._checked_here = False              # a check came to an end since this start
        self._held_back: float | None = None    # since when a warning waits for that
        self.readable = False
        self._load()

    @contextlib.contextmanager
    def _soon(self) -> Iterator[bool]:
        """The lock, for the watch and the page. It is held while a file is read or written, and another program,
        or a disk that does not answer, can keep that waiting without end. Neither may stop the watch: after a
        moment what is known last is taken from memory as it is. Says whether the lock was got."""
        got = self._lock.acquire(timeout=AT_MOST)
        try:
            yield got
        finally:
            if got:
                self._lock.release()

    @property
    def set_up(self) -> bool:
        return bool(self._keys)

    def _use(self, database: Database, downloaded: bool) -> None:
        self.database, self.downloaded = database, downloaded
        self._networks = _Networks(database.entries)

    # ------------------------------------------------------------ on the disk
    def _key_set(self) -> str:
        return hashlib.sha256(b"".join(self._keys)).hexdigest()[:16]

    def _load(self) -> None:
        self.fault, self._held = self._no_base, False
        data, self.readable = core.read_kept(self.state, "the state of the detection patterns")
        now = self._clock()
        seen: dict[str, Any] = {}
        # With other keys in the program, what the old ones signed counts for nothing: not the file,
        # and not the epoch they reached.
        if isinstance(data, dict) and data.get("keys") == self._key_set():
            for name in ("tried", "ok", "since", "taken"):
                if lists._past(data.get(name), now):
                    seen[name] = data[name]
            for name, most in (("epoch", MAX_EPOCH), ("highest", MAX_VERSION), ("told", MAX_VERSION),
                               ("from", MAX_VERSION)):
                if type(data.get(name)) is int and 0 <= data[name] <= most:
                    seen[name] = data[name]
            for name in ("problem", "result", "kind", "fromDay"):
                if isinstance(data.get(name), str):
                    seen[name] = clean_text(data[name], 300)
            if isinstance(data.get("changed"), str):
                seen["changed"] = clean_text(data["changed"], 900)
            about = data.get("of")
            if isinstance(about, list) and len(about) == 2 and all(type(n) is int for n in about):
                seen["of"] = about
            # why another version of the program took nothing need not hold for this one: it looks for itself, soon
            if data.get("program") != __version__ and seen.get("kind") not in ("same", "updated"):
                for name in ("kind", "problem", "tried"):
                    seen.pop(name, None)
        self._seen = seen
        remembered = (seen.get("epoch", 0), seen.get("highest", 0))
        found = None
        if self._keys:
            try:
                found = opened(self._kept_bytes(), self._keys, self._since)
            except FileNotFoundError:
                pass
            except OSError as exc:
                self._held = True
                self.fault = f"the downloaded patterns cannot be read ({exc.strerror or 'disk error'})"
            except PatternError as exc:
                self.fault = f"the downloaded patterns are not used: {exc}"
        mine = (found.epoch, found.version) if found else (0, 0)
        if found and mine >= remembered and mine > self._came:
            self._use(found, True)
        if self.downloaded:                     # by now, or by an earlier look at the same files
            mine = max(mine, (self.database.epoch, self.database.version))
        self._floor = max(remembered, mine, self._came)
        # What this PC took once and cannot find again may come a second time under the same number.
        self._gone = remembered > max(mine, self._came)
        # What the last check said was about the database of then. If another one is in use now (the kept
        # file is gone or not taken, or the program brought a newer one), it says nothing any more, and
        # the next check is not waited for.
        if seen.get("of") != [self.database.epoch, self.database.version] or self._gone or self.fault:
            for name in ("kind", "result", "problem", "tried", "of", "changed"):
                seen.pop(name, None)

    def _save(self) -> None:
        if not self.readable:
            return
        try:
            core._atomic_write(self.state, json.dumps({
                **self._seen, "program": __version__, "keys": self._key_set(), "epoch": self._floor[0],
                "highest": self._floor[1]}))
            core._storage("cannot write the state of the detection patterns", None)
        except OSError as exc:
            core._storage("cannot write the state of the detection patterns", exc)

    def _keep(self, data: bytes) -> None:
        """The signed file as it came, byte for byte: it is checked again at every start."""
        tmp = self.kept.with_name(self.kept.name + ".tmp")
        try:
            with statefile.opened(tmp, "wb") as file:
                file.write(data)
                file.flush()
                os.fsync(file.fileno())
            core.swap_in(tmp, self.kept)
        except OSError:
            with contextlib.suppress(OSError):
                statefile.unlink(tmp)
            raise

    # ------------------------------------------------------------- a new file
    def take(self, data: bytes) -> str:
        """Look at a downloaded file, and use it if it is good and newer. Returns what happened, in
        words; raises PatternError if the file is refused. Then nothing has changed."""
        with self._lock:
            found, why = _looked_at(data, self._keys, self._since)  # size, signature, form: in this order
            now, floor, mine = self._clock(), self._floor, (found.epoch, found.version)
            if found.made - now > AHEAD:
                raise PatternError("its date is later than this PC's clock", "clock")
            if mine == (self.database.epoch, self.database.version) and (self.downloaded or not self._gone):
                if found.digest != self.database.digest:
                    raise PatternError(f"it has the number of the one in use (version {found.version}) and other "
                                       "content: a new database needs a higher number", "old")
                # Whoever answers can hand out the same file again: this is what was offered, no more.
                return (f"Already up to date: nothing newer than version {found.version} of {found.made_on} "
                        "was offered.")
            if found.epoch < floor[0]:
                raise PatternError("it is from before the key that signs was replaced, and this PC has had a "
                                   "database of after it", "old")
            if mine < floor or (mine == floor and not self._gone):
                raise PatternError(f"it is older (version {found.version}) than what this PC has had "
                                   f"(version {floor[1]})", "old")
            if why:                     # said only of one that is newer: an old file is no reason to update
                raise PatternError(why, "program")
            if not self.readable:       # in use now and gone at the next start, it would only seem to be an update
                raise PatternError(HELD, "disk")
            before = self.database
            self._keep(data)            # first the file: a state that names it without it would lock it out
            self._floor, self._gone = mine, False
            self._use(found, True)
            self.fault = ""
            self._seen.update({"from": before.version, "fromDay": before.made_on, "taken": now,
                               "changed": differs(before, found)})
            self._seen.pop("told", None)
            return (f"Updated from version {before.version} of {before.made_on or 'no date'} to version "
                    f"{found.version} of {found.made_on}." + (
                        " The key that signs the patterns was replaced: what the one before signs is refused from "
                        "now on." if found.epoch > before.epoch else "") + (
                        f" It was good until {found.expires_on}, so it is out of date already."
                        if self._out_of_date(now) else ""))

    # ----------------------------------------------------------------- when
    def _no_future(self, now: float) -> None:
        for name in ("tried", "ok", "since"):
            if self._seen.get(name, 0.0) > now:
                self._seen[name] = now

    def due(self) -> bool:
        with self._lock:
            now = self._clock()
            self._end_late(now)
            self._no_future(now)
            # what this PC has had is wanted without the daily check too
            if not self._keys or self._run or not self._known() or not self._daily():
                return False
            tried = self._seen.get("tried")
            kind = self._seen.get("kind")
            good = kind == "program" or (kind in ("same", "updated") and not self._out_of_date(now))
            return tried is None or now - tried >= (EVERY if good else AGAIN)

    def _out_of_date(self, now: float) -> bool:
        return bool(self._keys) and 0 < self.database.expires <= now

    def _known(self) -> bool:
        """Could what this PC has had be read? If another program held it at the start, it is tried again."""
        if not self.readable or (self._held and self._free()):
            self._load()
        return self.readable

    def _kept_bytes(self) -> bytes:
        with statefile.opened(self.kept, "rb") as file:
            return file.read(MAX_BYTES + 1)

    def _free(self) -> bool:
        """Can the downloaded file be read by now, or is it gone?"""
        try:
            self._kept_bytes()
        except OSError as exc:
            return isinstance(exc, FileNotFoundError)
        return True

    def wait(self) -> float:
        """Seconds until a check by hand is allowed; 0 for now."""
        with self._soon() as got:
            now = self._clock()
            if got:
                self._no_future(now)
            tried = self._seen.get("tried")
            return max(0.0, tried + BY_HAND - now) if tried is not None else 0.0

    def begin(self, by_hand: bool = False) -> bool:
        with self._lock:
            now = self._clock()
            self._end_late(now)
            if not self._keys or self._run or not self._known() or (self.wait() if by_hand else not self.due()):
                return False
            self._run = {"id": secrets.token_hex(16), "since": now, "given": False, "got": [], "size": 0}
            return True

    def job(self) -> str | None:
        """The name of the download that fetch_lists.py is to make, told once."""
        with self._lock:
            now = self._clock()
            self._end_late(now)
            if not self._run or self._run["given"]:
                return None
            self._run["given"] = True
            self._seen["tried"] = now
            self._seen.setdefault("since", now)
            # Should the program end before the check does, this is what is known of it afterwards.
            self._seen.update({"kind": "unfinished", "result": "", "problem": "the last check did not come to an end",
                               "of": [self.database.epoch, self.database.version]})
            self._save()
            return self._run["id"]

    def _of(self, run: Any) -> dict:
        self._end_late(self._clock())
        if (not self._run or not self._run["given"] or not isinstance(run, str) or not run.isascii()
                or not secrets.compare_digest(run.encode(), self._run["id"].encode())):
            raise NotAsked("nobody asked for that")
        return self._run

    def part(self, run: Any, text: Any) -> None:
        """Some more of the file. It counts for nothing until `done`."""
        with self._lock:
            held = self._of(run)
            if not isinstance(text, str) or not text.isascii() or not 0 < len(text) <= 2 * PART_CHARS \
                    or held["size"] + len(text) > MAX_BYTES:
                self._over("it is larger than it can be, or not plain text", "form")
                raise PatternError("it is larger than it can be, or not plain text", "form")
            held["got"].append(text)
            held["size"] += len(text)

    def done(self, run: Any, size: Any) -> str:
        """The file is complete: check it, use it or say why not."""
        with self._lock:
            held = self._of(run)
            try:
                if type(size) is not int or size != held["size"]:
                    raise PatternError("it did not arrive whole", "form")
                said = self.take("".join(held["got"]).encode("ascii"))
            except PatternError as exc:
                self._over(str(exc), exc.kind)
                raise
            except OSError as exc:
                self._over(f"it could not be kept ({exc.strerror or 'disk error'})", "disk")
                raise PatternError("it could not be kept", "disk") from None
            self._over(said, "updated" if said.startswith("Updated") else "same")
            return said

    def failed(self, run: Any, reason: Any) -> None:
        """fetch_lists.py could not get it. `reason` is one of lists.REASONS."""
        with self._lock:
            self._of(run)
            known = isinstance(reason, str) and reason in lists.REASONS
            self._over(lists.REASONS[reason] if known else "it could not be downloaded", "unreachable")

    def _over(self, said: str, kind: str) -> None:
        self._run, self._checked_here = None, True
        good = kind in ("same", "updated")
        self._seen.update({"kind": kind, "result": said if good else "", "problem": "" if good else said,
                           "of": [self.database.epoch, self.database.version]})
        if good:
            self._seen["ok"] = self._clock()
        if good or kind == "program":       # a file that needs a newer FirewallMate did get through
            self._seen.pop("since", None)
        self._save()

    def give_up(self, why: str) -> None:
        with self._lock:
            if self._run:
                self._seen.setdefault("since", self._clock())
                if not self._run["given"]:
                    self._seen["tried"] = self._clock() - AGAIN + 900.0     # soon again, not at once
                self._over(why, "unreachable")

    def _end_late(self, now: float) -> None:
        if self._run and not 0 <= now - self._run["since"] < RUN_SECONDS:
            self.give_up("the download did not finish in time" if self._run["given"]
                         else "the part of FirewallMate that downloads did not start")

    # ----------------------------------------------------------- how old it is
    def _said(self) -> tuple[str, str]:
        """(the kind, the problem) of the last check, or why none can be made: see _known."""
        if self._keys and not self.readable:
            return "held", HELD
        return self._seen.get("kind", ""), self._seen.get("problem", "")

    def _check_comes(self, now: float) -> bool:
        """Can the first check of this start still say why, or bring what is missing? Until then nobody is told. Not
        for longer than FIRST_CHECK: a check that is kept from ending must not keep the owner from being told too."""
        if self._checked_here or not (self._keys and self._daily() and self.readable):
            return False
        if self._held_back is None:
            self._held_back = now
        return 0 <= now - self._held_back < FIRST_CHECK

    def age(self) -> dict:
        """What is wrong with how new the database is: for the page and for one finding."""
        with self._soon() as got:
            now, base = self._clock(), self.database
            if got:
                self._no_future(now)
            expired = self._out_of_date(now)
            since = self._seen.get("since")
            failing = int((now - since) // DAY) if self._keys and self._daily() and since is not None else 0
            daily = self._daily()
            kind, problem = self._said()
            return {"expired": expired, "expiredOn": base.expires_on, "version": base.version,
                    "told": self._seen.get("told") == base.version, "daily": daily,
                    "kind": kind,
                    "waits": expired and self._check_comes(now),
                    "failingDays": failing if failing >= FAILING_DAYS else 0,
                    "problem": problem}

    def _unused(self) -> str:
        """Why something newer that this PC has had is not in use, or why nothing is; '' if all is well. Not said
        while the first check of this start can still bring it back."""
        if self.downloaded or self._check_comes(self._clock()):
            return ""
        if self._gone:
            return self.fault or f"version {self._floor[1]}, which this PC has had, is missing or damaged"
        # what it has had is not known then, or there is no other
        return self.fault if not self.readable or not self.database.version else ""

    def told(self, version: int) -> bool:
        """The owner was notified that this version is out of date. Once is enough. That says nothing about a newer
        one that came meanwhile. False: ask again later."""
        with self._soon() as got:
            if got and version == self.database.version != self._seen.get("told"):
                self._seen["told"] = version
                self._save()
            return got

    # -------------------------------------------------------------- comparing
    def find(self, address: str) -> tuple[str, str] | None:
        """(the entry's id, the network) if an entry names this address. For lists.Hits."""
        return self._networks.find(address)

    def entry(self, ident: Any) -> Entry | None:
        return next((e for e in self.database.entries if e.id == ident), None)

    def only_a_note(self, ident: Any) -> bool:
        """Is a match of this entry only a note? So is one of an entry that is gone. For lists.Hits."""
        entry = self.entry(ident)
        return entry is None or entry.severity != "warning"

    def found(self, programs: Iterable[tuple[int, str, Any]], snap: dict, met: Iterable[dict] = (),
              own: Iterable[int] = ()) -> dict:
        """What the database names on this PC now.

        `programs`: (number, file, what the file says) of what runs; `met`: the connections that
        lists.Hits kept for `find`; `own`: the programs that the program's own list of remote-control
        tools knows, which are left to it. One entry that cannot be compared takes nothing from the
        others. No more than ROWS come back, and ROWS_EACH of one entry: the rest is counted, with what
        lists.Hits had no place for. `unshown`: one row of each entry that warns and got no place at all,
        so that it is notified and written down like the others.
        """
        database, own = self.database, frozenset(own)
        rows: list[tuple[int, dict]] = []       # (which one of its entry, what is said of it)
        many: dict[str, int] = {}
        no_place: dict[tuple, int] = {}
        faulty: set[str] = set()

        def add(entry: Entry, **row) -> None:
            many[entry.id] = many.get(entry.id, 0) + 1
            if many[entry.id] <= ROWS_EACH:
                rows.append((many[entry.id], {"id": entry.id, "kind": entry.kind, "severity": entry.severity,
                                              "name": entry.name, "text": entry.text, **row}))

        running = [(pid, path, facts) for pid, path, facts in programs if pid not in own and isinstance(path, str)]
        for entry in database.entries:
            try:
                if entry.kind in ("program", "path"):
                    seen: dict[str, str] = {}
                    for _pid, path, facts in running:
                        how = program_match(entry, path, facts)
                        if how:
                            seen.setdefault(path.casefold(), how)
                    for path, how in sorted(seen.items()):
                        add(entry, proc=_stem(path), path=path, how=how)
                elif entry.kind == "port":
                    waits: dict[int, str] = {}
                    for conn in snap.get("tcp") or []:
                        port = conn.get("lport")
                        if (conn.get("state") == "Listen" and type(port) is int and port in entry.ports
                                and not _to_itself(conn.get("local"))):
                            waits.setdefault(port, str(conn.get("proc") or "?"))
                    for port, proc in sorted(waits.items()):
                        add(entry, port=port, proc=proc)
            except Exception as exc:            # the others still count, and so does everything else
                faulty.add(f"{entry.id}: {faults.note(exc)}")
        try:
            for row in met:
                found = self.entry(row.get("list"))
                if found is not None and found.kind == "address":
                    add(found, remote=row["remote"], direction=row["direction"], port=row["port"],
                        proc=row["proc"], network=row["network"], last=row["last"])
                    no_place[row["direction"], row["proc"]] = row.get("more", 0)
        except Exception as exc:
            faulty.add(f"addresses: {faults.note(exc)}")
        rows.sort(key=lambda r: r[1]["severity"] != "warning")
        # each entry gets its first place before any gets a second one, and the warnings before the notes
        places = {id(row) for _, row in sorted(rows, key=lambda r: (r[1]["severity"] != "warning", r[0]))[:ROWS]}
        return {"rows": [row for _, row in rows if id(row) in places],
                "unshown": [row for nth, row in rows
                            if nth == 1 and row["severity"] == "warning" and id(row) not in places],
                "leftOut": sum(many.values()) - len(places) + sum(no_place.values()),
                "version": database.version, "age": self.age(), "unused": self._unused(),
                "faulty": sorted(faulty)[:5]}

    # ------------------------------------------------------------ for the page
    def view(self) -> dict:
        with self._soon() as got:
            if got:
                self._end_late(self._clock())
            base, seen, age = self.database, self._seen, self.age()
            kind, problem = self._said()
            return {"setUp": bool(self._keys), "daily": self._daily(), "version": base.version,
                    "made": base.made_on, "expires": base.expires_on, "expired": age["expired"],
                    "entries": len(base.entries), "downloaded": self.downloaded,
                    "known": len(base.known), "running": self._run is not None, "wait": int(self.wait()),
                    "checked": seen.get("tried"), "ok": seen.get("ok"), "kind": kind,
                    "result": seen.get("result", ""), "problem": problem,
                    "changed": seen.get("changed", "") if self.downloaded else "",
                    "failingDays": age["failingDays"], "fault": self.fault,
                    "gone": self._gone, "remembered": self._floor[1], "address": URL}


def _to_itself(address: Any) -> bool:
    try:
        return ipaddress.ip_address(norm_ip(address)).is_loopback
    except ValueError:
        return False
