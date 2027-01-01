"""The daily round for the pattern database: from public sources to a batch that waits for a signature.

    python tools/pattern_round.py collect                   what the sources name that nobody looked at yet
    python tools/pattern_round.py looked KEY... --why "..." used or left out: do not show it again
    python tools/pattern_round.py ready batch.json          check a batch, and put it into patterns/patterns.json
    python tools/pattern_round.py withdraw 3 --why "..."    the patterns of version 3 once more

Nothing here signs, commits or publishes. `ready` and `withdraw` end with patterns/patterns.json as it would be
signed and the message for the commit. Then comes `sign_patterns.py sign` as always: a person reads what changed and
clicks, or does not.

`collect` reads the sources in FEEDS over https and keeps no copy of them: only which of their entries were looked
at, in the folder given with --folder. What comes from there is a stranger's text. It is cut, cleaned and shown,
and it never goes into the database by itself: somebody writes an entry in words of their own, and names where the
facts come from.

A batch is a file like this. An entry with the id of one that is there already takes its place:

    {"entries": [{"entry": {"id": "tool-x", ...as in patterns.json...},
                  "why": "who names it, and as what",
                  "sources": [{"url": "https://...", "read": "2026-12-29"}, ...]}],
     "out": [{"id": "tool-y", "why": "why it is taken out"}]}

`ready` drops every entry about which it has a doubt and says which doubt: something every PC or many PCs have, a
name that could be anybody's, something FirewallMate knows already, too few sources. What is left must pass the
form and the clean PC of the tests. If nothing is left, nothing is written: a day without good patterns has no update.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.request
from collections.abc import Callable, Iterable
from dataclasses import replace
from pathlib import Path
from typing import Any, NamedTuple
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tools")]

import patterns_only  # noqa: E402
import sign_patterns  # noqa: E402
from sign_patterns import Refused  # noqa: E402

from ztmon import patterns, plain, remote  # noqa: E402

COMMON = ROOT / "tests" / "common_programs.txt"
FOLDER = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "FirewallMate-patterns"
MOST_BYTES = 8 * 1024 * 1024        # of one answer
DAY = 86400.0
READ_DAYS = 30                      # a source that was read longer ago is read again


class Source(NamedTuple):
    """A site from which facts may come. Its licence was read; what is used are facts, in words of our own."""
    name: str
    licence: str
    reports: bool                   # it says what criminals use, and not only that something exists


# Looked at on 29 December 2026. Not used: Sigma's rules (their licence asks for the author's name with each hit) and
# LOLBAS (GPL-3.0), and nothing that names no licence. See docs/pattern-sources.md.
SOURCES = {
    "www.cisa.gov": Source("CISA advisories", "work of the US government, marked TLP:CLEAR", True),
    "www.ic3.gov": Source("FBI IC3 advisories", "work of the US government, marked TLP:CLEAR", True),
    "www.ncsc.gov.uk": Source("NCSC reports", "Open Government Licence 3.0", True),
    "attack.mitre.org": Source("MITRE ATT&CK", "ATT&CK terms of use, with MITRE's copyright line", True),
    "lolrmm.io": Source("LOLRMM", "Apache-2.0", False),
    "github.com/magicsword-io/LOLRMM": Source("LOLRMM", "Apache-2.0", False),
    "github.com/microsoft/winget-pkgs": Source("winget packages", "MIT", False),
}
# From these nothing is taken, also not as "the maker's own page".
NEVER = ("github.com/SigmaHQ", "raw.githubusercontent.com/SigmaHQ", "github.com/LOLBAS-Project",
         "lolbas-project.github.io")

# Words that say what a program is for and not which one it is. A name made of nothing else can be anybody's, also when
# they are written together: netscan.exe is not only the file of the network scanner that one thinks of.
ORDINARY = frozenset(re.findall(r"\S+", """
    a access account accounts admin administrator agent any anti api app application apps asset assets assist
    assistant audio auto backup beacon boot bridge browser build cache camera capture center central chat check cli
    client clientapp cloud cmd collect collector command common computer config connect connection connector console
    control copy core custom daemon data database demo desktop device diag dir disk display dist dns domain driver
    dump dumper email engine explorer file files find finder folder folders free ftp gate gateway get go gui guard
    health help helper home host http https info init install installer internal internet inventory ip key keys lan
    launch launcher level link list lister lite live load loader local lock log logger login mail main maintenance
    manage manager map mapper master media menu message microsoft mini mobile module mon monitor monitoring my net
    network new node notify office one open os panel password passwords patch pc platform player plugin port portable
    ports power powertool print printer process processor product program protect proxy push quick rat rdp read reader
    record recorder recovery register relay reload remote
    remotely remover report rmm router run runner runtime scan scanner scheduler screen script search secure
    security sentinel server service services session set setting settings setup share shell simple
    simpleservice site smart sniffer soft software ssh start starter startup status stop store support svc sync sys
    system systray tar task tech temp test time tmp tool tools track trace transfer tray tunnel ui uninstall
    uninstaller unattended update updater upgrade upload user users util utility utilities version video view viewer
    vpn wait watch watchdog watcher web wifi win window windows worker wrapper x x32 x64 x86 amd64 arm64 i386 win32
    win64 64 32 windows64"""))
LEAST_LETTERS = 4                   # of a file name that is compared whole
# The versions that are in use up to 2.3.0 do not look at all addresses of a program that meets many of them.
NOT_YET = {"address": "no address goes out before the versions that people have can count more than 20 of one program"}
_OPEN = re.compile(r"\b(?:with (?:the|a) name of|looks like)\b", re.I)     # a text that does not take a name for proof


# ------------------------------------------------------------- where facts come from
def source_of(url: str) -> Source | None:
    parts = urlsplit(url)
    place = f"{parts.netloc}{parts.path}"
    return next((held for start, held in SOURCES.items()
                 if place == start or place.startswith(start + "/")), None)


def fetched(url: str) -> bytes:
    if not url.startswith("https://"):
        raise Refused(f"{url} is not https")
    ask = urllib.request.Request(url, headers={"User-Agent": "pattern-round"})      # noqa: S310 - https, see above
    try:
        with urllib.request.urlopen(ask, timeout=60) as answer:     # noqa: S310
            if not answer.url.startswith("https://"):
                raise Refused(f"{url} leads to a page that is not https")
            data = answer.read(MOST_BYTES + 1)
    except (OSError, ValueError) as exc:
        raise Refused(f"{url} could not be read ({exc})") from None
    if len(data) > MOST_BYTES:
        raise Refused(f"{url} is larger than it should be")
    return data


class Found(NamedTuple):
    """Something that a source names."""
    key: str                        # source and name: what `looked` is told
    stamp: str                      # changes when the source changes its entry
    title: str
    names: tuple[str, ...]          # of program files, as far as it says
    url: str


def _shown(text: Any, most: int = 70) -> str:
    """A stranger's words for this console: plain letters, one line, cut."""
    clean = " ".join(re.sub(r"[^ -~]", " ", str(text)).split())
    return clean if len(clean) <= most else clean[:most - 3] + "..."


def _stem(name: Any) -> str:
    name = str(name).replace("/", "\\").rsplit("\\", 1)[-1].strip().casefold()
    return name.removesuffix(".exe") if name.endswith(".exe") else ""


def lolrmm(read: Callable[[str], bytes] = fetched) -> list[Found]:
    """The catalogue of remote-management programs. Its names are looked at and never taken as they are: it has
    svchost.exe and putty.exe among them."""
    found = []
    for tool in plain.loads(read("https://raw.githubusercontent.com/magicsword-io/LOLRMM/main/website/public/api/"
                                 "rmm_tools.json").decode("utf-8", "replace")):
        details = tool.get("Details") or {}
        about = details.get("PEMetadata") or []
        about = about if isinstance(about, list) else [about]
        names = {_stem(p) for p in details.get("InstallationPaths") or []}
        names |= {_stem((one or {}).get(field) or "") for one in about for field in ("Filename", "OriginalFileName")}
        title = _shown(tool.get("Name"))
        found.append(Found(f"lolrmm:{title}", _shown(tool.get("LastModified"), 20), title,
                           tuple(sorted(n for n in names if n and patterns._FILE.fullmatch(n))), "https://lolrmm.io/"))
    return found


def attack(read: Callable[[str], bytes] = fetched) -> list[Found]:
    """The tools of MITRE ATT&CK for Windows, as its own list of files names them."""
    listed = plain.loads(read("https://api.github.com/repos/mitre/cti/contents/enterprise-attack/tool").decode("utf-8"))
    return [Found(f"attack:{one['name'].removesuffix('.json')}", _shown(str(one["sha"])[:16]), "a tool of ATT&CK", (),
                  f"https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/tool/{one['name']}")
            for one in listed if re.fullmatch(r"tool--[0-9a-f-]{36}\.json", str(one.get("name")))]


def attack_named(one: Found, read: Callable[[str], bytes] = fetched) -> Found | None:
    """What one of these files is about; None if ATT&CK gave it up or it is not for Windows."""
    tool = plain.loads(read(one.url).decode("utf-8"))["objects"][0]
    if tool.get("revoked") or tool.get("x_mitre_deprecated") or "Windows" not in (tool.get("x_mitre_platforms") or
                                                                                  ["Windows"]):
        return None
    number = next((str(r.get("external_id")) for r in tool.get("external_references") or []
                   if r.get("source_name") == "mitre-attack"), "")
    if not re.fullmatch(r"S[0-9]{4}", number):
        return None
    return one._replace(title=f"{number} {_shown(tool.get('name'))}", url=f"https://attack.mitre.org/software/{number}/")


def cisa(read: Callable[[str], bytes] = fetched) -> list[Found]:
    """The newest advisories: a person reads which tools they name."""
    text = read("https://www.cisa.gov/cybersecurity-advisories/cybersecurity-advisories.xml").decode("utf-8", "replace")
    found = []
    for item in re.findall(r"(?s)<item>(.*?)</item>", text):
        link = re.search(r"<link>(https://www\.cisa\.gov/news-events/cybersecurity-advisories/(aa[0-9]{2}-[0-9]{3}[a-z]))"
                         r"</link>", item)
        title = re.search(r"<title>([^<]*)</title>", item)
        day = re.search(r"<pubDate>([^<]*)</pubDate>", item)
        if link:
            found.append(Found(f"cisa:{link[2]}", _shown(day[1] if day else "", 40), _shown(title[1] if title else ""),
                               (), link[1]))
    return found


FEEDS: dict[str, Callable[[], list[Found]]] = {"LOLRMM": lolrmm, "MITRE ATT&CK": attack, "CISA": cisa}


# --------------------------------------------------------------- what was looked at
def _notes(folder: Path) -> dict[str, dict]:
    try:
        data = plain.loads((folder / "looked-at.json").read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        raise Refused(f"{folder / 'looked-at.json'} cannot be read ({exc})") from None
    if not isinstance(data, dict):
        raise Refused(f"{folder / 'looked-at.json'} is not a list of what was looked at")
    return data


def _keep(folder: Path, notes: dict[str, dict]) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    new = folder / "looked-at.json.new"
    new.write_text(json.dumps(notes, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    new.replace(folder / "looked-at.json")


def _today(now: float | None = None) -> str:
    return time.strftime("%Y-%m-%d", time.gmtime(time.time() if now is None else now))


def common_programs() -> frozenset[str]:
    """Names of programs that many people have, one on each line."""
    return frozenset(line.strip() for line in COMMON.read_text(encoding="ascii").splitlines()
                     if line.strip() and not line.startswith("#"))


def _general(word: str) -> bool:
    """Is it one of the ORDINARY words, or several of them written together?"""
    reached = [True]                    # can the first n letters be made of such words?
    for end in range(1, len(word) + 1):
        reached.append(any(reached[start] and word[start:end] in ORDINARY for start in range(end)))
    return reached[-1]


def ordinary(name: str) -> bool:
    """Could this name of a file or folder be anybody's?"""
    parts = [p for p in re.split(r"[-_. ]+", name.casefold()) if p]
    return all(_general(p) or _general(p.rstrip("0123456789")) for p in parts)


def only_words(product: str) -> bool:
    """Does a product name say no more than what it is for? Written together, as NetSupport, it is a brand."""
    return all(p in ORDINARY for p in re.split(r"[-_. ]+", product.casefold()) if p)


def known(name: str, database: patterns.Database) -> str:
    """What FirewallMate has for a program file of this name already, or ''."""
    path = f"c:\\x\\{name}.exe"
    tool = remote.recognise(path, remote.Facts())
    if tool:
        return f"the program knows it as {tool.name}"
    entry = next((e for e in database.entries if patterns.program_match(e, path, remote.Facts())), None)
    return f"the entry {entry.id} names it" if entry else ""


def collect(folder: Path, feeds: dict[str, Callable[[], list[Found]]] | None = None,
            named: Callable[[Found], Found | None] = attack_named, say: Callable[[str], None] = print) -> list[Found]:
    """What the sources name that was not looked at, or that they changed since. Returns it, and says it."""
    database = sign_patterns.checked(sign_patterns.written(sign_patterns.load(sign_patterns.FILES.source)))
    notes, common = _notes(folder), common_programs()
    fresh: list[tuple[Found, str]] = []
    for source, feed in (FEEDS if feeds is None else feeds).items():
        try:
            rows = feed()
        except (Refused, ValueError, KeyError, TypeError, AttributeError) as exc:       # one that changed its form
            say(f"{source}: not read today ({_shown(exc, 200)})")
            continue
        count = {"new": 0, "known": 0, "ordinary": 0, "looked at": 0}
        for one in rows:
            if notes.get(one.key, {}).get("stamp") == one.stamp:
                count["looked at"] += 1
                continue
            if one.key.startswith("attack:"):
                try:
                    about = named(one)
                except (Refused, ValueError, KeyError, TypeError, IndexError):
                    continue                                    # asked again tomorrow
                if about is None:
                    notes[one.key] = {"stamp": one.stamp, "why": "not for Windows, or given up", "on": _today()}
                    continue
                one = about                                     # noqa: PLW2901
            if any(known(name, database) for name in one.names):
                count["known"] += 1
                continue
            usable = tuple(n for n in one.names if len(n) >= LEAST_LETTERS and n not in common and not ordinary(n))
            if not usable and any(n in common and not ordinary(n) for n in one.names):
                count["ordinary"] += 1
                continue
            count["new"] += 1
            words = "names no file" if not one.names else "general names: needs its product or signer"
            fresh.append((one._replace(names=usable), ", ".join(usable[:6]) or words))
        say(f"{source}: {len(rows)} entries: " + ", ".join(f"{n} {words}" for words, n in count.items()))
    _keep(folder, notes)
    for one, names in fresh:
        say(f"  {one.key} | {one.stamp} | {one.title} | {names} | {one.url}")
    return [one for one, _ in fresh]


def looked(folder: Path, keys: Iterable[str], why: str, stamps: dict[str, str]) -> None:
    """Note that these were used, or left out and why. They come up again when their source changes them."""
    notes = _notes(folder)
    for key in keys:
        if key not in stamps:
            raise Refused(f"no source names {_shown(key)} now")
        notes[key] = {"stamp": stamps[key], "why": why, "on": _today()}
    _keep(folder, notes)


# ------------------------------------------------------------------ doubts
def on_this_pc() -> frozenset[str]:
    """The names of the program files on this PC. They are compared here and go nowhere."""
    places = [Path(os.environ.get(name) or "") for name in ("ProgramFiles", "ProgramFiles(x86)")]
    places.append(Path(os.environ.get("LOCALAPPDATA") or "") / "Programs")
    windows = Path(os.environ.get("SystemRoot") or r"C:\Windows")
    found = {f.stem.casefold() for folder in (windows, windows / "System32", windows / "SysWOW64") if folder.is_dir()
             for f in folder.glob("*.exe")}
    for place in places:
        if place.is_absolute():
            for _, _, files in os.walk(place):
                found |= {name[:-4].casefold() for name in files if name.casefold().endswith(".exe")}
    return frozenset(found)


def _finds(entry: patterns.Entry, name: str) -> bool:
    return bool(patterns.program_match(entry, f"c:\\program files\\x\\{name}.exe", remote.Facts()))


def doubts(row: Any, database: patterns.Database, common: frozenset[str], here: frozenset[str],
           now: float | None = None) -> list[str]:
    """Why this part of a batch should not go out. None: it is good as far as a program can tell."""
    now = time.time() if now is None else now
    if not isinstance(row, dict) or set(row) != {"entry", "why", "sources"}:
        return ["it does not have the three parts entry, why and sources"]
    why, sources = row["why"], row["sources"]
    try:
        entry = patterns._entry(row["entry"])
    except patterns.PatternError as exc:
        return [str(exc)]
    found: list[str] = []
    if not isinstance(why, str) or not re.fullmatch(r"[ -~]{10,160}", why) or why != why.strip():
        found.append("why it is in is not one line of 10 to 160 plain letters")
    if (not isinstance(sources, list) or not all(isinstance(s, dict) and set(s) == {"url", "read"} for s in sources)):
        return [*found, "its sources are not a list of url and read"]
    sites, reported = set(), False
    for source in sources:
        url, read = str(source["url"]), str(source["read"])
        if not patterns_only._LINK.fullmatch(f"- {url} (read {read})"):
            found.append(f"{_shown(url)} is not a plain https link with the day it was read")
            continue
        try:
            age = (now - patterns._day(read, "read")) / DAY
        except patterns.PatternError:
            age = -99.0
        if not -1 <= age <= READ_DAYS:
            found.append(f"{_shown(url)} was not read in the last {READ_DAYS} days")
        if url.removeprefix("https://").casefold().startswith(tuple(n.casefold() for n in NEVER)):
            found.append(f"{_shown(url)} has a licence that does not suit us")
        sites.add(patterns_only.site(url))
        held = source_of(url)
        reported = reported or bool(held and held.reports)
    if len(sites) < patterns_only.LEAST_SOURCES:
        found.append(f"it needs {patterns_only.LEAST_SOURCES} sources that do not belong together")
    if not any(source_of(str(s["url"])) for s in sources):
        found.append("none of its sources is on the list of those whose licence was read")
    if entry.severity == "warning" and not reported:
        found.append("a warning needs a source that says who misuses it: without one it is a note")

    if entry.kind in NOT_YET:
        found.append(NOT_YET[entry.kind])

    others = [e for e in database.entries if e.id != entry.id]
    # What is public already is on users' PCs: a change of its text is no new name.
    before = next((e for e in database.entries if e.id == entry.id), None)
    had = {*before.files, *before.starts, *before.products, *before.contains} if before else set()
    if (entry.files or entry.starts) and not _OPEN.search(entry.text):
        found.append("its text takes the program for certain, and only the name of its file is matched: "
                     "write 'A program with the name of X runs'")
    for name in sorted({*entry.files} - had):
        if len(name) < LEAST_LETTERS or ordinary(name):
            found.append(f"{name} could be the name of anybody's program: match its product or its signer instead, "
                         "as read from a real file")
    found += [f"{start} could begin anybody's name" for start in sorted({*entry.starts} - had)
              if ordinary(start.rstrip(" -_."))]
    found += [f"{product} could be what anybody's program says it is" for product in sorted({*entry.products} - had)
              if only_words(product)]
    found += [f"{folder} could be anybody's folder" for folder in sorted({*entry.contains} - had)
              if all(ordinary(part) for part in folder.split("\\"))]
    for name in sorted({*entry.files, *entry.starts}):
        if there := known(name, replace(database, entries=tuple(others))):
            found.append(f"{name}: {there}")
    found += [f"{product}: the program knows it as {tool.name}" for product in entry.products
              if (tool := remote.recognise("c:\\x\\a.exe", remote.Facts(product=product)))]
    # The same goes for a program that the entry finds already, unless the note about it is to become a warning.
    told = before if before and (before.severity, entry.severity) != ("info", "warning") else None
    for names, words in ((common, "many people have a program named"), (here, "a program on this PC is named")):
        met = sorted(n for n in names if _finds(entry, n) and not (told and _finds(told, n)))
        if met:
            found.append(f"{words} {met[0]}")
    taken = {(e.kind, value) for e in others for value in (*e.ports, *e.contains, *e.networks)}
    found += [f"{value} is in another entry already" for value in (*entry.ports, *entry.contains, *entry.networks)
              if (entry.kind, value) in taken]
    return found


# ------------------------------------------------------------------- a batch
def _message(first: str, news: list[tuple[str, dict]], outs: list[dict], back: str = "") -> str:
    lines = [first, ""]
    if back:
        lines += [back, ""]
    for what, row in news:
        lines += [f"{what} {row['entry']['id']}: {row['why']}",
                  *(f"- {s['url']} (read {s['read']})" for s in row["sources"]), ""]
    lines += [line for row in outs for line in (f"out {row['id']}: {row['why']}", "")]
    return "\n".join(lines).rstrip() + "\n"


def _written(files: sign_patterns.Files, folder: Path, data: dict, message: str) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "message.txt").write_text(message, encoding="ascii", newline="\n")
    sign_patterns._all_or_nothing([(files.source, sign_patterns.written(data))])
    return folder / "message.txt"


def _room(database: patterns.Database, payload: bytes) -> str:
    return (f"{len(database.entries)} of {patterns.MAX_ENTRIES} entries, {len(payload) / 1024:.0f} of "
            f"{patterns.MAX_BYTES // 1024} KiB")


def _nothing_waits(files: sign_patterns.Files) -> tuple[dict, patterns.Database]:
    """The database that was signed last. Refused if patterns.json holds something else, which nobody signed."""
    payload = sign_patterns._signed_before(files)
    if payload is None:
        raise Refused("nothing was signed yet: sign the first database by hand")
    last = plain.loads(payload.decode("ascii"))
    if sign_patterns.content(sign_patterns.load(files.source)) != sign_patterns.content(last):
        raise Refused(f"{files.source.name} holds changes that were not signed. Sign them, or put it back, first.")
    return last, sign_patterns.checked(payload)


def ready(batch: Path, folder: Path, files: sign_patterns.Files | None = None, now: float | None = None,
          here: frozenset[str] | None = None, try_it: Callable[[bytes], None] | None = None,
          say: Callable[[str], None] = print) -> bool:
    """Check a batch and leave it for the signature. False: nothing in it was good, and nothing was written."""
    files = files or sign_patterns.FILES
    try:
        wanted = plain.loads(batch.read_text(encoding="ascii"))
    except (OSError, ValueError) as exc:
        raise Refused(f"{batch} cannot be read ({exc})") from None
    if not isinstance(wanted, dict) or not set(wanted) <= {"entries", "out"} or not all(
            isinstance(part, list) for part in wanted.values()):
        raise Refused(f"{batch} is not a batch: it has the lists entries and out, and nothing else")
    data, database = _nothing_waits(files)
    held = {e["id"]: e for e in data["entries"]}
    outs = wanted.get("out", [])
    for row in outs:
        if (not isinstance(row, dict) or set(row) != {"id", "why"} or row["id"] not in held
                or not patterns_only._HEAD.fullmatch(f"out {row['id']}: {row['why']}")):
            raise Refused(f"out: {_shown(row)} is not an entry that is there, with a reason of 10 letters or more")
        del held[row["id"]]
    common, here = common_programs(), on_this_pc() if here is None else here
    news: list[tuple[str, dict]] = []
    for row in wanted.get("entries", []):
        name = _shown(row["entry"].get("id") if isinstance(row, dict) and isinstance(row.get("entry"), dict) else row)
        now_there = sign_patterns.checked(sign_patterns.written({**data, "entries": list(held.values())})) \
            if held else patterns.EMPTY
        why = doubts(row, now_there, common, here, now)
        if any(name == kept["entry"]["id"] for _, kept in news):
            why.append("it is in this batch twice")
        if not why and held.get(name) == row["entry"]:
            why.append("it is there already, just so")
        if why:
            say(f"LEFT OUT {name}: " + "; ".join(why))
            continue
        news.append(("changed" if name in {e.id for e in database.entries} else "new", row))
        held[name] = row["entry"]
    if not news and not outs:
        say("Nothing in it is good enough: no update today, and nothing was written.")
        return False
    data = {**data, "entries": list(held.values())}
    payload = sign_patterns.written(data)
    after = sign_patterns.checked(payload)
    (try_it or sign_patterns.tried)(payload)
    count = [f"{n} {words}" for n, words in (
        (sum(what == "new" for what, _ in news), "new"), (sum(what == "changed" for what, _ in news), "changed"),
        (len(outs), "taken out")) if n]
    where = _written(files, folder, data, _message(f"Detection patterns: {', '.join(count)}", news, outs))
    say("\n".join(sign_patterns.changes(database, after)))
    say(f"READY for the signature: {', '.join(count)}. After it: {_room(after, payload)}.\n"
        f"The message for the commit: {where}")
    return True


def withdraw(number: int, why: str, folder: Path, files: sign_patterns.Files | None = None, root: Path = ROOT,
             try_it: Callable[[bytes], None] | None = None, say: Callable[[str], None] = print) -> None:
    """Take back what came after a version: its patterns once more, to be signed under the next number. A lower
    number is never taken by a PC, so the old file itself is of no use."""
    files = files or sign_patterns.FILES
    back = f"back to version {number}: {why}"
    if not patterns_only._HEAD.fullmatch(back) or not re.fullmatch(r"[ -~]{10,200}", why):
        raise Refused("--why has to be one line of 10 to 200 plain letters")
    last, database = _nothing_waits(files)
    if number >= database.version:
        raise Refused(f"version {number} is not before the one in use, {database.version}")
    try:
        data = patterns_only._version(number, "HEAD", root)
    except patterns_only.No as exc:
        raise Refused(str(exc)) from None
    if sign_patterns.content(data) == sign_patterns.content(last):
        raise Refused(f"version {number} has the same patterns as the one in use")
    payload = sign_patterns.written(data)
    after = sign_patterns.checked(payload)
    (try_it or sign_patterns.tried)(payload)
    first = f"Detection patterns: those of version {number} again"
    where = _written(files, folder, data, _message(first, [], [], back))
    say("\n".join(sign_patterns.changes(database, after)))
    say(f"READY for the signature: the patterns of version {number} once more. {_room(after, payload)}.\n"
        f"The message for the commit: {where}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="FirewallMate - the daily round for the pattern database")
    ap.add_argument("--folder", type=Path, default=FOLDER, help="for the notes of what was looked at")
    sub = ap.add_subparsers(dest="what", required=True)
    sub.add_parser("collect", help="what the sources name that nobody looked at yet")
    done = sub.add_parser("looked", help="used, or left out: do not show it again")
    done.add_argument("keys", nargs="+", metavar="KEY")
    made = sub.add_parser("ready", help="check a batch and put it into patterns/patterns.json")
    made.add_argument("batch", type=Path)
    again = sub.add_parser("withdraw", help="the patterns of an earlier version once more")
    again.add_argument("version", type=int)
    for one in (done, again):
        one.add_argument("--why", required=True)
    args = ap.parse_args(argv)
    sys.stdout.reconfigure(errors="backslashreplace")       # type: ignore[union-attr]
    try:
        if args.what == "collect":
            collect(args.folder)
        elif args.what == "looked":
            looked(args.folder, args.keys, args.why, {one.key: one.stamp for feed in FEEDS.values() for one in feed()})
        elif args.what == "ready":
            ready(args.batch, args.folder)
        else:
            withdraw(args.version, args.why, args.folder)
    except Refused as exc:
        print(f"Not done: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
