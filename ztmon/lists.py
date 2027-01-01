"""Lists of known bad addresses, renewed once a day, and what met one of them.

Nothing here goes online. fetch_lists.py does that: a program of its own
without administrator rights, which this side starts when it is time. What it
brings is data and nothing else. It is checked here again from the beginning,
because this side runs as administrator and that one reads what strangers send.

A new list is taken whole or not at all. One entry that cannot be right (a
private network, half the internet, a public DNS server) or a list suddenly
much shorter or longer than the last says that something is wrong with all of
it: then the old one stays, for two weeks, and the page says why.

Which addresses this PC talks to is compared here and told to nobody.
"""
from __future__ import annotations

import calendar
import contextlib
import ipaddress
import json
import re
import secrets
import threading
import time
from collections import Counter
from collections.abc import Callable, Iterable, Iterator
from typing import Any, NamedTuple

from . import core, faults, plain
from .core import clean_text, norm_ip

HOUR = 3600.0
DAY = 24 * HOUR
MAX_AGE = 14 * DAY              # addresses change hands: an older list accuses the wrong ones
NONE_FOR = 3 * DAY              # a list of which no copy came at all since the first try so long ago: that is told
COVERS = 12 * HOUR              # a list this fresh at the chosen time is fresh enough for that day
BETWEEN = 65 * 60.0             # Spamhaus asks for at least an hour between two downloads
TRIES = 4                       # for one day: after 65 minutes, then twice and four times that
RUN_SECONDS = 600.0             # a download that has not ended by then has failed
NO_START = 15 * 60.0            # after a download that could not be started
NO_WORD = HOUR                  # so long after a start nobody is told that no copy came, unless a download ended
AT_MOST = 0.3                   # seconds that the watch and the page wait for file work of the lists
OFFLINE = 5 * 60.0              # after one that found no network: then twice that, and so on, up to BETWEEN
OLDEST = 30 * DAY               # a list that says itself that it is older is an old copy
AHEAD = 2 * DAY                 # one from further on than this is dated wrong, or this PC's clock is
SPREAD_MINUTES = 15             # not every PC at the very same minute
ENTRY_CHARS = 48                # of one entry: no network is written longer
PART_BYTES = 12_000             # of entries in one message; web.MAX_BODY limits it
KEEP_HITS = DAY
TIDY_EVERY = 60.0
MAX_HITS = 200                  # programs, for each direction
HITS_EACH = 20                  # addresses kept for one program; the rest are counted
MAX_CAME = 2000
ANSWER_SECONDS = 300.0          # what this PC sends back within this is an answer
CACHED = 8192
USUAL_TIME = "12:00"

_NETWORK = re.compile(r"[0-9a-f.:]{2,39}/\d{1,3}")
_VERSION = re.compile(r"[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}")        # not \d: that is a digit of any script
# What fetch_lists.py may say went wrong. The words are held here: it only names one.
REASONS = {
    "offline": "the server could not be reached",
    "stopped": "the server stopped answering, or sent only a part",
    "slow": "it took too long",
    "large": "it is larger than it can be",
    "proof": "the server could not prove who it is",
    "refused": "the server answered with an error",
    "form": "what came is not in the form this program knows, or not complete",
    "administrator": "Windows runs every program of this account as administrator, and what downloads the lists never "
                     "runs like that",
    "here": "the download ended with an unexpected error on this PC, for example because a proxy setting is wrong",
}

_NOTE = re.compile(r"[\w .,:()/+©-]{0,120}")

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class ListError(Exception):
    """A list that must not be used; the message is user-facing."""


class NotAsked(ListError):
    """Nobody waits for this download any more, for example because the lists were switched off."""


class Source(NamedTuple):
    ident: str
    group: str                  # what the page calls it: a key of GROUPS
    url: str
    limit: int                  # bytes
    version: int                # of the internet protocol
    widest: int                 # the shortest prefix that is believed
    least: int                  # entries
    most: int


class Group(NamedTuple):
    name: str
    about: str                  # goes on after "which is"
    link: str
    credit: str                 # shown when the file itself names nobody


GROUPS = {
    "drop": Group("Spamhaus DROP", "a list of networks that criminals took over or rent",
                  "https://www.spamhaus.org/blocklists/do-not-route-or-peer/", "(c) The Spamhaus Project"),
    "hosts": Group("Emerging Threats compromised hosts",
                   "a list of machines seen attacking others, many of them hacked themselves",
                   "https://rules.emergingthreats.net/", "(c) Emerging Threats"),
}
SOURCES = {s.ident: s for s in (
    Source("drop4", "drop", "https://www.spamhaus.org/drop/drop_v4.json", 2**20, 4, 12, 200, 20_000),
    Source("drop6", "drop", "https://www.spamhaus.org/drop/drop_v6.json", 2**20, 6, 24, 5, 20_000),
    Source("hosts", "hosts", "https://rules.emergingthreats.net/open/suricata/rules/compromised.rules",
           2**20, 4, 32, 50, 20_000),
)}
# What a file may say of itself on the page: its date, and its owner in the words the owner uses now.
# If they are others the page says it in ours: whoever hands a list in could write anything there.
_SAYS = {"drop": re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2} \(c\) [0-9]{4} The Spamhaus Project SLU"),
         "hosts": re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2} \(c\) Emerging Threats")}
# The number of the newest release, and nothing else of the answer.
RELEASE_URL = "https://api.github.com/repos/AkandaAshraf/FirewallMate/releases/latest"
RELEASE_LIMIT = 2**20

# No list can mean these: they are not on the internet, or not one place on it.
_NOT_PUBLIC = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
    "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
    "224.0.0.0/3", "2001::/32", "2001:10::/28", "2001:20::/28", "2001:db8::/32", "2002::/16", "3fff::/20")]
_PUBLIC6 = ipaddress.ip_network("2000::/3")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
# Half the world asks these for names. A list that names one is broken, or was tampered with.
_NEVER = [ipaddress.ip_address(a) for a in (
    "1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "208.67.222.222", "208.67.220.220",
    "2606:4700:4700::1111", "2606:4700:4700::1001", "2001:4860:4860::8888", "2001:4860:4860::8844",
    "2620:fe::fe", "2620:119:35::35")]
# All together. IPv4 in addresses: one in 64 of all there are; DROP has about 15 million. IPv6 in
# networks of size /48, what one customer gets: DROP has less than a third of this.
MOST = {4: (32, 2**26), 6: (48, 2**27)}
# A new list that names more than this many of the addresses this PC talked to lately, and more
# than this part of them, is wrong about something that everybody uses.
ACCUSED = 20
ACCUSED_PART = 0.25
CHANGE = 3                      # a list this many times shorter or longer than the last one is not believed
SMALL = 30                      # below this many entries a list may change as it likes
SAYS_SO_STILL = 2 * DAY         # unless it is still like that so much later: then the last one was the odd one


# ------------------------------------------------------------- reading a list
def read_drop(text: str) -> tuple[list[str], str, int]:
    """The networks of a DROP file, its date with the copyright line, which have to stay with it, and that date.

    One JSON object a line. The last one says how many there are, so half a
    file is noticed.
    """
    found, note, count, made = [], "", None, None
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            row = plain.loads(line)
        except ValueError:
            raise ListError("it is not in the form this program knows") from None
        if not isinstance(row, dict):
            raise ListError("it is not in the form this program knows")
        if row.get("type") == "metadata":
            count, made, note = row.get("records"), row.get("timestamp"), _plain(row.get("copyright"))
        elif isinstance(row.get("cidr"), str):
            found.append(row["cidr"])
        else:
            raise ListError("it is not in the form this program knows")
    if type(count) is not int or count != len(found) or type(made) is not int or not 0 < made < 2**33:
        raise ListError("it is not complete")
    return found, f"{_date(made)} {note}".strip(), made


_RULE = re.compile(r'alert ip \[([0-9.,/]+)\] any -> \$HOME_NET any \(msg:"ET COMPROMISED [^"]{1,120}"; .{1,2000}\)')
_UPDATED = re.compile(r"updated_at (\d{4})_(\d{2})_(\d{2})")


def read_rules(text: str) -> tuple[list[str], str, int]:
    """The addresses in Emerging Threats' rules for compromised hosts, and the date of the newest rule twice."""
    found: list[str] = []
    dates = []
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        rule = _RULE.fullmatch(line.strip())
        if not rule:
            raise ListError("it is not in the form this program knows")
        found += [a if "/" in a else f"{a}/32" for a in rule[1].split(",")]
        dates += _UPDATED.findall(line)
    try:
        made = max(calendar.timegm((int(y), int(m), int(d), 0, 0, 0)) for y, m, d in dates)
    except (ValueError, OverflowError):
        raise ListError("it is not complete") from None
    if not 0 < made < 2**33:
        raise ListError("it is not complete")
    return found, f"{_date(made)} (c) Emerging Threats", made


def _date(moment: float) -> str:
    return time.strftime("%Y-%m-%d", time.gmtime(moment))


READERS: dict[str, Callable[[str], tuple[list[str], str, int]]] = {
    "drop4": read_drop, "drop6": read_drop, "hosts": read_rules}


def _plain(value: Any) -> str:
    text = clean_text(value if isinstance(value, str) else "", 120)
    return text if _NOTE.fullmatch(text) else ""


def _said(ident: str, note: Any) -> str:
    """The note of a list as the page may show it, or '' if it is not in the words that are known."""
    text = _plain(note)
    return text if _SAYS[SOURCES[ident].group].fullmatch(text) else ""


# ------------------------------------------------------------ checking a list
def alike(many: int, before: int) -> bool:
    """Whether a list of so many entries may follow one of `before`."""
    return before < SMALL or before / CHANGE <= many <= before * CHANGE


def checked(source: Source, entries: Iterable[Any]) -> list[IPNetwork]:
    """The entries as networks, or ListError."""
    networks: set[IPNetwork] = set()
    for text in entries:
        if not isinstance(text, str) or not _NETWORK.fullmatch(text):
            raise ListError("it holds something that is not an address")
        try:
            net = ipaddress.ip_network(text)            # strict: 1.2.3.4/16 is a mistake
        except ValueError:
            raise ListError("it holds something that is not an address") from None
        if net.version != source.version:
            raise ListError("it holds addresses of the wrong kind")
        if net.prefixlen < source.widest:
            raise ListError(f"it holds a network that is too large to be right ({net})")
        if (any(net.version == other.version and net.overlaps(other) for other in _NOT_PUBLIC)
                or (net.version == 6 and not net.subnet_of(_PUBLIC6))):         # type: ignore[arg-type]
            raise ListError(f"it holds a network that is not on the internet ({net})")
        if any(address in net for address in _NEVER):
            raise ListError(f"it holds a public DNS server that half the world uses ({net})")
        networks.add(net)
        if len(networks) > source.most:
            raise ListError("it is too long to be right")
    if len(networks) < source.least:
        raise ListError(f"it is too short to be right ({len(networks)} entries)")
    size, most = MOST[source.version]
    if sum(2 ** max(0, size - net.prefixlen) for net in networks) > most:
        raise ListError("it covers too much of the internet to be right")
    return sorted(networks)


class _Table:
    """Is an address in one of these networks? Asked for every connection, so it has to be quick."""

    def __init__(self, parts: dict[str, list[IPNetwork]]):
        # version -> [(bits to cut off, {what is left: list})]; the narrowest network first
        self._by: dict[int, list[tuple[int, dict[int, str]]]] = {4: [], 6: []}
        for version, size in ((4, 32), (6, 128)):
            lengths: dict[int, dict[int, str]] = {}
            for ident in SOURCES:           # in this order: what is on two lists counts as on the first
                for net in parts.get(ident, ()):
                    if net.version == version:
                        cut = size - net.prefixlen
                        lengths.setdefault(cut, {}).setdefault(int(net.network_address) >> cut, ident)
            self._by[version] = sorted(lengths.items())
        self._known: dict[str, tuple[str, str] | None] = {}

    def find(self, address: str) -> tuple[str, str] | None:
        """(which list, the network in it), or None. On both kinds of list, the network is what counts."""
        known = self._known             # another thread may put a new, empty one in its place
        if address in known:
            return known[address]
        found = None
        try:
            addr = ipaddress.ip_address(norm_ip(address))
        except ValueError:
            return None
        if addr in _NAT64:              # an IPv4 address, as a network without IPv4 writes it
            addr = ipaddress.IPv4Address(int(addr) & 0xffffffff)
        number, size = int(addr), addr.max_prefixlen
        for cut, held in self._by[addr.version]:
            ident = held.get(number >> cut)
            if ident and (found is None or SOURCES[ident].group == "drop"):
                found = ident, str(ipaddress.ip_network((number >> cut << cut, size - cut)))
                if SOURCES[ident].group == "drop":
                    break
        if len(self._known) >= CACHED:
            self._known = {}
        self._known[address] = found
        return found


# ---------------------------------------------------------------------- time
def last_moment(now: float, at: str, minutes: int = 0) -> float:
    """The latest time that was `minutes` after `at`, by this PC's clock."""
    hour, minute = int(at[:2]), int(at[3:])
    day = time.localtime(now)
    for back in (0, 1, 2):          # two: just after midnight, with a time just before it
        moment = time.mktime((day.tm_year, day.tm_mon, day.tm_mday - back, hour, minute + minutes, 0, 0, 0, -1))
        if moment <= now:
            return moment
    return now - DAY


def newer(version: Any, mine: str) -> bool:
    """Is `version` a later one than `mine`? Anything that is not three numbers is not."""
    if not (isinstance(version, str) and _VERSION.fullmatch(version) and _VERSION.fullmatch(mine)):
        return False
    return [int(n) for n in version.split(".")] > [int(n) for n in mine.split(".")]


# ------------------------------------------------------------- what is held
class Lists:
    """The lists in use, when they are due, and the download that is going on.

    `chosen` returns (switched on?, the time of day) and is asked for every
    connection; `talked_to` the addresses this PC connected to lately. What is
    fetched, and when, is decided here; fetch_lists.py asks and is told.
    """

    def __init__(self, chosen: Callable[[], tuple[bool, str]], version: str, clock=time.time,
                 talked_to: Callable[[], Iterable[str]] = tuple):
        self.path = core.DATA / "lists.json"
        self._chosen, self._mine, self._clock, self._talked_to = chosen, version, clock, talked_to
        self._lock = threading.RLock()
        self._parts: dict[str, dict] = {}               # ident -> {"nets", "at", "made", "note"}
        self._refused: dict[str, str] = {}              # ident -> why its last download was not taken
        self._without: dict[str, float] = {}            # ident -> since when it is tried and never came
        self._jumped: dict[str, list[float]] = {}       # ident -> how many entries it suddenly had, since when
        self._tries: list[float] = []
        self._release: dict = {}                        # {"version", "at", "told"}
        self._run: dict | None = None
        self._not_before = 0.0                          # after a download that did not even begin
        self._offline = 0                               # how many of those in a row
        self._waits: float | None = clock()             # since when no download has ended, since the start or the yes
        self._spread = secrets.randbelow(SPREAD_MINUTES)
        self._table = _Table({})
        self._built: tuple[str, ...] = ()
        self.readable = False
        self._load()

    @contextlib.contextmanager
    def _soon(self) -> Iterator[bool]:
        """The lock, for the watch and the page. It is held while the file is read or written, and that can wait
        without end: see patterns.Patterns._soon. Says whether the lock was got. Without it nothing is changed."""
        got = self._lock.acquire(timeout=AT_MOST)
        try:
            yield got
        finally:
            if got:
                self._lock.release()

    # ------------------------------------------------------------ on the disk
    def _load(self) -> None:
        data, self.readable = core.read_kept(self.path, "the threat lists")
        if data is None:
            return
        now = self._clock()
        refused = data.get("refused")
        for ident, why in refused.items() if isinstance(refused, dict) else ():
            if (ident in SOURCES or ident == "release") and isinstance(why, str) and clean_text(why, 300):
                self._refused[ident] = clean_text(why, 300)
        parts = data.get("parts")
        for ident, row in parts.items() if isinstance(parts, dict) else ():
            if ident not in SOURCES or not isinstance(row, dict) or not _past(row.get("at"), now):
                continue
            held = row.get("nets")
            try:                    # the file is ours, but what is used is always what passed the check
                nets = checked(SOURCES[ident], held if isinstance(held, list) else [])
            except ListError as exc:
                self._refused[ident] = str(exc)
                continue
            made = row.get("made")
            self._parts[ident] = {"nets": nets, "at": row["at"], "note": _said(ident, row.get("note")),
                                  "made": made if _past(made, now) else 0}
        without = data.get("without")
        for ident, since in without.items() if isinstance(without, dict) else ():
            if ident in SOURCES and ident not in self._parts and _past(since, now):
                self._without[ident] = since
        jumped = data.get("jumped")
        for ident, row in jumped.items() if isinstance(jumped, dict) else ():
            if (ident in SOURCES and isinstance(row, list) and len(row) == 2 and type(row[0]) is int
                    and _past(row[1], now)):
                self._jumped[ident] = row
        tries = data.get("tries")
        self._tries = [t for t in tries if _past(t, now)][-TRIES:] if isinstance(tries, list) else []
        release = data.get("release")
        if isinstance(release, dict) and _past(release.get("at"), now) and _VERSION.fullmatch(
                str(release.get("version"))):
            self._release = {"version": release["version"], "at": release["at"], "told": release.get("told") is True}
        self._build()

    def _save(self) -> None:
        if not self.readable:
            return
        try:
            core._atomic_write(self.path, json.dumps({
                "parts": {i: {**p, "nets": [str(n) for n in p["nets"]]} for i, p in self._parts.items()},
                "tries": self._tries, "release": self._release, "jumped": self._jumped,
                "refused": self._refused, "without": self._without}))
            core._storage("cannot write the threat lists", None)
        except OSError as exc:
            core._storage("cannot write the threat lists", exc)

    def _build(self) -> None:
        """Put the lists in use that are young enough."""
        now = self._clock()
        usable = {i: p["nets"] for i, p in self._parts.items() if now - p["at"] < MAX_AGE}
        self._table, self._built = _Table(usable), tuple(sorted(usable))

    # -------------------------------------------------------------- comparing
    def find(self, address: str) -> tuple[str, str] | None:
        """(which list, the network) if this address is on one, while that is switched on."""
        return self._table.find(address) if self._chosen()[0] else None

    def too_old(self) -> list[str]:
        """The lists that were in use and are not compared any more, because no new copy came for too long."""
        with self._soon():
            now = self._clock()
            if self._too_soon(now):
                return []
            return [g.name for i, g in GROUPS.items() if self._chosen()[0] and any(
                s.group == i and s.ident in self._parts and now - self._parts[s.ident]["at"] >= MAX_AGE
                for s in SOURCES.values())]

    def never_came(self) -> list[str]:
        """The lists that are switched on and tried for days, and of which there was no whole copy so far."""
        with self._soon():
            now = self._clock()
            if self._too_soon(now):
                return []
            return [g.name for i, g in GROUPS.items() if self._chosen()[0] and any(
                s.group == i and now - self._without.get(s.ident, now) >= NONE_FOR for s in SOURCES.values())]

    def _too_soon(self, now: float) -> bool:
        """After a holiday, or a month without the lists, nobody has asked for a copy yet. Not for longer than
        NO_WORD: whoever keeps the downloads from ending must not keep the owner from being told too."""
        since = self._waits             # once: without the lock it can change meanwhile
        return since is not None and 0 <= now - since < NO_WORD

    def switched_on(self) -> None:
        """The owner has just said yes: what is there may be old, and no download was wanted until now."""
        with self._lock:
            self._waits = self._clock()
            self._without.clear()
            self._save()

    # ----------------------------------------------------------------- when
    def _wanting(self, moment: float) -> list[str]:
        """What has no good answer yet for the time that was due at `moment`."""
        since = moment - COVERS
        wanting = [i for i in SOURCES if self._parts.get(i, {}).get("at", 0.0) < since]
        return wanting + ([] if self._release.get("at", 0.0) >= since else ["release"])

    def due(self) -> bool:
        """Is it time for a download? Says no while one is going on, and between two tries."""
        on, at = self._chosen()
        with self._lock:
            now = self._clock()
            self._end_late(now)
            self._no_future(now)
            if tuple(sorted(i for i, p in self._parts.items() if now - p["at"] < MAX_AGE)) != self._built:
                self._build()
            if not on or self._run:
                return False
            if not self._known():
                return False                            # what is there now must not be written over
            moment = last_moment(now, at, self._spread)
            return bool(self._wanting(moment)) and now >= max(self._next_try(moment), self._not_before)

    def _known(self) -> bool:
        """Could what this PC has had be read? If another program held it at the start, it is tried again."""
        if not self.readable:
            self._load()
        return self.readable

    def _next_try(self, moment: float) -> float:
        """The earliest time for the next download, by those already tried for this day."""
        tried = [t for t in self._tries if t >= moment]
        if len(tried) >= TRIES:
            return moment + DAY
        if not self._tries:
            return moment
        return self._tries[-1] + BETWEEN * 2 ** max(0, len(tried) - 1)

    def wait(self) -> float:
        """Seconds until a download by hand is allowed; 0 for now."""
        with self._soon() as got:
            if got:
                self._no_future(self._clock())
            tries = self._tries
            return max(0.0, tries[-1] + BETWEEN - self._clock()) if tries else 0.0

    def _no_future(self, now: float) -> None:
        """A clock that was set back must not keep the lists from ever being renewed."""
        self._tries = [min(t, now) for t in self._tries]
        self._not_before = min(self._not_before, now + BETWEEN)
        self._without = {i: min(t, now) for i, t in self._without.items()}
        for row in (*self._parts.values(), self._release):
            if row.get("at", 0.0) > now:
                row["at"] = now

    # ------------------------------------------------------------- a download
    def begin(self, by_hand: bool = False) -> bool:
        """Get ready for a download that is about to be started. No if one is going on, or it is too soon."""
        with self._lock:
            now = self._clock()
            self._end_late(now)
            if self._run or not self._known() or (self.wait() if by_hand else not self.due()):
                return False
            wanted = [*SOURCES, "release"] if by_hand else self._wanting(
                last_moment(now, self._chosen()[1], self._spread))
            self._run = {"id": secrets.token_hex(16), "since": now, "wanted": wanted, "given": False, "got": {},
                         "offline": True}
            return True

    def job(self) -> dict | None:
        """What fetch_lists.py is to fetch, told once; None if there is nothing to do. From here on it is a try."""
        with self._lock:
            now = self._clock()
            self._end_late(now)
            if not self._run or self._run["given"] or not self._chosen()[0]:
                return None
            self._run["given"] = True
            self._tries = [*self._tries, now][-TRIES:]
            self._save()
            return {"run": self._run["id"], "fetch": list(self._run["wanted"])}

    def _of(self, run: Any, ident: Any) -> dict:
        self._end_late(self._clock())
        if (not self._run or not self._run["given"] or not isinstance(run, str) or not run.isascii()
                or not self._chosen()[0]
                or not secrets.compare_digest(run.encode(), self._run["id"].encode())
                or ident not in self._run["wanted"]):
            raise NotAsked("nobody asked for that")
        return self._run

    def part(self, run: Any, ident: Any, entries: Any) -> None:
        """Some more entries of one list. They count for nothing until `done`."""
        with self._lock:
            held = self._of(run, ident)
            if ident not in SOURCES or not isinstance(entries, list):
                raise ListError("that is not a part of a list")
            got = held["got"].setdefault(ident, [])
            why = ("it is too long to be right" if len(got) + len(entries) > SOURCES[ident].most else
                   "" if all(isinstance(e, str) and len(e) <= ENTRY_CHARS for e in entries) else
                   "it holds something that is not an address")
            if why:
                self._over(held, ident, why)
                raise ListError(why)
            got += entries

    def done(self, run: Any, ident: Any, count: Any, made: Any, note: Any = "") -> None:
        """A list is complete: use it, or say why not and keep the old one."""
        with self._lock:
            held = self._of(run, ident)
            if ident not in SOURCES:
                raise ListError("that is not a list")
            got, now = held["got"].pop(ident, []), self._clock()
            old = self._parts.get(ident)
            before = len(old["nets"]) if old and now - old["at"] < MAX_AGE else 0
            try:
                if type(count) is not int or count != len(got):
                    raise ListError("it did not arrive whole")
                if type(made) is not int or not 0 < made < 2**33:
                    raise ListError("it does not say how old it is")
                if made - now > AHEAD:                      # taken, it would keep the next ones out as older
                    raise ListError("its date is later than this PC's clock")
                if now - made > OLDEST or (before and old and made < old["made"]):
                    raise ListError(f"it is an old copy, from {_date(min(made, 2**33))}")
                nets = checked(SOURCES[ident], got)
                self._believable(ident, nets)
                self._not_at_once(ident, len(nets), before, now)
            except ListError as exc:
                self._over(held, ident, str(exc))
                raise
            self._parts[ident] = {"nets": nets, "at": now, "made": min(made, int(now)), "note": _said(ident, note)}
            self._build()
            self._over(held, ident, None)

    def _not_at_once(self, ident: str, many: int, before: int, now: float) -> None:
        """A list that is suddenly much shorter or longer is not believed on the first day."""
        if not alike(many, before):
            seen, since = self._jumped.get(ident, (0, now))
            if not seen or not alike(many, int(seen)):
                since = now
            self._jumped[ident] = [many, since]
            if now - since < SAYS_SO_STILL:
                raise ListError(f"it went from {before} to {many} entries at once")
        self._jumped.pop(ident, None)

    def _believable(self, ident: str, nets: list[IPNetwork]) -> None:
        """No list is right that names a good part of what this PC talks to every day.

        What the lists here name already says nothing against a new copy. Counted, a PC with a program that meets
        many listed addresses would lose its lists after two weeks, just when it needs them.
        """
        known = _Table({i: part["nets"] for i, part in self._parts.items()})
        lately = {a for a in self._talked_to() if not known.find(a)}
        table = _Table({ident: nets})
        named = [a for a in lately if table.find(a)]
        if len(named) > ACCUSED and len(named) > ACCUSED_PART * len(lately):
            raise ListError(f"it names {len(named)} of the {len(lately)} addresses this PC talked to lately"
                            f"{' that no list named before' if self._parts else ''}, so it cannot be right")

    def failed(self, run: Any, ident: Any, reason: Any) -> None:
        """fetch_lists.py could not get it. `reason` is one of REASONS."""
        with self._lock:
            held = self._of(run, ident)
            known = isinstance(reason, str) and reason in REASONS
            self._over(held, ident, REASONS[reason] if known else "it could not be downloaded",
                       reached=reason != "offline")

    def release(self, run: Any, version: Any) -> str | None:
        """The number of the newest release. Returns it if the owner should be told of it now."""
        with self._lock:
            held = self._of(run, "release")
            if not isinstance(version, str) or not _VERSION.fullmatch(version):
                self._over(held, "release", "the answer was not a version number")
                raise ListError("the answer was not a version number")
            told = self._release.get("told") is True and self._release.get("version") == version
            tell = newer(version, self._mine) and not told
            self._release = {"version": version, "at": self._clock(), "told": told or tell}
            self._over(held, "release", None)
            return version if tell else None

    def _over(self, held: dict, ident: str, why: str | None, reached: bool = True) -> None:
        held["wanted"].remove(ident)
        held["got"].pop(ident, None)
        if reached:
            held["offline"] = False
        if why is None:
            self._refused.pop(ident, None)
            self._without.pop(ident, None)
        else:
            self._went_wrong(ident, why)
        if not held["wanted"]:
            self._run = self._waits = None
            if held["offline"]:             # nobody was reached, so nobody was bothered: soon again
                self._tries = self._tries[:-1]
                self._offline += 1
                self._not_before = self._clock() + min(BETWEEN, OFFLINE * 2 ** min(self._offline - 1, 10))
            else:
                self._offline = 0
        self._save()

    def _went_wrong(self, ident: str, why: str) -> None:
        self._refused[ident] = why
        if ident in SOURCES and ident not in self._parts:
            self._without.setdefault(ident, self._clock())

    def give_up(self, why: str) -> None:
        """The download could not be started, or never answered."""
        with self._lock:
            if self._run:
                for ident in self._run["wanted"]:
                    self._went_wrong(ident, why)
                if not self._run["given"]:
                    self._not_before = self._clock() + NO_START
                self._run = self._waits = None
                self._save()

    def _end_late(self, now: float) -> None:
        if self._run and not 0 <= now - self._run["since"] < RUN_SECONDS:
            self.give_up("the download did not finish in time" if self._run["given"]
                         else "the part of FirewallMate that downloads did not start")

    # ------------------------------------------------------------ for the page
    def view(self) -> dict:
        on, at = self._chosen()
        with self._soon() as got:
            now = self._clock()
            if got:
                self._end_late(now)
            groups = []
            for ident, group in GROUPS.items():
                mine = [s.ident for s in SOURCES.values() if s.group == ident]
                held = [self._parts[i] for i in mine if i in self._parts]
                oldest = min((p["at"] for p in held), default=None) if len(held) == len(mine) else None
                groups.append({
                    "name": group.name, "about": group.about, "link": group.link, "credit": group.credit,
                    "entries": sum(len(p["nets"]) for p in held if now - p["at"] < MAX_AGE),
                    "age": None if oldest is None else max(0, int(now - oldest)),
                    "inUse": all(i in self._built for i in mine),
                    "note": next((p["note"] or f"{_date(p['made'])} {group.credit}" for p in held if p["made"]), ""),
                    "problem": next((why for i in mine if (why := self._refused.get(i))), "")})
            latest = self._release.get("version")
            return {"on": on, "at": at, "groups": groups, "running": self._run is not None,
                    "wait": int(self.wait()), "tooOld": int(MAX_AGE),
                    "release": {"latest": latest, "newer": newer(latest, self._mine),
                                "problem": self._refused.get("release", "")}}


def _past(value: Any, now: float) -> bool:
    return isinstance(value, int | float) and not isinstance(value, bool) and 0 <= value <= now + DAY


# ------------------------------------------------------------- what met a list
class Hits:
    """Connections with an address on a list, kept for a day.

    `add` is called for every connection. An incoming UDP packet does not
    count, and neither does the answer to one: anybody can write any sender's
    address on it, and so make this PC send something there.

    What comes in and what goes out have places of their own, and so has each
    program: whoever knocks from many listed addresses must not be able to
    push out the one connection from here that matters.

    `find` names what an address is on: one of SOURCES, or, with `note`, whatever
    the caller calls it. `note` says of such a name whether meeting it is only a note.
    """

    def __init__(self, find: Callable[[str], tuple[str, str] | None],
                 program: Callable[[int], tuple[str, str]], clock=time.time,
                 note: Callable[[str], bool] | None = None):
        from .threat import CONTROL_PORTS  # here, because threat.py imports this file
        self._control = CONTROL_PORTS
        self._find, self._program, self._clock, self._note = find, program, clock, note
        self._lock = threading.Lock()
        # (direction, program) -> {address: row}, and how many more there were
        self._rows: dict[tuple[str, str], dict[str, dict]] = {}
        self._more: Counter[tuple[str, str]] = Counter()
        self._came: dict[tuple, float] = {}     # UDP that came in: (port here, address, port there) -> when
        self._tidied = 0.0
        self.news = threading.Event()
        self.problem = ""                       # why the last look at them failed (arrivals.Watcher)

    def add(self, protocol: str, direction: str, pid: int, lport: int, remote: str, rport: int,
            name: str | None = None) -> None:
        listed = self._find(remote)
        if listed is None:
            return
        remote = norm_ip(remote)
        now, ends, answers = self._clock(), (lport, remote, rport), False
        if protocol == "udp":
            with self._lock:
                if direction == "in":
                    if len(self._came) >= MAX_CAME:
                        del self._came[next(iter(self._came))]      # the one longest ago
                    self._came.pop(ends, None)
                    self._came[ends] = now
                    return
                answers = 0 <= now - self._came.get(ends, float("-inf")) < ANSWER_SECONDS
        program = self._program(pid)[0]
        if program == "unknown":
            program = name or "?"
        port, key = rport if direction == "out" else lport, (direction, clean_text(program, 48))
        with self._lock:
            if not 0 <= now - self._tidied < TIDY_EVERY:        # not for each one: they can come by the thousand
                self._tidy(now)
            held = self._rows.get(key)
            if held and remote in held:
                row = held[remote]
                row["last"], row["others"] = now, row["others"] or port != row["port"]
                row["list"], row["network"] = listed        # a renewed list may name it otherwise by now
                before, now_at = row["port"] in self._control, port in self._control
                if direction == "out" or now_at or not before:
                    row["port"] = port      # what it does later must not cover up that it was at a remote-control port
                if direction == "in" and now_at and not before:
                    self.news.set()
                return
            if answers:                 # and this PC did not call there itself before
                return
            if held is None:
                if sum(1 for d, _ in self._rows if d == direction) >= MAX_HITS:
                    self._more[key[0], ""] += 1
                    return
                held = self._rows[key] = {}
            if len(held) >= HITS_EACH:
                self._more[key] += 1
                # one that is a warning takes the place of one that is only a note, never the other way round
                notes = [] if self._is_a_note(direction, listed[0], port) else [
                    a for a, r in held.items() if self._is_a_note(direction, r["list"], r["port"])]
                if not notes:
                    return
                del held[min(notes, key=lambda a: held[a]["last"])]
            held[remote] = {"direction": direction, "protocol": protocol, "remote": remote, "port": port,
                            "proc": key[1], "list": listed[0], "network": listed[1], "first": now, "last": now,
                            "others": False}            # whether it was at other ports too
        self.news.set()

    def _is_a_note(self, direction: str, source: str, port: int) -> bool:
        """Is a meeting only a note? threat.Detector says it the same way."""
        if self._note is not None:
            return self._note(source)
        return (source in SOURCES and SOURCES[source].group == "hosts"
                and not (direction == "in" and port in self._control))

    def snapshot(self, snap: dict, came_in: Callable[[dict], bool]) -> None:
        """The TCP connections open right now: all there is where the events cannot be had.
        `came_in` says of one whether somebody else opened it (threat.Listeners)."""
        for row in snap.get("tcp") or []:
            # SynReceived: only a first packet so far, and anybody can write any sender on that
            if row.get("state") not in ("Listen", "TimeWait", "SynReceived", "Bound") and row.get("pid"):
                self.add("tcp", "in" if came_in(row) else "out", row["pid"], row.get("lport") or 0,
                         str(row.get("remote") or ""), row.get("rport") or 0, name=row.get("proc"))

    def _tidy(self, now: float) -> None:
        self._tidied = now
        for key, held in list(self._rows.items()):
            for remote in [a for a, r in held.items() if not 0 <= now - r["last"] < KEEP_HITS]:
                del held[remote]
            if not held:
                del self._rows[key]
                self._more.pop(key, None)
        if not self._rows:
            self._more.clear()

    def recent(self) -> list[dict]:
        """What met a list in the last day, newest first. What a renewed list no longer names is left out,
        and everything while the lists are switched off. What it names otherwise now, such as by another
        list or pattern, goes by that. `more`: how many of this program did not fit."""
        with self._lock:
            self._tidy(self._clock())
            rows = [{**r, "more": self._more[key]} for key, held in self._rows.items() for r in held.values()]
        by_now = [(r, self._find(r["remote"])) for r in rows]
        return sorted(({**r, "list": listed[0], "network": listed[1]} for r, listed in by_now if listed),
                      key=lambda r: -r["last"])

    @property
    def left_out(self) -> int:
        """Connections of programs for which there was no place at all."""
        with self._lock:
            return self._more["in", ""] + self._more["out", ""]


class Keeper(threading.Thread):
    """Asks now and then whether it is time for a download."""

    FIRST = 120.0               # not while the PC is still starting
    EVERY = 30.0

    def __init__(self, keep: Callable[[], None]):
        super().__init__(name="threat-lists", daemon=True)
        self._keep, self._over = keep, threading.Event()

    def run(self) -> None:
        wait = self.FIRST
        while not self._over.wait(wait):
            wait = self.EVERY
            try:
                self._keep()
            except Exception as exc:            # the next time still comes
                print(f"threat lists: {faults.note(exc)}: {exc}", flush=True)

    def stop(self) -> None:
        self._over.set()
