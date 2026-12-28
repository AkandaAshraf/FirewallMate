"""Every connection, in and out, put into groups a person or an AI can judge.

One browser makes hundreds of connections a minute. What matters is that it is
the browser, that it goes out, and that it goes to web servers on the
internet; so connections are grouped by direction, protocol, program, kind of
network and port. The addresses behind a group are kept in memory for the
owner to see and are never written to disk or sent to an AI.

Each group gets a verdict: `safe`, `unusual` or `suspicious`. A few kinds that
Windows makes all day are decided by the fixed rules here. The rest wait for
the AI, a batch at a time, new and exposed ones first, and a verdict is kept
for two weeks. A verdict is only shown. It blocks nothing.

A name and a port are not enough for an opinion, so each group also holds who
made its program (see makers.py). When another maker's file turns up under the
same name, or a verdict was given without these facts, the AI is asked again;
until it answers, the page goes on showing the old verdict as an old one. A
false alarm costs a look, a miss can cost a lot: nothing here makes a verdict
milder, and what is known to be remote control is never simply "safe".

Windows names the program behind a connection only by its number, and gives the
number of a program that ended to another one. Where it is not certain that the
name is right (see etw.Programs), that is counted, shown, and told to the AI.

A shell or a download tool does what it is told, so its own name says little.
Each group therefore also keeps what started its program, and what started
that, from the moment of the connection: a second later both may be gone. How
they were called is kept in memory only (see calls.py).
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import ntpath
import re
import secrets
import threading
import time
from collections import Counter, deque
from collections.abc import Callable
from pathlib import PureWindowsPath

from . import calls, core, makers
from .core import clean_text, norm_ip, to_itself
from .etw import STARTERS, Programs, describe
from .names import MISPLACED, false_name
from .threat import SENSITIVE_PORTS, Listeners, dynamic_port_start

VERDICTS = ("safe", "unusual", "suspicious")
MAX_GROUPS = 600
MAX_OF_ONE = 100                # of these from one program in one direction: more ports go into one group
KEPT_FREE = 100                 # places that only what comes in from another machine may take
MAX_BORROWED = 200              # programs with a borrowed name (names.py), in places that nothing else can take
MAX_REMOTES = 50
MAX_OPEN = 20_000
OPEN_SECONDS = 900.0            # an unseen connection is forgotten after this
NEW_SECONDS = 86400.0
FORGET_SECONDS = 30 * 86400.0
GUESS_SECONDS = 120.0           # after the events began, an answer may belong to a question nobody saw
UNLISTED_SHOWN = 900.0
SAVE_EVERY = 60.0
BATCH = 20                      # groups in one question to the AI
BATCH_CHARS = 20_000            # and how much text about them: what is longer than advisor.py sends goes nowhere
BATCH_EVERY = 600.0
BATCHES_PER_DAY = 12
# Of these, for what nobody has judged, as files of new makers can come without end. What is reached from other
# machines and has such a file gets one of them too, once a day.
KEPT_FOR_NEW = 4
# And of those, for what is serious: reached from another machine, or with a file that nobody may call safe. The very
# last one is for a program that no question of the day was about, or one alone could use them all up.
KEPT_FOR_SERIOUS = 2
ANSWER_WITHIN = 600.0
TRIES = 2
MAX_STARTERS = 3                # different ways in which a program was started, for one group: the latest ones
MAX_FILES = 4                   # different files of one name in one group; for another one the least worrying goes
MAX_PROCESSES = 200             # of one path, that wait to be compared with their file
MAX_PENDING = 16                # and while some were not looked at yet: nobody knows how worrying those are
LOOK_SECONDS = 3.0              # for the files of the programs, in one check
LOOK_AGAIN = 600.0              # a file can be replaced by another one of the same name; an unchanged one costs nothing
WAIT_FOR_FILES = 120.0          # an opinion waits that long for them, not for one new file after another
VERDICT_LASTS = 14 * 86400.0
MAX_BASIS = 64                  # makers one verdict can stand for
DYNAMIC = 49152                 # ports from here up are handed out at random
MANY = -1                       # the port of a group that holds many

SERVICES = {53: "DNS", 80: "web", 443: "web (encrypted)", 123: "time", 67: "DHCP", 68: "DHCP", 1900: "device search",
            5353: "device search", 5355: "name search", 137: "NetBIOS", 138: "NetBIOS", 3702: "device search",
            853: "DNS (encrypted)", 993: "mail", 587: "mail", 9993: "ZeroTier", 41641: "Tailscale",
            51820: "WireGuard", 1194: "OpenVPN", 5228: "Google push", 7680: "Windows Update sharing"}
_SEARCHES = {1900, 5353, 5355, 137, 138, 3702, 67, 68}
_NAME = re.compile(r"[A-Za-z0-9._-]{1,32}")
LIKE_ADDRESS = re.compile(r"\d{1,3}(?:[._-]\d{1,3}){3}|[0-9a-fA-F]{10}|S-1-\d", re.I)
_KEPT = ("direction", "protocol", "program", "folder", "network", "port", "guessed", "first", "last", "times",
         "verdict", "files", "crowded", "unsure", "starters")
_DIRECTIONS, _PROTOCOLS = ("in", "out"), ("tcp", "udp")
NETWORKS = ("internet", "local network", "ZeroTier", "Tailscale", "group address")


def told_name(name: str) -> str:
    """A program's name as an AI gets it: the real one, for it needs that to judge. Not one that is, or passes for, an
    address or an id, which would be the one way for those to get into the text, and not one that speaks to it."""
    if not _NAME.fullmatch(name) or LIKE_ADDRESS.search(name):
        return "unnamed"
    return makers.ORDERS if makers.like_orders(name) else makers.OURS if makers.ours(name) else name


def network_of(address: str, zt_nets: list, everyone: frozenset[str] | set[str] = frozenset()) -> str:
    """What sort of place an address is in. `everyone` holds the broadcast
    addresses of this PC's own networks; .255 at the end alone says nothing."""
    addr = ipaddress.ip_address(address)
    if addr.is_multicast or address == "255.255.255.255" or address in everyone:
        return "group address"
    if any(addr in net for net in zt_nets if net.version == addr.version):
        return "ZeroTier"
    if addr in (_CGNAT if addr.version == 4 else _TAILSCALE6):
        return "Tailscale"
    return "local network" if any(addr in net for net in _LOCAL if net.version == addr.version) else "internet"


_LOCAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
                                            "fc00::/7", "fe80::/10")]
_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_TAILSCALE6 = ipaddress.ip_network("fd7a:115c:a1e0::/48")


def _broadcasts(nets) -> set[str]:
    """The broadcast address of each of this PC's networks ("192.168.1.20/24")."""
    found = set()
    for text in nets if isinstance(nets, list) else []:
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError:
            continue
        if net.version == 4 and net.prefixlen < 31:
            found.add(str(net.broadcast_address))
    return found


def service(port: int) -> str:
    return SERVICES.get(port) or SENSITIVE_PORTS.get(port) or ""


def by_rule(group: dict) -> str:
    """Why this kind of traffic needs no AI, or ''. Only for Windows' own programs."""
    if group["folder"] != "windows" or group["guessed"] or _never_safe(group):
        return ""
    if group["network"] == "group address" and group["port"] in _SEARCHES and group["protocol"] == "udp":
        return "Windows looking for devices and names on the local network"
    if group["direction"] == "out" and group["protocol"] == "udp" and group["port"] in (53, 123, 67) \
            and group["program"].lower() == "svchost":
        return "Windows looking up names, the time or its own address"
    return ""


def _last_day(asked: list[float], now: float) -> list[float]:
    """When the AI was asked in the last day. Later than now means that the clock was set back since:
    that counts as now, or the daily limit would begin again."""
    return sorted(min(t, now) for t in asked if now - t < 86400)


class Flows:
    def __init__(self, programs: Callable[[int], tuple[str, str]] | None = None, clock=time.time, tell=None,
                 look: Callable[[str, int], dict[str, str]] | None = None):
        self.path = core.DATA / "flows.json"
        self._look = look                           # makers.Makers: who made the file with this path
        self._made: dict[str, tuple[float, dict[str, str], int]] = {}   # path -> when looked at, what, which process
        # path as shown -> path, the processes that run from it: still to be looked at
        self._unread: dict[str, tuple[str, list[int]]] = {}
        # what started a program, still to be looked at: its group, the row for it, and the process numbers and paths
        self._begun: deque[tuple[dict, dict, list[tuple[int, str]]]] = deque(maxlen=makers.KEPT)
        self._programs, self._clock = programs or Programs(), clock
        self._tell = tell or (lambda title, text: None)
        self._lock = threading.RLock()
        self._groups: dict[str, dict] = {}
        self._count: Counter[tuple] = Counter()     # how many groups a program has in one direction
        # protocol, process, local end, remote end -> [last seen, group id]
        self._open: dict[tuple, list] = {}
        self._mine: set[str] = set()
        self._nets: list = []
        self._everyone: set[str] = set()
        self._began = float("-inf")         # when the events were switched on
        self.started = clock()
        self.unlisted = 0                   # connections whose group did not fit
        self.unlisted_at: float | None = None
        self._borrowed: dict[tuple[str, str], float] = {}       # (program, its folder) -> when it was last seen
        self.readable = False
        self._batch: dict | None = None
        self._note = self.path.with_name("flows-asked.json")        # when the AI was asked, once more
        self._asked: list[float] = []
        self._uncounted = False             # the last question could not be written down, so it was not asked
        self._again: dict[str, float] = {}  # which groups were asked about early, for a file unknown to their verdict
        self._had: dict[str, float] = {}    # which programs an answer was about, by _whose, and when
        self._wait_until = 0.0
        self._dirty, self._saved = False, clock()
        self._load()

    # ------------------------------------------------------------- on the disk
    def _load(self) -> None:
        data, self.readable = core.read_kept(self.path, "the list of connections")
        now = self._clock()
        self._asked = core.both(self._asked, core.noted(self._note, now) or ())
        if data is None or not isinstance(data.get("groups"), list):
            return
        asked = data.get("asked")
        if isinstance(asked, list):
            self._asked = core.both(self._asked, _last_day([t for t in asked if _number(t)], now)[-BATCHES_PER_DAY:])
        had = data.get("had")
        self._had = {k: min(t, now) for k, t in had.items() if _number(t)} if isinstance(had, dict) else {}
        if _number(data.get("started")) and data["started"] <= now:
            self.started = data["started"]
        for row in data["groups"][:MAX_GROUPS]:
            if not (isinstance(row, dict) and row.get("direction") in _DIRECTIONS and row.get("protocol") in _PROTOCOLS
                    and row.get("network") in NETWORKS and isinstance(row.get("program"), str)
                    and isinstance(row.get("folder"), str) and (_number(row.get("port")) or row.get("port") == MANY)
                    and all(_number(row.get(k)) and row[k] <= now for k in ("first", "last"))
                    and _number(row.get("times"))):
                continue
            said = row.get("verdict")
            if not (isinstance(said, dict) and said.get("verdict") in VERDICTS and _number(said.get("at"))
                    and all(isinstance(said.get(k), str) for k in ("why", "by"))):
                said = None
            if said and not (isinstance(said.get("basis"), list) and all(isinstance(b, str) for b in said["basis"])
                             and _number(said.get("since", 0))):
                said = {k: v for k, v in said.items() if k not in ("basis", "since")}
            files = [{"named": "", **f} for f in row["files"]       # 2.1.0 did not keep that one
                     if isinstance(f, dict) and {"named", *f} == set(makers.FIELDS)
                     and all(isinstance(v, str) for v in f.values()) and f["signature"] in makers.SIGNATURES
                     ][:MAX_PENDING] if isinstance(row.get("files"), list) else []
            group = {**{k: row.get(k) for k in _KEPT}, "guessed": row.get("guessed") is True, "verdict": said,
                     "files": files, "crowded": row.get("crowded") is True, "remotes": {}, "tries": 0,
                     # up to 2.1.1 nobody checked whether the name was right
                     "unsure": min(row["unsure"] if _number(row.get("unsure")) else row["times"], row["times"]),
                     "starters": _starters(row.get("starters"), now)}
            seen = self._groups.get(_ident(group))
            if seen:                                        # read late: some of it has been seen again by now
                group.update(last=seen["last"], times=group["times"] + seen["times"], remotes=seen["remotes"],
                             unsure=group["unsure"] + seen["unsure"],
                             files=seen["files"] or files, crowded=group["crowded"] or seen["crowded"],
                             starters=_newest(group["starters"] + seen["starters"]))
            self._give_up(group)
            self._groups[_ident(group)] = group
        self._recount()

    def _recount(self) -> None:
        self._count = Counter(_kind(g) for g in self._groups.values())

    def save(self, always: bool = False) -> None:
        with self._lock:
            now = self._clock()
            if not self._dirty or not self.readable or (not always and 0 <= now - self._saved < SAVE_EVERY):
                return
            self._saved = now
            try:
                core._atomic_write(self.path, json.dumps({
                    "started": self.started, "asked": self._asked, "had": self._had,
                    "groups": [{**{k: g[k] for k in _KEPT}, "starters": [_kept_starter(s) for s in g["starters"]]}
                               for g in self._groups.values()]}))
                core._storage("cannot write the list of connections", None)
                self._dirty = False
            except OSError as exc:
                core._storage("cannot write the list of connections", exc)

    # -------------------------------------------------------------- what is seen
    def mine(self) -> set[str]:
        return self._mine

    def began(self) -> None:
        """The events were switched on just now: nothing sent before that was seen."""
        self._began = self._clock()

    def snapshot(self, snap: dict) -> None:
        """This PC's addresses, and the TCP connections open right now.

        The second is for what was open before the events began, and is all
        there is where the events cannot be had.
        """
        nets = []
        for iface in snap.get("ztInterfaces") or []:
            for text in iface.get("nets") or []:
                try:
                    nets.append(ipaddress.ip_network(text, strict=False))
                except ValueError:
                    pass
        mine = {norm_ip(ip) for ip in snap.get("localIps") or []}
        with self._lock:
            if not self.readable:
                self._load()                                # busy at the start
            if mine:
                self._mine = mine
            self._nets, self._everyone = nets, _broadcasts(snap.get("localNets"))
        listening, temporary = Listeners(snap), dynamic_port_start(snap)
        for row in snap.get("tcp") or []:
            remote = norm_ip(row.get("remote"))
            # a closed connection still listed has no program any more
            if (row.get("state") in ("Listen", "TimeWait") or not row.get("pid") or not _usable(remote)
                    or to_itself(norm_ip(row.get("local")), remote, mine)):
                continue
            self.add("tcp", "in" if listening.take(row, temporary) else "out", row["pid"],
                     norm_ip(row.get("local")), row.get("lport") or 0, remote, row.get("rport") or 0,
                     name=row.get("proc"))
        self._tidy()
        self._look_at_files()
        self.save()

    def _look_at_files(self) -> None:
        """Find out who made the programs seen lately. A few at a time: a large file takes a while."""
        end = time.monotonic() + LOOK_SECONDS
        self._look_at_their_files(end)
        self._look_at_starters(end)

    def _look_at_starters(self, end: float) -> None:
        while self._look and self._begun and time.monotonic() < end:
            group, starter, line = self._begun.popleft()
            facts = [self._look(path, pid) for pid, path in line]
            with self._lock:
                starter["by"] = facts
                starter.pop("new", None)
                group["starters"], self._dirty = _newest(group["starters"]), True

    def _look_at_their_files(self, end: float) -> None:
        while self._look and time.monotonic() < end:
            with self._lock:
                if not self._unread:
                    return
                shown = next(iter(self._unread))
                path, pids = self._unread[shown]
                pid = pids[0]
            facts = self._look(path, pid)               # not under the lock: others wait for that
            name, folder = describe(path)
            if (name.lower(), folder) == ("svchost", "windows") and not makers.like_orders(facts["service"]):
                facts = {**facts, "service": ""}        # dozens run from this one file: it is that of one of them
            with self._lock:
                pids.pop(0)
                self._unread.pop(shown, None)
                if pids:
                    self._unread[shown] = path, pids        # after the others
                before = self._made.get(path)
                if (before and before[2] != pid and any(ends[1] == before[2] for ends in self._open)
                        and _PLACES.index(before[1]["signature"]) > _PLACES.index(facts["signature"])):
                    facts, pid = before[1:]     # that one is connected too, and this one's file says nothing about it
                if len(self._made) >= makers.KEPT:
                    self._made.clear()
                self._made[path] = self._clock(), facts, pid
                for group in self._groups.values():
                    for at, old in enumerate(group["files"]):
                        if old["path"] == facts["path"]:
                            if old != facts:
                                group["files"][at], self._dirty = facts, True
                            self._give_up(group)
                            break

    def _made_by(self, group: dict, pid: int) -> None:
        """Note which file this connection's program is."""
        path = getattr(self._programs, "path", lambda pid: "")(pid) if self._look else ""
        if not path:
            return
        at, facts, looked = self._made.get(path, (float("-inf"), None, 0))
        shown, files = makers.shown(path), group["files"]
        # Each process may run from another file of that path. Not in the Windows folder: one look is enough there.
        fixed = group["folder"] == "windows"
        if ((not 0 <= self._clock() - at < LOOK_AGAIN or (pid != looked and not fixed))
                and (shown in self._unread or len(self._unread) < makers.KEPT)):
            pids = self._unread.setdefault(shown, (path, []))[1]
            if len(pids) >= MAX_PROCESSES:
                group["crowded"] = True
            elif not pids or (pid not in pids and not fixed):
                pids.append(pid)
        if any(f["path"] == shown for f in files):
            return
        if len(files) >= MAX_PENDING:
            group["crowded"] = True                 # so many at once: this one goes unseen, and that is said
            return
        files.append(facts or {**dict.fromkeys(makers.FIELDS, ""), "path": shown, "signature": makers.UNKNOWN})
        self._give_up(group, shown)

    def _started_by(self, group: dict, pid: int, now: float) -> None:
        """Note what started this program, while Windows still says it."""
        line: list[tuple[int, str]] = getattr(self._programs, "started_by", lambda pid: [])(pid)
        if not line:
            return
        # Many of Windows' services run from one file, and which of them it was makes a difference
        mark = [(path, number if ntpath.basename(path).lower() == "svchost.exe" else 0) for number, path in line]
        for row in group["starters"]:
            if row.get("mark") == mark:
                row["last"], row["times"] = now, row["times"] + 1
                if row["line"] != line:
                    row.update(line=line, calls=[self._call(number) for number, _ in line])
                return
        row = {"by": [{**dict.fromkeys(makers.FIELDS, ""), "path": makers.shown(path), "signature": makers.UNKNOWN}
                      for _, path in line], "last": now, "times": 1, "mark": mark, "new": self._look is not None,
               "line": line, "calls": [self._call(number) for number, _ in line]}
        group["starters"] = _newest([*group["starters"], row])
        if self._look:
            self._begun.append((group, row, line))

    def _call(self, pid: int) -> str:
        line = getattr(self._programs, "call", lambda pid: "")(pid)
        return calls.shown(line) if line else ""

    def _called(self, group: dict, pid: int) -> None:
        """Note how this program was called, if it still runs. One that ended before leaves what is known of others."""
        before, call = group.get("called", (0, ""))
        if before != pid:
            group["called"] = pid, self._call(pid) or call

    def _give_up(self, group: dict, newest: str = "") -> None:
        """Four places for the files of one name. Old versions of an updated program fill them, or files put there for
        that: a new one must not go unseen. The least worrying goes, and none that nobody has looked at yet."""
        files, judged = group["files"], set((group["verdict"] or {}).get("basis", ()))
        while len(files) > MAX_FILES:
            spare = [(f["path"] == newest, makers.identity(f) not in judged, _PLACES.index(f["signature"]), at)
                     for at, f in enumerate(files) if not _worry(f) and f["path"] not in self._unread]
            if spare:
                gone = makers.identity(files.pop(min(spare)[-1]))
                if gone not in judged and gone not in map(makers.identity, files):
                    group["crowded"] = True         # nobody has judged that one, so the others say too little
            elif any(f["path"] in self._unread for f in files):
                return
            else:
                del files[MAX_FILES:]               # four that worry are there already

    def add(self, protocol: str, direction: str, pid: int, local: str, lport: int, remote: str, rport: int,
            name: str | None = None) -> None:
        now, ends = self._clock(), (protocol, pid, local, lport, remote, rport)
        guessed = (protocol == "udp" and direction == "in" and lport >= DYNAMIC and 0 < rport < DYNAMIC
                   and 0 <= now - self._began < GUESS_SECONDS
                   and _usable(local) and not ipaddress.ip_address(local).is_multicast)
        with self._lock:
            known = self._open.get(ends)
            if known and known[1] in self._groups:
                known[0] = now                              # an answer to what is already listed
                group = self._groups[known[1]]
                group["last"], self._dirty = now, True
                return
        if guessed:
            # From a fixed port to one Windows handed out at random, just after
            # the start: most likely the answer to something this PC sent before
            # anybody was listening here. Later on, what it sent has been seen.
            direction = "out"
        program, folder = self._programs(pid)
        sure = getattr(self._programs, "sure", lambda pid: True)(pid)
        if program == "unknown" and name:
            program = name
        program = clean_text(program, 64)
        port = rport if direction == "out" else lport
        path = getattr(self._programs, "path", lambda pid: "")(pid) if folder == "windows" else ""
        kept = MISPLACED if path and not false_name(program, folder) and false_name(program, folder, path) else folder
        with self._lock:
            if false_name(program, kept):                   # told also when its group finds no place below
                self._borrowed.pop((program, kept), None)
                self._borrowed[(program, kept)] = now       # newest last
                if len(self._borrowed) > MAX_BORROWED:
                    del self._borrowed[next(iter(self._borrowed))]
            # who sent something is one machine, whatever its address looks like
            network = network_of(remote, self._nets, self._everyone if direction == "out" else frozenset())
            if direction == "in" and network_of(local, [], self._everyone) == "group address":
                network = "group address"
            group = {"direction": direction, "protocol": protocol, "program": program,
                     "folder": folder, "network": network, "port": 0 if port >= DYNAMIC else port, "guessed": guessed,
                     "first": now, "last": now, "times": 0, "verdict": None, "files": [], "crowded": False,
                     "unsure": 0, "starters": [], "remotes": {}, "tries": 0}
            ident = _ident(group)
            if ident not in self._groups and self._count[_kind(group)] >= MAX_OF_ONE:
                group["port"] = MANY                        # one more port says nothing
                ident = _ident(group)
            if ident not in self._groups and not self._room(group):
                self.unlisted, self.unlisted_at = self.unlisted + 1, now
                return
            if ident not in self._groups:
                self._groups[ident] = group
                self._count[_kind(group)] += 1
            group = self._groups[ident]
            group["last"], group["times"], self._dirty = now, group["times"] + 1, True
            group["unsure"] += not sure
            self._made_by(group, pid)
            if not (by_rule(group) or (group["verdict"] or {}).get("verdict") == "safe"):
                self._called(group, pid)
            self._started_by(group, pid, now)
            remotes = group["remotes"]
            remotes.pop(remote, None)
            remotes[remote] = now                           # newest last
            if len(remotes) > MAX_REMOTES:
                del remotes[next(iter(remotes))]
            if len(self._open) >= MAX_OPEN:                 # the half not seen for longest
                for old in sorted(self._open, key=lambda k: self._open[k][0])[:MAX_OPEN // 2]:
                    del self._open[old]
            self._open[ends] = [now, ident]

    def _room(self, group: dict) -> bool:
        """Make space by dropping the group longest unseen, but never one seen lately.

        The last places are for what comes in from another machine: a program
        here that calls out to everything cannot take those.
        """
        exposed = _exposed(group)
        if len(self._groups) < MAX_GROUPS - (0 if exposed else KEPT_FREE):
            return True
        found = [i for i, g in self._groups.items() if exposed or not _exposed(g)]
        if not found:
            return False
        oldest = min(found, key=lambda i: self._groups[i]["last"])
        if self._clock() - self._groups[oldest]["last"] < OPEN_SECONDS:
            return False                                    # a flood must not push out what is real
        self._count[_kind(self._groups[oldest])] -= 1
        del self._groups[oldest]
        return True

    def _tidy(self) -> None:
        with self._lock:
            now = self._clock()
            self._open = {k: v for k, v in self._open.items() if now - v[0] < OPEN_SECONDS}
            for ident in [i for i, g in self._groups.items() if now - g["last"] > FORGET_SECONDS]:
                del self._groups[ident]
                self._dirty = True
            self._recount()

    def programs(self) -> list[tuple[str, str]]:
        """Which programs used the network in the last day, and in what sort of folder each is. Of those that found
        no place in the list, the ones with a borrowed name; one of those can be in names.MISPLACED."""
        with self._lock:
            now = self._clock()
            self._borrowed = {row: last for row, last in self._borrowed.items() if now - last < 86400}
            return sorted({(g["program"], g["folder"]) for g in self._groups.values() if now - g["last"] < 86400}
                          | set(self._borrowed))

    def called(self) -> set[str]:
        """The addresses this PC connected to lately, as far as they are still held."""
        with self._lock:
            return {a for g in self._groups.values() if g["direction"] == "out" and g["network"] == "internet"
                    for a in g["remotes"]}

    # ------------------------------------------------------------------ verdicts
    def _is_new(self, group: dict, now: float) -> bool:
        """First seen today, once there has been a day to learn from."""
        return now - group["first"] < NEW_SECONDS and group["first"] - self.started > NEW_SECONDS

    def _waits(self, group: dict) -> bool:
        """Its file, or that of what started it, is about to be looked at: an opinion can wait for that, but not for
        one new file after another."""
        if not (any(f["path"] in self._unread for f in group["files"]) or any(s.get("new") for s in group["starters"])):
            group.pop("waits", None)
            return False
        return 0 <= self._clock() - group.setdefault("waits", self._clock()) < WAIT_FOR_FILES

    @staticmethod
    def _outdated(group: dict) -> bool:
        """The verdict was given without knowing who made the program, or before another maker's file was seen."""
        said = group["verdict"]
        return said is not None and ("basis" not in said
                                     or not {makers.identity(f) for f in group["files"]} <= set(said["basis"]))

    def _overtaken(self, ident: str, now: float) -> bool:
        """Reached from other machines, by a file that its verdict does not know: as urgent as if nobody had judged
        it, but once a day, or files that take turns would use up all the questions."""
        group = self._groups[ident]
        return (_exposed(group) and bool(group["files"]) and self._outdated(group)
                and not 0 <= now - self._again.get(ident, float("-inf")) < 86400)

    def _needs(self, group: dict, now: float) -> bool:
        said = group["verdict"]
        return (not by_rule(group) and group["tries"] < TRIES and not self._waits(group)
                and (said is None or now - said.get("since", said["at"]) > VERDICT_LASTS
                     or (bool(group["files"]) and self._outdated(group))))       # there is something new to tell

    def _waiting(self, now: float) -> dict[str, int]:
        """The groups an answer is needed for, and how pressing each is: 3 serious, 2 nobody has judged it, 1 the old
        verdict is a worry, 0 none of these."""
        found = {}
        for ident, group in self._groups.items():
            if self._needs(group, now):
                said = group["verdict"]
                urgent = said is None or self._overtaken(ident, now)
                found[ident] = (3 if _serious(group) else 2) if urgent else int(said["verdict"] != "safe")
        return found

    def _may_ask(self, waiting: dict[str, int], left: int) -> bool:
        """Whether one of these may have a question, with so many left today."""
        least = 0 if left > KEPT_FOR_NEW else 2 if left > KEPT_FOR_SERIOUS else 3
        return left > 0 and any(n >= least and (left > 1 or _whose(self._groups[i]) not in self._had)
                                for i, n in waiting.items())

    def _ask_limit(self, waiting: dict[str, int], now: float) -> str:
        """What the owner must know when groups go without a question, or ""."""
        if self._uncounted:
            return ("The AI is not asked about connections now: a question could not be counted, because nothing can "
                    "be saved, and after a restart it could be asked more often than it may. This is tried again all "
                    "the time.")
        asked = _last_day(self._asked, now)
        left = BATCHES_PER_DAY - len(asked)
        if not waiting or self._may_ask(waiting, left):
            return ""
        kept = {3: 0 if self._may_ask(waiting, 1) else 1, 2: KEPT_FOR_SERIOUS}.get(max(waiting.values()), KEPT_FOR_NEW)
        wait = asked[len(asked) - BATCHES_PER_DAY + kept] + 86400 - now
        until = f"{math.ceil(wait / 60)} minute(s)" if wait < 5400 else f"{round(wait / 3600)} hours"
        of_a_day = f"of its {BATCHES_PER_DAY} questions a day about connections"
        why = (f"it has had all {of_a_day}" if left <= 0 else
               f"the last {of_a_day} is kept for another program or something more serious" if left == 1 else
               f"the last {left} {of_a_day} are kept for something more serious")
        return (f"{len(waiting)} group{'s wait' if len(waiting) > 1 else ' waits'} for the AI, because {why}. It is "
                f"asked again in about {until}. Until then it has no opinion on them, or an old one: look at them "
                "yourself. The alerts carry on.")

    def next_batch(self) -> dict | None:
        """The groups the AI should look at now, if it is time. Holds no address."""
        now = self._clock()
        with self._lock:
            if self._batch and abs(now - self._batch["since"]) > ANSWER_WITHIN:
                self._batch = None
            self._asked = _last_day(self._asked, now)
            if (self._batch or not self.readable or now < self._wait_until or len(self._asked) >= BATCHES_PER_DAY
                    or (self._asked and now - self._asked[-1] < BATCH_EVERY)):
                return None
            self._had = {k: min(at, now) for k, at in self._had.items() if now - at < 86400}
            waiting = self._waiting(now)
            if not self._may_ask(waiting, BATCHES_PER_DAY - len(self._asked)):
                return None

            def weight(ident: str) -> tuple:
                g = self._groups[ident]
                return (waiting[ident], _exposed(g), bool(_never_safe(g)), self._is_new(g, now),
                        g["folder"] not in ("windows", "program files"), g["last"])
            chosen, turns, told = sorted(waiting, key=weight, reverse=True), Counter[tuple](), []
            turn = {}
            for ident in chosen:        # of what is equally pressing, one from each program first, and first from those
                program = _kind(self._groups[ident])[1:]            # that no question of today was about
                turns[program] += 1
                turn[ident] = -waiting[ident], _whose(self._groups[ident]) in self._had, turns[program]
            chosen = sorted(chosen, key=lambda i: turn[i])[:BATCH]
            for n, ident in enumerate(chosen, 1):
                told.append(self._told(n, self._groups[ident], now))
                if n > 1 and len(json.dumps(told, indent=1)) > BATCH_CHARS:
                    told.pop()                              # the rest comes with the next one
                    break
            chosen = chosen[:len(told)]
            self._asked.append(now)
            self._dirty = True
            self.save(always=True)                          # the daily limit outlasts a restart
            self._uncounted = not core.note_down(self._note, self._asked) and self._dirty
            if self._uncounted:
                self._asked.pop()
                self._wait_until = now + 60
                return None
            self._batch = {"id": secrets.token_hex(8), "since": now, "groups": dict(enumerate(chosen, 1)),
                           "basis": {n: sorted({makers.identity(f) for f in self._groups[i]["files"]})
                                     for n, i in enumerate(chosen, 1)},      # what the AI knew when it answered
                           "whose": [_whose(self._groups[i]) for i in chosen]}
            self._again = {i: at for i, at in self._again.items() if 0 <= now - at < 86400}
            for ident in chosen:
                if self._overtaken(ident, now):
                    self._again[ident] = now
                self._groups[ident]["tries"] += 1
            return {"id": self._batch["id"], "groups": told}

    def about(self, ident: str) -> dict | None:
        """One group as the AI is told about it, for a question of the owner; None if it is not there any more."""
        with self._lock:
            group = self._groups.get(ident)
            if group is None:
                return None
            told = self._told(1, group, self._clock())
            del told["n"]
            return told

    def title(self, ident: str) -> str:
        with self._lock:
            group = self._groups.get(ident)
            return "" if group is None else _way(group)

    def _told(self, number: int, group: dict, now: float) -> dict:
        """What the AI is told about a group: fixed words, numbers and a program's name."""
        many, age = len(group["remotes"]), now - group["first"]
        return {"n": number, "protocol": group["protocol"],
                "direction": "probably out" if group["guessed"] else group["direction"],
                "program": told_name(group["program"]),
                "name_confirmed": "yes" if not group["unsure"] else
                "no" if group["unsure"] >= group["times"] else "not every time",
                "made_by": [makers.told(f) for f in group["files"]] or "not known",
                "started_by": [", started by ".join(map(_told_starter, s["by"])) for s in _latest_first(group)]
                or "not known",
                "program_folder": group["folder"], "network": group["network"],
                "port": "many ports" if group["port"] == MANY else group["port"] or "random high port",
                "usual_service": service(group["port"]) or "none known",
                "different_machines": many if many < 5 else "5 to 20" if many <= 20 else "more than 20",
                "times_seen": group["times"],
                "first_seen": "today" if age < 86400 else "this week" if age < 7 * 86400 else "earlier",
                "new_for_this_pc": self._is_new(group, now)}

    def answered(self, batch_id, verdicts, provider: str) -> int:
        """Store the AI's verdicts. Anything not asked, or not a known word, is ignored."""
        told = []
        with self._lock:
            if not self._batch or batch_id != self._batch["id"]:
                raise ValueError("those connections are no longer being asked about")
            batch, self._batch = self._batch, None
            self._had.update(dict.fromkeys(batch["whose"], self._clock()))
            stored: set[int] = set()
            for row in verdicts if isinstance(verdicts, list) else []:
                number = row.get("n") if isinstance(row, dict) else None
                if type(number) is not int or number in stored or row.get("verdict") not in VERDICTS:
                    continue
                group = self._groups.get(batch["groups"].get(number, ""))
                if group is None:
                    continue
                stored.add(number)
                old, verdict = group["verdict"] or {}, row["verdict"]
                why, never_safe = clean_text(row.get("why"), 200), _never_safe(group)
                if verdict == "safe" and never_safe:
                    verdict, why = "unusual", f"{never_safe} The AI called it safe: {why}"
                group["verdict"] = _together(old, {
                    "verdict": verdict, "why": why, "by": clean_text(provider, 40) or "the AI",
                    "at": self._clock(), "basis": batch["basis"].get(number, [])})
                group["tries"] = 0
                if verdict == "suspicious" and old.get("verdict") != "suspicious":
                    told.append(group)
            self._dirty = True
        for group in told[:3]:
            text = [f"{_way(group)}."]
            if group["starters"]:
                text.append(f"It was started by {_named(_latest_first(group)[0]['by'][0])['name']}.")
            if group["unsure"]:
                each = "" if group["unsure"] >= group["times"] else "each time "
                text.append(f"It is not certain {each}that it was {group['program']}.")
            self._tell(f"🔎 An {'incoming' if group['direction'] == 'in' else 'outgoing'} connection looks suspicious",
                       " ".join([*text, "The All connections card on the dashboard says why. Nothing was blocked."]))
        return len(stored)

    def failed(self, batch_id) -> None:
        with self._lock:
            if self._batch and batch_id == self._batch["id"]:
                for ident in self._batch["groups"].values():      # the AI's failure, not theirs
                    if ident in self._groups:
                        self._groups[ident]["tries"] -= 1
                self._batch, self._wait_until = None, self._clock() + 1800

    # ------------------------------------------------------------------ the page
    def view(self) -> dict:
        now = self._clock()
        with self._lock:
            rows = []
            asking = set(self._batch["groups"].values()) if self._batch else set()
            for ident, g in self._groups.items():
                rule, said = by_rule(g), g["verdict"]
                if rule:
                    verdict = {"verdict": "safe", "why": rule, "by": "rules", "at": None}
                elif said:
                    verdict = said
                    never = _never_safe(g) if said["verdict"] == "safe" else ""
                    if never:                               # found out after the AI had answered
                        verdict = {**said, "verdict": "unusual", "why": f"{never} The AI called it safe: {said['why']}"}
                elif odd := _odd_name(g["program"]) or next(filter(None, map(_orders, g["files"])), ""):
                    verdict = {"verdict": "unusual", "why": odd, "by": "rules", "at": None}
                else:
                    state = "asking" if ident in asking else "none" if g["tries"] >= TRIES else "waiting"
                    verdict = {"verdict": state, "why": "", "by": "", "at": None}
                rows.append({"id": ident, **{k: g[k] for k in _KEPT if k not in ("verdict", "files", "starters")},
                             "called": g.get("called", (0, ""))[1],
                             "starters": [{"last": s["last"], "times": s["times"], "by": [
                                 {**_named(f), "call": call}
                                 for f, call in zip(s["by"], s.get("calls") or [""] * STARTERS, strict=False)]}
                                          for s in _latest_first(g)],
                             "verdict": {k: v for k, v in verdict.items() if k not in ("basis", "since")},
                             "old": not rule and self._outdated(g), "files": [dict(f) for f in g["files"]],
                             "service": service(g["port"]), "new": self._is_new(g, now),
                             "remotes": list(g["remotes"])[-5:][::-1], "remoteCount": len(g["remotes"])})
            order = {"suspicious": 0, "unusual": 1}
            rows.sort(key=lambda r: (order.get(r["verdict"]["verdict"], 2), not r["new"], -r["last"]))
            lately = self.unlisted_at is not None and 0 <= now - self.unlisted_at < UNLISTED_SHOWN
            return {"groups": rows, "unlisted": self.unlisted, "unlistedAt": self.unlisted_at,
                    "unlistedLately": lately, "since": self.started,
                    "learning": now - self.started < NEW_SECONDS,
                    "asksLeft": max(0, BATCHES_PER_DAY - len(_last_day(self._asked, now))),
                    "askLimit": self._ask_limit(self._waiting(now), now)}


def _newest(starters: list[dict]) -> list[dict]:
    """Those that say the same are one, and of the others the latest stay."""
    found: dict[object, dict] = {}
    for row in starters:
        # which service it is belongs to it, and that is not known before it was looked at
        same = id(row) if row.get("new") else tuple((f["path"].lower(), f["service"]) for f in row["by"])
        before = found.get(same)
        if before:
            row.update(last=max(row["last"], before["last"]), times=row["times"] + before["times"])
        found[same] = row
    return sorted(found.values(), key=lambda s: s["last"])[-MAX_STARTERS:]


def _latest_first(group: dict) -> list[dict]:
    return sorted(group["starters"], key=lambda s: -s["last"])


def _kept_starter(row: dict) -> dict:
    return {"last": row["last"], "times": row["times"], "by": [{k: v for k, v in f.items() if v} for f in row["by"]]}


def _starters(rows: object, now: float) -> list[dict]:
    """The same as read from the disk, as far as it is in order."""
    found = []
    for row in rows if isinstance(rows, list) else []:
        by = row.get("by") if isinstance(row, dict) else None
        if (isinstance(by, list) and 0 < len(by) <= STARTERS and _number(row.get("last")) and row["last"] <= now
                and _number(row.get("times")) and all(
                    isinstance(f, dict) and set(f) <= set(makers.FIELDS) and f.get("path")
                    and all(isinstance(v, str) for v in f.values()) and f.get("signature") in makers.SIGNATURES
                    for f in by)):
            found.append({"last": row["last"], "times": row["times"],
                          "by": [{**dict.fromkeys(makers.FIELDS, ""), **f} for f in by]})
    return _newest(found)


def _named(facts: dict[str, str]) -> dict[str, str]:
    name, folder = describe(facts["path"])
    return {**facts, "name": clean_text(name, 64), "folder": folder}


def _told_starter(facts: dict[str, str]) -> str:
    named = _named(facts)
    return makers.told_starter(told_name(named["name"]), named["folder"], facts)


def _together(old: dict, new: dict) -> dict:
    """The new verdict, which also stands for the makers that only the old one knew, or they would be asked about
    again whenever their files come back. The worse of the two counts then: the new one says nothing about those."""
    now, since = new["at"], old.get("since", old.get("at", 0.0))
    others = set(old.get("basis", ())) - set(new["basis"])
    if not others or not 0 <= now - since <= VERDICT_LASTS or len(others) + len(new["basis"]) > MAX_BASIS:
        return new
    kept = old if VERDICTS.index(old["verdict"]) > VERDICTS.index(new["verdict"]) else new
    return {**kept, "basis": sorted(others.union(new["basis"])), "since": since}


def _way(group: dict) -> str:
    """Which program it is and who opened the connection, in words that nobody takes for the other way round."""
    here = group["direction"] == "out"
    place = f"the {group['network']}{' network' if group['network'] in ('ZeroTier', 'Tailscale') else ''}"
    if group["network"] == "group address":
        way = f"{'this PC' if here else 'another device'} called a group of devices on the network"
    elif here:
        way = f"this PC {'most likely ' if group['guessed'] else ''}opened a connection to {place}"
    else:
        way = f"another device opened a connection to this PC, from {place}"
    return f"{group['program']}: {way}"


def _exposed(group: dict) -> bool:
    """Something that came in from another machine, not just a call to everyone on the network."""
    return group["direction"] == "in" and group["network"] != "group address"


def _serious(group: dict) -> bool:
    return _exposed(group) or bool(_never_safe(group))


def _odd_name(program: str) -> str:
    """What is wrong with a program's name alone, or ''."""
    if makers.like_orders(program):
        return ("The program's name reads like instructions to an AI, or like an approval that nobody gave, so the AI "
                "was not given it. Look at this file.")
    if makers.mixed(program):
        return ("The program's name has letters of two alphabets in one word, as one that is to pass for another. "
                "The AI was not given it. Look at this file.")
    return ""


def _never_safe(group: dict) -> str:
    """Why nobody may call this simply safe, or ''."""
    if _odd_name(group["program"]):
        return _odd_name(group["program"])
    if group.get("crowded"):
        return "So many different files of this name ran that not all of them could be looked at."
    return next(filter(None, map(_worry, group.get("files") or ())), "")


# the least worrying first
_PLACES = (makers.VALID, makers.NONE, makers.UNKNOWN, makers.UNSURE, makers.LARGE, makers.BROKEN)


def _orders(facts: dict[str, str]) -> str:
    """What about a file reads like something said to an AI, or ''."""
    if any(makers.like_orders(facts[k]) for k in ("signer", "product", "company", "about", "service")):
        return ("What its file calls itself reads like instructions to an AI, or like an approval that nobody gave, so "
                "the AI did not get it. Look at it.")
    if any(map(makers.like_orders, PureWindowsPath(facts["path"]).parts[1:-1])):
        return "A folder that its file is in has a name that reads like instructions to an AI. Look at it."
    return ""


def _worry(facts: dict[str, str]) -> str:
    """Why a program with this file is not to be called simply safe, or ''."""
    if facts["tool"]:
        return f"{facts['tool']} lets somebody else control this PC, so look whether you want it."
    if _orders(facts):
        return _orders(facts)
    if makers.disguised(facts):
        return "The name of its file holds characters that cannot be seen, as one that is to pass for another."
    if facts["signature"] == makers.BROKEN:
        return "The signature in the program's file is not valid: it was changed, or its maker is not known."
    if facts["signature"] == makers.LARGE:
        return "Its file is so large that its signature was not checked, and hardly any program is. Look at it."
    if facts["signature"] == makers.UNSURE:
        return ("The program had ended, was moved or could not be compared with the file that is in its place now, so "
                "nobody can say who made it. Look at it.")
    return ""


def _kind(group: dict) -> tuple:
    return group["direction"], group["program"], group["folder"]


def _whose(group: dict) -> str:
    """The program behind a group, with its files: exchanged for another maker's, it is another one."""
    key = "|".join([group["program"], group["folder"], *sorted(map(makers.identity, group["files"]))])
    return hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()[:16]


def _ident(group: dict) -> str:
    key = "|".join([*(str(group[k]) for k in ("direction", "protocol", "program", "folder", "network", "port")),
                    *(["guessed"] if group["guessed"] else [])])
    return hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()[:16]


def _number(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and value >= 0


def _usable(address: str) -> bool:
    try:
        addr = ipaddress.ip_address(address)
    except ValueError:
        return False
    return not (addr.is_loopback or addr.is_unspecified)
