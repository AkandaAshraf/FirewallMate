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
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import secrets
import threading
import time
from collections import Counter
from collections.abc import Callable

from . import core
from .core import clean_text, norm_ip, to_itself
from .etw import Programs
from .threat import SENSITIVE_PORTS

VERDICTS = ("safe", "unusual", "suspicious")
MAX_GROUPS = 600
MAX_OF_ONE = 100                # of these from one program in one direction: more ports go into one group
KEPT_FREE = 100                 # places that only what comes in from another machine may take
MAX_REMOTES = 50
MAX_OPEN = 20_000
OPEN_SECONDS = 900.0            # an unseen connection is forgotten after this
NEW_SECONDS = 86400.0
FORGET_SECONDS = 30 * 86400.0
GUESS_SECONDS = 120.0           # after the events began, an answer may belong to a question nobody saw
UNLISTED_SHOWN = 900.0
SAVE_EVERY = 60.0
BATCH = 20                      # groups in one question to the AI
BATCH_EVERY = 600.0
BATCHES_PER_DAY = 12
ANSWER_WITHIN = 600.0
TRIES = 2
VERDICT_LASTS = 14 * 86400.0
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
         "verdict")
_DIRECTIONS, _PROTOCOLS = ("in", "out"), ("tcp", "udp")
NETWORKS = ("internet", "local network", "ZeroTier", "Tailscale", "group address")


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
    if group["folder"] != "windows" or group["guessed"]:
        return ""
    if group["network"] == "group address" and group["port"] in _SEARCHES and group["protocol"] == "udp":
        return "Windows looking for devices and names on the local network"
    if group["direction"] == "out" and group["protocol"] == "udp" and group["port"] in (53, 123, 67) \
            and group["program"].lower() == "svchost":
        return "Windows looking up names, the time or its own address"
    return ""


class Flows:
    def __init__(self, programs: Callable[[int], tuple[str, str]] | None = None, clock=time.time, tell=None):
        self.path = core.DATA / "flows.json"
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
        self.readable = False
        self._batch: dict | None = None
        self._asked: list[float] = []
        self._wait_until = 0.0
        self._dirty, self._saved = False, clock()
        self._load()

    # ------------------------------------------------------------- on the disk
    def _load(self) -> None:
        data, self.readable = core.read_kept(self.path, "the list of connections")
        now = self._clock()
        if data is None or not isinstance(data.get("groups"), list):
            return
        asked = data.get("asked")
        self._asked = [t for t in asked if _number(t) and 0 <= now - t < 86400] if isinstance(asked, list) else []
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
            group = {**{k: row.get(k) for k in _KEPT}, "guessed": row.get("guessed") is True, "verdict": said,
                     "remotes": {}, "tries": 0}
            seen = self._groups.get(_ident(group))
            if seen:                                        # read late: some of it has been seen again by now
                group.update(last=seen["last"], times=group["times"] + seen["times"], remotes=seen["remotes"])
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
                core._atomic_write(self.path, json.dumps({"started": self.started, "asked": self._asked, "groups": [
                    {k: g[k] for k in _KEPT} for g in self._groups.values()]}))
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
        rows = snap.get("tcp") or []
        listening = {r.get("lport") for r in rows if r.get("state") == "Listen"}
        for row in rows:
            remote = norm_ip(row.get("remote"))
            # a closed connection still listed has no program any more
            if (row.get("state") in ("Listen", "TimeWait") or not row.get("pid") or not _usable(remote)
                    or to_itself(norm_ip(row.get("local")), remote, mine)):
                continue
            self.add("tcp", "in" if row.get("lport") in listening else "out", row["pid"],
                     norm_ip(row.get("local")), row.get("lport") or 0, remote, row.get("rport") or 0,
                     name=row.get("proc"))
        self._tidy()
        self.save()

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
        if program == "unknown" and name:
            program = name
        port = rport if direction == "out" else lport
        with self._lock:
            # who sent something is one machine, whatever its address looks like
            network = network_of(remote, self._nets, self._everyone if direction == "out" else frozenset())
            if direction == "in" and network_of(local, [], self._everyone) == "group address":
                network = "group address"
            group = {"direction": direction, "protocol": protocol, "program": clean_text(program, 64),
                     "folder": folder, "network": network, "port": 0 if port >= DYNAMIC else port, "guessed": guessed,
                     "first": now, "last": now, "times": 0, "verdict": None, "remotes": {}, "tries": 0}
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

    # ------------------------------------------------------------------ verdicts
    def _is_new(self, group: dict, now: float) -> bool:
        """First seen today, once there has been a day to learn from."""
        return now - group["first"] < NEW_SECONDS and group["first"] - self.started > NEW_SECONDS

    def _needs(self, group: dict, now: float) -> bool:
        said = group["verdict"]
        return (not by_rule(group) and group["tries"] < TRIES
                and (said is None or now - said["at"] > VERDICT_LASTS))

    def next_batch(self) -> dict | None:
        """The groups the AI should look at now, if it is time. Holds no address."""
        now = self._clock()
        with self._lock:
            if self._batch and now - self._batch["since"] > ANSWER_WITHIN:
                self._batch = None
            self._asked = [t for t in self._asked if 0 <= now - t < 86400]
            if (self._batch or not self.readable or now < self._wait_until or len(self._asked) >= BATCHES_PER_DAY
                    or (self._asked and now - self._asked[-1] < BATCH_EVERY)):
                return None
            waiting = [i for i, g in self._groups.items() if self._needs(g, now)]
            if not waiting:
                return None

            def weight(ident: str) -> tuple:
                g = self._groups[ident]
                return (_exposed(g), self._is_new(g, now),
                        g["folder"] not in ("windows", "program files"), g["last"])
            chosen = sorted(waiting, key=weight, reverse=True)[:BATCH]
            self._batch = {"id": secrets.token_hex(8), "since": now, "groups": dict(enumerate(chosen, 1))}
            self._asked.append(now)
            for ident in chosen:
                self._groups[ident]["tries"] += 1
            self._dirty = True
            self.save(always=True)                          # the daily limit outlasts a restart
            return {"id": self._batch["id"],
                    "groups": [self._told(n, self._groups[i], now) for n, i in self._batch["groups"].items()]}

    def _told(self, number: int, group: dict, now: float) -> dict:
        """What the AI is told about a group: fixed words, numbers and a program's name."""
        many, age = len(group["remotes"]), now - group["first"]
        return {"n": number, "protocol": group["protocol"],
                "direction": "probably out" if group["guessed"] else group["direction"],
                "program": group["program"] if _NAME.fullmatch(group["program"])
                and not LIKE_ADDRESS.search(group["program"]) else "unnamed",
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
            stored: set[int] = set()
            for row in verdicts if isinstance(verdicts, list) else []:
                number = row.get("n") if isinstance(row, dict) else None
                if type(number) is not int or number in stored or row.get("verdict") not in VERDICTS:
                    continue
                group = self._groups.get(batch["groups"].get(number, ""))
                if group is None:
                    continue
                stored.add(number)
                before = (group["verdict"] or {}).get("verdict")
                group["verdict"] = {"verdict": row["verdict"], "why": clean_text(row.get("why"), 200),
                                    "by": clean_text(provider, 40) or "the AI", "at": self._clock()}
                group["tries"] = 0
                if row["verdict"] == "suspicious" and before != "suspicious":
                    told.append(group)
            self._dirty = True
        for group in told[:3]:
            way = "to" if group["direction"] == "out" else "from"
            self._tell("🔎 A connection looks suspicious", f"{group['program']}, {way} the {group['network']}. "
                       "The All connections card on the dashboard says why. Nothing was blocked.")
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
                else:
                    state = "asking" if ident in asking else "none" if g["tries"] >= TRIES else "waiting"
                    verdict = {"verdict": state, "why": "", "by": "", "at": None}
                rows.append({"id": ident, **{k: g[k] for k in _KEPT if k != "verdict"}, "verdict": verdict,
                             "service": service(g["port"]), "new": self._is_new(g, now),
                             "remotes": list(g["remotes"])[-5:][::-1], "remoteCount": len(g["remotes"])})
            order = {"suspicious": 0, "unusual": 1}
            rows.sort(key=lambda r: (order.get(r["verdict"]["verdict"], 2), not r["new"], -r["last"]))
            lately = self.unlisted_at is not None and 0 <= now - self.unlisted_at < UNLISTED_SHOWN
            return {"groups": rows, "unlisted": self.unlisted, "unlistedAt": self.unlisted_at,
                    "unlistedLately": lately, "since": self.started,
                    "learning": now - self.started < NEW_SECONDS,
                    "asksLeft": max(0, BATCHES_PER_DAY - sum(1 for t in self._asked if 0 <= now - t < 86400))}


def _exposed(group: dict) -> bool:
    """Something that came in from another machine, not just a call to everyone on the network."""
    return group["direction"] == "in" and group["network"] != "group address"


def _kind(group: dict) -> tuple:
    return group["direction"], group["program"], group["folder"]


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
