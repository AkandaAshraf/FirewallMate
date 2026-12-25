"""What is normal here, and what is not: the threats no fixed rule names.

The detector's rules know what is dangerous anywhere. This module learns what
is ordinary on *this* PC - who connects in, to which ports, at what hours, and
which programs listen - and points out what does not fit. For the first days
it only learns.

What it learns is kept in baseline.json, beside the alert history: addresses,
ports, hours and program names, never sent anywhere from here. A source that
is failing to sign in is not learned, so that knocking for three days does not
make an attacker part of the furniture, and nor is one that tried one port
after another within the last day. Somebody already inside and quiet
while it learns does become normal; the fixed rules still apply to them.
"""
from __future__ import annotations

import json
import time
from collections.abc import Mapping

from . import core
from .core import clean_text, norm_ip
from .etw import describe

LEARN_SECONDS = 3 * 86400.0
SHOWN_SECONDS = 3600.0          # how long a finding stays on the page
SCAN_WINDOW = 86400.0
SCAN_PORTS = 5                  # this many different ports from one address in a day
SCAN_AGAIN = 7 * 86400.0        # it is learned after a day of that, or a neighbour using many would never be
RETURN_DAYS = 3                 # failed sign-ins on this many different days
HOURS_NEED_DAYS = 7             # days seen before "unusual hour" means anything
FORGET_SECONDS = 90 * 86400.0
MAX_PEERS = 1000
MAX_LISTENERS = 500
MAX_PROGRAMS = 16               # for each peer
MAX_TOUCHED = 5000              # above MAX_PEERS: a crowd must not hide a slow scan (see _prune); also of scanners
MAX_SHOWN = 20                  # of each kind; of warnings that find no place the number is told

MORE = {"new-peer": "addresses are here for the first time", "new-port": "times an address uses a port new to it",
        "slow-scan": "addresses are trying one port after another", "returns": "addresses keep coming back",
        "new-listener": "programs have started accepting connections"}

LOOSE = ("It runs from a folder where any program can put files, such as Downloads or Temp. Unwanted programs often "
         "do. So do some that you installed for your account only. ")


def loose(path) -> bool:
    """Whether a program's file is where no administrator is needed to put one."""
    return describe(str(path or ""))[1] == "user-writable folder"


def _numbers(value, low: int, high: int) -> list[int]:
    return [v for v in value if isinstance(v, int) and not isinstance(v, bool) and low <= v <= high] \
        if isinstance(value, list) else []


class Baseline:
    """What has been seen before on this PC, kept from one start to the next.
    With `later`, whoever calls look() saves it, once the alerts of that pass are out."""

    def __init__(self, later: bool = False) -> None:
        self.later = later
        self.path = core.DATA / "baseline.json"
        self.started = 0.0
        # address -> {"last": day, "days": [day...], "ports": [...], "hours": [...]}
        self.peers: dict[str, dict] = {}
        self.listeners: dict[str, int] = {}         # "program|port" -> last day seen
        self.failures: dict[str, list[int]] = {}    # address -> days it failed to sign in
        self._touched: dict[str, dict[int, float]] = {}     # address -> port -> when (this run only)
        self._shown: dict[str, tuple[float, dict]] = {}
        # kind -> its warnings without a place there -> until when, and from whom
        self._more: dict[str, dict[str, tuple[float, str | None]]] = {}
        self._fresh: dict[str, dict[int, float]] = {}       # address -> port learned -> when (this run only)
        self._high: dict[str, dict[str, int]] = {}          # address -> program -> the temporary port it counts as
        self._stayed: dict[str, bool] = {}          # addresses that were connected during a check, not just between two
        self.scanners: dict[str, float] = {}        # address -> when it was first trying one port after another
        self.reached: dict[str, float] = {}         # program and port open to the internet -> when that was told
        self._dirty = False
        self.readable = False
        self._load()

    def _load(self) -> None:
        found, self.readable = core.read_kept(self.path, "what is normal here")
        data = found or {}
        started = data.get("started")
        if not isinstance(started, (int, float)) or isinstance(started, bool) or not started > 0:
            return                                  # unusable: learn afresh
        now = time.time()
        # From the future: the clock is wrong, or was. What was learned is not, so only the days begin again.
        self._dirty = self._dirty or started > now
        self.started = float(min(self.started or started, started, now))
        for ip, row in (data.get("peers") or {}).items() if isinstance(data.get("peers"), dict) else ():
            if isinstance(row, dict):
                days = _numbers(row.get("days"), 0, 10**6)
                self.peers[ip] = {"days": days, "ports": _numbers(row.get("ports"), 1, 65535),
                                  "hours": _numbers(row.get("hours"), 0, 23),
                                  "programs": [p for p in row["programs"] if isinstance(p, str)][:MAX_PROGRAMS]
                                  if isinstance(row.get("programs"), list) else []}
        rows = data.get("listeners")
        if isinstance(rows, dict):
            self.listeners |= {k: v for k, v in rows.items() if _numbers([v], 0, 10**6)}
        rows = data.get("failures")
        if isinstance(rows, dict):
            self.failures |= {k: _numbers(v, 0, 10**6) for k, v in rows.items()}
        for name, held in (("scanners", self.scanners), ("reached", self.reached)):
            rows = data.get(name)
            if isinstance(rows, dict):
                held |= {k: float(v) for k, v in rows.items()
                         if isinstance(v, (int, float)) and not isinstance(v, bool)}

    def save(self) -> None:
        if not self._dirty or not self.readable:
            return
        try:
            core._atomic_write(self.path, json.dumps({
                "started": self.started, "peers": self.peers, "listeners": self.listeners,
                "failures": self.failures, "scanners": self.scanners, "reached": self.reached}))
            core._storage("cannot write what is normal here", None)
            self._dirty = False
        except OSError as exc:
            core._storage("cannot write what is normal here", exc)

    @property
    def learning(self) -> bool:
        return not self.started or time.time() - self.started < LEARN_SECONDS

    def view(self) -> dict:
        left = max(0.0, self.started + LEARN_SECONDS - time.time()) if self.started else LEARN_SECONDS
        return {"learning": self.learning, "secondsLeft": int(left), "peers": len(self.peers)}

    def told_reached(self, name: str) -> float | None:
        """How long ago it was told that this is open to the internet. None: not yet, and it is told now."""
        now = time.time()
        at = self.reached.get(name)
        if at is not None and now - at <= FORGET_SECONDS:
            return max(0.0, now - at)
        self.reached[name], self._dirty = now, True
        return None

    # ---------------------------------------------------------------- one pass
    def look(self, inbound: list[dict], listeners: list[dict], failed: set[str],
             skip: set[str], control: frozenset[int], dynamic_start: int,
             failed_at: dict[str, set[int]] | None = None, visits: list[dict] | tuple = (),
             failed_last: Mapping[str, int | float | None] | None = None) -> list[dict]:
        """Learn from one pass and return the findings to show.

        `inbound` is [{"remote", "port", "via", "proc"}], `failed` the remote
        addresses with failed sign-ins now, `skip` the addresses never judged
        (this PC's own, and the trusted ones). `failed_at` has the days those
        sign-ins happened, because the list reaches back into yesterday; an
        address that is not in it failed today. `visits` are like `inbound`, but
        may have been over before the pass; they count towards a scan only.
        `failed_last` tells the newest of an address's failed sign-ins from others.
        """
        now = time.time()
        if not self.readable:
            self._load()                            # busy at the start: what was learned is still in it
        if self.readable and not 0 < self.started <= now:       # the first pass, or the clock was put back
            self.started, self._dirty = now, True
        day, hour = int(now // 86400), time.localtime(now).tm_hour
        quiet = self.learning
        for source in failed - skip:
            days = self.failures.setdefault(source, [])
            new = {d for d in (failed_at or {}).get(source, {day}) if d <= day} - set(days)
            if new:
                days[:] = sorted({*days, *new})[-30:]
                self._dirty = True
            if len(days) >= RETURN_DAYS:
                self._show(now, "returns", source, "warning", f"{source} keeps coming back",
                           f"{source} has failed to sign in on {len(days)} different days. One bad day can be "
                           "a wrong password; coming back is somebody, or something, that has not given up.",
                           newest=(failed_last or {}).get(source), days=len(days))
        for row in inbound:
            ip, port = row["remote"], row["port"]
            if ip not in skip:
                self._peer(now, day, hour, quiet, ip, port, row, ip in failed, port in control, dynamic_start)
        for row in visits:
            if row["remote"] not in skip:
                self._visit(now, day, hour, row, row["remote"] in failed, dynamic_start)
        for row in listeners:
            self._listener(day, now, quiet, row, dynamic_start, control)
        self._prune(now, day)
        if not self.later:
            self.save()
        self._shown = {k: v for k, v in self._shown.items()
                       if v[0] > now and v[1]["source"] not in skip}
        return [*(dict(event) for _, event in self._shown.values()), *self._without_a_place(now, skip)]

    def _without_a_place(self, now: float, skip: set[str]) -> list[dict]:
        """One finding for each kind that has more warnings than are listed. Nothing goes without a word."""
        found = []
        for problem, names in self._more.items():
            for name in [k for k, (until, source) in names.items()
                         if until <= now or source in skip or k in self._shown]:
                del names[name]
            if names:
                found.append({
                    "key": f"unusual:{problem}:more", "severity": "warning", "kind": "unusual", "source": None,
                    "title": f"More of the same: {MORE.get(problem, 'findings of this kind')}",
                    "detail": f"{len(names)} more than the {MAX_SHOWN} that are listed one by one. So many at once "
                              "are seldom chance.", "meta": {"problem": problem, "more": len(names)}})
        return found

    def _peer(self, now, day, hour, quiet, ip, port, row, failing, control, dynamic_start) -> None:
        self._touched.setdefault(ip, {})[port] = now
        self._stayed[ip] = True
        self._tried(now, ip, row["via"])
        known = self.peers.get(ip)
        note = "warning" if control else "info"
        # Windows hands out the high ports afresh at each start. There the same
        # program on another port is nothing new; another program is.
        program = row["proc"].lower() if port >= dynamic_start and row["proc"] not in ("", "?") else ""
        if known is None:
            if not quiet:
                self._show(now, "new-peer", ip, note, f"First connection ever from {ip}",
                           f"{ip} connected to port {port} on this PC (process: {row['proc']}). It has not "
                           "connected here before.", port=port, via=row["via"], proc=row["proc"])
        elif not quiet:
            if port not in known["ports"] and not (program and program in known["programs"]):
                self._show(now, "new-port", ip, note, f"{ip} is using port {port} for the first time",
                           f"{ip} has connected to this PC before, but never to port {port} "
                           f"(process: {row['proc']}).", port=port, via=row["via"], proc=row["proc"])
            near = {(h + d) % 24 for h in known["hours"] for d in (-1, 0, 1)}
            if len(known["days"]) >= HOURS_NEED_DAYS and hour not in near:
                self._show(now, "odd-hour", ip, "info", f"{ip} connected at an unusual hour",
                           f"{ip} has been here on {len(known['days'])} different days, never around "
                           f"{hour:02d}:00.", port=port, via=row["via"], proc=row["proc"], hour=hour)
        self._learn(now, day, hour, ip, port, program, failing)

    def _tried(self, now: float, ip: str, via: str) -> None:
        """Say so when this address was at many ports within a day."""
        touched, known = self._touched[ip], self.peers.get(ip, {"ports": [], "programs": []})
        for old in [p for p, at in touched.items() if now - at > SCAN_WINDOW]:
            del touched[old]
        if len(touched) < SCAN_PORTS:
            return
        usual = {p for program, p in self._high.get(ip, {}).items() if program in known["programs"]}
        if not set(touched) <= {*known["ports"], *usual}:
            self._show(now, "slow-scan", ip, "warning", f"{ip} is trying one port after another",
                       f"{ip} has reached {len(touched)} different ports on this PC within a day. That is how "
                       "somebody looks for a way in without being noticed.", newest=max(touched.values()),
                       ports=len(touched), via=via)
            if now - self.scanners.get(ip, float("-inf")) > SCAN_AGAIN:
                self.scanners[ip], self._dirty = now, True
                self._unlearn(ip, {p for p, at in self._fresh.pop(ip, {}).items() if now - at <= SCAN_WINDOW})

    def _visit(self, now, day, hour, row, failing, dynamic_start) -> None:
        """One more port that this address was at, perhaps for a moment only.

        No note about somebody new, and nothing learned unless the ports are
        many: a web server has more visitors than this list has places. A program
        that waits at another temporary port each time is one port. That is how
        a router answers a program here that asked it for something.
        """
        ip, port, program = row["remote"], row["port"], row["proc"].lower()
        high = self._high.setdefault(ip, {})
        if port >= dynamic_start and program not in ("", "?"):
            port = high.setdefault(program, port)
        touched, at = self._touched.setdefault(ip, {}), min(row["at"], now)
        before = touched.get(port, float("-inf"))
        touched[port] = max(at, before)
        if at - before > SCAN_WINDOW:               # told when it tries one more, not at each visit
            self._tried(now, ip, row["via"])
        if len(touched) >= SCAN_PORTS:
            programs = {p: name for name, p in high.items()}
            for each in touched:
                self._learn(now, day, hour, ip, each, programs.get(each, ""), failing)

    def _learn(self, now, day, hour, ip, port, program, failing) -> None:
        if failing or now - self.scanners.get(ip, float("-inf")) < SCAN_WINDOW:
            return          # not learned while it is guessing passwords, or in the day after it tried the ports
        known = self.peers.get(ip)
        if known is None or port not in known["ports"]:
            self._fresh.setdefault(ip, {})[port] = now
        known = self.peers.setdefault(ip, {"days": [], "ports": [], "hours": [], "programs": []})
        for field, value, most in (("days", day, 60), ("ports", port, 64), ("hours", hour, 24),
                                   ("programs", program, MAX_PROGRAMS)):
            if value != "" and value not in known[field]:
                known[field].append(value)
                del known[field][:-most]
                self._dirty = True

    def _unlearn(self, ip: str, ports: set[int]) -> None:
        """What it did in the last day was no ordinary visit: forget what was learned from that."""
        known = self.peers.get(ip)
        if known is None:
            return
        known["ports"] = [p for p in known["ports"] if p not in ports]
        if not known["ports"]:
            del self.peers[ip]

    def _listener(self, day, now, quiet, row, dynamic_start, control) -> None:
        port, proc = row["port"], row["proc"]
        # Windows hands out the high ports afresh each time: only the program counts there
        name = f"{proc.lower()}|{port if port < dynamic_start else 'dynamic'}"
        if name not in self.listeners and not quiet:
            loose = bool(row.get("loose"))
            self._show(now, "new-listener", None, "warning" if port in control or loose else "info",
                       f"{proc} has started accepting connections",
                       f"{proc} now listens on port {port}, which it did not do before. "
                       + (LOOSE if loose else "") + "If you did not just "
                       "install or start it, find out what it is.", key=name, port=port, proc=proc,
                       **({"loose": True} if loose else {}))
        if self.listeners.get(name, -1) < day:      # a clock that is behind for a while makes nothing look old
            self.listeners[name] = day
            self._dirty = True

    def _show(self, now: float, problem: str, source: str | None, severity: str, title: str,
              detail: str, key: str = "", newest: float | None = None, **meta) -> None:
        """`newest` is what the last thing behind the finding is known by, if that was not just now."""
        name = f"unusual:{problem}:{key or source}" + (f":{meta['port']}" if problem == "new-port" else "")
        newest = now if newest is None else newest
        if name in self._shown:
            event = self._shown[name][1]
            self._shown[name] = (now + SHOWN_SECONDS, {**event, "meta": {**event["meta"], "newest": newest}})
            return
        # Each kind has a list of its own, so that a crowd of new neighbours
        # cannot hide a port scan or a new listener; and within a kind a
        # warning takes the place of a note.
        same = [k for k, v in self._shown.items() if v[1]["meta"]["problem"] == problem]
        if len(same) >= MAX_SHOWN:
            notes = [k for k in same if self._shown[k][1]["severity"] == "info"]
            if severity == "info":
                return
            if not notes:
                waiting = self._more.setdefault(problem, {})
                if name in waiting or len(waiting) < MAX_TOUCHED:
                    waiting[name] = now + SHOWN_SECONDS, source
                return
            del self._shown[notes[0]]
        self._shown[name] = (now + SHOWN_SECONDS, {
            "key": name, "severity": severity, "kind": "unusual", "title": title, "detail": detail,
            "source": source, "meta": {"problem": problem, "newest": newest, **meta}})

    def _prune(self, now: float, day: int) -> None:
        old = day - int(FORGET_SECONDS // 86400)
        for ip in [i for i, r in self.peers.items() if not r["days"] or max(r["days"]) < old]:
            del self.peers[ip]
        for ip in [i for i, d in self.failures.items() if not d or max(d) < old]:
            del self.failures[ip]
        for name in [n for n, seen in self.listeners.items() if seen < old]:
            del self.listeners[name]
        # a flood of made-up neighbours must not grow this without end
        for ip in sorted(self.peers, key=lambda k: max(self.peers[k]["days"]))[:-MAX_PEERS]:
            del self.peers[ip]
        for ip in sorted(self.failures, key=lambda k: max(self.failures[k]))[:-MAX_PEERS]:
            del self.failures[ip]
        for name in sorted(self.listeners, key=lambda k: self.listeners[k])[:-MAX_LISTENERS]:
            del self.listeners[name]
        for ip in [i for i, ports in self._touched.items()
                   if all(now - at > SCAN_WINDOW for at in ports.values())]:
            self._forget(ip)
        # The newest of them. One that lost its place is put back when it next tries port after port.
        self.scanners = dict(sorted(((i, at) for i, at in self.scanners.items() if 0 <= now - at <= SCAN_AGAIN),
                                    key=lambda row: row[1])[-MAX_TOUCHED:])
        lately = sorted((at, name) for name, at in self.reached.items() if 0 <= now - at <= FORGET_SECONDS)
        self.reached = {name: at for at, name in lately[-MAX_LISTENERS:]}
        # An address that is working its way through the ports goes last. Of those with as many ports, one that was
        # connected during a check: thousands of short visits to a web server must not push it out.
        spare = sorted(self._touched, key=lambda k: (len(self._touched[k]), k in self._stayed,
                                                     max(self._touched[k].values())))
        for ip in spare[:-MAX_TOUCHED]:
            self._forget(ip)

    def _forget(self, ip: str) -> None:
        for held in (self._touched, self._fresh, self._high, self._stayed):
            held.pop(ip, None)


def inbound_rows(connections: list[dict]) -> list[dict]:
    """Classified inbound connections in the shape `look` takes."""
    out = []
    for c in connections:
        port, ip = c.get("lport"), norm_ip(c.get("remote"))
        if isinstance(port, int) and not isinstance(port, bool) and 0 < port <= 65535 and ip:
            out.append({"remote": ip, "port": port, "via": c.get("via") or "other",
                        "proc": clean_text(c.get("proc") or "?", 48), **({"at": c["at"]} if "at" in c else {})})
    return out


def listener_rows(snap: dict) -> list[dict]:
    """The programs other machines could try to reach, one per port."""
    out = {}
    for c in snap.get("tcp") or []:
        port, local = c.get("lport"), norm_ip(c.get("local"))
        if (c.get("state") == "Listen" and isinstance(port, int) and not isinstance(port, bool)
                and 0 < port <= 65535 and not local.startswith("127.") and local != "::1"):
            proc = clean_text(c.get("proc") or "", 48)
            if proc:                                # a name that was not read says nothing
                out[(proc, port)] = {"proc": proc, "port": port, **({"loose": True} if loose(c.get("path")) else {})}
    return list(out.values())
