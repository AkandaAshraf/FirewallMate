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

from . import core
from .core import clean_text, norm_ip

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
MAX_TOUCHED = 5000              # above MAX_PEERS: a crowd in one pass must not hide a slow scan
MAX_SHOWN = 20                  # of each kind


def _numbers(value, low: int, high: int) -> list[int]:
    return [v for v in value if isinstance(v, int) and not isinstance(v, bool) and low <= v <= high] \
        if isinstance(value, list) else []


class Baseline:
    """What has been seen before on this PC, kept from one start to the next."""

    def __init__(self) -> None:
        self.path = core.DATA / "baseline.json"
        self.started = 0.0
        # address -> {"last": day, "days": [day...], "ports": [...], "hours": [...]}
        self.peers: dict[str, dict] = {}
        self.listeners: dict[str, int] = {}         # "program|port" -> last day seen
        self.failures: dict[str, list[int]] = {}    # address -> days it failed to sign in
        self._touched: dict[str, dict[int, float]] = {}     # address -> port -> when (this run only)
        self._shown: dict[str, tuple[float, dict]] = {}
        self._fresh: dict[str, dict[int, float]] = {}       # address -> port learned -> when (this run only)
        self.scanners: dict[str, float] = {}        # address -> when it was first trying one port after another
        self._dirty = False
        self.readable = False
        self._load()

    def _load(self) -> None:
        found, self.readable = core.read_kept(self.path, "what is normal here")
        data = found or {}
        started = data.get("started")
        if not isinstance(started, (int, float)) or isinstance(started, bool) or not 0 < started <= time.time():
            return                                  # unusable, or from the future: learn afresh
        self.started = min(self.started or started, float(started))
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
        rows = data.get("scanners")
        if isinstance(rows, dict):
            self.scanners |= {k: float(v) for k, v in rows.items()
                              if isinstance(v, (int, float)) and not isinstance(v, bool)}

    def save(self) -> None:
        if not self._dirty or not self.readable:
            return
        try:
            core._atomic_write(self.path, json.dumps({
                "started": self.started, "peers": self.peers, "listeners": self.listeners,
                "failures": self.failures, "scanners": self.scanners}))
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

    # ---------------------------------------------------------------- one pass
    def look(self, inbound: list[dict], listeners: list[dict], failed: set[str],
             skip: set[str], control: frozenset[int], dynamic_start: int,
             failed_at: dict[str, set[int]] | None = None) -> list[dict]:
        """Learn from one pass and return the findings to show.

        `inbound` is [{"remote", "port", "via", "proc"}], `failed` the remote
        addresses with failed sign-ins now, `skip` the addresses never judged
        (this PC's own, and the trusted ones). `failed_at` has the days those
        sign-ins happened, because the list reaches back into yesterday; an
        address that is not in it failed today.
        """
        now = time.time()
        if not self.readable:
            self._load()                            # busy at the start: what was learned is still in it
        if not self.started and self.readable:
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
                           days=len(days))
        for row in inbound:
            ip, port = row["remote"], row["port"]
            if ip not in skip:
                self._peer(now, day, hour, quiet, ip, port, row, ip in failed, port in control, dynamic_start)
        for row in listeners:
            self._listener(day, now, quiet, row, dynamic_start, control)
        self._prune(now, day)
        self.save()
        self._shown = {k: v for k, v in self._shown.items()
                       if v[0] > now and v[1]["source"] not in skip}
        return [dict(event) for _, event in self._shown.values()]

    def _peer(self, now, day, hour, quiet, ip, port, row, failing, control, dynamic_start) -> None:
        touched = self._touched.setdefault(ip, {})
        touched[port] = now
        for old in [p for p, at in touched.items() if now - at > SCAN_WINDOW]:
            del touched[old]
        if len(touched) >= SCAN_PORTS and not (ip in self.peers and set(touched) <= set(self.peers[ip]["ports"])):
            self._show(now, "slow-scan", ip, "warning", f"{ip} is trying one port after another",
                       f"{ip} has reached {len(touched)} different ports on this PC within a day. That is how "
                       "somebody looks for a way in without being noticed.", ports=len(touched), via=row["via"])
            if now - self.scanners.get(ip, float("-inf")) > SCAN_AGAIN:
                self.scanners[ip], self._dirty = now, True
                self._unlearn(ip, {p for p, at in self._fresh.pop(ip, {}).items() if now - at <= SCAN_WINDOW})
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
        if failing or now - self.scanners.get(ip, float("-inf")) < SCAN_WINDOW:
            return          # not learned while it is guessing passwords, or in the day after it tried the ports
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
            self._show(now, "new-listener", None, "warning" if port in control else "info",
                       f"{proc} has started accepting connections",
                       f"{proc} now listens on port {port}, which it did not do before. If you did not just "
                       "install or start it, find out what it is.", key=name, port=port, proc=proc)
        if self.listeners.get(name) != day:
            self.listeners[name] = day
            self._dirty = True

    def _show(self, now: float, problem: str, source: str | None, severity: str, title: str,
              detail: str, key: str = "", **meta) -> None:
        name = f"unusual:{problem}:{key or source}" + (f":{meta['port']}" if problem == "new-port" else "")
        if name in self._shown:
            self._shown[name] = (now + SHOWN_SECONDS, self._shown[name][1])
            return
        # Each kind has a list of its own, so that a crowd of new neighbours
        # cannot hide a port scan or a new listener; and within a kind a
        # warning takes the place of a note.
        same = [k for k, v in self._shown.items() if v[1]["meta"]["problem"] == problem]
        if len(same) >= MAX_SHOWN:
            notes = [k for k in same if self._shown[k][1]["severity"] == "info"]
            if severity == "info" or not notes:
                return
            del self._shown[notes[0]]
        self._shown[name] = (now + SHOWN_SECONDS, {
            "key": name, "severity": severity, "kind": "unusual", "title": title, "detail": detail,
            "source": source, "meta": {"problem": problem, **meta}})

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
            del self._touched[ip]
            self._fresh.pop(ip, None)
        self.scanners = {i: at for i, at in self.scanners.items() if 0 <= now - at <= SCAN_AGAIN}
        # an address that is working its way through the ports goes last
        spare = sorted(self._touched, key=lambda k: (len(self._touched[k]), max(self._touched[k].values())))
        for ip in spare[:-MAX_TOUCHED]:
            del self._touched[ip]
            self._fresh.pop(ip, None)


def inbound_rows(connections: list[dict]) -> list[dict]:
    """Classified inbound connections in the shape `look` takes."""
    out = []
    for c in connections:
        port, ip = c.get("lport"), norm_ip(c.get("remote"))
        if isinstance(port, int) and not isinstance(port, bool) and 0 < port <= 65535 and ip:
            out.append({"remote": ip, "port": port, "via": c.get("via") or "other",
                        "proc": clean_text(c.get("proc") or "?", 48)})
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
                out[(proc, port)] = {"proc": proc, "port": port}
    return list(out.values())
