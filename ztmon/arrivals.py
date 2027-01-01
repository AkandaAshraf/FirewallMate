"""Who has just come in, for the alerts: also between two checks.

The connection events (etw.py) tell of every connection as it is accepted. What
came in is kept here for ten minutes, so that the detector judges it by the
same rules as what a check finds, and a visit of half a second is still on the
page when the owner gets there. Where the events cannot be had, this stays
empty and the regular check is all there is.

For TCP an event means that a program here accepted the connection. A UDP
packet proves less: anybody can write any sender's address on it, and games and
calls send them all day. So UDP counts only at the ports of services worth
naming, such as Remote Desktop; the rest is on the All connections card.

Of those who come from the internet to an ordinary port, the last one at each
port is kept: that says that the port can be reached from there. Otherwise a
visit to an ordinary port is no alert. It is kept until the next check all the
same, because one address at many ports is looking for a way in, however short
each visit was (novelty.py counts them).
"""
from __future__ import annotations

import ipaddress
import threading
import time
from collections.abc import Callable
from typing import Protocol

from . import faults, vpn
from .core import norm_ip
from .threat import SENSITIVE_PORTS, _beyond_lan, _local_ips, desktop_ports, is_chatter, service_at

KEEP_SECONDS = 600.0
MAX_ROWS = 1000                 # of each protocol, so that forged UDP cannot push out TCP
MAX_COUNTED = 100_000
MAX_VISITS = 5000               # from one check to the next: one for each address and port
MAX_ASKED = 5000
ASKED_SECONDS = 300.0           # an answer to what this PC sent is not a visitor


class Arrivals:
    def __init__(self, program: Callable[[int], tuple[str, str]], clock=time.time):
        self._program, self._clock = program, clock
        self._lock = threading.Lock()
        self._rows: dict[str, dict[tuple, dict]] = {"tcp": {}, "udp": {}}
        self._asked: dict[tuple, float] = {}
        self._left_out: list[float] = []
        self._visits: dict[int, dict[str, dict]] = {}       # port -> address -> its last visit there, over TCP
        self._visits_held = 0
        self._far: dict[int, dict] = {}         # ordinary port -> the last visitor from the internet, over TCP
        self._mine: set[str] = set()
        self._inner: set[str] | None = None     # this PC's ZeroTier and VPN addresses, once they are known
        self._desktop: frozenset[int] | None = None                         # and where Remote Desktop waits
        self.remote_control: Callable[[int], object] = lambda pid: None     # is this one, whatever its port?
        self.news = threading.Event()
        self.problem = ""                       # why the last look at who came in failed (see Watcher)

    def learn(self, snap: dict) -> None:
        """Which addresses of this PC are on ZeroTier or another VPN, and Remote Desktop's port, by the last check."""
        self._desktop, self._mine = desktop_ports(snap), _local_ips(snap)
        self._inner = {ip for ip, known in vpn.interface_classes(snap).items() if known["class"] in ("zt", "vpn")}

    def add(self, protocol: str, direction: str, pid: int, local: str, lport: int, remote: str, rport: int) -> None:
        """One flow, as etw.Listener tells it. Called for every one, so it only keeps what may matter."""
        now, udp = self._clock(), protocol == "udp"
        if udp and lport not in SENSITIVE_PORTS and lport not in (self._desktop or ()):
            return
        if direction == "out":
            if udp:
                with self._lock:
                    self._asked.pop((lport, remote, rport), None)
                    if len(self._asked) >= MAX_ASKED:
                        del self._asked[next(iter(self._asked))]        # the one longest ago
                    self._asked[(lport, remote, rport)] = now
            return
        # From the local network only the remote-control ports are told about, so
        # a web server's many visitors must not take the places here.
        if udp and norm_ip(local) not in self._mine and _to_a_group(local):     # one that ends in .255 can be our own
            return
        name, folder = self._program(pid)       # at once: it may have ended a second from now
        control = service_at(lport, name, self._desktop)[1] or bool(self.remote_control(pid))
        if is_chatter(lport, name, folder) and not control and not _beyond_lan(remote, self._mine):
            return                              # the Windows of two neighbours, all day
        if not udp:
            self._visit({"local": local, "lport": lport, "remote": remote, "rport": rport, "at": now, "pid": pid,
                         "proc": "?" if name == "unknown" else name, "folder": folder})
        row = {"local": local, "lport": lport, "remote": remote, "rport": rport, "state": "Established",
               "pid": pid, "proc": "?" if name == "unknown" else name, "folder": folder, "protocol": protocol,
               "at": now, "heard": True, "control": control}
        if not control and self._inner is not None and local not in self._inner:
            if not udp and _beyond_lan(remote, self._mine):
                self._from_afar(row)
            return
        rows, key = self._rows[protocol], (remote, lport)
        with self._lock:
            if udp and 0 <= now - self._asked.get((lport, remote, rport), float("-inf")) < ASKED_SECONDS:
                return
            known = rows.get(key)
            if known and known["pid"] == pid:
                known["at"] = now
                return
            if not known and len(rows) >= MAX_ROWS and not (control and self._room(rows, now)):
                self._count(now)
                return
            rows[key] = row
        self.news.set()

    def _from_afar(self, row: dict) -> None:
        with self._lock:
            last = self._far.get(row["lport"])
            if last is None and len(self._far) >= MAX_ROWS:
                del self._far[next(iter(self._far))]
            self._far[row["lport"]] = row
        if last is None or last["pid"] != row["pid"]:
            self.news.set()

    def _visit(self, row: dict) -> None:
        with self._lock:
            there = self._visits.setdefault(row["lport"], {})
            if row["remote"] not in there:
                if self._visits_held >= MAX_VISITS:         # the crowd at the busiest port makes room, not the one
                    crowd = max(self._visits.values(), key=len)         # who goes from port to port
                    del crowd[next(iter(crowd))]
                    self._visits_held -= 1
                self._visits_held += 1
            there[row["remote"]] = row

    def visits(self) -> list[dict]:
        """Who was at which port since this was last asked. Not UDP: the sender's address can be forged."""
        with self._lock:
            taken, self._visits, self._visits_held = self._visits, {}, 0
        return [row for there in taken.values() for row in there.values()]

    def _count(self, now: float) -> None:
        if len(self._left_out) < MAX_COUNTED:
            self._left_out.append(now)
        self.news.set()

    def _room(self, rows: dict[tuple, dict], now: float) -> bool:
        """In a flood, a remote-control port still gets a place."""
        lesser = next((k for k, row in rows.items() if not row["control"]), None)
        if lesser is None:
            return False
        del rows[lesser]
        self._count(now)
        return True

    def recent(self) -> tuple[list[dict], int]:
        """What came in during the last ten minutes, and how many did not fit."""
        now = self._clock()
        with self._lock:
            held: list[dict] = [*self._rows.values(), self._far]
            for rows in held:
                for key in [k for k, r in rows.items() if not 0 <= now - r["at"] < KEEP_SECONDS]:
                    del rows[key]
            self._left_out = [t for t in self._left_out if 0 <= now - t < KEEP_SECONDS]
            return [dict(r) for rows in held for r in rows.values()], len(self._left_out)


def _to_a_group(address: str) -> bool:
    """A packet to everybody on a network is not somebody reaching in here."""
    try:
        addr = ipaddress.ip_address(norm_ip(address))
    except ValueError:
        return True
    return addr.is_multicast or (addr.version == 4 and str(addr).endswith(".255"))


class HasNews(Protocol):
    news: threading.Event
    problem: str


class Watcher(threading.Thread):
    """Calls `look` soon after somebody came in, and never more than a small part of the time."""

    PAUSE = 1.0

    def __init__(self, arrivals: HasNews, look: Callable[[], None]):
        super().__init__(name="arrivals", daemon=True)
        self._arrivals, self._look = arrivals, look
        self._over = threading.Event()

    def run(self) -> None:
        while not self._over.is_set():
            if not self._arrivals.news.wait(1.0):
                continue
            self._over.wait(self.PAUSE)         # a scan or a flood becomes one look, not thousands
            self._arrivals.news.clear()
            began = time.monotonic()
            try:
                self._look()
                self._arrivals.problem = ""
            except Exception as exc:            # the next look, and the regular check, still come
                self._arrivals.problem = faults.note(exc)       # and the page says that this one failed
                print(f"arrivals: {self._arrivals.problem}: {exc}", flush=True)
            self._over.wait(10 * (time.monotonic() - began))

    def stop(self) -> None:
        self._over.set()
