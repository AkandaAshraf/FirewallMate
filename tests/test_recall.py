"""How much is noticed, and how often it cries wolf: measured on every run.

A fixed set of attack cases (recall_cases.py) goes through the real detector,
each on a PC of its own. For a program like this a missed attack is worse than
a false alarm with an explanation, so no case may drop out unnoticed when
false alarms are made fewer. The other side is counted too, on a clean PC.

Run by itself it prints one line:  .venv\\Scripts\\python.exe tests\\test_recall.py
"""
import copy
import functools
import os
import shutil
import tempfile
import time
from pathlib import Path
from unittest import mock

import pytest
from recall_cases import (
    CASES,
    CLEAN_LISTED,
    CLEAN_TRUSTED,
    DAY,
    LEARNED,
    MISSED,
    PC,
    PIDS,
    START,
    TOOLS,
    Case,
    Step,
    clean_pc,
)

from ztmon import arrivals, core, flows, lists, mesh, novelty, patterns, remote, threat

# Neither may get worse. A new case raises the first; whoever makes false alarms fewer lowers the second.
FLAGGED_AT_LEAST = 305
# The pattern database that the watched PC has: the one that comes with the program, or the one that
# tools/sign_patterns.py is about to sign. None: a PC without any.
DATABASE = Path(os.environ.get("PATTERNS_UNDER_TEST") or Path(__file__).resolve().parent.parent / "ztmon"
                / "patterns.shipped")
# The scanner that puts a page into a shared folder (twice, three alerts each) and the laptop that looks
# for shares (two). Both are ordinary at home, and nothing in them says that they are not an attack.
# And the program that signs in to this PC itself (one, however often in a day): Windows writes down the
# same of somebody on the network who gives this PC's name.
# And a new game that others on the internet join (one in 90 days for the same program and port): a back
# door looks the same.
# And once, at the first look, one card for that game's firewall rule (it is not in the Program Files folder),
# Windows' own rule for wireless displays, and the rule of a tunnel that names a port and no program.
# And the family's new phone on ZeroTier (one): nothing says who let it in.
FALSE_ALARMS_AT_MOST = 12

# one state, not a list that something is added to
REPLACED = ("firewall", "ztInterfaces", "ztCards", "remoteDesktopPorts")
NAMES = {pid: name for name, pid in PIDS.items()}
BY_NAME = {case.name: case for case in CASES}


class Clock:
    """The time in the case. Everything else about time is Python's."""

    def __init__(self):
        self.now = START

    def time(self):
        return self.now

    monotonic = time

    def localtime(self, seconds=None):              # the same hours on every PC
        return time.gmtime(self.now if seconds is None else seconds)

    def __getattr__(self, name):
        return getattr(time, name)


class Programs:
    """What Windows says of the programs that run, for remote.py."""

    def __init__(self):
        self.rows = {}

    def running(self):
        return {pid: path.rsplit("\\", 1)[-1] for pid, (path, _) in self.rows.items()}

    def where(self, pid):
        return self.rows[pid][0], 1

    def facts(self, path):
        return next(facts for there, facts in self.rows.values() if there == path)


class Watched:
    """One PC and the parts that watch it, put together as sentinel_app.py does it."""

    def __init__(self, clock, trusted, listed, database=DATABASE):
        self.clock, self.events = clock, []
        self.patterns = patterns.Patterns(keys=(), clock=clock.time, came_with=database or Path("none"))
        assert not self.patterns.fault, self.patterns.fault
        core.save_allowlist(trusted)
        self.find = lambda address: (listed[core.norm_ip(address)], "a network") if core.norm_ip(address) in listed \
            else None

        class Files:                                # as etw.Programs
            def __call__(self, pid):
                name = NAMES.get(pid, "unknown")
                return name.removesuffix(" (downloads)").removesuffix(" (beside)"), \
                    "user-writable folder" if name.endswith(" (downloads)") else "windows"

            def path(self, pid):
                return "C:\\Windows\\svchost.exe" if NAMES.get(pid, "").endswith(" (beside)") else ""
        program = Files()
        self.detector = threat.Detector(notify=False)
        self.windows = Programs()
        self.tools = remote.RemoteTools(self.windows, clock.time, ("c:\\program files\\", "c:\\windows\\"))
        self.visitors = arrivals.Arrivals(program, clock.time)
        self.visitors.remote_control = self.tools.tool_of
        self.hits = lists.Hits(self.find, program, clock.time)
        self.connections = flows.Flows(program, clock.time)

    def snapshot(self, step: Step) -> dict:
        snap = copy.deepcopy(PC)
        for key, value in copy.deepcopy(step.now).items():
            snap[key] = snap[key] + value if isinstance(snap.get(key), list) and key not in REPLACED else value
        # a check reads the last day, and nobody reads tomorrow's
        for key in ("failedLogons", "netLogons", "rdpEvents"):
            snap[key] = [r for r in snap[key] if 0 <= self.clock.now - threat.event_epoch(r["time"]) < 86400]
        return core.normalise_snapshot(snap)

    def look(self, step: Step) -> list[dict]:
        self.clock.now = START + step.at * 60
        snap = self.snapshot(step)
        self.windows.rows = step.programs
        self.tools.scan()
        for protocol, direction, pid, local, lport, there, rport in step.flows:
            self.visitors.add(protocol, direction, pid, local, lport, there, rport)
            self.hits.add(protocol, direction, pid, lport, there, rport)
            self.connections.add(protocol, direction, pid, local, lport, there, rport)
        if step.check:
            self.visitors.learn(snap)
            listening, temporary = self.detector.listeners(snap), threat.dynamic_port_start(snap)
            self.hits.snapshot(snap, lambda row: listening.take(row, temporary))
        rows, left_out = self.visitors.recent()
        view = self.tools.view()
        lifelines = [(address, self.find(address)) for address in snap["lifelines"]]
        known = {pid: row["name"] for row in view["running"] for pid in row["pids"]}
        snap = {**snap, "heard": rows, "heardLeftOut": left_out, "remoteTools": view, "listed": self.hits.recent(),
                "programs": self.connections.programs(),
                "listedLifelines": [{"remote": a, "list": on[0], "network": on[1]} for a, on in lifelines if on],
                "patterns": self.patterns.found(self.tools.programs(), snap, (), known), "remotePids": known}
        self.events = self.detector.analyse({**snap, "visits": self.visitors.visits()}) if step.check \
            else self.detector.arrived(snap, self.events)
        return self.events


def watch(steps, trusted=None, listed=None, database=DATABASE) -> list[list[dict]]:
    """The findings after each step, on a PC nobody watched before."""
    clock, folder = Clock(), Path(tempfile.mkdtemp(prefix="recall-"))
    files = {name: folder / getattr(core, name).name for name in ("ALLOWLIST", "EVENTS_LOG", "ALERTS_LOG")}
    try:
        with mock.patch.multiple(core, DATA=folder, **files), mock.patch.object(threat, "time", clock), \
                mock.patch.object(novelty, "time", clock), mock.patch.object(mesh, "time", clock):
            pc = Watched(clock, trusted or {}, listed or {}, database)
            return [pc.look(step) for step in steps]
    finally:
        shutil.rmtree(folder, ignore_errors=True)


def serious(events, severity="warning"):
    return [e for e in events if threat.SEVERITY_RANK[e["severity"]] >= threat.SEVERITY_RANK[severity]]


@functools.cache
def reported(name: str) -> tuple[bool, bool, str]:
    """Of one case: whether it is flagged as it must be, whether anything serious is said at all, and what is said."""
    case = BY_NAME[name]
    kind, _, problem = case.kind.partition(":")
    events = [e for step in watch(case.steps, case.trusted, case.listed) for e in step]
    right = {e["key"] for e in serious(events, case.severity)
             if e["kind"] == kind and problem in ("", e["meta"].get("problem"))
             and not e["key"].startswith("rule:")}          # a check that broke down has noticed nothing
    said = sorted({f"{e['severity']} {e['kind']}: {e['title']}" for e in events})
    return len(right) >= case.count, bool(serious(events)), "\n  ".join(said) or "nothing"


@functools.cache
def false_alarms(database=DATABASE) -> tuple[tuple[str, str], ...]:
    """Every alert on the clean PC: a warning or worse that is new, so that the owner is told."""
    steps = list(clean_pc())
    return tuple((e["severity"], f"day {int(step.at // DAY) + 1}: {e['title']}")
                 for step, events in zip(steps, watch(steps, CLEAN_TRUSTED, CLEAN_LISTED, database))
                 for e in serious(events) if e.get("new"))


def summary() -> str:
    flagged = sum(reported(case.name)[0] for case in CASES)
    return (f"recall: {flagged} of {len(CASES)} attack cases flagged; "
            f"false alarms on a clean PC: {len(false_alarms())}")


@pytest.mark.parametrize("case", [c for c in CASES if c.name not in MISSED], ids=lambda case: case.name)
def test_the_attack_is_flagged(case: Case):
    flagged, _, said = reported(case.name)
    assert flagged, (f"MISSED {case.name}: {case.what}. Wanted {case.count} x {case.kind}, {case.severity} at least. "
                     f"Reported:\n  {said}")


@pytest.mark.parametrize("name", MISSED)
def test_what_is_known_to_be_missed_still_is(name):
    flagged, serious_too, said = reported(name)
    assert not flagged and not serious_too, (
        f"{name} is noticed now: take it out of MISSED and raise FLAGGED_AT_LEAST. Reported:\n  {said}")


def test_no_case_is_taken_out_quietly():
    assert len(BY_NAME) == len(CASES), "two cases have the same name"
    assert set(MISSED) <= set(BY_NAME) and all(kind in ("claimed", "gap") and why for kind, why in MISSED.values())
    assert len(CASES) - len(MISSED) >= FLAGGED_AT_LEAST
    assert {t.id for t in remote.TOOLS} == {row[0] for row in TOOLS}, "each remote-control program needs a case"


def test_without_an_attack_there_is_nothing_to_flag():
    # or a case could be flagged for something the PC has anyway
    for events in watch([Step(0), Step(1), Step(LEARNED), Step(LEARNED + DAY)]):
        assert serious(events) == []


def test_false_alarms_on_a_clean_pc_do_not_become_more():
    alarms = false_alarms()
    print(summary())
    assert len(alarms) <= FALSE_ALARMS_AT_MOST, "\n".join(title for _, title in alarms)
    assert not [title for severity, title in alarms if severity == "critical"]


if __name__ == "__main__":
    print(summary())
    shutil.rmtree(core.DATA, ignore_errors=True)    # conftest.py made it for this run only
