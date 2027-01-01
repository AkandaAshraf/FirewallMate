"""What a trial run measures: false alarms, processor time and memory.

Used only by tools/trial.py. What is an alarm and what is a false one cannot be
worked out here, so the page asks: each alert in a trial has two buttons. The
report gives what was not judged as its own number, instead of calling it right.

The file holds kinds, counts and marks. Of a finding it keeps only a keyed
hash, to know it again; the hash key is not in the report, nor is any address.
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
import secrets
import threading
import time
from ctypes import wintypes
from pathlib import Path

from . import core, plain, statefile

SAMPLE_EVERY = 30.0
MAX_ALARMS = 5000
MARKS = ("right", "false")


class _Accounting(ctypes.Structure):
    _fields_ = [("user", ctypes.c_int64), ("kernel", ctypes.c_int64), ("period_user", ctypes.c_int64),
                ("period_kernel", ctypes.c_int64), ("faults", wintypes.DWORD), ("total", wintypes.DWORD),
                ("active", wintypes.DWORD), ("terminated", wintypes.DWORD)]


class _Memory(ctypes.Structure):
    _fields_ = [("cb", wintypes.DWORD), ("faults", wintypes.DWORD),
                *[(n, ctypes.c_size_t) for n in ("peak_set", "set", "a", "b", "c", "d", "pagefile", "peak_pagefile",
                                                 "private")]]


class Usage:
    """Processor time of this program and every program it starts, and its own memory.

    Most of the work is done by short PowerShell runs, which a look at this
    process alone would miss. Windows adds them up for a "job": this process
    joins one that has no limits, and what it starts belongs to it too.
    """

    def __init__(self) -> None:
        self._job = None
        windll = getattr(ctypes, "windll", None)
        if windll is None:
            return
        self._kernel = windll.kernel32
        make, join, me = (self._kernel[n] for n in ("CreateJobObjectW", "AssignProcessToJobObject",
                                                    "GetCurrentProcess"))
        make.argtypes, make.restype = [ctypes.c_void_p, ctypes.c_wchar_p], ctypes.c_void_p
        join.argtypes, me.restype = [ctypes.c_void_p, ctypes.c_void_p], ctypes.c_void_p
        job = make(None, None)
        if job and join(job, me()):
            self._job = job

    def seconds(self) -> float:
        if self._job is None:
            return time.process_time()
        ask, got = self._kernel["QueryInformationJobObject"], _Accounting()
        ask.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p]
        if not ask(self._job, 1, ctypes.byref(got), ctypes.sizeof(got), None):
            return time.process_time()
        return (got.user + got.kernel) / 1e7

    @property
    def complete(self) -> bool:
        """Whether the programs it starts are counted as well."""
        return self._job is not None

    def memory(self) -> int:
        """Bytes of memory that belong to this process alone."""
        if getattr(ctypes, "windll", None) is None:
            return 0
        me, ask, got = self._kernel["GetCurrentProcess"], self._kernel["K32GetProcessMemoryInfo"], _Memory()
        got.cb = ctypes.sizeof(got)
        ask.argtypes, me.restype = [ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD], ctypes.c_void_p
        return got.private if ask(me(), ctypes.byref(got), got.cb) else 0


def _fresh() -> dict:
    return {"salt": secrets.token_hex(16), "began": None, "watched": 0.0, "cpu": 0.0, "samples": 0, "memory": 0.0,
            "memoryMost": 0, "passes": 0, "alarms": {}, "more": 0, "counts": {}, "skipped": 0, "live": 0.0,
            "wholeCpu": True}


def _usable(saved, fresh: dict) -> bool:
    """Whether a file holds what this version counts, each in its own kind."""
    def number(value) -> bool:
        return type(value) in (int, float) and value >= 0
    return (isinstance(saved, dict) and set(saved) == set(fresh) and isinstance(saved["salt"], str)
            and len(saved["salt"]) <= 64 and type(saved["wholeCpu"]) is bool
            and all(number(saved[k]) for k, v in fresh.items() if type(v) in (int, float))
            and (saved["began"] is None or number(saved["began"]))
            and isinstance(saved["counts"], dict) and all(number(n) for n in saved["counts"].values())
            and isinstance(saved["alarms"], dict)
            and all(isinstance(a, dict) and set(a) == {"kind", "severity", "again", "mark"} and number(a["again"])
                    and isinstance(a["kind"], str) and a["severity"] in ("critical", "warning", "info")
                    and a["mark"] in (None, *MARKS) for a in saved["alarms"].values()))


class Trial:
    """Counts while it runs, and carries on from the file when started again."""

    def __init__(self, path: Path | None = None, usage: Usage | None = None, clock=time.time,
                 ticks=time.monotonic):
        self.path = path or core.DATA / "trial.json"
        self._usage, self._clock, self._ticks = usage or Usage(), clock, ticks
        self._lock = threading.Lock()
        self.data = _fresh()
        try:
            saved = plain.loads(statefile.read_text(self.path))
            if _usable(saved, self.data):
                self.data = saved
        except (OSError, ValueError):
            pass
        if self.data["began"] is None:
            self.data["began"] = clock()
        self._last = (ticks(), self._usage.seconds())
        self._skipped = 0

    def _name(self, key: str) -> str:
        return hashlib.blake2b(key.encode(), key=self.data["salt"].encode(), digest_size=12).hexdigest()

    # ------------------------------------------------------------------ counting
    def events(self, events: list[dict]) -> None:
        """One pass of the detector. Each finding counts the first time it is seen."""
        with self._lock:
            self.data["passes"] += 1
            for event in events:
                if (event.get("severity") not in ("critical", "warning", "info")
                        or not isinstance(event.get("key"), str)):
                    continue
                name, alarms = self._name(event["key"]), self.data["alarms"]
                if name in alarms:
                    alarms[name]["again"] += bool(event.get("new"))
                elif len(alarms) < MAX_ALARMS:
                    alarms[name] = {"kind": str(event.get("kind"))[:40], "severity": event["severity"],
                                    "again": 0, "mark": None}
                else:
                    self.data["more"] += 1

    def count(self, what: str) -> None:
        with self._lock:
            self.data["counts"][what] = self.data["counts"].get(what, 0) + 1

    def mark(self, key, word) -> None:
        if word not in MARKS or not isinstance(key, str):
            raise ValueError("mark an alert right or false")
        with self._lock:
            alarm = self.data["alarms"].get(self._name(key))
            if alarm is None:
                raise ValueError("that alert was not counted in this trial")
            alarm["mark"] = word
        self.save()

    def sample(self, live: bool, skipped: int) -> None:
        """Every half minute or so: what was used since the last time."""
        now, cpu = self._ticks(), self._usage.seconds()
        with self._lock:
            d = self.data
            passed = now - self._last[0]
            d["watched"] += passed
            d["live"] += passed if live else 0.0
            d["cpu"] += max(0.0, cpu - self._last[1])
            memory = self._usage.memory()
            d["samples"] += 1
            d["memory"] += memory
            d["memoryMost"] = max(d["memoryMost"], memory)
            d["skipped"] += max(0, skipped - self._skipped)
            d["wholeCpu"] = d["wholeCpu"] and self._usage.complete
            self._last, self._skipped = (now, cpu), skipped
        self.save()

    def save(self) -> None:
        with self._lock:
            try:
                core._atomic_write(self.path, json.dumps(self.data))
            except OSError:
                pass                                    # measured again at the next sample

    # ----------------------------------------------------------------- what is shown
    def hours(self) -> float:
        with self._lock:
            return round(self.data["watched"] / 3600, 1)

    def marks_for(self, events: list[dict]) -> dict[str, str]:
        """{finding key: mark} for the findings on the page."""
        with self._lock:
            keys = [e["key"] for e in events if isinstance(e.get("key"), str)]
            found = {key: self.data["alarms"].get(self._name(key)) for key in keys}
            return {key: a["mark"] for key, a in found.items() if a and a["mark"]}


def report(data: dict, processors: int | None = None) -> str:
    """The numbers in words. Holds no address, name or title."""
    processors = processors or os.cpu_count() or 1
    days = data["watched"] / 86400
    if data["watched"] < 60 or not data["samples"]:
        return "The trial has not run long enough to say anything yet."
    alarms = list(data["alarms"].values())
    loud = [a for a in alarms if a["severity"] != "info"]
    marks = {m: sum(1 for a in loud if a["mark"] == m) for m in (*MARKS, None)}
    share = 100 * data["cpu"] / data["watched"]
    mb = 1024 * 1024
    lines = [
        f"Watched for {data['watched'] / 3600:.1f} hours ({data['passes']} passes).",
        "",
        "ALERTS (critical and warning, each counted once)",
        f"  {len(loud)} in all; {marks['false']} marked false, {marks['right']} marked right, "
        f"{marks[None]} not judged",
    ]
    if days >= 1:
        lines.append(f"  false alarms a day: {marks['false'] / days:.1f} (up to "
                     f"{(marks['false'] + marks[None]) / days:.1f} if everything not judged was false)")
    else:
        lines.append("  less than a day: too short for a figure per day")
    kinds: dict[tuple[str, str], list[dict]] = {}
    for a in alarms:
        kinds.setdefault((a["severity"], a["kind"]), []).append(a)
    for (severity, kind), found in sorted(kinds.items(), key=lambda i: (i[0][0] == "info", -len(i[1]))):
        false = sum(1 for a in found if a["mark"] == "false")
        lines.append(f"  {severity:8} {kind:16} {len(found):5}  false: {false}  came back: "
                     f"{sum(a['again'] for a in found)}")
    if data["more"]:
        lines.append(f"  and {data['more']} more that did not fit the list")
    lines += ["", "LOAD",
              f"  processor: {share / processors:.2f}% of this PC ({share:.1f}% of one of its {processors} "
              "logical processors)" + ("" if data["wholeCpu"] else ", without the programs it starts"),
              f"  memory: {data['memory'] / data['samples'] / mb:.0f} MB on average, {data['memoryMost'] / mb:.0f} MB "
              "at most, without the short PowerShell runs",
              "", "WHAT IT SAW",
              f"  connections heard live {100 * data['live'] / data['watched']:.0f}% of the time; "
              f"{data['skipped']} events skipped in floods"]
    names = {"ai:nothing": "AI saw no need to act", "ai:notify": "AI said: worth a look",
             "ai:block_hour": "AI would block for an hour", "ai:block_day": "AI would block for a day",
             "ai:failed": "AI did not answer", "you:approve": "blocks you approved",
             "you:dismiss": "suggested blocks you turned down", "cx:safe": "connection groups called safe",
             "cx:unusual": "connection groups called unusual", "cx:suspicious": "connection groups called suspicious"}
    said = [f"  {text}: {data['counts'][k]}" for k, text in names.items() if data["counts"].get(k)]
    lines += ["", "THE AI", *(said or ["  it was not asked anything"])]
    return "\n".join(lines)
