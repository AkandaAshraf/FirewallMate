"""FirewallMate - perimeter dashboard.

Watches the ZeroTier interfaces on this PC and raises an alert when another
node tries to reach in: inbound connections to sensitive services, failed and
successful remote sign-ins, SMB share mounts, and exposure posture.

Run:  .venv\\Scripts\\python.exe sentinel_app.py
"""
from __future__ import annotations

from ztmon import clean_start  # noqa: F401 - before anything that loads OpenSSL or opens a socket

# isort: split
import argparse
import contextlib
import ipaddress
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import IO

from flask import Flask, jsonify, render_template, request

from ztmon import (
    __version__,
    alive,
    arrivals,
    confirm,
    core,
    etw,
    faults,
    firewall,
    flows,
    fwcheck,
    install,
    lists,
    makers,
    measure,
    mesh,
    news,
    patterns,
    plain,
    prove,
    remote,
    respond,
    statefile,
    threat,
    vpn,
    web,
)
from ztmon import block as blocker
from ztmon import open as opener
from ztmon.core import (
    LEAF_LIMIT,
    VPN_ID,
    Poller,
    append_event,
    load_allowlist,
    norm_ip,
    read_events,
    save_allowlist,
    storage_error,
    to_itself,
)
from ztmon.threat import (
    CONTROL_PORTS,
    Detector,
    _local_ips,
    classify_connection,
    clean_text,
    dynamic_port_start,
    toast,
    toast_problem,
)

app = Flask(__name__)
app.config["JSON_SORT_KEYS"] = False

detector = Detector(notify=True)
_latest_events: list[dict] = []

# The optional AI advisor runs as a separate, unelevated process and posts its
# note here. It is plain text, shown as text, and never acted on.
_advice: dict | None = None
ADVICE_MAX_CHARS = 4000
# Rows of one kind sent to the page. Thousands of connections at once would take
# it seconds to draw, every few seconds; how many were left out is always said.
ROWS_SHOWN = 300

# Questions asked on the page ("Ask AI" on a finding, or "Review everything")
# wait here until the advisor checks in, asks its AI and posts the answer.
# This process never runs an AI tool, and the only thing it ever passes the
# advisor is the name of one of the advisor's own built-in setups.
ADVISOR_PRESETS = ("agy", "claude", "claude-api", "codex", "ollama")
ADVISOR_OFF = "none"                # as good a choice as the others
SETUP_STATES = ("ready", "missing", "key", "setup")
# A Test asks the AI for real, so it is handed out once and never repeated.
TEST_SECONDS = 300
_advisor_test: dict | None = None
_unanswered: dict[str, dict] = {}   # setup -> the test of it that nobody answered
# The questions that can always be asked. Only these names go to the advisor,
# which holds the words; nothing typed on the page is ever sent to an AI.
FIXED_QUESTIONS = {"summary": "Everything on this page",
                   "ask:wrong": "Is anything wrong right now?",
                   "ask:improve": "What should I improve first?",
                   "ask:newest": "Explain the newest finding"}
OF_CONNECTIONS = "connections:"    # and then the id of a group on the card All connections
# What may stand in for which AI; nothing else has a stand-in. See BACKUPS in advisor.py.
ADVISOR_BACKUPS = {"claude-api": ("agy", "codex", "ollama"), "ollama": ("claude", "agy", "codex")}
QUESTION_LIMIT = 12
ADVISOR_FRESH_SECONDS = 30        # checks in every few seconds while it runs
# Longer than any AI is given to answer: a question still "working" after this
# was dropped (the advisor stopped mid-answer) and may be asked again.
STUCK_SECONDS = 600
_questions: dict[str, dict] = {}  # id -> question, oldest first
_advisor_seen: dict = {}
_advisor_wanted: str | None = None
_advisor_backup = "none"            # wanted together with it
_advisor_chosen: tuple[str, str] | None = None      # the last choice on the page, and...
_advisor_was: tuple[str, str] | None = None         # ...what the advisor last said it uses: (AI, its stand-in)
_advisor_setup = ""                 # and which of all setups made by hand that is; "": it did not say
_ai_lock = threading.Lock()
# What the helper uses, and a choice that it has not taken yet, are also kept in the state folder. Else a restart
# would lose the choice, and nobody would hear that the AI is another one than before it.
AI_KEPT = "advisor-used.json"
_ai_kept: dict | None = None        # what that file says; None: not read yet
_ai_unread: float | None = None     # since when it cannot be read, and infinity once told
_ai_file_lock = threading.Lock()    # held also while the disk is waited for, so never taken with _ai_lock held


def _tell(title: str, text: str) -> None:
    """A Windows notification, without waiting for it: the caller may hold a lock."""
    if detector.notify:
        threat._toast_async(title, text)


def _about_the_response(kind: str, title: str, detail: str, told: Callable[[], None]) -> None:
    """The AI firewall cannot do what the owner chose. It holds its lock now, so nothing is waited for. `told` is
    called once the owner was told."""
    def tell() -> None:
        if _about_itself(kind, title, detail, {}):
            told()
    try:
        threading.Thread(target=tell, name="in any case", daemon=True).start()
    except RuntimeError:                # no thread to be had: it is on the page and in the history
        _own_event(kind, title, detail, {})
        respond.write_down(title, detail, severity="warning")


# The agentic part: the AI suggests, this program decides (see respond.py). Its
# blocks are temporary, and gone as soon as this process is.
responder = respond.Responder(tell=_tell, about=_about_the_response)


# Every connection, grouped. The events need administrator rights and are
# switched on in main(); without them the list holds what each pass finds.
programs = etw.Programs()
connections = flows.Flows(programs, tell=_tell, look=makers.Makers())
# The same events for the alerts: who came in, also between two checks.
visitors = arrivals.Arrivals(programs)
# Programs that let somebody else see and control this PC, noticed as they start.
tools = remote.RemoteTools()
visitors.remote_control = tools.tool_of
# What failed of all these, by its name on the page: the first fault, and how many since the start.
_failed_at_once: dict[str, tuple[str, int]] = {}


def _apart(who: str, tell: Callable[[], object]) -> None:
    """Do this so that a fault in it takes nothing from what comes after it. It is counted, and the page says it."""
    try:
        tell()
    except Exception as exc:
        said = faults.note(exc)
        first, times = _failed_at_once.get(who, (said, 0))
        _failed_at_once[who] = first, times + 1


def _heard(protocol: str, direction: str, pid: int, local: str, lport: int, there: str, rport: int) -> None:
    """One flow, for everybody who is told at once: the alerts first, then the card.
    A fault in one of them takes nothing from the others."""
    def visitor() -> None:
        if not proof.own_door(lport):
            visitors.add(protocol, direction, pid, local, lport, there, rport)

    def remote_control() -> None:
        if direction == "out" and tools.tool_of(pid) and _is_far(there):
            tools.connected(pid)

    for who, tell in (
            ("threat lists (at once)", lambda: hits.add(protocol, direction, pid, lport, there, rport)),
            ("detection patterns (at once)", lambda: pattern_hits.add(protocol, direction, pid, lport, there, rport)),
            ("visitors (at once)", visitor), ("remote control (at once)", remote_control),
            ("connections card", lambda: connections.add(protocol, direction, pid, local, lport, there, rport))):
        _apart(who, tell)


def _at_once_errors() -> dict[str, str]:
    """What fails between two checks, for the page. The regular check goes on without it."""
    failed = dict(_failed_at_once)
    if listener.failed:
        failed["connection events"] = listener.fault, listener.failed
    said = {who: f"failed {times} time{'s' * (times != 1)} since the start, first with {first}; "
                 "the regular check goes on" for who, (first, times) in failed.items()}
    for who, problem in (("threat lists (at once)", hits.problem), ("visitors (at once)", visitors.problem)):
        if problem:
            said[who] = f"the last look between two checks failed with {problem}"
    return said


def _is_far(address) -> bool:
    try:
        return ipaddress.ip_address(norm_ip(address)).is_global
    except ValueError:
        return False


def _with_news(snap: dict, whole: bool = False) -> dict:
    """The last check, with what was noticed since: who came in, and which remote-control programs run.
    `whole`: for the regular check. Only that compares the pattern database, which can take a second when
    it is large; a look at one thing between two checks takes what the last check found."""
    global _patterns_last
    rows, left_out = visitors.recent()
    for c in snap.get("tcp") or []:
        if threat.is_live(c) and tools.tool_of(c.get("pid")) and _is_far(c.get("remote")):
            tools.connected(c["pid"])
    view = tools.view()
    known = {pid: row["name"] for row in view["running"] for pid in row["pids"]}
    if whole:
        _patterns_last = _patterns_found(snap, known)
    return {**snap, "tcp": [_with_its_file(c) for c in snap.get("tcp") or []],
            "heard": rows, "heardLeftOut": left_out, "remoteTools": view, "listed": hits.recent(),
            "listedLifelines": _listed_lifelines(snap), "listsTooOld": threat_lists.too_old(),
            "listsNever": threat_lists.never_came(), "listsUnread": _lists_unread(),
            "programs": connections.programs(),
            "patterns": _patterns_last, "remotePids": known}


_patterns_last: dict = {}           # what the pattern database named at the last regular check


def _patterns_found(snap: dict, known: dict) -> dict:
    """What the pattern database names now. If that fails, the rule about it says so, and no other is touched."""
    try:
        return pattern_set.found(tools.programs(), snap, pattern_hits.recent(), known)
    except Exception as exc:
        return {"rows": [], "faulty": [f"all of them: {faults.note(exc)}"], "version": 0}


def _with_its_file(row: dict) -> dict:
    """A program that listens, with its file as Windows itself knows it (see novelty.file_of)."""
    pid = row.get("pid")
    if row.get("state") != "Listen" or not isinstance(pid, int) or isinstance(pid, bool) or not 0 < pid < 1 << 32:
        return row
    return {**row, "image": programs.path(pid)}


def _listed_lifelines(snap: dict) -> list[dict]:
    """This PC's routers, DNS and DHCP servers that are on a threat list, whether or not anything called them."""
    found = {}
    for address in snap.get("lifelines") or []:
        listed = threat_lists.find(str(address))
        if listed:
            remote = threat.norm_ip(address)
            found[remote] = {"remote": remote, "list": listed[0], "network": listed[1]}
    return list(found.values())


def _on_tool() -> None:
    """A remote-control program started or ended: say so now."""
    global _latest_events
    with _looking:
        _latest_events = detector.tools(_with_news(poller.snapshot), _latest_events)


# ---------------------------------------------------------- the threat lists
# Off until the owner answered the question on the page. What was chosen is kept
# here, because it is asked for every connection. This process never goes online:
# fetch_lists.py does, without administrator rights, when it is told to.
LISTS_TASK = "FirewallMate Lists"
_lists_choice: dict | None = None
_lists_choice_read = False
_port = 5055


def _lists_chosen() -> tuple[bool, str]:
    choice = _lists_choice
    return (choice["on"], choice["at"]) if choice and not trial else (False, lists.USUAL_TIME)


def _read_lists_choice() -> None:
    """Once; settings that another program holds at the start are read at the next try."""
    global _lists_choice, _lists_choice_read
    if not _lists_choice_read:
        data, readable = core.read_kept(core.SETTINGS, "the settings")
        if readable:
            _lists_choice, _lists_choice_read = core.lists_choice((data or {}).get("lists")), True


LISTS_SHUT = 60.0                           # so long nothing else holds a file, as a scanner or a backup does
_lists_shut: tuple[str, float] | None = None    # which file cannot be read, and since when one of them cannot


def _look_at_shut_lists() -> None:
    """Whoever wants a listed address not to be noticed can hold these files open. Asked right after a new try."""
    global _lists_shut
    what = ("" if trial else "settings" if not _lists_choice_read
            else "lists" if _lists_chosen()[0] and not threat_lists.readable else "")
    _lists_shut = (what, _lists_shut[1] if _lists_shut else time.monotonic()) if what else None


def _lists_unread() -> str:
    """The file that keeps the threat lists from being compared, once that is no matter of a moment: or ''."""
    shut = _lists_shut
    return shut[0] if shut and time.monotonic() - shut[1] >= LISTS_SHUT else ""


threat_lists = lists.Lists(_lists_chosen, __version__, talked_to=connections.called)
hits = lists.Hits(threat_lists.find, programs)


# ------------------------------------------------------- the detection patterns
# A signed file of data, renewed apart from the program (patterns.py). The check for a newer one is
# on until the owner switches it off; fetch_lists.py brings the file, and this side checks it.
_patterns_daily: bool | None = None         # None: not read yet


def _patterns_wanted() -> bool:
    global _patterns_daily
    if trial:
        return False
    if _patterns_daily is None:
        data, readable = core.read_kept(core.SETTINGS, "the settings")
        if not readable:
            return False                    # not now: at the next look it is known
        _patterns_daily = (data or {}).get("patternsDaily") is not False
    return _patterns_daily


pattern_set = patterns.Patterns(_patterns_wanted)


def _new_pattern_hits(who: Callable[[int], tuple[str, str]]) -> lists.Hits:
    """For the addresses that patterns name. It asks whichever set is there then."""
    return lists.Hits(lambda address: pattern_set.find(address), who,       # noqa: PLW0108
                      note=lambda ident: pattern_set.only_a_note(ident))    # noqa: PLW0108


pattern_hits = _new_pattern_hits(programs)


def _patterns_view() -> dict | None:
    """For the page. None in a trial copy, which downloads nothing."""
    return None if trial else pattern_set.view()


def _fetch_patterns(by_hand: bool = False) -> str:
    if not pattern_set.begin(by_hand):
        return "a check is going on, or was a moment ago" if pattern_set.readable else patterns.HELD
    why = _start_fetching()
    if why:
        pattern_set.give_up(why)
    return why


def _start_fetching() -> str:
    """Start the part that downloads. Returns why it could not be, or ''."""
    if core.installed():
        try:
            return "" if opener.start_task(LISTS_TASK) else (
                f"the task '{LISTS_TASK}' could not be started - run the installer again to repair it")
        except (OSError, subprocess.SubprocessError):
            return f"the task '{LISTS_TASK}' could not be started"
    if opener.elevated():
        return "a copy that is not installed downloads only when it was started without administrator rights"
    try:
        subprocess.Popen([sys.executable, "-E", "-s", str(core.ROOT / "fetch_lists.py"), "--port", str(_port)],
                         cwd=core.ROOT, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                         creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except OSError as exc:
        return f"the part that downloads could not be started ({exc.strerror or exc})"
    return ""


def _fetch_lists(by_hand: bool = False) -> str:
    if not threat_lists.begin(by_hand):
        return "a download is going on, or was a moment ago" if threat_lists.readable else patterns.HELD
    why = _start_fetching()
    if why:
        threat_lists.give_up(why)
    return why


def _keep_lists(page: bool = True) -> None:
    """Called every half minute: is it time for a download? Without the `page` nothing is fetched, since it is handed in
    there. What could not be read at the start is read again all the same, and told if it stays shut."""
    _read_lists_choice()
    if not page:
        threat_lists.due()
        _look_at_shut_lists()
        pattern_set.due()
        return
    both = threat_lists.due() and pattern_set.due() and pattern_set.begin()     # then one start brings both
    _look_at_shut_lists()
    if threat_lists.due():
        why = _fetch_lists()
        if why and both:
            pattern_set.give_up(why)
    elif not both and pattern_set.due():
        _fetch_patterns()


def _on_listed() -> None:
    """A connection with an address on a list: say so now, not at the next check."""
    global _latest_events
    with _looking:
        _latest_events = detector.listed(_with_news(poller.snapshot), _latest_events)


def _lists_view() -> dict | None:
    """For the page. None in a trial copy, which downloads nothing."""
    if trial:
        return None
    return {**threat_lists.view(), "asked": _lists_choice is not None or not _lists_choice_read,
            "known": _lists_choice_read,
            "leftOut": hits.left_out}


def _tools_view(snap: dict) -> dict:
    """For the page: what runs, and which machines are connected to it (no proof of a sign-in).

    `through` says whether somebody works on this PC through it now: "yes" with
    a connection to it, "maybe" when it reached the internet (most of them go
    through a server there, and then nobody can tell) or when it is not known.
    """
    view = tools.view()
    came, _ = visitors.recent()
    known = snap.get("ok") and not snap.get("stale") and listener.problem is None
    for row in view["running"]:
        waits = set(threat.tool_ports(snap, row["pids"]))
        row["inside"] = [] if snap.get("stale") else sorted({
            norm_ip(c.get("remote")) for c in snap.get("tcp") or []
            if threat.is_live(c) and c.get("pid") in row["pids"] and c.get("lport") in waits
            and not threat.is_loopback(c.get("remote"))})[:5]
        just_now = any(c["pid"] in row["pids"] and not threat.is_loopback(c["remote"]) for c in came)
        row["through"] = "yes" if row["inside"] else "maybe" if row["out"] or just_now or not known else ""
        del row["pids"]
    return view


THROUGH = {
    "yes": "Somebody is connected through it now. If that is you, you lose the connection, and can only undo this at "
           "the PC itself. If somebody phoned you, close it.",
    "maybe": "Somebody may be connected through it now. If that is you, you lose the connection, and can only undo "
             "this at the PC itself. If somebody phoned you, close it.",
    "": "FirewallMate closes it again whenever it starts, until you undo that on the page."}


def _through(ident: str) -> str:
    """Whether closing this tool may cut somebody off who works on this PC through it: "yes", "maybe" or ""."""
    found = {row["through"] for row in _tools_view(poller.snapshot)["running"] if row["tool"] == ident}
    return "yes" if "yes" in found else "maybe" if "maybe" in found else ""


listener = etw.Listener(_heard, connections.mine, programs=programs)
LISTEN_AGAIN_AFTER = 300.0
_listened_again = float("-inf")


def _listen_again() -> None:
    """Start the connection events again if Windows ended them or would not start them, now and then."""
    global _listened_again
    was = listener.problem
    if was in (None, "not started", "stopped", *etw.NOT_TO_BE_HAD) \
            or time.monotonic() - _listened_again < LISTEN_AGAIN_AFTER:
        return
    _listened_again = time.monotonic()
    listener.stop()
    if listener.start():
        connections.began()
    else:
        listener.problem = was                  # so that it is tried once more later


# Set by tools/trial.py only: what a trial run counts.
trial: measure.Trial | None = None
IN_TRIAL = ("this is a trial copy, which leaves Windows Firewall's rules alone - "
            "use the installed dashboard for that")


# When the findings on the page were worked out, and the finding that says
# the watch has gone blind (present only while it is).
_findings_at: float | None = None
_health_event: dict | None = None


_notifications_looked_at = float("-inf")
NOTIFICATIONS_EVERY = 3600.0


_notifications_were: str | None = None  # why Windows showed none when it was last asked, "" if it does


def _look_at_notifications() -> None:
    """Ask Windows now and then whether it would show an alert, before there is one."""
    global _notifications_looked_at
    if (detector.notify or not _silent) and time.monotonic() - _notifications_looked_at >= NOTIFICATIONS_EVERY:
        _notifications_looked_at = time.monotonic()
        threading.Thread(target=_ask_about_notifications, name="notifications", daemon=True).start()


def _ask_about_notifications() -> None:
    """Any program of the account can switch them off in Windows. That is written down, and told if it happened while
    FirewallMate ran."""
    global _notifications_were
    threat.check_notifications()
    before, _notifications_were = _notifications_were, threat.notifications_off()
    off = _notifications_were
    if not off or off == before:
        return
    title = "Windows shows no notifications from FirewallMate"
    detail = (f"{off[0].upper()}{off[1:]}. New alerts are then only on the page and in the history. If you did not do "
              "that, a program on this PC did. Switch them on again in Windows Settings, under System, Notifications.")
    if before == "":
        _about_itself("no-notifications", title, detail, {})
    else:
        respond.write_down(title, detail, severity="warning")


class _Shut:
    """Since when something cannot be used, by the looks at it. Whoever holds a file can let go of it for one look, so
    a good one between the others does not begin the time anew. It is told once, and again only after a good look and
    an hour."""
    GOOD, BAD, AGAIN = 3, 3, 3600.0     # so many good ones in a row end it; with one between, so many bad ones count

    def __init__(self, most: float) -> None:
        self._most, self._told_at = most, float("-inf")
        self._forget()

    def _forget(self) -> None:
        self._since: float | None = None
        self._bad = self._row = 0               # bad looks since then, and good ones after the last of them
        self._between = self._told = False      # whether there was a good one

    def tell_now(self, usable: bool) -> bool:
        """After each look: has the owner to be told now?"""
        now = time.monotonic()
        if usable:
            self._row, self._between = self._row + 1, True
            if self._since is None or self._told or self._row >= self.GOOD:
                self._forget()
            return False
        self._row, self._bad = 0, self._bad + 1
        if self._since is None:
            self._since = now
        if (self._told or now - self._since < self._most or now - self._told_at < self.AGAIN
                or (self._between and self._bad < self.BAD)):
            return False
        self._told, self._told_at = True, now
        return True


HISTORY_SHUT = 60.0                     # so long nothing else holds a file, as a scanner or a backup does
_history_shut: _Shut | None = None


def _look_at_history() -> None:
    """Whoever wants something not to be in the history can hold its file open."""
    global _history_shut
    _history_shut = _history_shut or _Shut(HISTORY_SHUT)
    if _history_shut.tell_now(core.history_open()):
        _about_itself("no-history", "FirewallMate cannot write its history",
                      "The disk is full, or another program holds the file. What happens now is kept in memory only, "
                      "and is lost if FirewallMate ends. If the disk has space left, restart the PC. Until the history "
                      "can be written, no change is made on the page that makes FirewallMate watch less.", {})


_trust_unread: _Shut | None = None


def _look_at_trust() -> None:
    """While it is not known who is trusted, nobody is blocked. The owner has to hear of that."""
    global _trust_unread
    _trust_unread = _trust_unread or _Shut(respond.UNREAD_TOLD)
    try:
        _trusted()
        known = True
    except TrustUnknown:
        known = False
    if _trust_unread.tell_now(known):
        _about_itself("trust-unread", "FirewallMate cannot read who is trusted",
                      "Another program holds the file, or it is damaged. Until it can be read, no temporary block "
                      "is made and none is suggested to you. Restart the PC. If that does not help, delete "
                      f"{core.ALLOWLIST} and trust again whom you trust.", {})


_choices_unread: float | None = None    # the same for what was chosen about remote-control programs


def _look_at_choices() -> None:
    """While it is not known which remote-control programs are to be kept closed, none is. The owner relies on it."""
    global _choices_unread
    now = time.monotonic()
    if tools.readable:
        _choices_unread = None
    elif _choices_unread is None:
        _choices_unread = now
    elif now - _choices_unread >= respond.UNREAD_TOLD:
        _choices_unread = float("inf")
        _about_itself("choices-unread", "FirewallMate cannot read which programs to keep closed",
                      "Another program holds the file, or it is damaged. A remote-control program that you had closed "
                      "with Stop it now can run again until the file can be read. Restart the PC. If that does not "
                      f"help, delete {tools.path} and press Stop it now again when such a program runs.", {})


_normal_unread: _Shut | None = None


def _look_at_what_is_normal() -> None:
    """While that is not known, nothing can be called new."""
    global _normal_unread
    _normal_unread = _normal_unread or _Shut(respond.UNREAD_TOLD)
    if _normal_unread.tell_now(detector.baseline.readable):
        _about_itself("normal-unread", "FirewallMate cannot read what is normal on this PC",
                      "Another program holds the file, or it is damaged. Until it can be read, you are not told of "
                      "programs that accept connections for the first time and of visitors who were never here before. "
                      "Those that are still there then are told as soon as it can be read. Restart the PC. If that "
                      f"does not help, delete {detector.baseline.path}: FirewallMate then learns for three days again.",
                      {})


_launcher_told = float("-inf")           # when the owner was told of the setting below


def _look_at_settings() -> None:
    """One variable keeps the installer's Python from starting, and then neither the watch, nor what starts it again,
    nor the shortcut is there to say so. So it is said while this still runs."""
    global _launcher_told
    if not core.installed() or sys.prefix != sys.base_prefix:       # Python's own starter in .venv sets it anew
        return
    if not core.account_sets("__PYVENV_LAUNCHER__"):
        _launcher_told = float("-inf")
        _own_events.pop("start-setting", None)
    elif time.monotonic() - _launcher_told >= OWN_FOR:
        _launcher_told = time.monotonic()
        _about_itself("start-setting", "A setting can keep FirewallMate from starting again",
                      "The variable __PYVENV_LAUNCHER__ was set for your Windows account. Python goes by it, and "
                      "FirewallMate needs Python: it may not start again, and nothing would tell you. Search in "
                      "Windows for \"Edit environment variables for your account\", delete this variable, and find "
                      "out which program set it. If it is not listed there, sign out of Windows once. FirewallMate "
                      "goes on watching meanwhile.", {})


# The regular check and the look for somebody who just came in take turns.
_looking = threading.Lock()


def _on_snapshot(snap: dict) -> None:
    with _looking:
        _look(snap)
    if snap.get("ok"):
        connections.look_at_files()     # when that turn is over: a slow file must not hold up the alerts at once


def _on_arrival() -> None:
    """Somebody came in since the last check: judge that now, not at the next one."""
    global _latest_events
    with _looking:
        snap = poller.snapshot
        if not snap.get("ok"):
            return                      # what this PC looks like is not known yet; the first check takes it in
        _latest_events = detector.arrived(_with_news(snap), _latest_events)
        responder.consider(_latest_events, _refusal(snap))


def _look(snap: dict) -> None:
    global _latest_events, _findings_at
    if not snap.get("ok"):
        # A failed pass says nothing about the machine. Keep showing the last
        # findings (the page marks them stale) instead of an all-clear that
        # one slow or blocked collector run would otherwise produce.
        # Whether the owner can be told, and it can be written down, is asked all the same.
        _look_at_notifications()
        _apart("the history", _look_at_history)
        return
    def compare(met: lists.Hits) -> None:
        listening, temporary = detector.listeners(snap), threat.dynamic_port_start(snap)
        met.snapshot(snap, lambda row: listening.take(row, temporary))
    _apart("visitors (at once)", lambda: visitors.learn(snap))
    _apart("threat lists (open connections)", lambda: compare(hits))
    _apart("detection patterns (open connections)", lambda: compare(pattern_hits))
    _latest_events = detector.analyse({**_with_news(snap, whole=True), "visits": visitors.visits()})
    if detector.said_expired and pattern_set.told(detector.said_expired):   # only when it really was shown
        detector.said_expired = 0       # once for each version, also after a restart
    _findings_at = time.time()
    if blind := [e for e in _latest_events if e.get("new")
                 and (e.get("kind") == "part-blind" or e.get("key") == "listed:unread")]:
        first, also = blind[0], [e["title"] for e in blind[1:]]
        _in_any_case("🚨" if first["severity"] == "critical" else "⚠️", first["title"],
                     (f"Also: {_list(also)}. " if also else "") + first["detail"], *(e["key"] for e in blind))
    responder.release(_belongs(snap), respond.place_of(snap))
    responder.consider(_latest_events, _refusal(snap))
    connections.snapshot(snap)
    listener.count_lost()
    _listen_again()
    if trial:
        trial.events(_latest_events)
    _look_at_notifications()
    _apart("the history", _look_at_history)
    _apart("the AI that is used", _look_at_the_ai)
    _apart("the trusted list", _look_at_trust)
    _apart("the choices about remote-control programs", _look_at_choices)
    _apart("the settings of the account", _look_at_settings)
    _apart("what is normal here", _look_at_what_is_normal)
    problem = toast_problem()
    if problem and detector.notify:
        # an alert nobody is shown: say so where the owner will look next
        snap.setdefault("errors", {})["notifications"] = problem


def _on_health(change: str, info: dict) -> None:
    """The poller's word that the watch went blind, or can see again."""
    def show(event: dict) -> None:
        global _health_event
        _health_event = event if change == "blind" else None
        if change == "blind":
            _in_any_case("🚨", event["title"], event["detail"], change)
        elif not (detector.notify or _silent):      # switched off on the page: see _about_itself
            threat._toast_async(f"✅ {event['title']}", event["detail"])
    detector.health(change, info, show)


# A collector pass takes many seconds and FirewallMate runs all day, so it rests
# after each: 20 seconds, unless the owner chose otherwise on the page.
# The firewall rules are read about every 30 minutes. That reads every inbound
# rule and its filters, which can take a minute or more on a busy machine, and
# rules change when you install software, not minute to minute.
poller = Poller(interval=core.check_after, lookback_minutes=1440, on_snapshot=_on_snapshot,
                firewall_rules_seconds=1800, on_health=_on_health)


_beside_the_test = (False, "")          # the first firewall, by the look that the block test began with


def _not_for_the_test(ip: str) -> str:
    global _beside_the_test
    snap = poller.snapshot
    _beside_the_test = fwcheck.first_layer(snap)
    return _refusal(snap)(ip) or prove.on_this_pc(ip, snap)


def _tested(held: bool) -> None:
    # The look can grow old while the test runs, and then it no longer says which firewall is in charge
    responder.tested(held, _beside_the_test if _beside_the_test[0] else fwcheck.first_layer(poller.snapshot))


# The test that shows whether a block holds on this PC. Started by a click only.
proof = prove.Proof(responder.blocks, _not_for_the_test, _tested)


def _list(words: list[str], most: int = 3) -> str:
    shown = words[:most]
    if len(words) > most:
        return f"{', '.join(shown)} and {len(words) - most} more"
    return " and ".join(filter(None, (", ".join(shown[:-1]), shown[-1])))


FIRST_LOOK_FAILED = "The first look at this PC failed"


def _shown(events: list[dict]) -> list[dict]:
    """The findings for the page. Where they are too many, what the pattern database found makes room first."""
    if len(events) <= ROWS_SHOWN:
        return events
    room = ROWS_SHOWN - sum(1 for e in events if e.get("kind") != "pattern")
    kept = []
    for event in events:
        if event.get("kind") == "pattern":
            room -= 1
            if room < 0:
                continue
        kept.append(event)
    return kept[:ROWS_SHOWN]


def _threat_level(events: list[dict], unchecked: list[str] | None = None, stale: bool = False) -> tuple[str, str]:
    """The verdict at the top of the page. It is only green when everything was looked at just now."""
    if any(e.get("kind") == "sentinel-blind" and e["severity"] == "critical" for e in events):
        return "critical", "FirewallMate cannot see right now"
    if any(e["severity"] == "critical" for e in events):
        return "critical", "Something needs your attention now"
    if any(e["severity"] == "warning" and e.get("kind") != "pattern" for e in events):
        return "warning", "Something is worth a look"
    if unchecked:               # said before what the pattern database found: that is somebody else's word
        return "warning", f"Could not check {_list(unchecked)}"
    if any(e["severity"] == "warning" for e in events):
        return "warning", "Something is worth a look"
    if stale:
        return "warning", "The last look at this PC failed"
    if any(e["severity"] == "info" for e in events):
        return "info", "Only notes, nothing urgent"
    return "clear", "Nothing needs your attention"


# "This was me": sign-ins the owner knows. Only these kinds can be hidden, and
# only until the same thing happens again or gets worse. Hiding changes the page
# and nothing else: the history, the notifications and the AI firewall go on.
SIGN_INS = ("remote-logon", "failed-logon")
HIDEABLE = (*SIGN_INS, "not-watched", "pressed", "ai-changed")      # those of FirewallMate itself only after a yes


def _mark(event: dict) -> dict | None:
    """What a finding rests on now: its newest log entry, and how bad it is."""
    if event.get("kind") not in HIDEABLE:
        return None
    if event.get("mark") is None:
        return None
    return {"mark": event["mark"], "rank": threat.SEVERITY_RANK.get(event["severity"], 0)}


def _hide_as(mark: dict | None) -> str:
    """The mark as the page sends it back, so that a click hides what was shown and nothing newer."""
    return f"{mark['mark']}|{mark['rank']}" if mark else ""


def _in_any_case(mark: str, title: str, detail: str, *kinds: str) -> None:
    """For what the detector says about FirewallMate itself. It notifies of that like of anything else: only if that is
    switched on here, and without a word on whether Windows showed it. This does the rest, and keeps nobody waiting."""
    def tell() -> None:
        if not (threat.check_notifications() if detector.notify else toast(f"{mark} {title}", detail)):
            _in_a_window(title, detail, *kinds)
    if not _silent:
        with contextlib.suppress(RuntimeError):         # no thread to be had: it is on the page and in the history
            threading.Thread(target=tell, name="in any case", daemon=True).start()


_own_events: dict[str, dict] = {}       # what is wrong with FirewallMate itself, by kind
OWN_FOR = 24 * 3600.0                   # how long the page shows it, unless it is so for longer
_silent = True                          # until main() has read its options


def _own_event(kind: str, title: str, detail: str, meta: dict) -> dict:
    """Put it on the page, in the place of an earlier one of its kind."""
    event = {"key": ":".join([kind, *map(str, meta.values())]), "severity": "warning", "kind": kind, "title": title,
             "detail": detail, "source": None, "meta": meta, "mark": int(time.time()),
             "ts": datetime.now(timezone.utc).astimezone().isoformat(), "new": True}
    _own_events[kind] = event
    return event


def _about_itself(kind: str, title: str, detail: str, meta: dict) -> bool:
    """Something is wrong with FirewallMate itself. That is notified also where the notifications are switched off:
    a program that wants to show a false page, or to end the watch, would switch them off first.

    Returns whether it was shown or written down. Else it is only on the page, until FirewallMate ends."""
    print(f"FirewallMate: {title}. {detail}", flush=True)
    event = _own_event(kind, title, detail, meta)
    told = not _silent and toast(f"⚠️ {title}", detail)
    if not _silent and not told:
        _in_a_window(title, detail, kind)
    with contextlib.suppress(OSError):      # written last: a disk that does not answer must not keep the alert back
        append_event(event)
        told = True
    return told


_in_window: dict[str, float] = {}       # which kind was last told in a window, and when


def _in_a_window(title: str, detail: str, *kinds: str) -> None:
    """Windows shows no notification. Each kind is then told once a day in a window that waits for an OK. One window
    can tell of more than one: it comes if there is a new one among them."""
    now = time.monotonic()
    if all(now - _in_window.get(kind, float("-inf")) < OWN_FOR for kind in kinds):
        return
    _in_window.update(dict.fromkeys(kinds, now))
    text = (f"{title}.\n\n{detail}\n\nThis is a window because Windows shows no notifications from FirewallMate. "
            f"It is from {time.strftime('%d %B, %H:%M')}.")
    with contextlib.suppress(RuntimeError):             # no thread to be had: it is on the page and in the history
        threading.Thread(target=_until_read, args=(text, kinds), name="told", daemon=True).start()


WINDOW_AGAIN = 60.0


def _until_read(text: str, kinds: tuple[str, ...]) -> None:
    """One that was typed away, or that closed itself, told nobody: it comes again. Until then it is the only one for
    these kinds."""
    while not confirm.tell("FirewallMate", text, OWN_FOR / 2) and confirm.possible():
        time.sleep(WINDOW_AGAIN)
        _in_window.update(dict.fromkeys(kinds, time.monotonic()))


def _on_page() -> list[dict]:
    """The findings of now, first what is wrong with FirewallMate itself."""
    since = time.time() - OWN_FOR
    return [*(e for e in list(_own_events.values()) if e["mark"] > since), *_latest_events]


def _split_hidden(events: list[dict]) -> tuple[list[dict], list[dict]]:
    """(findings to show, findings the owner hid)."""
    hidden = core.load_settings()["hidden"]
    shown: list[dict] = []
    away: list[dict] = []
    for event in events:
        now, then = _mark(event), hidden.get(event.get("key") or "")
        same = bool(now and then and now["mark"] == then.get("mark")
                    and isinstance(then.get("rank"), int) and now["rank"] <= then["rank"])
        (away if same else shown).append({**event, "hideable": now is not None, "hideAs": _hide_as(now)})
    return shown, away


def _summarise_zt(snap: dict) -> dict:
    zt = snap.get("zt") or {}
    ifaces = {i.get("nwid"): i for i in (snap.get("ztInterfaces") or []) if i.get("nwid")}
    nets = []
    for n in zt.get("networks") or []:
        nwid = n.get("nwid")
        iface = ifaces.get(nwid, {})
        nets.append({
            "nwid": nwid,
            "name": n.get("name") or "(unnamed)",
            "status": n.get("status"),
            "type": n.get("type"),
            "ips": [str(a).split("/")[0] for a in (n.get("assignedAddresses") or [])],
            "cidrs": [str(a) for a in (n.get("assignedAddresses") or [])],
            "routes": n.get("routes") or [],
            "adapterStatus": iface.get("status"),
            "allowDefault": n.get("allowDefault"),
            "allowGlobal": n.get("allowGlobal"),
            "bridge": n.get("bridge"),
        })
    # If the API is unavailable fall back to adapter enumeration.
    if not nets:
        for i in snap.get("ztInterfaces") or []:
            nets.append({
                "nwid": i.get("nwid"), "name": "(ZeroTier API unavailable)",
                "status": None, "type": None, "ips": i.get("ips") or [],
                "routes": [], "adapterStatus": i.get("status"),
                "allowDefault": None, "allowGlobal": None, "bridge": None,
            })
    # A ZeroTier network id embeds its controller's node id as the first 10 hex
    # digits, so those "peers" are infrastructure rather than someone's machine.
    controllers = {(n.get("nwid") or "")[:10]: n.get("nwid") for n in nets if n.get("nwid")}
    peers = []
    for p in zt.get("peers") or []:
        if p.get("role") == "PLANET":
            continue
        row = dict(p)
        row["controllerFor"] = controllers.get(p.get("address"))
        peers.append(row)
    peers.sort(key=lambda p: (bool(p["controllerFor"]), not p.get("pathActive"),
                              str(p.get("address") or "")))
    return {
        "ok": bool(zt.get("ok")),
        "installed": zt.get("installed") is not False or bool(nets),
        "stopped": zt.get("stopped") is True and not nets,
        "address": zt.get("address"),
        "online": zt.get("online"),
        "version": zt.get("version"),
        "networks": nets,
        "peers": peers,
        "peerCount": sum(1 for p in peers if not p["controllerFor"]),
        "directPeers": sum(1 for p in peers if p.get("pathActive") and not p["controllerFor"]),
    }


def _live_connections(snap: dict) -> list[dict]:
    """Every live connection with another machine, tagged with the door it
    used (`via`) and who opened it (`direction`)."""
    mine = _local_ips(snap)
    # a port whose listener was seen a moment ago still counts as listened on
    listening = detector.listeners(snap)
    classes = vpn.interface_classes(snap)
    dynamic_start, desktop = dynamic_port_start(snap), threat.desktop_ports(snap)
    rows = []
    for c in snap.get("tcp") or []:
        # Only live sessions are connections. Windows also reports per-interface
        # NetBT sockets with a blank state and 0.0.0.0:0 as the "remote"; none
        # of those is a peer.
        if not threat.is_live(c) or to_itself(norm_ip(c.get("local")), norm_ip(c.get("remote")), mine):
            continue
        rows.append(dict(c, **classify_connection(c, listening, classes, dynamic_start),
                         control=threat.service_at(c.get("lport"), c.get("proc"), desktop)[1]))
    # inbound first: that is what the operator needs to see
    rows.sort(key=lambda c: (c["direction"] != "inbound", str(c.get("remote") or ""),
                             c["lport"] if isinstance(c.get("lport"), int) else 0))
    return rows


def _zt_connections(live: list[dict]) -> list[dict]:
    """Of the live connections, those over ZeroTier, tagged inbound vs outbound.

    Outbound sessions are shown for context but never treated as intrusions.
    """
    return [c for c in live if c["via"] == "zt"]


def _inbound_elsewhere(live: list[dict]) -> list[dict]:
    """Connections reaching in through a door other than ZeroTier.

    Over another VPN, all of them. From the local network, only those to
    remote-control and administration services: the rest is neighbours being
    neighbours, and belongs on the sessions dashboard.
    """
    return [c for c in live
            if c["direction"] == "inbound"
            and (c["via"] == "vpn" or (c["via"] == "lan" and c["control"]))]


# Listing the block rules takes PowerShell about a second, and most of a minute
# on a busy PC, while the open page asks for the state every few seconds. So the
# list is read in the background, and again at once after every change.
_blocks: list[dict] = []
_blocks_at = 0.0
_blocks_known = False           # read at least once: until then an empty list says nothing
_blocks_problem = ""
_BLOCKS_TTL = 15.0
_blocks_lock = threading.Lock()
_blocks_reader: threading.Thread | None = None


def _within(at: float, seconds: float) -> bool:
    """Whether `at` is at most that long ago. A clock that was set back makes it a no, not a yes for hours."""
    return 0 <= time.time() - at <= seconds


def _read_blocks(listing: Callable[[], list[dict]]) -> None:
    """Read the permanent blocks. Called with _blocks_lock held."""
    global _blocks, _blocks_at, _blocks_known, _blocks_problem
    try:
        _blocks, _blocks_problem = listing(), ""
        _blocks_known = True
    except Exception as exc:            # keep the last known list rather than claiming nothing is blocked
        known = isinstance(exc, blocker.BlockError)
        _blocks_problem = str(exc) if known else f"unexpected error ({faults.note(exc)})"
    _blocks_at = time.time()


def _blocked_cache(force: bool = False) -> list[dict]:
    """The permanent blocks as last read; a reading that is old starts a new one.

    Nobody waits for that. If the page did, it would show nothing for as long
    as PowerShell takes, and its next requests would soon hold every thread the
    server has. After a change (`force`) the new list is waited for.
    """
    global _blocks_reader
    if force:
        with _blocks_lock:
            _read_blocks(blocker.list_blocks)
    elif not _within(_blocks_at, _BLOCKS_TTL) and _blocks_lock.acquire(blocking=False):
        listing = blocker.list_blocks

        def read() -> None:
            try:
                _read_blocks(listing)
            finally:
                _blocks_lock.release()
        try:
            _blocks_reader = threading.Thread(target=read, name="block-rules", daemon=True)
            _blocks_reader.start()
        except RuntimeError:            # no thread to be had: try again at the next request
            _blocks_lock.release()
    return _blocks


def _protected_ips() -> set[str]:
    """Addresses the block action must refuse: every one this machine owns."""
    return _local_ips(poller.snapshot)


class TrustUnknown(Exception):
    """Who is trusted could not be read, which is not the same as nobody."""


# One change to the trusted list at a time: each one reads it, then writes it.
_trust_lock = threading.Lock()


def _state_file(path: Path, what: str) -> dict:
    """A state file that must be understood, or known not to exist yet."""
    try:
        data = plain.loads(statefile.read_text(path))
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        data = None
    if not isinstance(data, dict):
        raise TrustUnknown(f"{what} ({path.name}) could not be read")
    return data


def _trusted() -> set[str]:
    """Every trusted address, and those the owner confirmed for a trusted account.

    Not every address such an account signs in from: one sign-in with a stolen
    password must not protect the thief.

    load_allowlist() answers "nobody" for a file it cannot read. That is right
    for alerts, which then all come; it is wrong for deciding what to block.
    """
    allow = _state_file(core.ALLOWLIST, "the trusted list")
    ips, users, own = allow.get("ips", []), allow.get("users", []), allow.get("own", [])
    if not isinstance(ips, list) or not isinstance(users, list) or not isinstance(own, list):
        raise TrustUnknown(f"the trusted list ({core.ALLOWLIST.name}) could not be read")
    names = {u.strip().lower() for u in users if isinstance(u, str)}
    pairs = [entry.rpartition("|") for entry in own if isinstance(entry, str)]
    return ({norm_ip(ip) for ip in ips if isinstance(ip, str)}
            | {norm_ip(ip) for account, _, ip in pairs if account.strip().lower() in names})


def _account_addresses(allow: dict) -> list[dict]:
    """Where the trusted accounts signed in from, which of those the owner confirmed, and which are not told though
    they did not."""
    names = {u.lower() for u in allow["users"]}
    if not names:
        return []
    known = threat.KnownSources(allow["own"])
    found = {(account, ip) for account, sources in known.accounts.items() for ip in sources} | known.own
    return [{"account": account, "ip": ip, "yours": (account, ip) in known.own, "quiet": known.quiet(account, ip)}
            for account, ip in sorted(found) if account in names and _is_ip(ip) and ip not in allow["ips"]]


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def _refusal(snap: dict):
    """The guard for temporary blocks: ip -> why it must not be blocked, or ''."""
    mine = _local_ips(snap)
    try:
        trusted = _trusted()
    except TrustUnknown as exc:
        unknown = f"{exc}, and it might be trusted"
        return lambda ip: respond.refusal(ip, snap, set(), mine) or unknown
    return lambda ip: respond.refusal(ip, snap, trusted, mine)


def _belongs(snap: dict):
    """ip -> what it is known to be that must not stay blocked, or ''."""
    mine = _local_ips(snap)
    try:
        trusted = _trusted()
    except TrustUnknown:
        trusted = set()         # not known to be trusted: the block stays until it runs out
    return lambda ip: respond.belongs(ip, snap, trusted, mine)


def _with_conflicts(blocked: list[dict], snap: dict) -> list[dict]:
    """The lasting blocks, and for each one on an address of ours, what that is.

    Those rules are the owner's, so none is removed here; the page says it.
    """
    belonging = _belongs(snap)
    return [{**row, "conflict": belonging(str(row.get("ip"))) if row.get("enabled") else ""} for row in blocked]


# Until the collector has answered once, the list above is empty and nothing
# would stop this PC's own address being blocked or trusted.
NOT_READY = ("still starting up: this PC's own addresses are not known yet, "
             "so nothing can be blocked or trusted by address - try again in a moment")


def _own_addresses_known() -> bool:
    """Has a good collector pass told us which addresses are this PC's?"""
    return bool(poller.snapshot.get("ok"))


def _json_body() -> dict:
    try:
        body = request.get_json(silent=True)
    except RecursionError:              # brackets inside brackets, thousands deep: no form either
        return {}
    return body if isinstance(body, dict) else {}


def _text(value, limit: int) -> str:
    """A request field as a bounded, printable string ('' if it is not text)."""
    return clean_text(value, limit) if isinstance(value, str) else ""


@app.route("/")
def index():
    return render_template("sentinel.html", version=__version__, news=news.of(__version__))


@app.route("/api/state")
def api_state():
    snap = poller.snapshot
    events, hidden = _split_hidden(_on_page())
    no_lists = request.args.get("without") == "lists"      # for a question whose answer can block somebody
    if no_lists:
        # and so are the pattern database's: both are what somebody else wrote
        events, hidden = ([e for e in part if e["kind"] not in ("listed", "pattern")] for part in (events, hidden))
    if _health_event and snap.get("blind"):
        events.insert(0, _health_event)     # nothing below it is current
    starting = not snap.get("ok") and not snap.get("pollCount") and not snap.get("blind")
    unchecked = [] if starting else fwcheck.unchecked(snap)
    allowlist = load_allowlist()
    errors = {**(snap.get("errors") or {}), **_at_once_errors()}
    if detector.notify and (unshown := toast_problem()):    # as it is now: the last good look can be long ago
        errors["notifications"] = unshown

    def made(name: str, what: str, make: Callable, instead):
        """One odd row must not take the whole page away, and what it left out is no all-clear."""
        try:
            return make()
        except Exception as exc:
            unchecked.append(what)
            errors[name] = f"the list of {what} could not be made ({faults.note(exc)})"
            return instead
    vpns = made("vpns", "other VPNs", lambda: vpn.with_expected(vpn.detect(snap), allowlist), [])
    zt = made("zerotier", "ZeroTier networks", lambda: _summarise_zt(snap), _summarise_zt({}))
    live = made("connections", "open connections", lambda: _live_connections(snap), [])
    level, headline = _threat_level(events, unchecked, bool(snap.get("stale")))
    if not events and not snap.get("ok"):
        # nothing was found because nothing has been looked at: no all-clear
        level, headline = ("info", "Not checked yet") if starting else ("warning", FIRST_LOOK_FAILED)
    if storage_error():
        errors["storage"] = storage_error()
    try:
        _trusted()
    except TrustUnknown as exc:
        errors["trusted"] = f"{exc}, so no temporary block is made"
    blocked = _with_conflicts(_blocked_cache(), snap)
    listed = _lists_view()
    if listed and listed["on"] and not listed["running"] and not no_lists:
        unused = [f"{g['name']}: {g['problem']}" for g in listed["groups"] if not g["inUse"] and g["problem"]]
        if unused:
            errors["lists"] = "no good threat list to compare with (" + "; ".join(unused) + ")"
    if _blocks_problem:
        errors["blocks"] = f"the block rules could not be listed, so those shown can be out of date: {_blocks_problem}"
    over_zt, elsewhere = _zt_connections(live), _inbound_elsewhere(live)
    return jsonify({
        "ok": bool(snap.get("ok")),
        "starting": starting,
        "unchecked": unchecked,
        "remote": _tools_view(snap),
        "fatal": snap.get("fatal"),
        "stale": bool(snap.get("stale")),
        "staleReason": snap.get("staleReason"),
        "ts": snap.get("ts"),
        "host": snap.get("host"),
        "elevated": bool(snap.get("elevated")),
        "pollCount": snap.get("pollCount"),
        "pollDurationMs": snap.get("pollDurationMs"),
        "checkAfter": {"seconds": poller.every(), "choices": core.CHECK_AFTER, "fixed": not callable(poller.interval),
                       **poller.reached(),
                       # whether who comes in between two checks is heard, and if not, why
                       "atOnce": listener.problem is None and not visitors.problem,
                       "atOnceProblem": listener.problem or visitors.problem},
        "blind": bool(snap.get("blind")),
        "failedPasses": snap.get("failedPasses") or 0,
        "findingsAgeSeconds": (max(0, int(time.time() - _findings_at))
                               if _findings_at is not None else None),
        "errors": errors,
        "threatLevel": level,
        "headline": headline,
        "counts": {
            "critical": sum(1 for e in events if e["severity"] == "critical"),
            "warning": sum(1 for e in events if e["severity"] == "warning"),
            "info": sum(1 for e in events if e["severity"] == "info"),
        },
        "events": _shown(events),               # the most serious come first
        "eventsLeftOut": max(0, len(events) - ROWS_SHOWN),
        "zt": zt,
        "ztConnections": over_zt[:ROWS_SHOWN],
        "inboundElsewhere": elsewhere[:ROWS_SHOWN],
        "connectionsLeftOut": max(0, len(over_zt) - ROWS_SHOWN) + max(0, len(elsewhere) - ROWS_SHOWN),
        # so that the summary for an AI can call them "this-pc" (redact.py)
        "ownAddresses": sorted({norm_ip(ip) for ip in snap.get("localIps") or [] if ip}),
        "sensitivePorts": sorted(CONTROL_PORTS),
        "failedLogonCount": len(snap.get("failedLogons") or []),
        "smbSessions": snap.get("smbSessions") or [],
        "smbShares": snap.get("smbShares") or [],
        "firewall": snap.get("firewall") or [],
        "vpns": vpns,
        "allowlist": allowlist,
        "accountAddresses": _account_addresses(allowlist),
        "ztMoved": detector.mesh.moved()[:ROWS_SHOWN],
        "blocked": blocked,
        "blockedKnown": _blocks_known,
        # said for as long as it is true, not once: a block that does nothing
        # must not look like one that works
        "blockProblem": fwcheck.not_in_force(snap) if any(b.get("enabled") for b in blocked) else "",
        "hidden": hidden,
        "notify": detector.notify,
        "asksFirst": confirm.possible(),
        "version": __version__,
        "lists": listed,
        "patterns": _patterns_view(),
        "response": {**responder.view(fwcheck.first_layer(snap)), "baseline": detector.baseline.view(),
                     "lifelinesRead": snap.get("lifelinesRead") is True,
                     "test": {**proof.view(), "addresses": _test_addresses(snap)}},
        "trial": {"hours": trial.hours(), "marks": trial.marks_for(events)} if trial else None,
        "advice": _advice,
        "advisor": _advisor_view(),
        "questions": _questions_view(),
    })


def _test_addresses(snap: dict) -> list[str]:
    """This PC's addresses that another device could open the test page on."""
    found = []
    for text in sorted({norm_ip(ip) for ip in snap.get("localIps") or []}):
        try:
            addr = ipaddress.ip_address(text)
        except ValueError:
            continue
        if addr.version == 4 and addr.is_private and not addr.is_loopback and not addr.is_link_local:
            found.append(text)
    return found


@app.route("/api/trial/mark", methods=["POST"])
def api_trial_mark():
    """In a trial run: the owner says whether an alert was right or a false alarm."""
    body = _json_body()
    if trial is None:
        return jsonify({"ok": False, "error": "this is not a trial run"}), 404
    try:
        trial.mark(body.get("key"), body.get("mark"))
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    return jsonify({"ok": True})


def _stamp() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


def _advisor_view() -> dict:
    with _ai_lock:
        seen = dict(_advisor_seen)
        wanted = _advisor_wanted
        open_test = _test_now()
        testing = open_test["preset"] if open_test else None
        # a test nobody answered counts until a newer one did: not the good result from before it
        choices = [{**row, "test": lost} if (lost := _unanswered.get(row["name"]))
                   and (row.get("test") or {"at": 0})["at"] <= lost["at"] else row for row in seen.get("choices") or []]
    at = seen.get("at")
    return {
        "running": isinstance(at, float) and _within(at, ADVISOR_FRESH_SECONDS),
        "everSeen": isinstance(at, float),
        "enabled": seen.get("enabled") is True,
        "preset": seen.get("preset"),
        "provider": seen.get("provider"),
        "error": seen.get("error"),
        "wanted": wanted,
        "backup": seen.get("backup"),
        "backupFor": seen.get("backupFor"),
        "standin": seen.get("standin"),
        "spend": seen.get("spend"),
        "choices": choices,
        "testing": testing,
        "commands": {"key": core.helper_command("--set-key"), "limits": core.helper_command("--limits", "5", "150"),
                     "forget": core.helper_command("--forget-key"), "preview": core.helper_command("--preview")},
    }


def _test_now() -> dict | None:
    """The Test that is still open, if any. Called with _ai_lock held."""
    global _advisor_test
    if _advisor_test and not _within(_advisor_test["at"], TEST_SECONDS):
        _unanswered[_advisor_test["preset"]] = {
            "ok": False, "at": int(time.time()), "error": f"no answer came within {TEST_SECONDS // 60} minutes"}
        _advisor_test = None
    return _advisor_test


def _setup_rows(value) -> list[dict]:
    """What the advisor says about each built-in setup, bounded; anything else is left out."""
    rows = []
    for row in value[:20] if isinstance(value, list) else []:
        if not isinstance(row, dict) or row.get("name") not in ADVISOR_PRESETS or row.get("state") not in SETUP_STATES:
            continue
        test = row.get("test")
        if not (isinstance(test, dict) and isinstance(test.get("ok"), bool) and type(test.get("at")) is int):
            test = None
        rows.append({"name": row["name"], "state": row["state"], "why": _text(row.get("why"), 300),
                     "test": test and {"ok": test["ok"], "at": test["at"], "error": _text(test.get("error"), 300)}})
    return rows


def _ai_on(view: dict) -> bool:
    """Whether a question asked now would find somebody to answer it."""
    return bool(view["running"] and (view["wanted"] or ("" if view["enabled"] else ADVISOR_OFF)) != ADVISOR_OFF)


def _questions_view() -> list[dict]:
    fields = ("id", "key", "title", "state", "asked", "answered", "text", "provider", "error")
    helper = _advisor_view()
    with _ai_lock:
        for q in _questions.values():
            waited = time.time() - q["since"]
            if q["state"] == "waiting" and waited > ADVISOR_FRESH_SECONDS and not _ai_on(helper):
                q.update(state="failed", answered=_stamp(), error="the AI helper stopped or was switched off "
                         "before it took this question")
            elif q["state"] == "working" and waited > STUCK_SECONDS:
                q.update(state="failed", answered=_stamp(), error="the AI helper stopped before it answered")
        return [{f: q.get(f) for f in fields} for q in _questions.values()]


CUT_SHORT = "…\n(The answer was longer than this. The rest is not shown.)"


def _plain(text: str, limit: int) -> str:
    """Untrusted multi-line text, kept as text: printable lines, bounded. If it is cut, it says so."""
    whole = "\n".join(clean_text(line, len(line)) for line in text.splitlines())
    return whole if len(whole) <= limit else whole[:limit - len(CUT_SHORT)] + CUT_SHORT


@app.route("/api/events")
def api_events():
    try:
        limit = int(request.args.get("limit", 300))
    except (TypeError, ValueError):
        limit = 300
    # ?severity=critical,warning filters on the server, before the limit:
    # the newest alerts are returned however many notes were written since.
    wanted = {s for s in request.args.get("severity", "").split(",")
              if s in ("critical", "warning", "info")}
    unread: list[str] = []
    rows = core.dated_events(max(1, min(limit, 2000)), wanted or None, unread)
    return jsonify({"events": [{**row, "moment": moment, "mistaken": core.mistaken(row)} for moment, row in rows],
                    "unread": unread})


asker = confirm.Asker()
# Whether to close a remote-control program. To throw somebody out cannot wait until questions about other things may be
# asked again. For all programs together: else there would be as many questions as there are names.
stop_asker = confirm.Asker(beside=asker)


NO_HISTORY = ("the history cannot be written now, so nobody could see there what was changed, and nothing was. Try "
              "again. If it stays like this, free some space on the disk if it is full, else restart the PC")


def _sure(name: str, *values: object, source: str | None = None, else_do: str = ""):
    """Ask the owner at the screen (ztmon/confirm.py). None: this may be done. Else what the page is told, with
    `else_do`: how the owner can do it without FirewallMate."""
    def refused(why: str):
        return jsonify({"ok": False, "error": f"{why.rstrip('.')}. {else_do}" if else_do else why}), 409
    if not confirm.possible():
        return None
    if not core.history_open():
        return refused(NO_HISTORY)
    stop = name == "tool-stop"
    said = (stop_asker if stop else asker).ask(name, *values)
    if not said.why:                # the window can stand there for a while
        return None if core.history_open() else refused(NO_HISTORY)
    if said.what:                   # else no window was shown, and a program could fill the history this way
        nobody = said.what == confirm.SILENCE
        respond.write_down(f"Asked, not confirmed: {said.ask}",
                           "A button on the page asked for this. " + (
                               "Nobody answered in FirewallMate's window. If you pressed nothing, a program on this PC "
                               "did." if nobody else "It was not confirmed in FirewallMate's window.")
                           + " Nothing was changed.", source, "warning" if nobody else "info")
    if said.enough:
        _about_itself("pressed", "Something may be pressing FirewallMate's buttons",
                      f"FirewallMate asked {confirm.TRIES} times whether to change something, and got no yes. The last "
                      f"question was: {said.ask} If that was not you, a program that runs under your account did it. "
                      "Think of what was started or opened shortly before. Nothing was changed, and for "
                      f"{int(confirm.PAUSE // 60)} minutes " + (
                          f"whether to close a remote-control program is not asked again. {else_do}" if stop else
                          "nothing is asked but whether to close a remote-control program."), {})
    return refused(said.why)


class _Changed(Exception):
    """What is saved is not what it was when it was decided that no question is needed."""


def _choose(asked: bool, less: Callable[[dict], bool], **new: object):
    """Save a choice of the owner. If `less`, FirewallMate watches less with it than with what is saved now, and then it
    is only done if it was asked. None: saved. Else what the page is told."""
    def change(data: dict) -> None:
        if not asked and less(data):
            raise _Changed
        data.update(new)
    try:
        core.change_settings(change)
    except _Changed:
        return jsonify({"ok": False, "error": respond.CHANGED}), 409
    except OSError as exc:
        return jsonify({"ok": False, "error": f"could not be saved: {exc.strerror or 'disk error'}"}), 500
    return None


def _done(title: str, source: str | None = None) -> None:
    respond.write_down(title, "Done on the dashboard.", source)


def _signed_in_from(trusted: dict) -> set[str]:
    return {f"{row['account']}|{row['ip']}" for row in _account_addresses(trusted)}


def _vpn_named(ident: str) -> str:
    """As the page names it. One that is not here now, or cannot be listed, has its id only."""
    with contextlib.suppress(Exception):        # the page says that the list could not be made
        for row in vpn.detect(poller.snapshot):
            if row["id"] == ident:
                return f"{row['product']} ({row['name']})" if row["name"] != row["product"] else row["product"]
    return ident


@app.route("/api/allowlist", methods=["POST"])
def api_allowlist():
    body = _json_body()
    action = body.get("action")
    bucket = body.get("bucket")
    value = _text(body.get("value"), 128)
    if bucket not in ("ips", "users", "vpns", "own") or action not in ("add", "remove") or not value:
        return jsonify({"ok": False, "error": "bad request"}), 400
    if bucket == "vpns" and not VPN_ID.fullmatch(str(body.get("value"))):
        # Only ids of the shape vpn.detect() produces, exactly as sent: an id
        # is never repaired into shape. Names never go in here.
        return jsonify({"ok": False, "error": "that is not a VPN this dashboard listed"}), 400
    if bucket == "ips":
        try:
            ipaddress.ip_address(value.split("%")[0])
        except ValueError:
            return jsonify({"ok": False, "error": "that is not a valid IP address"}), 400
        value = norm_ip(value)
        if action == "add" and not _own_addresses_known():
            return jsonify({"ok": False, "error": NOT_READY}), 409
        if action == "add" and value in _protected_ips():
            return jsonify({"ok": False, "error":
                            f"{value} is this PC's own address; it never raises an alert"}), 400
    trusted, looked_at = load_allowlist(), poller.snapshot      # what the page shows, not what comes while it is asked
    address = value.rpartition("|")[2] if bucket in ("ips", "own") else ""
    devices = [(row["nwid"], row["device"]) for row in detector.mesh.moved() if row["ip"] == address]
    another = " and ".join(sorted({mesh.named(device) for _, device in devices}))   # it is trusted too, so it is named
    asked = action == "add" and value not in trusted.get(bucket, ())
    if asked:
        if bucket == "own" and value not in _signed_in_from(trusted):
            return jsonify({"ok": False, "error": "no trusted account has signed in from there"}), 400
        if no := _sure(f"trust-{bucket}{'-device' if another else ''}", *(
                (value.rpartition("|")[0], address) if bucket == "own" else
                (_vpn_named(value),) if bucket == "vpns" else (value,)), *([another] if another else [])):
            return no

    with _trust_lock, threat.SOURCES_LOCK:
        try:
            _state_file(core.ALLOWLIST, "the trusted list")
        except TrustUnknown as exc:
            # Saving now would replace the whole list with this one entry
            return jsonify({"ok": False, "error":
                            f"{exc}, so it was not changed. Try again; if it stays like this, "
                            f"repair or delete {core.ALLOWLIST}"}), 409
        data = load_allowlist()
        if "cannot read the trusted list" in (storage_error() or ""):      # busy since the line above
            return jsonify({"ok": False, "error": "the trusted list could not be read, so it was not changed"}), 409
        if bucket == "own" and action == "add" and value not in _signed_in_from(data):
            return jsonify({"ok": False, "error": "no trusted account has signed in from there"}), 400
        items = data.setdefault(bucket, [])
        newly = action == "add" and value not in items
        if newly:
            if not asked:               # it was there a moment ago, and does not come back without the question
                return jsonify({"ok": False, "error": respond.CHANGED}), 409
            if len(items) >= 500:
                return jsonify({"ok": False, "error": "the allowlist is full"}), 400
            items.append(value)
        gone = action == "remove" and value in items
        if gone:
            items.remove(value)
        if action == "remove" and bucket == "own":
            # First of all, or it could stay a quiet one while the page says that it is not trusted any more
            was_quiet = threat.not_yours(value.rpartition("|")[0], address, gone)
            if was_quiet is None:
                return jsonify({"ok": False, "error":
                                "where trusted accounts signed in from could not be read or saved, so nothing was "
                                "changed. Try again; if it stays like this, delete "
                                f"{core.DATA / 'trusted_sources.json'}"}), 409
            gone = gone or was_quiet
        if bucket == "users":           # what was confirmed for an account goes with it
            names = {u.lower() for u in data["users"]}
            data["own"] = [entry for entry in data["own"] if entry.rpartition("|")[0].lower() in names]
        try:
            save_allowlist(data)
        except OSError as exc:
            return jsonify({"ok": False, "error":
                            f"the trusted list could not be saved: {exc.strerror or exc.__class__.__name__}"}), 500
        if newly:                       # the device that was there when it was asked is the one that is trusted
            for network, device in devices:
                detector.mesh.accept(address, network, device)
        if bucket == "users" and newly:
            # Where it is signed in from now is what the owner is looking at. Only with the yes: said again for an
            # account that is trusted already, it would make the address of a thief a quiet one.
            threat.remember_sources(value, looked_at)
    # Allowlisting should take effect immediately, not after the entry ages out.
    # Only for this entry: every other finding on the page was already reported.
    with _looking:                      # a look that goes on now would put back what it began with
        if newly or gone or _may_remind():      # where nothing changed this only reminds
            detector.forget(value)
    if newly or gone:
        named = {"ips": value, "users": value, "vpns": _vpn_named(value), "own": value.replace("|", " from ")}[bucket]
        _done(f"{'Trusted' if newly else 'No longer trusted'}: {named}"
              + (f", now the ZeroTier {another}" if newly and another else ""), value if bucket == "ips" else None)
    warning = ""
    if action == "add" and bucket in ("ips", "own"):
        # a temporary block ends with the trust, not in an hour
        responder.release(_belongs(poller.snapshot), respond.place_of(poller.snapshot))
        if any(row["conflict"] for row in _with_conflicts(_blocks, poller.snapshot) if norm_ip(row["ip"]) == address):
            warning = (f"{address} is still blocked by a lasting block. Trusting it does not remove that: "
                       "do it in the card of blocks that stay until you undo them, if you want to let it in.")
    return jsonify({"ok": True, "allowlist": load_allowlist(), "warning": warning})


@app.route("/api/blocks")
def api_blocks():
    if _blocks_lock.acquire(blocking=False):        # one reading at a time, and nobody waits in line for it
        try:
            _read_blocks(blocker.list_blocks)
        finally:
            _blocks_lock.release()
    return jsonify({"ok": True, "blocked": _blocks, "known": _blocks_known, "problem": _blocks_problem})


STILL_ANOTHER = "Lasting block on {} undone, but another rule may still block it"


@app.route("/api/block", methods=["POST"])
def api_block():
    """Add or remove a Windows Firewall inbound block for one address.

    Only ever invoked by an explicit click in the dashboard. What FirewallMate
    may do by itself is in respond.py: temporary blocks, never these rules.
    """
    body = _json_body()
    action = body.get("action")
    ip = body.get("ip")
    if action not in ("block", "unblock"):
        return jsonify({"ok": False, "error": "action must be 'block' or 'unblock'"}), 400
    if trial:
        return jsonify({"ok": False, "error": IN_TRIAL}), 409
    try:
        if action == "block":
            blocker.validate(ip)          # a malformed address is refused as such
            if not _own_addresses_known():
                return jsonify({"ok": False, "error": NOT_READY}), 409
            snap = poller.snapshot
            if respond.out_of_date(snap):
                return jsonify({"ok": False, "error": "the last look at this PC failed, so its router may be another "
                                f"one by now, and {norm_ip(ip)} might be it: without it this PC could lose its "
                                "network. Nothing was blocked. Try again in a minute."}), 409
            if snap.get("lifelinesRead") is not True:
                return jsonify({"ok": False, "error": "this PC's router and DNS servers could not be read, and "
                                f"{norm_ip(ip)} might be one of them: without it this PC could lose its network. "
                                "Nothing was blocked. Try again in a minute."}), 409
            if norm_ip(ip) in {norm_ip(a) for a in snap.get("lifelines") or []}:
                if body.get("anyway") is not True:
                    return jsonify({"ok": False, "ask": "lifeline", "error": f"{norm_ip(ip)} is this PC's router, DNS "
                                    "or DHCP server, and without it this PC could lose its network. Nothing was "
                                    "blocked."}), 400
                if no := _sure("lifeline", norm_ip(ip), source=norm_ip(ip)):
                    return no
            # Every account on this PC can read a rule, so the finding's title, which can name an account, stays out.
            res = blocker.block(ip, protected=_protected_ips())
        else:
            # Whatever the list says: just after a start it is empty, and somebody may have changed a rule's address.
            address = blocker.validate(ip)
            if no := _sure("unblock", address, source=address):
                return no
            res = blocker.unblock(ip)
    except blocker.BlockError as exc:
        blocked = _blocked_cache(force=True)        # part of it may have been done
        if exc.removed:
            respond.write_down(STILL_ANOTHER.format(address), "Done on the dashboard.", address)
        if not exc.uncertain:
            return jsonify({"ok": False, "error": str(exc)}), 400
        address = blocker.validate(ip)
        if _blocks_problem:
            respond.write_down(f"Not known whether the lasting block on {address} was "
                               + ("made" if action == "block" else "undone"),
                               "Asked for on the dashboard. Windows did not answer in time, and its block rules could "
                               "not be read after that.", address)
            return jsonify({"ok": False, "uncertain": True, "error": "Windows did not answer in time, and its block "
                            "rules could not be read after that, so it is not known whether this was done. Look at "
                            "the card of blocked addresses again in a minute."}), 400
        if not blocker.took_effect(address, action == "block", blocked):
            return jsonify({"ok": False, "error": str(exc)}), 400
        res = {"ip": address, "removed": True}      # it was done before the time was up
    else:
        blocked = _blocked_cache(force=True)
    left = blocker.still_blocked(res["ip"], blocked) if action == "unblock" and not _blocks_problem else ""
    if left:
        if res.get("removed"):
            respond.write_down(STILL_ANOTHER.format(res["ip"]), "Done on the dashboard.", res["ip"])
        return jsonify({"ok": False, "error": left}), 409
    respond.write_down(f"Block rule added for {res['ip']}, until you undo it" if action == "block"
                       else f"Lasting block on {res['ip']} undone", "Done on the dashboard.", res["ip"])
    if action == "block":
        warning = fwcheck.not_in_force(poller.snapshot)
        if warning:                             # the question about that address stays open too
            toast("⚠️ Block added, but it may not be in force", f"{res['ip']}: {warning}")
            return jsonify({"ok": True, "action": action, "ip": res["ip"], "blocked": blocked,
                            "warning": warning})
        responder.settled(res["ip"])            # no need to ask about that one any more
        # The rule was added and read back. That nothing gets past it was not tried, so it is not said.
        toast("🛡️ Block rule added", f"Windows Firewall should now stop what comes in from {res['ip']}, on every "
                                      "network, until you undo it on the dashboard. That was not tried out.")
    elif res["ip"] in responder.held_back():
        return jsonify({"ok": True, "action": action, "ip": res["ip"], "blocked": blocked,
                        "warning": f"The lasting block on {res['ip']} is undone, but a temporary block still stops it. "
                                   "To let it in now, press Unblock now in the card AI firewall."})
    return jsonify({"ok": True, "action": action, "ip": res["ip"], "blocked": blocked})


def _rule_concerns(events: list[dict]) -> tuple[dict, dict]:
    """Which current findings point at which firewall rule.

    Returns ({rule Name: [titles]}, {display name: [titles]}). An
    "inbound allowed without a request" finding names the rule exactly; an
    exposure finding quotes the display name of the rule that lets it in.
    """
    by_name: dict[str, list[str]] = {}
    by_label: dict[str, list[str]] = {}
    for e in events:
        meta = e.get("meta") or {}
        if e.get("kind") == "inbound-rule":
            for name in [meta.get("name"), *(meta.get("names") or [])]:
                if isinstance(name, str):
                    by_name.setdefault(name, []).append(e.get("title") or "")
        elif e.get("kind") == "exposure" and meta.get("reachable") == "open":
            why = str(meta.get("firewall") or "")
            for part in why.split('"')[1::2]:
                by_label.setdefault(part, []).append(e.get("title") or "")
    return by_name, by_label


def _rules_meant(events: list[dict]) -> dict[str, set]:
    """{title of an exposure finding: the Names of the rules it is about}: several rules can have the display name that
    it quotes. A title is left out where the collector had no name for one of them."""
    meant: dict[str, set] = {}
    for e in events:
        names = (e.get("meta") or {}).get("ruleNames")
        if e.get("kind") == "exposure" and isinstance(names, list):
            meant.setdefault(e.get("title") or "", set()).update(names)
    return {title: names for title, names in meant.items() if None not in names}


def _firewall_view(force: bool = False) -> dict:
    view = firewall.snapshot(force=force)
    events = list(_latest_events)
    by_name, by_label = _rule_concerns(events)
    meant = _rules_meant(events)
    rules = []
    for rule in view["rules"]:
        # a finding has the name as it is cleaned in every snapshot
        name = clean_text(rule["name"], LEAF_LIMIT)
        found = by_name.get(name, []) + [t for t in by_label.get(rule["displayName"], [])
                                         if name in meant.get(t, (name,))]
        rules.append({**rule, "concerns": list(dict.fromkeys(t for t in found if t))[:3]})
    # the ones a finding points at first
    rules.sort(key=lambda r: not r["concerns"])
    snap = poller.snapshot
    if isinstance(snap.get("tcp"), list):           # a list that could not be read stays what it is
        snap = {**snap, "tcp": [_with_its_file(c) for c in snap["tcp"]]}
    check = fwcheck.check(snap, view["rules"], view["error"], bool(view["readAt"]))
    return {"ok": view["error"] is None, "error": view["error"], "readAt": view["readAt"],
            "recordError": view["recordError"],
            "busy": view["busy"], "checking": view["checking"], "rules": rules, "off": view["off"], "check": check}


@app.route("/api/firewall", methods=["GET", "POST"])
def api_firewall():
    """Windows Firewall's inbound Allow rules, and switching one off or on.

    Reading is GET (?fresh=1 to read again now). POST {action: "off"|"on",
    name} switches one rule; only ever on a click on the page. "on" is only
    for a rule switched off here and unchanged since.
    """
    if request.method != "POST":            # HEAD comes here too, and is a look like GET
        return jsonify(_firewall_view(force=request.args.get("fresh") == "1"))
    body = _json_body()
    action = body.get("action")
    name = body.get("name")
    if action not in ("off", "on"):
        return jsonify({"ok": False, "error": "action must be 'off' or 'on'"}), 400
    if trial:
        return jsonify({"ok": False, "error": IN_TRIAL}), 409
    if not isinstance(name, str) or not name:
        return jsonify({"ok": False, "error": "no rule named"}), 400
    off: dict = {}
    try:
        if action == "on":
            off = firewall.recorded(name)
            if no := _sure("rule-on", off["displayName"], off.get("reach") or "what exactly was not written down"):
                return no
        res = (firewall.switch_off if action == "off" else firewall.switch_on)(name)
    except firewall.FirewallError as exc:
        if not exc.uncertain:
            return jsonify({"ok": False, "error": str(exc)}), 400
        on = firewall.is_on(name)               # it may have been done before the time was up
        seen = firewall.snapshot()
        rule = off or next((r for r in [*seen["off"], *seen["rules"]] if r["name"] == name), {})
        res = {"name": name, "displayName": rule.get("displayName") or clean_text(name, 120),
               "reach": rule.get("reach")}
        if on is None:
            respond.write_down(f"Not known whether a firewall rule was switched {action}: "
                               + clean_text(res["displayName"], 200),
                               "Asked for on the dashboard. Windows did not answer in time, and its rules could not be "
                               "read after that.")
            poller.rescan_rules()
            return jsonify({"ok": False, "uncertain": True, "error": "Windows did not answer in time, and its rules "
                            "could not be read after that, so it is not known whether this was done. Press Read again "
                            "in the card Firewall in a minute."}), 400
        if on != (action == "on"):
            return jsonify({"ok": False, "error": "Windows did not answer in time, and the rule is as it was"}), 400
    respond.write_down(f"Firewall rule switched {action}: {clean_text(res['displayName'], 200)}",
                       "Done on the dashboard."
                       + (f" What the rule is for: {res['reach']}." if res.get("reach") else ""))
    poller.rescan_rules()       # so that the ports are compared with the rules as they are now
    warning = fwcheck.not_in_force(poller.snapshot, switching_off=action == "off")
    if action == "off":
        toast("🛡️ Firewall rule switched off",
              f'"{res["displayName"]}": {warning}' if warning
              else f'"{res["displayName"]}" no longer lets anything in.')
    view = _firewall_view(force=True)
    return jsonify({**view, "ok": True, "action": action, "name": res["name"],
                    "displayName": res["displayName"], "warning": warning})


@app.route("/api/advice", methods=["POST", "DELETE"])
def api_advice():
    """Store the AI advisor's latest note for display.

    The text is advisory only. Nothing in this program reads it back, and the
    page renders it as plain text.
    """
    global _advice
    if request.method == "DELETE":
        _advice = None
        return jsonify({"ok": True})
    body = _json_body()
    text = body.get("text")
    if not isinstance(text, str) or not text.strip():
        return jsonify({"ok": False, "error": "text is required"}), 400
    _advice = {
        "text": _plain(text, ADVICE_MAX_CHARS),
        "provider": _text(body.get("provider"), 40) or "advisor",
        "ts": _stamp(),
    }
    return jsonify({"ok": True})


@app.route("/api/ask", methods=["POST"])
def api_ask():
    """Ask the AI about one finding on the page, or one of the fixed questions.

    Only a finding that is on the page now can be asked about, and a question
    already waiting is not asked twice.
    """
    key = _json_body().get("key")
    view = _advisor_view()
    if not _ai_on(view):
        return jsonify({"ok": False, "error": "no AI is switched on, so there is nobody to ask - "
                        "see Set up the AI on this page"}), 409
    about = None
    if isinstance(key, str) and key in FIXED_QUESTIONS:
        title = FIXED_QUESTIONS[key]
        if key == "ask:newest":
            event = _newest_finding()
            if event is None:
                return jsonify({"ok": False, "error": "nothing has been found yet to explain"}), 400
            about = event["key"]
            title += f": {clean_text(event.get('title'), 200)}"
    else:
        shown = _on_page() + ([_health_event] if _health_event else [])
        event = next((e for e in shown if isinstance(key, str) and e.get("key") == key), None)
        title = clean_text(event.get("title"), 200) if event else (
            connections.title(key.removeprefix(OF_CONNECTIONS))
            if isinstance(key, str) and key.startswith(OF_CONNECTIONS) else "")
        if not title:
            return jsonify({"ok": False, "error": "that finding is no longer on the page"}), 400
    with _ai_lock:
        current = next((q for q in _questions.values() if q["key"] == key), None)
        stuck = (current is not None and current["state"] == "working"
                 and time.time() - current.get("since", 0.0) > STUCK_SECONDS)
        if current and current["state"] in ("waiting", "working") and not stuck:
            return jsonify({"ok": True, "question": dict(current)})
        if current:
            del _questions[current["id"]]           # asked again: a fresh answer
        qid = secrets.token_hex(8)
        question: dict = {"id": qid, "key": key, "about": about, "title": title, "state": "waiting",
                    "asked": _stamp(), "since": time.time(), "answered": None,
                    "text": None, "provider": None, "error": None}
        _questions[qid] = question
        while len(_questions) > QUESTION_LIMIT:
            del _questions[next(iter(_questions))]
    return jsonify({"ok": True, "question": dict(question)})


def _newest_finding() -> dict | None:
    """The last thing that was found: on the page if it still is, else in the history."""
    shown = {e.get("key"): e for e in _on_page()}
    past = [e for e in read_events(limit=500) if isinstance(e.get("key"), str)
            and e.get("kind") not in ("response", "sentinel-blind") and not e.get("unverified")]
    return (next((shown[e["key"]] for e in past if e["key"] in shown), None)
            or next(iter(shown.values()), None) or next(iter(past), None))


@app.route("/api/advisor/test", methods=["POST"])
def api_advisor_test():
    """Ask one built-in setup one fixed sentence, by name. Never started by the page itself."""
    global _advisor_test
    preset = _json_body().get("preset")
    if preset not in ADVISOR_PRESETS:
        return jsonify({"ok": False, "error": f"choose one of {', '.join(ADVISOR_PRESETS)}"}), 400
    if not _advisor_view()["running"]:
        return jsonify({"ok": False, "error": "the AI helper is not running, so nothing can be tested"}), 409
    with _ai_lock:
        if _test_now():
            return jsonify({"ok": False, "error": "another test is still running"}), 409
        _advisor_test = {"id": secrets.token_hex(8), "preset": preset, "at": time.time(), "given": False}
    return jsonify({"ok": True, "advisor": _advisor_view()})


@app.route("/api/advisor/tested", methods=["POST"])
def api_advisor_tested():
    """The advisor's word on how a Test went."""
    global _advisor_test
    body = _json_body()
    ok, at = body.get("ok"), body.get("at")
    if not isinstance(ok, bool) or type(at) is not int:
        return jsonify({"ok": False, "error": "bad request"}), 400
    with _ai_lock:
        job = _test_now()
        if job is None or body.get("id") != job["id"] or body.get("preset") != job["preset"]:
            return jsonify({"ok": False, "error": "no such test"}), 404
        _advisor_test = None
        _unanswered.pop(job["preset"], None)
        # shown at once; the advisor's next check-in says the same
        for row in _advisor_seen.get("choices") or []:
            if row["name"] == job["preset"]:
                row["test"] = {"ok": ok, "at": at, "error": _text(body.get("error"), 300)}
    return jsonify({"ok": True})


NOT_SO_NOW = "that is not so any more: look at the finding once more"


@app.route("/api/zerotier/mine", methods=["POST"])
def api_zerotier_mine():
    """The owner says that the ZeroTier device now at an address is theirs too. Trust counts there again."""
    body = _json_body()
    ip, network, device = (_text(body.get(name), 64) for name in ("ip", "nwid", "device"))
    if not _is_ip(ip) or not device:
        return jsonify({"ok": False, "error": "bad request"}), 400
    if (norm_ip(ip), network, device) not in {(row["ip"], row["nwid"], row["device"]) for row in detector.mesh.moved()}:
        return jsonify({"ok": False, "error": NOT_SO_NOW}), 409
    if no := _sure("zerotier-mine", norm_ip(ip), device, source=norm_ip(ip)):
        return no
    with threat.SOURCES_LOCK:
        if not detector.mesh.accept(norm_ip(ip), network, device):
            return jsonify({"ok": False, "error": NOT_SO_NOW}), 409
        detector.mesh.save()
    with _looking:
        detector.forget(norm_ip(ip))
    _done(f"The ZeroTier device {device} at {norm_ip(ip)} is yours", norm_ip(ip))
    return jsonify({"ok": True})


HIDE_SAID = 3600.0
_hide_said: dict[str, float] = {}       # which line about the page was written when


@app.route("/api/hide", methods=["POST"])
def api_hide():
    """"This was me": take one known sign-in off the page, or put it back."""
    body = _json_body()
    key, hide = body.get("key"), body.get("hide")
    if not isinstance(key, str) or not isinstance(hide, bool):
        return jsonify({"ok": False, "error": "bad request"}), 400
    events = _on_page()
    now = next((_mark(e) for e in events if e.get("key") == key), None)
    if hide and now is None:
        return jsonify({"ok": False, "error": "that finding cannot be hidden, or is no longer on the page"}), 400
    if hide and body.get("as") != _hide_as(now):
        return jsonify({"ok": False, "error": "this happened again, or got worse, since the page showed it. Look at "
                                              "it once more before you hide it."}), 409

    title = next((clean_text(e.get("title"), 200) for e in events if e.get("key") == key), "a finding that is gone")
    if hide and next(e["kind"] for e in events if e.get("key") == key) not in SIGN_INS and (
            no := _sure("hide-own", title)):
        return no
    was = core.load_settings()["hidden"].get(key)

    def change(data: dict) -> None:
        shown_now = {e.get("key") for e in events}
        # a finding that is gone needs no entry any more
        data["hidden"] = {k: v for k, v in data["hidden"].items() if k in shown_now and k != key}
        if hide:
            data["hidden"][key] = {**(now or {}), "at": int(time.time())}
    try:
        core.change_settings(change)
    except OSError as exc:
        return jsonify({"ok": False, "error": f"could not be saved: {exc.strerror or 'disk error'}"}), 500
    same = bool(was and now and (was.get("mark"), was.get("rank")) == (now["mark"], now["rank"]))
    line = f"{'Taken off' if hide else 'Back on'} the page: {title}"
    # Only what changed, and the same not again and again: a program could push everything else out of sight with it.
    if (not same if hide else was) and time.monotonic() - _hide_said.get(line, float("-inf")) >= HIDE_SAID:
        _hide_said[line] = time.monotonic()
        _done(line)
    return jsonify({"ok": True})


@app.route("/api/remote", methods=["POST"])
def api_remote():
    """What the owner says about a remote-control program. Nothing is closed without this click,
    and with somebody connected through it not without a second one (`sure`)."""
    body = _json_body()
    action, ident, place = body.get("action"), body.get("tool"), body.get("place")
    if (action not in ("stop", "undo", "read", "mine", "notmine")
            or not isinstance(ident, str) or ident not in remote.NAMES):
        return jsonify({"ok": False, "error": "bad request"}), 400
    done: dict = {}
    changed = True
    try:
        if action in ("mine", "notmine"):
            row = next((r for r in tools.view()["running"] if (r["tool"], r["place"]) == (ident, place)), None)
            if not isinstance(place, str) or (action == "mine" and row is None):
                return jsonify({"ok": False, "error": "that program is not running any more"}), 409
            if action == "notmine":
                changed = tools.mine(ident, place, False)
            elif row and not row["mine"]:       # else it is so already, and nothing is done that was not asked
                if no := _sure("tool-mine", remote.NAMES[ident], row["path"]):
                    return no
                tools.mine(ident, place, True)
            else:
                changed = False
        elif action == "stop":
            if trial:
                return jsonify({"ok": False, "error": "a trial copy closes no programs - use the installed "
                                                      "FirewallMate for that"}), 409
            name = remote.NAMES[ident]
            if tools.only_by_name(ident):
                return jsonify({"ok": False, "error": f"only the name of the file says that this is {name}, and "
                                                      "FirewallMate closes no program for its name alone. Close it "
                                                      "yourself in Task Manager (Ctrl+Shift+Esc)."}), 409
            # Whoever works on this PC through it would lock themselves out, and could not undo it from there.
            through = _through(ident)
            if confirm.possible():
                if no := _sure("tool-stop", name, THROUGH[through],
                               else_do=f"You can also close {name} yourself in Task Manager (Ctrl+Shift+Esc)."):
                    return no
            elif through and body.get("sure") is not True:
                return jsonify({"ok": False, "ask": through, "error":
                                f"somebody {'is' if through == 'yes' else 'may be'} connected through {name}. If that "
                                "is you, you lose the connection and can only undo this at the PC itself."}), 409
            closed, left = tools.stop(ident)
            done = {"closed": closed, "left": left}
        elif action == "read":              # no question: this must not trouble anybody who was just called up
            if any(r["tool"] == ident and r.get("left") for r in tools.view()["stopped"]):
                return jsonify({"ok": False, "error": f"{remote.NAMES[ident]} could not be closed, so this stays here"
                                }), 409
            changed = tools.read(ident)
        elif any(r["tool"] == ident for r in tools.view()["stopped"]):
            if no := _sure("tool-undo", remote.NAMES[ident]):
                return no
            tools.undo(ident)
        else:
            changed = False
    except OSError as exc:
        return jsonify({"ok": False, "error": f"it did not work: {exc.strerror or exc}"}), 500
    if changed:             # else nothing is told once more: a program could ask for that again and again
        if action in ("undo", "notmine"):
            with _looking:
                detector.forget_tool(ident)
        _done({"stop": "Kept closed from now on: {}", "undo": "May run again: {}", "mine": "You use it yourself: {}",
               "notmine": "No longer known as yours: {}",
               "read": "The steps for after {} was closed were marked as read"}[action].format(remote.NAMES[ident]))
        _on_tool()
    return jsonify({"ok": True, **done})


@app.route("/api/notify", methods=["POST"])
def api_notify():
    """Windows notifications on or off. The page and the history go on either way."""
    on = _json_body().get("on")
    if not isinstance(on, bool):
        return jsonify({"ok": False, "error": "on must be true or false"}), 400
    if trial:
        return jsonify({"ok": False, "error": "a trial copy shows no notifications"}), 409
    was = core.load_settings()["notify"]
    asked = was and not on
    if asked and (no := _sure("notify")):
        return no
    if no := _choose(asked, lambda data: data["notify"] and not on, notify=on):
        return no
    detector.notify = on
    if on != was:
        _done(f"Notifications switched {'on' if on else 'off'}")
    return jsonify({"ok": True, "notify": on})


@app.route("/api/lists/choose", methods=["POST"])
def api_lists_choose():
    """The owner's answer: whether threat lists are downloaded, and at what time of the day."""
    global _lists_choice, _lists_choice_read
    body = _json_body()
    on, at = body.get("on"), body.get("at", _lists_chosen()[1])
    choice = core.lists_choice({"on": on, "at": at})
    if choice is None:
        return jsonify({"ok": False, "error": "on must be true or false, and the time like 12:00"}), 400
    if trial:
        return jsonify({"ok": False, "error": "a trial copy downloads nothing"}), 409
    was = _lists_chosen()[0] or not _lists_choice_read      # not read yet: it can be on
    offered = _lists_choice is None and _lists_choice_read
    asked = was and not on
    if asked and (no := _sure("lists")):
        return no
    if no := _choose(asked, lambda data: not on and bool(data["lists"] and data["lists"]["on"]), lists=choice):
        return no
    _lists_choice, _lists_choice_read = choice, True
    if on != was:
        _done(f"Threat lists switched {'on' if on else 'off'}")
        if on:
            threat_lists.switched_on()
    elif offered:                                           # it is not offered again
        _done("Threat lists: the offer was answered with no")
    _on_listed()
    return jsonify({"ok": True, "lists": _lists_view()})


@app.route("/api/lists/now", methods=["POST"])
def api_lists_now():
    """Download now. Not more often than the owners of the lists allow."""
    if not _lists_chosen()[0]:
        return jsonify({"ok": False, "error": "the threat lists are switched off"}), 409
    view = threat_lists.view()
    if view["running"]:
        return jsonify({"ok": False, "error": "a download is going on"}), 409
    if view["wait"]:
        return jsonify({"ok": False, "error": "the owners of the lists ask for a pause between two downloads - try "
                                              f"again in {view['wait'] // 60 + 1} minutes"}), 409
    why = _fetch_lists(by_hand=True)
    return jsonify({"ok": not why, "error": why, "lists": _lists_view()}), 409 if why else 200


@app.route("/api/lists/job", methods=["POST"])
def api_lists_job():
    """The part that downloads asks what is wanted."""
    wanted = pattern_set.job()
    return jsonify({"ok": True, **(threat_lists.job() or {}), **({"patterns": wanted} if wanted else {})})


@app.route("/api/patterns/daily", methods=["POST"])
def api_patterns_daily():
    """The owner's switch: whether a newer pattern database is looked for once a day."""
    global _patterns_daily
    on = _json_body().get("on")
    if not isinstance(on, bool):
        return jsonify({"ok": False, "error": "on must be true or false"}), 400
    if trial:
        return jsonify({"ok": False, "error": "a trial copy downloads nothing"}), 409
    was = _patterns_daily is not False          # not read yet: it can be on
    asked = was and not on
    if asked and (no := _sure("patterns")):
        return no
    if no := _choose(asked, lambda data: data["patternsDaily"] and not on, patternsDaily=on):
        return no
    _patterns_daily = on
    if on != was:
        _done(f"The daily look for detection patterns switched {'on' if on else 'off'}")
    return jsonify({"ok": True, "patterns": _patterns_view()})


@app.route("/api/patterns/now", methods=["POST"])
def api_patterns_now():
    """Look for a newer pattern database now."""
    if trial:
        return jsonify({"ok": False, "error": "a trial copy downloads nothing"}), 409
    view = pattern_set.view()
    if not view["setUp"]:
        return jsonify({"ok": False, "error": "pattern updates are not set up in this version of FirewallMate"}), 409
    if view["running"]:
        return jsonify({"ok": False, "error": "a check is going on"}), 409
    if view["wait"]:
        return jsonify({"ok": False, "error": f"the last check was a moment ago - try again in {view['wait']} "
                                              "seconds"}), 409
    why = _fetch_patterns(by_hand=True)
    return jsonify({"ok": not why, "error": why, "patterns": _patterns_view()}), 409 if why else 200


@app.route("/api/patterns/part", methods=["POST"])
def api_patterns_part():
    body = _json_body()
    try:
        pattern_set.part(body.get("run"), body.get("text"))
    except patterns.NotAsked as exc:
        return jsonify({"ok": False, "error": str(exc)}), 410
    except patterns.PatternError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 409
    return jsonify({"ok": True})


@app.route("/api/patterns/done", methods=["POST"])
def api_patterns_done():
    """The signed file is complete, or why it could not be had. It is checked here, from the beginning."""
    body = _json_body()
    try:
        if "error" in body:
            pattern_set.failed(body.get("run"), body["error"])
        else:
            pattern_set.done(body.get("run"), body.get("size"))
    except patterns.NotAsked as exc:
        return jsonify({"ok": False, "error": str(exc)}), 410
    except patterns.PatternError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 409
    return jsonify({"ok": True})


@app.route("/api/lists/part", methods=["POST"])
def api_lists_part():
    body = _json_body()
    try:
        threat_lists.part(body.get("run"), body.get("list"), body.get("entries"))
    except lists.NotAsked as exc:           # switched off since: fetch_lists.py ends then
        return jsonify({"ok": False, "error": str(exc)}), 410
    except lists.ListError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 409
    return jsonify({"ok": True})


@app.route("/api/lists/done", methods=["POST"])
def api_lists_done():
    """One list, or the number of the newest version, is complete; or why it could not be had."""
    body = _json_body()
    run, ident = body.get("run"), body.get("list")
    try:
        if "error" in body:
            threat_lists.failed(run, ident, body["error"])
        elif ident == "release":
            newer = threat_lists.release(run, body.get("version"))
            if newer:
                _tell(f"FirewallMate {newer} is out", f"You have {__version__}. Nothing was downloaded: the dashboard "
                      "has the link to it.")
        else:
            threat_lists.done(run, ident, body.get("count"), body.get("made"), body.get("note"))
    except lists.NotAsked as exc:
        return jsonify({"ok": False, "error": str(exc)}), 410
    except lists.ListError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 409
    return jsonify({"ok": True})


@app.route("/api/check-after", methods=["POST"])
def api_check_after():
    """How long to rest after each check. Counts at once, also on the sessions page."""
    seconds = _json_body().get("seconds")
    if type(seconds) is not int or seconds not in core.CHECK_AFTER:
        return jsonify({"ok": False, "error": f"seconds must be one of {', '.join(map(str, core.CHECK_AFTER))}"}), 400
    if not callable(poller.interval):
        return jsonify({"ok": False, "error": "this was set when the program was started"}), 409
    was = core.check_after()
    asked = seconds > was
    if asked and (no := _sure("check-after", seconds, was)):
        return no
    if no := _choose(asked, lambda data: seconds > data["checkAfter"], checkAfter=seconds):
        return no
    if seconds != was:
        _done(f"FirewallMate rests {seconds} seconds after each check, and not {was}")
    return jsonify({"ok": True, "checkAfter": seconds})


# What each AI is called on the page
AI_IS = {"agy": "Antigravity", "claude": "Claude Code", "claude-api": "Claude API", "codex": "Codex",
         "ollama": "Ollama", "custom": "a setup made by hand"}


def _ai_named(preset: str | None, backup: str | None) -> str:
    return ", or if that cannot answer ".join(AI_IS[p] for p in (preset, backup) if p in AI_IS) or "none"


def _may_stand_in(backup, preset) -> bool:
    return isinstance(preset, str) and backup in ADVISOR_BACKUPS.get(preset, ())


def _ai_pair(value) -> tuple[str, str] | None:
    """(an AI, its stand-in) as the file has them, or None."""
    if not isinstance(value, list) or len(value) != 2:
        return None
    preset, backup = value
    if preset not in (*ADVISOR_PRESETS, "custom", ADVISOR_OFF) or backup not in (*ADVISOR_PRESETS, "none"):
        return None
    return preset, backup


def _setup_mark(value) -> str:
    """advisor.setup_of(), as the helper or the file has it. "" from one of an earlier version, which had none."""
    return value if isinstance(value, str) and re.fullmatch("[0-9a-f]{16}", value) else ""


def _read_ai() -> bool:
    """What was kept of the AI before this start, once. False: another program holds the file, so not now."""
    global _ai_kept, _ai_unread, _advisor_was, _advisor_setup, _advisor_wanted, _advisor_backup, _advisor_chosen
    with _ai_file_lock:
        if _ai_kept is not None:
            return True
        if _ai_unread is None:          # before it is opened: that can take without end
            _ai_unread = time.monotonic()
        data, readable = core.read_kept(core.DATA / AI_KEPT, "the choice of AI")
        if not readable:
            return False
        _ai_unread = None
        _ai_kept = data or {}
        was, wanted = _ai_pair(_ai_kept.get("was")), _ai_pair(_ai_kept.get("wanted"))
        if not (was or wanted):
            return True
        with _ai_lock:
            if was:
                _advisor_was, _advisor_setup = was, _setup_mark(_ai_kept.get("setup"))
            if wanted and wanted[0] != "custom" and (wanted[1] == "none" or _may_stand_in(wanted[1], wanted[0])):
                _advisor_wanted, _advisor_backup = _advisor_chosen = wanted
    return True


def _write_ai(was: tuple[str, str] | None, setup: str, wanted: tuple[str, str] | None) -> None:
    """Called with _ai_file_lock held. OSError if it cannot be written."""
    global _ai_kept
    now = {"was": was and list(was), "setup": setup, "wanted": wanted and list(wanted)}
    if now != _ai_kept:
        core._atomic_write(core.DATA / AI_KEPT, json.dumps(now))
        _ai_kept = now


def _keep_ai() -> None:
    """After a check-in. What cannot be written now is tried again at the next one."""
    with _ai_file_lock:
        if _ai_kept is None:
            return
        with _ai_lock:
            was, setup = _advisor_was, _advisor_setup
            wanted = (_advisor_wanted, _advisor_backup) if _advisor_wanted else None
            # the last ones are not told yet, or are being told just now, and a restart forgets that
            if (_ai_untold or _ai_telling) and was != _advisor_chosen:
                was, setup = _ai_pair(_ai_kept.get("was")), _setup_mark(_ai_kept.get("setup"))
        try:
            _write_ai(was, setup, wanted)
            core._storage("cannot save which AI is used", None)
        except OSError as exc:
            core._storage("cannot save which AI is used", exc)


@app.route("/api/advisor/choose", methods=["POST"])
def api_advisor_choose():
    """Ask the advisor to switch to one of its built-in setups, by name, or to none."""
    global _advisor_wanted, _advisor_backup, _advisor_chosen
    body = _json_body()
    preset, backup = body.get("preset"), body.get("backup", "none")
    if preset not in (*ADVISOR_PRESETS, ADVISOR_OFF):
        return jsonify({"ok": False, "error": f"choose one of {', '.join(ADVISOR_PRESETS)}, or {ADVISOR_OFF}"}), 400
    if backup != "none" and not _may_stand_in(backup, preset):
        others = ADVISOR_BACKUPS.get(preset)
        return jsonify({"ok": False, "error": f"the stand-in for {preset} is one of none, {', '.join(others)}" if others
                        else f"nothing can stand in for {preset}"}), 400
    def as_it_is() -> bool:             # or will be, once the helper has heard of it. With _ai_lock held
        return (preset, backup) == (_advisor_was if _advisor_wanted is None else (_advisor_wanted, _advisor_backup))
    if not _read_ai():
        return jsonify({"ok": False, "error": "could not be saved: the choice of AI is held by another program, "
                                              "try again"}), 500
    with _ai_lock:
        asked = not as_it_is()
    if asked and (no := _sure("ai-off") if preset == ADVISOR_OFF else _sure("ai", _ai_named(preset, backup))):
        return no
    with _ai_file_lock:                 # saved first: the helper hears of no choice that a restart would undo
        with _ai_lock:
            if not asked and not as_it_is():
                return jsonify({"ok": False, "error": respond.CHANGED}), 409
            was, setup = _advisor_was, _advisor_setup
        if asked:                       # else nothing changes: whoever has the helper's key can say that it is so
            try:
                _write_ai(was, setup, (preset, backup))
            except OSError as exc:
                return jsonify({"ok": False, "error": f"could not be saved: {exc.strerror or 'disk error'}"}), 500
            with _ai_lock:
                _advisor_wanted, _advisor_backup = _advisor_chosen = preset, backup
    if asked:
        _done(f"AI chosen: {_ai_named(preset, backup)}")
    return jsonify({"ok": True, "advisor": _advisor_view()})


AI_TOLD, AI_WITHIN = 3, 3600.0          # so many changes of the AI in so many seconds are told one by one
_ai_told: list[float] = []              # when one was, lately
_ai_untold = 0                          # and how many were not, since then
_ai_telling = 0                         # how many are being told right now


def _another_ai(title: str, detail: str, meta: dict, again: bool = False) -> None:
    """The AI was changed beside the page. Its setup is a file of the owner's account, so any program of that account
    can do that, and without end: it must not push everything else out of the history. What is too much is on the page
    at once, and told together as soon as the time is over: then it comes here `again`."""
    global _ai_untold, _ai_telling
    now = time.monotonic()
    with _ai_lock:
        _ai_told[:] = [at for at in _ai_told if now - at < AI_WITHIN]
        if tell := len(_ai_told) < AI_TOLD:
            _ai_told.append(now)
            _ai_telling += 1
            more, _ai_untold = _ai_untold - again, 0
        else:
            more, _ai_untold = 0, _ai_untold + (not again)
    if tell:
        if more > 0:
            detail += (f" Before that it was changed {more} more time{'s' * (more != 1)}, "
                       "too often to tell of each.")
        try:
            _about_itself("ai-changed", title, detail, meta)
        finally:
            with _ai_lock:
                _ai_telling -= 1
    else:
        _own_event("ai-changed", title, detail, meta)


def _look_at_the_ai() -> None:
    global _ai_unread
    since = _ai_unread
    if since is not None and time.monotonic() - since >= respond.UNREAD_TOLD:
        _ai_unread = float("inf")
        with _ai_lock:
            uses = _advisor_was
        _about_itself("ai-unread", "FirewallMate cannot read which AI was used before",
                      "Another program may be holding the file. So nobody can say whether the AI was changed since "
                      "FirewallMate last ran, and none can be chosen on the page. "
                      + (f"The AI that is used now: {_ai_named(*uses)}. " if uses else "")
                      + "If you did not choose that, a program that runs under your account may have. Restart the PC, "
                      "and then choose the AI you want on the page.", {})
    newest = _own_events.get("ai-changed")
    with _ai_lock:
        due = _ai_untold and time.monotonic() - _ai_told[0] >= AI_WITHIN
    if newest and due:
        threading.Thread(target=_another_ai, args=(newest["title"], newest["detail"], newest["meta"], True),
                         name="another AI", daemon=True).start()


@app.route("/api/advisor/poll", methods=["POST"])
def api_advisor_poll():
    """The advisor checking in: its status in; waiting questions and any new choice out."""
    global _advisor_wanted, _advisor_was, _advisor_setup, _advisor_chosen
    body = _json_body()
    ready = body.get("enabled") is True and body.get("ready") is not False
    preset = body.get("preset") if body.get("preset") in (*ADVISOR_PRESETS, "custom") else None
    # Whose stand-in it is. The preset does not always say: an Ollama set up by hand
    # is "custom", and there is none while the AI is off, though the choice is kept.
    backup, of = body.get("backup"), body.get("backupFor", preset)
    if not _may_stand_in(backup, of):
        backup, of = "none", None
    error = body.get("error")
    uses: tuple[str, str] = ((preset or "custom", str(backup)) if body.get("enabled") is True
                             else (ADVISOR_OFF, "none"))
    setup = _setup_mark(body.get("setup"))
    _read_ai()
    with _ai_lock:
        before, _advisor_was = _advisor_was, uses
        other = uses == before and uses[0] == "custom" and "" != setup != _advisor_setup != ""
        by_hand = other or (before is not None and uses not in (before, _advisor_chosen))
        _advisor_setup = setup or _advisor_setup
        if by_hand and _advisor_wanted is None:
            _advisor_chosen = None                  # that choice is over: going back to it is a change like any other
        _advisor_seen.update({
            "at": time.time(), "enabled": body.get("enabled") is True, "preset": preset,
            "provider": _text(body.get("provider"), 40) or None,
            "error": _text(error, 300) or None,
            "backup": backup, "backupFor": of, "standin": _text(body.get("standin"), 300) or None,
            "spend": _spend(body.get("spend")),
        })
        if "choices" in body:
            _advisor_seen["choices"] = _setup_rows(body["choices"])
        if _advisor_wanted and preset == _advisor_wanted and backup == _advisor_backup:
            _advisor_wanted = None                  # it has switched
        elif _advisor_wanted == ADVISOR_OFF and body.get("enabled") is not True:
            _advisor_wanted = None
        job = _test_now()
        test = None
        # a helper that hears of another AI takes nothing else with it, and checks in again at once
        if job and not job["given"] and body.get("busy") is not True and not _advisor_wanted:
            job["given"], test = True, {"id": job["id"], "preset": job["preset"]}
        # a check-in from an advisor busy answering only says it is alive
        waiting = [] if body.get("busy") is True else [
            {"id": q["id"], "key": q.get("about") or q["key"], "past": bool(q.get("about")),
             **({"connections": connections.about(q["key"].removeprefix(OF_CONNECTIONS))}
                if q["key"].startswith(OF_CONNECTIONS) else {})}
            for q in _questions.values() if q["state"] == "waiting"]
        wanted, wanted_backup = _advisor_wanted, _advisor_backup
    if by_hand and before:
        unread = body.get("unread") is True and uses[0] == ADVISOR_OFF
        _another_ai("No AI is used now: its settings cannot be read" if unread
                    else "The AI was changed, and not on FirewallMate's page",
                    ("It is still a setup made by hand, but its program, model or address is another one than before. "
                     if other else f"Before: {_ai_named(*before)}. Now: {_ai_named(*uses)}. ") + (
                        "The file with the settings of the AI is damaged, or another program holds it. If you changed "
                        "it by hand, look for a typing error in it. If not, a program on this PC can have done that. "
                        "Choose the AI you want on the page." if unread else
                        "Did you change FirewallMate's setup of "
                        "the AI by hand? If not, a program that runs under your account did. Choose the AI you want on "
                        "the page, and think of what was started or opened shortly before."),
                    {"was": "+".join(before), "now": "+".join(uses)})
    _keep_ai()                          # after it was told: if this ends in between, it is told again
    # one threat at a time, and only for an AI that is switched on, usable and
    # free: while a spending limit is reached, cases wait instead of failing
    case = (None if body.get("busy") is True or not ready or waiting or test or wanted
            else responder.next_case())
    # connections to judge come last: nobody is waiting for those
    batch = (None if body.get("busy") is True or not ready or waiting or test or wanted or case
             else connections.next_batch())
    return jsonify({"ok": True, "wanted": wanted, "backup": wanted_backup, "questions": waiting, "test": test,
                    "case": case, "connections": batch})


def _spend(value) -> dict | None:
    """What the advisor says was spent, in millionths of a dollar: four whole numbers or nothing."""
    names = ("day", "dayLimit", "month", "monthLimit")
    if not isinstance(value, dict) or not all(type(value.get(n)) is int and 0 <= value[n] < 10**13 for n in names):
        return None
    return {n: value[n] for n in names}


@app.route("/api/connections")
def api_connections():
    """Every connection seen, grouped, with a verdict beside each group."""
    return jsonify({"ok": True, "live": listener.problem is None, "problem": listener.problem,
                    "skipped": listener.skipped, "lost": listener.lost, **connections.view()})


@app.route("/api/advisor/connections", methods=["POST"])
def api_advisor_connections():
    """The AI's verdicts on one batch of connections. They are shown and do nothing else."""
    body = _json_body()
    if body.get("state") == "failed":
        connections.failed(body.get("id"))
        return jsonify({"ok": True})
    try:
        said = body.get("verdicts")
        stored = connections.answered(body.get("id"), body.get("verdicts"), _text(body.get("provider"), 40))
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 409
    if trial and isinstance(said, list):
        for row in said:
            if isinstance(row, dict) and row.get("verdict") in flows.VERDICTS:
                trial.count(f"cx:{row['verdict']}")
    return jsonify({"ok": True, "stored": stored})


@app.route("/api/advisor/decision", methods=["POST"])
def api_advisor_decision():
    """The advisor's progress on one threat, ending in one word from a fixed list.

    Nothing else in the answer is acted on: not an address, not a time. The
    reason is shown as text.
    """
    body = _json_body()
    state = body.get("state")
    if state not in ("asking", "decided", "failed"):
        return jsonify({"ok": False, "error": "state must be asking, decided or failed"}), 400
    snap = poller.snapshot
    try:
        if state == "asking":
            responder.taken(body.get("id"))
        elif state == "failed":
            responder.failed(body.get("id"), _text(body.get("error"), 200))
            if trial:
                trial.count("ai:failed")
        else:
            responder.decide(body.get("id"), body.get("choice"), _text(body.get("reason"), 400),
                             _text(body.get("provider"), 40), _refusal(snap),
                             responder.auto_problem(fwcheck.first_layer(snap)), respond.place_of(snap))
            if trial and body.get("choice") in tuple(respond.CHOICES):
                trial.count(f"ai:{body['choice']}")
    except respond.RespondError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 409
    return jsonify({"ok": True})


@app.route("/api/respond", methods=["POST"])
def api_respond():
    """The owner's side: choose the mode, approve or dismiss a suggested
    block, lift one, or stop everything."""
    body = _json_body()
    action = body.get("action")
    snap = poller.snapshot
    first = fwcheck.first_layer(snap)
    warning = ""
    try:
        if action == "mode":
            mode = body.get("mode")
            if mode == "auto":
                asked = responder.mode != "auto"
                if asked and (lacks := responder.auto_problem(first)):
                    raise respond.RespondError(lacks)
            else:                               # and what makes it do less than now
                asked = responder.does_less(mode)
            if asked and (no := _sure(f"mode-{mode}")):
                return no
            responder.set_mode(mode, first, asked)
        elif action == "approve":
            responder.approve(body.get("id"), _refusal(snap), first[1], respond.place_of(snap))
        elif action == "dismiss":
            source = responder.suggested(body.get("id"))["source"]
            if no := _sure("dismiss", source, source=source):
                return no
            responder.dismiss(body.get("id"))
            _done(f"No block on {source}: the suggestion was closed", source)
        elif action == "lift":
            ip = norm_ip(_text(body.get("ip"), 64))
            if ip not in responder.held_back():         # one that comes now was not asked about
                raise respond.RespondError("that address is not blocked")
            if no := _sure("lift", ip, source=ip):
                return no
            responder.lift(ip)
            if blocker.still_blocked(ip, _blocks):
                warning = (f"The temporary block on {ip} has ended, but a lasting block still stops it. To let it in, "
                           "undo that one too, in the card of blocks that stay until you undo them.")
        elif action == "stop":
            asked = responder.busy()
            if asked and (no := _sure("stop-all")):
                return no
            proof.cancel()
            responder.stop(asked)
        elif action == "test":
            address = body.get("address")
            if address not in _test_addresses(snap):
                raise respond.RespondError("choose one of this PC's addresses")
            try:
                proof.start(address)
            except ValueError as exc:
                raise respond.RespondError(str(exc)) from exc
        elif action == "test-stop":
            proof.cancel()
        else:
            return jsonify({"ok": False, "error": "unknown action"}), 400
    except respond.RespondError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    if trial and action in ("approve", "dismiss"):
        trial.count(f"you:{action}")
    return jsonify({"ok": True, "response": responder.view(first), "warning": warning})


@app.route("/api/advisor/answer", methods=["POST"])
def api_advisor_answer():
    """The advisor's progress on one question: working, answered or failed."""
    body = _json_body()
    state = body.get("state")
    if state not in ("working", "answered", "failed"):
        return jsonify({"ok": False, "error": "state must be working, answered or failed"}), 400
    text = body.get("text")
    if state == "answered" and not (isinstance(text, str) and text.strip()):
        return jsonify({"ok": False, "error": "text is required"}), 400
    with _ai_lock:
        qid = body.get("id")
        question = _questions.get(qid) if isinstance(qid, str) else None
        if question is None:
            return jsonify({"ok": False, "error": "no such question"}), 404
        question["state"] = state
        if state == "working":
            question["since"] = time.time()
        if state == "answered" and isinstance(text, str):
            question.update(text=_plain(text, ADVICE_MAX_CHARS), error=None, answered=_stamp(),
                            provider=_text(body.get("provider"), 40) or "advisor")
        elif state == "failed":
            question.update(error=_text(body.get("error"), 300) or "the AI did not answer",
                            answered=_stamp())
    return jsonify({"ok": True})


_trying = threading.Lock()


@app.route("/api/test-toast", methods=["POST"])
def api_test_toast():
    if not _trying.acquire(blocking=False):
        return jsonify({"ok": False, "error": "a test notification is on its way already"}), 409
    try:
        if toast("🔔 FirewallMate", "Test alert - notifications are working."):
            return jsonify({"ok": True})
    finally:
        _trying.release()
    why = threat.notifications_off()
    return jsonify({"ok": False, "error": f"Windows did not show the notification{f': {why}' if why else ''}, "
                    "so alerts are only visible on this page"})


REMINDERS, REMIND_WITHIN = 3, 3600.0    # so often in so many seconds
_reminded: list[float] = []             # when it was, lately


def _may_remind() -> bool:
    """Whether what was told may be told once more without a change. This counts. Called with _looking held."""
    now = time.monotonic()
    _reminded[:] = [at for at in _reminded if now - at < REMIND_WITHIN]
    if len(_reminded) >= REMINDERS:
        return False
    _reminded.append(now)
    return True


@app.route("/api/acknowledge", methods=["POST"])
def api_acknowledge():
    """Clear dedup state so currently-shown alerts can re-fire if they persist. Each time all of them are notified and
    written down once more, so this cannot be had without end."""
    with _looking:
        if not _may_remind():
            return jsonify({"ok": False, "error": f"FirewallMate has reminded you {REMINDERS} times within an hour. "
                                                  "What goes on is on this page"}), 409
        detector.forget_all()
    return jsonify({"ok": True})


def main() -> None:
    global _port, _silent, _watching
    ap = argparse.ArgumentParser(description="FirewallMate dashboard")
    ap.add_argument("--port", type=int, default=PORT)
    ap.add_argument("--interval", type=float,
                    help="seconds to rest after each check, at least 5, instead of what is chosen on the page")
    ap.add_argument("--no-notify", action="store_true", help="disable Windows toasts")
    args = ap.parse_args()

    _silent = args.no_notify
    detector.notify = not args.no_notify and core.load_settings()["notify"]
    if args.interval is not None:
        poller.interval = max(args.interval, 5.0)
    guarded = core.installed() and args.port == PORT        # the guard looks after that one
    sign, watchers = None, []       # type: alive.Sign | None, Watchers
    # Watching and the sign of life come before every other file: any program can hold one that it may read, and each
    # that is held is waited for a moment (see ztmon/statefile.py). Only the settings are read before.
    # Whether a copy has the port already is not asked of a file here.
    if guarded and not alive.holder(args.port):
        _read_lists_choice()
        _watching = True
        poller.start()
        sign, watchers = _give_signs(), _start_watchers(args.port)
    if guarded:                     # nor does this wait for the key: it needs no page
        threading.Thread(target=_watch_own_files, name="own-files", daemon=True).start()
    no_page = threading.Timer(NO_PAGE, _tell_no_page)
    no_page.daemon = True
    no_page.start()
    key, watchers = _access_key(args.port, watchers)
    if _on_port(args.port) == COPY:
        no_page.cancel()
        print(f"FirewallMate is already running on 127.0.0.1:{args.port} "
              "- not starting a second collector.")
        _stop_watchers(watchers)
        if sign:
            sign.end()
        return

    if guarded and not sign:        # the one that has the port does not answer
        sign = _give_signs()
    _port = args.port
    _read_lists_choice()
    web.protect(app, args.port, key=key, helper_key=_helper_key(), lists_key=_lists_key())
    # Watching matters more than the page: the collector and the notifications
    # run whether or not the port can be had.
    if not _watching:
        poller.start()
    watchers = watchers or _start_watchers(args.port)
    sock = _claim_port(args.port)
    no_page.cancel()
    if sock is None:
        _stop_watchers(watchers)
        if sign:
            sign.end()
        return
    # For running by hand. The link signs one browser in, once, within a minute.
    print(f"FirewallMate: {web.ticket_url(key, args.port)}", flush=True)
    _page_up.set()                  # from now on lists can be fetched: they are handed in there
    # Loopback only, always. These endpoints run elevated; there is no option
    # to serve them to the network.
    try:
        web.serve(app, args.port, sock)
    except KeyboardInterrupt:       # the owner, at the console
        if sign:
            sign.end(on_purpose=True)
        raise


PORT = 5055
_watching = False       # started already, before the access key was read
_page_up = threading.Event()
NO_PAGE = 60.0          # so long after the start the page is there, or it is known and told why not
Watchers = list[arrivals.Watcher | remote.Watcher | lists.Keeper]


def _tell_no_page() -> None:
    """Whoever holds a file with a key can let FirewallMate wait for it without end, and then nothing else says why
    there is no page."""
    if _own_events.keys() & {"no-key", "port-taken"}:
        return
    _about_itself("no-key", "FirewallMate cannot show its page",
                  f"It has waited for a minute for one of the files with its keys in {core.DATA}. Another program may "
                  "be holding it. " + ("FirewallMate keeps watching and its alerts still work. " if _watching else "")
                  + "The page comes as soon as the file can be read. If it does not come, restart the PC.", {})


def _start_watchers(port: int) -> Watchers:
    """What watches beside the collector. None of it needs the access key or the port."""
    listener.name = f"FirewallMate-connections-{port}"
    if listener.start():            # says on the page why, if it cannot
        connections.began()
    watchers: Watchers = [
        arrivals.Watcher(visitors, _on_arrival), remote.Watcher(tools, _on_tool), arrivals.Watcher(hits, _on_listed),
        lists.Keeper(lambda: _keep_lists(_page_up.is_set()))]
    for watcher in watchers:
        watcher.start()
    return watchers


def _stop_watchers(watchers: Watchers) -> None:
    for watcher in watchers:
        watcher.stop()
    if watchers:
        listener.stop()


def _access_key(port: int, watchers: Watchers) -> tuple[str, Watchers]:
    """The access key, waiting for as long as its file cannot be read, and what watches by then.

    Watching needs no key, so it does not wait: a program that holds the file
    open must not be able to keep FirewallMate from starting.
    """
    global _watching
    failures = 0
    while True:
        try:
            return web.load_or_create_key(), watchers
        except OSError as exc:
            failures += 1
            why = exc.strerror or exc.__class__.__name__
        if not _watching:
            _watching = True
            poller.start()
        _read_lists_choice()
        if not watchers and not _is_copy(port):     # one that runs already would lose its connection events to this
            watchers = _start_watchers(port)
        if failures == PORT_STRIKES and "no-key" not in _own_events:
            _about_itself("no-key", "FirewallMate cannot show its page",
                            f"Its access key ({web.key_path()}) cannot be read: {why}. Another program may be "
                            "holding the file. FirewallMate keeps watching and its alerts still work. It "
                            f"tries again every {int(PORT_RETRY_SECONDS)} seconds.", {})
        time.sleep(PORT_RETRY_SECONDS if failures >= PORT_STRIKES else 2.0)


COPY = "copy"           # what _on_port says of a running copy of this program
UNKNOWN = "unknown"     # and when it could not ask


def _on_port(port: int) -> str:
    """What has the port: COPY, or what web.already_serving says.

    An answer with the access key does not make it a copy. Every program of the
    owner's account can read that key, and the watch must not end because one of
    them was at the port first.
    """
    try:
        found = web.already_serving(port)
    except OSError:             # a key that cannot be read now tells nothing
        return UNKNOWN
    except Exception:           # nothing a program at the port says may end the watch
        return web.STRANGER
    return COPY if found == web.OURS and _is_copy(port) else found


def _holder(port: int) -> Path:
    return core.DATA / f"watching-{port}.json"


def _write_down(port: int) -> None:
    """Which process has the port, for a second copy to read. In the state folder of an
    installed copy only administrators can write, so no ordinary program can claim to be it."""
    pid = os.getpid()
    with contextlib.suppress(OSError):      # then a second copy goes on watching as well: too much, not too little
        where = remote.Windows().where(pid)
        core._atomic_write(_holder(port), json.dumps({"pid": pid, "started": where[1] if where else None}))


def _is_copy(port: int) -> bool:
    """Does the process that wrote itself down for this port still run?"""
    try:
        noted = plain.loads(statefile.read_text(_holder(port)))
        pid, started = noted["pid"], noted["started"]
    except (OSError, ValueError, LookupError, TypeError):
        return False
    where = remote.Windows().where(pid) if type(pid) is int else None
    return where is not None and where[1] == started        # Windows uses the numbers again


def _helper_key() -> str | None:
    """The AI helper's key. Without it there is no helper, and everything else goes on."""
    return _other_key(web.helper_key_path(), "cannot read the AI helper's key, so the AI helper cannot connect until "
                                             "FirewallMate starts again")


def _lists_key() -> str | None:
    """The key of the part that downloads the threat lists."""
    return _other_key(web.lists_key_path(), "cannot read the key for the threat lists, so none are downloaded until "
                                            "FirewallMate starts again")


def _other_key(path: Path, what: str) -> str | None:
    try:
        key = web.load_or_create_key(path)
    except OSError as exc:
        core._storage(what, exc)
        return None
    core._storage(what, None)
    return key


# How often to try again for a port that another program is holding.
PORT_RETRY_SECONDS = 30.0
PORT_STRIKES = 3


def _claim_port(port: int) -> socket.socket | None:
    """The listening socket, waiting for as long as another program has the port.

    Returns None if a second copy of this dashboard turns out to be serving
    it, in which case this one should stop.
    """
    failures = 0
    while True:
        try:
            sock = web.listen_socket(port)
        except OSError:
            failures += 1
        else:
            _write_down(port)       # before anything is answered there
            return sock
        there = _on_port(port)
        if there == COPY:
            print(f"FirewallMate is already running on 127.0.0.1:{port} - stopping this copy.")
            return None
        # Two copies started together look like this for a moment, until the
        # one that got the port begins answering. Say something only once it
        # has clearly not turned into that.
        if failures == PORT_STRIKES:
            _report_port_taken(port, there)
        time.sleep(PORT_RETRY_SECONDS if failures >= PORT_STRIKES else 2.0)


def _report_port_taken(port: int, there: str) -> None:
    """Say, once, that the dashboard page cannot be served. `there` is what _on_port found."""
    title = f"Another program is using port {port}"
    detail = (f"FirewallMate cannot show its dashboard: another program is listening on "
              f"127.0.0.1:{port} and is not this app. Alerts still work. Close that program; "
              f"the dashboard will take the port back within {int(PORT_RETRY_SECONDS)} seconds.")
    if there == web.FREE:
        title = f"Windows does not give out port {port}"
        detail = (f"FirewallMate cannot show its dashboard: it was refused port {port}, and no program answers there. "
                  "Windows may have set the port aside for Hyper-V, WSL or Docker. Restarting the PC often helps. "
                  f"Alerts still work, and FirewallMate tries again every {int(PORT_RETRY_SECONDS)} seconds.")
    if there == web.OURS:
        title = "Another program answers as FirewallMate"
        detail = (f"Until it is gone, do not trust the page that the shortcut opens: it comes from that program, on "
                  f"127.0.0.1:{port}. FirewallMate goes on watching, and its alerts still work. The program has "
                  "FirewallMate's access key, so it runs under your account or as administrator. Find out what it is "
                  f"and close it; the dashboard will take the port back within {int(PORT_RETRY_SECONDS)} seconds.")
    _about_itself("port-taken", title, detail, {"port": port, "there": there or "free"})


def _stands_still_file() -> IO[str] | None:
    """Where Python writes down what the program is at when it stands still. Other programs may hold it open."""
    with contextlib.suppress(OSError):
        return statefile.opened(core.DATA / "stands-still.txt", "a+", encoding="utf-8", errors="replace")
    return None


def _loose_file() -> Path | None:
    """What of the program, or of the Python that runs it, others than administrators can change."""
    for folder in dict.fromkeys((core.ROOT, Path(sys.base_prefix))):
        if not install.admin_only(folder):
            return folder
        if loose := install.changeable(folder):
            return loose
    return None


def _look_at_own_files(again: float = 5.0) -> bool:
    """Whoever can change the program gets administrator rights with it. Setup sees to that, and refuses an update
    of such a folder, but what was changed since would not be seen before the next one.

    Returns whether it could look."""
    try:
        loose = install.in_time(lambda _: _loose_file(), core.ROOT)
        if loose:                       # Python writes files beside the program, whose names are gone a moment later
            time.sleep(again)
            loose = loose if install.in_time(lambda _: _loose_file(), core.ROOT) == loose else None
    except Exception as exc:            # whatever it was, it must not end these looks for good
        print(f"FirewallMate: its own files could not be looked at: {faults.note(exc)}: {exc}", flush=True)
        return False
    if loose is None:
        _own_events.pop("loose-files", None)
        return True
    _about_itself("loose-files", "Other programs can change FirewallMate's own files",
                  f"Programs without administrator rights can change {loose}. FirewallMate runs with those rights, so "
                  "whoever changes it gets them. Get the installer from FirewallMate's page on GitHub and run it. If "
                  "it refuses, remove FirewallMate and install it again: what you chose stays. FirewallMate goes on "
                  "watching meanwhile.", {})
    return True


def _watch_own_files() -> None:
    time.sleep(60)                      # the first look at this PC comes before
    while True:
        time.sleep(24 * 3600 if _look_at_own_files() else 3600)


def _give_signs() -> alive.Sign:
    """From now on the guard can tell that the watch runs. If it did not for a while, that is said, on a thread of
    its own: it opens files, and whoever holds one of them must not hold up the start."""
    sign = alive.Sign()
    threading.Thread(target=_look_back, args=(sign, sign.begin()), name="look-back", daemon=True).start()
    return sign


HISTORY_AGAIN = 60.0


def _look_back(sign: alive.Sign, gaps: list[alive.Gap]) -> None:
    told = [_tell_gap(gap) for gap in gaps]             # before the files are opened
    if gaps and all(told):
        sign.told()
    where, last = _stands_still_file(), ""
    with contextlib.suppress(OSError):
        if where:
            where.seek(0)
            last = where.read(200_000)
    sign.write_where(where)         # begins the file anew
    if gaps and gaps[-1].stood:
        faults.stood_still(last)
    if not all(told):
        while not core.history_open():                  # writes what waits, too
            time.sleep(HISTORY_AGAIN)
        sign.told()


def _tell_gap(gap: alive.Gap) -> bool:
    def clock(at: float) -> str:
        there, today = datetime.fromtimestamp(at), datetime.fromtimestamp(gap.until)
        return there.strftime("%H:%M" if there.date() == today.date() else "%d %B, %H:%M")
    when = f"from {clock(gap.since)} to {clock(gap.until)}"
    if gap.stood:
        detail = (f"FirewallMate stood still {when} and did not watch in that time, so it was ended and started "
                  "again. Where it stood still is in the file faults.log, for a report.")
    elif gap.never:
        detail = (f"FirewallMate was ended as soon as you signed in, or it did not start or started late, and it did "
                  f"not watch {when}. It runs again now. If you did not end it, a program that runs under your "
                  "account may have, or it failed. Think of what starts when you sign in, and look at the history from "
                  "then on.")
    else:
        detail = (f"Something ended FirewallMate, and it did not watch {when}. It runs again now. If you did not end "
                  "it, a program that runs under your account may have, or it failed. Think of what was started or "
                  "opened shortly before, and look at the history from then on.")
    return _about_itself("not-watched", f"FirewallMate did not watch {when}", detail,
                         {"since": int(gap.since), "until": int(gap.until), "stood": gap.stood})


if __name__ == "__main__":
    faults.begin("dashboard", lambda: core.DATA / "faults.log")
    main()
