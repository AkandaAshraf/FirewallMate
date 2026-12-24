"""The agentic part: an AI suggests what to do about a threat; this decides.

A finding with a remote party behind it becomes a *case*. The advisor (a
separate process without administrator rights) shows the AI the case with
every identity replaced, and the AI answers with one word from CHOICES. That
word is all that comes back here. It never names an address, writes a rule or
sets a time: the case says who it is about, and this file says what each word
means.

What the word leads to depends on the mode:

  advise  it is shown
  ask     a block waits for the owner's click
  auto    a block is made, within the limits below

`auto` can only be chosen where a working firewall lies underneath and a block
has been proven to hold on this PC. In every mode `refusal` is asked again at
the moment of blocking, and it wins: over the AI, and over the owner's click.
If the AI is slow, away or unclear, nothing is blocked and the alerts carry on
as they always did.
"""
from __future__ import annotations

import errno
import ipaddress
import json
import math
import os
import secrets
import threading
import time

from . import core
from .core import clean_text, norm_ip
from .wfp import Blocks, WfpError

MODES = ("advise", "ask", "auto")
# What each word the AI may say means. Nothing else is understood.
CHOICES: dict[str, int] = {"nothing": 0, "notify": 0, "block_hour": 3600, "block_day": 86400}

KINDS = {"zt-inbound", "inbound", "failed-logon", "remote-logon", "smb-session", "unusual"}
ASKS_PER_HOUR = 6               # what the AI is asked, so that a noisy night does not use up a plan
ASKS_PER_DAY = 30
KEPT_PER_HOUR, KEPT_PER_DAY = 3, 10     # of those, kept for alerts: notes alone may not use them up
AUTO_BLOCKS_PER_HOUR = 5
CASES_KEPT = 30
ANSWER_WITHIN = 600.0           # after this the AI's answer no longer counts
SUGGESTION_LASTS = 3600.0       # a click on yesterday's suggestion is not a decision about today
ASK_AGAIN_AFTER = 86400.0
TRIES, RETRY_AFTER = 4, 600.0   # when the AI fails: again after 10 minutes, 40 minutes, and 2 h 40
SPARE_SECONDS = 86400.0         # a block the owner lifted is not made again by itself
_OPEN = ("waiting", "asking", "suggested")
_RANK = {"info": 0, "warning": 1, "critical": 2}
MUCH_MORE = 10                  # this many times the wrong passwords is a new question
_LIVE = {"zt-inbound", "inbound", "smb-session"}        # on the page only while it is happening


NOT_KEPT = ("Automatic is off now, but that could not be saved, so it could be on again after a restart. "
            "Make room on the disk, then press the button again.")


A_LIFELINE = "it is this PC's router, DNS or DHCP server"


class RespondError(Exception):
    """An action was refused; the message is user-facing."""


def out_of_date(snap: dict) -> bool:
    """Is the last look at this PC missing or old, so that its router can be another one by now?"""
    return not snap.get("ok") or bool(snap.get("stale") or snap.get("blind"))


def belongs(ip, snap: dict, trusted: set[str], mine: set[str]) -> str:
    """What `ip` is known to be that must never stay blocked, or ''. Not knowing is not an answer here."""
    text = norm_ip(ip)
    if text in {norm_ip(m) for m in mine}:
        return "it is this PC's own address"
    if text in {norm_ip(t) for t in trusted}:
        return "it is trusted"
    if text in {norm_ip(a) for a in snap.get("lifelines") or []}:
        return A_LIFELINE
    return ""


def refusal(ip, snap: dict, trusted: set[str], mine: set[str]) -> str:
    """Why `ip` must not be blocked, or '' if it may be."""
    try:
        addr = ipaddress.ip_address(norm_ip(ip))
    except ValueError:
        return "it is not an address"
    if (addr.is_loopback or addr.is_unspecified or addr.is_multicast or addr.is_reserved
            or str(addr) == "255.255.255.255"):
        return "it is not a single remote host"
    if out_of_date(snap):
        return "this PC has not been read lately"
    known = belongs(str(addr), snap, trusted, mine)
    if not known and snap.get("lifelinesRead") is not True:
        return "this PC's router and DNS servers could not be read, and it might be one of them"
    return known


def _guesses(event: dict) -> int:
    """How many failed sign-ins a finding stands for."""
    meta = event.get("meta")
    count = meta.get("count") if event.get("kind") == "failed-logon" and isinstance(meta, dict) else 0
    return count if type(count) is int and count > 0 else 0


def write_down(title: str, detail: str, source: str | None = None, severity: str = "info") -> None:
    """A line in the history about something that was done: by the owner, by the AI's answer, or by itself."""
    try:
        core.append_event({"key": f"response:{secrets.token_hex(4)}", "severity": severity, "kind": "response",
                           "title": title, "detail": detail, "source": source, "meta": {},
                           "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "new": True})
    except (OSError, ValueError, TypeError):
        pass                                    # what was done matters more than its history line


class Responder:
    """The cases, the mode, and the blocks made for them."""

    def __init__(self, blocks: Blocks | None = None, clock=time.time, tell=None):
        self.blocks = blocks or Blocks()
        self._clock = clock
        self._tell = tell or (lambda title, text: None)
        self._lock = threading.RLock()
        self.path = core.DATA / "respond.json"
        self.mode = "ask"
        self.proven: str | None = None          # when a block was seen to hold here
        self.proven_with: str | None = None     # and which firewall was in charge then
        self._cases: dict[str, dict] = {}       # id -> case, oldest first
        self._judged: dict[str, tuple[int, float]] = {}     # finding -> how serious it was when asked about, and when
        self._guesses: dict[str, int] = {}      # finding -> failed sign-ins when asked about, or under a block since
        self._was_blocked: dict[str, str] = {}  # finding -> its address, blocked after it was asked about
        self._asked: list[float] = []
        self._auto: list[float] = []
        self._spared: dict[str, float] = {}
        self._why: dict[str, str] = {}          # blocked address -> what for
        self._routers: frozenset[str] = frozenset()             # this PC's routers at the last look
        self._routers_then: dict[str, frozenset[str]] = {}      # blocked address -> the routers at that time
        self._claims: set[str] = set()          # blocked addresses that call themselves a router, already told
        self._kept = ""                         # a block that should have been lifted, and could not be
        self._unsaved = False                   # the file says something else than this does
        self._chosen = False                    # the mode was set, or the block tested, since the start
        self.readable = False
        self._load()

    # ------------------------------------------------------------- settings
    def _load(self) -> None:
        there = self.path.exists()
        data, self.readable = core.read_kept(self.path, "the response settings")
        if data is None:
            if there:                           # damaged, or held by another program: the careful mode
                self.mode = "advise"
                if self.readable:
                    self._save()                # or the next start would find no file, and take the usual one
            return
        if not self._chosen:                    # read late, what was chosen since then counts
            mode, proven, beside = data.get("mode"), data.get("proven"), data.get("provenWith")
            self.mode = mode if mode in MODES else "advise"
            self.proven = clean_text(proven, 40) if isinstance(proven, str) and proven else None
            self.proven_with = clean_text(beside, 200) if isinstance(beside, str) and beside else None
            if self.mode == "auto" and not self.proven:
                self.mode = "ask"
        # The limits and the lifted blocks outlast a restart
        now = self._clock()

        def lately(at, seconds: float) -> bool:
            return type(at) in (int, float) and 0 <= now - at < seconds
        asked, auto, spared = data.get("asked"), data.get("auto"), data.get("spared")
        self._asked = sorted({*self._asked, *(t for t in asked if lately(t, 86400))} if isinstance(asked, list)
                             else self._asked)
        self._auto = sorted({*self._auto, *(t for t in auto if lately(t, 3600))} if isinstance(auto, list)
                            else self._auto)
        if isinstance(spared, dict):
            self._spared = {**{norm_ip(ip): t for ip, t in spared.items() if lately(t, SPARE_SECONDS)}, **self._spared}

    def _save(self) -> bool:
        """Whether a restart will find what is so now, or something safer."""
        now = self._clock()
        text = json.dumps({
            "mode": self.mode, "proven": self.proven, "provenWith": self.proven_with,
            "asked": self._asked, "auto": self._auto,
            "spared": {ip: t for ip, t in self._spared.items() if now - t < SPARE_SECONDS}})
        try:
            if not self.readable:               # what it holds is not known, and would be lost
                raise OSError(errno.EBUSY, "the file is held by another program")
            core._atomic_write(self.path, text)
        except OSError as exc:
            self._unsaved = True                # tried again at every pass
            core._storage("cannot write the response settings", exc)
            if not self.readable and not self._chosen:
                return True                     # what the owner chose is still in there
            return self.mode == "auto" or self._disarm()
        self._unsaved = False
        core._storage("cannot write the response settings", None)
        return True

    def _disarm(self) -> bool:
        """The file could not be replaced, and may still say "auto". It must not.

        Writing over the start of it needs no room on a full disk, and deleting
        it needs none either. Without a file nothing is blocked by itself.
        """
        try:
            size = self.path.stat().st_size
            # without the word that a block was shown to hold: which firewall that
            # was with does not fit here, and it can be tested again
            short = json.dumps({"mode": self.mode}).encode()
            if len(short) <= size:
                with self.path.open("r+b") as fh:
                    fh.write(short.ljust(size))
                    fh.flush()
                    os.fsync(fh.fileno())
                return True
        except FileNotFoundError:
            return True
        except OSError:
            pass
        try:
            self.path.unlink()
            return True
        except FileNotFoundError:
            return True
        except OSError:
            return False

    def auto_problem(self, first_layer: tuple[bool, str]) -> str:
        """Why automatic blocking cannot be offered, or ''."""
        if not first_layer[0]:
            return f"{first_layer[1]} FirewallMate is a second layer: it needs a working firewall underneath."
        if not self.proven:
            return "A block has not been shown to hold on this PC yet."
        if self.proven_with and self.proven_with != first_layer[1]:
            return "The firewall underneath has changed since a block was shown to hold. Test it again."
        return ""

    def tested(self, held: bool, first_layer: tuple[bool, str]) -> None:
        """The result of the test in prove.py. It never switches Automatic on, only off."""
        with self._lock:
            self._chosen = True
            self.proven = time.strftime("%Y-%m-%d") if held else None
            self.proven_with = clean_text(first_layer[1], 200) if held else None
            if not held and self.mode == "auto":
                self.mode = "ask"
            self._save()
            self._log("Block test: the block holds" if held else "Block test: the block does not hold",
                      "Tested with another device, from the dashboard.")

    def set_mode(self, mode, first_layer: tuple[bool, str]) -> None:
        if mode not in MODES:
            raise RespondError(f"choose one of {', '.join(MODES)}")
        problem = self.auto_problem(first_layer) if mode == "auto" else ""
        if problem:
            raise RespondError(problem)
        with self._lock:
            if mode == self.mode and self.readable and not self._unsaved:
                return
            changed, self.mode, self._chosen = mode != self.mode, mode, True
            saved = self._save()
            if changed:
                self._log(f"Response mode set to {mode}", "Chosen on the dashboard.")
            if not saved:
                raise RespondError(NOT_KEPT)

    def settled(self, ip) -> None:
        """The owner blocked this address for good: nothing is left to decide about it."""
        with self._lock:
            for case in self._cases.values():
                if case["source"] == norm_ip(ip) and case["state"] in _OPEN:
                    case.update(state="closed", note="you blocked this address")

    def stop(self) -> int:
        """The big red button: no automation, no suggestions pending, no blocks.

        All of it is done before anything that went wrong is reported.
        """
        with self._lock:
            self.mode, self._chosen = "advise", True
            saved = self._save()
            for case in self._cases.values():
                if case["state"] in _OPEN:
                    case.update(state="closed", note="stopped by you")
            lifted, stuck = len(self.blocks.active()), ""
            try:
                self.blocks.close()
            except WfpError as exc:
                lifted, stuck = 0, str(exc)
            else:
                self._why.clear()
            self._was_blocked.clear()
            self._log("All automatic responses stopped", stuck or f"{lifted} temporary block(s) lifted.")
            wrong = " ".join(filter(None, (stuck, "" if saved else NOT_KEPT)))
            if wrong:
                raise RespondError(wrong)
            return lifted

    # ---------------------------------------------------------------- cases
    def consider(self, events: list[dict], refused) -> None:
        """Open a case for each finding with a remote party worth asking about.

        `refused(ip)` says why an address may not be blocked; there is nothing
        to decide about one of those.
        """
        now = self._clock()
        with self._lock:
            self.blocks.check()                 # lifts what is past its time, also after this PC slept
            again = self.blocks.restored()
            if again:
                self._log("Temporary blocks made again", "Windows' filtering service had dropped them, so for a time "
                          f"they were not in force: {', '.join(again)}.")
            if not self.readable:
                self._load()
                if self.readable:
                    self._log(f"The response settings can be read again: {self.mode}",
                              "Another program had held the file since FirewallMate started.")
            if self._unsaved:
                self._save()
            self._expire(now)
            for event in events:
                key, source = event.get("key"), norm_ip(event.get("source"))
                if (not isinstance(key, str) or event.get("kind") not in KINDS or not source
                        or (event.get("severity") == "info" and event.get("kind") != "unusual")
                        # anybody can write any sender on a UDP packet, also that of a friend
                        or (event.get("meta") or {}).get("protocol") == "udp"
                        or refused(source)):
                    continue
                if source in self.blocks.active():
                    if key in self._judged:
                        self._was_blocked[key] = source
                        self._guesses[key] = _guesses(event)
                    continue
                rank = _RANK.get(str(event.get("severity")), 0)
                asked = self._judged.get(key)
                if (asked and rank <= asked[0] and now - asked[1] < ASK_AGAIN_AFTER
                        and not self._much_more(key, event)):
                    continue
                if any(c["source"] == source and c["state"] == "suggested" and rank <= c["rank"]
                       for c in self._cases.values()):
                    continue                    # the owner is being asked about it; looked at again after that
                self._judged[key] = (rank, now)
                self._guesses[key] = _guesses(event)
                self._was_blocked.pop(key, None)
                title = clean_text(event.get("title"), 200)
                # One visitor is one question, not one per finding. Only while the
                # question has not been sent: what comes later was not judged by it.
                case = next((c for c in self._cases.values()
                             if c["source"] == source and c["state"] == "waiting"), None)
                if case:
                    if rank > case["rank"]:
                        case.update(key=key, rank=rank, title=title, not_before=0.0)
                    case["keys"].add(key)
                    continue
                for done in [i for i, c in self._cases.items() if c["key"] == key and c["state"] == "closed"]:
                    del self._cases[done]
                case = {"id": secrets.token_hex(8), "key": key, "keys": {key}, "source": source, "rank": rank,
                        "title": title, "opened": now, "since": now, "tries": 0, "not_before": 0.0,
                        "state": "waiting", "choice": None, "reason": "", "provider": "", "note": ""}
                self._cases[case["id"]] = case
                if len(self._cases) > 4 * CASES_KEPT:
                    self._make_room()           # thousands at once would make each one slower than the last
            self._make_room()

    def release(self, belonging, routers=()) -> None:
        """Lift each temporary block on an address that turned out to be one of ours.

        `belonging(ip)` says what it is known to be, or ''. It was a stranger
        when it was blocked. Since then it became this PC's router, or the
        owner trusted it, and a block made now would be refused.

        On a local network any machine can announce itself as a router or a DNS
        server, a blocked one too. So while a router from the time of the block
        (`routers` are those of now) is still there, that alone lifts nothing.
        """
        with self._lock:
            self._kept = ""
            self._routers = frozenset(norm_ip(r) for r in routers or () if isinstance(r, str))
            held = {*self.blocks.active(), *self.blocks.waiting()}
            self._claims &= held
            self._routers_then = {ip: then for ip, then in self._routers_then.items() if ip in held}
            for ip in sorted(held):
                why = belonging(ip)
                if not why:
                    self._claims.discard(ip)
                    continue
                was_for = self._why.get(ip, "")
                look = f"It had been blocked for: {was_for or 'not known any more'}."
                if why == A_LIFELINE and self._routers & self._routers_then.get(ip, frozenset()):
                    self._kept += (f"{ip} is blocked and now acts as this PC's router, DNS or DHCP server, while the "
                                   "router from before is still there. The block stays. A hostile machine can do that: "
                                   "check your network. If you changed it yourself, press Unblock now. ")
                    if ip not in self._claims:
                        self._claims.add(ip)
                        self._log("Check your network: a blocked address acts as this PC's router or DNS server",
                                  f"{ip} is now named as this PC's router, DNS or DHCP server, while the router from "
                                  f"before is still there. The block stays. {look}", ip, "warning")
                        self._tell("⚠️ Check your network", f"{ip}, which is blocked, now acts as this PC's router or "
                                                            "DNS server. The block stays.")
                    continue
                try:
                    self.blocks.remove(ip)
                except WfpError as exc:
                    self._kept += f"The block on {ip} should be lifted, because {why}, but that failed: {exc}. "
                    continue
                self._why.pop(ip, None)
                self._was_blocked = {k: v for k, v in self._was_blocked.items() if v != ip}
                for case in self._cases.values():
                    if case["source"] == ip and case["state"] == "blocked":
                        case.update(state="closed", note=f"the block was lifted: {why}")
                if why == A_LIFELINE:
                    self._log(f"Block on {ip} lifted: check your network",
                              f"It was lifted because {why}. {look} If you did not change your network, a hostile "
                              "machine may have taken over that part.", ip, "warning")
                    self._tell("⚠️ Block lifted: check your network", f"{ip} was blocked, and now {why}.")
                    continue
                self._log(f"Block on {ip} lifted", f"It was lifted because {why}.", ip)
                self._tell("🛡️ A temporary block was lifted", f"{ip}: {why}.")

    def _much_more(self, key: str, event: dict) -> bool:
        """Whether an answer already given no longer covers this finding.

        "Nothing" to a few wrong passwords says nothing about hundreds. And
        when a block has run out and it goes on, that is a new question: an
        hour's block must not buy the rest of the day.
        """
        count, then = _guesses(event), self._guesses.get(key, 0)
        if key not in self._was_blocked:
            return then > 0 and count >= then * MUCH_MORE
        self._guesses[key] = min(count, then)       # old ones drop out of the log meanwhile
        return event.get("kind") in _LIVE or count > then

    def _forget(self, case: dict) -> None:
        """Nobody has judged what this case is about: look at it again."""
        for key in case["keys"]:
            self._judged.pop(key, None)

    def _make_room(self) -> None:
        """Finished cases go first, then the least serious and newest that waits.

        One that is being answered, or waits for the owner, never goes: a flood
        of small findings must not push out the one that matters. What was
        dropped unasked is looked at again on the next pass.
        """
        while len(self._cases) > CASES_KEPT:
            done = next((i for i, c in self._cases.items() if c["state"] not in _OPEN), None)
            if done is None:
                waiting = [c for c in reversed(self._cases.values()) if c["state"] == "waiting"]
                if not waiting:
                    return
                least = min(waiting, key=lambda c: c["rank"])
                done = least["id"]
                self._forget(least)
            del self._cases[done]

    def _expire(self, now: float) -> None:
        self._judged = {k: v for k, v in self._judged.items() if now - v[1] < ASK_AGAIN_AFTER}
        self._guesses = {k: v for k, v in self._guesses.items() if k in self._judged}
        self._was_blocked = {k: v for k, v in self._was_blocked.items() if k in self._judged}
        for case in self._cases.values():
            if case["state"] == "asking" and now - case["since"] > ANSWER_WITHIN:
                self._again(case, "the AI did not answer in time")
            elif case["state"] == "suggested" and now - case["since"] > SUGGESTION_LASTS:
                case.update(state="closed", note="not acted on in time")

    def _again(self, case: dict, why: str) -> None:
        """No answer is not an answer: ask again later, a few times, ever further apart."""
        case["tries"] += 1
        if case["tries"] >= TRIES:
            case.update(state="closed", note=why)
        else:
            case.update(state="waiting", note=f"{why}; it is asked again later",
                        not_before=self._clock() + RETRY_AFTER * 4 ** (case["tries"] - 1))

    def next_case(self) -> dict | None:
        """The most serious case for the AI, if it may be asked again yet."""
        now = self._clock()
        with self._lock:
            self._expire(now)
            self._asked = [t for t in self._asked if 0 <= now - t < 86400]
            day = ASKS_PER_DAY - len(self._asked)
            hour = ASKS_PER_HOUR - sum(1 for t in self._asked if now - t < 3600)
            if (day <= 0 or hour <= 0
                    or any(c["state"] == "asking" for c in self._cases.values())):
                return None
            waiting = [c for c in self._cases.values() if c["state"] == "waiting" and now >= c["not_before"]]
            if not waiting:
                return None
            case = max(waiting, key=lambda c: (c["rank"], -c["opened"]))      # the oldest of the most serious
            if case["rank"] <= _RANK["info"] and (day <= KEPT_PER_DAY or hour <= KEPT_PER_HOUR):
                return None
            return {"id": case["id"], "key": case["key"]}

    def taken(self, case_id) -> None:
        """The advisor has started on this case."""
        with self._lock:
            case = self._find(case_id, "waiting")
            case.update(state="asking", since=self._clock())
            self._asked.append(self._clock())
            self._save()

    def _find(self, case_id, *states: str) -> dict:
        case = self._cases.get(case_id) if isinstance(case_id, str) else None
        if case is None or case["state"] not in states:
            raise RespondError("that case is no longer open")
        return case

    def failed(self, case_id, error: str) -> None:
        """No answer came. Before the AI was asked, that costs no question: what
        was gone by then is looked at again if it comes back."""
        with self._lock:
            case, why = self._find(case_id, "asking", "waiting"), clean_text(error, 200) or "the AI failed"
            if case["state"] == "waiting":
                self._forget(case)
                case.update(state="closed", note=why)
            else:
                self._again(case, why)

    def decide(self, case_id, choice, reason: str, provider: str, refused, auto_problem: str) -> dict:
        """The AI's word on a case. Returns the case as it now stands."""
        with self._lock:
            self._expire(self._clock())
            case = self._find(case_id, "asking")
            case.update(reason=clean_text(reason, 400), provider=clean_text(provider, 40), since=self._clock())
            if not isinstance(choice, str) or choice not in CHOICES:
                case.update(state="closed", note="the AI's answer was not one of the choices, so it was ignored")
                return dict(case)
            case["choice"] = choice
            if choice == "nothing":
                case.update(state="closed", note="the AI saw no need to act")
            elif choice == "notify":
                case.update(state="closed", note="the AI thinks you should look at this")
                self._tell("🔎 Worth a look", case["title"])
            elif self.mode == "advise":
                case.update(state="closed", note="the AI would block it; in this mode nothing is blocked")
                self._tell("🔎 The AI would block this address", case["title"])
            else:
                hold = self._why_not_auto(case, auto_problem) if self.mode == "auto" else ""
                if self.mode == "auto" and not hold:
                    try:
                        self._block(case, refused, by="automatically")
                        self._auto.append(self._clock())
                        self._save()
                    except RespondError as exc:
                        case.update(state="closed", note=str(exc))
                else:
                    case.update(state="suggested", note=hold)
                    self._tell("🛡️ Block suggested - your decision", f"{case['title']}. Open the dashboard to "
                               "approve or dismiss it.")
            return dict(case)

    def _why_not_auto(self, case: dict, auto_problem: str) -> str:
        now = self._clock()
        self._auto = [t for t in self._auto if 0 <= now - t < 3600]
        if auto_problem:
            return auto_problem
        if len(self._auto) >= AUTO_BLOCKS_PER_HOUR:
            return "the limit for automatic blocks this hour is reached"
        if now - self._spared.get(case["source"], float("-inf")) < SPARE_SECONDS:
            return "you lifted a block on this address not long ago"
        return ""

    def _block(self, case: dict, refused, by: str) -> None:
        source, seconds = case["source"], CHOICES[case["choice"]]
        why_not = refused(source)
        if why_not:
            raise RespondError(f"{source} was not blocked: {why_not}")
        if self.blocks.active().get(source, 0) > seconds:       # an older, milder answer never shortens one
            case.update(state="blocked", since=self._clock(), note="already blocked for longer")
            return
        try:
            self.blocks.add(source, seconds)
        except WfpError as exc:
            raise RespondError(f"{source} was not blocked: {exc}") from exc
        self._why[source] = case["title"]
        self._routers_then[source] = self._routers
        length = "a day" if seconds >= 86400 else "an hour"
        case.update(state="blocked", since=self._clock(), note=f"blocked {by} for {length}")
        self._log(f"{source} blocked {by} for {length}", f"Reason: {case['title']}", source)
        self._tell("🛡️ Address blocked for a while", f"{source}, for {length}. Undo it on the dashboard.")

    # ------------------------------------------------------ the owner's clicks
    def approve(self, case_id, refused) -> dict:
        with self._lock:
            self._expire(self._clock())
            case = self._find(case_id, "suggested")
            self._block(case, refused, by="with your approval")
            return dict(case)

    def dismiss(self, case_id) -> dict:
        with self._lock:
            case = self._find(case_id, "suggested")
            case.update(state="closed", note="dismissed by you")
            return dict(case)

    def lift(self, ip) -> None:
        with self._lock:
            address = norm_ip(ip) if isinstance(ip, str) else ""
            try:
                if not self.blocks.remove(address):
                    raise RespondError("that address is not blocked")
            except WfpError as exc:
                raise RespondError(str(exc)) from exc
            self._spared[address] = self._clock()
            self._was_blocked = {k: v for k, v in self._was_blocked.items() if v != address}   # the owner has decided
            self._save()
            self._why.pop(address, None)
            for case in self._cases.values():
                if case["source"] == address and case["state"] == "blocked":
                    case.update(state="closed", note="you lifted the block")
            self._log(f"Block on {address} lifted", "Undone on the dashboard.", address)

    _log = staticmethod(write_down)

    def view(self, first_layer: tuple[bool, str]) -> dict:
        with self._lock:
            now = self._clock()
            self._expire(now)
            active = self.blocks.active()
            for case in self._cases.values():
                if case["state"] == "blocked" and case["source"] not in {*active, *self.blocks.waiting()}:
                    case.update(state="closed", note="the block has ended")
            fields = ("id", "key", "title", "source", "state", "choice", "reason", "provider", "note")
            return {
                "blockProblem": f"{self._kept}{self.blocks.problem}".strip(),
                "mode": self.mode, "modes": list(MODES), "proven": self.proven,
                "firstLayer": {"ok": first_layer[0], "text": first_layer[1]},
                "autoProblem": self.auto_problem(first_layer),
                "cases": [{f: c[f] for f in fields} for c in reversed(self._cases.values())],
                "blocks": [{"ip": ip, "secondsLeft": int(left), "why": self._why.get(ip, "")}
                           for ip, left in active.items()],
                "asksLeft": max(0, min(ASKS_PER_DAY - sum(1 for t in self._asked if 0 <= now - t < 86400),
                                       ASKS_PER_HOUR - sum(1 for t in self._asked if 0 <= now - t < 3600))),
                "askLimit": self._ask_limit(now),
            }

    def _ask_limit(self, now: float) -> str:
        """What the owner must know once the AI has had all the questions it may get, or ""."""
        asked = sorted(t for t in self._asked if 0 <= now - t < 86400)
        wait = max((asked[-most] + span - now for most, span in ((ASKS_PER_DAY, 86400), (ASKS_PER_HOUR, 3600))
                    if len(asked) >= most), default=0)
        if wait <= 0:
            return ""
        until = f"{math.ceil(wait / 60)} minute(s)" if wait < 5400 else f"{round(wait / 3600)} hours"
        return (f"The AI has had all the questions it may get for now, {ASKS_PER_HOUR} an hour and {ASKS_PER_DAY} a "
                f"day. Many addresses at once can use them up. It is asked again in about {until}. Until then it "
                "judges no new threat, and no new one is blocked because of it. The alerts carry on.")
