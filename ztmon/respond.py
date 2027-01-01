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
from collections import Counter
from collections.abc import Callable, Iterable
from datetime import datetime, timezone
from typing import NamedTuple

from . import core, statefile, vpn
from .core import clean_text, norm_ip
from .wfp import Blocks, WfpError

MODES = ("advise", "ask", "auto")
# What each word the AI may say means. Nothing else is understood.
CHOICES: dict[str, int] = {"nothing": 0, "notify": 0, "block_hour": 3600, "block_day": 86400}

KINDS = {"zt-inbound", "inbound", "failed-logon", "remote-logon", "smb-session", "unusual"}
ASKS_PER_HOUR = 6               # what the AI is asked, so that a noisy night does not use up a plan
ASKS_PER_DAY = 30
KEPT_PER_HOUR, KEPT_PER_DAY = 3, 10     # of those, kept for alerts: notes alone may not use them up
CRITICAL_PER_HOUR, CRITICAL_PER_DAY = 2, 5      # and of those, kept for critical alerts: warnings may not either
OTHERS_PER_HOUR, OTHERS_PER_DAY = 1, 5  # not for one neighbourhood: a neighbour can take thousands of addresses
AUTO_BLOCKS_PER_HOUR = 5
CASES_KEPT = 30
ANSWER_WITHIN = 600.0           # after this the AI's answer no longer counts
SUGGESTION_LASTS = 3600.0       # a click on yesterday's suggestion is not a decision about today
ASK_AGAIN_AFTER = 86400.0
TRIES, RETRY_AFTER = 4, 600.0   # when the AI fails: again after 10 minutes, 40 minutes, and 2 h 40
SPARE_SECONDS = 86400.0         # a block the owner lifted is not made again by itself
_OPEN = ("waiting", "asking", "suggested")
_RANK = {"info": 0, "warning": 1, "critical": 2}
# rank -> the last questions of an hour and of a day that it may not use, and what its case says meanwhile
_HELD_BACK = {0: (KEPT_PER_HOUR, KEPT_PER_DAY, "the last questions of the hour and the day are kept for alerts, "
                                               "so the AI is asked about this later"),
              1: (CRITICAL_PER_HOUR, CRITICAL_PER_DAY, "the last questions of the hour and the day are kept for "
                                                       "critical alerts, so the AI is asked about this later")}
_KEPT_NOTES = tuple(text for _, _, text in _HELD_BACK.values())
SHARE_USED = ("the AI was asked about addresses close to this one as often as it may be for now: the rest of its "
              "questions is for addresses from elsewhere")
UNREAD_TOLD = 300.0             # settings that cannot be read for so long are told: a scanner lets go of them sooner
MUCH_MORE = 10                  # this many times the wrong passwords is a new question
_LIVE = {"zt-inbound", "inbound", "smb-session"}        # on the page only while it is happening


NOT_KEPT = ("Automatic is off now, but that could not be saved, so it could be on again after a restart. "
            "Make room on the disk, then press the button again.")


NOT_COUNTED = ("the response settings could not be saved, so after a restart the limit for automatic blocks "
               "would not count this one")

AUTO_NOT_KEPT = ("Automatic was not switched on: the response settings cannot be saved now, and its limits have to "
                 "outlast a restart. Nothing else has changed. Make room on the disk, then press the button again.")
AUTO_WAITS = ("Automatic is on, but it asks you first until the response settings can be saved again: its limits have "
              "to outlast a restart. Make room on the disk.")

CHANGED = "that changed just now, so it was left as it is. Try again"
LIFT_NOT_KEPT = ("The block is lifted, but that could not be saved, so after a restart Automatic could block this "
                 "address again by itself. Make room on the disk, or switch Automatic off.")

# Automatic was on, and this start could not go on with it. Said once, and on the page until a mode is chosen.
LOST = ("Automatic is off since FirewallMate started again: its limits could not be saved before that, or their file "
        "was damaged. It asks you first now. To have Automatic again, test that blocks hold, then switch it on.")

# The file with the choices was damaged or is gone. Said once, and on the page until a mode is chosen.
GONE = ("The file with your response settings was damaged or is gone, so what you had chosen is not known, and neither "
        "is which blocks you had lifted. {now} Choose the mode again on the dashboard. For Automatic, test first that "
        "blocks hold.")
_NOW = {"advise": "Until you choose, the AI only gives advice: nothing is blocked, and no block is suggested to you.",
        "ask": "Until you choose, it asks you before each block."}

NOT_ASKED = ("The AI is not asked about threats now: a question could not be counted, because nothing can be saved, "
             "and after a restart it could be asked more often than it may. This is tried again all the time. The "
             "alerts carry on.")

A_LIFELINE = "it is this PC's router, DNS or DHCP server"


MAY_BE_OURS = ("a program on this PC may have opened that connection itself, and FirewallMate cannot see which side "
               "did: so this one waits for your click")
NOW_KNOWN = "Windows says by now that this visitor came in, so the AI is asked again"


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


def _addresses(found) -> frozenset[str]:
    return frozenset(norm_ip(a) for a in found or () if isinstance(a, str))


class Place(NamedTuple):
    """By what a network is known again: its routers. By this PC's own addresses in it only if there was no router."""
    routers: frozenset[str] = frozenset()
    own: frozenset[str] = frozenset()

    def still(self, now: Place) -> bool:
        return bool(self.routers & now.routers if self.routers else self.own & now.own)


def _only_here(ip: str, kinds: dict[str, dict]) -> bool:
    """Not an address that this PC takes along: a link-local one goes with the card, a VPN's with the VPN."""
    try:
        return not ipaddress.ip_address(ip).is_link_local and kinds.get(ip, {}).get("class") not in ("zt", "vpn")
    except ValueError:
        return False


def place_of(snap: dict) -> Place:
    own = _addresses(row.get("ip") for row in snap.get("netKinds") or [] if isinstance(row, dict))
    kinds = vpn.interface_classes(snap)
    # With nothing else those count: else a network of link-local addresses only would never be the same one, and a
    # blocked machine there could free itself
    return Place(_addresses(snap.get("routers")), frozenset(ip for ip in own if _only_here(ip, kinds)) or own)


def _near(ip: str) -> str:
    """The neighbourhood of an address. Whoever is in one can take another address there, and with IPv6 thousands."""
    try:
        return str(ipaddress.ip_network((ip, 24 if ipaddress.ip_address(ip).version == 4 else 48), strict=False))
    except ValueError:
        return ip


def _guesses(event: dict) -> int:
    """How many failed sign-ins a finding stands for."""
    meta = event.get("meta")
    count = meta.get("count") if event.get("kind") == "failed-logon" and isinstance(meta, dict) else 0
    return count if type(count) is int and count > 0 else 0


def _newest(event: dict) -> int | float | None:
    """The newest thing a finding stands for: its number in the log, or a time. None: it does not say."""
    meta = event.get("meta")
    mark = meta.get("newest") if isinstance(meta, dict) else None
    return mark if _a_time(mark) else None


def write_down(title: str, detail: str, source: str | None = None, severity: str = "info") -> None:
    """A line in the history about something that was done: by the owner, by the AI's answer, or by itself."""
    try:
        core.append_event({"key": f"response:{secrets.token_hex(4)}", "severity": severity, "kind": "response",
                           "title": title, "detail": detail, "source": source, "meta": {},
                           # as exact as a finding's: what was done about one must not come before it
                           "ts": datetime.now(timezone.utc).astimezone().isoformat(), "new": True})
    except (OSError, ValueError, TypeError):
        pass                                    # what was done matters more than its history line


def _a_time(at) -> bool:
    """A number to reckon with: not NaN, and not one with hundreds of digits."""
    return (type(at) is float and at == at) or (type(at) is int and at.bit_length() < 64)


def _limits(data: dict) -> bool:
    """Whether a file holds the limits and the lifted blocks as they are written, all of them."""
    def times(found) -> bool:
        return all(_a_time(at) for at in found)
    asked, auto, spared = data.get("asked"), data.get("auto"), data.get("spared")
    return (isinstance(asked, list) and isinstance(auto, list) and isinstance(spared, dict)
            and times(asked) and times(auto) and times(spared.values()))


NOT_GIVEN: tuple[str, str, frozenset[str], bool] = ("", "", frozenset(), False)


class Responder:
    """The cases, the mode, and the blocks made for them."""

    def __init__(self, blocks: Blocks | None = None, clock=time.monotonic, tell=None, wall=time.time, about=None):
        self.blocks = blocks or Blocks()
        # The PC's clock can be set, also by another machine: that must not free a limit. It is
        # used only for what the file holds, which has to mean something after a restart.
        self._clock, self._wall = clock, wall
        self._tell = tell or (lambda title, text: None)
        # That it cannot do what the owner chose: (kind, title, text). To be told also with the notifications off
        self._about = about or self._say
        self._lock = threading.RLock()
        self.path = core.DATA / "respond.json"
        self.mode = "ask"
        self.proven: str | None = None          # when a block was seen to hold here
        self.proven_with: str | None = None     # and which firewall was in charge then
        self._cases: dict[str, dict] = {}       # id -> case, oldest first
        # finding -> how serious it was when asked about, when that was, and its address
        self._judged: dict[str, tuple[int, float, str]] = {}
        self._guesses: dict[str, int] = {}      # finding -> failed sign-ins when asked about, or under a block since
        self._newest: dict[str, int | float | None] = {}        # and the newest thing in it then
        # finding -> how serious it was, when last seen under a block made after it was asked about; its address.
        # Also when Automatic could not make that block.
        self._was_blocked: dict[str, tuple[int, float, str]] = {}
        self._aside: set[str] = set()           # findings whose case was closed for the mode alone
        self._note = self.path.with_name("respond-asked.json")      # when the AI was asked, once more
        self._asked: list[float] = []
        self._askers: list[tuple[float, str]] = []      # about which neighbourhood, since the start
        self._assumed: float | None = None      # so many as it may be were asked then: neither file could be read
        # the case given out last, as it was then: its id, what the question is about, its findings, whether in doubt
        self._given: tuple[str, str, frozenset[str], bool] = NOT_GIVEN
        self._uncounted = False                 # the last question could not be written down, so it was not asked
        self._auto: list[float] = []
        self._spared: dict[str, float] = {}
        self._why: dict[str, str] = {}          # blocked address -> what for
        self._place = Place()                   # the network that this PC was in at the last look
        self._place_then: dict[str, Place] = {}         # blocked address -> the network at that time
        self._claims: set[str] = set()          # blocked addresses that call themselves a router, already told
        self._kept = ""                         # a block that should have been lifted, and could not be
        self._unsaved = False                   # the file says something else than this does
        self._armed = False                     # and what it says may be "auto", with fewer limits than these
        self._chosen = False                    # the mode was set, or the block tested, since the start
        self._lost = ""                         # Automatic could not go on after a start: "new", then "told"
        self._gone = ""                         # what was chosen is not known: "new", then "told"
        self._telling: set[str] = set()         # which of those two is being told, see _told
        self._began, self._unread_told = clock(), False
        self.readable = False
        self._load()

    # ------------------------------------------------------------- settings
    def _load(self) -> None:
        there, before = self.path.exists(), self.mode
        data, self.readable = core.read_kept(self.path, "the response settings")
        now, wall = self._clock(), self._wall()

        def lately(at, seconds: float) -> bool:
            return _a_time(at) and wall - at < seconds

        def here(at: float) -> float:           # later than now: the clock was set back since, so it counts as now
            return now - max(0.0, wall - at)
        again = core.noted(self._note, wall)
        self._asked = core.both(self._asked, map(here, again or ()))
        if self.readable and self._assumed is not None:
            self._asked, self._assumed = [t for t in self._asked if t != self._assumed], None
        elif not self.readable and again is None and self._assumed is None:
            self._asked, self._assumed = [now] * ASKS_PER_DAY, now
            self._count()                       # so that it ends after a day, also if the PC is switched off meanwhile
        if data is None:
            if not self._chosen:                # or what was chosen since then counts
                if there:                       # damaged, or held by another program: the careful mode
                    self.mode = "advise"
                if self.readable and (there or again is not None):      # a count, and no settings beside it
                    self._gone = "new"
            if there and self.readable:
                self._save()                    # or the next start would find no file, and take the usual one
            return
        if not self._chosen:                    # read late, what was chosen since then counts
            mode, proven, beside = data.get("mode"), data.get("proven"), data.get("provenWith")
            self.mode = mode if mode in MODES else "advise"
            if mode not in MODES:
                self._gone, self._unsaved = "new", True
            elif mode != "auto" and data.get("gone") in ("new", "told"):
                self._gone = data["gone"]
            if not self.proven:                 # else a test since the start has shown it, and that is newer
                self.proven = clean_text(proven, 40) if isinstance(proven, str) and proven else None
                self.proven_with = clean_text(beside, 200) if isinstance(beside, str) and beside else None
            # Not what was written: Automatic does not go on without its limits
            if self.mode == "auto" and not (self.proven and _limits(data)):
                self._lose()
            elif self.mode == "ask" and data.get("lost") in ("new", "told"):
                self._lost = data["lost"]
        elif self.mode == "auto" and not _limits(data):
            self._lose()
        # The limits and the lifted blocks outlast a restart
        asked, auto, spared = data.get("asked"), data.get("auto"), data.get("spared")
        if isinstance(asked, list):
            self._asked = core.both(self._asked, sorted(here(t) for t in asked if lately(t, 86400))[-ASKS_PER_DAY:])
        if isinstance(auto, list):
            self._auto = sorted([*self._auto, *(here(t) for t in auto if lately(t, 3600))])
        if isinstance(spared, dict):
            self._spared = {**{norm_ip(ip): here(t) for ip, t in spared.items() if lately(t, SPARE_SECONDS)},
                            **self._spared}
        for found in (asked, auto, spared.values() if isinstance(spared, dict) else ()):
            if isinstance(found, Iterable) and any(_a_time(at) and at > wall for at in found):
                self._unsaved = True            # written down as now, or it would be now again after each start
        if before == "advise" != self.mode:     # it was a stand-in
            self._take_up_again()

    def _lose(self) -> None:
        """Automatic cannot go on. As after a full disk, a block has to be shown to hold again."""
        self.mode, self._lost, self.proven, self.proven_with = "ask", "new", None, None

    def _save(self) -> bool:
        """Whether a restart will find what is so now, or something safer."""
        now, wall = self._clock(), self._wall()
        text = json.dumps({
            "mode": self.mode, "proven": self.proven, "provenWith": self.proven_with,
            "lost": self._to_keep("lost", self._lost), "gone": self._to_keep("gone", self._gone),
            "asked": [wall - (now - t) for t in self._asked], "auto": [wall - (now - t) for t in self._auto],
            "spared": {ip: wall - (now - t) for ip, t in self._spared.items() if now - t < SPARE_SECONDS}})
        try:
            if not self.readable:               # what it holds is not known, and would be lost
                raise OSError(errno.EBUSY, "the file is held by another program")
            core._atomic_write(self.path, text)
        except OSError as exc:
            self._unsaved = True                # tried again at every pass
            core._storage("cannot write the response settings", exc)
            self._armed = True
            if not self.readable and not self._chosen:
                return True                     # what the owner chose is still in there
            if not self.readable and self.mode == "auto":
                return True                     # its limits are still to be read: not written over
            self._armed = not self._disarm()
            return self.mode == "auto" or not self._armed
        self._unsaved = self._armed = False
        core._storage("cannot write the response settings", None)
        return True

    def _count(self) -> bool:
        """Write down when the AI was asked, where that also works while the settings cannot be saved."""
        now, wall = self._clock(), self._wall()
        return core.note_down(self._note, [wall - (now - t) for t in self._asked])

    def _disarm(self) -> bool:
        """The file could not be replaced, and may still say "auto". It must not.

        Not even while Automatic is on: the limits and the lifted blocks in it
        are older than those of now, and a restart would go on with them.

        Writing over the start of it needs no room on a full disk, and deleting
        it needs none either. Without a file nothing is blocked by itself.
        """
        try:
            size = self.path.stat().st_size
            # without the word that a block was shown to hold: which firewall that
            # was with does not fit here, and it can be tested again
            lost = "new" if self.mode == "auto" else self._to_keep("lost", self._lost)
            gone = self._to_keep("gone", self._gone)
            short = json.dumps({"mode": "ask" if self.mode == "auto" else self.mode,
                                **({"lost": lost} if lost else {}),
                                **({"gone": gone} if gone else {})}).encode()
            if len(short) <= size:
                with statefile.opened(self.path, "r+b") as fh:
                    fh.write(short.ljust(size))
                    fh.flush()
                    os.fsync(fh.fileno())
                return True
        except FileNotFoundError:
            return True
        except OSError:
            pass
        try:
            statefile.unlink(self.path)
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
            return LOST if self._lost else "A block has not been shown to hold on this PC yet."
        if self.proven_with and self.proven_with != first_layer[1]:
            return "The firewall underneath has changed since a block was shown to hold. Test it again."
        return ""

    def holds(self, beside: str) -> bool:
        """Whether a block was shown to hold with this firewall in charge. It is added beside that one,
        so that it shuts anybody out is only known from the test, and only for the firewall of then."""
        return bool(self.proven) and self.proven_with in (None, beside)

    def tested(self, held: bool, first_layer: tuple[bool, str]) -> None:
        """The result of the test in prove.py. It never switches Automatic on, only off."""
        with self._lock:
            if not held and not self.readable and not self._chosen:
                self._gone = "new"              # what the owner chose is written over, and not by them
            if self.readable or not held:       # else it would pass for a choice, and the mode in the file be lost
                self._chosen = True
            self.proven = time.strftime("%Y-%m-%d") if held else None
            self.proven_with = clean_text(first_layer[1], 200) if held else None
            if not held and self.mode == "auto":
                self.mode = "ask"
            if not held:
                self._lost = ""                 # there is a better reason now
            self._save()
            self._log("Block test: the block holds" if held else "Block test: the block does not hold",
                      "Tested with another device, from the dashboard.")

    def _not_known(self) -> bool:
        """Whether the mode the owner chose is lost, or in a file that cannot be read. `mode` is a stand-in then."""
        return bool(self._gone) or (not self.readable and not self._chosen)

    def does_less(self, mode) -> bool:
        """Whether this mode would do less for the owner than theirs, or could: theirs may not be known."""
        return mode in MODES and mode != "auto" and (
            self._not_known() or MODES.index(mode) < MODES.index(self.mode))

    def set_mode(self, mode, first_layer: tuple[bool, str], asked: bool = True) -> None:
        """`asked`: the owner said yes to it. Without that it is only done if it blocks no more by itself than now, and
        does no less for them."""
        if mode not in MODES:
            raise RespondError(f"choose one of {', '.join(MODES)}")
        problem = self.auto_problem(first_layer) if mode == "auto" else ""
        if problem:
            raise RespondError(problem)
        with self._lock:
            if not asked and (mode == "auto" != self.mode or self.does_less(mode)):
                raise RespondError(CHANGED)
            if mode == self.mode and self.readable and not self._unsaved and not self._gone:
                return
            changed = mode != self.mode or self._not_known()
            before = (self.mode, self._chosen, self._lost, self._gone)
            self.mode, self._chosen, self._lost, self._gone = mode, True, "", ""
            saved = self._save()
            if mode == "auto" and self._unsaved:    # it would hold every block back, and look as if it did not
                if not changed:
                    raise RespondError(AUTO_WAITS)
                self.mode, self._chosen, self._lost, self._gone = before
                self._save()                        # the file may say by now that Automatic was lost
                raise RespondError(AUTO_NOT_KEPT)
            for case in self._cases.values():
                if mode == "advise" and case["state"] == "suggested":
                    self._put_aside(case, "you chose advice only: in this mode nothing is blocked")
            if before[0] == "advise" != mode:
                self._take_up_again()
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

    def held_back(self) -> set[str]:
        """The addresses with a temporary block, also those that are blocked again in a moment."""
        return {*self.blocks.active(), *self.blocks.waiting()}

    def busy(self) -> bool:
        """Whether `stop` would end anything, or could."""
        with self._lock:
            return (self.mode != "advise" or self._not_known() or bool(self.held_back())
                    or any(case["state"] in _OPEN for case in self._cases.values()))

    def stop(self, asked: bool = True) -> int:
        """The big red button: no automation, no suggestions pending, no blocks.

        All of it is done before anything that went wrong is reported. `asked`: the
        owner said yes to it. Without that it is only done if there is nothing to end.
        """
        with self._lock:
            if not asked and self.busy():
                raise RespondError(CHANGED)
            ended = self.busy()
            self.mode, self._chosen, self._lost, self._gone = "advise", True, "", ""
            saved = self._save()
            for case in self._cases.values():
                if case["state"] in _OPEN:
                    self._put_aside(case, "stopped by you")
            lifted, stuck, held = len(self.blocks.active()), "", self.held_back()
            try:
                self.blocks.close()
            except WfpError as exc:
                lifted, stuck = 0, str(exc)
            else:
                self._why.clear()
                if held:                        # as with `lift`: Automatic does not make them again by itself
                    self._spared.update(dict.fromkeys(held, self._clock()))
                    saved = self._save()
            self._was_blocked.clear()
            if ended:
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
                self._log("Temporary blocks made again", "Windows' filtering service had dropped them, or another "
                          "block could not be lifted on time and all had to end, so for a time they were not in force: "
                          f"{', '.join(again)}.")
            if not self.readable:
                self._load()
                if self.readable:
                    self._log(f"The response settings can be read again: {self.mode}",
                              "Another program had held the file since FirewallMate started.")
                elif not (self._chosen or self._unread_told) and now - self._began >= UNREAD_TOLD:
                    self._unread_told = True
                    text = ("Another program holds the file, or it is damaged. Until it can be read, the AI only gives "
                            "advice: nothing is blocked, and no block is suggested to you. You can choose a mode on "
                            "the dashboard.")
                    self._about("response-unread", "Your response settings cannot be read", text, lambda: None)
            if self._gone == "new":
                self._gone = "told"
                self._telling.add("gone")
                self._save()
                self._about("response-lost", "Your response settings are lost", self._gone_text(),
                            lambda: self._told("gone"))
            if self._lost == "new":
                self._lost = "told"
                self._telling.add("lost")
                self._save()
                self._about("auto-lost", "Automatic is off", LOST, lambda: self._told("lost"))
            if self._unsaved:
                self._save()
            self._expire(now)
            for event in events:
                key, source = event.get("key"), norm_ip(event.get("source"))
                rank = _RANK.get(str(event.get("severity")), 0)
                if (not isinstance(key, str) or event.get("kind") not in KINDS or not source
                        or (event.get("severity") == "info" and event.get("kind") != "unusual")
                        # anybody can write any sender on a UDP packet, also that of a friend
                        or (event.get("meta") or {}).get("protocol") == "udp"
                        or refused(source)):
                    continue
                # Who opened it is not known, so an answer alone blocks nobody. A second finding about the same
                # visitor that has no such doubt is enough for Automatic.
                doubt = (event.get("meta") or {}).get("mayBeOurs") is True
                if not doubt:
                    self._no_doubt(key)
                if source in self.blocks.active():
                    if key in self._judged:
                        self._was_blocked[key] = (rank, now, source)
                        self._guesses[key], self._newest[key] = _guesses(event), _newest(event)
                    continue
                asked = self._answered(key)
                if (asked and rank <= asked[0] and now - asked[1] < ASK_AGAIN_AFTER
                        and not self._much_more(key, event)):
                    continue
                if any(c["source"] == source and c["state"] == "suggested" and rank <= c["rank"]
                       for c in self._cases.values()):
                    continue                    # the owner is being asked about it; looked at again after that
                self._judged[key] = (rank, now, source)
                self._aside.discard(key)
                self._guesses[key], self._newest[key] = _guesses(event), _newest(event)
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
                    case["doubt"] = case["doubt"] and doubt
                    continue
                for done in [i for i, c in self._cases.items() if c["key"] == key and c["state"] == "closed"]:
                    del self._cases[done]
                case = {"id": secrets.token_hex(8), "key": key, "keys": {key}, "source": source, "rank": rank,
                        "near": _near(source),
                        "title": title, "opened": now, "since": now, "tries": 0, "not_before": 0.0,
                        "state": "waiting", "choice": None, "reason": "", "provider": "", "note": "",
                        "held": False,          # Automatic would have blocked it, and could not at that moment
                        "doubt": doubt}
                self._cases[case["id"]] = case
                if len(self._cases) > 4 * CASES_KEPT:
                    self._make_room()           # thousands at once would make each one slower than the last
            self._make_room()

    def _to_keep(self, which: str, word: str) -> str:
        """The word for the file: "told" only once the owner was told. If this ends before, the next start tells it."""
        return "new" if word == "told" and which in self._telling else word

    def _told(self, which: str) -> None:
        with self._lock:
            self._telling.discard(which)
            self._save()

    def _gone_text(self) -> str:
        return GONE.format(now=_NOW.get(self.mode, "")) if self._gone else ""

    def release(self, belonging, place: Place | None = None) -> None:
        """Lift each temporary block on an address that turned out to be one of ours.

        `belonging(ip)` says what it is known to be, or ''. It was a stranger
        when it was blocked. Since then it became this PC's router, or the
        owner trusted it, and a block made now would be refused.

        On a local network any machine can announce itself as a router or a DNS
        server, a blocked one too. So while this PC is still in the network it was
        in then (`place` is the one of now), that alone lifts nothing.
        """
        with self._lock:
            self._kept = ""
            self._place = place = place or Place()
            held = {*self.blocks.active(), *self.blocks.waiting()}
            self._claims &= held
            self._place_then = {ip: then for ip, then in self._place_then.items() if ip in held}
            for ip in sorted(held):
                why = belonging(ip)
                if not why:
                    self._claims.discard(ip)
                    continue
                was_for = self._why.get(ip, "")
                look = f"It had been blocked for: {was_for or 'not known any more'}."
                then = self._place_then.get(ip, Place())
                if why == A_LIFELINE and then.still(place):
                    before = ("while the router from before is still there" if then.routers else
                              "and this PC is still in the network where it had no router")
                    self._kept += (f"{ip} is blocked and now acts as this PC's router, DNS or DHCP server, {before}. "
                                   "The block stays. A hostile machine can do that: "
                                   "check your network. If you changed it yourself, press Unblock now. ")
                    if ip not in self._claims:
                        self._claims.add(ip)
                        self._tell("⚠️ Check your network", f"{ip}, which is blocked, now acts as this PC's router or "
                                                            "DNS server. The block stays.")
                        self._log("Check your network: a blocked address acts as this PC's router or DNS server",
                                  f"{ip} is now named as this PC's router, DNS or DHCP server, {before}. "
                                  f"The block stays. {look}", ip, "warning")
                    continue
                try:
                    self.blocks.remove(ip)
                except WfpError as exc:
                    self._kept += f"The block on {ip} should be lifted, because {why}, but that failed: {exc}. "
                    continue
                self._why.pop(ip, None)
                for case in self._cases.values():
                    if case["source"] == ip and case["state"] == "blocked":
                        case.update(state="closed", note=f"the block was lifted: {why}")
                if why == A_LIFELINE:                       # nobody trusts it: that it was blocked stays known
                    self._tell("⚠️ Block lifted: check your network", f"{ip} was blocked, and now {why}.")
                    self._log(f"Block on {ip} lifted: check your network",
                              f"It was lifted because {why}. {look} If you did not change your network, a hostile "
                              "machine may have taken over that part.", ip, "warning")
                    continue
                self._was_blocked = {k: v for k, v in self._was_blocked.items() if v[2] != ip}
                self._tell("🛡️ A temporary block was lifted", f"{ip}: {why}.")
                self._log(f"Block on {ip} lifted", f"It was lifted because {why}.", ip)

    def _much_more(self, key: str, event: dict) -> bool:
        """Whether an answer already given no longer covers this finding.

        "Nothing" to a few wrong passwords says nothing about hundreds. And
        when a block has run out and it goes on, that is a new question: an
        hour's block must not buy the rest of the day. What is still in the
        log from before the block's end is not going on.
        """
        count, then = _guesses(event), self._guesses.get(key, 0)
        if key not in self._was_blocked:
            return then > 0 and count >= then * MUCH_MORE
        self._guesses[key] = min(count, then)       # old ones drop out of the log meanwhile
        return event.get("kind") in _LIVE or count > then or _newest(event) != self._newest.get(key)

    def _answered(self, key: str) -> tuple[int, float] | None:
        """How serious this finding was, and when, at the last answer to it: the AI's, or the block that followed."""
        asked, held = self._judged.get(key), self._was_blocked.get(key)
        if asked is None:
            return None
        return (max(asked[0], held[0]), max(asked[1], held[1])) if held else asked[:2]

    def _new_if_it_goes_on(self, source: str) -> None:
        """What was asked about this address is a new question if it goes on after its block, or after the one that
        Automatic could not make. Also what is gone by now: the visitor may have left before the owner's click."""
        for key, (rank, _, whose) in self._judged.items():
            if whose == source:
                self._was_blocked[key] = (rank, self._clock(), source)

    def _no_doubt(self, key: str) -> None:
        """Windows' word that a visitor came in can arrive after the question. What was held back only for want of
        it is asked again, so that Automatic decides about it as about any other."""
        for case in self._cases.values():
            if case["doubt"] and key in case["keys"]:
                case["doubt"] = False
                if case["state"] == "suggested" and case["note"] == MAY_BE_OURS:
                    case.update(state="closed", note=NOW_KNOWN)
                    self._forget(case)
                elif case["state"] == "suggested" and case["note"]:     # something else holds Automatic back too
                    case["held"] = not self._is_spared(case["source"])

    def _forget(self, case: dict) -> None:
        """Nobody has judged what this case is about: look at it again."""
        for key in case["keys"]:
            self._judged.pop(key, None)

    def _put_aside(self, case: dict, why: str) -> None:
        """Close it for the mode alone: nobody said that there is nothing to do about it."""
        case.update(state="closed", note=why)
        self._aside |= case["keys"]

    def _take_up_again(self) -> None:
        """The mode asks or blocks again, so what was put aside is a new question. Not about an address whose block the
        owner lifted: that was no word about the mode."""
        self._judged = {k: v for k, v in self._judged.items() if k not in self._aside or self._is_spared(v[2])}
        self._aside.clear()

    def _make_room(self) -> None:
        """Finished cases go first, then the least serious that waits: the newest of the largest neighbourhood.

        One that is being answered, or waits for the owner, never goes: a flood
        of small findings must not push out the one that matters, and one
        neighbour with many addresses not the finding about somebody else. What
        was dropped unasked is looked at again on the next pass.
        """
        while len(self._cases) > CASES_KEPT:
            done = next((i for i, c in self._cases.items() if c["state"] not in _OPEN), None)
            if done is None:
                waiting = [c for c in reversed(self._cases.values()) if c["state"] == "waiting"]
                if not waiting:
                    return
                crowd = Counter(c["near"] for c in waiting)
                least = min(waiting, key=lambda c: (c["rank"], -crowd[c["near"]]))
                done = least["id"]
                self._forget(least)
            del self._cases[done]

    def _expire(self, now: float) -> None:
        self._judged = {k: v for k, v in self._judged.items()
                        if now - (self._answered(k) or v)[1] < ASK_AGAIN_AFTER}
        self._guesses = {k: v for k, v in self._guesses.items() if k in self._judged}
        self._newest = {k: v for k, v in self._newest.items() if k in self._judged}
        self._was_blocked = {k: v for k, v in self._was_blocked.items() if k in self._judged}
        self._aside = {k for k in self._aside if k in self._judged}
        for case in self._cases.values():
            if case["state"] == "asking" and now - case["since"] > ANSWER_WITHIN:
                self._again(case, "the AI did not answer in time")
            elif case["state"] == "suggested" and now - case["since"] > SUGGESTION_LASTS:
                case.update(state="closed", note="not acted on in time")
                if case["held"]:
                    self._new_if_it_goes_on(case["source"])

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
            if self._uncounted and self._unsaved and not self._count():
                return None
            self._uncounted = False
            day = ASKS_PER_DAY - len(self._asked)
            hour = ASKS_PER_HOUR - sum(1 for t in self._asked if now - t < 3600)
            if (day <= 0 or hour <= 0
                    or any(c["state"] == "asking" for c in self._cases.values())):
                return None
            self._askers = [(t, near) for t, near in self._askers if 0 <= now - t < 86400]
            today = Counter(near for _, near in self._askers)
            this_hour = Counter(near for t, near in self._askers if now - t < 3600)
            waiting = []
            for case in self._cases.values():
                if case["state"] == "waiting" and now >= case["not_before"]:
                    kept_hour, kept_day, _ = _HELD_BACK.get(case["rank"], (0, 0, ""))
                    if (this_hour[case["near"]] >= ASKS_PER_HOUR - max(kept_hour, OTHERS_PER_HOUR)
                            or today[case["near"]] >= ASKS_PER_DAY - kept_day - OTHERS_PER_DAY):
                        case["note"] = SHARE_USED
                        continue
                    if case["note"] == SHARE_USED:
                        case["note"] = ""
                    waiting.append(case)
            if not waiting:
                return None
            # the most serious; of those the neighbourhood asked about least, and then the oldest
            case = max(waiting, key=lambda c: (c["rank"], -today[c["near"]], -c["opened"]))
            kept_hour, kept_day, _ = _HELD_BACK.get(case["rank"], (0, 0, ""))
            if hour <= kept_hour or day <= kept_day:
                for other in waiting:           # none of them is more serious, so each of them waits for that
                    other["note"] = _HELD_BACK[other["rank"]][2]
                return None
            self._given = (case["id"], case["key"], frozenset(case["keys"]), case["doubt"])
            return {"id": case["id"], "key": case["key"], "warning": case["rank"] >= _RANK["warning"]}

    def _handed_out(self, case: dict) -> tuple[frozenset[str], bool]:
        """What the case was about, and whether in doubt, when `next_case` gave it out. The question was made of that.
        Raises RespondError if it was another one, or a worse finding joined it since: then it is given out anew."""
        ident, key, keys, doubt = self._given
        if (ident, key) != (case["id"], case["key"]):
            raise RespondError("that is not the question that was given out last, or there is more to it by now")
        return keys, doubt

    def taken(self, case_id) -> None:
        """The advisor has started on this case."""
        with self._lock:
            case = self._find(case_id, "waiting")
            keys, doubt = self._handed_out(case)
            self._asked.append(self._clock())
            self._save()
            if not self._count() and self._unsaved:
                self._asked.pop()
                self._uncounted = True
                raise RespondError(NOT_ASKED)
            self._askers.append((self._asked[-1], case["near"]))
            self._given = NOT_GIVEN
            for late in case["keys"] - keys:            # it is not in the question, so the answer is not about it
                self._judged.pop(late, None)
                case.update(keys=case["keys"] & keys, doubt=doubt)
            case.update(state="asking", since=self._clock(), note="" if case["note"] in _KEPT_NOTES else case["note"])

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
                self._handed_out(case)
                self._given = NOT_GIVEN
                self._forget(case)
                case.update(state="closed", note=why)
            else:
                self._again(case, why)

    def decide(self, case_id, choice, reason: str, provider: str, refused, auto_problem: str,
               place: Place | None = None) -> dict:
        """The AI's word on a case. Returns the case as it now stands. `place`: as for `approve`."""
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
                self._put_aside(case, "the AI would block it; in this mode nothing is blocked")
                self._tell("🔎 The AI would block this address", case["title"])
            else:
                hold = self._why_not_auto(case, auto_problem) if self.mode == "auto" else ""
                if self.mode == "auto" and not hold:
                    # Counted and saved first: a block that a restart would not count is not made.
                    self._auto.append(self._clock())
                    self._save()
                    if self._unsaved:
                        self._auto.pop()
                        hold = NOT_COUNTED
                if self.mode == "auto" and not hold:
                    try:
                        self._block(case, refused, by="automatically", shown=True,      # or there was a problem
                                    place=place)
                    except RespondError as exc:
                        self._auto.pop()            # nothing was blocked, so nothing is used up
                        self._save()
                        self._log("The AI would block an address, but it was not blocked", str(exc), case["source"],
                                  "warning")
                        if isinstance(exc.__cause__, WfpError):
                            hold = str(exc)         # Windows refused: the owner can try it again
                        else:                       # while it may not be blocked, consider() leaves it alone
                            case.update(state="closed", note=str(exc))
                            self._new_if_it_goes_on(case["source"])
                            self._tell("🔎 The AI would block this address, but it was not blocked",
                                       f"{case['title']}. {exc}")
                if case["state"] == "asking":
                    case.update(state="suggested", note=hold,
                                held=bool(hold) and not case["doubt"] and not self._is_spared(case["source"]))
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
        if self._is_spared(case["source"]):
            return "you lifted a block on this address not long ago"
        return MAY_BE_OURS if case["doubt"] else ""

    def _is_spared(self, source: str) -> bool:
        return self._clock() - self._spared.get(source, float("-inf")) < SPARE_SECONDS

    def _block(self, case: dict, refused, by: str, shown: bool, place: Place | None = None) -> None:
        source, seconds = case["source"], CHOICES[case["choice"]]
        why_not = refused(source)
        if why_not:
            raise RespondError(f"{source} was not blocked: {why_not}")
        if self.blocks.active().get(source, 0) > seconds:       # an older, milder answer never shortens one
            case.update(state="blocked", since=self._clock(), note="already blocked for longer")
            self._new_if_it_goes_on(source)
            return
        try:
            self.blocks.add(source, seconds)
        except WfpError as exc:
            raise RespondError(f"{source} was not blocked: {exc}") from exc
        self._new_if_it_goes_on(source)
        self._why[source] = case["title"]
        self._place_then[source] = self._place if place is None else place
        length = "a day" if seconds >= 86400 else "an hour"
        case.update(state="blocked", since=self._clock(), note=f"blocked {by} for {length}")
        if shown:
            self._tell("🛡️ Address blocked for a while", f"{source}, for {length}. Undo it on the dashboard.")
        else:
            self._tell("🛡️ Block added for a while, not shown to hold yet",
                       f"{source}, for {length}. Whether blocks hold on this PC, with the firewall now in charge, has "
                       "not been tested: do that on the dashboard, where you can also undo it.")
        self._log(f"{source} blocked {by} for {length}", f"Reason: {case['title']}", source)

    # ------------------------------------------------------ the owner's clicks
    def approve(self, case_id, refused, beside: str = "", place: Place | None = None) -> dict:
        """`beside`: the firewall that is in charge now. Not known: then nothing is said to hold.
        `place`: that of the look that `refused` judges by; if not given, that of the last `release`."""
        with self._lock:
            self._expire(self._clock())
            case = self._find(case_id, "suggested")
            self._block(case, refused, by="with your approval", shown=self.holds(beside), place=place)
            return dict(case)

    def suggested(self, case_id) -> dict:
        """The case of a suggestion that still waits for the owner."""
        with self._lock:
            return dict(self._find(case_id, "suggested"))

    def dismiss(self, case_id) -> dict:
        with self._lock:
            case = self._find(case_id, "suggested")
            case.update(state="closed", note="the suggestion was closed")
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
            self._was_blocked = {k: v for k, v in self._was_blocked.items() if v[2] != address}  # the owner has decided
            self._save()
            self._why.pop(address, None)
            for case in self._cases.values():
                if case["source"] == address and case["state"] == "blocked":
                    case.update(state="closed", note="you lifted the block")
            self._log(f"Block on {address} lifted", "Undone on the dashboard.", address)
            if self._armed:
                raise RespondError(LIFT_NOT_KEPT)

    _log = staticmethod(write_down)

    def _say(self, _kind: str, title: str, text: str, told: Callable[[], None]) -> None:
        self._log(title, text, severity="warning")
        self._tell(f"⚠️ {title}", text)
        told()

    def view(self, first_layer: tuple[bool, str]) -> dict:
        with self._lock:
            now = self._clock()
            self._expire(now)
            active, shown = self.blocks.active(), self.holds(first_layer[1])
            for case in self._cases.values():
                if case["state"] == "blocked" and case["source"] not in self.held_back():
                    case.update(state="closed", note="the block has ended")
            fields = ("id", "key", "title", "source", "state", "choice", "reason", "provider", "note")
            return {
                "blockProblem": f"{self._kept}{self.blocks.problem}".strip(),
                "mode": self.mode, "modes": list(MODES), "proven": self.proven,
                "firstLayer": {"ok": first_layer[0], "text": first_layer[1]},
                "autoProblem": self.auto_problem(first_layer),
                "cases": [{f: c[f] for f in fields} for c in reversed(self._cases.values())],
                "blocks": [{"ip": ip, "secondsLeft": int(left), "why": self._why.get(ip, ""), "shownToHold": shown}
                           for ip, left in active.items()],
                "asksLeft": max(0, min(ASKS_PER_DAY - sum(1 for t in self._asked if 0 <= now - t < 86400),
                                       ASKS_PER_HOUR - sum(1 for t in self._asked if 0 <= now - t < 3600))),
                "askLimit": self._ask_limit(now),
                "settingsLost": self._gone_text(),
            }

    def _ask_limit(self, now: float) -> str:
        """What the owner must know once the AI has had all the questions it may get, or ""."""
        if self._uncounted:
            return NOT_ASKED
        asked = sorted(t for t in self._asked if 0 <= now - t < 86400)
        wait = max((asked[-most] + span - now for most, span in ((ASKS_PER_DAY, 86400), (ASKS_PER_HOUR, 3600))
                    if len(asked) >= most), default=0)
        if wait <= 0:
            return ""
        until = f"{math.ceil(wait / 60)} minute(s)" if wait < 5400 else f"{round(wait / 3600)} hours"
        if self._assumed is not None:
            return ("How often the AI was asked today is not known, because the response settings cannot be read. It "
                    f"is asked about threats again once they can be, or in about {until}. The alerts carry on.")
        return (f"The AI has had all the questions it may get for now, {ASKS_PER_HOUR} an hour and {ASKS_PER_DAY} a "
                f"day. Many addresses at once can use them up. It is asked again in about {until}. Until then it "
                "judges no new threat, and no new one is blocked because of it. The alerts carry on.")
