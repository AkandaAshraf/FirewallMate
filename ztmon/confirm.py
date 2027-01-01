"""Asks the owner, in a window of its own, before something that makes FirewallMate watch less is done.

The page cannot tell who presses its buttons. A program that runs under the owner's account can read the access key and
send what the page sends. It cannot press a button in this window: the window belongs to a program with administrator
rights, and Windows keeps the clicks and keys of ordinary programs away from those.

The question is made here out of what was checked, and the request that asks waits for the answer. So a click can only
allow what the window says, once. No is the answer that is chosen beforehand, and also what closing the window or
waiting means.
"""
from __future__ import annotations

import ctypes
import os
import threading
import time
from collections.abc import Callable
from ctypes import wintypes
from typing import Any, NamedTuple

from . import core
from .core import clean_text

SECONDS = 45                    # how long the window waits
TRIES, WITHIN = 3, 600.0        # after so many without a yes in so many seconds...
PAUSE = 900.0                   # ...none is shown for so long
TITLE = "FirewallMate: was that you?"
YES, NO, FAST, SILENCE, BROKEN = "yes", "no", "fast", "silence", "broken"
READ = 1.0                      # nobody has read it sooner: the click was meant for something else
TYPING = 2.0                    # and a key so soon after the window took the keyboard was meant for another program
BREATH = 5.0                    # what was typed away comes again after that, so that not the same words close it too


class Question(NamedTuple):
    ask: str                    # what exactly is about to change
    means: str                  # and what comes of it


QUESTIONS = {
    "trust-ips": Question("Trust the address {0}?",
                          "You get fewer alerts about it. A temporary block on it ends, and there will be no new one. "
                          "In another network, another machine can have the same address, and is then trusted too."),
    "trust-users": Question("Trust the account name \"{0}\"?",
                            "You get fewer alerts about sign-ins with it, also when somebody else uses it."),
    "trust-vpns": Question("Expect the VPN \"{0}\"?",
                           "That it is here raises no alert any more. "
                           "Dangerous settings and connections over it still do."),
    "trust-own": Question("Is {1} yours, from where \"{0}\" signed in?",
                          "You get fewer alerts about it, and it is safe from a temporary block."),
    # with the device in it: the yes counts for that one too, and it is not the one that was at this address before
    "trust-ips-device": Question("Trust the address {0} and the ZeroTier {1}, which has it now?",
                                 "Another device had that address before. If you do not know why, press Cancel: "
                                 "whoever manages the network can give your device's address to theirs. "
                                 "You get fewer alerts about it, and there will be no temporary block on it."),
    "trust-own-device": Question("\"{0}\" signed in from {1}. Is that yours, and the ZeroTier {2}, which has it now?",
                                 "Another device had that address before. If you do not know why, press Cancel: "
                                 "whoever manages the network can give your device's address to theirs. "
                                 "You get fewer alerts about it, and it is safe from a temporary block."),
    "zerotier-mine": Question("Is the ZeroTier device {1}, which now has the address {0}, yours?",
                              "What you trust at that address then counts for this device."),
    "unblock": Question("Undo the lasting block on {0}?", "Your other firewall rules then say whether it can come in."),
    "lifeline": Question("Block {0}, though it is this PC's router, DNS or DHCP server?",
                         "This PC could lose its network. To undo it, use the button Undo on the page."),
    "rule-on": Question("Switch the firewall rule \"{0}\" on again?",
                        "It was switched off on the page, and lets something in to this PC again: {1}."),
    "notify": Question("Switch the notifications off?",
                       "New warnings are then only on the page and in the history."),
    "lists": Question("Switch the threat lists off?",
                      "Connections are then no longer compared with addresses that are known to be bad."),
    "patterns": Question("Stop the daily look for new detection patterns?",
                         "New kinds of attacks may then not be noticed."),
    "check-after": Question("Rest {0} seconds after each check, and not {1}?",
                            "What is over before the next check can be missed."),
    "mode-auto": Question("Let the AI firewall block addresses by itself?",
                          "It no longer asks you before a temporary block."),
    "mode-ask": Question("Let the AI firewall ask you before each block?",
                         "Nothing is blocked until you click."),
    "mode-advise": Question("Let the AI firewall only give advice?",
                            "Nothing is blocked, and no block is suggested to you."),
    "dismiss": Question("Close the suggestion to block {0}?",
                        "It is not blocked, and can try to connect to this PC again."),
    "ai": Question("Use this AI from now on: {0}?",
                   "It is then told what FirewallMate asks an AI about, and its judgement counts."),
    "ai-off": Question("Use no AI from now on?",
                       "Nobody then judges the connections, and the AI firewall blocks nothing by itself."),
    "lift": Question("End the temporary block on {0}?",
                     "It can then try to connect to this PC again, unless there is a lasting block on it too."),
    "hide-own": Question("Take this off the page: {0}?", "It is about FirewallMate itself. The history keeps it."),
    "stop-all": Question("Stop all automatic responses?",
                         "Every temporary block ends, and the AI firewall only gives advice."),
    "tool-mine": Question("Do you use {0} yourself? It is the program \"{1}\"",
                          "You then get no warning when it starts from there, or when somebody comes in through it."),
    "tool-stop": Question("Close {0} now, and keep it closed?", "{1}"),
    "tool-undo": Question("Let {0} run again?", "FirewallMate no longer closes it."),
}
HOW = ("Press OK only if you pressed the button for this on FirewallMate's page just now.\n\n"
       "Did you not? Then press Cancel: another program on this PC did. Without an answer nothing is changed.")

BUSY = "FirewallMate is already asking you something, in a window of its own. Answer that first."
SAID = {
    NO: "you did not confirm it in FirewallMate's window, so nothing was changed",
    FAST: "OK came before anybody could have read the question, or while somebody was typing, so nothing was changed. "
          "Try again",
    SILENCE: f"there was no answer in FirewallMate's window within {SECONDS} seconds, so nothing was changed",
    BROKEN: "the window that asks you could not be shown, so nothing was changed. Try again, or restart the PC",
}


def possible() -> bool:
    """Whether the window is worth something: only the installed program has more rights than the others."""
    try:
        admin = ctypes.windll.shell32.IsUserAnAdmin()               # type: ignore[attr-defined,unused-ignore]
        return core.installed() and bool(admin)
    except (AttributeError, OSError):
        return False


class Answer(NamedTuple):
    what: str                   # YES, NO, FAST, SILENCE, BROKEN, or "" if nothing was asked
    why: str                    # why nothing is done, for the page; "" after a yes
    ask: str                    # the question as it was shown
    enough: bool = False        # this was the last one for a while


class Asker:
    """One question at a time, and none for a while after several without a yes. `beside`: another one that counts for
    itself, and whose window is the same one. The windows of `tell` are none of these."""

    def __init__(self, show: Callable[[str, str, float], str] | None = None,
                 clock: Callable[[], float] = time.monotonic, beside: Asker | None = None) -> None:
        self._show, self._clock = show or window, clock
        self._one: threading.Lock = beside._one if beside else threading.Lock()
        self._without: list[float] = []         # when there was no yes
        self._until = float("-inf")             # no window before that

    def ask(self, name: str, *values: object) -> Answer:
        question = QUESTIONS[name]
        # what comes from outside must not look like a part of the question
        said = [clean_text(value, 260).replace('"', "'") for value in values]
        ask, means = question.ask.format(*said), question.means.format(*said)
        if not self._one.acquire(blocking=False):
            return Answer("", BUSY, ask)
        try:
            left = self._until - self._clock()
            if left > 0:
                return Answer("", f"FirewallMate asked {TRIES} times and got no yes, so it does not ask again for "
                                  f"{int(left // 60) + 1} minutes, and nothing was changed", ask)
            what = self._show(TITLE, f"{ask}\n{means}\n\n{HOW}", SECONDS)
            if what == YES:
                self._without.clear()
                return Answer(YES, "", ask)
            now = self._clock()
            self._without = [at for at in self._without if now - at < WITHIN] + [now]
            enough = len(self._without) >= TRIES
            if enough:
                self._without.clear()
                self._until = now + PAUSE
            return Answer(what, SAID[what], ask, enough)
        finally:
            self._one.release()


def tell(title: str, text: str, seconds: float) -> bool:
    """What has to be seen where Windows shows no notifications: a window with nothing but OK. Any program of the
    account can switch those off, and none can close this one. True if somebody read it."""
    if not possible():
        return False
    for n in range(TRIES):              # one that somebody typed away was not read
        if n:
            time.sleep(BREATH)
        what = window(title, text, seconds, _ONLY_OK)
        if what != FAST:
            return what == YES
    return False


# -------------------------------------------------------------- the window
_ONLY_OK, _OK_CANCEL, _WARNING, _CANCEL_FIRST, _IN_FRONT = 0x0, 0x1, 0x30, 0x100, 0x10000 | 0x40000
_CLOSE = 0x10


class Typing:
    """Whether somebody types while the window comes up. It can take the keyboard from the program they type in, and
    an arrow or Tab with Enter behind it would be a yes that nobody gave.

    It sees the messages of this thread only, and that is where the window is."""
    _GET, _CALLED, _KEY, _ACTIVE = 3, 4, 0x100, 0x6
    # Letters and digits, also those of the number pad, the signs, which are letters on many keyboards, and what an
    # input method or a program that types for somebody sends
    _LETTERS = frozenset([*range(0x30, 0x5B), *range(0x60, 0x70), *range(0xBA, 0xC1), *range(0xDB, 0xE0), 0xE2, 0xE5,
                          0xE7])

    def __init__(self, user: Any, thread: int) -> None:
        self.seen, self._user, self._thread = False, user, thread
        self._since = time.monotonic()
        self._hooks: list[int] = []

    def __enter__(self) -> Typing:
        call = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, ctypes.c_int, ctypes.c_size_t, ctypes.c_ssize_t)  # type: ignore[attr-defined,unused-ignore]
        self._calls = [call(self._got), call(self._called)]         # Windows needs them for as long as this lasts
        self._user.SetWindowsHookExW.restype = ctypes.c_void_p
        self._user.CallNextHookEx.restype = ctypes.c_ssize_t
        for kind, one in zip((self._GET, self._CALLED), self._calls, strict=True):
            self._hooks.append(self._user.SetWindowsHookExW(kind, one, None, wintypes.DWORD(self._thread)) or 0)
        return self

    def __exit__(self, *_: object) -> None:
        for hook in self._hooks:
            self._user.UnhookWindowsHookEx(ctypes.c_void_p(hook))

    @property
    def works(self) -> bool:
        return all(self._hooks)

    def _next(self, code: int, first: int, second: int) -> int:
        return self._user.CallNextHookEx(None, code, ctypes.c_size_t(first), ctypes.c_ssize_t(second))

    def _got(self, code: int, taken: int, at: int) -> int:
        """A message that the window takes out of its queue."""
        if code == 0 and taken == 1:
            message = wintypes.MSG.from_address(at)
            letter = message.wParam in self._LETTERS            # the window has no use for those
            if message.message == self._KEY and (letter or time.monotonic() - self._since < TYPING):
                self.seen = True
        return self._next(code, taken, at)

    def _called(self, code: int, mine: int, at: int) -> int:
        """One that is sent to it at once: here, that it gets the keyboard."""
        if code == 0:
            sent = _Sent.from_address(at)
            if sent.message == self._ACTIVE and sent.first & 0xFFFF:
                self._since = time.monotonic()
        return self._next(code, mine, at)


class _Sent(ctypes.Structure):                                      # CWPSTRUCT
    _fields_ = [("second", ctypes.c_ssize_t), ("first", ctypes.c_size_t), ("message", wintypes.UINT),
                ("window", wintypes.HWND)]


def window(title: str, text: str, seconds: float, buttons: int = _OK_CANCEL | _CANCEL_FIRST) -> str:
    """Windows' own message box. It closes itself after `seconds`, and that is no yes."""
    if os.name != "nt":
        return BROKEN
    user, kernel = (ctypes.WinDLL(name, winmode=0x800)              # type: ignore[attr-defined,unused-ignore]
                    for name in ("user32", "kernel32"))
    late = threading.Event()

    def close(*_: Any) -> None:
        late.set()
        user.EnumThreadWindows(kernel.GetCurrentThreadId(), each, 0)

    def ask_to_close(handle: int, _: int) -> bool:
        user.PostMessageW(wintypes.HWND(handle), _CLOSE, 0, 0)      # the same as a click on its X
        return True
    each = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)(ask_to_close)  # type: ignore[attr-defined,unused-ignore]
    alarm = ctypes.WINFUNCTYPE(None, wintypes.HWND, wintypes.UINT, ctypes.c_size_t, wintypes.DWORD)(close)  # type: ignore[attr-defined,unused-ignore]
    user.SetTimer.restype = ctypes.c_size_t
    timer = user.SetTimer(None, ctypes.c_size_t(0), max(1, int(seconds * 1000)), alarm)     # the box runs it
    if not timer:
        return BROKEN                                               # it could stay there for ever
    began = time.monotonic()
    try:
        with Typing(user, kernel.GetCurrentThreadId()) as typing:
            said = typing.works and user.MessageBoxW(
                None, text, title, buttons | _WARNING | _IN_FRONT)
    finally:
        user.KillTimer(None, ctypes.c_size_t(timer))
    if not said:
        return BROKEN
    if late.is_set():
        return SILENCE
    return NO if said != 1 else FAST if typing.seen or time.monotonic() - began < READ else YES
