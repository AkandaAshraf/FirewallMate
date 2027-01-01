"""Open the files of the state folder without waiting for another program.

Windows lets a program that has a file open ask that whoever comes next waits until it has put its own work in order.
Nothing says how long that may take, and to read a file is enough to ask. So a program of the account could keep
FirewallMate waiting at one of its own files for as long as it likes, and the watch with it. Here a file is opened in
a thread of its own, and nobody waits for that longer than SECONDS. Then the file counts as one that cannot be read or
written just now, which every caller knows how to live with: what is known is kept, and tried again later.

The opening can be made to wait, and so can the moment in which a finished file takes the place of another. Who has the
file open goes on without this.
"""
from __future__ import annotations

import contextlib
import errno
import os
import threading
from collections.abc import Callable
from pathlib import Path
from typing import IO, Any, TypeVar

SECONDS = 3.0

_Got = TypeVar("_Got")
_turns: dict[str, threading.Lock] = {}      # one for each file
_late: dict[str, threading.Event] = {}      # what was given up last for each file. It is set once that has ended


HELD = "another program holds the file"


class Held(OSError):
    def __init__(self, said: str = HELD) -> None:
        super().__init__(errno.EBUSY, said)


def _in_time(path: Path, work: Callable[[Callable[[], bool]], _Got], *more: Path) -> _Got:
    """What `work` gives, or Held if that takes too long. It can ask whether it was given up meanwhile.

    One at a time for each file, and none while one that was given up still waits: what is done late would undo what
    came after it. `more`: other files that nobody else may touch until `work` has really ended.
    """
    names = [os.path.normcase(file.absolute()) for file in (path, *more)]
    mine = list[threading.Lock]()

    def let_go() -> None:
        while mine:
            mine.pop().release()
    for name in names:
        turn, late = _turns.setdefault(name, threading.Lock()), _late.get(name)
        if not turn.acquire(timeout=SECONDS if late is None or late.is_set() else 0):
            let_go()
            raise Held
        mine.append(turn)
    given_up, ended = threading.Event(), threading.Event()
    said, wrong = list[_Got](), list[BaseException]()

    def run() -> None:
        try:
            said.append(work(given_up.is_set))
        except BaseException as exc:
            wrong.append(exc)
        finally:
            ended.set()
            let_go()
    try:
        # as a daemon, so that one which still waits ends with the program
        threading.Thread(target=run, name="state-file", daemon=True).start()
    except (RuntimeError, MemoryError):     # no room for one more thread
        run()
    if not ended.wait(SECONDS):
        given_up.set()
        _late.update(dict.fromkeys(names, ended))
        raise Held
    if wrong:
        raise wrong[0]
    return said[0]


def opened(path: Path, mode: str, encoding: str | None = None, errors: str | None = None,
           newline: str | None = None) -> IO[Any]:
    """Like path.open()."""
    def work(given_up: Callable[[], bool]) -> IO[Any]:
        file = path.open(mode, encoding=encoding, errors=errors, newline=newline)
        if given_up():
            file.close()
        return file
    return _in_time(path, work)


def read_text(path: Path, encoding: str = "utf-8") -> str:
    return _in_time(path, lambda _given_up: path.read_text(encoding=encoding))


def replace(source: Path, path: Path, *, finished: bool = False) -> None:
    """Put `source` in the place of `path`. Given up before the change began, it is not made any more. Given up in the
    middle of it, Windows makes it as soon as the file is let go, and Held says so.

    `finished`: `source` was made only for this. Then nobody writes to it or deletes it until the change has really
    ended. Whoever did would do it to the file that is in the place of `path` by then.
    """
    begun = threading.Event()

    def work(given_up: Callable[[], bool]) -> None:
        # This changes nothing. Whoever holds one of them is waited for here if possible, not in the middle of it
        for file in (path, source):
            with contextlib.suppress(OSError):
                file.open("r+b").close()
        begun.set()                             # before the question, or a change could be made that nobody was told of
        if given_up():
            if finished:
                source.unlink()                 # nobody else can now, and it takes room
            raise Held
        os.replace(source, path)
    try:
        _in_time(path, work, *([source] if finished else ()))
    except Held:
        if begun.is_set():
            raise Held(f"{HELD}, and the change may still come when it lets go") from None
        raise


def unlink(path: Path) -> None:
    _in_time(path, lambda _given_up: path.unlink())
