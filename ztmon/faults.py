"""Faults of our own: what kind it was, and where in our own files.

The dashboards and the AI helper run without a console, so what they print is
lost. begin() gives a program a small file for its faults, and note() writes one
down. Never the message of an exception and never a value: those can hold
addresses, account names and keys, and this is made to be put into a report.
"""
from __future__ import annotations

import contextlib
import functools
import re
import sys
import threading
import time
from collections.abc import Callable
from pathlib import Path

from . import __version__, statefile

ROOT = Path(__file__).resolve().parent.parent
MAX_BYTES = 128 * 1024          # then it becomes faults.log.1, and the one before that goes
LINES_NAMED = 8                 # of the way an error came: enough to find it

_lock = threading.Lock()
_file: Callable[[], Path] | None = None     # until begin(): nothing is written
_program = ""
_times: dict[str, int] = {}     # how often each fault came since the start


@functools.lru_cache(maxsize=256)
def _ours(file: str) -> str:
    """'threat.py' for one of this program's own files, '' for anything else."""
    try:
        path = Path(file).resolve().relative_to(ROOT)
    except (OSError, ValueError):
        return ""
    return path.name if path.suffix == ".py" and path.parts[:-1] in ((), ("ztmon",)) else ""


def _places(exc: BaseException) -> list[str]:
    """The lines of our own files that it came through, the one it happened at last."""
    found, step = [], exc.__traceback__
    while step:
        name = _ours(step.tb_frame.f_code.co_filename)
        if name:
            found.append(f"{name}:{step.tb_lineno}")
        step = step.tb_next
    return found


def where(exc: BaseException) -> str:
    """For example 'KeyError at threat.py:1234'."""
    return " at ".join([type(exc).__name__, *_places(exc)[-1:]])


def note(exc: BaseException) -> str:
    """Write a fault down, and say in a few words what it was."""
    said = where(exc)
    way = ", ".join(reversed(_places(exc)[-LINES_NAMED:-1]))
    line = f"{__version__} {_program}: {said}" + (f", from {way}" if way else "")
    with _lock:
        if not _file:
            return said
        if len(_times) > 500:
            _times.clear()
        times = _times[line] = _times.get(line, 0) + 1
        # one that comes with every check must not push the others out: the 1st, the 10th, the 100th time
        if str(times).rstrip("0") == "1":
            _write(_file(), f"{time.strftime('%Y-%m-%d %H:%M:%S')} {line}" + (f" ({times} times)" if times > 1 else ""))
    return said


def stood_still(text: str) -> None:
    """Write down at which of our own lines each thread was when the program stood still, from Python's own list."""
    at = []
    for thread in text.split("Thread 0x")[1:]:
        lines = re.findall(r'^  File "([^"\n]{1,400})", line ([0-9]{1,6}) in ', thread, re.MULTILINE)
        at += [f"{_ours(file)}:{line}" for file, line in lines if _ours(file)][:1]
    with _lock:
        if _file:
            _write(_file(), f"{time.strftime('%Y-%m-%d %H:%M:%S')} {__version__} {_program}: stood still at "
                            f"{', '.join(at[:16]) or 'a place that is not known'}")


def _write(file: Path, line: str) -> None:
    with contextlib.suppress(OSError):
        if file.stat().st_size > MAX_BYTES:
            statefile.replace(file, file.with_name(file.name + ".1"))
    with contextlib.suppress(OSError), statefile.opened(file, "a", encoding="utf-8", newline="\n") as out:
        out.write(line + "\n")


def begin(program: str, file: Callable[[], Path]) -> None:
    """From now on the faults of this process go to that file, also those that end it or one of its threads.

    And none of them ends because it printed a letter that the code page of its output does not have.
    """
    global _file, _program
    _file, _program = file, program
    with contextlib.suppress(AttributeError, ValueError):       # there is no output where there is no console
        sys.stdout.reconfigure(errors="backslashreplace")       # type: ignore[union-attr]
    whole, thread = sys.excepthook, threading.excepthook

    def ended(kind, exc, trace) -> None:
        if not issubclass(kind, KeyboardInterrupt):
            note(exc)
        whole(kind, exc, trace)

    def thread_ended(args) -> None:
        if args.exc_value is not None and not issubclass(args.exc_type, SystemExit):
            note(args.exc_value)
        thread(args)
    sys.excepthook, threading.excepthook = ended, thread_ended
