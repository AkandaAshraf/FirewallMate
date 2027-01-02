"""For what has to be done within a time.

A PC can stand still for some seconds in the middle of a test, most of all a rented one. That is no fault of the
program, and a limit of a second or two then calls a right program wrong. So:

- where a test waits for something that has to come, the limit is LONG. What never comes is missed all the same.
- where a limit of the program is what is tested, the test makes it short for the one thing that is meant to run into
  it, and long for everything else: HeldFiles, and over_for in test_install_steps.py.
- where being quick is what is tested, the work is counted and not the time, or the other way takes many times as long.
"""
import os
import time

from ztmon import remote, statefile, web

LONG = 60.0                             # seconds
# conftest.py lengthens these for whoever does not ask about them
REAL_SECONDS, REAL_WAIT = statefile.SECONDS, remote.Windows.WAIT


def says(port: int, key: str) -> str:
    """What web.challenge() says of a port. It allows one second for the connection and four for the answer. Who was too
    late for that is asked again, three times at most; who was refused before that is not."""
    for _ in range(3):
        began = time.monotonic()
        said = web.challenge(port, key)
        if said == web.OURS or time.monotonic() - began < 0.9:
            break
    return said


class HeldFiles:
    """Which files of the state folder are held just now. Whoever wants one of them finds soon that the time is over,
    and nobody else does."""

    def __init__(self, monkeypatch, seconds: float = 0.3):
        self.seconds, self.names, self.moves, self.moving = seconds, set[str](), False, list[str]()
        in_time, replace = statefile._in_time, statefile.replace

        def counted(path, work, *more):
            wanted = {os.path.normcase(file) for file in (path, *more)} | set(self.moving)
            short = wanted & self.names or (self.moves and self.moving)
            monkeypatch.setattr(statefile, "SECONDS", self.seconds if short else LONG)
            return in_time(path, work, *more)

        def moved(source, path, **how):
            self.moving.append(os.path.normcase(source))
            try:
                return replace(source, path, **how)
            finally:
                self.moving.pop()
        monkeypatch.setattr(statefile, "_in_time", counted)
        monkeypatch.setattr(statefile, "replace", moved)

    def add(self, path, release=lambda: None):
        """`path` is held. What lets go of it again."""
        name = os.path.normcase(path)
        self.names.add(name)

        def let_go():
            self.names.discard(name)
            return release()
        return let_go
