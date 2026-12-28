"""JSON out of a file, another program or the network, read so that its form cannot surprise.

Python gives up on brackets inside brackets, thousands deep, in a way of its own:
a RecursionError, which few think of, at a depth that depends on its version and
on the PC. What it can still read it may not be able to write again. Here such a
text is damaged like any other, a ValueError, and at the same depth everywhere.

It imports nothing of this program, because the installer reads with it too.
"""
from __future__ import annotations

import json
import math
from collections.abc import Iterator
from typing import Any

# Brackets inside brackets. Nothing that this program writes, or that it asks for, comes near.
DEEPEST = 100


def _levels(value: Any) -> Iterator[list]:
    """What is in it, one list for each depth."""
    level = [value]
    while level:
        yield level
        level = [inner for one in level if isinstance(one, (dict, list))
                 for inner in (one.values() if isinstance(one, dict) else one)]


def loads(text: str, **stricter: Any) -> Any:
    """json.loads, but whatever cannot be used is a json.JSONDecodeError, which is a ValueError.
    `stricter`: what json.loads calls for pairs and numbers, for a reader that refuses more."""
    try:
        found = json.loads(text, **stricter)
    except RecursionError:
        found = None
    else:
        if not any(depth >= DEEPEST and any(isinstance(one, (dict, list)) for one in level)
                   for depth, level in enumerate(_levels(found))):
            return found
    raise json.JSONDecodeError("Too many brackets inside brackets", "", 0)


def row(line: str) -> dict | None:
    """A line of the history, or None if it is none or the page could not show it.

    Python reads and writes NaN and Infinity, but no browser does: one of them
    anywhere in the answer, and the page can read nothing of it.
    """
    try:
        found = loads(line)
    except ValueError:
        return None
    if not isinstance(found, dict):
        return None
    odd = any(isinstance(one, float) and not math.isfinite(one) for level in _levels(found) for one in level)
    return None if odd else found
