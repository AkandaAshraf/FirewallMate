"""This PC behaves as others do: a pytest plugin for the second pass of a local run (tools/local_ci.py).

    python -m pytest -p tests.another_pc tests/test_x.py        (in the folder of the repository)

What differs from PC to PC, and has made tests fail on GitHub or would have on somebody else's PC:
  the folder          a blank and letters of other languages in its name, also in that of the temporary one
  the time zone       nearly a day ahead, and not by whole hours
  the order           the last test first
  Windows Server      it does not delete the file of a running program, by none of its names, and its journal says
                      nothing of times that are set again to what they were
local_ci.py sees to the first two, before Python starts.
"""
import os

import pytest


def pytest_collection_modifyitems(items):
    items.reverse()


@pytest.fixture(autouse=True)
def as_windows_server(request, monkeypatch):
    delete = os.unlink

    def unlink(path, **more):
        if os.fsdecode(path).lower().endswith(".exe") and os.path.exists(path):
            with open(path, "r+b"):         # nobody can open a running program to write
                pass
        delete(path, **more)
    for name in ("unlink", "remove"):
        monkeypatch.setattr(os, name, unlink)
    if put_back := getattr(request.module, "times_put_back", None):
        def again(path):
            said = os.stat(path)
            if not said.st_mtime_ns == said.st_ctime_ns == 1767225600 * 10**9:
                put_back(path)
        monkeypatch.setattr(request.module, "times_put_back", again)
