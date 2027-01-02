"""The access key when two dashboards start together, or the file is busy."""
import os
import threading
from pathlib import Path

import pytest

from ztmon import core, web


@pytest.fixture(autouse=True)
def own_folder(tmp_path, monkeypatch):
    monkeypatch.setattr(core, "DATA", tmp_path)
    return tmp_path


def test_two_dashboards_starting_together_agree_on_one_key(own_folder, monkeypatch):
    both_found_none = threading.Barrier(2)
    make = web.secrets.token_urlsafe

    def token(size):
        both_found_none.wait(60)
        return make(size)
    monkeypatch.setattr(web.secrets, "token_urlsafe", token)
    keys = []
    dashboards = [threading.Thread(target=lambda: keys.append(web.load_or_create_key())) for _ in range(2)]
    for one in dashboards:
        one.start()
    for one in dashboards:
        one.join(120)
    assert len(keys) == 2 and keys[0] == keys[1] == web.key_path().read_text(encoding="ascii")
    assert os.listdir(own_folder) == ["api.key"]


def test_a_key_that_is_busy_for_a_moment_is_not_replaced(monkeypatch):
    key = web.load_or_create_key()
    read, busy = Path.read_text, [True, True]

    def read_text(self, *args, **kwargs):
        if self == web.key_path() and busy:
            busy.pop()
            raise PermissionError(13, "in use by another program")
        return read(self, *args, **kwargs)
    monkeypatch.setattr(Path, "read_text", read_text)
    assert web.load_or_create_key() == key == web.key_path().read_text(encoding="ascii")


def test_without_links_the_key_is_still_made(own_folder, monkeypatch):
    def no_links(*_args):
        raise OSError("not supported")
    monkeypatch.setattr(web.os, "link", no_links)
    key = web.load_or_create_key()
    assert key == web.key_path().read_text(encoding="ascii") and os.listdir(own_folder) == ["api.key"]
