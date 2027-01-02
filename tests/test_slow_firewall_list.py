"""Listing the block rules can be slow. The rest of the dashboard must not wait."""
import threading
import time

import pytest
from patience import LONG

import sentinel_app

OLD, NEW = [{"ip": "203.0.113.9", "enabled": True}], [{"ip": "203.0.113.10", "enabled": True}]


@pytest.fixture
def slow(sentinel, monkeypatch):
    """A listing that is under way and goes on until `finish` is set."""
    client, headers = sentinel
    began, finish, reads = threading.Event(), threading.Event(), []

    def listing():
        reads.append(1)
        began.set()
        finish.wait(2 * LONG)
        return NEW
    monkeypatch.setattr(sentinel_app, "_blocks", OLD)
    monkeypatch.setattr(sentinel_app.blocker, "list_blocks", listing)
    sentinel_app._blocked_cache()
    assert began.wait(LONG)
    yield client, headers, finish, reads, sentinel_app._blocks_reader
    finish.set()


def test_the_first_page_waits_for_no_list_and_does_not_say_nothing_is_blocked(sentinel, monkeypatch):
    client, headers = sentinel
    finish, tries, ended = threading.Event(), [], []

    def listing():
        tries.append(1)
        finish.wait(LONG)
        ended.append(1)
        if len(tries) == 1:
            raise sentinel_app.blocker.BlockError("timed out")
        return []

    def state():
        return client.get("/api/state", headers=headers).get_json()
    monkeypatch.setattr(sentinel_app.blocker, "list_blocks", listing)
    first = state()
    assert ended == [] and first["blockedKnown"] is False and first["blocked"] == []
    finish.set()
    sentinel_app._blocks_reader.join(LONG)
    failed = state()
    assert failed["blockedKnown"] is False and "timed out" in failed["errors"]["blocks"]
    sentinel_app._blocked_cache(force=True)
    known = state()
    assert known["blockedKnown"] is True and "blocks" not in known["errors"]


def test_a_reading_that_cannot_start_is_tried_again(sentinel, monkeypatch):
    def none_left(self):
        raise RuntimeError("can't start new thread")
    with monkeypatch.context() as full:
        full.setattr(sentinel_app.threading.Thread, "start", none_left)
        assert sentinel_app._blocked_cache() == []
    monkeypatch.setattr(sentinel_app, "_blocks_reader", None)
    sentinel_app._blocked_cache()
    sentinel_app._blocks_reader.join(LONG)
    assert sentinel_app._blocks_known


def test_the_page_is_answered_while_the_rules_are_being_listed(slow):
    client, headers, finish, reads, first = slow
    answers = []
    page = [threading.Thread(target=lambda: answers.append(client.get("/api/state", headers=headers).get_json()),
                             daemon=True) for _ in range(6)]
    for one in page:
        one.start()
    limit = time.monotonic() + LONG
    for one in page:
        one.join(max(0.0, limit - time.monotonic()))
    last = [{**row, "conflict": ""} for row in OLD]                            # the last list, meanwhile
    assert len(answers) == 6 and all(a["blocked"] == last for a in answers)
    finish.set()
    first.join(LONG)
    assert sentinel_app._blocked_cache() == NEW and reads == [1]               # read once, for everybody


def test_after_a_change_the_new_list_is_waited_for(slow):
    _client, _headers, finish, reads, _first = slow
    threading.Timer(0.2, finish.set).start()
    assert sentinel_app._blocked_cache(force=True) == NEW and reads == [1, 1]
