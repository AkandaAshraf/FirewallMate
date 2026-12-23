"""Listing the block rules can be slow. The rest of the dashboard must not wait."""
import threading
import time

import pytest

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
        finish.wait(10)
        return NEW
    monkeypatch.setattr(sentinel_app, "_blocks", OLD)
    monkeypatch.setattr(sentinel_app.blocker, "list_blocks", listing)
    first = threading.Thread(target=sentinel_app._blocked_cache, daemon=True)
    first.start()
    assert began.wait(5)
    yield client, headers, finish, reads, first
    finish.set()
    first.join(10)


def test_the_page_is_answered_while_the_rules_are_being_listed(slow):
    client, headers, finish, reads, first = slow
    answers = []
    page = [threading.Thread(target=lambda: answers.append(client.get("/api/state", headers=headers).get_json()),
                             daemon=True) for _ in range(6)]
    for one in page:
        one.start()
    limit = time.monotonic() + 3
    for one in page:
        one.join(max(0.0, limit - time.monotonic()))
    assert len(answers) == 6 and all(a["blocked"] == OLD for a in answers)     # the last list, meanwhile
    finish.set()
    first.join(10)
    assert sentinel_app._blocked_cache() == NEW and reads == [1]               # read once, for everybody


def test_after_a_change_the_new_list_is_waited_for(slow):
    _client, _headers, finish, reads, _first = slow
    threading.Timer(0.2, finish.set).start()
    assert sentinel_app._blocked_cache(force=True) == NEW and reads == [1, 1]
