"""The AI helper has a key of its own, and it opens almost nothing.

The helper runs beside the AI tools and reads their answers. If one of them
misleads it, it must not be able to choose Automatic, approve a suggestion,
block, trust, or switch a rule.
"""
import itertools
from pathlib import Path

import pytest
from flask import Flask

import advisor
import sentinel_app as app
import sessions_app
from conftest import HELPER_KEY, SENTINEL_KEY
from ztmon import core, web

ROUTES = sorted({(method, rule.rule) for rule in app.app.url_map.iter_rules() if rule.endpoint != "static"
                 for method in rule.methods - {"HEAD", "OPTIONS"}} - {("GET", "/hello"), ("GET", "/logout")})
OPEN = {("GET", "/api/state"), ("GET", "/api/events"), ("POST", "/api/advice"), ("POST", "/api/advisor/poll"),
        ("POST", "/api/advisor/answer"), ("POST", "/api/advisor/connections"), ("POST", "/api/advisor/decision"),
        ("POST", "/api/advisor/tested")}


@pytest.fixture
def helper(sentinel, snap, monkeypatch):
    client, headers = sentinel
    monkeypatch.setattr(app.poller, "_snapshot", snap)
    return client, {**headers, web.HEADER: HELPER_KEY}


def test_what_the_helper_may_do_is_these_eight_things():
    assert web.HELPER_ROUTES == OPEN and set(ROUTES) >= OPEN
    assert {("POST", "/api/respond"), ("POST", "/api/block"), ("POST", "/api/allowlist"), ("POST", "/api/notify"),
            ("POST", "/api/advisor/test"), ("POST", "/api/ask")} <= set(ROUTES) - OPEN


@pytest.mark.parametrize("method,path", ROUTES)
def test_every_route_with_the_helpers_key(helper, method, path):
    client, headers = helper
    got = client.open(path, method=method, json={} if method != "GET" else None, headers=headers)
    text = got.get_data(as_text=True)
    refused = got.status_code == 403 and ("AI helper may not" in text or (path == "/" and "locked" in text))
    assert refused is ((method, path) not in OPEN), (got.status_code, text[:200])
    assert got.status_code != 401


@pytest.mark.parametrize("path", ["/api/state/", "//api/state", "/api/State", "/api/../api/block", "/api/state;x"])
def test_an_address_that_only_looks_like_an_open_one_is_refused(helper, path):
    client, headers = helper
    assert client.get(path, headers=headers).status_code in (400, 403, 404)


def test_the_helper_cannot_turn_on_automatic_approve_or_block(helper):
    client, headers = helper
    app.responder.proven = "2026-01-01"
    for path, body in (("/api/respond", {"action": "mode", "mode": "auto"}),
                       ("/api/respond", {"action": "approve", "id": "x"}),
                       ("/api/block", {"action": "block", "ip": "203.0.113.9"}),
                       ("/api/allowlist", {"action": "add", "bucket": "ips", "value": "203.0.113.9"})):
        assert client.post(path, json=body, headers=headers).status_code == 403
    assert app.responder.mode != "auto" and core.load_allowlist()["ips"] == []


def test_the_owners_key_still_opens_everything_and_the_two_are_different(sentinel, snap, monkeypatch):
    client, headers = sentinel
    monkeypatch.setattr(app.poller, "_snapshot", snap)
    assert client.get("/api/firewall", headers=headers).status_code == 200
    assert client.get("/api/state", headers={**headers, web.HEADER: "x" * 43}).status_code == 401
    own, other = web.load_or_create_key(), web.load_or_create_key(web.helper_key_path())
    assert own != other and web.load_or_create_key(web.helper_key_path()) == other
    assert web.key_path().parent == web.helper_key_path().parent        # the folder whose rights setup sets


def test_the_dashboard_proves_that_it_holds_the_helpers_key(helper):
    client, _ = helper
    host, nonce = {"Host": "127.0.0.1:5055"}, "ab" * 16
    owner = client.get(f"/hello?n={nonce}", headers=host).get_data(as_text=True)
    said = client.get(f"/hello?n={nonce}&k=helper", headers=host).get_data(as_text=True)
    assert said == web.hello_answer(HELPER_KEY, 5055, nonce, helper=True)
    assert owner == web.hello_answer(SENTINEL_KEY, 5055, nonce) and owner != said
    # one answer can never be passed off as another, not even with the same key
    kinds = [web.hello_answer("k", 5055, nonce), web.hello_answer("k", 5055, nonce, True), web.make_ticket("k", 5055)]
    assert all(a != b for a, b in itertools.combinations(kinds, 2))


def test_a_dashboard_without_a_helper_knows_no_helper():
    other = Flask("other")
    web.protect(other, 5056, key=SENTINEL_KEY)
    client = other.test_client()
    host = {"Host": "127.0.0.1:5056"}
    assert client.get("/hello?n=" + "ab" * 16 + "&k=helper", headers=host).status_code == 404
    assert client.get("/api/x", headers={**host, web.HEADER: HELPER_KEY}).status_code == 401
    assert "helper_key" not in Path(sessions_app.__file__).read_text(encoding="utf-8")


def test_the_helper_never_reads_the_owners_key(monkeypatch):
    """It asks the dashboard to prove itself with its own key, and sends only that one."""
    web.load_or_create_key()
    mine = web.load_or_create_key(web.helper_key_path())
    monkeypatch.setattr(web, "key_path", lambda: pytest.fail("the owner's key was looked for"))
    asked = []
    monkeypatch.setattr(web, "challenge", lambda port, key, *rest, **more: asked.append((key, more)) or web.FREE)
    with pytest.raises(advisor.AdvisorError):
        advisor._api(5055, "/api/state")
    assert asked == [(mine, {"helper": True})]
