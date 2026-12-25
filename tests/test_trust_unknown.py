"""Not being able to read who is trusted is not the same as trusting nobody."""
import json
import threading
from pathlib import Path

import pytest

import sentinel_app
from ztmon import core, threat

FRIEND, OFFICE, OTHER = "203.0.113.9", "203.0.113.20", "203.0.113.77"


@pytest.fixture
def trusting(sentinel, snap, monkeypatch):
    """A PC with one trusted address, and one trusted account with a confirmed address."""
    snap.update(lifelinesRead=True, lifelines=["192.168.50.1"])
    monkeypatch.setattr(sentinel_app.poller, "_snapshot", snap)
    core.save_allowlist({"ips": [FRIEND], "users": ["TESTPC\\dana"], "own": [f"testpc\\dana|{OFFICE}"]})
    client, headers = sentinel

    def change(action, value, bucket="ips"):
        return client.post("/api/allowlist", json={"action": action, "bucket": bucket, "value": value},
                           headers=headers)
    change.state = lambda: client.get("/api/state", headers=headers).get_json()
    change.snap = snap
    return change


def sources():
    return core.DATA / "trusted_sources.json"


def busy(monkeypatch, path):
    read = Path.read_text

    def read_text(self, *args, **kwargs):
        if self == path:
            raise PermissionError(13, "in use by another program")
        return read(self, *args, **kwargs)
    monkeypatch.setattr(Path, "read_text", read_text)


def test_when_all_is_readable_only_the_trusted_are_refused(trusting):
    refused = sentinel_app._refusal(trusting.snap)
    assert refused(FRIEND) == refused(OFFICE) == "it is trusted" and refused(OTHER) == ""
    assert "trusted" not in trusting.state()["errors"]


@pytest.mark.parametrize("how", ["busy", "cut short", "empty", "not an object", "wrong inside"])
def test_nothing_is_blocked_while_it_is_not_known_who_is_trusted(trusting, monkeypatch, how):
    path = core.ALLOWLIST
    if how == "busy":
        busy(monkeypatch, path)
    else:
        path.write_text({"cut short": '{"ips": ["203.0', "empty": "", "not an object": "[]",
                         "wrong inside": '{"ips": [], "own": "x"}'}[how], encoding="utf-8")
    refused = sentinel_app._refusal(trusting.snap)
    for ip in (FRIEND, OFFICE, OTHER):
        assert "could not be read" in refused(ip), ip
    assert refused("192.168.50.1") == "it is this PC's router, DNS or DHCP server"
    assert "no temporary block" in trusting.state()["errors"]["trusted"]


def signed_in(snap, *ips, user="dana"):
    snap["netLogons"] = [{"user": user, "domain": "TESTPC", "srcIp": ip, "logonType": "3", "id": n,
                          "time": "2026-01-01T00:00:00+00:00"} for n, ip in enumerate(ips, 1)]


def reported(detector, snap):
    return [e["source"] for e in detector.analyse(snap) if e["kind"] == "remote-logon"]


@pytest.fixture
def account(trusting):
    """A trusted account whose addresses were remembered by an earlier version."""
    core.save_allowlist({"ips": [], "users": ["Dana"]})
    sources().write_text(json.dumps({"accounts": {"dana": [OFFICE]}}), encoding="utf-8")
    return trusting


def test_only_an_address_the_owner_confirmed_is_safe_from_a_block(account):
    signed_in(account.snap, OFFICE, OTHER)
    assert reported(threat.Detector(notify=False), account.snap) == [OTHER]
    refused = sentinel_app._refusal(account.snap)
    assert refused(OFFICE) == refused(OTHER) == ""                      # not even one from before the update
    assert account.state()["accountAddresses"] == [{"account": "dana", "ip": ip, "yours": False}
                                                   for ip in (OFFICE, OTHER)]
    assert account("add", f"dana|{OFFICE}", "own").status_code == 200
    refused = sentinel_app._refusal(account.snap)
    assert refused(OFFICE) == "it is trusted" and refused(OTHER) == ""
    assert [r["yours"] for r in account.state()["accountAddresses"]] == [True, False]
    account("remove", f"dana|{OFFICE}", "own")
    assert sentinel_app._refusal(account.snap)(OFFICE) == ""


def test_trusting_an_account_again_confirms_nothing(account):
    signed_in(account.snap, OFFICE)
    account("add", f"dana|{OFFICE}", "own")
    account("remove", "Dana", "users")
    assert core.load_allowlist()["own"] == [] and account.state()["accountAddresses"] == []
    signed_in(account.snap, OFFICE, OTHER)                              # the thief, less than a day ago
    threat.Detector(notify=False).analyse(account.snap)
    account("add", "Dana", "users")
    threat.Detector(notify=False).analyse(account.snap)
    refused = sentinel_app._refusal(account.snap)
    assert refused(OFFICE) == refused(OTHER) == ""


@pytest.mark.parametrize("value", [f"dana|{OTHER}", f"eve|{OFFICE}", OFFICE, "dana|", "dana|x", f"|{OFFICE}"])
def test_only_an_address_that_was_seen_can_be_confirmed(account, value):
    assert account("add", value, "own").status_code == 400 and core.load_allowlist()["own"] == []


@pytest.mark.parametrize("how", ["busy", "cut short", "not an object", "wrong inside"])
def test_addresses_that_cannot_be_read_are_not_learned_afresh(account, monkeypatch, how):
    signed_in(account.snap, OFFICE)
    running = threat.Detector(notify=False)
    assert reported(running, account.snap) == []
    before = sources().read_bytes()
    signed_in(account.snap, OFFICE, OTHER)
    with monkeypatch.context() as during:
        if how == "busy":
            busy(during, sources())
        else:
            before = {"cut short": b'{"accounts": {"da', "not an object": b"[]",
                      "wrong inside": b'{"accounts": {"dana": "x"}}'}[how]
            sources().write_bytes(before)
        assert reported(running, account.snap) == [OTHER]               # it goes by what it read last
        assert OTHER in reported(threat.Detector(notify=False), account.snap)
        assert sources().read_bytes() == before
        assert "trusted-addresses" in account.state()["errors"]["storage"]


@pytest.mark.parametrize("how", ["busy", "cut short"])
def test_a_trusted_list_that_cannot_be_read_costs_no_remembered_address(account, monkeypatch, how):
    core.save_allowlist({"ips": [FRIEND], "users": ["Dana"]})
    signed_in(account.snap, OFFICE)
    account.snap["netLogons"].append({**account.snap["netLogons"][0], "user": "eve", "srcIp": FRIEND, "id": 9})
    running = threat.Detector(notify=False)
    assert reported(running, account.snap) == []
    before = sources().read_bytes()
    with monkeypatch.context() as during:
        if how == "busy":
            busy(during, core.ALLOWLIST)
        else:
            core.ALLOWLIST.write_text('{"users": ["Da', encoding="utf-8")
        assert reported(running, account.snap) == []                    # it goes by the list it read last
        assert reported(threat.Detector(notify=False), account.snap) == [OFFICE, FRIEND]     # and with none, by nobody
        assert core.load_allowlist()["users"] == []
        assert sources().read_bytes() == before
    core.save_allowlist({"ips": [], "users": []})
    running.forget("Dana")                                              # as the page does with every change
    with monkeypatch.context() as during:
        busy(during, core.ALLOWLIST)
        assert reported(running, account.snap) == [OFFICE, FRIEND]      # trust that was taken away is gone at once
    assert reported(running, account.snap) == [OFFICE, FRIEND]
    assert threat.KnownSources().accounts == {}


def test_a_trusted_list_that_is_held_for_a_moment_is_tried_again(account, monkeypatch):
    read, tries = Path.read_text, []

    def read_text(self, *args, **kwargs):
        if self == core.ALLOWLIST:
            tries.append(self)
            if len(tries) == 1:
                raise PermissionError(13, "in use by another program")
        return read(self, *args, **kwargs)
    monkeypatch.setattr(Path, "read_text", read_text)
    assert core.load_allowlist()["users"] == ["Dana"] and core.storage_error() is None


def test_a_crowd_of_new_addresses_pushes_out_no_confirmed_one():
    known = threat.KnownSources([f"dana|{OFFICE}"])
    known.learn("dana", OFFICE)
    for n in range(known.MAX_PER_ACCOUNT + 6):
        known.learn("dana", f"198.51.100.{n}")
    assert OFFICE in known.accounts["dana"] and len(known.accounts["dana"]) == known.MAX_PER_ACCOUNT
    assert "198.51.100.69" in known.accounts["dana"]


def test_no_files_yet_means_nobody_is_trusted(trusting):
    core.ALLOWLIST.unlink()
    assert sentinel_app._refusal(trusting.snap)(FRIEND) == ""


@pytest.mark.parametrize("action,value", [("add", OTHER), ("remove", FRIEND)])
def test_a_list_that_cannot_be_read_is_not_overwritten(trusting, monkeypatch, action, value):
    before = core.ALLOWLIST.read_bytes()
    with monkeypatch.context() as during:
        busy(during, core.ALLOWLIST)
        answer = trusting(action, value)
    assert answer.status_code == 409 and "not changed" in answer.get_json()["error"]
    assert core.ALLOWLIST.read_bytes() == before
    assert trusting("add", OTHER).get_json()["allowlist"]["ips"] == [FRIEND, OTHER]


def test_a_list_that_cannot_be_saved_is_said_so(trusting, monkeypatch):
    def full(_data):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(sentinel_app, "save_allowlist", full)
    answer = trusting("add", OTHER)
    assert answer.status_code == 500 and "could not be saved: No space" in answer.get_json()["error"]


def test_two_changes_at_once_are_both_kept(trusting, monkeypatch):
    both_read = threading.Barrier(2)
    load = core.load_allowlist

    def slow_load():
        data = load()
        try:
            both_read.wait(0.5)             # without a lock, both have read before either writes
        except threading.BrokenBarrierError:
            pass
        return data
    monkeypatch.setattr(sentinel_app, "load_allowlist", slow_load)
    clicks = [threading.Thread(target=trusting, args=("add", ip)) for ip in (OFFICE, OTHER)]
    for one in clicks:
        one.start()
    for one in clicks:
        one.join(10)
    assert sorted(load()["ips"]) == sorted([FRIEND, OFFICE, OTHER])
