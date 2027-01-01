"""Not being able to read who is trusted is not the same as trusting nobody."""
import json
import threading
from pathlib import Path

import pytest

import sentinel_app
from ztmon import confirm, core, threat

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


def test_the_card_does_not_say_that_nothing_is_trusted_when_that_is_not_known():
    page = (Path(sentinel_app.__file__).parent / "static" / "sentinel.js").read_text(encoding="utf-8")
    assert "failed ? [`<div" in page and "Not known: the trusted list could not be read." in page
    assert 'trustFailed ? "Not known whether it is expected' in page
    for card in ("renderAllowlist(state.allowlist", "renderVpns(state.vpns"):
        [line] = [line for line in page.splitlines() if card in line]
        assert line.endswith("unmade.trusted));"), card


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
    assert account.state()["accountAddresses"] == [{"account": "dana", "ip": ip, "yours": False, "quiet": ip == OFFICE}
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


@pytest.mark.parametrize("ip, at_first", [(OTHER, [OTHER]), (OFFICE, [])])
def test_what_the_owner_takes_back_on_the_page_is_told_again(account, ip, at_first):
    """First it was theirs, then it is not any more: known it stays, and quiet it must not be."""
    running = threat.Detector(notify=False)
    signed_in(account.snap, ip)
    assert reported(running, account.snap) == at_first
    assert account("add", f"dana|{ip}", "own").status_code == 200
    assert reported(running, account.snap) == [] == reported(threat.Detector(notify=False), account.snap)
    assert account("remove", f"dana|{ip}", "own").status_code == 200
    assert reported(running, account.snap) == [ip] == reported(threat.Detector(notify=False), account.snap)


def test_an_address_from_before_the_account_was_trusted_is_marked_and_can_be_denied(account):
    """It is not told, so the page has to say so, and the owner needs a way to hear of it."""
    signed_in(account.snap, OFFICE)
    running = threat.Detector(notify=False)
    assert reported(running, account.snap) == []

    def row():
        [found] = account.state()["accountAddresses"]
        return found["yours"], found["quiet"]
    assert row() == (False, True)
    for _ in range(2):                                      # the second time there is nothing left to change
        assert account("remove", f"dana|{OFFICE}", "own").status_code == 200
        assert row() == (False, False)
        assert [e["title"] for e in core.read_events()] == [f"No longer trusted: dana from {OFFICE}"]
    assert reported(running, account.snap) == [OFFICE] == reported(threat.Detector(notify=False), account.snap)
    assert account("add", f"dana|{OFFICE}", "own").status_code == 200 and row() == (True, False)
    page = (Path(sentinel_app.__file__).parent / "static" / "sentinel.js").read_text(encoding="utf-8")
    assert 'a.quiet ? ", not told"' in page and 'data-own-action="deny"' in page


def test_denying_an_address_that_was_never_seen_learns_nothing(account):
    before = sources().read_bytes()
    for value in (f"dana|{OTHER}", f"eve|{OFFICE}"):
        assert account("remove", value, "own").status_code == 200
    assert sources().read_bytes() == before and not core.read_events()


@pytest.mark.parametrize("confirmed", [True, False])
@pytest.mark.parametrize("how", ["busy", "cut short", "not saved"])
def test_taking_an_address_back_is_not_said_to_be_done_when_it_is_not(account, monkeypatch, how, confirmed):
    if confirmed:
        assert account("add", f"dana|{OFFICE}", "own").status_code == 200
    kept, lines, good = core.load_allowlist(), core.read_events(), sources().read_bytes()
    with monkeypatch.context() as during:
        if how == "busy":
            busy(during, sources())
        elif how == "cut short":
            sources().write_bytes(b'{"accounts": {"da')
        else:
            write = core._atomic_write

            def full(path, text):
                if path == sources():
                    raise OSError(28, "No space left on device")
                write(path, text)
            during.setattr(core, "_atomic_write", full)
        answer = account("remove", f"dana|{OFFICE}", "own")
    assert answer.status_code == 409 and "nothing was changed" in answer.get_json()["error"]
    assert core.load_allowlist() == kept and core.read_events() == lines
    sources().write_bytes(good)
    assert account("remove", f"dana|{OFFICE}", "own").status_code == 200
    signed_in(account.snap, OFFICE)
    assert reported(threat.Detector(notify=False), account.snap) == [OFFICE]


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


def test_it_is_said_that_a_trusted_address_counts_in_every_network(trusting):
    """Also in a cafe, where another machine has it. Whoever trusts one has to know that."""
    trusting.snap["netKinds"] = [{"ip": ip, "profile": "Public"} for ip in trusting.snap["localIps"]]
    trusting("add", "192.168.50.77")
    assert sentinel_app._refusal(trusting.snap)("192.168.50.77") == "it is trusted"
    root = Path(sentinel_app.__file__).parent
    card = " ".join((root / "templates" / "sentinel.html").read_text(encoding="utf-8").split())
    readme = " ".join((root / "README.md").read_text(encoding="utf-8").split())
    assert "another machine can have a trusted address, and is then trusted too" in card
    assert "another machine can have the same address, and is then trusted too" in confirm.QUESTIONS["trust-ips"].means
    assert "Any other address is trusted on every network this PC is on" in readme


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
