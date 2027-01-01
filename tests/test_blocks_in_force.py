"""A block that was asked for is not the same as one that is known to be in force.

Where another product is the firewall, a temporary block is added beside it,
and whether it holds there is only known after the test with a second device.
Until then the page must not show it as a block that works. And while Windows'
filtering service is away, nothing is listed as blocked.
"""
from pathlib import Path

import pytest
from test_respond import BAD, Rig, allowed, finding, healthy  # noqa: F401
from test_wfp import FakeDll

import sentinel_app
from ztmon import core, fwcheck, respond, wfp

PAGE = (Path(sentinel_app.__file__).parent / "static" / "sentinel.js").read_text(encoding="utf-8")


@pytest.fixture
def taken_over(healthy):  # noqa: F811
    """Another product is the firewall and says it is on. Windows Firewall applies none of its rules."""
    healthy["firewallOwners"] = [{"name": "Example Security", "state": "on"}]
    return healthy


def approved(rig, source=BAD, layer=(False, "")):
    case = rig.decide("block_hour", finding(source))
    assert case["state"] == "suggested"
    return rig.r.approve(case["id"], allowed, layer[1])


# ----------------------------------------------------------------- temporary blocks
def test_a_block_beside_another_firewall_is_not_shown_as_holding_before_the_test(taken_over):
    rig, layer = Rig(), fwcheck.first_layer(taken_over)
    assert layer[0] and rig.r.auto_problem(layer) == "A block has not been shown to hold on this PC yet."
    assert approved(rig, layer=layer)["state"] == "blocked"
    [row] = rig.r.view(layer)["blocks"]
    assert row["ip"] == BAD and row["shownToHold"] is False
    assert rig.told[-1] == "🛡️ Block added for a while, not shown to hold yet"
    rig.r.tested(True, layer)
    assert rig.r.view(layer)["blocks"][0]["shownToHold"] is True
    approved(rig, "203.0.113.46", layer)
    assert rig.told[-1] == "🛡️ Address blocked for a while"
    approved(rig, "203.0.113.47", (True, "Another Suite is on."))       # the test was with the one before
    assert rig.told[-1] == "🛡️ Block added for a while, not shown to hold yet"


def test_a_proof_from_under_another_firewall_does_not_vouch_for_this_one(taken_over, snap):
    rig, layer = Rig(), fwcheck.first_layer(taken_over)
    rig.r.tested(True, layer)
    approved(rig)
    for change in ({"firewallOwners": []}, {"firewallOwners": [{"name": "Example Security", "state": "snoozed"}]},
                   {"firewallOwners": [{"name": "Another Suite", "state": "on"}]}, {"stale": True},
                   {"firewallServices": {"mpssvc": "Running", "BFE": "Stopped"}}):
        other = fwcheck.first_layer({**taken_over, **change})
        assert rig.r.view(other)["blocks"][0]["shownToHold"] is False, change
        assert rig.r.auto_problem(other)
    assert rig.r.view(layer)["blocks"][0]["shownToHold"] is True
    rig.r.tested(False, layer)
    assert rig.r.view(layer)["blocks"][0]["shownToHold"] is False


def test_the_page_has_another_chip_for_a_block_not_shown_to_hold():
    drawn = PAGE[PAGE.index('draw($("resp-blocks")'):PAGE.index('draw($("resp-cases")')]
    assert "b.shownToHold" in drawn and "block added, not shown to hold" in drawn
    assert drawn.count("c-good") == 1 and '? "c-good" : "c-warn"' in drawn


def test_a_lasting_block_under_another_firewall_is_said_to_do_nothing(taken_over):
    said = fwcheck.not_in_force(taken_over)
    assert "Example Security is in charge of the firewall" in said and "no effect" in said
    assert "block saved, not known to work" in PAGE and "Saved, but these blocks may do nothing now" in PAGE


# --------------------------------------------- Windows' filtering service goes away
class Clock:
    now = 1000.0

    def __call__(self):
        return self.now


@pytest.fixture
def service(monkeypatch):
    """The Responder over the real wfp.Blocks, and Windows played by the FakeDll of test_wfp."""
    dll, clock = FakeDll(), Clock()
    monkeypatch.setattr(wfp, "_library", lambda: dll)
    rig = Rig()
    rig.clock, rig.dll = clock, dll
    rig.blocks = wfp.Blocks(clock)
    rig.r = respond.Responder(rig.blocks, clock=clock, tell=lambda t, x: rig.told.append(t), wall=clock)
    rig.r.tested(True, LAYER)
    yield rig
    rig.blocks.close()


LAYER = (True, "Example Security is the firewall on this PC, and says it is on.")


def history():
    return [(e["title"], e["detail"]) for e in core.read_events() if e["kind"] == "response"]


def test_while_the_service_is_away_the_page_lists_nothing_as_blocked_and_says_why(service):
    approved(service)
    assert len(service.dll.filters) == 1 and service.r.view(LAYER)["blocks"][0]["secondsLeft"] == 3600
    service.dll.restart()
    service.dll.fail["open"] = 1753
    service.clock.now += 600
    service.r.consider([], allowed)
    view = service.r.view(LAYER)
    assert view["blocks"] == [] and not service.dll.filters
    assert f"{BAD} is not blocked at the moment" in view["blockProblem"] and "keeps trying" in view["blockProblem"]
    assert [c["state"] for c in view["cases"]] == ["blocked"]       # not ended: it is to be made again
    service.dll.fail.clear()
    service.r.consider([], allowed)
    view = service.r.view(LAYER)
    assert view["blocks"] == [{"ip": BAD, "secondsLeft": 3000, "why": finding()["title"], "shownToHold": True}]
    assert view["blockProblem"] == "" and len(service.dll.filters) == 1
    assert ("Temporary blocks made again" in history()[0][0] and BAD in history()[0][1]
            and "not in force" in history()[0][1] and "could not be lifted on time" in history()[0][1])


def test_a_block_whose_time_ran_out_while_the_service_was_away_is_ended_not_made_again(service):
    approved(service)
    service.dll.restart()
    service.dll.fail["open"] = 1753
    service.r.consider([], allowed)
    service.clock.now += 3601
    service.r.consider([], allowed)
    view = service.r.view(LAYER)
    assert view["blocks"] == [] and view["blockProblem"] == ""
    assert [(c["state"], c["note"]) for c in view["cases"]] == [("closed", "the block has ended")]
    service.dll.fail.clear()
    service.r.consider([], allowed)
    assert not service.dll.filters and service.blocks.waiting() == [] and service.r.view(LAYER)["blocks"] == []
    assert not [title for title, _ in history() if "made again" in title]


def test_a_block_lifted_or_stopped_while_the_service_is_away_does_not_come_back(service):
    approved(service)
    approved(service, "203.0.113.46")
    service.dll.restart()
    service.dll.fail["open"] = 1753
    service.r.consider([], allowed)
    service.r.lift(BAD)
    assert service.blocks.waiting() == ["203.0.113.46"]
    service.r.stop()
    service.dll.fail.clear()
    service.r.consider([], allowed)
    assert not service.dll.filters and service.r.view(LAYER)["blocks"] == [] and service.r.mode == "advise"


def test_an_attacker_seen_while_its_block_is_not_in_force_is_not_called_blocked(service):
    approved(service)
    service.dll.restart()
    service.dll.fail["open"] = 1753
    service.r.consider([], allowed)
    case = service.decide("block_hour", finding(key="again"))
    assert case["state"] == "suggested"
    with pytest.raises(respond.RespondError, match="was not blocked"):
        service.r.approve(case["id"], allowed)
    assert service.r.view(LAYER)["blocks"] == [] and not service.dll.filters
