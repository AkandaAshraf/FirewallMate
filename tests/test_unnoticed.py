"""What no test noticed when the program was broken on purpose.

"Broken on purpose" in README.md says how that was tried, and why the other
places have no test. Here are those that could hurt somebody: blocking and
lifting, switching rules, the proof between the programs, what an AI is sent.
"""
import subprocess

import pytest
from pretend_blocks import PretendBlocks
from stand_in import KEY, Stranger, http, nonce_of
from test_firewall import Result, rule
from test_respond import BAD, FRIEND, GOOD_LAYER, Rig, allowed, finding
from test_wfp import FakeDll

from ztmon import block, core, redact, respond, web, wfp
from ztmon import firewall as fw

OTHER_LAYER = (True, "Another product is on.")
SHARED = "198.51.100.44"


@pytest.fixture
def rig():
    return Rig()


def restarted(rig):
    return respond.Responder(PretendBlocks(), clock=lambda: rig.now, tell=lambda t, x: None)


def states(rig):
    return {c["source"]: c["state"] for c in rig.r.view(GOOD_LAYER)["cases"]}


# ------------------------------------------------------------------ answers and their cases
def test_a_lasting_block_settles_only_the_open_questions_about_that_address(rig):
    rig.auto()
    rig.decide("block_hour")                                    # blocked: not a question any more
    rig.r.set_mode("ask", GOOD_LAYER)
    rig.decide("block_hour", finding(FRIEND))
    rig.decide("block_hour", finding(SHARED))
    rig.r.settled(FRIEND)
    rig.r.settled(BAD)
    assert states(rig) == {BAD: "blocked", FRIEND: "closed", SHARED: "suggested"}


def test_lifting_one_block_closes_only_its_own_case(rig):
    rig.auto()
    rig.decide("block_hour")
    rig.decide("block_hour", finding(FRIEND))
    rig.r.consider([finding(SHARED)], allowed)
    rig.r.lift(BAD)
    assert states(rig) == {BAD: "closed", FRIEND: "blocked", SHARED: "waiting"}
    assert rig.blocks.held == {FRIEND: 3600}
    assert "you lifted" in next(c["note"] for c in rig.r.view(GOOD_LAYER)["cases"] if c["source"] == BAD)


def test_lifting_a_block_leaves_an_open_question_about_the_same_address(rig):
    rig.decide("block_hour", finding(key="a", severity="warning"))
    rig.r.approve(rig.decide("block_hour", finding(key="b"))["id"], allowed)
    rig.r.lift(BAD)
    assert {c["key"]: c["state"] for c in rig.r.view(GOOD_LAYER)["cases"]} == {"a": "suggested", "b": "closed"}


def test_a_case_is_blocked_for_as_long_as_its_block_is_there_or_being_made_again(rig, monkeypatch):
    rig.auto()
    rig.decide("block_hour")
    assert states(rig) == {BAD: "blocked"}
    rig.blocks.held.clear()
    monkeypatch.setattr(rig.blocks, "waiting", lambda: [BAD])
    assert states(rig) == {BAD: "blocked"}


def test_a_new_question_about_a_finding_replaces_its_old_case_and_no_other(rig):
    rig.decide("nothing", finding(count=9))
    rig.decide("nothing", finding(FRIEND))
    rig.r.consider([finding(count=90)], allowed)
    assert sorted(c["source"] for c in rig.r.view(GOOD_LAYER)["cases"]) == sorted([BAD, FRIEND])
    assert states(rig) == {BAD: "waiting", FRIEND: "closed"}


def test_every_finding_of_a_case_that_failed_unasked_is_looked_at_again(rig):
    rig.r.consider([finding(key="a"), finding(key="b", severity="warning")], allowed)
    rig.r.failed(rig.r.next_case()["id"], "it is gone")
    rig.r.consider([finding(key="b", severity="warning")], allowed)
    assert rig.r.next_case()["key"] == "b"


def test_what_was_pushed_out_unasked_is_looked_at_again(rig):
    crowd = [finding(f"198.51.100.{n}") for n in range(1, respond.CASES_KEPT + 1)]
    late = finding(SHARED, severity="warning")
    rig.r.consider([*crowd, late], allowed)
    assert SHARED not in states(rig)
    for event in crowd:
        rig.r.settled(event["source"])
    rig.r.consider([late], allowed)
    assert states(rig)[SHARED] == "waiting"


def test_a_number_that_is_no_count_of_guesses_asks_nothing_again(rig):
    rig.decide("nothing", finding(kind="unusual", count=9))
    rig.r.consider([finding(kind="unusual", count=900)], allowed)
    assert rig.r.next_case() is None


def test_a_finding_is_a_new_question_when_the_answer_is_old(rig):
    rig.decide("nothing")
    rig.now += respond.ASK_AGAIN_AFTER - 1
    rig.r.consider([finding()], allowed)
    assert rig.r.next_case() is None
    rig.now += 2
    rig.r.consider([finding()], allowed)
    assert rig.r.next_case()


def test_blocking_again_for_as_long_starts_the_time_afresh(rig):
    rig.decide("block_hour", finding(key="a", severity="warning"))
    second = rig.decide("block_hour", finding(key="b"))
    first = next(c for c in rig.r.view(GOOD_LAYER)["cases"] if c["key"] == "a")
    rig.r.approve(first["id"], allowed)
    rig.now += 600
    rig.blocks.held[BAD] = 3600 - 600
    assert "for an hour" in rig.r.approve(second["id"], allowed)["note"] and rig.blocks.held == {BAD: 3600}


@pytest.mark.parametrize("choice,said", [("block_hour", "for an hour"), ("block_day", "for a day")])
def test_the_length_of_a_block_is_said_as_it_is(rig, choice, said):
    rig.auto()
    assert said in rig.decide(choice)["note"]


@pytest.mark.parametrize("mode,choice", [("ask", "notify"), ("advise", "notify"), ("advise", "block_hour")])
def test_what_the_ai_wants_seen_is_told_where_nothing_is_blocked(rig, mode, choice):
    rig.r.set_mode(mode, GOOD_LAYER)
    rig.decide(choice)
    assert len(rig.told) == 1 and rig.blocks.held == {}


# -------------------------------------------------------------------------- limits
def test_the_questions_of_a_day_run_out(rig):
    rig.now = 1_000_000.0
    rig.r._asked = [rig.now - 80_000 + n * 1000 for n in range(respond.ASKS_PER_DAY)]      # none in this hour
    rig.r.consider([finding()], allowed)
    assert rig.r.next_case() is None
    rig.r._asked.pop()
    assert rig.r.next_case()


def test_the_last_questions_of_a_day_are_kept_for_what_is_serious(rig):
    rig.now = 1_000_000.0
    small = finding(FRIEND, severity="info", kind="unusual")
    rig.r._asked = [rig.now - 80_000 + n * 1000 for n in range(respond.ASKS_PER_DAY - respond.KEPT_PER_DAY)]
    rig.r.consider([small], allowed)
    assert rig.r.next_case() is None
    rig.r.consider([finding()], allowed)
    assert rig.r.next_case()["key"] == f"fail:{BAD}"
    rig.r.settled(BAD)
    rig.r._asked.pop()
    assert rig.r.next_case()["key"] == small["key"]


def test_a_question_and_an_automatic_block_count_from_the_moment_they_are_made(rig):
    rig.auto()
    rig.r.consider([finding()], allowed)
    case = rig.r.next_case()
    rig.r.taken(case["id"])                                     # the program ends before the answer
    assert len(restarted(rig)._asked) == 1
    rig.r.decide(case["id"], "block_hour", "x", "claude", allowed, "")
    assert len(restarted(rig)._auto) == 1


# ---------------------------------------------------------------- the block test and the mode
def test_a_proof_counts_for_the_firewall_it_was_made_with_and_outlasts_a_restart(rig):
    rig.r.tested(True, GOOD_LAYER)
    for r in (rig.r, restarted(rig)):
        assert r.auto_problem(GOOD_LAYER) == ""
        assert "Test it again" in r.auto_problem(OTHER_LAYER)
        with pytest.raises(respond.RespondError, match="Test it again"):
            r.set_mode("auto", OTHER_LAYER)
        r.set_mode("auto", GOOD_LAYER)


def test_a_block_that_does_not_hold_ends_automatic_also_after_a_restart(rig):
    rig.auto()
    rig.r.tested(True, GOOD_LAYER)
    assert rig.r.mode == "auto"
    rig.r.tested(False, GOOD_LAYER)
    for r in (rig.r, restarted(rig)):
        assert r.mode == "ask" and "not been shown to hold" in r.auto_problem(GOOD_LAYER)


def test_a_failed_test_leaves_advice_only_as_it_is(rig):
    rig.r.set_mode("advise", GOOD_LAYER)
    rig.r.tested(False, GOOD_LAYER)
    assert rig.r.mode == "advise"


def test_choosing_the_same_mode_again_saves_it_if_it_was_not_saved(rig, monkeypatch):
    rig.r.set_mode("advise", GOOD_LAYER)
    rig.r.set_mode("ask", GOOD_LAYER)
    write = core._atomic_write

    def full(*args):
        raise OSError(28, "No space left")
    monkeypatch.setattr(core, "_atomic_write", full)
    monkeypatch.setattr(rig.r, "_disarm", lambda: False)
    with pytest.raises(respond.RespondError):
        rig.r.set_mode("advise", GOOD_LAYER)
    with pytest.raises(respond.RespondError):
        rig.r.set_mode("advise", GOOD_LAYER)
    monkeypatch.setattr(core, "_atomic_write", write)
    rig.r.set_mode("advise", GOOD_LAYER)
    assert restarted(rig).mode == "advise" and core.storage_error() is None


def test_with_no_file_and_no_room_the_stop_button_reports_no_danger(rig, monkeypatch):
    def full(*args):
        raise OSError(28, "No space left")
    monkeypatch.setattr(core, "_atomic_write", full)
    assert not rig.r.path.exists() and rig.r.stop() == 0        # without a file nothing blocks by itself
    core._storage("cannot write the response settings", None)


def test_what_went_on_under_a_block_is_no_new_question_after_stop(rig):
    rig.auto()
    event = finding(kind="zt-inbound")
    rig.decide("block_hour", event)
    rig.r.consider([event], allowed)
    rig.r.stop()
    rig.r.set_mode("ask", GOOD_LAYER)
    rig.r.consider([event], allowed)
    assert rig.r.next_case() is None


def test_each_thing_the_owner_does_leaves_a_line_in_the_history(rig):
    rig.r.tested(True, GOOD_LAYER)
    rig.r.tested(False, GOOD_LAYER)
    rig.auto()
    rig.decide("block_hour")
    rig.r.lift(BAD)
    rig.r.stop()
    lines = [e["title"] for e in core.read_events() if e["kind"] == "response"]
    for said in ("the block holds", "does not hold", "mode set to auto", f"{BAD} blocked", f"{BAD} lifted", "stopped"):
        assert sum(said in line for line in lines) == 1, said


# ------------------------------------------------------------- temporary blocks in Windows
@pytest.fixture
def dll(monkeypatch):
    fake = FakeDll()
    monkeypatch.setattr(wfp, "_library", lambda: fake)
    return fake


def test_a_session_that_could_not_be_prepared_is_closed_and_not_used(dll):
    blocks = wfp.Blocks()
    dll.fail["sublayer"] = 5
    with pytest.raises(wfp.WfpError):
        blocks.add(BAD, 60)
    assert dll.closed == 1 and blocks.active() == {}
    dll.fail.clear()
    blocks.add(BAD, 60)
    assert len(dll.opened) == 2 and len(dll.filters) == 1
    blocks.close()


def test_there_is_one_timer_however_many_blocks(dll):
    blocks = wfp.Blocks()
    blocks.add(BAD, 60)
    first = blocks._timer
    blocks.add(SHARED, 60)
    assert first.finished.is_set() and blocks._timer is not first
    blocks.close()
    blocks._again()
    assert blocks._timer is None


def test_the_timer_looks_again_after_it_has_looked(dll):
    blocks = wfp.Blocks()
    blocks.add(BAD, 60)
    first = blocks._timer
    blocks._again()
    assert blocks._timer is not None and blocks._timer is not first and first.finished.is_set()
    blocks.close()
    blocks._again()


def test_closing_what_was_never_opened_asks_windows_for_nothing(dll):
    wfp.Blocks().close()
    blocks = wfp.Blocks()
    blocks.add(BAD, 60)
    blocks.close()
    blocks.close()
    blocks._again()
    assert dll.closed == 1


# --------------------------------------------------------------- rules in Windows Firewall
SCREEN_OF_A_FAILURE = ("At line:1 char:1\n+ Set-NetFirewallRule\n    CategoryInfo : x\nThe parameter is wrong.\n"
                       "FullyQualifiedErrorId : y")


@pytest.mark.parametrize("reply", [Result("ok", "The rule was not found.", 1), Result("ok", "", 1), Result("", "", 0),
                                   Result("done", "", 0)])
def test_a_change_counts_only_with_a_good_end_and_the_word(monkeypatch, reply):
    monkeypatch.setattr(block, "run_powershell", lambda *a, **k: reply)
    monkeypatch.setattr(fw, "run_powershell", lambda *a, **k: reply)
    with pytest.raises(block.BlockError):
        block.block(BAD)
    with pytest.raises(block.BlockError):
        block.unblock(BAD)
    with pytest.raises(fw.FirewallError):
        fw._switch_rule("Demo-In", True, "")


@pytest.mark.parametrize("reply,said", [
    (Result("", "Set-NetFirewallRule : Access is denied.", 1), "needs admin rights"),
    (Result("", "The requested operation requires elevation.", 1), "needs admin rights"),
    (Result("", "Failure 0x80070005", 1), "needs admin rights"),
    (Result("Access is denied.", "", 1), "needs admin rights"),
    (Result("", SCREEN_OF_A_FAILURE, 1), "The parameter is wrong."),
    (Result(None, None, 1), "changing a firewall rule failed")])
def test_a_refusal_is_said_in_words_that_help(monkeypatch, reply, said):
    monkeypatch.setattr(fw, "run_powershell", lambda *a, **k: reply)
    with pytest.raises(fw.FirewallError) as told:
        fw._switch_rule("Demo-In", False, "")
    assert said in str(told.value) and "\n" not in str(told.value)


@pytest.mark.parametrize("remote,shown,scoped", [
    ([], "anyone", False), (["Any"], "anyone", False), (["any", "192.0.2.7"], "anyone", False),
    (["192.0.2.7"], "only 192.0.2.7", True)])
def test_a_rule_open_to_everybody_is_never_called_limited(remote, shown, scoped):
    d = fw.describe(rule(remote=remote))
    assert (d["from"], d["scoped"]) == (shown, scoped)


def test_a_switched_off_rule_whose_name_another_one_took_cannot_be_switched_on(monkeypatch):
    rows = [rule()]
    monkeypatch.setattr(fw, "_read_rules", lambda names: [dict(r) for r in rows])
    monkeypatch.setattr(fw, "_read_limits", lambda name: "sha256:" + "0" * 64)
    monkeypatch.setattr(fw, "_switch_rule", lambda name, on, limits: rows[0].update(enabled=on))
    fw.switch_off("Demo-In")
    assert [r["canSwitchOn"] for r in fw.snapshot(force=True)["off"]] == [True]
    rows.append(rule(source="GroupPolicy", enabled=False))
    fw._cache["at"] = 0.0
    assert [r["canSwitchOn"] for r in fw.snapshot()["off"]] == [False]
    with pytest.raises(fw.FirewallError, match="same name"):
        fw.switch_on("Demo-In")


# --------------------------------------------------------- the proof between the programs
@pytest.fixture
def stranger():
    made = []

    def start(respond_with):
        made.append(Stranger(respond_with))
        return made[-1]
    yield start
    for one in made:
        one.close()


def proof(listener, request):
    return web.hello_answer(KEY, listener.port, nonce_of(request))


def test_the_right_proof_with_a_refusal_is_no_proof(stranger):
    one = stranger(lambda req: http("403 Forbidden", proof(one, req)))
    assert web.challenge(one.port, KEY) == web.STRANGER


def test_a_port_that_is_taken_is_an_error():
    first = web.listen_socket(0)
    try:
        first.listen(1)
        with pytest.raises(OSError):
            web.listen_socket(first.getsockname()[1])
    finally:
        first.close()


def test_a_key_that_cannot_be_read_is_not_replaced(monkeypatch):
    path = web.key_path()
    path.write_text(KEY, encoding="ascii")
    monkeypatch.setattr(web.time, "sleep", lambda s: None)
    with monkeypatch.context() as held:
        def busy(self, *args, **kwargs):
            raise PermissionError(13, "in use")
        held.setattr(type(path), "read_text", busy)
        with pytest.raises(OSError):
            web.load_or_create_key()
    assert path.read_text(encoding="ascii") == KEY and web.load_or_create_key() == KEY


# --------------------------------------------------------------------- what an AI is sent
HOME = {"localIps": ["192.168.50.20"], "ztInterfaces": [{"nets": ["10.10.10.0/24"]}]}


@pytest.mark.parametrize("value", ["10.10.10.55", "192.168.50.9", "8.8.8.8", "fe80::1234", "100.101.102.103",
                                   "OFFICE-PC", "PC-1", "192.168.50.20"])
def test_whatever_got_a_label_is_missed_if_it_is_still_there(value):
    red = redact.Redactor(HOME)
    red.address(value)
    assert red.leaks(f"it came from {value.upper()} again") and red.leaks(f"it came from {value.lower()} again")
    assert red.leaks("it came from nowhere") == []


def test_a_network_id_is_missed_and_a_short_or_ordinary_name_is_not():
    red = redact.Redactor(HOME)
    red.network("1234567890abcdef")
    assert red.leaks("in 1234567890ABCDEF") == ["1234567890abcdef"]
    red.address("tv")                                           # would be found in half of all words
    red.account("info")
    red.rule("public")
    assert red.leaks("activity info public") == []
    red.address("severity")
    red.address("8.8.4.4")
    assert red.leaks("severity 8.8.4.4") == ["8.8.4.4", "severity"]
    red.ordinary = {"severity", "8.8.4.4"}
    assert red.leaks("severity 8.8.4.4") == ["8.8.4.4"]         # only a name can be an ordinary word


def test_which_leaks_are_names_a_caller_chose():
    red = redact.Redactor(HOME)
    red.address("OFFICE-PC")
    red.address("8.8.4.4")
    assert red.names_leaking("OFFICE-PC and 8.8.4.4") == {"OFFICE-PC"}


@pytest.mark.parametrize("details", [
    {"kind": "openvpn", "configs": [{"remotes": ["vpn.example.org:1194"]}]},
    {"kind": "openvpn", "configs": [{"bind": "vpn.example.org"}]},
    {"kind": "openvpn", "configs": [{"management": {"network": True, "address": "vpn.example.org:7505"}}]},
    {"kind": "openvpn-server", "bind": "vpn.example.org"},
    {"kind": "openvpn-server", "management": {"network": True, "address": "vpn.example.org:7505"}},
    {"kind": "wireguard", "peers": [{"endpoint": "vpn.example.org:51820"}]}])
def test_the_hosts_in_a_tunnels_settings_are_never_sent(details):
    red = redact.Redactor(HOME)
    sent = redact._vpn({"productId": "openvpn", "status": "up", "details": details}, red)
    assert "example" not in str(sent) and red.leaks("see vpn.example.org") == ["vpn.example.org"]


@pytest.mark.parametrize("value", [True, False])
def test_yes_and_no_reach_the_ai_as_they_are(value):
    red = redact.Redactor(HOME)
    server = redact._vpn_details({"kind": "openvpn-server", "autostart": value, "strangersAnswered": value,
                                  "clientToClient": value, "management": {"network": value}}, red)
    assert [server[k] for k in ("starts_with_windows", "strangers_get_an_answer", "clients_reach_each_other",
                                "control_port_open_to_network")] == [value] * 4
    assert redact._vpn_details({"kind": "wireguard", "autostart": value}, red)["starts_with_windows"] is value
    signed_in = redact.finding({"kind": "remote-logon", "meta": {"tunnel": value, "trustedAccount": value}}, red)
    assert signed_in["through_local_tunnel"] is value and signed_in["account_is_trusted"] is value


@pytest.mark.parametrize("management", [None, {}, "yes", {"network": "yes"}])
def test_a_control_port_nobody_described_is_not_called_open(management):
    sent = redact._vpn_details({"kind": "openvpn-server", "management": management}, redact.Redactor(HOME))
    assert sent["control_port_open_to_network"] is False


def test_what_is_not_known_about_something_unusual_is_left_out():
    red = redact.Redactor(HOME)
    row = redact.finding({"kind": "unusual", "meta": {"problem": "new-port", "port": 22}}, red)
    assert row["port"] == 22 and not {"arrived_over", "hour_of_day", "different_ports_in_a_day"} & set(row)
    row = redact.finding({"kind": "unusual", "meta": {"via": "lan", "hour": 3}}, red)
    assert row["arrived_over"] == "lan" and row["hour_of_day"] == 3 and "port" not in row


STATE = {
    "zt": {"ok": True, "networks": [{"nwid": "1234567890abcdef", "ips": ["10.20.1.2"], "cidrs": ["10.20.0.0/16"]}]},
    "errors": {"firewall": "x"}, "blocked": [{"ip": BAD}, {"ip": SHARED}],
    "allowlist": {"ips": [FRIEND], "users": ["a", "b"]}, "eventsLeftOut": 3,
    "firewall": [{"profile": "Public", "enabled": True, "inbound": "AllowInbound", "effectiveInbound": "BlockInbound"},
                 {"profile": "Private", "enabled": True, "inbound": "AllowInbound"}],
    "events": [{"kind": "failed-logon", "severity": "critical", "source": "OFFICE-PC", "meta": {}},
               {"kind": "zt-inbound", "severity": "warning", "source": "10.20.9.9", "meta": {}},
               {"kind": "zt-inbound", "severity": "warning", "source": "10.20.1.2", "meta": {}}]}


def test_the_state_of_this_pc_reaches_the_ai_as_it_is():
    digest, _ = redact.build_digest(STATE, [])
    assert [e.get("source") for e in digest["current_findings"]] == ["host-1", "zt-peer-1", "this-pc"]
    assert digest["findings_left_out"] == 3 and digest["blocked_addresses"] == 2 and digest["trusted_entries"] == 3
    assert digest["collector"]["failed_probes"] == ["firewall"]
    assert [p["inbound"] for p in digest["firewall_profiles"]] == ["BlockInbound", "AllowInbound"]


def test_a_visitor_that_is_left_out_is_counted_and_nowhere_named():
    past = [{"kind": "failed-logon", "severity": "critical", "source": "OFFICE-PC", "ts": "2026-01-01T03:00:00"}]
    digest, red = redact.build_digest(STATE, past, leave_out={"OFFICE-PC"})
    assert [e.get("source") for e in digest["current_findings"]] == ["zt-peer-1", "this-pc"]
    assert digest["findings_left_out"] == 4 and digest["alert_history"] == []
    assert {"current_findings", "alert_history"} <= set(digest["not_complete"]) and red.leaks("OFFICE-PC") == []


def test_timeouts_are_never_taken_for_a_result(monkeypatch):
    def late(*args, **kwargs):
        raise subprocess.TimeoutExpired("powershell", 1)
    monkeypatch.setattr(fw, "run_powershell", late)
    with pytest.raises(fw.FirewallError) as told:
        fw._switch_rule("Demo-In", True, "")
    assert told.value.uncertain
