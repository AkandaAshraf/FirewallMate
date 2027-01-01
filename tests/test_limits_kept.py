"""Automatic blocking and a file that cannot be saved: what a restart finds.

The rule: after a restart Automatic is off, or the limits and the blocks the
owner lifted are all there. Never Automatic with less than that.

The read-only file and the file held by somebody else are real ones here, in
the throwaway folder of the tests. No test adds a filter.
"""
import contextlib
import ctypes
import json
import os
import stat
from types import SimpleNamespace

import pytest
from pretend_blocks import PretendBlocks
from test_flows import Clock
from test_respond import BAD, GOOD_LAYER, Rig, finding

from ztmon import core, flows, respond

windows = pytest.mark.skipif(os.name != "nt", reason="how Windows holds and protects a file")


def full(*args, **kwargs):
    raise OSError(28, "No space left on device")


@contextlib.contextmanager
def full_disk(path):
    """Nothing new can be written, what is there can be written over or deleted."""
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(core, "_atomic_write", full)
        yield


@contextlib.contextmanager
def read_only(path):
    path.chmod(stat.S_IREAD)
    try:
        yield
    finally:
        path.chmod(stat.S_IREAD | stat.S_IWRITE)


@contextlib.contextmanager
def held_by_another(path):
    """Opened the way a scanner or a backup does: nobody else may read, write or delete it."""
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.restype = ctypes.c_void_p
    kernel.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
                                   ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
    kernel.CloseHandle.argtypes = [ctypes.c_void_p]
    handle = kernel.CreateFileW(str(path), 0x80000000, 0, None, 3, 0, None)     # read, shared with nobody, existing
    assert handle not in (None, ctypes.c_void_p(-1).value), ctypes.get_last_error()
    try:
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(core.time, "sleep", lambda seconds: None)
            yield
    finally:
        kernel.CloseHandle(handle)


WAYS = [pytest.param(full_disk, id="a full disk"), pytest.param(read_only, id="a read-only file", marks=windows),
        pytest.param(held_by_another, id="held by another program", marks=windows)]


@pytest.fixture
def auto():
    rig = Rig()
    rig.auto()
    assert json.loads(rig.r.path.read_text(encoding="utf-8"))["mode"] == "auto"
    yield rig
    core._storage_problems.clear()


def restarted(rig):
    return rig.responder(PretendBlocks())


# ------------------------------------------------------------------ the limit of an hour
@pytest.mark.parametrize("broken", WAYS)
@pytest.mark.parametrize("back_before_the_restart", [False, True])
def test_no_automatic_block_is_made_that_a_restart_would_not_count(auto, broken, back_before_the_restart):
    with broken(auto.r.path):
        made = [auto.decide("block_hour", finding(f"203.0.113.{n + 1}"))
                for n in range(respond.AUTO_BLOCKS_PER_HOUR)]
        blocked = sum(case["state"] == "blocked" for case in made)
        assert len(auto.blocks.held) == blocked
        for case in made:               # what was not blocked waits for the owner, who is told why
            assert case["state"] == "blocked" or (case["state"] == "suggested" and "could not be saved" in case["note"])
        assert "response settings" in core.storage_error()
        if not back_before_the_restart:
            after = restarted(auto)
    if back_before_the_restart:
        after = restarted(auto)
    assert after.mode != "auto" or len(after._auto) >= blocked


def test_once_it_can_be_saved_again_automatic_goes_on_and_still_counts(auto):
    with full_disk(auto.r.path):
        assert auto.decide("block_hour")["state"] == "suggested"
    auto.r.consider([], lambda ip: "")                              # the next pass saves what could not be
    assert core.storage_error() is None and restarted(auto).mode == "auto"
    for n in range(respond.AUTO_BLOCKS_PER_HOUR):
        assert auto.decide("block_hour", finding(f"198.18.{n + 1}.9"))["state"] == "blocked"
    assert "limit" in auto.r._why_not_auto({"source": "203.0.113.9"}, "")
    assert len(restarted(auto)._auto) == respond.AUTO_BLOCKS_PER_HOUR


def test_a_block_windows_refused_uses_up_none_of_the_hour(auto):
    auto.blocks.error = "adding the temporary block failed"
    assert auto.decide("block_hour")["state"] == "suggested"
    assert auto.r._auto == [] and restarted(auto)._auto == []


# ------------------------------------------------------------ what the AI was asked
def asked(rig, r, most=99):
    """How many questions it gets now, each about another address. The AI sees no need to act."""
    done = 0
    for _ in range(min(most, respond.ASKS_PER_HOUR + 2)):
        rig.others = getattr(rig, "others", 0) + 1
        r.consider([finding(f"198.18.{rig.others}.9", key=f"q{rig.others}")], lambda ip: "")
        case = r.next_case()
        if case:
            r.taken(case["id"])
            r.decide(case["id"], "nothing", "", "claude", lambda ip: "", "")
            done += 1
    return done


@pytest.fixture
def usual():
    """As after the first start, with the usual settings on file."""
    rig = Rig()
    rig.now = 1_000_000.0
    assert rig.r._save()
    yield rig
    core._storage_problems.clear()


@pytest.mark.parametrize("broken", WAYS)
@pytest.mark.parametrize("back_before_the_restart", [False, True])
def test_what_was_asked_while_nothing_could_be_saved_still_counts_after_a_restart(usual, broken,
                                                                                  back_before_the_restart):
    with broken(usual.r.path):
        before = asked(usual, usual.r, 4)
        if not back_before_the_restart:
            after = asked(usual, restarted(usual))
    if back_before_the_restart:
        after = asked(usual, restarted(usual))
    assert before == 4 and after == respond.ASKS_PER_HOUR - 4
    usual.now += 3601
    assert asked(usual, restarted(usual)) == respond.ASKS_PER_HOUR      # and none counts twice


@pytest.mark.parametrize("junk", ["junk", '{"mode": "ask", "asked": [', "[]"])
def test_a_damaged_file_does_not_begin_the_limit_again(usual, junk):
    asked(usual, usual.r)
    usual.r.path.write_text(junk, encoding="utf-8")
    try:
        assert asked(usual, restarted(usual)) == 0
    finally:
        usual.r.path.with_name("respond.damaged.json").unlink(missing_ok=True)


def test_a_question_that_nothing_can_count_is_not_asked_and_the_page_says_so(usual, monkeypatch):
    with full_disk(usual.r.path), pytest.MonkeyPatch.context() as patch:
        patch.setattr(core, "note_down", lambda path, times: False)
        usual.r.consider([finding()], lambda ip: "")
        with pytest.raises(respond.RespondError, match="could not be counted"):
            usual.r.taken(usual.r.next_case()["id"])
        assert usual.r.next_case() is None and usual.r._asked == []
        assert "is not asked about threats now" in usual.r.view(GOOD_LAYER)["askLimit"]
    assert usual.r.next_case() and usual.r.view(GOOD_LAYER)["askLimit"] == ""       # it is still the same question
    assert asked(usual, usual.r) == respond.ASKS_PER_HOUR


@pytest.mark.parametrize("file", ["respond.json", "respond-asked.json"])
def test_questions_from_a_clock_that_was_ahead_do_not_block_those_of_every_day_after(usual, file):
    ahead = [usual.now + 9_000_000] * respond.ASKS_PER_DAY
    (core.DATA / file).write_text(json.dumps({"mode": "ask", "asked": ahead, "auto": [], "spared": {}}), "utf-8")
    for _ in range(2):
        assert asked(usual, restarted(usual)) == 0      # switched on for a few hours a day
        usual.now += 13 * 3600
    assert asked(usual, restarted(usual)) == respond.ASKS_PER_HOUR


def test_a_count_that_cannot_be_read_is_waited_for_but_not_for_more_than_a_day(usual, monkeypatch):
    read = core.read_kept
    asked(usual, usual.r, 2)
    usual.r._note.unlink()                              # as an older version left it
    monkeypatch.setattr(core, "read_kept", lambda path, what: (None, False))
    now = restarted(usual)
    assert asked(usual, now) == 0 and "is not known" in now.view(GOOD_LAYER)["askLimit"]
    monkeypatch.setattr(core, "read_kept", read)
    assert asked(usual, now) == respond.ASKS_PER_HOUR - 2
    usual.r._note.unlink()
    monkeypatch.setattr(core, "read_kept", lambda path, what: (None, False))
    for _ in range(2):
        assert asked(usual, restarted(usual)) == 0
        usual.now += 13 * 3600
    assert asked(usual, restarted(usual)) == respond.ASKS_PER_HOUR


@pytest.fixture
def listed():
    """The list of connections on file, and something new in it at each step."""
    clock, made = Clock(), []

    def start():
        made.append(flows.Flows(lambda pid: (f"server{pid}", "another folder"), clock))
        return made[-1]

    def ask(r, times=1):
        done = 0
        for _ in range(times):
            clock.now += flows.BATCH_EVERY + 1
            r.add("tcp", "in", int(clock.now) % 100_000, "192.168.50.20", 8443, "203.0.113.80", 40000)
            batch = r.next_batch()
            if batch:
                done += 1
                r.answered(batch["id"], [], "x")
        return done
    first = start()
    assert ask(first) == 1
    yield SimpleNamespace(start=start, ask=ask, r=first, clock=clock)
    core._storage_problems.clear()


@pytest.mark.parametrize("broken", WAYS)
def test_what_was_asked_about_connections_while_nothing_could_be_saved_counts_too(listed, broken):
    with broken(listed.r.path):
        assert listed.ask(listed.r, 5) == 5
    assert listed.ask(listed.start(), 20) == flows.BATCHES_PER_DAY - 6
    listed.clock.now += 86400
    assert listed.ask(listed.start(), 1) == 1


def test_a_damaged_list_of_connections_does_not_begin_the_limit_again(listed):
    assert listed.ask(listed.r, 11) == 11
    listed.r.path.write_text("junk", encoding="utf-8")
    try:
        assert listed.ask(listed.start(), 3) == 0
    finally:
        listed.r.path.with_name("flows.damaged.json").unlink(missing_ok=True)


def test_connections_are_not_asked_about_while_nothing_can_count_it(listed):
    with full_disk(listed.r.path), pytest.MonkeyPatch.context() as patch:
        patch.setattr(core, "note_down", lambda path, times: False)
        assert listed.ask(listed.r, 3) == 0
        assert "is not asked about connections now" in listed.r.view()["askLimit"]
        assert listed.r.view()["asksLeft"] == flows.BATCHES_PER_DAY - 1
    assert listed.ask(listed.r) == 1 and listed.r.view()["askLimit"] == ""


@pytest.mark.parametrize("text", ["", "junk", "[]", '{"asked": 5}', '{"asked": ["x", null, true, NaN, 9e99, -1]}',
                                  '{"asked": [' + "9" * 400 + "]}"])
def test_nonsense_in_the_second_count_is_no_question_and_no_fault(text):
    (core.DATA / "respond-asked.json").write_text(text, encoding="utf-8")
    (core.DATA / "flows-asked.json").write_text(text, encoding="utf-8")
    assert respond.Responder(PretendBlocks())._asked == flows.Flows()._asked == []


# ------------------------------------------------------------ a block the owner lifted
@pytest.mark.parametrize("broken", WAYS)
@pytest.mark.parametrize("back_before_the_restart", [False, True])
def test_a_lifted_block_is_not_made_again_by_itself_after_a_restart_or_the_owner_is_told(auto, broken,
                                                                                        back_before_the_restart):
    assert auto.decide("block_hour")["state"] == "blocked"
    told = ""
    with broken(auto.r.path):
        try:
            auto.r.lift(BAD)
        except respond.RespondError as exc:
            told = str(exc)
        assert auto.blocks.held == {}                               # lifted in any case
        assert "you lifted" in auto.decide("block_hour", finding(key="again"))["note"]     # and not made again now
        if not back_before_the_restart:
            after = restarted(auto)
    if back_before_the_restart:
        after = restarted(auto)
    safe = after.mode != "auto" or BAD in after._spared
    assert safe or "after a restart" in told
    if broken is full_disk:
        assert safe and not told        # there the file can be made harmless, so nothing is left to say


def test_a_lift_that_was_saved_says_nothing(auto):
    auto.decide("block_hour")
    auto.r.lift(BAD)
    assert BAD in restarted(auto)._spared


# ------------------------------------------------------- the owner switches Automatic off
@windows
@pytest.mark.parametrize("broken", [read_only, held_by_another])
@pytest.mark.parametrize("press", ["ask", "advise", "stop"])
def test_automatic_switched_off_on_a_file_nobody_can_change_is_off_now_and_said(auto, broken, press):
    auto.decide("block_hour")
    with broken(auto.r.path):
        with pytest.raises(respond.RespondError, match="could be on again after a restart"):
            _ = auto.r.stop() if press == "stop" else auto.r.set_mode(press, GOOD_LAYER)
        assert auto.r.mode != "auto"
        assert auto.decide("block_hour", finding("203.0.113.9"))["state"] != "blocked"
    auto.r.consider([], lambda ip: "")                              # let go: the next pass saves it
    assert restarted(auto).mode == auto.r.mode != "auto"


@pytest.mark.parametrize("broken", WAYS)
def test_a_block_test_that_failed_takes_automatic_away_for_now_whatever_the_disk_does(auto, broken):
    with broken(auto.r.path):
        auto.r.tested(False, GOOD_LAYER)
        assert auto.r.mode == "ask" and auto.r.auto_problem(GOOD_LAYER)
        assert "response settings" in core.storage_error()
        if broken is full_disk:
            assert restarted(auto).mode != "auto"
    auto.r.consider([], lambda ip: "")
    assert restarted(auto).mode == "ask" and not restarted(auto).proven


# ------------------------------------------------------------- what a restart reads
LIMITS = '"asked": [], "auto": [], "spared": {}'


@pytest.mark.parametrize("limits", [
    '"asked": [], "auto": []', '"asked": [], "spared": {}', '"auto": [], "spared": {}', "",
    '"asked": [], "auto": "x", "spared": {}', '"asked": [], "auto": {}, "spared": {}',
    '"asked": [], "auto": null, "spared": {}', '"asked": [], "auto": [], "spared": []',
    '"asked": 5, "auto": [], "spared": {}', '"asked": [], "auto": [1, "x"], "spared": {}',
    '"asked": [], "auto": [true], "spared": {}', '"asked": [], "auto": [NaN], "spared": {}',
    '"asked": [], "auto": [], "spared": {"203.0.113.45": "x"}',
    '"asked": [], "auto": [], "spared": {"203.0.113.45": null}'])
def test_automatic_does_not_start_with_limits_that_are_not_what_was_written(limits):
    path = core.DATA / "respond.json"
    path.write_text('{"mode": "auto", "proven": "2026-01-01"' + (", " if limits else "") + limits + "}",
                    encoding="utf-8")
    assert respond.Responder(PretendBlocks()).mode == "ask"


def history():
    return [e for e in core.read_events() if e["title"].startswith("Automatic is off")]


@pytest.mark.parametrize("broken", WAYS)
def test_automatic_that_a_restart_could_not_go_on_with_is_said_once_and_stays_on_the_page(auto, broken):
    with broken(auto.r.path):
        auto.decide("block_hour")
        now = restarted(auto)
        if now.mode == "auto" or not auto.r.path.exists():      # it could not be changed at all, or is gone
            return
    if not now.readable:                                        # held by another program: read again at the next pass
        now.consider([], lambda ip: "")
        assert now.mode == "auto" and not history()             # nothing was blocked uncounted, so nothing is lost
        return
    assert now.mode == "ask" and now.auto_problem(GOOD_LAYER) == respond.LOST
    for _ in range(2):
        now.consider([], lambda ip: "")
    assert auto.told.count("⚠️ Automatic is off") == 1
    [said] = history()
    assert said["severity"] == "warning" and said["detail"] == respond.LOST
    now = restarted(auto)                                           # and once more: nothing new, but still so
    now.consider([], lambda ip: "")
    assert auto.told.count("⚠️ Automatic is off") == len(history()) == 1
    assert now.view(GOOD_LAYER)["autoProblem"] == respond.LOST
    now.tested(True, GOOD_LAYER)
    now.set_mode("auto", GOOD_LAYER)                                # the owner has decided
    assert restarted(auto).mode == "auto" and restarted(auto)._lost == ""


def test_automatic_that_was_lost_stays_said_while_the_disk_stays_full(auto):
    auto.r.path.write_text('{"mode": "auto", "proven": "2026-01-01", "asked": [null], "auto": [], "spared": {}}',
                           encoding="utf-8")
    with full_disk(auto.r.path):
        for _ in range(3):
            now = restarted(auto)
            now.consider([], lambda ip: "")
            assert now.mode == "ask" and now.view(GOOD_LAYER)["autoProblem"] == respond.LOST
    now.consider([], lambda ip: "")
    assert restarted(auto).view(GOOD_LAYER)["autoProblem"] == respond.LOST
    with pytest.raises(respond.RespondError):                       # not without the test that was asked for
        now.set_mode("auto", GOOD_LAYER)


@pytest.mark.parametrize("choose", ["ask", "advise", "stop"])
def test_what_the_owner_chose_since_ends_the_word_about_automatic(auto, choose):
    auto.r.path.write_text('{"mode": "auto", "proven": "2026-01-01", "asked": [null], "auto": [], "spared": {}}',
                           encoding="utf-8")
    now = restarted(auto)
    now.consider([], lambda ip: "")
    assert auto.told[-1] == "⚠️ Automatic is off"
    _ = now.stop() if choose == "stop" else now.set_mode(choose, GOOD_LAYER)
    assert restarted(auto)._lost == ("told" if choose == "ask" else "")


def test_a_number_beyond_all_does_not_keep_the_program_from_starting():
    (core.DATA / "respond.json").write_text(
        '{"mode": "auto", "proven": "2026-01-01", "asked": [' + "9" * 400 + '], "auto": [], "spared": {}}', "utf-8")
    assert respond.Responder(PretendBlocks()).mode == "ask"


def test_automatic_starts_with_limits_as_they_were_written():
    path = core.DATA / "respond.json"
    path.write_text('{"mode": "auto", "proven": "2026-01-01", ' + LIMITS + "}", encoding="utf-8")
    assert respond.Responder(PretendBlocks()).mode == "auto"
    path.write_text('{"mode": "auto", "proven": "2026-01-01", "asked": [1, 2.5], "auto": [9e99], '
                    '"spared": {"203.0.113.45": 7}}', encoding="utf-8")
    assert respond.Responder(PretendBlocks()).mode == "auto"


@pytest.mark.parametrize("cut", [1, 20, 60, -1])
def test_half_a_file_is_the_careful_mode(auto, cut):
    whole = auto.r.path.read_text(encoding="utf-8")
    auto.r.path.write_text(whole[:cut], encoding="utf-8")
    try:
        assert restarted(auto).mode == "advise"
    finally:
        auto.r.path.with_name("respond.damaged.json").unlink(missing_ok=True)


def test_a_file_that_is_gone_is_as_on_a_new_pc(auto):
    auto.r.path.unlink()
    assert restarted(auto).mode == "ask"


# --------------------------------------------- settings that are lost: never back to less without a word
LOST = "⚠️ Your response settings are lost"


def lost_in_history():
    return [e["severity"] for e in core.read_events() if e["title"] == LOST.removeprefix("⚠️ ")]


@pytest.fixture
def no_leftover():
    yield
    (core.DATA / "respond.damaged.json").unlink(missing_ok=True)


@pytest.mark.parametrize("left", ["junk", '{"mode": "auto", "proven": "2026-0', "[]", "", '{"mode": "all"}', "{}",
                                  None])
def test_lost_settings_are_told_once_and_stay_on_the_page_until_a_mode_is_chosen(auto, no_leftover, left):
    assert asked(auto, auto.r, 1) == 1
    if left is None:
        auto.r.path.unlink()                                        # gone, and the count beside it is still there
    else:
        auto.r.path.write_text(left, encoding="utf-8")
    now = restarted(auto)                                           # and once more, before there was a pass
    now = restarted(auto)
    for _ in range(3):
        now.consider([], lambda ip: "")
    mode = "ask" if left is None else "advise"
    assert (now.mode, auto.told.count(LOST), lost_in_history()) == (mode, 1, ["warning"])
    now = restarted(auto)
    now.consider([], lambda ip: "")
    assert (now.mode, auto.told.count(LOST), lost_in_history()) == (mode, 1, ["warning"])
    assert "what you had chosen is not known" in now.view(GOOD_LAYER)["settingsLost"]
    now.set_mode(mode, GOOD_LAYER)                                  # the owner has decided, also for the one in use
    assert now.view(GOOD_LAYER)["settingsLost"] == "" == restarted(auto).view(GOOD_LAYER)["settingsLost"]


@pytest.mark.parametrize("told", [False, True])
def test_that_the_settings_are_lost_is_not_put_away_without_a_yes(auto, no_leftover, told):
    auto.r.path.write_text("junk", encoding="utf-8")
    now = restarted(auto)
    if told:
        now.consider([], lambda ip: "")
    assert now.does_less("advise") and now.busy()                   # so the owner is asked
    for do in (lambda: now.set_mode("advise", GOOD_LAYER, asked=False), lambda: now.stop(asked=False)):
        with pytest.raises(respond.RespondError) as refused:
            do()
        assert str(refused.value) == respond.CHANGED
    now.consider([], lambda ip: "")
    assert auto.told.count(LOST) == 1 and now.view(GOOD_LAYER)["settingsLost"]
    now.set_mode("advise", GOOD_LAYER)                              # after a yes, and with a line about it
    assert not now.view(GOOD_LAYER)["settingsLost"] and not now.does_less("advise") and not now.busy()
    assert "Response mode set to advise" in [e["title"] for e in core.read_events()]


def test_nothing_is_said_to_be_lost_on_a_new_pc_or_after_an_ordinary_start(usual):
    usual.r.path.unlink()
    for _ in range(2):
        now = restarted(usual)
        asked(usual, now, 1)
        assert now.view(GOOD_LAYER)["settingsLost"] == "" and usual.told == []


@pytest.mark.parametrize("later", ["held", "damaged"])
def test_a_mode_chosen_while_the_file_was_held_stays_in_use(auto, monkeypatch, later):
    monkeypatch.setattr(core, "read_kept", lambda path, what: (None, False))
    monkeypatch.setattr(respond.Responder, "_disarm", lambda self: False)
    now = restarted(auto)
    with pytest.raises(respond.RespondError):                       # it could not be saved, and that was said
        now.set_mode("ask", GOOD_LAYER)
    if later == "damaged":
        monkeypatch.setattr(core, "read_kept", lambda path, what: (None, True))
    now.consider([], lambda ip: "")
    assert now.mode == "ask" and LOST not in auto.told


def test_settings_that_stay_unreadable_are_told_once(auto, monkeypatch):
    monkeypatch.setattr(core, "read_kept", lambda path, what: (None, False))
    now = restarted(auto)
    now.consider([], lambda ip: "")
    assert now.mode == "advise" and auto.told == []                 # a scanner holds a file for a moment
    for _ in range(3):
        auto.now += respond.UNREAD_TOLD
        now.consider([], lambda ip: "")
    assert auto.told == ["⚠️ Your response settings cannot be read"]
