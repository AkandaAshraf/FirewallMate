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

import pytest
from pretend_blocks import PretendBlocks
from test_respond import BAD, GOOD_LAYER, Rig, finding

from ztmon import core, respond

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
        assert auto.decide("block_hour", finding(f"203.0.113.{n + 1}"))["state"] == "blocked"
    assert "limit" in auto.r._why_not_auto({"source": "203.0.113.9"}, "")
    assert len(restarted(auto)._auto) == respond.AUTO_BLOCKS_PER_HOUR


def test_a_block_windows_refused_uses_up_none_of_the_hour(auto):
    auto.blocks.error = "adding the temporary block failed"
    assert auto.decide("block_hour")["state"] == "closed"
    assert auto.r._auto == [] and restarted(auto)._auto == []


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
