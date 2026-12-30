"""The pattern database itself: the one in patterns/patterns.json, or the one that
tools/sign_patterns.py is about to sign (it names it in PATTERNS_UNDER_TEST and runs this file).

A database that is signed is taken by every PC, so what is wrong with it must show here: it is read by
the program's own reader, and it goes through the real detector on the clean PC of test_recall.py,
where it may not raise one alarm more than no database does."""
import os
import sys
from pathlib import Path

import pytest
import test_recall
from recall_cases import CASES

from ztmon import patterns, remote, threat
from ztmon.remote import Facts

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "tools"))
import pattern_round

ROOT = Path(__file__).resolve().parent.parent
UNDER_TEST = os.environ.get("PATTERNS_UNDER_TEST")
FILE = Path(UNDER_TEST) if UNDER_TEST else ROOT / "patterns" / "patterns.json"


@pytest.fixture(scope="module")
def database() -> patterns.Database:
    return patterns.read(FILE.read_bytes())


def test_the_program_reads_it(database):
    assert database.version >= 1 and database.entries
    assert database.known == (), "it names ports that the program names itself: they would be left out"


@pytest.mark.skipif(bool(UNDER_TEST), reason="the one under test is not in its place yet")
def test_what_goes_out_with_the_program_is_what_is_published():
    assert (ROOT / "ztmon" / "patterns.shipped").read_bytes() == FILE.read_bytes()
    assert b"\r" not in FILE.read_bytes()
    assert patterns.shipped()[1] == "" and patterns.shipped()[0].version == patterns.read(FILE.read_bytes()).version
    assert not (ROOT / "patterns" / "patterns.signed").exists() or patterns.KEYS, "a signed file, and no key for it"


@pytest.mark.skipif(bool(UNDER_TEST), reason="it is not signed yet")
def test_what_is_published_carries_our_signature_and_holds_the_same_patterns():
    """Programs take patterns/patterns.signed from the main branch as soon as it is there."""
    data = (ROOT / "patterns" / "patterns.signed").read_bytes()
    signed = patterns.opened(data, patterns.usable_keys(patterns.KEYS), patterns.KEYS_EPOCH)
    here = patterns.read(FILE.read_bytes())
    assert signed.entries == here.entries and (signed.epoch, signed.needs) == (here.epoch, here.needs)
    assert signed.version >= here.version               # a fresh date alone changes only the signed file


def test_no_entry_is_of_a_kind_that_the_versions_in_use_do_not_handle_well(database):
    assert [entry.id for entry in database.entries if entry.kind in pattern_round.NOT_YET] == []


def test_no_entry_names_a_program_that_many_people_have(database):
    lines = (ROOT / "tests" / "common_programs.txt").read_text(encoding="ascii").splitlines()
    names = [line for line in lines if line and not line.startswith("#")]
    assert len(names) > 300 and len(set(names)) == len(names)
    met = [(entry.id, name) for entry in database.entries for name in names
           if patterns.program_match(entry, f"c:\\program files\\x\\{name}.exe", Facts())]
    assert met == []


def test_no_false_alarm_more_on_the_clean_pc(database):
    without = test_recall.false_alarms(None)
    with_it = test_recall.false_alarms(FILE)
    assert len(with_it) == len(without), "\n".join(title for _, title in set(with_it) - set(without))
    assert len(with_it) <= test_recall.FALSE_ALARMS_AT_MOST
    steps = list(test_recall.clean_pc())
    notes = [e for events in test_recall.watch(steps, test_recall.CLEAN_TRUSTED, test_recall.CLEAN_LISTED, FILE)
             for e in events if e["kind"] == "pattern"]
    assert notes == [], "the clean PC has nothing a pattern should name, not even as a note"


def test_every_entry_finds_what_it_names_and_only_that(database):
    """Each name, publisher, product, port and folder of each entry once as a real value: it must be
    found by that entry, and by no other in the way a twin would be."""
    held = patterns.Patterns(keys=(), came_with=FILE)
    for entry in database.entries:
        samples = ([(f"c:\\users\\someone\\downloads\\{name}.exe", Facts()) for name in entry.files]
                   + [(f"c:\\users\\someone\\downloads\\{name}-1.exe", Facts()) for name in entry.starts]
                   + [("c:\\users\\someone\\downloads\\a.exe", Facts(signer=name.upper())) for name in entry.signers]
                   + [("c:\\users\\someone\\downloads\\a.exe", Facts(product=name.title() + " 2"))
                      for name in entry.products]
                   + [(f"d:{part}a.exe" if part.startswith("\\") else f"{part}a.exe", Facts())
                      for part in entry.contains])
        for path, facts in samples:
            found = held.found([(1, path, facts)], {})["rows"]
            assert entry.id in [r["id"] for r in found], (entry.id, path)
        for port in entry.ports:
            snap = {"tcp": [{"state": "Listen", "local": "0.0.0.0", "lport": port, "proc": "x"}]}
            assert [r["id"] for r in held.found([], snap)["rows"]] == [entry.id]
        assert samples or entry.ports or entry.networks, entry.id


def test_no_entry_names_what_the_program_knows_better(database):
    """A remote-control program of the built-in list is told as critical, with a button to close it.
    An entry that named one would only add a second, milder finding."""
    for entry in database.entries:
        for name in (*entry.files, *(f"{s}x" for s in entry.starts)):
            assert remote.recognise(f"c:\\x\\{name}.exe", Facts()) is None, (entry.id, name)
        for name in entry.products:
            assert remote.recognise("c:\\x\\a.exe", Facts(product=name)) is None, (entry.id, name)
        assert not set(entry.ports) & set(threat.SENSITIVE_PORTS)


def test_the_recall_cases_of_the_patterns_are_flagged():
    mine = [case for case in CASES if case.kind == "pattern"]
    assert len(mine) >= 8
    if not UNDER_TEST:
        assert all(test_recall.reported(case.name)[0] for case in mine)
