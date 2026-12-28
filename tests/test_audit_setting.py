"""Whether Windows records sign-ins at all, in any language.

auditpol answers in the language of Windows, and the collector understands only
English. In every other one nobody was told that failed sign-ins are not
recorded. Where auditpol was not understood, Windows itself is asked, which
answers with a number. Only the last test asks the real Windows; what it says
to an administrator is compared with auditpol, so on GitHub it runs in full.
"""
import csv
import ctypes
import json
import os
import subprocess
import uuid
from types import SimpleNamespace

import pytest

from ztmon import core
from ztmon.threat import Detector

NOT_UNDERSTOOD = {"logonSuccess": None, "logonFailure": None}


class Windows:
    """advapi32, as far as it is needed here."""

    def __init__(self, records):
        self.records, self.freed, self.asked = records, 0, []

        def ask(which, count, found):
            self.asked.append((uuid.UUID(bytes_le=bytes(which._obj)), count))
            if self.records is None:
                return 0
            self.kept = core._AuditSetting(records=self.records)
            found._obj.contents = self.kept
            return 1

        def free(_found):
            self.freed += 1
        self.AuditQuerySystemPolicy, self.AuditFree = ask, free


@pytest.fixture
def windows(monkeypatch):
    def make(records):
        fake = Windows(records)

        def load(name, winmode):
            assert (name, winmode) == ("advapi32", 0x800)           # from System32 only
            return fake
        monkeypatch.setattr(ctypes, "WinDLL", load, raising=False)
        return fake
    return make


@pytest.mark.parametrize("records, success, failure", [
    (0, False, False), (4, False, False), (1, True, False), (2, False, True), (3, True, True)])
def test_the_number_is_understood(windows, records, success, failure):
    fake = windows(records)
    assert core.audit_setting() == {"logonSuccess": success, "logonFailure": failure}
    assert fake.asked == [(uuid.UUID(core.SIGN_INS), 1)] and fake.freed == 1


def test_no_answer_is_not_a_no(windows):
    fake = windows(None)
    assert core.audit_setting() is None and fake.freed == 0


def collected(monkeypatch, policy, errors=None, elevated=True, audit=True) -> dict:
    said = {"ok": True, "elevated": elevated, "auditPolicy": policy, "errors": errors or {}}
    done = SimpleNamespace(returncode=0, stdout=json.dumps(said), stderr="")
    monkeypatch.setattr(core, "_run", lambda *_a, **_k: done)
    return core.run_collector(include_firewall_rules=audit)


@pytest.mark.parametrize("policy, errors", [
    (NOT_UNDERSTOOD, {}), (None, {}), (None, {"auditPolicy": "it did not start"})])
def test_a_windows_that_is_not_english_says_it_too(monkeypatch, windows, snap, policy, errors):
    windows(1)
    got = collected(monkeypatch, policy, errors)
    assert got["auditPolicy"] == {"logonSuccess": True, "logonFailure": False} and "auditPolicy" not in got["errors"]
    snap["auditPolicy"] = got["auditPolicy"]
    assert [e["title"] for e in Detector(notify=False).analyse(snap) if e["kind"] == "audit-policy"] == [
        "Windows is not recording failed sign-ins"]


def test_what_auditpol_said_in_english_counts(monkeypatch, windows):
    fake = windows(0)
    said = {"logonSuccess": True, "logonFailure": True}
    assert collected(monkeypatch, said)["auditPolicy"] == said and fake.asked == []


def test_if_nobody_says_it_that_is_said(monkeypatch, windows):
    windows(None)
    got = collected(monkeypatch, NOT_UNDERSTOOD)
    assert got["auditPolicy"] == NOT_UNDERSTOOD and "did not say" in got["errors"]["auditPolicy"]
    why = {"auditPolicy": "it did not start"}
    assert collected(monkeypatch, None, why)["errors"] == why


@pytest.mark.parametrize("asks", [{"elevated": False}, {"audit": False}])
def test_it_is_asked_only_when_it_can_be_answered(monkeypatch, windows, asks):
    fake = windows(3)
    got = collected(monkeypatch, None, **asks)
    assert got["auditPolicy"] is None and got["errors"] == {} and fake.asked == []


@pytest.mark.integration
@pytest.mark.skipif(os.name != "nt", reason="Windows only")
def test_the_real_windows_and_auditpol_say_the_same():
    if not ctypes.windll.shell32.IsUserAnAdmin():
        assert core.audit_setting() is None                         # it tells administrators only
        return
    said = subprocess.run([str(core._system_directory() / "auditpol.exe"), "/get", "/category:*", "/r"],
                          capture_output=True, encoding="utf-8", errors="replace", timeout=60).stdout
    words = {"Success and Failure": (True, True), "Success": (True, False), "Failure": (False, True),
             "No Auditing": (False, False)}
    rows = [row for row in csv.reader(said.splitlines()) if len(row) > 4 and row[4] in words]
    if not rows:
        pytest.skip("this Windows does not speak English")
    assert len(rows) > 40
    for row in rows:
        got = core.audit_setting(row[3].strip("{}"))
        assert got is not None and (got["logonSuccess"], got["logonFailure"]) == words[row[4]], row[2:5]
