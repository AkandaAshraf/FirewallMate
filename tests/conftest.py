"""Shared test setup.

Every test runs against a throwaway state folder. The fixtures are synthetic,
and must never land in a real alert history, allowlist or access key.
"""
import os
import shutil
import sys
import tempfile
from pathlib import Path
from types import SimpleNamespace

_TMP = tempfile.mkdtemp(prefix="ztsentinel-tests-")
os.environ["ZTSENTINEL_DATA"] = _TMP
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import copy  # noqa: E402

import pytest  # noqa: E402
from pretend_blocks import PretendBlocks  # noqa: E402

import advisor  # noqa: E402
from ztmon import claude_api, core, firewall  # noqa: E402

assert str(core.DATA) == _TMP, "tests must not touch real state"

# No test may read the owner's real key or spending record, or reach the real service.
claude_api.FOLDER = Path(_TMP) / "appdata"
claude_api.URL = "http://127.0.0.1:9/v1/messages"

# Addresses here are from ranges reserved for documentation and private use;
# the network id is made up.
NWID = "1234567890abcdef"
ZT_IP = "10.10.10.201"
LAN_IP = "192.168.50.20"
PEER = "10.10.10.55"

BASE = {
    "ok": True, "elevated": True, "lifelines": [], "lifelinesRead": True,
    "host": "TESTPC",
    "localIps": [LAN_IP, ZT_IP, "127.0.0.1"],
    "ztInterfaces": [{"name": "ZT", "ifIndex": 77, "nwid": NWID, "ips": [ZT_IP],
                      "nets": [f"{ZT_IP}/24"], "profile": "Public"}],
    "firewall": [{"profile": "Public", "enabled": True, "inbound": "NotConfigured",
                  "effectiveInbound": "BlockInbound", "localRules": True}],
    "firewallAllowPorts": [], "firewallWideAllows": [], "firewallRulesScanned": True,
    "tcp": [], "failedLogons": [], "netLogons": [], "smbSessions": [],
}


@pytest.fixture
def snap():
    return copy.deepcopy(BASE)


@pytest.fixture(autouse=True)
def clean_state():
    """Start every test with an empty allowlist and history, no keys on file, and working notifications."""
    from ztmon import firewall, threat, web
    threat._toast_state.update(failed=0, off="")
    core._storage_problems.clear()
    core._storage_notes.clear()
    firewall._cache.update(at=0.0, rules=[], off=[], error=None, recordError=None)
    older = [log.with_name(log.name + ".1") for log in (core.EVENTS_LOG, core.ALERTS_LOG)]
    for path in (core.ALLOWLIST, core.EVENTS_LOG, core.ALERTS_LOG, *older,
                 core.DATA / "trusted_sources.json", core.DATA / "baseline.json",
                 core.DATA / "respond.json", core.DATA / "flows.json", core.DATA / "firewall-off.json", core.SETTINGS,
                 core.DATA / "remote-tools.json",
                 # a key left behind would let a test pass that forgot to make one
                 web.key_path(), web.helper_key_path()):
        try:
            path.unlink()
        except OSError:
            pass


SENTINEL_KEY = "k" * 43
HELPER_KEY = "h" * 43


@pytest.fixture
def sentinel(monkeypatch):
    """The FirewallMate dashboard's test client and the headers that unlock it.

    Nothing here may touch the real machine: the firewall listings and
    switch, the notification and the background collector are all replaced.
    """
    import sentinel_app
    from ztmon import web
    monkeypatch.setattr(sentinel_app.blocker, "list_blocks", list)
    monkeypatch.setattr(sentinel_app.firewall, "_read_rules", lambda names: [])

    def no_switch(name, on, limits):
        raise AssertionError("a test reached the real firewall switch")
    monkeypatch.setattr(sentinel_app.firewall, "_switch_rule", no_switch)
    monkeypatch.setattr(sentinel_app, "toast", lambda title, message: True)
    monkeypatch.setattr(sentinel_app.threat, "_toast_async", lambda title, message: None)
    monkeypatch.setattr(sentinel_app, "responder", sentinel_app.respond.Responder(blocks=PretendBlocks()))
    monkeypatch.setattr(sentinel_app, "proof", sentinel_app.prove.Proof(
        sentinel_app.responder.blocks, sentinel_app._not_for_the_test, sentinel_app._tested))
    monkeypatch.setattr(sentinel_app, "_notifications_looked_at", float("inf"))
    monkeypatch.setattr(sentinel_app, "trial", None)
    monkeypatch.setattr(sentinel_app, "_blocks", [])
    monkeypatch.setattr(sentinel_app, "_blocks_at", 0.0)
    monkeypatch.setattr(sentinel_app, "_blocks_known", False)
    monkeypatch.setattr(sentinel_app, "_blocks_problem", "")
    monkeypatch.setattr(sentinel_app, "_blocks_reader", None)
    monkeypatch.setattr(sentinel_app, "_advice", None)
    monkeypatch.setattr(sentinel_app, "_questions", {})
    monkeypatch.setattr(sentinel_app, "connections", sentinel_app.flows.Flows())
    monkeypatch.setattr(sentinel_app, "visitors", sentinel_app.arrivals.Arrivals(lambda pid: ("unknown", "unknown")))
    monkeypatch.setattr(sentinel_app, "tools", sentinel_app.remote.RemoteTools())     # looks only when told to
    monkeypatch.setattr(sentinel_app, "_advisor_seen", {})
    monkeypatch.setattr(sentinel_app, "_advisor_test", None)
    monkeypatch.setattr(sentinel_app, "_unanswered", {})
    monkeypatch.setattr(sentinel_app, "_advisor_wanted", None)
    monkeypatch.setattr(sentinel_app, "_advisor_backup", "none")
    monkeypatch.setattr(sentinel_app, "_latest_events", [])
    monkeypatch.setattr(sentinel_app.detector, "seen", {})
    monkeypatch.setattr(sentinel_app.detector, "_marks", {})
    monkeypatch.setattr(sentinel_app.detector, "_toasted", [])
    monkeypatch.setattr(sentinel_app.detector, "_untold", [])
    monkeypatch.setattr(sentinel_app.detector, "_told_tools", {})
    monkeypatch.setattr(sentinel_app.detector, "notify", True)
    monkeypatch.setattr(sentinel_app.poller, "_snapshot", {"ok": False, "fatal": "starting up", "errors": {}})
    if not sentinel_app.app.config.get("_ZTS_PROTECTED"):
        web.protect(sentinel_app.app, 5055, key=SENTINEL_KEY, helper_key=HELPER_KEY)
        sentinel_app.app.config["_ZTS_PROTECTED"] = True
    client = sentinel_app.app.test_client()
    headers = {"Host": "127.0.0.1:5055", web.HEADER: SENTINEL_KEY}
    yield client, headers
    if sentinel_app._blocks_reader:
        sentinel_app._blocks_reader.join(15)        # before what it uses is put back


@pytest.fixture
def analyse():
    from ztmon.threat import Detector

    def run(snapshot):
        return Detector(notify=False).analyse(snapshot)
    return run


@pytest.fixture
def real_ollama():
    """Ask for this to test advisor._ollama_models itself, with a stand-in for Ollama."""


@pytest.fixture
def real_program_states():
    """Ask for this to test firewall._program_states itself."""
    return firewall._program_states


@pytest.fixture(autouse=True)
def _no_ai_from_this_pc(request, monkeypatch):
    """Unit tests find no AI program, as on a PC without one; a test that needs one says so.

    Otherwise they would pass or fail depending on what is installed here.
    """
    if not request.node.get_closest_marker("integration"):
        monkeypatch.setattr(advisor, "shutil", SimpleNamespace(
            rmtree=shutil.rmtree,
            which=lambda name: name if Path(name).is_absolute() and Path(name).is_file() else None))
        monkeypatch.setattr(advisor, "_TOOL_DIRS", {})
        if "real_ollama" not in request.fixturenames:
            monkeypatch.setattr(advisor, "_ollama_models", lambda: None)


@pytest.fixture(autouse=True)
def _no_program_check(request, monkeypatch):
    """Unit tests do not start PowerShell to look at programs or single rules on this PC."""
    if ("real_program_states" not in request.fixturenames
            and not request.node.get_closest_marker("integration")):
        monkeypatch.setattr(firewall, "_program_states", lambda paths: {})
        monkeypatch.setattr(firewall, "_read_limits", lambda name: "sha256:" + "0" * 64)
    yield
    if firewall._looker:
        firewall._looker.join(60)
    firewall._programs.clear()
    firewall._stalled.clear()


@pytest.fixture
def start(tmp_path):
    """Starts dashboards on one stage; ends them, and sees that none reached the real Windows. See staging.py."""
    from staging import Staged
    running = []

    def begin(*args, **more):
        running.append(Staged(tmp_path, *args, **more))
        return running[-1]
    yield begin
    for dash in running:
        if dash.proc.poll() is None:
            dash.end()
    assert running and running[0].did("escaped", "unknown") == []


@pytest.fixture
def stage(tmp_path):
    """The folder where a test says what the pretend Windows answers."""
    from staged_app import Stage
    return Stage(tmp_path)
