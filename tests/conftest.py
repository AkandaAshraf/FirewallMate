"""Shared test setup.

Every test runs against a throwaway state folder. The fixtures are synthetic,
and must never land in a real alert history, allowlist or access key.
"""
import atexit
import contextlib
import os
import shutil
import sys
import tempfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace

_TMP = tempfile.mkdtemp(prefix="ztsentinel-tests-")
atexit.register(shutil.rmtree, _TMP, ignore_errors=True)
os.environ["ZTSENTINEL_DATA"] = _TMP
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
# FirewallMate drops TZ. tools/local_ci.py runs the tests as in another time zone with it: Python keeps the one that is
# set when it is first asked for the time.
time.localtime()
_ZONE = os.environ.get("TZ")

import copy  # noqa: E402

import nothing_real  # noqa: E402
import pytest  # noqa: E402
from pretend_blocks import PretendBlocks  # noqa: E402
from pretend_windows import PretendDesktop  # noqa: E402

import advisor  # noqa: E402
from ztmon import claude_api, core, firewall, remote, statefile, window  # noqa: E402

if _ZONE:
    os.environ["TZ"] = _ZONE            # for the programs that a test starts
assert str(core.DATA) == _TMP, "tests must not touch real state"
nothing_real.begin()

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
    "remoteDesktopPorts": [3389], "tcp": [], "failedLogons": [], "netLogons": [], "smbSessions": [],
}


@pytest.fixture
def snap():
    return copy.deepcopy(BASE)


def next_moment():
    """Waits until the clock shows another time. Python before 3.13 on Windows reads it in steps of about 16 ms, and two
    lines of the history that are written within one step have no order."""
    now = time.time()
    while time.time() == now:
        time.sleep(0.001)


@pytest.fixture(scope="module", autouse=True)
def servers_end_with_their_file():
    """The web servers that the tests of a file started end after it. Those of hundreds of tests hold more open
    connections than select() can watch on Linux, and then the next server answers nobody."""
    from waitress import server, wasyncore
    started, run = [], server.BaseWSGIServer.run

    def noted(self):
        started.append(self)
        run(self)
    with pytest.MonkeyPatch.context() as held:
        held.setattr(server.BaseWSGIServer, "run", noted)
        yield
    for one in started:
        def end(one=one):               # in the server's own thread, which has nothing to watch after that
            wasyncore.close_all(one._map)
            one.task_dispatcher.shutdown()
        with contextlib.suppress(OSError):
            one.trigger.pull_trigger(end)


@pytest.fixture(autouse=True)
def clean_state():
    """Start every test with an empty allowlist and history, no keys on file, and working notifications."""
    from ztmon import firewall, threat, web
    core.DATA.mkdir(exist_ok=True)      # it is empty between two tests, and Windows clears such folders on a full disk
    threat._toast_state.update(failed=0, off="")
    core._storage_problems.clear()
    core._storage_notes.clear()
    core._waiting.clear()
    core._lost.clear()
    firewall._cache.update(at=0.0, read=0.0, rules=[], off=[], error=None, recordError=None)
    if app := sys.modules.get("sentinel_app"):
        app._own_events.clear()
        app._in_window.clear()
        app._hide_said.clear()
        app._ai_told.clear()
        app._reminded.clear()
        app._ai_untold, app._ai_unread = 0, None
        app._silent, app._notifications_were, app._history_shut, app._trust_unread = True, None, None, None
        app._choices_unread = app._normal_unread = None
        app._launcher_told = float("-inf")
    older = [log.with_name(log.name + ".1") for log in (core.EVENTS_LOG, core.ALERTS_LOG)]
    for path in (core.ALLOWLIST, core.EVENTS_LOG, core.ALERTS_LOG, *older,
                 core.DATA / "trusted_sources.json", core.DATA / "baseline.json",
                 core.DATA / "respond.json", core.DATA / "flows.json", core.DATA / "firewall-off.json", core.SETTINGS,
                 core.DATA / "respond-asked.json", core.DATA / "flows-asked.json",
                 core.DATA / "remote-tools.json", core.DATA / "lists.json", *core.DATA.glob("watching-*.json"),
                 core.DATA / "advisor-used.json",
                 core.DATA / "patterns.signed", core.DATA / "patterns-state.json", core.DATA / "patterns-told.json",
                 core.DATA / "own_addresses.json", core.DATA / "zerotier.json", core.DATA / "stands-still.txt",
                 # a key left behind would let a test pass that forgot to make one
                 web.key_path(), web.helper_key_path(), web.lists_key_path()):
        try:
            path.unlink()
        except OSError:
            pass


@pytest.fixture(autouse=True)
def no_window_comes_up(monkeypatch):
    """Not on the PC of whoever runs the tests. Those of the window itself keep the real one, and pretend Windows."""
    from ztmon import confirm

    def no(*_):
        raise AssertionError("a test reached the real window")
    monkeypatch.setattr(confirm, "window", no)
    monkeypatch.setattr(confirm, "tell", lambda *_: True)           # read at once, else it comes again


@pytest.fixture(autouse=True)
def nothing_goes_on_behind_a_test(monkeypatch):     # so it ends before what the test replaced is put back
    """The timers and watchers of the program that a test started end with it. Otherwise one that rings after two
    minutes writes into the folder of a later test, with the real parts of the program instead of the pretend ones."""
    before = set(threading.enumerate())

    def left():
        return [one for one in threading.enumerate() if one not in before
                and (isinstance(one, threading.Timer) or type(one).__module__.startswith("ztmon."))]
    yield
    for _ in range(12):                 # a timer that rings just now can begin the next one
        for one in (here := left()):
            (one.cancel if isinstance(one, threading.Timer) else one.stop)()
        for one in here:
            one.join(60)
    if here := left():
        pytest.fail(f"This test left something running that does not end: {', '.join(one.name for one in here)}")


@pytest.fixture(autouse=True)
def nothing_real_happened():
    yield
    if tried := nothing_real.told():
        pytest.fail("This test " + "; it ".join(dict.fromkeys(tried)))


def pytest_sessionfinish(session):
    """One that came after the last test is no less wrong."""
    if tried := nothing_real.told():
        print("\nAfter the last test, one " + "; one ".join(dict.fromkeys(tried)))
        session.exitstatus = 1


@pytest.fixture(autouse=True)
def screen(monkeypatch):
    """An empty screen. No test may find, close or move a window of whoever uses this PC, or empty their browser."""
    desktop = PretendDesktop()
    monkeypatch.setattr(window, "Desktop", lambda: desktop)
    monkeypatch.setattr(window, "OPEN_SECONDS", 0.05)       # where nothing opens, nothing is waited for
    monkeypatch.setattr("ztmon.open.folder_for", lambda desktop, board, *rest: Path("nowhere") / board)
    return desktop


@pytest.fixture(autouse=True)
def no_hurry(monkeypatch):
    """The program waits three seconds for a file that another program may hold, and then goes on without it. Nearly
    every test opens such files, and a PC that stands still for longer must not change what comes out. The tests about
    that wait set it themselves."""
    monkeypatch.setattr(statefile, "SECONDS", 60.0)
    monkeypatch.setattr(remote.Windows, "WAIT", 60.0)


@pytest.fixture(autouse=True)
def nothing_left_over(monkeypatch):
    """No test looks through this PC's own ProgramData for folders to delete. Those about that have the real one."""
    monkeypatch.setattr(advisor, "clear_left_overs", lambda: None)


@pytest.fixture(autouse=True)
def nobody_looks_at_the_sessions_page(monkeypatch):
    """Whether somebody had that page open in an earlier test, or chose a pause there, does not count in the next."""
    if sessions := sys.modules.get("sessions_app"):
        monkeypatch.setattr(sessions, "_asked_at", float("-inf"))
        monkeypatch.setattr(sessions.poller, "interval", sessions._rest)


@pytest.fixture
def this_program_runs(monkeypatch):
    """For what asks Windows whether a program still runs. Where there is no Windows, a pretend one knows this one."""
    if os.name != "nt":
        monkeypatch.setattr(remote, "Windows", lambda: SimpleNamespace(
            where=lambda pid: (sys.executable, 1234567) if pid == os.getpid() else None))


class _AnotherNumber:
    """The module os, for a program with the number 3. Windows gives that to none."""
    def __getattr__(self, name):
        return getattr(os, name)

    @staticmethod
    def getpid():
        return 3


@pytest.fixture
def another_number(monkeypatch):
    """The programs of a pretend PC have numbers that this test run can have itself, and a look leaves itself out."""
    monkeypatch.setattr(remote, "os", _AnotherNumber())


SENTINEL_KEY = "k" * 43
HELPER_KEY = "h" * 43
LISTS_KEY = "l" * 43


@pytest.fixture
def sentinel(monkeypatch):
    """The FirewallMate dashboard's test client and the headers that unlock it.

    Nothing here may touch the real machine: the firewall listings and
    switch, the notification and the background collector are all replaced.
    """
    import sentinel_app
    from ztmon import web
    # What the watcher learned in one test would be known in the next one, and then the order of the tests counts.
    for name, value in vars(sentinel_app.threat.Detector()).items():
        monkeypatch.setattr(sentinel_app.detector, name, value)
    monkeypatch.setattr(sentinel_app, "_findings_at", None)
    monkeypatch.setattr(sentinel_app, "_health_event", None)
    monkeypatch.setattr(sentinel_app, "_listened_again", float("-inf"))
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
    monkeypatch.setattr(sentinel_app, "_beside_the_test", (False, ""))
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
    monkeypatch.setattr(sentinel_app, "threat_lists", sentinel_app.lists.Lists(sentinel_app._lists_chosen, "2.0.1"))
    monkeypatch.setattr(sentinel_app, "hits", sentinel_app.lists.Hits(
        sentinel_app.threat_lists.find, lambda pid: ("unknown", "unknown")))
    monkeypatch.setattr(sentinel_app, "_lists_choice", None)
    monkeypatch.setattr(sentinel_app, "_lists_choice_read", False)
    monkeypatch.setattr(sentinel_app, "_patterns_daily", None)
    monkeypatch.setattr(sentinel_app, "pattern_set", sentinel_app.patterns.Patterns(sentinel_app._patterns_wanted))
    monkeypatch.setattr(sentinel_app, "pattern_hits", sentinel_app._new_pattern_hits(
        lambda pid: ("unknown", "unknown")))
    monkeypatch.setattr(sentinel_app, "_patterns_last", {})

    def no_window(title, text, seconds):
        raise AssertionError("a test showed the real window that asks the owner")

    def no_download():
        raise AssertionError("a test started the real download")
    monkeypatch.setattr(sentinel_app, "_start_fetching", no_download)
    monkeypatch.setattr(sentinel_app, "_advisor_seen", {})
    monkeypatch.setattr(sentinel_app, "_advisor_test", None)
    monkeypatch.setattr(sentinel_app, "_unanswered", {})
    monkeypatch.setattr(sentinel_app, "_advisor_wanted", None)
    monkeypatch.setattr(sentinel_app, "_advisor_backup", "none")
    monkeypatch.setattr(sentinel_app, "_advisor_chosen", None)
    monkeypatch.setattr(sentinel_app, "_advisor_was", None)
    monkeypatch.setattr(sentinel_app, "_ai_telling", 0)
    monkeypatch.setattr(sentinel_app, "_advisor_setup", "")
    monkeypatch.setattr(sentinel_app, "_ai_kept", None)
    monkeypatch.setattr(sentinel_app, "asker", sentinel_app.confirm.Asker(no_window))
    monkeypatch.setattr(sentinel_app, "stop_asker", sentinel_app.confirm.Asker(no_window))
    monkeypatch.setattr(sentinel_app, "_latest_events", [])
    monkeypatch.setattr(sentinel_app, "_failed_at_once", {})
    monkeypatch.setattr(sentinel_app.detector, "baseline", sentinel_app.threat.Baseline())
    monkeypatch.setattr(sentinel_app.poller, "_snapshot", {"ok": False, "fatal": "starting up", "errors": {}})
    if not sentinel_app.app.config.get("_ZTS_PROTECTED"):
        web.protect(sentinel_app.app, 5055, key=SENTINEL_KEY, helper_key=HELPER_KEY, lists_key=LISTS_KEY)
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
