"""The test that shows whether a block holds, with a pretend device on this PC.

Nothing is blocked for real: a stand-in decides whether the knocking stops.
"""
import contextlib
import re
import socket
import threading
import time

import pytest
from pretend_blocks import PretendBlocks

from ztmon import again, core, prove, respond

PHONE = "127.0.0.2"             # this PC's own address is never the device that is tested
LAYER = (True, "Example Security is the firewall on this PC, and says it is on.")


class Phone(threading.Thread):
    """Does what the page does: knock, count, go on. `blocks` decides if it gets through."""

    def __init__(self, url, blocks, holds=True, sleeps=False, comes_back=True):
        super().__init__(daemon=True)
        self.host, self.port, self.path = re.fullmatch(r"http://(.+):([0-9]+)(/[a-z0-9]+)", url).groups()
        self.blocks, self.holds, self.sleeps, self.comes_back = blocks, holds, sleeps, comes_back
        self.said, self.was_blocked = [], False
        self.blocked_at, self.turns = None, 0       # since when it was blocked, and how often it had its turn meanwhile
        self.over, self.address = threading.Event(), PHONE

    def get(self, path):
        with again.connection((self.host, int(self.port)), 30, source_address=(self.address, 0)) as s:
            s.sendall(f"GET {path} HTTP/1.1\r\nHost: x\r\n\r\n".encode())
            data = b""
            while part := s.recv(4096):
                data += part
        return data.partition(b"\r\n\r\n")[2].decode()

    def run(self):
        n = 0
        while "done" not in self.said and not self.over.wait(0.02):
            blocked = PHONE in self.blocks.held
            self.was_blocked |= blocked
            if blocked and self.blocked_at is None:
                self.blocked_at = time.monotonic()
            a_turn = blocked and time.monotonic() - self.blocked_at > 2 * prove.SETTLE
            if blocked and self.sleeps:
                self.turns += a_turn
                continue
            if (blocked and self.holds) or (self.was_blocked and not blocked and not self.comes_back):
                n += 100                        # so that a slow PC, which gets round less often, still counts enough
                self.turns += a_turn
                continue
            try:
                self.said.append(self.get(f"{self.path}/k?n={n}"))
                self.turns += a_turn
            except OSError:
                return


@pytest.fixture
def rig(monkeypatch):
    for name, value in (("OPEN_WITHIN", 60.0), ("SETTLE", 0.1), ("BLOCK_FOR", 2.0),     # longer than one answer takes
                        ("BACK_WITHIN", 60.0), ("CATCH_UP", 20.0),      # the long ones end when the phone is there
                        ("WAIT", 60.0)):
        monkeypatch.setattr(prove, name, value)

    class Rig:
        blocks, results, no = PretendBlocks(), [], ""

        def __init__(self):
            self.proof = prove.Proof(self.blocks, lambda ip: self.no, self.results.append)
            self.phones = []

        def go(self, **how):
            url = self.proof.start("127.0.0.1")
            phone = Phone(url, self.blocks, **how)
            self.phones.append(phone)
            phone.start()
            return phone

        def end(self):
            limit = time.monotonic() + 90
            while self.proof.view()["state"] in ("waiting", "testing") and time.monotonic() < limit:
                time.sleep(0.02)
            return self.proof.view()

        def shut(self):
            limit = time.monotonic() + 60
            while self.proof.view()["url"] and time.monotonic() < limit:
                time.sleep(0.02)
            assert not self.proof.view()["url"]
    rig = Rig()

    def patiently(proof):
        """The block lasts for two seconds here instead of ten, and for as long as no device had a turn in it: a PC can
        stand still for so long, and then the program rightly says that nothing was learned."""
        wait = proof._stop.wait

        def longer(seconds):
            wait(seconds)
            limit = time.monotonic() + 60
            while (seconds == prove.SETTLE + prove.BLOCK_FOR and rig.blocks.held and time.monotonic() < limit
                   and any(phone.is_alive() and not phone.turns for phone in rig.phones) and not wait(0.02)):
                pass
            return proof._stop.is_set()
        proof._stop.wait = longer
        return as_it_is(proof)
    as_it_is = prove.Proof._test
    monkeypatch.setattr(prove.Proof, "_test", patiently)
    rig.blocks.held.clear()
    rig.results.clear()
    yield rig
    rig.proof.cancel()
    # One that never comes back would knock on into the tests that follow
    for phone in rig.phones:
        phone.over.set()
        phone.join(60)
        assert not phone.is_alive()


def test_a_block_that_holds(rig):
    """And the phone is told that it is over. There are three seconds for that, so one that stood still just then is
    tried again."""
    for n in range(1, 4):
        phone = rig.go()
        end = rig.end()
        assert end["state"] == "holds" and rig.results == [True] * n and rig.blocks.held == {}
        phone.join(60)
        if phone.said[-1] == "done":
            break
        rig.shut()
    assert phone.said[-1] == "done"


def test_a_block_that_does_not_hold(rig):
    rig.go(holds=False)
    assert rig.end()["state"] == "leaks" and rig.results == [False] and rig.blocks.held == {}


def test_a_real_block_that_comes_during_the_test_stays(rig, monkeypatch):
    """Automatic can block the very device that is being tested. The end of the test must not lift that."""
    monkeypatch.setattr(prove, "BACK_WITHIN", 1.0)
    phone, add = rig.go(), rig.blocks.add

    def and_then_for_real(ip, seconds, fresh=False):
        add(ip, seconds, fresh)
        return add(ip, 3600)
    monkeypatch.setattr(rig.blocks, "add", and_then_for_real)
    end = rig.end()
    assert end["state"] == "unclear" and "blocked for a finding while the test ran" in end["text"]
    assert rig.blocks.held == {PHONE: 3600} and rig.results == []
    phone.over.set()


def test_a_block_lifted_during_the_test_is_no_result(rig):
    """The owner can press Unblock now, or trust the device. Then it gets through, and the block still held."""
    phone = rig.go()
    limit = time.monotonic() + 60
    while not phone.was_blocked and time.monotonic() < limit:
        time.sleep(0.01)
    assert rig.blocks.remove(PHONE)
    end = rig.end()
    assert end["state"] == "unclear" and "ended before the test was over" in end["text"] and rig.results == []


def test_a_real_block_that_comes_just_before_the_test_stays(rig, monkeypatch):
    """After the look at what is blocked, and before the test's own block, which would have taken its place."""
    active = rig.blocks.active

    def and_then_for_real():
        held = active()
        rig.blocks.held[PHONE] = 3600
        return held
    monkeypatch.setattr(rig.blocks, "active", and_then_for_real)
    phone = rig.go()
    end = rig.end()
    assert end["state"] == "unclear" and "blocked already" in end["text"]
    assert rig.blocks.held == {PHONE: 3600} and rig.results == []
    phone.over.set()


@pytest.mark.parametrize("how,why", [({"sleeps": True}, "hardly tried"), ({"comes_back": False}, "did not come back")])
def test_silence_alone_proves_nothing(rig, monkeypatch, how, why):
    monkeypatch.setattr(prove, "CATCH_UP", 0.5)
    if "comes_back" in how:
        monkeypatch.setattr(prove, "BACK_WITHIN", 1.0)
    rig.go(**how)
    end = rig.end()
    assert end["state"] == "unclear" and why in end["text"] and rig.results == [] and rig.blocks.held == {}


def test_a_phone_that_only_lost_tries_after_the_block_proves_nothing(rig, monkeypatch):
    monkeypatch.setattr(prove, "PAUSE", 0.02)
    monkeypatch.setattr(prove, "CATCH_UP", 0.5)
    phone = Phone(rig.proof.start("127.0.0.1"), rig.blocks)

    def run():
        for _ in range(prove.KNOCKS_FIRST):
            phone.get(f"{phone.path}/k?n=0")
        while not rig.blocks.held:
            time.sleep(0.01)
        while rig.blocks.held:                      # asleep
            time.sleep(0.01)
        time.sleep(0.3)                             # awake, but the network is not back yet: ten tries lost
        with contextlib.suppress(OSError):          # until the page is gone
            while True:
                phone.get(f"{phone.path}/k?n=10")
                time.sleep(0.03)
    threading.Thread(target=run, daemon=True).start()
    end = rig.end()
    assert end["state"] == "unclear" and "hardly tried" in end["text"] and rig.results == []


def test_nobody_comes(rig, monkeypatch):
    monkeypatch.setattr(prove, "OPEN_WITHIN", 0.5)
    rig.proof.start("127.0.0.1")
    assert rig.end()["state"] == "unclear" and rig.results == []


def test_a_device_that_must_not_be_blocked_is_not(rig):
    rig.no = "it is trusted"
    rig.go()
    end = rig.end()
    assert end["state"] == "unclear" and "it is trusted" in end["text"] and rig.blocks.held == {}


def test_a_device_blocked_already_keeps_its_block(rig):
    rig.proof.start("127.0.0.1")
    rig.blocks.held[PHONE] = 60
    phone = Phone(rig.proof.view()["url"], PretendBlocks())
    rig.phones.append(phone)
    phone.start()
    assert "blocked already" in rig.end()["text"] and rig.blocks.held == {PHONE: 60}


def test_windows_refusing_the_block_is_no_result(rig):
    rig.blocks.error = "temporary blocks need administrator rights"
    rig.go()
    end = rig.end()
    rig.blocks.error = None
    assert end["state"] == "unclear" and "administrator" in end["text"] and rig.results == []


def test_stopping_it_lifts_the_block_and_gives_no_result(rig, monkeypatch):
    monkeypatch.setattr(prove, "BLOCK_FOR", 30.0)
    rig.go()
    limit = time.monotonic() + 60
    while not rig.blocks.held and time.monotonic() < limit:
        time.sleep(0.01)
    assert rig.blocks.held
    rig.proof.cancel()
    assert rig.end()["state"] == "idle" and rig.blocks.held == {} and rig.results == []


def test_one_at_a_time_and_the_door_closes_after(rig):
    phone = rig.go()
    with pytest.raises(ValueError, match="already running"):
        rig.proof.start("127.0.0.1")
    rig.end()
    rig.proof.cancel()
    rig.shut()
    time.sleep(0.1)
    with pytest.raises(OSError):
        socket.create_connection((phone.host, int(phone.port)), 0.5).close()


@pytest.mark.filterwarnings("ignore::pytest.PytestUnhandledThreadExceptionWarning")
def test_the_door_closes_after_an_unexpected_error_too(rig, monkeypatch):
    def broken(device):
        raise RuntimeError("boom")
    monkeypatch.setattr(rig.proof, "_refused", broken)
    phone = rig.go()
    assert rig.end()["state"] == "unclear" and rig.results == []
    rig.proof.cancel()
    rig.shut()
    with pytest.raises(OSError):
        socket.create_connection((phone.host, int(phone.port)), 0.5).close()


def test_a_caller_that_hangs_up_at_once_does_not_end_the_test(rig, monkeypatch):
    real, failed = socket.socket.accept, []

    def accept(door):
        if not failed:
            failed.append(1)
            raise ConnectionResetError
        return real(door)
    monkeypatch.setattr(socket.socket, "accept", accept)
    rig.go()
    assert rig.end()["state"] == "holds" and failed


def test_one_device_that_says_nothing_does_not_keep_the_other_out(rig, monkeypatch):
    monkeypatch.setattr(prove, "WAIT", 60.0)
    rig.proof.start("127.0.0.1")
    port = rig.proof._port
    with contextlib.ExitStack() as held:
        silent = [held.enter_context(again.connection(("127.0.0.1", port), 30, source_address=("127.0.0.3", 0)))
                  for _ in range(prove.SEATS_EACH)]
        limit = time.monotonic() + 30
        while rig.proof._sitting.get("127.0.0.3") != prove.SEATS_EACH and time.monotonic() < limit:
            time.sleep(0.02)
        assert rig.proof._sitting == {"127.0.0.3": prove.SEATS_EACH}
        for _ in range(prove.SEATS):                    # what comes on top is sent away at once
            with (again.connection(("127.0.0.1", port), 30, source_address=("127.0.0.3", 0)) as more,
                  contextlib.suppress(ConnectionError)):
                assert more.recv(10) == b""
        assert "FirewallMate block test" in Phone(rig.proof.view()["url"], rig.blocks).get("/" + rig.proof._name)
        assert len(silent) == rig.proof._sitting["127.0.0.3"]
    limit = time.monotonic() + 30
    while rig.proof._sitting and time.monotonic() < limit:
        time.sleep(0.02)
    assert rig.proof._sitting == {}                     # and who leaves makes room


def test_the_seats_are_counted_for_an_address_and_end_somewhere():
    proof = prove.Proof(PretendBlocks(), lambda ip: "", lambda held: None)
    one = [prove._who(f"2001:db8:0:1::{n:x}") for n in range(1, 9)]
    assert len(set(one)) == 1 and [proof._sit(who) for who in one] == [True] * prove.SEATS_EACH + [False] * 4
    assert prove._who("2001:db8:0:2::1") != one[0] and prove._who("fe80::1%12") == "fe80::/64"
    others = [prove._who(f"198.18.{n}.9") for n in range(prove.SEATS)]
    assert sum(proof._sit(who) for who in others) == prove.SEATS - prove.SEATS_EACH
    said = " ".join((core.ROOT / "SECURITY.md").read_text(encoding="utf-8").split())
    assert "no address gets more than a quarter of its places" in said and prove.SEATS_EACH * 4 == prove.SEATS


def test_strangers_get_no_answer_and_do_not_count(rig):
    url = rig.proof.start("127.0.0.1")
    phone = Phone(url, rig.blocks)
    for path in ("/", "/aaaaaaaaaa", "/aaaaaaaaaa/k?n=1", phone.path + "/other", phone.path + "/k?n=-1",
                 phone.path + "/k?n=99999999", "/../../etc/passwd"):
        assert phone.get(path) == ""
    assert rig.proof._device == ""
    page = phone.get(phone.path)
    assert "FirewallMate block test" in page and "192.168" not in page
    assert rig.proof._device == PHONE and rig.proof._knocks == []


def test_the_device_is_the_one_that_opened_the_page_and_not_who_knocks_before_it(rig, monkeypatch):
    phone = Phone(rig.proof.start("127.0.0.1"), rig.blocks)
    phone.get(phone.path)
    other = Phone(rig.proof._url, rig.blocks)
    other.address = "127.0.0.9"
    assert other.get(other.path + "/k?n=900") == "on"
    assert rig.proof._device == PHONE and rig.proof._knocks == []
    monkeypatch.setattr(prove, "KNOCKS_WITHIN", -1.0)       # the first never knocked, so the owner took another one
    other.get(other.path)
    assert rig.proof._device == other.address
    other.get(other.path + "/k?n=0")
    phone.get(phone.path)                                   # that one knocks, and keeps its place
    assert rig.proof._device == other.address and len(rig.proof._knocks) == 1


def test_this_pc_opening_its_own_page_is_not_the_device(rig):
    url = rig.proof.start("127.0.0.1")
    host, port, path = re.fullmatch(r"http://(.+):([0-9]+)(/[a-z0-9]+)", url).groups()
    for _ in range(prove.KNOCKS_FIRST + 1):
        with again.connection((host, int(port)), 30) as s:      # from 127.0.0.1 itself
            s.sendall(f"GET {path}/k?n=0 HTTP/1.1\r\nHost: x\r\n\r\n".encode())
            assert s.recv(4096).startswith(b"HTTP/1.1 200")
    assert rig.proof._device == "" and rig.proof._knocks == [] and rig.blocks.held == {}
    phone = Phone(url, rig.blocks)              # the phone that comes after it still can
    rig.phones.append(phone)
    phone.start()
    assert rig.end()["state"] == "holds"


def test_an_address_that_is_not_ours_is_refused(rig):
    with pytest.raises(ValueError, match="could not be opened"):
        rig.proof.start("203.0.113.45")
    assert rig.proof.view()["url"] == ""


# -------------------------------------------------------------------- what the result does
def test_a_good_result_offers_automatic_and_never_switches_it_on():
    r = respond.Responder(PretendBlocks())
    r.tested(True, LAYER)
    assert r.mode == "ask" and r.auto_problem(LAYER) == ""
    again = respond.Responder(PretendBlocks())
    assert again.proven and again.auto_problem(LAYER) == ""
    assert "has changed" in again.auto_problem((True, "Windows Firewall is on, and blocks by default."))


def test_a_bad_result_takes_automatic_away():
    r = respond.Responder(PretendBlocks())
    r.tested(True, LAYER)
    r.set_mode("auto", LAYER)
    r.tested(False, LAYER)
    assert r.mode == "ask" and "not been shown" in r.auto_problem(LAYER)


# ---------------------------------------------------------------------------- the dashboard
def test_the_dashboard_starts_it_only_on_its_own_addresses(sentinel, monkeypatch, snap):
    import sentinel_app
    client, headers = sentinel
    snap["localIps"] = ["192.168.50.20", "127.0.0.1", "169.254.1.1", "fe80::1", "8.8.8.8", "junk"]
    monkeypatch.setattr(sentinel_app.poller, "_snapshot", snap)
    asked = []
    monkeypatch.setattr(sentinel_app.proof, "start", asked.append)
    state = client.get("/api/state", headers=headers).get_json()["response"]["test"]
    assert state["addresses"] == ["192.168.50.20"] and state["state"] == "idle"

    def post(**body):
        return client.post("/api/respond", json=body, headers=headers).status_code
    for wrong in ("0.0.0.0", "127.0.0.1", "8.8.8.8", None, ["192.168.50.20"]):
        assert post(action="test", address=wrong) == 400
    assert asked == [] and post(action="test", address="192.168.50.20") == 200 and asked == ["192.168.50.20"]
    assert post(action="test-stop") == 200 and sentinel_app.proof._stop.is_set()
