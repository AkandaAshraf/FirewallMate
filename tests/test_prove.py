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

from ztmon import prove, respond

PHONE = "127.0.0.2"             # this PC's own address is never the device that is tested
LAYER = (True, "Example Security is the firewall on this PC, and says it is on.")


class Phone(threading.Thread):
    """Does what the page does: knock, count, go on. `blocks` decides if it gets through."""

    def __init__(self, url, blocks, holds=True, sleeps=False, comes_back=True):
        super().__init__(daemon=True)
        self.host, self.port, self.path = re.fullmatch(r"http://(.+):([0-9]+)(/[a-z0-9]+)", url).groups()
        self.blocks, self.holds, self.sleeps, self.comes_back = blocks, holds, sleeps, comes_back
        self.said, self.was_blocked = [], False
        self.over = threading.Event()

    def get(self, path):
        with socket.create_connection((self.host, int(self.port)), 30, source_address=(PHONE, 0)) as s:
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
            if blocked and self.sleeps:
                continue
            if (blocked and self.holds) or (self.was_blocked and not blocked and not self.comes_back):
                n += 100                        # so that a slow PC, which gets round less often, still counts enough
                continue
            try:
                self.said.append(self.get(f"{self.path}/k?n={n}"))
            except OSError:
                return


@pytest.fixture
def rig(monkeypatch):
    for name, value in (("OPEN_WITHIN", 60.0), ("SETTLE", 0.1), ("BLOCK_FOR", 2.0),     # longer than one answer takes
                        ("BACK_WITHIN", 60.0), ("CATCH_UP", 20.0)):     # the long ones end when the phone is there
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
    rig = Rig()
    rig.blocks.held.clear()
    rig.results.clear()
    yield rig
    rig.proof.cancel()
    # One that never comes back would knock on into the tests that follow
    for phone in rig.phones:
        phone.over.set()
        phone.join(5)
        assert not phone.is_alive()


def test_a_block_that_holds(rig):
    phone = rig.go()
    end = rig.end()
    assert end["state"] == "holds" and rig.results == [True] and rig.blocks.held == {}
    phone.join(5)
    assert phone.said[-1] == "done"


def test_a_block_that_does_not_hold(rig):
    rig.go(holds=False)
    assert rig.end()["state"] == "leaks" and rig.results == [False] and rig.blocks.held == {}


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
    limit = time.monotonic() + 5
    while rig.proof.view()["url"] and time.monotonic() < limit:
        time.sleep(0.02)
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
    limit = time.monotonic() + 5
    while rig.proof.view()["url"] and time.monotonic() < limit:
        time.sleep(0.02)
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


def test_strangers_get_no_answer_and_do_not_count(rig):
    url = rig.proof.start("127.0.0.1")
    phone = Phone(url, rig.blocks)
    for path in ("/", "/aaaaaaaaaa", "/aaaaaaaaaa/k?n=1", phone.path + "/other", phone.path + "/k?n=-1",
                 phone.path + "/k?n=99999999", "/../../etc/passwd"):
        assert phone.get(path) == ""
    page = phone.get(phone.path)
    assert "FirewallMate block test" in page and "192.168" not in page
    assert rig.proof._device == "" and rig.proof._knocks == []


def test_this_pc_opening_its_own_page_is_not_the_device(rig):
    url = rig.proof.start("127.0.0.1")
    host, port, path = re.fullmatch(r"http://(.+):([0-9]+)(/[a-z0-9]+)", url).groups()
    for _ in range(prove.KNOCKS_FIRST + 1):
        with socket.create_connection((host, int(port)), 30) as s:      # from 127.0.0.1 itself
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
