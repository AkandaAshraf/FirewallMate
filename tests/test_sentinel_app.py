"""The FirewallMate dashboard's own logic: summaries, the block API and start-up."""
import json
import os

import pytest

import sentinel_app
from conftest import LAN_IP, NWID, PEER, ZT_IP
from ztmon import core, remote, web

pytestmark = pytest.mark.usefixtures("this_program_runs")


# ----------------------------------------------------------- threat level
def test_threat_level_follows_the_worst_finding():
    level = sentinel_app._threat_level
    assert level([])[0] == "clear"
    assert level([{"severity": "info"}])[0] == "info"
    assert level([{"severity": "info"}, {"severity": "warning"}])[0] == "warning"
    assert level([{"severity": "warning"}, {"severity": "critical"}])[0] == "critical"
    assert all(level([{"severity": s}])[1] for s in ("info", "warning", "critical"))


# -------------------------------------------------------- ZeroTier summary
def zt_snap(snap):
    controller = NWID[:10]
    snap["zt"] = {
        "ok": True, "address": "aaaaaaaaaa", "online": True, "version": "1.16.0",
        "networks": [{"nwid": NWID, "name": "", "status": "OK", "type": "PRIVATE",
                      "assignedAddresses": [f"{ZT_IP}/24"], "routes": [{"target": "10.10.10.0/24"}],
                      "allowDefault": False, "allowGlobal": False, "bridge": False}],
        "peers": [
            {"address": "bbbbbbbbbb", "role": "LEAF", "pathActive": False},
            {"address": "cccccccccc", "role": "LEAF", "pathActive": True},
            {"address": controller, "role": "LEAF", "pathActive": True},
            {"address": "dddddddddd", "role": "PLANET", "pathActive": True},
        ],
    }
    snap["ztInterfaces"][0]["status"] = "Up"
    return snap


def test_zerotier_summary_separates_peers_from_infrastructure(snap):
    summary = sentinel_app._summarise_zt(zt_snap(snap))
    net = summary["networks"][0]
    assert net["name"] == "(unnamed)" and net["ips"] == [ZT_IP] and net["cidrs"] == [f"{ZT_IP}/24"]
    assert net["adapterStatus"] == "Up"
    # root servers are dropped; the network's own controller is listed but not counted
    assert [p["address"] for p in summary["peers"]] == ["cccccccccc", "bbbbbbbbbb", NWID[:10]]
    assert summary["peers"][-1]["controllerFor"] == NWID
    assert summary["peerCount"] == 2 and summary["directPeers"] == 1
    assert summary["ok"] and summary["version"] == "1.16.0"


def test_zerotier_summary_falls_back_to_the_adapters_when_the_api_is_down(snap):
    snap["zt"] = {"ok": False, "networks": [], "peers": []}
    summary = sentinel_app._summarise_zt(snap)
    assert summary["ok"] is False
    assert summary["networks"][0]["nwid"] == NWID
    assert "unavailable" in summary["networks"][0]["name"] and summary["networks"][0]["ips"] == [ZT_IP]
    assert sentinel_app._summarise_zt({})["networks"] == []


def test_only_live_zerotier_sessions_are_listed_inbound_first(snap):
    snap["tcp"] = [
        {"local": ZT_IP, "lport": 445, "state": "Listen"},
        {"local": ZT_IP, "lport": 50000, "remote": "10.10.10.9", "rport": 22,
         "state": "Established", "onZt": True},                                  # outbound
        {"local": ZT_IP, "lport": 445, "remote": PEER, "rport": 51000,
         "state": "Established", "onZt": True},                                  # inbound
        {"local": ZT_IP, "lport": 139, "remote": "0.0.0.0", "rport": 0, "state": "", "onZt": True},
        {"local": ZT_IP, "lport": 445, "remote": ZT_IP, "rport": 52000,
         "state": "Established", "onZt": True},                                  # ourselves
        {"local": LAN_IP, "lport": 445, "remote": "192.168.50.9", "rport": 53000,
         "state": "Established", "onZt": False},                                 # not ZeroTier
    ]
    rows = sentinel_app._zt_connections(sentinel_app._live_connections(snap))
    assert [(r["remote"], r["direction"]) for r in rows] == [(PEER, "inbound"), ("10.10.10.9", "outbound")]


@pytest.mark.parametrize("damage", [{"lport": [1]}, {"lport": {"a": 1}}, {"lport": "x"}, {"lport": 5.5},
                                    {"lport": None}, {"proc": [1]}, {"proc": 7}, {"proc": {"a": 1}}])
def test_a_damaged_row_does_not_take_the_other_connections_off_the_page(snap, damage):
    rows = [{"local": ZT_IP, "lport": port, "remote": PEER, "rport": 22, "state": "Established", "onZt": True,
             "pid": 7, "proc": "demo"} for port in (50001, 50002)]
    for state in ("Established", "Listen"):
        snap["tcp"] = [rows[0], {**rows[0], "state": state, **damage}, rows[1]]
        shown = sentinel_app._live_connections(snap)
        assert [r["lport"] for r in shown if r["lport"] in (50001, 50002) and r["proc"] == "demo"] == [50001, 50002]


# ------------------------------------------------------------------- pages
def test_page_and_state_are_served(sentinel, snap):
    client, h = sentinel
    assert client.get("/", headers=h).status_code == 200
    sentinel_app.poller._snapshot = dict(zt_snap(snap), elevated=True, pollDurationMs=12,
                                         errors={"smb": "denied"})
    sentinel_app._latest_events = [{"severity": "critical", "kind": "zt-inbound"},
                                   {"severity": "info", "kind": "exposure"}]
    data = client.get("/api/state", headers=h).get_json()
    assert data["ok"] and data["elevated"] and data["threatLevel"] == "critical"
    assert data["counts"] == {"critical": 1, "warning": 0, "info": 1}
    assert data["errors"] == {"smb": "denied"} and data["zt"]["peerCount"] == 2
    assert data["blocked"] == [] and data["advice"] is None and data["failedLogonCount"] == 0


def test_state_reports_unusable_storage(sentinel, monkeypatch):
    client, h = sentinel
    monkeypatch.setattr(sentinel_app, "storage_error", lambda: "cannot write the alert history: denied")
    assert "alert history" in client.get("/api/state", headers=h).get_json()["errors"]["storage"]


def test_events_endpoint_returns_history(sentinel):
    from ztmon import core
    client, h = sentinel
    for n in range(5):
        core.append_event({"n": n})
    events = client.get("/api/events?limit=3", headers=h).get_json()["events"]
    assert [e["n"] for e in events] == [4, 3, 2]


# --------------------------------------------------------------- allowlist
def test_trusting_and_untrusting_takes_effect_at_once(sentinel, snap):
    client, h = sentinel
    sentinel_app.poller._snapshot = snap
    sentinel_app.detector.seen = {"x": 1.0, f"conn:{PEER}:3389": 1.0}

    def post(**body):
        return client.post("/api/allowlist", json=body, headers=h)

    assert post(action="add", bucket="ips", value=f"::ffff:{PEER}").get_json()["allowlist"]["ips"] == [PEER]
    assert sentinel_app.detector.seen == {"x": 1.0}               # only what was said about this address
    assert post(action="add", bucket="ips", value=PEER).get_json()["allowlist"]["ips"] == [PEER]   # no duplicate
    assert post(action="add", bucket="users", value="PC\\alice").get_json()["allowlist"]["users"] == ["PC\\alice"]
    assert post(action="remove", bucket="ips", value=PEER).get_json()["allowlist"]["ips"] == []
    assert post(action="remove", bucket="ips", value=PEER).status_code == 200                      # idempotent

    refused = post(action="add", bucket="ips", value=ZT_IP)       # our own address
    assert refused.status_code == 400 and "own address" in refused.get_json()["error"]


def test_allowlist_has_a_size_limit(sentinel):
    from ztmon import core
    client, h = sentinel
    core.save_allowlist({"ips": [], "users": [f"user{n}" for n in range(500)]})
    resp = client.post("/api/allowlist", json={"action": "add", "bucket": "users", "value": "one-more"},
                       headers=h)
    assert resp.status_code == 400 and "full" in resp.get_json()["error"]


# ---------------------------------------------------------------- blocking
def test_block_and_unblock_call_the_firewall_layer_and_notify(sentinel, monkeypatch, snap):
    client, h = sentinel
    sentinel_app.poller._snapshot = snap
    calls, toasts = [], []
    blocked_now = [{"ip": "203.0.113.9", "rule": "FirewallMate Block 203.0.113.9"}]

    def fake_block(ip, reason="", protected=None):
        calls.append(("block", ip, reason, protected))
        return {"ip": ip, "rule": "r"}

    def fake_unblock(ip):
        calls.append(("unblock", ip))
        return {"ip": ip, "rule": "r"}

    monkeypatch.setattr(sentinel_app.blocker, "block", fake_block)
    monkeypatch.setattr(sentinel_app.blocker, "unblock", fake_unblock)
    monkeypatch.setattr(sentinel_app.blocker, "list_blocks", lambda: blocked_now)
    monkeypatch.setattr(sentinel_app, "toast", lambda title, body: toasts.append(body) or True)

    resp = client.post("/api/block", headers=h,
                       json={"action": "block", "ip": "203.0.113.9",
                             "reason": "Remote sign-in SUCCEEDED as invented.name"})
    data = resp.get_json()
    assert resp.status_code == 200 and data["blocked"] == blocked_now and data["action"] == "block"
    assert calls[0][:3] == ("block", "203.0.113.9", "")     # every account can read a rule: no title in it
    assert ZT_IP in calls[0][3] and LAN_IP in calls[0][3]                   # own addresses are protected
    assert toasts and "203.0.113.9" in toasts[0]

    resp = client.post("/api/block", json={"action": "unblock", "ip": "203.0.113.9"}, headers=h)
    assert resp.status_code == 200 and calls[1] == ("unblock", "203.0.113.9") and len(toasts) == 1
    history = client.get("/api/events", headers=h).get_json()["events"]
    assert [e["title"] for e in history] == ["Lasting block on 203.0.113.9 undone",
                                             "Block rule added for 203.0.113.9, until you undo it"]
    assert {e["source"] for e in history} == {"203.0.113.9"}

    assert client.get("/api/blocks", headers=h).get_json() == {"ok": True, "blocked": blocked_now}


def test_block_errors_are_shown_to_the_user(sentinel, monkeypatch, snap):
    client, h = sentinel
    sentinel_app.poller._snapshot = snap

    def refuse(ip, reason="", protected=None):
        raise sentinel_app.blocker.BlockError("blocking needs admin rights")

    monkeypatch.setattr(sentinel_app.blocker, "block", refuse)
    resp = client.post("/api/block", json={"action": "block", "ip": "203.0.113.9"}, headers=h)
    assert resp.status_code == 400 and resp.get_json() == {"ok": False, "error": "blocking needs admin rights"}
    assert client.get("/api/events", headers=h).get_json()["events"] == []          # nothing was done
    assert client.post("/api/block", json={"action": "nuke", "ip": "x"}, headers=h).status_code == 400
    assert client.post("/api/block", data="not json", headers=h).status_code == 400


def test_blocked_list_is_cached_and_survives_a_failed_refresh(sentinel, monkeypatch):
    calls = []

    def listing():
        calls.append(1)
        if len(calls) == 2:
            raise sentinel_app.blocker.BlockError("timed out")
        return [{"ip": "203.0.113.9"}]

    monkeypatch.setattr(sentinel_app.blocker, "list_blocks", listing)
    sentinel_app._blocked_cache()
    sentinel_app._blocks_reader.join(5)
    assert sentinel_app._blocked_cache() == [{"ip": "203.0.113.9"}] and len(calls) == 1   # served from cache
    # a refresh that fails keeps the last known list rather than claiming nothing is blocked
    assert sentinel_app._blocked_cache(force=True) == [{"ip": "203.0.113.9"}] and len(calls) == 2
    client, headers = sentinel
    state = client.get("/api/state", headers=headers).get_json()
    assert [r["ip"] for r in state["blocked"]] == ["203.0.113.9"] and "timed out" in state["errors"]["blocks"]
    sentinel_app._blocked_cache(force=True)
    assert "blocks" not in client.get("/api/state", headers=headers).get_json()["errors"]


def test_connection_events_that_windows_ended_are_started_again_now_and_then(monkeypatch):
    calls, works = [], [False, True]

    class Listener:
        problem = None

        def stop(self):
            calls.append("stop")
            self.problem = "stopped"

        def start(self):
            calls.append("start")
            ok = works.pop(0)
            self.problem = None if ok else "Windows did not start the connection events (error 5)"
            return ok
    now, heard = [1000.0], Listener()
    monkeypatch.setattr(sentinel_app, "listener", heard)
    monkeypatch.setattr(sentinel_app, "_listened_again", float("-inf"))
    monkeypatch.setattr(sentinel_app.time, "monotonic", lambda: now[0])
    for quiet in (None, "not started", "stopped", "connection events need administrator rights"):
        heard.problem = quiet
        sentinel_app._listen_again()
    assert calls == []
    heard.problem = sentinel_app.etw.ENDED
    sentinel_app._listen_again()
    sentinel_app._listen_again()                                  # not on every pass
    assert calls == ["stop", "start"] and heard.problem == sentinel_app.etw.ENDED
    now[0] += sentinel_app.LISTEN_AGAIN_AFTER
    sentinel_app._listen_again()
    assert calls == ["stop", "start"] * 2 and heard.problem is None


# ------------------------------------------------------------ small routes
def test_test_notification_and_acknowledge(sentinel, monkeypatch):
    client, h = sentinel
    sent = []
    monkeypatch.setattr(sentinel_app, "toast", lambda title, body: sent.append(title) or False)
    assert client.post("/api/test-toast", headers=h).get_json()["ok"] is False
    assert len(sent) == 1
    sentinel_app.detector.seen = {"a": 1.0}
    assert client.post("/api/acknowledge", headers=h).get_json() == {"ok": True}
    assert sentinel_app.detector.seen == {}


def test_snapshot_callback_runs_the_detector(snap, monkeypatch):
    monkeypatch.setattr(sentinel_app, "_notifications_looked_at", float("inf"))
    monkeypatch.setattr(sentinel_app.detector, "notify", False)
    monkeypatch.setattr(sentinel_app.detector, "seen", {})
    snap["tcp"] = [{"local": ZT_IP, "lport": 3389, "state": "Listen"},
                   {"local": ZT_IP, "lport": 3389, "remote": PEER, "rport": 50000,
                    "state": "Established", "onZt": True, "ztNwid": NWID}]
    monkeypatch.setattr(sentinel_app, "_latest_events", [])
    sentinel_app._on_snapshot(snap)
    assert any(e["kind"] == "zt-inbound" and e["severity"] == "critical" for e in sentinel_app._latest_events)
    assert sentinel_app._protected_ips() >= {"127.0.0.1", "::1"}

    # one failed collector pass must not turn that into an all-clear
    found = list(sentinel_app._latest_events)
    sentinel_app._on_snapshot({"ok": False, "fatal": "collector timed out after 90s", "errors": {}})
    assert sentinel_app._latest_events == found
    assert sentinel_app._threat_level(sentinel_app._latest_events)[0] == "critical"


# ----------------------------------------------------------------- startup
def test_start_refuses_to_run_a_second_copy(monkeypatch, capsys):
    started = []
    sentinel_app._write_down(5055)              # this process plays the copy that runs already
    monkeypatch.setattr("sys.argv", ["sentinel_app.py"])
    monkeypatch.setattr(web, "already_serving", lambda port: web.OURS)
    monkeypatch.setattr(sentinel_app.poller, "start", lambda: started.append("poller"))
    monkeypatch.setattr(web, "serve", lambda app, port, sock=None: started.append("serve"))
    sentinel_app.main()
    assert started == [] and "already running" in capsys.readouterr().out


def test_start_serves_on_loopback_and_honours_its_options(monkeypatch, capsys):
    started = []
    monkeypatch.setattr("sys.argv", ["sentinel_app.py", "--port", "5958", "--interval", "1", "--no-notify"])
    monkeypatch.setattr(web, "already_serving", lambda port: web.FREE)
    monkeypatch.setattr(web, "protect", lambda app, port, **keys: "the-key-" + "k" * 40)
    monkeypatch.setattr(web, "listen_socket", lambda port: f"socket-for-{port}")
    monkeypatch.setattr(sentinel_app.poller, "start", lambda: started.append("poller"))
    monkeypatch.setattr(web, "serve", lambda app, port, sock=None: started.append(("serve", port, sock)))
    monkeypatch.setattr(sentinel_app.detector, "notify", True)
    monkeypatch.setattr(sentinel_app.poller, "interval", 20.0)
    sentinel_app.main()
    assert started == ["poller", ("serve", 5958, "socket-for-5958")]
    assert sentinel_app.detector.notify is False and sentinel_app.poller.interval == 5.0
    # the address printed for running by hand carries a ticket, never the key
    out = capsys.readouterr().out
    assert "http://127.0.0.1:5958/?t=" in out and "the-key" not in out and "?k=" not in out


def stranger_on_the_port(monkeypatch, binds_after=None, becomes_ours_after=None):
    """Another program holds the port. Returns what happened: bind attempts,
    naps, notifications."""
    seen = {"binds": 0, "naps": [], "toasts": [], "probes": 0}

    def listen(port):
        seen["binds"] += 1
        if binds_after is not None and seen["binds"] > binds_after:
            return f"socket-for-{port}"
        raise OSError(10048, "address already in use")

    def probe(port):
        seen["probes"] += 1
        if becomes_ours_after is not None and seen["probes"] > becomes_ours_after:
            return web.OURS
        return web.STRANGER

    monkeypatch.setattr(web, "listen_socket", listen)
    monkeypatch.setattr(web, "already_serving", probe)
    monkeypatch.setattr(sentinel_app.time, "sleep", seen["naps"].append)
    monkeypatch.setattr(sentinel_app, "toast", lambda title, body: seen["toasts"].append((title, body)) or True)
    return seen


def test_a_stranger_on_the_port_is_reported_once_and_the_watch_goes_on(monkeypatch, capsys):
    """The page cannot be served, but detection must not stop: the collector
    runs, one notification says what is wrong, and the port is tried again."""
    started = []
    seen = stranger_on_the_port(monkeypatch, binds_after=6)
    monkeypatch.setattr("sys.argv", ["sentinel_app.py", "--port", "5959"])
    monkeypatch.setattr(web, "protect", lambda app, port, **keys: "k" * 43)
    monkeypatch.setattr(sentinel_app.poller, "start", lambda: started.append("poller"))
    monkeypatch.setattr(web, "serve", lambda app, port, sock=None: started.append(("serve", port, sock)))
    monkeypatch.setattr(sentinel_app.detector, "notify", True)
    sentinel_app.main()

    # the collector started before the port was ever had, and serving began once it was free
    assert started == ["poller", ("serve", 5959, "socket-for-5959")]
    assert seen["binds"] == 7 and seen["probes"] == 7      # the first look, then one per failed bind
    # quick retries while it might be a second copy still starting, slow ones after
    assert seen["naps"] == [2.0, 2.0, 30.0, 30.0, 30.0, 30.0]
    assert len(seen["toasts"]) == 1                        # said once, not every 30 seconds
    title, body = seen["toasts"][0]
    assert "Another program is using port 5959" in title and "Alerts still work" in body
    out = capsys.readouterr().out
    assert out.count("Another program is using port 5959") == 1 and "already running" not in out
    assert "/?t=" in out and "k" * 43 not in out
    logged = [e for e in core.read_events() if e["kind"] == "port-taken"]
    assert len(logged) == 1 and logged[0]["severity"] == "warning" and logged[0]["meta"] == {"port": 5959}


@pytest.mark.parametrize("answers, windows_has_it", [
    (lambda port: web.FREE, True), (lambda port: web.STRANGER, False), (OSError("the key is busy"), False)])
def test_a_port_that_windows_keeps_back_is_not_blamed_on_a_program(monkeypatch, answers, windows_has_it):
    """Windows can set ports aside, for Hyper-V say. Then nobody listens there, and there is nothing to close."""
    seen = stranger_on_the_port(monkeypatch, binds_after=4)

    def ask(port):
        if isinstance(answers, OSError):
            raise answers
        return answers(port)
    monkeypatch.setattr(web, "already_serving", ask)
    monkeypatch.setattr(sentinel_app.detector, "notify", True)
    assert sentinel_app._claim_port(5959) == "socket-for-5959"
    [(title, body)] = seen["toasts"]
    assert ("Windows does not give out port 5959" in title) is windows_has_it
    assert ("Restarting the PC" in body) is windows_has_it and ("Close that program" in body) is not windows_has_it
    assert "Alerts still work" in body and "30 seconds" in body
    [logged] = [e for e in core.read_events() if e["kind"] == "port-taken"]
    assert logged["title"] in title and logged["severity"] == "warning"


def this_process(**other):
    return json.dumps({"pid": os.getpid(), "started": remote.Windows().where(os.getpid())[1], **other})


def test_a_program_that_only_answers_with_the_key_does_not_end_the_watch(monkeypatch, capsys):
    """Every program of the owner's account can read the access key. One that is at the port first
    is said, and FirewallMate goes on watching."""
    started = []
    seen = stranger_on_the_port(monkeypatch, binds_after=4, becomes_ours_after=0)
    monkeypatch.setattr("sys.argv", ["sentinel_app.py", "--port", "5959"])
    monkeypatch.setattr(web, "protect", lambda app, port, **keys: "k" * 43)
    monkeypatch.setattr(sentinel_app.poller, "start", lambda: started.append("poller"))
    monkeypatch.setattr(web, "serve", lambda app, port, sock=None: started.append("serve"))
    monkeypatch.setattr(sentinel_app.detector, "notify", True)
    sentinel_app.main()
    assert started == ["poller", "serve"] and "already running" not in capsys.readouterr().out
    [(title, body)] = seen["toasts"]
    assert "Another program answers as FirewallMate" in title and "do not trust" in body and "alerts still work" in body
    [logged] = [e for e in core.read_events() if e["kind"] == "port-taken"]
    assert logged["title"] in title and logged["severity"] == "warning"
    # it has the port now, and a second copy would end
    assert (core.DATA / "watching-5959.json").read_text(encoding="utf-8") == this_process()


@pytest.mark.parametrize("held,copy", [
    ({}, True), ({"started": 5}, False),                        # it ended, and its number is used again
    ({"pid": 0}, False), ({"pid": "x"}, False), ({"started": None}, False),
    ("", False), ("[]", False), ("{}", False)])
def test_a_copy_is_the_process_that_wrote_itself_down_and_still_runs(monkeypatch, held, copy):
    monkeypatch.setattr(web, "already_serving", lambda port: web.OURS)
    (core.DATA / "watching-5959.json").write_text(held if isinstance(held, str) else this_process(**held),
                                                  encoding="utf-8")
    assert sentinel_app._on_port(5959) == (sentinel_app.COPY if copy else web.OURS)
    monkeypatch.setattr(web, "already_serving", lambda port: web.STRANGER)
    assert sentinel_app._on_port(5959) == web.STRANGER


def test_a_stranger_on_the_port_raises_no_notification_when_they_are_off(monkeypatch, capsys):
    def disk_full(event):
        raise OSError("disk full")

    monkeypatch.setattr(core, "_atomic_write", lambda path, text: disk_full(text))
    seen = stranger_on_the_port(monkeypatch, binds_after=4)
    monkeypatch.setattr(sentinel_app.detector, "notify", False)
    monkeypatch.setattr(sentinel_app, "append_event", disk_full)     # an unwritable history must not matter
    assert sentinel_app._claim_port(5959) == "socket-for-5959"
    assert seen["toasts"] == [] and "Another program is using port 5959" in capsys.readouterr().out


def test_a_second_copy_that_wins_the_port_makes_this_one_stop(monkeypatch, capsys):
    """Two copies started together: one gets the port, and for a moment the
    other cannot tell it from a stranger. It must not cry wolf, and must stop
    once the winner answers."""
    started = []
    sentinel_app._write_down(5959)              # this process plays the winner
    seen = stranger_on_the_port(monkeypatch, becomes_ours_after=2)
    monkeypatch.setattr("sys.argv", ["sentinel_app.py", "--port", "5959"])
    monkeypatch.setattr(web, "protect", lambda app, port, **keys: "k" * 43)
    monkeypatch.setattr(sentinel_app.poller, "start", lambda: started.append("poller"))
    monkeypatch.setattr(web, "serve", lambda app, port, sock=None: started.append("serve"))
    sentinel_app.main()
    assert started == ["poller"] and seen["toasts"] == []
    out = capsys.readouterr().out
    assert "stopping this copy" in out and "Another program" not in out


def test_claiming_a_free_port_gives_a_real_socket():
    sock = sentinel_app._claim_port(0)
    try:
        assert sock.getsockname()[0] == "127.0.0.1"
    finally:
        sock.close()
