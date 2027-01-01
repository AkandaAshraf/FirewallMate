"""The Active Sessions dashboard: scoping, grouping and its start-up path."""
import pytest

import sessions_app
from conftest import LAN_IP, NWID, PEER, ZT_IP
from ztmon import web

KEY = "s" * 43
PORT = 5956


@pytest.fixture(scope="module")
def api():
    web.protect(sessions_app.app, PORT, key=KEY)
    sessions_app.app.config["TESTING"] = True
    client = sessions_app.app.test_client()
    headers = {"Host": f"127.0.0.1:{PORT}", web.HEADER: KEY}

    def get(path="/api/sessions"):
        return client.get(path, headers=headers)
    return get


def serve(monkeypatch, snap):
    snap = dict(snap, ok=True)
    monkeypatch.setattr(sessions_app.poller, "_snapshot", snap)


def test_scope_names_where_an_address_lives(snap):
    _, zt_nets, lan_nets = sessions_app._build_nets(snap)
    scope = sessions_app._scope
    assert scope("127.0.0.1", zt_nets, lan_nets) == "loopback"
    assert scope("::1", zt_nets, lan_nets) == "loopback"
    assert scope("0.0.0.0", zt_nets, lan_nets) == "any"
    assert scope(PEER, zt_nets, lan_nets) == "zerotier"
    assert scope("192.168.50.9", zt_nets, lan_nets) == "lan"
    assert scope("8.8.8.8", zt_nets, lan_nets) == "internet"
    assert scope("not-an-address", zt_nets, lan_nets) == "unknown"
    assert scope("", zt_nets, lan_nets) == "unknown"


def test_scope_uses_given_lan_networks_before_the_private_range_guess():
    import ipaddress
    lan = [ipaddress.ip_network("203.0.113.0/24")]
    assert sessions_app._scope("203.0.113.9", [], lan) == "lan"


def test_build_nets_uses_the_real_prefix_length(snap):
    snap["ztInterfaces"][0]["nets"] = [f"{ZT_IP}/16"]
    zt_ips, zt_nets, _ = sessions_app._build_nets(snap)
    assert zt_ips == {ZT_IP}
    assert sessions_app._scope("10.10.99.7", zt_nets, []) == "zerotier"


def test_page_is_served(api):
    resp = api("/")
    assert resp.status_code == 200 and b"<html" in resp.data.lower()


def test_connections_are_split_grouped_and_ordered(api, monkeypatch, snap):
    snap["tcp"] = [
        {"local": "0.0.0.0", "lport": 3389, "remote": "0.0.0.0", "rport": 0,
         "state": "Listen", "pid": 4, "proc": "svchost"},
        {"local": "127.0.0.1", "lport": 9000, "remote": "0.0.0.0", "rport": 0,
         "state": "Listen", "pid": 9, "proc": "dev"},
        {"local": ZT_IP, "lport": 3389, "remote": PEER, "rport": 50000,
         "state": "Established", "pid": 4, "proc": "svchost", "onZt": True},
        {"local": LAN_IP, "lport": 51000, "remote": "8.8.8.8", "rport": 443,
         "state": "Established", "pid": 7, "proc": "browser"},
        {"local": LAN_IP, "lport": 51001, "remote": "8.8.4.4", "rport": 443,
         "state": "Established", "pid": 7, "proc": "browser"},
        {"local": LAN_IP, "lport": 51002, "remote": "192.168.50.9", "rport": 22,
         "state": "Established", "pid": 8, "proc": None},
        {"local": ZT_IP, "lport": 139, "remote": "0.0.0.0", "rport": 0, "state": "", "pid": 4},
    ]
    serve(monkeypatch, snap)
    data = api().get_json()

    assert data["ok"] is True and data["host"] == "TESTPC"
    assert data["counts"]["established"] == 4 and data["counts"]["listening"] == 2
    assert data["counts"]["byScope"] == {"zerotier": 1, "internet": 2, "lan": 1}

    # ZeroTier first, then internet, then LAN
    assert [r["scope"] for r in data["established"]] == ["zerotier", "internet", "internet", "lan"]
    inbound = data["established"][0]
    assert inbound["direction"] == "inbound" and inbound["service"] == "RDP" and inbound["onZt"]
    assert data["established"][1]["direction"] == "outbound"
    assert data["established"][3]["proc"] == "?" and data["established"][3]["service"] == "SSH"

    # the wildcard listener is exposed, the loopback one is not; exposed sorts first
    assert [(r["lport"], r["exposed"]) for r in data["listening"]] == [(3389, True), (9000, False)]
    assert data["listening"][0]["scope"] == "any" and data["listening"][1]["scope"] == "loopback"

    # busiest process first, with its scopes counted
    assert data["processes"][0] == {"proc": "browser", "pid": 7, "count": 2, "scopes": {"internet": 2}}
    # a bound-but-idle socket (blank state) is neither a listener nor a connection
    assert all(r["lport"] != 139 for r in data["established"] + data["listening"])


@pytest.mark.parametrize("local, port, remote, said", [
    (LAN_IP, 3389, "8.8.8.8", {"in": 1, "zerotier": 0, "warn": True}),             # from the internet
    (LAN_IP, 8080, "8.8.8.8", {"in": 1, "zerotier": 0, "warn": True}),
    (LAN_IP, 3389, "192.168.50.9", {"in": 1, "zerotier": 0, "warn": True}),        # a neighbour at Remote Desktop
    (LAN_IP, 7680, "192.168.50.9", {"in": 1, "zerotier": 0, "warn": False}),       # and one's Windows with ours
    (ZT_IP, 8080, PEER, {"in": 1, "zerotier": 1, "warn": True}),
    ("127.0.0.1", 3389, "127.0.0.1", {"in": 0, "zerotier": 0, "warn": False}),     # this PC with itself
    (LAN_IP, 445, LAN_IP, {"in": 0, "zerotier": 0, "warn": False})])
def test_whoever_reaches_in_is_counted_whichever_way_they_came(api, monkeypatch, snap, local, port, remote, said):
    snap["localIps"] = [LAN_IP, ZT_IP]
    snap["tcp"] = [{"local": "0.0.0.0", "lport": port, "state": "Listen", "pid": 4, "proc": "svchost"},
                   {"local": local, "lport": port, "remote": remote, "rport": 50000, "state": "Established", "pid": 4,
                    "proc": "svchost", "onZt": local == ZT_IP},
                   {"local": LAN_IP, "lport": 51000, "remote": "8.8.4.4", "rport": 443, "state": "Established",
                    "pid": 7, "proc": "browser"}]                                   # what this PC opened is not
    serve(monkeypatch, snap)
    assert api().get_json()["counts"]["reaching"] == said


@pytest.mark.parametrize("state, pid, shown", [
    ("Established", 4, 1), ("CloseWait", 4, 1), ("FinWait1", 4, 1), ("FinWait2", 4, 1),
    ("CloseWait", 0, 0), ("TimeWait", 0, 0), ("SynReceived", 4, 0)])                # no program has it, or not yet
def test_a_visitor_who_has_closed_only_the_sending_half_is_still_shown(api, monkeypatch, snap, state, pid, shown):
    snap["localIps"] = [LAN_IP, ZT_IP]
    snap["tcp"] = [{"local": "0.0.0.0", "lport": 3389, "state": "Listen", "pid": 4, "proc": "svchost"},
                   {"local": ZT_IP, "lport": 3389, "remote": PEER, "rport": 50000, "state": state, "pid": pid,
                    "proc": "svchost", "onZt": True}]
    serve(monkeypatch, snap)
    data = api().get_json()
    assert data["counts"]["reaching"] == {"in": shown, "zerotier": shown, "warn": bool(shown)}
    assert data["counts"]["established"] == shown and data["counts"]["byScope"] == ({"zerotier": 1} if shown else {})
    assert [(r["remote"], r["direction"]) for r in data["established"]] == [(PEER, "inbound")] * shown


def test_a_listener_on_a_zerotier_address_is_exposed(api, monkeypatch, snap):
    snap["tcp"] = [{"local": f"::ffff:{ZT_IP}", "lport": 445, "state": "Listen", "pid": 4},
                   {"local": ZT_IP, "lport": 2222, "state": "Listen", "pid": 9, "proc": "sshd"}]
    serve(monkeypatch, snap)
    row, moved = api().get_json()["listening"]
    assert row["exposed"] is True and row["local"] == ZT_IP and row["scope"] == "zerotier"
    assert moved["service"] == "SSH"            # at another port than the usual one


def test_repeated_logon_rows_are_collapsed_and_console_comes_first(api, monkeypatch, snap):
    one = {"account": "PC\\alice", "typeNum": 3, "startTime": "2026-01-02T10:00:00"}
    snap["logonSessions"] = [
        one, dict(one), dict(one),
        {"account": "PC\\alice", "typeNum": 2, "startTime": "2026-01-02T09:00:00"},
        {"account": "PC\\bob", "typeNum": 10, "startTime": None},
    ]
    serve(monkeypatch, snap)
    data = api().get_json()
    assert data["counts"]["logons"] == 3
    assert [s["typeNum"] for s in data["logonSessions"]] == [2, 10, 3]


def test_sign_ins_from_elsewhere_are_told_from_those_at_this_pc(api, monkeypatch, snap):
    snap["logonSessions"] = [{"account": "PC\\alice", "typeNum": n, "startTime": f"2026-01-02T10:00:{n:02}"}
                             for n in (2, 3, 7, 8, 10, 11, 12, 13)]
    addresses = ["LOCAL", "LOKAL", PEER, "8.8.8.8", "127.0.0.1", "::%16777216", ""]     # a word, or an address
    snap["rdpEvents"] = [{"kind": "logon", "address": there} for there in addresses]
    serve(monkeypatch, snap)
    data = api().get_json()
    assert {s["typeNum"] for s in data["logonSessions"] if s["remote"]} == {3, 8, 10, 12}
    assert [r["address"] for r in data["rdpEvents"] if r["here"]] == ["LOCAL", "LOKAL"]


def test_shares_and_history_pass_through_and_history_is_bounded(api, monkeypatch, snap):
    snap["smbSessions"] = [{"clientIp": PEER, "clientUser": "PC\\bob", "numOpens": 2}]
    snap["smbOpenFiles"] = [{"path": "C:\\share\\a.txt"}]
    snap["smbShares"] = [{"name": "share"}]
    snap["userSessions"] = [{"user": "alice"}]
    snap["rdpEvents"] = [{"kind": "logon", "n": n} for n in range(40)]
    snap["consoleUser"], snap["currentUser"], snap["elevated"] = "PC\\alice", "PC\\alice", True
    serve(monkeypatch, snap)
    data = api().get_json()
    assert data["counts"]["smb"] == 1 and data["smbOpenFiles"] and data["smbShares"]
    assert data["userSessions"] == [{"user": "alice"}]
    assert len(data["rdpEvents"]) == 25
    assert data["elevated"] is True and data["consoleUser"] == "PC\\alice"
    assert data["ztInterfaces"][0]["nwid"] == NWID


def test_a_failed_collector_is_reported_not_hidden(api, monkeypatch):
    monkeypatch.setattr(sessions_app.poller, "_snapshot",
                        {"ok": False, "fatal": "collector timed out after 90s", "errors": {}})
    data = api().get_json()
    assert data["ok"] is False and "timed out" in data["fatal"]
    assert data["established"] == [] and data["counts"]["established"] == 0


def test_start_refuses_to_run_a_second_copy(monkeypatch, capsys):
    started = []
    monkeypatch.setattr("sys.argv", ["sessions_app.py", "--port", "5956"])
    monkeypatch.setattr(web, "already_serving", lambda port: web.OURS)
    monkeypatch.setattr(sessions_app.poller, "start", lambda: started.append("poller"))
    monkeypatch.setattr(web, "serve", lambda app, port, sock=None: started.append("serve"))
    assert sessions_app.main() == 0
    assert started == [] and "already running" in capsys.readouterr().out


def test_start_serves_on_loopback_with_a_sane_interval(monkeypatch, capsys):
    started = []
    monkeypatch.setattr("sys.argv", ["sessions_app.py", "--port", "5957", "--interval", "0.1"])
    monkeypatch.setattr(web, "already_serving", lambda port: web.FREE)
    monkeypatch.setattr(web, "protect", lambda app, port, **keys: "the-key-" + "k" * 40)
    monkeypatch.setattr(web, "listen_socket", lambda port: f"socket-for-{port}")
    monkeypatch.setattr(sessions_app.poller, "start", lambda: started.append("poller"))
    monkeypatch.setattr(web, "serve", lambda app, port, sock=None: started.append(("serve", port, sock)))
    assert sessions_app.main() == 0
    assert started == ["poller", ("serve", 5957, "socket-for-5957")]
    assert sessions_app.poller.interval == 5.0            # never faster than every 5 s
    # the address printed for running by hand carries a ticket, never the key
    out = capsys.readouterr().out
    assert "http://127.0.0.1:5957/?t=" in out and "the-key" not in out and "?k=" not in out


@pytest.mark.parametrize("probe, says", [
    (web.STRANGER, "another program is using 127.0.0.1:5957"),
    (web.FREE, "port 5957 was refused, and no program answers there. Windows may have set it aside"),
])
def test_start_reports_a_stranger_on_the_port_and_fails(monkeypatch, capsys, probe, says):
    """Something else holds the port, or Windows itself does. That is not
    "already running": say so, start nothing, and exit with an error."""
    started = []

    def taken(port):
        raise OSError(10048, "address already in use")

    monkeypatch.setattr("sys.argv", ["sessions_app.py", "--port", "5957"])
    monkeypatch.setattr(web, "already_serving", lambda port: probe)
    monkeypatch.setattr(web, "listen_socket", taken)
    monkeypatch.setattr(sessions_app.poller, "start", lambda: started.append("poller"))
    monkeypatch.setattr(web, "serve", lambda app, port, sock=None: started.append("serve"))
    assert sessions_app.main() == 1
    out = capsys.readouterr()
    assert started == [] and says in out.err and ("lose that program" in out.err) is (probe == web.STRANGER)
    assert "already running" not in out.out + out.err and "/?t=" not in out.out + out.err
