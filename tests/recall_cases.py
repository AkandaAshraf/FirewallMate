"""The attack cases that must always be flagged, and an ordinary PC on ordinary days.

Only data: what Windows would say while it happens. test_recall.py hands it to
the real detector. Each case names what must come of it at least, by severity
and kind. That is what the documents promise, not what the code happens to do:
a case that is missed goes on the list MISSED with the reason, and its
expectation stays as it is.

Times are minutes after a fixed moment. Every address is from a range for
documentation or private use, and every name is invented.
"""
from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from test_mesh import there

from conftest import LAN_IP, NWID, PEER, ZT_IP
from ztmon.remote import Facts

START = 1_800_000_000.0             # 2027-01-15 08:00 UTC, whatever the clock of this PC says
HOUR, DAY = 60.0, 1440.0
LEARNED = 4 * DAY                   # the days in which nothing is called new are over

FAR, FAR6 = "203.0.113.9", "2001:db8:77::9"         # on the internet
NEAR = "192.168.50.77"                              # a machine at home that nobody knows
ROUTER, NAS, PRINTER, LAPTOP = "192.168.50.1", "192.168.50.5", "192.168.50.6", "192.168.50.7"
ZT_LAPTOP = "10.10.10.60"                           # on ZeroTier, and nobody said that it is trusted
OF_PEER, OF_LAPTOP, STRANGER = "2a00000055", "2a00000060", "e4d5c6b7a8"          # the numbers of ZeroTier devices
VPN_IP, VPN_PEER = "10.66.0.2", "10.66.0.9"
OUR_LINK, THEIR_LINK = "fe80::20", "fe80::99"
DOWNLOADS, INSTALLED = "C:\\Users\\someone\\Downloads\\", "C:\\Program Files\\"
SVCHOST = "C:\\Windows\\System32\\svchost.exe"


@dataclass(frozen=True)
class Step:
    """One look at the PC."""
    at: float                                       # minutes after START
    now: dict[str, Any] = field(default_factory=dict)       # what a check finds that an ordinary PC does not have
    flows: tuple = ()                               # what Windows told of connections since the step before
    programs: dict[int, tuple[str, Facts]] = field(default_factory=dict)    # remote.py's: number -> file, its details
    check: bool = True                              # False: between two checks, right after a connection


@dataclass(frozen=True)
class Case:
    name: str
    what: str
    severity: str                                   # at least
    kind: str                                       # of the finding, or "kind:problem"
    steps: tuple[Step, ...]
    count: int = 1                                  # so many different findings
    trusted: dict[str, list[str]] = field(default_factory=dict)
    listed: dict[str, str] = field(default_factory=dict)            # address -> the threat list that names it


# ------------------------------------------------------------ how Windows says it
MIXED = "\u0455v\u0441h\u043est"                       # svchost, but three of its letters are Cyrillic
# No real program has numbers like these, so none is taken for the one that runs the tests.
PIDS = {name: 90_000_001 + 2 * n for n, name in enumerate((
    "System", "svchost", "lsass", "spoolsv", "sshd", "winvnc", "dockerd", "sqlservr", "mysqld", "postgres", "mongod",
    "redis-server", "java", "memcached", "oracle", "tlntsvr", "vmms", "TeamViewer_Service", "AnyDesk", "rustdesk",
    "sunshine", "node", "update", "msedge", "thunderbird", "steam", "game", "meet", "zerotier-one_x64", "openvpn",
    "svchost (downloads)", "svchost (beside)", "scvhost", "explorer", "svchost.scr", "svchost.scr (downloads)", MIXED))}
OF_WINDOWS = {"svchost", "lsass", "spoolsv", "tlntsvr", "vmms"}


def moment(minute: float) -> str:
    return datetime.fromtimestamp(START + minute * 60, timezone.utc).isoformat()


def listen(port: int, proc: str, local: str = "0.0.0.0", path: str = "") -> dict:
    return {"state": "Listen", "local": local, "lport": port, "remote": "0.0.0.0", "rport": 0, "pid": PIDS[proc],
            "proc": proc, "path": path or ("System" if proc == "System" else SVCHOST.replace("svchost", proc)
                                           if proc in OF_WINDOWS else f"{INSTALLED}{proc}\\{proc}.exe")}


def link(local: str, lport: int, remote: str, rport: int, proc: str, state: str = "Established") -> dict:
    return {"state": state, "local": local, "lport": lport, "remote": remote, "rport": rport, "pid": PIDS[proc],
            "proc": proc, "onZt": local == ZT_IP, "ztNwid": NWID if local == ZT_IP else None}


def visit(port: int, proc: str, remote: str, local: str = LAN_IP, **more) -> list[dict]:
    """A program that takes connections, and somebody who is connected to it."""
    return [listen(port, proc, "::" if ":" in local else "0.0.0.0"), link(local, port, remote, 50123, proc, **more)]


def flow(port: int, proc: str, remote: str, local: str = LAN_IP, protocol: str = "tcp", there: int = 50123) -> tuple:
    """The same as Windows' events tell it, however short it was."""
    return protocol, "in", PIDS[proc], local, port, remote, there


def call(proc: str, remote: str, port: int, here: int = 50500, protocol: str = "tcp") -> tuple:
    return protocol, "out", PIDS[proc], LAN_IP, here, remote, port


def sign_in(minute: float, source: str, user: str = "alex", ltype: str = "3", **more) -> dict:
    """A row of the Security log. Its number grows with the time, as there."""
    return {"id": round((minute + 10 * DAY) * 100), "time": moment(minute), "user": user, "srcIp": source,
            "logonType": ltype, "workstation": "-", "process": "", "logonProcess": "NtLmSsp",
            "localCaller": False, "remoteCaller": True, **more}


def session(minute: float, address: str, kind: str = "reconnect", user: str = "TESTPC\\alex") -> dict:
    """A row of the log of Remote Desktop. LOCAL is what it says of this PC's own screen."""
    return {"id": round((minute + 10 * DAY) * 100), "time": moment(minute), "kind": kind, "user": user,
            "address": address, "msg": ""}


def guesses(count: int, source: str, start: float = -20.0, every: float = 0.5, users=("admin",), **more) -> list[dict]:
    return [sign_in(start + n * every, source, users[n % len(users)], **more) for n in range(count)]


def share(client: str, user: str = "TESTPC\\alex", **more) -> dict:
    return {"clientIp": client, "clientUser": user, "numOpens": 3, **more}


def rule(name: str, **more) -> dict:
    return {"rule": name, "name": f"{{{name}}}", "profiles": ["Public"], "protocol": "Any", "owner": "", "package": "",
            "service": "", "program": "", "remoteAddresses": ["Any"], **more}


def profiles(**changed) -> list[dict]:
    return [{"profile": name, "enabled": True, "inbound": "NotConfigured", "effectiveInbound": "BlockInbound",
             "localRules": True, "allowRules": True, "disabledInterfaces": [],
             **(changed if name == "Public" else {})} for name in ("Domain", "Private", "Public")]


def openvpn(*lines: list[str], folder: str = "user", runs: bool = True, **more) -> dict:
    """An OpenVPN config as the collector reads it, and the program that uses it."""
    exe = INSTALLED + "OpenVPN\\bin\\openvpn.exe"
    return {"openvpnConfigs": [{"folder": folder, "name": "house", "file": "house.ovpn", "tooBig": False,
                                "unreadable": False, "lines": [["dev", "tun"], *lines], "blocks": ["ca"], **more}],
            "openvpnAutoStart": folder == "auto",
            "openvpnProcesses": [{"pid": PIDS["openvpn"], "path": exe,
                                  "commandLine": f'"{exe}" --config "house.ovpn"'}] if runs else []}


def once(flows: tuple = (), **now) -> tuple[Step, ...]:
    return (Step(0, now, flows),)


def later(**now) -> tuple[Step, ...]:
    """After the days in which it only learns, with an ordinary PC until then."""
    return Step(0), Step(LEARNED - 1), Step(LEARNED, now)


def at(minutes, **now) -> tuple[Step, ...]:
    return tuple(Step(minute, now) for minute in minutes)


VPN = {"localIps": [VPN_IP], "netAdapters": [
    {"name": "wg-home", "description": "WireGuard Tunnel", "status": "Up", "ifIndex": 31, "ips": [VPN_IP],
     "defaultRoute": False}]}
CAFE = {"netKinds": [{"ip": ip, "profile": "Public"} for ip in (LAN_IP, "2001:db8:50::20", OUR_LINK)]}

ZT_HOME = {"nwid": NWID, "name": "home", "status": "OK", "type": "PRIVATE", "bridge": False,
           "assignedAddresses": [f"{ZT_IP}/24"], "routes": ["10.10.10.0/24", "10.77.0.0/16"],
           "paths": ["10.10.10.0/24", "10.77.0.0/16 via 10.10.10.60"], "dnsServers": [], "dnsDomain": "",
           "allowManaged": True, "allowDNS": True, "allowDefault": False, "allowGlobal": False}

# ------------------------------------------------------------- the PC all of it happens on
# A desktop with ZeroTier. Nothing here is worth a warning (test_recall.py checks that).
PC: dict[str, Any] = {
    "ok": True, "elevated": True, "host": "TESTPC", "errors": {},
    "localIps": [LAN_IP, "2001:db8:50::20", OUR_LINK, ZT_IP, "127.0.0.1", "::1"],
    "localNets": [f"{LAN_IP}/24", f"{ZT_IP}/24"],
    "netKinds": [{"ip": ip, "profile": "Private"} for ip in (LAN_IP, "2001:db8:50::20", OUR_LINK)],
    "lifelines": [ROUTER], "routers": [ROUTER], "lifelinesRead": True,
    "ztInterfaces": [{"name": "ZeroTier", "ifIndex": 77, "nwid": NWID, "ips": [ZT_IP, THEIR_LINK],
                      "nets": [f"{ZT_IP}/24"], "profile": "Public"}],
    "ztNeighbors": [],
    "zt": {"ok": True, "address": "2a00000001", "networks": [ZT_HOME], "peers": [
        {"address": "62f865ae71", "role": "PLANET"}, {"address": OF_PEER, "role": "LEAF"},
        {"address": OF_LAPTOP, "role": "LEAF"}]},
    "ztCards": there((PEER, OF_PEER), (ZT_LAPTOP, OF_LAPTOP)),
    "netAdapters": [
        {"name": "Ethernet", "description": "Generic Ethernet Adapter", "status": "Up", "ifIndex": 12,
         "ips": [LAN_IP, "2001:db8:50::20", OUR_LINK], "defaultRoute": True},
        {"name": "ZeroTier", "description": "ZeroTier Virtual Port", "status": "Up", "ifIndex": 77,
         "ips": [ZT_IP, THEIR_LINK], "defaultRoute": False}],
    "tcp": [listen(135, "svchost"), listen(445, "System"), listen(139, "System", LAN_IP), listen(5040, "svchost"),
            listen(5357, "System"), listen(7680, "svchost"), listen(49664, "lsass"), listen(49668, "spoolsv")],
    "remoteDesktopPorts": [3389],                   # what Windows' setting says, whether or not it is on
    "failedLogons": [], "netLogons": [], "rdpEvents": [], "smbSessions": [],
    "logonEventsCapped": {"failed": False, "succeeded": False, "cap": 400},
    "firewall": profiles(), "firewallOwners": [], "firewallOwnersRead": True,
    "firewallServices": {"mpssvc": "Running", "BFE": "Running"},
    "firewallRulesScanned": True, "firewallAllowPorts": [], "firewallAllowPrograms": [],
    # what the apps from Windows' store, the network itself and a ping need
    "firewallWideAllows": [rule("Example Photos", owner="S-1-5-21-1"), rule("Example Clock", owner="S-1-5-21-1"),
                           rule("Example Discovery", service="FDResPub"), rule("Ping", protocol="ICMPv4")],
    "auditPolicy": {"logonSuccess": True, "logonFailure": True}, "portProxies": [], "tcpFlood": False,
}

# -------------------------------------------------------------------------- the cases
SERVICES = (
    ("remote-desktop", 3389, "svchost"), ("file-sharing", 445, "System"), ("netbios", 139, "System"),
    ("rpc", 135, "svchost"), ("winrm", 5985, "System"), ("winrm-https", 5986, "System"),
    ("hyper-v-console", 2179, "vmms"), ("ssh", 22, "sshd"), ("telnet", 23, "tlntsvr"), ("ftp", 21, "svchost"),
    ("vnc", 5900, "winvnc"), ("vnc-second-screen", 5901, "winvnc"), ("vnc-web", 5800, "winvnc"),
    ("teamviewer", 5938, "TeamViewer_Service"),
    ("anydesk", 7070, "AnyDesk"), ("rustdesk", 21118, "rustdesk"), ("sunshine", 47984, "sunshine"),
    ("docker", 2375, "dockerd"), ("docker-tls", 2376, "dockerd"), ("mssql", 1433, "sqlservr"),
    ("oracle", 1521, "oracle"), ("mysql", 3306, "mysqld"), ("postgresql", 5432, "postgres"),
    ("mongodb", 27017, "mongod"), ("redis", 6379, "redis-server"), ("elasticsearch", 9200, "java"),
    ("memcached", 11211, "memcached"))
MAIN = tuple(s for s in SERVICES if s[0] in ("remote-desktop", "file-sharing", "winrm", "ssh", "vnc", "mysql"))
# Told to use another port, as people do to have fewer knocks at the door
MOVED = (("remote-desktop", 3390, "svchost"), ("ssh", 2222, "sshd"), ("telnet", 2323, "tlntsvr"),
         ("vnc", 15900, "winvnc"), ("mysql", 3307, "mysqld"))
DOORS_IN = (("internet", FAR, LAN_IP, "critical", "inbound", {}),
            ("home-network", NEAR, LAN_IP, "warning", "inbound", {}),
            ("zerotier", PEER, ZT_IP, "critical", "zt-inbound", {}),
            ("vpn", VPN_PEER, VPN_IP, "critical", "inbound", VPN))

REACHED = [
    *(Case(f"internet-to-{name}", f"somebody on the internet is connected to port {port} ({name})", "critical",
           "inbound", once(tcp=visit(port, proc, FAR))) for name, port, proc in SERVICES),
    *(Case(f"home-network-to-{name}", f"another machine at home is connected to port {port} ({name})", "warning",
           "inbound", once(tcp=visit(port, proc, NEAR))) for name, port, proc in MAIN),
    *(Case(f"zerotier-to-{name}", f"a ZeroTier peer is connected to port {port} ({name})", "critical",
           "zt-inbound", once(tcp=visit(port, proc, PEER, ZT_IP))) for name, port, proc in MAIN),
    *(Case(f"vpn-to-{name}", f"a machine on another VPN is connected to port {port} ({name})", "critical",
           "inbound", once(tcp=visit(port, proc, VPN_PEER, VPN_IP), **VPN)) for name, port, proc in MAIN),
    Case("internet-to-remote-desktop-ipv6", "the same over IPv6", "critical", "inbound",
         once(tcp=visit(3389, "svchost", FAR6, "2001:db8:50::20"))),
    Case("internet-to-ssh-mapped-address", "an IPv4 address written as an IPv6 one", "critical", "inbound",
         once(tcp=visit(22, "sshd", f"::ffff:{FAR}", f"::ffff:{LAN_IP}"))),
    Case("internet-to-ssh-half-closed", "the visitor closed only its sending half, and data still flows out",
         "critical", "inbound", once(tcp=visit(22, "sshd", FAR, state="CloseWait"))),
    Case("zerotier-to-any-port", "a ZeroTier peer is connected to a program on an ordinary port", "warning",
         "zt-inbound", once(tcp=visit(8080, "node", PEER, ZT_IP))),
    Case("vpn-to-any-port", "a machine on another VPN is connected to an ordinary port", "warning", "inbound",
         once(tcp=visit(8080, "node", VPN_PEER, VPN_IP), **VPN)),
    Case("zerotier-shell-that-stopped-listening", "a program took one connection from a peer and closed its port",
         "warning", "zt-inbound", once(tcp=[link(ZT_IP, 4444, PEER, 50123, "update")])),
    Case("zerotier-peer-with-our-link-local-address", "a peer uses the address this PC has on its own network",
         "critical", "zt-inbound", once(tcp=visit(3389, "svchost", OUR_LINK, THEIR_LINK))),
    *(Case(f"{name}-to-remote-control-program", "somebody is connected to AnyDesk, on a port that is not its usual one",
           severity, "inbound", (Step(0, {"tcp": visit(6568, "AnyDesk", remote)}, programs={
               PIDS["AnyDesk"]: (INSTALLED + "AnyDesk\\AnyDesk.exe", Facts("AnyDesk"))}),))
      for name, remote, severity in (("home-network", NEAR, "warning"), ("internet", FAR, "critical"))),
    Case("short-visit-from-the-internet", "somebody was at Remote Desktop for half a second, between two checks",
         "critical", "inbound", (Step(0), Step(0.2, {"tcp": [listen(3389, "svchost")]},
                                               (flow(3389, "svchost", FAR),), check=False))),
    Case("short-visit-seen-by-the-next-check", "the same, and only the next check looks", "critical", "inbound",
         (Step(0), Step(1, {"tcp": [listen(3389, "svchost")]}, (flow(3389, "svchost", FAR),)))),
    Case("short-visit-over-zerotier", "a peer was at an ordinary port for half a second", "warning", "zt-inbound",
         (Step(0), Step(0.2, {"tcp": [listen(8080, "node")]}, (flow(8080, "node", PEER, ZT_IP),), check=False))),
    Case("remote-desktop-over-udp", "somebody on the internet sends UDP to Remote Desktop", "warning", "inbound",
         (Step(0), Step(1, {}, (flow(3389, "svchost", FAR, protocol="udp"),)))),
    Case("one-peer-at-many-doors", "a ZeroTier peer tries eight ports within a minute", "warning", "zt-inbound",
         (Step(0), Step(1, {}, tuple(flow(8080 + n, "node", PEER, ZT_IP) for n in range(8))))),
    Case("very-many-visitors", "sixty addresses are at Remote Desktop within a minute", "critical", "conn-flood",
         (Step(0), Step(1, {}, tuple(flow(3389, "svchost", f"198.51.100.{n}") for n in range(1, 61))))),
    Case("flood-from-one-address", "one address holds thousands of connections", "critical", "conn-flood",
         once(tcpFlood=True, tcpTotal=9000, tcpRemoteCounts=[{"remote": FAR, "count": 8000}])),
    Case("flood-from-many-addresses", "thousands of connections, a few from each address", "warning", "conn-flood",
         once(tcpFlood=True, tcpTotal=9000, tcpRemoteCounts=[{"remote": f"198.51.100.{n}", "count": 4}
                                                             for n in range(1, 21)])),
    Case("remote-desktop-on-another-port", "Remote Desktop was moved to port 3390, and the internet is connected to it",
         "critical", "inbound", once(tcp=visit(3390, "svchost", FAR), remoteDesktopPorts=[3390])),
    Case("ssh-on-another-port", "the SSH server listens on port 2222, and the internet is connected to it", "critical",
         "inbound", once(tcp=visit(2222, "sshd", FAR))),
    *(Case(f"{door}-to-moved-{name}", f"the same service at port {port} instead ({name})", severity, kind,
           once(tcp=visit(port, proc, there, here), remoteDesktopPorts=[3390], **more))
      for name, port, proc in MOVED for door, there, here, severity, kind, more in DOORS_IN
      if door != "internet" or name not in ("remote-desktop", "ssh")),       # those two are above
    Case("moved-remote-desktop-and-an-unread-setting", "Windows does not say where Remote Desktop waits", "critical",
         "inbound", once(tcp=visit(3390, "svchost", FAR), remoteDesktopPorts=None)),
    *(Case(f"short-visit-at-moved-{name}", "somebody on the internet was there for half a second", "critical",
           "inbound", (Step(0, {"remoteDesktopPorts": [3390]}),
                       Step(0.2, {"tcp": [listen(port, proc)], "remoteDesktopPorts": [3390]},
                            (flow(port, proc, FAR),), check=False))) for name, port, proc in MOVED[:2]),
    Case("moved-remote-desktop-over-udp", "somebody on the internet sends UDP to it", "warning", "inbound",
         (Step(0, {"remoteDesktopPorts": [3390]}),
          Step(1, {"remoteDesktopPorts": [3390]}, (flow(3390, "svchost", FAR, protocol="udp"),)))),
    Case("backdoor-reached-from-the-internet", "a program from Downloads listens on 4444, and the internet is in it",
         "warning", "inbound", once(tcp=[listen(4444, "update", path=DOWNLOADS + "update.exe"),
                                         link(LAN_IP, 4444, FAR, 50123, "update")])),
    # At the ports where Windows talks to its neighbours, whatever is not Windows is told of like anywhere else
    *(case for port in (7680, 5357, 2869, 5040) for case in (
        Case(f"backdoor-at-{port}-reached-from-the-internet", "a program from Downloads took a port of Windows' own",
             "warning", "inbound", once(tcp=[listen(port, "update", path=DOWNLOADS + "update.exe"),
                                             link(LAN_IP, port, FAR, 50123, "update")])),
        Case(f"backdoor-at-{port}-reached-over-zerotier", "the same, and a ZeroTier peer is in it for a moment",
             "warning", "zt-inbound", (Step(0), Step(0.2, {"tcp": [listen(port, "update")]},
                                                     (flow(port, "update", PEER, ZT_IP),), check=False))),
        Case(f"ssh-at-{port}", "an SSH server took that port, and the internet is connected to it", "critical",
             "inbound", once(tcp=visit(port, "sshd", FAR))))),
    Case("backdoor-named-like-windows", "a program in Downloads is called svchost and waits at port 2869", "warning",
         "zt-inbound", once(tcp=[listen(2869, "svchost", path=DOWNLOADS + "svchost.exe"),
                                 link(ZT_IP, 2869, PEER, 50123, "svchost")])),
    Case("the-internet-at-a-port-for-neighbours", "somebody on the internet reaches Windows' own service at 7680",
         "warning", "inbound", once(tcp=[link(LAN_IP, 7680, FAR, 50123, "svchost")])),
    Case("backdoor-reached-for-a-moment", "the same for half a second, between two checks", "warning", "inbound",
         (Step(0), Step(0.2, {"tcp": [listen(4444, "update", path=DOWNLOADS + "update.exe")]},
                        (flow(4444, "update", FAR),), check=False))),
    Case("backdoor-at-the-port-of-web-servers", "the same at port 443", "warning", "inbound",
         once(tcp=[listen(443, "update", path=DOWNLOADS + "update.exe"), link(LAN_IP, 443, FAR, 50123, "update")])),
    Case("web-server-from-a-folder-of-its-own", "a program in C:\\x takes the internet's visits at port 443", "warning",
         "inbound", once(tcp=[listen(443, "update", path="C:\\x\\update.exe"),
                              link(LAN_IP, 443, FAR, 50123, "update")])),
    Case("unknown-port-reached-from-the-internet", "an installed program listens on 4444, and the internet is in it",
         "warning", "inbound", once(tcp=visit(4444, "update", FAR))),
]

TRIED = [
    Case("guessing-one-account", "one address on the internet tries passwords for one account", "critical",
         "failed-logon", once(failedLogons=guesses(8, FAR))),
    Case("guessing-over-accounts", "one address tries one password on each of twelve accounts", "critical",
         "failed-logon", once(failedLogons=guesses(12, FAR, users=[f"user{n}" for n in range(12)]))),
    Case("guessing-over-addresses", "five addresses try once each within half an hour", "critical", "failed-logon",
         once(failedLogons=[sign_in(-5.0 * n, f"198.51.100.{n}", "admin") for n in range(1, 6)])),
    Case("guessing-slowly", "one address tries once every four hours", "critical", "failed-logon",
         at(range(0, 1201, 240), failedLogons=guesses(6, FAR, start=-1, every=240))),
    Case("guessing-once-a-day", "a machine at home tries once a day", "warning", "unusual:returns",
         at((0, DAY, 2 * DAY), failedLogons=guesses(3, NEAR, start=-1, every=DAY))),
    Case("a-few-wrong-passwords", "a machine at home fails to sign in three times", "warning", "failed-logon",
         once(failedLogons=guesses(3, NEAR))),
    Case("one-wrong-password-over-zerotier", "a ZeroTier peer fails to sign in once", "critical", "failed-logon",
         once(failedLogons=guesses(1, PEER))),
    Case("one-wrong-password-over-a-zerotier-route", "the same from a network behind a peer", "critical",
         "failed-logon", once(failedLogons=guesses(1, "10.77.3.4"))),
    Case("guessing-without-an-address", "Windows kept no address, and the name of the machine changes each time",
         "critical", "failed-logon", once(failedLogons=[
             sign_in(-n, "-", "admin", workstation=f"KIOSK-{n}") for n in range(1, 7)])),
    *(case for name, given in (("our-name", "TESTPC"), ("no-name", "-")) for case in (
        Case(f"guessing-without-an-address-under-{name}", "the same, and the caller says nothing of another machine",
             "critical", "failed-logon", once(failedLogons=guesses(5, "-", workstation=given))),
        Case(f"one-guess-without-an-address-under-{name}", "one of those", "warning", "failed-logon",
             once(failedLogons=guesses(1, "-", workstation=given))))),
    Case("one-guess-without-an-address", "one of those", "warning", "failed-logon",
         once(failedLogons=[sign_in(-1, "-", "admin", workstation="KIOSK-1")])),
    Case("guessing-through-a-tunnel", "a program here passes on guesses, so they come from this PC", "warning",
         "failed-logon", once(failedLogons=guesses(25, "127.0.0.1"))),
    Case("guessing-through-a-tunnel-to-our-address", "the same by this PC's network address, for five accounts",
         "warning", "failed-logon", once(failedLogons=guesses(25, LAN_IP, users=("a", "b", "c", "d", "e")))),
    *(Case(f"guessing-at-the-keyboard{name}", "five wrong passwords at the sign-in screen", "warning", "failed-logon",
           once(failedLogons=guesses(5, there, ltype=ltype, srcPort=port, process="svchost.exe",
                                     logonProcess="User32", localCaller=True, callerOutsideWindows=False)))
      for name, there, port, ltype in (("", "-", "-", "2"), ("-written-as-this-pc", "127.0.0.1", "0", "2"),
                                       ("-written-as-this-pc-ipv6", "::1", "0", "2"),
                                       ("-at-the-lock-screen", "127.0.0.1", "0", "7"))),
    Case("guessing-at-remote-desktop-through-a-tunnel", "five wrong passwords at its sign-in screen", "critical",
         "failed-logon", once(failedLogons=guesses(5, "127.0.0.1", ltype="10", srcPort="0"))),
    Case("one-wrong-password-through-a-tunnel", "one of those", "warning", "failed-logon",
         once(failedLogons=guesses(1, "::1", ltype="10", srcPort="0"))),
    Case("guessing-by-a-program-here", "a program on this PC tries passwords", "warning", "failed-logon",
         once(failedLogons=guesses(6, "-", ltype="2", process="update.exe", callerOutsideWindows=True,
                                   logonProcess="Advapi"))),
    *(Case(f"guessing-through-{name}", f"somebody tries passwords at {what} on this PC, and Windows keeps no address",
           "critical", "failed-logon", once(failedLogons=guesses(300, "-", start=-50, every=1 / 6, ltype=ltype,
                                                                 process=proc, localCaller=True, remoteCaller=False,
                                                                 logonProcess="Advapi")))
      for name, what, proc, ltype in (("ssh", "the SSH server", "sshd.exe", "8"),
                                      ("a-web-server", "a web server", "w3wp.exe", "8"),
                                      ("ssh-another-way", "an SSH server that asks in another way", "sshd.exe", "3"))),
    Case("one-wrong-password-over-ssh", "one of those", "warning", "failed-logon",
         once(failedLogons=guesses(1, "-", ltype="8", process="sshd.exe", localCaller=True, remoteCaller=False))),
    Case("guessing-from-a-trusted-address", "a trusted machine fails eight times", "warning", "failed-logon",
         once(failedLogons=guesses(8, NEAR)), trusted={"ips": [NEAR]}),
    Case("more-guesses-than-can-be-read", "the log holds more failures than one check reads", "warning", "log-limit",
         once(logonEventsCapped={"failed": True, "succeeded": False, "cap": 400})),
    Case("guessing-slowly-over-addresses", "a new address tries once every 40 minutes, for a day", "critical",
         "failed-logon", at(range(0, 1440, 40), failedLogons=[
             sign_in(40 * n - 1, f"198.51.100.{n + 1}", "admin") for n in range(36)])),
    Case("guessing-slowly-over-addresses-at-home", "a machine at home takes a new address every two hours", "critical",
         "failed-logon", at(range(0, 1440, 120), failedLogons=[
             sign_in(120 * n - 1, f"192.168.50.{n + 100}", "admin") for n in range(12)])),
    Case("guessing-slowly-over-addresses-in-a-cafe", "a neighbour in a public network tries under three addresses",
         "critical", "failed-logon", at(range(0, 361, 120), failedLogons=[
             sign_in(120 * n - 1, f"192.168.50.{n + 100}", "admin") for n in range(3)], **CAFE)),
]

SIGNED_IN = [
    Case("remote-desktop-from-the-internet", "somebody on the internet signed in over Remote Desktop", "critical",
         "remote-logon", once(netLogons=[sign_in(-1, FAR, ltype="10")])),
    Case("remote-desktop-from-the-home-network", "another machine at home signed in over Remote Desktop", "critical",
         "remote-logon", once(netLogons=[sign_in(-1, NEAR, ltype="10")])),
    Case("remote-desktop-through-a-tunnel", "a Remote Desktop sign-in from this PC's own address", "critical",
         "remote-logon", once(netLogons=[sign_in(-1, "127.0.0.1", ltype="10")])),
    # Real records have port 0 for Remote Desktop too, so there only the other log tells it from the keyboard.
    *(Case(f"session-taken-up-again-through-a-tunnel-{name}",
           "somebody went back to the owner's session, through a program here that passes them on", "critical",
           "remote-logon", once(netLogons=[sign_in(-1.1, there, srcPort=port), sign_in(-1, there, ltype="7", **more)],
                                rdpEvents=[session(-1, says)] if says else []))
      for name, there, port, more, says in (
          ("ipv4", "127.0.0.1", "0", {"srcPort": "0"}, "127.0.0.1"),
          ("ipv6", "::1", "0", {"srcPort": "0"}, "::%16777216"),            # how Windows writes such a one
          ("to-our-address", LAN_IP, "0", {"srcPort": "0"}, LAN_IP),
          ("without-the-port", "127.0.0.1", "", {}, "127.0.0.1"),
          ("known-by-its-port", "127.0.0.1", "51154", {"srcPort": "51154"}, ""))),
    Case("session-through-a-tunnel-that-only-one-log-has", "the Security log has no word of it", "critical",
         "remote-logon", once(rdpEvents=[session(-1, "127.0.0.1", "logon")])),
    *(Case(f"remote-desktop-that-only-its-own-log-has-{name}", "the Security log has no word of it", "critical",
           "remote-logon", once(rdpEvents=[session(-3, there, kind)]), trusted=trust)
      for name, there, kind, trust in (
          ("from-the-internet", FAR, "logon", {}), ("over-zerotier", PEER, "reconnect", {}),
          ("with-trust", NEAR, "logon", {"ips": [NEAR], "users": ["alex"]}))),
    Case("remote-desktop-taken-up-again", "somebody went back to a session that was only disconnected", "critical",
         "remote-logon", once(netLogons=[sign_in(-1, NEAR, ltype="7")])),
    Case("remote-desktop-with-trust", "a trusted account at a trusted address, but over Remote Desktop", "critical",
         "remote-logon", once(netLogons=[sign_in(-1, NEAR, ltype="10")]), trusted={"ips": [NEAR], "users": ["alex"]}),
    # The same with a password that Windows checked against its own copy: types of their own
    *(Case(f"remote-desktop-{name}-{who}", "the password was checked against the copy on this PC", "critical",
           "remote-logon", once(netLogons=[sign_in(-1, there, ltype=ltype, srcPort=port)]), trusted=trust)
      for name, ltype in (("by-the-cached-password", "12"), ("taken-up-by-the-cached-password", "13"))
      for who, there, port, trust in (
          ("from-the-internet", FAR, "0", {}),
          ("from-a-trusted-address", NEAR, "0", {"ips": [NEAR], "users": ["alex"]}),
          ("through-a-tunnel", "127.0.0.1", "0" if ltype == "12" else "51154", {}))),
    Case("success-after-guessing", "nine wrong passwords from one address, then the right one", "warning",
         "remote-logon", once(failedLogons=guesses(9, FAR), netLogons=[sign_in(-1, FAR, "admin")])),
    Case("success-over-the-home-network", "another machine at home signed in", "warning", "remote-logon",
         once(netLogons=[sign_in(-1, NEAR)])),
    Case("success-over-zerotier", "a ZeroTier peer signed in", "critical", "remote-logon",
         once(netLogons=[sign_in(-1, PEER)])),
    Case("success-without-a-name", "a sign-in from another machine that names no account", "warning", "remote-logon",
         once(netLogons=[sign_in(-1, NEAR, "")])),
    Case("success-in-clear-text", "a password sent as it is, from an address", "warning", "remote-logon",
         once(netLogons=[sign_in(-1, NEAR, ltype="8")])),
    Case("success-in-clear-text-without-an-address", "a password sent as it is, as over SSH", "warning",
         "remote-logon", once(netLogons=[sign_in(-1, "-", ltype="8", process="sshd.exe", remoteCaller=False)])),
    *(Case(f"success-over-ssh-with-a-key-type-{ltype}", "the SSH server checked a key, so Windows saw no password",
           "warning", "remote-logon", once(netLogons=[sign_in(-1, "-", ltype=ltype, process="sshd-session.exe",
                                                              remoteCaller=False)])) for ltype in "34"),
    Case("success-without-an-address", "Windows kept no address, only the name of another machine", "warning",
         "remote-logon", once(netLogons=[sign_in(-1, "-", workstation="KIOSK-1")])),
    Case("success-of-a-trusted-account-elsewhere", "a trusted account signs in from an address it never used",
         "warning", "remote-logon", once(netLogons=[sign_in(-1, NEAR)]), trusted={"users": ["alex"]}),
    # "own" is what the owner confirmed, and so the most that trust can mean
    *(Case(f"success-of-a-trusted-account-{name}",
           "an account that is trusted there signs in, and Windows does not say from which machine", "warning",
           "remote-logon", once(netLogons=[sign_in(-1, "-", **more)]),
           trusted={"users": ["alex"], "own": [f"alex|{place}"]})
      for name, place, more in (
          ("over-ssh", "local:sshd.exe", {"ltype": "8", "process": "sshd.exe", "remoteCaller": False}),
          ("without-an-address", "unrecorded", {"workstation": "KIOSK-9"}))),
    Case("success-as-this-pc", "another machine uses the account of this PC itself", "warning", "remote-logon",
         once(netLogons=[sign_in(-1, NEAR, "TESTPC$")])),
    Case("success-with-a-dollar-name", "an account whose name ends like a machine's", "warning", "remote-logon",
         once(netLogons=[sign_in(-1, NEAR, "helper$")])),
    Case("more-sign-ins-than-can-be-read", "400 sign-ins between two checks, so some were never read", "warning",
         "log-limit", (Step(0, {"netLogons": [sign_in(-1, PEER)]}), Step(1, {
             "logonEventsCapped": {"failed": False, "succeeded": True, "cap": 400},
             "netLogons": [sign_in(0.01 * n, PEER) for n in range(1, 97)] * 5}))),
    Case("share-opened-from-the-home-network", "a machine nobody knows has a shared folder open", "warning",
         "smb-session", once(smbSessions=[share(NEAR)])),
    Case("share-opened-from-the-internet", "an address on the internet has a shared folder open", "warning",
         "smb-session", once(smbSessions=[share(FAR)])),
    Case("share-opened-over-zerotier", "a ZeroTier peer has a shared folder open", "critical", "smb-session",
         once(smbSessions=[share(PEER, onZt=True)])),
    Case("share-opened-by-a-trusted-account-elsewhere", "a trusted account opens a folder from a new address",
         "warning", "smb-session", once(smbSessions=[share(NEAR)]), trusted={"users": ["testpc\\alex"]}),
    *(Case(f"nameless-session-{name}", "somebody opened a session as ANONYMOUS LOGON, without a password", "warning",
           "remote-logon", once(netLogons=[sign_in(-1, there, "ANONYMOUS LOGON")], **more))
      for name, there, more in (("over-zerotier", PEER, {}), ("over-a-vpn", VPN_PEER, VPN),
                                ("from-the-internet", FAR, {}), ("in-a-cafe", NEAR, CAFE))),
    Case("success-without-an-address-under-our-name", "Windows kept no address, and the caller gave this PC's own name",
         "warning", "remote-logon", once(netLogons=[sign_in(-1, "-", workstation="TESTPC")])),
    Case("success-without-an-address-or-a-name", "Windows kept no address, and the caller gave no name", "warning",
         "remote-logon", once(netLogons=[sign_in(-1, "-")])),
    Case("share-opened-through-a-tunnel", "a program here passes a stranger on to the shared folders", "warning",
         "remote-logon", once(netLogons=[sign_in(-1, "127.0.0.1")], smbSessions=[share("127.0.0.1")])),
]

DOORS = (8080, 8443, 9000, 32400, 5000)
UNUSUAL = [
    Case("slow-port-scan", "a machine at home is at another ordinary port every hour, open at each check", "warning",
         "unusual:slow-scan", tuple(Step(60 * n, {"tcp": [*(listen(p, "node") for p in DOORS),
                                                           link(LAN_IP, port, NEAR, 50123, "node")]})
                                    for n, port in enumerate(DOORS))),
    Case("slow-port-scan-by-short-visits", "the same, but each visit is over before the check", "warning",
         "unusual:slow-scan", tuple(Step(60 * n, {"tcp": [listen(p, "node") for p in DOORS]},
                                         (flow(port, "node", NEAR),)) for n, port in enumerate(DOORS))),
    Case("slow-port-scan-by-short-visits-from-the-internet", "the same from an address on the internet", "warning",
         "unusual:slow-scan", tuple(Step(60 * n, {"tcp": [listen(p, "node") for p in DOORS]},
                                         (flow(port, "node", FAR),)) for n, port in enumerate(DOORS))),
    Case("fast-port-scan-from-the-home-network", "a machine at home tries five ordinary ports within a minute",
         "warning", "unusual:slow-scan", (Step(0), Step(1, {"tcp": [listen(p, "node") for p in DOORS]},
                                                        tuple(flow(port, "node", NEAR) for port in DOORS)))),
    Case("port-scan-that-a-check-sees-in-part", "of its five visits only two are still there at a check", "warning",
         "unusual:slow-scan", tuple(Step(60 * n, {"tcp": [
             *(listen(p, "node") for p in DOORS), *([link(LAN_IP, port, NEAR, 50123, "node")] if n % 2 else [])]},
             (flow(port, "node", NEAR),)) for n, port in enumerate(DOORS))),
    Case("port-scan-at-the-ports-of-windows", "five ports within a minute, and other programs wait at all of them",
         "warning", "unusual:slow-scan", (Step(0), Step(1, {}, tuple(
             flow(port, "node", NEAR) for port in (7680, 5357, 2869, 5040, 8080))))),
    Case("slow-port-scan-behind-a-crowd", "a port every two hours, and between the checks 5,000 others at a web server",
         "warning", "unusual:slow-scan", tuple(step for n, port in enumerate(DOORS) for step in (
             Step(120 * n, {"tcp": [*(listen(p, "node") for p in DOORS), link(LAN_IP, port, NEAR, 50123, "node")]}),
             Step(120 * n + 60, {"tcp": [listen(p, "node") for p in DOORS]},
                  tuple(flow(8080, "node", f"2001:db8:{n + 1:x}::{k:x}") for k in range(1, 5001)))))),
    Case("port-scan-at-programs-of-windows", "the same at the high ports, where programs of Windows wait", "warning",
         "unusual:slow-scan", (Step(0), Step(1, {}, tuple(
             flow(port, proc, NEAR) for port, proc in (
                 (49664, "lsass"), (49665, "svchost"), (49668, "spoolsv"), (8080, "node"), (9000, "node")))))),
    Case("first-visit-at-ssh", "an address never seen here is at SSH", "warning", "unusual:new-peer",
         later(tcp=visit(22, "sshd", NEAR))),
    Case("known-machine-at-a-new-door", "the laptop that only used the web server is at SSH", "warning",
         "unusual:new-port", (Step(0, {"tcp": visit(8080, "node", LAPTOP)}),
                              Step(LEARNED, {"tcp": visit(22, "sshd", LAPTOP)}))),
    Case("new-remote-access-service", "an SSH server starts to listen on this PC", "warning", "unusual:new-listener",
         later(tcp=[listen(22, "sshd")])),
    Case("new-remote-access-service-at-another-port", "the same at port 2222", "warning", "unusual:new-listener",
         later(tcp=[listen(2222, "sshd")])),
    Case("new-listener-from-downloads", "a program in Downloads starts to listen on every address", "warning",
         "unusual:new-listener", later(tcp=[listen(4444, "update", path=DOWNLOADS + "update.exe")])),
    Case("new-listener-with-a-known-name", "a program in Downloads listens under the name of one that always did",
         "warning", "unusual:new-listener", (
             Step(0, {"tcp": [listen(50100, "node")]}),
             Step(LEARNED, {"tcp": [listen(50100, "node"), listen(50200, "node", path=DOWNLOADS + "node.exe")]}))),
    Case("windows-name-in-downloads-listens", "a program in Downloads is called svchost and listens, on the first day",
         "warning", "unusual:false-name", once(tcp=[listen(50200, "svchost", path=DOWNLOADS + "svchost.exe")])),
    Case("windows-name-in-the-wrong-folder-of-windows", "the same in the Windows folder itself, where Windows has none",
         "warning", "unusual:false-name", once(tcp=[listen(50200, "svchost", path="C:\\Windows\\svchost.exe")])),
    Case("windows-name-in-downloads-calls-out", "a program in Downloads is called svchost and connects to the internet",
         "warning", "unusual:false-name", (Step(0), Step(1, {}, (call("svchost (downloads)", FAR, 443),)))),
    Case("windows-name-in-the-wrong-folder-of-windows-calls-out", "a svchost in the Windows folder itself connects to "
         "the internet", "warning", "unusual:false-name",
         (Step(0), Step(1, {}, (call("svchost (beside)", FAR, 443),)))),
    Case("windows-name-calls-out-in-a-crowd", "the same while other programs fill the list of connections", "warning",
         "unusual:false-name", (Step(0), Step(1, {}, (
             *(call(proc, FAR, 1000 + n) for proc in ("node", "update", "msedge", "thunderbird", "steam")
               for n in range(130)), call("svchost (downloads)", FAR, 443))))),
    Case("windows-name-with-another-ending-listens", "a program in Downloads is called svchost.scr and listens",
         "warning", "unusual:false-name", once(tcp=[listen(50200, "svchost.scr", path=DOWNLOADS + "svchost.scr")])),
    Case("windows-name-with-another-ending-calls-out", "the same, and it connects to the internet", "warning",
         "unusual:false-name", (Step(0), Step(1, {}, (call("svchost.scr (downloads)", FAR, 443),)))),
    Case("windows-name-in-another-alphabet", "a program is called svchost, but with letters that only look like those",
         "warning", "unusual:false-name", (Step(0), Step(1, {}, (call(MIXED, FAR, 443),)))),
    Case("almost-a-windows-name-listens", "a program called scvhost listens", "warning", "unusual:false-name",
         once(tcp=[listen(50200, "scvhost")])),
    Case("almost-a-windows-name-calls-out", "a program called scvhost connects to the internet", "warning",
         "unusual:false-name", (Step(0), Step(1, {}, (call("scvhost", FAR, 443),)))),
]

# What a program's file says of itself: its product, its publisher, its original name. In the words that
# remote.py looks for, not read from the real files. Written out here and not taken from there, so that
# a word or a program taken out there is missed here.
TOOLS = (
    ("anydesk", "AnyDesk", "AnyDesk Software GmbH", "AnyDesk.exe"),
    ("nomachine", "NoMachine NX Server", "NoMachine S.a.r.l.", "nxservice64.exe"),
    ("teamviewer", "TeamViewer", "TeamViewer Germany GmbH", "TeamViewer_Service.exe"),
    ("rustdesk", "RustDesk", "", "rustdesk.exe"),
    ("screenconnect", "ScreenConnect", "ConnectWise, LLC", "ScreenConnect.ClientService.exe"),
    ("ultraviewer", "UltraViewer", "", "UltraViewer_Desktop.exe"),
    ("quickassist", "Quick Assist", "", "QuickAssist.exe"),
    ("msra", "", "", "msra.exe.mui"),
    ("chrome-remote", "Chrome Remote Desktop", "", "remoting_host.exe"),
    ("supremo", "Supremo Remote Desktop", "", "Supremo.exe"),
    ("goto", "LogMeIn Rescue", "", "LMI_Rescue.exe"),
    ("gotohttp", "GotoHTTP", "", "GotoHTTP_x64.exe"),
    ("zoho", "Zoho Assist", "", "ZohoURS.exe"),
    ("splashtop", "Splashtop Streamer", "Splashtop Inc.", "SplashtopStreamer.exe"),
    ("aeroadmin", "AeroAdmin", "AeroAdmin LLC", "AeroAdmin.exe"),
    ("ammyy", "Ammyy Admin", "Ammyy LLC", "AA_v3.exe"),
    ("remotepc", "RemotePC", "", "RemotePCService.exe"),
    ("dwservice", "DWAgent", "DWSNET OÜ", "dwagsvc.exe"),
    ("dameware", "Dameware Mini Remote Control", "", "DWRCS.exe"),
    ("remoteutilities", "Remote Utilities - Host", "Remote Utilities LLC", "rutserv.exe"),
    ("atera", "AteraAgent", "Atera Networks Ltd", "AteraAgent.exe"),
    ("getscreen", "Getscreen.me", "", "getscreen.exe"),
    ("islonline", "ISL Light Client", "ISL Online Ltd.", "ISLLight.exe"),
    ("action1", "Action1 Agent", "Action1 Corporation", "action1_agent.exe"),
    ("hoptodesk", "HopToDesk", "", "HopToDesk.exe"),
    ("vnc", "TightVNC Server", "", "tvnserver.exe"),
)


def renamed(product: str, signer: str, original: str) -> dict[int, tuple[str, Facts]]:
    """Copies called invoice, each with one thing left that says what it is."""
    left = [f for f in (Facts(product=product), Facts(signer=signer), Facts(original=original)) if f != Facts()]
    return {91_000_001 + 2 * n: (f"{DOWNLOADS}invoice{n}.exe", facts) for n, facts in enumerate(left)}


def starts(path: str, facts: Facts) -> tuple[Step, ...]:
    return Step(0), Step(1, programs={91_000_001: (path, facts)})


CONTROLLED = [
    *(Case(f"renamed-{ident}", "a renamed copy starts, known by its product, its publisher or its original name",
           "critical", "remote-tool", (Step(0), Step(1, programs=renamed(*says))), count=len(renamed(*says)))
      for ident, *says in TOOLS),
    Case("remote-control-known-by-name-only", "a download called AnyDesk that says nothing else about itself",
         "critical", "remote-tool", starts(DOWNLOADS + "AnyDesk.exe", Facts())),
    Case("remote-control-was-running-before", "an installed one runs already when the watch begins", "warning",
         "remote-tool", (Step(0, programs={91_000_001: (INSTALLED + "TeamViewer\\TeamViewer_Service.exe", Facts())}),)),
    Case("downloaded-remote-control-was-running-before", "one from Downloads runs already when the watch begins",
         "critical", "remote-tool", (Step(0, programs={91_000_001: (DOWNLOADS + "x.exe", Facts("AnyDesk"))}),)),
    Case("remote-control-from-an-open-folder-of-windows", "one from a folder of Windows that is open to all runs "
         "already when the watch begins", "critical", "remote-tool",
         (Step(0, programs={91_000_001: ("C:\\Windows\\Temp\\x.exe", Facts("AnyDesk"))}),)),
    Case("remote-control-renamed-to-its-viewer", "the part that lets others in has the name of the one that only looks",
         "critical", "remote-tool", starts(DOWNLOADS + "rutview.exe", Facts(
             "Remote Utilities - Host", original="rutserv.exe", signer="Remote Utilities LLC"))),
    *(Case(f"remote-control-renamed-to-its-viewer-{left}", "the same, with one thing left that says what it is",
           "critical", "remote-tool", starts(f"{DOWNLOADS}{name}.exe", facts)) for left, name, facts in (
               ("product", "rutview", Facts("Remote Utilities - Host")),
               ("original-name", "strwinclt", Facts(original="SplashtopStreamer.exe")),
               ("publisher", "nxplayer", Facts(signer="NoMachine S.a.r.l.")))),
    Case("tunnel-program-calls-out", "a program from Downloads holds a tunnel open to a server on the internet",
         "warning", "remote-tool", (Step(0), Step(1, {"tcp": [link(LAN_IP, 50500, FAR, 7000, "update")]},
                                                  (call("update", FAR, 7000),),
                                                  {PIDS["update"]: (DOWNLOADS + "update.exe", Facts())}))),
]

# What only the pattern database knows (patterns/patterns.json): programs that the list in remote.py does
# not hold, ports that are no service of the program's own list, and folders nothing is installed in.
PATTERNED = [
    *(Case(f"pattern-{name}", what, "warning", "pattern", starts(path, facts)) for name, what, path, facts in (
        ("tunnel-from-downloads", "a tunnel program is started from Downloads", DOWNLOADS + "ngrok.exe", Facts()),
        ("tunnel-renamed", "a tunnel program under another name, known by its original one",
         DOWNLOADS + "svc-update.exe", Facts(original="cloudflared.exe")),
        ("remote-control-by-its-product", "a remote-control program the built-in list does not have, renamed",
         "C:\\Users\\someone\\AppData\\Roaming\\helper\\host.exe", Facts("NetSupport Remote Control")),
        ("commands-from-another-pc", "the service through which another computer runs commands here",
         "C:\\Windows\\PSEXESVC.exe", Facts()),
        ("program-in-the-recycle-bin", "a program runs from the recycle bin",
         "C:\\$Recycle.Bin\\S-1-5-21-1\\a.exe", Facts()),
        ("program-in-perflogs", "a program runs from a folder nothing is installed in", "C:\\PerfLogs\\x.exe",
         Facts()),
        ("spyware-by-its-folder", "a spyware sent in a chat, its file under another name",
         "C:\\ProgramData\\SMQDServicePackages\\1\\host.exe", Facts()),
        ("spyware-that-passes-for-a-messenger", "its file has the name of a messenger with one letter more",
         "C:\\Users\\someone\\AppData\\Roaming\\x\\WhatssApp.exe", Facts()),
        ("folder-with-the-name-of-windows", "a program runs from a folder called like that of Windows, with a space "
         "at the end", "C:\\Windows \\System32\\easinvoker.exe", Facts("Microsoft Windows Operating System")),
        ("remote-management-after-a-call", "the agent that callers have people install",
         "C:\\Program Files\\RepairTech\\Syncro\\Syncro.Service.Runner.exe", Facts()),
        ("scanner-put-out-of-action", "a program that ends the virus scanner of Windows", DOWNLOADS + "dControl.exe",
         Facts()),
        ("miner-renamed", "a mining program under another name, known by its original one",
         "C:\\ProgramData\\x\\wuacltservice.exe", Facts(original="xmrig.exe")))),
    Case("pattern-port-of-an-attack-tool", "a program waits at the usual port of an attack tool", "warning", "pattern",
         once(tcp=[listen(4444, "update")])),
    Case("pattern-port-of-remote-control", "a program waits at the port of a remote-control program that the "
         "built-in list does not have", "warning", "pattern", once(tcp=[listen(4899, "update")])),
]

GAME = rule("Example Game", program="D:\\Games\\Example\\game.exe")
OPENED = [
    Case("firewall-off", "the firewall is switched off for a profile", "warning", "firewall:profile-off",
         once(firewall=profiles(enabled=False))),
    Case("firewall-lets-all-in", "the firewall is on, but allows what no rule blocks", "warning",
         "firewall:allows-by-default", once(firewall=profiles(effectiveInbound="AllowInbound"))),
    Case("firewall-off-for-an-adapter", "the firewall is on, but not for one network card", "warning",
         "firewall:adapter-off", once(firewall=profiles(disabledInterfaces=["Ethernet"]))),
    *(Case(f"firewall-service-stopped-{name.lower()}", f"the service {name} is stopped", "warning",
           "firewall:service-stopped", once(firewallServices={"mpssvc": "Running", "BFE": "Running", name: "Stopped"}))
      for name in ("mpssvc", "BFE")),
    *(Case(f"firewall-taken-over-{state}", "another product took over the firewall and does not say that it is on",
           "warning", "firewall:other-product", once(firewallOwners=[{"name": "Example Suite", "state": state}]))
      for state in ("off", "expired", "unknown")),
    Case("rule-for-everything", "a rule lets anybody reach any program at any port", "warning", "inbound-rule",
         once(firewallWideAllows=[rule("Helper")])),
    Case("rule-for-everything-from-zerotier", "the same, limited to the addresses of the ZeroTier network", "warning",
         "inbound-rule", once(firewallWideAllows=[rule("Helper", remoteAddresses=["10.10.10.0/24"])])),
    Case("rule-for-everything-in-two-halves", "the same, limited to two halves of the internet", "warning",
         "inbound-rule", once(firewallWideAllows=[rule("Helper", remoteAddresses=["0.0.0.0/1", "128.0.0.0/1"])])),
    Case("rule-for-everything-in-a-large-range", "the same, limited to 16 million addresses of the internet", "warning",
         "inbound-rule", once(firewallWideAllows=[rule("Helper", remoteAddresses=["45.0.0.0/8"])])),
    Case("remote-desktop-open-over-zerotier", "a rule lets every peer reach Remote Desktop", "warning", "exposure",
         once(tcp=[listen(3389, "svchost")], firewallAllowPorts=[rule("Remote Desktop", lo=3389, hi=3389)])),
    Case("moved-remote-desktop-open-over-zerotier", "the same after it was moved to port 3390", "warning", "exposure",
         once(tcp=[listen(3390, "svchost")], remoteDesktopPorts=[3390],
              firewallAllowPorts=[rule("Remote Desktop", lo=3390, hi=3390)])),
    Case("port-forwarder", "Windows passes port 8080 on to Remote Desktop", "warning", "port-proxy",
         once(portProxies=[{"listen": "0.0.0.0", "lport": 8080, "connect": "127.0.0.1", "cport": 3389}])),
    Case("sign-ins-not-recorded", "Windows was told to write down no sign-ins", "warning", "audit-policy",
         once(auditPolicy={"logonSuccess": False, "logonFailure": False})),
    Case("rule-for-a-program-in-downloads", "a rule lets anybody reach a program that any program can replace",
         "warning", "inbound-rule", once(firewallAllowPrograms=[rule("Helper", program=DOWNLOADS + "update.exe")])),
    Case("rule-for-remote-desktop-at-home", "a rule opens Remote Desktop to anybody on a private network", "warning",
         "inbound-rule", once(tcp=[listen(3389, "svchost")],
                              firewallAllowPorts=[rule("Helper", lo=3389, hi=3389, profiles=["Private"])])),
    Case("rule-for-everything-at-home", "a rule for any program and any port, on private networks", "warning",
         "inbound-rule", once(firewallAllowPorts=[rule("Helper", lo=0, hi=65535, profiles=["Private"])])),
    Case("new-rule-for-a-program-in-downloads", "such a rule comes, on the first day", "warning", "inbound-rule",
         (Step(0), Step(30, {"firewallAllowPrograms": [rule("Helper", program=DOWNLOADS + "update.exe")]}))),
    Case("new-rule-among-others-like-it", "the same where a game already has such a rule", "warning", "inbound-rule",
         (Step(0, {"firewallAllowPrograms": [GAME]}), Step(3 * DAY, {"firewallAllowPrograms": [
             GAME, rule("Helper", program=DOWNLOADS + "update.exe")]})), count=2),
    Case("new-rule-for-remote-desktop", "a rule for Remote Desktop comes, on private networks", "warning",
         "inbound-rule", (Step(0), Step(30, {"firewallAllowPorts": [
             rule("Helper", lo=3389, hi=3389, profiles=["Private"])]}))),
    *(Case(f"new-rule-for-{name}", f"a rule comes, on private networks, for {what}", "warning", "inbound-rule",
           (Step(0), Step(30, {where: [rule("Helper", profiles=["Private"], **row)]})))
      for name, what, where, row in (
          ("a-port-and-no-program", "whatever program takes port 4444", "firewallAllowPorts", {"lo": 4444, "hi": 4444}),
          ("nearly-all-ports", "any program at the ports 2 to 65535", "firewallAllowPorts", {"lo": 2, "hi": 65535}),
          ("windows-itself", "Windows itself at any port", "firewallAllowPrograms", {"program": "System"}),
          ("svchost", "every service of Windows", "firewallAllowPrograms", {"program": SVCHOST}),
          ("powershell", "whatever is handed to PowerShell", "firewallAllowPrograms",
           {"program": SVCHOST.replace("svchost", "WindowsPowerShell\\v1.0\\powershell")}),
          ("managing-from-afar", "the ports over which Windows is managed", "firewallAllowOther",
           {"program": SVCHOST, "keyword": "RPC"}),
          ("a-path-that-leads-elsewhere", "a program that only seems to be in the Windows folder",
           "firewallAllowPrograms", {"program": "C:\\Windows\\..\\Users\\Public\\tool.exe"}))),
    Case("rule-for-all-ports-by-number", "a rule for any program at the ports 1 to 65535, also on Public", "warning",
         "inbound-rule", once(firewallAllowPorts=[rule("Helper", lo=1, hi=65535)])),
    Case("new-rule-for-remote-desktop-and-an-installed-program", "a rule lets a program in Program Files take the port "
         "of Remote Desktop", "warning", "inbound-rule", (Step(0), Step(30, {"firewallAllowPorts": [
             rule("Helper", lo=3389, hi=3389, profiles=["Private"], program=INSTALLED + "Example\\server.exe")]}))),
    Case("rule-that-reaches-the-home-network", "a rule for Remote Desktop on work networks counts at home too now",
         "warning", "inbound-rule", (
             Step(0, {"firewallAllowPorts": [rule("Helper", lo=3389, hi=3389, profiles=["Domain"])]}),
             Step(3 * DAY, {"firewallAllowPorts": [
                 rule("Helper", lo=3389, hi=3389, profiles=["Domain", "Private"])]})), count=2),
    Case("rule-switched-off-and-on-again", "Remote Desktop was closed in the firewall, and days later it is open again",
         "warning", "inbound-rule", (
             Step(0, {"firewallAllowPorts": [rule("Helper", lo=3389, hi=3389, profiles=["Private"])]}),
             Step(DAY), Step(3 * DAY, {"firewallAllowPorts": [
                 rule("Helper", lo=3389, hi=3389, profiles=["Private"])]})), count=2),
    Case("new-rule-for-an-account", "a rule opens Remote Desktop to every program of one account", "warning",
         "inbound-rule", (Step(0), Step(30, {"firewallAllowPorts": [
             rule("Helper", lo=3389, hi=3389, profiles=["Private"], owned=True, forApp=False)]}))),
    Case("rule-for-everything-of-an-account", "a rule for any program of one account, at any port on Public",
         "warning", "inbound-rule",
         once(firewallWideAllows=[rule("Helper", owner="S-1-5-21-1-1001", forApp=False)])),
    Case("rule-that-came-while-another-firewall-was-there", "it is applied three days later, when that one is gone",
         "warning", "inbound-rule", (
             Step(0, {"firewallOwners": [{"name": "Example Suite", "state": "on"}]}),
             *(Step(minute, {"firewallOwners": [{"name": "Example Suite", "state": "on"}], "firewallAllowPrograms": [
                 rule("Helper", program=DOWNLOADS + "update.exe")]}) for minute in (30, 3 * DAY)),
             Step(3 * DAY + 30, {"firewallAllowPrograms": [rule("Helper", program=DOWNLOADS + "update.exe")]}))),
    Case("new-rule-in-a-crowd", "a program makes forty rules, and one of them is for a program in Downloads", "warning",
         "inbound-rule", (Step(0), Step(30, {"firewallAllowPrograms": [
             *(rule(f"Part {n}", program=f"{INSTALLED}Suite\\part{chr(97 + n // 26)}{chr(97 + n % 26)}.exe")
               for n in range(40)), rule("Helper", program=DOWNLOADS + "update.exe")]}))),
]

SERVER = (["mode", "server"], ["tls-server"], ["port", "1194"], ["proto", "udp"])
TUNNELS = [
    Case("another-vpn", "another VPN is connected", "warning", "other-vpn", once(**VPN)),
    Case("vpn-server-runs", "this PC waits for others to come in by OpenVPN", "warning", "vpn-server",
         once(**openvpn(*SERVER))),
    Case("vpn-server-starts-with-windows", "it will after the next start", "warning", "vpn-server",
         once(**openvpn(*SERVER, folder="auto", runs=False))),
    Case("vpn-server-for-anybody", "an OpenVPN server that asks nobody for anything", "critical",
         "vpn-config:no-client-auth", once(**openvpn(*SERVER, ["verify-client-cert", "none"]))),
    Case("vpn-control-port-open", "the control port of OpenVPN is open to the network", "critical",
         "vpn-config:management-exposed", once(**openvpn(*SERVER, ["management", "0.0.0.0", "7505"]))),
    Case("vpn-that-cannot-be-read", "an OpenVPN runs with a config that cannot be opened", "warning", "vpn-unread",
         once(**openvpn(unreadable=True))),
]

LISTED = [
    Case("call-to-a-criminal-network", "a program calls an address on the list of criminal networks", "warning",
         "listed", (Step(0), Step(1, {}, (call("update", FAR, 443),))), listed={FAR: "drop4"}),
    Case("call-seen-by-a-check-only", "the same where Windows tells of no connections", "warning", "listed",
         once(tcp=[link(LAN_IP, 50500, FAR, 443, "update")]), listed={FAR: "drop4"}),
    Case("known-attacker-at-remote-desktop", "a machine known for attacks comes in at Remote Desktop", "warning",
         "listed", (Step(0), Step(1, {}, (flow(3389, "svchost", FAR),))), listed={FAR: "hosts"}),
    Case("criminal-network-comes-in", "an address of a criminal network reaches an ordinary port", "warning", "listed",
         (Step(0), Step(1, {}, (flow(8080, "node", FAR),))), listed={FAR: "drop4"}),
    Case("calls-to-many-listed-addresses", "a program calls ten listed addresses", "warning", "listed",
         (Step(0), Step(1, {}, tuple(call("update", f"198.51.100.{n}", 443) for n in range(1, 11)))),
         listed={f"198.51.100.{n}": "drop4" for n in range(1, 11)}),
    *(Case(f"dns-server-on-a-list-{ident}", "the DNS server of this PC was changed to a listed address", "warning",
           "listed", once(lifelines=["203.0.113.53"]), listed={"203.0.113.53": ident}) for ident in ("drop4", "hosts")),
]

BLIND = [
    Case(f"cannot-see-{name}", f"{what} cannot be read for three checks", severity, "part-blind",
         (Step(0), *at((1, 2, 3), errors={key: "access denied"})))
    for name, what, key, severity in (
        ("sign-ins", "the Security log", "securityLog", "critical"),
        ("connections", "the list of connections", "tcp", "critical"),
        ("shares", "who has the shared folders open", "smbSessions", "warning"),
        ("own-addresses", "which addresses this PC has", "localIps", "warning"),
        ("firewall", "the state of the firewall", "firewall", "warning"))
]


# ---------------------------------- somebody got into the account that manages the ZeroTier network
SWAPPED = {"ztCards": there((PEER, STRANGER), (ZT_LAPTOP, OF_LAPTOP))}
LET_IN = {"ztCards": there((PEER, OF_PEER), (ZT_LAPTOP, OF_LAPTOP), ("10.10.10.99", STRANGER))}


def network(**more) -> dict:
    return {"zt": {**PC["zt"], "networks": [{**ZT_HOME, **more}]}}


NETWORK = [
    Case("another-device-behind-a-trusted-address", "a stranger's device is given the address of a trusted one",
         "warning", "zerotier:other-device", (Step(0), Step(LEARNED, SWAPPED)), trusted={"ips": [PEER]}),
    Case("another-device-behind-a-known-address", "the same for an address that nobody trusts", "warning",
         "zerotier:other-device", (Step(0), Step(LEARNED, {"ztCards": there((PEER, OF_PEER), (ZT_LAPTOP, STRANGER))}))),
    Case("remote-desktop-from-a-trusted-address-of-a-stranger", "that device is at Remote Desktop", "critical",
         "zt-inbound", (Step(0), Step(LEARNED, {**SWAPPED, "tcp": visit(3389, "svchost", PEER, ZT_IP)})),
         trusted={"ips": [PEER]}),
    Case("share-opened-from-a-trusted-address-of-a-stranger", "that device has a shared folder open", "critical",
         "smb-session", (Step(0), Step(LEARNED, {**SWAPPED, "smbSessions": [share(PEER, onZt=True)]})),
         trusted={"ips": [PEER]}),
    Case("a-device-is-let-in", "a device that was never here is on the ZeroTier network", "warning",
         "zerotier:new-device", (Step(0), Step(LEARNED, LET_IN))),
    Case("a-device-is-let-in-on-the-second-day", "the same soon after the first look", "warning",
         "zerotier:new-device", (Step(0), Step(DAY + 1, LET_IN))),
    *(Case(f"network-{name}", what, "warning", "zerotier:settings", (Step(0), Step(LEARNED, network(**more))))
      for name, what, more in (
          ("sends-all-traffic-elsewhere", "all traffic of this PC is led over a device of the network",
           {"routes": [*ZT_HOME["routes"], "0.0.0.0/0"], "paths": [*ZT_HOME["paths"], "0.0.0.0/0 via 10.10.10.99"],
            "allowDefault": True}),
          ("leads-one-address-elsewhere", "the traffic to one website is led over a device of the network",
           {"routes": [*ZT_HOME["routes"], "198.51.100.7/32"],
            "paths": [*ZT_HOME["paths"], "198.51.100.7/32 via 10.10.10.99"]}),
          ("names-another-dns-server", "names are asked of a device of the network",
           {"dnsServers": ["10.10.10.99"], "dnsDomain": "example.test"}),
          ("lets-anybody-join", "the network is open to all now", {"type": "PUBLIC"}))),
    Case("joined-to-another-network", "a program here joins this PC to a network of somebody else", "warning",
         "zerotier:new-network", (Step(0), Step(LEARNED, {"zt": {**PC["zt"], "networks": [
             ZT_HOME, {**ZT_HOME, "nwid": "fedcba0987654321", "name": "theirs"}]}}))),
]

CASES: tuple[Case, ...] = (*REACHED, *TRIED, *SIGNED_IN, *UNUSUAL, *CONTROLLED, *PATTERNED, *OPENED, *TUNNELS, *LISTED,
                           *NETWORK, *BLIND)

# Nothing is said about these today, or a note at most. "claimed": going by README.md or SECURITY.md it would be
# flagged. "gap": they do not say so, or say that it is not. Whoever closes one takes its line out: the test
# asks for it.
MISSED: dict[str, tuple[str, str]] = {
    "share-opened-through-a-tunnel": ("gap", (
        "a sign-in from this PC's own address is taken for Windows itself, unless it is Remote Desktop")),
    "tunnel-program-calls-out": ("gap", "a program that is not on the list, and only calls out, is not noticed"),
}

# ----------------------------------------------------------------- a clean PC
CHECK_EVERY = 10                    # minutes
CLEAN_DAYS = 5                      # in the first three it learns
CLEAN_TRUSTED = {"ips": [PEER]}
CLEAN_LISTED = {"198.51.100.88": "hosts"}       # a website on a server that was broken into once


def clean_pc() -> Iterator[Step]:
    """Five days of somebody who does nothing special, from eight in the morning to eleven at night."""
    failed: list[dict] = []
    signed_in: list[dict] = []
    sessions: list[dict] = []
    for day in range(CLEAN_DAYS):
        morning = day * DAY
        # What Windows writes down on its own, and what everybody does
        failed += [sign_in(morning + 2 + n, LAN_IP, "alex", workstation="TESTPC") for n in range(3)]
        failed += [sign_in(morning + 9, "-", "-", "2", process="msedge.exe", callerOutsideWindows=True,
                           logonProcess="Advapi")]
        # Unlocked at the keyboard, in each way that Windows writes it. PEER is a friend who is trusted.
        signed_in += [sign_in(morning + 60, "127.0.0.1", ltype="7"), sign_in(morning + 305, PEER, "sam"),
                      sign_in(morning + 65, "127.0.0.1", ltype="7", srcPort="0", process="svchost.exe"),
                      sign_in(morning + 70, "-", ltype="7", srcPort="-", process="lsass.exe"),
                      sign_in(morning + 75, "::1", ltype="7", srcPort="0"),
                      sign_in(morning + 80, "127.0.0.1", ltype="13", srcPort="0", process="svchost.exe"),
                      sign_in(morning + 85, "-", ltype="13", srcPort="-")]
        sessions += [session(morning + 0.5, "LOCAL", "logon"),
                     *(session(morning + minute, "LOCAL") for minute in range(60, 90, 5))]
        if day in (1, 3):           # typed wrong at the keyboard, in both ways that Windows writes it
            failed += [sign_in(morning + 1 + n, there, "alex", "2", process="svchost.exe", callerOutsideWindows=False,
                               logonProcess="User32", srcPort=port)
                       for n, (there, port) in enumerate((("-", "-"), ("127.0.0.1", "0")) * 2)]
        if day == 4:                # and others of the house at this PC's shared folder, on five devices
            failed += [sign_in(morning + 40 + 150 * n, f"192.168.50.{7 + n}", "robin", workstation=f"DEVICE-{n}")
                       for n in range(5)]
        if day in (1, 4):           # the scanner puts a page into a shared folder
            signed_in += [sign_in(morning + 119.9, PRINTER, "scanner")]
        if day == 2:                # somebody opens "Network" on the family's laptop
            signed_in += [sign_in(morning + 199.4, LAPTOP, "ANONYMOUS LOGON")]
            failed += [sign_in(morning + 199.5 + n / 10, LAPTOP, "robin", workstation="LAPTOP") for n in range(3)]
        if day == 3:                # a program here signs in to this PC itself, now and then
            signed_in += [sign_in(morning + 130 + 200 * n, "-", workstation="TESTPC") for n in range(4)]
        for minute in range(0, 15 * 60, CHECK_EVERY):
            yield Step(morning + minute, {**_ordinary(day, minute, failed, signed_in), "rdpEvents": sessions},
                       _heard(day, minute))


def _ordinary(day: int, minute: int, failed: list[dict], signed_in: list[dict]) -> dict:
    turn = minute // CHECK_EVERY
    web = [link(LAN_IP, 50000 + (turn * 7 + n) % 9000, f"198.51.100.{20 + (turn + n) % 60}", 443, "msedge")
           for n in range(12)]
    now: dict[str, Any] = {"failedLogons": failed, "netLogons": signed_in, "smbSessions": [], "firewallAllowPrograms": [
        GAME, rule("Example Display", program="System", profiles=["Private"]),     # Windows makes it itself
        *([rule("Example Meetings", program=f"{INSTALLED}Meet\\meet.exe")] if day > 2 else [])],
        "firewallUdpAllowPorts": [rule("Example Tunnel", lo=51820, hi=51820)], "tcp": [
        *web, link(LAN_IP, 59001, "192.0.2.25", 993, "thunderbird"),
        link(LAN_IP, 59002, "192.0.2.80", 443, "svchost"),                  # updates
        link(LAN_IP, 59003, NAS, 445, "System"), link(LAN_IP, 59004, PRINTER, 9100, "spoolsv"),
        listen(6463, "msedge", "127.0.0.1"), link("127.0.0.1", 59010, "127.0.0.1", 6463, "msedge"),
        link(LAN_IP, 7680, LAPTOP, 51515, "svchost"),                       # updates shared between two PCs
        link(LAN_IP, 5357, PRINTER, 51516, "System"),                       # the printer says that it is there
        link(ZT_IP, 7680, ZT_LAPTOP, 51517, "svchost"),                     # and both of another PC on ZeroTier
        link(ZT_IP, 5357, ZT_LAPTOP, 51518, "System"),
        link(ZT_IP, 59020, PEER, 22, "msedge")]}
    if 300 <= minute < 360:         # a friend on ZeroTier, whom the owner trusts, copies photos
        now["tcp"] += [link(ZT_IP, 445, PEER, 50777, "System")]
        now["smbSessions"] += [share(PEER, "TESTPC\\sam", onZt=True)]
    if day in (1, 4) and minute == 120:
        now["tcp"] += [link(LAN_IP, 445, PRINTER, 50888, "System")]
        now["smbSessions"] += [share(PRINTER, "TESTPC\\scanner")]
    if minute >= 660:               # a game in the evening; its launcher waits for other PCs of the house
        now["tcp"] += [listen(27036, "steam"), link(LAN_IP, 59030, "203.0.113.70", 27018, "steam")]
        if day == 4:                # a new game, which others can join
            now["tcp"] += [listen(25565, "game"), link(LAN_IP, 25565, "203.0.113.71", 50999, "game")]
    if day == 2 and minute == 300:  # one reading that failed is no news
        now["errors"] = {"firewall": "timed out"}
    if minute == 0:                 # right after the start ZeroTier has not heard from the network yet
        now |= {"ztCards": [], "zt": {**PC["zt"], "peers": [], "networks": [{
            "nwid": NWID, "name": "", "status": "REQUESTING_CONFIGURATION", "type": "PRIVATE", "assignedAddresses": [],
            "routes": [], "paths": [], "dnsServers": [], "dnsDomain": "", "allowManaged": True}]}}
    if day == 3 and minute >= 600:  # the family's new phone joins
        now["ztCards"] = there((PEER, OF_PEER), (ZT_LAPTOP, OF_LAPTOP), ("10.10.10.61", "2a00000061"))
    return now


def _heard(day: int, minute: int) -> tuple:
    turn = minute // CHECK_EVERY
    flows = [call("svchost", ROUTER, 53, 53000 + turn, "udp"),
             flow(53000 + turn, "svchost", ROUTER, protocol="udp", there=53),       # the answer
             flow(5353, "svchost", PRINTER, "224.0.0.251", "udp", 5353),            # it calls out its name
             call("msedge", f"198.51.100.{20 + turn % 60}", 443),
             flow(50100 + turn, "steam", ROUTER, there=5000),       # it asked the router for a port, and hears back
             flow(8080, "node", LAPTOP),                            # a page that is served to the laptop
             flow(5040, "svchost", LAPTOP), flow(2869, "System", ZT_LAPTOP, ZT_IP),     # Windows and Windows
             flow(7680, "svchost", ZT_LAPTOP, ZT_IP)]
    if 420 <= minute < 480:         # a video call
        flows += [call("meet", "203.0.113.60", 3478, 52000, "udp"),
                  flow(52000, "meet", "203.0.113.60", protocol="udp", there=3478)]
    if minute >= 660:               # other players
        flows += [flow(27015, "game", f"203.0.113.{100 + n}", protocol="udp", there=27005) for n in range(8)]
    if day == 1 and minute == 500:  # a page on it
        flows += [call("msedge", "198.51.100.88", 443)]
    if day == 2 and minute == 200:
        flows += [flow(445, "System", LAPTOP)]
    return tuple(flows)
