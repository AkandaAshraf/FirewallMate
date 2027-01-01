"""Intrusion-detection rules over collector snapshots, plus Windows toasts."""
from __future__ import annotations

import contextlib
import functools
import hashlib
import ipaddress
import json
import ntpath
import re
import sys
import threading
import time
from collections import Counter
from collections.abc import Callable
from datetime import datetime, timezone
from itertools import pairwise, product
from typing import Any

from . import core, etw, faults, lists, mesh, novelty, patterns, plain, statefile, vpn
from .core import append_event, clean_text, event_epoch, norm_ip, quoted, read_allowlist, run_powershell, to_itself
from .names import MISPLACED, false_name, has_the_name
from .novelty import Baseline

SEVERITY_RANK = {"critical": 3, "warning": 2, "info": 1}

# Ports that mean "someone is reaching into this machine" when another host
# connects to them, with the name the dashboard uses. Each entry is the usual
# service on that port, which is not proof of what is listening there.
SENSITIVE_PORTS = {
    3389: "RDP",
    445: "SMB / file sharing",
    139: "NetBIOS",
    135: "RPC endpoint mapper",
    5985: "WinRM (HTTP)",
    5986: "WinRM (HTTPS)",
    47001: "WinRM (local listener)",
    2179: "Hyper-V console",
    22: "SSH",
    23: "Telnet",
    21: "FTP",
    5900: "VNC",
    5800: "VNC (web)",
    5938: "TeamViewer",
    7070: "AnyDesk",
    2375: "Docker API (unencrypted)",
    2376: "Docker API (TLS)",
    47984: "Sunshine / GameStream",
    47989: "Sunshine / GameStream",
    47990: "Sunshine / GameStream",
    48010: "Sunshine / GameStream",
    1433: "MSSQL",
    1521: "Oracle database",
    3306: "MySQL",
    5432: "PostgreSQL",
    6379: "Redis",
    27017: "MongoDB",
    9200: "Elasticsearch",
    11211: "Memcached",
    4000: "NoMachine / dev server",
    8888: "Jupyter / dev server",
    11434: "Ollama",
}
SENSITIVE_PORTS.update(dict.fromkeys(range(5901, 5911), "VNC"))
SENSITIVE_PORTS.update(dict.fromkeys(range(21115, 21120), "RustDesk"))

# Ports worth naming and worth an exposure note, but where a connection is
# most often a web page somebody opened on purpose. A peer on one of these is
# reported like a peer on any other port, not like a peer on Remote Desktop.
LESSER_PORTS = frozenset({4000, 8888, 11434})
# Remote control, file access, administration and data stores: a connection
# to one of these is somebody reaching in.
CONTROL_PORTS = frozenset(SENSITIVE_PORTS) - LESSER_PORTS

# The programs that are such a service at any port, by the name of their file.
# Others that let somebody else in are in remote.py, which knows them renamed too.
_CONTROL_PROGRAMS = tuple((re.compile(names), service) for names, service in (
    (r"sshd(-session|-auth)?|bvsshserver|winsshd|freesshd.*|dropbear", "SSH"),
    (r"tlntsvr|tlntsess", "Telnet"),
    (r"(winvnc|tvnserver|uvnc_service|vncserver|vncservice|x0vncserver).*", "VNC"),
    (r"sunshine", "Sunshine / GameStream"),
    (r"dockerd", "Docker API"),
    (r"sqlservr", "MSSQL"),
    (r"mysqld(-nt)?|mariadbd", "MySQL"),
    (r"postgres", "PostgreSQL"),
    (r"mongod", "MongoDB"),
    (r"redis-server", "Redis"),
    (r"memcached", "Memcached"),
))
MAYBE_DESKTOP = "Windows service (perhaps RDP)"

# Windows services that open connections between neighbours by themselves:
# Delivery Optimization, device discovery (WSD, SSDP events) and the Connected
# Devices Platform. Reporting them would raise an alert on every home network.
CHATTER_PORTS = frozenset({7680, 5357, 2869, 5040})


def is_chatter(port, proc, folder) -> bool:
    """Whether one of those services waits there. Any other program can take these ports as well,
    so it goes by the program's name and by the kind of folder it is in (etw.describe)."""
    return port in CHATTER_PORTS and str(proc or "").lower() in ("system", "svchost") and folder == "windows"


# Where Windows starts handing out temporary local ports unless told otherwise.
DYNAMIC_PORT_START = 49152


@functools.lru_cache(maxsize=2000)
def _by_program(proc: str) -> str | None:
    name = proc.strip().lower().removesuffix(".exe")
    return next((service for names, service in _CONTROL_PROGRAMS if names.fullmatch(name)), None)


def desktop_ports(snap: dict) -> frozenset[int] | None:
    """The ports Remote Desktop is set to (core.remote_desktop_ports). None: not known."""
    ports = snap.get("remoteDesktopPorts")
    return frozenset(p for p in ports if isinstance(p, int)) if isinstance(ports, list) and ports else None


def service_at(port, proc: str | None, desktop: frozenset[int] | None) -> tuple[str | None, bool]:
    """(the service somebody reaches at `port`, whether it gives control of this PC or its data).

    The usual ports are known by their number, whoever listens there. A service
    that was told to use another port is known by its program, and Remote Desktop,
    which has none of its own, by Windows' setting. While that cannot be read, a
    Windows service at a port nobody knows counts as Remote Desktop.
    """
    if not isinstance(port, int):       # a damaged row: the rules after this one must still run
        return None, False
    if port in CONTROL_PORTS:
        return SENSITIVE_PORTS[port], True
    service = _by_program(str(proc or ""))
    if service:
        return service, True
    if port in (desktop or ()):
        return SENSITIVE_PORTS[3389], True
    if (desktop is None and str(proc or "").lower() == "svchost" and port not in CHATTER_PORTS
            and port != 53 and port < DYNAMIC_PORT_START):          # 53: Windows shares its connection
        return MAYBE_DESKTOP, True
    return SENSITIVE_PORTS.get(port), False


def _named(service: str, port: int, proc: str | None) -> str:
    """The service, and its port where it is not the usual one. No more than the
    port's usual service if the program behind it is not known."""
    if SENSITIVE_PORTS.get(port) != service:
        return f"{service} on port {port}"
    return service if proc and proc != "?" else f"port {port} (usually {service})"

LOGON_TYPE_NAMES = {
    "2": "Interactive", "3": "Network", "4": "Batch", "5": "Service",
    "7": "Unlock", "8": "NetworkCleartext", "9": "NewCredentials",
    "10": "RemoteInteractive (RDP)", "11": "CachedInteractive",
    "12": "CachedRemoteInteractive (RDP)", "13": "CachedUnlock",
}
# Over Remote Desktop: a new session, and going back to one, which is an unlock.
# The second of each is the same with a password that this PC checked against its own copy.
DESKTOP_LOGON_TYPES = frozenset({"10", "12"})
UNLOCK_LOGON_TYPES = frozenset({"7", "13"})
# Sign-ins that need hands on this PC's own keyboard (or its lock screen).
KEYBOARD_LOGON_TYPES = frozenset({"2", "11"}) | UNLOCK_LOGON_TYPES
# Sign-ins a service or scheduled task on this PC makes for itself.
PROGRAM_LOGON_TYPES = frozenset({"4", "5"})
# Chromium-based browsers ask Windows whether the account's password is blank
# the first time a browser profile is used (and again after the password
# changes). Windows logs each check as a failed keyboard sign-in that names no
# account, which used to read as someone at the keyboard.
BROWSERS = frozenset({"msedge.exe", "chrome.exe", "brave.exe", "vivaldi.exe", "opera.exe",
                      "chromium.exe"})
_WINDOW_MANAGER = re.compile(r"(DWM|UMFD)-\d+", re.I)

_LOOPBACK = frozenset({"127.0.0.1", "::1"})
_LOCAL_V4 = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "127.0.0.0/8"))
_LOCAL_V6 = tuple(ipaddress.ip_network(n) for n in ("fc00::/7", "fe80::/10", "::1/128"))


def _now() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat()


def _record_id(row: dict) -> int | None:
    """The event log's record number for a row, if the collector sent one."""
    value = row.get("id")
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and re.fullmatch(r"[0-9]{1,20}", value):
        return int(value)
    return None


def _newest(rows: list[dict]) -> tuple[int | None, float | None, str]:
    """(highest record id, latest time, that time as shown) across `rows`. A time still
    to come was written while the clock was wrong, and counts only if there is no other."""
    ids = [i for i in (_record_id(r) for r in rows) if i is not None]
    times = [(at, str(r["time"])) for r in rows if (at := event_epoch(r.get("time"))) is not None]
    now = time.time()
    times = [t for t in times if t[0] <= now] or times
    at, shown = max(times, key=lambda t: t[0], default=(None, "a time that is not known"))
    return (max(ids) if ids else None), at, shown if at is None else shown[:19].replace("T", " ")


def _last(rows: list[dict]) -> int | float | None:
    """What the newest of `rows` is known by, for respond.py: its number in the log, or else its time."""
    number, at, _ = _newest(rows)
    return at if number is None else number


def _recent(rows: list[dict], seconds: float) -> list[dict]:
    """The rows not provably older than `seconds`. An unreadable time counts as recent."""
    cutoff = time.time() - seconds
    return [r for r in rows if (event_epoch(r.get("time")) or cutoff) >= cutoff]


# The toast script is a constant. Title and body arrive through the environment
# and are XML-escaped inside PowerShell. They must never be formatted into the
# script: alert text carries account names taken straight from the Security
# log, which a remote peer chooses, and PowerShell expands `$(...)` inside a
# double-quoted here-string - so splicing them in would let anyone who can fail
# a sign-in run commands in this elevated process.
# The name Windows shows on a notification comes from the registry, where only
# setup, with administrator rights, writes it. Without that entry Windows would
# show nothing at all, so the name of PowerShell is borrowed then.
APP_ID = "FirewallMate"
_POWERSHELL_ID = r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe"


def _toast_app() -> str:
    if sys.platform == "win32":
        import winreg
        with contextlib.suppress(OSError), winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE, rf"SOFTWARE\Classes\AppUserModelId\{APP_ID}"):
            return APP_ID
    return _POWERSHELL_ID


_TOAST_SCRIPT = r"""
$ErrorActionPreference='Stop'
[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType=WindowsRuntime] | Out-Null
[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom, ContentType=WindowsRuntime] | Out-Null
$title = [System.Security.SecurityElement]::Escape([string]$env:ZTS_TOAST_TITLE)
$body  = [System.Security.SecurityElement]::Escape([string]$env:ZTS_TOAST_BODY)
$doc = '<toast scenario="reminder"><visual><binding template="ToastGeneric"><text>' + $title +
       '</text><text>' + $body + '</text></binding></visual>' +
       '<audio src="ms-winsoundevent:Notification.Looping.Alarm2" loop="false"/></toast>'
$xml = New-Object Windows.Data.Xml.Dom.XmlDocument
$xml.LoadXml($doc)
$t = New-Object Windows.UI.Notifications.ToastNotification $xml
$n = [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($env:ZTS_TOAST_APP)
# Show() does not fail when notifications are switched off, so ask first. No
# answer (a name Windows has not shown anything for yet) is not a no.
$setting = [string]$n.Setting
if ($setting -and $setting -ne 'Enabled') { $setting; exit 3 }
if (-not $env:ZTS_TOAST_CHECK) { $n.Show($t) }
"""
_OFF = {"DisabledForApplication": "notifications are switched off for FirewallMate in Windows Settings",
        "DisabledForUser": "notifications are switched off for your account in Windows Settings",
        "DisabledByGroupPolicy": "notifications are switched off by a policy on this PC"}


def toast(title: str, message: str, check: bool = False) -> bool:
    """Fire a native Windows toast. Best-effort: never raises.

    With `check` nothing is shown; Windows is only asked whether it would be."""
    try:
        proc = run_powershell(_TOAST_SCRIPT, {
            "ZTS_TOAST_TITLE": clean_text(title, 120),
            "ZTS_TOAST_BODY": clean_text(message, 400),
            "ZTS_TOAST_APP": _toast_app(),
            "ZTS_TOAST_CHECK": "1" if check else "",
        }, timeout=20)
        word = clean_text((proc.stdout or "").strip(), 40)
        if proc.returncode in (0, 3):
            if proc.returncode == 0 and _toast_state["off"]:
                _toast_state["failed"] = 0          # those failed because of the switch
            _toast_state["off"] = "" if proc.returncode == 0 else _OFF.get(
                word, f"Windows does not show notifications from FirewallMate ({word})")
        return proc.returncode == 0
    except Exception:
        return False


# Notifications that could not be raised, in a row. An alert nobody is shown
# is the worst failure this program can have, so the dashboard says so.
_toast_state: dict = {"failed": 0, "off": ""}


def notifications_off() -> str:
    """Why Windows shows no notifications, as it last said; '' if it did not say so."""
    return _toast_state["off"]


def check_notifications() -> bool:
    """Find out, without showing one, whether an alert would be shown."""
    return toast("check", "check", check=True)


class Sent:
    """A notification on its way. `shown` is None until it is known whether Windows showed it."""

    def __init__(self) -> None:
        self.shown: bool | None = None


def _toast_report(title: str, message: str, sent: Sent | None = None) -> None:
    shown = toast(title, message)
    _toast_state["failed"] = 0 if shown else _toast_state["failed"] + 1
    if sent:
        sent.shown = shown


def _toast_async(title: str, message: str) -> Sent | None:
    sent = Sent()
    threading.Thread(target=_toast_report, args=(title, message, sent), daemon=True).start()
    return sent


def toast_problem() -> str | None:
    """Why alerts are not reaching the desktop right now, if they are not."""
    failed = _toast_state["failed"]
    if notifications_off():
        return f"{notifications_off()} - alerts are only visible on this page until that is changed"
    if not failed:
        return None
    return (f"the last {failed} Windows notification{'s' if failed != 1 else ''} could not be "
            "shown - alerts are only visible on this page until that is fixed")


def zt_networks(zt_ifaces: list[dict]) -> list[
        tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str | None]]:
    """The subnets our ZeroTier adapters sit on, with their network ids.

    Uses the prefix length Windows reports for each address. Guessing /24
    misses every peer on a /16 network, and applied to an IPv6 address it
    covers a sixteenth of the internet. Link-local ranges are skipped: every
    adapter has one and it says nothing about ZeroTier membership.
    """
    nets: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, str | None]] = []
    for iface in zt_ifaces:
        cidrs = [str(c) for c in (iface.get("nets") or []) if c]
        if not cidrs:
            # an older collector reports addresses only; assume the common /24
            # for IPv4 and a single host for IPv6
            cidrs = [f"{ip}/24" if ":" not in str(ip) else f"{ip}/128"
                     for ip in (iface.get("ips") or []) if ip]
        for cidr in cidrs:
            try:
                net = ipaddress.ip_network(cidr, strict=False)
            except ValueError:
                continue
            if net.is_link_local or net.is_loopback:
                continue
            nets.append((net, iface.get("nwid")))
    return nets


def zt_routed(snap: dict) -> list[dict]:
    """Subnets reached through a ZeroTier network's managed routes.

    A peer behind such a route arrives over ZeroTier from an address outside
    the adapter's own subnet. Returned in the shape of `ztInterfaces` rows so
    the same subnet test covers both. Two kinds of route are left out: a
    default route (it would make the whole internet "ZeroTier"), and one that
    contains an address this PC holds on another adapter - that network is
    attached directly, and calling its hosts ZeroTier peers would turn every
    mistyped password on the home network into a critical alert.
    """
    zt = snap.get("zt")
    networks = (zt.get("networks") or []) if isinstance(zt, dict) else []
    zt_own = _own_ips(snap.get("ztInterfaces") or [])
    elsewhere = []
    for ip in _local_ips(snap) - zt_own:
        try:
            elsewhere.append(ipaddress.ip_address(ip))
        except ValueError:
            continue
    out = []
    for network in networks:
        if not isinstance(network, dict):
            continue
        for route in network.get("routes") or []:
            target = route.get("target") if isinstance(route, dict) else route
            try:
                net = ipaddress.ip_network(str(target), strict=False)
            except ValueError:
                continue
            if net.prefixlen == 0 or net.is_link_local or net.is_loopback:
                continue
            if any(a.version == net.version and a in net for a in elsewhere):
                continue
            out.append({"nwid": network.get("nwid"), "ips": [], "nets": [str(net)]})
    return out


def _is_zt_subnet(ip: str, zt_ifaces: list[dict]) -> str | None:
    """The network id (or "zerotier") if `ip` is on one of our ZeroTier subnets."""
    try:
        addr = ipaddress.ip_address(norm_ip(ip))
    except ValueError:
        return None
    for net, nwid in zt_networks(zt_ifaces):
        if addr.version == net.version and addr in net:
            return nwid or "zerotier"
    return None


def _own_ips(zt_ifaces: list[dict]) -> set[str]:
    return {norm_ip(ip) for i in zt_ifaces for ip in (i.get("ips") or []) if ip}


def _local_ips(snap: dict) -> set[str]:
    """Every address this machine owns, ZeroTier and otherwise.

    Traffic whose remote end is one of these is the PC talking to itself. It
    reaches the SMB endpoint through the LAN address whenever something here
    enumerates the network, which is indistinguishable from a remote sign-in
    attempt unless we know the address is our own.
    """
    ips = {norm_ip(ip) for ip in (snap.get("localIps") or []) if ip}
    ips |= _own_ips(snap.get("ztInterfaces") or [])
    ips |= _LOOPBACK
    return ips


def _is_address(value: str) -> bool:
    try:
        return not ipaddress.ip_address(value).is_unspecified
    except ValueError:
        return False


def _beyond_lan(remote: str, mine: set[str]) -> bool:
    """True if `remote` is an internet address rather than a neighbour.

    Decided from fixed private ranges, not `is_private`, whose meaning has
    changed between Python versions. An IPv6 neighbour usually has a public
    address, so one sharing a /64 with this PC counts as a neighbour.
    """
    try:
        addr = ipaddress.ip_address(remote)
    except ValueError:
        return False
    if addr.version == 4:
        return not any(addr in net for net in _LOCAL_V4)
    if any(addr in net for net in _LOCAL_V6):
        return False
    for own in mine:
        try:
            net = ipaddress.ip_network(f"{own}/64", strict=False)
        except ValueError:
            continue
        if net.version == 6 and addr in net:
            return False
    return True


def _exposed_profiles(local: str, zt_ifaces: list[dict]) -> set[str]:
    """Firewall profiles a listener bound to `local` is exposed through."""
    if local in ("0.0.0.0", "::"):
        return {i["profile"] for i in zt_ifaces if i.get("profile")}
    for i in zt_ifaces:
        if local in {norm_ip(ip) for ip in (i.get("ips") or [])} and i.get("profile"):
            return {i["profile"]}
    return set()


def remote_scope(rule: dict, snap: dict) -> tuple[bool, str]:
    """How narrowly a firewall rule limits who may connect.

    `RemoteAddress` is part of a rule's scope: one admitting a single host is
    not the exposure of one admitting anybody. Returns (is_restricted, phrase).
    A restriction only counts as narrowing if the permitted addresses are not
    reachable through ZeroTier - a rule scoped to the ZeroTier subnet itself
    restricts nothing that matters here - and if they are not the addresses of
    very many strangers.
    """
    kind, shown = _scope_kind(rule, snap)
    if kind == "any":
        return False, "from any address"
    if kind == "only":
        return True, f"only from {shown}"
    return False, f"from {shown}, which " + {
        "most": "is most of the internet", "zerotier": "includes your ZeroTier subnet",
        "internet": "is anybody on the internet", "around": "is every device on the network this PC is on",
        "unclear": "FirewallMate cannot look up, so it counts as anybody",
        "many": "is a large range of addresses on the internet"}[kind]


def _scope_kind(rule: dict, snap: dict) -> tuple[str, str]:
    """What the addresses of a rule come to, in one word, and the first of them for the page."""
    addrs = [str(a).strip() for a in (rule.get("remoteAddresses") or []) if str(a).strip()]
    meaningful = [a for a in addrs if a.lower() not in ("any", "*", "")]
    if not meaningful:
        return "any", ""
    zt_nets = [net for net, _ in zt_networks(snap.get("ztInterfaces") or [])]
    shown = ", ".join(clean_text(a, 48) for a in meaningful[:3]) + (
        "…" if len(meaningful) > 3 else "")
    if _mostly_everyone(meaningful):
        return "most", shown
    wide = set()
    for a in (a for a in meaningful if _covers_zerotier(a, zt_nets)):
        around = a.lower().startswith("localsubnet")
        try:
            named = bool(address_blocks(a))
        except ValueError:
            named = False
        wide.add("zerotier" if named or (around and zt_nets) else "around" if around
                 else "internet" if a.lower() == "internet" else "unclear")
    for kind in ("zerotier", "internet", "unclear", "around"):
        if kind in wide:
            return kind, shown
    return "many" if _many_strangers(meaningful) else "only", shown


# Firewall address keywords that name a handful of infrastructure hosts. Every
# other keyword (LocalSubnet, Internet, Intranet, ...) can include a ZeroTier
# peer, so it is treated as no restriction at all.
_NARROW_KEYWORDS = {"dns", "dhcp", "wins", "defaultgateway"}


def address_blocks(spec: str) -> list:
    """The networks a firewall RemoteAddress entry names; ValueError if unclear."""
    spec = spec.strip()
    if "-" in spec:
        lo, hi = (ipaddress.ip_address(p.strip()) for p in spec.split("-", 1))
        try:
            return list(ipaddress.summarize_address_range(lo, hi))
        except TypeError as exc:
            raise ValueError(str(exc)) from None
    if "/" in spec:
        base, _, mask = spec.partition("/")
        if "." in mask:  # dotted netmask form, e.g. 10.0.0.0/255.0.0.0
            mask = str(ipaddress.ip_network(f"0.0.0.0/{mask}").prefixlen)
        return [ipaddress.ip_network(f"{base}/{mask}", strict=False)]
    return [ipaddress.ip_network(spec, strict=False)]


def _mostly_everyone(specs: list[str]) -> bool:
    """Do these entries together cover a large share of the internet?

    A quarter of IPv4, or as much of IPv6 as is in public use (2000::/3).
    However it is cut up, such a list is "anyone", not a restriction.
    """
    size = {v: sum(n.num_addresses for n in nets) for v, nets in _collapsed(specs).items()}
    return size[4] >= 1 << 30 or size[6] >= 1 << 125


def _collapsed(specs: list[str]) -> dict[int, list]:
    """The networks these entries name, by IP version, none of them twice."""
    found: dict[int, list] = {4: [], 6: []}
    for spec in specs:
        try:
            for block in address_blocks(spec):
                found[block.version].append(block)
        except ValueError:
            continue
    return {v: list(ipaddress.collapse_addresses(nets)) for v, nets in found.items()}


# Where nobody on the internet calls from. 100.64.0.0/10 is what Tailscale gives its devices.
_NOT_THE_INTERNET = {4: (*_LOCAL_V4, *(ipaddress.ip_network(n) for n in ("100.64.0.0/10", "224.0.0.0/3"))),
                     6: (*_LOCAL_V6, ipaddress.ip_network("ff00::/8"))}
# As many as a large company has, or the customers of one small provider: 65536 addresses,
# and for IPv6 65536 connections, of which each has a /48 of its own.
_STRANGERS = {4: 1 << 16, 6: 1 << 96}


def _many_strangers(specs: list[str]) -> bool:
    """Do these entries together let in more of the internet than somebody can know?"""
    for version, nets in _collapsed(specs).items():
        size = sum(n.num_addresses for n in nets) - sum(        # two networks overlap only as a whole
            min(n.num_addresses, other.num_addresses)
            for n in nets for other in _NOT_THE_INTERNET[version] if n.overlaps(other))
        if size > _STRANGERS[version]:
            return True
    return False


def _covers_zerotier(spec: str, zt_nets: list) -> bool:
    """Could a firewall RemoteAddress entry admit a peer on a ZeroTier subnet?

    An entry is a host, a CIDR block, a `low-high` range or a keyword. Anything
    this cannot parse counts as covering ZeroTier: when in doubt the rule is
    reported as open, never as safely scoped.
    """
    spec = spec.strip()
    if spec.lower() in _NARROW_KEYWORDS:
        return False
    try:
        if "-" in spec:
            lo, hi = (ipaddress.ip_address(p.strip()) for p in spec.split("-", 1))
            for net in zt_nets:
                if (net.version == lo.version and lo <= net.broadcast_address
                        and hi >= net.network_address):
                    return True
            return False
        if "/" in spec:
            base, _, mask = spec.partition("/")
            if "." in mask:  # dotted netmask form, e.g. 10.0.0.0/255.0.0.0
                mask = str(ipaddress.ip_network(f"0.0.0.0/{mask}").prefixlen)
            block = ipaddress.ip_network(f"{base}/{mask}", strict=False)
        else:
            block = ipaddress.ip_network(spec, strict=False)
    except ValueError:
        return True
    return any(net.version == block.version and net.overlaps(block) for net in zt_nets)


# ------------------------------------------------------------ firewall verdict
def _on_profile(rule: dict, profile: str) -> bool:
    profs = {str(x).strip().lower() for x in (rule.get("profiles") or [])}
    return "any" in profs or profile.lower() in profs


def _covers_port(rule: dict, port: int) -> bool:
    """Does an allow-port row cover `port`? A row is one port or a `lo`-`hi` range."""
    try:
        if rule.get("lo") is not None or rule.get("hi") is not None:
            return int(rule.get("lo", -1)) <= int(port) <= int(rule.get("hi", -1))
        return int(rule.get("port", -1)) == int(port)
    except (TypeError, ValueError):
        return False


def _every_port(rule: dict) -> bool:
    return rule.get("lo") in (0, 1) and rule.get("hi") == 65535


def _allow_rule_entry(port: int, profile: str, snap: dict) -> dict | None:
    """The enabled inbound Allow rule opening `port` on `profile`, if any."""
    for r in snap.get("firewallAllowPorts") or []:
        if _covers_port(r, port) and _on_profile(r, profile):
            return r
    return None


def _allow_rule_for(port: int, profile: str, snap: dict) -> str | None:
    """Name of an enabled inbound Allow rule opening `port` on `profile`."""
    hit = _allow_rule_entry(port, profile, snap)
    return (hit.get("rule") or "unnamed rule") if hit else None


def _program(value) -> str:
    """A program path in the one form rules and listeners are compared in."""
    text = str(value or "").strip().strip('"').replace("/", "\\").lower()
    return "" if text in ("any", "*") else text


@functools.lru_cache(maxsize=4096)          # asked for every pair of rule and listener, about the same few paths
def _is_full_path(path: str) -> bool:
    """Whether a path from `_program` starts with a drive and has no part in its short form."""
    return bool(re.match(r"[a-z]:\\", path)) and not re.search(r"~\d", path)


def _same_program(rule: str, owner: str) -> bool | None:
    """Whether two paths from `_program` name one file. None: cannot be told.

    Windows sometimes gives the short form of a path (c:\\progra~1\\...) or one
    that does not start with a drive. Such a path is not simply another file.
    """
    if rule == owner:
        return True
    if _is_full_path(rule) and _is_full_path(owner):
        return False
    one, two = (p.rsplit("\\", 1)[-1] for p in (rule, owner))
    if one == two:
        return None
    for short, other in ((one, two), (two, one)):
        found = re.match(r"([^~]+)~\d", short)
        if found and re.sub(r"[ .]", "", other).startswith(found[1]):
            return None
    return False


def _what_rules_let_in(snap: dict, control: frozenset[int] | set[int]) -> dict[str, dict]:
    """The Allow rules by what they open: one entry for a program or a port, however many rules it has.

    `serious`: a program that is not where only administrators put programs, a port for remote control or file
    access, a port for whatever program takes it, or very many at once. A rule with neither program nor port on
    Public is told by _wide_rules.
    """
    found: dict[tuple, dict] = {}
    wide = {r.get("name") for r in snap.get("firewallWideAllows") or [] if isinstance(r, dict) and r.get("name")}
    for key, udp in ((k, u) for k in ("firewallAllowPorts", "firewallAllowPrograms", "firewallAllowOther")
                     for u in (False, True)):
        for r in snap.get(_UDP_RULES[key] if udp else key) or []:
            if r.get("owned") and r.get("forApp") is not False:
                continue                            # for one app of the store: Windows makes those itself
            door = _door(r, snap, control, key == "firewallAllowPrograms" or _every_port(r), r.get("name") in wide)
            if door is None:
                continue
            both = found.setdefault(door["mark"], door)
            both["on"] = [p for p in _PROFILES if p in {*both["on"], *door["on"]}]
            both["over"] |= {"UDP" if udp else "TCP"}
    named = {_door_key(door["mark"], door["over"]): door for door in found.values()}
    for key, door in list(named.items()):       # often there is one rule for work and another for home: one opening
        at_home = [k for k in _wider(door) if k in named and named[k]["mark"][1:3] == (False, True)]
        if door["mark"][1:3] == (False, False) and at_home:
            named[at_home[0]]["on"] = [p for p in _PROFILES if p in {*named[at_home[0]]["on"], *door["on"]}]
            del named[key]
    return named


_PROFILES = ("Domain", "Private", "Public")
_WIDE = 1000                    # a rule for more ports than this is about none of them
# Programs of Windows that do what somebody else hands them. A rule for one lets in whoever does.
_FOR_OTHERS = frozenset({"bash", "cmd", "conhost", "cscript", "dllhost", "forfiles", "hh", "installutil", "msbuild",
                         "mshta", "msiexec", "powershell", "powershell_ise", "regasm", "regsvcs", "regsvr32",
                         "rundll32", "wmic", "wscript", "wsl"})
# Who holds the connection of a one-shot remote shell: one of those, or a tool that ties a shell to a port.
_SHELLS = _FOR_OTHERS | {"nc", "nc64", "ncat", "netcat", "powercat", "pwsh", "socat"}


_SIGNED_IN_TO = frozenset({"termservice", "lanmanserver", "winrm", "sshd"})
# What is named first, where there is no room for all
_DOORS_FIRST = ("everything", "remote control", "many ports", "program", "port")


def _door_key(mark: tuple[str, bool, bool, str], over: set[str]) -> str:
    what, public, home, limit = mark
    return what + "p" * public + "h" * home + limit + "-" + "".join(sorted(p[0].lower() for p in over))


def _wider(door: dict) -> list[str]:
    """The keys of what lets in all that this one does, and more: who is known to have that has not become wider."""
    what, public, home, limit = door["mark"]
    keys = {_door_key((what, p, h, r), {*door["over"], more})
            for p in {public, True} for h in {home, True} for r in {limit, ""} for more in ("TCP", "UDP")}
    return sorted(keys - {_door_key(door["mark"], door["over"])})


def _without_versions(path: str) -> str:
    """A program's path without the numbers in its folders, as many have a new folder for each version. The name of
    the file stays: whoever chooses that may choose any."""
    folder, _, file = path.lower().rpartition("\\")
    return re.sub(r"\d+(?:\.\d+)*", "#", folder) + "\\" + file


def _door(rule: dict, snap: dict, control: frozenset[int] | set[int], every: bool, told: bool) -> dict | None:
    """What one rule opens. None: nothing that can be named, or _wide_rules tells it (`told`)."""
    path, service = str(rule.get("program") or "").strip().strip('"'), core.one_service(rule.get("service"))
    path = ntpath.normpath(path) if path else ""                    # ".." can lead out of a folder again
    proc, folder = ("System", "windows") if path.lower() == "system" else etw.describe(path)
    public, home = _on_profile(rule, "Public"), _on_profile(rule, "Private")
    restricted, who = remote_scope(rule, snap)
    lo, hi = (0, 65535) if every else (rule.get("lo"), rule.get("hi"))
    ports, wide, known = "any port" if every else f"port {lo}" if lo == hi else f"the ports {lo} to {hi}", every, ""
    if isinstance(lo, int) and isinstance(hi, int):
        wide = hi - lo >= _WIDE
        inside = [p for p in (3389, 445, 5985, 22, *sorted(control)) if p in control and lo <= p <= hi]
        known = (SENSITIVE_PORTS.get(inside[0]) or "remote control") if inside else ""
    keyword, anybody = clean_text(rule.get("keyword") or "", 20), not path and not service
    named = (f"the Windows service {clean_text(service, 40)}" if service else clean_text(proc, 60) if path
             else "any program")
    opens, note = "port", ""
    if path and folder != "windows":                # the program is let in; which port it takes is its own choice
        own, opens = path.lower() if folder == "program files" else _without_versions(path), "program"
        what = clean_text(proc, 60) + {"user-writable folder": " (in a folder where any program can put files)",
                                       "another folder": " (outside the Program Files folder)"}.get(folder, "")
        serious, note = folder != "program files", novelty.LOOSE if folder == "user-writable folder" else ""
        if known and not wide:                      # but here the rule names it
            own, what, serious = f"{own}|{lo}-{hi}", f"{what} at {ports}: {known}", True
    elif keyword:                                   # ports that Windows chooses when it runs
        own, what = f"{path.lower()}|{service}|{keyword.lower()}", f"{named} at the ports that Windows calls {keyword}"
        serious = keyword.upper().startswith("RPC")
        if serious:
            note = "Other machines manage Windows over those: its services, tasks and printers. "
    elif not isinstance(lo, int) or not isinstance(hi, int) or (every and public and anybody and told):
        return None
    else:
        own = f"{path.lower()}|{service}|{lo}-{hi}"
        # All that Windows has to offer, or a service that is there for others to sign in to
        whole = every and (service.lower() in _SIGNED_IN_TO if service else proc.lower() in ("system", "svchost"))
        serious = bool(known and not wide) or (wide and not every) or whole
        opens = ("everything" if every and anybody else "many ports" if wide else "remote control" if known else "port")
        what = (f"{known} ({ports})" if known and not wide else f"{named} ({ports})" if service
                else f"{named} at {ports}" + (f", {known} among them" if known and not every else ""))
        if whole and proc == "System":
            note = ("Windows itself listens there, among others for file sharing. It makes one such rule on its own, "
                    "for wireless displays. ")
    if opens != "program" and anybody:
        serious = True
        note = note or (f"The rule names {'an account and ' * bool(rule.get('owned'))}no program, so any one "
                        f"{'of that account' if rule.get('owned') else 'that runs here'} can take connections there. ")
    elif opens != "program" and not service and proc.lower() in _FOR_OTHERS:
        serious, note = True, f"{named} does what other programs and files hand it, so any of them is let in. "
    # An address limit counts by what it names, also where that is a word of Windows (LocalSubnet) that lets in a
    # whole network: without the limit it is everybody. ZeroTier's own networks are known only while it runs, so
    # whether they are among them says something about now, and not about the rule. How many strangers are too many
    # is no part of it either: that has changed once, and a rule known from before is not a new one.
    limit = "r" + _short(",".join(sorted({str(a).strip().lower() for a in rule.get("remoteAddresses") or []})))[:8] \
        if _scope_kind(rule, {})[0] not in ("any", "most") else ""
    return {"mark": (_short(own), public, home, limit), "what": what, "opens": opens, "serious": serious, "note": note,
            "loose": folder == "user-writable folder" and opens == "program",
            "where": (", also on public networks" if public else " on home and work networks" if home else
                      " on work networks (a domain) only"),
            "on": [p for p in _PROFILES if _on_profile(rule, p)], "restricted": restricted, "who": who, "over": set(),
            "rule": _rule_name(rule), "name": rule.get("name") if isinstance(rule.get("name"), str) else None,
            "port": lo if lo == hi and not keyword else None, "proc": clean_text(proc, 48) if path else None}


def _short(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()[:12]


def _rule_name(rule: dict) -> str:
    return clean_text(rule.get("rule") or "unnamed rule", 80)


def own_files(listener: dict | None) -> list[str]:
    """The file of a program that listens: what Windows itself says it is ("image"), and what the collector says,
    which is what the program has in its own memory (see novelty.files_of). A rule for either may let it in."""
    said = [(listener or {}).get(key) for key in ("image", "path")]
    return list(dict.fromkeys(_program(file) for file in said if file and isinstance(file, str))) or [""]


def _profile_verdict(port: int, profile: str, snap: dict, listener: dict | None,
                     by: list | None = None) -> tuple[str | None, list[str]]:
    """What the allow rules on one profile say about one listener.

    Returns (why it is open, or None; reasons it cannot be called closed).
    `by` gets the Name of the rule that opens it, or None where the collector
    had no name: several rules can have the same display name.
    """
    names: dict[str, object] = {}
    found = [_verdict_for(port, profile, snap, owner, names) for owner in own_files(listener)]
    hit = next((why for why, _ in found if why), None)
    if hit and by is not None:
        name = names.get(hit)
        by.append(name if name and isinstance(name, str) else None)
    return hit, list(dict.fromkeys(text for _, more in found for text in more))


def _verdict_for(port: int, profile: str, snap: dict, owner: str,
                 names: dict[str, object]) -> tuple[str | None, list[str]]:
    """The same for one listener whose program is `owner`, a path from `_program` ("" where it is not known).

    A rule can admit traffic by port, by program, or by a keyword Windows
    resolves at run time. Only the first can be matched to a listener with
    certainty; the others are matched when the program that owns the listener
    is known and otherwise leave the answer open, never "blocked".
    `names` gets the Name of the rule behind each reason why it is open.
    """
    doubts: list[str] = []
    narrow: str | None = None       # open, but only to certain addresses: another rule may open it to all

    def doubt(text: str) -> None:
        if text not in doubts:
            doubts.append(text)

    for r in snap.get("firewallAllowPorts") or []:
        if not (_covers_port(r, port) and _on_profile(r, profile)):
            continue
        program = _program(r.get("program"))
        label = f'{profile}: allowed by "{r.get("rule") or "unnamed rule"}"'
        if r.get("owned"):
            # confined to one Store app or one user's processes
            if r.get("forApp") is False:
                if not (program and owner) or _same_program(program, owner) is not False:
                    doubt(f'the rule "{_rule_name(r)}" opens this port for the programs of one account, and whose '
                          "the program is that owns the listener is not known")
            elif not owner or "\\windowsapps\\" in owner:
                doubt(f'the rule "{_rule_name(r)}" opens this port for one app, and the '
                      "program that owns the listener could not be matched to it")
            continue
        if program and not (owner and _same_program(program, owner)):
            if not owner or _same_program(program, owner) is None:
                doubt(f'the rule "{_rule_name(r)}" opens this port for one program, and the '
                      "program that owns the listener could not be identified")
            continue
        if not program and core.one_service(r.get("service")) and _every_port(r):
            # A rule for one service that names a port is taken for the one
            # that owns it. One that names nothing else says nothing about it.
            doubt(f'the rule "{_rule_name(r)}" opens every port for one Windows service, and '
                  "Windows does not say which service owns the listener")
            continue
        restricted, who = remote_scope(r, snap)
        why = f"{label} ({who})" if restricted else label
        names.setdefault(why, r.get("name"))
        if not restricted:
            return why, doubts
        narrow = narrow or why

    for r in snap.get("firewallAllowPrograms") or []:
        if not _on_profile(r, profile):
            continue
        program = _program(r.get("program"))
        if not owner:
            doubt("rules on this profile allow whole programs, and the program that owns "
                  "the listener could not be identified")
        elif _same_program(program, owner) is None:
            doubt(f'the rule "{_rule_name(r)}" may be for the program that owns the listener; '
                  "Windows gave their paths in different forms")
        elif program == owner:
            # svchost hosts many services, and a rule for it can admit one of
            # them. Any other program is the service that its rule names.
            if owner.endswith("\\svchost.exe") and (r.get("service") is None or core.one_service(r["service"])):
                doubt(f'the rule "{_rule_name(r)}" allows one Windows service, and Windows '
                      "does not say which service owns the listener")
                continue
            restricted, who = remote_scope(r, snap)
            label = f'{profile}: "{_rule_name(r)}" allows the program that owns the listener'
            why = f"{label} ({who})" if restricted else label
            names.setdefault(why, r.get("name"))
            if not restricted:
                return why, doubts
            narrow = narrow or why

    if profile in (snap.get("firewallOwnedProfiles") or []) and (
            not owner or "\\windowsapps\\" in owner):
        # any-port rules confined to one Store app or user: they open nothing
        # for an ordinary program, and cannot be matched to an unknown one
        doubt("rules on this profile open every port for single apps, and the program that "
              "owns the listener could not be told apart from them")

    for r in snap.get("firewallAllowOther") or []:
        if not _on_profile(r, profile):
            continue
        program = _program(r.get("program"))
        if program and owner and _same_program(program, owner) is False:
            continue
        doubt(f'the rule "{_rule_name(r)}" opens ports chosen at run time '
              f'({clean_text(r.get("keyword") or "keyword", 24)})')

    for r in snap.get("firewallUnclassified") or []:
        if _on_profile(r, profile):
            doubt(f'the rule "{_rule_name(r)}" could not be read')
    return narrow, doubts


# Where the collector keeps the rules for UDP, under the names the checks
# below read the TCP ones from.
_UDP_RULES = {"firewallAllowPorts": "firewallUdpAllowPorts",
              "firewallAllowPrograms": "firewallUdpAllowPrograms",
              "firewallAllowOther": "firewallUdpAllowOther",
              "firewallOwnedProfiles": "firewallUdpOwnedProfiles"}


def firewall_owner(snap: dict) -> dict | None:
    """The other product that has taken over the firewall, if one has.

    Windows Firewall then still says it is on and lists its rules, but applies
    none of them. Returns {"name", "state"}; state is "on", "off", "snoozed",
    "expired" or "unknown". With several, one that is on speaks for the rest.
    """
    owners = []
    for row in snap.get("firewallOwners") or []:
        state = str(row.get("state") or "").lower()
        # no quotes in the name: findings quote rule names, and are read back
        name = clean_text(str(row.get("name") or "").replace('"', "'"), 60).strip()
        owners.append({"name": name or "another program",
                       "state": state if state in ("on", "off", "snoozed", "expired") else "unknown"})
    order = {"on": 0, "unknown": 1}
    return min(owners, key=lambda o: order.get(o["state"], 2)) if owners else None


def firewall_services_down(snap: dict) -> list[str]:
    """Which of the services Windows Firewall needs are known not to be running."""
    services = snap.get("firewallServices")
    if not isinstance(services, dict):
        return []
    return [name for name in ("mpssvc", "BFE")
            if services.get(name) and str(services[name]).lower() != "running"]


def port_reachable(port: int, profiles: set[str], snap: dict,
                   listener: dict | None = None, proto: str = "tcp", by: list | None = None) -> tuple[str, str]:
    """Would a peer get through to `port`? See _windows_verdict for the rules, and _profile_verdict for `by`.

    Windows Firewall's rules only settle it while Windows Firewall is the one
    filtering. When another product has taken over, nothing can be called
    blocked; "open" stays (the less safe answer) and says who decides.
    """
    status, why = _windows_verdict(port, profiles, snap, listener, proto, by)
    owner = firewall_owner(snap)
    if owner:
        if status == "open":
            return "open", (f"{why}; {owner['name']} has taken over the firewall and may "
                            "decide otherwise")
        return "unknown", (f"{owner['name']} has taken over the firewall, so Windows "
                           "Firewall's rules do not decide")
    if status != "open" and proto in ("tcp", "udp") and firewall_services_down(snap):
        return "open", "the Windows Firewall service is not running"
    if status == "blocked" and snap.get("firewallOwnersRead") is False:
        return "unknown", (f"Windows Firewall {why}, but Windows did not say whether another "
                           "product has taken over the firewall")
    return status, why


def lets_all_in(profile: dict) -> bool:
    """Is this profile on, but set to allow whatever no rule blocks?

    "Block all incoming" (allowRules False) wins over that setting.
    """
    action = str(profile.get("effectiveInbound") or profile.get("inbound") or "").lower()
    return (bool(profile.get("enabled")) and profile.get("allowRules") is not False
            and action.startswith("allow"))


def blocking_all(snap: dict) -> set[str]:
    """The profiles set to "block all incoming", where no Allow rule applies."""
    return {str(p.get("profile")) for p in snap.get("firewall") or []
            if p.get("enabled") and p.get("allowRules") is False}


def adapters_left_out(profile: dict) -> list[str]:
    """Network adapters this profile's firewall is switched off for.

    No quotes in the names: reasons quote rule names, and are read back.
    """
    return [clean_text(str(a).replace('"', "'"), 60)
            for a in profile.get("disabledInterfaces") or [] if str(a).strip()]


def _windows_verdict(port: int, profiles: set[str], snap: dict,
                     listener: dict | None, proto: str, by: list | None = None) -> tuple[str, str]:
    """What Windows Firewall's own settings and rules say about `port`.

    A socket bound to a ZeroTier address is not an exposure on its own: the
    firewall still decides. Returns one of "open", "blocked" or "unknown" with
    a human-readable reason. Anything we cannot verify stays "unknown" rather
    than being asserted either way: "blocked" is only said when every enabled
    allow rule on the profile was read and none of them can apply.
    `proto` is "tcp" or "udp"; the rules for each are read separately.
    """
    if proto == "udp":
        snap = dict(snap, **{tcp: snap.get(udp) or [] for tcp, udp in _UDP_RULES.items()})
    elif proto != "tcp":
        return "unknown", f"the firewall check does not cover {clean_text(proto, 8)}"
    fw = {p.get("profile"): p for p in (snap.get("firewall") or [])}
    if not fw or not profiles:
        return "unknown", "the firewall state could not be read"

    open_on = []
    doubts: list[str] = []
    unread: list[str] = []      # not known for these; one that is surely open counts all the same
    rules_matter = False
    for name in sorted(profiles):
        prof = fw.get(name)
        if prof is None:
            unread.append(f"the {name} profile could not be read")
            continue
        if not prof.get("enabled"):
            open_on.append(f"{name}: firewall off")
            continue
        left_out = adapters_left_out(prof)
        if left_out:
            # which adapter a peer would come in by is not known here
            doubts.append(f"the firewall is switched off for {', '.join(left_out[:3])}")
        if prof.get("allowRules") is False:
            continue        # "block all incoming": no rule lets anything in
        rules_matter = True
        action = str(prof.get("effectiveInbound") or prof.get("inbound") or "").lower()
        if action.startswith("allow"):
            open_on.append(f"{name}: inbound allowed by default")
            continue
        if not action.startswith("block"):
            unread.append(f"the {name} profile reports inbound policy '{action or 'unset'}'")
            continue
        hit, why_not = _profile_verdict(port, name, snap, listener, by)
        if hit:
            open_on.append(hit)
        doubts.extend(d for d in why_not if d not in doubts)
    if open_on:
        return "open", "; ".join(open_on)
    if unread:
        return "unknown", "; ".join(unread)

    where = "/".join(sorted(profiles))
    if rules_matter and not snap.get("firewallRulesScanned"):
        # every profile blocks by default, but without elevation we cannot rule
        # out a per-port exception - say so instead of guessing
        return "unknown", (f"the {where} profile blocks inbound by default, but rule-level "
                           f"exceptions need an elevated collector to verify")
    if doubts:
        return "unknown", (f"the {where} profile blocks inbound by default, but "
                           + "; ".join(doubts[:3]) + ("; …" if len(doubts) > 3 else ""))
    return "blocked", f"blocks inbound on the {where} profile"


# ----------------------------------------------------------------- connections
class Listeners:
    """Where programs on this PC take connections, now and a moment ago.

    The address counts, not only the port. A program that listens on 127.0.0.1
    is reached by nobody else, and Windows gives the same number to a browser
    for a connection it opens. Taken for the same port, the web servers this
    PC talks to look like strangers trying one port after another.
    """

    def __init__(self, snap: dict, earlier: dict[tuple[str, int], tuple[float, object]] | None = None):
        self.now: dict[tuple[str, int], object] = {}        # address and port -> the program's number
        for c in snap.get("tcp") or []:
            port = c.get("lport")
            if c.get("state") == "Listen" and isinstance(port, int) and not isinstance(port, bool):
                self.now[(norm_ip(c.get("local")) or "::", port)] = c.get("pid")
        self._earlier = {k: pid for k, (_, pid) in (earlier or {}).items() if k not in self.now}

    def take(self, conn: dict, dynamic_start: int) -> bool:
        """Whether this connection came in at one of them; Windows picks another port for one opened here."""
        local, port = norm_ip(conn.get("local")), conn.get("lport")
        if not isinstance(port, int):
            return False
        places = [(local, port), ("::", port)] + ([] if ":" in local else [("0.0.0.0", port)])
        if any(place in self.now for place in places):
            return True
        # A temporary port that is free again soon belongs to another program's own connection.
        return any(place in self._earlier and (port < dynamic_start or conn.get("pid") is None
                                               or self._earlier[place] in (None, conn.get("pid")))
                   for place in places)


def dynamic_port_start(snap: dict) -> int:
    """The first temporary local port Windows hands out on this PC."""
    value = snap.get("dynamicPortStart")
    if isinstance(value, int) and not isinstance(value, bool) and 1024 <= value <= 65535:
        return value
    return DYNAMIC_PORT_START


def classify_connection(conn: dict, listening: Listeners, classes: dict[str, dict],
                        dynamic_start: int = DYNAMIC_PORT_START) -> dict:
    """Which door a live connection used, and who opened it.

    `via` is the class of the local address (see vpn.interface_classes):
    "zt", "vpn", "lan", "virtual" or "other". `direction` is "inbound" when
    a program here listens at that address and port. `unlistened` marks the one case
    that is inbound without a listener: over ZeroTier or a VPN, a local port
    below the temporary range. Windows never picks such a local port for a
    connection it opens, so something here accepted that connection and then
    stopped listening - what a one-shot bind shell does. The remote port is the
    other side's to choose, so it decides nothing, with one exception: facing
    a service port, a program here may have asked for a low port itself. That
    is `unsure`. Some programs also call out from the very port they listen on
    (programs that share files with strangers do): facing a service port that
    is `either`. It stays inbound, for whoever comes in can choose such a port
    to look like a server.
    """
    local = norm_ip(conn.get("local"))
    known = classes.get(local)
    via = known["class"] if known else ("zt" if conn.get("onZt") else "other")
    if via == "virtual" and _is_public(norm_ip(conn.get("remote"))):
        via = "lan"                     # the owner's own virtual machines are not on the internet
    lport, rport = conn.get("lport"), conn.get("rport")
    inbound = listening.take(conn, dynamic_start)
    low = (not inbound and via in ("zt", "vpn")
           and isinstance(lport, int) and isinstance(rport, int) and 0 < lport < dynamic_start)
    service = isinstance(rport, int) and (rport < 1024 or rport in SENSITIVE_PORTS)
    unlistened = low and not service
    return {"via": via, "product": known.get("product") if known else None,
            "direction": "inbound" if (inbound or unlistened) else "outbound",
            "unlistened": unlistened, "unsure": low and service, "either": inbound and service}


def _visitors(rows: list[dict]) -> set[tuple[str, int]]:
    return {(norm_ip(c.get("remote")), c["lport"]) for c in rows
            if isinstance(c.get("lport"), int) and c.get("protocol") != "udp"}


def _maybe_called(proc: str, rport: int) -> str:
    who = "a program here" if proc == "?" else proc
    return (f". The other side uses port {rport}, which is one for servers. Whoever comes in can choose such a port "
            f"to look like one, but it may also be that {who} opened this connection itself, from the port it "
            "listens on")


def _is_public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def is_live(conn: dict) -> bool:
    """Whether a program here can still send or receive over this connection.

    When the other side closes only its sending half, Windows calls the
    connection CloseWait for as long as the program keeps it open, and data
    can go on flowing out. Rows no program owns any more are leftovers.
    """
    state = conn.get("state")
    if state == "Established":
        return True
    return (state in ("CloseWait", "FinWait1", "FinWait2") and bool(conn.get("pid"))
            and _is_address(norm_ip(conn.get("remote"))))


# ------------------------------------------------- trusted accounts' addresses
# Held while the file below is read and written again: by a pass, and when the
# owner trusts an account.
SOURCES_LOCK = threading.RLock()


def _nameless(logon: dict) -> bool:
    """Whether a session was opened without an account (ANONYMOUS LOGON). The collector
    goes by the number Windows has for that, because the name is translated."""
    told = logon.get("nameless")
    return told if isinstance(told, bool) else clean_text(logon.get("user") or "", 64).upper() == "ANONYMOUS LOGON"


SESSION = "session"             # the type of a row made from Remote Desktop's own log


def _sessions(snap: dict) -> list[dict]:
    """What the log of Remote Desktop says of sessions that began or were taken up again, as rows of sign-ins.

    Going back to a session is an unlock in the Security log. Coming through a tunnel
    it can look the same there as one at the keyboard: this PC's own address and port 0.
    This log keeps them apart: it has a word (LOCAL) for this PC's own screen, and else an address."""
    return [{"id": row.get("id"), "time": row.get("time"), "logonType": SESSION, "srcIp": row.get("address"),
             "nameless": False, "user": clean_text(row.get("user") or "", 160).rpartition("\\")[2]}
            for row in snap.get("rdpEvents") or [] if row.get("kind") in ("logon", "reconnect")]


def _through_a_tunnel(logon: dict, ltype: str, ctx: _Context) -> bool:
    """Whether a sign-in came over Remote Desktop, and from this PC itself."""
    if ltype == SESSION:
        return ctx.from_here(logon) or norm_ip(logon.get("srcIp")) in ("::", "0.0.0.0")     # written for forwarders
    port = clean_text(logon.get("srcPort"), 8)          # at the keyboard there is none
    return ctx.from_here(logon) and (
        ltype in DESKTOP_LOGON_TYPES or (ltype in KEYBOARD_LOGON_TYPES and port.isdecimal() and int(port) > 0))


KEYED = "key"                   # the type of a sign-in by an SSH server that gave Windows no password


def _by_key(logon: dict) -> bool:
    """Whether an SSH server here signed somebody in by itself, as it does once it has checked a key."""
    return (clean_text(logon.get("logonType"), 8) in ("3", "4") and logon.get("remoteCaller") is not True
            and norm_ip(logon.get("srcIp")) in ("", "-")
            and _by_program(clean_text(logon.get("process") or "", 48)) == "SSH")


def _sign_in_place(logon: dict, ctx: _Context) -> str | None:
    """Where a sign-in came from: an address, "tunnel", "local:" and a program, or
    "unrecorded". None if it is nothing to report."""
    src = norm_ip(logon.get("srcIp"))
    ltype = clean_text(logon.get("logonType"), 8)
    upper = clean_text(logon.get("user") or "", 64).upper()
    if ltype == SESSION:        # for this PC's own screen it has a word there and no address
        return "tunnel" if _through_a_tunnel(logon, ltype, ctx) else clean_text(src, 64) if _is_address(src) else None
    if _nameless(logon):
        # Windows does that by itself with every neighbour whose shared folders it looks for
        return (clean_text(src, 64) if _is_address(src) and not ctx.from_here(logon)
                and not ctx.at_home(src, event_epoch(logon.get("time"))) else None)
    if upper == "SYSTEM":
        return None             # a built-in identity, from anywhere
    if src and src != "-":
        if ctx.from_here(logon):
            # else this PC talking to itself, or somebody at its keyboard: not remote
            return "tunnel" if _through_a_tunnel(logon, ltype, ctx) else None
        return clean_text(src, 64)
    # No address. This PC's own machine account and the window
    # manager's accounts sign in this way all day.
    if upper == ctx.machine_account or _WINDOW_MANAGER.fullmatch(upper):
        return None
    if ltype == "8" or _by_key(logon):
        return "local:" + (clean_text(logon.get("process") or "", 48) or "an unnamed program")
    return "unrecorded" if ltype == "3" and logon.get("remoteCaller") is True else None


def _without_address(place: str) -> bool:
    """Whether Windows kept no address of a sign-in there: it can have come from any machine."""
    return place == "unrecorded" or place.startswith("local:")


def remember_sources(account: str, snap: dict) -> None:
    """The owner has just trusted `account`: where it signed in from is known.

    That is what the page showed: the sign-ins of the last 24 hours, also those
    without an address, and the file shares open now. Of those without an
    address only the ones that were there; the next can come from anybody.
    """
    ctx = _Context(snap)
    account = account.lower()
    ctx.known.begin(account)
    for logon in snap.get("netLogons") or []:
        place, user = _sign_in_place(logon, ctx), clean_text(logon.get("user") or "", 64)
        if place and _without_address(place):
            if user.lower() == account:
                ctx.known.cover(account, place, event_epoch(logon.get("time")) or 0.0)
        elif place:
            ctx.at(user, place)
    for source in sorted(ctx.present.get(account, set()))[: KnownSources.MAX_PER_ACCOUNT]:
        ctx.known.learn(account, source)
    ctx.known.save(ctx.allow_users)


def not_yours(account: str, source: str, confirmed: bool = False) -> bool | None:
    """The owner says that an address is not theirs, or took back that it is. Known it stays, so it must not be a
    quiet one. Whether it was one until now, or None if that could not be read or written down."""
    known, account = KnownSources(), account.lower()
    if not known.readable:
        return None
    quiet = known.quiet(account, source)
    if not (quiet or confirmed):
        return False
    known.doubt(account, source)
    return quiet if known.save({*known.accounts}) else None


class KnownSources:
    """Where each trusted account has signed in from before.

    Trusting an account used to silence it from every address, so a stolen
    password for a trusted account was the quietest way in. Trust now covers
    the addresses the account has already used; a sign-in from a new one is
    reported, and again each day that it is used, until the owner says that it is
    theirs. Otherwise one hour in which nobody looked would make a thief's
    address a quiet one. The trusted list itself keeps its format - this is a
    separate file beside it.

    Remembered means quiet, no more. Whether such an address may be blocked is
    not decided by this file: only one the owner confirmed (`own` in the
    trusted list) is safe from that, or one sign-in with a stolen password
    would protect the thief.
    """

    MAX_PER_ACCOUNT = 64

    def __init__(self, own: list[str] | tuple = (), last: KnownSources | None = None) -> None:
        """`own` is the owner's confirmed "account|address" list, `last` what was known before."""
        self.path = core.DATA / "trusted_sources.json"
        self.own = {(account.lower(), ip) for account, _, ip in (entry.rpartition("|") for entry in own)}
        self._dirty = False
        self._unsure: set[tuple[str, str]] = set()      # came by itself, and the owner did not say yet whose it is
        found = self._read()
        # A file that is busy or damaged is not an empty one. Taking it for one
        # would make every address of the last day a known one, and save that.
        self.readable = found is not None
        if found is None and last:
            found, self._unsure = {k: list(v) for k, v in last.accounts.items()}, set(last._unsure)
        self.accounts: dict[str, list[str]] = found or {}
        # Until when a place without an address is known (see cover): a time still to come was written while the
        # clock was wrong, and would keep every sign-in there quiet until then.
        latest = time.time() + 1
        for account, sources in self.accounts.items():
            kept = [s for s, until in ((s, s.rpartition("@")[2]) for s in sources)
                    if not (until.isdecimal() and float(until) > latest)]
            if len(kept) != len(sources):
                self.accounts[account], self._dirty = kept, True

    def _read(self) -> dict[str, list[str]] | None:
        for wait in (0.05, 0.2, 0.0):
            try:
                loaded = plain.loads(statefile.read_text(self.path))
                found = loaded.get("accounts") if isinstance(loaded, dict) else None
                if not isinstance(found, dict) or not all(isinstance(v, list) for v in found.values()):
                    raise ValueError("not a list of accounts")
                core._storage("cannot read the trusted-addresses file", None)
                rows = loaded.get("unconfirmed")
                self._unsure = {(row[0], row[1]) for row in rows if isinstance(row, list) and len(row) == 2
                                and all(isinstance(part, str) for part in row)} if isinstance(rows, list) else set()
                return {k: [s for s in v if isinstance(s, str)] for k, v in found.items()}
            except FileNotFoundError:
                core._storage("cannot read the trusted-addresses file", None)
                return {}
            except ValueError:
                core._storage("cannot read the trusted-addresses file", OSError(f"{self.path} is damaged; delete it"))
                return None
            except OSError as exc:
                core._storage("cannot read the trusted-addresses file", exc)
                time.sleep(wait)                # held for a moment by a scanner or a backup, say
        return None

    def known(self, account: str, source: str) -> bool:
        """Has `account` used `source` before?

        An account without an entry has used none that is known of: it was
        trusted by name before it ever signed in, or the file was lost. Taking
        the sign-in in front of us as known would let a stolen password in
        without a word.
        """
        return (account, source) in self.own or source in self.accounts.get(account, ())

    def unsure(self, account: str, source: str) -> bool:
        """It came by itself, and the owner did not confirm it."""
        return (account, source) in self._unsure and (account, source) not in self.own

    def quiet(self, account: str, source: str) -> bool:
        """It was there when the account was trusted, so it is not told, and the owner did not confirm it."""
        return (source in self.accounts.get(account, ()) and (account, source) not in self._unsure
                and (account, source) not in self.own)

    def begin(self, account: str) -> None:
        """It is trusted anew: what was quiet under the trust before is not. Only then: `save` forgets it, but the trust
        can come back before that."""
        self.accounts[account], self._dirty = [], True
        self._unsure = {row for row in self._unsure if row[0] != account}

    def met(self, account: str, source: str) -> None:
        """A sign-in from an address that is new for this account. Known from now on, and not quiet."""
        if not self.known(account, source):
            self.doubt(account, source)

    def doubt(self, account: str, source: str) -> None:
        self.learn(account, source)
        if (account, source) not in self._unsure:
            self._unsure.add((account, source))
            self._dirty = True

    def learn(self, account: str, source: str) -> None:
        sources = self.accounts.setdefault(account, [])
        if source in sources:
            return
        sources.append(source)
        while len(sources) > self.MAX_PER_ACCOUNT:      # new ones never push out a confirmed one, or one that is
            open_ones = [s for s in sources if (account, s) not in self.own]                 # known for longer
            sources.remove(next((s for s in open_ones if (account, s) in self._unsure), (open_ones or sources)[0]))
        self._dirty = True

    def covered(self, account: str, place: str) -> float:
        """Until when the owner knows the sign-ins at a place without an address."""
        times = [until for there, _, until in (s.rpartition("@") for s in self.accounts.get(account, ()))
                 if there == place and until.isdecimal()]
        return max(map(float, times), default=0.0)

    def cover(self, account: str, place: str, until: float) -> None:
        if until > time.time() or until <= self.covered(account, place):        # still to come: from a wrong clock
            return
        self.accounts[account] = [s for s in self.accounts.get(account, []) if s.rpartition("@")[0] != place]
        self.learn(account, f"{place}@{int(until) + 1}")

    def save(self, trusted: set[str]) -> bool:
        """Write changes; forget accounts that are no longer trusted. Whether the file now says what is known here."""
        if not self.readable:
            return False
        for account in [a for a in self.accounts if a not in trusted]:
            del self.accounts[account]
            self._dirty = True
        unsure = sorted([account, source] for account, source in self._unsure
                        if source in self.accounts.get(account, ()))
        if len(unsure) != len(self._unsure):
            self._unsure, self._dirty = {(account, source) for account, source in unsure}, True
        if not self._dirty:
            return True
        try:
            core._atomic_write(self.path, json.dumps({"accounts": self.accounts, "unconfirmed": unsure}, indent=2))
            core._storage("cannot write the trusted-addresses file", None)
            return True
        except OSError as exc:
            core._storage("cannot write the trusted-addresses file", exc)
            return False


class OwnBefore:
    """The addresses this PC had, each with the newest sign-in event it caused under it, and which of them were in a
    public network when.

    The Security log is read a day back and names the address this PC had then.
    Once it has another one, its own attempts at its own services would look
    like another machine's. This is kept in a file because a laptop is usually
    off on the way. What is newer than that event is not taken for this PC's:
    another machine may have the address by now.

    A neighbour in a public network is a stranger, one at home is not, and both may have the same
    address. So what the log says of last night at home is not judged by the cafe of this morning.
    """

    KEPT = 2 * 86400.0          # longer than the log is read back
    MOVES = 500                 # a card that goes on and off all day
    SAVE_EVERY = 600.0          # when it looked last, for the next start. An early time only makes more of strangers

    def __init__(self) -> None:
        self.path = core.DATA / "own_addresses.json"
        self.until: dict[str, float] = {}
        self.moves: list[tuple[float, frozenset[str]]] = []     # from when on, own addresses in a public network
        self._looked = 0.0
        self._saved = 0.0
        self._written: tuple | None = None
        self._readable = False

    def look(self, snap: dict, mine: set[str]) -> dict[str, float]:
        """Learn from one pass. Returns address -> time of its newest event."""
        now = time.time()
        if not self._readable:
            found, self._readable = core.read_kept(self.path, "the addresses this PC had")
            for ip, at in (found or {}).items():
                if isinstance(at, float):
                    self.until[ip] = max(at, self.until.get(ip, at))
            if self._readable and not self.moves:
                self._moves_read((found or {}).get("public"), now)
        # A time from the future, left by a wrong clock, would count for as long
        self.until = {ip: at for ip, at in self.until.items() if 0 <= now - at < self.KEPT}
        for row in [*(snap.get("failedLogons") or []), *(snap.get("netLogons") or []), *_sessions(snap)]:
            ip, when = norm_ip(row.get("srcIp")), event_epoch(row.get("time"))
            if when is not None and ip in mine and ip not in _LOOPBACK:
                self.until[ip] = max(min(when, now), self.until.get(ip, 0.0))
        if not {"localIps", "netKinds"} & set(snap.get("errors") or {}):        # not read is no move
            kinds = {norm_ip(row.get("ip")): row.get("profile") for row in snap.get("netKinds") or []}
            self._where(frozenset(ip for ip in mine if kinds.get(ip) == "Public") if kinds else None, now)
        return self.until

    def _moves_read(self, kept: Any, now: float) -> None:
        """What the file says of the public networks. If it says nothing that can be used, nothing is known."""
        try:
            moves = [(float(at), frozenset(map(str, ips))) for at, ips in kept["moves"]]
            looked = float(kept["looked"])
        except (TypeError, KeyError, ValueError):
            return
        if all(a <= b for a, b in pairwise([*(at for at, _ in moves), looked, now])):   # not from a wrong clock
            self.moves, self._looked = moves, looked

    def _where(self, public: frozenset[str] | None, now: float) -> None:
        """This PC has these addresses in public networks: since the look before, as nobody knows it better, and at
        the first look since ever. None while it is in no network that Windows knows, where nobody comes in."""
        if self._looked > now:                  # the clock was put back
            self.moves = []
        if public is not None and (not self.moves or self.moves[-1][1] != public):
            self.moves.append((self._looked if self.moves else 0.0, public))
        while len(self.moves) > 1 and (len(self.moves) > self.MOVES or now - self.moves[1][0] >= self.KEPT):
            del self.moves[0]                   # the next one began too long ago for this one to matter
        self._looked = now

    def public_at(self, when: float | None) -> frozenset[str]:
        """This PC's own addresses in a public network at that time, or now. A move began after the look before it."""
        then = [ips for at, ips in self.moves if when is None or at < when]
        return then[-1] if then else frozenset()

    def save(self) -> None:
        state = (dict(self.until), list(self.moves))
        if self._readable and (state != self._written or not 0 <= time.time() - self._saved < self.SAVE_EVERY):
            try:
                public = {"looked": self._looked, "moves": [[at, sorted(ips)] for at, ips in self.moves]}
                core._atomic_write(self.path, json.dumps({**self.until, "public": public}))
                core._storage("cannot write the addresses this PC had", None)
                self._written, self._saved = state, time.time()
            except OSError as exc:
                core._storage("cannot write the addresses this PC had", exc)


# Short, because Windows cuts a notification off, and the question comes first.
TOOL_TOAST = ("Did somebody phone you and ask you to open it? Hang up. It lets someone else see and control this PC. "
              "To stop it, open FirewallMate on the desktop.")


def tool_ports(snap: dict, pids: list[int]) -> list[int]:
    """The ports on which these programs wait for other machines."""
    found = {c.get("lport") for c in snap.get("tcp") or []
             if c.get("state") == "Listen" and c.get("pid") in pids and not is_loopback(c.get("local"))}
    return sorted(p for p in found if isinstance(p, int))


def is_loopback(address) -> bool:
    try:
        return ipaddress.ip_address(norm_ip(address)).is_loopback
    except ValueError:
        return False


class _Context:
    """What every rule needs to know about one snapshot."""

    def __init__(self, snap: dict, last_sources: KnownSources | None = None,
                 last_allow: dict | None = None, public: OwnBefore | None = None):
        self.snap = snap
        allow = read_allowlist()
        self.allow = allow or last_allow or {}
        self.trusted_ips = {norm_ip(ip) for ip in (self.allow.get("ips") or [])}
        self.allow_ips = self.trusted_ips       # and of those the ones where trust counts now, see not_the_same()
        # addresses on ZeroTier with another device now -> when the known one was last there
        self.moved: dict[str, float] = {}
        self.allow_users = {u.lower() for u in (self.allow.get("users") or [])}
        self.ifaces = snap.get("ztInterfaces") or []
        self.zt_ips = _own_ips(self.ifaces)          # ZeroTier addresses only
        self.mine = _local_ips(snap)                 # every address this host owns
        self.was_mine: dict[str, float] = {}         # and those it had before (see OwnBefore)
        self.public = public or OwnBefore()          # which of them were in a public network when
        self._nets: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, bool, str]] | None = None
        self.host = clean_text(snap.get("host") or "", 64).upper()
        self.machine_account = self.host + "$"
        self._desktop = desktop_ports(snap)
        # port -> the service that gives control of this PC and waits there for others
        self.control: dict[int, str] = {}
        # (port, process) -> the kinds of folder the program is in that waits at a port of Windows' own chatter
        self._chatter: dict[tuple, set[str]] = {}
        for c in snap.get("tcp") or []:
            if c.get("state") == "Listen" and isinstance(c.get("lport"), int) and c["lport"] in CHATTER_PORTS:
                there = self._chatter.setdefault((c["lport"], str(c.get("pid"))), set())
                there.update(map(self._folder, novelty.files_of(c) or [""]))
            service, control = service_at(c.get("lport"), c.get("proc"), self._desktop)
            if control and service and c.get("state") == "Listen" and not is_loopback(c.get("local")):
                self.control[c["lport"]] = service
        self._zt_scope = self.ifaces + zt_routed(snap)
        # link-local neighbours seen on a ZeroTier adapter: address -> network
        self._zt_neighbours = {
            norm_ip(n.get("ip")): (n.get("nwid") or "zerotier")
            for n in (snap.get("ztNeighbors") or []) if n.get("ip")}
        self.known = KnownSources(self.allow.get("own") or [], last_sources)
        if allow is None:
            self.known.readable = False     # who is trusted is not known, so no account is forgotten
        # every address each account is signed in or connected from right now
        self.present: dict[str, set[str]] = {}
        for row in snap.get("netLogons") or []:
            self.at(clean_text(row.get("user") or "", 64), clean_text(norm_ip(row.get("srcIp")), 64))
        for row in snap.get("smbSessions") or []:
            self.at(clean_text(row.get("clientUser") or "?", 64),
                    clean_text(norm_ip(row.get("clientIp")) or "?", 64))

    def at(self, account: str, source: str) -> None:
        self.present.setdefault(account.lower(), set()).add(source)

    def not_the_same(self, moved: list[dict]) -> None:
        """At these addresses is another device than before (mesh.py). Trust was given to the one before."""
        self.moved = {}
        for row in moved:
            self.moved[row["ip"]] = min(row["until"], self.moved.get(row["ip"], row["until"]))
        self.allow_ips = self.trusted_ips - set(self.moved)

    def since_moved(self, ip: str, rows: list[dict]) -> list[dict]:
        """Those of these log rows from `ip` that are not of the device known there: from after it was last there."""
        until = self.moved.get(ip, float("inf"))
        return [r for r in rows if (event_epoch(r.get("time")) or float("inf")) > until]

    def told_of(self, ip: str, rows: list[dict]) -> list[dict]:
        """Those of these log rows from `ip` that trust in the address does not cover."""
        return self.since_moved(ip, rows) if ip in self.trusted_ips else rows

    def from_here(self, event: dict) -> bool:
        """Whether a sign-in event came from an address this PC has, or had at that time."""
        ip = norm_ip(event.get("srcIp"))
        when = event_epoch(event.get("time")) if ip in self.was_mine else None
        return ip in self.mine or (when is not None and when <= self.was_mine[ip])

    def _folder(self, path) -> str:
        """The kind of folder a listening program is in. "System" is what the collector has for Windows itself."""
        if not path:        # without administrator rights this is so for every service
            return "unknown" if self.snap.get("elevated") is True else "windows"
        return "windows" if path == "System" else etw.describe(str(path))[1]

    def chatter(self, conn: dict) -> bool:
        """Whether this is only a neighbour's Windows talking to this one: nobody reaching in."""
        port, proc = conn.get("lport"), conn.get("proc")
        if port not in CHATTER_PORTS or self.service(port, proc)[1] \
                or (self.snap.get("remotePids") or {}).get(conn.get("pid")):
            return False
        # Windows' connection events say the folder. A check knows it of the programs that listen.
        folders = {conn["folder"]} if conn.get("folder") else self._chatter.get((port, str(conn.get("pid"))), set())
        return folders == {"windows"} and is_chatter(port, proc, "windows") and self.near(norm_ip(conn.get("remote")))

    def near(self, ip: str) -> bool:
        """Whether `ip` is not on the internet: a private address, or one in a network this PC is on."""
        if not _beyond_lan(ip, self.mine):
            return True
        if self._nets is None:
            self._nets = self._networks()
        mine = {*self.mine, *self.was_mine}
        return any(ipaddress.ip_address(ip) in net for net, _, own in self._nets if own in mine)

    def own_words(self, ip: str) -> str:
        return "is this PC's own address" if ip in self.mine else "was this PC's own address then"

    def service(self, port, proc) -> tuple[str | None, bool]:
        """What somebody reaches at this port, and whether that gives control (see service_at)."""
        service, control = service_at(port, proc, self._desktop)
        if not control and port in self.control:            # handed on to another program
            return self.control[port], True
        return service, control

    def zt_network(self, ip: str) -> str | None:
        """The ZeroTier network `ip` arrives over, if it is a ZeroTier peer."""
        return self._zt_neighbours.get(ip) or _is_zt_subnet(ip, self._zt_scope)

    def zt_neighbour(self, ip: str) -> bool:
        """Whether `ip` is a ZeroTier peer and not an address on the internet. Whoever manages a network says what its
        routes lead to, and must not take addresses out of the threat lists and the patterns with that."""
        return bool(self.zt_network(ip)) and not _beyond_lan(ip, self.mine)

    def _networks(self) -> list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, bool, str]]:
        """The networks this PC is on, or was on lately, each with whether it is one of a VPN, and with the address
        that this PC has or had there."""
        classes, sizes = vpn.interface_classes(self.snap), {}
        for text in self.snap.get("localNets") or []:
            with contextlib.suppress(ValueError):
                own = ipaddress.ip_interface(text)
                sizes[str(own.ip)] = own.network.prefixlen
        nets = []
        for ip in {*self.mine, *self.was_mine, *(ip for _, ips in self.public.moves for ip in ips)}:
            # An IPv6 address is often given out alone (/128), and its neighbours are in the same /64
            size = min(sizes.get(ip, 64), 64) if ":" in ip else sizes.get(ip, 24)
            with contextlib.suppress(ValueError):
                nets.append((ipaddress.ip_network(f"{ip}/{size}", strict=False),
                             classes.get(ip, {}).get("class") in ("zt", "vpn"), ip))
        return nets

    def next_door(self, ip: str, when: float | None = None) -> str:
        """"home" or "public" for a neighbour on a network this PC is in, or was in at that time. In one that Windows
        has as public, as in a cafe, the neighbours are strangers. "" for a peer on ZeroTier or another VPN, for
        the internet, and for an address this PC cannot place."""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return ""
        if self.zt_network(ip):
            return ""
        if addr.is_loopback:
            return "home"
        if self._nets is None:
            self._nets = self._networks()
        public = self.public.public_at(when)
        if addr.is_link_local:      # it does not say which card it came in by, so any other network may be the one
            mine = {own for _, over_vpn, own in self._nets if not over_vpn}
            other = any(row.get("profile") != "Public" and norm_ip(row.get("ip")) in mine
                        for row in self.snap.get("netKinds") or [])
            return "public" if mine & public and not other else "home"
        # The smallest one counts; between two of a size, the VPN, and then the public one. A public one that this
        # PC has left has no neighbours any more.
        around = [(net.prefixlen, over_vpn, own in public) for net, over_vpn, own in self._nets
                  if addr in net and (own in self.mine or own in self.was_mine or own in public)]
        if not around or max(around)[1]:
            return ""
        return "public" if max(around)[2] else "home"

    def among_strangers_as(self, ip: str, when: float) -> set[str]:
        """The addresses that this PC had at that time in the public networks to which `ip` belongs. In another network
        it nearly always has another one. IPv6 is left out: there it has a new one every day, and nobody has `ip`
        in two networks."""
        if self._nets is None:
            self._nets = self._networks()
        there, public = ipaddress.ip_address(ip), self.public.public_at(when)
        return {own for net, _, own in self._nets if ":" not in own and own in public and there in net}

    def at_home(self, ip: str, when: float | None = None) -> bool:
        """Whether `ip` is, or was at that time, a neighbour whom this PC need not take for a stranger."""
        return self.next_door(ip, when) == "home"


# What is said when another device is behind an address on ZeroTier than before.
_ON_HOLD = ("Trust was given to the device before, so it does not count here until you say, under Trusted, that the "
            "new one is yours too. ")
_WHY_ANOTHER = ("That is so when ZeroTier was set up anew on a device, or when you gave its address to another one. "
                "If you did neither, somebody who can change your ZeroTier network may have put a device of theirs "
                "there: look for its number in the list of members where you manage that network, remove it if it is "
                "not yours, and change the password of your account there. FirewallMate cannot take a device out of a "
                "network.")

_WHY_NEW = ("If you have just added a device, or set ZeroTier up anew on one, that is it, and all is well. If not, "
            "look for the number in the list of members where you manage your network, and remove it there if it is "
            "not yours: FirewallMate can keep an address away from this PC, but cannot take a device out of a network. "
            "One that was not here for 90 days counts as new.")
_ANYBODY = "Anybody may join that network, so this is ordinary there. "
_BEFORE = "FirewallMate saw it before, but not on that network. "
_SOME_BEFORE = "FirewallMate saw some of them before, but not on the network where they are now. "
_SETTING = {"routes": "Routes", "addresses": "Addresses of this PC", "dns": "DNS servers", "domain": "DNS domain",
            "type": "Who may join", "bridge": "Bridging by this PC", "name": "Name",
            "managed": "This PC takes addresses and routes from it",
            "default": "This PC lets it carry all internet traffic",
            "global": "This PC lets it use internet addresses", "names": "This PC takes DNS servers from it"}
_SET_HERE = frozenset({"managed", "default", "global", "names"})


def _some_devices(rows: list[dict], most: int) -> str:
    more = len(rows) - most
    return ("; ".join(row["device"] + (f" ({row['ip']})" if row["ip"] else "") for row in rows[:most])
            + (f"; and {more} more" if more > 0 else ""))


def _some_names(names: list[str], most: int, nameless: bool = False) -> str:
    """Names that a caller chose, for a sentence. `nameless`: some gave none."""
    said = ["an unknown account"] * nameless + [quoted(name) for name in names]
    return ", ".join(said[:most]) + ("…" if len(said) > most else "")


def _as_said(name: str, *values: list[str]) -> list[list[str]]:
    """What somebody else can write as they like stands in quotation marks."""
    return [[quoted(v, 96) for v in found] if name in ("name", "domain") else found for found in values]


def _before_and_now(before: list[str], now: list[str]) -> str:
    def some(values: list[str]) -> str:
        return ", ".join(values[:8]) + (f" and {len(values) - 8} more" if len(values) > 8 else "") or "none"
    if len(before) + len(now) <= 10:
        return f"before {some(before)}, now {some(now)}"
    return f"new {some([v for v in now if v not in before])}, gone {some([v for v in before if v not in now])}"


# Why an OpenVPN config could not be checked (vpn.UNREAD_REASONS), as said in a finding.
_UNREAD_WORDS = {
    "unreadable": "could not be opened",
    "too big": "is larger than any config needs to be (over 256 KB), so it was not read",
    "unclear": "has a tag without its end, or characters that do not belong in such a file",
    "includes": "pulls in another file with `config`, which is not followed",
    "late": "was not read, because reading the OpenVPN configs of this PC takes too long",
    "elsewhere": "is not in any of OpenVPN's config folders, so it was not read",
    "missed": "was not found, and not everything in OpenVPN's config folders could be looked at",
    "command line": ("was started with a command that is too long to read in full or can be read in two ways, "
                     "and which can add settings of its own"),
    # a sentence of its own: which config it runs is not known
    "no command": "The command it was started with could not be read, or not in full",
}
_RUNNING_UNKNOWN = " Whether it is running now is not known."
# These come and go from check to check, with the time it takes. That is no news.
_UNREAD_SAME = {"late": "unreadable", "missed": "elsewhere"}


class Detector:
    """Stateful rule engine. Emits deduplicated, severity-ranked events."""

    # A finding that has been gone this long is forgotten, so the same thing
    # happening again alerts again. Without this a peer who triggered one alert
    # could come back next week in silence. The delay stops a connection that
    # flickers between passes from re-alerting each time.
    REARM_AFTER = 600.0
    # A sign-in finding stays present for as long as its events are inside the
    # lookback window, which is a day. So "present" cannot be what decides
    # whether it alerts: a newer event does, once this long has passed. Events
    # closer together than this are one burst and one alert (mounting a share
    # logs dozens of sign-ins in a second).
    REALERT_AFTER = 600.0
    # What goes on for days and says little each time is told once in this time.
    DAILY = 86400.0
    # Never raise more than this many toasts in one pass; a burst of findings
    # is one incident, and the dashboard lists them all.
    MAX_TOASTS_PER_PASS = 4
    # What was told is written down once Windows answered for the notification, or after this long: see _all_shown
    SHOWN_WITHIN = 60.0
    # Notes written to the history one by one in a pass. More than this is a
    # flood, and a flood is recorded as a single line: notes are cheap for a
    # peer to cause, and thousands of them bury the alerts that matter.
    MAX_NOTES_PER_PASS = 5
    # Any program can start copies with the name of a remote-control program, each from a new folder. So many starts of
    # one such program within the window are told one by one, and at once. What comes on top counts as cheap to cause
    # (see _cheap): a few of those are listed, the rest is one line, and one notification now and then names them all.
    TOOL_STARTS, TOOLS_LISTED = 3, 10
    TOOLS_TOGETHER = 600.0
    # Warnings and critical findings of these kinds are cheap to cause by the
    # thousand: a peer needs only many addresses or ports. So many of one kind
    # and severity are written one by one within the window; the rest are
    # counted, in one line now and then. The same goes for failed sign-ins from
    # other machines, address by address, and for sessions without an account,
    # which need no password. Other sign-ins that succeeded, file shares and
    # everything about this PC itself are always written one by one.
    FLOOD_KINDS = frozenset({"zt-inbound", "inbound", "unusual", "conn-flood", "listed"})
    # What the pattern database finds has limits of its own, so that a database that is wrong about
    # much cannot push the program's own findings out of the notifications or the history. No limit
    # makes a later, different warning silent: one entry notifies once a day, so many get a
    # notification each in a day, and what is more is told together, at most so often. In the history
    # so many warnings and as many notes are written in a day, a few of one entry, and the rest is
    # named in one line now and then. The page shows patterns.ROWS at most.
    PATTERN_LOUD = 3
    PATTERN_TOGETHER = 3600.0
    PATTERN_LINES = 20
    PATTERN_LINES_EACH = 3
    PATTERN_WAITING = 450       # more than a database has entries
    FLOOD_LIMIT = 40
    FLOOD_WINDOW = 3600.0
    FLOOD_SAYS_AGAIN = 600.0
    # What the watch rests on: the collector's names for it, how it is called,
    # how bad it is not to see it, and whether it must work on every PC. The
    # others may never have been there, and count once they were read.
    SENSES = (
        (("securityLog", "failedLogons", "netLogons"), "sign-ins", "critical", True),
        (("tcp",), "network connections", "critical", True),
        (("smbSessions",), "file sharing", "warning", False),
        (("localIps",), "this PC's addresses", "warning", True),
        (("firewall", "netshFirewall"), "the firewall", "warning", False),
        (("rdpLog",), "the Remote Desktop log", "warning", False),      # it tells a tunnel from the keyboard
    )
    DARK_PASSES = 3
    DARK_SECONDS = 35.0         # with a short pause between them, three passes are over in no time
    # A port stays "one we listen on" for this long after its listener was last
    # seen, so a service restarting is not mistaken for a bind shell.
    LISTEN_MEMORY_SECONDS = 300.0
    # Every rule, what is not checked while it fails, and how bad that is.
    RULES = (
        ("_zerotier", "what changes on ZeroTier", "warning"),       # first: it says at which addresses trust counts
        ("_connections", "who is connected to this PC", "critical"),
        ("_failed_sign_ins", "failed sign-ins", "critical"),
        ("_sign_ins", "sign-ins", "critical"),
        ("_senses", "whether everything can be read", "critical"),
        ("_file_shares", "file sharing", "warning"),
        ("_exposure", "which services others can reach", "warning"),
        ("_wide_rules", "the firewall rules", "warning"),
        ("_doors", "new firewall rules", "warning"),
        ("_firewall_off", "whether the firewall is on", "warning"),
        ("_other_vpns", "other VPNs", "warning"),
        ("_vpn_configs", "the settings of OpenVPN", "warning"),
        ("_posture", "how Windows is set up", "warning"),
        ("_unusual", "what is unusual for this PC", "warning"),
        ("_false_names", "programs with a name of Windows", "warning"),
        ("_remote_tools", "remote-control programs", "critical"),
        ("_on_a_list", "the threat lists", "warning"),
        ("_patterns", "the detection patterns", "warning"),         # last: the program's own findings come first
    )
    # How far back failures count towards "many sources" and "a burst".
    RECENT_SECONDS = 3600.0
    # Slower than that, so many sources in one day are guessing too: of all, and of those outside the
    # home network. At home everybody mistypes a password now and then, each on a device of their own.
    SLOW_SOURCES, SLOW_SOURCES_AWAY = 8, 3
    # Of a sign-in over Remote Desktop two logs tell. So close together they mean the same one.
    SAME_SIGN_IN = 120.0
    # Both go a day back, but not to the same moment, and one can be full or busy. So what the Security
    # log told of is remembered until the other log has surely dropped it too, and at most so many.
    SIGN_IN_MEMORY, SIGN_INS_KEPT = DAILY + 3600.0, 1000
    MISSED_SHOWN = 3600.0       # that sign-ins were missed stays on the page this long

    def __init__(self, notify: bool = True):
        self.notify = notify
        # finding key -> when it was last present
        self.seen: dict[str, float] = {}
        self._worst: dict[str, int] = {}        # and the highest rank it was reported with
        # finding key -> [newest event seen, when it happened, when last alerted, rank]
        self._marks: dict[str, list] = {}
        self._before: dict[str, list] | None = None     # the same of sessions without an account told before this start
        self._given: dict[str, set[str]] = {}   # finding key -> the names of machines given at the last pass
        self._guessing = ""                     # how guessing from many sources was last told: "hour" or "day"
        self._fresh: list[dict] = []
        self._unwritten: list[dict] = []        # told already, for the history once this pass's alerts are out
        self._listened: dict[tuple[str, int], tuple[float, object]] = {}    # address and port -> when, and by whom
        self._whole_doors: dict[str, dict] | None = None        # what the rules let in, when last read with all details
        self._in_part_since: float | None = None                # since when some of those are missing
        self._new_serious: set[str] = set()                     # what new rules let in, at the last look
        self._came_in: set[tuple[str, int]] = set()         # who is here, and at which port, that Windows saw come in
        self._last_notes: str | None = None         # which notes the history last counted
        self._sources: KnownSources | None = None       # where trusted accounts were known from, last time
        self._allow: dict | None = None                 # and the trusted list as it was read last
        self.baseline = Baseline(later=True)
        self.own_before = OwnBefore()
        self.mesh = mesh.Mesh()
        # (kind, severity) -> [window started, written, left out since the last line, when that was, some titles]
        self._floods: dict[tuple[str, str], list] = {}
        self._dark: dict[str, int] = {}                 # sense -> passes in a row without it
        self._dark_since: dict[str, float] = {}         # and when the first of them was
        self._dark_said: set[str] = set()               # and whether that was reported
        self._saw: set[str] = set()                     # senses that worked at least once
        self._sign_in_findings: list[dict] = []         # from the last pass that could read them
        # what the Security log told of Remote Desktop: from where and when, and through a tunnel: account and when
        self._over_desktop: list[tuple[str, float]] = []
        self._tunnels: list[tuple[str, float]] = []
        self._toasted: list[tuple[float, str]] = []     # notifications between two passes: when, how severe
        self._untold: list[dict] = []                   # findings waiting for the next, when there were too many
        # one that runs -> (since, told at, whether it was one start of that program too many)
        self._told_tools: dict[str, tuple[float, float, bool]] = {}
        self._tool_starts: dict[str, list[float]] = {}      # which program -> when its last few starts were told
        self._tools_untold: Counter[str] = Counter()        # starts on top of those, for the next notification
        self._tools_told = float("-inf")                    # when that went out last
        # finding about more than one thing -> (when it was told, what of it was told so far), see _again()
        self._told_with: dict[str, tuple[float, set[str]]] = {}
        # finding about many listed addresses -> (when it was told, those met since, its notifications)
        self._met_since: dict[str, tuple[float, set[str], list[float]]] = {}
        self._on_way: list[Sent] = []                   # notifications that Windows has not answered yet
        self._waits_since: float | None = None          # since when the baseline is not saved because of those
        self._pattern: dict | None = None               # what the pattern database told and wrote: _pattern_state
        self._pattern_writes = False
        self._pattern_changed = False
        # its notifications on their way: (each, what it tells, whether it is one for many, the expired version)
        self._pattern_sent: list[tuple[Sent | None, list[list], bool, int]] = []
        self._pattern_tried: dict[str, float] = {}      # entry -> when Windows did not show its notification
        self._expired_version = 0
        self.said_expired = 0           # the version of which it was shown that it is out of date
        # the newest network sign-in the last pass read, 0 for none: of those with and without an account
        self._last_sign_in: dict[str, int] = {}
        self._missed_at = float("-inf")                 # when some were last found missing
        self._found: dict[str, list[dict]] = {}         # rule -> its findings, from the last pass it did not fail in

    # -- helpers ----------------------------------------------------------
    def _emit(self, out: list[dict], *, key: str, severity: str, kind: str,
              title: str, detail: str, source: str | None = None,
              meta: dict | None = None, again: bool = False) -> None:
        event: dict = {
            "key": key, "severity": severity, "kind": kind, "title": title,
            "detail": detail, "source": source, "meta": meta or {},
            "ts": _now(),
        }
        out.append(event)
        rank = SEVERITY_RANK.get(severity, 0)
        worst = self._worst.get(key, -1) if key in self.seen else -1
        self.seen[key] = time.time()
        self._worst[key] = max(rank, worst)
        if rank <= worst and not again:         # one that got worse is news, whatever was said before
            return
        event["new"] = True
        self._fresh.append(event)

    def _episode(self, key: str, rows: list[dict], severity: str, *, quiet: bool, daily: bool = False) -> bool:
        """Should a finding built from event-log rows alert again?

        Yes when it got worse, or when a newer event arrived and enough time
        has passed: since the previous event (`quiet`, for sign-ins that
        succeeded - a session that keeps re-authenticating is one episode) or
        since the last alert (for failures, so that slow, steady guessing is
        heard about every ten minutes instead of once a day). With `daily` a
        newer event counts once a day only.
        """
        rank = SEVERITY_RANK.get(severity, 0)
        newest_id, newest_time, _ = _newest(rows)
        order = newest_id if newest_id is not None else newest_time
        now = time.time()
        happened = min(newest_time or now, now)
        mark = self._marks.get(key) if key in self.seen else None
        if mark is None:
            self._marks[key] = [order, happened, now, rank]
            return False            # new to us: _emit alerts for it anyway
        again = rank > mark[3]
        newer = (order is not None and mark[0] is not None
                 and type(order) is type(mark[0]) and order > mark[0])
        if newer and not again:
            gap = (happened - mark[1]) if quiet and not daily else (now - mark[2])
            again = gap >= (self.DAILY if daily else self.REALERT_AFTER)
        if newer or mark[0] is None:
            mark[0], mark[1] = order, happened
        mark[3] = max(mark[3], rank)
        if again:
            mark[2] = now
        return again

    def forget(self, value: str) -> None:
        """Findings about this address, account or VPN may alert again.

        Only the whole of it: 10.0.0.1 is not 10.0.0.10. The colon stands
        between the parts of a key and inside an IPv6 address; where the two
        cannot be told apart, one alert too many is the better mistake.
        The first part is the kind of finding and never what is meant.
        """
        self._allow = None              # who is trusted has just changed: go by the file only
        text = re.escape(value.lower())
        whole = re.compile(rf"(?<![\w.-]){text}(?![\w.-])")
        if ":" in value:        # after the address: a port or an account, and for a sign-in its type
            whole = re.compile(rf"(?:^logon:(?:.*\W)?{text}(?::[^:]*){{0,2}}$)|\W{text}(?::[^:]*)?$")
        if self._before is None:
            self._before = self._told_before()
        for held in (self.seen, self._before):
            for key in [k for k in list(held) if whole.search(k.lower(), 0 if ":" in value else k.find(":") + 1)]:
                held.pop(key, None)

    def forget_all(self) -> None:
        """Whatever is there may alert again."""
        self._before = {}
        self.seen.clear()

    def _forget_stale(self) -> None:
        # A clock that was set back would leave times from the future here, and
        # the same thing happening again would stay silent until it caught up.
        now = time.time()
        for key in [k for k, last in list(self.seen.items()) if last > now]:
            self.seen[key] = now
        for mark in list(self._marks.values()):
            mark[1], mark[2] = min(mark[1], now), min(mark[2], now)
        cutoff = now - self.REARM_AFTER
        for key in [k for k, last in list(self.seen.items()) if last < cutoff]:
            self.seen.pop(key, None)
        for key in [k for k in list(self._marks) if k not in self.seen]:
            self._marks.pop(key, None)
        for key in [k for k in self._given if k not in self.seen]:
            del self._given[key]
        for key in [k for k in self._worst if k not in self.seen]:
            del self._worst[key]
        for key in [k for k in self._met_since if k not in self.seen]:
            del self._met_since[key]
        for key in [k for k in self._told_with if k not in self.seen]:
            del self._told_with[key]
        for key in [k for k in self._told_tools if k not in self.seen]:
            del self._told_tools[key]

    def _tell(self, notify: Callable[[list[dict]], object], fresh: list[dict]) -> None:
        """Notify, and only then write it all down. A file that another program holds, or a disk that does not
        answer, can keep a write waiting without end, and nothing may keep an alert back."""
        try:
            notify(fresh)
        finally:
            self._record(self._fresh)
            if self._all_shown():
                self.baseline.save()                # what was just told is not told again after a restart

    def _all_shown(self) -> bool:
        """Whether Windows has answered for every notification so far. What it is still about to show is told again
        by the next start if FirewallMate ends before. New ones can put that off for SHOWN_WITHIN, not for good."""
        now, self._on_way = time.time(), [sent for sent in self._on_way if sent.shown is None]
        if self._on_way and self._waits_since is None:
            self._waits_since = now
        if self._on_way and 0 <= now - (self._waits_since or 0.0) < self.SHOWN_WITHIN:
            return False
        self._waits_since = None
        return True

    def _send(self, title: str, text: str) -> None:
        sent = _toast_async(title, text)
        if sent:
            self._on_way.append(sent)

    def _record(self, fresh: list[dict]) -> None:
        """Write this pass's new findings to the history, after those that could not be written before."""
        core.write_waiting()
        told, self._unwritten = self._unwritten, []
        for event in told:
            self._write_down(event)
        mine = self._pattern_lines([e for e in fresh if e["kind"] == "pattern"])
        fresh = [e for e in fresh if e["kind"] != "pattern"]
        notes = [e for e in fresh if e["severity"] == "info"]
        keep = [e for e in fresh if e["severity"] != "info"] + mine
        kinds = Counter(e["kind"] for e in notes)
        if len(notes) <= self.MAX_NOTES_PER_PASS:
            keep += notes
        elif not self._same_notes(dict(kinds), sorted(e["key"] for e in notes)):
            keep.append({
                "key": "notes", "severity": "info", "kind": "summary",
                "title": f"{len(notes)} new notes in one pass",
                "detail": ("Too many to keep one by one: "
                           + ", ".join(f"{n} {kind}" for kind, n in kinds.most_common(6))
                           + ". They are listed on the dashboard while they last."),
                "source": None, "meta": {"count": len(notes), "kinds": dict(kinds)},
                "ts": _now(), "new": True,
            })
        for event in self._without_floods(keep):
            self._write_down(event)

    @staticmethod
    def _write_down(event: dict) -> None:
        with contextlib.suppress(Exception):    # nothing about the history, such as a full disk, may stop the watch
            append_event(event)

    # -- what the pattern database told, kept over a restart ----------------
    def _pattern_state(self) -> dict:
        """When which entry notified and was written down, and which warnings still wait to be told."""
        if self._pattern is not None:
            return self._pattern
        data, self._pattern_writes = core.read_kept(core.DATA / "patterns-told.json",
                                                    "what the detection patterns told")
        data, now = data if isinstance(data, dict) else {}, time.time()

        def lately(moment: Any) -> bool:
            return type(moment) in (int, float) and 0 <= now - moment < self.DAILY

        def rows(name: str, form: tuple) -> list[list]:
            found = data.get(name)
            return [list(row) for row in (found if isinstance(found, list) else [])[:self.PATTERN_WAITING]
                    if isinstance(row, list) and len(row) == len(form)
                    and all(isinstance(part, kind) for part, kind in zip(row, form, strict=True))]
        told, loud = data.get("told"), data.get("loud")
        self._pattern = {
            "told": {clean_text(k, 40): t for k, t in (told.items() if isinstance(told, dict) else ())
                     if isinstance(k, str) and lately(t)},
            "loud": [t for t in (loud if isinstance(loud, list) else [])[:50] if lately(t)],
            "together": data["together"] if lately(data.get("together")) else 0.0,
            "summed": data["summed"] if lately(data.get("summed")) else 0.0,
            "lines": [[t, s, clean_text(i, 40)] for t, s, i in rows("lines", ((int, float), str, str))
                      if lately(t) and s in ("info", "warning")],
            "waiting": [[clean_text(i, 40), clean_text(t, 160), clean_text(d, 700)]
                        for i, t, d in rows("waiting", (str, str, str))],
            "unwritten": [[s, clean_text(t, 160)] for s, t in rows("unwritten", (str, str))
                          if s in ("info", "warning")]}
        return self._pattern

    def _pattern_keep(self) -> None:
        if not self._pattern_changed or not self._pattern_writes or self._pattern is None:
            return
        self._pattern_changed = False
        try:
            core._atomic_write(core.DATA / "patterns-told.json", json.dumps(self._pattern))
        except OSError:
            pass            # then the limits begin again at the next start: more is told, never less

    def _pattern_lines(self, mine: list[dict]) -> list[dict]:
        """Those of the pattern database's new findings that get a line in the history now."""
        state, now, keep = self._pattern_state(), time.time(), []
        lines = state["lines"] = [row for row in state["lines"] if 0 <= now - row[0] < self.DAILY]
        for event in mine:
            severity, ident = event["severity"], self._pattern_id(event)
            such = [row for row in lines if row[1] == severity]
            own = sum(1 for row in such if row[2] == ident)
            if own >= self.PATTERN_LINES_EACH:
                continue                        # this entry is in today's history already
            if len(such) < self.PATTERN_LINES:
                lines.append([now, severity, ident])
                keep.append(event)
            elif not own and len(state["unwritten"]) < self.PATTERN_WAITING:
                state["unwritten"].append([severity, clean_text(event["title"], 160)])
            self._pattern_changed = True
        left = state["unwritten"]
        if left and not 0 <= now - state["summed"] < self.PATTERN_TOGETHER:
            worst = "warning" if any(s == "warning" for s, _ in left) else "info"
            titles = [t for s, t in sorted(left, key=lambda row: row[0] != "warning")]
            keep.append({"key": "pattern:lines", "severity": worst, "kind": "summary",
                         "title": f"{len(left)} more findings of the detection patterns",
                         "detail": ("Too many in one day to keep one by one. They were: " + "; ".join(titles[:8])
                                    + ("; and others" if len(titles) > 8 else "")
                                    + ". They are listed on the dashboard while they last."),
                         "source": None, "meta": {"count": len(left), "kinds": {"pattern": len(left)}},
                         "ts": _now(), "new": True})
            state["unwritten"], state["summed"], self._pattern_changed = [], now, True
        self._pattern_keep()
        return keep

    @staticmethod
    def _pattern_id(event: dict) -> str:
        meta = event.get("meta") or {}
        return str(meta.get("pattern") or meta.get("state") or event["key"])[:40]

    def _tell_patterns(self, room: int) -> None:
        """Notify of the pattern database's warnings that wait, in the places the program's own left free.

        A few in a day get a notification each. When more wait than that, or than there is room for, one
        notification names them together, at most once in PATTERN_TOGETHER. Whatever waits is told in the
        end, also after a restart. That the patterns are old is told by itself and uses none of the few.
        A warning waits until its notification was shown: see _pattern_shown.
        """
        state, now = self._pattern_state(), time.time()
        self._pattern_shown(now)
        if not self.notify and state["waiting"]:
            state["waiting"], self._pattern_changed = [], True
        on_way = {row[0] for _, rows, _, _ in self._pattern_sent for row in rows}
        waiting = [row for row in state["waiting"] if row[0] not in on_way
                   and not 0 <= now - self._pattern_tried.get(row[0], float("-inf")) < self.PATTERN_TOGETHER]
        if not waiting or room <= 0:
            self._pattern_keep()
            return
        state["loud"] = [t for t in state["loud"] if 0 <= now - t < self.DAILY]
        loud = len(state["loud"]) + sum(1 for _, rows, many, _ in self._pattern_sent
                                        if not many and rows[0][0] != "expired")
        single = [row for row in waiting if row[0] == "expired"]
        if len(waiting) <= room and len(waiting) - len(single) <= self.PATTERN_LOUD - loud:
            single = waiting                # each by itself
        elif (not 0 <= now - state["together"] < self.PATTERN_TOGETHER
                and not any(many for _, _, many, _ in self._pattern_sent)):
            single = []
            self._pattern_sent.append((_toast_async(
                f"⚠️ {len(waiting)} warnings of the detection patterns",
                "; ".join(title for _, title, _ in waiting[:5]) + ("; …" if len(waiting) > 5 else "")
                + ". So many do not get a notification each. Open the dashboard to see them all."),
                waiting, True, self._expired_version))
        for row in single:
            self._pattern_sent.append((_toast_async(f"⚠️ {row[1]}", row[2]), [row], False, self._expired_version))
        self._pattern_shown(now)
        self._pattern_keep()

    def _pattern_shown(self, now: float) -> None:
        """A warning counts as told once its notification was shown. If it was not, it goes on waiting and is tried
        again after PATTERN_TOGETHER. If FirewallMate ends before that is known, the next start tells it."""
        state, on_way, self._pattern_sent = self._pattern_state(), self._pattern_sent, []
        for one in on_way:
            sent, rows, many, version = one
            names = {row[0] for row in rows}
            if sent and sent.shown is None:
                self._pattern_sent.append(one)
            elif sent and not sent.shown:
                self._pattern_tried.update(dict.fromkeys(names, now))
            else:
                state["told"].update(dict.fromkeys(names, now))
                state["waiting"] = [row for row in state["waiting"] if row[0] not in names]
                if many:
                    state["together"] = now
                elif "expired" not in names:
                    state["loud"].append(now)
                if "expired" in names:
                    self.said_expired = version
                self._pattern_changed = True

    def _same_notes(self, kinds: dict[str, int], keys: list[str]) -> bool:
        """Whether the last such line in the history is about the same: after each start all notes are new
        again. What it was about before the start is known only by the number of each kind."""
        which = hashlib.sha256("\n".join(keys).encode("utf-8", "replace")).hexdigest()
        if self._last_notes is None:
            try:
                # one that somebody else may have written must not keep this quiet
                old = next((e for e in core.read_events(200, {"info"})
                            if e.get("key") == "notes" and not e.get("unverified")), {})
            except (OSError, ValueError):
                old = {}
            self._last_notes = which
            meta = old.get("meta")
            return isinstance(meta, dict) and meta.get("kinds") == kinds
        same, self._last_notes = self._last_notes == which, which
        return same

    def _cheap(self, event: dict) -> bool:
        """Whether anybody who reaches this PC can cause as many of these as they like."""
        kind, meta = event["kind"], event.get("meta") or {}
        return (kind in self.FLOOD_KINDS or (kind == "failed-logon" and meta.get("origin") == "remote")
                or (kind == "remote-tool" and meta.get("many") is True)
                or (kind == "remote-logon" and meta.get("nameless") is True))

    def _order(self, event: dict) -> tuple[int, int]:
        """What comes first, on the page and in the notifications: what is worse. Among findings that are equally
        bad, who got in already, and last what a stranger can cause in any number: it must not hide the others."""
        inside = event["kind"] in ("remote-logon", "smb-session")
        return -SEVERITY_RANK.get(event["severity"], 0), 2 if self._cheap(event) else 0 if inside else 1

    def _without_floods(self, events: list[dict]) -> list[dict]:
        """`events` without what is too many of one kind, and a line that counts those."""
        now = time.time()
        out = []
        for event in events:
            if not self._cheap(event) or event["severity"] == "info":
                out.append(event)
                continue
            flood = self._floods.setdefault((event["kind"], event["severity"]), [now, 0, 0, 0.0, []])
            if not 0 <= now - flood[0] < self.FLOOD_WINDOW:
                flood[0], flood[1] = now, 0
            if flood[1] < self.FLOOD_LIMIT:
                flood[1] += 1
                out.append(event)
            else:
                flood[2] += 1
                if len(flood[4]) < 3:
                    flood[4].append(event["title"] + (f" ({event['source']})" if event["source"] else ""))
        for (kind, severity), flood in self._floods.items():
            if flood[2] and not 0 <= now - flood[3] < self.FLOOD_SAYS_AGAIN:
                word = "critical findings" if severity == "critical" else "warnings"
                out.append({
                    "key": f"flood:{kind}:{severity}", "severity": severity, "kind": "summary",
                    "title": f"{flood[2]} more {word} of one kind",
                    "detail": (f"Too many to keep one by one ({kind}). Among them: {'; '.join(flood[4])}. "
                               "They are listed on the dashboard while they last."),
                    "source": None, "meta": {"count": flood[2], "kinds": {kind: flood[2]}},
                    "ts": _now(), "new": True})
                flood[2], flood[3], flood[4] = 0, now, []
        return out

    def _notify(self, fresh: list[dict]) -> int:
        """Raise notifications for this pass, most severe first, and in the order of _order(). Returns how
        many places were left.

        Every critical finding is covered: each gets its own notification, or
        when there are too many for that, the last slot says how many more
        there are. Warnings get what is left, and one in any case: it names
        those who got in first. Sending in rule order let four
        "connected to port N" warnings use up the pass and a successful
        remote sign-in in the same pass go unannounced.
        """
        if not self.notify:
            return 0
        fresh = self._few_tools(fresh)
        # What the pattern database found waits in _tell_patterns for the places that are left.
        fresh = sorted((e for e in fresh if not (e.get("meta") or {}).get("quiet") and e["kind"] != "pattern"),
                       key=self._order)
        budget = self.MAX_TOASTS_PER_PASS
        for severity, mark, what in (("critical", "🚨", "critical findings"),
                                     ("warning", "⚠️", "warnings")):
            group = [e for e in fresh if e["severity"] == severity]
            if not group:
                continue
            budget = max(budget, 1)
            last = budget - 2                           # the last one with a notification of its own, if there are more
            if len(group) > budget and last > 0 and self._order(group[last])[1] == 1:
                # After a start how this PC is set up is all new: who comes in just then is not lost behind that.
                came = next((n for n, e in enumerate(group) if n > last and self._cheap(e)), None)
                if came is not None:
                    group.insert(last, group.pop(came))
            single = group if len(group) <= budget else group[: budget - 1]
            rest = group[len(single):]
            for event in single:
                asks = event["kind"] == "remote-tool" and "installed" in event["meta"]
                self._send(f"{mark} {event['title']}", TOOL_TOAST if asks else event["detail"])
            if rest:
                self._send(f"{mark} {len(rest)} more {what}",
                           "; ".join(e["title"] for e in rest[:5])
                           + ("; …" if len(rest) > 5 else "")
                           + ". Open the dashboard to see them all.")
            budget -= len(single) + (1 if rest else 0)
        return max(0, budget)

    def _few_tools(self, fresh: list[dict]) -> list[dict]:
        """`fresh`, with one now and then for all the starts of remote-control programs that were too many."""
        def many(event: dict) -> bool:
            return event["kind"] == "remote-tool" and event["meta"].get("many") is True
        now = time.time()
        self._tools_untold.update(e["meta"]["name"] for e in fresh if many(e))
        fresh = [e for e in fresh if not many(e)]
        if self._tools_untold and not 0 <= now - self._tools_told < self.TOOLS_TOGETHER:
            count = sum(self._tools_untold.values())
            fresh.append({"key": "remote-more", "severity": "critical", "kind": "remote-tool", "source": None,
                          "meta": {},
                          "title": f"At least {count} more start{'' if count == 1 else 's'} of remote-control programs",
                          "detail": ", ".join(f"{name}: {n}" for name, n in self._tools_untold.most_common(4))
                                    + ". " + self.TOO_MANY_TOOLS})
            self._tools_untold.clear()
            self._tools_told = now
        return fresh

    def _notify_all(self, fresh: list[dict]) -> None:
        """For a whole pass: the program's own findings first, the pattern database gets the places that are left."""
        self._tell_patterns(self._notify(fresh))

    # At most MAX_TOASTS_PER_PASS of each severity in this time for who came in
    # between two passes. There can be a look every second, and a flood must not
    # turn into a notification a second.
    TOASTS_WITHIN = 30.0

    def _notify_between(self, fresh: list[dict]) -> None:
        """Raise notifications for what was heard between two passes. What is too much
        waits for a later look or the next pass, which tells of all of it."""
        if not self.notify:
            self._untold = []
            return
        now = time.monotonic()
        self._toasted = [t for t in self._toasted if now - t[0] < self.TOASTS_WITHIN]
        waiting, self._untold = [*self._untold, *(e for e in fresh if not e["meta"].get("quiet"))], []
        for severity in ("critical", "warning"):
            group = [e for e in waiting if e["severity"] == severity]
            if sum(1 for _, s in self._toasted if s == severity) >= self.MAX_TOASTS_PER_PASS:
                self._untold += group
                continue
            self._notify(group)
            self._toasted += [(now, severity)] * min(len(group), self.MAX_TOASTS_PER_PASS)

    def health(self, change: str, info: dict | None = None,
               show: Callable[[dict], None] = lambda event: None) -> dict:
        """Tell the owner the watch went blind, or can see again.

        Called by the poller once per change. A collector that keeps failing
        leaves the last findings on the page; without this, nothing says that
        the page has stopped being true. `show` gets it for the page, before
        it is written down: that can take long.
        """
        info = info or {}
        failed = info.get("failedPasses") or 0
        seconds = info.get("blindSeconds")
        age = f" for about {max(1, round(seconds / 60))} min" if isinstance(seconds, int) else ""
        if change == "blind":
            reason = clean_text(info.get("reason") or "no reason given", 160)
            severity, title, mark = "critical", "FirewallMate cannot see", "🚨"
            what = "The checks have stopped" if info.get("stopped") or not failed else (
                f"{failed} collector passes in a row failed")
            detail = (f"{what} ({reason}), so nothing new "
                      f"has been detected{age}. The dashboard is showing its last good "
                      "reading. If this does not clear by itself, restart the PC.")
        else:
            severity, title, mark = "info", "FirewallMate can see again", "✅"
            what = f"A collector pass succeeded after {failed} failed ones" if failed else "The checks go on again"
            detail = f"{what}; nothing was being detected{age}. The findings are current again."
        event = {"key": f"health:{change}", "severity": severity, "kind": "sentinel-blind",
                 "title": title, "detail": detail, "source": None,
                 "meta": {"state": "blind" if change == "blind" else "recovered",
                          "failedPasses": failed, "blindSeconds": seconds},
                 "ts": _now(), "new": True}
        self._announce(event, mark)
        show(event)
        self._write_down(event)
        return event

    def _announce(self, event: dict, mark: str) -> None:
        """Notify, whatever its severity. Who calls it writes it down after that."""
        if self.notify:
            _toast_async(f"{mark} {event['title']}", event["detail"])

    # -- main -------------------------------------------------------------
    def arrived(self, snap: dict, before: list[dict]) -> list[dict]:
        """The findings on the page, with who came in since the last pass.

        Only the rule about connections runs, on the last pass's picture of
        this PC. It uses the same keys as a pass, so the next one does not
        alert a second time.
        """
        if not snap.get("ok"):
            return before
        with SOURCES_LOCK:
            out: list[dict] = []
            self._fresh = []
            try:
                self._connections(out, self._context(snap), only_heard=True)
                self._found["_connections"] = [*(e for e in self._found.get("_connections", [])
                                                 if not e["meta"].get("heard")), *out]
            finally:                    # should it fail: what it had found counts as told from now on
                self._tell(self._notify_between, self._fresh)
        # all that was heard lately is in `out` again, perhaps grouped by now
        both = [*(e for e in before if not (e.get("meta") or {}).get("heard")), *out]
        both.sort(key=self._order)
        return both

    def tools(self, snap: dict, before: list[dict]) -> list[dict]:
        """The findings on the page, with the remote-control programs of this moment.

        It does not need a pass that worked: this warning must come also when
        the collector fails."""
        with SOURCES_LOCK:
            out: list[dict] = []
            self._fresh = []
            try:
                self._remote_tools(out, snap)
            finally:
                self._tell(self._notify, self._fresh)
        both = [*(e for e in before if e["kind"] != "remote-tool" and e["key"] != "remote-more"), *out]
        both.sort(key=self._order)
        return both

    def listed(self, snap: dict, before: list[dict]) -> list[dict]:
        """The findings on the page, with the threat-list hits of this moment."""
        if not snap.get("ok"):
            return before
        with SOURCES_LOCK:
            out: list[dict] = []
            self._fresh = []
            try:
                self._on_a_list(out, self._context(snap))
                self._found["_on_a_list"] = out             # what stays on the page if it fails in a full pass
            finally:
                self._tell(self._notify_between, self._fresh)
        both = [*(e for e in before if e["kind"] != "listed"), *out]
        both.sort(key=self._order)
        return both

    def forget_tool(self, ident: str) -> None:
        """The owner changed their mind about it: its next start is news again."""
        for held in (self.seen, self._told_tools):
            for key in [k for k in list(held) if k.startswith(f"remote:{ident}:")]:
                held.pop(key, None)

    # A program that starts again and again is told about once in this time.
    TOOL_AGAIN_SECONDS = 60.0
    TOO_MANY_TOOLS = ("Nobody opens so many by hand. If somebody on the phone is guiding you, hang up. If not, a "
                      "program on this PC starts them, perhaps so that you overlook something else: disconnect this "
                      "PC from the internet and scan it with your antivirus.")

    def _one_too_many(self, tool: str, now: float) -> bool:
        """Whether so many starts of this program were told lately that this one is only counted. If not, it is told."""
        told = [t for t in self._tool_starts.get(tool, []) if 0 <= now - t < self.FLOOD_WINDOW]
        self._tool_starts[tool] = told
        if len(told) >= self.TOOL_STARTS:
            return True
        told.append(now)
        return False

    def _remote_tools(self, out: list[dict], snap: dict) -> None:
        """Programs that let somebody else see and control this PC (see remote.py)."""
        view, now, listed, more = snap.get("remoteTools") or {}, time.time(), 0, 0

        def key_of(row: dict) -> str:
            return f"remote:{row['tool']}:{row['place']}"
        # those that were told already first, so that the list does not change by itself
        for row in sorted((r for r in view.get("running") or [] if not r["stopped"]),
                          key=lambda r: key_of(r) not in self._told_tools):
            name, key = row["name"], key_of(row)
            told = self._told_tools.get(key)
            again = told is not None and told[0] != row["since"] and now - told[1] >= self.TOOL_AGAIN_SECONDS
            many = told is not None and told[2]
            if told is None or again:
                many = not row["mine"] and self._one_too_many(row["tool"], now)
            if many:
                listed += 1
                if listed > self.TOOLS_LISTED:
                    more += 1
                    continue
            if told is None or again:
                self._told_tools[key] = (row["since"], now, many)
            waits = tool_ports(snap, row["pids"])
            meta = {"tool": row["tool"], "name": name, "installed": row["installed"], "ports": waits[:20],
                    "connectedOut": row["out"], "mine": row["mine"], **({"many": True} if many else {})}
            if row["mine"]:
                severity, title = "info", f"{name} is running"
                detail = "You said that you use it yourself. It lets somebody else see and control this PC."
            else:
                started = row["fresh"] and now - row["since"] < 600
                severity = "critical" if row["fresh"] or not row["installed"] else "warning"
                title = f"{name} has just started" if started else f"{name} is running"
                detail = ("It can let someone else see and control this PC. Did somebody phone you and ask you to "
                          "install or open it? If so, hang up. Banks, Microsoft and the police do not ask for this.")
            if waits:
                detail += " It is waiting for other computers to connect."
            if row["byName"]:
                detail += " Only the name of its file says that it is this program."
            self._emit(out, key=key, severity=severity, kind="remote-tool", title=title, detail=detail, meta=meta,
                       again=again)
        if more:
            # without a notification of its own: _few_tools names them
            self._emit(out, key="remote-more", severity="critical", kind="summary", meta={"count": more, "quiet": True},
                       title=f"{more} more remote-control program{'' if more == 1 else 's'} running than are listed "
                             "here",
                       detail=self.TOO_MANY_TOOLS)
        for row in view.get("stopped") or []:
            name, key = row["name"], f"remote-left:{row['tool']}"
            if not row["left"] and now - self.seen.get(key, now) >= self.TOOL_AGAIN_SECONDS:
                self.seen.pop(key, None)            # that is over: if it cannot be closed later, that is news again
            if row["left"]:
                self._emit(out, key=key, severity="critical", kind="remote-tool",
                           title=f"{name} could not be closed", meta={"tool": row["tool"], "name": name},
                           detail="Disconnect this PC from the internet: switch off the Wi-Fi or pull out the cable. "
                                  "Then restart the PC.")
            elif row["times"] and row["last"] and 0 <= now - row["last"] < 600:
                self._emit(out, key=f"remote-again:{row['tool']}", severity="warning", kind="remote-tool",
                           title=f"{name} started again and was closed", meta={"tool": row["tool"], "name": name},
                           detail="You asked for it to be kept closed. If somebody on the phone tells you to open it, "
                                  "hang up. To uninstall it, press Undo on FirewallMate's page first.")

    def _context(self, snap: dict) -> _Context:
        ctx = _Context(snap, self._sources, self._allow, self.own_before)
        ctx.not_the_same(self.mesh.moved())
        return ctx

    def analyse(self, snap: dict) -> list[dict]:
        if not snap.get("ok"):
            return []
        with SOURCES_LOCK:
            return self._analyse(snap)

    def _analyse(self, snap: dict) -> list[dict]:
        out: list[dict] = []
        self._fresh = []
        ctx = self._context(snap)
        self._allow = ctx.allow
        ctx.was_mine = self.own_before.look(snap, ctx.mine)

        for rule in self.RULES:
            self._one_rule(out, ctx, *rule)

        self._sources = ctx.known
        self._forget_stale()
        untold, self._untold = self._untold, []
        self._tell(self._notify_all, [*untold, *self._fresh])
        ctx.known.save(ctx.allow_users)
        self.own_before.save()
        self.mesh.save()
        out.sort(key=self._order)
        # what a finding rests on: its newest log entry, as it is in this pass
        return [{**e, "mark": self._marks[e["key"]][0]} if e.get("key") in self._marks else e for e in out]

    def _one_rule(self, out: list[dict], ctx: _Context, name: str, what: str, severity: str) -> None:
        """Run one rule. If it fails, the others still run: what it had found counts, what it
        found before stays on the page, and a finding says what is not checked."""
        first = len(out)
        try:
            getattr(self, name)(out, ctx.snap if name == "_remote_tools" else ctx)
            self._found[name] = out[first:]
            return
        except Exception as exc:
            why = clean_text(f"{faults.note(exc)}: {exc}", 160)
        there = {e["key"] for e in out}
        for event in self._found.get(name, []):
            if event["key"] not in there:
                out.append({k: v for k, v in event.items() if k != "new"})
                self.seen[event["key"]] = time.time()
        self._emit(out, key=f"rule:{name.strip('_')}", severity=severity, kind="part-blind",
                   title=f"FirewallMate cannot check {what}",
                   detail=(f"This check stopped with an error ({why}). Everything else is still watched, and what this "
                           "check found before stays on this page. The cause is a fault in FirewallMate, perhaps "
                           "together with something unusual on this PC, so a restart may not help. Look for a newer "
                           "version, or report it."),
                   meta={"state": "blind", "check": what})

    # Of what changed on ZeroTier, more than this at once is one finding, not one for each.
    MOVED_EACH = 3
    MOVED_NAMED = 12

    def _zerotier(self, out: list[dict], ctx: _Context) -> None:
        """What has changed on ZeroTier (see mesh.py): another device behind an address, a new device, other settings.

        Whoever holds the network can give the address of a trusted device to one of theirs. So trust stops at that
        address until the owner says that the new device is theirs too. A warning and not more: a device that was set
        up anew has a new number as well, and nothing here can tell the two apart. What comes from the address is
        judged by the other rules, as from anybody.
        """
        held = ctx.trusted_ips | {ip for _, ip in ctx.known.own}
        held |= {ip for account in ctx.allow_users for ip in ctx.known.accounts.get(account, ())}
        self.mesh.look(ctx.snap, ctx.mine, held, ctx.known.readable)
        moved = self.mesh.moved()
        ctx.not_the_same(moved)
        there = set()       # which device on which network those findings name
        for trusted in (True, False):
            rows = [row for row in moved if row["held"] is trusted]
            there |= {(row["device"], row["nwid"])
                      for row in rows[:self.MOVED_NAMED if len(rows) > self.MOVED_EACH else None]}
            self._a_few(out, [self._another_device(row, trusted) for row in rows],
                        functools.partial(self._other_devices, rows, trusted))
        new = []
        for row in self.mesh.new_devices():
            key = self._new_key(row, not row["ip"])
            again = self._again(key, {row["nwid"]})     # it came to another network since it was told
            if (row["device"], row["nwid"]) in there:   # that finding says more
                self._told_already(key, "warning")
                continue
            if again:
                self.seen.pop(key, None)
            new.append(row)
        # Anybody can be in contact with this PC. However many are, one that is on a network is not lost among them.
        for anybody, contact in product((False, True), (False, True)):
            rows = [row for row in new if row["open"] is anybody and bool(row["ip"]) is not contact]
            # What is told by itself is not told again when it has an address. One of a crowd is.
            alone = [self._new_key(row) for row in rows if contact and len(rows) <= self.MOVED_EACH
                     and (self._new_key(row, True) not in self.seen or self._new_key(row) in self.seen)]
            self._a_few(out, [self._new_device(row) for row in rows], functools.partial(self._new_devices, rows))
            for key in alone:
                self._told_already(key, "info" if anybody else "warning")
        self._first_devices(out)
        for row in self.mesh.new_networks():
            event = self._new_network(row)
            self._emit(out, **event, again=self._again(event["key"], {str(row["joined"])}))
        for row in self.mesh.changed():
            event = self._other_settings(row)
            now = json.dumps({name: values for name, (_, values) in row["changes"].items()}, sort_keys=True)
            self._emit(out, **event, again=self._again(event["key"], {now}))

    def _again(self, key: str, what: set[str]) -> bool:
        """Whether a finding that was told is told once more, because it is about something else as well by now.
        Not more often than every ten minutes: who causes it can do so as often as they like."""
        now, told = time.time(), self._told_with.get(key)
        if told is None or key not in self.seen:
            self._told_with[key] = now, set(what)       # new, so it is told anyway
            return False
        if what <= told[1] or 0 <= now - told[0] < self.REALERT_AFTER:
            return False
        self._told_with[key] = now, what | told[1] if len(told[1]) < 10_000 else set(what)
        return True

    def _a_few(self, out: list[dict], events: list[dict], together: Callable[[], dict]) -> None:
        """These findings one by one, or if they are many as one."""
        if len(events) <= self.MOVED_EACH:
            for event in events:
                self._emit(out, **event)
            return
        event = together()
        again = self._again(event["key"], {e["key"] for e in events})
        for each in events:                             # what was told with the others is no news when it stands alone
            if each["key"] in self._told_with[event["key"]][1]:
                self._told_already(each["key"], each["severity"])
        self._emit(out, **event, again=again)

    @staticmethod
    def _another_device(row: dict, trusted: bool) -> dict:
        ip, before, now = row["ip"], mesh.named(row["before"]), mesh.named(row["device"])
        when = time.strftime("%Y-%m-%d %H:%M", time.localtime(row["until"]))
        return {
            "key": f"zt:moved:{row['nwid']}:{ip}:{row['device']}", "severity": "warning", "kind": "zerotier",
            "source": ip,
            "title": (f"The trusted address {ip} belongs to another ZeroTier device now" if trusted else
                      f"{ip} belongs to another ZeroTier device now"),
            "detail": (f"{ip} was {before}, last at {when}. On the ZeroTier network "
                       f"{row['nwid'] or '(number not known)'} it is {now} now. "
                       + (_ON_HOLD if trusted else "") + _WHY_ANOTHER),
            "meta": {"problem": "other-device", "trusted": trusted, "nwid": row["nwid"], "device": row["device"],
                     "before": row["before"], "count": 1}}

    def _other_devices(self, rows: list[dict], trusted: bool) -> dict:
        devices = {row["device"] for row in rows}
        some = "; ".join(f"{row['ip']} (was {row['before']}, is {row['device']})" for row in rows[:self.MOVED_NAMED])
        more = len(rows) - self.MOVED_NAMED
        return {
            "key": f"zt:moved:many{':trusted' if trusted else ''}", "severity": "warning", "kind": "zerotier",
            "source": None,
            "title": f"{len(rows)} {'trusted ' if trusted else ''}addresses belong to other ZeroTier devices now",
            "detail": (some + (f"; and {more} more" if more > 0 else "") + ". "
                       + ("All of them are one device now. One device that answers for many addresses can be somebody "
                          "who wants to read what is meant for the others. " if len(devices) == 1 else "")
                       + (_ON_HOLD if trusted else "") + _WHY_ANOTHER),
            "meta": {"problem": "other-device", "trusted": trusted, "nwid": rows[0]["nwid"], "count": len(rows),
                     "devices": len(devices)}}

    @staticmethod
    def _new_key(row: dict, contact: bool = False) -> str:
        return f"zt:new:{row['device']}" + (":contact" if contact else f":{row['nwid']}" if row["before"] else "")

    def _new_device(self, row: dict) -> dict:
        device, ip = row["device"], row["ip"]
        return {
            "key": self._new_key(row, not ip),
            "severity": "info" if row["open"] else "warning", "kind": "zerotier", "source": ip or None,
            "title": (f"A ZeroTier device is on a network where it was not before: {device}" if row["before"] else
                      f"A ZeroTier device that was not here before: {device}"),
            "detail": ((f"It is on the ZeroTier network {row['nwid'] or '(number not known)'} with the address {ip}. "
                        if ip else "It was in contact with this PC over ZeroTier. Whether it is on a network of yours "
                                   "is not known: so far it did not use an address there. ")
                       + (_BEFORE if row["before"] else "") + (_ANYBODY if row["open"] else "") + _WHY_NEW),
            "meta": {"problem": "new-device", "nwid": row["nwid"], "device": device, "count": 1, "open": row["open"]}}

    def _new_devices(self, rows: list[dict]) -> dict:
        anybody, contact = rows[0]["open"], not rows[0]["ip"]
        return {
            "key": f"zt:new:many{':open' if anybody else ''}{':contact' if contact else ''}",
            "severity": "info" if anybody else "warning",
            "kind": "zerotier", "source": None, "title": f"{len(rows)} ZeroTier devices that were not here before",
            "detail": (_some_devices(rows, self.MOVED_NAMED) + ". "
                       + ("They were in contact with this PC over ZeroTier. Whether they are on a network of yours is "
                          "not known: so far they did not use an address there. " if contact else "")
                       + (_SOME_BEFORE if any(row["before"] for row in rows) else "")
                       + (_ANYBODY if anybody else "") + _WHY_NEW),
            "meta": {"problem": "new-device", "nwid": rows[0]["nwid"], "count": len(rows), "open": anybody}}

    def _first_devices(self, out: list[dict]) -> None:
        """Somebody who was let in before the first look is not new later. So the owner is asked once, with a note."""
        rows = self.mesh.first_devices()
        if rows:
            one = len(rows) == 1
            self._emit(
                out, key="zt:there", severity="info", kind="zerotier", source=None,
                title="One ZeroTier device is here already: is it yours?" if one else
                      f"{len(rows)} ZeroTier devices are here already: are they all yours?",
                detail=("FirewallMate tells you of each ZeroTier device that comes from now on. Of those that are here "
                        f"already it cannot say who let them in: {_some_devices(rows, 30)}. Compare "
                        f"{'its number' if one else 'their numbers'} once with the list of members where you manage "
                        "your network, and look there for others as well: a device that said nothing to this PC is not "
                        "listed here. This note goes after a week."),
                meta={"problem": "first-look", "count": len(rows)})

    @staticmethod
    def _new_network(row: dict) -> dict:
        name = f" ({quoted(row['name'], 48)})" if row["name"] else ""
        return {
            "key": f"zt:joined:{row['nwid']}", "severity": "warning", "kind": "zerotier", "source": None,
            "title": f"This PC is on another ZeroTier network now: {row['nwid']}",
            "detail": (f"The ZeroTier network {row['nwid']}{name} was not here before, or had been left. The devices "
                       "on it can reach "
                       "this PC as far as the firewall lets them, and whoever manages it decides who they are. If you "
                       "joined it, all is well. If you did not, a program or a person on this PC did: leave it in "
                       "ZeroTier, and find out what it was. It can be a way for somebody to come back to this PC."),
            "meta": {"problem": "new-network", "nwid": row["nwid"], "count": 1}}

    @staticmethod
    def _other_settings(row: dict) -> dict:
        changes = row["changes"]
        name = f" ({quoted(row['name'], 48)})" if row["name"] else ""
        here = [n for n in changes if n in _SET_HERE]
        said = " ".join(f"{_SETTING[n]}: {_before_and_now(*_as_said(n, *values))}." for n, values in changes.items())
        why = ""
        if len(here) < len(changes):
            why += ("What comes from the controller of a network decides where this PC sends its traffic, which "
                    "addresses it has there, and which server tells it where a website is. If neither you nor somebody "
                    "else who manages that network changed this, somebody got in there: undo it where you manage the "
                    "network, look through its list of members, and change the password of your account there. ")
        if here:
            why += "What begins with \"This PC\" is set on this PC, in ZeroTier, and not at the controller. "
        return {
            "key": f"zt:settings:{row['nwid']}", "severity": "info" if set(changes) == {"name"} else "warning",
            "kind": "zerotier", "source": None,
            "title": f"The settings of the ZeroTier network {row['nwid']} have changed",
            "detail": f"On the network {row['nwid']}{name} this has changed within the last day. {said} {why.strip()}",
            "meta": {"problem": "settings", "nwid": row["nwid"], "count": len(changes), "changed": list(changes)}}

    # A program with more listed addresses than this is one finding, not one for each.
    LISTED_EACH = 3
    # That finding is written down again when the program met more than that many others since, but
    # not sooner than REALERT_AFTER, and for fewer of them after this long.
    LISTED_AGAIN = 3600.0
    # A file-sharing program meets new ones all day. Once the owner knows of a program with many, only
    # many new ones notify, and no more than this often in a day. The rest is counted on the page and
    # in the history, which name the new ones first.
    LISTED_LOUD = 2

    def _on_a_list(self, out: list[dict], ctx: _Context) -> None:
        """Connections with an address on a threat list (see lists.py).

        A warning at most, because a list can be wrong. A single address of the
        second list is only a note: many of those are servers that were broken
        into and still carry ordinary websites, and they knock at everything the
        internet can reach. Not so if it came in to a remote-control, file or
        administration service.

        This PC's router and DNS servers are looked up themselves: which
        programs call them, and whether that was seen, does not matter.
        """
        near = []
        for text in ctx.snap.get("localNets") or []:
            with contextlib.suppress(ValueError):
                net = ipaddress.ip_network(text, strict=False)
                # One that is wider is no network of this PC's own: whoever gives out its address chose that size
                if net.prefixlen >= (16 if net.version == 4 else 48):
                    near.append(net)
        lifelines = set()
        for row in ctx.snap.get("listedLifelines") or []:
            remote = row["remote"]
            if _is_address(remote) and remote not in ctx.allow_ips and remote not in ctx.mine:
                lifelines.add(remote)
                self._emit(out, **self._a_listed_lifeline(row))
        about_lists = {"direction": None, "list": None, "network": None, "port": None, "proc": None,
                       "protocol": None, "lifeline": False, "addresses": 0}
        if old := ctx.snap.get("listsTooOld"):
            names = " and ".join(old)
            self._emit(out, key="listed:too-old", severity="warning", kind="listed", source=None,
                       title="A threat list is too old to be used",
                       detail=(f"No new copy of {names} could be had for {lists.MAX_AGE // 86400:.0f} days. Addresses "
                               "change hands, so the old copy is not compared any more, and a connection with an "
                               "address on it is not noticed. The card Threat lists on this page says what went "
                               "wrong at the last try. Everything else is watched as before."),
                       meta=dict(about_lists))
        if never := ctx.snap.get("listsNever"):
            self._emit(out, key="listed:never", severity="warning", kind="listed", source=None,
                       title="A threat list that is switched on never came",
                       detail=(f"It was first tried {lists.NONE_FOR // 86400:.0f} days ago or more, and there is no "
                               f"whole copy of {' and '.join(never)} yet. So a connection with an address on it "
                               "can go unnoticed. The card Threat lists on this page says what went wrong at the "
                               "last try. Everything else is watched as before."),
                       meta=dict(about_lists))
        if unread := ctx.snap.get("listsUnread"):
            which = "its settings, which say whether the lists are on," if unread == "settings" else "the threat lists"
            self._emit(out, key="listed:unread", severity="warning", kind="listed", source=None,
                       title="FirewallMate cannot read the threat lists" if unread == "lists" else
                             "FirewallMate cannot read whether the threat lists are on",
                       detail=(f"The file with {which} cannot be read. Another program may be holding it. Until it "
                               "can be read no list is compared or downloaded, so a connection with an address on "
                               "one is not noticed. FirewallMate tries again every half minute. If this stays, "
                               "restart the PC."),
                       meta=dict(about_lists))
        found: dict[tuple[str, str], dict[str, dict]] = {}
        for row in ctx.snap.get("listed") or []:
            remote = row["remote"]
            if (not _is_address(remote) or remote in ctx.allow_ips or remote in ctx.mine or ctx.zt_neighbour(remote)
                    or any(ipaddress.ip_address(remote) in net for net in near)):
                continue
            if remote in lifelines and row["direction"] == "out":
                # told above; and once it is put right, this is no news either
                self._told_already(f"listed:out:{clean_text(row['proc'], 48)}:{remote}", "warning")
                continue
            hosts = found.setdefault((row["direction"], clean_text(row["proc"], 48)), {})
            if remote not in hosts or hosts[remote]["last"] < row["last"]:
                hosts[remote] = row
        for (direction, proc), hosts in found.items():
            group, now, again = f"listed:{direction}:{proc}", time.time(), False
            known = group in self.seen
            when, since, loud = self._met_since.get(group, (0.0, set(), []))
            loud = [t for t in loud if 0 <= now - t < 86400]
            told = [self._one_listed(direction, proc, row, remote in lifelines, ctx.service(row["port"], proc)[1])
                    for remote, row in hosts.items()]
            more = max(row.get("more", 0) for row in hosts.values())        # those there was no place for
            worst_told = -1
            if known:       # the worst that was told of those still there: one that is gone does not make the next one
                # old, and neither does what one of them is now, before it was told
                worst_told = max((self._worst.get(e["key"], -1) for e in told
                                  if e["key"] in self.seen and e["key"] not in since), default=-1)
                self._worst[group] = worst_told
            if len(told) > self.LISTED_EACH:
                worst = max(told, key=lambda e: SEVERITY_RANK[e["severity"]])
                names = " and ".join(sorted({lists.GROUPS[e["meta"]["list"]].name for e in told}))
                since = since | {e["key"] for e in told if e["key"] not in self.seen        # new, or worse than told
                                 or SEVERITY_RANK[e["severity"]] > self._worst.get(e["key"], -1)}
                pause = self.REALERT_AFTER if len(since) > self.LISTED_EACH else self.LISTED_AGAIN
                again = bool(since) and not 0 <= now - when < pause
                first = sorted(told, key=lambda e: (e["key"] not in since, -SEVERITY_RANK[e["severity"]]))
                said = ", ".join(e["source"] for e in first[:5]) + (
                    f" and {len(hosts) - 5}{' or more' if more else ''} others" if len(hosts) > 5 else "")
                for event in told:                  # told with the others: no news when it stands alone again
                    self._told_already(event["key"], event["severity"])
                told = [{
                    **worst, "key": group, "source": None,
                    "title": f"{proc} and {len(hosts)}{' or more' if more else ''} addresses on a threat list",
                    "detail": (f"{proc} on this PC connected, or tried to connect, to {said} within a day. "
                               if direction == "out" else
                               f"{said} connected to {proc} on this PC within a day. ")
                    + (f"They are on {names}. A file-sharing program meets such addresses all the time, because it "
                       "talks to many strangers. Any other program should not: if you do not know why, find out what "
                       "the program is, and scan this PC with your antivirus. Nothing was blocked."),
                    "meta": {**worst["meta"], "lifeline": False, "addresses": len(hosts)}}]
            elif known:                             # a few now, and perhaps many again soon
                self.seen[group] = now
            for event in told:
                # one that was still to be told with the others is told by itself when they are gone
                self._emit(out, **event, again=again or event["key"] in since)
                if not out[-1].get("new"):
                    continue
                rank = SEVERITY_RANK[event["severity"]]
                few = event["key"] == group and len(since) <= self.LISTED_EACH
                if known and rank <= worst_told and (few or len(loud) >= self.LISTED_LOUD):
                    out[-1]["meta"] = {**event["meta"], "quiet": True}
                elif event["severity"] != "info":
                    loud.append(now)
                if known:
                    self._worst[group] = max(rank, self._worst.get(group, -1))
                if event["key"] == group:
                    when, since = now, set()
                else:
                    since = since - {event["key"]}
            if group in self.seen:
                self._met_since[group] = (when, since, loud)

    def _patterns(self, out: list[dict], ctx: _Context) -> None:
        """What the pattern database names on this PC (see patterns.py).

        A note or a warning, never more, whatever the row says. The words of
        the database are shown as what the database says, cleaned and cut.
        Nothing here is trusted, blocked or closed because of it.
        """
        found, now, state = ctx.snap.get("patterns"), time.time(), self._pattern_state()
        found = found if isinstance(found, dict) else {}
        version: int = found["version"] if type(found.get("version")) is int else 0
        state["told"] = {ident: at for ident, at in state["told"].items() if 0 <= now - at < self.DAILY}

        def emit(key: str, severity: Any, title: str, detail: str, source: str | None, meta: dict,
                 quiet: bool = False, to: list[dict] = out) -> None:
            severity = severity if severity in ("info", "warning") else "info"
            self._emit(to, key=key, severity=severity, kind="pattern", title=title, detail=detail, source=source,
                       meta={"pattern": None, "what": None, "port": None, "proc": None, "direction": None,
                             "version": version, **meta})
            if to[-1].get("new") and severity == "warning":
                ident = self._pattern_id(to[-1])
                if quiet or ident in state["told"]:             # an entry notifies once a day
                    to[-1]["meta"]["quiet"] = True
                elif all(row[0] != ident for row in state["waiting"]) \
                        and len(state["waiting"]) < self.PATTERN_WAITING:
                    state["waiting"].append([ident, clean_text(title, 160), clean_text(detail, 700)])
                    self._pattern_changed = True

        rows, unshown = (some if isinstance(some, list) else [] for some in (found.get("rows"), found.get("unshown")))
        aside: list[dict] = []      # warnings that got no place on the page: notified and written down all the same
        for row, to in [*((row, out) for row in rows[:patterns.ROWS]),
                        *((row, aside) for row in unshown[:patterns.MAX_ENTRIES])]:
            if not isinstance(row, dict):
                continue
            ident, kind = clean_text(row.get("id"), 40), row.get("kind")
            name, text = clean_text(row.get("name"), 40), clean_text(row.get("text"), 300)
            proc = clean_text(row.get("proc") or "?", 48)
            says = (f'The detection patterns say: "{text}" Only a pattern says this, and a pattern can be wrong. '
                    f"Nothing was closed or blocked. (Pattern {ident}, version {version} of the patterns.)")
            meta = {"pattern": ident, "what": kind, "proc": proc, "name": name, "says": text}
            if kind in ("program", "path"):
                path = clean_text(row.get("path"), 200)
                emit(f"pattern:{ident}:{path.lower()}", row.get("severity"), f"{name}: a program the detection "
                     "patterns name is running", f"{proc} runs on this PC, from {path}. It was known by "
                     f"{clean_text(row.get('how'), 60)}. {says}", None, meta, to=to)
            elif kind == "port" and type(row.get("port")) is int:
                port = row["port"]
                emit(f"pattern:{ident}:{port}", row.get("severity"), f"{name}: a program waits for connections at "
                     f"port {port}", f"{proc} on this PC accepts connections at port {port}, which the detection "
                     f"patterns name. {says}", None, {**meta, "port": port}, to=to)
            elif kind == "address":
                remote, direction = row.get("remote"), row.get("direction")
                if (not isinstance(remote, str) or not _is_address(remote) or remote in ctx.allow_ips
                        or remote in ctx.mine or ctx.zt_neighbour(remote) or direction not in ("in", "out")):
                    continue
                port = row.get("port") if type(row.get("port")) is int else None
                emit(f"pattern:{ident}:{direction}:{proc}:{remote}", row.get("severity"),
                     f"{name}: {proc} contacted an address the detection patterns name" if direction == "out"
                     else f"{name}: an address the detection patterns name connected to this PC",
                     (f"{proc} on this PC connected, or tried to connect, to {remote} (port {port}). "
                      if direction == "out" else f"{remote} connected to {proc} (port {port} here). ") + says,
                     remote, {**meta, "port": port, "direction": direction}, to=to)
        more = found.get("leftOut")
        if type(more) is int and more > 0:
            names = [str((event.get("meta") or {}).get("name")) for event in aside]
            others = (f" Warnings that are not on it: {', '.join(names[:patterns.ROWS])}"
                      + (f" and {len(names) - patterns.ROWS} more." if len(names) > patterns.ROWS else ".")
                      if names else "")
            emit("pattern:more", "info", f"{more} more matches of the detection patterns are not shown",
                 "So many at once mostly mean that a pattern is wrong. The first ones are on this page."
                 + others + " If they name what you know and use, report it, and the patterns are corrected.", None,
                 {"count": more})
        for fault in (found.get("faulty") or [])[:1]:
            emit("pattern:faulty", "info", "A detection pattern could not be compared",
                 f"It stopped with an error ({clean_text(fault, 120)}). The other patterns and everything else "
                 "are checked as before.", None, {})
        unused = clean_text(found.get("unused") or "", 160)
        if unused:
            emit("pattern:not-used", "warning", "The newest detection patterns are not in use" if version
                 else "No detection patterns are in use",
                 f"{unused[0].upper()}{unused[1:]}. "
                 + (f"Version {version} is used instead, and what only newer ones name is not warned about. "
                    if version else "What only the patterns name is not warned about. ")
                 + "Everything else is watched as before. Press Update now in the card Detection patterns on this "
                 "page. If that does not help, restart the PC.", None, {"state": "not-used"})
        aged = found.get("age")
        age: dict = aged if isinstance(aged, dict) else {}
        if age.get("expired"):
            self._expired_version = version
        elif age.get("expired") is False and any(row[0] == "expired" for row in state["waiting"]):
            state["waiting"] = [row for row in state["waiting"] if row[0] != "expired"]     # a newer one came meanwhile
            self._pattern_changed = True
        if age.get("expired") and not age.get("waits"):
            problem, title = clean_text(age.get("problem"), 160), "The detection patterns are out of date"
            if age.get("kind") == "program":
                title = "The detection patterns need a newer FirewallMate"
                why = (f"A newer database is there, but {problem or 'it needs a newer FirewallMate'}. Update "
                       "FirewallMate to get it.")
            elif age.get("kind") == "held":
                why = (f"No newer one can be looked for: {problem}. If that goes on, restart the PC, and then press "
                       "Update now in the card Detection patterns on this page.")
            elif age.get("daily") is False:
                why = ("The daily check for a newer one is switched off. Press Update now in the card Detection "
                       "patterns on this page, or switch the daily check on there.")
            elif problem:
                why = (f"The last check for a newer one failed: {problem}. If that goes on, somebody may be keeping "
                       "updates from this PC. Press Update now in the card Detection patterns on this page.")
            elif age.get("kind") == "updated":
                why = ("The last check brought a newer one, and that is out of date too. Either none was published "
                       "since, or somebody hands an old one to this PC. Press Update now in the card Detection "
                       "patterns on this page.")
            else:
                why = ("The last check found no newer one. Either none was published yet, or somebody keeps it from "
                       "this PC. Press Update now in the card Detection patterns on this page.")
            emit("pattern:expired", "warning", title,
                 f"Version {version} was good until {clean_text(age.get('expiredOn'), 10)}. {why} Its patterns "
                 "stay in use, and everything else is watched as before.", None,
                 {"state": "expired"}, quiet=age.get("told") is True)
        elif age.get("failingDays"):
            emit("pattern:failing", "info", "The detection patterns could not be checked for days",
                 f"No check for newer patterns got through for {clean_text(age['failingDays'], 6)} days"
                 + (f" (the last one: {clean_text(age.get('problem'), 160)})" if age.get("problem") else "")
                 + ". The patterns that are there stay in use.", None, {"state": "failing"})

    def _told_already(self, key: str, severity: str) -> None:
        self._worst[key] = max(SEVERITY_RANK[severity], self._worst.get(key, -1) if key in self.seen else -1)
        self.seen[key] = time.time()

    @staticmethod
    def _a_listed_lifeline(row: dict) -> dict:
        group = lists.SOURCES[row["list"]].group
        name, about = lists.GROUPS[group][:2]
        return {"key": f"listed:lifeline:{row['remote']}", "severity": "warning", "kind": "listed",
                "title": "This PC's router or DNS server is on a threat list", "source": row["remote"],
                "detail": (f"{row['remote']} is set as this PC's router, DNS or DHCP server, and it is on {name}, "
                           f"{about}. A DNS server decides which computer you reach when you open a website. If you "
                           "did not set this one yourself, somebody may have changed it: check the DNS setting of "
                           "this PC and of your router. A list can be wrong, and an address can have a new owner. "
                           "Nothing was blocked."),
                "meta": {"direction": "out", "list": group, "network": row["network"], "port": None, "proc": None,
                         "protocol": None, "lifeline": True, "addresses": 1}}

    @staticmethod
    def _one_listed(direction: str, proc: str, row: dict, lifeline: bool, control: bool) -> dict:
        remote, port, group = row["remote"], row["port"], lists.SOURCES[row["list"]].group
        name, about = lists.GROUPS[group][:2]
        last = time.localtime(row["last"])
        when = time.strftime("%H:%M", last) + ("" if last.tm_yday == time.localtime().tm_yday else " yesterday")
        on = f"The address is on {name}, {about}."
        severity = "warning"
        if direction == "in":
            others = ", and others" if row.get("others") else ""
            title = "An address on a threat list connected to this PC"
            detail = (f"{remote} connected to {proc} (port {port} here{others}), last at {when}, and the program "
                      f"accepted it. {on} What it did there cannot be seen from here. If nobody outside should reach "
                      "this program, close its port in your router or firewall. Nothing was blocked.")
            if group == "hosts" and not control and not lifeline:
                severity = "info"
                detail += " Such machines try every address on the internet, so this is only a note."
        else:
            title = f"{proc} contacted an address on a threat list"
            detail = (f"{proc} on this PC connected, or tried to connect, to {remote} (port {port}), last at {when}. "
                      f"{on} ")
            if group == "hosts":
                severity = "info"
                detail += ("Many of those are servers that were broken into and still carry ordinary websites, so this "
                           "is only a note.")
            else:
                detail += ("That alone does not prove that something is wrong: a list can be wrong, and an address can "
                           "have a new owner. If you do not know why this program would connect there, find out what "
                           "it is, and scan this PC with your antivirus. If it is a web browser, most often a "
                           "page, or an advertisement on it, came from there. Nothing was blocked.")
        return {"key": f"listed:{direction}:{proc}:{remote}",
                "severity": severity, "kind": "listed", "title": title,
                "detail": detail, "source": remote,
                "meta": {"direction": direction, "list": group, "network": row["network"], "port": port, "proc": proc,
                         "protocol": row["protocol"], "lifeline": lifeline, "addresses": 1}}

    def _senses(self, out: list[dict], ctx: _Context) -> None:
        """Say so when one thing the watch rests on cannot be read, pass after pass.

        A pass can succeed with a part missing. The page names the part, but
        nobody looks at the page all day.
        """
        errors = ctx.snap.get("errors") or {}
        if ctx.snap.get("elevated") is not True:
            return                      # without administrator rights most of it is expected to be missing
        for names, what, severity, always in self.SENSES:
            why = next((str(errors[name]) for name in names if errors.get(name)), None)
            before = self._dark.get(what, 0)
            if why is None:
                self._saw.add(what)
                self._dark[what] = 0
                if what in self._dark_said:
                    self._dark_said.discard(what)
                    self.seen.pop(f"sense:{what}", None)        # going blind again is news again
                    back = {
                        "key": f"sense:{what}:back", "severity": "info", "kind": "part-blind",
                        "title": f"FirewallMate can see {what} again", "source": None, "ts": _now(), "new": True,
                        "detail": f"They could not be read for {before} passes. What happened meanwhile may be missing."
                                  if what in ("sign-ins", "network connections")
                                  else f"This could not be read for {before} passes.",
                        "meta": {"state": "recovered", "failedPasses": before}}
                    self._announce(back, "✅")
                    self._unwritten.append(back)
                continue
            if not always and what not in self._saw:
                continue
            self._dark[what] = before + 1
            since = self._dark_since[what] = self._dark_since.get(what, 0.0) if before else time.monotonic()
            if before + 1 < self.DARK_PASSES or time.monotonic() - since < self.DARK_SECONDS:
                continue
            self._dark_said.add(what)
            self._emit(out, key=f"sense:{what}", severity=severity, kind="part-blind",
                       title=f"FirewallMate cannot see {what}",
                       detail=(f"This part could not be read for {before + 1} passes in a row "
                               f"({clean_text(why, 160)}). The rest is still watched. "
                               + ("What this page says about sign-ins is from before. " if what == "sign-ins" else "")
                               + "If this does not clear by itself, restart the PC."),
                       meta={"state": "blind", "failedPasses": before + 1})
        # An empty list because nothing could be read must not clear the page
        mine = [e for e in out if e["kind"] in ("failed-logon", "remote-logon")]
        if self._dark.get("sign-ins"):
            shown = {e["key"] for e in mine}
            for event in self._sign_in_findings:
                if event["key"] not in shown:
                    out.append(event)
                    self.seen[event["key"]] = time.time()
        else:
            self._sign_in_findings = [{k: v for k, v in e.items() if k != "new"} for e in mine]

    def listeners(self, snap: dict) -> Listeners:
        """Who takes connections by this pass, with those that did a moment ago: a service may be starting again."""
        now = time.monotonic()
        return Listeners(snap, {place: seen for place, seen in dict(self._listened).items()
                                if now - seen[0] <= self.LISTEN_MEMORY_SECONDS})

    # 0. What does not fit this PC -----------------------------------------
    def _unusual(self, out: list[dict], ctx: _Context) -> None:
        """What the baseline has not seen before (see novelty.py).

        `snap["visits"]` holds who was here since the last pass by the word of
        Windows' connection events, most of them gone again (arrivals.py)."""
        snap = ctx.snap
        listening = self.listeners(snap)
        classes, start = vpn.interface_classes(snap), dynamic_port_start(snap)
        rows: list[dict] = []
        visits: list[dict] = []
        for c in [*(c for c in snap.get("tcp") or [] if is_live(c)), *(snap.get("visits") or [])]:
            if (ctx.chatter(c)
                    or to_itself(norm_ip(c.get("local")), norm_ip(c.get("remote")), ctx.mine)):
                continue
            how, visit = classify_connection(c, listening, classes, start), "at" in c
            if (visit or how["direction"] == "inbound") and how["via"] in ("zt", "vpn", "lan"):
                (visits if visit else rows).append({
                    **c, "via": how["via"], "mayBeOurs": not visit and self._may_be_ours(how, c)})
        failed: dict[str, set[int]] = {}
        refused: dict[str, list[dict]] = {}
        for r in snap.get("failedLogons") or []:
            ip, when = norm_ip(r.get("srcIp")), event_epoch(r.get("time"))
            if _is_address(ip) and not ctx.from_here(r):
                failed.setdefault(ip, set()).add(int((time.time() if when is None else when) // 86400))
                refused.setdefault(ip, []).append(r)
        for event in self.baseline.look(novelty.inbound_rows(rows), novelty.listener_rows(snap),
                                        set(failed), ctx.allow_ips, CONTROL_PORTS | set(ctx.control), start, failed,
                                        novelty.inbound_rows(visits), {ip: _last(r) for ip, r in refused.items()}):
            self._emit(out, **event)

    def _false_names(self, out: list[dict], ctx: _Context) -> None:
        """A program that uses the network under the name of one of Windows' own (names.py). Also in the first
        days, when nothing else is called unusual: whatever is normal here, this is not.

        `snap["programs"]` has the programs that Windows' connection events told of in the last day."""
        found: dict[tuple[str, str], tuple[str, str]] = {}
        for c in ctx.snap.get("tcp") or []:
            if c.get("state") != "Listen":
                continue
            for path in novelty.files_of(c) or [""]:
                its_own, folder = etw.describe(path)
                # its file can have another name by now, and its name may not have been read
                for proc in dict.fromkeys(clean_text(name or "", 48) for name in (c.get("proc"), path and its_own)):
                    real = false_name(proc, folder, path)
                    if real:
                        found[(proc.lower(), folder)] = (proc, real)
        for name, folder in ctx.snap.get("programs") or []:
            proc = clean_text(name, 48)
            real = false_name(proc, folder)
            if real:
                found.setdefault((proc.lower(), "windows" if folder == MISPLACED else folder), (proc, real))
        for (key, folder), (proc, real) in found.items():
            place = {"user-writable folder": "a folder where any program can put files, such as Downloads or Temp",
                     "windows": "the Windows folder", "program files": "the Program Files folder",
                     "unknown": "a folder that is not known"}.get(folder, "a folder outside Windows")
            same = has_the_name(key, real)
            # No harmless reason is named for svchost in Downloads: that is what this rule is there for
            chance = folder == "program files" or (not same and folder != "user-writable folder")
            self._emit(
                out, key=f"unusual:false-name:{key}|{folder}", severity="warning", kind="unusual", source=None,
                title=f"{proc} has {'the' if same else 'almost the'} name of a program of Windows and is not that one",
                detail=(f"{proc} uses the network, and its file is in {place}. "
                        + (f"Windows has a {real} of its own, and this is another file. " if same else
                           f"The program of Windows is called {real}. ")
                        + "Unwanted programs borrow such names so that nobody looks twice. "
                        + ("Now and then an honest program has a name like that by chance, or brings a copy of the "
                           "real one along. " if chance else "")
                        + "If you do not know this one, end it and scan this PC with your antivirus."),
                meta={"problem": "false-name", "proc": proc, "looksLike": real, "place": folder,
                      **({"loose": True} if folder == "user-writable folder" else {})})

    def _may_be_ours(self, how: dict, c: dict) -> bool:
        """Whether a program here may have opened this connection itself. Every finding that comes from it says so
        for the AI firewall, which then asks the owner: see Responder.consider.

        Nothing listens at its port, Windows did not see it come in, and no shell holds it. `how` is
        what classify_connection said, and _connections has to be first: it knows who came in."""
        return (how["unlistened"] and (norm_ip(c.get("remote")), c.get("lport")) not in self._came_in
                and clean_text(c.get("proc") or "?", 48).lower() not in _SHELLS)

    # 1. Inbound connections ------------------------------------------------
    def _connections(self, out: list[dict], ctx: _Context, only_heard: bool = False) -> None:
        """Somebody else's machine connected to a port on this one.

        Only genuine *inbound* traffic counts: a connection whose local port
        is one we listen on. An outbound SSH session picks an ephemeral local
        port and must never be reported as someone reaching in.

        The door matters. Over ZeroTier or another VPN any inbound connection
        is reported, critical on a remote-control port. From the local
        network only the remote-control ports are, as a warning: neighbours
        talk to each other all day, and a note for every one of those
        connections is how this tool earns being switched off.

        `snap["heard"]` holds who came in lately by the word of Windows'
        connection events (arrivals.py), also between two passes. With
        `only_heard` nothing else is reported, and `snap` is the last pass's.
        """
        snap = ctx.snap
        listening = self.listeners(snap)
        for place, pid in listening.now.items():
            if not only_heard:
                self._listened[place] = (time.monotonic(), pid)
        for place in [p for p, (last, _) in self._listened.items()
                      if time.monotonic() - last > self.LISTEN_MEMORY_SECONDS]:
            del self._listened[place]
        classes = vpn.interface_classes(snap)
        dynamic_start = dynamic_port_start(snap)

        # Who came in by the word of Windows. That is told once, so it is kept for as long as the connection is there.
        self._came_in |= _visitors([*(snap.get("heard") or []), *(snap.get("visits") or [])])
        if not only_heard:
            self._came_in &= _visitors([*(snap.get("tcp") or []), *(snap.get("heard") or [])])
        found: dict[str, dict] = {}
        strangers: dict[str, list[dict]] = {}       # program and port -> who came to it from the internet
        for c in [*(snap.get("tcp") or []), *(snap.get("heard") or [])]:
            if not is_live(c):
                continue
            remote = norm_ip(c.get("remote"))
            if not remote or remote in ctx.allow_ips or to_itself(norm_ip(c.get("local")), remote, ctx.mine):
                continue
            heard, udp = c.get("heard") is True, c.get("protocol") == "udp"
            if heard and remote in ctx.trusted_ips and c["at"] <= ctx.moved[remote]:
                continue                        # that was still the device that is trusted
            told = found.get(f"conn:{remote}:{c.get('lport')}") if heard else None
            if told and told["severity"] != "info":
                continue                        # open during the pass, or the UDP half of the same visit
            how = classify_connection(c, listening, classes, dynamic_start)
            lport = c.get("lport")
            taken = (remote, lport) in self._came_in
            if heard:                           # Windows said so: a program here took it
                how.update(direction="inbound", unlistened=False, unsure=False)
            elif taken and not only_heard:      # and that stays true for as long as it is open
                how.update(direction="inbound", unsure=False)
            if (how["direction"] != "inbound" and not how["unsure"]) or how["via"] not in ("zt", "vpn", "lan"):
                continue
            if ctx.chatter(c):
                continue
            # A remote-control program is one on any port; a number like 4000 alone says little.
            tool = (snap.get("remotePids") or {}).get(c.get("pid"))
            proc = clean_text(c.get("proc") or "?", 48)
            svc, control = ctx.service(lport, proc)
            # Nothing calls out from a port for remote control or files: whoever is there came in. A remote-control
            # program at a port of its own may.
            how["either"] = how["either"] and not control and not heard and not taken
            if tool:
                svc, control = f"{tool} (remote control)", True
            label = (svc if tool else _named(svc, lport, proc)) if svc else f"port {lport}"
            local = norm_ip(c.get("local"))
            via = how["via"]
            if via == "zt":
                who, where = "ZeroTier peer", f"ZeroTier IP {local}"
                sev = "critical" if control else "warning"
            elif via == "vpn":
                product = how["product"] or "another VPN"
                who, where = "VPN peer", f"{product} address {local}"
                sev = "critical" if control else "warning"
            else:
                internet = _beyond_lan(remote, ctx.mine)
                if not control:
                    if internet and not udp:
                        # its temporary ports are one, unless nobody knows which program it is
                        at = lport if lport < dynamic_start or proc == "?" else "high"
                        strangers.setdefault(f"{proc.lower()}|{at}", []).append(
                            {**c, "remote": remote, "local": local, "proc": proc, "service": svc,
                             "either": how["either"]})
                    continue
                who = "Internet host" if internet else "LAN host"
                where = f"address {local}"
                sev = "critical" if internet else "warning"
            title = f"{who} connected to {label}"
            detail = f"{remote} is connected to your {label} on {where} (process: {proc})"
            if how["either"]:
                detail += _maybe_called(proc, c["rport"])
            if how["unlistened"]:
                sev = "warning"
                title = f"{who} connected to port {lport}, which nothing listens on"
                detail = (f"{remote} has a connection to local port {lport} on {where} "
                          f"(process: {proc}), but nothing is listening there now. ")
                detail += ("Windows saw it come in: a program here accepted this one and then stopped listening."
                           if taken else
                           "Windows does not pick a port that low for connections it opens itself, so most "
                           "likely a program here accepted this one and then stopped listening. "
                           "A program that asked for this very port to call out looks the same.")
            elif how["unsure"]:
                sev = "info"
                title = f"A connection between port {lport} here and a service port of {remote}"
                detail = (f"Local port {lport} on {where} (process: {proc}) is connected to port {c.get('rport')} of "
                          f"{remote}. Nothing is listening on the port here now, and either side may have opened "
                          "it: a program here that asked for this port, or somebody who chose theirs to look "
                          "like a service.")
            if heard:
                when = time.strftime("%H:%M:%S", time.localtime(c["at"]))
                if udp:
                    sev, title = "warning", f"{who} sent something to {label} over UDP"
                    detail = (f"{remote} sent something to your {label} on {where} over UDP (process: {proc}), last at "
                              f"{when}. It may not have been answered, and the sender's address can be forged.")
                else:
                    detail = (f"{remote} connected to your {label} on {where} (process: {proc}), last at {when}. "
                              "It may have ended already.")
            # UDP has a key of its own: when the real connection follows, that must still alert
            key = f"conn:{remote}:{'udp' if udp else ''}{lport}"
            if key in found and SEVERITY_RANK[found[key]["severity"]] >= SEVERITY_RANK[sev]:
                continue
            found[key] = {
                "key": key, "severity": sev, "kind": "zt-inbound" if via == "zt" else "inbound",
                "title": title, "detail": detail, "source": remote,
                "meta": {"port": lport, "service": svc, "proc": proc, "via": via,
                         "nwid": c.get("ztNwid"), "local": local, "unlistened": how["unlistened"],
                         **({"mayBeOurs": True} if self._may_be_ours(how, c) else {}),
                         **({"either": True} if how["either"] else {}),
                         **({"heard": True} if heard else {}), **({"protocol": "udp"} if udp else {})}}
        lately = [e for e in found.values() if e["meta"].get("heard")]
        for event in [*(e for e in found.values() if not (only_heard or e["meta"].get("heard"))),
                      *self._grouped(lately, snap.get("heardLeftOut") or 0)]:
            self._emit(out, **event)
        places: dict[int, set[tuple[str, str]]] = {}        # port -> which programs wait there, and in what folder
        for c in snap.get("tcp") or []:
            if c.get("state") == "Listen" and isinstance(c.get("lport"), int) and not is_loopback(c.get("local")):
                path = novelty.file_of(c)          # "System": what the collector has for Windows itself, no file
                places.setdefault(c["lport"], set()).add((clean_text(c.get("proc") or "?", 48).lower(),
                                                          "windows" if path == "System" else etw.describe(path)[1]))
        for name, came in strangers.items():
            seen = [c for c in came if not c.get("heard")]
            if only_heard and seen:
                continue                            # told by the last pass, and still there
            self._open_to_the_internet(out, name, seen or came, len({c["remote"] for c in came}), places,
                                       called=all(c["either"] for c in came))

    # Web servers are there to be reached, if an administrator put them there.
    WEB_PORTS = frozenset({80, 443})

    def _open_to_the_internet(self, out: list[dict], name: str, came: list[dict], count: int,
                              places: dict[int, set[tuple[str, str]]], called: bool) -> None:
        """A program at an ordinary port took a connection from the internet: a server or a game that
        somebody opened on purpose, or a way in that nobody knows of. It is about the program and not
        the visitor, so it is told once, as a warning, and is a note from the next day on."""
        last = max(came, key=lambda c: c.get("at") or 0)
        port, proc = last["lport"], last["proc"]
        # All of that name count, and all at the port if none has it: one may be there to look like another
        there = places.get(port, set())
        folders = {place for owner, place in there if owner == proc.lower()} or {place for _, place in there}
        if isinstance(last.get("folder"), str) and last["folder"] != "unknown":
            folders.add(last["folder"])
        loose = "user-writable folder" in folders
        if port in self.WEB_PORTS and folders and folders <= {"windows", "program files"} and (
                proc.lower() not in _SHELLS):               # no administrator put one of those there to be reached
            return
        name += "|loose" if loose else ""
        ago = self.baseline.told_reached(name)
        who = "A program" if proc == "?" else proc
        others = f" and {count - 1} other address{'' if count == 2 else 'es'}" if count > 1 else ""
        when = f", last at {time.strftime('%H:%M:%S', time.localtime(last['at']))}" if last.get("heard") else ""
        self._emit(
            out, key=f"reached:{name}", severity="warning" if ago is None or ago < 86400 else "info", kind="inbound",
            title=f"{who} on this PC can be reached from the internet",
            detail=(f"{last['remote']}{others} on the internet connected to port {port} here{when}, and "
                    f"{'a program' if proc == '?' else proc} took it"
                    + (_maybe_called(proc, last["rport"]) if called else "") + ". "
                    + (novelty.LOOSE if loose else "")
                    + "A server, a game for several players or file sharing that you opened yourself does this, and "
                      "then all is well: it is not told again for 90 days. If you do not know why, close the "
                      "program and that port in your router, and scan this PC with your antivirus."),
            meta={"port": port, "service": last["service"], "proc": proc, "via": "lan", "nwid": None,
                  "local": last["local"], "unlistened": False, "visitors": count, "loose": loose,
                  **({"either": True} if called else {}),
                  **({"heard": True} if last.get("heard") else {}), **({"quiet": True} if ago is not None else {})},
            again=ago is None)                  # after 90 days also if it was reached all the time

    # One visitor at more doors than this is trying doors: one alert, not one a door.
    DOORS = 6
    # Of those heard lately, more visitors than this are one line after the first ones.
    VISITORS = 40

    def _grouped(self, heard: list[dict], left_out: int) -> list[dict]:
        """Findings about who came in lately, so that a scan or a flood is a few lines and not thousands."""
        def rank(event: dict) -> int:
            return SEVERITY_RANK[event["severity"]]
        def udp(event: dict) -> bool:
            return event["meta"].get("protocol") == "udp"
        # What came over UDP is counted by itself: anybody can write the address of another device on it, and what is
        # said about that device must not rest on it.
        by_source: dict[tuple[str, bool], list[dict]] = {}
        for event in heard:
            by_source.setdefault((event["source"], udp(event)), []).append(event)
        rows: list[dict] = []
        for (source, forgeable), events in by_source.items():
            services = {e["meta"]["port"]: e["meta"]["service"] for e in events if e["meta"]["service"]}
            ports = sorted({e["meta"]["port"] for e in events},
                           key=lambda p: (p not in services or p in LESSER_PORTS, p))
            if len(ports) <= self.DOORS:
                rows += events
                continue
            worst = max(events, key=rank)
            named = ", ".join(f"{p} ({services[p]})" if p in services else str(p) for p in ports[:12])
            rows.append({**worst, "key": f"doors:{'udp:' if forgeable else ''}{source}",
                         "title": f"One device reached {len(ports)} ports on this PC",
                         "detail": f"{source} reached these ports within ten minutes: {named}"
                                   + (f" and {len(ports) - 12} more" if len(ports) > 12 else "")
                                   + ". A device that tries many ports is often looking for a way in."
                                   + (" All of it came over UDP, where the sender's address can be forged."
                                      if forgeable else ""),
                         "meta": {**{k: v for k, v in worst["meta"].items() if k != "protocol"}, "ports": ports[:100],
                                  "portCount": len(ports), **({"protocol": "udp"} if forgeable else {})}})
        # the worst first, of those what is certain to come from that address, and then the ones already told about, so
        # that the list does not change by itself
        rows.sort(key=lambda e: (-rank(e), udp(e), e["key"] not in self.seen))
        rows, rest = rows[:self.VISITORS], rows[self.VISITORS:]
        if rest or left_out:
            count = len(rest) + left_out
            rows.append({"key": "conn:many", "severity": rest[0]["severity"] if rest else "warning",
                         "kind": "conn-flood", "source": None,
                         "title": "Many devices are reaching this PC at once",
                         "detail": f"{count} more connection{'' if count == 1 else 's'} came in within ten minutes "
                                   "than are listed one by one. This can be a flood or a scan from many addresses.",
                         "meta": {"count": count, "heard": True}})
        return rows

    @staticmethod
    def _relayed(own: str, recent: list[dict], ctx: _Context) -> bool:
        """Whether failures from this PC's own address in the last hour look passed on.

        Windows trying its own file shares is refused under this PC's name, with
        one account, a burst at a time. So on a network address of ours more than
        20 count only if they lack that name or go through several accounts, or
        if there are far too many for that. Over loopback 20 are odd enough.
        """
        if len(recent) <= 20:
            return False
        if own in _LOOPBACK or len(recent) > 100:
            return True
        unnamed = sum(clean_text(i.get("workstation") or "", 48).upper() != ctx.host for i in recent)
        accounts = {clean_text(i.get("user") or "", 64).lower() for i in recent} - {"", "-"}
        return unnamed > 20 or len(accounts) > 3

    # 2. Failed sign-ins ------------------------------------------------------
    def _failed_sign_ins(self, out: list[dict], ctx: _Context) -> None:
        """Bucket failures by where the attempt actually came from.

        A failure whose source is one of our own addresses never crossed the
        network: Windows talks to its own SMB endpoint when something here
        enumerates the LAN, and gets refused. Reporting that as an intruder is
        the mistake the "self" bucket exists to prevent.

        A failure with no source address is only "at the keyboard" if its
        logon type needs a keyboard. Windows can write 127.0.0.1 or ::1 for
        those too, which says no more. Over Remote Desktop this PC's own address
        is the mark of a tunnel. A network sign-in without an address is
        the opposite of harmless: all Windows kept is a workstation name the
        caller made up, so those are counted together whatever name they give.

        Nor is every keyboard-type failure a person: one asked for by a program
        outside the Windows folder is that program's doing, and is named. A web
        browser checking whether the password is blank names no account and
        cannot be a guess, so it is only ever a note.

        An SSH or web server is a program here too, but the password it asks
        Windows about came from somebody else. So that is graded like a sign-in
        from the network without an address.
        """
        buckets: dict[tuple[str, str], list[dict]] = {}
        own: dict[str, list[dict]] = {}         # by address of this PC, whatever they are told as
        for f in ctx.snap.get("failedLogons") or []:
            raw = norm_ip(f.get("srcIp"))
            ltype = clean_text(f.get("logonType"), 8)
            service = _by_program(clean_text(f.get("process") or "", 48))
            if ctx.from_here(f):
                own.setdefault(raw, []).append(f)
            if _through_a_tunnel(f, ltype, ctx):
                bucket = ("tunnel", raw)
            elif raw and raw != "-" and not (raw in _LOOPBACK and ltype in KEYBOARD_LOGON_TYPES):
                bucket = ("self", raw) if ctx.from_here(f) else ("remote", clean_text(raw, 64))
            elif service or ltype == "8":       # 8: a password that was handed to a server here as it is
                bucket = ("service", service or "")
            elif ltype in KEYBOARD_LOGON_TYPES and f.get("callerOutsideWindows") is True:
                # a program outside Windows asked; nobody was at a sign-in screen
                proc = clean_text(f.get("process") or "", 48).lower()
                blank = clean_text(f.get("user") or "", 64) in ("", "-")
                # LogonUser from a program, as the browsers' check is made
                api = clean_text(f.get("logonProcess") or "", 16).lower() == "advapi"
                bucket = ("browser", "this PC") if proc in BROWSERS and blank and api else ("program", "this PC")
            elif ltype in KEYBOARD_LOGON_TYPES:
                bucket = ("local", "this PC")
            elif ltype in PROGRAM_LOGON_TYPES or f.get("localCaller") is True:
                bucket = ("program", "this PC")
            else:
                bucket = ("unrecorded", "")
            buckets.setdefault(bucket, []).append(f)

        for rows in own.values():
            rows[:] = _recent(rows, self.RECENT_SECONDS)
        relayed = {ip for ip, rows in own.items() if self._relayed(ip, rows, ctx)}
        guessing: list[dict] = []        # recent failures that crossed the network
        guessers: set[tuple[str, str]] = set()
        typos: set[tuple[str, str]] = set()     # of those, trusted addresses with a few failures each
        # and those of the last day, by source, without the trusted ones
        slowly: dict[tuple[str, str], list[dict]] = {}
        for (origin, src), found in buckets.items():
            told = ctx.told_of(src, found)
            trusted, items = not told, told or found
            users = sorted({clean_text(i.get("user") or "", 64) or "an unknown account"
                            for i in items})
            users = ["an unknown account" if u == "-" else u for u in users]
            who = _some_names([u for u in users if u != "an unknown account"], 4, "an unknown account" in users)
            _, _, latest = _newest(items)
            n = len(items)
            plural = "s" if n > 1 else ""
            recent = _recent(items, self.RECENT_SECONDS)
            today = _recent(items, self.DAILY)
            if today and origin in ("remote", "unrecorded", "service", "tunnel") and not trusted:
                slowly[(origin, src)] = today
            zt_nwid = None
            source = None
            unclear = False
            extra: dict = {}

            if origin == "self":
                # our own address on both ends - never an intrusion signal...
                sev = "info"
                title = f"{n} self-originated sign-in failure{plural} ({src})"
                detail = (f"{src} {ctx.own_words(src)}, so this is Windows authenticating "
                          f"to one of its own services as {who} and being refused. No remote "
                          "party is involved, unless a program here passes on what it is sent. "
                          f"Latest: {latest}")
                others = sorted({clean_text(i.get("workstation") or "", 48) for i in items
                                 if clean_text(i.get("workstation") or "", 48).upper() not in ("", "-", ctx.host)})
                if src in relayed:
                    # ...unless something on this PC is relaying them in bulk
                    sev = "warning"
                    detail = (f"{len(own[src])} sign-ins, also as {who}, failed in the last hour from "
                              f"{src}, which {ctx.own_words(src)}. A few are Windows "
                              "talking to itself; this many suggests a program here is passing "
                              "on attempts for someone else - a tunnel or port forwarder that "
                              f"hides where they really come from. Latest: {latest}")
                elif others:
                    # Windows talking to itself gives this PC's name
                    sev = "warning"
                    detail = (f"Somebody failed to sign in as {who} from {src}, which {ctx.own_words(src)}, but gave "
                              f"the name of another machine: {_some_names(others, 3)}. "
                              "So a program here may be passing on attempts for someone else, such as a tunnel, a "
                              f"port forwarder or a virtual machine. Latest: {latest}")
            elif origin == "tunnel":
                sev = "critical" if n >= 5 else "warning"
                title = f"{n} failed Remote Desktop sign-in{plural} through a local tunnel"
                detail = (f"Somebody failed to sign in as {who} over Remote Desktop from {src}, which "
                          f"{ctx.own_words(src)}. A Remote Desktop session cannot start from the PC it is on, so a "
                          f"program here is forwarding it for someone else. Latest: {latest}")
                guessing += recent
                if recent:
                    guessers.add((origin, src))
            elif origin == "local":
                # a mistyped password is not a brute force; hold the line higher
                sev = "warning" if n >= 5 else "info"
                title = f"{n} failed sign-in attempt{plural} at the keyboard"
                detail = f"Someone at the keyboard failed to sign in as {who}. Latest: {latest}"
            elif origin == "browser":
                # names no account, so it cannot be a guess at anyone's password
                sev = "info"
                procs = sorted({clean_text(i.get("process") or "", 48) for i in items} - {"", "-"})
                title = f"A web browser checked for a blank password ({', '.join(procs[:3])})"
                detail = ("Browsers built on Chromium, such as Edge and Chrome, ask Windows whether "
                          "your account's password is blank the first time a browser profile is "
                          "used. Windows logs each check as a failed sign-in with no account name. "
                          "No account was named, so this was not an attempt to guess a password. "
                          + (f"There are {n} such entries in the last day. " if n > 1 else "")
                          + f"Latest: {latest}")
                if any(norm_ip(i.get("srcIp")) in relayed for i in items):
                    sev = "warning"
                    detail += (". But more than 20 sign-ins from this PC itself failed within the last hour, which is "
                               "more than a browser needs. Find out which program that is.")
                extra["process"] = procs[:3]
            elif origin == "program":
                sev = "warning" if n >= 5 else "info"
                procs = sorted({clean_text(i.get("process") or "", 48) for i in items} - {"", "-"})
                title = f"{n} failed sign-in attempt{plural} by a program on this PC"
                keyboard = any(clean_text(i.get("logonType"), 8) in KEYBOARD_LOGON_TYPES
                               for i in items)
                named = f" ({', '.join(procs[:3])})" if procs else ""
                if keyboard:
                    # a program asking Windows to check a password as if typed:
                    # could be an app's own prompt, could be guessing
                    detail = (f"A program on this PC{named} asked Windows to check a password "
                              f"for {who}, and it was wrong. If you do not recognise the program, "
                              f"find out what it is. Latest: {latest}")
                else:
                    detail = (f"A service, scheduled task or program on this PC{named} failed to "
                              f"sign in as {who}. That is usually a saved password that is out "
                              f"of date. Latest: {latest}")
            elif origin == "service":
                sev = "critical" if n >= 5 else "warning"
                procs = sorted({clean_text(i.get("process") or "", 48) for i in items} - {"", "-"})
                through = ", ".join(procs[:3]) or "a program on this PC"
                title = f"{n} failed sign-in attempt{plural} through {through}, source not recorded by Windows"
                detail = (f"{n} sign-in{plural} as {who} through {through} failed. A program that asks Windows in "
                          "this way, such as an SSH or web server, was mostly given the password by another machine, "
                          "and Windows does not write down by which one. If others can reach that program, somebody "
                          f"may be guessing passwords. Latest: {latest}")
                extra["process"] = procs[:3]
                guessing += recent
                if recent:
                    guessers.add((origin, src))
            elif origin == "unrecorded":
                names = sorted({clean_text(i.get("workstation") or "", 48) for i in items}
                               - {"", "-"})
                # The caller chooses the name, so it makes this no smaller. Under this PC's own name, or
                # with none, it can be a program here as well: a few of those are told once a day only.
                sev = "critical" if n >= 5 else "warning"
                here_too = all(w.upper() == ctx.host for w in names)
                unclear = n < 5 and here_too
                title = f"{n} failed sign-in attempt{plural}, source not recorded by Windows"
                detail = (f"{n} network sign-in{plural} as {who} failed and Windows recorded no "
                          "source address"
                          + (f". The caller gave the workstation name {_some_names(names, 3)}, "
                             "which the caller chooses and "
                             "which proves nothing" if names else "")
                          + (". A program on this PC that signs in to the PC itself looks like this, and so does "
                             "somebody on the network who gives this PC's name or none" if here_too else "")
                          + f". Latest: {latest}")
                extra["workstations"] = len(names)
                guessing += recent
                if recent:
                    guessers.add((origin, src))
            else:
                zt_nwid = ctx.zt_network(src)
                guessing += recent
                if recent:
                    guessers.add((origin, src))
                if trusted and len(recent) < 5:
                    typos.add((origin, src))
                    continue        # the odd mistyped password from a trusted address
                # brute-force heuristic: many failures, or any failure over ZeroTier
                if n >= 5 or zt_nwid:
                    sev = "critical"
                elif n >= 2:
                    sev = "warning"
                else:
                    sev = "info"
                where = f"over ZeroTier ({zt_nwid})" if zt_nwid else f"from {src}"
                title = f"{n} failed sign-in attempt{plural} {where}"
                detail = f"{src} failed to sign in as {who}. Latest: {latest}"
                if trusted:
                    # trust silences an alert, not a burst
                    sev = "warning"
                    title = f"{n} failed sign-in attempt{plural} from trusted address {src}"
                    detail = (f"{src} is on your trusted list, but failed to sign in as {who} "
                              f"{len(recent)} times in the last hour, which is more than a "
                              f"mistyped password. Latest: {latest}")
                source = src

            key = f"fail:{origin}:{src}"
            self._emit(
                out,
                key=key,
                severity=sev,
                kind="failed-logon",
                title=title,
                detail=detail,
                source=source,
                meta=dict({"count": n, "newest": _last(items), "users": users[:20], "ztNwid": zt_nwid,
                           "origin": origin,
                           "logonType": LOGON_TYPE_NAMES.get(
                               str(items[0].get("logonType")),
                               clean_text(items[0].get("logonType"), 16))}, **extra),
                # a note has nobody to tell twice; it only alerts again once it is worse
                again=self._episode(key, items, sev, quiet=False, daily=unclear) and sev != "info",
            )

        # One guess from each of many addresses is, address by address, a note.
        # Counted together it is the cheapest way to guess a password unseen
        # (an IPv6 host has billions of addresses to rotate through). A single
        # source is left to its own finding above. Whoever waits an hour between two
        # addresses is counted over a day, and that is told once a day.
        # Several trusted addresses with a few failures each are told too, as a warning and once
        # a day. One stranger among them, or strangers that guess slowly meanwhile, count as ever.
        burst = len(guessers) >= 2 and (len(guessers) >= 3 or len(guessing) >= 10)
        away = sum(1 for (origin, src), rows in slowly.items()
                   if origin == "remote" and not all(ctx.at_home(src, event_epoch(r.get("time"))) for r in rows))
        slow = len(slowly) >= self.SLOW_SOURCES or away >= self.SLOW_SOURCES_AWAY
        all_trusted = burst and not slow and guessers <= typos
        if slow and guessers <= typos:
            burst = False
        if burst or slow:
            severity = "warning" if all_trusted else "critical"
            sources, within = len(guessers), "hour"
            if not burst:
                guessing, sources, within = [r for rows in slowly.values() for r in rows], len(slowly), "day"
            users = sorted({clean_text(i.get("user") or "", 64) for i in guessing} - {"", "-"})
            _, _, latest = _newest(guessing)
            known = "fail:many" in self.seen
            again = self._episode("fail:many", guessing, severity, quiet=False, daily=not burst or all_trusted)
            if known and burst and self._guessing == "day":     # told as a slow one: that it is fast now is news
                again, self._marks["fail:many"][2] = True, time.time()
            if again or not known:
                self._guessing = within
            tried = f", trying {_some_names(users, 4)}" if users else ""
            self._emit(
                out,
                key="fail:many",
                severity=severity,
                kind="failed-logon",
                title=(f"Failed sign-ins from {sources} trusted addresses in the last hour" if all_trusted else
                       f"Sign-in guessing from many sources: {len(guessing)} failures "
                       f"from {sources} sources in the last {within}"),
                detail=(f"{len(guessing)} network sign-ins failed in the last hour from {sources} addresses, all of "
                        f"them on your trusted list{tried}. If you have just changed a password, devices still using "
                        "the old one look like this. If you have not, somebody may be trying passwords from those "
                        f"devices: look at them. Latest: {latest}" if all_trusted else
                        f"{len(guessing)} network sign-ins failed in the last {within} from "
                        f"{sources} different sources{tried}"
                        ". Spreading guesses over many addresses"
                        + ("" if burst else ", with a long pause after each,") + " keeps each one looking "
                          "harmless. If you have just changed a password, devices still using "
                          f"the old one look like this too. Latest: {latest}"),
                source=None,
                meta={"count": len(guessing), "sources": sources, "users": users[:20], "within": within,
                      "ztNwid": None, "origin": "aggregate", "logonType": "Network"},
                again=again,
            )

    # 3. Successful sign-ins ---------------------------------------------------
    def _sign_ins(self, out: list[dict], ctx: _Context) -> None:
        """Network, cleartext and Remote Desktop sign-ins that succeeded."""
        groups: dict[tuple[str, str, str, bool], list[dict]] = {}
        nameless: dict[str, list[dict]] = {}
        desktop = [(r, at) for r in ctx.snap.get("netLogons") or []
                   if str(r.get("logonType")) in DESKTOP_LOGON_TYPES | UNLOCK_LOGON_TYPES
                   and (at := event_epoch(r.get("time"))) is not None]
        self._over_desktop = self._remembered(self._over_desktop, [(norm_ip(r.get("srcIp")), at) for r, at in desktop])
        self._tunnels = self._remembered(self._tunnels, [
            (clean_text(r.get("user") or "", 64).lower(), at) for r, at in desktop
            if _sign_in_place(r, ctx) == "tunnel"])
        for logon in [*(ctx.snap.get("netLogons") or []), *_sessions(ctx.snap)]:
            place = _sign_in_place(logon, ctx)
            if place and place != "tunnel" and logon.get("logonType") == SESSION and self._in_the_other_log(logon, ctx):
                continue
            if place == "tunnel" and logon.get("logonType") == SESSION:
                account, at = clean_text(logon.get("user") or "", 64).lower(), event_epoch(logon.get("time"))
                if at is not None and any(account == who and abs(at - when) < self.SAME_SIGN_IN
                                          for who, when in self._tunnels):
                    continue                            # the same one, in the other log
            if place and _nameless(logon):
                nameless.setdefault(place, []).append(logon)
            elif place:
                user = clean_text(logon.get("user") or "", 64)
                # Without an address, and without the name of another machine: that may be a
                # program here that signs in to this PC, or somebody who gives this PC's name.
                unclear = place == "unrecorded" and clean_text(
                    logon.get("workstation") or "", 48).upper() in ("", "-", ctx.host)
                # for one with a key Windows can write several, and not all of one type
                ltype = KEYED if _by_key(logon) else clean_text(logon.get("logonType"), 8)
                groups.setdefault((place, user, ltype, unclear), []).append(logon)

        for where, user, *_ in groups:
            ctx.at(user, where)     # "tunnel" and the like count as places too

        # Windows opens one of these on the way to a sign-in with an account. That
        # sign-in says more, and whether it is a known one is decided below.
        named = {place for (place, *_), rows in groups.items()
                 if place not in ctx.moved or ctx.since_moved(place, rows)}
        for where, rows in nameless.items():
            if where not in named and (told := ctx.told_of(where, rows)):
                self._a_nameless_session(out, ctx, where, told)

        for (where, user, ltype, unclear), found in groups.items():
            is_rdp = ltype == SESSION or ltype in DESKTOP_LOGON_TYPES | UNLOCK_LOGON_TYPES
            trusted = user.lower() in ctx.allow_users
            told = ctx.told_of(where, found)
            # an account that is known there, but the device there is another one now
            other = ctx.since_moved(where, found) if trusted and ctx.known.known(user.lower(), where) else []
            rows = found if is_rdp or not told else other or told
            anywhere = trusted and _without_address(where)
            if anywhere:                # those the owner was looking at when they trusted the account are known
                known_until = ctx.known.covered(user.lower(), where)
                rows = [r for r in rows if (event_epoch(r.get("time")) or float("inf")) > known_until]
                if not rows:
                    continue
            n = len(rows)
            _, _, when = _newest(rows)
            type_name = LOGON_TYPE_NAMES.get({SESSION: "10", KEYED: "3"}.get(ltype, ltype), ltype)
            name = user or "an unknown account"
            many = f" ({n} sign-ins; this is the latest)" if n > 1 else ""
            zt_nwid = None
            source: str | None = None
            note, claimed, unsure = "", None, False

            if where == "tunnel":
                # Remote Desktop cannot be used from the PC it is on. A session
                # arriving from our own address came through a forwarder here.
                src = norm_ip(rows[0].get("srcIp"))
                sev = "critical"
                title = "Remote Desktop sign-in through a local tunnel"
                did = ("signed in" if ltype in DESKTOP_LOGON_TYPES
                       else "signed in, or went back to a session that was still there,")
                whose = ctx.own_words(src) if _is_address(src) else "stands for this PC itself"
                detail = (f"{name} {did} over Remote Desktop from {src}, which {whose}. "
                          "A Remote Desktop session cannot start from the PC "
                          "it is on, so a program here is forwarding it for someone else - "
                          f"the mark of a reverse tunnel. At {when}{many}")
                if trusted:
                    note = " The account is trusted, but that does not cover Remote Desktop."
            elif where.startswith("local:"):
                proc = where[6:]
                sev = "warning"
                title = f"Cleartext sign-in SUCCEEDED as {name}"
                detail = (f"{type_name} logon through {proc} on this PC, with no source "
                          "address recorded. A password sign-in over SSH or HTTP basic "
                          f"authentication looks like this. At {when}{many}")
                if ltype == KEYED:
                    title = f"SSH sign-in SUCCEEDED as {name}, without a password"
                    detail = (f"{proc} on this PC had Windows sign {name} in without a password, with no source "
                              "address recorded. A sign-in over SSH with a key looks like this. If it was not you, "
                              "take the keys you do not know out of the list of keys this account accepts. "
                              f"At {when}{many}")
            elif where == "unrecorded":
                names = sorted({clean_text(r.get("workstation") or "", 48) for r in rows}
                               - {"", "-"})
                sev = "warning"
                claimed = "another" if not unclear else "this-pc" if names else "none"
                title = f"Network sign-in SUCCEEDED as {name}, source not recorded by Windows"
                detail = ("A network sign-in succeeded and Windows recorded no source address"
                          + (f". The caller gave the workstation name {_some_names(names, 3)}, "
                             "which the caller chooses" if names else "")
                          + f". At {when}{many}")
                if unclear:
                    # nothing in the event tells the two apart for certain, so it is told,
                    # but not all day long
                    note = (". A program on this PC that signs in to the PC itself looks like this, and so does "
                            "somebody on the network who gives this PC's name or none. If you know of no such "
                            "program, change the password of this account. You are told once a day at most.")
            else:
                # Going back to a Remote Desktop session that was only disconnected
                # is written down as an unlock. Nobody at the keyboard has an address.
                known_address = not told
                if known_address and not is_rdp:
                    continue
                source = where
                zt_nwid = ctx.zt_network(where)
                sev = "critical" if (is_rdp or zt_nwid) else "warning"
                title = f"Remote sign-in SUCCEEDED as {name}"
                how = type_name if ltype not in UNLOCK_LOGON_TYPES else "Remote Desktop (recorded as an unlock)"
                detail = (f"{how} logon from {where}"
                          + (f" over ZeroTier ({zt_nwid})" if zt_nwid else "")
                          + f" at {when}{many}")
                if user.upper() == ctx.machine_account:
                    detail += (". That is this PC's own machine account, used from an address "
                               "that is not this PC's")
                if known_address:
                    note = " The address is trusted, but that does not cover Remote Desktop."
                elif trusted and is_rdp:
                    note = " The account is trusted, but that does not cover Remote Desktop."

            if anywhere:
                title = f"Trusted account {name} signed in, source not recorded by Windows"
                note += (" The account is trusted from the addresses it has used before, but here nobody can tell from "
                         "which machine it was. So it is told all the same, once a day, and at once if another "
                         "machine's name is given.")
            elif trusted and not note:
                account = user.lower()
                if other:
                    title = f"Trusted account {name} signed in from another ZeroTier device"
                    note = (" The account has used this address before, but another ZeroTier device has it now: see "
                            "the finding about that.")
                elif ctx.known.known(account, where) and not ctx.known.unsure(account, where):
                    continue        # a trusted account, from where it has been before
                else:
                    ctx.known.met(account, where)
                    unsure = True
                    title = f"Trusted account {name} signed in from a new address"
                    note = (" The account is trusted from the addresses it has used before, and this one is new. "
                            "Say under Trusted whether it is yours. Until you do, you are told once a day "
                            "that it is used, and it can be blocked like any other.")

            key = f"logon:{where}:{user}:{ltype}{':unclear' if unclear else ''}"
            again = self._episode(key, rows, sev, quiet=True, daily=unclear or anywhere or unsure)
            if anywhere:
                given = {clean_text(r.get("workstation") or "", 48).upper() for r in rows} - {"", "-", ctx.host}
                again = bool(given - self._given.get(key, given)) or again
                self._given[key] = given
            self._emit(
                out,
                key=key,
                severity=sev,
                kind="remote-logon",
                title=title,
                detail=detail + note,
                source=source,
                meta={"user": user, "logonType": type_name, "ztNwid": zt_nwid, "count": n, "newest": _last(rows),
                      "tunnel": where == "tunnel", "trustedAccount": trusted, "claimed": claimed},
                again=again,
            )

    def _remembered(self, before: list[tuple[str, float]],
                    now_read: list[tuple[str, float]]) -> list[tuple[str, float]]:
        """The sign-ins of this pass, and those of earlier ones that the Remote Desktop log may still have."""
        since = time.time() - self.SIGN_IN_MEMORY
        kept = {*now_read, *(one for one in before if one[1] > since)}
        return sorted(kept, key=lambda one: one[1])[-self.SIGN_INS_KEPT:]

    def _in_the_other_log(self, session: dict, ctx: _Context) -> bool:
        """Whether the Security log tells of this Remote Desktop session from another machine, or may do so yet.

        The two logs are read one after the other. So one that has just begun waits
        for the next pass, unless Windows does not record sign-ins there at all."""
        at, src = event_epoch(session.get("time")), norm_ip(session.get("srcIp"))
        if at is None:
            return False
        if any(src == where and abs(at - when) < self.SAME_SIGN_IN for where, when in self._over_desktop):
            return True
        policy = ctx.snap.get("auditPolicy")
        never = (ctx.snap.get("errors") or {}).get("securityLog") or (
            isinstance(policy, dict) and policy.get("logonSuccess") is False)
        return not never and abs(time.time() - at) < self.SAME_SIGN_IN

    def _a_nameless_session(self, out: list[dict], ctx: _Context, where: str, rows: list[dict]) -> None:
        """Somebody from outside the home network, or a neighbour in a public one, opened a session without an account.

        No account was taken over, so it is a warning over ZeroTier too. The
        connection itself is judged by the rule about connections.
        """
        n, zt_nwid = len(rows), ctx.zt_network(where)
        _, at, when = _newest(rows)
        times = f" ({n} times; this is the latest)" if n > 1 else ""
        key, elsewhere = f"logon:{where}:nameless:3", False
        if ctx.next_door(where, at) == "public":
            # What to do comes first, because Windows cuts a notification off
            elsewhere = self._told_elsewhere(key, where, ctx, at)
            detail = ("In a cafe, a hotel or another place with strangers: block this address, and take the block back "
                      "when you leave. At home it is most likely another device of yours: a Windows PC does this by "
                      "itself when it looks for shared folders. Your router usually shows which device has which "
                      "address. Block it only if none of yours has it. What happened: a neighbour in a network that "
                      f"Windows has as a public one, {where}, opened a session at {when}{times} without naming an "
                      "account (Windows calls it ANONYMOUS LOGON). Nobody signed in with an account of yours, but "
                      "somebody who looks for a way in often starts with such a session. If this is your home, you are "
                      "told of it because Windows has your home network as a public one. In a private one you are not, "
                      "but there Windows also lets more through from every device in the network.")
        else:
            door = (f"over ZeroTier ({zt_nwid})" if zt_nwid else "from the internet" if _beyond_lan(where, ctx.mine)
                    else "from another network, such as a VPN")
            detail = (f"{where} opened a network session {door} without naming an account (Windows calls it "
                      f"ANONYMOUS LOGON), at {when}{times}. "
                      "Nobody signed in with an account of yours. Such a session can ask this PC for "
                      "some lists, such as its shared folders, and somebody who looks for a way in often "
                      "starts with one. A Windows PC also opens one by itself when it looks for shared "
                      "folders, so on your own network it is not reported, unless Windows has that as a "
                      "public one. If you do not know this address, block it.")
        self._emit(
            out,
            key=key,
            severity="warning",
            kind="remote-logon",
            title=f"{where} opened a session without a name or password",
            detail=detail,
            source=where,
            meta={"user": "", "logonType": LOGON_TYPE_NAMES["3"], "ztNwid": zt_nwid, "count": n,
                  "newest": _last(rows), "newestAt": at, "tunnel": False, "trustedAccount": False, "nameless": True},
            again=self._episode(key, rows, "warning", quiet=True, daily=True) or elsewhere,
        )

    def _told_elsewhere(self, key: str, where: str, ctx: _Context, at: float | None) -> bool:
        """Whether this neighbour in a public network was last told of while this PC was in another one.

        At home it is another PC of the owner's, every day, so it is told once a day also when this PC was started
        again meanwhile. In the next cafe somebody else has the address, and that is news.
        """
        if self._before is None:
            self._before = self._told_before()
        before = self._before.get(key)
        if before and key not in self.seen:
            self._told_already(key, "warning")
            self._marks[key] = before
        mark = self._marks.get(key) if key in self.seen else None
        if mark is None or at is None or at <= mark[1]:
            return False
        if ctx.among_strangers_as(where, mark[1]) == ctx.among_strangers_as(where, at):
            return False
        mark[2] = time.time()
        return True

    def _told_before(self) -> dict[str, list]:
        """The sessions without an account that the history says were told in the last day, as in self._marks."""
        try:
            rows = core.read_events(500, {"warning"})
        except (OSError, ValueError):
            return {}
        told: dict[str, list] = {}
        now = time.time()
        for row in rows:                    # the newest first. What others may have written keeps nobody quiet.
            key, meta, at = str(row.get("key")), row.get("meta"), event_epoch(row.get("ts"))
            if (isinstance(meta, dict) and meta.get("nameless") is True and isinstance(meta.get("newestAt"), float)
                    and not row.get("unverified") and at is not None and 0 <= now - at < self.DAILY):
                told.setdefault(key, [_record_id({"id": meta.get("newest")}), meta["newestAt"], at,
                                      SEVERITY_RANK["warning"]])
        return told

    # 4. SMB sessions (someone mounted your shares) ---------------------------
    def _file_shares(self, out: list[dict], ctx: _Context) -> None:
        for s in ctx.snap.get("smbSessions") or []:
            client = clean_text(norm_ip(s.get("clientIp")) or "?", 64)
            user = clean_text(s.get("clientUser") or "?", 64)
            if client in ctx.mine:
                continue  # this PC mounting its own share is not an intrusion
            if client in ctx.allow_ips:
                continue
            account = user.lower()
            new_address = False
            if account in ctx.allow_users and not (client in ctx.moved and ctx.known.known(account, client)):
                if ctx.known.known(account, client) and not ctx.known.unsure(account, client):
                    continue
                ctx.known.met(account, client)
                new_address = True
            zt_nwid = ctx.zt_network(client)
            try:
                opens = int(s.get("numOpens") or 0)
            except (TypeError, ValueError):
                opens = 0
            self._emit(
                out,
                key=f"smb:{client}:{user}",
                severity="critical" if (zt_nwid or s.get("onZt")) else "warning",
                kind="smb-session",
                title=f"File-share session open from {client}",
                detail=(f"{quoted(user)} has an SMB session with {opens} open file(s)"
                        + (f" over ZeroTier ({zt_nwid})" if zt_nwid else "")
                        + (". The account is trusted from the addresses it has used before, and this one is new. "
                           "Say under Trusted whether it is yours. Until you do, you are told when it opens a "
                           "session, and it can be blocked like any other" if new_address
                           else "")),
                source=client if client != "?" else None,
                meta={"user": user, "numOpens": opens, "ztNwid": zt_nwid},
            )

    # 5. Exposure posture: sensitive ports listening on a ZT IP ---------------
    def _exposure(self, out: list[dict], ctx: _Context) -> None:
        """A listening socket is only an exposure if the firewall lets traffic in.

        Windows blocks inbound by default, so reporting every bound port as
        "any peer can reach it" cries wolf on a machine that is in fact closed.
        """
        snap, ifaces = ctx.snap, ctx.ifaces
        other = firewall_owner(snap)
        covered = bool(other and other["state"] == "on")
        for c in snap.get("tcp") or []:
            if c.get("state") != "Listen":
                continue
            local = norm_ip(c.get("local"))
            lport = c.get("lport")
            known, _ = ctx.service(lport, c.get("proc"))
            if not known:
                continue
            svc = _named(known, lport, c.get("proc"))
            it = svc if SENSITIVE_PORTS.get(lport) == known else known       # the port follows by itself
            if local not in ctx.zt_ips and local not in ("0.0.0.0", "::"):
                continue
            # A wildcard bind only reaches ZeroTier if a ZeroTier interface
            # exists. With none joined there is no perimeter to be exposed on,
            # and saying otherwise names an interface that is not there.
            if local in ("0.0.0.0", "::") and not ifaces:
                continue
            where = ("all interfaces (incl. ZeroTier)" if local in ("0.0.0.0", "::")
                     else f"ZeroTier IP {local}")
            profiles = _exposed_profiles(local, ifaces)
            by: list = []
            status, why = port_reachable(lport, profiles, snap, c, by=by)
            if status == "open":
                title = f"{svc} is reachable over ZeroTier"
                detail = (f"{it} (port {lport}) is listening on {where} and the firewall "
                          f"lets it through ({why}), so any peer on your networks can reach it.")
                if other:
                    title = f"{svc} may be reachable over ZeroTier"
                    detail = (f"{it} (port {lport}) is listening on {where}. Windows Firewall "
                              f"would let it through ({why}). Check in {other['name']} whether "
                              "it does.")
            elif status == "blocked":
                title = f"{svc} is listening, but the firewall blocks it"
                detail = (f"{it} (port {lport}) is listening on {where}, but Windows Firewall "
                          f"{why}, so no ZeroTier peer can reach it.")
            else:
                title = f"{svc} is listening on a ZeroTier interface"
                detail = (f"{it} (port {lport}) is listening on {where}. Reachability is "
                          f"unconfirmed: {why}.")
            self._emit(
                out,
                # a key of its own while another product decides, so that the
                # warning is raised afresh once Windows Firewall does again
                key=f"expose:{lport}:{local}:{status}" + (":covered" if covered else ""),
                severity="warning" if status == "open" and not covered else "info",
                kind="exposure",
                title=title,
                detail=detail,
                source=local,
                meta={"port": lport, "service": svc, "proc": c.get("proc"),
                      "reachable": status, "firewall": why, "ruleNames": by,
                      "profiles": sorted(profiles)},
            )

    # 6. Inbound allow rules that need no invitation --------------------------
    def _wide_rules(self, out: list[dict], ctx: _Context) -> None:
        """The door being unlocked, rather than someone arriving.

        An enabled inbound Allow rule that restricts neither program nor port
        lets a peer open a connection this PC never asked for. The firewall is
        stateful, so replies to sessions *we* open never need such a rule -
        which makes every one of them worth justifying.
        """
        snap = ctx.snap
        other = firewall_owner(snap)
        for_apps: list[dict] = []
        for r in snap.get("firewallWideAllows") or []:
            rule_profiles = [clean_text(p, 16) for p in (r.get("profiles") or [])]
            on_public = any(p.lower() in ("public", "any") for p in rule_profiles)
            if not on_public:
                continue
            owner = str(r.get("owner") or r.get("package") or "").strip()
            service = core.one_service(r.get("service"))
            name = clean_text(r.get("rule") or r.get("name") or "an unnamed rule", 80)
            proto = clean_text(r.get("protocol") or "Any", 16)
            # A package confines the rule to one app, a service to that service.
            # With none of them, no program and no port, it confines nothing at
            # all, or no more than whose programs those are.
            restricted, who = remote_scope(r, snap)
            if restricted:
                # Scoped to specific peers: the rule cannot be used by anyone
                # else, so it does not belong above the genuinely open ones.
                sev, scope = "info", (
                    f"it accepts traffic {who}, so no other peer can use it")
            elif str(proto).upper().startswith("ICMP"):
                # Ping reveals that this host exists and nothing else. Ranking it
                # with rules that carry TCP/UDP payloads would nag permanently
                # over a rule ZeroTier creates for its own reachability checks.
                sev, scope = "info", (
                    f"it only permits {proto}, so a peer can ping this PC but "
                    "cannot open a session")
            elif owner and r.get("forApp") is False:
                sev, scope = "warning", (
                    "it names an account, but no program and no port, so any program of "
                    "that account can accept the traffic")
            elif owner:
                sev, scope = "info", (
                    "it is confined to one app's container, so only that app can "
                    "accept the traffic")
            elif service:
                sev, scope = "info", (
                    "it is confined to one Windows service, so only that service can "
                    "accept the traffic")
            else:
                sev, scope = "warning", (
                    "it names no program and no port, so anything listening can "
                    "accept the traffic" + ("" if r.get("service", "") is not None else
                                            " (whether it is for one Windows service only "
                                            "could not be read)"))
            if not restricted and who != "from any address":
                scope += f". It lets in what comes {who}"
            reach = ("scoped" if restricted else "account" if owner and r.get("forApp") is False
                     else "owned" if owner else "service" if service else "open")
            advice = ("Switch it off in the Firewall card if nothing here needs it. "
                      "You can switch it back on there.")
            names = {p.get("profile") for p in snap.get("firewall") or []}
            on = names if any(p.lower() == "any" for p in rule_profiles) else set(rule_profiles)
            idle = bool(other) or (bool(on) and on <= blocking_all(snap))
            if idle and not other:
                sev = "info"
                advice = ("It is not being applied now, because the firewall is set to block all "
                          "incoming connections there, but it would be again without that setting.")
            if other:
                # the rule is not applied: worth knowing, not worth a warning
                sev = "info"
                advice = (f"It is not being applied now, because {other['name']} has taken over "
                          "the firewall, but it would be again if that product were removed.")
            event: dict[str, Any] = {
                "key": (f"fwrule:{name}:{reach}"
                     + (":idle" if idle else "")),
                "severity": sev,
                "kind": "inbound-rule",
                "title": f'Inbound allowed without a request by "{name}"',
                "detail": (f'The firewall rule "{name}" permits unsolicited inbound '
                        f'{proto} traffic on the {"/".join(rule_profiles)} profile, which '
                        f"{'covers your ZeroTier interface' if ctx.snap.get('ztInterfaces') else 'this PC can use'}"
                        f": {scope}. Connections you "
                        f"open are unaffected either way. {advice}"),
                "source": None,
                "meta": {"rule": name, "name": r.get("name"), "profiles": rule_profiles,
                      "protocol": proto, "owner": r.get("owner") or None,
                      "package": r.get("package") or None, "service": service or None,
                      "remoteAddresses": r.get("remoteAddresses") or [],
                      "remoteScope": who,
                      "scoped": reach not in ("open", "account")},
            }
            if reach == "owned":
                for_apps.append(event)
            else:
                self._emit(out, **event)
        if len(for_apps) < 2:
            for event in for_apps:
                self._emit(out, **event)
            return
        # Windows makes such a rule for nearly every app from its store. Ten cards that say
        # the same hide the one that matters, so these share one.
        apps = sorted({e["meta"]["rule"] for e in for_apps}, key=str.lower)
        shown = ", ".join(apps[:8]) + (f" and {len(apps) - 8} more" if len(apps) > 8 else "")
        self._emit(
            out,
            key="fwrule:apps:" + hashlib.sha256("\n".join(apps).encode("utf-8", "replace")).hexdigest()[:12],
            severity="info", kind="inbound-rule",
            title=f"{len(for_apps)} firewall rules let one app each be reached without a request",
            detail=(f"They are for {shown}. Each rule is confined to one app's container, so only that app can "
                    "accept the traffic. Windows makes such rules when an app from its store is installed. If you "
                    "do not want one, switch it off in the Firewall card. "
                    + (f"They are not being applied now, because {other['name']} has taken over the firewall."
                       if other else "They are not being applied now, because the firewall is set to block all "
                       "incoming connections." if all(e["key"].endswith(":idle") for e in for_apps)
                       else "Connections you open are unaffected either way.")),
            source=None,
            meta={"rules": len(for_apps), "names": [e["meta"]["name"] for e in for_apps], "scoped": True})

    # One rule after another is no reason for as many cards.
    DOORS_SHOWN = 8
    IN_PART_SECONDS = 7200.0        # so long the last whole reading of the rules counts, about four more tries

    def _doors(self, out: list[dict], ctx: _Context) -> None:
        """What the firewall rules let in, by what is new and what deserves a look.

        Programs make such rules for themselves when they are installed, and unwanted ones do as well. Each that
        was not there before is told for a day. At the first look they are all there already: then those that
        open much are named once, together."""
        snap = ctx.snap
        if snap.get("firewallRulesScanned") is not True:
            return
        found = _what_rules_let_in(snap, CONTROL_PORTS | set(ctx.control))
        errors, in_part = snap.get("errors") or {}, False
        whole = not errors.get("firewallPolicyStore")       # without it the rules of an organisation are not there
        if any(errors.get(f"firewall{part}Filters") for part in ("App", "Service", "Address")):
            # Without one of those every rule looks like another one, or is not seen at all: all would be new, now or
            # when it is read again.
            now, whole = time.monotonic(), False
            self._in_part_since = now if self._in_part_since is None else self._in_part_since
            in_part = not errors.get("firewallAppFilters") and now - self._in_part_since >= self.IN_PART_SECONDS
            if not in_part:
                if self._whole_doors is None and self.baseline.doors is None:
                    return                          # the first look at all: it has to be a whole one
                # For a program it says nothing which service its rule is for: that one is told all the same
                sure = {} if errors.get("firewallAppFilters") or errors.get("firewallAddressFilters") else \
                    {name: door for name, door in found.items() if door["opens"] == "program"}
                found = {**(self._whole_doors or {}), **sure}
        else:
            self._in_part_since, self._whole_doors = None, found
        other, shut = firewall_owner(snap), blocking_all(snap)
        idle = {name: bool(other) or (bool(d["on"]) and set(d["on"]) <= shut) for name, d in found.items()}
        # Where Windows did not say who filters, none counts as applied for the first time.
        unsure = snap.get("firewallOwnersRead") is False or not snap.get("firewall")
        new, known = self.baseline.new_doors({name: _wider(door) for name, door in found.items()},
                                             {name for name in found if idle[name] or unsure}, whole)
        asleep = (f" It is not being applied now, because {other['name']} has taken over the firewall, but it would be "
                  "again if that product were removed." if other else
                  " It is not being applied now, because the firewall is set to block all incoming connections there.")
        since = self.baseline.doors or {}                   # of those alike, what came last goes first
        order = sorted(new, key=lambda name: (idle[name], not found[name]["serious"], -abs(since[name][0]),
                                              _DOORS_FIRST.index(found[name]["opens"]), name))
        for name in order[:self.DOORS_SHOWN]:
            door = found[name]
            serious = door["serious"] and not idle[name]
            self._emit(
                out, key=f"fwrule:new:{name}" + (":idle" if idle[name] else ""), kind="inbound-rule",
                severity="warning" if serious else "info", source=None,
                title=f"A firewall rule now lets others reach {door['what']}",
                detail=(f'The rule "{door["rule"]}" is new, was switched on, or lets in more than before. It lets '
                        f"connections in to {door['what']}{door['where']} and {door['who']}"
                        f"{'' if door['over'] == {'TCP'} else ' (' + ' and '.join(sorted(door['over'])) + ')'}. "
                        + door["note"] + ("Windows did not give all details of its rules, so it can also be an old one "
                                          "that looks like a new one. " if in_part else "")
                        + "Windows makes such a rule when somebody clicks \"Allow\" in its question about a new "
                          "program, and many installers make one. If that was not you, switch it off in the Firewall "
                          "card and find out what made it." + (asleep if idle[name] else "")),
                meta={"rule": door["rule"], "name": door["name"], "profiles": door["on"],
                      "protocol": " and ".join(sorted(door["over"])),
                      "newRule": True, "opens": door["opens"], "port": door["port"], "proc": door["proc"],
                      "loose": door["loose"], "scoped": door["restricted"]})
        earlier, self._new_serious = self._new_serious, {n for n in order if found[n]["serious"] and not idle[n]}
        if len(order) > self.DOORS_SHOWN:
            left = order[self.DOORS_SHOWN:]
            unnamed = self._new_serious.intersection(left)
            self._emit(
                out, key="fwrule:new:more", kind="inbound-rule", source=None, again=bool(unnamed - earlier),
                severity="warning" if unnamed else "info",
                title=f"{len(left)} more firewall rules now let others reach something on this PC",
                detail="So many at once are seldom chance, unless you have just installed a large program. The "
                       "Firewall card lists all rules.",
                meta={"newRule": True, "ruleCount": len(left), "scoped": False})
        there = [n for n in known if found[n]["serious"] and not found[n]["restricted"]]
        for asleep_now in (False, True):
            doors = [found[n] for n in sorted(there, key=lambda n: (_DOORS_FIRST.index(found[n]["opens"]), n))
                     if idle[n] is asleep_now]
            if not doors:
                continue
            ago = self.baseline.told_reached("|rules" + ("|idle" if asleep_now else ""))
            names = list(dict.fromkeys(d["what"] + d["where"] for d in doors))
            self._emit(
                out, key="fwrule:there" + (":idle" if asleep_now else ""), kind="inbound-rule", source=None,
                severity="warning" if not asleep_now and (ago is None or ago < 86400) else "info",
                title=(f"{len(names)} openings in the firewall deserve a look" if len(names) > 1 else
                       "One opening in the firewall deserves a look"),
                detail=("The rules of Windows Firewall let others reach: " + "; ".join(names[:12])
                        + (f"; and {len(names) - 12} more" if len(names) > 12 else "") + ". Many programs and the "
                        "remote desktop of Windows need such a rule, and then all is well. Switch off what you do not "
                        "use in the Firewall card: you can switch it on again there."
                        + (asleep.replace(" It is", " They are").replace("but it would", "but they would")
                           if asleep_now else "")),
                meta={"names": [d["name"] for d in doors if d["name"]][:100], "ruleCount": len(doors), "scoped": False,
                      **({"quiet": True} if ago is not None else {})}, again=ago is None)

    # 7. Firewall disabled ------------------------------------------------------
    def _firewall_off(self, out: list[dict], ctx: _Context) -> None:
        snap = ctx.snap
        owner = firewall_owner(snap)
        covered = bool(owner and owner["state"] == "on")
        if owner:
            name, state = owner["name"], owner["state"]
            if covered:
                title = f"{name} is in charge of the firewall, not Windows Firewall"
                detail = (f"{name} has taken over the firewall and reports that it is on. Windows "
                          "Firewall still says it is on too, but its rules are not being applied, "
                          "so Block and the Firewall card's switches have no effect while that "
                          f"lasts. Set who may connect in {name} instead.")
            elif state == "unknown":
                title = f"{name} is in charge of the firewall, and whether it is on is not known"
                detail = (f"{name} has taken over the firewall, so Windows Firewall's rules are not "
                          "being applied. Windows does not say whether its own filtering is on: "
                          f"open {name} and check.")
            else:
                title = f"{name} has taken over the firewall, but is {state}"
                detail = (f"Windows Firewall's rules are not being applied because {name} has taken "
                          f"over the firewall, and {name} reports that it is {state}. Nothing may "
                          f"be filtering incoming connections. Switch {name}'s firewall on, or "
                          "remove it so that Windows Firewall takes over again.")
            self._emit(out, key=f"fw:owner:{state}", kind="firewall",
                       severity="info" if covered else "warning",
                       title=title, detail=detail, source=None,
                       meta={"problem": "other-product", "product": name, "state": state})
        # Only a note while another product covers the PC. Those notes have keys
        # of their own, so that the warning is raised afresh when it stops.
        noted = ":covered" if covered else ""
        down = firewall_services_down(snap)
        if down:
            played_down = covered and "BFE" not in down
            self._emit(out, key="fw:service" + (":covered" if played_down else ""), kind="firewall",
                       # other products filter through BFE as well
                       severity="info" if played_down else "warning",
                       title="The Windows Firewall service is not running",
                       detail=(f"Windows needs the service{'s' if len(down) > 1 else ''} "
                               f"{' and '.join(down)} to filter connections, and "
                               f"{'they are' if len(down) > 1 else 'it is'} stopped. Every port a "
                               "program listens on may be reachable. Start the service, and find "
                               "out what stopped it: malware does this."),
                       source=None, meta={"problem": "service-stopped", "services": down})
        for p in snap.get("firewall") or []:
            if not p.get("enabled"):
                self._emit(
                    out,
                    key=f"fw:{p.get('profile')}{noted}",
                    severity="info" if covered else "warning",
                    kind="firewall",
                    title=f"Firewall OFF for {p.get('profile')} profile",
                    detail="Windows Firewall is disabled for this profile, removing a key barrier to network access.",
                    source=None,
                    meta={**p, "problem": "profile-off"},
                )
            elif lets_all_in(p):
                self._emit(
                    out,
                    key=f"fw:allow:{p.get('profile')}{noted}",
                    severity="info" if covered else "warning",
                    kind="firewall",
                    title=f"The firewall lets everything in on the {p.get('profile')} profile",
                    detail=("Windows Firewall is on for this profile, but set to allow incoming "
                            "connections unless a rule blocks them. The normal setting is to block "
                            "them unless a rule allows them."),
                    source=None,
                    meta={**p, "problem": "allows-by-default"},
                )
            for adapter in (adapters_left_out(p)[:8] if p.get("enabled") else []):
                self._emit(
                    out,
                    key=f"fw:adapter:{p.get('profile')}:{adapter}{noted}",
                    severity="info" if covered else "warning",
                    kind="firewall",
                    title=f"The firewall is switched off for a network adapter ({p.get('profile')} profile)",
                    detail=(f"Windows Firewall is on for this profile, but not for the adapter "
                            f"{adapter}, so it filters nothing that arrives there. It is set under "
                            "Protected network connections in Windows Defender Firewall with "
                            "Advanced Security."),
                    source=None,
                    meta={"profile": p.get("profile"), "problem": "adapter-off",
                          "adapter": adapter},
                )

    # 8. Other VPNs and overlay networks ------------------------------------------
    def _other_vpns(self, out: list[dict], ctx: _Context) -> None:
        """Any other VPN is a second door, so say that it exists.

        One marked as expected stays quiet here; the key includes the state,
        so a VPN that was only installed alerts again the moment it connects.
        Marking a VPN as expected silences this note and nothing else:
        connections arriving over it are still reported by rule 1.
        """
        expected = set(ctx.allow.get("vpns") or [])
        for found in vpn.detect(ctx.snap):
            if found["id"] in expected:
                continue
            product, name = found["product"], found["name"]
            what = product if name == product else f'{product} ("{name}")'
            mark = 'If you expect it, mark it as expected in the "VPNs on this PC" card.'
            details = found.get("details") or {}
            if found.get("role") == "server":
                self._vpn_server(out, ctx, found, mark)
                continue
            if found.get("role") == "unknown":
                self._vpn_unread(out, found, mark)
                continue
            extra = ""
            if details.get("kind") == "wireguard":
                extra = self._wireguard_words(details)
            elif details.get("kind") == "openvpn":
                auto = [c["name"] for c in details.get("configs") or [] if c.get("autostart")]
                if auto:
                    shown = ", ".join(f'"{n}"' for n in auto[:3]) + (" and more" if len(auto) > 3 else "")
                    extra = (f" {shown} connect{'s' if len(auto) == 1 else ''} when Windows "
                             "starts, before anyone signs in.")
            if found["status"] == "connected":
                sev = "warning"
                title = f"Another VPN is connected: {product}"
                shown = ", ".join(found["ips"][:3])
                detail = (f"{what} is connected" + (f" with address {shown}" if shown else "")
                          + ". That is a second way into and out of this PC. Connections "
                            "arriving over it to this PC's services are reported; what the "
                            "VPN itself carries is not inspected"
                          + (", and it is a full tunnel: all of this PC's traffic goes through it"
                             if found["fullTunnel"] else "")
                          + f".{extra} {mark}")
            else:
                sev = "info"
                title = f"Another VPN is present but not connected: {product}"
                detail = (f"{what} is installed but not connected. Once it connects it is a "
                          f"second way into and out of this PC.{extra} {mark}")
            self._emit(
                out,
                key=f"vpn:{found['id']}:{found['status']}" + (":full" if found["fullTunnel"] else ""),
                severity=sev,
                kind="other-vpn",
                title=title,
                detail=detail,
                source=None,
                meta={"vpn": found["id"], "productId": found["productId"], "product": product,
                      "name": name, "status": found["status"], "ips": found["ips"],
                      "fullTunnel": found["fullTunnel"], "sources": found["sources"]},
            )

    @staticmethod
    def _wireguard_words(tunnel: dict) -> str:
        """What a WireGuard tunnel's own settings add to its note."""
        words = ""
        count = tunnel.get("peerCount") or 0
        if tunnel.get("running") and count:
            port = tunnel.get("listenPort")
            words += (f" It accepts {count} peer{'s' if count != 1 else ''}"
                      + (f" on UDP port {port}" if port else "")
                      + (": only that peer" if count == 1 else ": only those peers")
                      + " can connect in through it, because WireGuard ignores any machine "
                        "whose key is not on its list.")
            if any(p.get("anyAddress") for p in tunnel.get("peers") or []):
                words += (" A peer that may send from any address (as a VPN server does) can "
                          "pass on traffic from anywhere to this PC.")
        if tunnel.get("autostart"):
            words += " It starts when Windows starts, before anyone signs in."
        return words

    def _vpn_server(self, out: list[dict], ctx: _Context, found: dict, mark: str) -> None:
        """An OpenVPN config that waits for other machines to connect in."""
        cfg = found["details"]
        name, running, auto = found["name"], cfg["running"], cfg["autostart"]
        unsure = not cfg["runningKnown"]        # it may be running, so it is graded as if it were
        door = f'{cfg["proto"].upper()} port {cfg["port"]}' + (
            f' on {cfg["bind"]}' if cfg.get("bind") else "")
        if running:
            title, state = "This PC is running an OpenVPN server", "running"
        elif auto:
            title, state = "This PC starts an OpenVPN server when Windows starts", "auto"
        else:
            title, state = "An OpenVPN server is set up on this PC", "idle"
        profiles = {p.get("profile") for p in ctx.snap.get("firewall") or [] if p.get("profile")}
        verdict, why = port_reachable(cfg["port"], profiles, ctx.snap,
                                      {"path": cfg.get("program") or ""}, cfg["proto"])
        lets_in = ("Windows Firewall would let that port in" if firewall_owner(ctx.snap)
                   else "The firewall lets that port in")
        firewall = {
            "open": f" {lets_in} ({why}).",
            "blocked": " The firewall blocks that port at the moment, so nothing from outside "
                       "can connect yet.",
        }.get(verdict, f" Whether the firewall lets it in is not known: {why}.")
        words = [f'"{name}" waits for other machines to connect in on {door}.'
                 + ("" if running else _RUNNING_UNKNOWN if unsure else " It is not running now.") + firewall]
        if cfg["strangersAnswered"]:
            words.append("Anyone who reaches the port gets an answer and can try to sign in; "
                         "a tls-crypt or tls-auth key would leave strangers with no answer at all.")
        else:
            words.append("Machines without its shared key get no answer.")
        words.append({
            "certificate": "Clients need a certificate.",
            "password": "Clients need only a password, not a certificate.",
            "shared key": "The other end needs the shared key.",
            "control port": "Whatever program uses its control port decides who may connect.",
            "plugin": "A plugin decides who may connect; whether it checks anyone could not be "
                      "told from here.",
            "none": "Nothing checks who connects.",
        }.get(cfg.get("clientAuth") or "", ""))
        if cfg.get("clientToClient"):
            words.append("Connected clients can also reach each other.")
        if cfg.get("duplicateCn"):
            words.append("Several clients may share one certificate.")
        if auto:
            words.append("It starts when Windows starts, before anyone signs in.")
        words.append(mark)
        self._emit(
            out,
            key=f"vpn-server:{found['id']}:{state}",
            severity="warning" if running or auto or unsure else "info",
            kind="vpn-server",
            title=title,
            detail=" ".join(w for w in words if w),
            source=None,
            meta={"vpn": found["id"], "productId": found["productId"], "product": found["product"],
                  "name": name, "running": running, "runningKnown": not unsure, "autostart": auto,
                  "proto": cfg["proto"],
                  "port": cfg["port"], "firewall": verdict,
                  "strangersAnswered": cfg["strangersAnswered"], "clientAuth": cfg.get("clientAuth"),
                  "clientToClient": cfg.get("clientToClient") is True},
        )

    def _vpn_unread(self, out: list[dict], found: dict, mark: str) -> None:
        """An OpenVPN config whose settings could not be checked: it may be a server."""
        cfg = found["details"]
        name, running, auto = found["name"], cfg["running"], cfg["autostart"]
        unsure = not cfg["runningKnown"]        # as in _vpn_server()
        reason = cfg.get("reason") if cfg.get("reason") in _UNREAD_WORDS else "unreadable"
        if running:
            title, state = "A running OpenVPN tunnel could not be checked", "running"
        elif auto:
            title, state = "An OpenVPN config that starts with Windows could not be checked", "auto"
        else:
            title, state = "An OpenVPN config on this PC could not be checked", "idle"
        what = ("It was started without a config file" if reason in ("elsewhere", "missed") and not cfg["file"]
                else _UNREAD_WORDS[reason] if reason == "no command"
                else f'Its config "{cfg["file"] or name}" {_UNREAD_WORDS[reason]}')
        words = [what + ", so whether it waits for others to connect in is not known."]
        if cfg.get("listening"):
            words.append(f'It is waiting for packets on {", ".join(cfg["listening"][:3])}.')
        elif running:
            words.append("It is not waiting for packets on any port this PC can see.")
        elif unsure:
            words.append(_RUNNING_UNKNOWN.strip())
        if auto:
            words.append("It starts when Windows starts, before anyone signs in.")
        words.append(mark)
        self._emit(
            out,
            key=f"vpn-unread:{found['id']}:{state}:{_UNREAD_SAME.get(reason, reason)}",
            severity="warning" if running or auto or unsure else "info",
            kind="vpn-unread",
            title=title,
            detail=" ".join(words),
            source=None,
            meta={"vpn": found["id"], "productId": found["productId"], "product": found["product"],
                  "name": name, "running": running, "runningKnown": not unsure, "autostart": auto, "reason": reason,
                  "listening": len(cfg.get("listening") or [])},
        )

    # 8b. OpenVPN settings that let others in -----------------------------------
    def _vpn_configs(self, out: list[dict], ctx: _Context) -> None:
        """Settings that are a way in by themselves, whoever expects the VPN.

        Marking a VPN as expected says it is meant to be there; it does not
        make a control port open to the network, or a server that checks
        nobody, any safer. These are reported regardless.
        """
        profiles = {p.get("profile") for p in ctx.snap.get("firewall") or [] if p.get("profile")}
        for cfg in vpn.openvpn_configs(ctx.snap):
            name, running = cfg["name"], cfg["running"]
            state = "running" if running else "idle"
            unsure = not cfg["runningKnown"]    # as in _vpn_server()
            sev = "critical" if running or unsure else "warning"
            base = {"vpn": cfg["id"], "productId": "openvpn", "product": "OpenVPN", "name": name,
                    "running": running, "runningKnown": not unsure}
            mgmt = cfg.get("management")
            if mgmt and mgmt.get("network"):
                where = f'{mgmt["address"]}' + (f' port {mgmt["port"]}' if mgmt.get("port") else "")
                verdict, why = ("unknown", "")
                if mgmt.get("port"):
                    verdict, why = port_reachable(mgmt["port"], profiles, ctx.snap,
                                                  {"path": cfg.get("program") or ""})
                firewall = {
                    "open": f" The firewall lets it in ({why}).",
                    "blocked": " The firewall blocks it at the moment.",
                }.get(verdict, "")
                self._emit(
                    out,
                    key=f"vpn-config:{cfg['id']}:management:{state}",
                    severity=sev,
                    kind="vpn-config",
                    title="OpenVPN's control port is open to the network",
                    detail=(f'"{name}" turns on OpenVPN\'s management interface on {where}'
                            + ("" if running else " when it runs")
                            + ". Whoever reaches it controls the tunnel: they can see who is "
                              "connected, disconnect them, or shut the VPN down"
                            + ("" if mgmt.get("password") else ", and it asks for no password")
                            + "." + firewall + (_RUNNING_UNKNOWN if unsure else "")
                            + " Bind it to 127.0.0.1 so only this PC can use it."),
                    source=None,
                    meta=dict(base, problem="management-exposed", port=mgmt.get("port"),
                              password=mgmt.get("password") is True, firewall=verdict),
                )
            if cfg["role"] == "server" and cfg.get("clientAuth") == "none":
                self._emit(
                    out,
                    key=f"vpn-config:{cfg['id']}:no-client-auth:{state}",
                    severity=sev,
                    kind="vpn-config",
                    title="An OpenVPN server on this PC lets anyone connect",
                    detail=(f'"{name}" accepts connections on {cfg["proto"].upper()} port '
                            f'{cfg["port"]} without asking for a certificate, a password or a '
                            "shared key"
                            + ("" if running else " (whether it is running now is not known)" if unsure
                               else " (it is not running now)")
                            + ". Whoever reaches that port is on the VPN, and through it can "
                              "reach this PC. Require client certificates, or turn it off."),
                    source=None,
                    meta=dict(base, problem="no-client-auth", proto=cfg["proto"], port=cfg["port"]),
                )

    def _sign_ins_missed(self, snap: dict, cap) -> bool:
        """Whether network sign-ins may have come and gone unread since the last pass.

        A pass reads the newest ones, up to a limit. If it read that many and the
        newest of the pass before is not among them, there may be some in between.
        """
        if (snap.get("errors") or {}).get("securityLog"):
            return False                    # not read, so the next pass is compared with the one before
        missed = False
        kinds: dict[str, list[dict]] = {"named": [], "nameless": [], KEYED: []}     # each has that limit for itself
        for row in snap.get("netLogons") or []:
            if str(row.get("logonType")) not in DESKTOP_LOGON_TYPES | UNLOCK_LOGON_TYPES:
                kinds[KEYED if _by_key(row) else "nameless" if _nameless(row) else "named"].append(row)
        for kind, rows in kinds.items():
            ids = {i for i in map(_record_id, rows) if i is not None}
            before = self._last_sign_in.get(kind)
            self._last_sign_in[kind] = max(ids, default=0)
            missed = missed or (isinstance(cap, int) and len(rows) >= cap and before is not None and before not in ids)
        return missed

    # 9. Things that limit what the rules above can see ------------------------
    def _posture(self, out: list[dict], ctx: _Context) -> None:
        snap = ctx.snap

        # More connections than the collector lists one by one.
        if snap.get("tcpFlood") is True:
            total = snap.get("tcpTotal")
            total = total if isinstance(total, int) and not isinstance(total, bool) else 0
            tops = []
            for row in snap.get("tcpRemoteCounts") or []:
                remote, count = norm_ip(row.get("remote")), row.get("count")
                if (remote and remote not in ctx.mine and isinstance(count, int)
                        and not isinstance(count, bool)):
                    tops.append((count, clean_text(remote, 64)))
            tops.sort(reverse=True)
            heavy = bool(tops) and (tops[0][0] >= 1000 or tops[0][0] * 5 >= max(total, 1))
            named = ", ".join(f"{remote} ({count})" for count, remote in tops[:3])
            self._emit(
                out,
                key="flood:tcp",
                severity="critical" if heavy else "warning",
                kind="conn-flood",
                title=f"Connection flood: {total} TCP connections on this PC",
                detail=(f"This PC has {total} TCP connections, far more than a desktop "
                        "normally holds"
                        + (f". Most are with {named}" if named else "")
                        + ". The collector stops listing them one by one at this point, so "
                          "findings about single connections may be incomplete until the "
                          "count drops."),
                source=None,
                meta={"count": total, "remotes": len(tops),
                      "topCount": tops[0][0] if tops else 0},
            )

        # A sign-in query that came back full has more behind it.
        capped = snap.get("logonEventsCapped")
        if isinstance(capped, dict):
            cap = capped.get("cap")
            if capped.get("failed") is True:
                self._emit(
                    out,
                    key="loglimit:failed",
                    severity="warning",
                    kind="log-limit",
                    title="More failed sign-ins than could be read",
                    detail=(f"The Security log holds at least {cap} failed sign-ins in the "
                            "period being watched, which is as many as one pass reads. The "
                            "counts shown are the newest ones only; the real numbers are "
                            "higher."),
                    source=None,
                    meta={"which": "failed", "cap": cap},
                )
            if capped.get("succeeded") is True:
                self._emit(
                    out,
                    key="loglimit:succeeded",
                    severity="info",
                    kind="log-limit",
                    title="More remote sign-ins than could be read",
                    detail=(f"The Security log holds at least {cap} network sign-ins in the "
                            "period being watched, which is as many as one check reads. The "
                            "counts shown are the newest ones only. If so many come between "
                            "two checks while it runs that some are never read, a warning says so."),
                    source=None,
                    meta={"which": "succeeded", "cap": cap},
                )
            now, again = time.monotonic(), False
            if self._sign_ins_missed(snap, cap):
                again, self._missed_at = now - self._missed_at >= self.REALERT_AFTER, now
            if now - self._missed_at < self.MISSED_SHOWN:
                self._emit(
                    out,
                    key="loglimit:missed",
                    severity="warning",
                    kind="log-limit",
                    title="Some sign-ins may have been missed",
                    detail=(f"Within the last hour at least {cap} network sign-ins succeeded between "
                            "two checks, which is as many as one check reads. Any before those "
                            "were not seen and raised no alert. Remote Desktop sign-ins are read "
                            "separately. So many at once are rare: find out which computer or "
                            "program signs in that often. The Security log in Windows' Event "
                            "Viewer lists them."),
                    source=None,
                    meta={"which": "missed", "cap": cap},
                    again=again,
                )

        # Windows not recording sign-ins makes "no failed sign-ins" mean nothing.
        policy = snap.get("auditPolicy")
        if isinstance(policy, dict):
            off = [what for key, what in (("logonFailure", "failed"), ("logonSuccess", "successful"))
                   if policy.get(key) is False]
            if off:
                self._emit(
                    out,
                    key="audit:" + "+".join(off),
                    severity="warning",
                    kind="audit-policy",
                    title=f"Windows is not recording {' or '.join(off)} sign-ins",
                    detail=(f"The audit policy on this PC does not log {' or '.join(off)} "
                            "sign-ins, so FirewallMate cannot see them: no sign-in findings "
                            "here does not mean nobody tried. Turn it back on with: auditpol "
                            '/set /subcategory:"Logon" /success:enable /failure:enable'),
                    source=None,
                    meta={"failure": policy.get("logonFailure"),
                          "success": policy.get("logonSuccess")},
                )

        # A port forwarder hands a local service to whoever reaches the port.
        for proxy in snap.get("portProxies") or []:
            listen = norm_ip(proxy.get("listen")) or "*"
            if listen in _LOOPBACK:
                continue        # reachable from this PC only
            lport, cport = proxy.get("lport"), proxy.get("cport")
            target = clean_text(norm_ip(proxy.get("connect")) or "?", 64)
            shown = clean_text("every address" if listen in ("*", "0.0.0.0", "::") else listen, 64)
            svc = ctx.service(cport, None)[0] if target in ctx.mine else None
            self._emit(
                out,
                key=f"proxy:{listen}:{lport}:{target}:{cport}",
                severity="warning",
                kind="port-proxy",
                title=f"Port forwarder on port {lport} leads to {target}:{cport}",
                detail=(f"Windows is forwarding connections that arrive on port {lport} "
                        f"({shown}) to {target} port {cport}"
                        + (f", this PC's {svc}" if svc else "")
                        + ". Anyone who can reach that port reaches the service behind it, "
                          "and the service sees the connection as coming from this PC. If you "
                          "did not set this up, remove it. This lists every forwarder: netsh "
                          "interface portproxy show all. This removes every one, also those you "
                          "made yourself: netsh interface portproxy reset"),
                source=None,
                meta={"port": lport, "targetPort": cport, "service": svc,
                      "targetIsThisPc": target in ctx.mine},
            )
