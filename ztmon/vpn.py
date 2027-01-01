"""Other VPNs and overlay networks on this PC.

FirewallMate watches ZeroTier. Any other VPN is a second way into and out of
the machine that it does not watch, so the dashboard should at least say it is
there. The collector reports raw facts (adapters, Windows VPN profiles,
running services); everything that decides "this is a VPN" lives here, where
it can be tested without Windows.

Adapter names, profile names and service display names are chosen by whoever
installed the software, so they are hostile text: they are cleaned and bounded
before they leave this module, and the product name always comes from the
fixed table below, never from the machine.

OpenVPN and WireGuard are looked at more closely, because their own
configuration is readable and answers the question that matters most: does
this PC wait for other machines to connect in? See openvpn_configs() and
wireguard_tunnels().
"""
from __future__ import annotations

import functools
import hashlib
import ipaddress
import re
import socket
from collections.abc import Collection
from dataclasses import dataclass

from .core import VPN_ID, clean_text, norm_ip

MAX_ADAPTERS = 256
MAX_SERVICES = 4000
MAX_CONNECTIONS, MAX_READ = 256, 20000
MAX_ROWS = 64
MAX_IPS = 8
MAX_CONFIGS = 64
MAX_LOCALS = 8                  # of the `local` lines of a config the last ones, as in the collector
MAX_PEERS = 64
MAX_SETTINGS = 1024             # more than fit on a command line, which is cut after 2,000 letters


@dataclass(frozen=True)
class Signature:
    """How one product shows up on a Windows machine."""

    id: str
    product: str
    # searched in an adapter's description and in its name
    adapter: str = ""
    # searched in a service's name and in its display name
    service: str = ""
    # one row per adapter instead of one per product: for software whose
    # tunnels are separate things the user sets up one by one
    per_adapter: bool = False
    # its service is a server: while that runs, others can connect in, and no
    # adapter on this PC shows it
    serves: bool = False

    def matches_adapter(self, description: str, name: str) -> bool:
        return bool(self.adapter) and any(
            re.search(self.adapter, text, re.I) for text in (description, name))

    def matches_service(self, name: str, display: str) -> bool:
        return bool(self.service) and any(
            re.search(self.service, text, re.I) for text in (name, display))


# Branded products come first: several of them ride on the generic WireGuard,
# Wintun or TAP drivers further down, and the brand is the better answer.
SIGNATURES: tuple[Signature, ...] = (
    Signature("tailscale", "Tailscale", r"\btailscale\b", r"\btailscale\b"),
    Signature("nordvpn", "NordVPN", r"nordlynx|nordvpn", r"nordvpn|nordlynx"),
    Signature("protonvpn", "Proton VPN", r"proton ?vpn", r"proton ?vpn"),
    Signature("mullvad", "Mullvad VPN", r"\bmullvad\b", r"\bmullvad"),
    Signature("expressvpn", "ExpressVPN", r"express ?vpn|\blightway\b", r"express ?vpn"),
    Signature("surfshark", "Surfshark", r"\bsurfshark", r"\bsurfshark"),
    Signature("pia", "Private Internet Access", r"private internet access|^wgpia\d*$",
              r"private ?internet ?access"),
    Signature("windscribe", "Windscribe", r"\bwindscribe", r"\bwindscribe"),
    Signature("cyberghost", "CyberGhost VPN", r"\bcyberghost", r"\bcyberghost|^cgvpn"),
    Signature("hideme", "hide.me VPN", r"\bhide\.me\b", r"\bhide\.me\b|^hmevpnsvc$"),
    Signature("warp", "Cloudflare WARP", r"cloudflare ?warp", r"cloudflare ?warp"),
    Signature("cisco", "Cisco AnyConnect / Secure Client",
              r"\banyconnect\b|cisco secure client",
              r"\banyconnect\b|cisco secure client|^(csc_)?vpnagent$"),
    Signature("globalprotect", "Palo Alto GlobalProtect", r"\bpangp\b|globalprotect",
              r"^pangps$|globalprotect"),
    Signature("forticlient", "FortiClient VPN",
              r"fortinet (ssl vpn )?virtual ethernet|\bforticlient\b|forti ?ssl",
              r"\bforticlient\b|^fa_scheduler$|forti ?ssl ?vpn"),
    Signature("pulse", "Pulse Secure / Ivanti Secure Access",
              r"pulse secure|juniper networks virtual|ivanti secure access",
              r"pulse ?secure|ivanti secure access|^juniperaccessservice$"),
    Signature("checkpoint", "Check Point VPN",
              r"check ?point virtual network adapter|check ?point.*vpn",
              r"^tracsrvwrapper$|check ?point.*vpn"),
    Signature("sonicwall", "SonicWall VPN",
              r"sonicwall (virtual nic|vpn)|netextender",
              r"sonicwall.*vpn|netextender|^swgvcsvc$"),
    Signature("openconnect", "OpenConnect", r"\bopenconnect\b", r"\bopenconnect\b"),
    # A row of its own, so that a mark on the client does not cover the server.
    Signature("softether-server", "SoftEther VPN Server or Bridge",
              service=r"^sevpn(server|bridge)|\bsoftether vpn (server|bridge)\b", serves=True),
    Signature("softether", "SoftEther VPN", r"\bsoftether\b|^vpn client adapter - ",
              r"\bsoftether\b|^sevpnclient"),
    Signature("hamachi", "LogMeIn Hamachi", r"\bhamachi\b", r"\bhamachi"),
    Signature("netbird", "NetBird", r"\bnetbird\b|^wt0$", r"\bnetbird\b"),
    Signature("twingate", "Twingate", r"\btwingate\b", r"\btwingate\b"),
    # The generic drivers. OpenVPN leaves its adapters installed while idle, so
    # it is one row; a WireGuard or Wintun adapter exists only while its tunnel
    # is up, and each tunnel is its own way out.
    Signature("openvpn", "OpenVPN", r"\bopenvpn\b|\btap-windows adapter\b",
              r"\bopenvpn|^ovpn(agent|connect)"),
    Signature("wireguard", "WireGuard", r"\bwireguard\b",
              r"\bwireguard\b|^wireguard(manager|tunnel)", per_adapter=True),
    Signature("wintun", "Wintun tunnel", r"\bwintun\b", per_adapter=True),
)

# Not in the table above because they are matched differently: a Windows VPN
# comes from Get-VpnConnection (or a dial-up style adapter that is in use), and
# the last resort is an adapter in use that merely describes itself as a VPN.
WINDOWS = Signature("windows", "Windows built-in VPN",
                    r"^wan miniport \((ikev2|sstp|l2tp|pptp)\)|\bppp adapter\b", per_adapter=True)
UNKNOWN = Signature("unknown", "Unknown VPN adapter", r"vpn|\btunnel|\btap-\w", per_adapter=True)

_PRODUCTS = {sig.id: sig.product for sig in (*SIGNATURES, WINDOWS, UNKNOWN)}
_BY_ID = {sig.id: sig for sig in SIGNATURES}
# The products in the table that are not a generic driver: a WireGuard tunnel
# named after one of them belongs to that product's row.
_BRANDED = tuple(sig for sig in SIGNATURES if sig.id not in ("openvpn", "wireguard", "wintun"))

# Virtual adapters that are not VPNs, however tunnel-like they sound. Only the
# last-resort keyword match consults this; no entry in the table matches them.
_NOT_A_VPN = re.compile(
    r"hyper-v|vmware|virtualbox|\bwsl\b|docker|teredo|isatap|6to4|ip-https|bluetooth|"
    r"wi-?fi direct|loopback|npcap|wan miniport|kernel debug", re.I)

_SOURCES = ("adapter", "service", "connection", "config")


# Asked about every service at each look and each reload of the page. It holds as many as one look
# asks about: with fewer, each would push out the next one needed.
@functools.lru_cache(maxsize=MAX_SERVICES)
def _service_signature(name: str, display: str) -> Signature | None:
    return next((s for s in SIGNATURES if s.matches_service(name, display)), None)


def product_name(product_id) -> str | None:
    """The table's own name for a product id, or None if it is not in the table."""
    return _PRODUCTS.get(product_id) if isinstance(product_id, str) else None


def _connected(profile: dict) -> bool:
    return _text(profile.get("status"), 32).lower() == "connected"


def _profiles(snap: dict) -> list[dict]:
    """Windows' own VPN profiles. The connected ones first: any program can save hundreds more, and what is cut are
    those."""
    return sorted(_rows(snap, "vpnConnections", MAX_READ), key=lambda row: not _connected(row))[:MAX_CONNECTIONS]


def _rows(snap: dict, key: str, limit: int) -> list[dict]:
    """A list of objects from the snapshot, whatever shape it arrived in."""
    found = snap.get(key)
    if isinstance(found, dict):
        found = [found] if found else []
    if not isinstance(found, list):
        return []
    return [row for row in found if isinstance(row, dict)][:limit]


def _text(value, limit: int = 256) -> str:
    """A field as bounded text; anything that is not text counts as empty."""
    return clean_text(value, limit) if isinstance(value, str) else ""


def _index(value) -> int | None:
    """An interface index, or None for anything that is not one."""
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _addresses(value) -> list[str]:
    """Usable addresses out of an `ips` field: real ones, not link-local."""
    items = value if isinstance(value, list) else [value]
    out: list[str] = []
    for item in items:
        if not isinstance(item, str):
            continue
        try:
            addr = ipaddress.ip_address(norm_ip(item))
        except ValueError:
            continue
        if addr.is_link_local or addr.is_loopback or addr.is_unspecified:
            continue
        if str(addr) not in out:
            out.append(str(addr))
    return out


def instance_id(product_id: str, name: str) -> str:
    """A stable id for one named tunnel of a product.

    The readable part is for the person looking at the trusted list; the
    digest keeps two different names apart when their readable parts collide.
    """
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:32].strip("-")
    digest = hashlib.sha256(name.casefold().encode("utf-8")).hexdigest()[:8]
    return f"{product_id}:{slug}-{digest}" if slug else f"{product_id}:{digest}"


class _Row:
    def __init__(self, row_id: str, sig: Signature):
        self.id = row_id
        self.sig = sig
        self.names: list[str] = []
        self.ips: list[str] = []
        self.connected = False
        self.full_tunnel = False
        self.sources: set[str] = set()
        # "server" for a tunnel that waits for others to connect in, "unknown"
        # for an OpenVPN config that could not be checked
        self.role: str | None = None
        self.details: dict | None = None

    def name(self, value: str) -> None:
        if value and value not in self.names:
            self.names.append(value)

    def adapter(self, name: str, up: bool, ips: list[str], default_route: bool) -> None:
        self.sources.add("adapter")
        self.name(name)
        if up and ips:
            self.connected = True
            self.full_tunnel = self.full_tunnel or default_route
            self.ips.extend(ip for ip in ips if ip not in self.ips)

    def export(self) -> dict:
        shown = ", ".join(self.names[:3]) + ("…" if len(self.names) > 3 else "")
        return {
            "id": self.id,
            "product": self.sig.product,
            "productId": self.sig.id,
            "name": clean_text(shown, 96) or self.sig.product,
            "status": "connected" if self.connected else "idle",
            "ips": self.ips[:MAX_IPS],
            "fullTunnel": self.connected and self.full_tunnel,
            "sources": [s for s in _SOURCES if s in self.sources],
            "role": self.role,
            "details": self.details,
        }


def _in_use(adapter: dict) -> bool:
    return _text(adapter.get("status"), 32).lower() == "up" and bool(_addresses(adapter.get("ips")))


def _metric(adapter: dict) -> int | None:
    value = adapter.get("defaultMetric")
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _takes_all(adapter: dict, best: int | None) -> bool:
    """Whether Windows uses this adapter's default route. Several adapters can have one: then the
    lowest metric counts (`best`, of the adapters in use), and where it is not known, any of them."""
    if adapter.get("defaultRoute") is not True:
        return False
    return best is None or "defaultMetric" not in adapter or _metric(adapter) == best


def detect(snap: dict) -> list[dict]:
    """Every VPN or overlay network other than ZeroTier, one row each.

    Rows are merged across sources: an adapter and the service behind it are
    one VPN. `status` is "connected" when an adapter is up with an address, a
    Windows VPN profile is connected or a VPN server's service runs, and "idle"
    when the software is merely present.
    """
    if not isinstance(snap, dict):
        return []
    rows: dict[str, _Row] = {}

    def row(row_id: str, sig: Signature) -> _Row:
        if row_id not in rows:
            rows[row_id] = _Row(row_id, sig)
        return rows[row_id]

    # Windows VPN profiles, connected or merely saved.
    profiles: dict[str, _Row] = {}
    for conn in _profiles(snap):
        name = _text(conn.get("name"), 64)
        if not name:
            continue
        entry = row(instance_id(WINDOWS.id, name), WINDOWS)
        entry.sources.add("connection")
        entry.name(name)
        if _connected(conn):
            entry.connected = True
        profiles[name.casefold()] = entry

    zt_indexes = {_index(i.get("ifIndex")) for i in _rows(snap, "ztInterfaces", MAX_ADAPTERS)}
    zt_indexes.discard(None)
    best = min((m for a in _rows(snap, "netAdapters", MAX_ADAPTERS) if _in_use(a) and (m := _metric(a)) is not None),
               default=None)
    for adapter in _rows(snap, "netAdapters", MAX_ADAPTERS):
        description = _text(adapter.get("description"))
        name = _text(adapter.get("name"), 64)
        if "zerotier" in f"{description} {name}".lower() or _index(adapter.get("ifIndex")) in zt_indexes:
            continue    # the mesh being watched, not another VPN
        up = _text(adapter.get("status"), 32).lower() == "up"
        ips = _addresses(adapter.get("ips"))
        default_route = _takes_all(adapter, best)
        sig = next((s for s in SIGNATURES if s.matches_adapter(description, name)), None)
        if sig is None and name.casefold() in profiles and profiles[name.casefold()].connected:
            # the interface Windows creates for a connected profile. One that is only saved can have any card's name
            profiles[name.casefold()].adapter(name, up, ips, default_route)
            continue
        in_use = up and bool(ips)
        if sig is None and in_use and WINDOWS.matches_adapter(description, name):
            sig = WINDOWS
        if (sig is None and up and UNKNOWN.matches_adapter(description, "")
                and not _NOT_A_VPN.search(description)):
            sig = UNKNOWN
        if sig is None:
            continue
        label = name or description
        row_id = instance_id(sig.id, label) if sig.per_adapter else sig.id
        row(row_id, sig).adapter(label, up, ips, default_route)

    # Each WireGuard tunnel, up or not. Its adapter carries the tunnel's name,
    # so a tunnel that is up lands on the row its adapter made above.
    wireguard = _BY_ID["wireguard"]
    for tunnel in wireguard_tunnels(snap):
        sig = next((s for s in _BRANDED if s.matches_adapter("", tunnel["name"])), wireguard)
        entry = row(instance_id(sig.id, tunnel["name"]) if sig.per_adapter else sig.id, sig)
        entry.sources.add("service")
        entry.name(tunnel["name"])
        entry.connected = entry.connected or tunnel["running"]
        # those that are up come first, and one that is not up says nothing about them
        entry.details = entry.details or dict(tunnel, kind="wireguard")

    # OpenVPN's config files. A server is a door of its own, so it gets a row
    # of its own that can be marked as expected on its own, and so does a
    # config that could not be checked, which may be one; the configs that
    # connect out are listed on the OpenVPN row.
    openvpn = _BY_ID["openvpn"]
    clients = []
    for config in openvpn_configs(snap):
        if config["role"] in ("server", "unknown"):
            entry = row(config["id"], openvpn)
            entry.sources.add("config")
            entry.name(config["name"])
            entry.connected = config["running"]
            entry.role = config["role"]
            kind = "openvpn-server" if config["role"] == "server" else "openvpn-unread"
            entry.details = dict(config, kind=kind)
        else:
            clients.append(config)
    if clients:
        entry = row(openvpn.id, openvpn)
        entry.sources.add("config")
        entry.details = {"kind": "openvpn", "configs": clients}

    for service in _rows(snap, "runningServices", MAX_SERVICES):
        name = _text(service.get("name"), 128)
        display = _text(service.get("displayName"), 128)
        if "zerotier" in f"{name} {display}".lower():
            continue
        sig = _service_signature(name, display)
        if sig is None:
            continue
        # A service belongs to whatever rows its product already has; alone,
        # it is the product sitting idle.
        owners = ([r for r in rows.values() if r.sig is sig and r.role is None]
                  or [row(sig.id, sig)])
        for owner in owners:
            owner.sources.add("service")
            owner.connected = owner.connected or sig.serves
            if "adapter" not in owner.sources:
                owner.name(display or name)

    out = [r.export() for r in rows.values()]
    out = [r for r in out if VPN_ID.fullmatch(r["id"])]
    out.sort(key=lambda r: (r["status"] != "connected", r["product"].lower(), r["name"].lower(), r["id"]))
    # The rows of OpenVPN's configs have a limit of their own, see openvpn_configs(). Any program of the account can
    # make many of them, and they push no other VPN out.
    others = {r["id"] for r in [r for r in out if r["role"] is None][:MAX_ROWS]}
    return [r for r in out if r["role"] is not None or r["id"] in others]


# Adapters that lead to software on this PC (a virtual machine, a container,
# the Linux subsystem), not to another machine on a network.
_VIRTUAL = re.compile(r"hyper-v|vethernet|vmware|virtualbox|\bwsl\b|docker|loopback|npcap", re.I)


def interface_classes(snap: dict) -> dict[str, dict]:
    """What kind of interface each of this PC's addresses sits on.

    Maps an address to `{"class": ..., "product": ...}` where the class is
    "zt" (a ZeroTier network), "vpn" (another VPN, named from the fixed table
    whether or not it is marked as expected), "virtual" (a virtual machine or
    container switch on this PC) or "lan" (everything else that is not
    loopback). An inbound connection is judged by the class of the local
    address it arrived on: that says which door was used.
    """
    out: dict[str, dict] = {}
    if not isinstance(snap, dict):
        return out

    def add(ips, cls: str, product: str | None) -> None:
        for raw in (ips if isinstance(ips, list) else [ips]):
            ip = norm_ip(raw) if isinstance(raw, str) else ""
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if not addr.is_loopback and not addr.is_unspecified:
                out.setdefault(str(addr), {"class": cls, "product": product})

    zt_indexes = set()
    for iface in _rows(snap, "ztInterfaces", MAX_ADAPTERS):
        zt_indexes.add(_index(iface.get("ifIndex")))
        add(iface.get("ips"), "zt", "ZeroTier")
    zt_indexes.discard(None)
    profiles = {_text(conn.get("name"), 64).casefold()
                for conn in _profiles(snap) if _connected(conn)}
    profiles.discard("")
    for adapter in _rows(snap, "netAdapters", MAX_ADAPTERS):
        description = _text(adapter.get("description"))
        name = _text(adapter.get("name"), 64)
        if "zerotier" in f"{description} {name}".lower() or _index(adapter.get("ifIndex")) in zt_indexes:
            add(adapter.get("ips"), "zt", "ZeroTier")
            continue
        up = _text(adapter.get("status"), 32).lower() == "up"
        # the same decisions, in the same order, as detect() makes
        sig = next((s for s in SIGNATURES if s.matches_adapter(description, name)), None)
        if sig is None and (name.casefold() in profiles
                            or (up and WINDOWS.matches_adapter(description, name))):
            sig = WINDOWS
        if (sig is None and up and UNKNOWN.matches_adapter(description, "")
                and not _NOT_A_VPN.search(description)):
            sig = UNKNOWN
        if sig is not None:
            add(adapter.get("ips"), "vpn", sig.product)
        elif _VIRTUAL.search(f"{description} {name}") and adapter.get("defaultRoute") is not True:
            # With a way out it is no private switch: Windows moves the PC's own
            # network onto such an adapter when Hyper-V shares the network card.
            add(adapter.get("ips"), "virtual", None)
        else:
            add(adapter.get("ips"), "lan", None)
    # An address the adapter list does not account for (an older collector, or
    # an adapter Windows hides) is still this PC's: treat it as the LAN.
    add(snap.get("localIps"), "lan", None)
    return out


def with_expected(rows: list[dict], allowlist: dict) -> list[dict]:
    """The rows from detect(), each saying whether it is marked as expected."""
    expected = set(allowlist.get("vpns") or [])
    return [dict(r, expected=r["id"] in expected) for r in rows]


# --------------------------------------------------------------- OpenVPN
_FOLDERS = {"auto", "system", "user", "connect"}
_LOOPBACK_NAMES = {"localhost"}
_PICKED_FROM = 49152            # from here on Windows picks a port for a program that asks for none
# A key both ends share, without which a packet gets no answer at all.
_GATES = {"tls-auth", "tls-crypt", "tls-crypt-v2", "secret"}
# Why a config's role could not be told, in the words the dashboard uses.
UNREAD_REASONS = ("unreadable", "too big", "late", "unclear", "includes", "elsewhere", "missed", "command line",
                  "no command")
# How many words may follow each setting. OpenVPN does not know a line with more
# or fewer: it refuses the file or, after `setenv opt` or `ignore-unknown-option`,
# goes on without that line. So it must not count here either.
_TAKES = {
    **dict.fromkeys(("client", "tls-client", "tls-server", "pull", "client-cert-not-required", "duplicate-cn",
                     "client-to-client", "nobind", "float", "management-client-auth"), range(1)),
    **dict.fromkeys(("mode", "port", "lport", "proto", "dev", "dev-type", "config", "cd"), range(1, 2)),
    **dict.fromkeys(("secret", "tls-auth", "tls-crypt", "tls-crypt-v2", "server-ipv6"), range(1, 3)),
    **dict.fromkeys(("server", "management"), range(2, 4)),
    **dict.fromkeys(("remote", "local"), range(1, 4)),
    "verify-client-cert": range(2), "auth-user-pass-verify": range(2, 3), "plugin": range(1, 8),
    "server-bridge": range(5),
}


def _words(line: str) -> tuple[list[str], bool]:
    """A command line split into its arguments as Windows programs do it, and
    whether that is certain.

    A quotation mark may stand anywhere in a word and is no part of it; a
    backslash means something only before one. Programs differ in what they make
    of two marks in a row inside quotes, and of marks in their own name.
    """
    name = re.match(r'"[^"]*"|[^ \t"]*', line)
    at = name.end() if name else 0
    # with a space in front the name is empty, and what looks like it is an argument
    sure = line[at:at + 1] in ("", " ", "\t") and not line.startswith("-")
    words = [line[:at].strip('"')]
    word: str | None = None
    quoted = closed = False
    for part in re.findall(r'\\*"|\\+|[ \t]|[^\\" \t]+', line[at:]):
        doubled, closed = closed and part == '"', False
        if doubled:
            word, quoted, sure = (word or "") + '"', True, False
        elif part in (" ", "\t") and not quoted:
            if word is not None:
                words.append(word)
            word = None
        elif part.endswith('"'):
            half, odd = divmod(len(part) - 1, 2)
            word = (word or "") + "\\" * half + '"' * odd
            if not odd:
                quoted, closed = not quoted, quoted
        else:
            word = (word or "") + part
    return (words if word is None else [*words, word]), sure


def _runs(config: str, file: str, path: str = "") -> str:
    """Whether a process started with `--config <config>` runs this file:
    "path" when that is certain, "name" when no more than its name fits, "" if not.

    A full path must be this file's own, where that is known and Windows has
    not shortened it (PROGRA~1); a part of one must end with the file's place
    in its folder. A bare name (OpenVPN GUI changes into the folder first)
    can only be matched by name.
    """
    file = file.casefold()
    if not config or not file:
        return ""
    config = re.sub(r"^\\\\[?.]\\(?=[a-z]:\\)", "", config)       # \\?\C:\x is C:\x
    if path and "~" not in config and re.match(r"[a-z]:\\|\\\\", config):
        return "path" if config == path.replace("/", "\\").casefold() else ""
    if "\\" in config:
        return "name" if ("\\" + config).endswith("\\" + file) else ""
    return "name" if config == file.rsplit("\\", 1)[-1] else ""


def _is_number(text: str) -> bool:
    """Whether int() takes it: a raised 2 is a digit to isdigit(), but not to int()."""
    return text.isascii() and text.isdigit()


def _port(value) -> int | None:
    """A port number from text, or None."""
    if isinstance(value, str) and _is_number(value) and len(value) <= 5:
        number = int(value)
        return number if 0 < number < 65536 else None
    return None


@functools.lru_cache(maxsize=4096)      # Windows takes milliseconds for a name, and each look asks for the same ones
def _local_port(text: str, proto: str) -> int | None:
    """The port a config waits on, or None. OpenVPN leaves the word to Windows, which also takes
    a name (https) and digits in other ways (000443), and so does this. No computer is looked up."""
    port = _port(text)
    if port or not text:
        return port
    kind = socket.SOCK_STREAM if proto == "tcp" else socket.SOCK_DGRAM
    try:
        return int(socket.getaddrinfo(None, text, type=kind, flags=socket.AI_PASSIVE)[0][4][1]) or None
    except (OSError, ValueError):
        return None                 # with such a port OpenVPN does not start


def _is_loopback(host: str) -> bool:
    if host.lower() in _LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(norm_ip(host)).is_loopback
    except ValueError:
        return False


def _management(args: list[str] | None) -> dict | None:
    """OpenVPN's control port, from the arguments of `management`."""
    if not args:
        return None
    host = clean_text(args[0], 64)
    return {
        "address": host,
        "port": _port(args[1]) if len(args) > 1 else None,
        # a third argument names a password file, or "stdin" for one typed in
        "password": len(args) > 2,
        "network": not _is_loopback(host),
    }


def _processes(snap: dict) -> list[dict]:
    """Running openvpn.exe processes: which config each runs, what its
    command line sets before and after naming it, and where it waits. Each is
    compared with each file, so all that takes time is done here, once."""
    out = []
    for proc in _rows(snap, "openvpnProcesses", MAX_CONFIGS):
        pid = proc.get("pid")
        line = proc.get("commandLine")
        if not isinstance(pid, int) or isinstance(pid, bool) or not isinstance(line, str):
            continue
        words, sure = _words(line)
        if len(words) == 2 and not words[1].startswith("--"):
            words.insert(1, "--config")                 # "openvpn file" is short for --config file
        given: list[list[str]] = []
        for word in words[1:]:
            if word.startswith("--") and len(word) > 2:
                given.append([word[2:]])
            elif given:
                given[-1].append(word)
        # "setenv opt" applies the setting after it, if OpenVPN knows it
        given = [row[2:] if row[:2] == ["setenv", "opt"] and len(row) > 2 else row for row in given]
        files = [at for at, row in enumerate(given) if row[0] == "config" and len(row) == 2]
        # a character that is not shown is left out of a file's name, so here as well
        config = given[files[-1]][1].replace("/", "\\").replace("\ufffd", "").casefold() if files else ""
        # the file is read from the folder it is in by then: a later --cd does not count
        folder = next((row[1] for row in reversed(given[:files[-1]] if files else [])
                       if row[0] == "cd" and len(row) == 2), "")
        if config and folder and not re.match(r"[a-z]:|\\", config):
            config = folder.replace("/", "\\").casefold().rstrip("\\") + "\\" + config
        # the rest, or how it splits, is not known and may change everything
        cut = proc.get("cut") is True or line.endswith("\u2026") or not sure
        split = files[-1] if files else len(given)
        settings = _settings([row[:7] for row in given])
        waits = _waiting(snap, pid)
        out.append({"pid": pid, "config": config,
                    "before": _settings(given[:split]), "after": _settings(given[split + 1:]), "waits": waits,
                    "open": [(port, proto) for local, port, proto in waits if not _is_loopback(local)],
                    "management": (settings[0].get("management") if settings else None) or None,
                    "cut": cut,
                    # which file it runs is not known: Windows gave no command, or no file is in what was read of it
                    "unread": not line.strip() or (cut and not config),
                    "path": proc.get("path") if isinstance(proc.get("path"), str) else ""})
    return out


def _with_command_line(running: dict, seen: dict[str, list[str]],
                       remotes: list[list[str]]) -> tuple[dict[str, list[str]], list[list[str]]]:
    """A config's settings together with those on the command line that started
    it. OpenVPN takes them in the order given, and the last one counts."""
    all_seen: dict[str, list[str]] = {}
    all_remotes: list[list[str]] = []
    for part, more in (running["before"], (seen, remotes), running["after"]):
        for head, args in part.items():
            all_seen.pop(head, None)
            all_seen[head] = args
        all_remotes += more
    _last_locals(all_seen)
    return all_seen, all_remotes


def _last_locals(seen: dict[str, list[str]]) -> None:
    for head in [head for head in seen if head.startswith("local ")][:-MAX_LOCALS]:
        del seen[head]


def _waiting(snap: dict, pid: int) -> list[tuple[str, int, str]]:
    """Where a process waits for packets: its UDP sockets and TCP listeners."""
    out: dict[tuple[str, int, str], None] = {}
    for key, proto in (("udp", "udp"), ("tcp", "tcp")):
        for sock in _rows(snap, key, 20000):
            if sock.get("pid") != pid or (proto == "tcp" and sock.get("state") != "Listen"):
                continue
            port = sock.get("lport")
            if isinstance(port, int) and not isinstance(port, bool):
                out[clean_text(sock.get("local"), 48), port, proto] = None
    return list(out)


def _open_ports(running: dict, management: dict | None) -> list[tuple[int, str]]:
    """The ports a process waits on that others can reach, without OpenVPN's control port."""
    control = (management or {}).get("port")
    return [door for door in running["open"] if door != (control, "tcp")]


def _settings(lines) -> tuple[dict[str, list[str]], list[list[str]]] | None:
    """The settings the collector kept, by name, and the `remote` lines.

    Each line arrives as its words, in the order of each setting's last
    appearance; a later line for the same name replaces an earlier one, as
    in OpenVPN. A line that OpenVPN would not know as that setting is left
    out. None when the lines are not in that shape at all.
    """
    if not isinstance(lines, list):
        return None
    seen: dict[str, list[str]] = {}
    remotes: list[list[str]] = []
    for found in lines[:MAX_SETTINGS]:
        # a one-word line, should JSON have unwrapped it
        line = [found] if isinstance(found, str) else found
        if not isinstance(line, list) or not line or not isinstance(line[0], str):
            continue
        head = line[0]
        args = [clean_text(w, 96) for w in line[1:8] if isinstance(w, str)]
        if head in _TAKES and len(args) not in _TAKES[head]:
            continue
        if head == "remote":
            remotes.append(args)
        elif head == "local":
            # OpenVPN 2.7 waits at each of them, so each is kept
            seen.pop(f"local {' '.join(args)}", None)
            seen[f"local {' '.join(args)}"] = args
        else:
            seen.pop(head, None)
            seen[head] = args
    _last_locals(seen)
    return seen, remotes


def _base(folder: str, name: str, file: str, running: dict | None, snap: dict) -> dict:
    """What every config row says, whatever could be read of it."""
    return {
        "id": instance_id("openvpn", f"{folder}/{file or name}"),
        "name": name,
        "folder": folder,
        "file": file,
        "role": "unknown",
        "reason": None,
        "readable": False,
        "proto": "udp",
        "port": 1194,
        "bind": None,
        "remotes": [],
        "running": running is not None,
        "runningKnown": True,
        "program": running["path"] if running else "",
        "listening": [f"{local}:{port}/{proto}" for local, port, proto in running["waits"][:8]] if running else [],
        "autostart": folder == "auto" and snap.get("openvpnAutoStart") is True,
        "management": (_management(running["management"])
                       if running and running["management"] else None),
        "clientAuth": None,
        "strangersAnswered": False,
        "clientToClient": False,
        "duplicateCn": False,
        "fullTunnel": False,
        "nobind": False,
        "doors": [],
    }


def _lets_in(config: dict) -> tuple[int, bool, bool]:
    """For comparing two: the higher one lets in more."""
    return (("client", "unknown", "server").index(config["role"]), config["clientAuth"] == "none",
            bool(config["management"] and config["management"]["network"]))


def _another(config: dict | None, proc: dict) -> bool:
    """Whether a process matched by a file's name alone runs another file of that name.

    What it waits on tells: this file would connect out, and the process has a
    port open that a client does not have. A client waits on no TCP port, and
    its UDP port is the one it names or one that Windows picked. `config` is
    the file as this process would run it.
    """
    if not config or config["role"] != "client":
        return False
    own = None if config["nobind"] else config["port"]
    return any(proto == "tcp" or (port != own and port < _PICKED_FROM)
               for port, proto in _open_ports(proc, config["management"]))


def _as_run(row: dict, running: dict | None, snap: dict, folders: Collection[str] = _FOLDERS) -> dict | None:
    """What a config sets up as `running` started it, from the lines the collector kept."""
    folder: str = row.get("folder", "")
    name = _text(row.get("name"), 64)
    file = _text(row.get("file"), 160)
    if folder not in folders or not name:
        return None
    out = _base(folder, name, file, running, snap)
    parsed = None if row.get("unreadable") is True or row.get("tooBig") is True \
        else row["settings"]
    if parsed is None:
        out["reason"] = "too big" if row.get("tooBig") is True else "late" if row.get("late") is True else "unreadable"
        return out
    seen, remotes = parsed
    blocks = row.get("blocks")
    blocks = {b for b in blocks if isinstance(b, str)} if isinstance(blocks, list) else set()
    out["readable"] = True
    if running:
        seen, remotes = _with_command_line(running, seen, remotes)

    def last(word: str) -> list[str]:
        return seen.get(word) or []

    is_server = (last("mode")[:1] == ["server"]
                 or bool({"server", "server-ipv6", "server-bridge"} & seen.keys()))
    # How each remote is reached: its own third word, or else `proto`. A tcp-server never
    # calls anybody: it waits, and the remote only says who may come.
    ways = [args[2] if len(args) > 2 else (last("proto") or ["udp"])[0] for args in remotes]
    ways += [args[2] for head, args in seen.items() if remotes and head.startswith("local ") and len(args) > 2]
    waits_tcp = row.get("waits") is True or any(way.endswith("-server") for way in ways)
    # With `float` packets are taken from any address, whatever the remote says. A TLS client
    # begins every session itself, and with `nobind` nobody knows the port, unless nothing is checked.
    waits = waits_tcp or (
        "float" in seen and not {"client", "tls-client"} & seen.keys()
        and any(not way.startswith("tcp") for way in ways)
        and ("nobind" not in seen or not {"secret", "tls-server"} & (seen.keys() | blocks)))
    # OpenVPN and the collector may not have read the same settings
    unclear = row.get("unclear") is True
    # What the file says of its control port counts over what stood before it on the command line. Where it is not
    # certain which of them does, the one that others can reach is told.
    if not (unclear and (out["management"] or {}).get("network")):
        out["management"] = _management(last("management"))
    if "config" in seen:
        # it reads another file too, which may change everything below
        out["reason"] = "includes"
        role = "unknown"
    elif is_server:
        role = "server"
    elif unclear:
        out["reason"] = "unclear"
        role = "unknown"
    elif running and running["cut"]:
        out["reason"] = "command line"
        role = "unknown"
    elif waits:
        role = "server"
    elif remotes:
        role = "client"
    elif running or ("dev" in seen.keys() | blocks and "nobind" not in seen):
        # nowhere to connect to: it waits for the other end, also with `client`
        role = "server"
    else:
        # no tunnel device, or `nobind` with nowhere to connect to: OpenVPN refuses to start it
        role = "client"
    out["role"] = role
    out["proto"] = "tcp" if waits_tcp or (last("proto") or ["udp"])[0].startswith("tcp") else "udp"
    for head, args in seen.items():
        # `port` sets both ends and `lport` this end: whichever comes last counts
        if head in ("port", "lport") and args:
            out["port"] = _local_port(args[0], out["proto"]) or out["port"]
    # `local address port protocol` names a door of its own; what it leaves out is as above
    doors: dict[tuple[int, str], list[str]] = {}
    for args in reversed([args for head, args in seen.items() if head.startswith("local ") and args]):
        proto = out["proto"] if len(args) < 3 else "tcp" if args[2].startswith("tcp") else "udp"
        port = _local_port(args[1], proto) if len(args) > 1 else None
        doors.setdefault((port or out["port"], proto), []).append(args[0])
    if running and role == "server":
        # where it really waits, if that is none of these
        real = _open_ports(running, out["management"])
        if real and not set(real) & (set(doors) or {(out["port"], out["proto"])}):
            doors = {real[0]: []}
    # the last one is this row's, as it is the only one that counts to an older OpenVPN
    for (out["port"], out["proto"]), places in list(doors.items())[:1]:
        out["bind"] = clean_text(places[0], 64) if len(places) == 1 else None
    out["doors"] = [(port, proto, clean_text(places[0], 64) if len(places) == 1 else None)
                    for (port, proto), places in list(doors.items())[1:]]

    names = set(seen) | blocks
    client_auth: str | None
    if "secret" in names:
        client_auth = "shared key"
    elif not (is_server or {"tls-server", "tls-client", "client"} & seen.keys()):
        client_auth = "none"        # no TLS and no key: nothing checks the other end
    elif ((last("verify-client-cert") or ["require"])[0] in ("none", "optional")
          or "client-cert-not-required" in seen):
        if "auth-user-pass-verify" in seen:
            client_auth = "password"
        elif "management-client-auth" in seen:
            client_auth = "control port"
        elif "plugin" in seen:
            client_auth = "plugin"
        else:
            client_auth = "none"
    else:
        client_auth = "certificate"
    if unclear and client_auth != "none":
        client_auth = None

    shown_remotes = []
    for args in remotes[:4]:
        host = clean_text(args[0], 64) if args else ""
        if host:
            shown = f"[{host}]" if ":" in host and not host.startswith("[") else host
            where = f"{shown}:{_port(args[1]) or args[1][:5]}" if len(args) > 1 else host
            shown_remotes.append(clean_text(where, 80))
    out.update({
        "remotes": shown_remotes,
        "clientAuth": client_auth if role == "server" else None,
        "strangersAnswered": unclear or not (_GATES & names),
        "clientToClient": "client-to-client" in seen,
        "duplicateCn": "duplicate-cn" in seen,
        "fullTunnel": "redirect-gateway" in seen,
        "nobind": "nobind" in seen,
    })
    return out


def _elsewhere(proc: dict, snap: dict) -> dict:
    """A running OpenVPN whose config is in none of the folders that were read, or that has none."""
    config = proc["config"]
    if not config and not proc["unread"]:
        # All that it does stands on its command line. One that lets others in is said to, and is not the same for the
        # owner as one that calls somebody: what they said of that one does not hold for it.
        alone = _as_run({"folder": "process", "name": "command line", "settings": ({}, [])}, proc, snap, ("process",))
        if alone and alone["role"] == "server":
            where = hashlib.sha256(proc["path"].casefold().encode("utf-8")).hexdigest()[:6]
            return dict(alone, id=instance_id("openvpn", f"process/server/{where}"))
    leaf = config.rsplit("\\", 1)[-1]
    name = clean_text(leaf.rsplit(".", 1)[0] if "." in leaf else leaf, 64) or "command line"
    out = _base("process", name, clean_text(leaf, 160), proc, snap)
    # the whole path tells two such configs apart, but only the file's name
    # shows in the id: the path can hold the account's name
    where = hashlib.sha256((config or proc["path"]).casefold().encode("utf-8")).hexdigest()[:6]
    out["id"] = instance_id("openvpn", f"process/{leaf or ('unread' if proc['unread'] else 'none')}/{where}")
    out["reason"] = ("no command" if proc["unread"]
                     else "missed" if ((snap.get("errors") or {}).get("openvpnConfigs")
                                       or snap.get("openvpnSkipped") is True) else "elsewhere")
    return out


def openvpn_configs(snap: dict) -> list[dict]:
    """Every OpenVPN config file the collector read, as what it sets up.

    A running one is taken with what its command line adds, which can turn a
    client into a server. `role` is "server" for a config that waits for others to connect in (a
    server, any other tunnel with no remote to call, or one that waits although it names a
    remote, as with `proto tcp-server`), "client" for one that
    connects out, and "unknown" (with a `reason`) for one that could not be
    read in full or for certain, that pulls in another file, or that runs from
    a file outside the folders read. `runningKnown` is False for one that may be
    running although no process was seen to run it. Config files are written by whoever can write
    the folder, so everything taken from them is cleaned and bounded, and an
    id is never taken from the file: it is made from its name.
    """
    if not isinstance(snap, dict):
        return []
    procs = _processes(snap)
    found: dict[str, dict] = {}
    matched: set[int] = set()
    for sent in _rows(snap, "openvpnConfigs", MAX_CONFIGS):
        row = dict(sent, settings=_settings(sent.get("lines")))
        file, path = _text(row.get("file"), 160), _text(row.get("path"), 512)
        mine, runs = [], []
        for proc in procs:
            how = _runs(proc["config"], file, path)
            as_run = _as_run(row, proc, snap) if how else None
            if how == "path" or (how and not _another(as_run, proc)):
                mine.append(proc["pid"])
                runs.append(as_run)
        # started more than once, with different settings on the command line: the one that lets in the most
        config = max((r for r in (runs if mine else [_as_run(row, None, snap)]) if r), key=_lets_in, default=None)
        if config and VPN_ID.fullmatch(config["id"]):
            matched.update(mine)
            # two files whose names look the same here: the one that lets in the most
            had = found.get(config["id"])
            if had is None or _lets_in(config) > _lets_in(had):
                found[config["id"]] = config
    for proc in procs:
        if proc["pid"] in matched:
            continue
        config = _elsewhere(proc, snap)
        # it runs, so it is told however many files lie in the folders; the processes have a limit of their own.
        # Of several that are one here, again the one that lets in the most
        had = found.get(config["id"])
        if VPN_ID.fullmatch(config["id"]) and (had is None or _lets_in(config) > _lets_in(had)):
            found[config["id"]] = config
    out, ids = list(found.values()), set(found)
    # without the whole list of processes, or with one that does not say what it runs, any of the others may be running
    listed = (not (snap.get("errors") or {}).get("openvpnProcesses") and not any(p["unread"] for p in procs)
              and len(_rows(snap, "openvpnProcesses", MAX_CONFIGS + 1)) <= MAX_CONFIGS)
    for config in list(out):
        config["runningKnown"] = config["running"] or listed
        # each further port it waits on is a row of its own, for the firewall may let in one and not the other
        doors = config.pop("doors")
        for port, proto, bind in doors if config["role"] == "server" else ():
            row_id = instance_id("openvpn", f"{config['folder']}/{config['file']} {proto} {port}")
            if row_id not in ids and len(out) < MAX_CONFIGS * (2 if config["running"] else 1):
                ids.add(row_id)
                out.append(dict(config, id=row_id, port=port, proto=proto, bind=bind, management=None))
    return out


# ------------------------------------------------------------- WireGuard
_KEY = re.compile(r"[A-Za-z0-9+/]{42,43}=?")
MAX_WG = 512                    # lines of one answer; the collector sends no more either
_WG_FIELDS = ("listen-port", "endpoints", "allowed-ips", "latest-handshakes", "persistent-keepalive")


def _wg_lines(snap: dict, field: str) -> list[list[str]]:
    """One field of `wg show all`: each line as its tab-separated parts."""
    show = snap.get("wgShow")
    found = show.get(field) if isinstance(show, dict) else None
    if not isinstance(found, list):
        return []
    return [[part for part in line if isinstance(part, str)]
            for line in found[:MAX_WG] if isinstance(line, list)]


def _networks(text: str) -> list[str]:
    out = []
    for part in text.split():
        try:
            net = ipaddress.ip_network(part, strict=False)
        except ValueError:
            continue
        if str(net) not in out:
            out.append(str(net))
    return out[:16]


def wireguard_tunnels(snap: dict) -> list[dict]:
    """Every WireGuard tunnel: whether it is up, whether it starts with
    Windows, the UDP port it listens on and the peers it accepts.

    WireGuard answers only peers whose public key is listed, so the peers are
    the whole list of machines that can come in through a tunnel. Only a tunnel
    that is up has them, and only if `wg` answered every question: `peersKnown`
    says so, for no peers and peers not known are not the same. Keys are
    cut short: enough to tell peers apart, and they are not secrets anyway.
    """
    if not isinstance(snap, dict):
        return []
    tunnels: dict[str, dict] = {}

    def tunnel(name: str) -> dict:
        key = name.casefold()
        if key not in tunnels:
            tunnels[key] = {"id": instance_id("wireguard", name), "name": name, "running": False,
                            "autostart": False, "listenPort": None, "peers": [], "peerCount": 0,
                            "peersKnown": False}
        return tunnels[key]

    for row in _rows(snap, "wireguardTunnels", MAX_ADAPTERS):
        name = _text(row.get("name"), 64)
        if not name:
            continue
        entry = tunnel(name)
        entry["running"] = entry["running"] or _text(row.get("status"), 32).lower() == "running"
        entry["autostart"] = entry["autostart"] or _text(row.get("startType"), 32).lower() == "automatic"

    peers: dict[tuple[str, str], dict] = {}
    beyond: set[tuple[str, str]] = set()
    show = snap.get("wgShow")
    # a list as long as may be was cut: nobody knows whose peers are missing
    answered = isinstance(show, dict) and all(isinstance(show.get(field), list) and len(show[field]) < MAX_WG
                                              for field in _WG_FIELDS)
    for parts in _wg_lines(snap, "listen-port"):
        name = clean_text(parts[0], 64) if parts else ""
        if name and len(parts) == 2:
            entry = tunnel(name)
            entry["running"] = True
            entry["peersKnown"] = answered
            entry["listenPort"] = _port(parts[1].strip())
    for field in _WG_FIELDS[1:]:
        for parts in _wg_lines(snap, field):
            if len(parts) != 3:
                continue
            name, key, value = clean_text(parts[0], 64), parts[1].strip(), parts[2].strip()
            if not name or not _KEY.fullmatch(key):
                continue
            entry = tunnel(name)
            entry["running"] = True
            peer = peers.get((name.casefold(), key))
            if peer is None:
                if len(entry["peers"]) >= MAX_PEERS:
                    # counted, not listed
                    if (name.casefold(), key) not in beyond:
                        beyond.add((name.casefold(), key))
                        entry["peerCount"] += 1
                    continue
                peer = {"key": key[:8], "endpoint": None, "allowedIps": [], "anyAddress": False,
                        "lastHandshake": None, "keepalive": None}
                peers[(name.casefold(), key)] = peer
                entry["peers"].append(peer)
                entry["peerCount"] += 1
            if field == "endpoints" and value != "(none)":
                peer["endpoint"] = clean_text(value, 64)
            elif field == "allowed-ips":
                peer["allowedIps"] = _networks(value)
                peer["anyAddress"] = any(n in ("0.0.0.0/0", "::/0") for n in peer["allowedIps"])
            elif field == "latest-handshakes" and _is_number(value) and value != "0":
                peer["lastHandshake"] = int(value[:12])
            elif field == "persistent-keepalive" and _is_number(value):
                peer["keepalive"] = int(value[:6])
    out = sorted(tunnels.values(), key=lambda t: (not t["running"], t["name"].lower()))
    return [t for t in out if VPN_ID.fullmatch(t["id"])][:MAX_ROWS]
