"""Build the digest the optional AI advisor sees, with identities removed.

Two rules shape this file.

Privacy: nothing that identifies this PC, its networks or the people on them
leaves the machine. Addresses, account names, host names, ZeroTier network and
node ids and firewall rule names are swapped for stable labels (`zt-peer-1`,
`account-2`). The reply is translated back locally, so the dashboard still
shows real names.

Safety: account, workstation and share names are chosen by whoever is knocking
on the door. Handing them to a language model would let an attacker write
instructions into the prompt. Because every such string is replaced by a label
before the prompt is built, attacker-written text never reaches the model at
all. The digest is assembled field by field from numbers, fixed vocabularies
and labels - never by copying free text such as an alert's title or detail.
"""
from __future__ import annotations

import ipaddress
import re
from collections import Counter, defaultdict

from . import makers, mesh, remote, vpn
from .core import norm_ip
from .flows import network_of, told_name
from .names import OF_WINDOWS
from .threat import _LOOPBACK, _beyond_lan, _is_zt_subnet, _local_ips

_KINDS = {"zt-inbound", "inbound", "failed-logon", "remote-logon", "smb-session",
          "exposure", "inbound-rule", "firewall", "other-vpn", "vpn-server", "vpn-config",
          "vpn-unread", "conn-flood", "log-limit", "audit-policy", "port-proxy", "sentinel-blind", "summary",
          "not-watched", "port-taken", "no-key", "loose-files", "start-setting", "pressed", "no-history",
          "no-notifications", "trust-unread", "choices-unread", "normal-unread", "ai-changed", "ai-unread",
          "response-unread",
          "response-lost", "auto-lost", "unusual", "response", "remote-tool", "listed", "pattern", "zerotier"}
# Every kind above is written out field by field in _finding. A kind that is
# not listed is sent as "other" with its severity and nothing else, so a new
# finding cannot leak a field by being forgotten here.
_VIA = {"zt", "vpn", "lan"}
_ORIGINS = {"self", "local", "program", "browser", "service", "tunnel", "unrecorded",
            "remote", "aggregate"}
_VPN_STATUS = {"connected", "idle"}
_VPN_SOURCES = {"adapter", "service", "connection", "config"}
_CLIENT_AUTH = {"certificate", "password", "shared key", "control port", "plugin", "none"}
_UNREAD = set(vpn.UNREAD_REASONS)
_VPN_PROBLEMS = {"management-exposed", "no-client-auth"}
_PLACES = {"windows", "program files", "user-writable folder", "another folder", "unknown"}
_UNUSUAL = {"new-peer", "new-port", "odd-hour", "slow-scan", "returns", "new-listener", "false-name"}
_ZEROTIER = {"other-device", "new-device", "first-look", "new-network", "settings"}
_SEVERITIES = {"critical", "warning", "info"}
_SAFE_TOKEN = re.compile(r"[A-Za-z0-9 ._()/-]{1,40}")
_PATTERN_ID = re.compile(r"[a-z][a-z0-9-]{2,39}")
_PROC = re.compile(r"[A-Za-z0-9._-]{1,32}")
# What an address, a ZeroTier network id, an e-mail address, a Windows account
# id or a path looks like. Nothing in a digest has one of these forms.
_IDENTIFIER = re.compile(
    r"(?<![0-9.])[0-9]{1,3}(?:[.][0-9]{1,3}){3}(?![0-9.])"
    r"|(?:[0-9a-fA-F]{1,4}:){2,}|[0-9a-fA-F]{1,4}::|::[0-9a-fA-F]{1,4}"
    r"|(?<![0-9A-Za-z])[0-9a-fA-F]{16}(?![0-9A-Za-z])"
    r"|[^\s\"@]@[^\s\"@]+[.][A-Za-z]{2}"
    r"|S-1-[0-9]+-[0-9]"
    r"|(?<![A-Za-z])[A-Za-z]:\\"
    r"|\\\\")                          # as JSON writes one: a folder, a share, or an account with its domain
_QUOTES = re.compile("[\"\u201c\u201d\u201e\u201f\u00ab\u00bb\u2033]")
# Labels of names that somebody else may have chosen, and how much of one is shown.
_CHOSEN = {"account": 32, "host": 32, "firewall-rule": 60}


def _vocab(value, allowed: set[str] | frozenset[str], default: str = "other") -> str:
    return value if isinstance(value, str) and value in allowed else default


def _token(value, default: str = "unknown") -> str:
    """A short value from a fixed vocabulary (service or logon-type names)."""
    text = str(value) if value is not None else ""
    return text if _SAFE_TOKEN.fullmatch(text) else default


def process_name(value) -> str | None:
    """A program's name as it may be sent: of a plain shape, and see `told_name`."""
    return told_name(value) if isinstance(value, str) and _PROC.fullmatch(value) else None


def identifying(text: str) -> bool:
    """Whether anything in `text` has the form of an address or an id. Looked at
    last, for what nobody thought of: `leaks` only knows what was replaced."""
    return _IDENTIFIER.search(text) is not None


def _num(value, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


class Redactor:
    """Swaps identifying strings for stable labels and can swap them back."""

    def __init__(self, snap_like: dict | None = None):
        self._forward: dict[tuple[str, str], str] = {}
        self._reverse: dict[str, str] = {}
        self._counts: Counter = Counter()
        self.ordinary: set[str] = set()     # callers' names that are also words of our own
        self.speaking: set[str] = set()     # programs whose names are not passed on, see speaking()
        self.mark = ""                      # of the picture this belongs to, see advisor._fingerprint
        ctx = snap_like or {}
        self._mine = _local_ips(ctx)
        self._ifaces = ctx.get("ztInterfaces") or []
        for own in self._mine - _LOOPBACK:
            self.withhold(own)

    def _label(self, family: str, original: str) -> str:
        key = (family, original)
        if key not in self._forward:
            self._counts[family] += 1
            label = f"{family}-{self._counts[family]}"
            self._forward[key] = label
            self._reverse[label] = original
        return self._forward[key]

    def address(self, value) -> str | None:
        raw = norm_ip(value)
        if not raw or raw == "-":
            return None
        if raw in self._mine:
            return "this-pc"
        try:
            addr = ipaddress.ip_address(raw)
        except ValueError:
            return self._label("host", raw)   # a workstation name, not an address
        if addr.is_unspecified:
            return "all-interfaces"           # a wildcard bind, not a party
        if _is_zt_subnet(raw, self._ifaces):
            return self._label("zt-peer", raw)
        if network_of(raw, []) == "Tailscale":
            return self._label("vpn-host", raw)
        return self._label("internet-host" if _beyond_lan(raw, self._mine) else "lan-host", raw)

    def account(self, value) -> str | None:
        raw = str(value or "").strip()
        if not raw or raw in ("-", "?", "an unknown account"):
            return None
        return self._label("account", raw.lower())

    def network(self, value) -> str | None:
        raw = str(value or "").strip().lower()
        return self._label("network", raw) if raw else None

    def rule(self, value) -> str | None:
        raw = str(value or "").strip()
        return self._label("firewall-rule", raw) if raw else None

    def withhold(self, value) -> None:
        """Remember an address that must not be sent, without giving it a label.

        A VPN's own addresses are left out of the digest altogether. Noting
        them here makes `leaks` refuse to send if one turns up regardless.
        """
        raw = norm_ip(value) if isinstance(value, str) else ""
        if raw:
            self._forward.setdefault(("withheld", raw), "")

    def restore(self, text: str) -> str:
        """Put real names back into the model's reply, for local display only.

        A caller chooses the account it tries and the name it gives itself. So
        those stand in quotation marks, and not at full length: a sentence used
        as a name must not read as the AI's own words.
        """
        if not self._reverse:
            return text
        # Whole labels only: `zt-peer-1` must not be replaced inside
        # `zt-peer-12`, nor `host-1` inside `lan-host-1`, even when the model
        # mentions a label that was never issued.
        labels = sorted(self._reverse, key=len, reverse=True)
        pattern = re.compile(r"(?<![A-Za-z0-9-])(?:" + "|".join(re.escape(label) for label in labels)
                             + r")(?![0-9])")
        def real(found: re.Match) -> str:
            name = self._reverse[found.group(0)]
            most = _CHOSEN.get(found.group(0).rpartition("-")[0])
            if most is None:
                return name
            name = _QUOTES.sub("", name)
            name = name if len(name) <= most else name[:most - 1].rstrip() + "\u2026"
            around = text[max(0, found.start() - 1):found.start()] + text[found.end():found.end() + 1]
            return name if len(around) == 2 and all(map(_QUOTES.match, around)) else f'"{name}"'

        return pattern.sub(real, text)

    def leaks(self, text: str) -> list[str]:
        """Real addresses, host names or network ids still present in `text`.

        A last check before sending; there should never be any. Account and
        rule names are not tested here because an account can legitimately be
        called "info" or "public", which also appear as ordinary words in the
        digest - the tests cover those with unmistakable canary values.
        """
        low = text.lower()
        return sorted({orig for (family, orig) in self._forward
                       if family in ("zt-peer", "lan-host", "internet-host", "vpn-host", "host", "network",
                                     "withheld")
                       and len(orig) >= 4 and orig.lower() in low
                       and not (family == "host" and orig in self.ordinary)})

    def unname(self, part: dict | list) -> None:
        """Take out every text that holds the name of a server out of a VPN config.

        Whoever wrote the config chose that name. One like a program's here
        would otherwise make `leaks` refuse, and nothing could be asked.
        """
        servers = [orig.lower() for family, orig in self._forward
                   if family == "withheld" and len(orig) >= 4 and _DNS_NAME.fullmatch(orig)]

        def clean(part: dict | list) -> None:
            for at, value in list(part.items() if isinstance(part, dict) else enumerate(part)):
                if isinstance(value, (dict, list)):
                    clean(value)
                elif isinstance(value, str) and any(name in value.lower() for name in servers):
                    part[at] = "unnamed"
        if servers:
            clean(part)

    def names_leaking(self, text: str) -> set[str]:
        """Which of `leaks` are names a caller chose, not addresses."""
        return {name for name in self.leaks(text) if ("host", name) in self._forward}


def _finding(event: dict, red: Redactor) -> dict:
    found = event.get("meta")
    meta: dict = found if isinstance(found, dict) else {}
    kind = _vocab(event.get("kind"), _KINDS)
    row: dict = {"kind": kind, "severity": _vocab(event.get("severity"), _SEVERITIES, "info")}
    source = red.address(event.get("source"))
    if source:
        row["source"] = source
    if kind in ("zt-inbound", "inbound", "exposure"):
        row["port"] = _num(meta.get("port"))
        if meta.get("service"):
            row["service"] = _token(meta.get("service"))
        proc = process_name(meta.get("proc"))
        if proc:
            row["process"] = proc
    if kind in ("zt-inbound", "inbound"):
        row["arrived_over"] = _vocab(meta.get("via"), _VIA, "zt" if kind == "zt-inbound" else "other")
        row["nothing_listening"] = meta.get("unlistened") is True
        if meta.get("either") is True:
            row["other_side_port_is_a_server_port"] = True
        if meta.get("heard") is True:
            row["may_have_ended"] = True
        if meta.get("protocol") == "udp":
            row["udp_packet_only"] = True
        if meta.get("portCount"):
            row["ports_reached_in_ten_minutes"] = _num(meta["portCount"])
        if meta.get("visitors"):                # about the program, whoever came
            row["internet_addresses_that_connected"] = _num(meta["visitors"])
            row["program_in_a_folder_open_to_all"] = meta.get("loose") is True
    if kind == "exposure":
        row["reachable"] = _vocab(meta.get("reachable"), {"open", "blocked", "unknown"}, "unknown")
    if kind == "failed-logon":
        row["count"] = _num(meta.get("count"))
        row["origin"] = _vocab(meta.get("origin"), _ORIGINS)
        if row["origin"] == "aggregate":
            row["distinct_sources"] = _num(meta.get("sources"))
            row["within"] = _vocab(meta.get("within"), {"hour", "day"}, "hour")
        if row["origin"] == "unrecorded":
            # the names themselves are chosen by the caller: only how many
            row["workstation_names_claimed"] = _num(meta.get("workstations"))
        if row["origin"] == "browser":
            row["browsers"] = [p for p in map(process_name, (meta.get("process") or [])[:3]) if p]
        row["logon_type"] = _token(meta.get("logonType"))
        users = [red.account(u) for u in (meta.get("users") or [])[:6]]
        row["accounts_tried"] = [u for u in users if u]
        row["over_zerotier"] = bool(meta.get("ztNwid"))
    if kind in ("remote-logon", "smb-session"):
        account = red.account(meta.get("user"))
        if account:
            row["account"] = account
        row["over_zerotier"] = bool(meta.get("ztNwid"))
        if kind == "remote-logon":
            row["logon_type"] = _token(meta.get("logonType"))
            row["sign_ins"] = _num(meta.get("count"), 1)
            row["through_local_tunnel"] = meta.get("tunnel") is True
            row["account_is_trusted"] = meta.get("trustedAccount") is True
            if meta.get("claimed"):
                row["source_not_recorded"] = True
                row["machine_name_given"] = _vocab(meta["claimed"], {"another", "this-pc", "none"})
            if meta.get("nameless") is True:
                row["without_an_account"] = True
        else:
            row["open_files"] = _num(meta.get("numOpens"))
    if kind == "inbound-rule":
        if meta.get("rules"):                   # several, for one app each: their names stay here
            row["rules"] = _num(meta.get("rules"))
        else:
            row["rule"] = red.rule(meta.get("rule"))
            row["protocol"] = _token(meta.get("protocol"))
        row["scoped"] = bool(meta.get("scoped"))
        row["has_owner"] = bool(meta.get("owner"))
        if meta.get("ruleCount"):               # several at once, by what they open: that stays here
            row["rules"] = _num(meta.get("ruleCount"))
        if meta.get("newRule") is True:
            row["new_or_lets_in_more_than_before"] = True
        if meta.get("opens"):
            row["lets_others_reach"] = _vocab(meta.get("opens"), {"program", "port", "many ports", "remote control",
                                                                     "everything"})
            row["program_in_a_folder_open_to_all"] = meta.get("loose") is True
            if meta.get("port"):
                row["port"] = _num(meta.get("port"))
            proc = process_name(meta.get("proc"))
            if proc:
                row["process"] = proc
    if kind == "firewall":
        # the other product's name says what protects this PC: not sent
        row["problem"] = _vocab(meta.get("problem"), _FIREWALL_PROBLEMS)
        row["profile"] = _token(meta.get("profile"))
        if meta.get("problem") == "other-product":
            row["other_product_is"] = _vocab(
                meta.get("state"), {"on", "off", "snoozed", "expired"}, "unknown")
    if kind == "other-vpn":
        row.update(_vpn(meta, red))
    if kind in ("vpn-server", "vpn-config", "vpn-unread"):
        # the config's name is chosen by whoever wrote it: only the product and settings
        row["product"] = vpn.product_name(meta.get("productId")) or "unknown"
        row["running"] = None if meta.get("runningKnown") is False else meta.get("running") is True
        if kind == "vpn-unread":
            row["starts_with_windows"] = meta.get("autostart") is True
            row["why_not_checked"] = _vocab(meta.get("reason"), _UNREAD)
            row["ports_it_waits_on"] = _num(meta.get("listening"))
        elif kind == "vpn-server":
            row["starts_with_windows"] = meta.get("autostart") is True
            row["protocol"] = _vocab(meta.get("proto"), {"tcp", "udp"}, "unknown")
            row["port"] = _num(meta.get("port"))
            row["firewall"] = _vocab(meta.get("firewall"), {"open", "blocked", "unknown"}, "unknown")
            row["strangers_get_an_answer"] = meta.get("strangersAnswered") is True
            row["clients_checked_by"] = _vocab(meta.get("clientAuth"), _CLIENT_AUTH, "unknown")
            row["clients_reach_each_other"] = meta.get("clientToClient") is True
        else:
            row["problem"] = _vocab(meta.get("problem"), _VPN_PROBLEMS)
            row["port"] = _num(meta.get("port"))
    if kind == "conn-flood":
        # which addresses hold the connections stays here; only the sizes go
        row["connections"] = _num(meta.get("count"))
        if meta.get("heard") is not True:       # of those that did not fit in the list only the number is known
            row["remote_addresses"] = _num(meta.get("remotes"))
            row["most_from_one_address"] = _num(meta.get("topCount"))
    if kind == "log-limit":
        row["which"] = _vocab(meta.get("which"), {"failed", "succeeded", "missed"})
        row["events_read"] = _num(meta.get("cap"))
    if kind == "audit-policy":
        row["failed_sign_ins_logged"] = _flag(meta.get("failure"))
        row["successful_sign_ins_logged"] = _flag(meta.get("success"))
    if kind == "port-proxy":
        # ports only: the address forwarded to is not sent
        row["port"] = _num(meta.get("port"))
        row["forwards_to_port"] = _num(meta.get("targetPort"))
        row["forwards_to_this_pc"] = meta.get("targetIsThisPc") is True
        if meta.get("service"):
            row["service"] = _token(meta.get("service"))
    if kind == "unusual":
        row["what"] = _vocab(meta.get("problem"), _UNUSUAL)
        proc = process_name(meta.get("proc"))
        if proc:
            row["process"] = proc
        if isinstance(meta.get("programs"), list):
            row["processes"] = [process_name(p) or "unnamed" for p in meta["programs"][:12]]
        for field, name in (("port", "port"), ("ports", "different_ports_in_a_day"),
                            ("days", "days_with_failed_sign_ins"), ("hour", "hour_of_day")):
            if field in meta:
                row[name] = _num(meta.get(field))
        if "via" in meta:
            row["arrived_over"] = _vocab(meta.get("via"), _VIA)
        if meta.get("loose") is True:
            row["program_in_a_folder_open_to_all"] = True
        if meta.get("problem") == "false-name":
            row["has_or_resembles_the_name_of_this_program_of_windows"] = _vocab(meta.get("looksLike"), OF_WINDOWS)
            row["its_own_file_is_in"] = _vocab(meta.get("place"), _PLACES, "another folder")
    if kind == "remote-tool":
        row["program"] = remote.NAMES.get(str(meta.get("tool")), "unknown")
        row["owner_says_it_is_theirs"] = meta.get("mine") is True
        row["installed_not_a_loose_download"] = meta.get("installed") is True
        row["has_connected_to_the_internet"] = meta.get("connectedOut") is True
    if kind == "listed":
        if meta.get("port") is not None:        # else it is a setting of this PC, not a connection
            row["direction"] = _vocab(meta.get("direction"), {"in", "out"})
            row["port"] = _num(meta.get("port"))
        row["on_the_list_of"] = {"drop": "networks run by criminals", "hosts": "hacked or attacking machines"}.get(
            str(meta.get("list")), "other")
        row["addresses_on_a_list"] = _num(meta.get("addresses"), 1)
        row["is_this_pcs_router_or_dns_server"] = meta.get("lifeline") is True
        proc = process_name(meta.get("proc"))
        if proc:
            row["process"] = proc
    if kind == "pattern":
        # Its name and its text are the database's words, written for the owner of this PC. They would tell an
        # AI nothing that is evidence, and whoever writes that file would speak to it. So it gets the id, which is
        # one short word, and what the severity means is said in advisor.py.
        row["found_by"] = "a pattern of the downloaded pattern database, not by a check of the tool itself"
        row["pattern_is_about"] = _vocab(meta.get("what"), {"program", "port", "address", "path"})
        # A name that has the form of an id or an address would stop the whole question further on.
        if (isinstance(meta.get("pattern"), str) and _PATTERN_ID.fullmatch(meta["pattern"])
                and not identifying(meta["pattern"])):
            row["pattern"] = meta["pattern"]
        if meta.get("state"):
            row["state_of_the_database"] = _vocab(meta.get("state"), {"expired", "failing", "not-used"})
        if meta.get("port") is not None:
            row["port"] = _num(meta.get("port"))
        if meta.get("direction"):
            row["direction"] = _vocab(meta.get("direction"), {"in", "out"})
        proc = process_name(meta.get("proc"))
        if proc:
            row["process"] = proc
    if kind == "zerotier":              # the numbers of devices say whose they are: not sent
        row["what"] = _vocab(meta.get("problem"), _ZEROTIER)
        row["how_many"] = _num(meta.get("count"), 1)
        if meta.get("problem") == "other-device":
            row["address_was_trusted"] = meta.get("trusted") is True
        if meta.get("problem") == "new-device":
            row["anybody_may_join_that_network"] = meta.get("open") is True
        if isinstance(meta.get("changed"), list):
            row["changed"] = [_vocab(name, set(mesh.SETTINGS)) for name in meta["changed"][:len(mesh.SETTINGS)]]
    if kind == "sentinel-blind":
        row["state"] = _vocab(meta.get("state"), {"blind", "recovered"})
        row["failed_passes"] = _num(meta.get("failedPasses"))
    if kind == "not-watched":
        row["seconds"] = _num((_num(meta.get("until")) or 0) - (_num(meta.get("since")) or 0))
        row["stood_still"] = meta.get("stood") is True
    if kind == "port-taken":
        row["by"] = _vocab(meta.get("there"), {"ours", "stranger", "free", "unknown"})
    if kind == "summary":
        row["notes"] = _num(meta.get("count"))
    return row



def finding(event: dict, red: Redactor) -> dict:
    """One finding as the advisor may see it: the same fields as in the digest."""
    return _finding(event, red)

def _flag(value) -> bool | None:
    """True, False, or None for anything that is not one of those."""
    return value if isinstance(value, bool) else None


def _vpn(row: dict, red: Redactor) -> dict:
    """What may be said about another VPN: its product, state and nothing else.

    The product name is looked up in the fixed table in vpn.py by id, so the
    words sent are this program's own. The adapter or profile name is chosen
    by whoever set the VPN up and the addresses identify this PC, so neither
    is copied; the addresses are only counted.
    """
    ips = row.get("ips")
    addresses = [ip for ip in ips if isinstance(ip, str)] if isinstance(ips, list) else []
    for ip in addresses:
        red.withhold(ip)
    sources = row.get("sources")
    out = {
        "product": vpn.product_name(row.get("productId")) or "unknown",
        "status": _vocab(row.get("status"), _VPN_STATUS, "unknown"),
        "full_tunnel": row.get("fullTunnel") is True,
        "addresses": len(addresses),
        "seen_as": sorted(s for s in sources if isinstance(s, str) and s in _VPN_SOURCES)
                   if isinstance(sources, list) else [],
    }
    if row.get("role") == "server":
        out["waits_for_others_to_connect"] = True
    elif row.get("role") == "unknown":
        out["settings_could_not_be_checked"] = True
    out.update(_vpn_details(row.get("details"), red))
    return out


_FIREWALL_PROBLEMS = {"other-product", "service-stopped", "profile-off", "allows-by-default",
                      "adapter-off"}
_DNS_NAME = re.compile(r"(?=.{4,253}$)(?:[a-z0-9_-]{1,63}\.)+[a-z][a-z0-9-]{1,62}", re.I)
# Endings of file names that can appear in a prompt (a program's name), which
# a host name in a config could otherwise copy to make every prompt unsendable.
_FILE_ENDINGS = {"exe", "dll", "sys", "com", "bat", "cmd", "ps1", "py", "json", "txt", "log",
                 "ovpn", "conf", "msi", "scr"}


def _host(text) -> str:
    """The host part of `host:port`, `[v6]:port` or a bare host, if it names
    one: an address, or a dotted name. Anything else gives "".

    What is returned is noted as withheld, and a prompt that contains a
    withheld value is not sent. So nothing may come back that a prompt holds
    anyway: not 0.0.0.0, ::, or a loopback address, and not a bare word or a
    program's file name, which a config's author could choose (`remote info`)
    to switch the advisor off.
    """
    if not isinstance(text, str):
        return ""
    text = text.strip()
    if text.startswith("["):
        text = text[1:].split("]", 1)[0]
    elif text.count(":") == 1:
        text = text.split(":", 1)[0]
    try:
        addr = ipaddress.ip_address(norm_ip(text))
    except ValueError:
        text = text.rstrip(".")
        if not _DNS_NAME.fullmatch(text) or text.rsplit(".", 1)[-1].lower() in _FILE_ENDINGS:
            return ""
        return text
    return "" if addr.is_unspecified or addr.is_loopback else str(addr)


def _vpn_details(details, red: Redactor) -> dict:
    """A tunnel's own settings, as counts and fixed words.

    Peer keys, their addresses, the servers a config connects to and the
    names of configs and tunnels all identify someone, so none of them go.
    The addresses and server names are noted as withheld, so the last check
    before sending refuses a prompt that contains one after all.
    """
    if not isinstance(details, dict):
        return {}
    kind = details.get("kind")
    configs = details.get("configs") if kind == "openvpn" else [details]
    for config in configs if isinstance(configs, list) else []:
        if isinstance(config, dict):
            for remote in config.get("remotes") or []:
                red.withhold(_host(remote))
            red.withhold(_host(config.get("bind")))
            mgmt = config.get("management")
            if isinstance(mgmt, dict) and mgmt.get("network"):
                red.withhold(_host(mgmt.get("address")))
    if kind == "wireguard":
        peers = details.get("peers")
        peers = [p for p in peers if isinstance(p, dict)] if isinstance(peers, list) else []
        for peer in peers:
            red.withhold(_host(peer.get("endpoint")))
        out = {"peers": _num(details.get("peerCount"), len(peers)),
               "peers_that_may_send_from_any_address": sum(p.get("anyAddress") is True for p in peers),
               "listen_port": _num(details.get("listenPort")),
               "starts_with_windows": details.get("autostart") is True}
        if details.get("peersKnown") is False:      # then none is not a number of them
            out = {k: v for k, v in out.items() if v or not k.startswith("peers")}
        return out
    if kind == "openvpn":
        configs = details.get("configs")
        configs = [c for c in configs if isinstance(c, dict)] if isinstance(configs, list) else []
        return {"configs": len(configs),
                "configs_running": (None if any(c.get("runningKnown") is False for c in configs)
                                    else sum(c.get("running") is True for c in configs)),
                "configs_starting_with_windows": sum(c.get("autostart") is True for c in configs)}
    if kind == "openvpn-unread":
        return {"why_not_checked": _vocab(details.get("reason"), _UNREAD),
                "starts_with_windows": details.get("autostart") is True,
                "ports_it_waits_on": len(details.get("listening") or [])
                if isinstance(details.get("listening"), list) else 0}
    if kind == "openvpn-server":
        mgmt = details.get("management")
        return {"protocol": _vocab(details.get("proto"), {"tcp", "udp"}, "unknown"),
                "port": _num(details.get("port")),
                "starts_with_windows": details.get("autostart") is True,
                "strangers_get_an_answer": details.get("strangersAnswered") is True,
                "clients_checked_by": _vocab(details.get("clientAuth"), _CLIENT_AUTH, "unknown"),
                "clients_reach_each_other": details.get("clientToClient") is True,
                "control_port_open_to_network": isinstance(mgmt, dict) and mgmt.get("network") is True}
    return {}


def _history(events: list[dict], red: Redactor, top: int | None = 25) -> list[dict]:
    """Past alerts rolled up by kind, severity and source, with time-of-day."""
    groups: dict[tuple, dict] = defaultdict(lambda: {"count": 0, "days": set(), "hours": Counter()})
    for event in events:
        if not isinstance(event, dict):
            continue
        ts = str(event.get("ts") or "")
        key = (_vocab(event.get("kind"), _KINDS),
               _vocab(event.get("severity"), _SEVERITIES, "info"),
               red.address(event.get("source")) or "none",
               bool(event.get("mistaken")), bool(event.get("unverified")))
        group = groups[key]
        group["count"] += 1
        if re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}.*", ts):
            group["days"].add(ts[:10])
            group["hours"][int(ts[11:13])] += 1
    rows = []
    for (kind, severity, source, mistaken, unverified), group in groups.items():
        days = sorted(group["days"])
        rows.append({
            "kind": kind, "severity": severity, "source": source,
            "alerts": group["count"], "distinct_days": len(days),
            "first_day": days[0] if days else None, "last_day": days[-1] if days else None,
            "busiest_hours": [h for h, _ in group["hours"].most_common(3)],
            **({"most_likely_a_false_alarm_of_an_older_version": True} if mistaken else {}),
            **({"unverified_from_a_folder_that_others_could_change": True} if unverified else {}),
        })
    rows.sort(key=lambda r: -r["alerts"])
    return rows[:top]


def speaking(*parts) -> set[str]:
    """The names of programs in there that an AI does not get because they read like instructions to it."""
    found: set[str] = set()
    left: list = list(parts)
    while left:
        part = left.pop()
        if isinstance(part, list):
            left += part
        elif isinstance(part, dict):
            left += [value for value in part.values() if isinstance(value, (list, dict))]
            # Several programs in one finding stand in a list. Only that one: another can hold what a stranger wrote
            several = part.get("programs")
            found.update(name for name in (part.get("proc"), *(several if isinstance(several, list) else ()))
                         if process_name(name) == makers.ORDERS)
    return found


def build_digest(state: dict, history: list[dict],
                 leave_out: set[str] | frozenset[str] = frozenset()) -> tuple[dict, Redactor]:
    """The pseudonymised summary sent to the advisor, and the key to undo it.

    Findings from a source in `leave_out` are only counted. A caller may give
    any name as its own, also a word this summary uses: `leaks` could then not
    tell the two apart, and nothing would be sent any more.
    """
    def kept(rows) -> list[dict]:
        return [e for e in rows or [] if isinstance(e, dict) and norm_ip(e.get("source")) not in leave_out]
    # The program's own findings first: where a list is cut, what the pattern database found goes first.
    events = sorted(kept(state.get("events")), key=lambda e: e.get("kind") == "pattern")
    found = state.get("zt")
    zt: dict = found if isinstance(found, dict) else {}
    networks = [n for n in (zt.get("networks") or []) if isinstance(n, dict)]
    # Rebuild just enough of a snapshot for "is this ours / is this ZeroTier".
    ctx = {
        "localIps": [ip for n in networks for ip in (n.get("ips") or [])]
                    + [ip for ip in state.get("ownAddresses") or [] if isinstance(ip, str)],
        "ztInterfaces": [{"nwid": n.get("nwid"), "ips": n.get("ips") or [],
                          "nets": n.get("cidrs") or []} for n in networks],
    }
    red = Redactor(ctx)
    conns = [c for c in (state.get("ztConnections") or []) if isinstance(c, dict)]
    elsewhere = [c for c in (state.get("inboundElsewhere") or []) if isinstance(c, dict)]
    found = state.get("counts")
    counts: dict = found if isinstance(found, dict) else {}
    digest: dict = {
        "threat_level": _vocab(state.get("threatLevel"),
                               {"critical", "warning", "info", "clear"}, "unknown"),
        "counts": {k: _num(counts.get(k)) for k in ("critical", "warning", "info")},
        "collector": {
            "elevated": bool(state.get("elevated")),
            "stale": bool(state.get("stale")),
            "blind": bool(state.get("blind")),
            "failed_passes_in_a_row": _num(state.get("failedPasses")),
            "failed_probes": sorted(_token(k) for k in (state.get("errors") or {}))[:12],
        },
        "zerotier": {
            "api_ok": bool(zt.get("ok")),
            # not the same as one that does not answer: then nothing goes unseen
            "installed": zt.get("installed") is not False, "switched_off": zt.get("stopped") is True,
            "peers": _num(zt.get("peerCount")),
            "direct_peers": _num(zt.get("directPeers")),
            "networks": [{
                "network": red.network(n.get("nwid")),
                "status": _token(n.get("status")),
                "type": _token(n.get("type")),
                "routes_all_traffic": bool(n.get("allowDefault")),
                "allows_global_routes": bool(n.get("allowGlobal")),
                "bridged": bool(n.get("bridge")),
            } for n in networks[:16]],
        },
        "firewall_profiles": [{
            "profile": _token(p.get("profile")), "enabled": bool(p.get("enabled")),
            "inbound": _token(p.get("effectiveInbound") or p.get("inbound")),
        } for p in (state.get("firewall") or []) if isinstance(p, dict)][:6],
        "live_zerotier_connections": [{
            "peer": red.address(c.get("remote")),
            "direction": _vocab(c.get("direction"), {"inbound", "outbound"}),
            "port": _num(c.get("lport") if c.get("direction") == "inbound" else c.get("rport")),
            "process": process_name(c.get("proc")),
        } for c in conns[:40]],
        "inbound_by_other_doors": [{
            "peer": red.address(c.get("remote")),
            "arrived_over": _vocab(c.get("via"), _VIA),
            "port": _num(c.get("lport")),
            "process": process_name(c.get("proc")),
        } for c in elsewhere[:40]],
        "current_findings": [_finding(e, red) for e in events[:60]],
        "findings_left_out": (sum(isinstance(e, dict) for e in state.get("events") or []) - len(events)
                              + _num(state.get("eventsLeftOut")) + len(events[60:])),
        "other_vpns": [dict(_vpn(v, red), marked_expected=v.get("expected") is True)
                       for v in (state.get("vpns") or [])[:32] if isinstance(v, dict)],
        "blocked_addresses": len(state.get("blocked") or []),
        "trusted_entries": sum(len((state.get("allowlist") or {}).get(k) or [])
                               for k in ("ips", "users")),
        "alert_history": _history(kept(history), red, None),
    }
    cut = {
        "current_findings": digest["findings_left_out"] > 0,
        "live_zerotier_connections": len(conns) > 40 or _num(state.get("connectionsLeftOut")) > 0,
        "inbound_by_other_doors": len(elsewhere) > 40 or _num(state.get("connectionsLeftOut")) > 0,
        "alert_history": len(digest["alert_history"]) > 25
                         or len(kept(history)) < sum(isinstance(e, dict) for e in history),
        "other_vpns": len(state.get("vpns") or []) > 32,
    }
    digest["alert_history"] = digest["alert_history"][:25]
    digest["not_complete"] = [name for name, short in cut.items() if short]
    return digest, red


def shorten(digest: dict, most: dict[str, int]) -> None:
    """Cut lists of a digest to `most` rows, and say in it which were cut."""
    for name, rows in most.items():
        over = len(digest[name]) - rows
        if over > 0:
            digest[name] = digest[name][:rows]
            digest["not_complete"] = [*(n for n in digest["not_complete"] if n != name), name]
            if name == "current_findings":
                digest["findings_left_out"] += over
