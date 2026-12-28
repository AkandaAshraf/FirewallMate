"""Who is behind the addresses on ZeroTier, and whether that has changed.

On ZeroTier an address is not a device. The controller of a network says who
is on it and which address each device has: whoever gets hold of it, or of the
account it belongs to, can let in a device of theirs, give it the address of
one that is trusted here, or send traffic another way. This PC is not asked.
But it can see it.

Each device has a number of its own, ten hexadecimal digits that stand for its
key. The network card that ZeroTier makes has an address made of that number
and the network's (node/MAC.hpp in ZeroTier's source), and ZeroTier drops what
comes with the card address of another device. So the card that Windows has for
an address says which device is there. The exception is a device that the
controller lets be a bridge: that one may show any card address.

The same goes for who is on a network at all, and for its settings: which way
this PC sends what, and whom it asks for names.

What was seen is kept in zerotier.json, beside the alert history. The first
device seen at an address counts as the right one, and so do the settings that
were there first: what was changed before that cannot be known here. Nor can a
device that never says anything to this PC, or one behind a route or a bridge.
"""
from __future__ import annotations

import ipaddress
import json
import re
import time
from collections import Counter
from collections.abc import Collection

from . import core
from .core import clean_text, norm_ip

DAY = 86400.0
KEPT = 90 * DAY
FIRST_SHOWN = 7 * DAY           # how long the devices that were there at the beginning are listed
MAX_ADDRESSES = MAX_DEVICES = 5000
MAX_NETWORKS = 500
MAX_VALUES = 200                # of routes, addresses and servers of one network
LEFT_AFTER = 600.0              # a network that is missing for less was not left: ZeroTier has only just started
SEEN_EVERY = 600.0              # how old the times in the file may be: it is not written at each check
DEVICE = re.compile(r"[0-9a-f]{10}")
NETWORK = re.compile(r"[0-9a-f]{16}")
_CARD = re.compile(r"[0-9a-f]{12}")


def device_of(card, network) -> str:
    """The device a card address on a ZeroTier network stands for: its number, or the card if it is of none.
    "" for what is no single card: none, zero, or the address of a group."""
    raw = re.sub(r"[-:.]", "", str(card or "")).lower()
    if not _CARD.fullmatch(raw) or not int(raw, 16) or int(raw[:2], 16) & 1:
        return ""
    nwid = str(network or "").lower()
    if NETWORK.fullmatch(nwid):
        number = int(nwid, 16)
        first = (number & 0xFE) | 0x02
        if int(raw[:2], 16) == (0x32 if first == 0x52 else first):
            # the lower five bytes, and over them five of the network's, the other way round
            mask = int.from_bytes((number >> 8 & 0xFFFFFFFFFF).to_bytes(5, "little"), "big")
            return f"{int(raw[2:], 16) ^ mask:010x}"
    return "card " + "-".join(raw[n:n + 2] for n in range(0, 12, 2))


def named(device: str) -> str:
    """A device as it is called in a finding."""
    if DEVICE.fullmatch(device):
        return f"device {device}"
    return f"a network {device}, which is not that of a ZeroTier device"


def settings(row: dict) -> dict[str, list[str]]:
    """What ZeroTier says about a network, as texts that can be compared. What it does not say is left out."""
    found = {}
    for name, key in SETTINGS.items():
        value = row.get(key)
        if value is None:
            continue
        if isinstance(value, bool):
            value = "yes" if value else "no"
        texts = {clean_text(v, 128) for v in (value if isinstance(value, list) else [value]) if isinstance(v, str)}
        found[name] = sorted(texts - {""})[:MAX_VALUES]
    return found


# What is compared of a network -> what the collector calls it.
SETTINGS = {"routes": "paths", "addresses": "assignedAddresses", "dns": "dnsServers", "domain": "dnsDomain",
            "type": "type", "bridge": "bridge", "name": "name", "managed": "allowManaged", "default": "allowDefault",
            "global": "allowGlobal", "names": "allowDNS"}


def _is_one_host(ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return not (addr.is_multicast or addr.is_unspecified or addr.is_loopback)


def _a_time(value) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and 0 <= value < 1e12


def _addresses(found) -> dict[str, dict]:
    """What the file holds of the addresses, without what is not as it was written."""
    kept = {}
    for name, row in found.items() if isinstance(found, dict) else ():
        if isinstance(row, dict) and isinstance(row.get("device"), str) and _a_time(row.get("seen")):
            kept[name] = {"device": row["device"], "seen": float(row["seen"])}
            if isinstance(row.get("now"), str) and _a_time(row.get("since")):
                kept[name] |= {"now": row["now"], "since": float(row["since"])}
    return kept


def _devices(found) -> dict[str, dict]:
    return {device: {"first": float(row["first"]), "seen": float(row["seen"]),
                     "nwid": row["nwid"] if isinstance(row.get("nwid"), str) else "",
                     "ip": row["ip"] if isinstance(row.get("ip"), str) else ""}
            for device, row in (found.items() if isinstance(found, dict) else ())
            if DEVICE.fullmatch(device) and isinstance(row, dict)
            and _a_time(row.get("first")) and _a_time(row.get("seen"))}


def _networks(found) -> dict[str, dict] | None:
    if not isinstance(found, dict):
        return None

    def whole(kept) -> bool:
        return isinstance(kept, dict) and all(
            name in SETTINGS and isinstance(values, list) and all(isinstance(v, str) for v in values)
            for name, values in kept.items())
    kept = {}
    for nwid, row in found.items():
        if isinstance(row, dict) and _a_time(row.get("joined")) and _a_time(row.get("seen")):
            kept[nwid] = {"joined": float(row["joined"]), "seen": float(row["seen"])}
            if _a_time(row.get("gone")):
                kept[nwid]["gone"] = float(row["gone"])
            if whole(row.get("known")):
                kept[nwid]["known"] = row["known"]
                if whole(row.get("now")) and _a_time(row.get("since")):
                    kept[nwid] |= {"now": row["now"], "since": float(row["since"])}
    return kept


class Mesh:
    """What has been seen of this PC's ZeroTier networks, kept from one start to the next."""

    def __init__(self) -> None:
        self.path = core.DATA / "zerotier.json"
        # "network|address" -> {"device", "seen": when it was last there}, and while another one is there
        # {"now": that one, "since": when it was first there}
        self.addresses: dict[str, dict] = {}
        # number of a device -> {"first": when it came (0: it was there from the beginning), "seen", and the network and
        # address it was last seen with, "" for one that was only in contact with this PC}
        self.devices: dict[str, dict] = {}
        self.began = 0.0                            # when the first device was seen
        # network -> {"joined": when it was new here (0: from the beginning), "seen", "known": its settings}, and while
        # they are others {"now": those, "since"}. "gone": since when this PC is not on it any more. None: not looked
        # at yet
        self.networks: dict[str, dict] | None = None
        self._public: set[str] = set()              # networks that anybody may join, at the last look
        self._held: set[str] = set()                # the trusted addresses, at the last look
        self._readable = self._dirty = False
        self._saved = 0.0

    def _load(self) -> None:
        found, self._readable = core.read_kept(self.path, "what is known of ZeroTier")
        # Who was there first counts, and that is the one in the file.
        kept = found or {}
        self.addresses |= _addresses(kept.get("addresses"))
        self.devices |= _devices(kept.get("devices"))
        self.began = float(kept["began"]) if _a_time(kept.get("began")) else self.began
        networks = _networks(kept.get("networks"))
        self.networks = self.networks if networks is None else {**(self.networks or {}), **networks}

    def save(self) -> None:
        due = self._dirty or (bool(self.addresses or self.devices) and not 0 <= time.time() - self._saved <= SEEN_EVERY)
        if not self._readable or not due:
            return
        try:
            core._atomic_write(self.path, json.dumps({
                "addresses": self.addresses, "began": self.began, "devices": self.devices,
                **({} if self.networks is None else {"networks": self.networks})}))
            core._storage("cannot write what is known of ZeroTier", None)
            self._dirty, self._saved = False, time.time()
        except OSError as exc:
            core._storage("cannot write what is known of ZeroTier", exc)

    # ------------------------------------------------- which device has which address
    def look(self, snap: dict, mine: Collection[str], held: Collection[str]) -> None:
        """Learn from one check. For an address in `held`, which is trusted, another device is never
        taken for the right one by itself. For any other it is after a day: until then it was told."""
        if not self._readable:
            self._load()
        self._held = set(held)
        now = time.time()
        found = snap.get("zt")
        zt: dict = found if isinstance(found, dict) else {}
        self._look_at_networks(zt, now)
        self._look_at_devices(snap, zt, mine, now)
        for row in snap.get("ztCards") or []:
            ip, network = norm_ip(row.get("ip")), clean_text(row.get("nwid") or "", 16).lower()
            device = device_of(row.get("mac"), network)
            if device and ip not in mine and _is_one_host(ip):
                self._seen(f"{network}|{ip}", device, now)
        for name, known in self.addresses.items():
            known["seen"] = min(known["seen"], now)             # the clock was ahead
            if "now" in known:
                known["since"] = min(known["since"], now)
                if name.partition("|")[2] not in self._held and now - known["since"] >= DAY:
                    self.addresses[name] = {"device": known["now"], "seen": now}
                    self._dirty = True
        self._prune(now)

    def _seen(self, name: str, device: str, now: float) -> None:
        known = self.addresses.get(name)
        if known is None:
            self.addresses[name] = {"device": device, "seen": now}
        elif device == known["device"]:
            known["seen"] = now
            if "now" not in known:
                return
            del known["now"], known["since"]
        elif known.get("now") != device:
            known["now"], known["since"] = device, now
        else:
            return
        self._dirty = True

    def _prune(self, now: float) -> None:
        def is_held(name: str) -> bool:
            return name.partition("|")[2] in self._held
        for name in [n for n, k in self.addresses.items() if now - k["seen"] > KEPT and not is_held(n)
                     and "now" not in k]:
            del self.addresses[name]
            self._dirty = True
        over = len(self.addresses) - MAX_ADDRESSES
        if over > 0:
            # One device that answers for thousands of addresses must not push out what is known of the others.
            crowd = Counter(k["device"] for k in self.addresses.values())
            for name in sorted(self.addresses, key=lambda n: (is_held(n), "now" in self.addresses[n],
                                                              -crowd[self.addresses[n]["device"]],
                                                              self.addresses[n]["seen"]))[:over]:
                del self.addresses[name]
            self._dirty = True

    # ------------------------------------------------------- which devices there are
    def _look_at_devices(self, snap: dict, zt: dict, mine: Collection[str], now: float) -> None:
        own = str(zt.get("address") or "").lower()
        # A network's number begins with that of its controller, which is in contact with everybody on it.
        controllers = {nwid[:10] for nwid in self.networks or {}}
        here: dict[str, tuple[str, str]] = {}
        for row in zt.get("peers") or []:
            device = str(row.get("address") or "").lower()
            if DEVICE.fullmatch(device) and row.get("role") not in ("PLANET", "MOON") and device not in controllers:
                here[device] = "", ""
        for row in snap.get("ztCards") or []:
            ip, network = norm_ip(row.get("ip")), clean_text(row.get("nwid") or "", 16).lower()
            device = device_of(row.get("mac"), network)
            # of its addresses the one that says something to the owner
            if DEVICE.fullmatch(device) and _is_one_host(ip) and ip not in mine \
                    and (not here.get(device, ("", ""))[1] or here[device][1].startswith("fe80:")):
                here[device] = network, ip
        here.pop(own, None)
        if (here and not self.began) or self.began > now:
            # From the future: the clock was ahead. Then the first day counts as over: better one too many is told.
            self.began, self._dirty = now if not self.began else now - DAY, True
        for device, (network, ip) in here.items():
            known = self.devices.get(device)
            if known is None:
                known = self.devices[device] = {"first": 0.0 if now - self.began < DAY else now, "nwid": "", "ip": ""}
                self._dirty = True
            known["seen"] = now
            if ip:
                known["nwid"], known["ip"] = network, ip
        for known in self.devices.values():
            known["first"], known["seen"] = min(known["first"], now), min(known["seen"], now)
        for device in [d for d, k in self.devices.items() if now - k["seen"] > KEPT]:
            del self.devices[device]
            self._dirty = True
        # Anybody can be in contact with this PC, and only who was let in is on its networks.
        for device in sorted(self.devices, key=lambda d: (bool(self.devices[d]["ip"]), self.devices[d]["seen"])
                             )[:max(0, len(self.devices) - MAX_DEVICES)]:
            del self.devices[device]

    def new_devices(self) -> list[dict]:
        """Those that came within a day, and whether that says little: on a network that anybody may join."""
        now = time.time()
        return [{"device": device, "nwid": known["nwid"], "ip": known["ip"],
                 "open": known["nwid"] in self._public if known["nwid"] else bool(self._public)}
                for device, known in list(self.devices.items()) if known["first"] and now - known["first"] < DAY]

    def first_devices(self) -> list[dict]:
        """Those that were there at the beginning, for the owner to look at once."""
        if not self.began or time.time() - self.began >= FIRST_SHOWN:
            return []
        return [{"device": device, "ip": known["ip"]}
                for device, known in list(self.devices.items()) if not known["first"]]

    # ------------------------------------------------------- the settings of the networks
    def _look_at_networks(self, zt: dict, now: float) -> None:
        if zt.get("ok") is not True:                # not asked, or no answer: nothing is known, so nothing is learned
            return
        first = self.networks is None
        held = self.networks = self.networks or {}
        self._public, here = set(), set()
        for row in zt.get("networks") or []:
            nwid = str(row.get("nwid") or "").lower()
            if not NETWORK.fullmatch(nwid):
                continue
            if row.get("type") == "PUBLIC":
                self._public.add(nwid)
            if nwid not in held:
                held[nwid], self._dirty = {"joined": 0.0 if first else now}, True
            known = held[nwid]
            known["seen"] = now
            if now - known.pop("gone", now) >= LEFT_AFTER:      # somebody joined it again
                known["joined"], self._dirty = now, True
            if row.get("status") == "OK":           # before that it has none yet, or old ones
                self._compare(known, settings(row), now)
            here.add(nwid)
        for nwid in held.keys() - here:
            if "gone" not in held[nwid]:
                held[nwid]["gone"], self._dirty = now, True
        for known in held.values():
            known["joined"], known["seen"] = min(known["joined"], now), min(known["seen"], now)
            if "gone" in known:
                known["gone"] = min(known["gone"], now)
            if "now" in known:
                known["since"] = min(known["since"], now)
                if now - known["since"] >= DAY:
                    known["known"] = known.pop("now")
                    del known["since"]
                    self._dirty = True
        spare = sorted(held, key=lambda n: held[n]["seen"])
        for nwid in [n for n in spare if now - held[n]["seen"] > KEPT] + spare[:max(0, len(spare) - MAX_NETWORKS)]:
            held.pop(nwid, None)
            self._dirty = True

    def _compare(self, known: dict, found: dict[str, list[str]], now: float) -> None:
        before = known.setdefault("known", {})
        for name in [n for n in found if n not in before]:      # the first look, or a newer ZeroTier says more
            before[name], self._dirty = found[name], True
        found = {**before, **found}
        if found == before:
            if "now" in known:
                del known["now"], known["since"]
                self._dirty = True
        elif found != known.get("now"):
            known["now"], known["since"], self._dirty = found, now, True

    def new_networks(self) -> list[dict]:
        now = time.time()
        return [{"nwid": nwid, "name": (known.get("known", {}).get("name") or [""])[0], "joined": known["joined"]}
                for nwid, known in list((self.networks or {}).items())
                if known["joined"] and now - known["joined"] < DAY]

    def changed(self) -> list[dict]:
        """The networks whose settings are not those that were known, with what is different."""
        found = []
        for nwid, row in list((self.networks or {}).items()):
            known = dict(row)
            if "now" in known:
                old, new = known["known"], known["now"]
                found.append({"nwid": nwid, "name": (old.get("name") or [""])[0],
                              "changes": {name: (old[name], new[name]) for name in SETTINGS
                                          if name in new and name in old and old[name] != new[name]}})
        return found

    # ------------------------------------------------------- what counts as the right device
    def moved(self) -> list[dict]:
        """The addresses at which another device is than the one that counts as the right one."""
        found = []
        for name, row in list(self.addresses.items()):          # the page asks too, while a check goes on
            known = dict(row)
            if "now" in known:
                network, _, ip = name.partition("|")
                found.append({"nwid": network, "ip": ip, "before": known["device"], "device": known["now"],
                              "until": known["seen"], "since": known["since"], "held": ip in self._held})
        return found

    def accept(self, ip: str, network: str | None = None, device: str | None = None) -> bool:
        """The owner says that the device at this address now is the right one. With `device` only if it is still that
        one: what is accepted is what they were shown."""
        done = False
        for row in self.moved():
            if row["ip"] == ip and network in (None, row["nwid"]) and device in (None, row["device"]):
                self.addresses[f"{row['nwid']}|{ip}"] = {"device": row["device"], "seen": time.time()}
                if row["device"] in self.devices:
                    self.devices[row["device"]]["first"] = 1.0      # long ago: no news any more
                self._dirty = done = True
        return done
