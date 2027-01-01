"""FirewallMate Active Sessions - App 2.

An always-on view of every session on this PC: interactive/RDP logons, SMB
share sessions and the files they hold open, and every live network
connection grouped by scope (loopback / LAN / ZeroTier / internet).

Run:  .venv\\Scripts\\python.exe sessions_app.py
"""
from __future__ import annotations

from ztmon import clean_start  # noqa: F401 - before anything that loads OpenSSL or opens a socket

# isort: split
import argparse
import ipaddress
import sys
import time
from collections import defaultdict

from flask import Flask, jsonify, render_template

from ztmon import __version__, core, faults, vpn, web
from ztmon.core import Poller, norm_ip
from ztmon.threat import (
    DESKTOP_LOGON_TYPES,
    SENSITIVE_PORTS,
    Listeners,
    classify_connection,
    desktop_ports,
    dynamic_port_start,
    is_live,
    service_at,
    zt_networks,
)

app = Flask(__name__)
app.config["JSON_SORT_KEYS"] = False

# This program looks at the PC on its own, beside FirewallMate. It rests as long
# as was chosen there, but a short rest would keep two PowerShells busy all day,
# slowing each other down, for a page nobody has open. So while nobody looks at
# it, it rests at least 20 seconds. It never reads firewall state, so it skips
# the rule audit FirewallMate needs.
OPEN_FOR = 60.0         # the page asks every few seconds while it is open
_asked_at = float("-inf")


def _rest() -> float:
    chosen = core.check_after()
    return chosen if time.monotonic() - _asked_at < OPEN_FOR else max(chosen, core.CHECK_AFTER_USUAL)


# Over the network, with a password given to a server here, and over Remote Desktop in both its ways
REMOTE_LOGON_TYPES = frozenset({"3", "8"}) | DESKTOP_LOGON_TYPES

poller = Poller(interval=_rest, lookback_minutes=240, firewall_rules_seconds=0)


def _scope(ip: str, zt_nets: list, lan_nets: list) -> str:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "unknown"
    if addr.is_loopback:
        return "loopback"
    if addr.is_unspecified:
        return "any"
    for net in zt_nets:
        if addr in net:
            return "zerotier"
    for net in lan_nets:
        if addr in net:
            return "lan"
    if addr.is_private:
        return "lan"
    return "internet"


def _build_nets(snap: dict):
    ifaces = snap.get("ztInterfaces") or []
    zt_ips = {norm_ip(ip) for i in ifaces for ip in (i.get("ips") or []) if ip}
    zt_nets = [net for net, _ in zt_networks(ifaces)]
    return zt_ips, zt_nets, []


@app.route("/")
def index():
    return render_template("sessions.html", version=__version__)


@app.route("/api/sessions")
def api_sessions():
    global _asked_at
    _asked_at = time.monotonic()
    snap = poller.snapshot
    _, zt_nets, lan_nets = _build_nets(snap)

    # --- network connections -------------------------------------------
    established, listening = [], []
    by_scope: dict[str, int] = defaultdict(int)
    by_proc: dict[str, dict] = {}
    # who came in from another machine; `warn` if it is more than a neighbour's Windows or a virtual machine
    reaching: dict = {"in": 0, "zerotier": 0, "warn": False}
    mine = {norm_ip(ip) for ip in snap.get("localIps") or []} | _build_nets(snap)[0]
    listeners = Listeners(snap)
    # which of this PC's doors each connection used: ZeroTier, another VPN,
    # the local network, or a virtual machine switch
    classes = vpn.interface_classes(snap)
    dynamic_start, desktop = dynamic_port_start(snap), desktop_ports(snap)

    for c in snap.get("tcp") or []:
        state = c.get("state")
        remote, local = norm_ip(c.get("remote")), norm_ip(c.get("local"))
        row = {
            "local": local, "lport": c.get("lport"),
            "remote": remote, "rport": c.get("rport"),
            "state": state, "pid": c.get("pid"),
            "proc": c.get("proc") or "?",
            "onZt": bool(c.get("onZt")),
            "service": service_at(c.get("lport"), c.get("proc"), desktop)[0] or SENSITIVE_PORTS.get(c.get("rport")),
        }
        if state == "Listen":
            row["scope"] = _scope(local or "", zt_nets, lan_nets)
            # every address but loopback is one another machine can try
            row["exposed"] = row["scope"] != "loopback"
            listening.append(row)
        elif is_live(c):        # also one that the other side has closed only for sending
            scope = _scope(remote or "", zt_nets, lan_nets)
            row["scope"] = scope
            how = classify_connection(c, listeners, classes, dynamic_start)
            row["direction"] = how["direction"]
            row["via"] = "loopback" if scope == "loopback" else how["via"]
            row["unlistened"] = how["unlistened"]
            by_scope[scope] += 1
            if row["direction"] == "inbound" and scope != "loopback" and not core.to_itself(local, remote, mine):
                reaching["in"] += 1
                reaching["zerotier"] += scope == "zerotier"
                reaching["warn"] |= how["via"] != "virtual" and (
                    scope in ("zerotier", "internet") or how["via"] in ("zt", "vpn")
                    or service_at(c.get("lport"), c.get("proc"), desktop)[1])
            established.append(row)
            p = by_proc.setdefault(row["proc"], {"proc": row["proc"], "pid": row["pid"],
                                                 "count": 0, "scopes": defaultdict(int)})
            p["count"] += 1
            p["scopes"][scope] += 1

    established.sort(key=lambda r: ({"zerotier": 0, "internet": 1, "lan": 2, "loopback": 3}
                                    .get(r["scope"], 4), str(r["proc"])))
    listening.sort(key=lambda r: (not r["exposed"], r["lport"] or 0))

    procs = sorted(
        ({"proc": p["proc"], "pid": p["pid"], "count": p["count"], "scopes": dict(p["scopes"])}
         for p in by_proc.values()),
        key=lambda p: -p["count"],
    )

    # --- logon sessions -------------------------------------------------
    # Windows reports one row per token, so the same sign-in appears repeatedly.
    logons, seen_logons = [], set()
    for s in snap.get("logonSessions") or []:
        key = (s.get("account"), s.get("typeNum"), s.get("startTime"))
        if key in seen_logons:
            continue
        seen_logons.add(key)
        logons.append({**s, "remote": str(s.get("typeNum")) in REMOTE_LOGON_TYPES})
    logons.sort(key=lambda s: (s.get("typeNum") != 2, s.get("startTime") or ""))

    quser = snap.get("userSessions") or []

    # The log of Remote Desktop also has the sign-ins at this PC's own screen, with a word in place of an address.
    desktop_log = []
    for row in (snap.get("rdpEvents") or [])[:25]:
        there = norm_ip(row.get("address"))
        desktop_log.append({**row, "here": bool(there) and _scope(there, [], []) == "unknown"})

    return jsonify({
        "ok": bool(snap.get("ok")),
        "starting": not snap.get("ok") and not snap.get("pollCount") and not snap.get("blind"),
        "fatal": snap.get("fatal"),
        "stale": bool(snap.get("stale")),
        "staleReason": snap.get("staleReason"),
        "ageSeconds": snap.get("sinceGoodSeconds"),
        "ts": snap.get("ts"),
        "host": snap.get("host"),
        "elevated": bool(snap.get("elevated")),
        "consoleUser": snap.get("consoleUser"),
        "currentUser": snap.get("currentUser"),
        "pollDurationMs": snap.get("pollDurationMs"),
        "checkAfter": poller.every(),
        "errors": snap.get("errors") or {},
        "counts": {
            "established": len(established),
            "listening": len(listening),
            "logons": len(logons),
            "smb": len(snap.get("smbSessions") or []),
            "byScope": dict(by_scope),
            "reaching": reaching,
        },
        "established": established,
        "listening": listening,
        "processes": procs[:40],
        "logonSessions": logons,
        "userSessions": quser,
        "smbSessions": snap.get("smbSessions") or [],
        "smbOpenFiles": snap.get("smbOpenFiles") or [],
        "smbShares": snap.get("smbShares") or [],
        "rdpEvents": desktop_log,
        "ztInterfaces": snap.get("ztInterfaces") or [],
    })


def main() -> int:
    ap = argparse.ArgumentParser(description="FirewallMate Active Sessions")
    ap.add_argument("--port", type=int, default=5056)
    ap.add_argument("--interval", type=float,
                    help="seconds to rest after each check, at least 5, instead of what is chosen in FirewallMate")
    args = ap.parse_args()

    if args.interval is not None:
        poller.interval = max(args.interval, 5.0)
    # Only a listener that proves it holds the access key is another copy.
    try:
        there = web.already_serving(args.port)
    except OSError as exc:
        print(f"FirewallMate Active Sessions: the access key ({web.key_path()}) cannot be read: "
              f"{exc.strerror or exc.__class__.__name__}. Try again.", file=sys.stderr, flush=True)
        return 1
    if there == web.OURS:
        print(f"FirewallMate Active Sessions is already running on 127.0.0.1:{args.port} "
              "- not starting a second collector.")
        return 0
    try:
        sock = web.listen_socket(args.port)
    except OSError:
        # This dashboard is only a page; without its port there is nothing for
        # it to do. The launcher makes the same check and tells the user.
        print(f"FirewallMate Active Sessions: port {args.port} was refused, and no program answers there. Windows "
              "may have set it aside for Hyper-V, WSL or Docker. Nothing was started. Restarting the PC often helps."
              if there == web.FREE else
              f"FirewallMate Active Sessions: another program is using 127.0.0.1:{args.port} and is "
              "not this app. Nothing was started. Close that program and try again.",
              file=sys.stderr, flush=True)
        return 1

    key = web.protect(app, args.port, name="Active Sessions")
    # For running by hand. The link signs one browser in, once, within a minute.
    print(f"FirewallMate Active Sessions: {web.ticket_url(key, args.port)}", flush=True)
    poller.start()
    # Loopback only, always: this view exposes sign-in history.
    web.serve(app, args.port, sock)
    return 0


if __name__ == "__main__":
    faults.begin("sessions", lambda: core.DATA / "faults.log")
    sys.exit(main())
