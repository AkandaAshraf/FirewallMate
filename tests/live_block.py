"""Does a temporary block (ztmon/wfp.py) really hold on this PC?

Run by hand, never by the test suite: it adds one real filter. The filter
covers one address and one unused port only, for a few seconds, and Windows
drops it when this program ends. No setting is changed.

A connection this PC makes to itself proves nothing, so another machine has to
knock: a WSL distribution, which has an address of its own, is used for that.

  python tests/live_block.py --distro NAME          # everything but the block
  python tests/live_block.py --distro NAME --block  # with it (asks for administrator rights)
"""
from __future__ import annotations

import argparse
import base64
import ctypes
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

# Runs inside WSL. One line per round: did a new TCP connection, a UDP packet
# and a connection opened at the start get an answer?
KNOCK = r"""
import socket, sys, time
host, port, rounds = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
def tcp():
    try:
        with socket.create_connection((host, port), 0.7) as s:
            s.settimeout(0.7); s.sendall(b"new\n"); return s.recv(8) == b"new\n"
    except OSError: return False
def udp():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(0.7)
        try: s.sendto(b"udp", (host, port)); return s.recv(8) == b"udp"
        except OSError: return False
kept = None
try: kept = socket.create_connection((host, port), 2); kept.settimeout(0.7)
except OSError: pass
def old():
    try: kept.sendall(b"old\n"); return kept.recv(8) == b"old\n"
    except (OSError, AttributeError): return False
for _ in range(rounds):
    print("%.2f %d %d %d" % (time.time(), tcp(), udp(), old()), flush=True); time.sleep(0.5)
"""


def serve(address: str) -> int:
    """Answer on one free port of one address, over TCP and UDP."""
    tcp = socket.create_server((address, 0))
    port = tcp.getsockname()[1]
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind((address, port))

    def echo(conn) -> None:
        with conn:
            try:
                while data := conn.recv(64):
                    conn.sendall(data)
            except OSError:
                pass

    def accept() -> None:
        while True:
            threading.Thread(target=echo, args=(tcp.accept()[0],), daemon=True).start()

    def answer() -> None:
        while True:
            try:
                data, sender = udp.recvfrom(64)
                udp.sendto(data, sender)
            except OSError:
                pass

    threading.Thread(target=accept, daemon=True).start()
    threading.Thread(target=answer, daemon=True).start()
    return port


def hold(address: str, port: int, seconds: float, report: Path) -> None:
    """The elevated part: block, wait, lift; and write down when."""
    from ztmon import wfp
    out: dict = {}
    try:
        with wfp.Blocks(port=port) as blocks:
            blocks.add(address, seconds)
            out["from"] = time.time()
            while blocks.active():
                time.sleep(0.1)
            out["to"] = time.time()
    except Exception as exc:
        out["error"] = f"{type(exc).__name__}: {exc}"
    report.write_text(json.dumps(out), encoding="utf-8")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--distro", help="the WSL distribution that knocks")
    ap.add_argument("--block", action="store_true", help="add the real, temporary filter")
    ap.add_argument("--hold", nargs=4, help=argparse.SUPPRESS)
    args = ap.parse_args()
    if args.hold:
        hold(args.hold[0], int(args.hold[1]), float(args.hold[2]), Path(args.hold[3]))
        return 0
    if not args.distro:
        ap.error("--distro is needed")
    wsl = ["wsl.exe", "-d", args.distro, "--"]
    route = subprocess.run([*wsl, "ip", "-4", "route", "get", "1.1.1.1"], capture_output=True, encoding="utf-8",
                           errors="replace", timeout=60, check=True).stdout.split()
    here, there = route[route.index("via") + 1], route[route.index("src") + 1]
    port = serve(here)              # the virtual network's address: nobody else can reach it
    code = base64.b64encode(KNOCK.encode()).decode()
    rounds = 80 if args.block else 6
    knock = subprocess.Popen(
        [*wsl, "python3", "-uc", f"import base64;exec(base64.b64decode('{code}'))", here, str(port), str(rounds)],
        stdout=subprocess.PIPE, encoding="utf-8", errors="replace")
    rows: list[tuple[float, bool, bool, bool]] = []

    def read() -> None:
        for line in knock.stdout or ():
            _, *got = line.split()
            rows.append((time.time(), *(g == "1" for g in got)))        # this PC's clock

    reader = threading.Thread(target=read, daemon=True)
    reader.start()
    span: dict = {}
    if args.block:
        time.sleep(5)
        with tempfile.TemporaryDirectory(prefix="zts-live-") as folder:
            report = Path(folder) / "report.json"
            report.touch()              # made here, so that it stays readable without administrator rights
            argv = subprocess.list2cmdline([str(Path(__file__).resolve()), "--hold", there, str(port), "10",
                                            str(report)])
            if ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, argv, None, 0) <= 32:
                print("administrator rights were not given; nothing was added")
                knock.kill()
                return 2
            end = time.time() + 30
            while time.time() < end and not report.stat().st_size:
                time.sleep(0.2)
            time.sleep(0.5)
            span = json.loads(report.read_text(encoding="utf-8") or '{"error": "no report"}')
        time.sleep(6)
        knock.kill()
    reader.join(60)
    if span.get("error"):
        print("the block could not be tested:", span["error"])
        return 2
    start, stop = span.get("from", float("inf")), span.get("to", float("inf"))
    # leave out the rounds that straddle a change
    phases = {"before": [r for r in rows if r[0] < start], "during": [r for r in rows if start + 3 < r[0] < stop],
              "after": [r for r in rows if r[0] > stop + 3]}
    for name, seen in phases.items():
        if seen:
            print(f"{name:7}", *(f"{what} {sum(r[i] for r in seen)}/{len(seen)}"
                                 for i, what in ((1, "new TCP"), (2, "UDP"), (3, "open TCP"))), sep="  ")
    if not args.block:
        return 0 if rows and all(r[1] for r in rows) else 1
    held = (phases["before"] and phases["during"] and phases["after"]
            and all(r[1] and r[2] for r in phases["before"]) and not any(any(r[1:]) for r in phases["during"])
            and all(r[1] and r[2] for r in phases["after"]))
    print("the block holds on this PC" if held else "NOT proven: the block did not hold as it should")
    return 0 if held else 1


if __name__ == "__main__":
    os.environ["WSL_UTF8"] = "1"
    sys.exit(main())
