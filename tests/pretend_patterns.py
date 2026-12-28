"""Pattern databases and throwaway keys for the tests. No key here signs anything outside them."""
import copy
import importlib.util
import json
import time
from pathlib import Path

from ztmon import patterns

ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("sign_patterns", ROOT / "tools" / "sign_patterns.py")
tool = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(tool)

WORKING, RESERVE, STRANGER, NEXT = (bytes([n]) * 32 for n in (1, 2, 3, 5))      # seeds
KEYS = (tool.public_of(WORKING).hex(), tool.public_of(RESERVE).hex())
NOW = 1_800_000_000.0               # 2027-01-15 08:00 UTC
TEXT = "A program for the tests. Find out who started it."

ENTRIES = [
    {"id": "tunnel-example", "kind": "program", "severity": "warning", "name": "Example Tunnel", "text": TEXT,
     "files": ["extunnel"], "starts": ["extun-"], "signers": ["example tunnels ltd"], "products": ["example tunnel"]},
    {"id": "port-example", "kind": "port", "severity": "info", "name": "Example service", "text": TEXT,
     "ports": [4567]},
    {"id": "address-example", "kind": "address", "severity": "warning", "name": "Example network", "text": TEXT,
     "networks": ["20.9.9.0/24", "2a00:9999:1::/48"]},
    {"id": "folder-example", "kind": "path", "severity": "info", "name": "Example folder", "text": TEXT,
     "contains": ["\\example-staging\\"]},
]


def day(moment: float) -> str:
    return time.strftime("%Y-%m-%d", time.gmtime(moment))


def database(version: int = 2, **changed) -> dict:
    return {"what": patterns.NAME, "format": 1, "epoch": 0, "version": version, "made": day(NOW - 86400),
            "expires": day(NOW + 30 * 86400), "needs": "2.0.0", "entries": copy.deepcopy(ENTRIES), **changed}


def written(data) -> bytes:
    return data if isinstance(data, bytes) else (json.dumps(data, indent=1) + "\n").encode("ascii")


def signed(data, seed: bytes = WORKING, switch: int | None = None, by: bytes = RESERVE,
           prefix: bytes = patterns.SIGNED_AS) -> bytes:
    """The file as tools/sign_patterns.py writes it. `switch`: the epoch for which `by` puts this key in."""
    payload, public = written(data), tool.public_of(seed)
    lines = "" if switch is None else tool.switch_line(by, switch, public) + "\n"
    lines += f"key {patterns.key_id(public)} {tool.sign(seed, prefix + payload).hex()}\n"
    return patterns.FIRST_LINE + lines.encode() + b"\n" + payload


def after(version: int, epoch: int = 1, seed: bytes = NEXT, **changed) -> bytes:
    """A database of the key that the reserve key put in place of the working key."""
    return signed(database(version, epoch=epoch, **changed), seed, epoch)


class Clock:
    def __init__(self, now: float = NOW):
        self.now = now

    def __call__(self) -> float:
        return self.now


def came_with(folder: Path, version: int = 1, **changed) -> Path:
    """A database as it comes with the program, in `folder`."""
    path = folder / "came-with.json"
    path.write_bytes(written(database(version, **changed)))
    return path
