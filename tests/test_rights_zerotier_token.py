"""The collector holds ZeroTier's API token, which gives control of a service
that runs as SYSTEM. It must reach that service and nobody else: any account
can listen on the port while the service is stopped.

The collector's own ZeroTier section runs here against a pretend listener. The
commands that would look at this PC are replaced, so nothing real is read.
"""
import contextlib
import http.server
import os
import re
import shutil
import subprocess
import threading
from pathlib import Path

import pytest

from ztmon import again, core

ROOT = Path(__file__).resolve().parent.parent
COLLECT = (ROOT / "ztmon" / "collect.ps1").read_text(encoding="ascii")
SHELL = core.POWERSHELL if os.name == "nt" else shutil.which("pwsh")
TOKEN = "PRETEND-ZEROTIER-TOKEN"

STAND_INS = r"""
$ErrorActionPreference = 'Stop'
function NewList { return ,(New-Object System.Collections.Generic.List[object]) }
function Note($key, $msg) { [Console]::Out.WriteLine("NOTE $msg") }
function Get-Content {
  param($Path, [switch]$Raw, $EA)
  if ("$Path" -like '*authtoken.secret') { 'TOKEN' } else { 'PORT' }
}
function Get-Service { param($Name, $EA) [PSCustomObject]@{ Status = 'Running' } }
function Get-CimInstance { param($Class, $Filter, $EA) [PSCustomObject]@{ ProcessId = SERVICE } }
function Get-NetTCPConnection { param($State, $LocalPort, $EA) LISTENERS }
"""


@contextlib.contextmanager
def pretend_service(heard, sends_on=None):
    """Answers as ZeroTier does, but for the addresses in `sends_on`: those it says are elsewhere."""
    class Listener(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            heard.append(self.headers.get("X-ZT1-Auth"))
            if self.path in (sends_on or {}):
                self.send_response(302)
                self.send_header("Location", sends_on[self.path])
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"address": "0123456789"}' if self.path == "/status" else b"[]")

        def log_message(self, *args):
            pass

    server = again.ask(lambda: http.server.HTTPServer(("127.0.0.1", 0), Listener))
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        yield server.server_port
    finally:
        server.shutdown()
        server.server_close()


@pytest.fixture
def listener():
    heard = []
    with pretend_service(heard) as port:
        yield port, heard


def collect(tmp_path, port, service, listeners):
    """Run the section with a service of that process id and those (address, process id) listeners."""
    rows = ", ".join(f"[PSCustomObject]@{{ LocalAddress = '{a}'; OwningProcess = {pid} }}" for a, pid in listeners)
    section = COLLECT[COLLECT.index("ZeroTier API\n"):COLLECT.index("- sockets\n")]
    section = section[section.index("\n"):section.rindex("\n")]
    as_array = COLLECT[COLLECT.index("function AsArray("):]         # the collector's own
    stand_ins = as_array[:as_array.index("\n}\n") + 3] + STAND_INS
    for word, value in (("TOKEN", TOKEN), ("PORT", str(port)), ("SERVICE", str(service)), ("LISTENERS", f"@({rows})")):
        stand_ins = stand_ins.replace(word, value)
    script = tmp_path / "section.ps1"
    script.write_text(stand_ins + section + "\n\"ok=$($zt.ok)\"\n", encoding="ascii")
    proc = subprocess.run([SHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script)],
                          capture_output=True, encoding="utf-8", errors="replace", timeout=60,
                          env=dict(os.environ, ProgramData=str(tmp_path), LOCALAPPDATA=str(tmp_path)))
    assert proc.returncode == 0, proc.stdout + proc.stderr
    return proc.stdout


needs_powershell = pytest.mark.skipif(not SHELL, reason="needs PowerShell")


@needs_powershell
@pytest.mark.parametrize("service, listeners", [
    (0, [("127.0.0.1", 999)]),                              # stopped: somebody else has its port
    (70, [("127.0.0.1", 999)]),
    (70, [("0.0.0.0", 70), ("127.0.0.1", 999)]),            # beside it, with the closer address
    (70, [("127.0.0.1", 70), ("127.0.0.1", 999)]),
    (70, [])])
def test_the_token_is_not_sent_to_another_program(tmp_path, listener, service, listeners):
    port, heard = listener
    out = collect(tmp_path, port, service, listeners)
    assert heard == [] and "ok=False" in out
    assert "nothing was sent to it" in out and TOKEN not in out


@needs_powershell
@pytest.mark.parametrize("listeners", [[("127.0.0.1", 70)], [("0.0.0.0", 70)], [("127.0.0.1", 70), ("::", 999)]])
def test_the_service_itself_is_still_asked(tmp_path, listener, listeners):
    port, heard = listener
    assert "ok=True" in collect(tmp_path, port, 70, listeners)
    assert set(heard) == {TOKEN}


@needs_powershell
@pytest.mark.parametrize("path, asked", [("/status", 1), ("/network", 2), ("/peer", 3)])
def test_the_token_goes_to_no_other_address_that_an_answer_names(tmp_path, listener, path, asked):
    elsewhere, there = listener
    here = []
    with pretend_service(here, {path: f"http://127.0.0.1:{elsewhere}{path}"}) as port:
        out = collect(tmp_path, port, 70, [("127.0.0.1", 70)])
    assert (there, here) == ([], [TOKEN] * asked), out
    assert "NOTE " in out and TOKEN not in out


def test_where_the_token_and_port_are_is_not_asked_of_a_variable():
    assert not re.search(r"\$env:(ProgramData|LOCALAPPDATA)", COLLECT, re.I)
