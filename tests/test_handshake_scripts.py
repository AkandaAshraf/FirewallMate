"""launch.ps1 and restart.ps1 check what is on the port before sending it
anything. Their own functions are lifted out and run against a stand-in
listener that records every byte it receives. Windows only; no browser, no
scheduled task and no administrator rights are involved.
"""
import json
import os
import re
import socket
import subprocess
import threading
import time
from pathlib import Path

import pytest
from flask import Flask
from stand_in import IMPOSTORS, KEY, Stranger, assert_nothing_secret_reached, http, nonce_of

from ztmon import again, alive, core, web

pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows PowerShell only")

ROOT = Path(__file__).resolve().parent.parent
HELPER = Path(__file__).resolve().parent / "ps" / "handshake.ps1"
SCRIPTS = ("launch.ps1", "restart.ps1")
KNOWN_HMAC = "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"


def handshake(port: int, key: str = KEY, no_port: int = 0, limit: int = 0) -> dict:
    """What each script says of the port. `limit`: milliseconds, instead of those it has itself."""
    proc = subprocess.run(
        [core.POWERSHELL, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(HELPER),
         "-Repo", str(ROOT), "-Port", str(port), "-Key", key, "-NoPort", str(no_port),
         "-TimeoutMs", str(limit)],
        capture_output=True, text=True, timeout=120, encoding="utf-8", errors="replace")
    assert proc.returncode == 0, f"PowerShell failed:\n{proc.stdout}\n{proc.stderr}"
    return json.loads(proc.stdout.strip())


@pytest.fixture
def stranger():
    made = []

    def start(respond):
        made.append(Stranger(respond))
        return made[-1]
    yield start
    for one in made:
        one.close()


LIMIT = 4000        # milliseconds: so long both scripts wait for an answer


def asked_again_if_late(stranger, **more) -> tuple[dict, Stranger]:
    """What the scripts say of a listener that holds the key. Refused because the time was over, they are asked about
    another one, five times at most: the PC can have stood still, and the scripts give it no second chance. Refused
    before that, they are not asked again: then the answer did not please them."""
    for _ in range(5):
        listener = stranger(lambda req: http("200 OK", web.hello_answer(KEY, listener.port, nonce_of(req))))  # noqa: B023
        result = handshake(listener.port, **more)
        refused = [result[script] for script in SCRIPTS if result[script]["state"] != "ours"]
        if not refused or min(one["tookMs"] for one in refused) < 0.9 * LIMIT:
            break
    return result, listener


def test_the_scripts_wait_for_an_answer_as_long_as_is_written_here():
    for script in SCRIPTS:
        text = (ROOT / script).read_text(encoding="ascii")
        assert f"[int]$TimeoutMs = {LIMIT})" in text and text.count("$TimeoutMs = ") == 1, script


def test_a_listener_that_proves_it_holds_the_key_is_accepted(stranger):
    result, listener = asked_again_if_late(stranger)
    for script in SCRIPTS:
        assert result[script]["state"] == "ours", (script, result)
        # without a key to check against, nothing can be proved, so nothing is assumed
        assert result[script]["withoutKey"] == "stranger", script
    # even to the real thing, the check itself sends only the question
    assert_nothing_secret_reached(listener)
    asked = [r for r in listener.received if r.startswith(b"GET /hello?n=")]
    assert len(asked) == 2                                   # one per script; none for the keyless check
    for request in asked:
        assert re.fullmatch(r"[0-9a-f]{32}", nonce_of(request))
        assert f"Host: 127.0.0.1:{listener.port}".encode() in request
    assert nonce_of(asked[0]) != nonce_of(asked[1])


@pytest.mark.parametrize("start", [b"HTTP/1.1 200 OK\r\nX-Slow: ",
                                   b"HTTP/1.1 200 OK\r\nContent-Length: 64\r\n\r\n"], ids=["headers", "body"])
def test_an_answer_that_never_ends_is_given_up_on_in_time(start):
    door, over = again.ask(lambda: socket.create_server(("127.0.0.1", 0))), threading.Event()

    def drip(conn):
        with conn:
            try:
                conn.recv(4096)
                conn.sendall(start)
                while not over.wait(1.0):
                    conn.sendall(b"a")
            except OSError:
                pass

    def run():
        while True:
            try:
                threading.Thread(target=drip, args=(door.accept()[0],), daemon=True).start()
            except OSError:
                return
    threading.Thread(target=run, daemon=True).start()
    began = time.monotonic()
    try:
        result = handshake(door.getsockname()[1], limit=1500)
    finally:
        over.set()
        door.close()
    # two scripts, each within its limit; before, the body alone took 64 bytes at a second each, twice
    assert {result[s]["state"] for s in SCRIPTS} == {"stranger"} and time.monotonic() - began < 60


@pytest.mark.parametrize("name", ["a fixed answer", "the nonce echoed back", "the right key for another port",
                                  "another key", "a login page", "a refusal", "a redirect", "not http", "silence"])
def test_a_listener_that_cannot_is_refused_and_sent_nothing(stranger, name):
    listener = stranger(IMPOSTORS[name])
    result = handshake(listener.port)
    for script in SCRIPTS:
        assert result[script]["state"] == "stranger", script
        assert result[script]["withoutKey"] == "stranger", script
    listener.wait_for(2)
    assert_nothing_secret_reached(listener)


def test_a_right_answer_for_the_wrong_nonce_is_refused(stranger):
    """A recorded answer replayed: correct key, correct port, an earlier nonce."""
    listener = stranger(lambda req: http("200 OK", web.hello_answer(KEY, listener.port, "0" * 32)))
    result = handshake(listener.port)
    assert [result[s]["state"] for s in SCRIPTS] == ["stranger", "stranger"]
    assert_nothing_secret_reached(listener)


def test_windows_having_no_port_for_the_question_is_not_a_port_nobody_listens_on(stranger):
    result, _ = asked_again_if_late(stranger, no_port=2)
    assert [result[script]["state"] for script in SCRIPTS] == ["ours", "ours"], result


def test_a_port_nobody_listens_on_is_free():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        again.ask(lambda: sock.bind(("127.0.0.1", 0)))
        port = sock.getsockname()[1]
    result = handshake(port)
    for script in SCRIPTS:
        assert result[script]["state"] == "free" and result[script]["withoutKey"] == "free", script


def test_the_scripts_compute_the_same_hashes_as_python_and_make_good_nonces(stranger):
    listener = stranger(IMPOSTORS["a refusal"])
    result = handshake(listener.port)
    for script in SCRIPTS:
        assert result[script]["hmac"] == KNOWN_HMAC == web._mac("key", "The quick brown fox jumps over the lazy dog")
        first, second = result[script]["nonces"]
        assert re.fullmatch(r"[0-9a-f]{32}", first) and re.fullmatch(r"[0-9a-f]{32}", second) and first != second
    assert result["launch.ps1"] != result["restart.ps1"]     # different nonces: not one cached answer


def test_the_launchers_ticket_signs_in_to_the_real_checks_once_and_only_on_its_port(stranger):
    listener = stranger(IMPOSTORS["a refusal"])
    port = listener.port
    made = handshake(port)["launch.ps1"]
    ticket = made["ticket"]
    stamp, nonce, signed = ticket.split(".")
    assert re.fullmatch(r"[0-9]{13}", stamp) and re.fullmatch(r"[0-9a-f]{32}", nonce)
    assert signed == web._mac(KEY, f"zts-ticket|{port}|{stamp}|{nonce}")
    assert abs(int(stamp) - made["madeAtMs"]) < 60_000 and abs(int(stamp) / 1000 - time.time()) < 120
    assert KEY not in ticket

    def dashboard(on_port):
        app = Flask(f"dash-{on_port}")
        app.add_url_rule("/", "index", lambda: "dashboard")
        web.protect(app, on_port, key=KEY)
        return app.test_client()

    here, elsewhere = dashboard(port), dashboard(port + 1)
    assert elsewhere.get(f"/?t={ticket}", headers={"Host": f"127.0.0.1:{port + 1}"}).status_code == 401
    first = here.get(f"/?t={ticket}", headers={"Host": f"127.0.0.1:{port}"})
    assert first.status_code == 302 and KEY not in first.headers["Set-Cookie"]
    again = here.application.test_client().get(f"/?t={ticket}", headers={"Host": f"127.0.0.1:{port}"})
    assert again.status_code == 401


# ------------------------------------------------- what the scripts contain
def statements_after_param(name: str) -> list[str]:
    text = (ROOT / name).read_text(encoding="ascii")
    body = text[re.search(r"^param\(.*?^\)", text, re.S | re.M).end():]
    return [line.strip() for line in body.splitlines() if line.strip() and not line.strip().startswith("#")]


@pytest.mark.parametrize("name", SCRIPTS)
def test_the_module_path_is_pinned_before_anything_else_runs(name):
    first = statements_after_param(name)[0]
    # PowerShell's own folder first: it reads every module it passes on the way to a command
    assert first == ("$env:PSModulePath = $PSHOME + '\\Modules;' + "
                     "[Environment]::GetFolderPath('ProgramFiles') + '\\WindowsPowerShell\\Modules'")


def test_the_launcher_never_puts_the_key_anywhere_it_could_leak():
    text = (ROOT / "launch.ps1").read_text(encoding="ascii")
    assert "?k=" not in text and "X-ZTS-Key" not in text
    # the key is only ever an argument to the functions that hash with it
    uses = [line.strip() for line in text.splitlines() if re.search(r"\$key\b", line, re.I)
            and not line.strip().startswith("#")]
    allowed = r"(Test|Read)-Dashboard|New-Ticket|Read-AccessKey|Get-HmacHex|HMACSHA256|param\(|-not \$key"
    for line in uses:
        assert re.search(allowed, line, re.I), line
    # the browser is started only after the listener has proved itself
    gate = text.index("if ($state -ne 'ours') {")
    assert text.index("New-Ticket -Port $port") > gate
    for started in re.finditer(r"^\s*Start-Process", text, re.M):
        assert started.start() > gate


def test_restart_sends_the_key_only_after_the_challenge():
    text = (ROOT / "restart.ps1").read_text(encoding="ascii")
    assert "?k=" not in text and text.count("'X-ZTS-Key'") == 1
    loop = text[text.index("while ((Get-Date) -lt $deadline)"):]
    check, refuse, send = (loop.index(part) for part in (
        "$listener = Test-Dashboard -Port 5055 -Key $key", "if ($listener -ne 'ours') {", "'X-ZTS-Key' = $key"))
    assert check < refuse < send
    # the branch that refuses leaves the loop body before the key is used
    refusal = loop[refuse:send]
    assert "continue" in refusal and "the access key was not sent" in refusal


def test_restart_promises_no_alerts_when_it_cannot_tell_what_has_the_port():
    """It blamed another program and said that alerts still work, also if FirewallMate stood still or had ended."""
    text = (ROOT / "restart.ps1").read_text(encoding="ascii")
    start = text.index("$deadline = ")
    part = text[start:text.index('Read-Host "', start)]
    script = ("$ErrorActionPreference = 'Stop'; $keyFile = 'none'; $script:asked = 0\n"
              "function Start-Sleep { }\nfunction Get-Content { 'key' }\n"
              "function Invoke-RestMethod { throw 'not to be asked' }\n"
              "function Test-Dashboard { $script:asked++; 'stranger' }\n" + part
              + "\nWrite-Host \"asked $script:asked\"")
    proc = subprocess.run([core.POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", script],
                          capture_output=True, encoding="utf-8", errors="replace", timeout=60)
    said = " ".join(proc.stdout.split())
    assert said.endswith("asked 6"), proc.stdout + proc.stderr
    assert "another program, or FirewallMate itself" in said and "not known whether FirewallMate watches" in said
    assert "lerts still" not in said and "is not FirewallMate" not in said and "nother program is" not in said


def test_restart_compares_which_process_has_the_port_with_the_one_that_was_written_down():
    """Whoever holds the key can answer rightly, and every program of the account can read the key."""
    text = (ROOT / "restart.ps1").read_text(encoding="ascii")
    function = text[text.index("function Test-Holder {"):text.index("\n}\n", text.index("function Test-Holder {")) + 3]
    mine = f"{os.getpid()} {alive.began(os.getpid())}"
    with again.ask(lambda: socket.create_server(("127.0.0.1", 0))) as door:
        port = door.getsockname()[1]
        said = {"mine": mine, "": "", "of an earlier one": f"{os.getpid()} 5", "another": f"{os.getppid()} 5"}
        script = ("$ErrorActionPreference = 'Stop'\n" + function
                  + "".join(f"Test-Holder -Port {port} -Said '{one}'\n" for one in said.values()))
        proc = subprocess.run([core.POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", script],
                              capture_output=True, encoding="utf-8", errors="replace", timeout=60)
    assert dict(zip(said, proc.stdout.split(), strict=True)) == {
        "mine": "True", "": "True", "of an earlier one": "False", "another": "False"}, proc.stderr
    # and where it is asked: the listener knew the key, and counts as a stranger all the same
    start = text.index("$deadline = ")
    part = text[start:text.index('Read-Host "', start)]
    script = ("$ErrorActionPreference = 'Stop'; $keyFile = 'none'; $script:asked = 0\n"
              "function Start-Sleep { }\nfunction Get-Content { 'key' }\n"
              "function Invoke-RestMethod { throw 'not to be asked' }\nfunction Test-Holder { $false }\n"
              "function Test-Dashboard { $script:asked++; 'ours' }\n" + part + "\nWrite-Host \"asked $script:asked\"")
    proc = subprocess.run([core.POWERSHELL, "-NoProfile", "-NonInteractive", "-Command", script],
                          capture_output=True, encoding="utf-8", errors="replace", timeout=60)
    said_so = " ".join(proc.stdout.split())
    assert said_so.endswith("asked 6") and "not known whether FirewallMate watches" in said_so, proc.stderr


@pytest.mark.parametrize("status", ["200 OK", "302 Found", "307 Again"])
def test_restart_takes_the_key_to_no_other_address(stranger, status):
    """The script's own line, asked of a stand-in: what answers there cannot send the key on to somebody else."""
    [line] = [text.strip() for text in (ROOT / "restart.ps1").read_text(encoding="ascii").splitlines()
              if "'X-ZTS-Key'" in text]
    elsewhere = stranger(lambda req: http("200 OK", '{"ok": true}'))
    right = stranger(lambda req: http(f"{status}\r\nLocation: http://127.0.0.1:{elsewhere.port}/x",
                                      '{"ok": true}' if status == "200 OK" else '{"ok": false}'))
    line = line.replace(":5055/", f":{right.port}/")
    assert ":5055/" not in line                 # never the dashboard of this PC (a free port can be 50550)
    proc = subprocess.run(
        [core.POWERSHELL, "-NoProfile", "-NonInteractive", "-Command",
         f"$ErrorActionPreference = 'Stop'; $key = '{KEY}'; try {{ {line}; [string]$r.ok }} catch {{ 'refused' }}"],
        capture_output=True, encoding="utf-8", errors="replace", timeout=60)
    right.wait_for(1)
    assert ("True" in proc.stdout) is (status == "200 OK"), proc.stdout + proc.stderr
    assert elsewhere.received == [] and right.everything.count(KEY.encode()) == 1
