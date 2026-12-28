"""OpenSSL reads variables that Python's -E and -s do not cover. One of them
names a configuration file, and that file can name a library to load, so an
ordinary program could have run its code inside the elevated dashboards.
"""
import os
import re
import shutil
import subprocess
import sys
import sysconfig
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SETUP = (ROOT / "setup.ps1").read_text(encoding="ascii")
# Asks OpenSSL itself for a hash; hashlib.sha256 may use Python's own code instead
ASK = "import _hashlib; print(_hashlib.openssl_sha256(b'').hexdigest()[:8])"


@pytest.fixture
def planted(tmp_path):
    """An environment whose OPENSSL_CONF changes what OpenSSL does, without a
    library to load: it asks for approved algorithms only, and there are none."""
    config = tmp_path / "planted.cnf"                   # by its name alone: OpenSSL cannot open every path
    config.write_text("openssl_conf = init\n[init]\nalg_section = algs\n[algs]\ndefault_properties = fips=yes\n",
                      encoding="ascii")
    return dict(os.environ, OPENSSL_CONF=config.name)


def ask(python, env, folder):
    return subprocess.run([str(python), "-E", "-s", "-c", ASK], capture_output=True, encoding="utf-8",
                          errors="replace", timeout=60, env=env, cwd=folder)


def put_there_by_setup():
    """The file setup.ps1 copies into the environment, its name there, and the .pth line; or None."""
    copy = re.search(r"Copy-Item -LiteralPath \(Join-Path \$dest '([^']+)'\) "
                     r"\(Join-Path \$sitePackages '([^']+)'\) -Force", SETUP)
    line = re.search(r"WriteAllText\(\(Join-Path \$sitePackages '([^']+\.pth)'\), \"([^\"`]+)`n\"\)", SETUP)
    return (ROOT / copy[1].replace("\\", "/"), copy[2], line[1], line[2]) if copy and line else None


def test_the_installed_python_does_not_let_a_variable_configure_openssl(tmp_path, planted):
    made = tmp_path / "venv"
    subprocess.run([sys.executable, "-I", "-m", "venv", "--without-pip", str(made)], check=True, timeout=120)
    python = made / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    if ask(python, planted, tmp_path).returncode == 0:
        pytest.skip("this Python's OpenSSL does not read OPENSSL_CONF")
    packages = Path(sysconfig.get_path("purelib", "venv", {"base": str(made), "platbase": str(made)}))
    if put := put_there_by_setup():
        source, name, pth, line = put
        shutil.copy(source, packages / name)
        (packages / pth).write_text(line + "\n", encoding="ascii")
    answer = ask(python, planted, tmp_path)
    assert answer.returncode == 0 and answer.stdout.strip() == "e3b0c442", answer.stderr[-300:]


def test_setup_puts_it_there_before_the_tasks_and_ships_it():
    put = put_there_by_setup()
    assert put and put[0].is_file() and put[0].parent.name == "ztmon"         # a folder setup copies whole
    assert put[3] == "import " + Path(put[1]).stem
    assert SETUP.index("zts_clean_start.pth'") < SETUP.index("Register-ScheduledTask @params")


@pytest.mark.parametrize("name", ["OPENSSL_CONF", "OPENSSL_MODULES", "OPENSSL_ENGINES", "SSLKEYLOGFILE"])
def test_setup_drops_the_same_variables_before_it_runs_pip(name):
    pattern = re.search(r"\$name -match '([^']+)'", SETUP[SETUP.index("function Clear-PythonEnvironment"):])[1]
    assert re.match(pattern, name, re.I)
    assert not re.match(pattern, "PATH", re.I)
