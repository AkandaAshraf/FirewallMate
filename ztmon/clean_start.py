"""Runs before anything else in the installed copy's own Python environment.

setup.ps1 copies this file into that environment as `zts_clean_start.py`, with
a .pth file beside it that makes Python import it at every start, before the
program and before any library.

The tasks start Python with -E and -s, so it ignores PYTHONPATH and its other
variables. OpenSSL, which Python loads for `hashlib` and `ssl`, reads variables
of its own: OPENSSL_CONF names a configuration file, and that file can name a
library to load. An ordinary program can set variables for this account, and
the dashboards run with administrator rights, so those variables are dropped
here, before OpenSSL is loaded.
"""
import os

for _name in list(os.environ):
    if _name.upper().startswith("OPENSSL_") or _name.upper() == "SSLKEYLOGFILE":
        del os.environ[_name]
