"""Runs before anything else: every program that is started imports this first.

In an install from the zip it runs even earlier. setup.ps1 copies this file into
the Python environment as `zts_clean_start.py`, with a .pth file beside it that
makes Python import it at every start: pip runs there too. The installer's own
Python reads no .pth files (see tools/build_installer.py).

The tasks start Python with -E and -s, so it ignores PYTHONPATH and its other
variables. OpenSSL, which Python loads for `hashlib` and `ssl`, reads variables
of its own: OPENSSL_CONF names a configuration file, and that file can name a
library to load. An ordinary program can set variables for this account, and
the dashboards run with administrator rights, so those variables are dropped
here, before OpenSSL is loaded.

Four more name the language that Python looks for its own messages in: with a
damaged file in the right place no program that takes options would start. TZ
moves the clock by hours, and "at an unusual hour" goes by it. Windows says both.

SystemRoot is the other one: Windows' own socket code finds its library by it,
at the first socket, and so do programs started from here. It and the
variables that say the same are set to what Windows answers when asked.

Python itself starts cmd.exe to learn which Windows this is (see ztmon/__init__.py).
pip asks for that too, while setup is an administrator, so it is ended here as well.
"""
import ctypes
import os
import platform

platform._syscmd_ver = lambda system="", release="", version="", *_: (system, release, version)     # type: ignore

for _name in list(os.environ):
    if _name.upper().startswith("OPENSSL_") or _name.upper() in (
            "SSLKEYLOGFILE", "LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG", "TZ"):
        del os.environ[_name]

if os.name == "nt":
    _text = ctypes.create_unicode_buffer(32768)
    if 0 < ctypes.windll.kernel32.GetSystemDirectoryW(_text, len(_text)) < len(_text):
        _system = _text.value
        os.environ.update(SystemRoot=os.path.dirname(_system), windir=os.path.dirname(_system),
                          SystemDrive=os.path.splitdrive(_system)[0], ComSpec=os.path.join(_system, "cmd.exe"))
