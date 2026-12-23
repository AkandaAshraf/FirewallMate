"""Build the one-file installer: FirewallMate-Setup-<version>.exe.

    python tools/build_installer.py --iscc PATH\\TO\\ISCC.exe      # writes dist/
    python tools/build_installer.py --fetch-inno                 # fetches that too (CI)
    python tools/build_installer.py --stage-only DIR             # only the files it would hold

What goes in besides the program is fixed here and checked before use: Python
itself, and the packages in requirements.txt, each by its SHA-256. Setup then
downloads nothing on the PC it runs on. Nothing here needs administrator rights.
"""
from __future__ import annotations

import argparse
import hashlib
import shutil
import subprocess
import sys
import urllib.request
import zipfile
from email.parser import Parser
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_release

ROOT = build_release.ROOT
# https://www.python.org/downloads/windows/ - "Windows embeddable package (64-bit)"
PYTHON = "3.14.11"
PYTHON_URL = f"https://www.python.org/ftp/python/{PYTHON}/python-{PYTHON}-embed-amd64.zip"
PYTHON_SHA256 = "52b9775fe08eb7344068fb2ea161482cd78fdccbbe921603271cd60aaaec5964"
# https://github.com/jrsoftware/issrc/releases
INNO_URL = "https://github.com/jrsoftware/issrc/releases/download/is-7_1_1/innosetup-7.1.1-x64.exe"
INNO_SHA256 = "8a5a6711c3766a6e5fb74f280ba0e3551e719ce94538d901fdbd1f8f9920b3f0"
PYTHON_SHORT = ".".join(PYTHON.split(".")[:2])

# Where this Python looks for modules, and nowhere else: a file of this name
# beside it switches off the environment variables, the registry and the
# current folder. ".." is the program; "import site" makes it read the .pth
# file below. Every one of these folders is under Program Files.
PATHS = f"python{PYTHON_SHORT.replace('.', '')}.zip\n.\nLib\\site-packages\n..\nimport site\n"
# Only what "the program" means in setup.ps1, without what is for the zip.
LEFT_OUT = {"setup.ps1", "launch.ps1", "Install.cmd", "requirements.txt"}
LICENCE_NAMES = ("license", "licence", "copying", "notice", "authors")


def fetch(url: str, sha256: str, folder: Path) -> Path:
    target = folder / url.rsplit("/", 1)[1]
    if not target.is_file():
        folder.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(url, timeout=120) as reply:      # noqa: S310 - a fixed https address
            target.write_bytes(reply.read())
    found = hashlib.sha256(target.read_bytes()).hexdigest()
    if found != sha256:
        target.unlink()
        raise SystemExit(f"{target.name} is not the file that was tested: SHA-256 {found}")
    return target


def get_inno(work: Path) -> Path:
    """Inno Setup as a portable copy: nothing is installed or registered."""
    folder = (work / "inno").resolve()
    if not (folder / "ISCC.exe").is_file():
        program = fetch(INNO_URL, INNO_SHA256, work / "downloads").resolve()
        subprocess.run([str(program), "/PORTABLE=1", "/CURRENTUSER", "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART",
                        "/NOICONS", f"/DIR={folder}"], check=True, timeout=300)
    return folder / "ISCC.exe"


def add_packages(site: Path) -> None:
    subprocess.run([sys.executable, "-I", "-m", "pip", "install", "--isolated", "--require-hashes",
                    "--only-binary", ":all:", "--no-compile", "--disable-pip-version-check", "--no-input", "--quiet",
                    "--index-url", "https://pypi.org/simple", "--python-version", PYTHON_SHORT,
                    "--platform", "win_amd64", "--implementation", "cp", "--target", str(site),
                    "-r", str(ROOT / "requirements.txt")], check=True)
    shutil.rmtree(site / "bin", ignore_errors=True)          # command-line starters, not used


def add_licences(stage: Path, inno: Path | None) -> None:
    """Every licence text of what is bundled, in one folder with an index."""
    folder = stage / "licenses"
    folder.mkdir()
    shutil.copyfile(stage / "python" / "LICENSE.txt", folder / "Python.txt")
    index = ["FirewallMate comes with these programs and libraries. Each has its own licence, in this folder.",
             "FirewallMate's own licence is the file LICENSE one folder up.", "",
             f"Python {PYTHON}: Python.txt (it also holds the licences of OpenSSL, libffi, bzip2 and the other",
             "    libraries that are part of Python for Windows)"]
    if inno:
        shutil.copyfile(inno, folder / "Inno Setup.txt")
        index.append("Inno Setup, which the installer and uninstaller are made with: Inno Setup.txt")
    for info in sorted((stage / "python" / "Lib" / "site-packages").glob("*.dist-info")):
        about = Parser().parsestr((info / "METADATA").read_text(encoding="utf-8"))
        name = about["Name"]
        texts = [f for f in sorted(info.rglob("*")) if f.is_file() and f.name.lower().startswith(LICENCE_NAMES)]
        if not texts:
            raise SystemExit(f"{name} came without a licence text")
        for text in texts:
            shutil.copyfile(text, folder / f"{name} - {text.stem}.txt")
        index.append(f"{name} {about['Version']}: " + ", ".join(f"{name} - {t.stem}.txt" for t in texts))
    (folder / "README.txt").write_text("\n".join(index) + "\n", encoding="utf-8", newline="\r\n")


def stage(target: Path, downloads: Path, inno_licence: Path | None = None) -> Path:
    """Lay out in `target` exactly what ends up in Program Files."""
    if target.exists() and any(target.iterdir()):
        raise SystemExit(f"{target} is not empty")
    for relative in build_release.package_files():
        if str(relative) not in LEFT_OUT:
            (target / relative).parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / relative, target / relative)
    python = target / "python"
    with zipfile.ZipFile(fetch(PYTHON_URL, PYTHON_SHA256, downloads)) as archive:
        archive.extractall(python)
    paths = python / f"python{PYTHON_SHORT.replace('.', '')}._pth"
    if not paths.is_file():
        raise SystemExit("the Python package has no ._pth file: it would listen to the environment")
    paths.write_text(PATHS, encoding="ascii", newline="\n")
    site = python / "Lib" / "site-packages"
    add_packages(site)
    # The same two files setup.ps1 puts in its environment: see ztmon/clean_start.py
    shutil.copyfile(ROOT / "ztmon" / "clean_start.py", site / "zts_clean_start.py")
    (site / "zts_clean_start.pth").write_text("import zts_clean_start\n", encoding="ascii", newline="\n")
    add_licences(target, inno_licence)
    return target


def build(iscc: Path, out: Path, work: Path) -> Path:
    version = build_release.version()
    folder = stage(work / "stage", work / "downloads", iscc.parent / "license.txt")
    out.mkdir(parents=True, exist_ok=True)
    subprocess.run([str(iscc), "/Qp", f"/DVersion={version}", f"/DStage={folder}", f"/DOut={out.resolve()}",
                    str(ROOT / "installer" / "FirewallMate.iss")], check=True)
    target = out / f"FirewallMate-Setup-{version}.exe"
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    (out / f"{target.name}.sha256").write_text(f"{digest}  {target.name}\n", encoding="ascii", newline="\n")
    print(f"{target}\nSHA-256 {digest}")
    return target


def main() -> None:
    parser = argparse.ArgumentParser(description="Build the FirewallMate installer")
    parser.add_argument("--iscc", type=Path, help="Inno Setup's command-line compiler")
    parser.add_argument("--fetch-inno", action="store_true", help="fetch the tested Inno Setup and use that")
    parser.add_argument("--stage-only", type=Path, metavar="DIR")
    parser.add_argument("--out", type=Path, default=ROOT / "dist")
    parser.add_argument("--work", type=Path, default=ROOT / "build")
    args = parser.parse_args()
    if args.stage_only:
        stage(args.stage_only, args.work / "downloads")
    elif args.iscc or args.fetch_inno:
        build((args.iscc or get_inno(args.work)).resolve(), args.out, args.work)
    else:
        parser.error("--iscc, --fetch-inno or --stage-only is needed")


if __name__ == "__main__":
    main()
