# Contributing

Reviews, bug reports, false-alarm reports and fixes are welcome. Open an issue
or a pull request.

This is not a finished product, and most of it was written with the help of AI.
A careful look at the code is worth as much as a fix.

Anyone whose first contribution is accepted, or who reports a real security
weakness, gets at least one free work licence as a thank-you, even for one
line. [REWARDS.md](REWARDS.md) says how it works.

## Companies and other organisations

A private person can contribute in their own name and time without asking. If
you do it for a company, a public office, a school, a charity, a club or any
other organisation, the organisation needs a written **contributor permission**
first (section 5 of the [licence](LICENSE)). Open an issue with the form **Ask
for permission** and say:

- who you are: the organisation, and the person who asks for it
- who will do the work, by name or by GitHub account
- what you want to change

The permission lets the named people copy, change, run and test the program as
far as needed to prepare that contribution, and nothing else: not to use it for
the organisation's own work, sell it or share it elsewhere. Only the copyright
holder can give it, in writing. No answer is not a yes. Issues are public, so
leave out anything that should not be.

The one exception: public or non-profit universities, schools and research groups
may test the program for security holes, and teach with it, without asking.
Section 5A of the licence has the rules, and [SECURITY.md](SECURITY.md) says how
to report what you find. Companies ask first.

## Setting up

You need Windows 10 or 11 and Python 3.11 or newer. From a checkout:

```powershell
python -m venv .venv
$env:PIP_CONFIG_FILE = 'nul'                           # no settings of this PC: any account can write them
.venv\Scripts\python.exe -m pip install --require-hashes -r requirements.txt
.venv\Scripts\python.exe -m pip install --require-hashes --only-binary :all: -r requirements-dev.txt
```

Nothing here needs administrator rights, and you do not need to run
`setup.ps1` to work on the code.

## Checking a change

```powershell
.venv\Scripts\python.exe -m pytest                          # everything, about an hour
.venv\Scripts\python.exe -m pytest -m "not integration"     # the fast ones, about 20 minutes
.venv\Scripts\python.exe -m pytest --cov                    # with a coverage report
.venv\Scripts\python.exe -m ruff check .                    # lint
.venv\Scripts\python.exe -m mypy                            # type check
.venv\Scripts\python.exe tools\check_private.py --history   # no key or private detail in any commit
```

All of these run on every push. The coverage run fails below 97%, so a change
to the program needs tests with it. [tests/README.md](tests/README.md) says
what each test file covers and what to know before running them.

This repository is public, and a key that is pushed once has to be revoked.
Turn on the check that looks for keys, private files and your PC's own details
before each commit and push:

```powershell
.venv\Scripts\python.exe tools\hooks.py
```

It looks for more if you list words of your own, one to a line, in
`%APPDATA%\FirewallMate\private-words.txt`. CI runs the same check over
every commit.

## The tests run by themselves after a commit

With this switched on, each commit starts the tests in the background, with
ruff, mypy and the coverage limit, as CI runs them but without administrator
rights. So the answer is there when you push:

```powershell
.venv\Scripts\python.exe tools\local_ci.py status     # green, red, being tested or not tested, and what failed
.venv\Scripts\python.exe tools\local_ci.py run        # test the last commit now, or wait for the run going on
```

`git push` and `tools\build_installer.py` refuse a commit that is not green (the
builder has `--untested` for a build of your own). What is tested is a copy of
the commit, so you can go on working meanwhile. The result belongs to the
content: the same files under another commit message need no new run. A newer
commit of the branch ends the run of the older one, so of several quick commits
only the last is tested.

Every test but those of the pages runs a second time, as on another PC: in a
folder with special letters in its name, in another time zone, and in the other
order (`tests/another_pc.py`). A test that fails or is left out only there would fail for
somebody else.

It takes about half an hour, at low priority, with up to four parts at once and a
new one only while 3 GB of memory are free. A run needs 4 GB of free disk, says so
if they are not there, and deletes its copy of the commit and what the tests left. The results
(the last 200) and what was fetched stay in the folder `local-ci` of the git folder. To commit without it, set the
environment variable `FM_NO_LOCAL_CI`; the head of `tools/local_ci.py` lists the
other settings. For each further Python of CI's list, make a `.venv-3.12` (and
so on) beside `.venv` with the same packages, and it is used too. `status` says
what only CI does, such as the tests that need administrator rights, install
and update.

The page tests start an installed Chromium browser without a window and with a
profile of their own. To say which one, use
`git config firewallmate.testbrowser <path of the program>`, or `none` for no
browser at all. Without them a run is not green, because the pages were not tested.

It also puts together what the installer would install and starts that with its
own Python, on spare ports and with a state folder in the temporary folder; an
installed copy is not touched. If Inno Setup is found, it makes the installer
too, and never runs it. The first time this fetches Python and the packages,
each by its SHA-256. It is not run as administrator, so commit from an ordinary
terminal. You can add checks of your own, such as a scanner, in a file that is
never committed: the head of `tools/local_ci.py` says how.

`tools\hooks.py` copies the hooks into the git folder, so git does not run those
that a branch brings. Run it again when `.githooks` has changed and you know the
change; a push says when it did. If you switched them on before 2.3.1, with
`git config core.hooksPath .githooks`, run it once too: with that setting a
branch of somebody else runs its own hooks as soon as you switch to it.

What the hooks start are files of the repository like any other. So a commit,
a merge, a pull or a push on a branch of somebody else runs the tools and the
tests of that branch on your PC. Read what it changes first.

And look at it in a clone of its own, never in the folder you work in. git
replaces a file that `.gitignore` names without asking, if the branch has one in
that place: your `.venv`, for example, and with it the Python that all of this
runs with. Our own branches have none there, a test sees to that.

## Seeing the dashboards without real data

```powershell
.venv\Scripts\python.exe tests\demo.py
```

This serves both dashboards with invented data and prints their addresses. It
reads nothing from your PC and changes nothing on it: the Block and Trust
buttons work, but against a list kept in memory and a temporary folder. Use it
to try a change to the pages, and for screenshots.

## Trying a version beside the installed one

Double-click `Trial.cmd` in a checkout. Windows asks once for administrator
rights, for Python. The checkout then runs on port 5455 with a folder and
settings of its own, on your PC's real connections, while the installed copy
carries on. It shows no notifications, leaves Windows Firewall's rules alone,
sends nothing to an AI until you choose one on its page, and stops by itself
after a day or when you sign out; start it again to go on. A temporary block can still be made there, if you
approve one or switch Automatic on; it ends with the trial. The threat lists are not used
in a trial.

Each alert has two more buttons, **Right** and **False alarm**. `Trial.cmd
--stop` ends the trial and prints the false alarms a day, the processor time
(with the PowerShell runs) and the memory it used. The report holds counts and
kinds, no addresses or names. New-behaviour alerts begin only after the first
three days, while it learns.

The trial runs the checkout's code with administrator rights, so use it only
with code you trust, in a folder only you can write to.

## Reporting a false alarm

The rules were tuned on a small number of PCs, so false alarms on other setups
are expected and worth reporting. A useful report has:

- the finding's **title** and **kind** (the kind is the small label on the
  finding, such as `failed-logon` or `exposure`)
- your Windows edition and version (for example Windows 11 Pro 24H2)
- whether the dashboard was started from its shortcut (elevated) or by hand
- what was really happening on the PC at the time, as far as you know

Do not paste real addresses, account names, host names or ZeroTier network
ids. Replace them with stand-ins such as `10.0.0.5`, `PEER-A` or `user1`, and
say which are ZeroTier addresses and which are this PC's own.

## Security problems

Do not open a public issue for a security problem. Report it privately, as
described in [SECURITY.md](SECURITY.md).

## AI-assisted changes

Changes written with the help of AI tools are fine; most of this project was
written that way. You are still the one sending the change, so read it and run
the checks above first.

## License

This project is under [The Robot Shrug License 1.2](LICENSE). Contributions
are covered by its section 6. By sending a change for inclusion you confirm
that you have the right to send it (and, if you act for an organisation, that it
has agreed), and you give the copyright holder a
permanent, worldwide, free, irrevocable right to use, change, share and
license it under that license or any other terms. Section 6 also says that
contributions written with the help of AI agents are welcome and fall under
section 2 of the license like everything else. The license text is the
authority; read it before you contribute.
