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
.venv\Scripts\python.exe -m pip install --require-hashes -r requirements.txt
.venv\Scripts\python.exe -m pip install --require-hashes --only-binary :all: -r requirements-dev.txt
```

Nothing here needs administrator rights, and you do not need to run
`setup.ps1` to work on the code.

## Checking a change

```powershell
.venv\Scripts\python.exe -m pytest                          # everything, about two minutes
.venv\Scripts\python.exe -m pytest -m "not integration"     # the fast ones, about 20 seconds
.venv\Scripts\python.exe -m pytest --cov                    # with a coverage report
.venv\Scripts\python.exe -m ruff check .                    # lint
.venv\Scripts\python.exe -m mypy                            # type check
```

All of these run on every push. The coverage run fails below 97%, so a change
to the program needs tests with it. [tests/README.md](tests/README.md) says
what each test file covers and what to know before running them.

This repository is public, and a key that is pushed once has to be revoked.
Turn on the check that looks for keys, private files and your PC's own details
before each commit and push:

```powershell
git config core.hooksPath .githooks
```

It looks for more if you list words of your own, one to a line, in
`%APPDATA%\FirewallMate\private-words.txt`. CI runs the same check over
every commit.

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
after a week or when you sign out.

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
