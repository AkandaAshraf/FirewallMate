# Security

FirewallMate runs with administrator rights and can add firewall rules.
This document says what it defends against, how, and what it does not.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use **Report a
vulnerability** under the repository's *Security* tab (GitHub private
vulnerability reporting). If that button is not there, open an issue that says
only that you have a security report, with no details, and wait to be
contacted. Include the version, what you did, and what happened. This is a
volunteer project: no time for an answer can be promised.

**Researchers are welcome.** Test your own installation, on computers and networks
you own or may test, and never other people's PCs or this project's accounts and
websites. Report what you find privately first, and publish the details after the
fix or after 90 days, whichever comes first. There is no payment. Public or
non-profit universities, schools and research groups need no permission for this;
section 5A of the [licence](LICENSE) has the exact rules. Companies ask first.
[REWARDS.md](REWARDS.md) says how we thank people for a report we can confirm.

## What runs, and with what rights

| Part | Rights | Why |
|---|---|---|
| `sentinel_app.py`, `sessions_app.py` | administrator (scheduled task, "highest privileges") | read the Security log, file-share sessions and firewall rules; add block rules; close a remote-control program when you ask for it |
| `ztmon/collect.ps1` | administrator (started by the above) | the read-only collector |
| `guard.py` | administrator (scheduled task, every five minutes) | starts `sentinel_app.py` again if it was ended; ends it first if it stands still; notifies you if that does not help. It reads nothing but the sign of life, and ends at once if all is well |
| `fetch_lists.py` | ordinary user | downloads the detection patterns once a day unless you switched that off, and the threat lists if you switched them on; ends when that is done |
| `advisor.py` (optional) | ordinary user | talks to a language model; deliberately not elevated |
| `ztmon/open.py` or `launch.ps1`, the browser window | ordinary user | opens the dashboard |
| the installer, `ztmon/install.py`, `setup.ps1` | administrator (after the Windows prompt) | copies the program, locks down the state folder, registers the tasks |

"Administrator" holds if the Windows account FirewallMate is installed for is an
administrator. If it is a standard account, and somebody else's password was typed at the
Windows prompt, the tasks run without these rights: sign-ins are not seen, nothing can be
blocked, and after a new install the page does not open. Install it while signed in to an
administrator account. If it is already installed for a standard account, uninstall it first.

The dashboards listen on `127.0.0.1` only. There is no setting to change that.
The one thing that ever listens on a network is the page of the block test
(section 6), for a few minutes after a click.

## Threats considered

### 1. A remote peer on your ZeroTier network or LAN

*Can do:* connect to your ports and fail sign-ins using any account name,
workstation name or share client name they like. Those strings end up in the
Windows Security log and from there in this program.

*Defence:* such strings are treated as hostile data everywhere.

- They are never placed into PowerShell script text. Values reach PowerShell
  through environment variables and the scripts themselves are constants
  (`ztmon/core.py: run_powershell`). An account name such as
  `$(Start-Process calc)` is displayed, not run.
- In an alert a name that a caller chose stands in quotation marks. It has none itself, and is cut after 32
  characters, so that it does not read as a sentence of FirewallMate. The name of a ZeroTier network is shown in the
  same way, with a little more room.
- In the page they are HTML-escaped, and a Content-Security-Policy forbids
  inline script, so a missed escape would still not execute.
- Control and bidirectional-override characters are stripped and lengths
  capped before display or logging.
- They are never sent to an AI: the advisor program reads them from the dashboard and
  replaces them with labels, or leaves them out, before it asks one (see below).
- Adapter names, VPN profile names and service display names are chosen by
  whoever installed the software and are treated the same way. The product
  name shown for another VPN comes from a fixed table in `ztmon/vpn.py`, and
  the "expected" list stores only ids of a fixed shape, checked when an id is
  submitted, when the file is read and when it is written. "Expected" is
  matched by name, so software running as you that renames or recreates a
  tunnel under an expected name will not alert; that is within "software
  already running under your own account" below.
- OpenVPN config files are read by the elevated collector from folders an
  ordinary account can write (`%USERPROFILE%\OpenVPN\config`, OpenVPN
  Connect's profiles). So that a planted file or link does not turn that into a way
  to read something only administrators may, links are not followed, files
  over 256 KB are not read, at most 64 files are read, and only the
  settings on a fixed list leave the collector, each with at most six words of up
  to 96 characters (a port, a protocol, an address, a server name). Of eight
  others, such as `secret` and `plugin`, only the name does. What stands between
  tags (keys and certificates) is skipped, except the server lines of a
  `<connection>`; of each tag only the name is kept. Each file and every folder above it is
  checked again for a link right before it is opened, and once more when it is open, since a
  folder can be swapped for one after it was listed. What remains is a very short moment: a program
  that puts a link there after the first of these checks and takes it away before the second can have
  a config file of the same name read elsewhere, and of that file too only those settings leave.
  A file is opened so that a program
  writing to it does not stop the read; a program that locks it outright
  only makes it "could not be checked", which is itself a finding. Software
  running as you could still hold a config file in a way that makes the
  collector wait on it (an opportunistic lock); the pass then times out. After three
  of those in a row FirewallMate's "not watching" alert comes. A program that lets each third pass through
  avoids that, and FirewallMate then sees only what each third pass finds, beside the events that Windows sends.
  WireGuard is asked only through the
  `wg.exe` in Program Files, one field at a time (`wg show all <field>`), so
  its private keys are never printed, and each call is stopped after five
  seconds.

*Also considered:* evading detection. Addresses are compared in canonical
form (IPv4-mapped IPv6 and zone suffixes are normalised), ZeroTier membership
is decided from the adapter's real prefix length and the routes of the network, account names ending in `$`
are not blanket-ignored, and a firewall rule's `RemoteAddress` scope is only
treated as narrowing if it cannot include a ZeroTier subnet (anything
unparseable counts as open) and lets in no more than 65,536 addresses on the internet. Each check runs on its own: if something it read
makes one fail, the others go on, and a finding says which one failed.

*Somebody who controls the ZeroTier network* (the account of whoever manages it, or the
service behind it) can let in a device, give it the address of another one, and change the routes
and DNS servers this PC takes from the network. Trust by address would follow. So the number of the device
behind each address is kept, trust stops when it is another one, and new devices, new networks and changed
settings are told (`ztmon/mesh.py`). An address on the internet is compared with the threat lists and the
detection patterns also if a route of the network leads to it.
The number of a device comes from the network card address that ZeroTier makes from it. ZeroTier drops what is sent with another one, unless the network allows that device to be a bridge,
so somebody who can change the network can also get round this. It is one more chance to notice, not
a wall: what keeps a stranger out of this PC is still the firewall.

### 2. A web page open in your browser

*Can do:* make your browser send requests to `127.0.0.1` (cross-site request
forgery), or point a DNS name it controls at `127.0.0.1` so its requests look
same-origin (DNS rebinding).

*Defence* (`ztmon/web.py`):

- requests whose `Host` header is not `127.0.0.1:<port>` are refused, which
  defeats DNS rebinding. `localhost` is refused too: a browser can take that
  name for `[::1]`, where another account on the PC may be listening;
- requests that the browser marks as coming from another site are refused, and
  so is every request other than a reading one (GET) whose `Origin` or `Referer`
  names anything but the dashboard's own origin;
- every request for data or a change must be signed in, which a web page cannot
  arrange: it has neither the access key nor a session. Answered without that are
  only the page's own fixed files (`/static/`, the same in every copy) and
  `/hello`, by which a shortcut checks that the dashboard holds the key;
- the browser's session cookie is `HttpOnly` and `SameSite=Strict`, and holds
  a random value, not the key; responses carry `X-Frame-Options: DENY` and a
  strict Content-Security-Policy.

The dashboard can switch Windows Firewall rules off and on (the Firewall
card), so these checks guard that as well. A switch is only ever made by a
request from the signed-in page; nothing switches a rule by itself.

The card's full check looks at the programs that firewall rules name, with
administrator rights. Any program can create a file that a rule names, so the
check only reads permissions, only on this PC's own fixed drives, follows no
links (a path could otherwise lead this elevated process to sign in to
another PC), and runs in the background with a time limit. It looks for a link once for each
folder, so one that is put there later is followed until that check ends. A program that
holds a file open to stall it gets "not known" for that file, never "fine",
and delays neither the list nor a switch; files that stalled it are asked
about last the next time.

### 3. Another Windows account on the same PC

*Can do:* connect to `127.0.0.1:5055`, since loopback is shared by all local
users. It can also listen on a dashboard's port itself, before the dashboard
starts or while the on-demand sessions dashboard is not running, and wait to
be handed whatever the shortcut sends.

*Defence:* the access key is stored in `C:\ProgramData\FirewallMate`,
which only SYSTEM and Administrators can write and only they and the
installing account can read. An update keeps that account, whoever is signed in
when it runs. Any account can create a folder in
`C:\ProgramData`, so setup trusts one that is already there only if it is
already locked down: owned by SYSTEM or Administrators, inheriting no
permissions, and granting nobody else any kind of write. Only an administrator
can have made a folder like that, or put anything in it. Anything else, whoever
made it, including a program running as you, is moved aside whole
(`FirewallMate.set-aside-<date>`), and a new folder is created together
with its permissions and checked to be empty. An access key, trusted list or
firewall undo log found in a folder that was not locked down is never used;
only the alert history is copied across, as data to display, with each line
marked as unverified, and no file of more than 16 MB. A link that is found
inside the folder is not followed. One that is put there in the moment of copying can be;
of what is behind it, too, only lines that are alerts come over.
Without the key the dashboards return 401 for every page and API call.

The key is never sent to a listener that has not proved it holds the same
key, and never placed in an address or a cookie (`ztmon/web.py`):

- `GET /hello?n=<nonce>` answers HMAC-SHA256(key, "zts-hello|<port>|<nonce>").
  The shortcut, `restart.ps1`, the advisor and the dashboards' own
  "already running" check ask this first. If the answer is wrong they stop
  and say that another program is using the port; that program has been sent
  a random number and nothing else. If FirewallMate itself has the port and
  does not answer, the shortcut says that instead; `restart.ps1` cannot tell
  the two apart and names both. The port is part of the
  hash, so one dashboard's answer cannot be passed off as the other's.
- the browser is opened with a one-time ticket,
  `/?t=<ms>.<nonce>.<HMAC-SHA256(key, "zts-ticket|<port>|<ms>|<nonce>")>`. It
  works once, for one minute, on one port, and not on a dashboard that
  started after it was made. A ticket left in a browser's history is spent.
- the dashboard answers a ticket with a session cookie and a second value for
  the page, both random and made when the process started. Restarting the
  dashboard ends every session. The page needs both to read or change
  anything. A cookie is sent to every port of `127.0.0.1`, so a program
  listening on another port can receive it; on its own it opens only the page
  without its contents. The second value is handed over after the `#` of the
  address, which a browser sends to nobody, and is kept in the window's
  `sessionStorage`, which browsers keep apart for each port.
- a program that had a dashboard's port for a while can have left a page of its
  own in the browser, stored under the same address. So each dashboard has a
  browser profile of its own, and at the first opening after each start of the
  dashboard the shortcut removes what the browser stored of pages there, before
  any ticket is handed out. If that cannot be done, because another window of
  that profile stays open or a file is held, the page opens in a new, empty
  profile. This needs Brave, Chrome, Chromium or Edge: without one of them the
  page opens in your everyday browser, where nothing is removed.
- every answer carries a random number that is new at each start of the
  dashboard (`X-ZTS-Run`) and opens nothing. A signed-in page repeats it, unseen,
  at the end of its title. By that the shortcut knows a window that is still
  signed in; it counts only in a browser that uses the dashboards' own
  profile folders, so a page in your everyday browser with the same title is not
  taken for it. A program running as you can start that browser with a page of
  its own, and the shortcut would then show that one; it can change that browser
  in other ways too. An update and the shortcut only ask the other windows of
  the dashboards to close, and end no browser.
- the dashboards bind their port exclusively (`SO_EXCLUSIVEADDRUSE`), so a
  second program cannot join the listening address and take it over.
- if another program holds FirewallMate's port, FirewallMate goes on
  watching and notifying, says once that the page cannot be shown, and takes
  the port when it is free. The sessions dashboard reports it and exits. The
  access key alone does not make a program a second copy of FirewallMate, for
  which it would end: the copy that has the port writes down which process it is
  (`watching-5055.json`, in the state folder, where only administrators can
  write), and that process must still run.
- idle connections are closed after about 15 seconds and up to 400 are
  accepted, so holding a hundred sockets open does not freeze the page. A
  program on this PC that keeps opening more can still slow the page or keep
  it from answering; the watch and its notifications go on.

*Residual risk:* up to 2.0.0 the cookie alone was enough. One dashboard's open
window could hand the other's to a program on a port that had become free,
without anybody typing an address. Scripts send the key itself in a header
straight after the challenge; a program that took over the port in that
instant would receive it. A local program can still slow the page by opening
connections
continuously. These defences were tested with one Windows account playing both
sides, not with two real accounts.

### 4. An ordinary program running as you, wanting administrator rights

*Can do:* modify any file your account can write, and set environment
variables and per-user settings for the programs you start. If the elevated
dashboards loaded anything from such a place, the program could run as
administrator without a prompt.

*Defence:*

- **The program.** Setup installs to `C:\Program Files\FirewallMate` and
  refuses to register the elevated tasks if that folder, or any folder above
  it, could be changed or swapped by anyone but administrators. That can
  change later: so an installed FirewallMate looks again a minute after each start and once a day, at every
  file of the program and of the Python that runs it. If others can change one, it says which, also with
  the notifications switched off, and goes on watching.
- **The tasks.** Any account on the PC can make a task in Windows' Task
  Scheduler, also one with a name that FirewallMate uses. Setup takes an
  existing task for its own only if Windows' record says that administrators
  made it. One that another account made is removed, and after registering its
  own tasks setup looks at the owner of each again, and stops if it is not
  the administrators.
- **The installer.** It loads no library that lies beside it, unpacks nothing it
  runs with administrator rights to a place ordinary programs can write (Inno
  Setup's own part goes to a new folder closed to them), and starts no
  PowerShell. It copies the files to Program Files, and the Python it put there
  does the rest (`ztmon/install.py`), after checking that nobody but
  administrators can change that folder.
- **Python.** The installer brings its own, in the program folder. A `._pth`
  file beside it fixes where it looks for modules: only in that folder. From
  the zip, setup only uses a Python installed for all users, found through
  the machine-wide registry and Program Files, never the `py` launcher or
  whatever `python` is on your PATH. Before it is run at all, its folder and
  every folder above it must be owned by Windows or Administrators and
  writable by nobody else. Python 3.10 is refused: as it starts, a program
  of yours could get its own code loaded, before anything here can prevent that. The
  tasks start it with `-E -s`, so `PYTHONPATH`,
  the other `PYTHON*` variables, per-user registry module paths and your
  per-user site-packages folder are ignored. Each program first drops the
  variables that OpenSSL reads (`ztmon/clean_start.py`).
- **The browser.** A shortcut started as administrator opens nothing and says so: a browser
  reads settings and extensions that any program of yours can write. Where every program has
  administrator rights anyway, because Windows' prompts are switched off or the account is
  Windows' built-in Administrator, it starts only a browser in Program Files.
- **The command prompt.** `cmd.exe` first runs what `AutoRun` in your account's part
  of the registry says, and any program of yours can write that. Python starts
  `cmd.exe` to learn which Windows this is: up to 3.11 always, later when Windows gives
  no answer. Up to FirewallMate 2.0.0 that happened as administrator. Now it is
  ended before the program, a library or pip can ask.
- **PowerShell.** Windows PowerShell looks for modules in your Documents
  folder first. Every script that runs elevated (the collector, setup, harden,
  restart, and every script the dashboards run) begins by setting the module
  path to the two folders only administrators can write, so a module planted
  under your profile is never loaded. The scripts that you start yourself also take
  their commands from Windows' own folders only, whatever your `PATH` says, and
  ask Windows where its folders are. PowerShell is started from the system
  folder Windows reports, not from `%SystemRoot%`. What the dashboards start
  (the collector and their other scripts) is given a short list of variables made
  for it, without those that make the .NET runtime load a profiler, and with the
  one that says no, so that .NET does not ask the settings of your account. For
  setup, harden and restart that is not so: see the residual risk below.
- **State.** An installed copy keeps its state in `C:\ProgramData\FirewallMate`
  whatever `ZTSENTINEL_DATA`, `%ProgramData%` or `%ProgramFiles%` say; those
  folders are asked of Windows. See threat 3 for how that folder is trusted.
- **The firewall undo log.** `harden.ps1` keeps it in the same locked-down
  folder, creates that folder before it changes anything, and `-Undo` refuses
  a log in a folder that is not locked down. Even then `-Undo` does not take
  the log's word: a rule is switched back on only if it is still an inbound
  Allow rule that is off, names no program and no port (or every port, as 1-65535),
  and applies on the
  Public profile, which is exactly what `harden.ps1` switches off.
- **The Firewall card's record.** Rules switched off from the dashboard are
  listed in `firewall-off.json` in that folder, written before the rule is
  switched. The card switches a rule back on only if it is in that record and
  still lets in exactly the same: protocol, ports on both sides, ICMP type,
  program, Store app, service, profiles, addresses, network cards, edge
  traversal and security conditions. The command that switches the rule reads
  and compares them itself, and if one cannot be read, nothing is switched. So
  a record that named some other rule could not be used to open it. For a rule
  switched off with 2.0.0 only the protocol, local ports, program, profiles,
  addresses and edge traversal are compared: that version wrote down no more.
  A rule whose name holds
  a wildcard character or one that cannot be seen, is very long, or is shared
  with another rule, is never switched;
  each switch touches exactly one inbound Allow rule in this PC's own
  settings. Uninstalling never switches a rule on: it leaves the
  recorded rules off and names the first 15 (30 in an install from the zip).

*Residual risk:* `setup.ps1 -AllowUserPython` lifts the Python check for
people who cannot install Python for all users. A per-user Python lives in
your profile, any program can modify it, and the elevated tasks load it. Setup
prints a warning and continues. The files you run setup from are trusted as
you downloaded them: check the release's checksum before installing. From the zip that is
not enough by itself: any program of yours can change the unpacked files until setup has copied
them, also after you agreed to Windows' question, and setup cannot tell. The one-file installer can
be changed only until you start it, so prefer that one, and start it right after comparing its checksum.
`setup.ps1`, `harden.ps1` and `restart.ps1`, which you start yourself, get the
settings of your account from Windows, as does everything that you start as
administrator, and they cannot leave them all out. Before they ask for administrator rights they
look among your variables, and in the account's settings for .NET, for those that make Windows PowerShell load
other code or say that Windows is in another folder, and start nothing if there is one or if such a place cannot
be read. A program that sets one after that look, also while Windows asks you, is not
seen. The one-file installer starts
no PowerShell, and the dashboards do not need these scripts to watch, warn or block.
PowerShell, also when elevated, writes a small start-up cache
(`StartupProfileData-NonInteractive`) in the account's own folder, or where the account's settings say that this
folder is. A program running as you can put a link there, and PowerShell then writes over the start of another file,
also one that only administrators can change. What it writes is its cache, not what that program
would like. FirewallMate reads nothing from there. Temporary files of these
scripts are in the same account's `Temp` folder. The shortcuts lie on the desktop
all accounts share, where only administrators can change them.

### 5. The AI advisor and its provider

*Risks:* leaking details of your network to a third party; an attacker
steering the model by planting text in a log (prompt injection); the model's
output being trusted.

*Defence* (`ztmon/redact.py`, `advisor.py`):

- off by default; nothing is sent until you configure a provider;
- the prompt is built field by field from numbers, fixed vocabularies and
  labels. Addresses, account names, host names, network ids, node ids and
  firewall rule names are replaced with labels, and free-text fields (alert
  titles and details) are never copied in. What somebody else can
  choose is the file name of a program on this PC, the names in its file if its
  signature is good, and, for a program under Program Files, the names of its folders
  there, as far as only an administrator can have chosen them, and of its Windows service (section
  7). Only names of a plain shape are passed on, none that looks like an address or an id, and
  none that holds the name of this PC or of its account, also when that is joined to other words
  (a name of up to four letters only as a word of its own). A name that is merely like it, such as
  a first name or a nickname, can still pass, and so does an everyday word or the name of a
  well-known maker (*user*, *office*, *Dell*) even if your account or PC is called that. One that
  reads like instructions (two or more words such as *ignore*, *choice* or *nothing*) is replaced
  by *a name that reads like instructions*, the page calls such a program unusual, and an AI's
  word that nothing needs to be done is then shown to you as *worth a look*: with every warning,
  and for notes once a day for each such name. No list of such words is complete. Only somebody
  who can already start a program on this PC can choose these names;
- a final check refuses to send if an address or network id that was replaced
  or withheld is still present, or anything else with the form of an address, a
  ZeroTier network id, an e-mail address, a Windows account id or a path; the `--preview` option of `advisor.py` shows the prompt of a review (the
  README has the command), not the lists of connections (section 7), the questions about one
  finding or connection, or those of the AI firewall (section 6);
- the summary names the lists that were cut short, so that the AI does not take
  what is missing for nothing found;
- the reply is stored as bounded plain text and rendered as text. Account names,
  names that callers give themselves and firewall rule names are put back in
  quotation marks and shortened, because a stranger can choose a whole sentence as
  the account it tries. Nothing in
  the program acts on it, except one word for the AI firewall (section 6);
- the advisor process is unelevated. The prompt is handed to the AI's tool as one
  argument or on standard input, and is never part of a command line that a shell
  reads. If the tool is a batch file (`.cmd`), Windows runs it with `cmd.exe`; such a
  tool gets the prompt on standard input only;
- Ollama cannot prove who it is, so the advisor asks Windows. It connects, and sends
  nothing until Windows has named a program of your account at the other end of that
  connection (`ztmon/loopback.py`). If that is not certain, it says so and sends nothing;
- the advisor has a key of its own (`helper.key`). It opens eight requests:
  reading the findings and the history, checking in, and posting answers. The
  dashboard refuses it everywhere else, so with that key nobody can choose
  Automatic, approve a suggestion, block, trust, or switch a rule. Its answers
  still count: if you chose Automatic, an answer sent with this key can lead to
  a temporary block of an address in a case that is open at that moment, within
  the limits of section 6. The advisor
  no longer reads the owner's key. What this stops: a mistake in the advisor, or
  text that misleads it, reaching those actions. What it does not stop: a
  program running as you, an AI tool included, that goes and reads the owner's
  key file itself. Both files belong to the same Windows account, because the
  desktop shortcut needs the owner's key without an administrator prompt;
- the dashboard never runs a model. "Ask AI" and the fixed questions only
  queue a question (at most 12 are kept, and one already waiting is not asked
  twice); the advisor checks in, answers, and posts plain text back. A
  question about one finding sends that finding the same way as the digest,
  field by field, with a fixed description of its kind written in
  `advisor.py`, and the rest of the digest as context: the other findings, the
  connections and the history of alerts. A question about one connection sends the
  digest along too. The finding's own key, which can hold an address, is never sent;
- choosing an AI on the dashboard sends the advisor a name, which it accepts
  only if it is one of its own built-in setups (`agy`, `claude`, `claude-api`,
  `codex`, `ollama`). The command line always comes from the advisor's own
  table, so the dashboard, or anything holding the access key, cannot make it
  run a program of its choosing;
- no other AI is asked than the one you chose, unless you also chose one to stand
  in when it cannot answer. Only two can have a stand-in: Ollama (`claude`, `agy` or
  `codex`) and the Claude API (`agy`, `codex` or `ollama`). The dashboard and
  the advisor each refuse every other pair, also one written into `advisor.json`. With
  Ollama alone no question leaves the PC, and with a stand-in the same labelled summary
  goes to that AI's company whenever Ollama cannot answer. The page says so beside
  the choice and again while the stand-in answers, and names the AI with every
  answer. A Test never uses a stand-in. Whatever stops Ollama, a program running as
  you for example, brings in the stand-in: if nothing may ever leave the PC, choose none;
- the command-line tools it can call (`agy`, `claude`, `codex`) are
  agents that can write files and run commands as you. They are started in an
  empty folder that is deleted afterwards. It is made in `C:\ProgramData`, so its
  path does not hold your account's name, and only administrators and your
  account can open it. If it cannot be made, the AI is not asked. Such tools also read
  instructions for their AI (files such as `AGENTS.md`) from the folders above the one they start in,
  up to the nearest project, and other accounts can put files into `C:\ProgramData`. So for `agy`,
  `codex` and a command of your own the folder is marked as a Git project of its own: it holds a
  `.git` folder without any files of a project and with a blank name and address. By the
  documentation of `codex` and `agy` they look no further up than that; it has not been tried with
  the tools themselves. `claude` gets no such mark: `--safe-mode` switches these files off for it. One that was left
  behind is deleted a day later, and only if it is your account's own and closed to all
  others in the same way. This keeps the
  account name out of the working folder only: the tool runs as you, with your
  environment variables, because it needs your profile for its sign-in, so it
  can still see that name. Variables that are a key, token, session or password by their
  name, or hold an address with a password in it, are left out, so that a key kept there
  for other work is neither handed over nor billed. No list of such names is complete. The
  address of a proxy is passed on as it is, also with a password in it, or the tool could not
  reach its service. One exception: `claude`, and only `claude`, gets
  `CLAUDE_CODE_OAUTH_TOKEN` if you have set it, because that is the sign-in of
  your Claude plan. A command you wrote into `advisor.json` yourself gets all your
  variables. `claude` and `codex` read the summary from their standard input. `agy`
  gets it on its command line, so while it runs, other programs of your account and
  administrators can read the summary there. The presets limit the tools (`--sandbox --mode plan` for
  `agy`; `--tools "" --strict-mcp-config --safe-mode` for `claude`, where
  `--tools ""` alone would leave your connected MCP servers and your hooks in
  place; `--sandbox read-only --ignore-user-config` for `codex`, which can
  still read files). Gemini CLI has no reliable switch of this kind and is not
  offered. In testing, `agy` without plan mode
  did create a file when asked to, even with `--sandbox`; with plan mode it
  proposed the change and waited.

*Residual risk:* those switches belong to the tools, not to this project, and
a tool update could change what they mean. Anything that holds the access key
can queue questions, and each answer uses your account with that AI's
provider; the queue is short and the advisor answers one at a time. What limits the harm is
that the prompt is built here from fixed texts, numbers, labels and a few short names, that
names which read like instructions are left out as far as they are recognised, that the tools
are started with the switches above, and that their folder is closed to other accounts and has
no instructions in it. A name that is not recognised can still try to talk to the agent.
Instructions and settings that a tool reads from places of its own, in your profile or for the
whole PC, are up to that tool: FirewallMate does not check them. The tools also keep their own local history of prompts and replies, and
may add details of their own to what they send: the folder they run in, the
version of Windows, a file with your personal instructions, your sign-in. We
cannot see or limit that, also not for a Test. The Claude API and Ollama are
called directly, with nothing in between; a stand-in for them can be one of these tools.

*A Claude API key* (`ztmon/claude_api.py`, only if you store one): it is typed
at a hidden prompt, never taken from a file, a pipe or the command line, and
kept encrypted by Windows (DPAPI) for your account, outside the program's
folder. Only the unelevated advisor reads it; the dashboards never do. It is
sent to one fixed address, a redirect is not followed, and error messages are
fixed texts that hold nothing from the request or the reply. The tests run
every kind of failure against a pretend service that repeats the key back and
then look for it in everything written, shown or stored. Spending is limited
before each call, and a missing or damaged record stops the calls.

*Residual risk:* DPAPI protects a copied file or a backup, not against a
program running as you, which can ask Windows to decrypt the key or change the
spending record. The limit goes by this PC's clock: setting it days ahead opens
a new period early. A key in a workspace with its own spend limit bounds what a
thief could spend.

*What does leave your PC when enabled* (not with Ollama, as long as it has no
stand-in): counts, ports, service names,
severities, dates and hours of past alerts, firewall profile state, whether
the firewall's service is stopped, whether it is off for a network adapter
(never which), whether another product has taken over the firewall and says it
is on (this does not name it), names
of local processes that own a connection, and the product names of other VPNs
with whether each is connected (never their names, servers or addresses).
Also without a connection, the file name of a program that waits for connections, that a
firewall rule lets in, that a detection pattern matches (with the id of the pattern), that has
or resembles the name of one of Windows' own, or that is a browser behind a failed sign-in.
For each ZeroTier network, under a label: its status, its type, whether it may route all
traffic or global addresses and whether it is bridged, and which of its settings changed,
never to what; and how many ZeroTier devices there are. How many addresses are blocked and how many entries are trusted,
and which of FirewallMate's own checks failed.
For a connection with a listed address: its direction and port, the program's file name, which
kind of list it was, how many such addresses, and whether one is this PC's router or DNS
server, never the address.
With the lists of connections, of each program's file: whether its signature is good and only then
the signer, product, company and description in it, and under Program Files the folders it is in
and its Windows service; and what started the program and what started that, by file name, kind of
folder and signer (section 7). For a remote-control program: the product's name, whether it
is installed, whether it has connected to the internet, and whether you said that it is yours.
The program of another firewall or security product is a program like any other here: if it has
connections, it can be named by its file name, signer, product, folder and service.
For OpenVPN and WireGuard: counts and settings only (how many peers or
configs, the port and protocol a server waits on, whether it starts with
Windows, how clients are checked, why a config could not be checked), never
tunnel or config names, peer keys, endpoints or server names; addresses and
dotted server names are also on the list the last check before sending
looks for. A bare word or a program's file name given as a server is not
put on that list, so a config cannot name its server "info" to make every
prompt look like a leak and switch the advisor off. If a program here is called
like such a server, its name goes out as "unnamed".

### 6. The AI firewall being turned against you

*Risks:* an attacker, or a mistaken AI, getting a machine you depend on
blocked; or blocks that were never made being believed.

*Defence* (`ztmon/respond.py`, `ztmon/wfp.py`):

- the AI's answer is one word out of four. Which address a case is about, how
  long a block lasts and how it is made are decided here. A word that is not
  on the list, two words, or an answer that comes late does nothing;
- the text a visitor chooses does not reach the AI (section 5), and neither
  do addresses, so an attacker cannot tell it whom to block;
- before every block, whoever asked for it, `refusal` is asked again. It says
  no to this PC's own, loopback and multicast addresses, trusted ones, those
  the owner confirmed for a trusted account, and routers, DNS and DHCP
  servers. An address such an account merely signed in from is not covered, or
  one sign-in with a stolen password would protect the thief. Not knowing is a no:
  a stale reading, a trusted list that cannot be read, or router and DNS
  addresses that could not be read, means no block. If the trusted list cannot be read
  for five minutes, you are told;
- a blocked machine cannot free itself by announcing itself as a router or a DNS
  server. While a router from the time of the block is still there, the block stays
  and a warning says what the machine did. In another network, where the routers from
  then are gone, the block on the new one is lifted, with a warning as well;
- automatic blocking has to be chosen, is refused without a working firewall
  underneath and without a block having been shown to hold on this PC, falls
  back to asking when that changes, makes at most 5 blocks an hour, and does
  not repeat a block the owner lifted that day;
- blocks are inbound only and in memory only. They sit in a dynamic session
  that Windows deletes when the process ends, and each has a deadline; if one
  cannot be lifted in time, the whole session is ended;
- unreadable or damaged settings lead to the mode that never blocks. A notification says
  so once, and the page until you choose a mode again. If Automatic
  was on and its limits could not be saved, or are damaged, it is off after a
  restart: a notification says so once, and the page until you choose again;
- the block test (`ztmon/prove.py`) opens a port on one address you pick, for
  about five minutes at most. Its page has a random name; every other request
  is closed without an answer, and no address gets more than a quarter of its places. It reads one number, runs
  nothing and shows nothing about this PC. Only the first device to open the page is blocked, for
  ten seconds, after the same `refusal` check; if its page says nothing more for ten seconds, the next device
  takes its place. A virtual machine on this PC is
  refused, because a block that stops it may not stop another device. The page
  travels unencrypted, so
  somebody on that network can see its name and spoil the test.

*Residual risk:* a machine that shares an address with somebody hostile
(behind the same router) is blocked along with them until the block ends. On a
local network, or from a virtual machine on this PC, an attacker can borrow the address of a machine that is not
trusted and get that one blocked. A machine that announces itself as a router or a
DNS server before anybody blocks it gets no temporary block, because this PC may depend on it by then.
With Block on the page you can block it all the same, with a second click. The alerts about
it go on; the remedy is to take that machine off the network. Software running as you can use the access
key to approve a suggestion or answer in the AI's place, within the same
limits. The AI is asked about 6 threats an hour and 30 a day, all addresses
together, and about addresses close to each other (an IPv4 /24, an IPv6 /48) at most 5 an hour and 25 a day; that
share is counted anew after a restart. The last 2 of an hour and 5 of a day are kept for critical alerts, so
warnings alone cannot use them up. Somebody with many addresses in different places that each cause a
critical alert can still use up all of them, and then the AI firewall
judges and blocks nobody new until the page says it may ask again. The alerts do
not depend on it. To fake the block test it would need a second device on the network
that plays along.

### 7. The list of connections

`ztmon/etw.py` runs one Windows event session, in memory, of at most 2 MB. It
receives who, where and which port for each TCP and UDP flow, and no content; and of each program
that starts or ends its number, time, path and what started it.

- **A flood.** Packets of a flow already seen are dropped first; past 3,000
  different flows a second of one kind (TCP or UDP, in or out) the rest of that
  kind are counted, not kept. Windows is asked at
  each pass how much it dropped before handing it over; the page says "at least",
  because a lost buffer counts as one. Groups, addresses
  and open connections all have fixed limits, and a flood cannot push out a
  group seen lately. Of the others, one that is unusual or suspicious makes room last, and the page
  says that it did. One program has at most 100 groups in each direction, and
  the last 100 places are kept for what comes in from another machine.
- **A sender that picks its port.** Until 2.0.0 any UDP packet from a low port to a
  high one was listed as outgoing. Now that is a guess for the first two minutes
  only, when an answer can belong to a question sent before the start. It is shown
  as a guess and never called safe by a rule.
- **Alerts made from it.** Who came in is kept for ten minutes, at most 1,000
  visitors over TCP and as many over UDP, so forged UDP packets cannot push out a
  real connection. Nor can they take its place among the 40 that are listed, and they are not counted with what a
  device did over TCP. In a flood of ordinary ports a remote-control port still gets a
  place. Of the visitors from the internet at an ordinary port only the last one is
  kept for each port. To count the ports one address tried, visits over TCP to any port are kept
  until the next check too, one for each address and port and at most 5,000. When there
  are more, the port with the most visitors gives up its oldest. UDP is not counted there.
  Between two checks, once four notifications for critical findings came within 30
  seconds, more of them wait, and the same goes for warnings. So there are at most seven of
  each in 30 seconds; the next check tells of the rest.
  A UDP packet alone never leads to a question of the AI firewall or to a block: somebody
  could write a friend's address on it to have the friend blocked. The AI may still be asked
  about the program and the port in the list of connections, without an address.
- **Names chosen by an attacker.** A program's file name reaches the AI only if
  it is short and made of letters, digits, dots, dashes and underscores, and
  does not look like an address. The rules that skip the AI apply only to
  programs in the Windows folder, so a copy called `svchost` elsewhere is asked
  about. So is one in another place of the Windows folder than the real one, and it is never called safe.
- **Whose connection it is, and what started the program.** Windows gives the number of a program that
  ended to another one, so the name is that of the program which had the number at the moment of
  the connection, and the row says where that is not certain. What started a program is noted at
  the same moment, up to three steps back; the latest three different ways are kept for a group, and one that the AI has judged makes room first. The
  names of the starters reach the AI under the same rules as the others. *Residual risk:* a program
  may name another one as what started the next, and Windows reports what it named. So an ordinary
  starter is no proof, and no rule here takes it for one.
- **Command lines.** Of a group that no rule and no AI called safe, the command line of the program
  and of what started it is read, with no more rights than its path needs, only while it runs and
  only if the number is certainly its own. `ztmon/calls.py` takes out what looks like a secret or
  a name before it is kept, and it is kept in memory only: it is in no file and in no question to
  an AI. The page shows it as text, to whoever is signed in. *Residual risk:* a secret in an
  unusual form is not recognised and is shown there.
- **Names inside the file.** Anybody can write "Microsoft" or "this is safe" into
  a file of their own. So the signer, product, company and description reach the AI
  only from a file whose signature Windows finds good, and only as short plain
  names. The page shows them for the others too, as what the file calls itself.
  *Residual risk:* somebody with a certificate that Windows trusts can choose
  these words. A program running as you can make Windows trust a certificate for your
  account, so a good signature is no proof against such a program. Whether a certificate
  was withdrawn is not looked up, because that would need a request to the internet.
- **Another file in its place.** What is at a program's path need not be what runs. So
  Windows is asked whether the program was started from the file that is there, and the file
  is held while it is read. If that is not so or cannot be told, no maker is named, and the
  program is not called simply safe. That is also the case for a harmless program that had ended
  before its file was looked at, and because there are many of those, it holds only until a file that is signed was
  looked at under the same path. For a known remote-control program it stays. Where only an administrator can exchange the file, it is
  not asked. *Residual risk:* the question is one that Windows answers but Microsoft does not
  document. If a later Windows no longer answers it, no maker is named for programs outside such folders.
- **What leaves the PC.** Fixed words, numbers, that file name, those names, and for
  a program under Program Files the folders it is in and its Windows service; the same few
  words about what started it, with the service if it is one of Windows' own. Of any
  other folder only its kind is told, because a path can hold the name of the account. The
  advisor looks for addresses once more and refuses to send if it finds one.
- **A wrong verdict.** A verdict is shown and blocks nothing. When the AI newly calls a
  connection suspicious, a notification says so too. The page calls a verdict an
  opinion that can be wrong. A known remote-control program, a file whose signature is not
  valid and a program that could not be compared with its file are never called safe, whatever
  the AI says. Nor is one whose file is not known when the AI answers. A verdict given before the file
  was looked at, before another maker's file turned up under the same name, or before
  the program was started in another way, stays on the page as an old one until the AI has answered again. *Residual risk:* an
  AI can call malware safe. A malicious program can use an ordinary name, port
  and folder, and a good signature says who made a file, not that it is harmless.

### 8. Remote-control programs

`ztmon/remote.py` looks every two seconds at which programs run. For a new one it reads
the publisher named in the file's signature and the details in the file, with Windows' own functions
and never over the network, unless a link leads there (see *What it does not see* below). A file that says nothing about itself is read three more times, in
case it was not ready yet; until then its program is known by its name only.
One that another program holds so that nobody can open it is named on the page and asked again at each
look. So is one that makes everybody wait who opens it, and however many there are, they hold up neither the
page nor the look at the others for more than a few seconds: the rest is read at the next looks, what was never
read first. While there are 500 of them no further file is
opened: a program that starts then is known by its name only, and the page says so.
After a slow look the next one can come up to ten seconds later.

- **What it can close.** Only what matches its fixed list, and only after a click on
  the dashboard, for which the access key is needed. The AI helper's key does not open
  it. It ends exactly the program that was seen: same number, same file, same start time.
  Services behind it are asked to stop first, or Windows would start them again. Before
  each of these steps it looks again whether you have undone it.
- **What it does not close.** A program that only has the name of one of these: the file
  must say it too, in its signature, its product or its original name. "Stop" holds until
  you undo it, so a program with a similar name would be ended again and again. It is
  warned about, and the page says how to end it yourself.
- **What it does not see.** It goes by the path that Windows gives for a running program. If the folder
  of that program got another name after the start and a new folder was put in its place, the file that is there
  now is read: a program of this list can pass for another one, and another one for it, which Stop would then end.
  A program that gets the number of one with the same file name that ended since the last look
  is not looked at anew. A link among the folders of a path is followed, here and in section 7. A symbolic link can lead to
  another computer, which then gets a sign-in attempt of your account; without administrator rights somebody can make
  one only in Windows' developer mode or with a right given for it. When a file was last changed is asked
  without a time limit, so a file on a very slow disk can hold up the look at the others.
- **A forged file.** The publisher is read, not proven. Whoever writes "AnyDesk" into
  their own program gets a warning more, and gets closed with it if you press Stop. Nobody
  can make FirewallMate close a program that does not call itself one of these.
- **Locking you out.** If you work on this PC through such a program, closing it cuts
  you off, and you cannot undo it from there. So the server refuses the first click when
  a machine is connected to the program, when the program has reached the internet, or
  when this is not known, and closes it only on a second yes: in the window
  [Was that you?](#was-that-you), or on the page where that window cannot be shown.
  *Residual risk:* it cannot see who is in, so it asks the same when it is a stranger.
- **Turning it against you.** A program running as you could press the same button, or say
  "I use this myself" for a program. With the button it could do more
  than by itself: many of these programs run as a Windows service, which normally only an
  administrator can stop. So both wait for your OK in that window. Where it cannot be shown, such
  a program can also give the second yes.
- **What is kept.** `remote-tools.json` holds what you said about which program. If another program
  holds that file when FirewallMate starts, a program that you stopped can run again until the file can be
  read; after five minutes a notification says so. The file has each program with the
  folder or file it is in. For a file outside the folders for installed programs that is its
  path, its number on the disk, its size and the time of its last change, so another file that
  is saved there later is warned about again. *Residual risk:* a program running as you can
  write into that file and set its time back. Where these are not known, as for a file on
  another computer, the path alone counts. An AI is told the product's name, whether it is installed
  or a loose download, whether it has connected to the internet, and whether you said
  that you use it yourself. Where it is, is told only with its connections, as section 7
  says: the kind of folder, and under Program Files the folders it is in.

### 9. The threat lists

*Risks:* what comes from the internet is read on a PC where the watch runs as
administrator; a list that was tampered with, or is simply wrong, accuses or hides the
wrong addresses; somebody learns from the download what this PC does.

*Defence* (`fetch_lists.py`, `ztmon/lists.py`):

- **Off until you say yes.** The page asks once. Without a yes no task is started for it and
  no list is downloaded.
- **The part with administrator rights never goes online.** `fetch_lists.py` does the
  download: a process of its own, without administrator rights, that ends when it is done. If
  Windows would run it as administrator, it stops.
- **Fixed addresses.** It asks three addresses for lists and one of GitHub for the number of the
  newest release, all in `ztmon/lists.py`, over https with the certificate checked. It follows
  no redirect, reads at most 1 MB of each, gives each 80 seconds, and ends after ten minutes
  whatever a server does.
- **Data only.** Networks, a date and a line of copyright are taken out of what came. Nothing in
  it is run. That line is shown only if it is in the words its owner uses; otherwise the page
  names the owner in its own words. No other text of it is shown.
- **Checked twice.** The administrator's part trusts nothing the download says and checks every
  entry from the beginning. A private network, half the internet, a well-known public DNS
  server, or a list that is suddenly more than three times as long or short, spoils the whole list. So
  does one that names many of the addresses this PC used lately. Then the one before stays. One that
  is still so much longer or shorter two days later is taken.
- **It only warns.** A listed address gets a finding. Nothing is blocked because of it.
  The AI firewall may be asked about a connection like that, and is not told that it is listed.
- **A key of its own** (`lists.key`). It opens five requests: asking whether something is
  wanted, handing over entries, saying that a list is complete, and the same two for the file with
  the detection patterns. The dashboard refuses it everywhere else.
- **What the other side learns.** The internet address of your PC, the time, and "FirewallMate"
  as the name of the program, without a version. Which addresses this PC talks to is compared
  here and sent to nobody.

*Residual risk:* the owners of these lists do not sign them. Whoever controls one of their
servers decides what is in its list, within the checks above. The download runs under your
own Windows account. A program running as you could read `lists.key` and hand over a list of its own, within the same checks: to hide an
address, or to accuse one. It could also make the page say that there is a newer FirewallMate
when there is none, so take updates only from the project's page on GitHub. While a hit only warns, that gains it little. Blocking because of a
list would need a separate account first.

### 10. The pattern database

*Risks:* data from the internet decides what the watch, which runs as administrator, warns
about; whoever can publish a database, or change it on the way, puts warnings on every PC
or takes them away; an old database is passed off as the newest; a faulty one stops the watch.

*Defence* (`ztmon/patterns.py`, `ztmon/ed25519.py`, `fetch_lists.py`, [docs/patterns.md](docs/patterns.md)):

- **Signed, and not on GitHub.** Ed25519 over the exact bytes and a fixed line that says what
  the signature is for, checked before the bytes are read. The public halves of two keys are in
  the program. The private halves are not in the repository, in no GitHub secret and in no
  workflow, so the GitHub account alone cannot publish a database.
- **Two keys, one task each.** The working key signs databases, for one row of versions. The
  reserve key signs none: it is 24 letters on paper, and all it can say is that another key
  takes the place of the working key. After that nothing of the old one is taken.
- **New patterns need a click** in a window that shows them in plain words. Only a fresh date
  for patterns that did not change by one byte is signed without it, and the tool that signs
  decides that, from a hash it keeps beside the key.
- *What is left:* the working key lies on the owner's PC, locked by Windows to their account. A
  program that runs under that account could use it, and could click. It could then add false
  warnings and notes on other PCs once it also gets a file published, and nothing more.
- **No way back.** Epoch and version must be higher than everything this PC has had: the
  database that came with the program, the kept one, and a number written down apart from it.
- **An end date inside the signed data.** Past it the entries stay and the page says the
  database is old, so holding a new one back does not stay unseen.
- **Data only, in a strict form.** Equal, begins with, contains. An unknown or missing
  field, a kind or severity it does not know, text that is not plain, a pattern that fits
  every PC, or a count that is wrong spoils the whole file, and the one before stays.
- **It only adds notes and warnings.** It trusts, lowers and blocks nothing, is never the
  reason for a question that can block, and starts no review by an AI. It has limits of its
  own for findings, notifications and history, and none of them makes a later, different
  warning silent: what is too much is told together. The program's own findings come first
  in the notifications, on a full page and in a question. A fault in one entry takes away
  neither the others nor the program's own rules.
- **The download has no administrator rights**, one fixed address, https, no redirect, 256 KiB
  and two minutes at most. What it hands over is checked from the beginning by the dashboard.
- **What the other side learns.** GitHub sees the internet address of your PC, the time, and
  "FirewallMate" as the name of the program, without a version. The daily check is on unless you
  switch it off. Nothing about this PC is sent.
- **Its words are data.** They reach the page, the history and an AI cleaned, cut and
  marked as the database's.

*Residual risk:* whoever has a signing key can show false warnings with words of their own
choosing; a program cannot check what words mean. The program's own rules are not touched. The
signing tool and its tests are code of the repository, so the owner signs only from a
checkout whose changes were read. The
signature code is this project's own and was not reviewed outside. A program running as you
can hand over a published database again, and can keep the downloader from running, which
shows as a database that grows old.

## Not defended against

- **Software already running under your own account.** It can read the access
  key and call the API, as it can read your other files. FirewallMate therefore asks you, in a
  window of its own, before anything that makes it watch less or lets something in:
  [Was that you?](#was-that-you) below. Without that question such software can still
  read everything on the page, the sign-in history too; add this app's own block rules and switch
  off inbound Allow rules of Windows Firewall; take away trust; click a block that the AI
  firewall suggests; take a sign-in off the page; put away the steps for after a remote-control program
  was closed; and say no to the offer of the threat lists. All of that is
  in the history, though not each time if the same is done again within the hour. It can answer in the place of the AI helper, so that an attack is called
  harmless, or that on Automatic an address is blocked for a day at most; the limits and
  refusals of section 6 hold for that too. On the page, another AI needs your OK in that window. But the
  helper keeps the choice in a file of your account, so such software can change it there, and the
  summary then goes to that AI's company. A notification says so (after three
  within an hour the others are told together), unless the helper itself was replaced. If FirewallMate
  cannot read which AI was used before it started, a notification says that after a few minutes. It cannot use the
  API to run commands, add an Allow rule, or switch the firewall off. It can take the dashboard's port
  first and show a page of its own there; FirewallMate then goes on watching, and a
  notification says not to trust the page.
  The shortcut opens nothing then: it compares which process listens on the port
  with the one that FirewallMate wrote down, where only administrators can write. `restart.ps1`
  compares the same before it says that FirewallMate is healthy.
  It compares at that moment only. A window that is open already can show another
  program's page later.
  It can end FirewallMate. A second task starts it again within five minutes (just
  after you signed in: within eight minutes of that), and
  the page, the history and a notification say from when to when nobody watched. A
  program that ends both again and again keeps the watch off for as long as it runs;
  what is left then are those messages, or that none come and the page does not open.
  It can also set a variable for your account with which the installer's Python does not start any more. Then neither
  the watch nor that second task nor the shortcut runs, also after a restart of the PC, and no message comes. A
  FirewallMate that still runs looks for that variable at each check and tells you of it; one that was ended
  before the next check cannot. An install from the zip is not affected.
  A new program or address whose notification was only on its way then is told again by the next start, if it is
  still there.
  It can keep a file open that FirewallMate has its settings, its history or its lists in, so that nobody else can
  use it. Then FirewallMate waits for a few seconds and goes on with what it knows; the page says which file it is, and
  a notification comes if that is the history, the trusted list, the settings for blocking or what is normal on this PC.
  While that last one cannot be read, nothing is learned as normal, and what is new is told once it can. What cannot be
  written meanwhile is kept in memory, and is lost if FirewallMate is ended too. A change that you were told could not be
  saved can still come when the file is let go. If the other program lets go just in time and takes the file again, over
  and over, the page does not name it, and each check takes longer. It can hold the files of the program itself in
  the same way: a FirewallMate that runs goes on, but one that was ended may not start again before the PC restarts.
  It can hold up an update or the uninstall by keeping a file of FirewallMate open, or by
  starting FirewallMate's Python again and again. The installer then stops after a while and says so, and names the
  file or what still runs. That is not so yet for two steps: the one in which the new version takes the place of the
  one before, and the one in which the uninstaller deletes the program. They can stand still for as long as the other
  program keeps the file, and so can `setup.ps1` of the zip. FirewallMate does not watch meanwhile. Restart the PC
  then, and run it again.
  If another program has the port meanwhile, the shortcut says whether FirewallMate runs, as far as
  its signs of life tell; they are kept where only administrators can write.
  If FirewallMate does not run and cannot be started again, a notification says so once a day, except in the case of
  that variable.
  It can also switch off FirewallMate's notifications, in Windows or on the page (there only with your OK).
  [What you are then still told](#if-notifications-are-switched-off) is below.
- **An administrator or anything already elevated.** They own the machine.
- **Tampering with the Windows logs** this tool reads.
- **Attacks that leave no trace in what is collected**: see *Known limits* in
  the README (most UDP, what happens between two checks if Windows reports no
  connections, no inspection of session content).

### Was that you?

The page cannot tell who presses its buttons. So before some changes the elevated
program shows a message box of Windows, titled "FirewallMate: was that you?", that says
what is about to change and what comes of it. The change is made only after OK.

- **Why another program cannot press OK.** The window belongs to a program with administrator
  rights. Windows does not pass on clicks and keys from programs with fewer rights to it.
- **What it asks before.** Trusting an address, an account name, a VPN or an account's address; saying that
  another ZeroTier device or a remote-control program is yours; undoing a lasting block or ending
  a temporary one; blocking this PC's own router, DNS or DHCP server; switching a firewall rule on again; closing a
  remote-control program, or letting it run again; letting the AI firewall block by itself, or
  do less than now, or than you may have chosen if that is not known; closing a block that it suggests; another AI, or none; switching off the notifications, the threat lists or the daily look for detection
  patterns; a longer rest between two checks; and taking a warning about FirewallMate itself off the page.
- **No is the answer unless you say yes.** Cancel is chosen beforehand. Closing the window, 45 seconds
  without an answer, and an OK within the first second all change nothing. The history
  says "Asked, not confirmed". A yes counts for that one change.
- **Each of these changes gets a line in the history.** Right before it makes one, FirewallMate looks whether the
  history can be written. If not, because the disk is full or another program holds the file, the change is not made,
  also not after OK, and after about a minute you are told. If that begins only in the moment after the look, the
  change is made and its line waits in memory. It is written as soon as that is possible, and lost if FirewallMate is
  ended before.
- **What you type elsewhere is no yes.** The window can come up while you type in another program, and take the
  keyboard. After a letter or a digit, or any key within two seconds after it took the keyboard, no OK counts.
- **It cannot be used to wear you out.** There is one question at a time; a warning with nothing but an OK can
  stand beside it. After three questions without a yes within ten minutes none
  is shown for a quarter of an hour, nothing that needs one is changed, and a
  notification tells you. Whether to close a remote-control program is counted on its own, for all such
  programs together: other questions must not keep you from throwing somebody out. If that is not asked either, the
  page says how to close the program without FirewallMate.

Where it does not help:

- where Windows' question before an administrator program starts (User Account Control) is switched off
  or set to "never notify": any program can then get the same rights without asking you;
- against a program that already has administrator rights, and against one that Windows lets
  control such windows, as it does with some signed programs for accessibility and remote support;
- if you press OK without reading. A program can press a button on the page and hope for that, or draw
  something beside or over the window;
- where FirewallMate is not installed under Program Files or runs without administrator rights,
  as from a copy of the source: it does not ask there, since the window would be worth nothing.

### If notifications are switched off

What FirewallMate has to say about itself is told in any case: that it did not watch, cannot see or check something,
does not run or cannot write its history, that it cannot read who is trusted, which AI was used before or
which remote-control programs to keep closed, or what is normal on this PC, that your response settings cannot be read or are lost or Automatic is
off because its limits are, that it cannot show its page or another program answers in its place, that others can
change its files, that a setting can keep it from starting again, that something presses the buttons of its page, or
that the AI was changed.

- **Switched off on the page:** these still come as notifications.
- **Switched off in Windows,** which any program of your account can do: each of them is told once a day in a window
  with an OK, which other programs cannot press or close, though they can draw over it. If nobody read it, because it was typed away or stood there
  for twelve hours, it comes again. That Windows shows none is itself told in this way if it
  happens while FirewallMate runs. If it was so before, the page and the history say it.
- **Everything else,** such as a new sign-in, is then only on the page and in the history.
- **Do Not Disturb** is something FirewallMate cannot see. Windows then keeps the notifications in its list, and no
  window comes.
- FirewallMate asks Windows once an hour, and each time it has something to tell. What is switched off and on again
  between two of these moments is not noticed.

## What was checked for 2.3.1, and what was not

Nobody outside this project has reviewed it. AI sessions read the whole program, and later its repairs. Scanners for
code, for the packages that come along and for secrets looked at the source, and on GitHub the installer installs,
updates and uninstalls on two Windows servers. **Two checks were not done for 2.3.1:** a deep security scan of the code
after the last repairs, and a list of tries by hand on a Windows test machine, among them the uninstall.
The README has more [known limits](README.md#known-limits).

## Supply chain

Runtime dependencies are Flask, waitress and Flask's own requirements.
`requirements.txt` pins each to an exact version and lists the SHA-256 of
every wheel published for it (`tools/pin_hashes.py` regenerates the list).
Setup installs with `--require-hashes --only-binary :all:` from
`https://pypi.org/simple` only, so it installs exactly the files that were
tested or nothing at all, and never runs a package's build script. Because
this happens with administrator rights, pip is run with `--isolated`,
`--no-cache-dir` and an empty configuration file: no `pip.ini` (one of the
places pip looks, `C:\ProgramData\pip`, can be created by any account), no
`PIP_*` variable and no download cache can redirect it, and it unpacks through
a temporary folder inside the install folder, not yours. CI installs the
runtime the same way, and the development tools (pytest, ruff, mypy) with
everything they need, from `requirements-dev.txt`. The front end loads no third-party script, font or stylesheet.
The collector uses only cmdlets that ship with Windows, loaded only from
Windows' own module folders.

A pinned part gets no fix by itself. So once a week CI asks PyPI whether one of
these versions has a known security hole, and python.org and the Inno Setup
project whether there is a newer patch release of what the installer is made
with (`tools/check_pins.py`). It fails, and so tells the maintainer, if there is
one or if it could not find out. GitHub switches this weekly run off after 60 days
without a commit, so in a long pause nobody is told. The actions that CI itself uses are fixed by
commit and not looked at.

Releases are built by GitHub Actions from the tagged commit
(`.github/workflows/release.yml`). The installer holds Python and the libraries
as their makers published them: `tools/build_installer.py` names each version
and refuses a file with another SHA-256, and so does the workflow for Inno
Setup, which makes the installer. The zip holds source files only. The job that
publishes only uploads what was built and tested; it compares the files with the
SHA-256 that the building job itself reported, not only with the list beside
them, and the report of the antivirus scan with what the scanning job reported.
It publishes these five files and stops if there is another one. The installer is not signed. The actions the workflows use are pinned to
exact commits.

The installer and the zip each come with their SHA-256 and a signed build provenance
statement. The report of the antivirus scan beside them has neither of its own;
it names the SHA-256 of the two files it is about. The
`.sha256` file shows a damaged download, nothing more: it comes from the same page,
so whoever could put another installer there could put another sum beside it. The
statement is the stronger check, and strongest when it also has to name the
workflow and the tag:

```powershell
gh attestation verify FirewallMate-Setup-2.3.1.exe --repo AkandaAshraf/FirewallMate `
  --signer-workflow AkandaAshraf/FirewallMate/.github/workflows/release.yml `
  --source-ref refs/tags/v2.3.1
```

Since 31 December 2026 GitHub keeps what is published here as it is: the files of a
new release cannot be replaced, the tag of a version cannot be moved or deleted, and
the history of `main` cannot be rewritten. The files of 2.3.0 and older releases were
published before that and are not kept in this way. These are settings of the
repository. They do not stop somebody who has the sign-in of its owner: that person
can switch them off, delete a release, or publish a new one. The title and the
text of a release can still be changed.

**FirewallMate never updates itself.** If you switched the threat lists on, it asks GitHub
with each download, so usually once a day, for the number of the newest release and tells you
when yours is older. If you did not, it cannot know that a newer version repairs a fault. Then look at the release page
now and then, or let GitHub tell you (*Watch*, *Custom*, *Releases*).
