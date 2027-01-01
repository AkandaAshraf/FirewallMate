# Tests

```powershell
$env:PIP_CONFIG_FILE = 'nul'                           # no settings of this PC: any account can write them
.venv\Scripts\python.exe -m pip install --require-hashes -r requirements.txt
.venv\Scripts\python.exe -m pip install --require-hashes --only-binary :all: -r requirements-dev.txt
.venv\Scripts\python.exe -m pytest                          # everything, about an hour
.venv\Scripts\python.exe -m pytest -m "not integration"     # the fast ones, about 20 minutes
.venv\Scripts\python.exe -m pytest --cov                    # with a coverage report
.venv\Scripts\python.exe -m ruff check .                    # lint
.venv\Scripts\python.exe -m mypy                            # type check
.venv\Scripts\python.exe tools\check_private.py --history   # no key or private detail in any commit
```

No test needs administrator rights. Every test uses a throwaway state folder,
so nothing here reads or writes a real alert history, trusted list or access
key. No test raises a notification or contacts a language model: `nothing_real.py` refuses a
notification, a scheduled task, a browser window or a message box on the PC that runs the tests,
and the test that tried fails. Run as
administrator, two more tests each make one firewall rule of their own (named
`ZTSentinelTest-...`) and remove it again, and a third blocks an address that
belongs to nobody (192.0.2.7) for a moment.

## What is tested, and how

| File | Kind | What it covers |
|---|---|---|
| `test_rules.py`, `test_threat_edges.py` | unit | every detection rule, what must *not* be reported, firewall verdicts, notification limits |
| `test_evasion.py` | unit | each way a hostile peer got past the rules in review, and what must stay quiet |
| `test_watch_limits.py` | unit | blind and recovery notices, the split alert history, advisor redaction of the newer findings |
| `test_collector_keys.py`, `ps/logon_queries.ps1` | unit + Windows | the newer collector keys; the sign-in queries are accepted by the event log service |
| `test_vpn.py` | unit | which adapters, services and Windows profiles count as another VPN and which must not; merging, findings, the expected list, and that names and addresses never reach the advisor |
| `test_tunnels.py`, `ps/ovpn_configs.ps1` | unit + Windows | OpenVPN configs (server or client, how clients are checked, the control port, which config is running) and WireGuard tunnels and peers; UDP firewall verdicts; the server, config and could-not-check findings; the collector's reader reads files the way OpenVPN does (quoted and commented tags, 255-byte lines, `setenv opt`, a byte order mark, a setting given twice) and keeps keys, links and oversized files out; nothing identifying reaches the advisor, and no config can switch the advisor off |
| `test_install_hardening.py` | unit + Windows | planted Python and PowerShell code is not loaded by anything that runs elevated; which Python and which state folder setup will trust |
| `test_release.py` | unit | the release zip holds exactly what setup installs, and builds the same way twice |
| `ci_install.ps1` | CI only, as administrator | a real install, start, update and uninstall on a throwaway machine, with planted environment traps |
| `test_injection.py` | unit + real PowerShell | text from logs is never executed, with a canary that would be written if it were |
| `test_block.py` | unit | which addresses can never be blocked; the firewall layer, with PowerShell replaced |
| `test_firewall.py` | unit, integration | the Firewall card: how rules are described, which are never switched, the record written before a rule goes off, switching back on only what was switched off here and is unchanged, the endpoints; one elevated test switches a rule of its own off and on in the real firewall |
| `test_fwcheck.py` | unit | the full check: every answer it can give, that nothing unread or out of date is called fine, and whether a Block or switch is in force |
| `test_firewall_owner.py` | unit | another product in charge of the firewall: reachability, findings, the dashboard's warnings, and that the product's name never reaches the advisor |
| `test_fwcheck_windows.py` | Windows | who could replace a rule's program, on real files with real permissions, links and a file held to stall the check; the collector's answer for made-up products; one elevated test with a rule of its own |
| `test_recall.py`, `recall_cases.py` | unit, on a clock of its own | how much is noticed: a fixed set of attack cases, each through the real detector on a PC nobody watched before, with the least it must be reported as; a list of those known to be missed, with the reason; and how many false alarms five days of an ordinary PC give, with a number that must not grow. See below |
| `test_novelty.py` | unit | what is learned as normal and what is pointed out: new addresses, ports, hours and listeners (worse from a folder open to all), slow scans, returning failures; damaged or full state files |
| `test_etw.py` | unit | connection events byte by byte: IPv4 and IPv6, TCP and UDP, both directions; floods, damaged events, and an event session that cannot start; the events of programs that start and end, in every form this Windows describes, and a program number that is given away again and again: the name is always that of the program of then; what started a program, and what started that, also when all of them have ended |
| `test_makers.py` | unit + Windows | who made a program: a signed, a changed and an unsigned file as Windows sees them, what the AI is told of a file and what never, a verdict given without these facts kept until the new one is there, remote control and a changed file never simply safe, a question about one group; what started a program: kept with its maker, told to the AI in fixed words, damaged rows left out |
| `test_address_spellings.py` | unit | one machine in every way its address is written, with zones, brackets and an IPv4 address inside an IPv6 one: told of, trusted, never blocked and blocked alike; and where the networks of the lists begin and end |
| `test_malformed.py` | unit + Windows | connection events of any length with anything in them, rows of the wrong type beside good ones, and floods: nothing stops, nothing is hidden, and every store keeps to its limit |
| `test_hostile_facts.py`, `test_hostile_answers.py` | unit + Windows | what programs, callers and a turned AI can try: names that speak to the AI, files that pass for others, too much text to send, and the worst each answer can do in each mode |
| `test_flows.py` | unit | grouping, limits, what is kept on disk, what the AI is told and how its verdicts are read, and the way from a connection to a verdict on the page |
| `test_calls.py` | unit | what the page may show of a command line: passwords, keys, names and long codes are taken out in the ways programs take them, and what explains a program stays |
| `test_mesh.py`, `test_mesh_news.py` | unit + real PowerShell | what changes on ZeroTier: another device behind an address, new devices and networks, other settings; with made-up answers of ZeroTier, never a real network |
| `test_nothing_real.py`, `nothing_real.py` | unit + child process | the guard of the tests themselves: none reaches a real notification, scheduled task, browser window or message box; a test that forgot to replace one fails |
| `test_check_private.py` | unit | the check that keeps keys, private files and personal details out of commits and pushes, with a real git repository |
| `test_hooks.py` | unit, real git repositories | switching the hooks on (`tools/hooks.py`): git runs our copies and none that another branch brings, a hook of your own stays, and a push says when the two differ |
| `test_local_ci.py` | Windows, real git repositories | the tests that run by themselves after a commit (`tools/local_ci.py`): what is green and what never is (cut off, a file left out, changes not committed), a newer commit, two runs at once, little memory, and the hooks; that all tests run once more as on another PC (`another_pc.py`) |
| `test_letters.py` | unit + Windows | names with any letter in them: every text that is read or written says in which code, no program stops at a letter its output does not have, and what Windows' own programs say is read in their code page |
| `test_in_parts.py` | unit | the tests in two parts on GitHub (`tools/in_parts.py`): each file is in one part, and a part, a file or coverage that is missing afterwards is said |
| `test_check_built.py` | unit, integration | the check of the built program (`tools/check_built.py`) notices a file that was left out, and is not run as administrator |
| `test_audit_setting.py` | unit + Windows | whether Windows records sign-ins, on a Windows that does not speak English; elevated, every setting of the real one is compared with auditpol |
| `test_plain.py` | unit | JSON made to break its reader: brackets inside brackets, numbers no browser knows. No line hides the others in the history, and no part of the program reads JSON in another way |
| `test_prove.py` | unit + real connections to this PC | the block test with a pretend device: holds, leaks, a device that went to sleep or did not come back, strangers, stopping it half-way. No filter is made |
| `test_trial.py` | unit | the trial run: false alarms, load and memory are counted right, no address in the report, Windows Firewall left alone, one question from Windows, starting and stopping |
| `test_reliability.py` | unit | faults that show only over time: repeated or silenced alerts, a clock set back, a look at the PC that never ends, a rule scan that fails, a flood that hides a slow scan |
| `test_trust_unknown.py` | unit | nothing is blocked, and the trusted list not overwritten, while it cannot be read |
| `test_no_command_prompt.py` | unit | no program of ours, nor pip in setup, starts `cmd.exe` to learn which Windows this is; `ci_install.ps1` tries it with a planted command |
| `test_rights_openssl.py`, `test_rights_windows_folders.py` | unit | variables and folders an ordinary program can choose do not load code into, or fool, what runs elevated |
| `test_rights_zerotier_token.py`, `test_rights_openvpn_links.py`, `test_rights_history_copy.py`, `test_rights_uninstall.py` | unit + PowerShell | ZeroTier's token goes only to ZeroTier; links are not followed; setup copies only alerts, and says what removing leaves behind |
| `test_challenge_deadline.py`, `test_key_race.py`, `test_slow_firewall_list.py` | unit, real sockets | a program on the port that never finishes its answer; two dashboards starting at once; a slow list of block rules |
| `test_pages_say_what_they_know.py` | unit + a real browser | no all-clear, "live" or "local only" about something that was not read |
| `test_docs.py`, `test_pins.py` | unit | commands in the documents work as typed; every pinned package exists for every supported Python; a tag is tested once, no release run is stopped, every job has a time limit; no program file is left out of the type check or the coverage |
| `test_check_pins.py` | unit | the weekly look for security fixes of the pinned parts (`tools/check_pins.py`), with invented answers: what could not be found out is never "fine" |
| `test_respond.py` | unit | the AI firewall: who is never blocked, the three modes, limits, unclear or late answers, prompt injection from finding to block, and the check for a firewall underneath |
| `test_wfp.py` | unit | temporary blocks, against a stand-in for Windows' filtering library: scope, deadlines, failures, a restart of the service. With administrator rights, one real filter for a documentation address. `live_block.py` tries one real block by hand; it is not part of the suite |
| `test_core.py`, `test_core_edges.py`, `test_poller.py` | unit | state files, the PowerShell bridge, every way the collector can fail, the background loop |
| `test_faults.py` | unit | the program's own faults are written down by kind and line, never with what they held, in a small file |
| `test_web.py`, `test_web_plumbing.py` | unit | the access key, host and origin checks, security headers |
| `test_every_route.py` | unit | who may use each address of both dashboards. The addresses come from the programs, so a new one fails until somebody writes down who may use it. A page of another site is refused at each, nobody else is told that they may ask, and looking at a page changes no choice, block, question or file. Run it as a program to see the table |
| `test_own_name_only.py` | unit, real sockets + integration | every other name than their own is refused by the real server, however it is spelt, also for the sign-in and the style sheet; each dashboard listens on one port of this PC and nothing else; the two helpers listen on nothing, and ask who answers before every message |
| `test_failures.py` | unit | what happens when something fails: no all-clear after a failed check, Stop with a full disk, a PC that slept, blocks Windows will not lift, no PowerShell, a clock set back, a silent AI, thousands of connections |
| `test_first_look.py` | integration | both pages in a real browser after a first look that failed: nothing is claimed that nobody checked |
| `test_helper_key.py` | unit | the AI helper's own key: every route of the dashboard is tried with it, and all but eight refuse it |
| `test_web_signin.py` | unit | signing in without sending the key: the `/hello` proof, one-time tickets (wrong port, expired, replayed, altered), the session cookie |
| `test_web_server.py` | unit, real sockets | the real server on a socket nothing else can share; idle connections; a stand-in program on the port (`stand_in.py`) that is asked to prove itself and is sent nothing |
| `test_handshake_scripts.py` | Windows | `launch.ps1` and `restart.ps1` run their own check against the stand-in: a right answer is accepted, a wrong one refused, and the key never sent |
| `test_sentinel_app.py`, `test_sessions.py` | unit | both dashboards' APIs and start-up paths |
| `test_redact.py`, `test_redact_edges.py` | unit | nothing identifying reaches the AI advisor, including planted canary values; what looks like an address or an id stops the sending; lists cut short are said; a name cannot pass for the AI's words |
| `test_advisor.py` | unit + real child process | advisor configuration, providers (including Codex), the check-in loop: questions about one finding with the rest as context, reviews, switching to a built-in setup by name only, errors reported to the page; the AI that stands in for Ollama: only one chosen beforehand, when it is asked and when not, the pause after Ollama did not answer in time, and what the page is told |
| `test_claude_api.py` | unit + a pretend service on this PC | the Claude API: the spending limit over 24 hours and 31 days, across restarts and at the same moment; every kind of failure; which model is asked; the stand-in; and that the key appears in nothing written, shown or stored. No test reaches the real service |
| `test_ai_questions.py` | unit | the dashboard side of "Ask AI": only findings on the page, no question asked twice, a bounded list, plain bounded answers, only built-in setups can be chosen, which AI may stand in for which, other sites and callers without the key refused |
| `test_first_use.py` | unit | what somebody meets first: what each AI still needs, the Test button (one fixed sentence, once, its result kept), "no AI" as a choice, the fixed questions, hiding a sign-in of one's own until it happens again and never one that is newer than the page, notifications on and off, the router and DNS refused as a block, commands that are right for the installer and the zip |
| `test_clamav_scan.py` | unit | the antivirus scan of a release, with ClamAV made up: a file found, skipped, too large or not read stops the release or the new pattern list, and so does a scanner that notices nothing |
| `test_remote.py` | unit + Windows | programs that let somebody else in, with a pretend Windows: known when renamed, told once in plain words, closed on a click only and kept closed, a second yes when somebody may be connected through it, an undo in the middle of closing, a program that only has the name left alone, a damaged or full disk; Windows' own `ping` plays one that is really closed |
| `test_arrivals.py` | unit | alerts for who comes in between two checks: told once, without waiting for a check; a scan and a flood as a few lines; a port scan made of short visits, and what only looks like one; a program that the internet reaches, told once; UDP with its doubt and never blocked; a limit on notifications that keeps nothing quiet; what the page says when Windows gives no events |
| `test_lists.py` | unit, on a clock the test moves | the threat lists: both formats, every entry that spoils a list, when a download is due and when not, the old list that stays, what is kept of a connection with a listed address |
| `test_lists_hostile.py` | unit, with made-up servers on this PC only | what a hostile list, server or a stolen key for the lists can try: redirects, endless and cut answers, a server that cannot prove who it is, false entries, words for the page, weighing in on a question that can block |
| `test_lists_dashboard.py` | unit | the question and the answer, the third key and what it opens, a whole download from a pretend server, the finding |
| `test_page_lists.py` | browser | the question, the card and its buttons |
| `test_page_patterns.py` | browser | the card Detection patterns: no key and no button, Update now and what it says after, a refused file and a failed download, the daily check |
| `test_ed25519.py` | unit | the signature check: the vectors of RFC 8032, and every forged or malformed signature and key it must refuse |
| `test_ed25519_openssl.py` | unit | the same arithmetic against the OpenSSL that Python brings along, in both directions, and that nothing is taken which OpenSSL refuses |
| `test_patterns.py` | unit, on a clock the test moves, keys made for the test | the pattern database: the form and everything that spoils it, signature before reading, one purpose for each key, the switch to a new key, no older version after a restart or a lost file, the end date, the largest file, a fault in one entry, what matches and what never does |
| `test_patterns_dashboard.py` | unit | the card's requests and who may make them, a whole update from a pretend download, what a hostile hand-over tries, the finding and its limits, what an AI is told, no part in blocking |
| `test_patterns_database.py` | unit | the database in `patterns/`: it is the one that comes with the program, every entry has a reason, and the clean PC of the tests gets no alarm from it |
| `test_statefile.py` | unit, with a file that is really held | no file of the state folder that another program holds keeps the watch waiting; what was given up is not done later; nothing that watches opens its files in another way |
| `test_sign_patterns.py` | unit, in a folder of the test, with Windows' own lock | `tools/sign_patterns.py`: no key inside the repository, the locked key file, the copy and its passphrase, no secret ever printed, the reserve key that only puts a new key in, new patterns only after a click and what the window says, a fresh date only for patterns that did not change by a byte, the numbers, the log, the steps of docs/patterns.md word for word |
| `test_pattern_round.py` | unit, on real git repositories, with sources that are played | `tools/pattern_round.py`: which new pattern is doubted and why, a day without a good one, a batch that waits for its signature, and a whole round with the way back, up to a PC that takes it |
| `test_patterns_only.py` | unit, on real git repositories | `tools/patterns_only.py` and the workflow: a push gets the short way only if it changes the pattern database alone, on a commit that passed its tests; what is wrong with a signature, number, date or record is said |
| `test_owner_window.py` | windows off the screen, only on Windows | `tools/owner_window.py`: a yes only after the end was in view, every other way out is a no, a secret is shown once and asked for again |
| `test_check_after.py` | unit, on a clock the test moves | the pause after each check: only the offered values, a damaged setting is 20 seconds, it counts at once, two checks never overlap, the page shows what was measured, and nothing is counted in checks that should be counted in time |
| `test_unnoticed.py` | unit | places that could be broken on purpose without any test failing, see below: whose case a click closes, which limits outlast a restart, when a failed change counts as failed, what is held back from an AI |
| `test_rules_for_a_service.py` | unit + PowerShell on made-up rules | a rule for one Windows service is not open to everybody, on the page, in the check and in `harden.ps1`; what `harden.ps1` closes its undo puts back; services that cannot be read change nothing; Windows' own Core Networking rules are never chosen; short paths are compared in full |
| `test_page_clicks.py` | integration, real browser | a real mouse on the real page (`real_mouse.py`): a second click never lands on the next threat, a click as the page moves presses nothing whoever moved it, a change elsewhere swallows no click, alerts stand above the AI cards, lifting everything takes two clicks, a page without its program says so and so does every click, nothing is drawn again while nothing changes, nothing is cut off or squeezed on a narrow screen, an address of a trusted account claimed and given back, a test of a block stopped |
| `test_page_buttons.py` | integration, real browser | what the other browser tests leave out: every button that changes something on either page, what it says when it is refused or fails, a list still being read, a held-down key, the mode in use, a sign-in that has ended, thousands of rows on the sessions page |
| `test_page_faults.py` | integration, real browser | what both pages do when something fails: a card that cannot be drawn takes no finding with it, an old answer never replaces a newer one, a slow or faulty program is not called gone; and while nothing happens: text stays selected, a screen reader hears nothing, a page that nobody sees has no rules read |
| `test_page_signin.py` | integration, real browser | what a signed-in window gives away to a program on another port of this PC: nothing that opens a dashboard; what a signed-out one says, how seldom it asks again, and its button |
| `test_window.py` | unit, some on Windows only | one window for each dashboard: which windows on the screen count and which never do, what the shortcut and an update do with them, two clicks at once. The windows are made up (`pretend_windows.py`), or made by the test on a desktop that nobody sees |
| `test_alive.py` | unit, on Windows with real child processes | the sign of life, and the guard that starts FirewallMate again: ended, standing still, stopped on purpose, a second copy, a key that others cannot change |
| `test_about_itself.py` | unit | what FirewallMate says about itself: that it did not watch, that another program answers in its place, that others can change its files; also with notifications off |
| `test_confirm.py` | unit | the window "Was that you?": what it says, that only a yes counts, each change that asks and what is written down; the real window is never shown |
| `test_who_listens.py` | unit, on Windows with real listeners | whose program answers at the port of a dashboard, and that no other's page is opened |
| `test_not_seeing.py` | unit | what used to be missed, or seen and not said: shared network cards, half-closed connections, one lost sense, muted notifications, a flood that pushes alerts out |
| `test_outside_reviews.py`, `ps/harden_choice.ps1` | unit + Windows | faults found by outside reviews: which rules `harden.ps1` picks, short file names, an unsure answer, older history, addresses hidden from the AI |
| `test_second_look.py`, `ps/no_events.ps1` | unit + Windows | faults found in the repairs themselves: an empty log on a Windows in another language, a finding that gets worse, going blind twice, an answer that is not plainly sure |
| `test_detection_gaps.py` | unit | ways past the watch: a neighbour with this PC's own link-local address, guesses passed on by a relay, a sender that picks its port, floods of the connection list, events Windows dropped, busy and damaged files, scans while learning, OpenVPN settings on a command line |
| `test_blocks_and_switches.py` | unit + Windows | when a block or a switched rule stops being what it was: the address became the router or was trusted, a policy ignores local rules, a rule changed in any part while it was off. The real switching script runs, against stand-ins for Windows' firewall |
| `test_when_refused.py` | unit | Windows, the disk or the network says no at a bad moment: the spending record, the switch away from Automatic, permissions that cannot be read, a full block-test page |
| `test_undo_records.py`, `ps/harden_log.ps1` | unit + Windows | what is needed to undo a change is written before the change, and never lost when it is damaged or the disk is full |
| `test_ai_tools_limits.py` | unit | how the AI programs are started: their own tools off, no keys from the environment, Gemini CLI refused |
| `test_rights_keys_and_desktop.py` | unit + PowerShell | keys are renewed for another account, and nothing on a desktop an ordinary program controls is deleted or written with administrator rights |
| `test_demo.py` | unit | the demo server (`demo.py`): its invented data raises the findings it is meant to show, uses only reserved addresses, and its stand-ins keep the dashboards away from the machine |
| `test_install_steps.py` | unit, some on Windows only | what the installer's own Python does: folder rights, scheduled tasks, taking over from ZeroTier Sentinel, an interrupted copy, removal. Nothing on the machine is changed |
| `test_installer.py` | unit | what goes into the one-file installer, its fixed downloads, that it is built only from what was tested, that it starts nothing but its own Python, and the program behind the shortcuts |
| `ci_installer.ps1` | a throwaway machine only | the built installer for real: over 1.5.0, 1.6.0, 2.0.0, 2.0.1, 2.1.0, 2.1.1, 2.2.0 and 2.3.0, an update, one that is cut off, one that finds a file in use, one of a program that others can change, block rules as 2.2.0 and 2.3.0 make them, the way back, removal, planted files |
| `test_powershell.py` | Windows | every script parses; the installer's permission code on a real folder; when the scripts do not ask for administrator rights; the real collector's output |
| `test_integration.py` | Windows, end to end | both dashboards started as real processes, reached over real HTTP, rendered in a real browser |
| `test_integration_update.py` | Windows, end to end | FirewallMate as a started process on a folder as 2.0.0, 2.1.0, 2.1.1 or 2.3.0 left it: nothing is lost, nothing is switched on. State files that are damaged, empty or held by another program; the pause between checks; ended in the middle of a write or of a check |
| `test_integration_actions.py` | Windows, end to end | a block from the finding to the firewall, the history and the page; what Windows refuses; every address that changes something with every wrong key; what an AI is sent, bad answers and the spending limit, with a stand-in for the Claude API; alerts between two checks; remote-control programs |

The tests marked `integration` start real processes: the dashboards on spare
ports, the collector, and a headless Edge, Chrome or Brave. They are skipped
automatically on anything that is not Windows, and the browser tests are
skipped if no such browser is installed.

`tests/ps/` holds small PowerShell helpers. `Import-Functions.ps1` lifts named
functions out of `setup.ps1`, `launch.ps1` and `restart.ps1` so they can be
tested without running the installer. `pretend_blocks.py`, `pretend_windows.py`, `stand_in.py` and
`real_mouse.py` are stand-ins and helpers, not tests.

In `test_integration_update.py` and `test_integration_actions.py` the program is the
real one, but Windows is not: `staged_app.py` starts it with stand-ins for PowerShell,
the filters, the running programs and the connection events, and refuses anything that
gets past them. The program itself has no switch for this. So they show what
FirewallMate asks Windows to do, not that Windows does it. `state_2_0_0.json`,
`state_2_1_0.json` and `state_2_1_1.json` are what those versions themselves wrote, by `make_state.py`, on invented
data. Each release adds its own.

## How much is noticed

A missed attack is worse here than a false alarm with an explanation. So whoever makes
false alarms fewer sees at once what it costs:

```powershell
.venv\Scripts\python.exe tests\test_recall.py        # one line: how many cases are flagged, how many false alarms
```

A new way in that is found goes into `recall_cases.py` as a case, with the severity it ought
to have. If it is not noticed yet, it goes on the list `MISSED` there with the reason. Once it
is noticed, the test asks for that line to be taken out. The cases begin where the collector
ends: what `collect.ps1` leaves out, or what Windows does not write down, is not measured.

## Broken on purpose

A test that cannot fail says nothing. So 947 places in the files that block, switch
rules, check who asks and prepare what an AI is sent (`block.py`, `wfp.py`,
`respond.py`, `firewall.py`, `web.py`, `redact.py`) were changed one at a time: a
condition dropped or turned round, a call left out, an error not raised. The tests
noticed 709. `test_unnoticed.py` was written for those of the other 238 that could
hurt somebody, and each of its checks was seen to fail on a broken copy. The rest have
no test, for these reasons:

- a value that is always there anyway has a spare one (`x or ""`), or a second check
  further on catches the same thing;
- a limit is reached one second or one row sooner;
- only the wording of an error from Windows changes, or a line in the program's own log;
- a wait, a flush to disk, or a lost race that no test can bring about dependably.

The other files were not tried in this way.

## Things worth knowing

- **Antivirus.** The collector reads the Security log and firewall rules from a
  hidden PowerShell process, which some behaviour-based antivirus products
  hold up or block when it runs from a folder they do not know. If the
  integration tests sit at "starting up" and time out, add an exception for
  your checkout folder.
- **Run as administrator or not.** Both work. Without administrator rights the
  collector cannot read the Security log or firewall rule details, and the
  tests check that it says so instead of reporting "nothing found". Run the
  suite from an elevated prompt as well to exercise the other half. The
  browser tests pass `--do-not-de-elevate`, because a browser started by an
  administrator otherwise hands over to an unelevated copy and prints nothing.
- **PowerShell 7.** The program runs its scripts with Windows PowerShell 5.1.
  A terminal or build server running PowerShell 7 hands down module folders
  that 5.1 cannot load from, which makes built-in commands such as `Get-Acl`
  fail. The program and the installer both drop those folders, and
  `test_powershell.py` recreates the situation to prove it.
- **Other platforms.** The program is Windows-only, but the rules, redaction
  and access checks are plain Python, and the suite runs on Linux with the
  Windows-only tests skipped.
- **Coverage.** `pytest --cov` fails below 97% (statement and branch); it is
  currently about 98%.
