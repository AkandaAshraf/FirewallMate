## Install

Download `ZeroTierSentinel-1.6.0.zip` below, unpack all of it and double-click
`Install.cmd`. You need Windows 10 or 11 and Python 3.10 or newer installed
**for all users**. To update from an earlier version, do the same; your alert
history, your "expected" VPNs, your AI settings and any rules you switched
off are kept. The zip holds the source files from this repository, nothing
compiled.

Check the download before installing:

```powershell
Get-FileHash ZeroTierSentinel-1.6.0.zip -Algorithm SHA256      # compare with the .sha256 file
gh attestation verify ZeroTierSentinel-1.6.0.zip --repo AkandaAshraf/ZeroTierSentinel
```

## Security: please update from 1.5.0 or earlier

In 1.5.0, a harmful program **already running under your account** could get
administrator rights through the dashboards, by setting a Windows variable
(`OPENSSL_CONF`) that Python's encryption library obeys. This was confirmed on
Windows for 1.5.0; earlier versions start Python the same way, so treat them as
affected. No way in was found from another machine or from a web page, and no
case of it being used is known. **Installing 1.6.0 closes it.**

A security audit found this and a number of smaller faults, also fixed here:

- ZeroTier's control token is sent only to the ZeroTier service itself.
- Links that lead out of the OpenVPN and old state folders are not followed.
- Removing everything now names what stays behind.
- The watch reports a look at your PC that hangs, and ends one that takes too
  long together with everything it started.
- Trusting one address no longer repeats all the other alerts, and setting the
  clock back no longer silences any.
- The page no longer says all is clear before it has looked, or that nothing is
  blocked when it could not read the rules.
- Looks at a PC with many PowerShell modules installed no longer lose time
  reading all of them, which could leave a program's state as *unknown*.

**If you trust an account,** open the **Trusted** card once after updating. It
lists where that account signed in from, addresses remembered by earlier
versions included. Press **This is mine** for the ones you know: only those are
safe from a temporary block. If you see one you do not know, somebody may have
the password. Change it.

## New in 1.6: an AI firewall, as a second layer

Sentinel now learns what is normal on your PC, points out what is not, and can
ask your AI what to do about a threat. The AI picks one of four words;
Sentinel's own rules decide what may happen, and by default you approve every
block. Blocks are temporary, and vanish when Sentinel stops. Keep a working
firewall underneath: this is a second layer, not a replacement.

The new **All connections** card shows every TCP and UDP connection, in and
out, as Windows reports it, grouped by program. Your AI marks each group safe,
unusual or suspicious, without being told any address. It gets the names of
your programs, and programs that end within moments show up as *unknown*.

**Test that blocks hold** shows, with your phone's help, whether a temporary
block really works beside the firewall you have. Automatic blocking is offered
only after that, and stays off until you choose it.

You can now also use the **Claude API with your own key**. This costs money on
your Claude Console account, so it is off until you store a key and choose it,
and Sentinel stops asking at $5 in 24 hours or $150 in 31 days (you can change
both). The key is encrypted by Windows for your account. The README says how to
set it up, and what the limits and the encryption do not protect against.

## New in 1.5: a full firewall check

The Firewall card now starts with a check of the whole firewall, one line per
question, and **Show rules** lists the rules behind an answer.

- **Who is really filtering.** An antivirus suite can take over the firewall.
  Windows Firewall then still says it is on, but applies none of its rules.
  The dashboard now notices, names the product, and no longer says that a
  port is blocked, or that Block or Switch off did something, when that is
  not so.
- **Is it on everywhere:** the Windows services it needs, all three kinds of
  network, and adapters it is switched off for.
- **What can be reached:** every TCP port a program listens on, with the reason.
- **Which rules let in too much:** sensitive ports open to anyone, rules with
  no program and no port, programs allowed on every port, programs any app
  could replace, and traffic tunnelled past a router. Also rules left behind
  by programs that are gone.

What could not be read is shown as *not known*, never as fine.

**Fixed:** with two or more rules switched off from the card, 1.4.0 and 1.4.1
could lose the list of them, so that they could no longer be switched back on
from the card. If that happened to you, the rules are still there, switched
off, in Windows Defender Firewall with Advanced Security.

## 1.4.1

Fixes to the Firewall card, from trying it on a real PC: rules a Windows
feature adds (dozens of copies of the same Internet Connection Sharing rule)
no longer fill the default view, since they cannot be switched from the card
anyway; and ping rules show just their protocol instead of a port Windows
reports for them ("ICMPv6 RPC"). Firewall address ranges are shown in their
short form (192.0.2.0/24).

## New in 1.4: the Firewall card

ZeroTier Sentinel is not a firewall, and does not try to be: Windows Firewall
is, and it stays in charge. What is new is a **Firewall** card at the bottom
of the dashboard that shows Windows Firewall's enabled inbound Allow rules,
the only things that let in a connection this PC did not ask for. For each
rule it says what it lets in, for which program, from where, and on which
kind of network. Rules a finding points at come first, next to that finding.

- **Switch off** any of them with two clicks (the first one asks). The rule is
  switched off, not deleted, and listed under **Switched off here** with a
  **switch on** button.
- The *Inbound allowed without a request* findings have a **Switch off this
  rule…** button that brings the rule up in the card, ready to confirm.
- By default the card shows the rules worth a look; **show every rule** and
  the search box find the rest.
- Some rules are shown but never switched from here: Windows' own Core
  Networking rules (the network needs them), rules set by Group Policy or
  device management, and rules a Windows feature adds while it runs.
- Only a rule switched off from the card can be switched back on from it,
  and only while it is unchanged. The record is kept in the state folder only
  administrators can write.
- Uninstalling never switches a rule on: it leaves them off and lists them.

Nothing is ever switched without a click, and outbound rules are never
touched.

## Known limits

The firewall check reads settings. It cannot try a port from outside: only
another device can prove that one is closed. It does not see the rules of
another firewall product, UDP ports, or Block rules.

Switching a rule was tried on a test rule on the build machines and in the
demo; the card reads this PC's own rules with administrator rights only, so
it is empty when a dashboard runs without them. The Codex AI setup has still
not been tried against a real Codex install. Connections
shorter than about 20 seconds, and UDP traffic in general, raise no alert; the
All connections card lists them. There, unasked UDP from port 443 can be shown
as outgoing. Blocks have not been tried from a phone or another PC by us yet:
the test on the dashboard does that for your own setup. The Claude API was
tried against a stand-in only, never the real service. The sentinel used about
2% of a 16-thread PC in a trial of five and a half hours. Python 3.15 has not
been tried on Windows.
Remote-control tools that connect outward (TeamViewer, AnyDesk and similar)
are not detected. The PC is watched only while you are signed in. See "Known
limits" in the README, and SECURITY.md for what the reviews could and could
not verify.
