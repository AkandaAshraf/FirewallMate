/* FirewallMate: dashboard controller. */
(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const REDUCED = window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  const esc = (s) =>
    String(s ?? "").replace(/[&<>"']/g, (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  // Until this PC was looked at once, an empty list says nothing, and 0 is no count.
  let looked = true;
  const none = (text, failed) => (failed ? "Not known: this list could not be made."
    : looked ? text : "Not known yet: this PC has not been looked at.");
  const count = (n) => (looked ? n : "–");

  const SEV_CHIP = { critical: "c-crit", warning: "c-warn", info: "c-info" };

  // Only findings that name a real remote party can be allowlisted. Exposure
  // and firewall notes describe this PC's own posture: there is nobody to trust.
  const TRUSTABLE = new Set(["zt-inbound", "inbound", "failed-logon", "remote-logon", "smb-session", "unusual", "listed", "zerotier"]);
  // A block stops what comes in. It would do nothing about a program here that calls out.
  const blockable = (e) => e.kind !== "listed" || (e.meta.direction === "in" && !e.meta.lifeline);
  // The chip shown where a Trust button would go. It has to track what the
  // finding actually says: "close the port" on a port the firewall already
  // blocks, or "at the keyboard" on a probe this PC aimed at itself, is the
  // dashboard contradicting its own detail line.
  const KIND_HINT = { exposure: "close the port", firewall: "turn it back on",
                      "failed-logon": "at the keyboard",
                      "inbound-rule": "see the Firewall card",
                      "other-vpn": "mark it expected below",
                      "vpn-server": "mark it expected below",
                      "vpn-config": "fix the config",
                      "vpn-unread": "check the config",
                      "remote-logon": "no source address",
                      "conn-flood": "find what is connecting",
                      "inbound": "find out what the program is",
                      "log-limit": "counts are low",
                      "audit-policy": "turn auditing on",
                      "port-proxy": "remove the forwarder",
                      "unusual": "find out what it is",
                      "remote-tool": "see the top of the page",
                      "listed": "find out what the program is",
                      "pattern": "find out what it is",
                      "zerotier": "look at your ZeroTier network",
                      "sentinel-blind": "restart the PC",
                      "not-watched": "think of what was started then",
                      "port-taken": "find out what the program is",
                      "no-key": "restart the PC",
                      "loose-files": "run the installer again",
                      "start-setting": "delete that variable",
                      "pressed": "think of what was started then",
                      "no-history": "is the disk full?",
                      "trust-unread": "restart the PC",
                      "choices-unread": "restart the PC",
                      "normal-unread": "restart the PC",
                      "response-unread": "restart the PC",
                      "response-lost": "choose the mode again",
                      "auto-lost": "test that blocks hold",
                      "no-notifications": "switch them on in Windows",
                      "ai-changed": "look at the card of the AI",
                      "ai-unread": "restart the PC" };

  function sideHint(e) {
    const m = e.meta || {};
    if (e.kind === "failed-logon") {
      if (m.origin === "self") return "this PC itself";
      if (m.origin === "program") return "a program on this PC";
      if (m.origin === "browser") return "a browser's own check";
      if (m.origin === "tunnel") return "a tunnel on this PC";
      if (m.origin === "unrecorded" || m.origin === "service") return "source not recorded";
      if (m.origin === "aggregate") return "many sources";
      return "at the keyboard";
    }
    if (e.kind === "log-limit" && m.which === "missed") return "find what signs in";
    if (e.kind === "inbound-rule") {
      return m.rules ? "one app each" : m.scoped && !m.newRule ? "only one app" : "see the Firewall card";
    }
    if (e.kind === "firewall") {
      if (m.problem === "other-product") return m.state === "on" ? "check it there" : "switch it on";
      if (m.problem === "service-stopped") return "start the service";
      if (m.problem === "allows-by-default") return "block by default";
    }
    if (e.kind === "exposure") {
      if (m.reachable === "blocked") return "firewall blocks it";
      if (m.reachable === "open") return "close the port";
      return "unconfirmed";
    }
    return KIND_HINT[e.kind] || "review";
  }

  /* ---------- drawing ---------- */
  // Every few seconds the whole page is worked out again. A part is put on the
  // screen only when it differs, so that selected text, the keyboard's place and
  // the button under the pointer stay where they are.
  const drawn = new WeakMap(), wired = new WeakSet();
  const marks = (el) => el.id ? `#${el.id}` : JSON.stringify({ ...el.dataset });
  // Where the keyboard is, to go back there after a redraw or a switched-off
  // button took it away: the same button, else its row, else its card. Never
  // another button, because the next Enter would press that one.
  const ROW = ".alert, .ai-row, .resp-row, .fw-item, .ai-bar, .row, li, tr";
  const CONTROL = "button, summary, select, input, a";
  function place(el) {
    const mark = marks(el), row = el.closest(ROW), host = el.parentElement.closest("[id]") || document.body;
    const at = row && host.contains(row) ? [...host.querySelectorAll(ROW)].indexOf(row) : -1;
    return () => {
      const now = document.activeElement;
      if (now && now !== document.body && now.isConnected && !now.disabled) return;     // it went on by itself
      const again = el.isConnected ? el : mark !== "{}" && [...host.querySelectorAll(CONTROL)].find((e) => marks(e) === mark);
      if (again && !again.disabled) { again.focus({ preventScroll: true }); return; }
      const near = (row && row.isConnected ? row : [...host.querySelectorAll(ROW)][at]) || host;
      if (!near.hasAttribute("tabindex")) near.tabIndex = -1;
      near.focus({ preventScroll: true });
    };
  }
  // Around everything a button does: it is off meanwhile, and the keyboard stays.
  const hold = (btn) => btn && document.activeElement === btn ? place(btn) : () => {};

  function draw(host, html) {
    if (drawn.get(host) === html) return;
    const active = document.activeElement;
    const back = active && active !== host && host.contains(active) ? place(active) : null;
    host.innerHTML = html;
    drawn.set(host, html);
    if (back) back();
  }
  // The same for a line of text: a screen reader reads out what is put in again, also when it is the same.
  const say = (id, text) => { if ($(id).textContent !== text) $(id).textContent = text; };
  // The new elements of a part, once each: what was not drawn again is wired already.
  const each = (host, sel) => [...host.querySelectorAll(sel)].filter((el) => !wired.has(el) && wired.add(el));

  // One part that cannot be drawn must not take the others with it, least of all
  // the findings. What stands there is then an old state, so it is named.
  const undrawn = new Set();
  function part(name, make, instead) {
    try {
      make();
      undrawn.delete(name);
    } catch (e) {
      console.error(`${name}:`, e);
      undrawn.add(name);
      if (instead) instead();
    }
    draw($("undrawn"), undrawn.size ? `<div class="banner err"><span class="banner-k">Not shown</span><span>
      Could not be drawn, and may be out of date or missing: <strong>${esc([...undrawn].join(", "))}</strong>.
      </span></div>` : "");
  }

  // A click that lands on a button that has just come to stand there was meant
  // for what stood there before: a second "No" must not dismiss the next threat.
  // So after every change of the page, whoever made it, the place of each button
  // is compared with where it was. The keyboard cannot miss (detail is 0), and
  // neither can what floats above the page.
  const SETTLE_MS = 500, SAME_PLACE = 6;
  let stood = new Map(), foldedAt = 0;      // what a button is -> where such buttons stand, and since when
  const naming = (b) => b.id || Object.keys(b.dataset).length ? marks(b) : b.textContent;
  function spot(el) {                       // on the page, whatever is scrolled
    let x = 0, y = 0;
    for (let at = el; at; at = at.offsetParent) { x += at.offsetLeft; y += at.offsetTop; }
    return { x, y };
  }
  const standing = (b, here) => (stood.get(naming(b)) || [])
    .find((p) => Math.abs(p.x - here.x) <= SAME_PLACE && Math.abs(p.y - here.y) <= SAME_PLACE);
  function settle() {
    const now = Date.now(), next = new Map();
    for (const b of document.querySelectorAll("button")) {
      if (!b.offsetParent) continue;
      const here = spot(b), what = naming(b);
      // what the owner folded open or shut moved because of that click
      const p = standing(b, here) || { ...here, since: now - foldedAt < 200 ? 0 : now };
      if (!next.has(what)) next.set(what, []);
      next.get(what).push(p);
    }
    stood = next;
  }
  new MutationObserver(settle).observe(document.body,
    { childList: true, subtree: true, characterData: true, attributes: true, attributeFilter: ["hidden", "class", "style", "open"] });
  window.addEventListener("resize", settle);
  settle();
  document.addEventListener("click", (e) => {
    if (e.target.closest("summary")) foldedAt = Date.now();
    const button = e.target.closest("button");
    if (!button || !e.isTrusted || !e.detail || button.closest(".mast, #notice")) return;
    const p = standing(button, spot(button));
    if (p && Date.now() - p.since < SETTLE_MS) {
      e.preventDefault();
      e.stopImmediatePropagation();
      notice("Nothing was done: the page moved just as you clicked. Look, and click again.");
    }
  }, true);

  // A key held down repeats, and would answer "are you sure?" by itself.
  document.addEventListener("keydown", (e) => {
    if (e.repeat && (e.key === "Enter" || e.key === " ") && e.target.closest("button")) e.preventDefault();
  }, true);

  // What came of a click, always in view, wherever the button was.
  let noticeTimer = null;
  function notice(message, good, label = "", go = null) {
    const box = $("notice");
    box.textContent = message;
    if (go) {                           // the button that does it all the same
      const all = document.createElement("button");
      all.className = "btn danger";
      all.textContent = label;
      all.addEventListener("click", go);
      box.append(" ", all);
    }
    box.className = good ? "is-good" : "";
    box.hidden = false;
    clearTimeout(noticeTimer);
    noticeTimer = setTimeout(() => { box.hidden = true; }, good ? 5000 : go ? 60000 : 15000);
  }

  // How long a question to the program may take. One that waits for ever holds a line that others need.
  const WAIT_MS = 20000;
  // And a change: the owner may have to answer a window first.
  const CHANGE_MS = 120000;
  let asksFirst = false;

  // Every change goes through here. The reply is always read, and a page that
  // has lost its program says so instead of pretending.
  async function post(url, body) {
    let res;
    $("notice").hidden = true;          // it spoke of the click before this one
    // The answer waits for the owner, in a window that can lie behind this one.
    const asks = asksFirst && setTimeout(() => notice("FirewallMate may be asking you in a window of its own, \"FirewallMate: was that you?\". Answer it there."), 1500);
    try {
      const resp = await signedIn.fetch(url, { method: "POST", headers: { "Content-Type": "application/json" },
                                      body: JSON.stringify(body || {}), signal: AbortSignal.timeout(CHANGE_MS) });
      if (resp.status === 401) {
        showLocked();
        res = { ok: false, error: "This window is signed out. Open FirewallMate with its shortcut on the desktop." };
      } else {
        res = await resp.json();
        if (!resp.ok) res.ok = false;
      }
    } catch {
      res = { ok: false, error: "FirewallMate did not answer, so it is not known whether this was done. Look again when the page is connected." };
    }
    if (asks) { clearTimeout(asks); $("notice").hidden = true; }
    if (!res.ok && !res.ask) notice(`${res.uncertain ? "" : "Not done: "}${res.error || "the request was refused"}`);
    return res;
  }

  /* ---------- schematic rail ---------- */
  function drawSchematic(state, noNets, noConns) {
    const host = $("schematic-canvas");
    const nets = state.zt.networks || [];
    const conns = state.ztConnections || [];

    if (!nets.length) {
      draw(host, `<div class="empty">${state.zt.installed === false
        ? "ZeroTier is not on this PC, and does not have to be. The other networks and every connection are watched as usual."
        : state.zt.stopped
        ? "ZeroTier is installed but switched off, so there is no ZeroTier network to watch. The other networks and every connection are watched as usual."
        : none("No ZeroTier networks joined.", noNets)}</div>`);
      $("schematic-legend").textContent = "";
      return;
    }

    // Group inbound peers per network, so each wire shows who is on it.
    const byNet = new Map(nets.map((n) => [n.nwid, []]));
    for (const c of conns) {
      const list = byNet.get(c.ztNwid);
      if (list && !list.some((x) => x.remote === c.remote)) list.push(c);
    }

    const W = 1000;
    const rowH = 62;
    const H = 26 + (nets.length - 1) * rowH + 32;   // last row's port label + breathing room
    const hubX = W - 132;          // "you" sit on the right; traffic flows inward
    const railX0 = 186;            // clear of the network-id column

    let svg = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="ZeroTier perimeter schematic" preserveAspectRatio="xMidYMid meet">`;
    svg += `<defs>
      <linearGradient id="wire" x1="0" x2="1">
        <stop offset="0%" stop-color="#1F2F3B"/><stop offset="100%" stop-color="#1B7C74"/>
      </linearGradient>
      <linearGradient id="wire-hot" x1="0" x2="1">
        <stop offset="0%" stop-color="#1F2F3B"/><stop offset="100%" stop-color="#FF4B5C"/>
      </linearGradient>
    </defs>`;

    nets.forEach((n, i) => {
      const y = 26 + i * rowH;
      const peers = byNet.get(n.nwid) || [];
      const hot = peers.some((p) => p.direction === "inbound" && isControl(p));
      const anyIn = peers.some((p) => p.direction === "inbound");
      const wire = anyIn ? (hot ? "url(#wire-hot)" : "url(#wire)") : "#1F2F3B";

      // network label
      svg += `<text x="0" y="${y + 4}" fill="#3FD3C6" font-family="Cascadia Mono, Consolas, monospace"
                font-size="12" font-weight="700" letter-spacing="1.2">${esc(n.nwid || "?")}</text>`;
      const nm = n.name || "";
      svg += `<text x="0" y="${y + 20}" fill="#748DA1" font-family="Segoe UI, sans-serif"
                font-size="10.5">${esc(nm.length > 22 ? nm.slice(0, 21) + "…" : nm)}</text>`;

      // the wire
      svg += `<line x1="${railX0}" y1="${y}" x2="${hubX}" y2="${y}" stroke="${wire}" stroke-width="1.5"/>`;

      if (!peers.length) {
        svg += `<text x="${railX0 + 12}" y="${y - 9}" fill="#748DA1"
                  font-family="Segoe UI, sans-serif" font-size="10.5">${noConns ? "not known: the connections could not be read" : "quiet: no inbound connections"}</text>`;
      }

      // peers as nodes on the wire, plus an inward pulse
      const span = hubX - railX0 - 40;
      peers.slice(0, 8).forEach((p, k) => {
        const px = railX0 + 26 + (peers.length === 1 ? span * 0.45 : (span * k) / Math.max(peers.length - 1, 1)) * 0.86;
        const isIn = p.direction === "inbound";
        const isHot = isIn && isControl(p);
        // warm = reaching in, cool = we opened it
        const col = isHot ? "#FF4B5C" : isIn ? "#FFB020" : "#3FD3C6";
        svg += `<circle cx="${px}" cy="${y}" r="${isIn ? 5 : 3.5}" fill="${col}" opacity="${isIn ? 0.9 : 0.55}"/>`;
        if (isIn) {
          svg += `<circle cx="${px}" cy="${y}" r="5" fill="none" stroke="${col}" stroke-width="1" opacity="0.4">`;
          svg += REDUCED ? `` : `<animate attributeName="r" values="5;13;5" dur="2.4s" repeatCount="indefinite"/>
                                <animate attributeName="opacity" values="0.5;0;0.5" dur="2.4s" repeatCount="indefinite"/>`;
          svg += `</circle>`;
        }
        svg += `<text x="${px}" y="${y - 13}" fill="${col}" text-anchor="middle"
                  font-family="Cascadia Mono, Consolas, monospace" font-size="10"
                  opacity="${isIn ? 1 : 0.7}">${esc(p.remote)}</text>`;
        svg += `<text x="${px}" y="${y + 21}" fill="#7B93A6" text-anchor="middle"
                  font-family="Cascadia Mono, Consolas, monospace" font-size="9.5"
                  opacity="${isIn ? 1 : 0.6}">${isIn ? ":" + esc(p.lport) : "out :" + esc(p.rport)}</text>`;

        if (!REDUCED) {
          // travel direction encodes who initiated: inbound flows toward THIS PC
          const from = isIn ? px : hubX;
          const to = isIn ? hubX : px;
          svg += `<circle r="${isIn ? 3 : 2}" fill="${col}" opacity="${isIn ? 1 : 0.6}">
                    <animateMotion dur="${isIn ? 1.9 : 2.8}s" repeatCount="indefinite"
                      path="M ${from} ${y} L ${to} ${y}"/>
                    <animate attributeName="opacity" values="0;1;1;0" dur="${isIn ? 1.9 : 2.8}s" repeatCount="indefinite"/>
                  </circle>`;
        }
      });

      if (peers.length > 8) {
        svg += `<text x="${hubX - 30}" y="${y - 11}" fill="#7B93A6" text-anchor="end"
                  font-family="Segoe UI, sans-serif" font-size="10">+${peers.length - 8} more</text>`;
      }
    });

    // the hub: this PC
    const midY = 26 + ((nets.length - 1) * rowH) / 2;
    const inbound = conns.filter((c) => c.direction === "inbound");
    const anyHot = inbound.some(isControl);
    const hubCol = anyHot ? "#FF4B5C" : inbound.length ? "#FFB020" : "#3FD3C6";
    svg += `<line x1="${hubX}" y1="26" x2="${hubX}" y2="${26 + (nets.length - 1) * rowH}"
              stroke="#30485B" stroke-width="1"/>`;
    svg += `<rect x="${hubX + 14}" y="${midY - 17}" width="106" height="34" rx="3"
              fill="#16222C" stroke="${hubCol}" stroke-width="1.5"/>`;
    svg += `<text x="${hubX + 67}" y="${midY + 4}" fill="${hubCol}" text-anchor="middle"
              font-family="Cascadia Mono, Consolas, monospace" font-size="11.5"
              font-weight="700" letter-spacing="1.4">THIS PC</text>`;
    svg += `</svg>`;

    draw(host, svg);
    $("schematic-legend").textContent = inbound.length
      ? `${inbound.length} reaching in · ${conns.length - inbound.length} outbound`
      : conns.length
        ? `nothing reaching in · ${conns.length} outbound`
        : noConns ? "not known" : "no traffic";
  }

  // Ports the backend treats as remote control or administration. The list
  // comes with every state reply (threat.py is the only place it is kept);
  // these are only what is shown before the first reply.
  let SENSITIVE = new Set([3389, 445, 139, 5985, 5986, 22, 5900, 1433, 3306, 5432, 6379, 27017]);
  // Such a service can use another port. The backend knows it by its program too.
  const isControl = (c) => c.control === true || SENSITIVE.has(c.lport);

  // Addresses the firewall is already blocking. Kept at module scope so an
  // alert can show "blocked" instead of offering the button a second time.
  let blockedIps = new Set();
  let trustedIps = new Set();
  let movedIps = new Set();           // addresses on ZeroTier with another device now: trust does not count there
  let blockProblem = "";        // why blocks may do nothing now, or ""

  /* ---------- alerts ---------- */
  /* ---------- the AI helper ---------- */
  // Questions asked on the page, by finding key, as the server last told us.
  let aiQuestions = new Map();
  const AI_LABEL = { agy: "Antigravity", claude: "Claude Code", "claude-api": "Claude API", codex: "Codex",
                     ollama: "Ollama", custom: "a custom setup" };
  const aiLabel = (p) => AI_LABEL[p] || "the AI";
  const aiBusy = (q) => q && (q.state === "waiting" || q.state === "working");

  // The answer is untrusted text from a model: esc() keeps it text.
  function aiBlock(q) {
    if (!q) return "";
    if (q.state === "waiting") {
      return `<div class="alert-ai"><span class="chip c-info">AI</span> waiting for the AI helper…</div>`;
    }
    if (q.state === "working") {
      return `<div class="alert-ai"><span class="chip c-info">AI</span> thinking about this finding…</div>`;
    }
    if (q.state === "failed") {
      return `<div class="alert-ai is-failed"><span class="chip c-warn">AI</span> could not answer: ${esc(q.error)}</div>`;
    }
    return `<div class="alert-ai"><span class="chip c-info">AI · ${esc(q.provider)} · ${esc(fmtWhen(q.answered))}</span>
      <div class="alert-ai-text">${esc(q.text)}</div>
      <div class="faint">${AI_CAN_BE_WRONG}</div></div>`;
  }

  const AI_CAN_BE_WRONG = "This is an AI's opinion, not a fact. It can be wrong: check it before you act on it.";

  function askButton(e) {
    if (!aiState.running || !aiState.enabled) return "";      // nobody to ask
    const q = aiQuestions.get(e.key);
    const label = aiBusy(q) ? "Asking…" : q ? "Ask again" : "Ask AI";
    return `<button class="btn" data-ask="${esc(e.key)}"${aiBusy(q) ? " disabled" : ""}
      title="Ask the AI what this means, with everything else on this page as context">${label}</button>`;
  }

  // Only in a trial run (tools/trial.py): the owner says which alerts were right.
  let trialMarks = null;
  function markButtons(e) {
    const mark = trialMarks[e.key];
    return [["right", "Right"], ["false", "False alarm"]].map(([word, label]) =>
      `<button class="btn${mark === word ? " is-on" : ""}" data-mark="${word}" data-mark-key="${esc(e.key)}"
        aria-pressed="${mark === word}">${label}</button>`).join("");
  }

  function renderTrial(t) {
    trialMarks = t ? t.marks || {} : null;
    $("trial-bar").hidden = !t;
    if (t) {
      $("trial-bar").textContent = `Trial copy, beside your installed one. Measured for ${t.hours} hours so far. ` +
        "Mark each alert Right or False alarm. It shows no Windows notifications and leaves Windows Firewall's rules " +
        "alone. To stop it and see the numbers, run: Trial.cmd --stop";
    }
  }

  function renderAlerts(events, checked, unsure, leftOut, starting) {
    const host = $("alerts");
    if (!events.length) {
      draw(host, `<div class="card"><div class="empty">${checked && unsure
        ? "Nothing was found in what could be read. That is not an all-clear: see above for what could not be checked."
        : checked
        ? "No alert right now. FirewallMate keeps watching. Verdicts on single connections are in the card All " +
          "connections."
        : starting
        ? "This PC has not been checked yet. The first look can take a minute or two."
        : "The first look at this PC failed, so nothing is known about it yet. FirewallMate keeps trying."}</div></div>`);
      return;
    }
    draw(host, events.map((e) => `
      <article class="alert sev-${esc(e.severity)}">
        <div class="alert-bar"></div>
        <div class="alert-main">
          <div class="alert-title">
            ${esc(e.title)}
            <span class="chip ${SEV_CHIP[e.severity] || ""}">${esc(e.severity)}</span>
            <span class="chip">${esc(e.kind)}</span>
          </div>
          <div class="alert-detail">${esc(e.detail)}</div>
          ${aiBlock(aiQuestions.get(e.key))}
        </div>
        <div class="alert-side">
          ${TRUSTABLE.has(e.kind) && e.source
            ? `${trustedIps.has(e.source) ? (movedIps.has(e.source)
                 ? `<span class="chip c-warn" title="Another ZeroTier device has this address now">trust is on hold</span>`
                 : `<span class="chip c-good">trusted</span>`) : `<button class="btn" data-trust="${esc(e.source)}"
                 title="${e.kind === "listed" ? "Only if you know whose address this is: it is on a threat list. Once trusted it raises no alert any more, also when it connects to this PC, and the AI firewall never blocks it. " : ""}Undo it in the Trusted card. This opens nothing in the firewall.">${
                 e.kind === "listed" ? "I know this address: stop alerts from" : "Trust: stop alerts from"} ${esc(e.source)}</button>`}
               ${!blockable(e) ? "" : blockedIps.has(e.source)
                 ? (blockProblem ? `<span class="chip c-warn" title="${esc(blockProblem)}">block saved, not known to work</span>`
                                 : `<span class="chip c-good">block rule is on until you undo it</span>`)
                 : `<button class="btn danger" data-block="${esc(e.source)}"
                      data-reason="${esc(e.title)}" title="While Windows Firewall is in charge and switched on, this stops everything that comes in from this address, on every network, until you undo it in the Blocked card. Several people or devices can share one address."
                      >Block ${esc(e.source)} until I undo it</button>`}`
            : `<span class="chip">${esc(sideHint(e))}</span>`}
          ${e.kind === "inbound-rule" && e.meta && e.meta.name
            ? `<button class="btn" data-fw-find="${esc(e.meta.name)}"
                 data-fw-label="${esc(e.meta.rule || "")}">Switch off this rule…</button>` : ""}
          ${e.kind === "zerotier" && e.meta.trusted && e.meta.device ? mineButton(e.source, e.meta) : ""}
          ${e.hideable ? `<button class="btn" data-hide="${esc(e.key)}" data-as="${esc(e.hideAs)}"
                 title="Takes it off this page and does nothing else: the address is not trusted, and the AI firewall goes on judging it, so Automatic may still block it. It comes back if it happens again. The history keeps it.">This was me, hide it</button>` : ""}
          ${e.key ? askButton(e) : ""}
          ${trialMarks && e.key ? markButtons(e) : ""}
        </div>
      </article>`).join("") + (leftOut ? `<div class="card"><div class="empty">${leftOut} more findings are not shown here.
        The most serious ones are above.</div></div>` : ""));

    each(host, "[data-trust]").forEach((b) =>
      b.addEventListener("click", () => trust("ips", b.dataset.trust)));
    each(host, "[data-block]").forEach((b) =>
      b.addEventListener("click", () => setBlock(b.dataset.block, "block", b.dataset.reason, b)));
    wireMine(host);
    each(host, "[data-mark]").forEach((b) => b.addEventListener("click", () =>
      respondTo({ key: b.dataset.markKey, mark: b.dataset.mark }, b, "/api/trial/mark")));
    each(host, "[data-hide]").forEach((b) => b.addEventListener("click", () =>
      respondTo({ key: b.dataset.hide, hide: true, as: b.dataset.as }, b, "/api/hide", "Hidden. It comes back if it happens again. The address is not trusted.")));
    each(host, "[data-ask]").forEach((b) =>
      b.addEventListener("click", () => askAI(b.dataset.ask, b)));
    each(host, "[data-fw-find]").forEach((b) =>
      b.addEventListener("click", () => fwFind(b.dataset.fwFind, b.dataset.fwLabel)));
  }

  // For a trusted address where another ZeroTier device is now. It says which one, so that a click counts for that one only.
  const mineButton = (ip, m) => `<button class="btn" data-mine="${esc(ip)}" data-nwid="${esc(m.nwid)}" data-device="${esc(m.device)}"
    title="Only if you know why the device changed: trust counts for this address again.">The new device is mine</button>`;
  const wireMine = (host) => each(host, "[data-mine]").forEach((b) => b.addEventListener("click", () =>
    respondTo({ ip: b.dataset.mine, nwid: b.dataset.nwid, device: b.dataset.device }, b, "/api/zerotier/mine",
      `Trusted again: ${b.dataset.mine}. Its alerts go at the next look.`)));

  // Instead of what stood there, which may have been an all-clear.
  function renderTitles(events) {
    draw($("alerts"), `<div class="card"><div class="empty">What was found could not be shown in full:
      ${[].concat(events || []).map((e) => `<br>${esc(e && e.severity)}: ${esc(e && e.title)}`).join("") || "it is not known what."}</div></div>`);
  }

  /* ---------- the firewall card ---------- */
  // The last reply from /api/firewall, and the rule whose "Switch off" was
  // clicked once and is waiting for the second click that confirms it.
  let fwData = null;
  let fwArmed = null;
  let fwSwitching = false;
  const FW_ARM_MS = 6000;
  // A second click this soon after the first is one double-click, not a
  // decision: it does not confirm.
  const FW_SETTLE_MS = 400;

  // What the card shows unless asked for everything: rules a finding points
  // at, and rules that let traffic in on public networks (where ZeroTier is)
  // without naming a program and that can be switched from here. Windows
  // features add dozens of copies of rules nobody can switch off here.
  const fwWorthALook = (r) => r.concerns.length ||
    (r.known && r.switchable && r.onPublic && !r.program && !r.owned && !r.service);
  const fwIsArmed = (name) => fwArmed && fwArmed.name === name && Date.now() < fwArmed.until;

  // The full check: one line per question. "Show rules" lists that answer's
  // rules in the table below, until the search box or another answer is used.
  let fwOnly = null;
  let fwAgain = null;
  const FW_STATE = { ok: ["c-good", "fine"], note: ["c-info", "note"], warn: ["c-warn", "look"],
                     bad: ["c-crit", "problem"], unknown: ["", "not known"] };
  const FW_PORT = { open: "open", blocked: "blocked", unknown: "not certain" };

  function renderFwCheck(check) {
    const host = $("fw-check");
    if (!check) { draw(host, ""); return; }
    const details = host.querySelector("details");
    const open = details && details.open;
    const chip = (s) => {
      const [cls, word] = FW_STATE[s] || FW_STATE.unknown;
      return `<span class="chip ${cls}">${word}</span>`;
    };
    const portClass = (l) => l.status === "blocked" ? "c-good"
      : l.status === "open" ? (l.sensitive && !l.limited ? "c-crit" : "c-warn") : "";
    draw(host, `<div class="fw-verdict">${chip(check.state)} ${esc(check.headline)}</div>` +
      check.items.map((i) => `<div class="fw-item" data-fw-item="${esc(i.id)}">
        <span>${chip(i.state)}</span>
        <span>${esc(i.title)}${i.detail ? `<div class="fw-item-detail">${esc(i.detail)}</div>` : ""}</span>
        <span>${i.rules && i.rules.length ? `<button class="btn" data-fw-show="${esc(i.id)}">${
          fwOnly === i.id ? "Show all" : "Show rules"}</button>` : ""}</span>
      </div>`).join("") +
      (check.listeners.length ? `<details class="fw-ports"${open ? " open" : ""}>
        <summary>Ports programs listen on (${esc(check.listenersTotal)})</summary><ul>${
          check.listeners.map((l) => `<li><span class="chip ${portClass(l)}">${l.limited ? "limited" : FW_PORT[l.status] || "not certain"}</span>
            ${esc(l.port)}${l.service ? ` usually ${esc(l.service)}` : ""}${l.proc ? ` · ${esc(l.proc)}` : ""}
            <span class="faint">${esc(l.why)}</span></li>`).join("")}</ul></details>` : ""));
    each(host, "[data-fw-show]").forEach((b) => b.addEventListener("click", () => {
      fwOnly = fwOnly === b.dataset.fwShow ? null : b.dataset.fwShow;
      $("fw-search").value = "";
      renderFirewall();
      if (fwOnly) $("fw-rows").scrollIntoView({ behavior: REDUCED ? "auto" : "smooth", block: "nearest" });
    }));
  }

  function renderFirewall() {
    const d = fwData;
    if (!d) return;
    const only = fwOnly && d.check && d.check.items.find((i) => i.id === fwOnly);
    const names = only && only.rules && only.rules.length ? new Set(only.rules) : null;
    if (!names) fwOnly = null;      // its last rule was switched off: show the usual list again
    renderFwCheck(d.check);
    const status = $("fw-status");
    status.className = "fw-status" + (d.error || d.recordError ? " is-err" : "");
    status.textContent = d.error
      ? `Could not read the rules: ${d.error}${
          d.readAt ? ` (showing the list read at ${new Date(d.readAt * 1000).toLocaleString()})` : ""}`
      : d.recordError ? d.recordError
      : d.readAt ? `Read at ${new Date(d.readAt * 1000).toLocaleTimeString()}`
      : d.busy ? "Reading the rules…" : "";

    const q = $("fw-search").value.trim().toLowerCase();
    const every = $("fw-all").checked;
    const shown = d.rules.filter((r) => names ? names.has(r.name) : q
      ? [r.displayName, r.name, r.group, r.lets, r.programPath, r.service, r.from, r.profiles.join(" "), r.concerns.join(" ")]
          .join(" ").toLowerCase().includes(q)
      : every || fwWorthALook(r));
    $("fw-count").textContent = d.rules.length
      ? `${shown.length} of ${d.rules.length} rule${d.rules.length === 1 ? "" : "s"}` : "";

    const action = (r) => {
      if (!r.switchable) return `<span class="fw-fixed">${esc(r.fixed)}</span>`;
      const armed = fwIsArmed(r.name);
      return `<button class="btn danger" data-fw-off="${esc(r.name)}"${fwSwitching ? " disabled" : ""}
        aria-label="${armed ? "Click again to switch off" : "Switch off"} ${esc(r.displayName)}">${armed ? "Click again to switch off" : "Switch off"}</button>`;
    };
    draw($("fw-rows"), shown.length ? shown.map((r) => `
      <tr>
        <td class="fw-name">${esc(r.displayName)}
          ${r.group ? `<span class="fw-group">${esc(r.group)}</span>` : ""}
          ${r.concerns.map((c) => `<span class="fw-why">⚠ ${esc(c)}</span>`).join("")}</td>
        <td>${esc(r.lets)}${r.open ? ` <span class="chip c-warn">to anything listening</span>` : ""}</td>
        <td title="${esc(r.programPath)}">${r.program ? esc(r.program)
          : r.service ? `<span class="dim">one Windows service</span>`
          : r.owned ? `<span class="dim">one app only</span>` : `<span class="dim">any program</span>`}${r.service ? ` <span class="fw-group">service ${esc(r.service)}</span>` : ""}</td>
        <td>${esc(r.from)}</td>
        <td>${r.profiles.map((p) =>
          `<span class="chip ${/^(public|any)$/i.test(p) ? "c-zt" : ""}">${esc(p)}</span>`).join(" ")}</td>
        <td>${action(r)}</td>
      </tr>`).join("")
      : `<tr><td colspan="6" class="empty">${q ? "No rule matches that search."
          : d.rules.length ? `No rule that can be switched off here is known to let traffic in on public networks
             without naming a program, an app or a service.
             Tick “show every rule” to see all ${d.rules.length}.`
          : d.error ? "" : "No inbound Allow rule is switched on."}</td></tr>`);

    draw($("fw-off"), d.off.length
      ? `<div class="fw-off"><span class="eyebrow">Switched off here</span>${d.off.map((o) => o.canSwitchOn
          ? `<span class="chip">${esc(o.displayName)}
               <button class="btn chip-x" data-fw-on="${esc(o.name)}"${fwSwitching ? " disabled" : ""}
                 aria-label="Switch ${esc(o.displayName)} back on${o.reach ? `, ${esc(o.reach)}` : ""}">switch on</button></span>
             ${o.reach ? `<span class="fw-off-note">${esc(o.reach)}</span>` : ""}`
          : `<span class="chip" title="${esc(o.note)}">${esc(o.displayName)}</span>
             <span class="fw-off-note">${esc(o.note)}</span>`).join("")}</div>`
      : "");

    each($("fw-rows"), "[data-fw-off]").forEach((b) =>
      b.addEventListener("click", () => {
        const name = b.dataset.fwOff;
        if (fwIsArmed(name)) {
          if (Date.now() - fwArmed.at >= FW_SETTLE_MS) fwSwitch(name, "off", b);
          return;
        }
        fwArmed = { name, at: Date.now(), until: Date.now() + FW_ARM_MS };
        renderFirewall();
        setTimeout(renderFirewall, FW_ARM_MS + 100);
      }));
    each($("fw-off"), "[data-fw-on]").forEach((b) =>
      b.addEventListener("click", () => fwSwitch(b.dataset.fwOn, "on", b)));
  }

  // Each reading keeps Windows busy for a while, so none for a page that nobody sees.
  const fwKeep = () => { if (signedIn.due() && !document.hidden) fwLoad(false); };

  async function fwLoad(fresh) {
    try {
      const resp = await signedIn.fetch("/api/firewall" + (fresh ? "?fresh=1" : ""),
        { cache: "no-store", signal: AbortSignal.timeout(WAIT_MS) });
      if (resp.status === 401 || resp.status === 403) { showLocked(); return; }
      if (!resp.ok) throw new Error("no answer");
      fwData = await resp.json();
    } catch (e) {
      // Reading them all can take longer than a request may. It goes on without us, so ask again for the result.
      const slow = e.name === "TimeoutError";
      if (fresh) {
        notice(slow ? "The rules are still being read. The list changes when that is done."
          : "The rules were not read again: FirewallMate did not answer. The list below is the old one.", slow);
      }
      if (!fwData) {                    // an empty card looks like one without a fault
        $("fw-status").className = "fw-status" + (slow ? "" : " is-err");
        $("fw-status").textContent = slow ? "The rules are still being read."
          : "The rules could not be read yet: FirewallMate did not answer. It is asked again.";
      }
      if (slow || !fwData) {
        clearTimeout(fwAgain);
        fwAgain = setTimeout(fwKeep, 3000);
      }
      return;
    }
    if (fresh) {
      if (fwData.error) notice(`The rules were not read again: ${fwData.error}`);
      else if (fwData.busy) notice("The rules are being read already. The list changes when that is done.", true);
      else notice(`The list is up to date: read at ${new Date(fwData.readAt * 1000).toLocaleTimeString()}.`, true);
    }
    part("Firewall", renderFirewall);
    // the rules are being read for someone else, or their programs are still
    // being looked at: ask again shortly
    clearTimeout(fwAgain);
    if (fwData.busy || fwData.checking) fwAgain = setTimeout(fwKeep, 3000);
  }

  async function fwSwitch(name, action, btn) {
    if (fwSwitching) return;
    const back = hold(btn), label = btn && btn.textContent;
    fwArmed = null;
    fwSwitching = true;
    if (btn) { btn.disabled = true; btn.textContent = action === "off" ? "Switching off…" : "…"; }
    try {
      const res = await post("/api/firewall", { action, name });
      if (res.ok && Array.isArray(res.rules)) {
        fwData = res;
        if (res.warning) notice(`Saved, but it may do nothing: ${res.warning}`);
        else notice(action === "off" ? "Switched off." : "Switched on again.", true);
      }
      else await fwLoad(false);
    } finally {
      fwSwitching = false;
      if (btn) { btn.disabled = false; btn.textContent = label; }       // it is only drawn again where something changed
      renderFirewall();
      back();
    }
  }

  // From a finding: show that rule in the card, ready for its confirming click.
  function fwFind(name, label) {
    fwOnly = null;
    // a long label reaches the page shortened ("…"); the rule's own name always matches
    $("fw-search").value = label && !label.endsWith("…") ? label : name;
    fwArmed = { name, at: Date.now(), until: Date.now() + FW_ARM_MS };
    renderFirewall();
    setTimeout(renderFirewall, FW_ARM_MS + 100);
    $("fw-card").scrollIntoView({ behavior: REDUCED ? "auto" : "smooth", block: "start" });
  }

  /* ---------- tables ---------- */
  // Which door a connection came through, for the rows that did not arrive
  // over ZeroTier. The product name is from the backend's fixed table.
  const VIA_LABEL = { vpn: "other VPN", lan: "local network" };

  function renderConns(zt, elsewhere, leftOut, failed) {
    const rows = zt.concat(elsewhere);
    const inbound = rows.filter((c) => c.direction === "inbound").length;
    $("conn-count").textContent = rows.length
      ? `${inbound} inbound · ${rows.length - inbound} outbound${leftOut ? ` · ${leftOut} more not shown` : ""}`
      : "";
    draw($("conn-rows"), rows.length
      ? rows.map((c) => {
          const isIn = c.direction === "inbound";
          const svc = isIn && isControl(c);
          return `<tr>
            <td><span class="ip ${svc ? "hot" : ""}">${esc(c.remote)}</span>
              <span class="chip ${isIn ? "c-warn" : ""}">${isIn ? "inbound" : "outbound"}</span>
              ${VIA_LABEL[c.via] ? `<span class="chip" title="Arrived over ${esc(c.product || VIA_LABEL[c.via])}, not ZeroTier">${esc(c.via === "vpn" && c.product ? c.product : VIA_LABEL[c.via])}</span>` : ""}
              ${c.unlistened ? `<span class="chip c-warn" title="Nothing is listening on this port now">no listener</span>` : ""}</td>
            <td>${isIn
              ? `<span class="addr-dim">${esc(c.local)}</span><span class="port">:${esc(c.lport)}</span>`
              : `<span class="addr-dim">their</span><span class="port">:${esc(c.rport)}</span>`}</td>
            <td>${svc ? `<span class="chip c-crit">sensitive</span>` : `<span class="faint">-</span>`}</td>
            <td class="dim">${esc(c.proc || "?")}</td>
          </tr>`;
        }).join("")
      : `<tr><td colspan="4"><div class="empty">${none("Nobody is connected over ZeroTier or another VPN, nor from the " +
          "home network or the internet to a remote-control or administration service. Every other connection is in the " +
          "card All connections.", failed)}</div></td></tr>`);
  }

  function renderNets(nets, failed) {
    $("net-count").textContent = nets.length ? `${nets.length} joined` : "";
    draw($("net-rows"), nets.length
      ? nets.map((n) => {
          const ok = n.status === "OK";
          const risky = n.allowDefault;
          return `<tr>
            <td><span class="addr">${esc(n.nwid)}</span></td>
            <td class="dim">${esc(n.name)}
              ${risky ? `<span class="chip c-warn" title="This network can route all your internet traffic">default route</span>` : ""}</td>
            <td>${(n.ips || []).map((i) => `<span class="ip">${esc(i)}</span>`).join("<br>") || `<span class="faint">-</span>`}</td>
            <td><span class="chip ${ok ? "c-good" : "c-warn"}">${esc(n.status || n.adapterStatus || "?")}</span></td>
          </tr>`;
        }).join("")
      : `<tr><td colspan="4"><div class="empty">${none("No networks joined.", failed)}</div></td></tr>`);
  }

  function renderPeers(peers, zt, failed) {
    const real = peers.filter((p) => !p.controllerFor).length;
    $("peer-count").textContent = peers.length
      ? `${real} node${real === 1 ? "" : "s"} · ${peers.length - real} controller${peers.length - real === 1 ? "" : "s"}`
      : "";
    draw($("peer-rows"), peers.length
      ? peers.slice(0, 60).map((p) => `<tr>
          <td><span class="addr" style="${p.controllerFor ? "opacity:.6" : ""}">${esc(p.address)}</span>
            ${p.controllerFor ? `<span class="chip" title="Runs network ${esc(p.controllerFor)}">controller</span>` : ""}</td>
          <td class="dim">${esc(p.pathAddress || "relayed")}</td>
          <td class="num dim">${p.latency >= 0 ? esc(p.latency) + " ms" : "-"}</td>
          <td><span class="chip ${p.pathActive && !p.controllerFor ? "c-good" : ""}">${p.pathActive ? "direct" : "relay"}</span></td>
        </tr>`).join("")
      : `<tr><td colspan="4"><div class="empty">${zt.installed === false ? "ZeroTier is not on this PC."
        : zt.stopped ? "ZeroTier is switched off." : none("No peers visible. ZeroTier API needs admin rights.", failed)}</div></td></tr>`);
  }

  /* ---------- other VPNs ---------- */
  // Adapter, profile and service names are whatever the software that set the
  // VPN up chose to call them, so every field of a row goes through esc(),
  // the id included.
  // How long ago a moment given in seconds since 1970 was, in plain words.
  function agoSeconds(unix) {
    const s = Math.max(0, Math.round(Date.now() / 1000 - Number(unix)));
    if (!isFinite(s)) return "";
    if (s < 90) return `${s} s ago`;
    if (s < 5400) return `${Math.round(s / 60)} min ago`;
    if (s < 172800) return `${Math.round(s / 3600)} h ago`;
    return `${Math.round(s / 86400)} days ago`;
  }

  // What a tunnel's own settings say, for OpenVPN and WireGuard. Every value
  // comes from a config file or a tunnel someone else may have set up, so
  // each one goes through esc().
  const AUTH = { certificate: "clients need a certificate",
                 password: "clients need only a password",
                 "shared key": "the other end needs the shared key",
                 "control port": "the program on its control port decides who connects",
                 plugin: "a plugin decides who connects",
                 none: "nothing checks who connects" };
  const UNREAD = { unreadable: "could not be opened",
                   "too big": "too big to be a config, not read",
                   unclear: "has a tag without its end, or characters that do not belong there",
                   includes: "pulls in another file, not followed",
                   late: "not read, because reading all the configs takes too long",
                   elsewhere: "runs from outside OpenVPN's folders",
                   missed: "not found, and not all of OpenVPN's folders could be looked at",
                   "command line": "started with a command that could not be read for certain",
                   "no command": "the command it was started with could not be read" };
  function vpnDetails(v) {
    const d = v.details;
    if (!d || typeof d !== "object") return "";
    const lines = [];
    const join = (parts) => parts.filter(Boolean).join(" · ");
    if (d.kind === "wireguard") {
      const n = Number(d.peerCount) || 0;
      lines.push(join([
        d.listenPort ? `listens on <span class="port">UDP ${esc(d.listenPort)}</span>` : "",
        n || d.peersKnown ? `${n} peer${n === 1 ? "" : "s"}${n ? " can connect in" : ""}` : "",
        d.peersKnown ? "" : `<span class="faint">${d.running ? "its peers could not be read in full"
                                                             : "its peers are known only while it is up"}</span>`,
        d.autostart ? `<span class="chip c-info">starts with Windows</span>` : ""]));
      for (const p of (d.peers || []).slice(0, 8)) {
        lines.push(join([
          `peer <span class="ip">${esc(p.key)}…</span>`,
          p.endpoint ? `at <span class="ip">${esc(p.endpoint)}</span>` : `<span class="faint">no address yet</span>`,
          (p.allowedIps || []).length || d.peersKnown ? `may send from ${esc((p.allowedIps || []).join(", ") || "nothing")}`
            + (p.anyAddress ? ` <span class="chip c-warn" title="Whoever this peer passes on can reach this PC">any address</span>` : "") : "",
          p.lastHandshake ? `last heard ${esc(agoSeconds(p.lastHandshake))}`
            : d.peersKnown ? `<span class="faint">never connected</span>` : ""]));
      }
      if (n > 8) lines.push(`<span class="faint">and ${n - 8} more</span>`);
    } else if (d.kind === "openvpn-server") {
      const m = d.management;
      lines.push(join([
        `waits for clients on <span class="port">${esc(String(d.proto || "").toUpperCase())} ${esc(d.port)}</span>`
          + (d.bind ? ` on <span class="ip">${esc(d.bind)}</span>` : ""),
        esc(AUTH[d.clientAuth] || ""),
        d.strangersAnswered ? `<span class="chip c-warn" title="No tls-crypt or tls-auth key: anyone who reaches the port gets an answer">answers strangers</span>`
                            : "strangers get no answer",
        d.clientToClient ? "clients can reach each other" : "",
        d.autostart ? `<span class="chip c-info">starts with Windows</span>` : ""]));
      if (m && m.network) {
        lines.push(`<span class="chip c-crit">control port open to the network</span> <span class="ip">${esc(m.address)}</span>${m.port ? `:${esc(m.port)}` : ""}`);
      }
      lines.push(`<span class="faint">${esc(d.file)} · ${esc(FOLDER[d.folder] || d.folder)}</span>`);
    } else if (d.kind === "openvpn-unread") {
      lines.push(join([
        `<span class="chip c-warn" title="Whether it waits for others to connect in is not known">could not be checked</span>`,
        esc(UNREAD[d.reason] || UNREAD.unreadable),
        (d.listening || []).length
          ? `waits for packets on ${(d.listening || []).slice(0, 3).map((l) => `<span class="port">${esc(l)}</span>`).join(", ")}`
          : "",
        d.autostart ? `<span class="chip c-info">starts with Windows</span>` : ""]));
      if (d.management && d.management.network) {
        lines.push(`<span class="chip c-crit">control port open to the network</span> <span class="ip">${esc(d.management.address)}</span>${d.management.port ? `:${esc(d.management.port)}` : ""}`);
      }
      lines.push(`<span class="faint">${esc(d.file || (d.reason === "no command" ? "config not known" : "no config file"))} · ${esc(FOLDER[d.folder] || d.folder)}</span>`);
    } else if (d.kind === "openvpn") {
      for (const c of (d.configs || []).slice(0, 8)) {
        lines.push(join([
          `<span class="vpn-config">${esc(c.name)}</span>`,
          (c.remotes || []).length ? `connects to ${(c.remotes || []).map((r) => `<span class="ip">${esc(r)}</span>`).join(", ")}`
                                   : (c.readable ? "" : `<span class="faint">could not be read</span>`),
          c.running ? `<span class="chip c-good">running</span>`
                    : c.runningKnown === false ? `<span class="faint">not known if it is running</span>` : "",
          c.autostart ? `<span class="chip c-info">starts with Windows</span>` : "",
          c.management && c.management.network ? `<span class="chip c-crit">control port open to the network</span>` : "",
          `<span class="faint">${esc(FOLDER[c.folder] || c.folder)}</span>`]));
      }
      const more = (d.configs || []).length - 8;
      if (more > 0) lines.push(`<span class="faint">and ${more} more</span>`);
    }
    return lines.length
      ? `<tr class="vpn-detail"><td colspan="4">${lines.map((l) => `<div>${l}</div>`).join("")}</td></tr>`
      : "";
  }
  const FOLDER = { auto: "started by the OpenVPN service", system: "OpenVPN config folder",
                   user: "your OpenVPN folder", connect: "OpenVPN Connect",
                   process: "running" };

  function renderVpns(rows, al, failed, unread, trustFailed) {
    const connected = rows.filter((v) => v.status === "connected").length;
    const unsure = (v) => v.status !== "connected" && Boolean(v.details) && v.details.runningKnown === false;
    const open = rows.filter(unsure).length;
    $("vpn-count").textContent = rows.length
      ? `${connected} connected · ${rows.length - connected - open} idle${open ? ` · ${open} not known` : ""}`
      : "";
    draw($("vpn-rows"), rows.length
      ? rows.map((v) => {
          const on = v.status === "connected";
          const server = v.role === "server";
          const unread = v.role === "unknown";
          return `<tr${v.details ? ` class="has-detail"` : ""}>
            <td><span class="vpn-product">${esc(v.product)}${server ? " server" : unread ? " config" : ""}</span>
              ${v.name && v.name !== v.product ? `<span class="vpn-name">${esc(v.name)}</span>` : ""}</td>
            <td><span class="chip ${on ? (v.expected ? "c-good" : "c-warn") : ""}">${on ? (server || unread ? "running" : "connected") : unsure(v) ? "not known if running" : "idle"}</span>
              ${v.fullTunnel ? `<span class="chip c-warn" title="All of this PC's traffic goes through this VPN">full tunnel</span>` : ""}</td>
            <td>${(v.ips || []).map((i) => `<span class="ip">${esc(i)}</span>`).join("<br>") || `<span class="faint">-</span>`}</td>
            <td class="num"><button class="btn vpn-toggle ${v.expected ? "is-on" : ""}"
              data-vpn="${esc(v.id)}" data-vpn-action="${v.expected ? "remove" : "add"}"
              
              title="${v.expected ? "Expected: that it is here raises no alert. Dangerous settings and connections over it still do. Click to be alerted about it again."
                                  : trustFailed ? "Not known whether it is expected: the trusted list could not be read."
                                  : "Not expected: it raises an alert. Click if this VPN is meant to be here."}"
              >${v.expected ? "Expected: undo" : "Mark as expected"}</button></td>
          </tr>${vpnDetails(v)}`;
        }).join("")
      : `<tr><td colspan="4"><div class="empty">${none("No other VPN detected on this PC.", failed || unread)}</div></td></tr>`);

    // A VPN marked as expected that is not here right now would otherwise be
    // invisible, with no way to take the mark back.
    const seen = new Set(rows.map((v) => v.id));
    const gone = failed ? [] : (al.vpns || []).filter((id) => !seen.has(id));
    const stale = $("vpn-stale");
    stale.hidden = !gone.length;
    draw(stale, gone.length
      ? `<div class="eyebrow">Expected, but not seen right now</div>
         <div class="row">${gone.map((id) =>
           `<span class="chip c-good">${esc(id)}
             <button class="btn chip-x" data-vpn="${esc(id)}" data-vpn-action="remove"
               aria-label="Stop expecting ${esc(id)}">✕</button>
           </span>`).join("")}</div>`
      : "");

    each($("vpn-card"), "[data-vpn]").forEach((b) =>
      b.addEventListener("click", () => trust("vpns", b.dataset.vpn, b.dataset.vpnAction)));
  }

  function renderAllowlist(al, addresses, moved, failed) {
    const buckets = [["ips", "IP"], ["users", "Account"]];
    const parts = failed ? [`<div class="empty" style="padding:12px">Not known: the trusted list could not be read.
      What you trusted before can still raise fewer alerts.</div>`] : [];
    for (const [k, label] of buckets) {
      const items = al[k] || [];
      if (!items.length) continue;
      parts.push(`<div style="margin-bottom:8px">
        <div class="eyebrow" style="margin-bottom:5px">${label}</div>
        <div class="row">${items.map((v) =>
          `<span class="chip c-good">${esc(v)}
            <button class="btn" style="padding:0 4px;border:0;letter-spacing:0"
              data-untrust-bucket="${esc(k)}" data-untrust-value="${esc(v)}"
              aria-label="Stop trusting ${esc(v)}">✕</button>
          </span>`).join("")}</div>
      </div>`);
    }
    if (moved.length) {
      parts.push(`<div style="margin-bottom:8px" id="moved-addresses">
        <div class="eyebrow" style="margin-bottom:5px">Trust on hold</div>
        <div class="faint" style="margin-bottom:5px">Another ZeroTier device has these addresses now. Compare its number with the
          list of members where you manage that network.</div>
        ${moved.map((m) => `<div class="row" style="margin-bottom:4px">
          <span class="chip c-warn">${esc(m.ip)}: was ${esc(m.before)}, is ${esc(m.device)}</span>
          ${mineButton(m.ip, m)}</div>`).join("")}
      </div>`);
    }
    if (addresses.length) {
      const open = addresses.filter((a) => !a.yours).length;
      parts.push(`<div style="margin-bottom:8px" id="own-addresses">
        <div class="eyebrow" style="margin-bottom:5px">Where trusted accounts signed in from
          <em>${open ? `${open} to check` : "all confirmed"}</em></div>
        <div class="faint" style="margin-bottom:5px">Confirm the ones you know. The AI firewall never blocks a
          confirmed address, and a new one is told each day until you confirm it. One marked "not told" was there when
          you trusted the account. One you do not know may be somebody with the password: change it.</div>
        ${addresses.map((a) => `<div class="row" style="margin-bottom:4px">
          <span class="chip ${a.yours ? "c-good" : "c-warn"}">${esc(a.account)} from ${esc(a.ip)}${a.quiet ? ", not told" : ""}</span>
          <button class="btn" data-own="${esc(`${a.account}|${a.ip}`)}" data-own-action="${a.yours ? "remove" : "add"}"
            >${a.yours ? "Not mine any more" : "This is mine"}</button>
          ${a.quiet ? `<button class="btn" data-own="${esc(`${a.account}|${a.ip}`)}" data-own-action="deny"
            title="You are then told each day that it is used">Not mine</button>` : ""}</div>`).join("")}
      </div>`);
    }
    const host = $("allow-list");
    draw(host, parts.join("") ||
      `<div class="empty" style="padding:12px">Nothing is trusted yet.</div>`);
    // Two attributes, not one joined string: an account name may contain any
    // character, including whatever a separator would have been.
    each(host, "[data-untrust-value]").forEach((b) =>
      b.addEventListener("click", () =>
        trust(b.dataset.untrustBucket, b.dataset.untrustValue, "remove")));
    wireMine(host);
    each(host, "[data-own]").forEach((b) =>
      b.addEventListener("click", () => trust("own", b.dataset.own, b.dataset.ownAction === "add" ? "add" : "remove")));
  }

  function renderBlocked(rows, known) {
    $("block-problem").textContent = blockProblem ? `Saved, but these blocks may do nothing now: ${blockProblem}` : "";
    // A rule somebody switched off blocks nothing: the button stays on offer,
    // and pressing it switches the rule back on.
    blockedIps = new Set(rows.filter((r) => r.enabled).map((r) => String(r.ip || "").trim()).filter(Boolean));
    $("block-count").textContent = rows.length ? `${rows.length} blocked` : "";
    const host = $("block-list");
    draw(host, rows.length
      ? `<div class="row">${rows.map((r) =>
          `<span class="chip ${r.enabled ? "c-crit" : ""}">${esc(r.ip)}${r.enabled ? "" : " (blocks nothing now)"}
            <button class="btn" style="padding:0 4px;border:0;letter-spacing:0"
              data-unblock="${esc(r.ip)}" aria-label="Unblock ${esc(r.ip)}">✕</button>
          </span>`).join("")}</div>${rows.filter((r) => r.conflict).map((r) =>
          `<div class="faint" style="margin-top:6px">${esc(r.ip)} is blocked although ${esc(r.conflict)}. Press ✕ beside it
            if you want to let it in${/router/.test(r.conflict) ? ". If you did not change your network, check it first: any machine on it can announce itself as a router or DNS server" : ""}.</div>`).join("")}`
      : !known ? `<div class="empty" style="padding:12px">The list of blocked addresses has not been read yet.</div>`
      : `<div class="empty" style="padding:12px">No lasting blocks. Use Block on an alert to
         stop an address reaching this PC. Temporary blocks are listed under AI firewall.</div>`);
    each(host, "[data-unblock]").forEach((b) =>
      b.addEventListener("click", () => setBlock(b.dataset.unblock, "unblock", "", b)));
  }

  function renderBanners(state) {
    const out = [];
    if (state.starting) { draw($("banners"), ""); return; }      // nothing has been read yet, so nothing is wrong
    if (state.ok && !state.elevated) {
      out.push(`<div class="banner err"><span class="banner-k">Blind spot</span><span>
        Running without admin rights, so the ZeroTier API, sign-in history and file-share sessions
        are all unreadable. FirewallMate can only see raw connections.
        Close this and launch from the <strong>FirewallMate</strong> desktop shortcut to get the full picture.
      </span></div>`);
    }
    const age = Number.isFinite(state.findingsAgeSeconds)
      ? (state.findingsAgeSeconds < 120 ? `${state.findingsAgeSeconds} seconds`
                                        : `${Math.round(state.findingsAgeSeconds / 60)} minutes`)
      : null;
    if (state.blind) {
      out.push(`<div class="banner err"><span class="banner-k">Blind</span><span>
        ${state.failedPasses ? `The last ${esc(state.failedPasses)} looks at this PC failed` : "The looks at this PC have stopped"}
        (${esc(state.staleReason || state.fatal || "unknown")}), so <strong>nothing new is being
        detected</strong>${age ? ` and the findings below are ${esc(age)} old` : ""}.
        Restart the PC if this does not clear by itself.
      </span></div>`);
    } else if (state.ok && state.stale) {
      out.push(`<div class="banner"><span class="banner-k">Stale</span><span>
        Showing the last good reading${age ? `, ${esc(age)} old` : ""}: the most recent look
        did not complete (${esc(state.staleReason || "unknown")}). The next one may recover on
        its own; if this goes on, restart the PC.
      </span></div>`);
    }
    if ((state.errors || {}).notifications) {
      out.push(`<div class="banner err"><span class="banner-k">Notifications</span><span>
        ${esc(state.errors.notifications)}. Use <strong>Show a test notification</strong> below to check.
      </span></div>`);
    }
    if (state.fatal) {
      out.push(`<div class="banner err"><span class="banner-k">Cannot look</span><span>${esc(state.fatal)}</span></div>`);
    }
    const errs = Object.entries(state.errors || {}).filter(([k]) => k !== "notifications");
    if (errs.length) {
      out.push(`<div class="banner"><span class="banner-k">Partial</span><span>
        ${(state.unchecked || []).length ? `Could not check: <strong>${esc(state.unchecked.join(", "))}</strong>. ` : ""}Details: ${errs.map(([k, v]) => `<strong>${esc(k)}</strong> (${esc(String(v).slice(0, 220))})`).join(", ")}
      </span></div>`);
    }
    draw($("banners"), out.join(""));
  }

  // The AI helper is optional and runs as a separate process. Its notes are
  // untrusted text: they go in with textContent, never as markup.
  let aiState = {};
  function renderAdvice(advice, adv) {
    aiState = adv = adv || {};
    const status = $("ai-status");
    let text, cls = "", help = "";
    if (!adv.running) {
      text = adv.everSeen ? "AI helper: stopped" : "No AI";
      help = adv.everSeen
        ? "The AI helper has stopped checking in. It starts again when you sign in to Windows."
        : "Watching, alerts and blocking work without an AI. To add one, run the installer again and tick the AI " +
          "helper (from the zip: setup.ps1 -Advisor); then choose an AI below.";
    } else if (adv.wanted) {
      text = adv.wanted === "none" ? "AI helper: switching off…" : `AI helper: switching to ${aiLabel(adv.wanted)}…`;
    } else if (!adv.enabled) {
      text = "No AI";
      cls = adv.error ? "c-warn" : "";
      help = (adv.error ? `Something is wrong: ${adv.error}. ` : "") + "Nothing is sent to an AI. These questions, the AI firewall's suggestions and most verdicts on connections " +
             "need one; everything else on this page works without.";
    } else if (adv.standin) {         // first: whatever else is wrong, this is who gets what is asked now
      text = `AI helper: ${aiLabel(adv.backup)}, for ${adv.backupFor === "ollama" ? "Ollama" : "the Claude API"}`;
      cls = "c-warn";
      help = (adv.error ? `Something is wrong: ${adv.error}. ` : "") + adv.standin;
    } else if (adv.error) {
      text = `AI helper: ${adv.provider || aiLabel(adv.preset)} has a problem`;
      cls = "c-warn";
      help = adv.error;
    } else {
      text = `AI helper: ${adv.provider || aiLabel(adv.preset)}`;
      cls = "c-good";
    }
    status.textContent = text;
    status.className = "chip " + cls;

    const on = adv.running && adv.enabled;
    const failed = aiQuestions.get("summary");
    document.querySelectorAll("[data-fixed]").forEach((b) => {
      const q = aiQuestions.get(b.dataset.fixed);
      b.dataset.label = b.dataset.label || b.textContent;
      b.disabled = !on || Boolean(aiBusy(q));
      b.textContent = aiBusy(q) ? "Asking…" : b.dataset.label;
      b.title = on ? "" : "Choose an AI first, under Set up the AI";
    });
    if (failed && failed.state === "failed" && failed.error !== help) help = `The review could not be done: ${failed.error}. ${help}`;
    say("ai-help", help);
    draw($("ai-answers"), ["ask:wrong", "ask:improve", "ask:newest"].map((k) => aiQuestions.get(k)).filter(Boolean)
      .map((q) => `<div class="ai-help"><strong>${esc(q.title)}</strong></div>${aiBlock(q)}`).join(""));
    renderSetup(adv);

    $("advice-text").textContent = advice && advice.text ? advice.text : "";
    $("advice-meta").textContent = advice && advice.text
      ? `${advice.provider || "advisor"} · ${fmtWhen(advice.ts)}` : "";
  }

  // What each choice is, in our own words. `steps` may hold our own markup;
  // everything that comes from the server goes through esc().
  const link = (url, text) => `<a href="${url}" target="_blank" rel="noopener noreferrer">${text}</a>`;
  const cmd = (text) => `<span class="ai-cmd"><code>${esc(text)}</code><button class="btn" data-copy="${esc(text)}">Copy</button></span>`;
  const TOOL = "One short fixed sentence. It says nothing about this PC, but the AI's own program may add details, see above.";
  const PLAN = `${TOOL} It uses a little of your plan.`;
  const AI_ROWS = [
    { name: "agy", title: "Antigravity (agy)", what: "Google's command-line AI.",
      cost: "A free Google account has an allowance that refills each week; paid plans have more.", where: "Google",
      test: PLAN, steps: () => [`Install it, in PowerShell: ${cmd("irm https://antigravity.google/cli/install.ps1 | iex")}`,
        `Sign in: ${cmd("agy login")}`, `Come back here and press Test. ${link("https://antigravity.google/docs/cli", "Google's guide")}`] },
    { name: "claude", title: "Claude Code", what: "Anthropic's command-line AI, with your Claude plan.",
      cost: "Needs a paid Claude plan or a Console account; the free plan does not include it.", where: "Anthropic",
      test: PLAN, steps: () => [`Install it, in PowerShell: ${cmd("irm https://claude.ai/install.ps1 | iex")}`,
        `Sign in: ${cmd("claude auth login")}`, `Come back here and press Test. ${link("https://code.claude.com/docs/en/setup", "Anthropic's guide")}`] },
    { name: "claude-api", title: "Claude API", what: "Claude directly, with a key of your own. No program to install.",
      cost: "Costs money for each question, from credit you buy. FirewallMate stops at $5 in 24 hours and $150 in 31 days unless you change that.",
      where: "Anthropic", untried: true, test: "One short fixed sentence, nothing about this PC. It costs less than a cent of your credit.",
      steps: (c) => [`Make a key at ${link("https://platform.claude.com/keys/api-keys", "the Claude Console")}, in a workspace only for this, with a spending limit of its own. It is shown once.`,
        `Store the key. Paste this into an ordinary PowerShell window, then paste the key when it asks; nothing shows while you do: ${cmd(c.key || "")}`,
        `If you want other limits, change the two numbers (dollars in 24 hours, and in 31 days): ${cmd(c.limits || "")}`,
        `Come back here and press Test. To remove the key later: ${cmd(c.forget || "")}`] },
    { name: "codex", title: "Codex", what: "OpenAI's command-line AI, with your ChatGPT plan.",
      cost: "Comes with paid ChatGPT plans; check OpenAI's page for yours.", where: "OpenAI", untried: true,
      test: PLAN, steps: () => [`Install it, in PowerShell: ${cmd('powershell -ExecutionPolicy ByPass -c "irm https://chatgpt.com/codex/install.ps1 | iex"')}`,
        `Start it once and choose Sign in with ChatGPT: ${cmd("codex")}`, `Come back here and press Test. ${link("https://learn.chatgpt.com/docs/codex/cli", "OpenAI's guide")}`] },
    { name: "ollama", title: "Ollama", what: "A smaller AI that runs on this PC itself. Its answers are simpler, and slow without a good graphics card.",
      cost: "Free. The model is a download of about 2 GB.",
      where: "nobody: it stays on this PC, unless you choose another AI below for when Ollama cannot answer", untried: true,
      test: "One short fixed sentence. It costs nothing and stays on this PC.",
      steps: () => [`Download and install it from ${link("https://ollama.com/download/windows", "ollama.com")}.`,
        `Get the model, in PowerShell: ${cmd("ollama pull llama3.2")}`, "Come back here and press Test."] },
  ];
  // What may stand in for which AI. The server refuses anything else.
  const AI_BACKUPS = {
    "claude-api": [["none", "no other AI"], ["agy", "Antigravity (sends to Google)"], ["codex", "Codex (sends to OpenAI)"],
                   ["ollama", "Ollama (stays on this PC)"]],
    ollama: [["none", "no other AI"], ["claude", "Claude Code (sends to Anthropic)"], ["agy", "Antigravity (sends to Google)"],
             ["codex", "Codex (sends to OpenAI)"]],
  };
  // Stands beside the list, so that it is read before anything is chosen there.
  const OLLAMA_NOTE = `With "no other AI", no question leaves this PC. If you choose one here, what is asked is sent to its maker
    whenever Ollama cannot answer, also for the reviews, threats and connections that are asked about without a click.
    Claude Code uses your Claude plan.`;
  const aiPicked = {};              // chosen in a list and not in use yet: kept while the rows are drawn again
  const aiBackup = (adv, name) => (adv.backupFor === name && adv.backup) || "none";     // what is in use
  const aiList = (name) => document.querySelector(`[data-ai-backup="${name}"]`);

  function aiRowState(adv, row, c) {
    if (!adv.running) return ["", "AI helper not running", ""];
    if (adv.testing === row.name) return ["c-info", "Testing…", ""];
    if (!c) return ["", "Checking…", ""];
    if (c.state === "missing") return ["", "Not installed", ""];
    if (c.state === "key") return ["", "Needs a key", ""];
    if (c.state === "setup") return ["c-warn", "Not ready", c.why];
    if (adv.enabled && adv.preset === row.name && adv.error) return ["c-warn", "Has a problem", adv.error];
    if (c.test) {
      const when = new Date(c.test.at * 1000).toLocaleString();
      return c.test.ok ? ["c-good", "Works", `Tested ${when}.`] : ["c-crit", "Failed", `${c.test.error} (${when})`];
    }
    return row.untried
      ? ["c-info", "Not yet tried", "It is on this PC. The makers of FirewallMate have not tried this choice for real, so test it first."]
      : ["c-info", "Ready to test", "It is on this PC. Only a test can tell whether it is signed in and answers."];
  }

  let aiDrawn = "";
  function renderSetup(adv) {
    const off = !adv.running || (!adv.enabled && !adv.wanted) || adv.wanted === "none";
    const choices = new Map((adv.choices || []).map((c) => [c.name, c]));
    const other = AI_ROWS.find((r) => r.name === adv.backup);
    const own = adv.enabled && adv.preset === "custom"
      ? `<div class="ai-row is-used"><div class="ai-row-main"><strong>Your own setup</strong><span class="chip c-good">in use</span>
          <div>From advisor.json, made by hand. Choosing another keeps a copy of it.${other
            ? ` If it cannot answer, ${other.title} is asked, and what is asked goes to ${other.where}.` : ""}</div></div></div>` : "";
    if (!adv.wanted) delete aiPicked[adv.preset];       // it is in use now
    const html = `<div class="ai-row${off ? " is-used" : ""}"><div class="ai-row-main"><strong>No AI</strong>
          ${off ? `<span class="chip c-good">in use</span>` : ""}
          <div>Every alert comes from fixed rules. Nothing is sent to an AI and it costs nothing. You do without the
            second opinion, the answers to questions, the AI firewall's suggestions and most verdicts on
            connections.</div></div>
        <div class="ai-row-side">${off ? "" : `<button class="btn" data-ai-use="none">Use no AI</button>`}</div></div>` + own +
      AI_ROWS.map((row) => {
        const c = choices.get(row.name), used = !off && (adv.wanted || adv.preset) === row.name;
        const [cls, word, why] = aiRowState(adv, row, c);
        const usable = adv.running && c && c.state === "ready";
        const s = row.name === "claude-api" && used && adv.spend, usd = (n) => `$${(n / 1e6).toFixed(2)}`;
        const backup = aiPicked[row.name] || aiBackup(adv, row.name);
        return `<div class="ai-row${used ? " is-used" : ""}"><div class="ai-row-main"><strong>${row.title}</strong>
            ${used ? `<span class="chip c-good">in use</span>` : ""} <span class="chip ${cls}">${word}</span>
            <div>${row.what} ${row.cost} <em>Data goes to ${row.where}.</em></div>
            ${why ? `<div class="faint">${esc(why)}</div>` : ""}
            ${s ? `<div class="faint">Spent: ${usd(s.day)} of ${usd(s.dayLimit)} in the last 24 hours, ${usd(s.month)} of
              ${usd(s.monthLimit)} in the last 31 days. At either limit it is not asked; the alerts carry on.</div>` : ""}
            <div class="faint">What a test sends: ${row.test}</div>
            ${row.name === "ollama" ? `<div class="faint" id="ollama-note">${OLLAMA_NOTE}</div>` : ""}
            ${AI_BACKUPS[row.name] ? `<label class="ai-backup">If it cannot answer, use <select class="inp"
              data-ai-backup="${row.name}"${row.name === "ollama" ? ` aria-describedby="ollama-note"` : ""}>
              ${AI_BACKUPS[row.name].map(([v, l]) => `<option value="${v}"${v === backup ? " selected" : ""}>${l}</option>`).join("")}
              </select></label>` : ""}</div>
          <div class="ai-row-side"><button class="btn" data-ai-test="${row.name}"${usable && !adv.testing ? "" : " disabled"}
              aria-label="Test ${row.title}">Test</button>
            <button class="btn" data-ai-use="${row.name}"${usable && !used ? "" : " disabled"}
              aria-label="Use ${row.title}">${used ? "In use" : "Use this"}</button></div>
          <details data-ai-steps="${row.name}"><summary data-ai-how="${row.name}">How to set it up</summary><ol><li>To open PowerShell, press the Windows key, type <strong>powershell</strong> and press Enter. After
            installing something, open a new window: an old one does not find it.</li>${row.steps(adv.commands || {})
            .map((l) => `<li>${l}</li>`).join("")}</ol></details></div>`;
      }).join("");
    // Drawn again only when something changed, and never under somebody's hands.
    const host = $("ai-rows");
    if (html === aiDrawn || (document.activeElement && document.activeElement.matches("[data-ai-backup]"))) return;
    const open = new Set([...host.querySelectorAll("details[open]")].map((d) => d.dataset.aiSteps));
    aiDrawn = html;
    draw(host, html);
    host.querySelectorAll("details").forEach((d) => { d.open = open.has(d.dataset.aiSteps); });
    each(host, "[data-ai-test]").forEach((b) => b.addEventListener("click", () =>
      respondTo({ preset: b.dataset.aiTest }, b, "/api/advisor/test", "The test has started. The answer appears beside its name.")));
    each(host, "[data-ai-use]").forEach((b) => b.addEventListener("click", () => chooseAI(b.dataset.aiUse, b)));
    each(host, "[data-copy]").forEach((b) => b.addEventListener("click", () => copy(b)));
    each(host, "[data-ai-backup]").forEach((s) => s.addEventListener("change", async () => {
      const name = s.dataset.aiBackup;
      s.blur();
      aiPicked[name] = s.value;
      if (aiState.preset !== name || await chooseAI(name)) return;      // in use: the change counts at once
      delete aiPicked[name];            // refused: the list shows what is in use, not what was wanted
      aiList(name).value = aiBackup(aiState, name);
    }));
  }

  async function copy(btn) {
    let word = "Copied";
    try { await navigator.clipboard.writeText(btn.dataset.copy); }
    catch { word = "Select it and press Ctrl+C"; }
    btn.textContent = word;
    setTimeout(() => (btn.textContent = "Copy"), 2500);
  }

  /* ---------- sign-ins the owner knows ---------- */
  function renderHidden(events) {
    draw($("hidden-alerts"), events.length ? `<div class="ai-help">Hidden because you said it was you; each comes
      back if it happens again: ${events.map((e) => `<span class="chip">${esc(e.title)}</span>
      <button class="btn" data-show="${esc(e.key)}">Show again</button>`).join(" ")}</div>` : "");
    each($("hidden-alerts"), "[data-show]").forEach((b) => b.addEventListener("click", () =>
      respondTo({ key: b.dataset.show, hide: false }, b, "/api/hide")));
  }

  /* ---------- what happened ---------- */
  const PAST_ROWS = 2000;
  const PAST_UNREAD = `<div class="empty">The history could not be read just now.</div>`;
  // While it is open it is read again, like the firewall card: else the newest alerts would be missing from it.
  const pastKeep = () => { if ($("past").open && signedIn.due() && !document.hidden) loadPast(); };
  let pastAsked = false;                    // one at a time, so that no older answer comes after a newer one
  async function loadPast() {
    if (pastAsked) return;
    pastAsked = true;
    const host = $("past-rows");
    if (!host.innerHTML) draw(host, `<div class="empty">Reading…</div>`);
    // Alerts and notes each have their own share: thousands of notes must not
    // push an alert of the same week out of the list.
    const lists = [], unread = new Set();
    try {
      for (const which of ["critical,warning", "info"]) {
        const resp = await signedIn.fetch(`/api/events?limit=${PAST_ROWS}&severity=${which}`,
          { cache: "no-store", signal: AbortSignal.timeout(WAIT_MS) });
        if (resp.status === 401) { showLocked(); return; }
        if (!resp.ok) throw new Error("no answer");
        const got = await resp.json();
        lists.push(got.events);
        got.unread.forEach((what) => unread.add(what));     // "alerts" or "notes": a file that could not be read
      }
    } catch {
      draw(host, PAST_UNREAD);
      $("past-count").textContent = "";
      return;
    } finally {
      pastAsked = false;
    }
    const since = Date.now() - 7 * 86400000;
    // One whose time cannot be right is listed at the latest moment it can be from: a wrong clock must not hide an alert.
    const odd = (e) => { const d = new Date(e.ts); return isNaN(d) || d < since || d > Date.now() + 60000; };
    const when = (e) => (odd(e) ? new Date(e.moment * 1000) : new Date(e.ts));
    const cut = lists.map((l) => (l.length >= PAST_ROWS && when(l[l.length - 1]) > since ? when(l[l.length - 1]) : null));
    const rows = lists.flat().sort((a, b) => when(b) - when(a));
    const days = new Map();                 // newest first, as they come
    for (const e of rows) {
      const d = when(e);
      if (d < since) continue;
      const day = d.toLocaleDateString(undefined, { weekday: "long", day: "numeric", month: "long" });
      if (!days.has(day)) days.set(day, new Map());
      const seen = days.get(day), id = `${e.severity}|${e.title}|${e.mistaken}|${Boolean(e.unverified)}`;
      if (seen.has(id)) seen.get(id).times += 1;
      else seen.set(id, { e, at: d, times: 1 });
    }
    const all = rows.filter((e) => when(e) >= since).length;
    $("past-count").textContent = unread.size && !all ? "" : `${all}${unread.size || cut.some(Boolean) ? "+" : ""} entries`;
    draw(host, (unread.size && all ? `<div class="ai-help warn">Something can be missing here: the ${
      esc([...unread].join(" and the "))} could not all be read just now.</div>` : "") + ["Alerts", "Notes"].map((what, i) => (cut[i] ? `<div class="ai-help warn">${what} from before
      ${esc(fmtWhen(cut[i]))} are not listed here: there are too many.</div>` : "")).join("") + ([...days].map(([day, seen]) => `<div class="past-day"><h3>${esc(day)}</h3>${[...seen.values()].map((r) =>
      `<div class="past-row"><span>${odd(r.e) ? "?" : esc(r.at.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }))}</span>
        <span><span class="chip ${SEV_CHIP[r.e.severity] || ""}">${esc(r.e.severity)}</span></span>
        <span>${esc(r.e.title)}${r.times > 1 ? ` <span class="faint">and ${r.times - 1} more that day</span>` : ""}${
          r.e.mistaken ? `<div class="faint">${esc(r.e.mistaken)}</div>` : ""}${
          r.e.unverified ? `<div class="faint">Unverified: carried over from an old folder that other programs could change, so one of them may have written this.</div>` : ""}${
          odd(r.e) ? `<div class="faint">When exactly is not known: its time cannot be right. It was on this day or before.</div>` : ""}</span></div>`).join("")}</div>`).join("")
      || (unread.size ? PAST_UNREAD : `<div class="empty">Nothing was found in the last 7 days.</div>`)));
  }

  /* ---------- the second layer ---------- */
  let respTouched = 0;                      // when another mode was picked, but not put to use
  const RESP_PICK_MS = 60000;               // after that the list shows again what is in force
  const aiOn = () => Boolean(aiState.running && aiState.enabled);
  const RESP_STATE = { waiting: "waiting for the AI", asking: "the AI is looking", suggested: "your decision",
                       blocked: "blocked", closed: "closed" };
  const RESP_CHIP = { suggested: "c-warn", blocked: "c-good", asking: "c-info", waiting: "c-info" };
  const RESP_CHOICE = { block_hour: "Block for an hour", block_day: "Block for a day" };

  function fmtLeft(seconds) {
    return seconds >= 5400 ? `${Math.round(seconds / 3600)} h left` : `${Math.max(1, Math.round(seconds / 60))} min left`;
  }

  // Titles and the AI's reasons are untrusted text: esc() keeps them text.
  function renderResponse(r) {
    if (!r) return;
    const first = r.firstLayer || {};
    $("resp-first").textContent = first.ok ? "first firewall: working" : "first firewall: not confirmed";
    $("resp-first").className = "chip " + (first.ok ? "c-good" : "c-warn");
    const mode = $("resp-mode");
    if (Date.now() - respTouched > RESP_PICK_MS && document.activeElement !== mode) mode.value = r.mode;
    const inUse = mode.querySelector(`option[value="${CSS.escape(r.mode)}"]`);
    $("resp-now").textContent = `In use now: ${inUse ? inUse.textContent : r.mode}`
      + (mode.value === r.mode ? "" : ". The list shows another one, which is not in use yet: press Use this mode.");
    $("resp-mode").querySelector('option[value="auto"]').disabled = Boolean(r.autoProblem);
    const help = [first.text];
    if (!first.ok) help.push("FirewallMate does not replace a firewall. Get one working first.");
    if (r.autoProblem && first.ok) help.push(`Automatic is not available: ${r.autoProblem}`);
    if (!r.proven && !(r.autoProblem && first.ok)) help.push("Temporary blocks have not been shown to hold on this PC yet.");
    if (!r.lifelinesRead) {
      help.push("Threats are not put to the AI now: this PC's router and DNS servers could not be read, " +
                "and one of them must never be blocked.");
    }
    if (r.askLimit && aiOn()) help.unshift(r.askLimit);
    if (!aiOn()) {
      help.unshift("No AI is answering now. So no new threat is judged, and no block is suggested or made by itself, " +
                   "whatever the mode. The alerts carry on.");
    }
    if (r.baseline && r.baseline.learning) {
      help.push(`Still learning what is normal here, for about ${Math.ceil(r.baseline.secondsLeft / 86400)} more day(s). A quiet page does not prove a clean PC yet, `
        + "and whoever is inside already is learned as normal.");
    }
    if (r.blockProblem) help.unshift(r.blockProblem);
    if (r.settingsLost) help.unshift(r.settingsLost);
    if (r.mode === "auto") help.push("One address can be shared by several people or devices: a block stops them all until it ends.");
    $("resp-help").textContent = help.filter(Boolean).join(" ");
    const t = r.test || {}, running = Boolean(t.url);
    draw($("test-text"), running
      ? `${esc(t.text)} <strong class="ip">${esc(t.url)}</strong>`
      : esc(t.text || "Find out whether a temporary block really holds here. You need a phone or another computer, not this PC, on " +
            "one of these networks. It is blocked for ten seconds, with everybody who shares its address. For up to five " +
            "minutes, until the test ends, that network can reach a small test page."));
    const pick = $("test-address"), offered = t.addresses || [];
    if ([...pick.options].map((o) => o.value).join() !== offered.join()) {
      pick.replaceChildren(...offered.map((a) => new Option(a, a)));
    }
    pick.hidden = $("test-go").hidden = running;
    $("test-go").disabled = !offered.length;
    $("test-stop").hidden = !running;
    const open = (r.cases || []).filter((c) => c.state === "suggested").length;
    $("resp-meta").textContent = open ? `${open} waiting for you` : "";
    draw($("resp-blocks"), (r.blocks || []).map((b) => `<div class="resp-row">
      <span class="chip ${b.shownToHold ? "c-good" : "c-warn"}" title="${b.shownToHold ? "" : "The block was added. Whether blocks hold on this PC, with the firewall now in charge, has not been tested: use Test that blocks hold."}">${b.shownToHold ? "blocked" : "block added, not shown to hold"}</span> <span class="ip">${esc(b.ip)}</span>
      <span class="resp-why">${b.secondsLeft > 0 ? esc(fmtLeft(b.secondsLeft)) : "past its time, but Windows has not lifted it"} · ${esc(b.why)}</span>
      <button class="btn" data-lift="${esc(b.ip)}">Unblock now</button></div>`).join(""));
    draw($("resp-cases"), (r.cases || []).filter((c) => c.state !== "blocked")
      .sort((a, b) => (b.state === "suggested") - (a.state === "suggested")).slice(0, Math.max(8, open)).map((c) => `
      <div class="resp-row">
        <span class="chip ${RESP_CHIP[c.state] || ""}">${esc(c.state === "waiting" && !aiOn() ? "not judged, no AI" : c.state === "waiting" && r.askLimit ? "not judged yet, limit reached"
          : RESP_STATE[c.state] || "closed")}</span>
        <span class="resp-why"><strong>${esc(c.title)}</strong>${c.source && !String(c.title).includes(c.source) ? ` <span class="ip">${esc(c.source)}</span>` : ""}${c.reason ? `. ${esc(c.provider)}: ${esc(c.reason)}` : ""}
          ${c.note ? `<em>${esc(c.note)}</em>` : ""}</span>
        ${c.state === "suggested" ? `<button class="btn danger" data-approve="${esc(c.id)}">${esc(RESP_CHOICE[c.choice] || "Block")}</button>
          <button class="btn" data-dismiss="${esc(c.id)}">No</button>` : ""}
      </div>`).join(""));
    each($("resp-blocks"), "[data-lift]").forEach((b) =>
      b.addEventListener("click", () => respondTo({ action: "lift", ip: b.dataset.lift }, b, "/api/respond", `No longer blocked: ${b.dataset.lift}.`)));
    each($("resp-cases"), "[data-approve]").forEach((b) =>
      b.addEventListener("click", () => respondTo({ action: "approve", id: b.dataset.approve }, b, "/api/respond", "The block was added. It ends by itself, also when FirewallMate stops, and is listed above with Unblock now.")));
    each($("resp-cases"), "[data-dismiss]").forEach((b) =>
      b.addEventListener("click", () => respondTo({ action: "dismiss", id: b.dataset.dismiss }, b, "/api/respond", "Closed. Nothing was blocked.")));
  }

  /* ---------- every connection ---------- */
  let cxData = null;
  const CX_ROWS = 150;
  const CX_CHIP = { safe: "c-good", unusual: "c-warn", suspicious: "c-crit", asking: "c-info", waiting: "", none: "" };
  const CX_WORD = { asking: "the AI is looking", waiting: "waiting for the AI", none: "no verdict" };

  function cxAgo(seconds) {
    const s = Math.max(0, Math.round(Date.now() / 1000 - seconds));
    if (s < 60) return "just now";
    if (s < 5400) return `${Math.round(s / 60)} min ago`;
    return s < 129600 ? `${Math.round(s / 3600)} h ago` : `${Math.round(s / 86400)} days ago`;
  }

  // Who made the program, by the signature in its file, and where the file is.
  function cxFile(f) {
    const by = f.signature === "valid" ? `signed by ${f.signer || "somebody"}, signature valid`
      : f.signature === "not valid" ? `signature not valid${f.signer ? `, it names ${f.signer}` : ""}`
        : f.signature === "none in the file" ? "no signature in the file"
          : f.signature === "not checked, the file is very large" ? "file too large to check its signature"
            : f.signature.startsWith("not known, ") ? `maker ${f.signature}` : "file not read";
    const what = [f.about || f.product, f.company !== f.signer ? f.company : ""].filter(Boolean).join(", ");
    const says = what && f.signature !== "valid" ? `calls itself ${what}` : what;
    return `<div class="faint${f.signature === "not valid" ? " cx-bad" : ""}">${esc([says, by].filter(Boolean).join("; "))}${
      f.service ? `; Windows service ${esc(f.service)}` : ""}${f.tool ? `; remote control: ${esc(f.tool)}` : ""}</div>
      <div class="faint cx-path">${esc(f.path)}</div>`;
  }

  // Windows gives the number of a program that ended to another one, so a name can be the wrong one.
  function cxName(g) {
    const worry = ["unusual", "suspicious"].includes(g.verdict.verdict);
    if (!g.unsure) return "";
    if (g.unsure >= g.times) return `<div class="${worry ? "cx-bad" : "faint"}">Name not confirmed: this may have been another program.</div>`;
    return worry
      ? `<div class="faint">Name not confirmed for ${esc(g.unsure)} of ${esc(g.times)}: those may have been another program.</div>` : "";
  }

  // What started the program, and what started that. A shell does what it is told, so this says more than its own name.
  function cxStarted(g) {
    if ((g.verdict.verdict === "safe" && !g.old) || (g.program === "System" && !g.files.length)) return "";     // nothing starts Windows itself
    const who = (f) => `${f.name} (${[f.folder, f.signature === "valid" ? `signed by ${f.signer || "somebody"}`
      : f.signature === "not valid" ? "signature not valid" : f.signature === "none in the file" ? "no signature" : "maker not known",
    f.service ? `service ${f.service}` : "", f.tool ? `remote control: ${f.tool}` : ""].filter(Boolean).join(", ")})`;
    const calls = [[g.program, g.called], ...(g.starters[0] ? g.starters[0].by.map((f) => [f.name, f.call]) : [])]
      .filter(([, call]) => call);
    // What the program was told to do. Only where somebody has to look: it is long, and seldom of use elsewhere.
    const about = "The latest one known. It is told to no AI and gone when FirewallMate ends. "
      + "*** stands for what looks like a name, a password or a key.";
    const lines = !["unusual", "suspicious"].includes(g.verdict.verdict) ? "" : calls.map(([name, call]) =>
      `<div class="faint cx-call" title="${esc(about)}">Command line of ${esc(name)}: <code>${esc(call)}</code></div>`).join("");
    return lines + g.starters.map((s) => `<div class="faint cx-by" title="${esc(s.by.map((f) => f.path).join("\n"))}">Started by ${
      esc(s.by.map(who).join(", started by "))}${g.starters.length > 1 ? `; ${esc(cxAgo(s.last))}` : ""}</div>`).join("")
      + (g.starters.length ? "" : `<div class="faint cx-by">What started it is not known.</div>`);
  }

  // Somebody has selected text in the table, to copy it. That holds the table still, but not
  // for long: a selection that was forgotten must not keep a new verdict from being seen.
  const CX_SELECTED_MS = 60000;
  let cxSelected = { text: "", since: 0 };
  function cxInUse() {
    const s = document.getSelection();
    const text = s.rangeCount && $("cx-rows").contains(s.getRangeAt(0).commonAncestorContainer) ? s.toString() : "";
    if (text !== cxSelected.text) cxSelected = { text, since: Date.now() };
    return Boolean(text) && Date.now() - cxSelected.since < CX_SELECTED_MS;
  }

  // Program names and the AI's reasons are untrusted text: esc() keeps them text.
  function renderConnections(leaveRows) {
    const d = cxData;
    if (!d) return;
    $("cx-live").textContent = d.live ? "live: TCP and UDP connections" : "snapshots only";
    $("cx-live").className = "chip " + (d.live ? "c-good" : "c-warn");
    const help = [];
    if (!d.live) help.push(`Short connections and UDP are missing: ${d.problem}.`);
    if (d.askLimit && aiOn()) help.unshift(d.askLimit);
    if (d.learning) help.push("On the first day nothing is marked as new.");
    if (d.skipped) help.push(`${d.skipped} were not looked at, because too many came at once.`);
    if (d.lost) help.push(`Windows dropped at least ${d.lost} before they could be looked at.`);
    if (d.unlisted) help.push(`${d.unlisted} did not fit in this list, the last one ${cxAgo(d.unlistedAt)}.`);
    if (d.dropped) help.push(`${d.dropped} that were unusual or suspicious had to make room for newer ones.`);
    $("cx-help").textContent = help.join(" ");
    if (d.unlistedLately) {
      $("cx-live").textContent = "list full: something was left out";
      $("cx-live").className = "chip c-warn";
    }
    const which = $("cx-which").value;
    const words = $("cx-search").value.trim().toLowerCase();
    const rows = d.groups.filter((g) => (which === "all" || g.direction === which
        || (which === "new" && g.new) || (which === "look" && ["unusual", "suspicious"].includes(g.verdict.verdict)))
      && (!words || [g.program, g.folder, g.network, g.service, g.protocol, g.port, ...g.remotes,
        ...g.starters.flatMap((s) => s.by),
        ...g.files].flatMap((f) => f && f.path ? [f.name, f.path, f.signer, f.product, f.company, f.service] : f).join(" ").toLowerCase().includes(words)));
    $("cx-count").textContent = `${Math.min(rows.length, CX_ROWS)} of ${d.groups.length} groups`;
    if (leaveRows) return;
    draw($("cx-rows"), rows.slice(0, CX_ROWS).map((g) => {
      const v = g.verdict;
      const by = v.by === "rules" ? "checked by rules" : v.by ? `Opinion of ${v.by}, ${cxAgo(v.at)}. It can be wrong.` : "";
      const ask = { key: `connections:${g.id}` };
      return `<tr>
        <td><span class="chip ${g.direction === "in" ? "c-warn" : "c-net"}">${g.direction === "in" ? "incoming" : g.guessed ? "outgoing?" : "outgoing"}</span>
          <div class="faint">${g.guessed ? "looked like an answer; its start was not seen"
            : g.direction === "in" ? "another device opened it" : "this PC opened it"}</div></td>
        <td class="cx-prog">${esc(g.program)}${g.new ? ` <span class="chip c-info">new</span>` : ""}<div class="faint">${esc(g.folder)}</div>
          ${cxName(g)}${g.files.map(cxFile).join("")}${cxStarted(g)}</td>
        <td>${esc(g.network)}<div class="faint ip">${g.remotes.slice(0, 2).map(esc).join(", ")}${g.remoteCount > 2 ? ` and ${g.remoteCount - 2}${g.remoteCount >= 50 ? "+" : ""} more` : ""}</div></td>
        <td>${esc(g.protocol.toUpperCase())} ${esc(g.port === -1 ? "many ports" : g.port || "random")}<div class="faint">${g.service ? `usually ${esc(g.service)}` : ""}</div></td>
        <td>${esc(cxAgo(g.last))}<div class="faint">${esc(g.times)} seen</div></td>
        <td class="cx-why"><span class="chip ${(g.old && v.verdict === "safe" ? "" : CX_CHIP[v.verdict]) || ""}">${esc(v.verdict === "waiting" && !aiOn() ? "not judged, no AI" : v.verdict === "waiting" && d.askLimit ? "not judged yet, limit reached"
            : CX_WORD[v.verdict] || v.verdict)}</span> ${esc(v.why)}
          <div class="faint">${esc(by)}${g.old ? ` <strong>From before.</strong> It was given without ${
            g.files.length ? "all that is known now about who made this program and what started it" : "knowing who made this program or what started it"}${
            aiOn() && (g.files.length || g.starters.length) ? ". The AI is asked again; until then this stays" : ""}.` : ""}</div>
          ${["unusual", "suspicious"].includes(v.verdict) ? askButton(ask) : ""}${aiBlock(aiQuestions.get(ask.key))}</td></tr>`;
    }).join("") || `<tr><td colspan="6" class="empty">${words || which !== "all" ? "No connection matches that." : "Nothing here yet."}</td></tr>`);
    each($("cx-rows"), "[data-ask]").forEach((b) => b.addEventListener("click", () => askAI(b.dataset.ask, b)));
  }

  // One at a time: a browser has only six lines to the program, and the findings need one.
  let cxAsked = false;
  async function loadConnections() {
    if (cxAsked) return;
    cxAsked = true;
    try {
      const resp = await signedIn.fetch("/api/connections", { cache: "no-store", signal: AbortSignal.timeout(WAIT_MS) });
      if (resp.status === 401) return;                          // the whole page says so
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      cxData = await resp.json();
      part("All connections", () => renderConnections(cxInUse()));
    } catch (e) {                                               // the next refresh tries again; until then it is old
      part("All connections", () => { throw e; });
    } finally {
      cxAsked = false;
    }
  }

  async function respondTo(body, btn, where = "/api/respond", done = "") {
    const back = hold(btn);
    if (btn) btn.disabled = true;
    const res = await post(where, body);
    if (res.ok && (res.warning || done)) notice(res.warning || done, !res.warning);
    if (where === "/api/respond" && (res.ok || body.action === "mode")) respTouched = 0;
    if (btn) btn.disabled = false;
    await refresh();
    back();
    return res.ok;
  }

  // How long to rest after a check, and what comes of it on this PC: measured, not promised.
  function renderCheckAfter(c) {
    if (!c) return;
    const pick = $("check-after"), choices = c.choices.includes(c.seconds) ? c.choices : [c.seconds];
    draw(pick, choices.map((n) => `<option value="${esc(n)}">${esc(n)} seconds</option>`).join(""));
    if (!pick.disabled || c.fixed) pick.value = String(c.seconds);
    if (c.fixed) {
      pick.disabled = true;
      pick.title = "Set when the program was started";
    }
    $("check-real").textContent = (c.passSeconds === null ? "How long one check takes on this PC is being measured."
      : `One check takes about ${Math.max(1, Math.round(c.passSeconds))} s on this PC`
        + (c.everySeconds === null ? ". How often that makes one is being measured."
          : `, so there is one about every ${c.everySeconds} s.`)
        + (c.passSeconds > 2 * c.seconds ? " With this pause it is checking most of the time." : ""))
      + " Checking more often finds things sooner and uses more of the processor. "
      + (c.atOnce ? "Who comes in over ZeroTier or another VPN, or at a remote-control or administration service, is told " +
          "within seconds, whatever you choose here. Sign-ins, wrong passwords, opened shares, new VPNs and firewall rules " +
          "wait for the next check."
        : `A connection that is over before the next check can still be missed (${c.atOnceProblem || "not known why"}).`);
  }

  function fmtWhen(iso) {
    const d = new Date(iso);
    return isNaN(d) ? "" : d.toLocaleString();
  }

  // Shown once the server stops accepting this browser's session: the
  // dashboard was restarted (a session lasts as long as its process), or the
  // page was opened without the shortcut. What is on screen is no longer
  // being updated, so say so where it cannot be missed. The page asks again now
  // and then, but only a window opened from the shortcut is signed in: each
  // window holds a value of its own.
  let locked = false;
  function showLocked() {
    locked = true;
    delete document.body.dataset.offline;
    document.body.dataset.threat = "clear";
    document.body.dataset.locked = "1";
    say("headline", "Locked");
    say("note", "This window is no longer signed in.");
    $("checked").textContent = "";
    $("foot-live").textContent = "locked";
    // After an update this window still belongs to the version before: what it says of versions is no longer true.
    draw($("lists-ask"), "");
    for (const id of ["mast-version", "about"]) $(id).hidden = true;
    $("foot-version").textContent = "FirewallMate";
    draw($("banners"),
      `<div class="banner err" role="alert"><span class="banner-k">Signed out</span><span>${
        signedIn.out("FirewallMate")}</span></div>`);
  }

  /* ---------- actions ---------- */
  async function askAI(key, btn) {
    const label = btn && btn.textContent, back = hold(btn);
    if (btn) { btn.disabled = true; btn.textContent = "Asking…"; }
    const res = await post("/api/ask", { key });
    if (!res.ok && btn) { btn.disabled = false; btn.textContent = label; }
    await refresh();
    back();
  }

  async function chooseAI(preset, btn) {
    const back = hold(btn);
    if (btn) btn.disabled = true;
    const backup = aiList(preset) ? aiList(preset).value : "none";
    const res = await post("/api/advisor/choose", { preset, backup });
    if (res.ok) {
      notice(preset === "none" ? "No AI from now on." : `Chosen: ${aiLabel(preset)}${
        backup === "none" ? "" : `, and ${aiLabel(backup)} when it cannot answer`}.`, true);
    }
    if (btn) btn.disabled = false;
    await refresh();
    back();
    return res.ok;
  }

  async function trust(bucket, value, action = "add") {
    const back = hold(document.activeElement);
    const res = await post("/api/allowlist", { action, bucket, value });
    if (res.ok && res.warning) notice(res.warning);
    else if (res.ok) {
      notice(bucket === "vpns" ? (action === "add" ? "Marked as expected." : "You will be alerted about it again.")
        : bucket === "own" ? (action === "add" ? "Confirmed as yours." : "Not yours: you are told each day that it is used.")
        : action === "add" ? `Trusted: ${value}. Its alerts go at the next look.` : `No longer trusted: ${value}.`, true);
    }
    await refresh();
    back();
    return res.ok;
  }

  // These blocks are firewall rules and stay until removed, so they are only
  // ever an explicit click. The AI firewall's own blocks are temporary.
  async function setBlock(ip, action, reason, btn, anyway = false) {
    const label = btn && btn.textContent, back = hold(btn);
    if (btn) { btn.disabled = true; btn.textContent = action === "block" ? "Blocking…" : "…"; }
    const res = await post("/api/block", { action, ip, reason, anyway });
    if (res.ask === "lifeline") {
      notice(`Not done: ${res.error} If you are sure, for example because a machine that you do not know calls itself your router:`,
             false, "Block it all the same", () => setBlock(ip, action, reason, null, true));
    }
    if (res.ok && res.warning) notice(action === "block" ? `Saved, but it may do nothing: ${res.warning}` : res.warning);
    else if (res.ok) notice(action === "block" ? `Block rule added for ${res.ip}, until you undo it. Windows Firewall should now stop what comes in from it, on every network. That was not tried out.${
      res.ip.includes(":") ? " A device with such an IPv6 address has others, and may come back with one of those." : ""}`
      : `No longer blocked: ${res.ip}.`, true);
    await refresh();
    if (btn) { btn.disabled = false; btn.textContent = label; }
    back();
    return res.ok;
  }

  /* ---------- programs that let somebody else control this PC ---------- */
  // Closing one can lock out its owner, who then cannot undo it: the server asks back, and this is about which.
  let toolAsk = null;
  const askedTwice = (t) => toolAsk && toolAsk.id === t.tool && !t.byName;
  const toolButtons = (t) => askedTwice(t) ? `
        <p><strong>${toolAsk.ask === "yes" ? "Somebody is connected through it now." : "Somebody may be connected through it now."}</strong>
          If that is you, working on this PC from somewhere else: you lose the connection, and can only undo this at the PC itself.
          If somebody phoned you, close it.</p>
        <div class="row">
          <button class="btn danger big" data-tool="sure" data-id="${esc(t.tool)}">Yes, close it</button>
          <button class="btn big" data-tool="leave" data-id="${esc(t.tool)}">No, leave it running</button>
        </div>` : `
        <div class="row">
          ${t.byName ? "" : `<button class="btn danger big" data-tool="stop" data-id="${esc(t.tool)}">Stop it now</button>`}
          <button class="btn big" data-tool="mine" data-id="${esc(t.tool)}" data-place="${esc(t.place)}">I use this myself</button>
        </div>`;
  const toolNote = (t, twice) => t.byName
    ? `Only the name of the file says that this is ${esc(t.name)}, so FirewallMate does not close it.
          To close it yourself, press Ctrl+Shift+Esc, choose it in the list and press End task.<br>Where it is: ${esc(t.path)}`
    : `${askedTwice(t) ? "Once closed, it stays closed until you undo it, while FirewallMate runs."
          : `Stop it now closes ${esc(t.name)} and keeps it closed until you undo it, while FirewallMate runs.`}
          While somebody can see your screen, do not open your bank, passwords or codes.
          ${askedTwice(t) ? "" : "If you are using this PC through it right now, you lose the connection."}
          ${t.installed && !twice ? "" : `<br>Where it is: ${esc(t.path)}`}`;

  const stepsOf = new Set();        // whose steps were opened again
  function renderTools(r) {
    const asked = r.running.filter((t) => !t.mine && !t.stopped);
    // One that could not be closed stays here, and what was read once can be opened again
    const shown = (t) => t.left || !t.read || stepsOf.has(t.tool), told = r.stopped.filter(shown);
    if (toolAsk && !asked.some((t) => t.tool === toolAsk.id)) toolAsk = null;
    const same = (t) => r.running.filter((o) => o.tool === t.tool && !o.mine).length > 1;
    // Any program can start hundreds of copies: three of each are shown, and first those that can be closed here.
    const by = {}, more = (t) => (by[t.tool][2] === t ? by[t.tool].length - 3 : 0);
    asked.sort((a, b) => a.byName - b.byName).forEach((t) => (by[t.tool] = by[t.tool] || []).push(t));
    draw($("tools"), asked.filter((t) => by[t.tool].indexOf(t) < 3).map((t) => `
      <section class="scam">
        <h2>${esc(t.name)} ${t.fresh && Date.now() / 1000 - t.since < 600 ? "has just started" : "is running"}</h2>
        <p>It can let someone else see and control this PC.</p>
        <p><strong>Did somebody phone you and ask you to install or open it? Then hang up.</strong>
          Banks, Microsoft and the police do not ask for this.</p>
        <p class="scam-now">${t.inside.length
          ? `Another computer is connected to it now (${esc(t.inside.join(", "))}).`
          : t.out ? "It has connected to the internet. That is how somebody can get in. Whether somebody is in cannot be seen from here."
          : "It has not been seen connecting to the internet yet."}</p>
        ${toolButtons(t)}
        <p class="scam-small">${toolNote(t, same(t))}</p>${more(t) > 0
          ? `<p><strong>${more(t)} more of that name ${more(t) === 1 ? "is" : "are"} running and not shown here.</strong></p>` : ""}
      </section>`).join("") + told.map((t) => `
      <section class="scam ${t.left ? "" : "is-done"}">
        <h2>${t.left ? `${esc(t.name)} could not be closed` : `${esc(t.name)} is closed`}</h2>
        ${t.left ? "<p><strong>Switch off the Wi-Fi or pull out the internet cable now.</strong> Then restart the PC.</p>" : ""}
        <p>If somebody was in this PC, do this now:</p>
        <ol>
          <li>Hang up the phone, and do not answer if they call again.</li>
          <li>Disconnect this PC from the internet: switch off the Wi-Fi or pull out the cable.</li>
          <li>Phone your bank. Use the number on your card, not one that the caller gave you.</li>
          <li>Change your passwords from another device, email and bank first.</li>
          <li>Have somebody you trust look at this PC before you use it for money again.</li>
        </ol>
        <div class="row">
          ${t.left ? "" : `<button class="btn big" data-tool="${t.read ? "fold" : "read"}" data-id="${esc(t.tool)}">I have read this</button>`}
          <button class="btn" data-tool="undo" data-id="${esc(t.tool)}">Undo: let ${esc(t.name)} run again</button>
        </div>
        <p class="scam-small">It stays closed while FirewallMate is running.${r.unsaved
          ? " This could not be saved, so it ends when FirewallMate restarts." : ""}
          To uninstall it, disconnect from the internet, press Undo here, and then uninstall it under Installed apps
          in Windows. Before that, its uninstaller can be closed too.</p>
      </section>`).join(""));
    const known = [
      ...r.stopped.filter((t) => !shown(t)).map((t) => `<span class="chip">Kept closed: ${esc(t.name)}
        <button class="btn" data-tool="steps" data-id="${esc(t.tool)}">What to do now</button>
        <button class="btn" data-tool="undo" data-id="${esc(t.tool)}">Let it run again</button></span>`),
      ...r.running.filter((t) => t.mine).map((t) => `<span class="chip">${esc(t.name)} is running; you use it yourself
        <button class="btn" data-tool="notmine" data-id="${esc(t.tool)}" data-place="${esc(t.place)}">Warn me again</button></span>`)];
    if (r.problem) known.push(`<span class="chip c-warn">Remote-control programs could not be looked for: ${esc(r.problem)}</span>`);
    draw($("tools-known"), known.length ? `<div class="row tools-known">${known.join("")}</div>` : "");
    [$("tools"), $("tools-known")].forEach((host) => each(host, "[data-tool]").forEach((b) => b.addEventListener("click", async () => {
      const back = hold(b), label = b.textContent, does = b.dataset.tool, id = b.dataset.id;
      b.disabled = true;
      if (does === "sure") b.textContent = "Closing it…";
      const sure = does === "sure";
      if (does === "steps") stepsOf.add(id); else stepsOf.delete(id);
      const res = ["leave", "steps", "fold"].includes(does) ? {}
        : await post("/api/remote", { action: sure ? "stop" : does, tool: id, place: b.dataset.place, sure });
      toolAsk = res.ask ? { id, ask: res.ask } : null;
      await refresh();
      b.disabled = false; b.textContent = label;
      back();
    })));
  }

  /* ---------- threat lists ---------- */
  const RELEASES = "https://github.com/AkandaAshraf/FirewallMate/releases/latest";
  const out = (href, text) => `<a href="${esc(href)}" target="_blank" rel="noopener noreferrer">${esc(text)}</a>`;
  let listsOn = false;

  function renderLists(l, version) {
    $("lists-card").hidden = !l;
    if (!l) { draw($("lists-ask"), ""); return; }
    listsOn = l.on;
    draw($("lists-ask"), (l.asked ? "" : `
      <section class="card lists-ask">
        <h2>Warn me about known bad addresses?</h2>
        <p>FirewallMate can download public lists of addresses that criminals use, once a day. It then tells you when
          this PC connects to one of them, or when one connects to this PC. For the Spamhaus list that is a
          warning. For the Emerging Threats list it is mostly only a note on this page, without a Windows notification. It
          blocks nothing by itself.</p>
        <p>The lists come from Spamhaus and Emerging Threats. Like every website, they see the internet address of your
          PC and the time, and also that FirewallMate is asking. Your connections are not sent: they are compared here,
          on this PC. At the same time it asks GitHub whether there is a newer FirewallMate, and tells you. It installs
          nothing.</p>
        <div class="row">
          <button class="btn big" data-lists="yes">Yes, once a day</button>
          <button class="btn big" data-lists="no">No</button>
        </div>
        <p class="ai-help">You can change this later in the card Threat lists, also the time of day.</p>
      </section>`) + (l.on && l.release.newer ? `
      <div class="row tools-known"><span class="chip c-info">FirewallMate ${esc(l.release.latest)} is out. You have
        ${esc(version)}. ${out(RELEASES, "See what is new")}</span></div>` : ""));
    each($("lists-ask"), "[data-lists]").forEach((b) => b.addEventListener("click", () =>
      respondTo({ on: b.dataset.lists === "yes" }, b, "/api/lists/choose", b.dataset.lists === "yes"
        ? "On. The first download starts within a few minutes." : "Off. No list is downloaded.")));

    const used = l.groups.filter((g) => g.inUse).length;
    $("lists-count").textContent = l.on ? `${l.groups.reduce((n, g) => n + (g.inUse ? g.entries : 0), 0)} in use` : "off";
    $("lists-state").textContent = l.known === false ? "the settings cannot be read: no list is downloaded or compared"
      : !l.on ? "off: no list is downloaded or compared"
      : l.running ? "downloading…" : used === l.groups.length ? "on" : used ? "on, but one list is missing" : "on, no list yet";
    $("lists-state").className = `chip ${l.on && used === l.groups.length ? "c-good" : l.on && !l.running ? "c-warn" : ""}`;
    const hours = [...Array(24).keys()].map((h) => `${String(h).padStart(2, "0")}:00`);
    const times = hours.includes(l.at) ? hours : [...hours, l.at].sort();
    draw($("lists-at"), times.map((t) => `<option value="${esc(t)}">${esc(t)}</option>`).join(""));
    if (document.activeElement !== $("lists-at")) $("lists-at").value = l.at;
    $("lists-at").disabled = !l.on;
    $("lists-now").hidden = !l.on;
    $("lists-now").disabled = l.running || l.wait > 0;
    $("lists-now").title = l.wait > 0
      ? `The owners of the lists ask for a pause between two downloads: ${Math.ceil(l.wait / 60)} minutes left` : "";
    $("lists-toggle").textContent = l.on ? "Switch off" : "Switch on";
    say("lists-help", [
      l.on ? "If this PC is off at that time, the download comes soon after the next start." : "",
      l.on && l.release.problem ? `Whether there is a newer FirewallMate could not be found out: ${l.release.problem}.`
        : l.on && l.release.latest && !l.release.newer ? "There is no newer FirewallMate." : "",
      l.leftOut ? `${l.leftOut} more connections with listed addresses did not fit in the list.` : ""].filter(Boolean).join(" "));
    draw($("lists-rows"), l.groups.map((g) => `<tr>
      <td>${out(g.link, g.name)}<br><span class="dim">${esc(g.about)}. ${esc(g.note || g.credit)}</span></td>
      <td class="num">${esc(g.entries || "–")}</td>
      <td>${g.age === null ? "never" : esc(agoSeconds(Date.now() / 1000 - g.age))}</td>
      <td>${!l.on ? "not used" : g.inUse ? "in use" : g.age === null ? "none yet" : "too old, not used"}${
        g.problem && l.on ? `<br><span class="dim">Last download: ${esc(g.problem)}${g.inUse ? ". The one before stays in use" : ""}.</span>` : ""}</td>
    </tr>`).join(""));
  }

  /* ---------- detection patterns ---------- */
  let patternsDaily = true;

  function renderPatterns(p) {
    $("patterns-card").hidden = !p;
    if (!p) return;
    patternsDaily = p.daily;
    const have = p.version ? `Version ${p.version} of ${p.made}` : "No pattern database";
    say("patterns-count", p.version ? `${p.entries} patterns` : "none");
    say("patterns-state", p.running ? "looking for a newer one…" : !p.version ? "none"
      : p.kind === "program" && p.setUp ? "needs a newer FirewallMate"
      : p.expired ? `out of date since ${p.expires}` : !p.setUp ? "as it came with the program"
      : p.fault || p.gone ? "the downloaded one is not in use"
      : p.kind === "held" ? "no check can be made"
      : p.kind && p.kind !== "same" && p.kind !== "updated" ? "last check failed" : "up to date as far as known");
    $("patterns-state").className = `chip ${p.running ? "" : p.expired || p.failingDays || p.fault || p.gone
      || (p.setUp && p.kind && p.kind !== "same" && p.kind !== "updated") ? "c-warn" : p.version ? "c-good" : ""}`;
    $("patterns-now").hidden = !p.setUp;
    $("patterns-daily").hidden = !p.setUp;
    $("patterns-now").disabled = p.running || p.wait > 0;
    $("patterns-now").title = p.wait > 0 ? `The last check was a moment ago: ${p.wait} seconds left` : "";
    say("patterns-daily", p.daily ? "Daily check: on" : "Daily check: off");
    $("patterns-daily").setAttribute("aria-pressed", String(Boolean(p.daily)));
    const checked = p.checked ? `Last check ${agoSeconds(p.checked)}: ` : "";
    say("patterns-result", !p.setUp
      ? `${have}. Pattern updates are not set up in this version of FirewallMate: the patterns come with the program and are renewed with it. Nothing is downloaded.`
      : p.running ? `${have}. Looking for a newer one…`
      : p.kind === "program" ? `${checked}a newer database is there, but ${p.problem}. Update FirewallMate to get it. ${have} stays in use.`
      : p.kind === "held" ? `No newer one can be looked for: ${p.problem}. ${have} stays in use.`
      : p.problem ? `${checked}the update failed: ${p.problem}. ${have} stays in use.`
      : p.result ? `${checked}${p.result}`
      : `${have}. ${p.daily ? "No check has been made yet: the first one comes a few minutes after the start." : "No check has been made yet."}`);
    say("patterns-help", [
      p.version ? `In use: version ${p.version}, made ${p.made}, good until ${p.expires}, ${
        p.downloaded ? "downloaded" : "as it came with the program"}.` : "",
      p.changed ? `What the last update changed: ${p.changed}.` : "",
      p.expired && p.setUp ? `It is past that date. Its patterns stay in use. ${p.kind === "program" ? "The newer one needs a newer FirewallMate."
        : p.kind === "held" ? "No newer one can be looked for now."
        : !p.daily ? "The daily check is off, so no newer one was looked for: press Update now."
        : p.problem ? "The last check failed. If that goes on, somebody may be keeping updates from this PC: press Update now."
        : p.kind === "updated" ? "The last check brought a newer one, and that is out of date too: none was published since, or somebody hands an old one to this PC."
        : p.kind ? "The last check found no newer one: none was published yet, or somebody keeps it from this PC."
        : "A newer one is looked for soon."}` : "",
      p.failingDays ? `No check got through for ${p.failingDays} days.` : "",
      p.gone ? `This PC has had version ${p.remembered}, and that file is missing or damaged. Nothing older than it is taken.` : "",
      p.fault ? `${p.fault[0].toUpperCase()}${p.fault.slice(1)}.` : "",
      p.setUp && !p.daily ? "The daily check is off: a newer database comes only when you press Update now." : "",
      p.setUp && p.daily && p.kind !== "held" ? `A newer one is looked for ${p.expired && p.kind !== "program" ? "every two hours" : "once a day"}.` : ""].filter(Boolean).join(" "));
  }

  /* ---------- main loop ---------- */
  // An all-clear that nobody stands behind any more is worse than none. With a
  // fault it runs, and what is wrong is only that it could not make this page.
  function showOffline(fault) {
    if (locked) return;
    document.body.dataset.threat = "clear";
    document.body.dataset.offline = "1";
    say("headline", fault ? "This page could not be made" : "Not connected");
    say("note", fault ? `FirewallMate runs, but could not make this page: ${fault}. What it shows is out of date.`
      : "FirewallMate does not answer. This page is out of date.");
    $("checked").textContent = "";
    $("foot-live").textContent = fault ? "out of date" : "reconnecting…";
    signedIn.title(`${fault ? "Out of date" : "Not connected"} - FirewallMate`);
  }

  function renderHead(state) {
    delete document.body.dataset.offline;
    if (locked) { locked = false; delete document.body.dataset.locked; }
    document.body.dataset.threat = state.threatLevel;
    looked = Boolean(state.ok);
    say("headline", state.headline);
    // In the title too, so that a minimised window still signals trouble.
    const crit = state.counts.critical;
    signedIn.title(crit ? `(${crit}) ⚠ FirewallMate` : "FirewallMate");
    document.body.classList.toggle("zt-off", state.zt.installed === false);
    document.body.classList.toggle("zt-stopped", state.zt.installed !== false && Boolean(state.zt.stopped));

    const c = state.counts, missed = (state.unchecked || []).length;
    const note = !state.ok && !state.events.length
      ? (state.starting ? "Waiting for the first look at this PC." : "Nothing is known about this PC yet. FirewallMate keeps trying.")
      : state.threatLevel === "clear"
      ? "Watching this PC."
      : `${c.critical} critical · ${c.warning} warning · ${c.info} note${c.info === 1 ? "" : "s"}` +
        (missed ? ` · ${missed} thing${missed === 1 ? "" : "s"} not checked` : "");
    say("note", note);
    $("checked").textContent = state.threatLevel === "clear"
      ? `Last checked at ${new Date(state.ts || Date.now()).toLocaleTimeString()}.` : "";

    const set = (id, v, cls) => {
      const el = $(id);
      el.textContent = count(v);
      el.className = "readout-v " + (v ? cls : "is-zero");
    };
    set("n-crit", c.critical, "is-crit");
    set("n-warn", c.warning, "is-warn");
    // what was found counts, also when the check of the rest failed
    if (c.critical) $("n-crit").textContent = c.critical;
    if (c.warning) $("n-warn").textContent = c.warning;
    set("n-peers", state.zt.peerCount, "is-good");
    // "none" is not what is known when ZeroTier could not be read. Where it is switched off, it is
    if ((state.errors || {}).zt || (state.errors || {}).zerotier) $("n-peers").textContent = "–";

    $("mast-sub").textContent = state.zt.address ? `ZeroTier node ${state.zt.address}` : "a second pair of eyes on your firewall";
    $("foot-host").textContent =
      `${state.host || "?"} · ${state.elevated || !state.ok ? "" : "without administrator rights · "}${new Date(state.ts || Date.now()).toLocaleTimeString()}`;
    $("foot-live").textContent = state.stale || !(state.ok || state.starting) ? "stale" : "live";
  }

  // The timer waits its turn while a request is under way; what follows a click
  // does not. So answers can come in another order than they were asked for, and
  // one that a newer answer has overtaken is not shown, whatever it says.
  let asked = 0, shown = 0, waiting = 0;
  async function refresh() {
    const mine = ++asked;
    let state = null, out = false, fault = "";
    waiting += 1;
    try {
      const resp = await signedIn.fetch("/api/state", { cache: "no-store", signal: AbortSignal.timeout(WAIT_MS) });
      out = resp.status === 401 || resp.status === 403;
      if (resp.status === 500) fault = (await resp.json()).error;
      if (resp.ok) state = await resp.json();
    } catch { /* no answer */ } finally {
      waiting -= 1;
    }
    if (mine < shown) return;
    shown = mine;
    if (out) { showLocked(); return; }
    if (!state) { showOffline(fault); return; }

    part("the top of the page", () => renderHead(state));
    part("Check again after", () => renderCheckAfter(state.checkAfter));
    part("Threat lists", () => renderLists(state.lists, state.version));
    part("Detection patterns", () => renderPatterns(state.patterns));
    $("foot-version").textContent = `FirewallMate ${state.version || ""}`;
    for (const id of ["mast-version", "about"]) $(id).hidden = false;
    $("btn-notify").textContent = state.notify ? "Notifications: on" : "Notifications: off";
    $("btn-notify").setAttribute("aria-pressed", String(Boolean(state.notify)));
    $("btn-notify").title = state.notify ? "Press to switch them off. This page and the history go on." : "Press to switch them on";
    blockProblem = state.blockProblem || "";
    asksFirst = state.asksFirst === true;
    aiState = state.advisor || {};
    part("what could not be checked", () => renderBanners(state));
    part("hidden findings", () => renderHidden(state.hidden || []));
    part("answers of the AI", () => { aiQuestions = new Map((state.questions || []).map((q) => [q.key, q])); });
    part("the trial", () => renderTrial(state.trial));
    trustedIps = new Set((state.allowlist || {}).ips || []);
    movedIps = new Set((state.ztMoved || []).map((m) => m.ip));
    part("Blocked", () => renderBlocked(state.blocked || [], state.blockedKnown));
    part("remote-control programs", () => { if (state.remote) renderTools(state.remote); });
    part("what was found", () => renderAlerts(state.events, state.ok, state.stale || (state.unchecked || []).length > 0,
      state.eventsLeftOut, state.starting), () => renderTitles(state.events));
    // Not made here, or already missing in what was read: either way an empty list is no answer.
    const unmade = state.errors || {}, noConns = unmade.connections || unmade.tcp, noNets = unmade.zerotier || unmade.zt;
    const noVpns = ["other VPNs", "network adapters", "WireGuard", "OpenVPN"].some((what) => (state.unchecked || []).includes(what));
    part("ZeroTier", () => drawSchematic(state, noNets, noConns));
    if (Array.isArray(state.sensitivePorts)) SENSITIVE = new Set(state.sensitivePorts);
    part("Reaching in now", () => renderConns(state.ztConnections || [], state.inboundElsewhere || [], state.connectionsLeftOut,
      noConns));
    part("ZeroTier networks", () => renderNets(state.zt.networks, noNets));
    part("ZeroTier devices", () => renderPeers(state.zt.peers, state.zt, noNets));
    part("VPNs on this PC", () => renderVpns(state.vpns || [], state.allowlist || {}, unmade.vpns, noVpns, unmade.trusted));
    part("Trusted", () => renderAllowlist(state.allowlist, state.accountAddresses || [], (state.ztMoved || []).filter((m) => m.held), unmade.trusted));
    part("AI second opinion", () => renderAdvice(state.advice, state.advisor));
    part("AI firewall", () => renderResponse(state.response));
    loadConnections();
  }

  $("cx-which").addEventListener("change", () => renderConnections());
  $("cx-search").addEventListener("input", () => renderConnections());
  $("resp-mode").addEventListener("change", () => { respTouched = Date.now(); });
  $("resp-use").addEventListener("click", (e) => {
    const pick = $("resp-mode");
    respondTo({ action: "mode", mode: pick.value }, e.currentTarget, "/api/respond",
              `In use: ${pick.selectedOptions[0].textContent}.`);
  });
  $("test-go").addEventListener("click", (e) =>
    respondTo({ action: "test", address: $("test-address").value }, e.currentTarget));
  $("test-stop").addEventListener("click", (e) => respondTo({ action: "test-stop" }, e.currentTarget));
  // Stopping stays quick, but it cannot be undone: the second click does it.
  let stopAt = 0;
  const stopLabel = $("resp-stop").textContent;
  $("resp-stop").addEventListener("click", (e) => {
    const since = Date.now() - stopAt;
    if (since < 6000 && since >= FW_SETTLE_MS) {
      stopAt = 0;
      e.currentTarget.textContent = stopLabel;
      respondTo({ action: "stop" }, e.currentTarget, "/api/respond",
                "Stopped: temporary blocks lifted, suggestions closed, advice only from now on. Alerts go on.");
    } else if (since >= 6000) {
      stopAt = Date.now();
      e.currentTarget.textContent = "Click again: lift all, close all";
      setTimeout(() => { if (Date.now() - stopAt >= 6000) $("resp-stop").textContent = stopLabel; }, 6100);
    }
  });
  document.querySelectorAll("[data-fixed]").forEach((b) =>
    b.addEventListener("click", () => askAI(b.dataset.fixed, b)));
  $("past").addEventListener("toggle", () => { if ($("past").open) loadPast(); });
  $("btn-notify").addEventListener("click", (e) =>
    respondTo({ on: e.currentTarget.getAttribute("aria-pressed") !== "true" }, e.currentTarget, "/api/notify"));

  $("lists-at").addEventListener("change", (e) =>
    respondTo({ on: true, at: e.currentTarget.value }, e.currentTarget, "/api/lists/choose",
      `From now on at ${e.currentTarget.value}.`));
  $("lists-now").addEventListener("click", (e) =>
    respondTo({}, e.currentTarget, "/api/lists/now", "The download has started."));
  $("lists-toggle").addEventListener("click", (e) =>
    respondTo({ on: !listsOn }, e.currentTarget, "/api/lists/choose", listsOn
      ? "Off. No list is downloaded or compared any more." : "On. The first download starts within a few minutes."));

  $("patterns-now").addEventListener("click", (e) =>
    respondTo({}, e.currentTarget, "/api/patterns/now", "Looking for newer detection patterns."));
  $("patterns-daily").addEventListener("click", (e) =>
    respondTo({ on: !patternsDaily }, e.currentTarget, "/api/patterns/daily", patternsDaily
      ? "Off. A newer pattern database comes only when you press Update now."
      : "On. A newer pattern database is looked for once a day."));

  $("check-after").addEventListener("change", (e) =>
    respondTo({ seconds: Number(e.currentTarget.value) }, e.currentTarget, "/api/check-after",
      `From now on it rests ${e.currentTarget.value} seconds after each check.`));

  $("btn-toast").addEventListener("click", async (e) => {
    const btn = e.currentTarget, back = hold(btn);
    btn.disabled = true;
    const res = await post("/api/test-toast");
    if (res.ok) notice("Sent. It should be in the corner of your screen. If it is only in the notification centre, "
      + "Do Not Disturb is on in Windows, and it hides real alerts in the same way.", true);
    btn.disabled = false;
    back();
  });

  $("btn-ack").addEventListener("click", (e) =>
    respondTo({}, e.currentTarget, "/api/acknowledge", "You will be notified again about what goes on."));

  $("allow-add").addEventListener("click", () => {
    const v = $("allow-value").value.trim();
    if (!v) return;
    trust($("allow-bucket").value, v).then((ok) => { if (ok) $("allow-value").value = ""; });
  });
  $("allow-value").addEventListener("keydown", (e) => {
    if (e.key === "Enter") $("allow-add").click();
  });

  $("block-add").addEventListener("click", () => {
    const v = $("block-value").value.trim();
    if (!v) return;
    setBlock(v, "block", "blocked by hand from the dashboard", $("block-add"))
      .then((ok) => { if (ok) $("block-value").value = ""; });
  });
  $("block-value").addEventListener("keydown", (e) => {
    if (e.key === "Enter") $("block-add").click();
  });

  $("fw-search").addEventListener("input", () => { fwOnly = null; renderFirewall(); });
  $("fw-all").addEventListener("change", () => { fwOnly = null; renderFirewall(); });
  $("fw-reload").addEventListener("click", async (e) => {
    const btn = e.currentTarget, back = hold(btn);
    btn.disabled = true;
    await fwLoad(true);
    btn.disabled = false;
    back();
  });

  refresh();
  setInterval(() => { if (signedIn.due() && !waiting) refresh(); }, 4000);
  fwLoad(false);
  for (const keep of [fwKeep, pastKeep]) {
    setInterval(keep, 60000);
    document.addEventListener("visibilitychange", keep);
  }
})();
