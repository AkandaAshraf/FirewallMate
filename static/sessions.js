/* FirewallMate Active Sessions: dashboard controller. */
(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);
  const esc = (s) =>
    String(s ?? "").replace(/[&<>"']/g, (c) =>
      ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

  // Until this PC was looked at once, an empty list says nothing, and 0 is no count.
  // The same for a part of the look that failed. `part` is the name the collector reports it under.
  let looked = true, latest = null;
  const failed = (part) => Boolean(((latest || {}).errors || {})[part]);
  const none = (text, part) => (!looked ? "Not known yet: this PC has not been looked at."
    : failed(part) ? "Not known: this list could not be read." : text);
  const count = (n, part) => (looked && (n || !failed(part)) ? n : "–");

  let filter = "";

  // Every few seconds all tables are worked out again. One is put on the screen only
  // when it differs, so that what somebody has selected to copy stays selected.
  const drawn = new WeakMap();
  function draw(host, html) {
    if (drawn.get(host) === html) return;
    host.innerHTML = html;
    drawn.set(host, html);
  }

  // A few thousand rows take the page seconds to draw, just when somebody floods
  // this PC. The rest is counted, and the filter looks at all of them.
  const MOST_ROWS = 300;
  function table(host, rows, columns, row, empty) {
    draw(host, rows.length
      ? rows.slice(0, MOST_ROWS).map(row).join("")
        + (rows.length > MOST_ROWS ? `<tr><td colspan="${columns}"><div class="empty">${rows.length - MOST_ROWS} more are not shown.${
          host.id === "conn-rows" ? " What came in is listed first. The filter above looks at all of them." : ""}</div></td></tr>` : "")
      : `<tr><td colspan="${columns}"><div class="empty">${empty}</div></td></tr>`);
  }

  const scopeCell = (s) =>
    `<span class="dot s-${esc(s)}"></span><span class="dim">${esc(s)}</span>`;

  const fmtTime = (iso) => {
    if (!iso) return "-";
    const d = new Date(iso);
    return isNaN(d) ? String(iso).slice(0, 19).replace("T", " ") : d.toLocaleString();
  };

  const fmtIdle = (sec) => {
    if (sec === null || sec === undefined) return "-";
    if (sec < 60) return sec + "s";
    if (sec < 3600) return Math.floor(sec / 60) + "m";
    return Math.floor(sec / 3600) + "h";
  };

  /* ---------- tabs ---------- */
  const tabs = [...document.querySelectorAll(".tab")];
  tabs.forEach((t) =>
    t.addEventListener("click", () => {
      tabs.forEach((o) => {
        o.setAttribute("aria-selected", String(o === t));
        $(o.dataset.panel).classList.toggle("panel-hidden", o !== t);
      });
    }));

  /* ---------- renderers ---------- */
  function renderLogons(d) {
    const rows = d.logonSessions || [];
    draw($("logon-rows"), rows.length
      ? rows.map((s) => {
          return `<tr>
            <td><span class="ip">${esc(s.account || "?")}</span></td>
            <td><span class="chip ${s.remote ? "c-warn" : "c-good"}">${esc(s.type)}</span></td>
            <td class="dim">${esc(fmtTime(s.startTime))}</td>
            <td class="faint">${esc(s.logonId)}</td>
          </tr>`;
        }).join("")
      : `<tr><td colspan="4"><div class="empty">${none("No sign-in sessions readable. That needs administrator rights: open this page from its shortcut.", "logonSessions")}</div></td></tr>`);
  }

  function renderProcs(d) {
    const rows = d.processes || [];
    draw($("proc-rows"), rows.length
      ? rows.map((p) => `<tr>
          <td><span class="ip">${esc(p.proc)}</span> <span class="faint">${esc(p.pid)}</span></td>
          <td>${Object.entries(p.scopes).map(([k, v]) =>
            `<span class="chip ${k === "zerotier" ? "c-zt" : "c-net"}">${esc(k)} ${esc(v)}</span>`).join(" ")}</td>
          <td class="num">${esc(p.count)}</td>
        </tr>`).join("")
      : `<tr><td colspan="3"><div class="empty">${none("No outbound connections.", "tcp")}</div></td></tr>`);
  }

  // Which of this PC's interfaces a connection uses: the door it came through.
  const VIA = { zt: "ZeroTier", vpn: "other VPN", lan: "local network",
                virtual: "virtual machine", loopback: "this PC", other: "unknown" };

  function renderConns(d) {
    let rows = d.established || [];
    if (filter) {
      const f = filter.toLowerCase();
      rows = rows.filter((r) =>
        [r.remote, r.local, r.proc, String(r.rport), String(r.lport), r.service, r.direction, r.scope, VIA[r.via],
          r.unlistened ? "no listener" : ""]
          .some((v) => String(v || "").toLowerCase().includes(f)));
    }
    $("c-conns").textContent = count((d.established || []).length, "tcp");
    if (rows.length > MOST_ROWS) {
      const first = (r) => (r.scope === "loopback" ? 2 : r.direction === "inbound" ? 0 : 1);
      rows = [...rows].sort((a, b) => first(a) - first(b));
    }
    table($("conn-rows"), rows, 7, (r) => {
          const isIn = r.direction === "inbound";
          // read from the port number, not from the program
          const service = (c) => (c.service ? ` <span class="chip c-warn">usually ${esc(c.service)}</span>` : "");
          return `<tr>
          <td>${scopeCell(r.scope)}</td>
          <td><span class="ip ${isIn ? "hot" : ""}">${esc(r.remote)}</span>
            ${isIn ? `<span class="chip c-warn">inbound</span>` : ""}
            ${r.unlistened ? `<span class="chip c-warn" title="Nothing is listening on this port now">no listener</span>` : ""}</td>
          <td class="num"><span class="port">${esc(r.rport)}</span>${isIn ? "" : service(r)}</td>
          <td class="dim">${esc(r.local)}:${esc(r.lport)}${isIn ? service(r) : ""}</td>
          <td><span class="chip ${r.via === "zt" ? "c-zt" : ""}">${esc(VIA[r.via] || r.via || "?")}</span></td>
          <td>${esc(r.proc)}</td>
          <td class="num faint">${esc(r.pid)}</td>
        </tr>`;
        }, filter && !failed("tcp") ? "Nothing matches that filter." : none("No established connections.", "tcp"));
  }

  function renderListen(d) {
    const rows = d.listening || [];
    $("c-listen").textContent = count(rows.length, "tcp");
    table($("listen-rows"), rows, 5, (r) => `<tr>
          <td><span class="addr-dim">${esc(r.local)}</span></td>
          <td class="num"><span class="port">${esc(r.lport)}</span></td>
          <td>${r.service ? `<span class="chip c-warn">usually ${esc(r.service)}</span>` : `<span class="faint">-</span>`}</td>
          <td class="dim">${esc(r.proc)}</td>
          <td>${r.exposed
            ? `<span class="chip c-warn" title="Not only for this PC. Whether the firewall lets anyone in is on the FirewallMate page.">listening</span>`
            : `<span class="chip c-good">local only</span>`}</td>
        </tr>`, none("Nothing is listening.", "tcp"));
  }

  function renderShares(d) {
    const s = d.smbSessions || [];
    $("c-shares").textContent = count(s.length, "smbSessions");
    table($("smb-rows"), s, 4, (r) => `<tr>
          <td><span class="ip ${r.onZt ? "hot" : ""}">${esc(r.clientIp)}</span>
            ${r.onZt ? `<span class="chip c-crit">zerotier</span>` : ""}</td>
          <td class="dim">${esc(r.clientUser)}</td>
          <td class="num">${esc(r.numOpens)}</td>
          <td class="num dim">${esc(fmtIdle(r.secondsIdle))}</td>
        </tr>`, none("Nobody has a file-share session open.", "smbSessions"));

    const f = d.smbOpenFiles || [];
    table($("smbfile-rows"), f, 3, (r) => `<tr>
          <td style="overflow-wrap:anywhere">${esc(r.path)}</td>
          <td class="dim">${esc(r.clientUser)}</td>
          <td class="dim">${esc(r.clientIp)}</td>
        </tr>`, none("No files are held open remotely.", "smbOpenFiles"));

    const sh = d.smbShares || [];
    draw($("share-rows"), sh.length
      ? sh.map((r) => `<tr>
          <td><span class="ip">${esc(r.name)}</span></td>
          <td class="dim" style="overflow-wrap:anywhere">${esc(r.path)}</td>
          <td class="faint">${esc(r.type)}</td>
        </tr>`).join("")
      : `<tr><td colspan="3"><div class="empty">${none("This PC offers no shares (or needs admin to list them).", "smbShares")}</div></td></tr>`);
  }

  function renderRdp(d) {
    const rows = d.rdpEvents || [];
    $("c-remote").textContent = count(rows.filter((r) => !r.here).length, "rdpLog");
    draw($("rdp-rows"), rows.length
      ? rows.map((r) => `<tr>
          <td class="dim">${esc(fmtTime(r.time))}</td>
          <td><span class="chip ${!r.here && (r.kind === "logon" || r.kind === "reconnect") ? "c-warn" : ""}">${esc(r.kind)}</span>${
            r.here ? ` <span class="faint">at this PC</span>` : ""}</td>
          <td class="dim" style="overflow-wrap:anywhere">${esc(String(r.msg || "").slice(0, 220))}</td>
        </tr>`).join("")
      : `<tr><td colspan="3"><div class="empty">${none("No remote desktop activity in the last 4 hours.", "rdpLog")}</div></td></tr>`);
  }

  function renderBanners(d) {
    const out = [];
    if (d.starting) { draw($("banners"), ""); return; }     // nothing has been read yet
    if (d.ok && !d.elevated) {
      out.push(`<div class="banner err"><span class="banner-k">Blind spot</span><span>
        Without admin rights this view can only show network connections. Sign-in sessions,
        file shares and remote desktop history stay hidden.
        Launch from the <strong>Active Sessions</strong> desktop shortcut for the full list.
      </span></div>`);
    }
    if (d.ok && d.stale) {
      const age = Number.isFinite(d.ageSeconds)
        ? (d.ageSeconds < 120 ? `${d.ageSeconds} seconds` : `${Math.round(d.ageSeconds / 60)} minutes`) : null;
      out.push(`<div class="banner err"><span class="banner-k">Stale</span><span>
        Showing the last good reading${age ? `, ${esc(age)} old` : ""}: the most recent look did not
        complete (${esc(d.staleReason || "unknown")}). Newer sign-ins and connections are not shown.
      </span></div>`);
    }
    const errs = Object.entries(d.errors || {});
    if (errs.length) {
      out.push(`<div class="banner"><span class="banner-k">Partial</span><span>
        Some parts could not be read: ${errs.map(([k, v]) =>
          `<strong>${esc(k)}</strong> (${esc(String(v).slice(0, 220))})`).join(", ")}
      </span></div>`);
    }
    if (d.fatal) out.push(`<div class="banner err"><span class="banner-k">Cannot look</span><span>${esc(d.fatal)}</span></div>`);
    draw($("banners"), out.join(""));
  }

  // One table that cannot be drawn must not take the others with it. What stands
  // there is then an old state, so it is named.
  const undrawn = new Set();
  function part(name, make) {
    try {
      make();
      undrawn.delete(name);
    } catch (e) {
      console.error(`${name}:`, e);
      undrawn.add(name);
    }
    draw($("undrawn"), undrawn.size ? `<div class="banner err"><span class="banner-k">Not shown</span><span>
      Could not be drawn, and may be out of date or missing: <strong>${esc([...undrawn].join(", "))}</strong>.
      </span></div>` : "");
  }

  /* ---------- main loop ---------- */
  // No second request while one is under way: on a slow PC they would queue up,
  // and an old answer could come after a newer one.
  let waiting = false;
  async function refresh() {
    waiting = true;
    let d, fault = "";
    try {
      const resp = await signedIn.fetch("/api/sessions", { cache: "no-store", signal: AbortSignal.timeout(20000) });
      if (resp.status === 401 || resp.status === 403) {
        // The dashboard was restarted (a session lasts as long as its
        // process) or the page was opened without the shortcut. What is on
        // screen is no longer being updated, so say so plainly.
        document.body.dataset.threat = "clear";
        document.body.dataset.locked = "1";
        $("headline").textContent = "Locked";
        $("note").textContent = "This window is no longer signed in.";
        $("foot-live").textContent = "locked";
        $("mast-version").hidden = true;            // after an update it is another one
        draw($("banners"), `<div class="banner err" role="alert"><span class="banner-k">Signed out</span><span>${
          signedIn.out("Active Sessions")}</span></div>`);
        return;
      }
      if (resp.status === 500) fault = (await resp.json()).error;
      if (!resp.ok) throw new Error("no answer");
      d = await resp.json();
    } catch {
      // What is on screen may no longer be true, so it must not look current.
      if (document.body.dataset.locked) return;
      document.body.dataset.threat = "clear";
      document.body.dataset.offline = "1";
      $("headline").textContent = fault ? "This page could not be made" : "Not connected";
      $("note").textContent = fault ? `FirewallMate runs, but could not make this page: ${fault}. What it shows is out of date.`
        : "FirewallMate does not answer. This page is out of date.";
      $("foot-live").textContent = fault ? "out of date" : "reconnecting…";
      signedIn.title(`${fault ? "Out of date" : "Not connected"} - Active Sessions`);
      return;
    } finally {
      waiting = false;
    }
    latest = d;
    looked = Boolean(d.ok);
    part("the top of the page", () => renderHead(d));
    part("what could not be read", () => renderBanners(d));
    part("Logon sessions", () => renderLogons(d));
    part("Talkative processes", () => renderProcs(d));
    part("Connections", () => renderConns(d));
    part("Listening", () => renderListen(d));
    part("File shares", () => renderShares(d));
    part("Remote desktop", () => renderRdp(d));
  }

  function renderHead(d) {
    delete document.body.dataset.offline;
    delete document.body.dataset.locked;
    $("mast-version").hidden = false;
    signedIn.title("Active Sessions");

    const zt = d.counts.byScope.zerotier || 0;
    const inet = d.counts.byScope.internet || 0;
    const logons = d.counts.logons || 0;
    // Only traffic someone else initiated warrants a warning tint; sessions we
    // opened ourselves (an outbound SSH, say) are normal.
    const { in: into, zerotier: ztIn, warn } = d.counts.reaching;
    // A list that could not be read is empty, and 0 would say that nobody is there.
    const told = (n, what, part) => (failed(part) ? `${what}s could not be read` : `${n} ${what}${n === 1 ? "" : "s"}`);

    const unread = Boolean(!d.ok || (d.errors || {}).tcp || d.stale);
    document.body.dataset.threat = d.starting ? "info" : warn || unread ? "warning" : "clear";
    $("headline").textContent = d.starting ? "Not checked yet"
      : !d.ok ? "The first look at this PC failed"
      : unread
      ? (d.stale ? "The last look at this PC failed" : "Could not read the network connections")
      : into > ztIn
      ? `${into} connection${into === 1 ? "" : "s"} in from other machines${ztIn ? `, ${ztIn} over ZeroTier` : ""}`
      : ztIn
      ? `${ztIn} ZeroTier peer${ztIn === 1 ? "" : "s"} connected in`
      : zt
        ? `${zt} outbound ZeroTier session${zt === 1 ? "" : "s"}, nothing reaching in`
        : `${d.counts.established} connections, none over ZeroTier`;
    $("note").textContent = !d.ok
      ? (d.starting ? "Waiting for the first look at this PC." : "Nothing is known about this PC yet. FirewallMate keeps trying.")
      : `${told(logons, "sign-in session", "logonSessions")} · ${told(d.counts.listening, "listening port", "tcp")} · ${told(d.counts.smb, "share session", "smbSessions")}`;

    const set = (id, v, cls, part) => {
      const el = $(id);
      el.textContent = count(v, part);
      el.className = "readout-v " + (v ? cls : "is-zero");
    };
    set("n-zt", zt, "is-good", "tcp");
    set("n-inet", inet, "is-warn", "tcp");
    set("n-logon", logons, "is-good", "logonSessions");

    $("c-logons").textContent = count(logons, "logonSessions");
    $("mast-sub").textContent = d.consoleUser || "who is on this PC";
    $("foot-host").textContent =
      `${d.host || "?"} · ${d.elevated || !d.ok ? "" : "without administrator rights · "}one check takes ${Number.isFinite(d.pollDurationMs) ? (d.pollDurationMs / 1000).toFixed(1) : "?"} s, then ${d.checkAfter} s pause`;
    $("foot-user").textContent = d.currentUser ? `running as ${d.currentUser}` : "";
    $("foot-live").textContent = d.stale || !(d.ok || d.starting) ? "stale" : "live";
  }

  $("conn-filter").addEventListener("input", (e) => {
    filter = e.target.value.trim();
    if (latest) renderConns(latest);
  });

  refresh();
  setInterval(() => { if (signedIn.due() && !waiting) refresh(); }, 4000);
})();
