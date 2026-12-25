/* FirewallMate: what this window needs besides its cookie.
   A cookie goes to every port of 127.0.0.1, so whatever listens on another one
   can be sent it. The dashboard therefore also gives the window a value of its
   own, after the # of the address it opens. A browser sends that part to
   nobody, and sessionStorage keeps ports apart. */
const signedIn = (() => {
  "use strict";
  const NAME = "firewallmate-page";
  let page = "";
  const given = /^#page=([\w-]{32,64})$/.exec(location.hash);
  try {
    if (given) sessionStorage.setItem(NAME, given[1]);
    page = sessionStorage.getItem(NAME) || "";
  } catch { /* storage switched off: good until this page is loaded again */ }
  if (given) {
    page = given[1];
    history.replaceState(null, "", location.pathname);
  }

  // Which start of the dashboard this window was last signed in to, and whether it still is.
  let run = "", number = "", valid = false, restarted = false, outSince = null;
  async function ask(url, options = {}) {
    const resp = await fetch(url, { ...options, headers: { ...options.headers, "X-ZTS-Page": page } });
    const now = resp.headers.get("X-ZTS-Run") || "";
    if (resp.ok) {
      run = now;
      number = resp.headers.get("X-ZTS-Window") || "";
      valid = true;
      outSince = null;
    } else if (resp.status === 401) {
      valid = false;
      restarted = Boolean(run && now && run !== now);
    }
    return resp;
  }

  // The shortcut looks for this window by its title (ztmon/window.py). At its end stand 32 letters without a
  // width, a number nobody sees: the dashboard gives it only to a page that is signed in, and another one at
  // each start. A window without them, or with those of an earlier start, is of no use any more, and the
  // shortcut puts a new one in its place.
  function title(text) {
    const mark = valid && /^[0-9a-f]{8}$/.test(number) ? parseInt(number, 16).toString(2).padStart(32, "0") : "";
    document.title = text + mark.replaceAll("0", "\u200b").replaceAll("1", "\u200c");
  }

  // Signed out: what to say. A window is hardly ever signed in again by itself, so it asks only now and then.
  function out(name) {
    valid = false;
    outSince = performance.now();
    title(`Signed out - ${name}`);
    return `${restarted ? "FirewallMate was restarted or updated. " : ""}Open ${name} with its shortcut on the desktop;
      this window can be closed. What it shows is out of date.
      <button class="btn" data-close-window>Close this window</button>`;
  }
  const due = () => outSince === null || performance.now() - outSince >= 30000;

  document.addEventListener("click", (e) => {
    const button = e.target.closest("[data-close-window]");
    if (!button) return;
    window.close();
    // Still here? Then this browser lets a page close only what a page has opened.
    setTimeout(() => button.replaceWith(
      "Your browser does not let a page close this window. Close it with the X in its corner."), 500);
  });

  return { fetch: ask, title, out, due };
})();
