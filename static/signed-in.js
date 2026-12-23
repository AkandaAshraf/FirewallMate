/* FirewallMate — what this window needs besides its cookie.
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
  return { fetch: (url, options = {}) =>
    fetch(url, { ...options, headers: { ...options.headers, "X-ZTS-Page": page } }) };
})();
