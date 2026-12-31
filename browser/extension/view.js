// Keylo's popover, shared by the frame under a field (menu.html) and the toolbar popup (popup.html).
// It holds no secrets: it shows names, usernames and sites, and asks the background worker to fill,
// copy or suggest. A login is filled only on the site it's saved for; a search result can only be
// copied. On a page Keylo flagged, nothing goes ahead without your consent in Keylo's own window. A
// sign-in form in a frame from another site than the page is filled only once you confirm it here.
"use strict";

const keyloView = (() => {
  const ICONS = {
    mark: '<img src="icons/32.png" width="20" height="20" alt="">',
    shield: '<svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10"/><path d="m9 12 2 2 4-4"/></svg>',
    alert: '<svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0"/><path d="M12 9v4M12 17h.01"/></svg>',
    search: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="11" cy="11" r="7"/><path d="m21 21-4.3-4.3"/></svg>',
    sparkle: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><path d="M12 3v4M12 17v4M3 12h4M17 12h4M6 6l2.5 2.5M15.5 15.5 18 18M6 18l2.5-2.5M15.5 8.5 18 6"/></svg>',
    open: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M15 3h6v6"/><path d="M10 14 21 3"/><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/></svg>',
    lock: '<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><rect x="3" y="11" width="18" height="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>',
    plug: '<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M9 2v6M15 2v6M6 8h12v4a6 6 0 0 1-12 0z"/><path d="M12 18v4"/></svg>',
    globe: '<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18"/></svg>',
    again: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 1 1-3-6.7L21 8"/><path d="M21 3v5h-5"/></svg>',
    back: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m15 18-6-6 6-6"/></svg>',
    more: '<svg viewBox="0 0 24 24" width="16" height="16" fill="currentColor"><circle cx="5" cy="12" r="1.8"/><circle cx="12" cy="12" r="1.8"/><circle cx="19" cy="12" r="1.8"/></svg>',
    user: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/></svg>',
    passkey: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="9" cy="7" r="4"/><path d="M3 21v-1a6 6 0 0 1 9-5.2"/><circle cx="17.5" cy="15.5" r="2.5"/><path d="M19.3 17.3 22 20l-1.5 1.5M20.5 18.5l-1 1"/></svg>',
    key: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="7.5" cy="15.5" r="5.5"/><path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/></svg>',
  };

  let ctx = "menu"; // "menu": the frame under a field; "popup": the toolbar popup
  const params = new URLSearchParams(location.search);
  // Keylo's window at the top right of the page, for a field inside a frame: it has a close button.
  const inSheet = params.get("frame") === "1";
  const passkeyKind = params.get("kind") === "create" ? "create" : "get"; // for mode "passkey"
  let mode = "login"; // "login", "suggest" or "both" (the field could be either); "passkey", "save"
  let field = {}; // the field's rules for a suggested password
  let page = null; // the last answer to "logins"
  let busy = false;
  let onSelect = null; // the current view's hook when a row is chosen

  const $ = (id) => document.getElementById(id);
  const NEVER = "keyloNeverSave"; // see background.js
  const verifierName = () => (page && page.verifier) || "your identity check";

  /** Our own icon markup (ICONS) as nodes. Never anything from a page. */
  function markup(html) {
    return new DOMParser().parseFromString(`<body>${html}</body>`, "text/html").body.childNodes;
  }

  function el(tag, props = {}, ...children) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (k === "html") e.append(...markup(v)); // only our own icon markup
      else if (k === "dataset") Object.assign(e.dataset, v);
      else if (k === "attrs") for (const [a, x] of Object.entries(v)) e.setAttribute(a, x);
      else e[k] = v;
    }
    for (const c of children) if (c != null && c !== false) e.append(c);
    return e;
  }
  const icon = (name, cls = "ic") => el("span", { className: cls, html: ICONS[name], ariaHidden: "true" });
  const button = (label, onclick, cls = "btn wide") => el("button", { className: cls, type: "button", textContent: label, onclick });

  function send(action, fields = {}) {
    return new Promise((resolve, reject) => {
      chrome.runtime.sendMessage({ type: ctx, action, ...fields }, (reply) => {
        if (chrome.runtime.lastError) return reject(new Error(chrome.runtime.lastError.message));
        if (!reply || reply.error) {
          const e = new Error((reply && reply.error) || "Keylo didn't answer.");
          for (const k of ["locked", "unlinked", "notRunning", "unreachable", "flagged", "needsConsent", "refused", "frameCheck", "noSite", "expired"]) e[k] = !!(reply && reply[k]);
          if (reply && typeof reply.verifier === "string") e.verifier = reply.verifier;
          e.outdated = (reply && reply.outdated) || null;
          return reject(e);
        }
        resolve(reply);
      });
    });
  }

  // Clickjacking: a page could make the popover invisible or cover it and trick a click. Chrome
  // reports whether this frame is actually visible (IntersectionObserver v2); act only when it is.
  //
  // Every click asks Chrome afresh. A watcher's last answer can go stale both ways: Chrome reports
  // "not visible" while something hides the page (a Windows Hello prompt over the browser, another
  // tab) and doesn't always say "visible" once it's back; and a cover the page adds later isn't
  // always reported before the click lands.
  let visible = true;
  let tracking = false;
  /** A fresh answer from Chrome: is this frame visible now? `null` where it can't tell. */
  function visibleNow() {
    return new Promise((done) => {
      try {
        const io = new IntersectionObserver((entries) => {
          io.disconnect();
          const last = entries[entries.length - 1];
          done(typeof last.isVisible === "boolean" ? last.isVisible : null);
        }, { trackVisibility: true, delay: 100 });
        io.observe(document.documentElement);
        setTimeout(() => { io.disconnect(); done(null); }, 1000);
      } catch {
        done(null);
      }
    });
  }
  function watchVisibility() {
    if (ctx !== "menu") return;
    try {
      const io = new IntersectionObserver((entries) => {
        const last = entries[entries.length - 1];
        if (typeof last.isVisible === "boolean") { visible = last.isVisible; tracking = true; }
      }, { trackVisibility: true, delay: 100 });
      io.observe(document.documentElement);
      // Back from behind another window or tab: ask again rather than keep the old answer.
      document.addEventListener("visibilitychange", () => {
        if (document.visibilityState !== "visible") return;
        io.unobserve(document.documentElement);
        io.observe(document.documentElement);
      });
    } catch {
      // Not supported (Firefox): rely on the other checks.
    }
  }
  async function allowed(e) {
    if (e && !e.isTrusted) return false;
    if (tracking) {
      const now = await visibleNow();
      if (now !== null) visible = now;
    }
    if (!visible) {
      say("Keylo's popover is covered or hidden on this page, so it won't act. Use the toolbar button instead.", true);
      return false;
    }
    return true;
  }

  /** The status line under the view. Every new view starts with it empty (see header). */
  function say(text, error = false) {
    const m = $("message");
    m.textContent = text;
    m.className = error ? "error" : "";
    m.hidden = !text;
    resize();
  }

  function resize() {
    if (ctx !== "menu") return;
    requestAnimationFrame(() => send("size", { height: Math.ceil(document.body.getBoundingClientRect().height) + 2 }).catch(() => {}));
  }

  // ------------------------------------------------------------------ frame: header, banner, footer

  /** Closes Keylo's window on the page, by what it's for. */
  function closeWindow() {
    if (mode === "passkey") return send("passkey-close").catch(() => {});
    if (mode === "save") return send("save-dismiss").catch(() => {});
    if (ctx === "menu") return send("close").catch(() => {});
    window.close();
  }

  /** The pill naming the site Keylo checked: green when it fills here, red when it won't. */
  function sitePill() {
    if (!page || !page.site) return null;
    if (page.warning) return el("span", { className: "site warn", title: page.warning.message }, icon("alert"), page.warning.pageSite || page.site);
    if (page.fillable === false) {
      return page.insecure
        ? el("span", { className: "site warn", title: "This page isn't secure" }, icon("alert"), page.site)
        : el("span", { className: "site", title: "Keylo doesn't fill this page" }, page.site);
    }
    return el("span", { className: "site", title: "The site Keylo checked" }, icon("shield", "ic ok"), page.site);
  }

  /** A new view: its title, the site, and the buttons at the top. Clears the status line. */
  function header(title, { pill = true } = {}) {
    say("");
    onSelect = null;
    const name = title || "Keylo";
    const close = ctx === "menu" && (inSheet || mode === "passkey" || mode === "save")
      ? el("button", { className: "x", type: "button", title: "Close", ariaLabel: "Close", textContent: "×", onclick: closeWindow })
      : null;
    const more = ctx === "popup"
      ? el("button", { className: "x more", type: "button", title: "Settings and feedback", ariaLabel: "Settings and feedback", html: ICONS.more, onclick: () => showSettings() })
      : null;
    const p = pill ? sitePill() : null;
    $("head").replaceChildren(el("span", { className: "mark", html: ICONS.mark, ariaHidden: "true" }),
      el("strong", { className: "ttl", textContent: name, title: name }), ...[p, more, close].filter(Boolean));
    // Keylo's windows on the page are dialogs; say what each is for.
    if (ctx === "menu" && (inSheet || mode === "passkey" || mode === "save")) {
      document.querySelector(".pop").setAttribute("role", "dialog");
      document.querySelector(".pop").setAttribute("aria-label", name);
    }
  }

  // When the app and this extension no longer fully understand each other (keylo.outdated): which
  // one to update, and how.
  const OUTDATED = {
    extension: ["Update the Keylo extension", "It's older than your Keylo app, so some things may not work. Your browser updates it on its own; to update now, choose Update on your browser's extensions page."],
    app: ["Update the Keylo app", "It's older than this extension, so some things may not work. Open Keylo to install its update."],
  };

  function banner() {
    const w = page && page.warning;
    const old = !w && page && OUTDATED[page.outdated];
    $("banner").hidden = !w && !old;
    if (old) {
      $("banner").replaceChildren(icon("alert"), el("div", {}, el("strong", { textContent: old[0] }), el("div", { textContent: old[1] })));
      return;
    }
    if (!w) return;
    const extra = w.consentable
      ? "Keylo won't fill or copy here unless you approve it in Keylo, with your identity check."
      : "Keylo won't fill your password here.";
    $("banner").replaceChildren(icon("alert"), el("div", {}, el("strong", { textContent: w.message }), el("div", { textContent: extra })));
  }

  function footer(...buttons) {
    buttons = buttons.filter(Boolean);
    $("foot").hidden = !buttons.length;
    $("foot").replaceChildren(...buttons);
  }
  const footButton = (name, label, onclick) => el("button", { className: "fb", type: "button", onclick }, icon(name), label);
  // A field's popover never offers New password: a sign-in field fills, and a sign-up field already
  // shows one (or offers it in the list). The toolbar popup offers it for any field.
  const newPasswordButton = () => (ctx === "popup" ? footButton("sparkle", "New password", () => showSuggest()) : null);
  const standardFooter = () => footer(
    footButton("search", "Search", () => showSearch()),
    newPasswordButton(),
    footButton("open", "Open Keylo", openKeylo));

  function main(...children) {
    $("main").replaceChildren(...children.filter(Boolean));
    rove();
    resize();
  }

  // ------------------------------------------------------------------ rows and keyboard

  function avatar(title) {
    return el("span", { className: "av", textContent: (title || "?").trim().charAt(0).toUpperCase() || "?", style: `background:${keyloFields.color(title)}`, ariaHidden: "true" });
  }

  /**
   * A login row: avatar, title, the line under it, tags. A row you can pick is an option in its list
   * (↑/↓ move, Enter picks); `readOnly` rows only show what Keylo is about to act on.
   */
  function row(login, { sub, onpick, trailing, selected, readOnly, kbd = "↵", label = "" } = {}) {
    const title = login.title || login.name;
    const under = sub != null ? sub : [login.username, login.site].filter(Boolean).join(" · ");
    const tags = [
      login.hasCode ? el("span", { className: "tag", textContent: "2FA", title: "Keylo fills the one-time code too" }) : null,
      login.blocked ? el("span", { className: "tag warn", textContent: "Blocked" }) : null,
    ].filter(Boolean);
    const r = el("div", { className: `row${login.blocked ? " blocked" : ""}${selected ? " on" : ""}${readOnly ? " static" : ""}`, title: login.name || "", dataset: { name: login.name || "" } },
      avatar(title),
      el("span", { className: "tx" },
        el("strong", { textContent: title }),
        el("span", { className: "us", textContent: under })),
      ...tags,
      trailing || null,
      readOnly ? null : el("span", { className: `kbd${kbd.length > 1 ? " says" : ""}`, textContent: kbd, title: label, ariaHidden: "true" }));
    if (readOnly) return r;
    r.setAttribute("role", "option");
    r.setAttribute("aria-selected", selected ? "true" : "false");
    r.setAttribute("aria-label", [title, under, login.hasCode ? "fills the one-time code too" : "", login.blocked ? "blocked on this page" : "", label].filter(Boolean).join(", "));
    r.tabIndex = selected ? 0 : -1;
    r.addEventListener("focus", () => select(r));
    if (onpick) {
      r.addEventListener("click", (e) => { if (!e.target.closest("button")) onpick(e); });
      r.addEventListener("keydown", (e) => { if (e.key === "Enter" && e.target === r) { e.preventDefault(); onpick(e); } });
    }
    return r;
  }

  const options = (scope = document) => [...scope.querySelectorAll('.row[role="option"]')];

  function select(r) {
    const list = r.closest(".list") || document;
    for (const o of options(list)) {
      if (o === r) continue;
      o.classList.remove("on");
      o.setAttribute("aria-selected", "false");
      o.tabIndex = -1;
    }
    r.classList.add("on");
    r.setAttribute("aria-selected", "true");
    r.tabIndex = 0;
    if (onSelect) onSelect(r);
  }

  /** One Tab stop per list (its chosen row), like a list in an app. */
  function rove(scope = document) {
    for (const list of scope.querySelectorAll(".list")) {
      const opts = options(list);
      if (opts.length && !opts.some((o) => o.tabIndex === 0)) opts[0].tabIndex = 0;
    }
  }

  // ↑/↓ move between rows, Enter acts on one (each row handles it), Esc closes.
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      e.preventDefault();
      closeWindow();
      return;
    }
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    const rows = options();
    if (!rows.length) return;
    e.preventDefault();
    const at = rows.indexOf(document.activeElement.closest?.(".row"));
    const next = at < 0 ? 0 : Math.min(Math.max(at + (e.key === "ArrowDown" ? 1 : -1), 0), rows.length - 1);
    rows[next].focus();
  });

  // ------------------------------------------------------------------ states

  function centered(...children) {
    return el("div", { className: "state" }, ...children);
  }
  const badge = (name, cls = "badge") => el("span", { className: cls, html: ICONS[name], ariaHidden: "true" });

  function passkeyTitle() {
    return passkeyKind === "create" ? "Save a passkey" : "Sign in with a passkey";
  }

  function showLocked(verifier) {
    if (verifier) page = { ...(page || {}), verifier };
    header(mode === "passkey" ? passkeyTitle() : undefined);
    banner();
    footer();
    const unlock = el("button", { className: "btn wide", type: "button", textContent: `Unlock with ${verifier || verifierName()}` });
    unlock.onclick = async (e) => {
      if (!(await allowed(e))) return;
      unlock.disabled = true;
      say("The prompt appears in Keylo, not on this page.");
      try {
        await send("unlock");
        say("");
        load();
      } catch (err) {
        unlock.disabled = false;
        say(err.message, true);
      }
    };
    main(centered(badge("lock"), el("strong", { textContent: "Keylo is locked" }),
      el("span", { className: "us", textContent: mode === "passkey" ? "Unlock to use your Keylo passkeys." : "Unlock to see your logins for this site." }), unlock));
    if (mode === "passkey") $("main").append(el("div", { className: "actions", style: "margin-top:8px" }, otherButton()));
    if (ctx === "menu") unlock.focus();
  }

  function showNotRunning() {
    page = null;
    header();
    banner();
    footer();
    main(centered(badge("lock"), el("strong", { textContent: "Keylo isn't open" }),
      el("span", { className: "us", textContent: "Your logins stay on this computer, in the Keylo app." }),
      button("Open Keylo", openKeylo)));
    // You clicked Keylo to get here: start it once without a second click. The button stays for
    // when it doesn't start.
    if (!startedOnce) {
      startedOnce = true;
      openKeylo();
    }
  }
  let startedOnce = false;

  /** The browser couldn't start Keylo's helper: Keylo isn't installed, or not set up for this browser. */
  function showUnreachable(e) {
    page = null;
    header();
    banner();
    footer();
    const get = button("Get Keylo", () => send("open-page", { page: "install" }).catch((err) => say(err.message, true)));
    const again = button("Try again", () => load(), "btn2 wide");
    main(centered(badge("plug"), el("strong", { textContent: "Keylo isn't set up in this browser yet" }),
      el("span", { className: "us", textContent: "Install the Keylo app and open it once. Then restart your browser." }),
      el("div", { className: "actions", style: "width:100%" }, get, again),
      el("details", { className: "details" }, el("summary", { textContent: "Details" }), el("p", { className: "us mono", textContent: e.message }))));
  }

  /** Anything else that went wrong while loading: what happened, and Try again. */
  function showError(message) {
    header();
    banner();
    footer(footButton("open", "Open Keylo", openKeylo));
    const again = button("Try again", () => load());
    main(centered(badge("alert"), el("strong", { textContent: "Keylo couldn't load your logins" }),
      el("span", { className: "us", textContent: message }), again));
    if (ctx === "menu") again.focus();
  }

  /** The toolbar popup over a tab that isn't a website: search and new passwords still work. */
  function showNoSite() {
    page = null;
    header();
    banner();
    standardFooter();
    main(centered(badge("globe"), el("strong", { textContent: "Keylo works on websites" }),
      el("span", { className: "us", textContent: "Open a site to see its logins. You can still search for a login and copy it." }),
      button("Search your logins", () => showSearch(), "btn2 wide")));
  }

  function showLink(linking) {
    page = null;
    header("Link this browser");
    banner();
    footer();
    const start = async (e) => {
      if (!(await allowed(e))) return;
      say("");
      send("link-start").catch((err) => say(err.message, true));
    };
    if (linking && linking.state === "waiting") {
      const left = linking.expires ? Math.max(1, Math.ceil((linking.expires - Date.now()) / 60000)) : 5;
      const cancel = button("Cancel", async () => {
        await send("link-cancel").catch(() => {});
        showLink(null);
      }, "btn2 wide");
      main(centered(el("span", { className: "us", textContent: "Check that Keylo shows this same code. Then approve it there." }),
        el("div", { className: "code", textContent: linking.code }),
        el("span", { className: "us waiting" }, el("span", { className: "dot" }), "Waiting for you in Keylo…"),
        el("span", { className: "us small", textContent: `The code expires in ${left} minute${left === 1 ? "" : "s"}.` }),
        cancel));
      return;
    }
    if (linking && linking.state === "failed") {
      const expired = linking.expired || /timed out/i.test(linking.error || "");
      main(centered(badge("alert"), el("strong", { textContent: expired ? "The code expired" : "Linking didn't finish" }),
        el("span", { className: "us", textContent: expired ? "Approve the code in Keylo within 5 minutes. Try again for a new code." : linking.error || "Try again." }),
        button("Try again", start)));
      return;
    }
    main(centered(badge("plug"), el("span", { className: "us", textContent: "Approve a code in Keylo to fill your logins in this browser." }),
      button("Link this browser", start)));
  }

  async function openKeylo(e) {
    if (e && !(await allowed(e))) return;
    say("Starting Keylo…");
    try {
      await send("open");
      say("");
      load();
    } catch (err) {
      say(err.message, true);
    }
  }

  // ------------------------------------------------------------------ this site's logins

  /** A sign-in form in a frame from another site than the page, that you haven't said to trust. */
  const askFrame = () => !!(page && page.frame && page.frame.crossSite && !page.frame.trusted);

  function frameNote() {
    const f = page && page.frame;
    if (!f || !f.crossSite) return null;
    const text = f.trusted
      ? `This sign-in form is from ${f.site}, inside ${f.topSite}. You said Keylo may fill it without asking.`
      : `This sign-in form is from ${f.site}, inside ${f.topSite}. Keylo asks before it fills.`;
    return el("p", { className: "hint frame-note", textContent: text });
  }

  const titleOf = (login) => login.title || keyloFields.nameParts(login.name).leaf;

  function showLogins() {
    header();
    banner();
    standardFooter();
    const logins = page.logins || [];
    const passkeys = ctx === "menu" ? page.passkeys || [] : [];
    const parts = [];
    let after = null; // under the list
    const note = frameNote();
    if (note) parts.push(note);
    if (!page.fillable) {
      parts.push(el("p", { className: "empty", textContent: page.insecure ? "This page isn't secure (http). Keylo never fills passwords on insecure pages." : "Keylo doesn't fill this kind of page." }));
    } else if (page.warning && !page.warning.consentable) {
      // Nothing here can be approved: no list of logins you can't use. The banner says why.
      parts.push(el("p", { className: "empty", textContent: "Keylo won't fill on this page. If you think it should, check the address, or open the site from Keylo." }));
    } else if (!logins.length && !passkeys.length) {
      parts.push(el("p", { className: "empty", textContent: `No saved logins for ${page.site || "this site"}.` }));
      after = el("div", { className: "actions pad" }, button("Search your logins", () => showSearch(), "btn2 wide"));
    } else {
      if (logins.length) parts.push(el("div", { className: "lbl", role: "presentation", textContent: page.warning ? "Logins Keylo won't fill here" : "For this site" }));
      // A login saved for a site that shares its sign-in with this one (a Microsoft login on live.com) says so.
      const subOf = (login) => login.blocked || login.related
        ? [login.username, login.related ? `from ${login.site}` : login.site].filter(Boolean).join(" · ")
        : login.username || login.site || "";
      let anyway = null;
      const chosen = () => {
        const r = document.querySelector(".row.on[data-name]");
        return logins.find((l) => r && l.name === r.dataset.name) || logins[0];
      };
      logins.forEach((login, i) => parts.push(row(login, {
        sub: subOf(login),
        selected: i === 0,
        // A blocked login is chosen here and filled with Fill anyway…, which asks you in Keylo.
        onpick: login.blocked ? (e) => { if (anyway && e.isTrusted) anyway.focus(); } : (e) => fill(login, e),
      })));
      if (page.warning && page.warning.consentable && logins.length) {
        anyway = el("button", { className: "btn2 anyway", type: "button", title: "Keylo asks you in its own window first" });
        const label = () => { anyway.textContent = `Fill “${titleOf(chosen())}” anyway…`; };
        label();
        onSelect = label;
        anyway.onclick = (e) => fillAnyway(chosen(), e);
        after = el("div", { className: "anyway-row" }, anyway);
      }
    }
    for (const p of passkeys) {
      if (p === passkeys[0]) parts.push(el("div", { className: "lbl", role: "presentation", textContent: "Passkeys for this site" }));
      parts.push(passkeyRow(p, (e) => usePasskey(p, e, "passkey-use"), page.site));
    }
    if (mode === "both") {
      parts.push(el("div", { className: "lbl", role: "presentation", textContent: "Or" }));
      const r = row({ title: "Suggest a new password", name: "" }, { sub: "For a sign-up or a password change", onpick: () => showSuggest() });
      r.querySelector(".av").replaceWith(el("span", { className: "av soft", html: ICONS.sparkle, ariaHidden: "true" }));
      parts.push(r);
    }
    const hasRows = parts.some((p) => p.classList && p.classList.contains("row"));
    main(hasRows ? el("div", { className: "list", role: "listbox", ariaLabel: `Logins for ${page.site || "this site"}` }, ...parts) : el("div", {}, ...parts), after);
    const first = document.querySelector('.row[role="option"]');
    if (first && ctx === "menu") first.focus();
  }

  /** Shows the row as waiting for Keylo, and says what to do in the status line. */
  function waiting(login, text = `Confirm with ${verifierName()} in Keylo…`) {
    const r = options().find((x) => x.dataset.name === login.name);
    say(text);
    if (!r) return () => {};
    const spin = el("span", { className: "spin", ariaHidden: "true" });
    r.classList.add("busy");
    r.append(spin);
    select(r);
    return () => { r.classList.remove("busy"); spin.remove(); };
  }

  async function fill(login, e, consent, frame) {
    if (busy || !(await allowed(e)) || busy) return;
    if (login.blocked && !consent) {
      say(page.warning.consentable ? "Keylo won't fill this page unless you choose Fill anyway… and approve it in Keylo." : page.warning.message, true);
      return;
    }
    if (askFrame() && !(frame && frame.ok)) return showFrameConfirm(login, consent);
    busy = true;
    const done = waiting(login);
    try {
      const r = await send("fill", { name: login.name, consent, frameOk: !!(frame && frame.ok), remember: !!(frame && frame.remember) });
      if (!r.ok) {
        done();
        return say(r.error || "Couldn't fill.", true);
      }
      if (ctx === "popup") window.close();
      // The menu closes itself (the background worker closes it).
    } catch (err) {
      done();
      if (err.locked) return load();
      if (err.frameCheck && !(frame && frame.ok)) {
        busy = false;
        return showFrameConfirm(login, consent);
      }
      say(err.message, true);
    } finally {
      busy = false;
    }
  }

  /** A sign-in frame from another site: shows both sites, and fills once you confirm. */
  function showFrameConfirm(login, consent) {
    const f = page.frame;
    header("Fill this sign-in form?");
    banner();
    footer();
    const r = row(login, { sub: login.username || login.site || "", readOnly: true });
    const remember = el("input", { type: "checkbox", id: "remember-frame" });
    const go = el("button", { className: "btn wide", type: "button", textContent: "Fill" });
    go.onclick = (e) => fill(login, e, consent, { ok: true, remember: remember.checked });
    const cancel = button("Cancel", () => showLogins(), "btn2 wide");
    main(el("div", { className: "list" }, r),
      el("p", { className: "us", textContent: `The form is from ${f.site}, shown inside ${f.topSite}. Fill it only if you expect ${f.topSite} to use ${f.site} for signing in.` }),
      el("label", { className: "check", htmlFor: "remember-frame" }, remember, `Don't ask again for ${f.site} inside ${f.topSite}`),
      el("div", { className: "actions" }, go, cancel));
    go.focus();
  }

  /** On a flagged page: Keylo's window asks you (with your identity check), then it fills. */
  async function fillAnyway(login, e) {
    if (busy || !(await allowed(e)) || busy) return;
    say(`Keylo is asking you in its window. Confirm with ${verifierName()} there.`);
    try {
      busy = true;
      const { consent } = await send("consent", { name: login.name, kind: "fill" });
      busy = false;
      await fill(login, e, consent || undefined);
    } catch (err) {
      say(err.message, true);
    } finally {
      busy = false;
    }
  }

  // ------------------------------------------------------------------ search (copy only)

  function showSearch() {
    header();
    banner();
    footer(footButton("back", "Back", () => (page ? showLogins() : load())), newPasswordButton(), footButton("open", "Open Keylo", openKeylo));
    const input = el("input", { type: "search", className: "search", placeholder: "Search your logins", ariaLabel: "Search your logins", autocomplete: "off", spellcheck: false });
    const results = el("div", { className: "list", role: "listbox", ariaLabel: "Search results" });
    let timer;
    input.addEventListener("input", () => {
      clearTimeout(timer);
      timer = setTimeout(() => runSearch(input.value, results), 200);
    });
    input.addEventListener("keydown", (e) => { if (e.key === "ArrowDown") { const r = results.querySelector(".row"); if (r) { e.preventDefault(); r.focus(); } } });
    main(input, el("p", { className: "hint", textContent: page && page.site ? "Find any login to copy. Enter copies its password. Keylo fills only logins saved for this site." : "Find any login to copy. Enter copies its password." }), results);
    input.focus();
  }

  async function runSearch(query, results) {
    if (!query.trim()) return results.replaceChildren();
    try {
      const { logins } = await send("search", { query });
      results.replaceChildren(...(logins.length ? logins.map((l) => row(l, {
        trailing: el("span", { className: "acts" },
          el("button", { className: "mini", type: "button", title: "Copy the username", ariaLabel: `Copy the username of ${titleOf(l)}`, html: ICONS.user, tabIndex: -1, onclick: (e) => copy(l, "username", e) }),
          el("button", { className: "mini", type: "button", title: "Copy the password", ariaLabel: `Copy the password of ${titleOf(l)}`, html: ICONS.key, tabIndex: -1, onclick: (e) => copy(l, "password", e) })),
        onpick: (e) => copy(l, "password", e),
        kbd: "Copy ↵",
        label: "Enter copies the password",
      })) : [el("p", { className: "empty", textContent: "No logins match." })]));
      rove(results.parentNode);
      resize();
    } catch (err) {
      say(err.message, true);
    }
  }

  async function copy(login, which, e, consent) {
    if (busy || !(await allowed(e)) || busy) return;
    busy = true;
    say(which === "password" ? `Copying… confirm in Keylo if it asks.` : "");
    try {
      const r = await send("copy", { name: login.name, field: which, consent });
      say(`Copied the ${which}. Keylo clears the clipboard in ${r.seconds || 30} seconds.`);
    } catch (err) {
      if (err.needsConsent && !consent) {
        busy = false;
        say("This page is flagged. Keylo is asking you in its window.");
        try {
          const { consent: id } = await send("consent", { name: login.name, kind: "copy" });
          return copy(login, which, e, id || undefined);
        } catch (err2) {
          return say(err2.message, true);
        }
      }
      say(err.message, true);
    } finally {
      busy = false;
    }
  }

  // ------------------------------------------------------------------ a suggested password

  let suggestion = null;

  async function showSuggest() {
    header();
    banner();
    const back = mode !== "suggest" || ctx === "popup" ? footButton("back", "Back", () => (page ? showLogins() : load())) : null;
    footer(back, footButton("search", "Search", () => showSearch()), footButton("open", "Open Keylo", openKeylo));
    const value = el("span", { className: "pw mono", textContent: "…" });
    const again = el("button", { className: "btn2 square", type: "button", title: "Another password", ariaLabel: "Another password", html: ICONS.again });
    const bar = el("span", { className: "bar" });
    const meter = el("span", { className: "meter", attrs: { role: "presentation" } }, bar);
    const strength = el("span", { className: "us" });
    const note = el("span", { className: "us" });
    const blocked = page && page.warning;
    // The toolbar popup fills the field you last clicked in on the page; without one, it only copies.
    const canFill = ctx === "menu" || !!field.hasField;
    let use = null;
    if (canFill) {
      use = el("button", { className: blocked ? "btn2 wide" : "btn wide", type: "button" });
      if (ctx === "popup") use.textContent = "Fill into this field";
      else use.textContent = blocked ? (blocked.consentable ? "Fill anyway…" : "Keylo won't fill here") : "Use this password";
      if (blocked && !blocked.consentable) use.disabled = true;
      use.onclick = (e) => useIt(e, use);
    }
    const copyButton = el("button", { className: canFill ? "btn2" : "btn wide", type: "button", textContent: "Copy", onclick: (e) => copyText(e) });
    const extra = el("div", { className: "actions" });
    extra.hidden = true;

    const generate = async () => {
      value.textContent = "…";
      try {
        suggestion = await send("generate", { field });
        value.textContent = suggestion.password;
        const label = keyloFields.strength(suggestion.bits || 0);
        meter.className = `meter ${label === "Very strong" || label === "Strong" ? "good" : label === "Fair" ? "fair" : "weak"}`;
        bar.style.width = `${keyloFields.strengthLevel(label) * 100}%`;
        strength.textContent = `${label} · ${suggestion.password.length} characters`;
        note.textContent = suggestion.patternMiss ? "This site's format couldn't be matched. Check its rules before you use it." : "";
      } catch (err) {
        if (err.unreachable) return showUnreachable(err);
        say(err.message, true);
      }
      resize();
    };
    again.onclick = (e) => { if (e.isTrusted) generate(); };
    const hint = ctx !== "popup" ? null
      : canFill ? "Fills the field you last clicked in on this page, and saves it to Keylo as a draft."
        : page && page.site ? "Click in a password field on the page, then open Keylo again to fill it there." : null;
    main(el("div", { className: "suggest" },
      el("div", { className: "lbl", textContent: "Suggested password" }),
      el("div", { className: "pwbox" }, value, again),
      el("div", { className: "strength" }, meter, strength),
      note,
      el("div", { className: "actions" }, use, copyButton),
      extra,
      hint ? el("span", { className: "us", textContent: hint }) : null,
      canFill && page && page.alias && !(blocked && !blocked.consentable) ? aliasSection() : null));
    suggestExtra = extra;
    await generate();
    (use && !use.disabled ? use : copyButton).focus();
  }
  let suggestExtra = null; // a row of buttons that shows after filling (Unlock and save)

  async function useIt(e, btn, consent) {
    if (busy || !suggestion || !(await allowed(e)) || busy) return;
    busy = true;
    btn.disabled = true;
    say("Saving to Keylo, then filling…");
    try {
      const r = await send("use-password", { password: suggestion.password, consent });
      if (!r.ok) {
        if (r.needsConsent && !consent) {
          busy = false;
          say("This page is flagged. Keylo is asking you in its window.");
          const { consent: id } = await send("consent", { kind: "new-password" });
          return useIt(e, btn, id || undefined);
        }
        btn.disabled = false;
        return say(r.error || "Couldn't fill.", true);
      }
      if (r.draft) return say("Filled. Saved to Keylo as a draft.");
      // Filled, but not saved: keep the popover open, with Copy, so the password isn't lost.
      say(r.draftLocked ? "Filled, but Keylo is locked, so it isn't saved yet. Unlock and save it, or copy it now." : `Filled, but Keylo couldn't save it${r.draftError ? `: ${r.draftError}` : "."} Copy it now so you don't lose it.`, true);
      if (r.draftLocked && suggestExtra) {
        const save = button("Unlock and save", async (ev) => {
          if (!(await allowed(ev))) return;
          save.disabled = true;
          say("The prompt appears in Keylo, not on this page.");
          try {
            await send("unlock");
            await send("save-draft", { password: suggestion.password });
            say("Saved to Keylo as a draft.");
            suggestExtra.hidden = true;
          } catch (err) {
            save.disabled = false;
            say(err.message, true);
          }
        });
        suggestExtra.replaceChildren(save);
        suggestExtra.hidden = false;
        resize();
      }
    } catch (err) {
      btn.disabled = false;
      say(err.message, true);
    } finally {
      busy = false;
    }
  }

  // ------------------------------------------------------------------ a new email alias

  /**
   * "Use a new email alias", under a suggested password when you've connected an alias service in
   * Keylo. Keylo makes the address with the service's key (this page never sees the key) and fills
   * it into the form's email field.
   */
  function aliasSection() {
    const service = String(page.alias);
    const address = el("span", { className: "pw mono", textContent: "" });
    const box = el("div", { className: "pwbox" }, address);
    box.hidden = true;
    const copyIt = el("button", { className: "btn2", type: "button", textContent: "Copy", onclick: (e) => copyText(e, address.textContent) });
    copyIt.hidden = true;
    const make = el("button", { className: "btn2 wide", type: "button", textContent: "Use a new email alias" });
    const note = el("span", { className: "us", textContent: `Makes a new ${service} address for ${page.site || "this site"} and fills it in the form's email field.` });
    make.onclick = (e) => useAlias(e, { make, copyIt, box, address, note });
    return el("div", { className: "suggest alias" },
      el("div", { className: "lbl", textContent: "Email alias" }),
      box,
      el("div", { className: "actions" }, make, copyIt),
      note);
  }

  async function useAlias(e, ui, consent) {
    if (busy || !(await allowed(e)) || busy) return;
    busy = true;
    ui.make.disabled = true;
    say(`Asking ${page.alias} for a new address. Confirm in Keylo if it asks.`);
    try {
      const r = await send("use-alias", { consent });
      ui.address.textContent = r.email;
      ui.box.hidden = false;
      ui.copyIt.hidden = false;
      ui.make.hidden = true; // one address per click: a second click would make another one
      ui.note.textContent = `Made with ${r.service || page.alias}. Mail to it reaches your inbox.`;
      if (r.filled) say(`Filled ${r.email} in the email field.`);
      else say(`Made ${r.email}, but Keylo couldn't fill it: ${r.why || "the page didn't respond."} Copy it instead.`, true);
    } catch (err) {
      if (err.needsConsent && !consent) {
        busy = false;
        say("This page is flagged. Keylo is asking you in its window.");
        try {
          const { consent: id } = await send("consent", { kind: "new-alias" });
          return useAlias(e, ui, id || undefined);
        } catch (err2) {
          ui.make.disabled = false;
          return say(err2.message, true);
        }
      }
      ui.make.disabled = false;
      say(err.message, true);
    } finally {
      busy = false;
    }
  }

  async function copyText(e, text = suggestion && suggestion.password) {
    if (!text || !(await allowed(e))) return;
    try {
      const r = await send("copy-text", { text });
      say(`Copied. Keylo clears the clipboard in ${r.seconds || 30} seconds.`);
    } catch {
      // Keylo isn't running or linked: copy from here (the browser can't clear it later).
      try {
        await navigator.clipboard.writeText(text);
        say("Copied. Keylo isn't open, so it can't clear the clipboard later. Paste it soon.");
      } catch (err) {
        say(err.message, true);
      }
    }
  }

  // ------------------------------------------------------------------ passkeys

  let pk = null; // the site's passkey request, as Keylo read it

  /** A passkey row: the account, and the person's name or the site under it (the folder only in its tooltip). */
  function passkeyRow(p, onpick, site, readOnly) {
    const title = p.userName || p.displayName || keyloFields.nameParts(p.name).leaf;
    const sub = p.displayName && p.displayName !== title ? p.displayName : site || "";
    const r = row({ title, name: p.name }, { sub, onpick, readOnly });
    r.querySelector(".av").replaceWith(el("span", { className: "av soft", html: ICONS.passkey, ariaHidden: "true" }));
    r.insertBefore(el("span", { className: "tag", textContent: "Passkey" }), r.querySelector(".kbd"));
    return r;
  }

  /** Signs in with a passkey: from Keylo's window ("passkey-get") or a field's popover ("passkey-use"). */
  async function usePasskey(p, e, action) {
    if (busy || !(await allowed(e)) || busy) return;
    busy = true;
    const done = waiting({ name: p.name });
    try {
      await send(action, { name: p.name });
      done();
      say("Signed in.");
    } catch (err) {
      done();
      say(err.message, true);
    } finally {
      busy = false;
    }
  }

  const otherButton = () => el("button", { className: "btn2 wide", type: "button", textContent: "Use another option",
    title: "The browser's own passkey window: this device, a phone, or a security key",
    onclick: async (e) => { if (await allowed(e)) send("passkey-other").catch((err) => say(err.message, true)); } });

  function showPasskeyCreate() {
    page = { site: pk.site, verifier: pk.verifier };
    header("Save a passkey");
    banner();
    footer();
    const who = pk.userName || pk.displayName || "your account";
    const save = el("button", { className: "btn wide", type: "button", textContent: pk.existing ? "Save a new one" : "Save in Keylo" });
    const other = otherButton();
    const cancel = button("Cancel", closeWindow, "btn2 wide");
    save.onclick = async (e) => {
      if (busy || !(await allowed(e)) || busy) return;
      busy = true;
      save.disabled = true;
      say(`Confirm with ${verifierName()} in Keylo…`);
      try {
        await send("passkey-create");
        // Done: the window stays a moment to say so, then closes itself.
        other.disabled = true;
        cancel.disabled = true;
        save.textContent = "Saved";
        say(`Saved in Keylo. You can sign in to ${pk.rpId} with it on your other devices too.`);
      } catch (err) {
        save.disabled = false;
        say(err.message, true);
      } finally {
        busy = false;
      }
    };
    const parts = [
      el("div", { className: "list" }, passkeyRow({ userName: who, displayName: pk.displayName, name: `Passkeys/${pk.rpId}` }, null, pk.rpId, true)),
      el("p", { className: "us", textContent: pk.existing
        ? "Keylo already has a passkey for this account. Saving makes a new one, and the site may stop accepting the old one."
        : `A passkey signs you in to ${pk.rpId} without a password. Keylo keeps it and syncs it to your other devices.` }),
    ];
    parts.push(el("div", { className: "actions" }, save), el("div", { className: "actions" }, other, cancel));
    main(...parts);
    save.focus();
  }

  function showPasskeyGet() {
    page = { site: pk.site, verifier: pk.verifier };
    header("Sign in with a passkey");
    banner();
    footer();
    const passkeys = pk.passkeys || [];
    const list = [];
    if (passkeys.length) {
      list.push(el("div", { className: "lbl", role: "presentation", textContent: `Your passkeys for ${pk.rpId}` }));
      passkeys.forEach((p, i) => list.push(passkeyRow(p, (e) => usePasskey(p, e, "passkey-get"), pk.rpId)));
      list[1].classList.add("on");
      list[1].setAttribute("aria-selected", "true");
      list[1].tabIndex = 0;
    }
    main(passkeys.length
      ? el("div", { className: "list", role: "listbox", ariaLabel: `Your passkeys for ${pk.rpId}` }, ...list)
      : el("p", { className: "empty", textContent: `No Keylo passkey for ${pk.rpId}.` }),
    el("div", { className: "actions pad" }, otherButton()));
    document.querySelector('.row[role="option"]')?.focus();
  }

  async function loadPasskey() {
    try {
      pk = await send("passkey-info");
      if (pk.kind === "create") showPasskeyCreate();
      else showPasskeyGet();
    } catch (e) {
      if (e.locked) return showLocked(e.verifier);
      header(passkeyTitle());
      footer();
      main(el("p", { className: "empty", textContent: e.message }), el("div", { className: "actions pad" }, otherButton()));
    }
  }

  // ------------------------------------------------------------------ saving after you sign in

  /** A saved item's name as people read it: “github.com”, or “github.com” in Work when it's in a folder. */
  const named = (path) => {
    const { leaf, folder } = keyloFields.nameParts(path);
    return folder ? `“${leaf}” in ${folder}` : `“${leaf}”`;
  };

  async function loadSave() {
    let o;
    try {
      o = await send("save-info");
    } catch (e) {
      header("Keylo");
      footer();
      return main(el("p", { className: "empty", textContent: e.message }));
    }
    page = { site: o.site };
    const titles = { save: "Save this login?", update: "Update your password?", confirm: "Keep your new password?", unknown: "Save this login?" };
    header(titles[o.offer] || "Save this login?");
    banner();
    footer();
    const who = o.username || "No username";
    const lines = {
      save: `Keylo saves it as ${named(o.name)}.`,
      update: `Your saved login ${named(o.name)} has a different password. Keylo keeps the old one in its history.`,
      confirm: `The password Keylo suggested worked. Keylo keeps it as ${named(o.to)} and removes the draft.`,
      unknown: "Keylo is locked. Unlock it to save this login.",
    };
    const verbs = { save: "Save", update: "Update", confirm: "Keep it", unknown: "Unlock and save" };
    const go = el("button", { className: "btn wide", type: "button", textContent: verbs[o.offer] || "Save" });
    const later = button("Not now", () => send("save-dismiss").catch(() => {}), "btn2 wide");
    const never = button("Never for this site", (e) => neverHere(e), "btn2 wide");
    go.onclick = async (e) => {
      if (busy || !(await allowed(e)) || busy) return;
      busy = true;
      go.disabled = true;
      say(o.locked ? "The prompt appears in Keylo, not on this page." : "");
      try {
        const r = await send("save-confirm");
        // Saved: nothing else to choose while the window says so (it closes itself).
        later.disabled = true;
        never.disabled = true;
        go.textContent = "Saved";
        say(r.saved === false ? "Keylo already has this login." : `Saved in Keylo as ${named(r.name)}.`);
      } catch (err) {
        go.disabled = false;
        say(err.message, true);
      } finally {
        busy = false;
      }
    };
    const r = row({ title: o.site, name: o.name || o.site }, { sub: who, readOnly: true });
    main(el("div", { className: "list" }, r), el("p", { className: "us", textContent: lines[o.offer] || lines.save }),
      el("div", { className: "actions" }, go), el("div", { className: "actions" }, later, never));
    // The page you just reached keeps the focus: Enter there doesn't save.
  }

  /** "Never for this site": says so, with Undo, then closes. Settings (⋯ in the toolbar popup) lists these sites. */
  async function neverHere(e) {
    if (busy || !(await allowed(e)) || busy) return;
    let site = "";
    try {
      site = (await send("save-never")).site || (page && page.site) || "";
    } catch (err) {
      return say(err.message, true);
    }
    header("Keylo won't offer here");
    footer();
    const closeSoon = setTimeout(() => send("save-dismiss").catch(() => {}), 8000);
    const undo = button("Undo", async (ev) => {
      if (!(await allowed(ev))) return;
      clearTimeout(closeSoon);
      undo.disabled = true;
      await send("save-never-undo", { site }).catch(() => {});
      say(`Keylo will offer to save logins on ${site} again.`);
      setTimeout(() => send("save-dismiss").catch(() => {}), 1800);
    }, "btn2 wide");
    main(el("p", { className: "us", textContent: `Keylo won't offer to save logins on ${site}. To change this later, click the Keylo button in the toolbar, then ⋯.` }),
      el("div", { className: "actions" }, undo));
  }

  // ------------------------------------------------------------------ settings (toolbar popup)

  async function showSettings() {
    header("Settings", { pill: false });
    $("banner").hidden = true;
    footer(footButton("back", "Back", () => load()));
    const { [NEVER]: never = [] } = await chrome.storage.local.get(NEVER);
    const sites = el("div", { className: "list" });
    if (!never.length) {
      sites.append(el("p", { className: "empty", textContent: "None yet. When you choose Never for this site on Keylo's offer to save a login, the site shows here." }));
    }
    for (const site of never) {
      const remove = button("Remove", async (e) => {
        if (!(await allowed(e))) return;
        remove.disabled = true;
        try {
          await send("never-forget", { site });
          showSettings();
        } catch (err) {
          remove.disabled = false;
          say(err.message, true);
        }
      }, "btn2 small");
      remove.setAttribute("aria-label", `Remove ${site}`);
      sites.append(el("div", { className: "setrow" }, el("span", { className: "tx", textContent: site }), remove));
    }
    const { keyloOpenOnFocus: onFocus = true } = await chrome.storage.local.get("keyloOpenOnFocus");
    const toggle = el("input", { type: "checkbox", checked: onFocus !== false });
    toggle.onchange = (e) => {
      if (!e.isTrusted) return;
      chrome.storage.local.set({ keyloOpenOnFocus: toggle.checked });
    };
    const openRow = el("label", { className: "setrow check" }, toggle,
      el("span", { textContent: "Show my logins when I click in a sign-in field" }));
    main(el("div", { className: "lbl", textContent: "Popover" }), openRow,
      el("div", { className: "lbl", textContent: "Sites Keylo won't offer to save on" }), sites,
      el("div", { className: "lbl", textContent: "Help" }),
      el("div", { className: "actions pad" }, button("Send feedback", () => send("feedback").catch((err) => say(err.message, true)), "btn2 wide")));
  }

  // ------------------------------------------------------------------ loading

  async function load() {
    say("");
    if (mode === "passkey") return loadPasskey();
    if (mode === "save") return loadSave();
    try {
      page = await send("logins");
      if (page.locked) {
        if (mode === "suggest") return showSuggest();
        return showLocked(page.verifier);
      }
      if (mode === "suggest") return showSuggest();
      showLogins();
    } catch (e) {
      if (e.unreachable) return showUnreachable(e);
      if (e.notRunning) return showNotRunning();
      if (e.noSite) return showNoSite();
      if (e.unlinked) {
        const { keyloLinking } = await chrome.storage.local.get("keyloLinking");
        return showLink(keyloLinking);
      }
      if (e.outdated) page = { outdated: e.outdated }; // the likely reason: say which side to update
      showError(e.message);
    }
  }

  // Linking runs in the background worker; follow it here.
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== "local") return;
    if (changes.keyloToken && changes.keyloToken.newValue) {
      load().then(() => say("Linked."));
    } else if (changes.keyloLinking && changes.keyloLinking.newValue) {
      showLink(changes.keyloLinking.newValue);
    }
  });

  /** Starts the popover: `options.ctx` "menu" or "popup", `options.mode`, `options.field`. */
  async function start(options) {
    ctx = options.ctx;
    mode = options.mode || "login";
    field = options.field || {};
    watchVisibility();
    header(mode === "passkey" ? passkeyTitle() : undefined);
    // Keylo can take a moment (a prompt in the app, a slow start): say so after 3 seconds.
    setTimeout(() => {
      const t = $("loading-text");
      if (t) t.textContent = "Waiting for Keylo…";
    }, 3000);
    if (ctx === "popup") {
      // The field you last clicked in on the page, for "Fill into this field".
      try {
        const info = await send("field");
        if (info && info.hasField) field = info;
      } catch { /* not a web page */ }
    }
    load();
  }

  return { start, showSuggest };
})();
