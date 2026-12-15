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
    again: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12a9 9 0 1 1-3-6.7L21 8"/><path d="M21 3v5h-5"/></svg>',
    back: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m15 18-6-6 6-6"/></svg>',
    user: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0 1 16 0"/></svg>',
    passkey: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="9" cy="7" r="4"/><path d="M3 21v-1a6 6 0 0 1 9-5.2"/><circle cx="17.5" cy="15.5" r="2.5"/><path d="M19.3 17.3 22 20l-1.5 1.5M20.5 18.5l-1 1"/></svg>',
    key: '<svg viewBox="0 0 24 24" width="14" height="14" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="7.5" cy="15.5" r="5.5"/><path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/></svg>',
  };

  let ctx = "menu"; // "menu": the frame under a field; "popup": the toolbar popup
  // Keylo's window at the top right of the page, for a field inside a frame: it has a close button.
  const inSheet = new URLSearchParams(location.search).get("frame") === "1";
  let mode = "login"; // "login", "suggest" or "both" (the field could be either)
  let field = {}; // the field's rules for a suggested password
  let page = null; // the last answer to "logins"
  let busy = false;

  const $ = (id) => document.getElementById(id);

  /** Our own icon markup (ICONS) as nodes. Never anything from a page. */
  function markup(html) {
    return new DOMParser().parseFromString(`<body>${html}</body>`, "text/html").body.childNodes;
  }

  function el(tag, props = {}, ...children) {
    const e = document.createElement(tag);
    for (const [k, v] of Object.entries(props)) {
      if (k === "html") e.append(...markup(v)); // only our own icon markup
      else if (k === "dataset") Object.assign(e.dataset, v);
      else e[k] = v;
    }
    for (const c of children) if (c != null && c !== false) e.append(c);
    return e;
  }
  const icon = (name, cls = "ic") => el("span", { className: cls, html: ICONS[name], ariaHidden: "true" });

  function send(action, fields = {}) {
    return new Promise((resolve, reject) => {
      chrome.runtime.sendMessage({ type: ctx, action, ...fields }, (reply) => {
        if (chrome.runtime.lastError) return reject(new Error(chrome.runtime.lastError.message));
        if (!reply || reply.error) {
          const e = new Error((reply && reply.error) || "Keylo didn't answer.");
          for (const k of ["locked", "unlinked", "notRunning", "unreachable", "flagged", "needsConsent", "refused", "frameCheck"]) e[k] = !!(reply && reply[k]);
          return reject(e);
        }
        resolve(reply);
      });
    });
  }

  // Clickjacking: a page could make the popover invisible or cover it and trick a click. Chrome
  // reports whether this frame is actually visible (IntersectionObserver v2); act only when it is.
  let visible = true;
  function watchVisibility() {
    if (ctx !== "menu") return;
    try {
      const io = new IntersectionObserver((entries) => {
        const last = entries[entries.length - 1];
        if (typeof last.isVisible === "boolean") visible = last.isVisible;
      }, { trackVisibility: true, delay: 100 });
      io.observe(document.documentElement);
    } catch {
      // Not supported (Firefox): rely on the other checks.
    }
  }
  function allowed(e) {
    if (e && !e.isTrusted) return false;
    if (!visible) {
      say("Keylo's popover is covered or hidden on this page, so it won't act. Use the toolbar button instead.", true);
      return false;
    }
    return true;
  }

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

  function header(title) {
    const pill = page && page.site
      ? page.warning
        ? el("span", { className: "site warn", title: page.warning.message }, icon("alert"), page.warning.pageSite || page.site)
        : el("span", { className: "site", title: "The site Keylo checked" }, icon("shield", "ic ok"), page.site)
      : null;
    const close = inSheet && ctx === "menu"
      ? el("button", { className: "x", type: "button", title: "Close", ariaLabel: "Close", textContent: "×", onclick: () => send("close").catch(() => {}) })
      : null;
    const feedback = ctx === "popup"
      ? el("button", { className: "fbk", type: "button", title: "Send feedback", textContent: "Feedback", onclick: () => send("feedback").catch(() => {}) })
      : null;
    $("head").replaceChildren(el("span", { className: "mark", html: ICONS.mark, ariaHidden: "true" }), el("strong", { textContent: title || "Keylo" }), ...(pill ? [pill] : []), ...(feedback ? [feedback] : []), ...(close ? [close] : []));
  }

  function banner() {
    const w = page && page.warning;
    $("banner").hidden = !w;
    if (!w) return;
    const extra = w.consentable
      ? "Keylo won't fill or copy here unless you approve it in Keylo, with your identity check."
      : "Keylo won't fill your password here.";
    $("banner").replaceChildren(icon("alert"), el("div", {}, el("strong", { textContent: w.message }), el("div", { textContent: extra })));
  }

  function footer(...buttons) {
    $("foot").hidden = !buttons.length;
    $("foot").replaceChildren(...buttons);
  }
  const footButton = (name, label, onclick) => el("button", { className: "fb", type: "button", onclick }, icon(name), label);
  const standardFooter = () => footer(
    footButton("search", "Search", () => showSearch()),
    footButton("sparkle", "New password", () => showSuggest()),
    footButton("open", "Open Keylo", openKeylo));

  function main(...children) {
    $("main").replaceChildren(...children);
    resize();
  }

  // ------------------------------------------------------------------ rows and keyboard

  function avatar(title) {
    return el("span", { className: "av", textContent: (title || "?").trim().charAt(0).toUpperCase() || "?", style: `background:${keyloFields.color(title)}`, ariaHidden: "true" });
  }

  /** A login row: avatar, title, username, tags. */
  function row(login, { sub, onpick, trailing, selected } = {}) {
    const title = login.title || login.name;
    const r = el("div", { className: `row${login.blocked ? " blocked" : ""}${selected ? " on" : ""}`, tabIndex: 0, role: "option", title: login.name },
      avatar(title),
      el("span", { className: "tx" },
        el("strong", { textContent: title }),
        el("span", { className: "us", textContent: sub != null ? sub : [login.username, login.site].filter(Boolean).join(" · ") })),
      login.hasCode ? el("span", { className: "tag", textContent: "Code", title: "Keylo fills the one-time code too" }) : null,
      login.blocked ? el("span", { className: "tag warn", textContent: "Blocked" }) : null,
      trailing || null,
      el("span", { className: "kbd", textContent: "↵", ariaHidden: "true" }));
    r.addEventListener("focus", () => select(r));
    if (onpick) {
      r.addEventListener("click", (e) => { if (!e.target.closest("button")) onpick(e); });
      r.addEventListener("keydown", (e) => { if (e.key === "Enter" && e.target === r) { e.preventDefault(); onpick(e); } });
    }
    return r;
  }

  function select(r) {
    for (const o of document.querySelectorAll(".row.on")) if (o !== r) o.classList.remove("on");
    r.classList.add("on");
  }

  // ↑/↓ move between rows, Enter acts on one (each row handles it), Esc closes.
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      e.preventDefault();
      if (mode === "passkey") send("passkey-close").catch(() => {});
      else if (mode === "save") send("save-dismiss").catch(() => {});
      else if (ctx === "menu") send("close").catch(() => {});
      else window.close();
      return;
    }
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    const rows = [...document.querySelectorAll(".row")];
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

  function showLocked(verifier) {
    header();
    banner();
    footer();
    const button = el("button", { className: "btn wide", type: "button", textContent: `Unlock with ${verifier || "your identity check"}` });
    button.onclick = async (e) => {
      if (!allowed(e)) return;
      button.disabled = true;
      say("The prompt appears in Keylo, not on this page.");
      try {
        await send("unlock");
        say("");
        load();
      } catch (err) {
        button.disabled = false;
        say(err.message, true);
      }
    };
    main(centered(el("span", { className: "badge", html: ICONS.lock, ariaHidden: "true" }), el("strong", { textContent: "Keylo is locked" }),
      el("span", { className: "us", textContent: mode === "passkey" ? "Unlock to use your Keylo passkeys." : "Unlock to see your logins for this site." }), button));
    if (mode === "passkey") $("main").append(el("div", { className: "actions", style: "margin-top:8px" }, otherButton()));
    if (ctx === "menu") button.focus();
  }

  function showNotRunning() {
    page = null;
    header();
    banner();
    footer();
    const button = el("button", { className: "btn wide", type: "button", textContent: "Open Keylo", onclick: openKeylo });
    main(centered(el("strong", { textContent: "Keylo isn't running" }), el("span", { className: "us", textContent: "Your logins stay on this computer, in the Keylo app." }), button));
    // You clicked Keylo to get here: start it once without a second click. The button stays for
    // when it doesn't start.
    if (!startedOnce) {
      startedOnce = true;
      openKeylo();
    }
  }
  let startedOnce = false;

  function showUnreachable(e) {
    page = null;
    header();
    banner();
    footer();
    main(centered(el("strong", { textContent: "The extension can't reach Keylo" }),
      el("span", { className: "us", textContent: "Install Keylo and open it once: it sets up your browsers. Or run: keylo browser connect. Then restart the browser." }),
      el("span", { className: "us mono", textContent: e.message })));
  }

  function showLink(linking) {
    page = null;
    header("Link this browser to Keylo");
    banner();
    footer();
    if (linking && linking.state === "waiting") {
      main(centered(el("span", { className: "us", textContent: "Check that Keylo shows this code, then approve it there." }),
        el("div", { className: "code", textContent: linking.code }),
        el("span", { className: "us waiting" }, el("span", { className: "dot" }), "Waiting for you in Keylo…")));
      return;
    }
    const button = el("button", { className: "btn wide", type: "button", textContent: "Link this browser" });
    button.onclick = (e) => {
      if (!allowed(e)) return;
      say("");
      send("link-start").catch((err) => say(err.message, true));
    };
    main(centered(el("span", { className: "us", textContent: "Link this browser to Keylo to fill your logins here. You'll see a code here and in Keylo, and approve it in Keylo. Once per browser profile." }), button));
    if (linking && linking.state === "failed") say(linking.error || "Linking didn't finish.", true);
  }

  async function openKeylo(e) {
    if (e && !allowed(e)) return;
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

  function showLogins() {
    header();
    banner();
    standardFooter();
    const logins = page.logins || [];
    const parts = [];
    const note = frameNote();
    if (note) parts.push(note);
    if (!page.fillable) {
      parts.push(el("p", { className: "empty", textContent: page.insecure ? "This page isn't secure (http). Keylo never fills passwords on insecure pages." : "Keylo doesn't fill this kind of page." }));
    } else if (!logins.length && !(page.passkeys || []).length) {
      parts.push(el("p", { className: "empty", textContent: `No logins for ${page.site || "this site"}. Keylo offers a login on the site it's saved for, and on sites that share its sign-in.` }));
    } else {
      parts.push(el("div", { className: "lbl", textContent: page.warning ? "Logins Keylo won't fill here" : "For this site" }));
      // A login saved for a site that shares its sign-in with this one (a Microsoft login on live.com) says so.
      const subOf = (login) => login.blocked || login.related
        ? [login.username, login.related ? `from ${login.site}` : login.site].filter(Boolean).join(" · ")
        : login.username || login.site || "";
      logins.forEach((login, i) => parts.push(row(login, { sub: subOf(login), selected: i === 0, onpick: (e) => fill(login, e) })));
      if (page.warning && page.warning.consentable) {
        const anyway = el("button", { className: "btn2 anyway", type: "button", textContent: "Fill anyway…", title: "Keylo asks you in its own window first" });
        anyway.onclick = (e) => {
          const chosen = document.querySelector(".row.on") || document.querySelector(".row");
          const login = logins[[...document.querySelectorAll(".row")].indexOf(chosen)] || logins[0];
          fillAnyway(login, e);
        };
        parts.push(el("div", { className: "anyway-row" }, anyway));
      }
    }
    const passkeys = page.passkeys || [];
    if (passkeys.length && ctx === "menu") {
      parts.push(el("div", { className: "lbl", textContent: "Passkeys for this site" }));
      for (const p of passkeys) parts.push(passkeyRow(p, (e) => usePasskey(p, e, "passkey-use")));
    }
    if (mode === "both") {
      parts.push(el("div", { className: "lbl", textContent: "Or" }));
      parts.push(row({ title: "Suggest a new password", name: "Suggest a new password" }, { sub: "For a sign-up or a password change", onpick: () => showSuggest() }));
      const r = parts[parts.length - 1];
      r.querySelector(".av").replaceWith(el("span", { className: "av soft", html: ICONS.sparkle, ariaHidden: "true" }));
    }
    main(el("div", { className: "list", role: "listbox" }, ...parts));
    const first = document.querySelector(".row");
    if (first && ctx === "menu") first.focus();
  }

  /** Shows the row as waiting for Keylo: "Confirm with Windows Hello in Keylo…". */
  function waiting(login) {
    const rows = [...document.querySelectorAll(".row")];
    const r = rows.find((x) => x.title === login.name);
    if (!r) return () => {};
    const sub = r.querySelector(".us");
    const before = sub.textContent;
    sub.textContent = `Confirm with ${(page && page.verifier) || "your identity check"} in Keylo…`;
    const spin = el("span", { className: "spin", ariaHidden: "true" });
    r.append(spin);
    select(r);
    return () => { sub.textContent = before; spin.remove(); };
  }

  async function fill(login, e, consent, frame) {
    if (busy || !allowed(e)) return;
    if (login.blocked && !consent) {
      say(page.warning.consentable ? "Keylo won't fill this page unless you choose Fill anyway… and approve it in Keylo." : page.warning.message, true);
      return;
    }
    if (askFrame() && !(frame && frame.ok)) return showFrameConfirm(login, consent);
    busy = true;
    say("");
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
    footer(footButton("back", "Back", () => showLogins()));
    const r = row(login, { sub: login.username || login.site || "" });
    r.removeAttribute("tabindex");
    r.querySelector(".kbd")?.remove();
    const remember = el("input", { type: "checkbox", id: "remember-frame" });
    const go = el("button", { className: "btn wide", type: "button", textContent: "Fill" });
    go.onclick = (e) => fill(login, e, consent, { ok: true, remember: remember.checked });
    const cancel = el("button", { className: "btn2 wide", type: "button", textContent: "Cancel", onclick: () => showLogins() });
    main(el("div", { className: "list" }, r),
      el("p", { className: "us", textContent: `The form is from ${f.site}, shown inside ${f.topSite}. Fill it only if you expect ${f.topSite} to use ${f.site} for signing in.` }),
      el("label", { className: "check", htmlFor: "remember-frame" }, remember, `Don't ask again for ${f.site} inside ${f.topSite}`),
      el("div", { className: "actions" }, go, cancel));
    go.focus();
  }

  /** On a flagged page: Keylo's window asks you (with your identity check), then it fills. */
  async function fillAnyway(login, e) {
    if (busy || !allowed(e)) return;
    say(`Keylo is asking you in its window. Confirm with ${(page && page.verifier) || "your identity check"} there.`);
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
    footer(footButton("back", "Back", () => showLogins()), footButton("sparkle", "New password", () => showSuggest()), footButton("open", "Open Keylo", openKeylo));
    const input = el("input", { type: "search", className: "search", placeholder: "Search your logins", ariaLabel: "Search your logins", autocomplete: "off", spellcheck: false });
    const results = el("div", { className: "list", role: "listbox" });
    let timer;
    input.addEventListener("input", () => {
      clearTimeout(timer);
      timer = setTimeout(() => runSearch(input.value, results), 200);
    });
    input.addEventListener("keydown", (e) => { if (e.key === "ArrowDown") { const r = results.querySelector(".row"); if (r) { e.preventDefault(); r.focus(); } } });
    main(input, el("p", { className: "hint", textContent: "Search finds any login to copy. Keylo fills only logins saved for this site." }), results);
    input.focus();
  }

  async function runSearch(query, results) {
    if (!query.trim()) return results.replaceChildren();
    try {
      const { logins } = await send("search", { query });
      results.replaceChildren(...(logins.length ? logins.map((l) => row(l, {
        trailing: el("span", { className: "acts" },
          el("button", { className: "mini", type: "button", title: "Copy the username", ariaLabel: `Copy the username of ${l.title}`, html: ICONS.user, onclick: (e) => copy(l, "username", e) }),
          el("button", { className: "mini", type: "button", title: "Copy the password", ariaLabel: `Copy the password of ${l.title}`, html: ICONS.key, onclick: (e) => copy(l, "password", e) })),
        onpick: (e) => copy(l, "password", e),
      })) : [el("p", { className: "empty", textContent: "No logins match." })]));
      resize();
    } catch (err) {
      say(err.message, true);
    }
  }

  async function copy(login, which, e, consent) {
    if (busy || !allowed(e)) return;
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
    footer(...[back, footButton("search", "Search", () => showSearch()), footButton("open", "Open Keylo", openKeylo)].filter(Boolean));
    const value = el("span", { className: "pw mono", textContent: "…" });
    const again = el("button", { className: "btn2 square", type: "button", title: "Another password", ariaLabel: "Another password", html: ICONS.again });
    const meter = el("span", { className: "meter" });
    const strength = el("span", { className: "us" });
    const note = el("span", { className: "us" });
    const blocked = page && page.warning;
    const use = el("button", { className: blocked ? "btn2 wide" : "btn wide", type: "button" });
    const copyButton = ctx === "popup" ? el("button", { className: "btn2", type: "button", textContent: "Copy" }) : null;
    if (ctx === "popup") use.textContent = "Fill into this field";
    else use.textContent = blocked ? (blocked.consentable ? "Fill anyway…" : "Keylo won't fill here") : "Use this password";
    if (blocked && !blocked.consentable) use.disabled = true;

    const generate = async () => {
      value.textContent = "…";
      try {
        suggestion = await send("generate", { field });
        value.textContent = suggestion.password;
        const label = keyloFields.strength(suggestion.bits || 0);
        meter.className = `meter ${label === "Very strong" || label === "Strong" ? "good" : label === "Fair" ? "fair" : "weak"}`;
        strength.textContent = `${label} · ${suggestion.password.length} characters`;
        note.textContent = suggestion.patternMiss ? "This site's format couldn't be matched. Check its rules before you use it." : "";
      } catch (err) {
        if (err.unreachable) return showUnreachable(err);
        say(err.message, true);
      }
      resize();
    };
    again.onclick = (e) => { if (e.isTrusted) generate(); };
    use.onclick = (e) => useIt(e, use);
    if (copyButton) copyButton.onclick = (e) => copyText(e);
    main(el("div", { className: "suggest" },
      el("div", { className: "lbl", textContent: "Suggested password" }),
      el("div", { className: "pwbox" }, value, again),
      el("div", { className: "strength" }, meter, strength),
      note,
      el("div", { className: "actions" }, use, copyButton),
      ctx === "popup" ? el("span", { className: "us", textContent: "Fills the field you last clicked in on this page, and saves it to Keylo as a draft." }) : null));
    await generate();
    use.focus();
  }

  async function useIt(e, button, consent) {
    if (busy || !suggestion || !allowed(e)) return;
    busy = true;
    button.disabled = true;
    say("Saving to Keylo, then filling…");
    try {
      const r = await send("use-password", { password: suggestion.password, consent });
      if (!r.ok) {
        if (r.needsConsent && !consent) {
          busy = false;
          say("This page is flagged. Keylo is asking you in its window.");
          const { consent: id } = await send("consent", { kind: "new-password" });
          return useIt(e, button, id || undefined);
        }
        button.disabled = false;
        return say(r.error || "Couldn't fill.", true);
      }
      say(r.draft ? "Filled. Saved to Keylo as a draft." : `Filled. Keylo couldn't save a draft${r.draftError ? `: ${r.draftError}` : "."} Copy it now so you don't lose it.`, !r.draft);
    } catch (err) {
      button.disabled = false;
      say(err.message, true);
    } finally {
      busy = false;
    }
  }

  async function copyText(e) {
    if (!suggestion || !allowed(e)) return;
    try {
      const r = await send("copy-text", { text: suggestion.password });
      say(`Copied. Keylo clears the clipboard in ${r.seconds || 30} seconds.`);
    } catch {
      // Keylo isn't running or linked: copy from here (the browser can't clear it later).
      try {
        await navigator.clipboard.writeText(suggestion.password);
        say("Copied. Keylo isn't running, so it can't clear the clipboard later: paste it soon.");
      } catch (err) {
        say(err.message, true);
      }
    }
  }

  // ------------------------------------------------------------------ passkeys

  let pk = null; // the site's passkey request, as Keylo read it

  function passkeyRow(p, onpick) {
    const title = p.userName || p.displayName || p.name;
    const r = row({ title, name: p.name }, { sub: [p.displayName !== title ? p.displayName : "", p.name].filter(Boolean).join(" · "), onpick });
    r.querySelector(".av").replaceWith(el("span", { className: "av soft", html: ICONS.passkey, ariaHidden: "true" }));
    r.insertBefore(el("span", { className: "tag", textContent: "Passkey" }), r.querySelector(".kbd"));
    return r;
  }

  /** Signs in with a passkey: from Keylo's window ("passkey-get") or a field's popover ("passkey-use"). */
  async function usePasskey(p, e, action) {
    if (busy || !allowed(e)) return;
    busy = true;
    say("");
    const done = waiting({ name: p.name });
    try {
      await send(action, { name: p.name });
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
    onclick: (e) => { if (allowed(e)) send("passkey-other").catch((err) => say(err.message, true)); } });

  function showPasskeyCreate() {
    page = { site: pk.site, verifier: pk.verifier };
    header("Save a passkey");
    banner();
    footer();
    const who = pk.userName || pk.displayName || "your account";
    const save = el("button", { className: "btn wide", type: "button", textContent: "Save in Keylo" });
    save.onclick = async (e) => {
      if (busy || !allowed(e)) return;
      busy = true;
      save.disabled = true;
      say(`Confirm with ${pk.verifier || "your identity check"} in Keylo…`);
      try {
        await send("passkey-create");
        say("Saved in Keylo.");
      } catch (err) {
        save.disabled = false;
        say(err.message, true);
      } finally {
        busy = false;
      }
    };
    const parts = [
      el("div", { className: "list" }, passkeyRow({ userName: who, displayName: pk.displayName, name: `Passkeys/${pk.rpId}` })),
      el("p", { className: "us", textContent: `A passkey signs you in to ${pk.rpId} without a password. Keylo keeps it and syncs it to your other devices.` }),
    ];
    if (pk.existing) parts.push(el("p", { className: "us", textContent: `Keylo already has a passkey for this account (${pk.existing}).` }));
    parts.push(el("div", { className: "actions" }, save), el("div", { className: "actions" }, otherButton()));
    main(...parts);
    document.querySelector(".list .row")?.removeAttribute("tabindex");
    save.focus();
  }

  function showPasskeyGet() {
    page = { site: pk.site, verifier: pk.verifier };
    header("Sign in with a passkey");
    banner();
    footer();
    const passkeys = pk.passkeys || [];
    const parts = [];
    if (!passkeys.length) parts.push(el("p", { className: "empty", textContent: `No Keylo passkey for ${pk.rpId}.` }));
    else {
      parts.push(el("div", { className: "lbl", textContent: `Your passkeys for ${pk.rpId}` }));
      passkeys.forEach((p, i) => parts.push(passkeyRow(p, (e) => usePasskey(p, e, "passkey-get"))));
    }
    parts.push(el("div", { className: "actions" }, otherButton()));
    main(el("div", { className: "list", role: "listbox" }, ...parts));
    document.querySelector(".row")?.focus();
  }

  async function loadPasskey() {
    try {
      pk = await send("passkey-info");
      if (pk.kind === "create") showPasskeyCreate();
      else showPasskeyGet();
    } catch (e) {
      if (e.locked) return showLocked();
      header("Passkey");
      footer();
      main(el("p", { className: "empty", textContent: e.message }), el("div", { className: "actions" }, otherButton()));
    }
  }

  // ------------------------------------------------------------------ saving after you sign in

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
      save: `Keylo saves it as “${o.name}”, for ${o.site}.`,
      update: `“${o.name}” has another password. Keylo keeps the old one in its history.`,
      confirm: `The password Keylo suggested worked. Keylo keeps it as “${o.to}” and removes the draft.`,
      unknown: `Keylo is locked. Unlock it to save this login for ${o.site}.`,
    };
    const verbs = { save: "Save", update: "Update", confirm: "Keep it", unknown: "Unlock and save" };
    const go = el("button", { className: "btn wide", type: "button", textContent: verbs[o.offer] || "Save" });
    go.onclick = async (e) => {
      if (busy || !allowed(e)) return;
      busy = true;
      go.disabled = true;
      say(o.locked ? "The prompt appears in Keylo, not on this page." : "");
      try {
        const r = await send("save-confirm");
        say(r.saved === false ? "Keylo already has this login." : `Saved in Keylo as “${r.name}”.`);
      } catch (err) {
        go.disabled = false;
        say(err.message, true);
      } finally {
        busy = false;
      }
    };
    const later = el("button", { className: "btn2 wide", type: "button", textContent: "Not now", onclick: () => send("save-dismiss").catch(() => {}) });
    const never = el("button", { className: "btn2 wide", type: "button", textContent: `Never for ${o.site}`, onclick: () => send("save-never").catch(() => {}) });
    const r = row({ title: o.site, name: o.name || o.site }, { sub: who });
    r.removeAttribute("tabindex");
    r.querySelector(".kbd")?.remove();
    main(el("div", { className: "list" }, r), el("p", { className: "us", textContent: lines[o.offer] || lines.save }),
      el("div", { className: "actions" }, go), el("div", { className: "actions" }, later, never));
    go.focus();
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
      if (e.unlinked) {
        const { keyloLinking } = await chrome.storage.local.get("keyloLinking");
        return showLink(keyloLinking);
      }
      say(e.message, true);
    }
  }

  // Linking runs in the background worker; follow it here.
  chrome.storage.onChanged.addListener((changes, area) => {
    if (area !== "local") return;
    if (changes.keyloToken && changes.keyloToken.newValue) {
      say("Linked.");
      load();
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
    header();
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
