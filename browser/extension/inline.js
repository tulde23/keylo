// The Keylo mark in sign-in and sign-up fields. Runs on web pages in the extension's isolated world,
// in the page and in every frame in it.
//
// - Finds the sign-in form's username and password fields, and new-password fields (sign-up,
//   change password), also inside open shadow roots, in fields added later, and in fields that
//   switch between text and password (show/hide). It asks Keylo only once a page has such a field.
// - Shows a small Keylo mark in them: in a sign-in field when Keylo has a login for the site (or is
//   locked); in a new-password field always. It turns red on a page Keylo flagged (a lookalike).
// - Clicking into a sign-in field yourself (a click or Tab, not the page moving focus) opens the
//   popover too, when Keylo has logins for the site or is locked: a list, never a prompt. Typing or Esc
//   closes it. Off with "Show my logins when I click in a sign-in field" in the toolbar's Settings.
// - Clicking it opens Keylo's popover: an extension page in a frame, inside a closed shadow root, at
//   a per-session random address. The page can't read, script or reuse it. Filling happens only from
//   a click (or Enter) in that popover; Keylo still checks the page's address before releasing anything.
// - In a frame (a sign-in form embedded in the page), the mark opens Keylo's window at the top right
//   of the page instead, which has room for it. The frame's own address decides which logins fit.
// - Remembers the field you last clicked in and the one you right-clicked, for the toolbar button,
//   the right-click menu and the Ctrl+Shift+G shortcut. Never their values.
// - Nothing is shown in browsers driven by automation (navigator.webdriver).
"use strict";

(() => {
  if (navigator.webdriver || window.__keyloInline) return;
  window.__keyloInline = true;
  const inFrame = window.top !== window;

  // The Keylo logo (icons/32.png), inline so the page never learns an extension URL.
  const MARK = "data:image/png;base64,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";
  /** Keylo's mark, for the button in a field. */
  function mark() {
    const img = document.createElement("img");
    Object.assign(img, { src: MARK, width: 16, height: 16, alt: "", draggable: false });
    return img;
  }
  const WIDTH = 340;

  // One host element for everything Keylo draws; its closed shadow root keeps the page out.
  const host = document.createElement("keylo-inline");
  host.style.cssText = "all: initial; position: fixed; inset: 0 auto auto 0; width: 0; height: 0; z-index: 2147483647;";
  const root = host.attachShadow({ mode: "closed" });
  const style = document.createElement("style");
  style.textContent = `
    .icon { position: fixed; width: 22px; height: 22px; padding: 0; border: 1px solid #e3e1ee; margin: 0; background: #fff;
            cursor: pointer; border-radius: 6px; display: none; place-items: center; line-height: 0; box-shadow: 0 1px 2px rgba(0,0,0,.12); box-sizing: border-box; }
    .icon:hover { background: #f1ebfd; border-color: #c4b5fd; }
    .icon img { pointer-events: none; }
    .icon.faint { opacity: 0.6; box-shadow: none; }
    .icon.faint:hover { opacity: 1; }
    .icon .dot { position: absolute; right: -3px; bottom: -3px; width: 9px; height: 9px; border-radius: 50%; background: #c58a1a;
                 border: 2px solid #fff; box-sizing: border-box; display: none; }
    .icon.off .dot { display: block; }
    .icon.warn { background: #fee2e2; border: 2px solid #c2410c; }
    .icon.warn:hover { background: #fecaca; }
    .menu { position: fixed; width: ${WIDTH}px; height: 260px; border: 0; border-radius: 14px; display: none;
            box-shadow: 0 14px 34px rgba(29, 27, 38, 0.16), 0 2px 6px rgba(29, 27, 38, 0.08); color-scheme: normal; background: transparent; }
    .toast { position: fixed; left: 50%; bottom: 24px; transform: translateX(-50%); max-width: min(380px, calc(100vw - 32px)); padding: 10px 14px;
             border-radius: 10px; background: #1d1b26; color: #fff; font: 13px/1.4 system-ui, -apple-system, "Segoe UI", sans-serif;
             box-shadow: 0 8px 24px rgba(0,0,0,.25); display: none; box-sizing: border-box; }
    @media (prefers-color-scheme: dark) {
      .icon { background: #26242e; border-color: #34313e; box-shadow: 0 1px 2px rgba(0,0,0,.4); }
      .icon:hover { background: #2a2540; border-color: #a78bfa; }
      .icon .dot { border-color: #26242e; }
      .icon.warn { background: #3b1414; border-color: #f87171; }
      .icon.warn:hover { background: #4c1d1d; }
      .toast { background: #f4f2fa; color: #1d1b26; }
    }
  `;
  root.append(style);
  const menu = document.createElement("iframe");
  menu.className = "menu";
  menu.setAttribute("title", "Keylo");
  menu.setAttribute("allowtransparency", "true");
  root.append(menu);
  // A short note at the bottom of the page, when a shortcut can't act (see "keylo-toast").
  const toast = document.createElement("div");
  toast.className = "toast";
  toast.setAttribute("role", "status");
  root.append(toast);
  let toastTimer = 0;
  function showToast(text) {
    if (!host.isConnected) document.documentElement.append(host);
    toast.textContent = text;
    toast.style.display = "block";
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { toast.style.display = "none"; }, 4500);
  }

  const icons = new Map();      // input → its mark
  const modes = new Map();      // input → "login", "suggest" or "both"
  const passwords = new WeakSet(); // fields seen as type=password (they stay one when toggled to text)
  window.__keyloPasswords = passwords; // for keylo.js's fill, which runs in this same world
  let state = null;     // {count, locked, warning, fillable} from Keylo for this page, or null (unknown / unreachable)
  let asked = false;
  let openFor = null;   // the input whose popover is open
  let menuHeight = 260;
  let lastField = null;    // the field you last clicked in
  let contextField = null; // the field you last right-clicked
  let clickedAt = 0;       // when you were last in a sign-in or new-password field here
  let focusedField = null; // the field you're in now, if Keylo knows it
  let userAt = 0;          // when you last clicked or pressed a key: a focus right after is yours
  let autoFor = null;      // the field whose popover opened by itself (closes when you type)
  let waitingFor = null;   // a field you clicked into before Keylo answered about this page
  const quiet = new WeakSet(); // fields whose popover you closed: not opened again until you leave them
  // On unless you turned it off (the toolbar popup's Settings).
  let openOnFocus = true;
  const ON_FOCUS = "keyloOpenOnFocus";
  try {
    chrome.storage.local.get(ON_FOCUS).then((r) => { openOnFocus = r[ON_FOCUS] !== false; }, () => {});
    chrome.storage.onChanged.addListener((c, area) => { if (area === "local" && ON_FOCUS in c) openOnFocus = c[ON_FOCUS].newValue !== false; });
  } catch { /* no storage here: stays on */ }

  // A field Keylo works with: shown, and not a hidden trap (tiny fields some sites use against bots).
  // Fields under 60 x 16 px get their mark just outside, while you're in them (see markSpot).
  const usable = (el) => {
    if (!el || el.disabled || el.readOnly || !el.isConnected) return false;
    const r = el.getBoundingClientRect();
    const s = getComputedStyle(el);
    return r.width >= 20 && r.height >= 10 && s.visibility !== "hidden" && s.display !== "none" && s.opacity !== "0";
  };
  const isPassword = (el) => el.type === "password" || passwords.has(el);
  const typable = (el) => el instanceof HTMLInputElement && /^(text|password|email|tel|search|url|)$/.test(el.type || "") && !el.disabled && !el.readOnly;

  // ------------------------------------------------------------------ finding fields

  const observed = new WeakSet();
  let observer;

  /** Every <input> in the page and in its open shadow roots (closed ones can't be reached). */
  function allInputs() {
    const out = [];
    const walk = (start) => {
      const w = document.createTreeWalker(start, NodeFilter.SHOW_ELEMENT);
      for (let n = w.nextNode(); n; n = w.nextNode()) {
        if (n.tagName === "INPUT") out.push(n);
        if (n.shadowRoot) {
          if (!observed.has(n.shadowRoot)) {
            observed.add(n.shadowRoot);
            observer.observe(n.shadowRoot, OBSERVE);
          }
          walk(n.shadowRoot);
        }
      }
    };
    walk(document.documentElement);
    return out;
  }

  const text = (el) => (el ? (el.textContent || "").replace(/\s+/g, " ").trim().slice(0, 400) : "");

  /** The form a field belongs to, or the shadow root or page it sits in. */
  const scopeOf = (el) => el.form || el.closest("form") || el.getRootNode();

  /** A field's own name, id, placeholder, labels and aria-label, joined. */
  function ownText(el) {
    const labels = [...(el.labels || [])].map(text).join(" ");
    const labelledBy = (el.getAttribute("aria-labelledby") || "").split(/\s+/).map((id) => id && el.getRootNode().getElementById?.(id)).map(text).join(" ");
    return [el.name, el.id, el.placeholder, el.getAttribute("aria-label"), labels, labelledBy].filter(Boolean).join(" ");
  }

  /** A plain description of a password field for keyloFields.classify. */
  function describe(el, all) {
    const own = ownText(el);
    const scope = scopeOf(el);
    const inScope = all.filter((p) => scopeOf(p) === scope);
    const strongEls = scope.querySelectorAll ? [...scope.querySelectorAll('button, input[type="submit"], h1, h2, h3, [role="heading"], legend')].slice(0, 30) : [];
    let strong = strongEls.map((b) => b.value && b.tagName === "INPUT" ? b.value : text(b)).join(" ");
    // A form whose buttons don't say: the page's main heading may ("Create your account").
    if (!keyloFields.SIGN_UP.test(strong) && !keyloFields.SIGN_IN.test(strong)) strong += " " + text(document.querySelector("h1"));
    const weak = scope instanceof HTMLFormElement ? text(scope) : "";
    return { autocomplete: el.getAttribute("autocomplete") || "", own, passwordCount: inScope.length, index: inScope.indexOf(el), strong, weak };
  }

  /** What each field is: the sign-in fields, and new-password fields. */
  function findFields() {
    const inputs = allInputs().filter(usable);
    for (const el of inputs) if (el.type === "password") passwords.add(el);
    const pws = inputs.filter(isPassword);
    const kinds = new Map(pws.map((p) => [p, keyloFields.classify(describe(p, pws))]));
    const found = new Map(); // input → mode
    for (const [p, kind] of kinds) if (kind === "new") found.set(p, "suggest");

    // Every sign-in form on the page gets its marks (a header login beside the main one, sign-in
    // beside sign-up): each form, shadow root or page is looked at on its own.
    const textish = (e) => /^(email|text|tel|)$/.test(e.type || "") && !isPassword(e);
    const scopes = new Map(); // scope → its inputs
    for (const e of inputs) {
      const sc = scopeOf(e);
      if (!scopes.has(sc)) scopes.set(sc, []);
      scopes.get(sc).push(e);
    }
    // A field of normal size comes before a small one of the same kind (small ones get their mark
    // only while you're in them).
    const roomy = (e) => { const r = e.getBoundingClientRect(); return r.width >= 60 && r.height >= 16; };
    const pick = (list, test) => list.find((e) => test(e) && roomy(e)) || list.find(test);
    for (const [, fields] of scopes) {
      const scopePws = fields.filter(isPassword);
      const pw = pick(scopePws, (p) => kinds.get(p) === "current") || pick(scopePws, (p) => kinds.get(p) === "unsure");
      if (pw) found.set(pw, kinds.get(pw) === "unsure" ? "both" : "login");
      let user = null;
      if (pw) {
        const before = fields.filter((e) => textish(e) && e.compareDocumentPosition(pw) & Node.DOCUMENT_POSITION_FOLLOWING);
        user = pick(fields, (e) => textish(e) && /\busername\b/.test(e.getAttribute("autocomplete") || ""))
          || before.filter(roomy).pop() || before.pop();
      } else if (!scopePws.length) {
        // A username-first form (the password comes on the next step), or a code-only step.
        user = fields.find((e) => textish(e) && /\b(username|webauthn)\b/.test(e.getAttribute("autocomplete") || ""))
          || fields.find((e) => textish(e) && e.form && /user|email|login|identifier/i.test(`${e.name} ${e.id} ${e.autocomplete}`) && !/\bemail\b/.test(e.getAttribute("autocomplete") || "") );
        if (!user) {
          const otp = fields.find((e) => e.getAttribute("autocomplete") === "one-time-code");
          if (otp) found.set(otp, "login");
        }
      }
      if (user && !found.has(user)) found.set(user, "login");
    }
    return found;
  }

  // ------------------------------------------------------------------ the mark and the popover

  /** Whether Keylo has something for this page's sign-in fields (else their mark shows faintly, only while you're in one). */
  const hasLogins = () => !!state && (state.count > 0 || state.passkeys > 0 || state.locked || state.offline || !!state.warning);

  function shows(mode, input) {
    if (!state) return false;
    if (state.fillable === false && !state.warning) return false; // plain http on the internet
    if (mode === "login") return hasLogins() || input === focusedField;
    return true; // a suggestion needs no saved login
  }

  /** What the mark does, for screen readers and its tooltip. */
  function markLabel(mode) {
    const what = { login: "Keylo: fill a login", suggest: "Keylo: suggest a password", both: "Keylo: fill a login or suggest a password" }[mode] || "Keylo";
    if (!state) return what;
    if (state.warning) return `${what}. ${state.warning.message}`;
    if (state.offline) return `${what}. ${{ unlinked: "This browser isn't linked to Keylo yet.", unreachable: "Keylo isn't set up in this browser yet." }[state.why] || "Keylo isn't open."}`;
    if (state.locked) return `${what}. Keylo is locked.`;
    if (mode === "login" && !hasLogins()) return `${what}. No saved logins for this site.`;
    return what;
  }

  const parentOf = (n) => n.parentElement || (n.parentNode instanceof ShadowRoot ? n.parentNode.host : null);

  /** The part of the window where `el` can be seen: the window, cut by any scroll box around it. */
  function clipOf(el) {
    const box = { left: 0, top: 0, right: window.innerWidth, bottom: window.innerHeight };
    for (let n = parentOf(el); n && n !== document.documentElement && n !== document.body; n = parentOf(n)) {
      const s = getComputedStyle(n);
      if (s.overflowX === "visible" && s.overflowY === "visible") continue;
      const b = n.getBoundingClientRect();
      if (s.overflowX !== "visible") { box.left = Math.max(box.left, b.left); box.right = Math.min(box.right, b.right); }
      if (s.overflowY !== "visible") { box.top = Math.max(box.top, b.top); box.bottom = Math.min(box.bottom, b.bottom); }
    }
    return box;
  }

  /** A control the site put over its own field at (x, y), like a show/hide button. */
  function controlAt(input, r, x, y) {
    const rootNode = input.getRootNode();
    const hits = (rootNode.elementsFromPoint ? rootNode : document).elementsFromPoint(x, y);
    for (const hit of hits) {
      if (hit === host || /^KEYLO-/.test(hit.tagName)) continue; // Keylo's own
      if (hit === input || hit.contains(input) || input.contains(hit)) return null;
      const b = hit.getBoundingClientRect();
      // Something as wide as the field is a frame or an overlay, not a control in it.
      if (b.width >= r.width * 0.6) return null;
      return hit;
    }
    return null;
  }

  /**
   * Where the mark goes in `input`, or null when it shouldn't show: at the end of the field (the
   * right, or the left on a right-to-left page), next to any control the site put there, and just
   * outside a field too small to hold it. Hidden when the field is scrolled out of view.
   */
  function markSpot(input) {
    const r = input.getBoundingClientRect();
    const rtl = getComputedStyle(input).direction === "rtl";
    const top = Math.round(r.top + (r.height - 22) / 2);
    const outside = rtl ? Math.round(r.left - 26) : Math.round(r.right + 4);
    let left;
    let top2 = top;
    if (r.width < 60 || r.height < 16) {
      if (input !== focusedField) return null;
      // Beside the field, on whichever side has no button or field of the site's; else above it.
      const spots = [[outside, top], [rtl ? Math.round(r.right + 4) : Math.round(r.left - 26), top], [rtl ? Math.round(r.left) : Math.round(r.right - 22), Math.round(r.top - 25)]];
      [left, top2] = spots.find(([x, y]) => !takenAt(input, x + 11, y + 11)) || spots[0];
    } else {
      left = rtl ? Math.round(r.left + 8) : Math.round(r.right - 30);
      for (let i = 0; i < 3; i++) {
        const c = [4, 11, 18].map((dx) => controlAt(input, r, left + dx, top + 11)).find(Boolean);
        if (!c) break;
        const b = c.getBoundingClientRect();
        left = rtl ? Math.round(b.right + 4) : Math.round(b.left - 26);
      }
      // No room left in the field for what you type: just outside it.
      if (rtl ? left + 22 > r.right - r.width / 3 : left < r.left + r.width / 3) left = outside;
    }
    const clip = clipOf(input);
    const cx = left + 11;
    const cy = top2 + 11;
    const fy = r.top + r.height / 2;
    if (cx < clip.left || cx > clip.right || cy < clip.top || cy > clip.bottom || fy < clip.top || fy > clip.bottom) return null;
    return { left, top: top2, right: left + 22, bottom: top2 + 22 };
  }

  /** Whether the site has a button, link or field at (x, y), outside `input`. */
  function takenAt(input, x, y) {
    if (x < 0 || y < 0 || x > window.innerWidth || y > window.innerHeight) return true;
    const rootNode = input.getRootNode();
    const hit = (rootNode.elementsFromPoint ? rootNode : document).elementsFromPoint(x, y).find((h) => h !== host && !/^KEYLO-/.test(h.tagName));
    return !!hit && hit !== input && !!hit.closest('input, button, a, select, textarea, label, [role="button"]');
  }

  const overlaps = (a, b) => a.left < b.right && a.right > b.left && a.top < b.bottom && a.bottom > b.top;

  function place() {
    // The popover first: marks it would cover are hidden while it's open (they'd open another one).
    let menuBox = null;
    if (openFor && !inFrame) {
      if (!openFor.isConnected) return closeMenu();
      const r = openFor.getBoundingClientRect();
      const below = r.bottom + 6 + menuHeight <= window.innerHeight;
      const left = Math.round(Math.min(Math.max(8, r.left), window.innerWidth - WIDTH - 8));
      const top = Math.round(below ? r.bottom + 6 : Math.max(8, r.top - menuHeight - 6));
      menu.style.height = `${menuHeight}px`;
      menu.style.left = `${left}px`;
      menu.style.top = `${top}px`;
      menuBox = { left, top, right: left + WIDTH, bottom: top + menuHeight };
    }
    for (const [input, icon] of icons) {
      const mode = modes.get(input);
      const spot = usable(input) && shows(mode, input) ? markSpot(input) : null;
      if (!spot || (menuBox && overlaps(spot, menuBox))) {
        icon.style.display = "none";
        continue;
      }
      icon.style.display = "grid";
      icon.classList.toggle("warn", !!(state && state.warning));
      icon.classList.toggle("off", !!(state && !state.warning && (state.offline || state.locked)));
      icon.classList.toggle("faint", mode === "login" && !hasLogins());
      const label = markLabel(mode);
      icon.title = label;
      icon.setAttribute("aria-label", label);
      icon.style.left = `${spot.left}px`;
      icon.style.top = `${spot.top}px`;
    }
  }

  let placing = false;
  function schedulePlace() {
    if (placing) return;
    placing = true;
    requestAnimationFrame(() => { placing = false; place(); });
  }

  /** The field's rules for a suggested password. */
  function fieldInfo(el) {
    if (!el) return { ok: true, hasField: false };
    return {
      ok: true,
      hasField: true,
      minLength: el.minLength > 0 ? el.minLength : 0,
      maxLength: el.maxLength > 0 ? el.maxLength : 0,
      rules: el.getAttribute("passwordrules") || "",
      pattern: el.getAttribute("pattern") || "",
    };
  }

  function openMenu(input, mode, focus) {
    if (!host.isConnected) document.documentElement.append(host);
    openFor = input;
    window.__keyloAnchor = input;
    const info = fieldInfo(input);
    if (inFrame) {
      // Keylo's window opens on the page, beside this frame when there's room. The page finds the
      // frame by the window this note comes from (never by anything the note says), and matches it
      // to Keylo's request by the random `anchor`.
      const anchor = crypto.randomUUID();
      if (window.parent === window.top) {
        try { window.parent.postMessage({ "keylo-frame-here": anchor }, "*"); } catch { /* placed at the top right */ }
      }
      chrome.runtime.sendMessage({ type: "frame-open", mode, field: info, anchor }, () => void chrome.runtime.lastError);
      return;
    }
    const q = new URLSearchParams({ mode, min: info.minLength, max: info.maxLength, rules: info.rules, pattern: info.pattern });
    // A fresh frame each time: the popover loads this page's logins when it opens.
    menu.src = `${chrome.runtime.getURL("menu.html")}?${q}`;
    menu.style.display = "block";
    menuHeight = 260;
    place();
    if (focus) menu.addEventListener("load", () => menu.focus(), { once: true });
  }

  function closeMenu() {
    if (openFor) quiet.add(openFor);
    autoFor = null;
    if (inFrame) {
      if (openFor) chrome.runtime.sendMessage({ type: "frame-close" }, () => void chrome.runtime.lastError);
      openFor = null;
      return;
    }
    if (openFor && openFor.isConnected) openFor.focus({ preventScroll: true });
    openFor = null;
    menu.style.display = "none";
    menu.removeAttribute("src");
  }

  function scan() {
    const found = findFields();
    if (found.size && !host.isConnected) document.documentElement.append(host);
    for (const [input, icon] of icons) {
      if (!found.has(input)) {
        icon.remove();
        icons.delete(input);
        modes.delete(input);
      }
    }
    for (const [input, mode] of found) {
      modes.set(input, mode);
      if (icons.has(input)) continue;
      const icon = document.createElement("button");
      icon.className = "icon";
      icon.type = "button";
      icon.tabIndex = -1; // out of the page's tab order: ↓ in the field opens the popover
      icon.setAttribute("aria-label", markLabel(mode));
      icon.append(mark(), Object.assign(document.createElement("span"), { className: "dot" }));
      icon.addEventListener("mousedown", (e) => e.preventDefault()); // keep focus in the field
      icon.addEventListener("click", (e) => {
        e.preventDefault();
        e.stopPropagation();
        if (!e.isTrusted) return;
        if (openFor === input) closeMenu();
        else openMenu(input, modes.get(input) || "login", false);
      });
      root.insertBefore(icon, menu); // the popover stays above every mark (and isn't moved: that would reload it)
      icons.set(input, icon);
    }
    if (found.size && !asked) askState();
    schedulePlace();
  }

  // Asks Keylo about this page. If it can't answer (not running, not linked yet, busy with a prompt),
  // there are no marks, and the next click in a field asks again (at most every 3 seconds).
  let askedAt = 0;
  function askState() {
    asked = true;
    askedAt = Date.now();
    chrome.runtime.sendMessage({ type: "page-state" }, (reply) => {
      if (chrome.runtime.lastError || !reply || reply.error) return;
      state = { ...reply, passkeys: Math.max(reply.passkeys || 0, state ? state.passkeys || 0 : 0) };
      schedulePlace();
      const waiting = waitingFor;
      waitingFor = null;
      if (waiting && waiting === focusedField) {
        place(); // the marks now, so autoOpen sees whether this field's shows
        autoOpen(waiting);
      }
    });
  }

  /** Opens the popover by itself for a sign-in field you just clicked or tabbed into. */
  function autoOpen(el) {
    if (!openOnFocus || inFrame || openFor || quiet.has(el) || modes.get(el) !== "login" || el.value) return;
    if (!state) {
      waitingFor = el; // Keylo hasn't answered yet: decide when it does
      return;
    }
    // Only with something to show: logins for this site, or Keylo locked (an Unlock button, no prompt).
    if (state.warning || state.offline || !(state.count > 0 || state.locked)) return;
    if (icons.get(el)?.style.display === "none") return;
    openMenu(el, "login", false);
    autoFor = el;
  }

  // ------------------------------------------------------------------ a suggested password

  const setValue = (el, value) => {
    el.focus();
    // The native setter, so frameworks (React, Vue) see the change.
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(el, value);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  };

  /** Fills a suggested password into `field` and its confirm field. With dryRun, only looks. */
  function fillNew(field, password, origin, dryRun) {
    if (location.origin !== origin) return { ok: false, error: "The page changed before Keylo could fill it. Try again." };
    if (navigator.webdriver) return { ok: false, error: "This browser is controlled by automation, so Keylo won't fill it." };
    if (!field || !field.isConnected || !typable(field)) {
      return { ok: false, error: "Click in the password field first, then try again." };
    }
    const inputs = allInputs().filter(usable);
    const pws = inputs.filter(isPassword);
    const scope = scopeOf(field);
    // The confirm field: the other new-password field next to it (never a current-password field).
    const others = pws.filter((p) => p !== field && scopeOf(p) === scope && keyloFields.classify(describe(p, pws)) === "new");
    const confirm = others.length === 1 || (others.length && field.compareDocumentPosition(others[0]) & Node.DOCUMENT_POSITION_FOLLOWING) ? others[0] : null;
    // The username on the page, for the draft.
    const textish = (e) => /^(email|text|tel|)$/.test(e.type || "") && !isPassword(e) && scopeOf(e) === scope;
    const userField = inputs.find((e) => textish(e) && /\b(username|email)\b/.test(e.getAttribute("autocomplete") || ""))
      || inputs.filter((e) => textish(e) && e.compareDocumentPosition(field) & Node.DOCUMENT_POSITION_FOLLOWING).pop();
    const form = field.form;
    const formActions = form
      ? [form.action, ...[...form.querySelectorAll("button[formaction], input[formaction]")].map((b) => b.formAction)].filter((u) => /^https?:/i.test(u || ""))
      : [];
    const username = userField && userField.value ? userField.value.trim().slice(0, 200) : "";
    if (dryRun) return { ok: true, username, formActions };
    setValue(field, password);
    if (confirm) setValue(confirm, password);
    field.focus();
    return { ok: true, confirm: !!confirm };
  }

  /**
   * Fills a new email alias into the email field of `field`'s form (`field` itself when it's one), and
   * its confirm field if it has one. With dryRun, only looks: whether there's an email field, and
   * where the form is sent (for Keylo's check of the page).
   */
  function fillAlias(field, email, origin, dryRun) {
    if (location.origin !== origin) return { ok: false, error: "The page changed before Keylo could fill it. Try again." };
    if (navigator.webdriver) return { ok: false, error: "This browser is controlled by automation, so Keylo won't fill it." };
    if (!field || !field.isConnected) return { ok: false, error: "Click in the sign-up form first, then try again." };
    const isEmail = (e) => e instanceof HTMLInputElement && /^(email|text|)$/.test(e.type || "") && !isPassword(e) && typable(e)
      && keyloFields.isEmail({ type: e.type, autocomplete: e.getAttribute("autocomplete") || "", own: ownText(e) });
    const scope = scopeOf(field);
    const found = isEmail(field) && usable(field) ? [field] : [];
    for (const e of allInputs().filter(usable)) {
      if (found.length < 2 && e !== field && scopeOf(e) === scope && isEmail(e)) found.push(e);
    }
    if (!found.length) return { ok: false, noEmail: true, error: "Keylo didn't find an email field in this form." };
    const form = found[0].form;
    const formActions = form
      ? [form.action, ...[...form.querySelectorAll("button[formaction], input[formaction]")].map((b) => b.formAction)].filter((u) => /^https?:/i.test(u || ""))
      : [];
    if (dryRun) return { ok: true, formActions };
    if (!email || email.length > 254) return { ok: false, error: "Keylo didn't get an address to fill." };
    for (const e of found) setValue(e, email);
    field.focus();
    return { ok: true, filled: found.length };
  }

  /** The focused field, inside open shadow roots too. */
  function focused() {
    let el = document.activeElement;
    while (el && el.shadowRoot && el.shadowRoot.activeElement) el = el.shadowRoot.activeElement;
    return el instanceof HTMLInputElement ? el : null;
  }

  // ------------------------------------------------------------------ messages from Keylo

  // From the extension only (the background worker and Keylo's pages); the page can't send these.
  chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (!msg || sender.id !== chrome.runtime.id) return false;
    switch (msg.type) {
      case "keylo-close-menu":
        if (inFrame) openFor = null; // Keylo's window on the page closed
        else closeMenu();
        return false;
      case "keylo-state":
        state = msg.state;
        schedulePlace();
        return false;
      case "keylo-passkeys":
        // The page offers passkey suggestions, and Keylo has passkeys for it: they're in the popover.
        state = { count: 0, fillable: true, ...(state || {}), passkeys: Number(msg.count) || 0 };
        schedulePlace();
        return false;
      case "keylo-menu-size":
        menuHeight = Math.min(Math.max(Number(msg.height) || 260, 90), 460);
        schedulePlace();
        return false;
      case "keylo-open": {
        // The shortcut goes to every frame: only the one holding the focused field answers.
        if (msg.where === "focus" && !(document.hasFocus() && !/^(IFRAME|FRAME)$/.test(document.activeElement?.tagName || ""))) return false;
        const target = msg.where === "context" ? contextField : focused() || lastField;
        if (!target || !target.isConnected || !typable(target)) {
          sendResponse({ ok: false });
          return false;
        }
        if (!state && !asked) scan();
        openMenu(target, msg.mode === "suggest" ? "suggest" : "login", true);
        sendResponse({ ok: true });
        return false;
      }
      case "keylo-toast":
        // A shortcut couldn't act (from the background worker, to the page itself only).
        if (!inFrame && typeof msg.text === "string") showToast(msg.text.slice(0, 200));
        return false;
      case "keylo-find-form": {
        // The toolbar button opened: say so if this frame has a form (see findForm in background.js).
        const fields = [...findFields().keys()];
        if (!fields.length || window.innerWidth < 60 || window.innerHeight < 16) return false; // none, or a hidden frame
        const area = Math.max(...fields.map((f) => { const r = f.getBoundingClientRect(); return r.width * r.height; }));
        chrome.runtime.sendMessage({ type: "form-here", id: msg.id, clicked: clickedAt, area }, () => void chrome.runtime.lastError);
        return false;
      }
      case "keylo-field-info": {
        const el = msg.which === "anchor" ? openFor : lastField;
        sendResponse(fieldInfo(el && el.isConnected ? el : null));
        return false;
      }
      case "keylo-fill-form":
        // A fill Keylo approved for this frame (see keylo.js).
        sendResponse(Array.isArray(msg.args) ? keylo.fillForm(...msg.args) : { ok: false, error: "Keylo didn't understand that." });
        return false;
      case "keylo-fill-alias": {
        const el = msg.which === "anchor" ? window.__keyloAnchor : lastField;
        sendResponse(fillAlias(el, String(msg.email || ""), String(msg.origin || ""), !!msg.dryRun));
        return false;
      }
      case "keylo-fill-new": {
        const el = msg.which === "anchor" ? window.__keyloAnchor : lastField;
        const r = fillNew(el, String(msg.password || ""), String(msg.origin || ""), !!msg.dryRun);
        if (r.ok && !msg.dryRun) lastField = el;
        sendResponse(r);
        return false;
      }
      default:
        return false;
    }
  });

  // ------------------------------------------------------------------ the page

  // The field you last clicked in, and the one you right-clicked (inside open shadow roots too).
  const target = (e) => {
    const el = e.composedPath ? e.composedPath()[0] : e.target;
    return el instanceof HTMLInputElement ? el : null;
  };
  document.addEventListener("focusin", (e) => {
    const el = target(e);
    if (!el || !typable(el)) return;
    lastField = el;
    if (modes.has(el)) {
      clickedAt = Date.now();
      focusedField = el;
      schedulePlace(); // a faint mark, or a small field's mark, shows while you're in it
    }
    // Not known yet, or Keylo wasn't reachable: ask again (Keylo may have started since).
    if ((!state || state.offline) && modes.has(el) && Date.now() - askedAt > 3000) askState();
    // You moved here yourself (not the page's autofocus): show your logins for it.
    if (modes.has(el) && e.isTrusted && Date.now() - userAt < 1000) autoOpen(el);
  }, true);
  document.addEventListener("focusout", (e) => {
    const el = target(e);
    if (el && !openFor) quiet.delete(el); // left it: the next time you come back, it opens again
    if (el === waitingFor) waitingFor = null;
    if (focusedField && el === focusedField) {
      focusedField = null;
      schedulePlace();
    }
  }, true);
  for (const type of ["pointerdown", "keydown"]) {
    document.addEventListener(type, (e) => { if (e.isTrusted) userAt = Date.now(); }, true);
  }
  // Typing in the field: you're not choosing a login, so the popover that opened by itself closes.
  document.addEventListener("input", (e) => { if (e.isTrusted && autoFor && target(e) === autoFor) closeMenu(); }, true);
  document.addEventListener("contextmenu", (e) => { contextField = target(e); }, true);

  // ------------------------------------------------------------------ after you sign in

  // When a form with a password is sent (submit, its button, or Enter in the password field), the
  // username and password go to Keylo, which offers to save or update them once the page moves on.
  // They stay in the browser's memory for at most two minutes, never on disk.
  let sentAt = 0;
  function sendLogin(scope) {
    if (!scope || Date.now() - sentAt < 1500) return;
    const inScope = (e) => scopeOf(e) === scope || (scope instanceof HTMLFormElement && e.form === scope);
    const inputs = allInputs().filter((e) => inScope(e) && !e.disabled);
    const pws = inputs.filter((e) => isPassword(e) && e.value);
    const textish = (e) => /^(email|text|tel|)$/.test(e.type || "") && !isPassword(e) && e.value.trim();
    if (!pws.length) {
      // A username-first step: remember the username for the password step.
      const user = inputs.find((e) => textish(e) && /\b(username|email)\b/.test(e.getAttribute("autocomplete") || ""))
        || inputs.find((e) => textish(e) && /user|email|login|identifier/i.test(`${e.name} ${e.id}`));
      if (user) chrome.runtime.sendMessage({ type: "login-username", username: user.value.trim().slice(0, 200) }, () => void chrome.runtime.lastError);
      return;
    }
    // Sign-up or change password: the new one (the last filled password field). Sign-in: its one.
    const pw = pws[pws.length - 1];
    if (pw.value.length > 512) return;
    const before = inputs.filter((e) => textish(e) && e.compareDocumentPosition(pw) & Node.DOCUMENT_POSITION_FOLLOWING);
    const user = before.find((e) => /\b(username|email)\b/.test(e.getAttribute("autocomplete") || "")) || before.pop();
    sentAt = Date.now();
    chrome.runtime.sendMessage({ type: "login-sent", username: user ? user.value.trim().slice(0, 200) : "", password: pw.value }, () => void chrome.runtime.lastError);
    // A page that signs you in without loading a new one: offer once the password field is gone.
    setTimeout(() => {
      if (!pw.isConnected || !usable(pw)) chrome.runtime.sendMessage({ type: "login-settled" }, () => void chrome.runtime.lastError);
    }, 2500);
  }
  document.addEventListener("submit", (e) => { if (e.isTrusted) sendLogin(e.target); }, true);
  document.addEventListener("click", (e) => {
    if (!e.isTrusted) return;
    const el = e.composedPath ? e.composedPath()[0] : e.target;
    const button = el && el.closest ? el.closest('button, input[type="submit"], input[type="image"], [role="button"]') : null;
    if (!button || (button.type && !/^(submit|image|button)$/.test(button.type)) || button.closest("keylo-inline")) return;
    if (button.tagName === "BUTTON" && button.type === "button" && !/sign|log|continue|next|submit|save|create|register|join|update|change/i.test(button.textContent || "")) return;
    sendLogin(button.form || scopeOf(button));
  }, true);
  document.addEventListener("keydown", (e) => {
    if (!e.isTrusted || e.key !== "Enter") return;
    const el = target(e);
    if (el && (isPassword(el) || modes.has(el))) sendLogin(scopeOf(el));
  }, true);

  // Clicking anywhere else closes the popover; Esc closes it; ↓ in the field opens it or moves into it.
  // (In a frame, this closes Keylo's window on the page.)
  document.addEventListener("mousedown", (e) => { if (openFor && e.target !== host) closeMenu(); }, true);
  document.addEventListener("keydown", (e) => {
    if (!e.isTrusted) return;
    if (openFor && e.key === "Escape") {
      closeMenu();
      return;
    }
    if (e.key !== "ArrowDown" || e.altKey || e.ctrlKey || e.metaKey) return;
    const el = target(e);
    if (openFor && el === openFor) {
      if (inFrame) return; // Keylo's window is on the page: Tab or a click gets there
      e.preventDefault();
      menu.focus();
    } else if (el && modes.has(el) && icons.get(el)?.style.display !== "none") {
      e.preventDefault();
      openMenu(el, modes.get(el), true);
    }
  }, true);
  window.addEventListener("scroll", schedulePlace, true);
  window.addEventListener("resize", schedulePlace);

  // Fields added later (step-by-step forms, single-page apps) and show/hide toggles: rescan, at
  // most every 300 ms, only for changes that could matter.
  const OBSERVE = { childList: true, subtree: true, attributes: true, attributeFilter: ["type", "style", "class", "hidden", "autocomplete"] };
  let pending = null;
  const later = () => {
    if (pending) return;
    pending = setTimeout(() => { pending = null; scan(); }, 300);
  };
  observer = new MutationObserver((records) => {
    for (const r of records) {
      if (r.target === host) continue;
      if (r.type === "attributes") {
        // A field's type or a container's visibility.
        if (r.target.tagName === "INPUT" || r.attributeName !== "type") return later();
        continue;
      }
      for (const n of r.addedNodes) {
        if (n !== host && n.nodeType === Node.ELEMENT_NODE) return later();
      }
      if (r.removedNodes.length && icons.size) return later();
    }
  });
  observer.observe(document.documentElement, OBSERVE);
  scan();
})();
