// The Keylo mark in sign-in and sign-up fields. Runs on web pages in the extension's isolated world,
// top frame only.
//
// - Finds the sign-in form's username and password fields, and new-password fields (sign-up,
//   change password), also inside open shadow roots, in fields added later, and in fields that
//   switch between text and password (show/hide). It asks Keylo only once a page has such a field.
// - Shows a small Keylo mark in them: in a sign-in field when Keylo has a login for the site (or is
//   locked); in a new-password field always. It turns red on a page Keylo flagged (a lookalike).
// - Clicking it opens Keylo's popover: an extension page in a frame, inside a closed shadow root, at
//   a per-session random address. The page can't read, script or reuse it. Filling happens only from
//   a click (or Enter) in that popover; Keylo still checks the page's address before releasing anything.
// - Remembers the field you last clicked in and the one you right-clicked, for the toolbar button,
//   the right-click menu and the Ctrl+Shift+G shortcut. Never their values.
// - Nothing is shown in browsers driven by automation (navigator.webdriver).
"use strict";

(() => {
  if (window.top !== window || navigator.webdriver || window.__keyloInline) return;
  window.__keyloInline = true;

  const MARK = `<svg viewBox="0 0 24 24" width="12" height="12" fill="none" stroke="#fff" stroke-width="2.6" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
    <circle cx="7.5" cy="15.5" r="5.5"/><path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/></svg>`;
  const WIDTH = 340;

  // One host element for everything Keylo draws; its closed shadow root keeps the page out.
  const host = document.createElement("keylo-inline");
  host.style.cssText = "all: initial; position: fixed; inset: 0 auto auto 0; width: 0; height: 0; z-index: 2147483647;";
  const root = host.attachShadow({ mode: "closed" });
  root.innerHTML = `<style>
    .icon { position: fixed; width: 22px; height: 22px; padding: 0; border: 0; margin: 0; background: #6d28d9;
            cursor: pointer; border-radius: 6px; display: none; place-items: center; line-height: 0; box-shadow: 0 1px 2px rgba(0,0,0,.15); }
    .icon:hover { background: #5b21b6; }
    .icon.warn { background: #c2410c; }
    .icon.warn:hover { background: #9a3412; }
    .menu { position: fixed; width: ${WIDTH}px; height: 260px; border: 0; border-radius: 14px; display: none;
            box-shadow: 0 14px 34px rgba(29, 27, 38, 0.16), 0 2px 6px rgba(29, 27, 38, 0.08); color-scheme: normal; background: transparent; }
  </style>`;
  const menu = document.createElement("iframe");
  menu.className = "menu";
  menu.setAttribute("title", "Keylo");
  menu.setAttribute("allowtransparency", "true");
  root.append(menu);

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

  const usable = (el) => {
    if (!el || el.disabled || el.readOnly || !el.isConnected) return false;
    const r = el.getBoundingClientRect();
    const s = getComputedStyle(el);
    return r.width >= 60 && r.height >= 16 && s.visibility !== "hidden" && s.display !== "none" && s.opacity !== "0";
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

  /** A plain description of a password field for keyloFields.classify. */
  function describe(el, all) {
    const labels = [...(el.labels || [])].map(text).join(" ");
    const labelledBy = (el.getAttribute("aria-labelledby") || "").split(/\s+/).map((id) => id && el.getRootNode().getElementById?.(id)).map(text).join(" ");
    const own = [el.name, el.id, el.placeholder, el.getAttribute("aria-label"), labels, labelledBy].filter(Boolean).join(" ");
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

    const pw = pws.find((p) => kinds.get(p) === "current") || pws.find((p) => kinds.get(p) === "unsure");
    if (pw) found.set(pw, kinds.get(pw) === "unsure" ? "both" : "login");
    const textish = (e) => /^(email|text|tel|)$/.test(e.type || "") && !isPassword(e);
    let user = inputs.find((e) => textish(e) && /\busername\b/.test(e.getAttribute("autocomplete") || ""));
    if (!user && pw) {
      const scope = scopeOf(pw);
      user = inputs.filter((e) => textish(e) && scopeOf(e) === scope && e.compareDocumentPosition(pw) & Node.DOCUMENT_POSITION_FOLLOWING).pop();
    }
    if (!user && !pws.length) {
      // A username-first page: an email or username field inside a form.
      user = inputs.find((e) => textish(e) && e.form && /user|email|login|identifier/i.test(`${e.name} ${e.id} ${e.autocomplete}`));
    }
    if (user && !found.has(user)) found.set(user, "login");
    // A one-time code step (after the password): its code field.
    if (!user && !pws.length) {
      const otp = inputs.find((e) => e.getAttribute("autocomplete") === "one-time-code");
      if (otp) found.set(otp, "login");
    }
    return found;
  }

  // ------------------------------------------------------------------ the mark and the popover

  function shows(mode) {
    if (!state) return false;
    if (state.fillable === false && !state.warning) return false; // plain http on the internet
    if (mode === "login") return state.count > 0 || state.locked || !!state.warning;
    return true; // a suggestion needs no saved login
  }

  function place() {
    for (const [input, icon] of icons) {
      if (!usable(input) || !shows(modes.get(input))) {
        icon.style.display = "none";
        continue;
      }
      const r = input.getBoundingClientRect();
      icon.style.display = "grid";
      icon.classList.toggle("warn", !!(state && state.warning));
      icon.title = state && state.warning ? `Keylo: ${state.warning.message}` : "Keylo";
      icon.style.left = `${Math.round(r.right - 30)}px`;
      icon.style.top = `${Math.round(r.top + (r.height - 22) / 2)}px`;
    }
    if (openFor) {
      if (!openFor.isConnected) return closeMenu();
      const r = openFor.getBoundingClientRect();
      const below = r.bottom + 6 + menuHeight <= window.innerHeight;
      menu.style.height = `${menuHeight}px`;
      menu.style.left = `${Math.round(Math.min(Math.max(8, r.left), window.innerWidth - WIDTH - 8))}px`;
      menu.style.top = `${Math.round(below ? r.bottom + 6 : Math.max(8, r.top - menuHeight - 6))}px`;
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
    const q = new URLSearchParams({ mode, min: info.minLength, max: info.maxLength, rules: info.rules, pattern: info.pattern });
    // A fresh frame each time: the popover loads this page's logins when it opens.
    menu.src = `${chrome.runtime.getURL("menu.html")}?${q}`;
    menu.style.display = "block";
    menuHeight = 260;
    place();
    if (focus) menu.addEventListener("load", () => menu.focus(), { once: true });
  }

  function closeMenu() {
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
      icon.setAttribute("aria-label", "Keylo");
      icon.innerHTML = MARK;
      icon.addEventListener("mousedown", (e) => e.preventDefault()); // keep focus in the field
      icon.addEventListener("click", (e) => {
        e.preventDefault();
        e.stopPropagation();
        if (!e.isTrusted) return;
        if (openFor === input) closeMenu();
        else openMenu(input, modes.get(input) || "login", false);
      });
      root.append(icon);
      icons.set(input, icon);
    }
    if (found.size && !asked) {
      asked = true;
      chrome.runtime.sendMessage({ type: "page-state" }, (reply) => {
        if (chrome.runtime.lastError || !reply || reply.error) return; // Keylo isn't reachable or linked: no marks
        state = reply;
        schedulePlace();
      });
    }
    schedulePlace();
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
        closeMenu();
        return false;
      case "keylo-state":
        state = msg.state;
        schedulePlace();
        return false;
      case "keylo-menu-size":
        menuHeight = Math.min(Math.max(Number(msg.height) || 260, 90), 460);
        schedulePlace();
        return false;
      case "keylo-open": {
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
      case "keylo-field-info": {
        const el = msg.which === "anchor" ? openFor : lastField;
        sendResponse(fieldInfo(el && el.isConnected ? el : null));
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
  document.addEventListener("focusin", (e) => { const el = target(e); if (el && typable(el)) lastField = el; }, true);
  document.addEventListener("contextmenu", (e) => { contextField = target(e); }, true);

  // Clicking anywhere else closes the popover; Esc closes it; ↓ in the field opens it or moves into it.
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
