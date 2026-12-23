// Shared by the popup and the background worker: talking to Keylo (native messaging, through the
// `keylo` program, on to the Keylo app) and filling a page's sign-in form.
//
// The extension holds no secrets. It keeps one thing: the link token the Keylo app handed it when you
// linked this browser (chrome.storage.local), which it sends with every request. Values come from the
// Keylo app one fill at a time, go straight into the page, and aren't kept.
"use strict";

const keylo = (() => {
  const HOST = "dev.keylo.browser";
  const TOKEN = "keyloToken";
  // The messages this extension speaks, and the oldest Keylo app it still works with: the same pair
  // as PROTOCOL and MIN_EXTENSION_PROTOCOL in crates/keylo-core/src/browser.rs. The app and the
  // extension update separately (the stores review each extension version), so each reply says
  // which the app speaks, and `outdated` names the side that's too old: "extension" or "app".
  const PROTOCOL = 1;
  const MIN_APP_PROTOCOL = 1;
  let next = 1;

  /** Which side is too old for the other, from a reply's protocol fields; null when they match. */
  function outdated(reply) {
    if (!reply || typeof reply.protocol !== "number") return null; // keylo itself answered, or an older app
    if (PROTOCOL < (reply.minProtocol || 1)) return "extension";
    if (reply.protocol < MIN_APP_PROTOCOL) return "app";
    return null;
  }

  /** One request to Keylo, without the token. Rejects with an Error that says why (see `failure`). */
  function raw(type, fields = {}) {
    return new Promise((resolve, reject) => {
      chrome.runtime.sendNativeMessage(HOST, { id: next++, type, protocol: PROTOCOL, ...fields }, (reply) => {
        const failure = chrome.runtime.lastError;
        if (failure) {
          const e = new Error(failure.message || String(failure));
          e.unreachable = true; // the browser couldn't start keylo: not registered, or not installed
          return reject(e);
        }
        if (!reply || !reply.ok) {
          const e = new Error((reply && reply.error) || "Keylo didn't answer.");
          e.locked = !!(reply && reply.locked);
          e.unlinked = !!(reply && reply.unlinked);
          e.notRunning = !!(reply && reply.notRunning);
          e.flagged = !!(reply && reply.flagged);
          e.needsConsent = !!(reply && reply.needsConsent);
          e.refused = !!(reply && reply.refused);
          e.exists = !!(reply && reply.exists);
          e.frameCheck = !!(reply && reply.frameCheck);
          if (reply && typeof reply.verifier === "string") e.verifier = reply.verifier; // "Windows Hello", when locked
          e.outdated = outdated(reply);
          return reject(e);
        }
        reply.outdated = outdated(reply);
        resolve(reply);
      });
    });
  }

  async function token() {
    const stored = await chrome.storage.local.get(TOKEN);
    return stored[TOKEN] || null;
  }

  /** One request to Keylo with this browser's link token. A refused token is forgotten. */
  async function ask(type, fields = {}) {
    try {
      return await raw(type, { ...fields, token: await token() });
    } catch (e) {
      if (e.unlinked) await chrome.storage.local.remove(TOKEN);
      throw e;
    }
  }

  /** A code to show while linking: "ABC-123", without look-alike letters. */
  function newCode() {
    const letters = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    const digits = "23456789";
    // Rejection sampling: a byte at or above the largest multiple of the set's size is drawn again,
    // so every character is equally likely.
    const pick = (set) => {
      const limit = 256 - (256 % set.length);
      const b = new Uint8Array(1);
      do crypto.getRandomValues(b); while (b[0] >= limit);
      return set[b[0] % set.length];
    };
    return `${pick(letters)}${pick(letters)}${pick(letters)}-${pick(digits)}${pick(digits)}${pick(digits)}`;
  }

  /**
   * Runs in the page (the extension's isolated world, in the frame the form is in): fills the sign-in form's
   * username and password, or a one-time code field. Returns {ok, error?}. Refuses when the page
   * moved to another site since Keylo checked it, when the form's destination changed since Keylo
   * checked it, and in browsers driven by automation (agents, Playwright, Selenium), which set
   * navigator.webdriver. With `inspect`, fills nothing and returns where the form sends to
   * ({formActions}), for Keylo to check first.
   */
  function fillForm(expectedOrigin, username, password, code, inspect, expectedActions) {
    if (location.origin !== expectedOrigin) {
      return { ok: false, error: "The page changed before Keylo could fill it. Try again." };
    }
    if (navigator.webdriver) {
      return { ok: false, error: "This browser is controlled by automation (an agent or a test tool), so Keylo won't fill it." };
    }
    const usable = (el) => {
      if (!el || el.disabled || el.readOnly || !el.isConnected) return false;
      const r = el.getBoundingClientRect();
      const s = getComputedStyle(el);
      return r.width > 0 && r.height > 0 && s.visibility !== "hidden" && s.display !== "none" && s.opacity !== "0";
    };
    // The field Keylo's popover opened from (set by inline.js), which may sit in an open shadow root.
    // When there is one, only its own form (or shadow root) is filled: never another form on the page.
    const anchor = usable(window.__keyloAnchor) ? window.__keyloAnchor : null;
    const home = anchor ? (anchor.form || anchor.closest("form") || anchor.getRootNode()) : document;
    const all = (sel, root = home) => [...root.querySelectorAll(sel)].filter(usable);
    const set = (el, value) => {
      el.focus();
      // The native setter, so frameworks (React, Vue) see the change.
      Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(el, value);
      el.dispatchEvent(new Event("input", { bubbles: true }));
      el.dispatchEvent(new Event("change", { bubbles: true }));
    };
    const anchorIsPassword = !!anchor && (anchor.type === "password" || (window.__keyloPasswords && window.__keyloPasswords.has(anchor)));

    const textish = 'input[type="email"], input[type="text"], input[type="tel"], input[type="number"], input:not([type])';
    const otp = all('input[autocomplete="one-time-code"]')[0]
      || all(textish).find((e) => /otp|one.?time|2fa|totp|mfa|verification.?code|auth.?code|security.?code/i.test(`${e.name} ${e.id}`))
      || null;
    const pw = (anchorIsPassword ? anchor : null) || all('input[autocomplete~="current-password"]')[0] || all('input[type="password"]')[0] || null;
    let user = (anchor && !anchorIsPassword && anchor !== otp ? anchor : null)
      || all('input[autocomplete~="username"], input[autocomplete~="email"]').filter((e) => e !== otp)[0] || null;
    if (!user) {
      const scope = (pw && pw.form) || home;
      const candidates = all(textish, scope).filter((e) => e !== otp);
      user = pw
        // The last text field before the password field.
        ? candidates.filter((e) => e.compareDocumentPosition(pw) & Node.DOCUMENT_POSITION_FOLLOWING).pop() || null
        // A username-first page (the password comes on the next step).
        : candidates.find((e) => /user|email|login|account|identifier/i.test(`${e.name} ${e.id} ${e.autocomplete}`)) || null;
    }
    // A code goes in the sign-in form's own code field, or alone on a page that only asks for a code:
    // never into another form on the same page.
    const sameForm = (a, b) => !!a && !!b && (a.form && b.form ? a.form === b.form : a.getRootNode() === b.getRootNode());
    const codeField = otp && code && (!(pw || user) || sameForm(otp, pw || user)) ? otp : null;
    if (!pw && !user && !(otp && (code || inspect))) return { ok: false, error: "No sign-in form was found on this page." };
    // Where the form sends what's typed: its action, and any submit button's own formaction.
    const form = (pw || user || otp).form;
    const formActions = form
      ? [form.action, ...[...form.querySelectorAll("button[formaction], input[formaction]")].map((b) => b.formAction)].filter((u) => /^https?:/i.test(u || ""))
      : [];
    if (inspect) return { ok: true, formActions };
    if (JSON.stringify(formActions) !== JSON.stringify(expectedActions || [])) {
      return { ok: false, error: "The form changed where it sends to before Keylo could fill it. Try again." };
    }
    if (user && username) set(user, username);
    if (pw && password) set(pw, password);
    if (codeField) set(codeField, code);
    (pw || user || codeField).focus();
    return { ok: true, password: !!pw, code: !!codeField };
  }

  /**
   * Where a fill happens: a tab and one frame in it (`frameId`, 0 for the page itself), the frame's
   * address (`url`) and the page's (`top`). Keylo checks a login against the frame's own site.
   */
  const target = (tab, frameId = 0, url = tab.url) => ({ tab, frameId, url, top: tab.url });

  /**
   * Runs fillForm in the target's frame: through Keylo's own script there (inline.js, which loads this
   * file too), so a frame needs no site permission. Where that script isn't running (a page opened
   * before the extension was), the browser runs it, which works in the page you're on (activeTab).
   */
  async function run(t, args) {
    try {
      const r = await chrome.tabs.sendMessage(t.tab.id, { type: "keylo-fill-form", args }, { frameId: t.frameId });
      if (r) return r;
    } catch {
      // No Keylo script in that frame: try the other way.
    }
    const [result] = await chrome.scripting.executeScript({ target: { tabId: t.tab.id, frameIds: [t.frameId] }, func: fillForm, args });
    return (result && result.result) || { ok: false, error: "The page didn't respond." };
  }

  /** Where the frame's sign-in form sends to, for Keylo to check before it fills. */
  async function formActions(t) {
    const r = await run(t, [new URL(t.url).origin, "", "", "", true, null]);
    return (r && r.formActions) || [];
  }

  /**
   * Fills `name` into the target's frame, after the Keylo app checks it belongs to the frame's site
   * and the form doesn't send it somewhere unsafe. On a flagged page, `consent` from Keylo's window.
   * A sign-in frame from another site than the page needs `frame.ok` (you confirmed it in Keylo's
   * window), unless you said not to ask for that pair; `frame.remember` says so.
   */
  async function fill(t, name, consent, frame = {}) {
    const origin = new URL(t.url).origin;
    const look = await run(t, [origin, "", "", "", true, null]);
    if (!look.ok) return look;
    const values = await ask("fill", { name, url: t.url, top: t.top, formActions: look.formActions, consent, frameOk: !!frame.ok, remember: !!frame.remember });
    try {
      return await run(t, [origin, values.username || "", values.password || "", values.code || "", false, look.formActions]);
    } finally {
      values.password = "";
      values.code = "";
    }
  }

  /**
   * Which frame the toolbar button acts on, from the ones that have a sign-in or new-password form
   * ({frameId, clicked, area}): where you last clicked in such a form, else the page itself, else the
   * biggest form. Null when no frame has one. Keylo still checks the login against that frame's site.
   */
  function pickFrame(frames) {
    const clicked = frames.filter((f) => f.clicked > 0).sort((a, b) => b.clicked - a.clicked)[0];
    return clicked || frames.find((f) => f.frameId === 0) || [...frames].sort((a, b) => b.area - a.area)[0] || null;
  }

  return { raw, ask, fill, fillForm, formActions, target, pickFrame, newCode, outdated, TOKEN, PROTOCOL };
})();
