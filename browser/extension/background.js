// The background worker:
// - linking: asks the Keylo app to link this browser and waits for your approval there, so closing
//   the popup doesn't lose it. The code it shows is in chrome.storage.local ("keyloLinking") until
//   the link is made, turned down or times out.
// - keyboard shortcuts: Ctrl+Shift+L (Cmd+Shift+L) fills the site's login when there's exactly
//   one, otherwise opens the popup to choose; Ctrl+Shift+G (Cmd+Shift+G) opens a suggested password
//   under the field you're in. Pressing one is the action that allows it.
// - the right-click menu on fields: "Keylo: Suggest a password" and "Keylo: Fill a login".
// - requests from Keylo's own pages: the popover in a field (menu.html, in a frame on the page) and
//   the toolbar popup (popup.html). The page itself can't send any.
"use strict";

if (typeof keylo === "undefined" && typeof importScripts === "function") {
  importScripts("fields.js", "keylo.js");
}

const LINKING = "keyloLinking";
const LINK_FOR_MS = 5 * 60 * 1000;
let linking = null; // the running link attempt, so a second click joins it

async function startLink() {
  if (linking) return linking;
  linking = (async () => {
    const code = keylo.newCode();
    try {
      const { pending } = await keylo.raw("link", { code });
      const started = Date.now();
      await chrome.storage.local.set({ [LINKING]: { code, started, state: "waiting" } });
      while (Date.now() - started < LINK_FOR_MS) {
        await new Promise((r) => setTimeout(r, 1500));
        const r = await keylo.raw("link-poll", { pending });
        if (r.state === "linked" && r.token) {
          await chrome.storage.local.set({ [keylo.TOKEN]: r.token });
          await chrome.storage.local.remove(LINKING);
          return { ok: true };
        }
      }
      throw new Error("Linking timed out. Try again.");
    } catch (e) {
      await chrome.storage.local.set({ [LINKING]: { code, state: "failed", error: e.message } });
      throw e;
    } finally {
      linking = null;
    }
  })();
  return linking;
}

function toTop(tab, message) {
  return chrome.tabs.sendMessage(tab.id, message, { frameId: 0 });
}

chrome.commands.onCommand.addListener(async (command, commandTab) => {
  const tab = commandTab || (await chrome.tabs.query({ active: true, currentWindow: true }))[0];
  if (!tab || !tab.url) return;
  if (command === "suggest-password") {
    toTop(tab, { type: "keylo-open", mode: "suggest", where: "focus" }).catch(() => {});
    return;
  }
  if (command !== "fill-login") return;
  try {
    const { logins, warning } = await keylo.ask("logins", { url: tab.url });
    if (logins.length === 1 && !warning) {
      const r = await keylo.fill(tab, logins[0].name);
      if (r.ok) return;
    }
  } catch {
    // Locked, not linked, flagged, or several or no logins: the popup explains and lets you choose.
  }
  if (chrome.action.openPopup) {
    try { await chrome.action.openPopup(); } catch { /* not allowed here */ }
  }
});

// The right-click menu on editable fields. It works on any field, recognized or not.
function addContextMenus() {
  chrome.contextMenus.removeAll(() => {
    const where = { contexts: ["editable"], documentUrlPatterns: ["https://*/*", "http://*/*"] };
    chrome.contextMenus.create({ id: "keylo-suggest", title: "Keylo: Suggest a password", ...where });
    chrome.contextMenus.create({ id: "keylo-fill", title: "Keylo: Fill a login", ...where });
  });
}
chrome.runtime.onInstalled.addListener(addContextMenus);
chrome.runtime.onStartup.addListener(addContextMenus);

chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (!tab || (info.menuItemId !== "keylo-suggest" && info.menuItemId !== "keylo-fill")) return;
  // Keylo runs in the page's top frame only: a field inside a frame isn't reachable yet.
  if (info.frameId) return;
  const mode = info.menuItemId === "keylo-suggest" ? "suggest" : "login";
  toTop(tab, { type: "keylo-open", mode, where: "context" }).catch(() => {});
});

// The menu's requests are only accepted from that frame; the page itself can't send any.
function fromMenu(sender) {
  try {
    const u = new URL(sender.url);
    return sender.id === chrome.runtime.id && /^(chrome|moz)-extension:$/.test(u.protocol) && u.pathname === "/menu.html" && sender.frameId !== 0;
  } catch {
    return false;
  }
}

// The toolbar popup (an extension page, not in a tab).
function fromPopup(sender) {
  try {
    return sender.id === chrome.runtime.id && !sender.tab && new URL(sender.url).pathname === "/popup.html";
  } catch {
    return false;
  }
}

function siteOf(url) {
  try { return new URL(url).hostname.replace(/^www\./, ""); } catch { return ""; }
}

/** This page's logins, or why there are none (locked, not secure). */
async function pageLogins(tab) {
  try {
    const r = await keylo.ask("logins", { url: tab.url });
    return { ...r, site: siteOf(tab.url) };
  } catch (e) {
    if (!e.locked) throw e;
    const status = await keylo.raw("status").catch(() => ({}));
    return { locked: true, verifier: status.verifier, logins: [], site: siteOf(tab.url) };
  }
}

/** A suggested password for the field: the page's rules kept, and its `pattern` if it can be. */
async function generate(field = {}) {
  const options = { length: 20, symbols: true, rules: field.rules || "", minLength: field.minLength || 0, maxLength: field.maxLength || 0 };
  let last = null;
  for (let i = 0; i < 12; i++) {
    last = await keylo.raw("generate", options);
    if (keyloFields.patternOk(field.pattern, last.password)) return { password: last.password, bits: last.bits };
  }
  // The site's pattern couldn't be met: offer one anyway and say so.
  return { password: last.password, bits: last.bits, patternMiss: true };
}

/**
 * Fills a suggested password into a field (`which`: "anchor", the field the popover opened from;
 * "last", the field you last clicked in) and its confirm field, after saving it to Keylo as a draft
 * login for the site. A flagged page needs `consent` from Keylo's window.
 */
async function useNewPassword(tab, which, password, consent) {
  const origin = new URL(tab.url).origin;
  const look = await toTop(tab, { type: "keylo-fill-new", which, password: "", origin, dryRun: true });
  if (!look || !look.ok) return look || { ok: false, error: "The page didn't respond." };
  let draft = null;
  try {
    draft = await keylo.ask("draft", { url: tab.url, password, username: look.username || undefined, formActions: look.formActions, consent });
  } catch (e) {
    if (e.flagged || e.needsConsent) return { ok: false, error: e.message, flagged: true, needsConsent: !!e.needsConsent };
    draft = { error: e.message };
  }
  // Over plain http a password goes out unprotected: only with Keylo's consent (your own network).
  if (!(draft && draft.ok) && /^http:/i.test(tab.url) && !/^http:\/\/(localhost|127\.|\[::1\])/i.test(tab.url)) {
    return { ok: false, error: "This page isn't secure (http). Keylo never fills passwords on insecure pages." };
  }
  const r = await toTop(tab, { type: "keylo-fill-new", which, password, origin });
  if (!r || !r.ok) return r || { ok: false, error: "The page didn't respond." };
  return { ok: true, draft: !!(draft && draft.ok), draftError: draft && draft.error };
}

/** Asks Keylo's window for consent to act on a flagged page; resolves with the consent id. */
async function askConsent(tab, which, name, action) {
  let formActions = [];
  if (action === "new-password") {
    const look = await toTop(tab, { type: "keylo-fill-new", which, password: "", origin: new URL(tab.url).origin, dryRun: true }).catch(() => null);
    formActions = (look && look.formActions) || [];
  } else if (action === "fill") {
    formActions = await keylo.formActions(tab);
  }
  const r = await keylo.ask("consent", { url: tab.url, name, action, formActions });
  return { ok: true, consent: r.consent || null };
}

async function openKeylo() {
  await keylo.raw("open");
  for (let i = 0; i < 20; i++) {
    await new Promise((r) => setTimeout(r, 750));
    try { await keylo.raw("status"); return { ok: true }; } catch (e) { if (!e.notRunning) throw e; }
  }
  throw new Error("Keylo didn't start. Open it from your apps.");
}

/** What the popover and the popup can ask for, for `tab` (`which`: their field, see useNewPassword). */
function act(msg, tab, which, close) {
  switch (msg.action) {
    case "logins":
      return pageLogins(tab);
    case "unlock":
      return (async () => {
        await keylo.ask("unlock");
        const r = await keylo.ask("logins", { url: tab.url });
        toTop(tab, { type: "keylo-state", state: { count: r.logins.length, locked: false, warning: r.warning || null, fillable: r.fillable } }).catch(() => {});
        return { ok: true };
      })();
    case "fill":
      return (async () => {
        const result = await keylo.fill(tab, String(msg.name || ""), msg.consent || undefined);
        if (result.ok) close();
        return result;
      })();
    case "consent":
      return askConsent(tab, which, String(msg.name || ""), String(msg.kind || "fill"));
    case "search":
      return keylo.ask("search", { query: String(msg.query || "").slice(0, 200) });
    case "copy":
      return keylo.ask("copy", { url: tab.url, name: String(msg.name || ""), field: msg.field === "password" ? "password" : "username", consent: msg.consent || undefined });
    case "copy-text":
      return keylo.ask("copy", { text: String(msg.text || "") });
    case "field":
      return toTop(tab, { type: "keylo-field-info", which }).then((r) => r || { ok: false }, () => ({ ok: false }));
    case "generate":
      return generate(msg.field || {});
    case "use-password":
      return (async () => {
        const r = await useNewPassword(tab, which, String(msg.password || ""), msg.consent || undefined);
        if (r.ok && which === "anchor") setTimeout(close, 1800);
        return r;
      })();
    case "open":
      return openKeylo();
    case "link-start":
      startLink().catch(() => {}); // the page follows chrome.storage
      return Promise.resolve({ ok: true });
    case "size":
      toTop(tab, { type: "keylo-menu-size", height: Number(msg.height) || 0 }).catch(() => {});
      return Promise.resolve({ ok: true });
    case "close":
      close();
      return Promise.resolve({ ok: true });
    default:
      return Promise.reject(new Error("Keylo doesn't know that request."));
  }
}

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  const reply = (promise) => {
    promise.then(sendResponse, (e) => sendResponse({
      error: e.message, locked: !!e.locked, unlinked: !!e.unlinked, notRunning: !!e.notRunning, unreachable: !!e.unreachable,
      flagged: !!e.flagged, needsConsent: !!e.needsConsent, refused: !!e.refused,
    }));
    return true;
  };
  if (!msg || typeof msg.type !== "string") return false;

  // The content script: should the mark show on this page, and in which style?
  if (msg.type === "page-state" && sender.tab && sender.frameId === 0 && sender.id === chrome.runtime.id) {
    const tab = sender.tab;
    return reply((async () => {
      try {
        const r = await keylo.ask("logins", { url: tab.url });
        return { count: r.logins.length, locked: false, warning: r.warning || null, fillable: r.fillable !== false };
      } catch (e) {
        if (e.locked) return { count: 0, locked: true, fillable: true };
        // Keylo isn't running, this browser isn't linked, or the connection isn't set up: show the
        // mark anyway, so you can see Keylo is there; its popover says what to do (Open Keylo, Link).
        if (e.notRunning || e.unlinked || e.unreachable) {
          const u = new URL(tab.url);
          const fillable = u.protocol === "https:" || /^(localhost|127\.0\.0\.1|\[::1\])$/.test(u.hostname);
          return { count: 0, locked: false, offline: true, fillable };
        }
        throw e;
      }
    })());
  }

  // The popover in the page: its tab is the one it's in, its field the one it opened from.
  if (msg.type === "menu" && sender.tab && fromMenu(sender)) {
    const tab = sender.tab;
    return reply(act(msg, tab, "anchor", () => toTop(tab, { type: "keylo-close-menu" }).catch(() => {})));
  }

  // The toolbar popup: the active tab it was opened over, and the field last clicked there.
  if (msg.type === "popup" && fromPopup(sender)) {
    return reply((async () => {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (!tab || !tab.url) throw new Error("Open a website first.");
      return act(msg, tab, "last", () => {});
    })());
  }
  return false;
});
