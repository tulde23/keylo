// The background worker:
// - linking: asks the Keylo app to link this browser and waits for your approval there, so closing
//   the popup doesn't lose it. The code it shows is in chrome.storage.local ("keyloLinking") until
//   the link is made, turned down or times out.
// - keyboard shortcuts: Ctrl+Shift+L (Cmd+Shift+L) fills the site's login when there's exactly
//   one, otherwise opens the popup to choose; Ctrl+Shift+G (Cmd+Shift+G) opens a suggested password
//   under the field you're in. Pressing one is the action that allows it.
// - the right-click menu on fields: "Keylo: Suggest a password" and "Keylo: Fill a login".
// - passkeys: a site's request to make or use one (from passkey-bridge.js) opens Keylo's passkey
//   window on the page; requests for suggestions in a field add your passkeys to the field's popover.
// - requests from Keylo's own pages: the popover in a field (menu.html, in a frame on the page) and
//   the toolbar popup (popup.html). The page itself can't send any.
// - sign-in forms inside frames: Keylo runs in every frame. A frame's form is matched by the frame's
//   own site, and Keylo's window for it opens at the top right of the page. A frame from another site
//   than the page is filled only after you confirm it there (or said not to ask for that pair).
"use strict";

if (typeof keylo === "undefined" && typeof importScripts === "function") {
  importScripts("fields.js", "keylo.js");
}

const LINKING = "keyloLinking";
const LINK_FOR_MS = 5 * 60 * 1000;
let linking = null; // the running link attempt, so a second click joins it
let linkCancelled = false;

async function startLink() {
  if (linking) return linking;
  linkCancelled = false;
  linking = (async () => {
    const code = keylo.newCode();
    try {
      const { pending } = await keylo.raw("link", { code });
      const started = Date.now();
      await chrome.storage.local.set({ [LINKING]: { code, started, expires: started + LINK_FOR_MS, state: "waiting" } });
      while (Date.now() - started < LINK_FOR_MS) {
        await new Promise((r) => setTimeout(r, 1500));
        if (linkCancelled) return { ok: false };
        const r = await keylo.raw("link-poll", { pending });
        if (r.state === "linked" && r.token) {
          await chrome.storage.local.set({ [keylo.TOKEN]: r.token });
          await chrome.storage.local.remove(LINKING);
          return { ok: true };
        }
      }
      const e = new Error("The code expired before it was approved in Keylo.");
      e.expired = true;
      throw e;
    } catch (e) {
      if (!linkCancelled) await chrome.storage.local.set({ [LINKING]: { code, state: "failed", expired: !!e.expired, error: e.message } });
      throw e;
    } finally {
      linking = null;
    }
  })();
  return linking;
}

/** Stops waiting for the link approval. An approval Keylo still shows does nothing once this stops. */
async function cancelLink() {
  linkCancelled = true;
  await chrome.storage.local.remove(LINKING);
  return { ok: true };
}

function toTop(tab, message) {
  return chrome.tabs.sendMessage(tab.id, message, { frameId: 0 });
}

/** A short note at the bottom of the page, for a shortcut that couldn't act. */
const toast = (tab, text) => toTop(tab, { type: "keylo-toast", text }).catch(() => {});

// Fixed pages Keylo's popover can open, and nothing else.
const PAGES = {
  feedback: "https://keylo.dev/support/#send-feedback",
  install: "https://keylo.dev/docs/install/",
};

/** A request's target (see keylo.target): the page itself, or the frame a message came from. */
const topTarget = (tab) => keylo.target(tab);
const senderTarget = (sender) => keylo.target(sender.tab, sender.frameId || 0, sender.url || sender.tab.url);
const toFrame = (t, message) => chrome.tabs.sendMessage(t.tab.id, message, { frameId: t.frameId });
const origin = (url) => { try { return new URL(url).origin; } catch { return ""; } };

chrome.commands.onCommand.addListener(async (command, commandTab) => {
  const tab = commandTab || (await chrome.tabs.query({ active: true, currentWindow: true }))[0];
  if (!tab || !tab.url) return;
  if (command === "suggest-password") {
    // Every frame hears it; the one with the focused field opens.
    const r = await chrome.tabs.sendMessage(tab.id, { type: "keylo-open", mode: "suggest", where: "focus" }).catch(() => null);
    if (!r || !r.ok) toast(tab, "Click in a password field first, then press the shortcut again.");
    return;
  }
  if (command !== "fill-login") return;
  try {
    const { logins, warning } = await keylo.ask("logins", { url: tab.url });
    if (logins.length === 1 && !warning) {
      const r = await keylo.fill(topTarget(tab), logins[0].name);
      if (r.ok) return;
    }
  } catch {
    // Locked, not linked, flagged, or several or no logins: the popup explains and lets you choose.
  }
  try {
    if (!chrome.action.openPopup) throw new Error("no popup");
    await chrome.action.openPopup();
  } catch {
    // The browser didn't let it open the popup here.
    toast(tab, "Click the Keylo button in the toolbar to choose a login.");
  }
});

// The right-click menu on editable fields. It works on any field, recognized or not.
function addContextMenus() {
  chrome.contextMenus.removeAll(() => {
    const where = { contexts: ["editable"], documentUrlPatterns: ["https://*/*", "http://*/*"] };
    // The browser puts them under "Keylo" in the menu.
    chrome.contextMenus.create({ id: "keylo-suggest", title: "Suggest a password", ...where });
    chrome.contextMenus.create({ id: "keylo-fill", title: "Fill a login", ...where });
  });
}
chrome.runtime.onInstalled.addListener(addContextMenus);
chrome.runtime.onStartup.addListener(addContextMenus);

chrome.contextMenus.onClicked.addListener((info, tab) => {
  if (!tab || (info.menuItemId !== "keylo-suggest" && info.menuItemId !== "keylo-fill")) return;
  const mode = info.menuItemId === "keylo-suggest" ? "suggest" : "login";
  // The frame you right-clicked in (0: the page itself).
  chrome.tabs.sendMessage(tab.id, { type: "keylo-open", mode, where: "context" }, { frameId: info.frameId || 0 })
    .then((r) => { if (!r || !r.ok) toast(tab, "Keylo can't work in that field. Try the Keylo button in the toolbar."); })
    .catch(() => toast(tab, "Keylo can't work on this page yet. Reload it, then try again."));
});

// The menu's requests are only accepted from that frame; the page itself can't send any.
function fromMenu(sender) {
  try {
    const u = new URL(sender.url);
    return sender.id === chrome.runtime.id && /^(chrome|moz|safari-web)-extension:$/.test(u.protocol) && u.pathname === "/menu.html" && sender.frameId !== 0;
  } catch {
    return false;
  }
}

// Keylo's window at the top right of the page, opened for a field inside a frame (menu.html?frame=1).
function viaSheet(sender) {
  try { return new URL(sender.url).searchParams.get("frame") === "1"; } catch { return false; }
}

// The frame whose field opened Keylo's window, per tab (session storage).
const sheetKey = (tabId) => `sheetFor:${tabId}`;
async function sheetTarget(tab) {
  const k = sheetKey(tab.id);
  const f = (await chrome.storage.session.get(k))[k];
  if (!f) throw new Error("The sign-in form's frame is gone. Click the Keylo mark in the field again.");
  return keylo.target(tab, f.frameId, f.url);
}
function closeSheetFor(tab) {
  toTop(tab, { type: "keylo-sheet-close", frame: true }).catch(() => {});
  chrome.storage.session.get(sheetKey(tab.id)).then((r) => {
    const f = r[sheetKey(tab.id)];
    if (f) chrome.tabs.sendMessage(tab.id, { type: "keylo-close-menu" }, { frameId: f.frameId }).catch(() => {});
  });
}

// The toolbar popup acts on the frame that has the sign-in form, which is often not the page itself
// (App Store Connect's is in a frame from idmsa.apple.com). Each frame with one answers
// "keylo-find-form" with a "form-here" message, which says which frame it's from.
const finding = new Map(); // a search's id → {tabId, frames}
async function findForm(tab) {
  const id = crypto.randomUUID();
  const frames = [];
  finding.set(id, { tabId: tab.id, frames });
  try {
    await chrome.tabs.sendMessage(tab.id, { type: "keylo-find-form", id }).catch(() => {});
    await new Promise((done) => setTimeout(done, 150));
  } finally {
    finding.delete(id);
  }
  return keylo.pickFrame(frames);
}

/** The popup's target. Looked for when it lists the logins, then kept, so it fills what it showed. */
async function popupTarget(tab, fresh) {
  const k = `popupFor:${tab.id}`;
  let f = fresh ? null : (await chrome.storage.session.get(k))[k];
  if (!f || f.top !== tab.url) {
    const found = await findForm(tab);
    f = found && found.frameId ? { frameId: found.frameId, url: found.url, top: tab.url } : { frameId: 0, url: tab.url, top: tab.url };
    await chrome.storage.session.set({ [k]: f });
  }
  return keylo.target(tab, f.frameId, f.url);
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

/** The logins for the target's frame, or why there are none (locked, not secure). */
async function pageLogins(t) {
  try {
    const r = await keylo.ask("logins", { url: t.url, top: t.top });
    return { ...r, site: siteOf(t.url), passkeys: await fieldPasskeys(t) };
  } catch (e) {
    if (!e.locked) throw e;
    const status = await keylo.raw("status").catch(() => ({}));
    return { locked: true, verifier: status.verifier, outdated: e.outdated || status.outdated || null, logins: [], site: siteOf(t.url) };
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
async function useNewPassword(t, which, password, consent) {
  const at = origin(t.url);
  const look = await toFrame(t, { type: "keylo-fill-new", which, password: "", origin: at, dryRun: true });
  if (!look || !look.ok) return look || { ok: false, error: "The page didn't respond." };
  let draft = null;
  try {
    draft = await keylo.ask("draft", { url: t.url, password, username: look.username || undefined, formActions: look.formActions, consent });
  } catch (e) {
    if (e.flagged || e.needsConsent) return { ok: false, error: e.message, flagged: true, needsConsent: !!e.needsConsent };
    draft = { error: e.message, locked: !!e.locked };
  }
  // Over plain http a password goes out unprotected: only with Keylo's consent (your own network).
  if (!(draft && draft.ok) && /^http:/i.test(t.url) && !/^http:\/\/(localhost|127\.|\[::1\])/i.test(t.url)) {
    return { ok: false, error: "This page isn't secure (http). Keylo never fills passwords on insecure pages." };
  }
  const r = await toFrame(t, { type: "keylo-fill-new", which, password, origin: at });
  if (!r || !r.ok) return r || { ok: false, error: "The page didn't respond." };
  return { ok: true, draft: !!(draft && draft.ok), draftError: draft && draft.error, draftLocked: !!(draft && draft.locked) };
}

/**
 * Asks Keylo for a new email alias for the page's site (Keylo makes it with the alias service you
 * connected, and never sends this extension the service's key), then fills it into the email field
 * of the form `which` points at. A flagged page needs `consent` from Keylo's window.
 */
async function useAlias(t, which, consent) {
  const at = origin(t.url);
  const look = await toFrame(t, { type: "keylo-fill-alias", which, email: "", origin: at, dryRun: true });
  if (!look || !look.ok) return look || { ok: false, error: "The page didn't respond." };
  const made = await keylo.ask("alias", { url: t.url, formActions: look.formActions, consent });
  const r = await toFrame(t, { type: "keylo-fill-alias", which, email: made.email, origin: at });
  // Made, but not filled: the address still comes back, so you can copy it.
  if (!r || !r.ok) return { ok: true, email: made.email, service: made.service, filled: false, why: (r && r.error) || "The page didn't respond." };
  return { ok: true, email: made.email, service: made.service, filled: true };
}

/** Saves a suggested password you already filled as a draft, after the first try failed (Keylo was locked). */
async function saveDraft(t, which, password) {
  const look = await toFrame(t, { type: "keylo-fill-new", which, password: "", origin: origin(t.url), dryRun: true });
  if (!look || !look.ok) return look || { ok: false, error: "The page didn't respond." };
  await keylo.ask("draft", { url: t.url, password, username: look.username || undefined, formActions: look.formActions });
  return { ok: true };
}

/** Asks Keylo's window for consent to act on a flagged page; resolves with the consent id. */
async function askConsent(t, which, name, action) {
  let formActions = [];
  if (action === "new-alias") {
    const look = await toFrame(t, { type: "keylo-fill-alias", which, email: "", origin: origin(t.url), dryRun: true }).catch(() => null);
    formActions = (look && look.formActions) || [];
  } else if (action === "new-password") {
    const look = await toFrame(t, { type: "keylo-fill-new", which, password: "", origin: origin(t.url), dryRun: true }).catch(() => null);
    formActions = (look && look.formActions) || [];
  } else if (action === "fill") {
    formActions = await keylo.formActions(t);
  }
  const r = await keylo.ask("consent", { url: t.url, name, action, formActions });
  return { ok: true, consent: r.consent || null };
}

/** Opens one of Keylo's fixed pages (PAGES) in a new tab. */
async function openPage(which) {
  const url = Object.hasOwn(PAGES, which) ? PAGES[which] : null;
  if (!url) throw new Error("Keylo doesn't know that page.");
  await chrome.tabs.create({ url });
  return { ok: true };
}

async function openKeylo() {
  await keylo.raw("open");
  for (let i = 0; i < 20; i++) {
    await new Promise((r) => setTimeout(r, 750));
    try { await keylo.raw("status"); return { ok: true }; } catch (e) { if (!e.notRunning) throw e; }
  }
  throw new Error("Keylo didn't start. Open it from your apps.");
}

// ------------------------------------------------------------------ passkeys

// The site's waiting requests, per tab: one in Keylo's window ("modal") and one for suggestions in a
// field ("field"). Kept in session storage, so they outlive this worker going to sleep.
const pkKey = (tabId, which) => `passkey:${tabId}:${which}`;
async function pkGet(tabId, which) {
  const k = pkKey(tabId, which);
  return (await chrome.storage.session.get(k))[k] || null;
}
const pkSet = (tabId, which, req) => chrome.storage.session.set({ [pkKey(tabId, which)]: req });
const pkClear = (tabId, which) => chrome.storage.session.remove(pkKey(tabId, which));

/** Pages that may use passkeys: https, or http on this computer (localhost) for testing. */
const passkeyPage = (url) => /^https:\/\//.test(url) || /^http:\/\/(localhost|[^/?#]*\.localhost)(:\d+)?([/?#]|$)/.test(url);

/** Ends a request on the page: Keylo's answer, the browser's own window, or an error. */
async function pkFinish(tabId, which, payload, linger = 0) {
  const req = await pkGet(tabId, which);
  if (!req) return;
  await pkClear(tabId, which);
  chrome.tabs.sendMessage(tabId, { type: "keylo-passkey-reply", id: req.id, linger: !!linger, ...payload }, { frameId: req.frameId || 0 }).catch(() => {});
  // The answer goes to the site at once. Keylo's window is on the page itself: it closes there, after
  // a moment to say it worked (`linger`), also when the request came from a frame.
  if (linger || req.frameId) chrome.tabs.sendMessage(tabId, { type: "keylo-passkey-done", id: req.id, ms: linger }, { frameId: 0 }).catch(() => {});
}
const NOT_ALLOWED = { name: "NotAllowedError", message: "The operation either timed out or was not allowed." };

/** The tab's waiting request, if the tab is still on the page that made it. */
async function pkFor(tab, which) {
  const req = await pkGet(tab.id, which);
  if (!req) throw new Error("The site's request ended. Try again on the page.");
  if (new URL(tab.url).origin !== new URL(req.url).origin) {
    await pkClear(tab.id, which);
    throw new Error("The page changed. Try again on the page.");
  }
  return req;
}

async function passkeyRequest(msg, sender) {
  const tab = sender.tab;
  const url = sender.url || tab.url;
  const kind = msg.kind === "create" ? "create" : "get";
  // A frame asks only when it's from the page's own origin (see the message handler).
  const req = { id: String(msg.id), kind, options: String(msg.options), url, frameId: sender.frameId || 0 };
  if (!passkeyPage(url)) return { fallback: true };
  // A site that asks for a security key or a phone ("cross-platform", or the hint "security-key")
  // means one: that's the browser's window.
  try {
    const o = JSON.parse(req.options);
    const hints = Array.isArray(o.hints) ? o.hints : [];
    if ((o.authenticatorSelection || {}).authenticatorAttachment === "cross-platform" || (hints.length && !hints.includes("client-device"))) return { fallback: true };
  } catch {
    return { fallback: true };
  }
  if (msg.conditional) {
    // Suggestions in a field: your passkeys join the Keylo mark's popover; nothing opens.
    await pkSet(tab.id, "field", req);
    keylo.ask("passkeys", { url, kind: "get", options: req.options })
      .then((r) => chrome.tabs.sendMessage(tab.id, { type: "keylo-passkeys", count: r.passkeys.length }, { frameId: req.frameId }))
      .catch(() => {});
    return { waiting: true };
  }
  try {
    const r = await keylo.ask("passkeys", { url, kind, options: req.options });
    if (kind === "get" && !r.passkeys.length) return { fallback: true }; // no Keylo passkey for the site
  } catch (e) {
    // Locked: Keylo's window offers to unlock. Anything else (Keylo not running or not linked, a
    // request Keylo can't take): the browser's own window, as if Keylo weren't there.
    if (!e.locked) return { fallback: true };
  }
  const earlier = await pkGet(tab.id, "modal");
  if (earlier) await pkFinish(tab.id, "modal", { error: NOT_ALLOWED });
  await pkSet(tab.id, "modal", req);
  await toTop(tab, { type: "keylo-passkey-sheet", id: req.id, kind });
  return { sheet: true };
}

/** The passkeys a waiting field request would take, for the field's popover (in the same frame). */
async function fieldPasskeys(t) {
  const req = await pkGet(t.tab.id, "field").catch(() => null);
  if (!req || (req.frameId || 0) !== t.frameId || origin(t.url) !== origin(req.url)) return [];
  try {
    return (await keylo.ask("passkeys", { url: req.url, kind: "get", options: req.options })).passkeys;
  } catch {
    return [];
  }
}

/** Keylo's passkey window and the field's popover: what they can ask about passkeys. */
async function passkeyAct(msg, tab, close) {
  switch (msg.action) {
    case "passkey-info": {
      const req = await pkFor(tab, "modal");
      try {
        const r = await keylo.ask("passkeys", { url: req.url, kind: req.kind, options: req.options });
        return { ...r, kind: req.kind, site: siteOf(req.url) };
      } catch (e) {
        if (e.locked && !e.verifier) e.verifier = (await keylo.raw("status").catch(() => ({}))).verifier;
        throw e;
      }
    }
    case "passkey-create": {
      const req = await pkFor(tab, "modal");
      try {
        const r = await keylo.ask("passkey-create", { url: req.url, options: req.options });
        await pkFinish(tab.id, "modal", { credential: r.credential }, 1600);
        return { ok: true, name: r.name };
      } catch (e) {
        if (e.exists) await pkFinish(tab.id, "modal", { error: { name: "InvalidStateError", message: e.message } });
        throw e;
      }
    }
    case "passkey-get": {
      const req = await pkFor(tab, "modal");
      const r = await keylo.ask("passkey-get", { url: req.url, options: req.options, name: String(msg.name || "") });
      await pkFinish(tab.id, "modal", { credential: r.credential });
      return { ok: true };
    }
    case "passkey-other":
      await pkFinish(tab.id, "modal", { fallback: true });
      return { ok: true };
    case "passkey-close":
      await pkFinish(tab.id, "modal", { error: NOT_ALLOWED });
      return { ok: true };
    case "passkey-use": {
      // From the field's popover: sign in with a passkey for the field's waiting request.
      const req = await pkFor(tab, "field");
      const r = await keylo.ask("passkey-get", { url: req.url, options: req.options, name: String(msg.name || "") });
      await pkFinish(tab.id, "field", { credential: r.credential });
      close();
      return { ok: true };
    }
    default:
      return null;
  }
}

chrome.tabs.onRemoved.addListener((tabId) => { pkClear(tabId, "modal"); pkClear(tabId, "field"); });

// ------------------------------------------------------------------ saving after you sign in

// What a page just sent (username and password), per tab, in session storage (memory only, never
// on disk), for at most two minutes. Keylo offers to save or update it once the page moves on.
const SAVE_FOR_MS = 2 * 60 * 1000;
const sentKey = (tabId) => `sent:${tabId}`;
const userKey = (tabId) => `sentUser:${tabId}`;
async function sessionGet(k) {
  return (await chrome.storage.session.get(k))[k] || null;
}
const NEVER = "keyloNeverSave"; // sites you said never to offer for (chrome.storage.local)

/** Lets Keylo offer to save on `site` again (Undo, or Remove in the toolbar popup's settings). */
async function forgetNever(site) {
  const never = (await chrome.storage.local.get(NEVER))[NEVER] || [];
  if (never.includes(site)) await chrome.storage.local.set({ [NEVER]: never.filter((s) => s !== site) });
}

async function loginSent(msg, sender) {
  const url = sender.url || sender.tab.url;
  if (!passkeyPage(url)) return { ok: true }; // Keylo's window shows on https (and localhost) only
  let username = String(msg.username || "").slice(0, 200);
  if (!username) {
    const earlier = await sessionGet(userKey(sender.tab.id));
    if (earlier && Date.now() - earlier.at < 5 * 60 * 1000 && siteOf(earlier.url) === siteOf(url)) username = earlier.username;
  }
  await chrome.storage.session.set({ [sentKey(sender.tab.id)]: { url, username, password: String(msg.password || ""), at: Date.now(), shown: false } });
  return { ok: true };
}

/** Offers to save what the tab's page sent, if Keylo would save or update anything. */
async function offerSave(tabId) {
  const sent = await sessionGet(sentKey(tabId));
  if (!sent || sent.shown) return;
  if (Date.now() - sent.at > SAVE_FOR_MS) return chrome.storage.session.remove(sentKey(tabId));
  const tab = await chrome.tabs.get(tabId).catch(() => null);
  if (!tab || !tab.url || !passkeyPage(tab.url)) return;
  const never = (await chrome.storage.local.get(NEVER))[NEVER] || [];
  const site = siteOf(sent.url);
  if (never.includes(site)) return chrome.storage.session.remove(sentKey(tabId));
  let r;
  try {
    r = await keylo.ask("save-check", { url: sent.url, username: sent.username, password: sent.password });
  } catch {
    return; // Keylo isn't running or this browser isn't linked: nothing to offer
  }
  if (!r.offer || r.offer === "nothing") return chrome.storage.session.remove(sentKey(tabId));
  await chrome.storage.session.set({ [sentKey(tabId)]: { ...sent, shown: true, check: { offer: r.offer, name: r.name || null, to: r.to || null, site: r.site || site, locked: !!r.locked } } });
  chrome.tabs.sendMessage(tabId, { type: "keylo-sheet", id: `save-${sent.at}`, mode: "save" }, { frameId: 0 }).catch(() => {});
}

chrome.tabs.onUpdated.addListener((tabId, info) => {
  if (info.status === "complete") offerSave(tabId).catch(() => {});
});
chrome.tabs.onRemoved.addListener((tabId) => chrome.storage.session.remove([sentKey(tabId), userKey(tabId), sheetKey(tabId)]));

/** Keylo's save window on the page. */
async function saveAct(msg, tab) {
  const closeSheet = () => chrome.tabs.sendMessage(tab.id, { type: "keylo-sheet-close" }, { frameId: 0 }).catch(() => {});
  const sent = await sessionGet(sentKey(tab.id));
  const done = async () => { await chrome.storage.session.remove(sentKey(tab.id)); closeSheet(); };
  switch (msg.action) {
    case "save-info":
      if (!sent || !sent.check) throw new Error("There's nothing to save any more.");
      return { ok: true, ...sent.check, username: sent.username };
    case "save-confirm": {
      if (!sent) throw new Error("There's nothing to save any more.");
      const r = await keylo.ask("save-login", { url: sent.url, username: sent.username, password: sent.password });
      await chrome.storage.session.remove(sentKey(tab.id));
      setTimeout(closeSheet, 1500);
      return r;
    }
    case "save-never": {
      const never = (await chrome.storage.local.get(NEVER))[NEVER] || [];
      const site = sent ? siteOf(sent.url) : siteOf(tab.url);
      // Nothing from a private window is kept once it closes.
      if (site && !never.includes(site) && !tab.incognito) await chrome.storage.local.set({ [NEVER]: [...never, site].slice(-500) });
      // The window stays a moment, with Undo; it closes itself (save-dismiss).
      await chrome.storage.session.remove(sentKey(tab.id));
      return { ok: true, site };
    }
    case "save-never-undo": {
      const site = String(msg.site || "");
      await forgetNever(site);
      return { ok: true };
    }
    case "save-dismiss":
      await done();
      return { ok: true };
    default:
      return null;
  }
}


/** What the popover and the popup can ask for, for target `t` (`which`: their field, see useNewPassword). */
function act(msg, t, which, close) {
  const tab = t.tab;
  if (typeof msg.action === "string" && msg.action.startsWith("save-")) {
    return saveAct(msg, tab).then((r) => r || Promise.reject(new Error("Keylo doesn't know that request.")));
  }
  if (typeof msg.action === "string" && msg.action.startsWith("passkey-")) {
    return passkeyAct(msg, tab, close).then((r) => r || Promise.reject(new Error("Keylo doesn't know that request.")));
  }
  switch (msg.action) {
    case "logins":
      return pageLogins(t);
    case "unlock":
      return (async () => {
        await keylo.ask("unlock");
        const r = await keylo.ask("logins", { url: t.url, top: t.top });
        toFrame(t, { type: "keylo-state", state: { count: r.logins.length, locked: false, warning: r.warning || null, fillable: r.fillable } }).catch(() => {});
        return { ok: true };
      })();
    case "fill":
      return (async () => {
        const result = await keylo.fill(t, String(msg.name || ""), msg.consent || undefined, { ok: !!msg.frameOk, remember: !!msg.remember });
        if (result.ok) close();
        return result;
      })();
    case "consent":
      return askConsent(t, which, String(msg.name || ""), String(msg.kind || "fill"));
    case "search":
      return keylo.ask("search", { query: String(msg.query || "").slice(0, 200) });
    case "copy":
      return keylo.ask("copy", { url: t.url, name: String(msg.name || ""), field: msg.field === "password" ? "password" : "username", consent: msg.consent || undefined });
    case "copy-text":
      return keylo.ask("copy", { text: String(msg.text || "") });
    case "field":
      return toFrame(t, { type: "keylo-field-info", which }).then((r) => r || { ok: false }, () => ({ ok: false }));
    case "generate":
      return generate(msg.field || {});
    case "use-password":
      return (async () => {
        const r = await useNewPassword(t, which, String(msg.password || ""), msg.consent || undefined);
        // Closes once it's filled and saved. Not saved: it stays, so you can copy the password.
        if (r.ok && r.draft && which === "anchor") setTimeout(close, 1800);
        return r;
      })();
    case "use-alias":
      return useAlias(t, which, msg.consent || undefined);
    case "save-draft":
      return saveDraft(t, which, String(msg.password || ""));
    case "open":
      return openKeylo();
    case "open-page":
      return openPage(msg.page);
    case "link-start":
      startLink().catch(() => {}); // the page follows chrome.storage
      return Promise.resolve({ ok: true });
    case "link-cancel":
      return cancelLink();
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
      flagged: !!e.flagged, needsConsent: !!e.needsConsent, refused: !!e.refused, frameCheck: !!e.frameCheck,
      noSite: !!e.noSite, expired: !!e.expired, verifier: typeof e.verifier === "string" ? e.verifier : undefined,
      outdated: e.outdated || undefined,
    }));
    return true;
  };
  if (!msg || typeof msg.type !== "string") return false;

  const fromContent = sender.tab && sender.id === chrome.runtime.id && typeof sender.frameId === "number";

  // The content script (in the page or in a frame): should the mark show, and in which style?
  if (msg.type === "page-state" && fromContent) {
    const t = senderTarget(sender);
    return reply((async () => {
      try {
        const r = await keylo.ask("logins", { url: t.url, top: t.top });
        const passkeys = (await fieldPasskeys(t)).length;
        return { count: r.logins.length, passkeys, locked: false, warning: r.warning || null, fillable: r.fillable !== false };
      } catch (e) {
        if (e.locked) return { count: 0, locked: true, fillable: true };
        // Keylo isn't running, this browser isn't linked, or the connection isn't set up: show the
        // mark anyway, so you can see Keylo is there; its popover says what to do (Open Keylo, Link).
        if (e.notRunning || e.unlinked || e.unreachable) {
          const u = new URL(t.url);
          const fillable = u.protocol === "https:" || /^(localhost|127\.0\.0\.1|\[::1\])$/.test(u.hostname);
          return { count: 0, locked: false, offline: true, why: e.unreachable ? "unreachable" : e.unlinked ? "unlinked" : "notRunning", fillable };
        }
        throw e;
      }
    })());
  }

  // A frame with a sign-in form, answering findForm.
  if (msg.type === "form-here" && fromContent) {
    const search = finding.get(String(msg.id));
    if (search && search.tabId === sender.tab.id) {
      search.frames.push({ frameId: sender.frameId, url: sender.url, clicked: Number(msg.clicked) || 0, area: Number(msg.area) || 0 });
    }
    return false;
  }

  // A field in a frame: Keylo's window opens at the top right of the page, for that frame.
  if (msg.type === "frame-open" && fromContent && sender.frameId !== 0) {
    const tab = sender.tab;
    const f = msg.field || {};
    const field = { min: Number(f.minLength) || 0, max: Number(f.maxLength) || 0, rules: String(f.rules || "").slice(0, 500), pattern: String(f.pattern || "").slice(0, 500) };
    const mode = ["login", "suggest", "both"].includes(msg.mode) ? msg.mode : "login";
    return reply((async () => {
      await chrome.storage.session.set({ [sheetKey(tab.id)]: { frameId: sender.frameId, url: sender.url } });
      const anchor = typeof msg.anchor === "string" ? msg.anchor.slice(0, 64) : "";
      await toTop(tab, { type: "keylo-sheet", id: `frame-${Date.now()}`, mode, field, frame: true, anchor });
      return { ok: true };
    })());
  }
  if (msg.type === "frame-close" && fromContent) {
    closeSheetFor(sender.tab);
    return false;
  }

  // A form with a password was sent (from the page script, in the page or in a frame).
  if ((msg.type === "login-sent" || msg.type === "login-username" || msg.type === "login-settled") && fromContent) {
    const tabId = sender.tab.id;
    if (msg.type === "login-sent") {
      // A frame that signs in loads its next page inside the frame, which the tab doesn't report:
      // offer a moment later instead.
      if (sender.frameId) setTimeout(() => offerSave(tabId).catch(() => {}), 3000);
      return reply(loginSent(msg, sender));
    }
    if (msg.type === "login-username") {
      return reply(chrome.storage.session.set({ [userKey(tabId)]: { username: String(msg.username || "").slice(0, 200), url: sender.url, at: Date.now() } }).then(() => ({ ok: true })));
    }
    return reply(offerSave(tabId).then(() => ({ ok: true })));
  }

  // A site's passkey request, from Keylo's bridge: in the page, or in a frame from the page's own
  // origin. A frame from anywhere else gets the browser's own window (WebAuthn answers differ there).
  if (msg.type === "passkey-request" && fromContent) {
    if (sender.frameId !== 0 && origin(sender.url) !== origin(sender.tab.url)) return reply(Promise.resolve({ fallback: true }));
    return reply(passkeyRequest(msg, sender));
  }
  // Esc on the page while Keylo's passkey window is open: the same as closing it.
  if (msg.type === "passkey-dismiss" && fromContent && sender.frameId === 0) {
    return reply(pkFinish(sender.tab.id, "modal", { error: NOT_ALLOWED }).then(() => ({ ok: true })));
  }
  if (msg.type === "passkey-cancel" && fromContent) {
    const tabId = sender.tab.id;
    return reply((async () => {
      for (const which of ["modal", "field"]) {
        const req = await pkGet(tabId, which);
        if (req && req.id === String(msg.id)) await pkClear(tabId, which);
      }
      return { ok: true };
    })());
  }

  // The popover in the page: its tab is the one it's in, its field the one it opened from. Keylo's
  // window for a field in a frame acts on that frame.
  if (msg.type === "menu" && sender.tab && fromMenu(sender)) {
    const tab = sender.tab;
    if (viaSheet(sender)) {
      return reply(sheetTarget(tab).then((t) => act(msg, t, "anchor", () => closeSheetFor(tab))));
    }
    return reply(act(msg, topTarget(tab), "anchor", () => toTop(tab, { type: "keylo-close-menu" }).catch(() => {})));
  }

  // The toolbar popup: the active tab it was opened over, and the field last clicked there.
  if (msg.type === "popup" && fromPopup(sender)) {
    // Send feedback: a fixed page with every way to reach us, from any tab.
    if (msg.action === "feedback") return reply(openPage("feedback"));
    if (msg.action === "open-page") return reply(openPage(msg.page));
    if (msg.action === "never-forget") return reply(forgetNever(String(msg.site || "")).then(() => ({ ok: true })));
    return reply((async () => {
      const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
      if (!tab || !tab.url || !/^https?:/i.test(tab.url)) {
        // Not a website (a new tab, the browser's own pages): search and copy still work, for no site.
        switch (msg.action) {
          case "search": return keylo.ask("search", { query: String(msg.query || "").slice(0, 200) });
          case "copy": return keylo.ask("copy", { url: "", name: String(msg.name || ""), field: msg.field === "password" ? "password" : "username", consent: msg.consent || undefined });
          case "copy-text": return keylo.ask("copy", { text: String(msg.text || "") });
          case "generate": return generate(msg.field || {});
          case "open": return openKeylo();
          case "link-start": startLink().catch(() => {}); return { ok: true };
          case "link-cancel": return cancelLink();
          case "unlock": await keylo.ask("unlock"); return { ok: true };
          case "field": return { ok: true, hasField: false };
        }
        const e = new Error("Keylo works on websites. Open a site to see its logins.");
        e.noSite = true;
        throw e;
      }
      return act(msg, await popupTarget(tab, msg.action === "logins"), "last", () => {});
    })());
  }
  return false;
});
