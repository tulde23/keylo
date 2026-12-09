// The background worker:
// - linking: asks the Keylo app to link this browser and waits for your approval there, so closing
//   the popup doesn't lose it. The code it shows is in chrome.storage.local ("keyloLinking") until
//   the link is made, turned down or times out.
// - the keyboard shortcut (Ctrl+Shift+L / Cmd+Shift+L): fills the site's login when there's exactly
//   one, otherwise opens the popup to choose. Pressing it is the action that allows a fill.
// - messages from the in-field icon (content script) and its menu (an extension frame in the page).
"use strict";

if (typeof keylo === "undefined" && typeof importScripts === "function") {
  importScripts("keylo.js");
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

chrome.commands.onCommand.addListener(async (command, commandTab) => {
  if (command !== "fill-login") return;
  const tab = commandTab || (await chrome.tabs.query({ active: true, currentWindow: true }))[0];
  if (!tab || !tab.url) return;
  try {
    const { logins } = await keylo.ask("logins", { url: tab.url });
    if (logins.length === 1) {
      await keylo.fill(tab, logins[0].name);
      return;
    }
  } catch {
    // Locked, not linked, or several or no logins: the popup explains and lets you choose.
  }
  if (chrome.action.openPopup) {
    try { await chrome.action.openPopup(); } catch { /* not allowed here */ }
  }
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

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  const reply = (promise) => {
    promise.then(sendResponse, (e) => sendResponse({
      error: e.message, locked: !!e.locked, unlinked: !!e.unlinked, notRunning: !!e.notRunning, unreachable: !!e.unreachable,
    }));
    return true;
  };
  if (!msg || typeof msg.type !== "string") return false;

  if (msg.type === "link-start" && fromPopup(sender)) {
    startLink().catch(() => {}); // the popup follows chrome.storage
    return reply(Promise.resolve({ ok: true }));
  }

  const tab = sender.tab;
  if (!tab) return false;

  // The content script: should the icon show on this page? Only once linked, with logins here (or locked).
  if (msg.type === "page-state" && sender.frameId === 0 && sender.id === chrome.runtime.id) {
    return reply((async () => {
      try {
        const { logins } = await keylo.ask("logins", { url: tab.url });
        return { count: logins.length, locked: false };
      } catch (e) {
        if (e.locked) return { count: 0, locked: true };
        throw e;
      }
    })());
  }

  if (!msg.type.startsWith("menu-") || !fromMenu(sender)) return false;
  const close = () => chrome.tabs.sendMessage(tab.id, { type: "keylo-close-menu" }, { frameId: 0 }).catch(() => {});

  switch (msg.type) {
    case "menu-logins":
      return reply((async () => {
        try {
          const { logins } = await keylo.ask("logins", { url: tab.url });
          return { logins, site: siteOf(tab.url) };
        } catch (e) {
          if (!e.locked) throw e;
          const status = await keylo.raw("status").catch(() => ({}));
          return { locked: true, verifier: status.verifier, logins: [], site: siteOf(tab.url) };
        }
      })());
    case "menu-unlock":
      return reply((async () => {
        await keylo.ask("unlock");
        const { logins } = await keylo.ask("logins", { url: tab.url });
        chrome.tabs.sendMessage(tab.id, { type: "keylo-state", state: { count: logins.length, locked: false } }, { frameId: 0 }).catch(() => {});
        return { ok: true };
      })());
    case "menu-fill":
      return reply((async () => {
        const result = await keylo.fill(tab, String(msg.name || ""));
        if (result.ok) close();
        return result;
      })());
    case "menu-close":
      close();
      return reply(Promise.resolve({ ok: true }));
    default:
      return false;
  }
});
