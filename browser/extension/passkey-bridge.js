// Keylo's passkeys on web pages: the bridge between the page (passkey-page.js, in the page's world)
// and the background worker. Runs in the extension's isolated world, from the start: in the page, and
// in frames (where it only passes requests on; the background takes them from the page's own origin).
//
// - Passes the site's request on, with nothing from the page but the request itself: the background
//   takes the page's address from the browser, never from the page.
// - Shows Keylo's passkey window (menu.html in "passkey" mode), its offer to save the login you
//   just signed in with ("save" mode), and Keylo's window for a sign-in field inside a frame
//   ("frame=1"), at the top right of the page, in a
//   frame inside a closed shadow root at a per-session random address: the page can't read, script
//   or click it for you.
"use strict";

(() => {
  if (window.__keyloPasskeyBridge) return;
  window.__keyloPasskeyBridge = true;
  const TAG = "keylo-passkey";
  const WIDTH = 340;
  const post = (m) => window.postMessage({ [TAG]: "reply", ...m }, "*");

  let sheet = null; // {id, host, frame}

  // Frames that asked for Keylo's window, by the random note they sent (see openMenu in inline.js):
  // the window that sent it, so Keylo's window can open beside that frame.
  const anchors = new Map();
  window.addEventListener("message", (e) => {
    const a = e.data && e.data["keylo-frame-here"];
    if (typeof a !== "string" || a.length > 64 || !e.source || e.source === window) return;
    anchors.set(a, e.source);
    if (anchors.size > 8) anchors.delete(anchors.keys().next().value);
  });

  /** Where Keylo's window goes: beside the frame `anchor` names when there's room, else the top right. */
  function spot(anchor) {
    const source = anchor && anchors.get(anchor);
    anchors.delete(anchor);
    const frameEl = source && [...document.querySelectorAll("iframe, frame")].find((f) => f.contentWindow === source);
    if (!frameEl) return "top: 12px; right: 12px;";
    const r = frameEl.getBoundingClientRect();
    const top = Math.round(Math.min(Math.max(8, r.top), Math.max(8, window.innerHeight - 300)));
    if (r.right + 8 + WIDTH <= window.innerWidth - 8) return `top: ${top}px; left: ${Math.round(r.right + 8)}px;`;
    if (r.left - 8 - WIDTH >= 8) return `top: ${top}px; left: ${Math.round(r.left - 8 - WIDTH)}px;`;
    return "top: 12px; right: 12px;";
  }

  // What the frame's title says to screen readers, by what Keylo's window is for.
  const TITLES = { save: "Keylo: save this login?", passkey: "Keylo: passkey" };

  function openSheet(id, kind, mode = "passkey", extra = {}, anchor = "") {
    if (window.top !== window) return; // only the page shows Keylo's window
    closeSheet();
    const host = document.createElement("keylo-passkey");
    host.style.cssText = `all: initial; position: fixed; ${spot(anchor)} z-index: 2147483647;`;
    const root = host.attachShadow({ mode: "closed" });
    const style = document.createElement("style");
    style.textContent = `
      iframe { width: ${WIDTH}px; height: 260px; border: 0; border-radius: 14px; display: block; background: transparent; color-scheme: normal;
               box-shadow: 0 14px 34px rgba(29, 27, 38, 0.18), 0 2px 6px rgba(29, 27, 38, 0.08); }
    `;
    root.append(style);
    const frame = document.createElement("iframe");
    frame.setAttribute("title", TITLES[mode] || "Keylo");
    frame.setAttribute("allowtransparency", "true");
    frame.src = `${chrome.runtime.getURL("menu.html")}?${new URLSearchParams({ mode, kind, ...extra })}`;
    root.append(frame);
    document.documentElement.append(host);
    // The offer to save waits for you: it doesn't take the focus from the page you just reached.
    if (mode !== "save") frame.addEventListener("load", () => frame.focus(), { once: true });
    sheet = { id, host, frame };
  }

  function closeSheet(id) {
    if (!sheet || (id && sheet.id !== id)) return;
    sheet.host.remove();
    sheet = null;
  }

  // Keylo's window for a field in a frame closes on a click anywhere else on the page, or Esc. Its
  // passkey window closes on Esc anywhere on the page (or its ×), and the site hears "not allowed".
  const dismiss = (e) => {
    if (!e.isTrusted || !sheet || e.composedPath().includes(sheet.host)) return;
    if (e.type === "keydown" && e.key !== "Escape") return;
    if (sheet.id.startsWith("frame-")) {
      closeSheet();
      chrome.runtime.sendMessage({ type: "frame-close" }, () => void chrome.runtime.lastError);
    } else if (e.type === "keydown" && !sheet.id.startsWith("save-")) {
      closeSheet();
      chrome.runtime.sendMessage({ type: "passkey-dismiss" }, () => void chrome.runtime.lastError);
    }
  };
  document.addEventListener("mousedown", dismiss, true);
  document.addEventListener("keydown", dismiss, true);

  window.addEventListener("message", (e) => {
    const d = e.data;
    if (e.source !== window || !d || typeof d.id !== "string" || d.id.length > 64) return;
    if (d[TAG] === "request") {
      if ((d.kind !== "create" && d.kind !== "get") || typeof d.options !== "string" || d.options.length > 64 * 1024) return;
      window.postMessage({ [TAG]: "ack", id: d.id }, "*");
      chrome.runtime.sendMessage({ type: "passkey-request", id: d.id, kind: d.kind, options: d.options, conditional: !!d.conditional }, (reply) => {
        if (chrome.runtime.lastError || !reply || reply.fallback || reply.error) post({ id: d.id, fallback: true });
        // Otherwise Keylo's window is open (or, for field suggestions, waiting): the answer comes later.
      });
    } else if (d[TAG] === "cancel") {
      chrome.runtime.sendMessage({ type: "passkey-cancel", id: d.id }, () => void chrome.runtime.lastError);
      closeSheet(d.id);
    }
  });

  chrome.runtime.onMessage.addListener((msg, sender) => {
    if (!msg || sender.id !== chrome.runtime.id) return false;
    switch (msg.type) {
      case "keylo-passkey-sheet":
        openSheet(String(msg.id), msg.kind === "create" ? "create" : "get");
        break;
      case "keylo-passkey-reply":
        if (!msg.linger) closeSheet(msg.id);
        post({ id: String(msg.id), credential: msg.credential, fallback: !!msg.fallback, error: msg.error || undefined });
        break;
      case "keylo-passkey-done": {
        const id = String(msg.id);
        setTimeout(() => closeSheet(id), Math.min(Math.max(Number(msg.ms) || 0, 0), 3000));
        break;
      }
      case "keylo-sheet":
        if (msg.frame) {
          // A field in a frame: replaces a save offer or an earlier one, never a site's passkey request.
          if (sheet && !sheet.id.startsWith("save-") && !sheet.id.startsWith("frame-")) break;
          const f = msg.field || {};
          openSheet(String(msg.id), "", String(msg.mode || "login"), { frame: "1", min: f.min || 0, max: f.max || 0, rules: f.rules || "", pattern: f.pattern || "" }, String(msg.anchor || ""));
        } else if (!sheet) {
          // Keylo's offer to save the login you just signed in with.
          openSheet(String(msg.id), "", "save");
        }
        break;
      case "keylo-sheet-close":
        if (sheet && sheet.id.startsWith(msg.frame ? "frame-" : "save-")) closeSheet();
        break;
      case "keylo-menu-size":
        if (sheet) sheet.frame.style.height = `${Math.min(Math.max(Number(msg.height) || 260, 90), 460)}px`;
        break;
    }
    return false;
  });
})();
