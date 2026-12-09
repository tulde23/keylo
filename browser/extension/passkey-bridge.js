// Keylo's passkeys on web pages: the bridge between the page (passkey-page.js, in the page's world)
// and the background worker. Runs in the extension's isolated world, top frame only, from the start.
//
// - Passes the site's request on, with nothing from the page but the request itself: the background
//   takes the page's address from the browser, never from the page.
// - Shows Keylo's passkey window (menu.html in "passkey" mode), and its offer to save the login you
//   just signed in with ("save" mode), at the top right of the page, in a
//   frame inside a closed shadow root at a per-session random address: the page can't read, script
//   or click it for you.
"use strict";

(() => {
  if (window.top !== window || window.__keyloPasskeyBridge) return;
  window.__keyloPasskeyBridge = true;
  const TAG = "keylo-passkey";
  const WIDTH = 340;
  const post = (m) => window.postMessage({ [TAG]: "reply", ...m }, "*");

  let sheet = null; // {id, host, frame}

  function openSheet(id, kind, mode = "passkey") {
    closeSheet();
    const host = document.createElement("keylo-passkey");
    host.style.cssText = "all: initial; position: fixed; top: 12px; right: 12px; z-index: 2147483647;";
    const root = host.attachShadow({ mode: "closed" });
    root.innerHTML = `<style>
      iframe { width: ${WIDTH}px; height: 260px; border: 0; border-radius: 14px; display: block; background: transparent; color-scheme: normal;
               box-shadow: 0 14px 34px rgba(29, 27, 38, 0.18), 0 2px 6px rgba(29, 27, 38, 0.08); }
    </style>`;
    const frame = document.createElement("iframe");
    frame.setAttribute("title", "Keylo");
    frame.setAttribute("allowtransparency", "true");
    frame.src = `${chrome.runtime.getURL("menu.html")}?${new URLSearchParams({ mode, kind })}`;
    root.append(frame);
    document.documentElement.append(host);
    frame.addEventListener("load", () => frame.focus(), { once: true });
    sheet = { id, host, frame };
  }

  function closeSheet(id) {
    if (!sheet || (id && sheet.id !== id)) return;
    sheet.host.remove();
    sheet = null;
  }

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
        closeSheet(msg.id);
        post({ id: String(msg.id), credential: msg.credential, fallback: !!msg.fallback, error: msg.error || undefined });
        break;
      case "keylo-sheet":
        // Keylo's offer to save the login you just signed in with.
        if (!sheet) openSheet(String(msg.id), "", "save");
        break;
      case "keylo-sheet-close":
        if (sheet && sheet.id.startsWith("save-")) closeSheet();
        break;
      case "keylo-menu-size":
        if (sheet) sheet.frame.style.height = `${Math.min(Math.max(Number(msg.height) || 260, 90), 460)}px`;
        break;
    }
    return false;
  });
})();
