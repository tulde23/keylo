// The toolbar popup: link this browser to Keylo, unlock, this site's logins (Fill), and a password
// generator. Values come from the Keylo app only for a fill, and only for a login saved for this site.
"use strict";

const $ = (id) => document.getElementById(id);
let tab = null;

function say(text, error = false) {
  const m = $("message");
  m.textContent = text;
  m.className = error ? "error" : "";
  m.hidden = !text;
}

function el(tag, props = {}, ...children) {
  const e = document.createElement(tag);
  Object.assign(e, props);
  for (const c of children) e.append(c);
  return e;
}

function host(url) {
  try { return new URL(url).hostname.replace(/^www\./, ""); } catch { return ""; }
}

function panel(...children) {
  $("main").replaceChildren(el("div", { className: "panel" }, ...children));
}

/** A login row with its Fill button. */
function loginRow(login) {
  const sub = [login.username, login.site].filter(Boolean).join(" · ");
  const title = login.hasCode ? "Fill the username, password and one-time code" : "Fill the username and password";
  return el("li", { className: "login" },
    el("div", { className: "text" }, el("div", { className: "name", textContent: login.title || login.name }), el("div", { className: "sub", textContent: sub })),
    el("button", { className: "primary", textContent: "Fill", title, onclick: (e) => { if (e.isTrusted) fill(login); } }));
}

async function fill(login) {
  say("Filling… confirm in Keylo if it asks.");
  try {
    const r = await keylo.fill(tab, login.name);
    if (!r.ok) return say(r.error, true);
    window.close();
  } catch (e) {
    if (e.locked) return load();
    say(e.message, true);
  }
}

function showUnreachable(e) {
  panel(
    el("p", { textContent: "The extension can't reach Keylo." }),
    el("p", { className: "muted", textContent: "Install Keylo and open it once: it sets up your browsers. Or run: keylo browser connect. Then restart the browser." }),
    el("p", { className: "muted mono", textContent: e.message }));
}

function showNotRunning() {
  panel(
    el("p", { textContent: "Keylo isn't open." }),
    el("button", { className: "primary", textContent: "Open Keylo", onclick: openKeylo }));
}

async function openKeylo() {
  say("Opening Keylo…");
  try {
    await keylo.raw("open");
    // Wait for the app to start answering.
    for (let i = 0; i < 20; i++) {
      await new Promise((r) => setTimeout(r, 750));
      try { await keylo.raw("status"); say(""); return load(); } catch (e) { if (!e.notRunning) throw e; }
    }
    say("Keylo didn't start. Open it from your apps.", true);
  } catch (e) {
    say(e.message, true);
  }
}

function showLink(linking) {
  if (linking && linking.state === "waiting") {
    panel(
      el("p", { textContent: "Approve this browser in Keylo's window. Check it shows this code:" }),
      el("p", { className: "code", textContent: linking.code }),
      el("p", { className: "muted", textContent: "Didn't see Keylo ask? Open Keylo and try again." }));
    return;
  }
  panel(
    el("p", { textContent: "Link this browser to Keylo to fill your logins here." }),
    el("p", { className: "muted", textContent: "You'll see a code here and in Keylo, and approve it in Keylo. Do this once per browser profile." }),
    el("button", { className: "primary", textContent: "Link this browser", onclick: startLink }));
  if (linking && linking.state === "failed") say(linking.error || "Linking didn't finish.", true);
}

function startLink() {
  say("");
  chrome.runtime.sendMessage({ type: "link-start" }, () => void chrome.runtime.lastError);
}

// Linking runs in the background worker; follow it here.
chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "local") return;
  if (changes[keylo.TOKEN] && changes[keylo.TOKEN].newValue) {
    say("Linked.");
    load();
  } else if (changes.keyloLinking && changes.keyloLinking.newValue) {
    showLink(changes.keyloLinking.newValue);
  }
});

function showLocked(verifier) {
  panel(
    el("p", { textContent: "Keylo is locked." }),
    el("button", { className: "primary", textContent: `Unlock with ${verifier || "your identity check"}`, onclick: unlock }));
}

async function unlock() {
  say("Confirm in Keylo…");
  try {
    await keylo.ask("unlock");
    say("");
    load();
  } catch (e) {
    say(e.message, true);
  }
}

async function load() {
  let status;
  try {
    status = await keylo.ask("status");
  } catch (e) {
    if (e.unreachable) return showUnreachable(e);
    if (e.notRunning) return showNotRunning();
    return say(e.message, true);
  }
  if (!status.linked) {
    await chrome.storage.local.remove(keylo.TOKEN);
    const { keyloLinking } = await chrome.storage.local.get("keyloLinking");
    return showLink(keyloLinking);
  }
  if (!status.unlocked) return showLocked(status.verifier);

  if (!tab || !/^https?:/.test(tab.url || "")) {
    return panel(el("p", { className: "muted", textContent: "Open a website to fill its login." }));
  }
  try {
    const { logins, fillable } = await keylo.ask("logins", { url: tab.url });
    if (!fillable) {
      panel(el("p", { className: "muted", textContent: "This page isn't secure (not https), so Keylo won't fill it." }));
    } else if (logins.length === 0) {
      panel(el("p", { className: "muted", textContent: `No logins for ${host(tab.url)}. Keylo offers a login only on the site it's saved for.` }));
    } else {
      $("main").replaceChildren(el("h2", { textContent: "For this site" }), el("ul", { className: "logins" }, ...logins.map(loginRow)));
    }
  } catch (e) {
    if (e.locked) return showLocked(status.verifier);
    say(e.message, true);
  }
}

$("generate").addEventListener("click", async () => {
  try {
    const { password } = await keylo.raw("generate", { length: 20, symbols: true });
    const g = $("generated");
    g.textContent = password;
    g.hidden = false;
    await navigator.clipboard.writeText(password);
    say("Generated and copied. Save it in Keylo once you've used it.");
  } catch (e) {
    say(e.message, true);
  }
});

(async () => {
  [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
  $("site").textContent = tab && tab.url ? host(tab.url) : "";
  load();
})();
