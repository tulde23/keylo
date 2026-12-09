import { useCallback, useEffect, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { Globe, Link2, Unlink } from "lucide-react";
import { api, timeAgo, type BrowserLink, type BrowserStatus } from "../api";
import type { Run } from "../App";
import { useToast } from "./ui";

/**
 * Settings → Browser: the browsers linked to Keylo (with Unlink), whether each installed browser can
 * start Keylo for the extension, and how to add the extension.
 */
export default function BrowserSection({ run, verifierName }: { run: Run; verifierName: string }) {
  const toast = useToast();
  const [browsers, setBrowsers] = useState<BrowserStatus[] | null>(null);
  const [links, setLinks] = useState<BrowserLink[] | null>(null);

  const loadLinks = useCallback(() => api.browserLinks().then(setLinks).catch(() => {}), []);
  useEffect(() => {
    run(() => api.browserStatus()).then((b) => b && setBrowsers(b));
    loadLinks();
    // A browser linked while this is open shows up here.
    const stop = listen("keylo://data-changed", loadLinks);
    return () => { stop.then((f) => f()); };
  }, [run, loadLinks]);

  const toggle = async (b: BrowserStatus) => {
    const next = await run(() => (b.connected ? api.browserDisconnect(b.id) : api.browserConnect(b.id)));
    if (next) {
      setBrowsers(next);
      toast(b.connected ? `${b.name} can no longer start Keylo.` : `${b.name} can start Keylo now. Restart it if the extension can't reach Keylo.`);
    }
  };

  const unlink = async (l: BrowserLink) => {
    const next = await run(() => api.browserUnlink(l.id));
    if (next) {
      setLinks(next);
      toast(`Unlinked ${l.browser}. Its extension has to be linked again.`);
    }
  };

  const shown = (browsers ?? []).filter((b) => b.detected || b.connected || b.elsewhere);

  return (
    <>
      <section className="card">
        <div className="card-header">
          <div>
            <h2>Linked browsers</h2>
            <p className="muted">
              The Keylo extension fills your logins in Chrome, Edge and Brave. It offers a login only on the site it's saved
              for, fills only when you click, and asks Keylo each time. Keylo asks for {verifierName} when it's locked. Each
              fill shows in Activity.
            </p>
          </div>
        </div>
        {links === null ? null : links.length === 0 ? (
          <p className="muted">No browser is linked yet. Click the Keylo button in your browser's toolbar to link it.</p>
        ) : (
          <ul className="key-list">
            {links.map((l) => (
              <li key={l.id} className="key-row">
                <Globe size={18} />
                <div className="key-text">
                  <strong>{l.browser}</strong>
                  <span className="muted">Linked {timeAgo(l.created)} · {l.lastUsed ? `last used ${timeAgo(l.lastUsed)}` : "not used yet"}</span>
                </div>
                <button className="button small" onClick={() => unlink(l)}><Unlink size={14} /> Unlink</button>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="card">
        <h2>Browsers on this computer</h2>
        <p className="muted">Keylo sets these up when it starts, so the extension can reach it. You can turn one off here.</p>
        {browsers === null ? null : shown.length === 0 ? (
          <p className="muted">No supported browser was found.</p>
        ) : (
          <ul className="key-list">
            {shown.map((b) => (
              <li key={b.id} className="key-row">
                <Globe size={18} />
                <div className="key-text">
                  <strong>{b.name}</strong>
                  <span className="muted">
                    {b.connected ? "Ready: the extension can reach Keylo" : b.elsewhere ? `Set up for another copy of Keylo (${b.elsewhere})` : "Not set up"}
                  </span>
                </div>
                <button className={`button small${b.connected ? "" : " primary"}`} onClick={() => toggle(b)}>
                  {b.connected ? <><Unlink size={14} /> Turn off</> : <><Link2 size={14} /> Set up</>}
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="card">
        <h2>Adding the extension</h2>
        <p className="muted">It isn't in the browser stores yet. To try it:</p>
        <ol className="steps">
          <li>Download <span className="mono">keylo-…-browser-chrome.zip</span> from the latest release and unzip it somewhere it can stay.</li>
          <li>Open the extensions page (<span className="mono">chrome://extensions</span>, <span className="mono">edge://extensions</span>
            or <span className="mono">brave://extensions</span>), turn on <em>Developer mode</em>, choose <em>Load unpacked</em> and pick
            the unzipped folder.</li>
          <li>Click the Keylo button in the toolbar and choose <em>Link this browser</em>. Check the code matches, then approve it here.</li>
        </ol>
        <div className="form-actions start">
          <button className="button" onClick={() => api.openDocs("browser-extension").catch(() => {})}>How it works</button>
          <button className="button" onClick={() => api.openReleases().catch(() => {})}>Open the latest release</button>
        </div>
      </section>
    </>
  );
}
