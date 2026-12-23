import { useCallback, useEffect, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { Compass, Frame, Globe, Link2, Unlink, Monitor, Puzzle } from "lucide-react";
import { api, timeAgo, type BrowserFrameTrust, type BrowserLink, type BrowserStatus } from "../api";
import type { Run } from "../App";
import { IS_MAC, useToast } from "./ui";
import Loading from "./Loading";

/**
 * Settings → Browser: the browsers linked to Keylo (with Unlink), sign-in frames from other sites you
 * said Keylo may fill without asking (with Ask again), whether each installed browser can start Keylo
 * for the extension, and how to add the extension.
 */
/** Each browser's icon, read once from its program. */
const iconCache = new Map<string, Promise<string | null>>();
function BrowserIcon({ id }: { id?: string }) {
  const [src, setSrc] = useState<string | null>(null);
  useEffect(() => {
    if (!id) return;
    if (!iconCache.has(id)) iconCache.set(id, api.browserIcon(id).then((i) => i?.dataUrl ?? null).catch(() => null));
    let live = true;
    iconCache.get(id)!.then((u) => live && setSrc(u));
    return () => { live = false; };
  }, [id]);
  return src ? <img src={src} width={20} height={20} alt="" className="browser-icon" /> : <Globe size={18} />;
}

/** A link unused for 30 days (or never used, 30 days after linking): its extension may be gone. */
const STALE_MS = 30 * 24 * 60 * 60 * 1000;
function stale(l: BrowserLink): boolean {
  const last = Date.parse(l.lastUsed ?? l.created);
  return Number.isFinite(last) && Date.now() - last > STALE_MS;
}

export default function BrowserSection({ run, verifierName }: { run: Run; verifierName: string }) {
  const toast = useToast();
  const [browsers, setBrowsers] = useState<BrowserStatus[] | null>(null);
  const [links, setLinks] = useState<BrowserLink[] | null>(null);
  const [frames, setFrames] = useState<BrowserFrameTrust[]>([]);
  const [safari, setSafari] = useState<string | null>(null);

  const loadLinks = useCallback(() => {
    api.browserLinks().then(setLinks).catch(() => {});
    api.browserFrameTrust().then(setFrames).catch(() => {});
  }, []);
  useEffect(() => {
    run(() => api.browserStatus()).then((b) => b && setBrowsers(b));
    if (IS_MAC) api.safariProblem().then(setSafari).catch(() => {});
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

  const retrySafari = async () => {
    const left = await run(() => api.safariRetry());
    if (left === undefined) return;
    setSafari(left);
    toast(left ? "macOS still blocks Keylo. Quit Keylo, open it again, and choose Allow if macOS asks." : "Safari can reach Keylo now.");
  };

  const unlink = async (l: BrowserLink) => {
    const next = await run(() => api.browserUnlink(l.id));
    if (next) {
      setLinks(next);
      toast(`Unlinked ${l.browser}. Its extension has to be linked again.`);
    }
  };

  const askAgain = async (t: BrowserFrameTrust) => {
    const next = await run(() => api.browserFrameUntrust(t.frame, t.top));
    if (next) {
      setFrames(next);
      toast(`Keylo asks again before filling ${t.frame} inside ${t.top}.`);
    }
  };

  const shown = (browsers ?? []).filter((b) => b.detected || b.connected || b.elsewhere);

  return (
    <>
      <section className="card">
        <div className="card-header">
          <div>
            <h2><Link2 size={18} aria-hidden /> Linked browsers</h2>
            <p className="muted">
              The Keylo extension fills your logins in Chrome, Edge, Brave and Firefox{IS_MAC ? ", and in Safari" : ""}. It offers a login only on the site it's saved
              for, fills only when you click, and asks Keylo each time. Keylo asks for {verifierName} when it's locked. Each
              fill shows in Activity.
            </p>
          </div>
        </div>
        {links === null ? <Loading inline /> : links.length === 0 ? (
          <p className="muted">No browser is linked yet. Click the Keylo button in your browser's toolbar to link it.</p>
        ) : (
          <ul className="key-list">
            {links.map((l) => (
              <li key={l.id} className="key-row">
                <BrowserIcon id={browsers?.find((b) => b.name === l.browser)?.id} />
                <div className="key-text">
                  <strong>{l.browser}{stale(l) && <span className="stale-tag" title="Not used for 30 days. If you removed the extension, unlink this: the link can't be used without it.">Not used lately</span>}</strong>
                  <span className="muted">Linked {timeAgo(l.created)} · {l.lastUsed ? `last used ${timeAgo(l.lastUsed)}` : "not used yet"}</span>
                </div>
                <button className="button small" onClick={() => unlink(l)}><Unlink size={14} /> Unlink</button>
              </li>
            ))}
          </ul>
        )}
      </section>

      {frames.length > 0 && (
        <section className="card">
          <h2><Frame size={18} aria-hidden /> Sign-in frames from other sites</h2>
          <p className="muted">
            Some pages show a sign-in form from another site, in a frame. Keylo asks before it fills one. You said not to
            ask for these:
          </p>
          <ul className="key-list">
            {frames.map((t) => (
              <li key={`${t.frame} ${t.top}`} className="key-row">
                <Frame size={18} />
                <div className="key-text">
                  <strong>{t.frame} inside {t.top}</strong>
                  <span className="muted">Since {timeAgo(t.added)}</span>
                </div>
                <button className="button small" onClick={() => askAgain(t)}>Ask again</button>
              </li>
            ))}
          </ul>
        </section>
      )}

      <section className="card">
        <h2><Monitor size={18} aria-hidden /> Browsers on this computer</h2>
        <p className="muted">Keylo sets these up when it starts, so the extension can reach it. You can turn one off here.</p>
        {browsers === null ? <Loading inline /> : shown.length === 0 && !IS_MAC ? (
          <p className="muted">No supported browser was found.</p>
        ) : (
          <ul className="key-list">
            {IS_MAC && (
              // Safari's extension comes inside Keylo: nothing to set up here.
              <li className="key-row">
                <Compass size={18} />
                <div className="key-text">
                  <strong>Safari</strong>
                  {safari ? (
                    <span className="error-text">{safari} Click Fix, and choose Allow if macOS asks.</span>
                  ) : (
                    <span className="muted">Comes with Keylo. Turn it on in Safari: Settings, then Extensions, then Keylo.</span>
                  )}
                </div>
                {safari && <button className="button small primary" onClick={retrySafari}>Fix</button>}
              </li>
            )}
            {shown.map((b) => (
              <li key={b.id} className="key-row">
                <BrowserIcon id={b.id} />
                <div className="key-text">
                  <strong>{b.name}</strong>
                  <span className="muted" title={!b.connected && b.elsewhere ? b.elsewhere : undefined}>
                    {b.connected ? "Ready: the extension can reach Keylo" : b.elsewhere ? "Set up for another Keylo install" : "Not set up"}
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
        <h2><Puzzle size={18} aria-hidden /> Adding the extension</h2>
        {IS_MAC && (
          <p className="muted">
            <strong>Safari:</strong> open Safari's <em>Settings</em>, choose <em>Extensions</em> and turn on Keylo. Then click the
            Keylo button in Safari's toolbar and choose <em>Link this browser</em>.
          </p>
        )}
        <p className="muted">{IS_MAC ? "Chrome, Edge and Brave: the" : "The"} extension isn't in the browser stores yet. To try it:</p>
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
