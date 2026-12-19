import { resetShortcutsText } from "./AppEditor";
import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from "react";
import { Copy, FolderOpen, Folder, KeyRound, Lock, Play, Plus, SlidersHorizontal, Trash2 } from "lucide-react";
import { api, timeAgo, type AuditRow, type ConnectedApp, type InstalledApp, type Secret } from "../api";
import { AppIconTile, ConnectedAppIcon, useAppIcon, useProgramIcon } from "./AppIcon";
import SlidePanel from "./SlidePanel";
import { useToast } from "./ui";

/** Icon sizes on the desktop, in pixels. */
export const ICON_SIZES = { small: 48, medium: 60, large: 76 } as const;
export type IconSize = keyof typeof ICON_SIZES;

const fileOf = (p: string) => p.split(/[\\/]/).pop() ?? p;

/**
 * Apps as a desktop: each app an icon (its program's own), a click slides in a panel with its
 * details and recent activity, a double-click starts it, and a dock along the bottom shows what's
 * running.
 */
export function AppDesktop(props: {
  apps: ConnectedApp[];
  usesOf: (a: ConnectedApp) => AuditRow[];
  /** Its audit lines (starts, uses, its keys ending, your changes), newest first. */
  activityOf: (a: ConnectedApp) => AuditRow[];
  onOpenActivity: (app: string) => void;
  secrets: Secret[];
  verifier: string;
  iconSize: IconSize;
  selected: string | null;
  setSelected: (id: string | null) => void;
  /** An editor is open over the page: Escape is its, not the panel's. */
  covered: boolean;
  onLaunch: (a: ConnectedApp) => void;
  onChange: (a: ConnectedApp) => void;
  onRemove: (a: ConnectedApp) => void;
}) {
  const { apps, selected, setSelected } = props;
  const toast = useToast();
  const tile = ICON_SIZES[props.iconSize];
  const gridRef = useRef<HTMLDivElement>(null);
  const current = apps.find((a) => a.id === selected) ?? null;
  const running = apps.filter((a) => a.running > 0);

  // Escape closes the panel.
  useEffect(() => {
    if (!current || props.covered) return;
    const key = (e: globalThis.KeyboardEvent) => { if (e.key === "Escape") setSelected(null); };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [current, props.covered, setSelected]);

  /** Double-click (or Enter): start it, unless it's already running (then just its info) or missing. */
  const open = (a: ConnectedApp) => {
    setSelected(a.id);
    if (a.missing) { toast(`Keylo can't find ${a.name}. Choose Change to point at the program.`, true); return; }
    if (a.running > 0) return;
    props.onLaunch(a);
  };

  const focusIcon = (id: string) => gridRef.current?.querySelector<HTMLButtonElement>(`[data-app="${CSS.escape(id)}"]`)?.focus();

  // Arrow keys move through the grid as it's laid out; Enter starts.
  const onKey = (e: KeyboardEvent<HTMLButtonElement>, i: number) => {
    const buttons = Array.from(gridRef.current?.querySelectorAll<HTMLButtonElement>("[data-app]") ?? []);
    const cols = Math.max(1, buttons.filter((b) => b.offsetTop === buttons[0]?.offsetTop).length);
    const step: Record<string, number> = { ArrowRight: 1, ArrowLeft: -1, ArrowDown: cols, ArrowUp: -cols };
    if (e.key in step) {
      e.preventDefault();
      const next = apps[Math.min(apps.length - 1, Math.max(0, i + step[e.key]))];
      if (next) { setSelected(next.id); focusIcon(next.id); }
    } else if (e.key === "Home" || e.key === "End") {
      e.preventDefault();
      const next = e.key === "Home" ? apps[0] : apps[apps.length - 1];
      if (next) { setSelected(next.id); focusIcon(next.id); }
    } else if (e.key === "Enter") {
      e.preventDefault();
      open(apps[i]);
    }
  };

  return (
    <div className={`apps-desk${current ? " has-info" : ""}`}>
      <div className="apps-desk-scroll" onMouseDown={(e) => { if (e.target === e.currentTarget || e.target === gridRef.current) setSelected(null); }}>
        <div className="apps-grid" ref={gridRef} style={{ ["--tile" as string]: `${tile}px` }} role="group" aria-label="Your apps">
          {apps.map((a, i) => {
            const on = a.id === selected;
            const badge = a.missing ? "Missing" : a.changed ? "Updated" : null;
            const label = `${a.name}${a.running ? ", running" : ""}${badge ? `, ${badge.toLowerCase()}` : ""}`;
            return (
              <button key={a.id} type="button" data-app={a.id} className={`apps-icon${on ? " on" : ""}${a.missing ? " missing" : ""}`}
                aria-label={label} aria-pressed={on} tabIndex={on || (!current && i === 0) ? 0 : -1}
                onClick={() => setSelected(a.id)} onDoubleClick={() => open(a)} onKeyDown={(e) => onKey(e, i)}
                title={a.name}>
                <span className="apps-icon-art">
                  <ConnectedAppIcon a={a} size={tile} />
                  {badge && <span className={`apps-badge ${a.missing ? "missing" : "updated"}`}>{badge}</span>}
                </span>
                <span className="apps-icon-name">{a.name}</span>
                <span className="apps-icon-run">{a.running > 0 && <span className="apps-run-dot" />}</span>
              </button>
            );
          })}
        </div>
      </div>

      {current && (
        <AppPanel a={current} uses={props.usesOf(current)} log={props.activityOf(current)} secrets={props.secrets} verifier={props.verifier}
          onClose={() => { setSelected(null); }}
          onLaunch={() => props.onLaunch(current)}
          onChange={() => props.onChange(current)}
          onRemove={() => props.onRemove(current)}
          onOpenActivity={() => props.onOpenActivity(current.name)} />
      )}

      <div className="apps-dock" role="group" aria-label="Running apps">
        <span className="apps-dock-label">Running</span>
        {running.map((a) => (
          <button key={a.id} type="button" className="apps-dock-app" onClick={() => { setSelected(a.id); focusIcon(a.id); }}
            aria-label={`${a.name}, running${a.running > 1 ? ` (${a.running} copies)` : ""}`} title={a.name}>
            <ConnectedAppIcon a={a} size={40} />
            <span className="apps-dock-dot" />
          </button>
        ))}
        {running.length === 0 && <span className="apps-dock-empty">Nothing running</span>}
        <span className="apps-dock-sep" aria-hidden />
        <span className="apps-dock-note"><Lock size={14} aria-hidden /> Each run has its own key</span>
      </div>
    </div>
  );
}

/** "Just now", "12 minutes ago", "Today, 9:02 AM", "Yesterday, 5:31 PM", "Nov 6, 4:40 PM". */
export function whenText(iso: string): string {
  const t = new Date(iso);
  const s = (Date.now() - t.getTime()) / 1000;
  if (s < 60) return "Just now";
  if (s < 3600) { const m = Math.floor(s / 60); return `${m} minute${m === 1 ? "" : "s"} ago`; }
  const time = t.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
  const day = new Date(); day.setHours(0, 0, 0, 0);
  if (t >= day) return `Today, ${time}`;
  if (t.getTime() >= day.getTime() - 86_400_000) return `Yesterday, ${time}`;
  return `${t.toLocaleDateString([], { month: "short", day: "numeric", ...(t.getFullYear() !== day.getFullYear() ? { year: "numeric" } : {}) })}, ${time}`;
}

type Tone = "ok" | "use" | "warn" | "bad" | "off";

/** One audit line about an app, in plain words, with its dot's colour. Null: not worth a line. */
function describe(r: AuditRow, verifier: string): { text: string; tone: Tone } | null {
  const what = r.secrets.join(", ");
  const approved = r.via.toLowerCase().startsWith("approved") ? ", with your approval" : "";
  switch (r.operation) {
    case "launch": return { text: `Started. You approved with ${verifier}`, tone: "ok" };
    case "key-revoke": return { text: "Closed. Its key ended", tone: "off" };
    case "app-add": return { text: "Added to Keylo", tone: "off" };
    case "app-shortcuts": return { text: "An update reset its shortcuts. Keylo pointed them back", tone: "off" };
    case "app-remove": return { text: "Removed from Keylo", tone: "off" };
    case "app-update":
      if (r.fields.includes("fingerprint") && !r.fields.includes("program")) return { text: "Its program changed (an update?). You approved the new version", tone: "warn" };
      if (r.fields.includes("program")) return { text: "You pointed it at a different program", tone: "warn" };
      if (r.fields.includes("name") && r.fields.length === 1) return { text: "You renamed it", tone: "off" };
      return { text: "You changed what it can use", tone: "off" };
  }
  if (r.kind === "change") return null;
  if (/deni|refus|block/i.test(r.operation)) return { text: `Denied: ${what || r.operation}`, tone: "bad" };
  const verb = r.operation === "run" ? "Ran a command with" : r.operation === "call" ? "Called an API with" : r.operation === "get" || r.operation === "otp" ? "Used" : null;
  if (verb) return { text: `${verb} ${what || "a secret"}${approved}`, tone: "use" };
  return { text: `${r.operation[0]?.toUpperCase() ?? ""}${r.operation.slice(1)}${what ? `: ${what}` : ""}${approved}`, tone: "use" };
}

/** How many lines the panel shows; the rest are in Activity. */
const LOG_LINES = 40;

/** The panel that slides in from the right with an app's details and what it's done lately. */
function AppPanel({ a, uses, log, secrets, verifier, onClose, onLaunch, onChange, onRemove, onOpenActivity }: {
  a: ConnectedApp;
  uses: AuditRow[];
  log: AuditRow[];
  secrets: Secret[];
  verifier: string;
  onClose: () => void;
  onLaunch: () => void;
  onChange: () => void;
  onRemove: () => void;
  onOpenActivity: () => void;
}) {
  const toast = useToast();
  const icon = useAppIcon(a);
  const command = `keylo launch "${a.name}"`;
  const week = Date.now() - 7 * 86_400_000;
  const starts = uses.filter((u) => u.operation === "launch" && new Date(u.time).getTime() >= week).length;
  const status = a.missing ? { text: "Program not found", tone: "missing" } : a.running > 0
    ? { text: a.running > 1 ? `Running now (${a.running} copies)` : "Running now", tone: "running" } : { text: "Not running", tone: "idle" };
  const iconLine = icon?.saved ? "Icon saved when you added it" : icon ? `Icon from ${icon.source}` : icon === null ? "No icon in the program, so Keylo drew one" : "";
  const lines = useMemo(() => log.map((r) => ({ r, d: describe(r, verifier) })).filter((x) => x.d).slice(0, LOG_LINES), [log, verifier]);
  return (
    <SlidePanel label={`${a.name} details`} onClose={onClose} escape={false}
      icon={<AppIconTile name={a.name} icon={icon} size={44} dim={a.missing} />} title={a.name}
      status={<span className={`apps-status ${status.tone}`}><span className="apps-status-dot" />{status.text}</span>}>
        {a.missing && (
          <div className="apps-note missing" role="status">The program moved or was uninstalled. Choose Change to point Keylo at {a.name} again.</div>
        )}
        {a.changed && !a.missing && (
          <div className="apps-note updated" role="status">This program changed since you approved it, maybe an update. The next start asks you to check it with {verifier}.</div>
        )}
        {a.shortcutsReset.length > 0 && <div className="apps-note updated" role="status">{resetShortcutsText(a)}</div>}
        <div>
          <div className="apps-info-label">Starts</div>
          {(() => {
            const cut = Math.max(a.program.lastIndexOf("\\"), a.program.lastIndexOf("/"));
            const file = cut >= 0 ? a.program.slice(cut + 1) : a.program;
            const folder = cut >= 0 ? a.program.slice(0, cut) : "";
            return (
              <div className="apps-info-path" title={a.program}>
                <span className="apps-info-file">{file}</span>
                {folder && <span className="apps-info-folder mono">{folder}</span>}
              </div>
            );
          })()}
          {iconLine && <div className="muted small-text">{iconLine}</div>}
        </div>
        <div>
          <div className="apps-info-label">Can use</div>
          {a.scope === "all" ? <p className="small-text apps-info-p">Every secret in your vault ({secrets.length}).</p>
            : a.categories.length + a.secrets.length === 0 ? <p className="muted small-text apps-info-p">Nothing yet. It can't use any secrets.</p> : (
              <div className="apps-chips">
                {a.categories.map((c) => <span key={`c:${c}`} className="apps-chip" title={c}><Folder size={12} aria-hidden />{c}/</span>)}
                {a.secrets.map((n) => <span key={`s:${n}`} className="apps-chip" title={n}><KeyRound size={12} aria-hidden />{n}</span>)}
              </div>
            )}
        </div>
        <div className="apps-info-stats">
          <div><div className="muted">Last used</div><strong>{uses.length ? timeAgo(uses[0].time) : "Never"}</strong></div>
          <div><div className="muted">Starts this week</div><strong>{starts}</strong></div>
        </div>
        <div className="code-line apps-info-cmd">
          <code className="mono">{command}</code>
          <button className="icon-button small" aria-label="Copy the command" onClick={() => navigator.clipboard.writeText(command).then(() => toast("Copied."))}><Copy size={14} /></button>
        </div>
        <div className="apps-info-actions">
          <button className="button primary" onClick={onLaunch} disabled={a.missing}><Play size={14} /> {a.running > 0 ? "Start another" : "Start"}</button>
          <button className="button" onClick={onChange}><SlidersHorizontal size={14} /> Change</button>
          <button className="button apps-remove" onClick={onRemove}><Trash2 size={14} /> Remove</button>
        </div>
        <section className="apps-log" aria-label="Activity">
          <div className="apps-log-head">
            <div className="apps-info-label">Activity</div>
            <button type="button" className="link-button small-text" onClick={onOpenActivity}>Open in Activity</button>
          </div>
          {lines.length === 0 ? <p className="muted small-text apps-info-p">Nothing yet. Starts and uses show up here.</p> : (
            <ol className="apps-log-list">
              {lines.map(({ r, d }, i) => (
                <li key={`${r.time}:${i}`}>
                  <span className={`apps-log-dot ${d!.tone}`} aria-hidden />
                  <span className="apps-log-text">
                    <span>{d!.text}</span>
                    <time className="muted" dateTime={r.time} title={new Date(r.time).toLocaleString()}>{whenText(r.time)}</time>
                  </span>
                </li>
              ))}
            </ol>
          )}
        </section>
    </SlidePanel>
  );
}

/** The first visit: no apps yet. A few programs from this computer to start from. */
/** Programs that never sign in to anything: system tools, installers, runtimes and readme links. */
const NOT_AN_APP = /\b(tools?|uninstall\w*|readme|help|manual|documentation|control panel|command prompt|powershell|terminal|7-zip|notepad|calculator|paint|setup|installer|updater?|redistributable|runtime|sdk|driver|debugger|console|character map|recovery|disk|defragment\w*|task manager|registry|odbc|services|event viewer|system|windows)\b/i;

/**
 * Apps most likely to need a sign-in first: ones you have a secret for (by name or website), then
 * other programs, with system tools and installers last.
 */
function rankApps(apps: InstalledApp[], secretWords: Set<string>): InstalledApp[] {
  const score = (a: InstalledApp) => {
    const word = a.name.toLowerCase().split(/[^a-z0-9]+/).find((w) => w.length > 2) ?? "";
    return (word && secretWords.has(word) ? 2 : 0) - (NOT_AN_APP.test(a.name) ? 2 : 0);
  };
  return [...apps].map((a, i) => ({ a, i, s: score(a) })).sort((x, y) => y.s - x.s || x.i - y.i).map((x) => x.a);
}

export function AppsEmpty({ verifier, onPick, onBrowse, secrets = [] }: {
  verifier: string;
  onPick: (a: InstalledApp) => void;
  onBrowse: () => void;
  /** Your secrets: an app named like one of them comes first. */
  secrets?: Secret[];
}) {
  const [installed, setInstalled] = useState<InstalledApp[] | null>(null);
  useEffect(() => { api.installedApps().then(setInstalled).catch(() => setInstalled([])); }, []);
  const secretWords = useMemo(() => {
    const words = new Set<string>();
    for (const s of secrets) {
      for (const text of [s.name, s.fields?.url ?? ""]) {
        for (const w of text.toLowerCase().split(/[^a-z0-9]+/)) if (w.length > 2 && !["www", "com", "app", "login"].includes(w)) words.add(w);
      }
    }
    return words;
  }, [secrets]);
  const some = useMemo(() => rankApps(installed ?? [], secretWords).slice(0, 7), [installed, secretWords]);
  return (
    <div className="apps-empty">
      <div className="apps-empty-intro">
        <span className="apps-add-tile big"><Plus size={30} aria-hidden /></span>
        <h2>Your app desktop is empty</h2>
        <p className="muted">
          Add a program that needs your passwords or one-time codes. It shows up here as an icon. Double-click it, and Keylo
          starts it with only the secrets you pick, after you approve with {verifier}.
        </p>
      </div>
      <section className="apps-found" aria-label="Found on this computer">
        <div className="apps-found-head">
          <h3>Found on this computer</h3>
          <span className="muted small-text">Pick one to start</span>
        </div>
        <div className="apps-found-grid">
          {installed === null && <span className="muted small-text apps-found-wait">Looking for your apps…</span>}
          {some.map((a) => <FoundApp key={a.program} a={a} onPick={() => onPick(a)} />)}
          <button type="button" className="apps-found-app" onClick={onBrowse}>
            <span className="apps-browse-tile"><FolderOpen size={22} aria-hidden /></span>
            <span className="apps-found-name">Browse…</span>
          </button>
        </div>
      </section>
      <p className="muted small-text">Or from a terminal: <code className="apps-empty-code">keylo apps add</code></p>
    </div>
  );
}

function FoundApp({ a, onPick }: { a: InstalledApp; onPick: () => void }) {
  const icon = useProgramIcon(a.program);
  return (
    <button type="button" className="apps-found-app" onClick={onPick} title={a.publisher ? `${a.name} · ${a.publisher}` : `${a.name} · ${fileOf(a.program)}`}>
      <AppIconTile name={a.name} icon={icon} size={52} />
      <span className="apps-found-name">{a.name}</span>
    </button>
  );
}
