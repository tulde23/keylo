import { useCallback, useEffect, useMemo, useState } from "react";
import { PAGE_PURPOSE } from "./TopBar";
import { AppWindow, Fingerprint, KeyRound, LayoutGrid, List, Plus, Rocket } from "lucide-react";
import { api, type AccessKey, type AppInfo, type AuditRow, type CategorySummary, type ConnectedApp, type InstalledApp, type Secret, type SecretType } from "../api";
import type { Run } from "../App";
import { AppDesktop, AppsEmpty, ICON_SIZES, type IconSize } from "./AppDesktop";
import { AppDetail, AppEditor, AppItem } from "./AppEditor";
import InfoTip from "./InfoTip";
import { useToast } from "./ui";

type View = "desktop" | "list";
const VIEW_KEY = "keylo.appsView";
const SIZE_KEY = "keylo.appsIconSize";

function stored<T extends string>(key: string, allowed: readonly T[], fallback: T): T {
  try {
    const v = localStorage.getItem(key);
    return (allowed as readonly string[]).includes(v ?? "") ? (v as T) : fallback;
  } catch { return fallback; }
}
function store(key: string, value: string) {
  try { localStorage.setItem(key, value); } catch { /* not kept; the default comes back next time */ }
}

type Editor = { existing: ConnectedApp | null; initial?: { name: string; program: string } | null };

/**
 * Apps: programs on this computer that sign in with your secrets (a trading tool that needs a
 * password and a one-time code, say). Keylo starts each one with a key of its own for that run, so
 * it can read only the secrets you picked, while it runs. Shown as a desktop of the programs' own
 * icons (double-click starts one, a dock shows what's running), or as a list beside the selected
 * app's details. "Add an app" opens the one-screen editor.
 */
export default function AppsView(props: {
  info: AppInfo;
  secrets: Secret[];
  types: SecretType[];
  categories: CategorySummary[];
  run: Run;
  version: number;
  /** Opens Activity, filtered to this app. */
  onOpenActivity: (app: string) => void;
}) {
  const { run } = props;
  const toast = useToast();
  const [apps, setApps] = useState<ConnectedApp[] | null>(null);
  const [keys, setKeys] = useState<AccessKey[]>([]);
  const [audit, setAudit] = useState<AuditRow[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [editor, setEditor] = useState<Editor | null>(null);
  const [view, setViewState] = useState<View>(() => stored(VIEW_KEY, ["desktop", "list"] as const, "desktop"));
  const [size, setSizeState] = useState<IconSize>(() => stored(SIZE_KEY, ["small", "medium", "large"] as const, "medium"));
  const setView = (v: View) => { setViewState(v); store(VIEW_KEY, v); };
  const setSize = (s: IconSize) => { setSizeState(s); store(SIZE_KEY, s); };

  const load = useCallback(async () => {
    const [p, k, a] = await Promise.all([api.connectedApps(), api.keys(), api.audit(2000)]);
    setApps(p); setKeys(k); setAudit(a);
  }, []);
  useEffect(() => { run(load); }, [run, load, props.version]);
  // An app runs as its own process and only writes the audit log, so while this page is open pick up
  // "Running" and new uses every few seconds, and reload when Keylo comes back to the front.
  useEffect(() => {
    const quick = () => { if (document.visibilityState === "visible") load().catch(() => {}); };
    const t = setInterval(quick, 4000);
    window.addEventListener("focus", quick);
    return () => { clearInterval(t); window.removeEventListener("focus", quick); };
  }, [load]);

  // An app's uses are logged under its name by its runs' keys, not by a standing key of the same name.
  const standing = useMemo(() => new Set(keys.filter((k) => !k.app).map((k) => k.id)), [keys]);
  const usesOf = useCallback((a: ConnectedApp) => audit.filter((r) => r.key === a.name && !(r.keyId && standing.has(r.keyId))), [audit, standing]);
  // Its whole story, newest first: starts and uses (under its runs' keys), each run's key ending, and
  // the changes you made to it (logged as "Name (id)").
  const activityOf = useCallback((a: ConnectedApp) => {
    const runs = new Set(usesOf(a).filter((r) => r.operation === "launch" && r.keyId).map((r) => r.keyId!));
    const endsWith = (t: string | null, id: string) => !!t && t.endsWith(`(${id})`);
    return audit.filter((r) => (r.key === a.name && !(r.keyId && standing.has(r.keyId)))
      || (r.operation === "key-revoke" && [...runs].some((id) => endsWith(r.target, id)))
      || (r.operation.startsWith("app-") && endsWith(r.target, a.id)));
  }, [audit, standing, usesOf]);

  // Keep a selection that still exists. The list always shows one (the first, else); the desktop
  // only when you pick one, since selecting opens its panel.
  useEffect(() => {
    if (!apps) return;
    if (selected && apps.some((a) => a.id === selected)) return;
    setSelected(view === "list" ? apps[0]?.id ?? null : null);
  }, [apps, selected, view]);

  const current = apps?.find((a) => a.id === selected) ?? null;
  const launch = async (a: ConnectedApp) => {
    const ok = await run(async () => { await api.launchApp(a.id); return true; });
    if (ok) toast(`Starting ${a.name}. Approve it with ${props.info.verifierName}.`);
    setTimeout(() => run(load), 4000);
  };
  const remove = async (a: ConnectedApp) => {
    const problems = await run(() => api.removeApp(a.id));
    if (!problems) return;
    toast(`Removed ${a.name}. It can't use your secrets any more.`);
    if (problems.length) toast(problems.join(" "), true);
    setSelected(null);
    run(load);
  };
  const add = () => setEditor({ existing: null });
  const pick = (a: InstalledApp) => setEditor({ existing: null, initial: { name: a.name, program: a.program } });
  // "Browse…": the file picker first; the editor only opens once a program is chosen.
  const browse = async () => {
    const p = await run(() => api.pickProgram());
    if (!p) return;
    const file = p.split(/[\\/]/).pop() ?? p;
    setEditor({ existing: null, initial: { name: file.replace(/\.(exe|cmd|bat|app)$/i, ""), program: p } });
  };

  return (
    <main className="agents-view apps-view">
      <header className="apps-header">
        <div>
          <h1>Apps <InfoTip topic="apps" /></h1>
          <p className="muted">{PAGE_PURPOSE.apps}. Double-click one to start it.</p>
        </div>
        <div className="apps-header-tools">
          {view === "desktop" && apps !== null && apps.length > 0 && (
            <div className="apps-seg" role="group" aria-label="Icon size">
              {(Object.keys(ICON_SIZES) as IconSize[]).map((s) => (
                <button key={s} type="button" className={size === s ? "on" : ""} aria-pressed={size === s}
                  aria-label={`${s[0].toUpperCase()}${s.slice(1)} icons`} title={`${s[0].toUpperCase()}${s.slice(1)} icons`} onClick={() => setSize(s)}>
                  {s[0].toUpperCase()}
                </button>
              ))}
            </div>
          )}
          <div className="apps-seg" role="group" aria-label="View">
            <button type="button" className={view === "desktop" ? "on" : ""} aria-pressed={view === "desktop"} onClick={() => setView("desktop")}>
              <LayoutGrid size={14} aria-hidden /> Desktop
            </button>
            <button type="button" className={view === "list" ? "on" : ""} aria-pressed={view === "list"} onClick={() => setView("list")}>
              <List size={14} aria-hidden /> List
            </button>
          </div>
          <button className="button primary" onClick={add}><Plus size={15} /> Add an app</button>
        </div>
      </header>

      {view === "desktop" ? (
        apps === null ? <div className="apps-desk" /> : apps.length === 0 ? (
          <div className="apps-desk">
            <AppsEmpty verifier={props.info.verifierName} onPick={pick} onBrowse={browse} secrets={props.secrets} />
          </div>
        ) : (
          <AppDesktop apps={apps} usesOf={usesOf} activityOf={activityOf} onOpenActivity={props.onOpenActivity} secrets={props.secrets} verifier={props.info.verifierName} iconSize={size}
            selected={selected} setSelected={setSelected} covered={!!editor}
            onLaunch={launch} onChange={(a) => setEditor({ existing: a })} onRemove={remove} />
        )
      ) : (
        <div className="sandboxes agents-shell">
          <aside className="sandbox-list security-nav agents-nav" aria-label="Apps">
            {apps !== null && apps.length === 0 && <div className="agents-empty muted small-text">No apps yet.</div>}
            {apps?.map((a) => (
              <AppItem key={a.id} a={a} uses={usesOf(a)} active={a.id === selected} onClick={() => setSelected(a.id)} />
            ))}
          </aside>

          <section className="sandbox-detail">
            {current ? (
              <AppDetail a={current} uses={usesOf(current)} secrets={props.secrets} verifier={props.info.verifierName}
                onLaunch={() => launch(current)}
                onChange={() => setEditor({ existing: current })}
                onRemove={() => remove(current)} />
            ) : apps !== null && (
              <div className="sandbox-pick agents-welcome">
                <span className="agents-welcome-icon"><AppWindow size={26} aria-hidden /></span>
                <h2>Let an app sign in with your secrets</h2>
                <p className="muted">
                  Some programs need your passwords or one-time codes, like a trading tool that signs in for you. Add one here, and
                  Keylo starts it with only the secrets you pick.
                </p>
                <ul className="apps-how">
                  <li><Rocket size={16} aria-hidden /> Start it from Keylo, its shortcut, or <code>keylo launch</code>.</li>
                  <li><Fingerprint size={16} aria-hidden /> You approve each start with {props.info.verifierName}.</li>
                  <li><KeyRound size={16} aria-hidden /> It gets a key for that run only. The key ends when the app closes.</li>
                </ul>
                <button className="button primary" onClick={add}><Plus size={16} /> Add an app</button>
              </div>
            )}
          </section>
        </div>
      )}

      {editor && (
        <AppEditor existing={editor.existing} initial={editor.initial} categories={props.categories}
          secrets={props.secrets} types={props.types} verifier={props.info.verifierName} run={run}
          onClose={() => setEditor(null)}
          onSaved={(id) => { setEditor(null); setSelected(id); run(load); }} />
      )}
    </main>
  );
}
