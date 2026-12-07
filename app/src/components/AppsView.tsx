import { useCallback, useEffect, useMemo, useState } from "react";
import { AppWindow, Fingerprint, KeyRound, Plus, Rocket } from "lucide-react";
import { api, type AccessKey, type AppInfo, type AuditRow, type CategorySummary, type ConnectedApp, type Secret, type SecretType } from "../api";
import type { Run } from "../App";
import { AppDetail, AppEditor, AppItem } from "./AppEditor";
import InfoTip from "./InfoTip";
import { useToast } from "./ui";

/**
 * Apps: programs on this computer that sign in with your secrets (a trading tool that needs a
 * password and a one-time code, say). Keylo starts each one with a key of its own for that run, so
 * it can read only the secrets you picked, while it runs. A list on the left, the selected app's
 * details on the right, and "Add an app" opens the one-screen editor.
 */
export default function AppsView(props: {
  info: AppInfo;
  secrets: Secret[];
  types: SecretType[];
  categories: CategorySummary[];
  run: Run;
  version: number;
}) {
  const { run } = props;
  const toast = useToast();
  const [apps, setApps] = useState<ConnectedApp[] | null>(null);
  const [keys, setKeys] = useState<AccessKey[]>([]);
  const [audit, setAudit] = useState<AuditRow[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [editor, setEditor] = useState<{ existing: ConnectedApp | null } | null>(null);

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
  const usesOf = (a: ConnectedApp) => audit.filter((r) => r.key === a.name && !(r.keyId && standing.has(r.keyId)));

  // Keep a selection that still exists; else the first app.
  useEffect(() => {
    if (!apps) return;
    if (selected && apps.some((a) => a.id === selected)) return;
    setSelected(apps[0]?.id ?? null);
  }, [apps, selected]);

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

  return (
    <main className="agents-view">
      <div className="sandboxes agents-shell">
        <aside className="sandbox-list security-nav agents-nav" aria-label="Apps">
          <h2 className="security-nav-title"><AppWindow size={18} aria-hidden /> Apps <InfoTip topic="apps" /></h2>
          <button className="sandbox-item agents-add" onClick={() => setEditor({ existing: null })}>
            <span className="agents-row-icon"><Plus size={15} /></span> <span>Add an app</span>
          </button>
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
              <button className="button primary" onClick={() => setEditor({ existing: null })}><Plus size={16} /> Add an app</button>
            </div>
          )}
        </section>
      </div>

      {editor && (
        <AppEditor existing={editor.existing} categories={props.categories} secrets={props.secrets} types={props.types}
          verifier={props.info.verifierName} run={run}
          onClose={() => setEditor(null)}
          onSaved={(id) => { setEditor(null); setSelected(id); run(load); }} />
      )}
    </main>
  );
}
