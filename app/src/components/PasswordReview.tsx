// Security → Passwords: the password check's results, arranged so a long list still has a clear first
// step. "Start here" ranks the few fixes that matter most; below it, one tab per kind of issue (or
// one row per login), important accounts first. Reused passwords show as groups, closed until opened.
// "Change" opens the change-password dialog; "Not important" sets a login aside.

import { useEffect, useMemo, useState, type ReactNode } from "react";
import { Check, ChevronDown, KeyRound, RefreshCw, Search, Flag } from "lucide-react";
import InfoTip from "./InfoTip";
import ChangePasswordDialog from "./ChangePasswordDialog";
import { useToast } from "./ui";
import { api, type HealthAccount, type HealthFinding, type HealthReport } from "../api";
import type { Run } from "../App";

type IssueTab = "leaked" | "reused" | "weak" | "codes" | "old" | "agents" | "expiring" | "unused";
type IssueKey = "leaked" | "reused" | "weak" | "codes" | "docs" | "old" | "unlimited";
type Tone = "bad" | "warn" | "soft";
interface Issue { key: IssueKey; label: string; tone: Tone }

const OTHER: HealthAccount = { kind: "other", kindLabel: "Other", weight: 25, important: false, notImportant: false };
/** How much each issue adds to a login's place in the list. */
const SEVERITY: Record<IssueKey, number> = { leaked: 5, reused: 3, weak: 3, codes: 2, docs: 2, old: 1, unlimited: 0.5 };
const PAGE = 10;

const leaf = (name: string) => name.slice(name.lastIndexOf("/") + 1);
const folder = (name: string) => (name.includes("/") ? name.slice(0, name.lastIndexOf("/")) : "");
const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

export default function PasswordReview({ leaks, onLeaks, health, checking, onCheck, onOpenSecret, onHealth, run }: {
  health: HealthReport | null;
  checking: boolean;
  onCheck: () => void;
  onOpenSecret: (name: string) => void;
  onHealth: (r: HealthReport) => void;
  run: Run;
  /** Whether a check also looks for leaked passwords (online; off until turned on). */
  leaks: boolean;
  onLeaks: (on: boolean) => void;
}) {
  const [view, setView] = useState<"issue" | "login">("issue");
  return (
    <main className="page wide security-page pw-review">
      <div className="card-header security-head">
        <div>
          <h1 className="page-title"><KeyRound size={22} /> Passwords <InfoTip topic="security.passwords" /></h1>
          <p className="muted">
            {health
              ? `${plural(health.checked, "password")} checked on this device. ${health.leaksChecked ? "Only part of each password's hash was sent, to look for leaks." : "Nothing was sent anywhere."}`
              : "Checks every saved password for weak, reused and old ones, and which secrets agents can reach. It runs on this device."}
          </p>
        </div>
        <div className="pw-head-actions">
          {health && (
            <div className="segmented pw-view" role="group" aria-label="Show">
              <button className={view === "issue" ? "active" : ""} aria-pressed={view === "issue"} onClick={() => setView("issue")}>By issue</button>
              <button className={view === "login" ? "active" : ""} aria-pressed={view === "login"} onClick={() => setView("login")}>By login</button>
            </div>
          )}
          <button className={`button${health ? "" : " primary"}`} disabled={checking} onClick={onCheck}>
            <RefreshCw size={16} /> {checking ? "Checking…" : health ? "Check again" : "Check passwords"}
          </button>
        </div>
      </div>
      <label className="switch-row card pw-leaks">
        <span className="switch-text">
          <strong>Look for leaked passwords too <InfoTip topic="security.leaks" /></strong>
          <span className="muted small-text">
            Checks known data breaches. Your passwords never leave this device.
            {health && leaks && !health.leaksChecked ? " Choose Check again to look now." : ""}
          </span>
        </span>
        <input type="checkbox" role="switch" className="switch" checked={leaks} disabled={checking} aria-label="Look for leaked passwords too" onChange={(e) => onLeaks(e.target.checked)} />
      </label>
      {health?.leaksError && <p className="update-notice-error" role="alert">Not every password was checked for leaks. {health.leaksError}</p>}
      {!health ? (
        <p className="muted">Keylo asks you to confirm it's you first, because the check reads every password.</p>
      ) : (
        <Results health={health} view={view} onView={setView} onOpenSecret={onOpenSecret} onHealth={onHealth} run={run} />
      )}
    </main>
  );
}

function Results({ health, view, onView, onOpenSecret, onHealth, run }: {
  health: HealthReport;
  view: "issue" | "login";
  onView: (v: "issue" | "login") => void;
  onOpenSecret: (name: string) => void;
  onHealth: (r: HealthReport) => void;
  run: Run;
}) {
  const toast = useToast();
  const [tab, setTab] = useState<IssueTab>(health.leaked.length ? "leaked" : "reused");
  const [openGroup, setOpenGroup] = useState<number | null>(null);
  const [filter, setFilter] = useState("");
  const [showSetAside, setShowSetAside] = useState(false);
  const [changing, setChanging] = useState<string | null>(null);
  const showTab = (t: IssueTab) => { onView("issue"); setTab(t); };
  // One stance on one-time codes, from the profile: keep them in Keylo, or apart (an authenticator app).
  const [codesApart, setCodesApart] = useState(false);
  useEffect(() => { api.securityProfile().then((p) => setCodesApart(p.current.keepCodesSeparate)).catch(() => {}); }, []);
  const codesHint = codesApart
    ? "Where a site offers two-step sign-in, turn it on and keep its codes in an authenticator app, or add a passkey."
    : "Where a site offers two-factor codes, add the setup key so Keylo can show them.";

  const acc = (name: string) => health.accounts?.[name] ?? OTHER;
  const visible = (name: string) => showSetAside || !acc(name).notImportant;
  const matches = (name: string) => !filter.trim() || name.toLowerCase().includes(filter.trim().toLowerCase()) || acc(name).kindLabel.toLowerCase().includes(filter.trim().toLowerCase());
  const byWeight = (a: string, b: string) => acc(b).weight - acc(a).weight || a.localeCompare(b);

  // Every issue of every login, for the by-login view and the "also" tags.
  const issues = useMemo(() => {
    const m = new Map<string, Issue[]>();
    const add = (name: string, i: Issue) => m.set(name, [...(m.get(name) ?? []), i]);
    for (const f of health.leaked) add(f.name, { key: "leaked", label: "Leaked", tone: "bad" });
    for (const g of health.reused) for (const f of g) add(f.name, { key: "reused", label: `Shared with ${plural(g.length - 1, "other login")}`, tone: "bad" });
    for (const f of health.weak) add(f.name, { key: "weak", label: "Weak", tone: "bad" });
    for (const n of health.noCodes) add(n, { key: "codes", label: "No one-time codes", tone: "warn" });
    for (const n of health.reachableDocuments) add(n, { key: "docs", label: "Agents can use it", tone: "warn" });
    for (const f of health.old) add(f.name, { key: "old", label: f.note.replace(/^Last changed/, "Changed"), tone: "soft" });
    for (const n of health.unlimited) add(n, { key: "unlimited", label: "Agents: no limits", tone: "soft" });
    return m;
  }, [health]);

  const setAside = health.accounts ? Object.entries(health.accounts).filter(([, a]) => a.notImportant).length : 0;

  // ---------------------------------------------------------------- actions

  const markNotImportant = async (name: string, notImportant: boolean) => {
    const done = await run(async () => { await api.setNotImportant(name, notImportant); return true; });
    if (!done) return;
    const a = acc(name);
    onHealth({ ...health, accounts: { ...health.accounts, [name]: { ...a, notImportant, important: !notImportant && a.weight >= 60 } } });
    toast(notImportant ? `${leaf(name)} is set aside. Find it under "Show set aside".` : `${leaf(name)} is back in the list.`);
  };

  const appOnly = async (name: string) => {
    const done = await run(() => api.setVisibility(name, "app"));
    if (!done) return;
    onHealth({ ...health, reachableDocuments: health.reachableDocuments.filter((n) => n !== name) });
    toast(`${leaf(name)} is now Keylo app only.`);
  };

  /** A login whose password was changed: off the leaked, weak, old and reused lists. */
  const fixed = (name: string) => {
    const reused = health.reused.map((g) => g.filter((f) => f.name !== name)).filter((g) => g.length > 1);
    if (reused.length !== health.reused.length) setOpenGroup(null); // groups moved up
    onHealth({ ...health, leaked: health.leaked.filter((f) => f.name !== name), weak: health.weak.filter((f) => f.name !== name), old: health.old.filter((f) => f.name !== name), reused });
  };

  const notImportantButton = (name: string) => acc(name).notImportant
    ? <button className="button ghost small" onClick={() => markNotImportant(name, false)}>Put back</button>
    : <button className="button ghost small" onClick={() => markNotImportant(name, true)}>Not important</button>;

  const loginCell = (name: string) => (
    <th scope="row">
      <button className="link-button pw-login" onClick={() => onOpenSecret(name)}>{leaf(name)}</button>
      <span className="muted small-text"> {[folder(name), acc(name).kindLabel].filter(Boolean).join(" · ")}</span>
      {acc(name).notImportant && <span className="pw-tag soft">Set aside</span>}
    </th>
  );

  // ---------------------------------------------------------------- start here

  const groups = health.reused
    .map((g, index) => ({ index, members: [...g].sort((a, b) => byWeight(a.name, b.name)) }))
    .filter((g) => g.members.some((f) => visible(f.name)));

  const starts = useMemo(() => {
    type Start = { score: number; title: string; detail: string; action: string; go: () => void; tone: Tone };
    const out: Start[] = [];
    const weakNames = new Set(health.weak.map((f) => f.name));
    // Leaked first: someone may be trying it now. Important ones by name, then the rest together.
    const leaked = health.leaked.filter((f) => !acc(f.name).notImportant);
    const leakedNow = leaked.filter((f) => acc(f.name).important).sort((a, b) => byWeight(a.name, b.name));
    if (leakedNow.length === 1) out.push({ score: 100000, title: `Leaked password on ${leaf(leakedNow[0].name)}`, detail: `${acc(leakedNow[0].name).kindLabel}. ${leakedNow[0].note}. Change it now.`, action: "Change it", go: () => setChanging(leakedNow[0].name), tone: "bad" });
    else if (leaked.length) out.push({
      score: leakedNow.length ? 100000 : 150,
      title: `${plural(leaked.length, "login")} with a leaked password`,
      detail: leakedNow.length ? `Including ${leakedNow.slice(0, 3).map((f) => leaf(f.name)).join(", ")}. Change the important ones now.` : "None is an important account, but people who break in try leaked passwords first.",
      action: "Show them", go: () => showTab("leaked"), tone: "bad",
    });
    const inGroups = new Set(health.reused.flat().map((f) => f.name));
    health.reused.forEach((g, index) => {
      const important = g.filter((f) => acc(f.name).important).sort((a, b) => byWeight(a.name, b.name));
      if (!important.length) return;
      const weak = g.some((f) => weakNames.has(f.name));
      const named = important.slice(0, 3).map((f) => leaf(f.name)).join(", ");
      out.push({
        score: important.reduce((n, f) => n + acc(f.name).weight, 0) * 3 + g.length,
        title: `${weak ? "One weak password" : "One password"} opens ${g.length} logins`,
        detail: `Including ${named}${important.length > 3 ? ` and ${plural(important.length - 3, "more important login")}` : ""}. `
          + (important.length < g.length ? `Change the ${plural(important.length, "important one")} first; the rest can wait.` : "Give each one its own password."),
        action: `Review ${plural(important.length, "login")}`,
        go: () => { showTab("reused"); setOpenGroup(index); },
        tone: "bad",
      });
    });
    for (const f of health.weak) {
      if (inGroups.has(f.name) || !acc(f.name).important) continue;
      out.push({ score: acc(f.name).weight * 3, title: `Weak password on ${leaf(f.name)}`, detail: `${acc(f.name).kindLabel}. ${f.note}.`, action: "Change it", go: () => setChanging(f.name), tone: "bad" });
    }
    const docs = health.reachableDocuments.filter((n) => !acc(n).notImportant);
    if (docs.length) out.push({ score: 180 * docs.length, title: `${plural(docs.length, "ID document")} agents can use`, detail: "Passports, licenses, cards and bank details are safest set to Keylo app only.", action: "Show them", go: () => showTab("agents"), tone: "warn" });
    const codes = health.noCodes.filter((n) => acc(n).important);
    if (codes.length) out.push({ score: codes.reduce((n, c) => n + acc(c).weight, 0) * 1.5, title: `${plural(codes.length, "important login")} without one-time codes`, detail: codesHint, action: "Show them", go: () => showTab("codes"), tone: "warn" });
    const old = health.old.filter((f) => acc(f.name).important && !inGroups.has(f.name) && !weakNames.has(f.name));
    if (old.length) out.push({ score: old.reduce((n, f) => n + acc(f.name).weight, 0) * 0.5, title: `${plural(old.length, "important password")} not changed in over a year`, detail: "Change the ones that matter most.", action: "Show them", go: () => showTab("old"), tone: "warn" });
    return out.sort((a, b) => b.score - a.score).slice(0, 3);
  }, [health, codesApart]); // eslint-disable-line react-hooks/exhaustive-deps

  // ---------------------------------------------------------------- one tab per issue

  const agents = [...health.reachableDocuments.map((n) => ({ name: n, doc: true })), ...health.unlimited.map((n) => ({ name: n, doc: false }))];
  const tabs: { id: IssueTab; label: string; count: number; tone: Tone; hint: string }[] = [
    ...(health.leaksChecked ? [{ id: "leaked" as const, label: "Leaked", count: health.leaked.filter((f) => visible(f.name)).length, tone: "bad" as const, hint: "In a known data breach, so people who break into accounts try them first. The leak may not be from this site, but the password isn't safe anywhere. Change these first." }] : []),
    { id: "reused", label: "Reused", count: groups.length, tone: "bad", hint: "If one site leaks a password, every login that shares it is exposed. Change the important ones in each group." },
    { id: "weak", label: "Weak", count: health.weak.filter((f) => visible(f.name)).length, tone: "bad", hint: "Easy to guess. Change the important ones; the rest can wait." },
    { id: "codes", label: "No one-time codes", count: health.noCodes.filter(visible).length, tone: "warn", hint: codesHint },
    { id: "old", label: "Old", count: health.old.filter((f) => visible(f.name)).length, tone: "soft", hint: "Not changed in over a year. Change the ones that matter most." },
    { id: "agents", label: "Open to agents", count: agents.filter((a) => visible(a.name)).length, tone: "soft", hint: "ID documents are safest set to Keylo app only. Other secrets here have no limit on where agents can send them or which commands get them: fine for some; for the rest, add a limit." },
    ...(health.expiring.length ? [{ id: "expiring" as const, label: "Expiring tokens", count: health.expiring.filter((f) => visible(f.name)).length, tone: "warn" as const, hint: "Tokens that have expired or will within two weeks. Get a new one from the service and paste it in, or delete the ones you no longer use. Not counted as a problem." }] : []),
    { id: "unused", label: "Not used", count: health.unused.filter((f) => visible(f.name)).length, tone: "soft", hint: "Not used in over a year. Delete the ones you no longer need. Not counted as a problem." },
  ];
  const current = tabs.find((t) => t.id === tab) ?? tabs[0];

  const findingRows = (list: HealthFinding[], action: (f: HealthFinding) => ReactNode) =>
    [...list].filter((f) => visible(f.name) && matches(f.name)).sort((a, b) => byWeight(a.name, b.name)).map((f) => ({
      key: `${f.name}:${f.field}`,
      cells: <>{loginCell(f.name)}<td className="muted">{f.note}</td><td className="pw-actions">{action(f)}{notImportantButton(f.name)}</td></>,
    }));
  const nameRows = (list: string[], why: string, action: (n: string) => ReactNode) =>
    [...list].filter((n) => visible(n) && matches(n)).sort(byWeight).map((n) => ({
      key: n,
      cells: <>{loginCell(n)}<td className="muted">{why}</td><td className="pw-actions">{action(n)}{notImportantButton(n)}</td></>,
    }));
  const change = (f: HealthFinding) => <button className="button primary small" onClick={() => setChanging(f.name)}>Change</button>;
  const open = (label: string) => (n: string) => <button className="button small" onClick={() => onOpenSecret(n)}>{label}</button>;

  const rows = tab === "leaked" ? findingRows(health.leaked, change)
    : tab === "weak" ? findingRows(health.weak, change)
    : tab === "old" ? findingRows(health.old, change)
    : tab === "unused" ? findingRows(health.unused, (f) => open("Open")(f.name))
    : tab === "expiring" ? findingRows(health.expiring, (f) => open("Open")(f.name))
    : tab === "codes" ? nameRows(health.noCodes, "The site offers codes; Keylo has no setup key", open("Add codes"))
    : tab === "agents" ? agents.filter((a) => visible(a.name) && matches(a.name)).sort((a, b) => Number(b.doc) - Number(a.doc) || byWeight(a.name, b.name)).map((a) => ({
        key: a.name,
        cells: <>{loginCell(a.name)}<td className="muted">{a.doc ? "ID document agents can use" : "No limit on where it's sent or which commands get it"}</td>
          <td className="pw-actions">{a.doc ? <button className="button primary small" onClick={() => appOnly(a.name)}>Keylo app only</button> : open("Add a limit")(a.name)}{notImportantButton(a.name)}</td></>,
      }))
    : [];

  return (
    <>
      <section className="card pw-start">
        <div className="pw-start-head">
          <h2><Flag size={18} aria-hidden /> Start here</h2>
          <span className="muted small-text">Ranked by what someone would get into</span>
        </div>
        {starts.length ? (
          <ol className="pw-start-list">
            {starts.map((s, i) => (
              <li key={s.title}>
                <span className={`pw-rank ${s.tone}`}>{i + 1}</span>
                <div className="pw-start-text">
                  <strong>{s.title}</strong>
                  <span className="muted small-text">{s.detail}</span>
                </div>
                <button className={`button${i === 0 ? " primary" : ""}`} onClick={s.go}>{s.action}</button>
              </li>
            ))}
          </ol>
        ) : (
          <p className="muted pw-clear"><Check size={16} /> Nothing urgent on your important accounts. Nice work.</p>
        )}
      </section>

      <section className="card pw-results">
        {view === "issue" && (
          <div className="pw-tabs" role="tablist" aria-label="Issues">
            {tabs.map((t) => (
              <button key={t.id} role="tab" aria-selected={tab === t.id} className={`pw-tab${tab === t.id ? " active" : ""}`} onClick={() => setTab(t.id)}>
                {t.label} <span className={`pw-count ${t.count ? t.tone : "ok"}`}>{t.count || <Check size={12} aria-label="None" />}</span>
              </button>
            ))}
          </div>
        )}
        <div className="pw-toolbar">
          <p className="muted small-text">{view === "issue" ? current.hint : "Each login once, with everything to fix on it. Riskiest first."}</p>
          <label className="pw-filter">
            <Search size={14} aria-hidden />
            <input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Filter by name or kind" aria-label="Filter by name or kind" />
          </label>
        </div>

        {view === "login" ? (
          <ByLogin issues={issues} acc={acc} visible={visible} matches={matches} loginCell={loginCell} notImportantButton={notImportantButton}
            onChange={setChanging} onOpenSecret={onOpenSecret} onAppOnly={appOnly} />
        ) : tab === "reused" ? (
          <div className="pw-groups">
            {groups.filter((g) => g.members.some((f) => matches(f.name))).map((g) => {
              const isOpen = openGroup === g.index;
              const members = g.members.filter((f) => visible(f.name) && (isOpen || matches(f.name)));
              const important = g.members.filter((f) => acc(f.name).important);
              const weak = g.members.some((f) => health.weak.some((w) => w.name === f.name));
              const kinds = [...new Set(important.map((f) => acc(f.name).kindLabel))].slice(0, 3);
              return (
                <div key={g.index} className={`pw-group${isOpen ? " open" : ""}`}>
                  <button className="pw-group-head" aria-expanded={isOpen} onClick={() => setOpenGroup(isOpen ? null : g.index)}>
                    <span className={`pw-strength ${weak ? "bad" : "warn"}`}>{weak ? "Weak" : "Reused"}</span>
                    <span className="pw-group-text">
                      <strong>One password, {g.members.length} logins</strong>
                      <span className="muted small-text">{g.members.slice(0, 5).map((f) => leaf(f.name)).join(", ")}{g.members.length > 5 ? ` and ${g.members.length - 5} more` : ""}</span>
                    </span>
                    <span className="pw-kinds">{kinds.map((k) => <span key={k} className="pw-tag">{k}</span>)}</span>
                    <span className="muted small-text pw-important">{important.length ? `${plural(important.length, "important login")}` : "No important logins"}</span>
                    <ChevronDown size={16} className="pw-chevron" aria-hidden />
                  </button>
                  {isOpen && <GroupTable members={members} issues={issues} loginCell={loginCell} notImportantButton={notImportantButton} onChange={setChanging} />}
                </div>
              );
            })}
            {!groups.length && <p className="muted pw-clear"><Check size={16} /> No reused passwords.</p>}
          </div>
        ) : (
          <Paged key={tab} rows={rows} empty={`Nothing here${filter ? " matches the filter" : ""}.`} head={["Login", "Why", ""]} />
        )}
      </section>

      {setAside > 0 && (
        <p className="muted small-text">
          {plural(setAside, "login")} marked not important. <button className="link-button" onClick={() => setShowSetAside(!showSetAside)}>{showSetAside ? "Hide them" : "Show set aside"}</button>
        </p>
      )}

      {changing && (
        <ChangePasswordDialog
          key={changing}
          name={changing}
          why={(issues.get(changing) ?? []).filter((i) => ["leaked", "reused", "weak", "old"].includes(i.key)).map((i) => i.label).join(" · ")}
          run={run}
          next={nextInGroup(health, changing, acc)}
          onFixed={fixed}
          onClose={() => setChanging(null)}
          onNext={(n) => setChanging(n)}
        />
      )}
    </>
  );
}

/** The next important login that shares `name`'s password (for "Change it next"). */
function nextInGroup(health: HealthReport, name: string, acc: (n: string) => HealthAccount): string[] {
  const g = health.reused.find((g) => g.some((f) => f.name === name));
  if (!g) return [];
  return g.filter((f) => f.name !== name && acc(f.name).important).sort((a, b) => acc(b.name).weight - acc(a.name).weight).map((f) => f.name);
}

function GroupTable({ members, issues, loginCell, notImportantButton, onChange }: {
  members: HealthFinding[];
  issues: Map<string, Issue[]>;
  loginCell: (n: string) => ReactNode;
  notImportantButton: (n: string) => ReactNode;
  onChange: (n: string) => void;
}) {
  const rows = members.map((f) => ({
    key: f.name,
    cells: <>
      {loginCell(f.name)}
      <td>{(issues.get(f.name) ?? []).filter((i) => i.key !== "reused").map((i) => <span key={i.key} className={`pw-tag ${i.tone}`}>{i.label}</span>)}</td>
      <td className="pw-actions"><button className="button primary small" onClick={() => onChange(f.name)}>Change</button>{notImportantButton(f.name)}</td>
    </>,
  }));
  return (
    <div className="pw-group-body">
      <Paged rows={rows} empty="Every login here is set aside." head={["Login", "Also", ""]} note="Important accounts first." />
    </div>
  );
}

function ByLogin({ issues, acc, visible, matches, loginCell, notImportantButton, onChange, onOpenSecret, onAppOnly }: {
  issues: Map<string, Issue[]>;
  acc: (n: string) => HealthAccount;
  visible: (n: string) => boolean;
  matches: (n: string) => boolean;
  loginCell: (n: string) => ReactNode;
  notImportantButton: (n: string) => ReactNode;
  onChange: (n: string) => void;
  onOpenSecret: (n: string) => void;
  onAppOnly: (n: string) => void;
}) {
  const [which, setWhich] = useState<"important" | "everyday">("important");
  const all = [...issues.entries()].filter(([n]) => visible(n));
  const important = all.filter(([n]) => acc(n).important);
  const everyday = all.filter(([n]) => !acc(n).important);
  const score = ([n, list]: [string, Issue[]]) => acc(n).weight * list.reduce((s, i) => s + SEVERITY[i.key], 0);
  const shown = (which === "important" ? important : everyday).filter(([n]) => matches(n)).sort((a, b) => score(b) - score(a) || a[0].localeCompare(b[0]));
  const step = (n: string, list: Issue[]) => {
    const has = (k: IssueKey) => list.some((i) => i.key === k);
    if (has("leaked") || has("reused") || has("weak") || has("old")) return <button className="button primary small" onClick={() => onChange(n)}>Change password</button>;
    if (has("docs")) return <button className="button primary small" onClick={() => onAppOnly(n)}>Keylo app only</button>;
    if (has("codes")) return <button className="button small" onClick={() => onOpenSecret(n)}>Add codes</button>;
    return <button className="button small" onClick={() => onOpenSecret(n)}>Add a limit</button>;
  };
  const rows = shown.map(([n, list]) => ({
    key: n,
    cells: <>
      {loginCell(n)}
      <td>{list.map((i) => <span key={i.key} className={`pw-tag ${i.tone}`}>{i.label}</span>)}</td>
      <td className="pw-actions">{step(n, list)}{notImportantButton(n)}</td>
    </>,
  }));
  return (
    <>
      <div className="pw-chips" role="group" aria-label="Which logins">
        <button className={`pw-chip${which === "important" ? " active" : ""}`} aria-pressed={which === "important"} onClick={() => setWhich("important")}>Important ({important.length})</button>
        <button className={`pw-chip${which === "everyday" ? " active" : ""}`} aria-pressed={which === "everyday"} onClick={() => setWhich("everyday")}>Everyday ({everyday.length})</button>
      </div>
      <Paged key={which} rows={rows} empty={which === "important" ? "Nothing to fix on your important accounts." : "Nothing to fix here."} head={["Login", "Issues", ""]} />
    </>
  );
}

/** A table that shows the first rows and a "Show more" button. */
function Paged({ rows, empty, head, note }: { rows: { key: string; cells: ReactNode }[]; empty: string; head: string[]; note?: string }) {
  const [limit, setLimit] = useState(PAGE);
  if (!rows.length) return <p className="muted pw-clear">{empty}</p>;
  const more = rows.length - limit;
  return (
    <>
      <div className="pw-table-wrap">
        <table className="pw-table">
          <thead><tr>{head.map((h, i) => <th key={i} scope="col">{h}</th>)}</tr></thead>
          <tbody>{rows.slice(0, limit).map((r) => <tr key={r.key}>{r.cells}</tr>)}</tbody>
        </table>
      </div>
      {(more > 0 || note) && (
        <div className="pw-more">
          {more > 0 ? <button className="link-button" onClick={() => setLimit(limit + 25)}>Show {Math.min(more, 25)} more of {more}</button> : <span />}
          {note && <span className="muted small-text">{note}</span>}
        </div>
      )}
    </>
  );
}
