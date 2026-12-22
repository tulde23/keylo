import { Fragment, useEffect, useState } from "react";
import { AppWindow, Bot, Box, Check, Combine, Eye, Globe, KeyRound, Pencil, RefreshCw, Server, Stethoscope, Timer, Copy, Merge, Trash2 } from "lucide-react";
import { api, type CodeBeside, type DoctorGroup, type DoctorReport, type DoctorUser, type MergePreview, type NoWebsite } from "../api";
import type { Run } from "../App";
import InfoTip from "./InfoTip";
import { Modal, useToast } from "./ui";
import "./doctor.css";

const SECTIONS: { id: DoctorGroup["section"]; title: string; chip: string; text: string }[] = [
  { id: "safe", title: "Safe to combine", chip: "Exact matches",
    text: "Same site and username with the same password, or the same value. Combining keeps the value and deletes the extra names." },
  { id: "check", title: "Worth a look", chip: "You choose",
    text: "Likely the same thing, but the passwords differ or one is a link. Check which to keep." },
  { id: "apart", title: "Keep apart", chip: "Not duplicates",
    text: "They look alike, but they're different accounts. Clearer names stop them from being mixed up, or written over on import." },
];

function tagOf(g: DoctorGroup): string {
  switch (g.kind) {
    case "same": return g.members.some((m) => m.site) ? "Same login" : "Same value";
    case "newer": return "One is out of date";
    case "linkCopy": return "Copy of a link";
    default: return "Different accounts";
  }
}

function namesOf(g: DoctorGroup): string {
  const n = g.members.map((m) => m.name);
  if (n.length <= 2) return n.join(" and ");
  return `${n[0]} and ${n[1]} + ${n.length - 2} more`;
}

/** How the names in a row relate: the same value, one older than the other, or different accounts. */
function sepOf(g: DoctorGroup): { mark: string; label: string } {
  if (g.section === "apart") return { mark: "≠", label: "is a different account from" };
  if (g.kind === "same") return { mark: "=", label: "has the same value as" };
  return { mark: "≈", label: "is a copy of" };
}

/** Whether a group's secrets are in different folders: a folder often says which app a secret is for,
 *  so the same value in two folders can be meant. */
function acrossFolders(g: DoctorGroup): boolean {
  return new Set(g.members.map((m) => (m.folder ?? "").toLowerCase())).size > 1;
}

/** A row's names as chips, the folder dimmed and the secret's own name bold, so look-alikes stand apart. */
function RowNames({ g }: { g: DoctorGroup }) {
  const shown = g.members.slice(0, 3);
  const extra = g.members.length - shown.length;
  const sep = sepOf(g);
  return (
    <span className="doctor-names">
      <span className="sr-only">{namesOf(g)}</span>
      {shown.map((m, i) => {
        const cut = m.name.lastIndexOf("/");
        return (
          <Fragment key={m.name}>
            {i > 0 && <span className={`doctor-sep ${g.section}`} title={sep.label} aria-hidden>{sep.mark}</span>}
            <span className="doctor-name" title={m.name} aria-hidden>
              {cut >= 0 && <span className="doctor-name-folder">{m.name.slice(0, cut + 1)}</span>}
              <span className="doctor-name-leaf">{m.name.slice(cut + 1)}</span>
            </span>
          </Fragment>
        );
      })}
      {extra > 0 && <span className="doctor-more" aria-hidden>+{extra} more</span>}
    </span>
  );
}

function ago(iso: string, now: number): string {
  const mins = Math.max(0, Math.round((now - new Date(iso).getTime()) / 60_000));
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins} min ago`;
  const hours = Math.round(mins / 60);
  return hours < 24 ? `${hours} h ago` : new Date(iso).toLocaleDateString();
}

/**
 * Security → Doctor: duplicates and stale copies. Keylo matches secrets by what they are (site and
 * username, or the value), never by name alone. The scan compares every value, so it runs when asked.
 */
export default function DoctorTab({ run, report, scanning, onScan, onReport, onOpenSecret }: {
  run: Run;
  report: DoctorReport | null;
  scanning: boolean;
  onScan: () => void;
  onReport: (r: DoctorReport) => void;
  onOpenSecret: (name: string) => void;
}) {
  const toast = useToast();
  const [open, setOpen] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [reviewing, setReviewing] = useState(false);
  const [now, setNow] = useState(Date.now());
  // 2FA codes beside passwords are only a problem when your profile says to keep them apart
  // (Security profile → "2FA codes in logins"); otherwise Passwords suggests adding them here.
  const [codesApart, setCodesApart] = useState(false);
  useEffect(() => { api.securityProfile().then((p) => setCodesApart(p.current.keepCodesSeparate)).catch(() => {}); }, []);
  useEffect(() => {
    const t = window.setInterval(() => setNow(Date.now()), 30_000);
    return () => window.clearInterval(t);
  }, []);

  const groups = report?.groups ?? [];
  const count = (s: DoctorGroup["section"]) => groups.filter((g) => g.section === s).length;
  const stat = { safe: count("safe"), check: count("check"), apart: count("apart") };
  const dupes = groups.filter((g) => g.section !== "apart");
  const extra = dupes.reduce((t, g) => t + g.members.length - 1, 0);
  const headline = extra
    ? `${extra} secret${extra === 1 ? "" : "s"} could go: ${dupes.reduce((t, g) => t + g.members.length, 0)} become ${dupes.length}`
    : "No duplicates left";
  const selected = groups.find((g) => g.id === open) ?? null;

  // Done with a group: drop it here at once, then check again quietly.
  const finish = (ids: string[], message: string) => {
    if (report) onReport({ ...report, groups: report.groups.filter((g) => !ids.includes(g.id)) });
    setOpen(null);
    toast(message);
    api.doctorScan().then(onReport).catch(() => {});
  };

  const combine = async (g: DoctorGroup, keeper: string, choices: Record<string, string> = {}) => {
    setBusy(true);
    try {
      const others = g.members.map((m) => m.name).filter((n) => n !== keeper);
      const r = await run(() => api.doctorMerge(keeper, others, choices));
      if (r) {
        const extraNote = r.keptInHistory ? ` The other password is in its history.` : "";
        finish([g.id], `Combined into ${r.keeper}.${extraNote}`);
      }
    } finally {
      setBusy(false);
    }
  };

  // Only the groups ticked in the review, each into its suggested secret.
  const combineSafe = async (safe: DoctorGroup[]) => {
    setBusy(true);
    const done: string[] = [];
    try {
      for (const g of safe) {
        const others = g.members.map((m) => m.name).filter((n) => n !== g.keeper);
        const r = await run(() => api.doctorMerge(g.keeper, others));
        if (!r) break;
        done.push(g.id);
      }
    } finally {
      setBusy(false);
    }
    if (done.length) {
      setReviewing(false);
      const count = done.length < safe.length ? `${done.length} of ${safe.length} groups` : `${done.length} group${done.length === 1 ? "" : "s"}`;
      finish(done, `Combined ${count}. Their rules moved with them.`);
    }
  };

  const dismiss = async (g: DoctorGroup) => {
    setBusy(true);
    try {
      const ok = await run(() => api.doctorDismiss(g.members.map((m) => m.name)).then(() => true));
      if (ok) {
        finish([g.id], g.section === "apart" ? "Marked as different accounts." : "Marked as not duplicates. Keylo won't suggest them again.");
      }
    } finally {
      setBusy(false);
    }
  };

  // One secret renamed from the dialog: its rules follow it. The dialog stays on the group if the
  // secrets still match after the new name, else it closes.
  const renameOne = async (from: string, to: string) => {
    setBusy(true);
    try {
      const r = await run(() => api.doctorRename([[from, to]]));
      if (!r) return false;
      const fresh = await api.doctorScan().catch(() => null);
      if (fresh) {
        onReport(fresh);
        setOpen(fresh.groups.find((x) => x.members.some((m) => m.name === to))?.id ?? null);
      }
      toast(`Renamed to ${to}.`);
      return true;
    } finally {
      setBusy(false);
    }
  };

  const rename = async (g: DoctorGroup) => {
    setBusy(true);
    try {
      const r = await run(() => api.doctorRename(g.renames.map((x) => [x.from, x.to] as [string, string])));
      if (r) finish([g.id], r.length === 1 ? `Renamed to ${r[0][1]}.` : `Renamed ${r.length} secrets.`);
    } finally {
      setBusy(false);
    }
  };

  return (
    <main className="page wide security-page doctor-page">
      <div className="card-header security-head">
        <div>
          <h1 className="page-title"><Stethoscope size={22} /> Doctor <InfoTip topic="security.doctor" /></h1>
          <p className="muted">
            Finds secrets saved more than once, and look-alikes that are different accounts. Keylo compares sites,
            usernames and values, never just names.
          </p>
        </div>
        <button className="button" disabled={scanning || busy} onClick={onScan}>
          <RefreshCw size={16} /> {scanning ? "Checking…" : report ? "Check again" : "Check for duplicates"}
        </button>
      </div>

      {!report ? (
        <p className="muted">Keylo asks you to confirm it's you first, because the check compares every value.</p>
      ) : (
        <>
          <section className="card doctor-summary" aria-label="Summary">
            <div className="doctor-summary-text">
              <small className="muted">Doctor · checked {ago(report.checkedAt, now)} · {report.checked === 1 ? "1 secret" : `${report.checked} secrets`}</small>
              <h2>{headline}</h2>
              <p className="muted small-text">
                Combining keeps the older passwords in the one you keep, and moves the agent, app and sync rules over.
              </p>
            </div>
            <div className="doctor-stats">
              <div className="doctor-stat safe"><strong>{stat.safe}</strong><span>Safe to combine</span></div>
              <div className="doctor-stat check"><strong>{stat.check}</strong><span>Worth a look</span></div>
              <div className="doctor-stat apart"><strong>{stat.apart}</strong><span>Keep apart</span></div>
            </div>
            {stat.safe > 0 && (
              <button className="button primary doctor-combine-all" disabled={busy} onClick={() => setReviewing(true)}>
                <Combine size={16} /> Review the {stat.safe} safe one{stat.safe === 1 ? "" : "s"}
              </button>
            )}
          </section>

          <div className="doctor-split">
          <div className="doctor-scroll">
          {groups.length === 0 && (
            <section className="card doctor-empty"><Check size={18} aria-hidden /> Nothing to tidy up. Each secret is saved once.</section>
          )}

          {SECTIONS.map((s) => {
            const list = groups.filter((g) => g.section === s.id);
            if (!list.length) return null;
            return (
              <section key={s.id} className="doctor-section">
                <div className="doctor-section-head">
                  <h2>{s.title}</h2>
                  <span className={`doctor-chip ${s.id}`}>{s.chip}</span>
                </div>
                <p className="muted small-text">{s.text}</p>
                <ul className="doctor-list">
                  {list.map((g) => (
                    <li key={g.id}>
                      <button className={`doctor-row${open === g.id ? " open" : ""}`} onClick={() => setOpen(g.id)} aria-expanded={open === g.id}>
                        <span className="doctor-count" aria-hidden>{g.members.length}×</span>
                        <span className="doctor-row-text">
                          <RowNames g={g} />
                          <small className="muted">{g.why}</small>
                        </span>
                        <span className={`doctor-chip ${g.section}`}>{tagOf(g)}</span>
                      </button>
                    </li>
                  ))}
                </ul>
              </section>
            );
          })}

          {report.noWebsite.length > 0 && (
            <NoWebsiteSection key={report.checkedAt} list={report.noWebsite} run={run} onOpenSecret={onOpenSecret}
              onDone={(names) => {
                onReport({ ...report, noWebsite: report.noWebsite.filter((n) => !names.includes(n.name)) });
                toast(names.length === 1 ? `Added a website to ${names[0]}.` : `Added websites to ${names.length} logins.`);
              }} />
          )}

          {codesApart && report.codesBeside?.length > 0 && (
            <CodesBesideSection list={report.codesBeside} run={run} onOpenSecret={onOpenSecret}
              onRemoved={(name) => {
                onReport({ ...report, codesBeside: report.codesBeside.filter((c) => c.name !== name) });
                toast(`Removed the 2FA code from ${name}.`);
              }}
              onSetAside={(name) => {
                onReport({ ...report, codesBeside: report.codesBeside.filter((c) => c.name !== name) });
                toast(`${name} is marked Not important.`);
              }} />
          )}

          <p className="muted small-text">
            Also checked when you import: a row that matches a secret you have is never written over without your choice.
            {report.dismissed > 0 && ` ${report.dismissed} group${report.dismissed === 1 ? "" : "s"} you marked as not duplicates ${report.dismissed === 1 ? "is" : "are"} hidden.`}
          </p>
          </div>
          {selected && (
            <GroupPanel key={selected.id} g={selected} busy={busy} onClose={() => setOpen(null)} onOpenSecret={onOpenSecret}
              onCombine={(k, c) => combine(selected, k, c)} onRenameOne={renameOne} onDismiss={() => dismiss(selected)} onRename={() => rename(selected)} />
          )}
          </div>
          {reviewing && (
            <BatchReview groups={groups.filter((g) => g.section === "safe")} busy={busy}
              onClose={() => setReviewing(false)} onCombine={combineSafe} />
          )}
        </>
      )}
    </main>
  );
}

/**
 * The safe groups, listed before any is combined: what each keeps and what it deletes, with a tick
 * per group. Groups across folders start unticked, since a name in another folder may be one an app
 * or script asks for.
 */
function BatchReview({ groups, busy, onClose, onCombine }: {
  groups: DoctorGroup[];
  busy: boolean;
  onClose: () => void;
  onCombine: (groups: DoctorGroup[]) => void;
}) {
  const near = groups.filter((g) => !acrossFolders(g));
  const across = groups.filter(acrossFolders);
  const [ticked, setTicked] = useState(() => new Set(near.map((g) => g.id)));
  const toggle = (id: string) => setTicked((t) => {
    const next = new Set(t);
    if (!next.delete(id)) next.add(id);
    return next;
  });
  const chosen = groups.filter((g) => ticked.has(g.id));
  const gone = chosen.reduce((n, g) => n + g.members.length - 1, 0);
  const list = (items: DoctorGroup[]) => (
    <ul className="doctor-list">
      {items.map((g) => (
        <li key={g.id}>
          <label className="doctor-batch-row">
            <input type="checkbox" checked={ticked.has(g.id)} disabled={busy} onChange={() => toggle(g.id)} />
            <span className="doctor-batch-names">
              <span><b className="doctor-batch-keep">Keep</b> {g.keeper}</span>
              {g.members.filter((m) => m.name !== g.keeper).map((m) => (
                <span key={m.name}><b className="doctor-batch-delete">Delete</b> {m.name}</span>
              ))}
            </span>
          </label>
        </li>
      ))}
    </ul>
  );
  return (
    <Modal icon={Merge} title="Combine the safe ones" onClose={() => !busy && onClose()} wide
      footer={<>
        <button className="button" disabled={busy} onClick={onClose}>Cancel</button>
        <button className="button primary" disabled={busy || !chosen.length} onClick={() => onCombine(chosen)}>
          {busy ? "Combining…" : chosen.length ? `Combine ${chosen.length} and delete ${gone} secret${gone === 1 ? "" : "s"}` : "Combine"}
        </button>
      </>}>
      <div className="doctor-batch">
        <p>
          Each group below holds the same value more than once. Keylo's rules move to the one you keep, but a script that
          asks for a deleted name stops finding it. There's no undo.
        </p>
        {near.length > 0 && (
          <section aria-label="In the same folder">
            <h3>In the same folder</h3>
            {list(near)}
          </section>
        )}
        {across.length > 0 && (
          <section aria-label="In different folders">
            <h3>In different folders</h3>
            <p className="muted small-text">Left out unless you tick them. The same value in two folders is often on purpose, such as one for each app.</p>
            {list(across)}
          </section>
        )}
        <p className="muted small-text">To keep a different one, close this and open the group from the list.</p>
      </div>
    </Modal>
  );
}

/**
 * Important logins (email, money, cloud admin, code hosting…) that keep their 2FA code next to their
 * password: anyone who gets into Keylo has both. Two ways out, best first: a passkey, or moving the
 * code to an authenticator app and removing it here (after it works there, so nobody's locked out).
 */
function CodesBesideSection({ list, run, onOpenSecret, onRemoved, onSetAside }: {
  list: CodeBeside[];
  run: Run;
  onOpenSecret: (name: string) => void;
  onRemoved: (name: string) => void;
  onSetAside: (name: string) => void;
}) {
  const [removing, setRemoving] = useState<CodeBeside | null>(null);
  const [ready, setReady] = useState(false);
  const [busy, setBusy] = useState(false);
  const remove = async (c: CodeBeside) => {
    setBusy(true);
    try {
      const ok = await run(() => api.doctorRemoveCode(c.name).then(() => true));
      if (ok) {
        setRemoving(null);
        onRemoved(c.name);
      }
    } finally {
      setBusy(false);
    }
  };
  const setAside = async (c: CodeBeside) => {
    const ok = await run(() => api.setNotImportant(c.name, true).then(() => true));
    if (ok) onSetAside(c.name);
  };
  return (
    <section className="doctor-section" aria-label="2FA codes next to passwords">
      <div className="doctor-section-head">
        <h2><Timer size={18} aria-hidden /> 2FA codes next to passwords</h2>
        <span className="doctor-chip check">Your choice</span>
      </div>
      <p className="muted small-text">
        These important accounts keep their one-time code in the same login as the password. If someone gets into Keylo,
        they have both. The best fix is a passkey: sign in to the site, add one, and save it in Keylo. Or move the code to
        an authenticator app on your phone, then remove it here. Keeping it is fine too, if the convenience is worth it to you.{" "}
        <button type="button" className="link-button" onClick={() => api.openDocs("one-time-codes")}>Where to keep 2FA codes</button>
      </p>
      <ul className="doctor-list">
        {list.map((c) => (
          <li key={c.name} className="doctor-website-row">
            <KeyRound size={16} aria-hidden />
            <span className="doctor-row-text">
              <button className="link-button doctor-col-name" onClick={() => onOpenSecret(c.name)} title={c.name}>{c.name}</button>
              <small className="muted">{[c.whyLabel, c.site].filter(Boolean).join(" · ")}</small>
            </span>
            <span className="doctor-actions">
              <button className="button small" onClick={() => api.openDocs("browser-extension")} title="How to save a passkey with Keylo">Use a passkey</button>
              <button className="button small" disabled={busy} onClick={() => { setReady(false); setRemoving(c); }}>Remove the code from Keylo</button>
              <button className="button small" disabled={busy} onClick={() => setAside(c)} title="Not important: Keylo stops listing it">Not important</button>
            </span>
          </li>
        ))}
      </ul>
      {removing && (
        <Modal icon={Trash2} danger title={`Remove the 2FA code from ${removing.leaf}?`} onClose={() => setRemoving(null)}
          footer={<>
            <button className="button" onClick={() => setRemoving(null)}>Cancel</button>
            <button className="button danger" disabled={!ready || busy} onClick={() => remove(removing)}>{busy ? "Removing…" : "Remove the code"}</button>
          </>}>
          <p><b>Set up the other app first.</b> Add this account to your authenticator app (scan the site's QR code again, or
            use its setup key), and check that it shows a working code. Once the code is gone from Keylo, Keylo can't make
            codes for {removing.name}.</p>
          <p className="muted small-text">The password, website and everything else stay.</p>
          <label className="switch-row">
            <span className="switch-text"><strong>My authenticator app shows codes for this account</strong></span>
            <input type="checkbox" checked={ready} onChange={(e) => setReady(e.target.checked)} />
          </label>
        </Modal>
      )}
    </section>
  );
}

/**
 * Logins with no website: autofill on the phones and in the browser never offers them. Keylo
 * suggests a website from the name or folder ("Chase" → chase.com); check the ones to add, edit any,
 * and add them all at once.
 */
function NoWebsiteSection({ list, run, onOpenSecret, onDone }: {
  list: NoWebsite[];
  run: Run;
  onOpenSecret: (name: string) => void;
  onDone: (names: string[]) => void;
}) {
  const [urls, setUrls] = useState<Record<string, string>>(() => Object.fromEntries(list.map((n) => [n.name, n.suggestedUrl ?? ""])));
  const [picked, setPicked] = useState<Set<string>>(() => new Set(list.filter((n) => n.suggestedUrl).map((n) => n.name)));
  const [busy, setBusy] = useState(false);
  const chosen = list.filter((n) => picked.has(n.name) && (urls[n.name] ?? "").trim());
  const toggle = (name: string) => setPicked((p) => {
    const next = new Set(p);
    if (next.has(name)) next.delete(name); else next.add(name);
    return next;
  });
  const add = async () => {
    setBusy(true);
    try {
      const done = await run(() => api.doctorAddWebsites(chosen.map((n) => [n.name, urls[n.name].trim()] as [string, string])));
      if (done && done.length) onDone(done);
    } finally {
      setBusy(false);
    }
  };
  return (
    <section className="doctor-section" aria-label="Logins with no website">
      <div className="doctor-section-head">
        <h2><Globe size={18} aria-hidden /> Logins with no website</h2>
        <span className="doctor-chip check">Not offered by autofill</span>
      </div>
      <p className="muted small-text">
        Autofill on your phone and in your browser offers a login only on its website. Keylo suggests one from the
        name or folder. Check the ones to add, change any that are wrong, then add them all at once.
      </p>
      <ul className="doctor-list doctor-websites">
        {list.map((n) => (
          <li key={n.name} className="doctor-website-row">
            <input type="checkbox" aria-label={`Add a website to ${n.name}`} checked={picked.has(n.name)} onChange={() => toggle(n.name)} />
            <span className="doctor-row-text">
              <button className="link-button doctor-col-name" onClick={() => onOpenSecret(n.name)} title={n.name}>{n.name}</button>
              <small className="muted">{[n.username, n.suggestedSite ? `Looks like ${n.suggestedSite}` : "No suggestion: type its website"].filter(Boolean).join(" · ")}</small>
            </span>
            <span className="doctor-website-input">
              <Globe size={14} aria-hidden />
              <input type="url" value={urls[n.name] ?? ""} placeholder="https://example.com" spellCheck={false} aria-label={`Website for ${n.name}`}
                onChange={(e) => {
                  const v = e.target.value;
                  setUrls((u) => ({ ...u, [n.name]: v }));
                  if (v.trim() && !picked.has(n.name)) toggle(n.name);
                }} />
            </span>
          </li>
        ))}
      </ul>
      <div className="doctor-actions">
        <button className="button primary" disabled={busy || chosen.length === 0} onClick={add}>
          <Globe size={16} /> {busy ? "Adding…" : chosen.length === 1 ? "Add 1 website" : `Add ${chosen.length} websites`}
        </button>
      </div>
    </section>
  );
}

function UserIcon({ u }: { u: DoctorUser }) {
  const Icon = u.kind === "app" ? AppWindow : u.kind === "headless" ? Server : u.kind === "sandbox" ? Box : Bot;
  return <span className="doctor-user-icon" aria-hidden><Icon size={15} /></span>;
}

function afterText(u: DoctorUser, keeper: string): string {
  if (u.direct.includes(keeper)) return "Keeps working";
  if (u.direct.length) return u.throughFolder.includes(keeper) ? "Keeps working" : `Moves to ${keeper}`;
  return u.throughFolder.includes(keeper) ? "Keeps working" : `Through a folder: won't reach ${keeper}`;
}

function userText(u: DoctorUser): string {
  const what = u.kind === "app" ? `${u.name} (app)` : u.kind === "headless" ? "The headless vault" : u.kind === "sandbox" ? `Sandbox ${u.name}` : u.name;
  const names = u.direct.length ? u.direct : u.throughFolder;
  return `${what} ${u.direct.length ? "uses" : "can use"} ${names.join(" and ")}`;
}

/**
 * One group side by side: which to keep, whose values win, a preview, then combine. Also opened from
 * the secrets list for secrets the person picked (`picked`): then there's nothing to dismiss or
 * rename, only combine or cancel.
 */
export function GroupPanel({ g, busy, onClose, onOpenSecret, onCombine, onDismiss, onRename, onRenameOne, picked }: {
  g: DoctorGroup;
  busy: boolean;
  onClose: () => void;
  onOpenSecret: (name: string) => void;
  onCombine: (keeper: string, choices: Record<string, string>) => void;
  onDismiss?: () => void;
  onRename?: () => void;
  onRenameOne?: (from: string, to: string) => Promise<boolean>;
  picked?: boolean;
}) {
  const [keeper, setKeeper] = useState(g.keeper);
  // The name being edited in the table's header, and its new text.
  const [editing, setEditing] = useState<string | null>(null);
  const [draft, setDraft] = useState("");
  const saveName = async () => {
    const from = editing;
    const to = draft.trim();
    if (!from || !to || to === from) { setEditing(null); return; }
    if (await onRenameOne?.(from, to)) setEditing(null);
  };
  const [preview, setPreview] = useState<MergePreview | null>(null);
  const [previewing, setPreviewing] = useState(false);
  const [previewError, setPreviewError] = useState("");
  // Per field, whose value the kept secret takes (unset: the kept one's own).
  const [choices, setChoices] = useState<Record<string, string>>({});
  // Look-alikes can still be combined, if they turn out to be one account after all.
  const [asSame, setAsSame] = useState(false);
  const apart = g.section === "apart" && !asSame;
  const others = g.members.filter((m) => m.name !== keeper).map((m) => m.name);
  const otherText = others.length === 1 ? others[0] : `${others.slice(0, -1).join(", ")} and ${others[others.length - 1]}`;
  const valueDiffers = g.rows.some((r) => (r.label === "Password" || r.label === "Value") && r.differs);
  const keeperIsLink = g.members.find((m) => m.name === keeper)?.linked ?? false;
  const plan = apart
    ? [...g.renames.map((r) => `Rename ${r.from} to ${r.to}.`), "Mark them as different, so this check and imports leave them alone."]
    : [
        `Keep ${keeper}. ${otherText} ${others.length === 1 ? "is" : "are"} deleted.`,
        ...(valueDiffers && !keeperIsLink ? [`The older password is kept in ${keeper}'s history.`] : []),
        ...(valueDiffers && keeperIsLink ? ["The saved copy is deleted; the link keeps reading the live value."] : []),
        ...(!keeperIsLink ? ["Fields only the other has (like 2FA codes) are copied over."] : []),
        `Agent, app and sync rules that named ${others.length === 1 ? "it" : "them"} now point to ${keeper}.`,
      ];
  // A preview is for one choice of keeper: picking another clears it.
  useEffect(() => { setChoices({}); }, [keeper]);
  useEffect(() => { setPreview(null); setPreviewError(""); }, [keeper, choices]);
  const chosen = Object.fromEntries(Object.entries(choices).filter(([, from]) => from !== keeper));
  const pick = (field: string, from: string) => setChoices((c) => ({ ...c, [field]: from }));
  const showPreview = async () => {
    setPreviewing(true);
    setPreviewError("");
    try {
      setPreview(await api.doctorMergePreview(keeper, others, chosen));
    } catch (e) {
      setPreviewError(String(e));
    } finally {
      setPreviewing(false);
    }
  };
  const action = apart ? "Rename both" : keeperIsLink && g.kind === "linkCopy" ? "Use the link only" : `Combine into ${keeper}`;

  const body = (
    <>
      <div>
        <div className="apps-info-label">Why Keylo matched them</div>
        <p className="small-text">{g.detail}</p>
      </div>

      <div>
        <div className="apps-info-label">Side by side</div>
        <div className="doctor-compare-wrap">
          <table className="doctor-compare">
            <thead>
              <tr>
                <th scope="col"><span className="sr-only">Field</span></th>
                {g.members.map((m) => (
                  <th key={m.name} scope="col">
                    {editing === m.name ? (
                      <form className="doctor-name-edit" onSubmit={(e) => { e.preventDefault(); void saveName(); }}>
                        <input autoFocus value={draft} disabled={busy} aria-label={`New name for ${m.name}`}
                          onChange={(e) => setDraft(e.target.value)}
                          onKeyDown={(e) => { if (e.key === "Escape") { e.stopPropagation(); setEditing(null); } }} />
                        <button type="submit" className="doctor-use on" disabled={busy}>Save</button>
                        <button type="button" className="doctor-use" onClick={() => setEditing(null)}>Cancel</button>
                      </form>
                    ) : <div className="doctor-name-cell">{apart ? (
                      <button className="link-button doctor-col-name" onClick={() => onOpenSecret(m.name)}>{m.name}</button>
                    ) : (
                      <label className={`doctor-keep${keeper === m.name ? " on" : ""}`}>
                        <input type="radio" name={`keep-${g.id}`} checked={keeper === m.name} onChange={() => setKeeper(m.name)} />
                        <span className="doctor-col-name">{m.name}</span>
                        <small>{keeper === m.name ? "Keep" : "Remove"}</small>
                      </label>
                    )}
                    {!m.linked && onRenameOne && (
                      <button type="button" className="icon-button small doctor-name-pencil" title="Rename" aria-label={`Rename ${m.name}`}
                        disabled={busy} onClick={() => { setEditing(m.name); setDraft(m.name); }}>
                        <Pencil size={13} />
                      </button>
                    )}
                    </div>}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {g.rows.map((r) => (
                <tr key={r.label} className={r.differs ? "differs" : undefined}>
                  <th scope="row">{r.label}</th>
                  {r.values.map((v, i) => {
                    const name = g.members[i]?.name;
                    if (apart || !r.field || !name) return <td key={i}>{v}</td>;
                    const using = (choices[r.field] ?? keeper) === name;
                    return (
                      <td key={i} className={using ? "doctor-using" : undefined}>
                        <span>{v}</span>
                        <button type="button" className={`doctor-use${using ? " on" : ""}`} aria-pressed={using}
                          title={using ? `${keeper} gets this ${r.label.toLowerCase()}` : `Give ${keeper} this ${r.label.toLowerCase()}`}
                          onClick={() => pick(r.field!, name)}>
                          {using ? <><Check size={12} /> Using</> : "Use this"}
                        </button>
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="muted small-text doctor-legend"><span className="doctor-differs-dot" aria-hidden /> Differs · Values stay hidden: Keylo compares them without showing them.{!apart && g.rows.some((r) => r.field) && " Use this picks whose value the one you keep gets; a password it replaces is kept in its earlier passwords."}</p>
      </div>

      <div className={`doctor-plan ${apart ? "apart" : ""}`}>
        <div className="apps-info-label">{apart ? "What Keylo suggests" : "If you combine them"}</div>
        <ul>{plan.map((p) => <li key={p}>{p}</li>)}</ul>
        <div className="doctor-actions">
          <button className="button primary" disabled={busy || (apart && g.renames.length === 0)} onClick={() => (apart ? onRename?.() : onCombine(keeper, chosen))}>
            {busy ? "Working…" : action}
          </button>
          {!apart && (
            <button className="button" disabled={busy || previewing} onClick={() => (preview ? setPreview(null) : showPreview())}>
              <Eye size={15} /> {previewing ? "Working it out…" : preview ? "Hide preview" : "Preview"}
            </button>
          )}
          {g.section === "apart" && (
            <button className="button" disabled={busy} onClick={() => setAsSame(!asSame)}>
              {asSame ? "Back to renaming" : "They're one account: combine"}
            </button>
          )}
          {onDismiss
            ? <button className="button" disabled={busy} onClick={onDismiss}>{apart || asSame ? "Leave as is" : "Not duplicates"}</button>
            : <button className="button" disabled={busy} onClick={onClose}>Cancel</button>}
        </div>
        {previewError && <p className="small-text error-text">{previewError}</p>}
        {preview && <PreviewView p={preview} />}
      </div>

      {g.users.length > 0 && (
        <div>
          <div className="apps-info-label">Who uses them</div>
          <ul className="doctor-users">
            {g.users.map((u) => (
              <li key={`${u.kind}:${u.id}`}>
                <UserIcon u={u} />
                <span className="doctor-user-text">{userText(u)}</span>
                {!apart && <small className={`doctor-after${afterText(u, keeper).startsWith("Through") ? " warn" : ""}`}>{afterText(u, keeper)}</small>}
              </li>
            ))}
          </ul>
        </div>
      )}
    </>
  );
  // A dialog, not the docked panel: several secrets side by side need the room.
  return (
    <Modal icon={Copy} title={namesOf(g)} onClose={onClose} wide>
      <div className="doctor-modal">
        <span className={`doctor-chip ${picked ? "check" : g.section}`}>{picked ? "Chosen by you" : tagOf(g)}</span>
        {body}
      </div>
    </Modal>
  );
}

/** What combining would leave: the kept secret's fields afterwards (secret ones never shown). */
function PreviewView({ p }: { p: MergePreview }) {
  const count = (n: number, one: string) => `${n} ${one}${n === 1 ? "" : "s"}`;
  return (
    <div className="doctor-preview" aria-label="Preview of the result">
      <div className="apps-info-label">{p.keeper} afterwards</div>
      <table className="doctor-preview-table">
        <tbody>
          {p.fields.map((f) => (
            <tr key={f.label} className={f.changed ? "changed" : undefined}>
              <th scope="row">{f.label}</th>
              <td>
                {f.secret ? <span className="muted">Hidden{f.changed ? " · added from the other" : ""}</span>
                  : (f.value ?? "").split("\n").map((line, i) => <div key={i} className={f.label === "Website" ? "mono" : undefined}>{line}</div>)}
              </td>
            </tr>
          ))}
          {p.notes && (
            <tr className={p.copied.includes("Notes") ? "changed" : undefined}>
              <th scope="row">Notes</th>
              <td className="doctor-preview-notes">{p.notes}</td>
            </tr>
          )}
          {p.earlierFrom.length > 0 && (
            <tr className="changed">
              <th scope="row">Earlier passwords</th>
              <td>{count(p.earlierFrom.length, "password")} kept, from {[...new Set(p.earlierFrom)].join(", ")}</td>
            </tr>
          )}
          {p.siteRules.length > 0 && <tr><th scope="row">Site rules</th><td className="mono">{p.siteRules.join(", ")}</td></tr>}
          {p.commandRules.length > 0 && <tr><th scope="row">Command rules</th><td className="mono">{p.commandRules.join(", ")}</td></tr>}
          {p.appOnly && <tr><th scope="row">Access</th><td>Keylo app only</td></tr>}
        </tbody>
      </table>
      <p className="muted small-text"><span className="doctor-differs-dot" aria-hidden /> Changes · Deleted: {p.removed.join(", ")}</p>
      {p.warnings.map((w) => <p key={w} className="small-text warn-text">{w}</p>)}
    </div>
  );
}
