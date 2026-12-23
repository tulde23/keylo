import { useEffect, useMemo, useState } from "react";
import { AlertTriangle, FileKey, FileUp, FolderTree, KeyRound, LockOpen, FileDown } from "lucide-react";
import { api, type CategorySummary, type ImportChoice, type ImportedLogin, type ImportOrganize, type ImportStatus, type KeePassUnlock, type PasswordImport } from "../api";
import CategoryDropdown from "./CategoryDropdown";
import type { Run } from "../App";
import DropZone, { ChosenFile } from "./DropZone";
import { Modal, useToast } from "./ui";

/** The review tiles: what each kind of row is, and what happens to it by default. */
const KINDS: { id: ImportStatus; label: string; what: string }[] = [
  { id: "new", label: "New", what: "Added" },
  { id: "same", label: "Already have", what: "Skipped, nothing differs" },
  { id: "newer", label: "Different password", what: "Update yours, old one to history" },
  { id: "other", label: "Another account", what: "Added with a clearer name" },
  { id: "dup", label: "Duplicate inside", what: "Combined before import" },
];

const CHOICE_LABEL: Record<ImportChoice, string> = {
  add: "Add",
  skip: "Skip",
  update: "Update mine",
  keep: "Keep mine",
  both: "Keep both",
  merge: "Combine",
};

/**
 * Import another password manager's export (Chrome, Edge, Firefox, Bitwarden, Proton Pass, Dashlane, Enpass, mSecure, RoboForm,
 * AliasVault, 1Password (CSV or 1PUX),
 * LastPass, KeePassXC, Apple Passwords), or a KeePass database itself, opened with its master password
 * or key file first. Keylo checks every row against the vault first, the way
 * Doctor matches (site and username, or the value; never just the name), and you review it: new,
 * already have, a different password, another account with a name you use, or a duplicate inside
 * the export, each with a choice. Nothing of yours is written over without a choice. The review
 * never includes passwords.
 */
export default function PasswordImportDialog({ initialPath, categories, run, onClose, onImported }: {
  initialPath: string | null;
  categories: CategorySummary[];
  run: Run;
  onClose: () => void;
  /** How many were added or updated, and the folder they went into if you chose one. */
  onImported: (count: number, folder: string | null) => void;
}) {
  const toast = useToast();
  const [path, setPath] = useState<string | null>(initialPath);
  const [category, setCategory] = useState("");
  // Off by default, as for files: deleting is your call, made in plain sight beside Import.
  const [deleteFile, setDeleteFile] = useState(false);
  const [plan, setPlan] = useState<PasswordImport | null>(null);
  const [busy, setBusy] = useState(false);
  const [filter, setFilter] = useState<ImportStatus | "all">("all");
  const [picks, setPicks] = useState<Record<number, ImportChoice>>({});
  // Organize logins with no folder into folders by kind of site. null: not chosen yet, which means on
  // unless the export has folders of its own.
  const [organizeOn, setOrganizeOn] = useState<boolean | null>(null);
  const [folderNames, setFolderNames] = useState<Record<string, string>>({});
  const [skipKinds, setSkipKinds] = useState<string[]>([]);
  const [drafts, setDrafts] = useState<Record<string, string>>({});
  // A KeePass database: what it is, and what opens it (kept only while this window is open).
  const [isKeePass, setIsKeePass] = useState(false);
  const [keepass, setKeepass] = useState<KeePassUnlock | null>(null);
  const [kpPassword, setKpPassword] = useState("");
  const [kpKeyFile, setKpKeyFile] = useState<string | null>(null);
  const [kpFailed, setKpFailed] = useState(false);
  const organize: ImportOrganize | undefined = category.trim() ? undefined : { organize: organizeOn ?? true, folderNames, skipKinds };
  const organizeKey = JSON.stringify(organize ?? null);

  useEffect(() => {
    setPicks({}); setOrganizeOn(null); setFolderNames({}); setSkipKinds([]); setDrafts({});
    setIsKeePass(false); setKeepass(null); setKpPassword(""); setKpKeyFile(null); setKpFailed(false);
    if (!path) return;
    let current = true;
    api.passwordExportFormat(path).then((f) => current && setIsKeePass(f === "KeePass")).catch(() => {});
    return () => { current = false; };
  }, [path]);
  useEffect(() => {
    if (!path || (isKeePass && !keepass)) return setPlan(null);
    let current = true;
    run(() => api.passwordImportPlan(path, category.trim() || null, organize, keepass ?? undefined)).then((p) => {
      if (!current) return;
      if (!p) {
        // The wrong master password or key file: ask again.
        if (keepass) { setKeepass(null); setKpPassword(""); setKpFailed(true); }
        return;
      }
      // An export with its own folders: don't organize unless asked.
      if (organizeOn === null && p.hasFolders && organize?.organize) { setOrganizeOn(false); return; }
      setPlan(p);
    });
    return () => { current = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [path, category, organizeKey, run, isKeePass, keepass]);
  const unlock = () => {
    if (!kpPassword && !kpKeyFile) return;
    setKpFailed(false);
    setKeepass({ password: kpPassword || null, keyFile: kpKeyFile });
  };
  const pickKeyFile = async () => {
    const f = await run(() => api.pickKeePassKeyFile());
    if (f) setKpKeyFile(f);
  };
  const organizing = !!organize?.organize && !(organizeOn === null && plan?.hasFolders);
  const renameFolder = (kind: string, suggested: string) => {
    const v = (drafts[kind] ?? "").trim();
    setFolderNames((n) => {
      const next = { ...n };
      if (!v || v === suggested) delete next[kind]; else next[kind] = v;
      return next;
    });
  };

  const pick = async () => {
    const p = await run(() => api.pickPasswordExport());
    if (p) setPath(p);
  };

  const items = plan?.items ?? [];
  const choiceOf = (i: ImportedLogin): ImportChoice => picks[i.id] ?? i.choice;
  const counts = useMemo(() => {
    const c: Record<ImportStatus, number> = { new: 0, same: 0, newer: 0, other: 0, dup: 0 };
    for (const i of items) c[i.status] += 1;
    return c;
  }, [items]);
  const totals = useMemo(() => {
    let adds = 0, updates = 0, skips = 0, combined = 0;
    for (const i of items) {
      const c = picks[i.id] ?? i.choice;
      if (c === "add" || c === "both") adds += 1;
      else if (c === "update") updates += 1;
      else if (c === "merge") combined += 1;
      else skips += 1;
    }
    return { adds, updates, skips, combined };
  }, [items, picks]);
  const writes = totals.adds + totals.updates;
  const shown = filter === "all" ? items : items.filter((i) => i.status === filter);

  const summary = [
    totals.adds && `adds ${totals.adds}`,
    totals.updates && `updates ${totals.updates} (old passwords kept in history)`,
    totals.combined && `combines ${totals.combined} duplicate ${totals.combined === 1 ? "row" : "rows"}`,
    totals.skips && `skips ${totals.skips}`,
  ].filter(Boolean).join(", ");

  const start = async () => {
    if (!path || !plan) return;
    setBusy(true);
    // Every row's choice, so the import does exactly what the review shows.
    const choices: Record<number, ImportChoice> = {};
    for (const i of items) choices[i.id] = choiceOf(i);
    const r = await run(() => api.passwordImport(path, category.trim() || null, choices, deleteFile && !isKeePass, organize, keepass ?? undefined));
    setBusy(false);
    if (r) {
      const added = r.imported - r.updated;
      const parts = [`Added ${added}`, r.updated ? `updated ${r.updated}` : "", r.skipped.length ? `${r.skipped.length} couldn't be imported` : ""].filter(Boolean);
      toast(`${parts.join(", ")}.${deleteFile && !isKeePass && r.imported ? " The export file was deleted." : ""}`);
      onImported(r.imported, category.trim() || null);
      onClose();
    }
  };

  return (
    <Modal icon={FileDown} title={plan ? `Import from ${plan.format}` : "Import from another password manager"} onClose={onClose} wide
      footer={<>
        {plan && <span className="import-summary muted small-text">
          {summary ? `${summary[0].toUpperCase()}${summary.slice(1)}${deleteFile && !isKeePass ? ", then deletes the export file" : ""}.` : "Nothing to import."} Nothing of yours is written over.
        </span>}
        {plan && !isKeePass && (
          <label className="check import-delete" title="The export holds every password in plain text">
            <input type="checkbox" checked={deleteFile} onChange={(e) => setDeleteFile(e.target.checked)} />
            <span>Delete the export file</span>
          </label>
        )}
        <button className="button" onClick={onClose}>Cancel</button>
        {isKeePass && !keepass ? (
          <button className="button primary" disabled={!kpPassword && !kpKeyFile} onClick={unlock}><LockOpen size={15} /> Open</button>
        ) : (
          <button className="button primary" disabled={!plan || busy || writes === 0} onClick={start}>
            {busy ? "Importing…" : "Import"}
          </button>
        )}
      </>}>
      {!plan && !isKeePass && (
        <>
          <p>Export your passwords from the other app, then choose the file.</p>
          <ul className="pm-sources">
            <li><strong>Chrome, Edge, Firefox, Google Password Manager, LastPass, Apple Passwords, mSecure, RoboForm, AliasVault:</strong> export as CSV.</li>
            <li><strong>1Password:</strong> export as <strong>1PUX</strong> to keep your vaults as folders, and your cards and notes as they are.</li>
            <li><strong>Bitwarden:</strong> export as CSV, or as <strong>JSON</strong> (not the encrypted kind) to bring your passkeys too.</li>
            <li><strong>Proton Pass:</strong> export without encryption, and choose the <span className="mono">.zip</span> file. It keeps your vaults, cards and extra fields.</li>
            <li><strong>Dashlane:</strong> export as CSV, and choose the <span className="mono">.zip</span> file it saves.</li>
            <li><strong>Enpass:</strong> export as <strong>JSON</strong>.</li>
            <li><strong>KeePass or KeePassXC:</strong> choose the <span className="mono">.kdbx</span> file itself. No export needed.</li>
          </ul>
          <p className="muted">
            Logins keep their website, username, notes, one-time codes and folders. If the export has no folders, Keylo can
            sort them by kind of site. Everything is tagged with where it came from, like <span className="mono">1password</span>.
          </p>
        </>
      )}
      {path ? (
        <ChosenFile path={path}
          action={<button type="button" className="button small" onClick={pick}><FileUp size={14} /> Choose another…</button>} />
      ) : (
        <DropZone title="Choose the export" hint="CSV, ZIP, JSON, 1PUX, or a KeePass .kdbx file"
          browse={<button type="button" className="button" onClick={pick}><FileUp size={15} /> Browse…</button>} />
      )}

      {isKeePass && !keepass && (
        <form className="form" onSubmit={(e) => { e.preventDefault(); unlock(); }}>
          <p>This is a KeePass database. Open it the way you do in KeePass: with its master password, its key file, or both.</p>
          <p className="muted">Keylo only reads it. The database isn't changed.</p>
          {kpFailed && <p className="warning small-text"><AlertTriangle size={12} /> That didn't open it. Check the master password and key file, then try again.</p>}
          <label className="form-row">
            <span>Master password</span>
            <input type="password" value={kpPassword} onChange={(e) => setKpPassword(e.target.value)} autoFocus autoComplete="off" aria-label="Master password" />
          </label>
          <div className="form-row">
            <span>Key file <span className="muted">(if it has one)</span></span>
            {kpKeyFile ? (
              <ChosenFile path={kpKeyFile} onRemove={() => setKpKeyFile(null)}
                action={<button type="button" className="button small" onClick={pickKeyFile}><FileKey size={14} /> Choose another…</button>} />
            ) : (
              <div><button type="button" className="button" onClick={pickKeyFile}><FileKey size={15} /> Choose…</button></div>
            )}
          </div>
          <button type="submit" hidden />
        </form>
      )}

      {plan && (
        <>
          <p className="muted small-text">
            {items.length === 1 ? "1 item" : `${items.length} items`}. Each was checked against your vault by site, username and value.
            {plan.skipped.length > 0 && ` ${plan.skipped.length} ${plan.skipped.length === 1 ? "row can't" : "rows can't"} be imported.`}
          </p>

          <div className="import-tiles" role="tablist" aria-label="Filter the review">
            <button role="tab" aria-selected={filter === "all"} className={`import-tile${filter === "all" ? " on" : ""}`} onClick={() => setFilter("all")}>
              <span className="import-tile-label">All</span>
              <strong>{items.length}</strong>
              <small className="muted">In this export</small>
            </button>
            {KINDS.map((k) => (
              <button key={k.id} role="tab" aria-selected={filter === k.id} disabled={counts[k.id] === 0}
                className={`import-tile tone-${k.id}${filter === k.id ? " on" : ""}`} onClick={() => setFilter(k.id)}>
                <span className="import-tile-label"><span className="import-dot" aria-hidden />{k.label}</span>
                <strong>{counts[k.id]}</strong>
                <small className="muted">{k.what}</small>
              </button>
            ))}
          </div>

          <ul className="import-review" aria-label="Rows to import">
            {shown.map((i) => {
              const kind = KINDS.find((k) => k.id === i.status)!;
              const current = choiceOf(i);
              return (
                <li key={i.id} className="import-row">
                  <div className="import-row-text">
                    <div className="import-row-title">
                      <strong>{i.name}</strong>
                      {i.username && <span className="muted"> · {i.username}</span>}
                      {i.type !== "login" && <span className="chip chip-soft">{i.type}</span>}
                      {i.hasOneTimeCode && <span className="chip chip-soft" title="Has a one-time code"><KeyRound size={11} /> code</span>}
                    </div>
                    <div className="muted small-text">
                      {i.note || (i.category ? `Goes in ${i.category}.` : "Goes in the top level.")}
                    </div>
                    {i.warnings.map((w) => <div key={w} className="warning small-text"><AlertTriangle size={12} /> {w}</div>)}
                  </div>
                  <span className={`import-tag tone-${i.status}`}>{kind.label}</span>
                  {i.choices.length > 1 && (
                    <div className="seg import-choice" role="radiogroup" aria-label={`What to do with ${i.name}`}>
                      {i.choices.map((c) => (
                        <button key={c} role="radio" aria-checked={current === c} className={`seg-option${current === c ? " on" : ""}`}
                          onClick={() => setPicks((p) => ({ ...p, [i.id]: c }))}>
                          {i.status === "same" && c === "add" ? "Add anyway" : CHOICE_LABEL[c]}
                        </button>
                      ))}
                    </div>
                  )}
                </li>
              );
            })}
          </ul>

          <div className="form-grid">
            <div className="form-row">
              <span>Folder for logins that have none</span>
              <CategoryDropdown value={category} onChange={setCategory} categories={categories} noneLabel="None" />
            </div>
          </div>

          {!category.trim() && (
            <div className="import-organize">
              <label className="check">
                <input type="checkbox" checked={organizing} onChange={(e) => setOrganizeOn(e.target.checked)} />
                <span><FolderTree size={14} /> <b>Organize into folders</b>
                  <span className="muted small-text"> Logins with no folder go in one for their kind of site, like Banking or Email. Sites Keylo doesn't know stay at the top level.{plan.hasFolders ? " This export has folders of its own, which stay as they are." : ""}</span>
                </span>
              </label>
              {organizing && plan.folders.length === 0 && <p className="muted small-text">None of these sites are ones Keylo knows, so nothing gets a new folder.</p>}
              {organizing && plan.folders.length > 0 && (
                <ul className="import-folders" aria-label="Proposed folders">
                  {plan.folders.map((f) => (
                    <li key={f.kind} className={f.included ? "" : "off"}>
                      <input type="checkbox" checked={f.included} aria-label={`Use the ${f.folder} folder`}
                        onChange={(e) => setSkipKinds((k) => (e.target.checked ? k.filter((x) => x !== f.kind) : [...k, f.kind]))} />
                      <input type="text" value={drafts[f.kind] ?? folderNames[f.kind] ?? f.suggested} disabled={!f.included} maxLength={64}
                        aria-label={`Name for the ${f.suggested} folder`}
                        onChange={(e) => setDrafts((d) => ({ ...d, [f.kind]: e.target.value }))}
                        onBlur={() => renameFolder(f.kind, f.suggested)}
                        onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); renameFolder(f.kind, f.suggested); } }} />
                      <span className="muted small-text">
                        {f.count === 1 ? "1 login" : `${f.count} logins`}
                        {f.included ? (f.exists ? ` · into your ${f.folder} folder` : " · new folder") : " · stay at the top level"}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          )}

          {plan.skipped.length > 0 && (
            <details className="small-text">
              <summary>{plan.skipped.length} rows won't be imported</summary>
              <ul>{plan.skipped.map((s) => <li key={`${s.row}:${s.title}`}>Row {s.row}{s.title ? ` (${s.title})` : ""}: {s.reason}</li>)}</ul>
            </details>
          )}

          {!isKeePass && (
            <p className="muted small-text">The export file holds every password in plain text. Delete it once you've checked the import, or tick "Delete the export file" below.</p>
          )}
        </>
      )}
    </Modal>
  );
}
