import { useState } from "react";
import { ArchiveRestore, ArrowLeftRight, Check, Eye, EyeOff, FileDown, FileUp, HardDriveDownload, KeyRound, Laptop, LockKeyhole, Printer, Wand2, AlertTriangle, ShieldCheck } from "lucide-react";
import { api, type BackupPreview, type CategorySummary, type ExportFormat, type PasswordExport } from "../api";
import CategoryDropdown from "./CategoryDropdown";
import PasswordImportDialog from "./PasswordImportDialog";
import { PaperExportDialog } from "./PaperExport";
import type { Run } from "../App";
import { Modal, useToast } from "./ui";

/**
 * Password-protected backups of every secret, category, custom type and icon, portable to another
 * PC or Mac. Restoring skips secrets that exist unless you choose to replace them.
 */
export default function BackupSection({ run, verifierName, categories, onRestored, onImported }: {
  run: Run;
  verifierName: string;
  categories: CategorySummary[];
  onRestored: () => void;
  /** A password import finished (the app refreshes, and may offer icons for what it added). */
  onImported?: () => void;
}) {
  const [importing, setImporting] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [backingUp, setBackingUp] = useState<string | null>(null);
  const [restoring, setRestoring] = useState<string | null>(null);
  const [printing, setPrinting] = useState(false);

  const backUp = async () => {
    const path = await run(() => api.pickBackup(true));
    if (path) setBackingUp(path);
  };
  const restore = async () => {
    const path = await run(() => api.pickBackup(false));
    if (path) setRestoring(path);
  };

  return (
    <>
      <section className="card">
        <h2 className="critical-title neutral"><HardDriveDownload size={18} aria-hidden /> Backup</h2>
        <p className="muted">One file with every secret, folder, custom type and icon, locked with a password you choose.</p>
        <div className="action-tiles">
          <button className="action-tile primary" onClick={backUp}>
            <span className="action-tile-icon"><HardDriveDownload size={22} aria-hidden /></span>
            <strong>Back up</strong>
            <small>Save an encrypted copy of everything.</small>
          </button>
          <button className="action-tile" onClick={restore}>
            <span className="action-tile-icon"><ArchiveRestore size={22} aria-hidden /></span>
            <strong>Restore</strong>
            <small>Bring secrets back from a backup file. Nothing is replaced unless you say so.</small>
          </button>
          <button className="action-tile" onClick={() => setPrinting(true)}>
            <span className="action-tile-icon"><Printer size={22} aria-hidden /></span>
            <strong>Print a paper copy</strong>
            <small>Your most important passwords on paper, for a safe. <span className="warn-text">Anyone who reads it can sign in.</span></small>
          </button>
        </div>
        <ul className="fact-row">
          <li><LockKeyhole size={15} aria-hidden /> Encrypted with your password</li>
          <li><Laptop size={15} aria-hidden /> Opens on any PC or Mac with Keylo, unlike your {verifierName}-protected vault</li>
          <li><KeyRound size={15} aria-hidden /> Keep the password somewhere other than Keylo</li>
        </ul>
        {backingUp && <BackupDialog path={backingUp} run={run} onClose={() => setBackingUp(null)} />}
        {printing && <PaperExportDialog run={run} onClose={() => setPrinting(false)} />}
        {restoring && <RestoreDialog path={restoring} run={run} onClose={() => setRestoring(null)} onRestored={onRestored} />}
      </section>

      <section className="card">
        <h2 className="critical-title neutral"><ArrowLeftRight size={18} aria-hidden /> Move from another password manager</h2>
        <p className="muted">Export your logins as a CSV file there, then choose it here. You'll see every login before anything is imported.</p>
        <div className="source-chips" aria-label="Works with">
          {["Chrome", "Edge", "Firefox", "Bitwarden", "1Password", "LastPass", "KeePassXC", "Apple Passwords"].map((s) => (
            <span key={s} className="source-chip"><Check size={12} aria-hidden /> {s}</span>
          ))}
        </div>
        <div className="action-tiles">
          <button className="action-tile primary" onClick={() => setImporting(true)}>
            <span className="action-tile-icon"><FileUp size={22} aria-hidden /></span>
            <strong>Import passwords</strong>
            <small>From a CSV file another password manager exported.</small>
          </button>
          <button className="action-tile" onClick={() => setExporting(true)}>
            <span className="action-tile-icon"><FileDown size={22} aria-hidden /></span>
            <strong>Export passwords</strong>
            <small>To a CSV another password manager can import. <span className="warn-text">The file isn't encrypted.</span></small>
          </button>
        </div>
        {importing && <PasswordImportDialog initialPath={null} categories={categories} run={run} onClose={() => setImporting(false)} onImported={onImported ?? onRestored} />}
        {exporting && <PasswordExportDialog categories={categories} run={run} onClose={() => setExporting(false)} />}
      </section>
    </>
  );
}

export function BackupDialog({ path, run, onClose }: { path: string; run: Run; onClose: () => void }) {
  const toast = useToast();
  const [password, setPassword] = useState("");
  const [again, setAgain] = useState("");
  const [busy, setBusy] = useState(false);
  const [show, setShow] = useState(false);
  const short = password.length > 0 && password.length < 10;
  const mismatch = again.length > 0 && again !== password;

  const generate = async () => {
    const p = await run(() => api.generatePassphrase(6));
    if (p) { setPassword(p); setAgain(p); setShow(true); }
  };

  const create = async () => {
    setBusy(true);
    const summary = await run(() => api.createBackup(path, password));
    setBusy(false);
    if (summary) {
      toast(`Backed up ${plural(summary.secrets, "secret")} to ${fileName(summary.path)}.`);
      onClose();
    }
  };

  return (
    <Modal icon={ShieldCheck} title="Back up Keylo" onClose={onClose}
      footer={<>
        <button className="button" onClick={onClose}>Cancel</button>
        <button className="button primary" disabled={busy || password.length < 10 || again !== password} onClick={create}>
          {busy ? "Encrypting…" : "Back up"}
        </button>
      </>}>
      <form className="form" onSubmit={(e) => { e.preventDefault(); if (password.length >= 10 && again === password) create(); }}>
        <p className="mono small-text">{path}</p>
        <label className="form-row">
          <span>Backup password</span>
          <div style={{ display: "flex", gap: 6 }}>
            <input style={{ flex: 1 }} type={show ? "text" : "password"} value={password} onChange={(e) => setPassword(e.target.value)} autoFocus autoComplete="new-password" aria-label="Backup password" />
            <button type="button" className="icon-button" onClick={() => setShow(!show)} title={show ? "Hide" : "Show"} aria-label={show ? "Hide" : "Show"}>{show ? <EyeOff size={16} /> : <Eye size={16} />}</button>
            <button type="button" className="icon-button" onClick={generate} title="Generate a memorable passphrase" aria-label="Generate a memorable passphrase"><Wand2 size={16} /></button>
          </div>
        </label>
        {short && <small className="muted">At least 10 characters; a passphrase of a few words is ideal — or use the wand for a strong, memorable one.</small>}
        <label className="form-row">
          <span>Again</span>
          <input type="password" value={again} onChange={(e) => setAgain(e.target.value)} autoComplete="new-password" aria-label="Confirm backup password" />
        </label>
        {mismatch && <small className="bad">The passwords don't match.</small>}
        <p className="muted small-text">Without this password the backup can't be opened, by you or anyone else.</p>
        <button type="submit" hidden />
      </form>
    </Modal>
  );
}

const EXPORT_FORMATS: { value: ExportFormat; label: string; description: string }[] = [
  {
    value: "bitwarden",
    label: "Bitwarden",
    description: "For Bitwarden, and other apps that can import a Bitwarden CSV. Keeps folders, one-time codes and extra fields; keys and notes become secure notes.",
  },
  {
    value: "browser",
    label: "Browser and others",
    description: "The CSV Chrome exports: for Chrome, Edge, Brave, Firefox, Apple Passwords, KeePassXC and most password managers. Passwords only: keys and notes are left out, and one-time codes and extra fields go in the note.",
  },
  {
    value: "keepass",
    label: "KeePass database",
    description: "An encrypted .kdbx file for KeePassXC, KeePass, KeePassDX and Strongbox, locked with a password you choose. Keeps folders, one-time codes, passkeys, every field and files.",
  },
];

function PasswordExportDialog({ categories, run, onClose }: { categories: CategorySummary[]; run: Run; onClose: () => void }) {
  const toast = useToast();
  const [format, setFormat] = useState<ExportFormat>("bitwarden");
  const [category, setCategory] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<PasswordExport | null>(null);
  // A KeePass database's password.
  const [password, setPassword] = useState("");
  const [again, setAgain] = useState("");
  const [show, setShow] = useState(false);
  const keepass = format === "keepass";
  const short = password.length > 0 && password.length < 10;
  const mismatch = again.length > 0 && again !== password;
  const ready = !keepass || (password.length >= 10 && again === password);

  const generate = async () => {
    const p = await run(() => api.generatePassphrase(6));
    if (p) { setPassword(p); setAgain(p); setShow(true); }
  };

  const save = async () => {
    const path = await run(() => api.pickPasswordExportSave(format));
    if (!path) return;
    setBusy(true);
    const r = await run(() => keepass ? api.exportKeePass(path, password, category || null) : api.exportPasswords(path, format, category || null));
    setBusy(false);
    if (!r) return;
    if (r.skipped.length) setResult(r);
    else {
      toast(keepass
        ? `Exported ${plural(r.exported, "secret")} to ${fileName(r.path)}. It opens with the password you chose.`
        : `Exported ${plural(r.exported, "secret")} to ${fileName(r.path)}. Delete it once it's imported.`);
      onClose();
    }
  };

  if (result) {
    return (
      <Modal icon={FileUp} title="Exported" onClose={onClose} footer={<button className="button primary" onClick={onClose}>Done</button>}>
        <p>Exported {plural(result.exported, "secret")} to <span className="mono small-text">{result.path}</span>.</p>
        <p>Left out:</p>
        <ul className="import-results">{result.skipped.map((s) => <li key={s.name}><strong>{s.name}</strong>: {s.reason}</li>)}</ul>
        {result.format === "KeePass"
          ? <p className="muted small-text">The file is encrypted, and opens with the password you chose. Keylo can't recover that password.</p>
          : <p className="muted small-text">The file holds every exported password in plain text. Delete it once it's imported, and empty the recycle bin.</p>}
      </Modal>
    );
  }

  return (
    <Modal icon={FileUp} title="Export passwords" onClose={onClose} wide
      footer={<>
        <button className="button" onClick={onClose}>Cancel</button>
        <button className="button primary" disabled={busy || !ready} onClick={save}>{busy ? (keepass ? "Encrypting…" : "Exporting…") : "Export…"}</button>
      </>}>
      <div className="form">
        <div className="choice-tiles export-formats" role="radiogroup" aria-label="Format">
          {EXPORT_FORMATS.map((f) => (
            <button key={f.value} type="button" role="radio" aria-checked={format === f.value}
              className={`choice-tile${format === f.value ? " selected" : ""}`} onClick={() => setFormat(f.value)}>
              <span className="choice-tile-top">
                <strong>{f.label}</strong>
                {format === f.value && <Check size={16} aria-hidden />}
              </span>
              <small className="muted">{f.description}</small>
            </button>
          ))}
        </div>
        <div className="form-row">
          <span>Secrets</span>
          <CategoryDropdown value={category} onChange={setCategory} categories={categories} noneLabel="All secrets" allowCreate={false} />
        </div>
        {keepass ? (
          <>
            <label className="form-row">
              <span>Database password</span>
              <div style={{ display: "flex", gap: 6 }}>
                <input style={{ flex: 1 }} type={show ? "text" : "password"} value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" aria-label="Database password" />
                <button type="button" className="icon-button" onClick={() => setShow(!show)} title={show ? "Hide" : "Show"} aria-label={show ? "Hide" : "Show"}>{show ? <EyeOff size={16} /> : <Eye size={16} />}</button>
                <button type="button" className="icon-button" onClick={generate} title="Generate a memorable passphrase" aria-label="Generate a memorable passphrase"><Wand2 size={16} /></button>
              </div>
            </label>
            {short && <small className="muted">At least 10 characters. A few words work well, or use the wand.</small>}
            <label className="form-row">
              <span>Again</span>
              <input type="password" value={again} onChange={(e) => setAgain(e.target.value)} autoComplete="new-password" aria-label="Confirm database password" />
            </label>
            {mismatch && <small className="bad">The passwords don't match.</small>}
            <p className="notice small-text">
              The database is <strong>encrypted</strong> with this password, and opens in any KeePass app. Keylo can't recover
              the password, so keep it somewhere safe. Linked secrets (1Password, AWS) are left out.
            </p>
          </>
        ) : (
          <p className="notice small-text">
            The file holds the passwords in <strong>plain text</strong>, readable by anyone who gets it. Save it somewhere that
            doesn't sync, import it, then delete it. Linked secrets (1Password, AWS) are left out.
          </p>
        )}
      </div>
    </Modal>
  );
}

function RestoreDialog({ path, run, onClose, onRestored }: { path: string; run: Run; onClose: () => void; onRestored: () => void }) {
  const toast = useToast();
  const [password, setPassword] = useState("");
  const [preview, setPreview] = useState<BackupPreview | null>(null);
  const [overwrite, setOverwrite] = useState(false);
  const [busy, setBusy] = useState(false);
  const [errors, setErrors] = useState<string[] | null>(null);

  const close = () => {
    if (preview) api.cancelRestore().catch(() => {});
    onClose();
  };

  const open = async () => {
    setBusy(true);
    const p = await run(() => api.openBackup(path, password));
    setBusy(false);
    setPassword("");
    if (p) setPreview(p);
  };

  const restore = async () => {
    setBusy(true);
    const r = await run(() => api.restoreBackup(overwrite));
    setBusy(false);
    if (!r) return;
    onRestored();
    const parts = [`${r.added} added`];
    if (r.replaced) parts.push(`${r.replaced} replaced`);
    if (r.skipped) parts.push(`${r.skipped} skipped`);
    toast(`Restored: ${parts.join(", ")}.`, r.errors.length > 0);
    if (r.errors.length) setErrors(r.errors);
    else onClose();
  };

  if (errors) {
    return (
      <Modal icon={AlertTriangle} title="Restored, with problems" onClose={onClose} footer={<button className="button primary" onClick={onClose}>Done</button>}>
        <p>These secrets couldn't be restored:</p>
        <ul className="import-results">{errors.map((e) => <li key={e}>{e}</li>)}</ul>
      </Modal>
    );
  }

  if (!preview) {
    return (
      <Modal icon={ArchiveRestore} title="Restore a backup" onClose={close}
        footer={<>
          <button className="button" onClick={close}>Cancel</button>
          <button className="button primary" disabled={busy || !password} onClick={open}>{busy ? "Decrypting…" : "Open"}</button>
        </>}>
        <form className="form" onSubmit={(e) => { e.preventDefault(); if (password) open(); }}>
          <p className="mono small-text">{path}</p>
          <label className="form-row">
            <span>Backup password</span>
            <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoFocus aria-label="Backup password" />
          </label>
          <button type="submit" hidden />
        </form>
      </Modal>
    );
  }

  const fresh = preview.secrets - preview.existing;
  return (
    <Modal icon={ArchiveRestore} title="Restore a backup" onClose={close}
      footer={<>
        <button className="button" onClick={close}>Cancel</button>
        <button className="button primary" disabled={busy || (fresh === 0 && !overwrite)} onClick={restore}>{busy ? "Restoring…" : "Restore"}</button>
      </>}>
      <p>
        Backed up {new Date(preview.createdAt).toLocaleString([], { dateStyle: "medium", timeStyle: "short" })}:{" "}
        {[
          plural(preview.secrets, "secret"),
          preview.categories > 0 && plural(preview.categories, "folder"),
          preview.types > 0 && plural(preview.types, "custom type"),
          preview.icons > 0 && plural(preview.icons, "icon"),
        ].filter(Boolean).join(", ")}.
      </p>
      {preview.existing === 0 ? (
        <p className="muted">None of them are here yet; all {preview.secrets} will be added.</p>
      ) : (
        <>
          <p className="muted">
            {preview.existing === preview.secrets ? "All of them are" : `${preview.existing} of them are`} already here.
            {fresh > 0 && ` ${fresh} will be added.`}
          </p>
          <label className="check">
            <input type="checkbox" checked={overwrite} onChange={(e) => setOverwrite(e.target.checked)} />
            <span>Replace the {preview.existing === 1 ? "one that's" : `${preview.existing} that are`} here with the backup's</span>
          </label>
        </>
      )}
    </Modal>
  );
}

function plural(n: number, one: string, many = `${one}s`) {
  return `${n} ${n === 1 ? one : many}`;
}

function fileName(path: string) {
  return path.split(/[\\/]/).pop() ?? path;
}
