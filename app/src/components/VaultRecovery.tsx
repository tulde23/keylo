import { useEffect, useState } from "react";
import { AlertTriangle, ArrowLeft, CloudDownload, FileArchive, FolderOpen, LifeBuoy, PlusCircle } from "lucide-react";
import { api, message, type AppInfo, type VaultProblem } from "../api";
import { EmergencyUnlockForm } from "./EmergencyCode";

/** Why the screen is showing: a problem with the vault, or a forgotten master passphrase. */
export type RecoveryReason = VaultProblem | { kind: "forgot"; canRestoreFromSync: boolean; message?: string; file?: string | null };

const WHAT_HAPPENED: Record<RecoveryReason["kind"], { title: string; body: string }> = {
  missing: {
    title: "Your vault file is gone",
    body: "Keylo had a vault on this computer, but its file is missing or empty now. Keylo didn't make a new one by itself, so nothing on your other devices was touched.",
  },
  damaged: {
    title: "Your vault is damaged",
    body: "Keylo can't open its vault file. The file may be cut short or overwritten. Keylo won't replace it on its own.",
  },
  untrusted: {
    title: "Your vault was changed outside Keylo",
    body: "Something other than Keylo changed the vault file, so Keylo doesn't trust it and won't open it. This can happen when an old copy is put back or the file is edited.",
  },
  keyMissing: {
    title: "The key that opens your vault is gone",
    body: "The vault file is still here, but the key the operating system kept for it no longer works. This happens, for example, when the Windows password is reset from outside your account, or the Keychain item is deleted.",
  },
  forgot: {
    title: "Forgot your passphrase?",
    body: "Without the master passphrase the vault can't be opened, not even by Keylo. You can still get your secrets back from sync or a backup, or start over.",
  },
};

type Step = "choose" | "backup" | "confirm-new" | "emergency" | "done";

/** The way back when the vault is missing, damaged, untrusted or its key is gone (or the passphrase is forgotten). */
export default function VaultRecovery({ info, reason, onDone, onBack }: {
  info: AppInfo;
  reason: RecoveryReason;
  /** Recovered (or started over): re-read the status and go on into the app. */
  onDone: () => Promise<void>;
  /** For "forgot": back to the unlock screen. */
  onBack?: () => void;
}) {
  const [step, setStep] = useState<Step>("choose");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [backupPath, setBackupPath] = useState<string | null>(null);
  const [password, setPassword] = useState("");
  const [result, setResult] = useState<string[]>([]);
  const what = WHAT_HAPPENED[reason.kind];
  // A forgotten passphrase: the vault's emergency code, if it has one, opens it without starting over.
  const [hasCode, setHasCode] = useState(false);
  useEffect(() => {
    if (reason.kind === "forgot") api.emergencyCodeState().then((s) => setHasCode(s.has)).catch(() => setHasCode(false));
  }, [reason.kind]);

  const attempt = async (work: () => Promise<string[]>) => {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      setResult(await work());
      setStep("done");
    } catch (e) {
      setError(message(e));
    } finally {
      setBusy(false);
    }
  };

  const kept = (path: string | null) => (path ? [`Your old vault file was kept as ${path}.`] : []);

  const fromSync = () => attempt(async () => {
    const r = await api.recoverFromSync();
    return [...kept(r.keptAs), r.restored > 0 ? `${r.restored} secrets came back from sync.` : "", r.summary ?? ""].filter(Boolean);
  });

  const pickBackup = async () => {
    setError(null);
    const path = await api.pickBackup(false);
    if (path) { setBackupPath(path); setStep("backup"); }
  };

  const fromBackup = (e: React.FormEvent) => {
    e.preventDefault();
    if (!backupPath || !password) return;
    attempt(async () => {
      const r = await api.recoverFromBackup(backupPath, password);
      setPassword("");
      const lines = [`${r.added + r.replaced} secrets were restored from the backup.`];
      if (r.errors.length) lines.push(`${r.errors.length} couldn't be restored: ${r.errors.join("; ")}`);
      return lines;
    });
  };

  const startNew = () => attempt(async () => {
    const r = await api.startNewVault();
    return [...kept(r.keptAs), "Your new vault is ready. It's empty."];
  });

  const finish = async () => {
    setBusy(true);
    try { await onDone(); } finally { setBusy(false); }
  };

  return (
    <main className="lock-screen">
      <div className="lock-card recovery-card">
        <AlertTriangle size={40} className="recovery-icon" />
        <h1>{step === "done" ? "You're back in" : step === "emergency" ? "Use your emergency code" : what.title}</h1>

        {step === "choose" && (
          <>
            <p className="muted">
              {reason.kind === "forgot" && !reason.canRestoreFromSync
                ? "Without the master passphrase the vault can't be opened, not even by Keylo. You can still get your secrets back from a backup, or start over."
                : what.body}
            </p>
            <p className="muted">Choose a way back. Each one keeps your old vault file aside. Nothing is deleted.</p>
            <div className="recovery-options">
              {hasCode && (
                <button className="button primary large" onClick={() => { setError(null); setStep("emergency"); }} disabled={busy}>
                  <LifeBuoy size={18} /> Use your emergency code
                </button>
              )}
              {reason.canRestoreFromSync && (
                <button className={`button large${hasCode ? "" : " primary"}`} onClick={fromSync} disabled={busy}>
                  <CloudDownload size={18} /> {busy ? "Restoring…" : "Restore from sync"}
                </button>
              )}
              <button className={`button large${reason.canRestoreFromSync || hasCode ? "" : " primary"}`} onClick={pickBackup} disabled={busy}>
                <FileArchive size={18} /> Restore from a backup file
              </button>
              <button className="button large" onClick={() => setStep("confirm-new")} disabled={busy}>
                <PlusCircle size={18} /> Start a new vault
              </button>
            </div>
            {hasCode && (
              <p className="muted small">Your emergency code opens this vault as it is, with nothing to restore. It works once.</p>
            )}
            {reason.canRestoreFromSync && (
              <p className="muted small">Restore from sync makes a new vault and brings back everything from your other devices. It never deletes anything on them.</p>
            )}
            <div className="recovery-links">
              <button className="link-button" onClick={() => api.showVaultFolder().catch((e) => setError(message(e)))}>
                <FolderOpen size={14} /> Show the vault folder
              </button>
              <button className="link-button" onClick={() => api.openDocs("reference/troubleshooting").catch(() => {})}>
                <LifeBuoy size={14} /> Troubleshooting help
              </button>
              {onBack && (
                <button className="link-button" onClick={onBack}>
                  <ArrowLeft size={14} /> Back to unlock
                </button>
              )}
            </div>
          </>
        )}

        {step === "backup" && (
          <form className="form" onSubmit={fromBackup}>
            <p className="muted">Keylo opens the backup first. Only then does it set your old vault file aside and restore everything into a new vault.</p>
            <p className="muted small recovery-path">{backupPath}</p>
            <input type="password" autoFocus value={password} onChange={(e) => setPassword(e.target.value)}
              placeholder="Backup password" aria-label="Backup password" autoComplete="off" />
            <button className="button primary large" type="submit" disabled={busy || !password}>
              <FileArchive size={18} /> {busy ? "Restoring…" : "Restore"}
            </button>
            <button className="button" type="button" onClick={() => { setStep("choose"); setPassword(""); setError(null); }} disabled={busy}>
              Back
            </button>
          </form>
        )}

        {step === "emergency" && (
          <EmergencyUnlockForm onUnlocked={onDone} onBack={() => setStep("choose")} />
        )}

        {step === "confirm-new" && (
          <>
            <p className="muted">Keylo moves your old vault file aside and starts a new, empty vault.</p>
            {reason.canRestoreFromSync ? (
              <p className="muted">This computer syncs, so its next sync brings your secrets back from your other devices. It won't delete anything on them.</p>
            ) : (
              <p className="warning-text">The secrets in the old file won't be in the new vault. You can only get them back from a backup.</p>
            )}
            <div className="recovery-options">
              <button className="button danger-fill large" onClick={startNew} disabled={busy}>
                <PlusCircle size={18} /> {busy ? "Starting…" : "Start a new vault"}
              </button>
              <button className="button large" onClick={() => setStep("choose")} disabled={busy}>Back</button>
            </div>
          </>
        )}

        {step === "done" && (
          <>
            {result.map((line) => <p key={line} className="muted">{line}</p>)}
            <button className="button primary large" onClick={finish} disabled={busy}>Open Keylo</button>
          </>
        )}

        {error && <p className="error-text">{error}</p>}
        {reason.message && step !== "done" && (
          <details className="recovery-details">
            <summary>Details</summary>
            <p>{reason.message}</p>
            {reason.file && <p>{reason.file}</p>}
          </details>
        )}
        <p className="lock-footer">Keylo {info.version}</p>
      </div>
    </main>
  );
}
