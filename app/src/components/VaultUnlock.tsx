import { useEffect, useRef, useState } from "react";
import { KeyRound, ScanFace, Usb } from "lucide-react";
import { api, message, type AppInfo } from "../api";
import VaultRecovery, { type RecoveryReason } from "./VaultRecovery";

/** Shown when the vault has a master passphrase and isn't open yet: nothing can be read until it is. */
export default function VaultUnlock({ info, onUnlocked }: { info: AppInfo; onUnlocked: () => Promise<void> }) {
  const [passphrase, setPassphrase] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [hello, setHello] = useState(false);
  // Security keys set up for this vault, and whether Keylo asks for the key's PIN (macOS) or Windows does.
  const [keys, setKeys] = useState(0);
  const [asksForPin, setAsksForPin] = useState(false);
  const [keyPin, setKeyPin] = useState<string | null>(null);
  const [keyBusy, setKeyBusy] = useState(false);
  // "Forgot your passphrase?", or an unlock that found the vault itself in trouble: the ways back.
  const [recovery, setRecovery] = useState<RecoveryReason | null>(null);
  const [canSync, setCanSync] = useState(false);
  const field = useRef<HTMLInputElement>(null);
  // After a wrong passphrase, the field is selected so you can type it again straight away.
  // (Not while the security key's PIN field is open: that's the one to retry.)
  useEffect(() => { if (error && keyPin === null) { field.current?.focus(); field.current?.select(); } }, [error]);

  // Offer the biometric unlock (Windows Hello / Touch ID) only when it's set up for this vault.
  useEffect(() => {
    api.vaultHasHello().then(setHello).catch(() => setHello(false));
    api.securityKeySupport().then(async (s) => {
      if (!s.available) return;
      setAsksForPin(s.asksForPin);
      setKeys((await api.vaultSecurityKeys()).length);
    }).catch(() => setKeys(0));
    api.syncStatus().then((s) => setCanSync(!!s)).catch(() => setCanSync(false));
  }, []);

  /** An unlock error that means the vault is missing, damaged or its key is gone opens the recovery screen. */
  const failed = async (err: unknown) => {
    const text = message(err);
    const problem = await api.vaultProblem(text).catch(() => null);
    if (problem) setRecovery(problem);
    else setError(text);
  };

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!passphrase || busy) return;
    setBusy(true);
    setError(null);
    try {
      await api.vaultUnlock(passphrase);
      setPassphrase("");
      await onUnlocked();
    } catch (err) {
      await failed(err);
    } finally {
      setBusy(false);
    }
  };

  const unlockHello = async () => {
    if (busy) return;
    setBusy(true);
    setError(null);
    try {
      await api.vaultUnlockHello();
      await onUnlocked();
    } catch (err) {
      await failed(err);
    } finally {
      setBusy(false);
    }
  };

  /** Unlocks with a security key. Where Keylo asks for the key's PIN, the first press shows the PIN field. */
  const unlockKey = async (e?: React.FormEvent) => {
    e?.preventDefault();
    if (busy) return;
    if (asksForPin && keyPin === null) { setKeyPin(""); setError(null); return; }
    if (asksForPin && !keyPin) return;
    setBusy(true);
    setKeyBusy(true);
    setError(null);
    try {
      await api.vaultUnlockSecurityKey(asksForPin ? keyPin : null);
      setKeyPin(null);
      await onUnlocked();
    } catch (err) {
      await failed(err);
    } finally {
      setBusy(false);
      setKeyBusy(false);
    }
  };

  if (recovery) {
    return <VaultRecovery info={info} reason={recovery} onDone={onUnlocked}
      onBack={recovery.kind === "forgot" ? () => setRecovery(null) : undefined} />;
  }

  return (
    <main className="lock-screen">
      <div className="lock-card">
        <img src="/keylo.svg" alt="" className="lock-logo" />
        <h1>Keylo is locked</h1>
        <p className="muted">Enter your master passphrase to open the vault.</p>
        <form className="form lock-form" onSubmit={submit}>
          <input ref={field} type="password" autoFocus value={passphrase} onChange={(e) => { setPassphrase(e.target.value); if (error) setError(null); }}
            placeholder="Master passphrase" aria-label="Master passphrase" autoComplete="current-password"
            aria-invalid={!!error || undefined} aria-describedby={error ? "unlock-error" : undefined} />
          {error && <p id="unlock-error" className="error-text lock-error" role="alert">{error}</p>}
          <button className="button primary large" type="submit" disabled={busy || !passphrase}>
            <KeyRound size={18} /> {busy ? "Unlocking…" : "Unlock"}
          </button>
        </form>
        {hello && (
          <button className="button large" type="button" onClick={unlockHello} disabled={busy} style={{ marginTop: 10 }}>
            <ScanFace size={18} /> Unlock with {info.verifierName}
          </button>
        )}
        {keys > 0 && (keyPin === null ? (
          <button className="button large" type="button" onClick={() => unlockKey()} disabled={busy} style={{ marginTop: 10 }}>
            <Usb size={18} /> {keyBusy ? "Touch your security key…" : "Use a security key"}
          </button>
        ) : (
          <form className="form lock-form" onSubmit={unlockKey} style={{ marginTop: 10 }}>
            <input type="password" autoFocus value={keyPin} onChange={(e) => { setKeyPin(e.target.value); if (error) setError(null); }}
              placeholder="Security key PIN" aria-label="Security key PIN" autoComplete="off" />
            <p className="muted small-text" style={{ margin: 0 }}>Plug in your key, enter its PIN, then touch the key when it blinks.</p>
            <button className="button large" type="submit" disabled={busy || !keyPin}>
              <Usb size={18} /> {keyBusy ? "Touch your security key…" : "Unlock with security key"}
            </button>
          </form>
        ))}
        <button className="link-button" type="button" style={{ marginTop: 12 }}
          onClick={() => setRecovery({ kind: "forgot", canRestoreFromSync: canSync })}>
          Forgot your passphrase?
        </button>
        <p className="lock-footer">Encrypted on your devices. Only you see your secrets.<br />Keylo {info.version}</p>
      </div>
    </main>
  );
}
