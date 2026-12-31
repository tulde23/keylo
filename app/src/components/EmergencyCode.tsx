import { useEffect, useState } from "react";
import { Eye, EyeOff, KeyRound, LifeBuoy, Printer, Trash2, Wand2 } from "lucide-react";
import { api, message, type EmergencyCodeState } from "../api";
import type { Run } from "../App";
import { PrintSheet } from "./PaperExport";
import { Modal, useToast } from "./ui";

/**
 * The emergency code: a printed code that opens the vault when the master passphrase and Windows
 * Hello / Touch ID are both unavailable. Keylo shows it once, when it's made, and keeps no copy. It
 * works once: after an unlock with it, Keylo asks for a new one. Windows and macOS, with a master
 * passphrase.
 */

const madeOn = (iso: string | null) => (iso ? new Date(iso).toLocaleDateString([], { dateStyle: "long" }) : "");

/** The code on paper, for the safe with the paper copy. It leaves the page when this unmounts. */
function EmergencyCodeSheet({ code }: { code: string }) {
  return (
    <PrintSheet title="Keylo emergency code">
      <header className="print-head">
        <h1>Keylo emergency code</h1>
        <p>Made {new Date().toLocaleDateString([], { dateStyle: "long" })}</p>
      </header>
      <section className="print-entry">
        <dl>
          <div><dt>Emergency code</dt><dd className="print-secret print-big">{code}</dd></div>
          <div><dt>Unlocks</dt><dd>The Keylo vault on this computer, signed in to your account, once</dd></div>
          <div><dt>How to use it</dt><dd>On Keylo's unlock screen, choose "Forgot your passphrase?", then "Use your emergency code". Or run: keylo unlock --emergency-code</dd></div>
        </dl>
      </section>
      <p className="print-note">
        Use it if you forget your master passphrase and can't unlock with your fingerprint, face or PIN. It works once:
        Keylo then shows you a new code, and this page is no use anymore. Making a new code, or setting, changing or
        removing the master passphrase, cancels this one too. Keep this page somewhere safe, like a locked safe, away
        from the computer. Shred it when it no longer works.
      </p>
    </PrintSheet>
  );
}

/** "Print it": prints the code and takes it off the page once the print dialog closes. */
function PrintCodeButton({ code, className = "button" }: { code: string; className?: string }) {
  const [printing, setPrinting] = useState(false);
  useEffect(() => {
    if (!printing) return;
    const done = () => setPrinting(false);
    const t = window.setTimeout(() => window.addEventListener("focus", done, { once: true }), 500);
    return () => { window.clearTimeout(t); window.removeEventListener("focus", done); };
  }, [printing]);
  return (
    <>
      <button type="button" className={className} disabled={printing} onClick={() => setPrinting(true)}>
        <Printer size={15} aria-hidden /> Print it
      </button>
      {printing && <EmergencyCodeSheet code={code} />}
    </>
  );
}

/** Shows a new code once, with Print and "I've saved it". */
export function NewCodeDialog({ code, replaced, onDone }: { code: string; replaced: boolean; onDone: () => void }) {
  return (
    <Modal icon={LifeBuoy} title="Your emergency code" onClose={onDone}
      footer={<>
        <PrintCodeButton code={code} />
        <button className="button primary" onClick={onDone}>I've saved it</button>
      </>}>
      <p className="emergency-code mono" aria-label="Your emergency code">{code}</p>
      <p>
        Print it or write it down, and keep it somewhere safe, like a locked safe, away from this computer. Keylo
        shows it only now and keeps no copy.
      </p>
      <p className="muted small-text">
        It opens the vault on this computer once, if you forget your passphrase and can't use your fingerprint, face or
        PIN. Capital letters, spaces and dashes don't matter when you type it.
        {replaced ? " Your old code no longer works: shred that paper." : ""}
      </p>
    </Modal>
  );
}

/** Settings → Passphrase & unlock: the emergency code's state, and making or cancelling one. */
export function EmergencyCodeCard({ run, verifierName, refresh }: { run: Run; verifierName: string; refresh: number }) {
  const toast = useToast();
  const [state, setState] = useState<EmergencyCodeState | null>(null);
  const [busy, setBusy] = useState(false);
  const [shown, setShown] = useState<{ code: string; replaced: boolean } | null>(null);
  const [cancelling, setCancelling] = useState(false);

  const load = () => { api.emergencyCodeState().then(setState).catch(() => setState(null)); };
  useEffect(load, [refresh]);

  if (!state?.supported) return null;

  const make = async () => {
    setBusy(true);
    const code = await run(() => api.newEmergencyCode());
    setBusy(false);
    if (code) { setShown({ code, replaced: state.has }); load(); }
  };
  const cancel = async () => {
    setBusy(true);
    const ok = await run(() => api.cancelEmergencyCode());
    setBusy(false);
    setCancelling(false);
    if (ok !== undefined) { toast("Emergency code cancelled."); load(); }
  };

  return (
    <div style={{ marginTop: 18, paddingTop: 18, borderTop: "1px solid var(--border, rgba(128,128,128,0.25))" }}>
      <h3 style={{ display: "flex", alignItems: "center", gap: 6, margin: "0 0 4px" }}>
        <LifeBuoy size={16} /> Emergency code
        <span className={`posture-chip ${state.has ? "strong" : "consider"}`}>{state.has ? "Ready" : "None"}</span>
      </h3>
      <p className="muted">
        {state.has
          ? `Made ${madeOn(state.made)}. It opens the vault once if you forget your passphrase and can't use ${verifierName}. Only the newest code works.`
          : `A printed code that opens the vault if you forget your passphrase and can't use ${verifierName}. Keylo shows it once, so print it and keep it with your paper copy.`}
      </p>
      <div className="form-actions start">
        <button className={`button ${state.has ? "" : "primary"}`} disabled={busy} onClick={make}>
          <KeyRound size={16} /> {busy ? "Working…" : state.has ? "Make a new code…" : "Make a code…"}
        </button>
        {state.has && (
          <button className="button" disabled={busy} onClick={() => setCancelling(true)}><Trash2 size={16} /> Cancel it…</button>
        )}
      </div>
      {state.has && <p className="muted small-text">A new code cancels this one. So does setting, changing or removing your passphrase.</p>}
      {cancelling && (
        <Modal icon={LifeBuoy} title="Cancel the emergency code?" onClose={() => setCancelling(false)}
          footer={<>
            <button className="button" onClick={() => setCancelling(false)}>Keep it</button>
            <button className="button danger-fill" disabled={busy} onClick={cancel}>Cancel the code</button>
          </>}>
          <p>The printed code stops working. If you forget your passphrase and can't use {verifierName}, only sync or a backup gets your secrets back.</p>
        </Modal>
      )}
      {shown && <NewCodeDialog code={shown.code} replaced={shown.replaced} onDone={() => setShown(null)} />}
    </div>
  );
}

/**
 * The unlock screen's "Use your emergency code" step (from "Forgot your passphrase?"). `onUnlocked`
 * runs once the vault is open; the app then asks for a new code ({@link AfterEmergencyUnlock}).
 */
export function EmergencyUnlockForm({ onUnlocked, onBack }: { onUnlocked: () => Promise<void>; onBack: () => void }) {
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!code.trim() || busy) return;
    setBusy(true);
    setError(null);
    try {
      await api.vaultUnlockEmergency(code);
      setCode("");
      await onUnlocked();
    } catch (err) {
      setError(message(err));
    } finally {
      setBusy(false);
    }
  };
  return (
    <form className="form" onSubmit={submit}>
      <p className="muted">Type the code from your paper. Capital letters, spaces and dashes don't matter.</p>
      <input className="mono" autoFocus value={code} onChange={(e) => { setCode(e.target.value); if (error) setError(null); }}
        placeholder="XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX" aria-label="Emergency code" autoComplete="off" spellCheck={false}
        aria-invalid={!!error || undefined} />
      {error && <p className="error-text" role="alert">{error}</p>}
      <p className="muted small">The code works once. After you're in, Keylo shows you a new one to print.</p>
      <button className="button primary large" type="submit" disabled={busy || !code.trim()}>
        <LifeBuoy size={18} /> {busy ? "Unlocking…" : "Unlock"}
      </button>
      <button className="button" type="button" onClick={onBack} disabled={busy}>Back</button>
    </form>
  );
}

/**
 * Right after an unlock with the emergency code (which that used up): offers a new passphrase, in case
 * the old one was forgotten, then shows a new code. Skipping leaves the vault with no code, and the
 * Security screen says so.
 */
export function AfterEmergencyUnlock({ unlocked, verifierName, run }: { unlocked: boolean; verifierName: string; run: Run }) {
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [step, setStep] = useState<"choose" | "passphrase">("choose");
  const [next, setNext] = useState("");
  const [again, setAgain] = useState("");
  const [show, setShow] = useState(false);
  const [busy, setBusy] = useState(false);
  const [code, setCode] = useState<string | null>(null);

  useEffect(() => {
    if (unlocked) api.emergencyCodeState().then((s) => setOpen(s.replaceNow)).catch(() => {});
  }, [unlocked]);

  if (code) return <NewCodeDialog code={code} replaced={false} onDone={() => { setCode(null); setOpen(false); }} />;
  if (!open) return null;

  const makeCode = async () => {
    setBusy(true);
    const c = await run(() => api.newEmergencyCode());
    setBusy(false);
    if (c) setCode(c);
  };
  const skip = async () => {
    await api.skipEmergencyCode().catch(() => {});
    setOpen(false);
    toast("You have no emergency code now. Make one any time in Settings → Passphrase & unlock.");
  };
  const generate = async () => {
    const p = await run(() => api.generatePassphrase(6));
    if (p) { setNext(p); setAgain(p); setShow(true); }
  };
  const ready = next.length >= 10 && again === next;
  const savePassphrase = async () => {
    if (!ready || busy) return;
    setBusy(true);
    const helloOff = await run(() => api.emergencyNewPassphrase(next));
    if (helloOff === undefined) { setBusy(false); return; }
    toast(helloOff ? `New passphrase set. ${verifierName} unlock is off: turn it on again in Settings.` : "New passphrase set.");
    // The new code wraps the new key, so it's made after the passphrase.
    const c = await run(() => api.newEmergencyCode());
    setBusy(false);
    if (c) setCode(c);
  };

  if (step === "passphrase") {
    return (
      <Modal icon={KeyRound} title="Choose a new passphrase" onClose={() => setStep("choose")}
        footer={<>
          <button className="button" onClick={() => setStep("choose")} disabled={busy}>Back</button>
          <button className="button primary" disabled={!ready || busy} onClick={savePassphrase}>{busy ? "Working…" : "Save and make a new code"}</button>
        </>}>
        <form className="form" onSubmit={(e) => { e.preventDefault(); savePassphrase(); }}>
          <label className="form-row">
            <span>New passphrase</span>
            <div style={{ display: "flex", gap: 6 }}>
              <input style={{ flex: 1 }} type={show ? "text" : "password"} value={next} onChange={(e) => setNext(e.target.value)} autoFocus aria-label="New passphrase" autoComplete="new-password" />
              <button type="button" className="icon-button" onClick={() => setShow(!show)} title={show ? "Hide" : "Show"} aria-label={show ? "Hide" : "Show"}>{show ? <EyeOff size={16} /> : <Eye size={16} />}</button>
              <button type="button" className="icon-button" onClick={generate} title="Generate a memorable passphrase" aria-label="Generate a memorable passphrase"><Wand2 size={16} /></button>
            </div>
          </label>
          {next.length > 0 && next.length < 10 && <small className="muted">At least 10 characters. A few words work well.</small>}
          <label className="form-row">
            <span>Again</span>
            <input type="password" value={again} onChange={(e) => setAgain(e.target.value)} aria-label="Confirm new passphrase" autoComplete="new-password" />
          </label>
          {again.length > 0 && again !== next && <small className="bad">The passphrases don't match.</small>}
          <p className="muted small-text">Write it down too. Then Keylo shows your new emergency code.</p>
          <button type="submit" hidden />
        </form>
      </Modal>
    );
  }

  return (
    <Modal icon={LifeBuoy} title="Make a new emergency code" onClose={skip}
      footer={<>
        <button className="button" onClick={skip} disabled={busy}>Not now</button>
        <button className="button" onClick={() => setStep("passphrase")} disabled={busy}>Choose a new passphrase first…</button>
        <button className="button primary" onClick={makeCode} disabled={busy}>{busy ? "Working…" : "Make a new code"}</button>
      </>}>
      <p>You're in. The code you used works only once, so it doesn't work anymore. Shred that paper.</p>
      <p>Make a new code now and print it, so you have a way back in next time.</p>
      <p className="muted small-text">
        Forgot your passphrase? Choose a new one first, then make the code: changing the passphrase cancels any code
        made before it.
      </p>
    </Modal>
  );
}
