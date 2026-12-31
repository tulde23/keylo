import { useState } from "react";
import { KeyRound } from "lucide-react";
import { api, message } from "../api";
import { Modal } from "./ui";
import { PrintPassphraseButton } from "./PaperExport";

/**
 * The panic button's last step: a new vault key under a new passphrase, then Keylo locks. Opens when
 * you lock during a panic, and right after you unlock if Keylo locked some other way first (the
 * screen locked, the session ran out, Keylo quit). Then it can't be skipped.
 */
export default function RekeyDialog({ required, onDone, onCancel }: {
  /** Keylo locked without it: it has to happen now. */
  required: boolean;
  /** The key was replaced and Keylo locked; what was turned off with the old key. */
  onDone: (helloRemoved: boolean, emergencyCodeRemoved: boolean) => void;
  /** Only when not required: don't lock after all. */
  onCancel: () => void;
}) {
  const [pass, setPass] = useState("");
  const [again, setAgain] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const short = pass.length > 0 && pass.length < 12;
  const mismatch = again.length > 0 && again !== pass;
  const ready = pass.length >= 12 && pass === again && !busy;

  const submit = async () => {
    if (!ready) return;
    setBusy(true);
    setError(null);
    try {
      const r = await api.panicRekey(pass);
      onDone(r.helloRemoved, r.emergencyCodeRemoved);
    } catch (e) {
      setError(message(e));
      setBusy(false);
    }
  };

  return (
    <Modal icon={KeyRound} title="Replace the vault key" onClose={() => !required && !busy && onCancel()}
      footer={<>
        {!required && <button className="button" disabled={busy} onClick={onCancel}>Not now</button>}
        <PrintPassphraseButton passphrase={ready ? pass : ""} label="Print it first" />
        <button className="button primary" disabled={!ready} onClick={submit}>
          <KeyRound size={15} /> {busy ? "Replacing…" : "Replace and lock"}
        </button>
      </>}>
      <p>
        Keylo makes a new key for your vault and encrypts every secret again with it. Choose a new
        passphrase: the old one may be what was exposed. A copy of your vault taken before now won't
        open anything you save after.
      </p>
      {required && <p className="muted">Keylo locked before this could happen, so it has to happen now.</p>}
      <label className="field">
        <span>New passphrase</span>
        <input type="password" autoFocus value={pass} onChange={(e) => setPass(e.target.value)} autoComplete="new-password" />
        {short && <small className="field-error">Use at least 12 characters. A few random words work well.</small>}
      </label>
      <label className="field">
        <span>Type it again</span>
        <input type="password" value={again} onChange={(e) => setAgain(e.target.value)} autoComplete="new-password"
          onKeyDown={(e) => e.key === "Enter" && submit()} />
        {mismatch && <small className="field-error">The two don't match.</small>}
      </label>
      <p className="muted">If you forget it, the vault can't be opened. Print it before you replace the key, since Keylo locks right after, and make a new backup once you unlock.</p>
      {error && <p className="field-error">{error}</p>}
    </Modal>
  );
}
