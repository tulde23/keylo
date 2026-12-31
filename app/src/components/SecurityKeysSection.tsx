import { useEffect, useState } from "react";
import { Plus, Trash2, Usb } from "lucide-react";
import { api, message, type SecurityKeyInfo, type SecurityKeySupport } from "../api";
import type { Run } from "../App";
import { Modal, useToast } from "./ui";

/**
 * Settings → Passphrase & unlock: hardware security keys (a YubiKey or any FIDO2 key) that open the
 * vault instead of typing the passphrase. Each key has its own slot, so a spare can be added. Shown
 * once a master passphrase is set (the keys sit on top of it). Windows 11 22H2+ and macOS.
 */
export default function SecurityKeysSection({ run, platform }: { run: Run; platform: string }) {
  const [support, setSupport] = useState<SecurityKeySupport | null>(null);
  const [keys, setKeys] = useState<SecurityKeyInfo[]>([]);
  const [adding, setAdding] = useState(false);
  const [removing, setRemoving] = useState<SecurityKeyInfo | null>(null);
  const [busy, setBusy] = useState(false);
  const toast = useToast();

  const refresh = () => {
    api.securityKeySupport().then(setSupport).catch(() => setSupport(null));
    api.vaultSecurityKeys().then(setKeys).catch(() => setKeys([]));
  };
  useEffect(() => { refresh(); }, []);

  if (!support) return null;
  const heading = (
    <h3 style={{ display: "flex", alignItems: "center", gap: 6, margin: "0 0 4px" }}>
      <Usb size={16} /> Unlock with a security key
    </h3>
  );
  const box = { marginTop: 18, paddingTop: 18, borderTop: "1px solid var(--border, rgba(128,128,128,0.25))" };
  if (!support.available) {
    // An older Windows: say why, rather than leave people looking for it.
    return platform === "Windows" && support.reason ? <div style={box}>{heading}<p className="muted">{support.reason}</p></div> : null;
  }

  const remove = async (key: SecurityKeyInfo) => {
    setBusy(true);
    const ok = await run(() => api.removeVaultSecurityKey(key.id));
    setBusy(false);
    setRemoving(null);
    if (ok !== undefined) {
      toast(`Removed "${key.name}".`);
      refresh();
    }
  };

  return (
    <div style={box}>
      {heading}
      <p className="muted">
        Plug in a security key, like a YubiKey, and touch it to open the vault instead of typing the passphrase. Your
        passphrase still works and stays your way back in if a key is lost. Add a spare so one lost key doesn't lock you out of this shortcut.
      </p>
      {keys.length > 0 && (
        <ul className="plain-list" style={{ listStyle: "none", padding: 0, margin: "8px 0" }}>
          {keys.map((k) => (
            <li key={k.id} style={{ display: "flex", alignItems: "center", gap: 8, padding: "6px 0" }}>
              <Usb size={15} aria-hidden />
              <span style={{ flex: 1 }}>
                <strong>{k.name}</strong>
                <span className="muted small-text"> · added {new Date(k.created).toLocaleDateString()}</span>
              </span>
              <button className="icon-button" disabled={busy} onClick={() => setRemoving(k)} title={`Remove ${k.name}`} aria-label={`Remove ${k.name}`}>
                <Trash2 size={16} />
              </button>
            </li>
          ))}
        </ul>
      )}
      <div className="form-actions start">
        <button className={`button ${keys.length ? "" : "primary"}`} disabled={busy || keys.length >= 5} onClick={() => setAdding(true)}>
          <Plus size={16} /> {keys.length ? "Add another key…" : "Add a security key…"}
        </button>
      </div>
      {adding && (
        <AddKeyDialog asksForPin={support.asksForPin} platform={platform} suggested={keys.length ? "Spare key" : "Security key"}
          onClose={() => setAdding(false)}
          onAdded={(k) => { setAdding(false); toast(`"${k.name}" now unlocks Keylo.`); refresh(); }} />
      )}
      {removing && (
        <Modal icon={Trash2} danger title="Remove this security key?" onClose={() => !busy && setRemoving(null)}
          footer={<>
            <button className="button" disabled={busy} onClick={() => setRemoving(null)}>Cancel</button>
            <button className="button danger-fill" disabled={busy} onClick={() => remove(removing)}>{busy ? "Removing…" : "Remove"}</button>
          </>}>
          <p>
            "{removing.name}" won't unlock Keylo anymore. Your passphrase{keys.length > 1 ? " and your other keys" : ""} still work.
          </p>
        </Modal>
      )}
    </div>
  );
}

function AddKeyDialog({ asksForPin, platform, suggested, onClose, onAdded }: {
  asksForPin: boolean; platform: string; suggested: string; onClose: () => void; onAdded: (k: SecurityKeyInfo) => void;
}) {
  const [name, setName] = useState(suggested);
  const [pin, setPin] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const ready = name.trim().length > 0 && (!asksForPin || pin.length >= 4) && !busy;

  const add = async () => {
    if (!ready) return;
    setBusy(true);
    setError(null);
    try {
      onAdded(await api.addVaultSecurityKey(name.trim(), asksForPin ? pin : null));
    } catch (e) {
      setError(message(e));
      setBusy(false);
    }
  };

  return (
    <Modal icon={Usb} title="Add a security key" onClose={() => !busy && onClose()}
      footer={<>
        <button className="button" disabled={busy} onClick={onClose}>Cancel</button>
        <button className="button primary" disabled={!ready} onClick={add}>{busy ? "Touch your key…" : "Add key"}</button>
      </>}>
      <form className="form" onSubmit={(e) => { e.preventDefault(); add(); }}>
        <label className="form-row">
          <span>Name</span>
          <input value={name} maxLength={60} autoFocus onChange={(e) => setName(e.target.value)} aria-label="Key name" placeholder="Blue YubiKey" />
        </label>
        {asksForPin && (
          <label className="form-row">
            <span>Key PIN</span>
            <input type="password" value={pin} onChange={(e) => setPin(e.target.value)} aria-label="Security key PIN" autoComplete="off" />
          </label>
        )}
        <ol className="muted small-text" style={{ margin: "4px 0 0", paddingLeft: 18 }}>
          <li>Plug in the key{asksForPin ? " (just this one)" : ""}.</li>
          {asksForPin
            ? <li>Select Add key, then touch the key when it blinks. You'll touch it twice.</li>
            : <li>Select Add key. {platform} asks for the key's PIN and a touch, twice.</li>}
        </ol>
        {asksForPin && <p className="muted small-text">The key needs a PIN. If it doesn't have one yet, set one with its maker's app (such as Yubico Authenticator) first.</p>}
        {error && <p className="error-text" role="alert">{error}</p>}
        <button type="submit" hidden />
      </form>
    </Modal>
  );
}
