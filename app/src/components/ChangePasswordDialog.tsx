// The password check's "Change password" dialog. Keylo can't change a password on a website, so this
// walks through it: make a new password, which Keylo saves at once (the old one goes into the login's
// earlier passwords, so neither is lost); open the site's change-password page; then confirm, or put
// the old one back if the site didn't take it.

import { useEffect, useState } from "react";
import { AlertTriangle, Check, Copy, ExternalLink, RefreshCw, KeyRound } from "lucide-react";
import { Modal, useToast } from "./ui";
import { api, type AccountKindInfo } from "../api";
import type { Run } from "../App";

const leaf = (name: string) => name.slice(name.lastIndexOf("/") + 1);

function host(url: string | null): string | null {
  if (!url) return null;
  try {
    return new URL(url).host.replace(/^www\./, "");
  } catch {
    return null;
  }
}

export default function ChangePasswordDialog({ name, why, next, run, onFixed, onClose, onNext }: {
  name: string;
  /** What's wrong with it now ("Weak · Shared with 3 other logins"). */
  why: string;
  /** Other important logins that shared this password, most important first. */
  next: string[];
  run: Run;
  onFixed: (name: string) => void;
  onClose: () => void;
  onNext: (name: string) => void;
}) {
  const toast = useToast();
  const [step, setStep] = useState<1 | 2 | 3 | 4>(1);
  const [length, setLength] = useState(20);
  const [symbols, setSymbols] = useState(true);
  const [password, setPassword] = useState("");
  const [field, setField] = useState("password");
  const [busy, setBusy] = useState(false);
  const [info, setInfo] = useState<AccountKindInfo | null>(null);

  const make = async () => setPassword(await api.generatePassword(length, symbols));
  useEffect(() => { make(); }, [length, symbols]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => { api.accountKind(name).then(setInfo).catch(() => setInfo(null)); }, [name]);

  const page = info?.changeUrl ?? info?.usualChangeUrl ?? null;
  const site = host(page) ?? leaf(name);
  const title = leaf(name);

  const save = async () => {
    setBusy(true);
    try {
      const f = await run(() => api.passwordChangeSave(name, password));
      if (f) {
        setField(f);
        setPassword(""); // Saved: the dialog no longer holds it.
        setStep(2);
      }
    } finally {
      setBusy(false);
    }
  };

  const undo = async () => {
    setBusy(true);
    try {
      const done = await run(async () => { await api.passwordChangeUndo(name); return true; });
      if (done) {
        toast(`Kept the old password for ${title}. The new one is in its earlier passwords.`);
        onClose();
      }
    } finally {
      setBusy(false);
    }
  };

  const close = () => {
    if (step === 2 || step === 3) toast(`The new password for ${title} is saved. The old one is in its earlier passwords.`);
    onClose();
  };

  const copied = (what: string) => (seconds: number | undefined) => seconds !== undefined && toast(`${what} copied. Cleared in ${seconds} seconds.`);

  const footer = step === 1 ? (
    <>
      <button className="button" onClick={close}>Not now</button>
      <button className="button primary" disabled={busy || !password} onClick={save}>{busy ? "Saving…" : "Save and continue"}</button>
    </>
  ) : step === 2 ? (
    <>
      <button className="button ghost" disabled={busy} onClick={undo}>Keep the old password</button>
      <button className="button primary" onClick={() => setStep(3)}>I changed it</button>
    </>
  ) : step === 3 ? (
    <button className="button" onClick={() => setStep(2)}>Back</button>
  ) : (
    <button className="button" onClick={onClose}>Done</button>
  );

  return (
    <Modal icon={KeyRound} title={`Change your ${title} password`} onClose={close} footer={footer}>
      <div className="cp">
        {why && step < 4 && <p className="cp-why"><AlertTriangle size={15} aria-hidden /> {why}</p>}
        {step < 4 && (
          <ol className="cp-steps" aria-label="Steps">
            {["New password", "Change it on the site", "Confirm"].map((label, i) => (
              <li key={label} className={step > i + 1 ? "done" : step === i + 1 ? "on" : ""} aria-current={step === i + 1 ? "step" : undefined}>
                <span className="cp-bar" />
                {i + 1}. {label}
              </li>
            ))}
          </ol>
        )}

        {step === 1 && (
          <>
            <div className="generator-value mono cp-value" aria-live="polite">
              <span>{password}</span>
              <button className="icon-button" onClick={make} aria-label="Make a new one"><RefreshCw size={16} /></button>
            </div>
            <div className="generator-controls">
              <label className="generator-size">
                <span>{length} characters</span>
                <input type="range" min={12} max={64} value={length} onChange={(e) => setLength(Number(e.target.value))} />
              </label>
              <label className="generator-check"><input type="checkbox" checked={symbols} onChange={(e) => setSymbols(e.target.checked)} /> Symbols</label>
            </div>
            <p className="cp-note">
              When you continue, Keylo saves this as the password for {title} and keeps the old one in its earlier
              passwords. If something goes wrong on the site, neither is lost.
            </p>
          </>
        )}

        {step === 2 && (
          <>
            <p>Open the change-password page for {site}. It will ask for your old password, then the new one.</p>
            {page ? (
              <>
                <button className="button primary large cp-open" onClick={() => run(() => api.panicOpenChange(name))}>
                  <ExternalLink size={16} /> Open {site}
                </button>
                <p className="muted small-text cp-url">{page}</p>
              </>
            ) : (
              <p className="muted">Keylo doesn't know this login's website. Sign in to the site and look for its password settings. Adding a website to the login helps next time.</p>
            )}
            <div className="cp-copy">
              <div>
                <span>Old password</span>
                <button className="button small" onClick={() => run(() => api.copyEarlierValue(name, 0)).then(copied("Old password"))}><Copy size={14} /> Copy</button>
              </div>
              <div>
                <span>New password</span>
                <button className="button small" onClick={() => run(() => api.copy(name, field)).then(copied("New password"))}><Copy size={14} /> Copy</button>
              </div>
            </div>
          </>
        )}

        {step === 3 && (
          <>
            <p>Did {site} take the new password? Only say yes once the site shows that it changed.</p>
            <button className="button primary large cp-answer" onClick={() => { onFixed(name); setStep(4); }}>Yes, it changed</button>
            <button className="button large cp-answer" disabled={busy} onClick={undo}>No, keep the old one</button>
            <p className="muted small-text">Not sure? Close this. The new password stays saved, and the old one stays in its earlier passwords.</p>
          </>
        )}

        {step === 4 && (
          <div className="cp-done">
            <span className="cp-tick"><Check size={22} aria-hidden /></span>
            <h3>{title} is fixed</h3>
            <p className="muted">Its password is strong and used nowhere else. The old one stays in its earlier passwords.</p>
            {next.length > 0 && (
              <div className="cp-next">
                <div>
                  <span className="muted small-text">{next.length === 1 ? "One more important login used the same password" : `${next.length} more important logins used the same password`}</span>
                  <strong>{leaf(next[0])}</strong>
                </div>
                <button className="button primary" onClick={() => onNext(next[0])}>Change it next</button>
              </div>
            )}
          </div>
        )}
      </div>
    </Modal>
  );
}
