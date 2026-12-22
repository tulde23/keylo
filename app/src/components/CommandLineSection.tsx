import { useEffect, useState } from "react";
import { CheckCircle2, Terminal, X, XCircle } from "lucide-react";
import { api, type CliStatus } from "../api";
import type { Run } from "../App";
import { useToast } from "./ui";
import Loading from "./Loading";

const CARD_DISMISSED = "keylo.cliCardDismissed";

/** Settings → Command line (macOS): whether `keylo` is on your PATH, and Install / Remove. */
export default function CommandLineSection({ run }: { run: Run }) {
  const toast = useToast();
  const [status, setStatus] = useState<CliStatus | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => { run(api.cliStatus).then((s) => s && setStatus(s)); }, []); // eslint-disable-line react-hooks/exhaustive-deps

  const act = async (what: "install" | "remove") => {
    setBusy(true);
    const s = await run(what === "install" ? api.cliInstall : api.cliRemove);
    setBusy(false);
    if (s) {
      setStatus(s);
      toast(what === "install" ? "Installed. Open a new Terminal window to use keylo." : "Removed the keylo command.");
    }
  };

  if (!status) return <Loading />;
  const ok = status.state === "this";
  return (
    <section className="card">
      <h2><Terminal size={18} aria-hidden /> The keylo command</h2>
      <p className="muted">
        Use Keylo from Terminal. Install links <code>/usr/local/bin/keylo</code> to the keylo inside Keylo.app, so it
        updates with the app. macOS asks for an administrator's password.
      </p>
      <p className="cli-status">
        {ok ? <CheckCircle2 size={16} className="ok" aria-hidden /> : <XCircle size={16} className="muted" aria-hidden />}
        <span>
          {status.state === "none" && "keylo isn't on your PATH."}
          {status.state === "this" && <>keylo on your PATH is this app's: <code>{status.found}</code>.</>}
          {status.state === "other" && <>keylo on your PATH is another copy: <code>{status.found}</code>{status.target && status.target !== status.found && <> (<code>{status.target}</code>)</>}.</>}
          {status.homebrew && " Installed by Homebrew, which keeps it up to date."}
        </span>
      </p>
      {status.note && <p className="notice small-text">{status.note}</p>}
      {!status.homebrew && (
        <div className="form-actions start">
          {!ok && (
            <button className="button primary" disabled={busy || !status.canInstall} onClick={() => act("install")}>
              {busy ? "Working…" : "Install the keylo command"}
            </button>
          )}
          {status.removable && (
            <button className="button" disabled={busy} onClick={() => act("remove")}>Remove</button>
          )}
        </div>
      )}
    </section>
  );
}

/**
 * A one-time card on the home screen (macOS): when keylo isn't on your PATH, offer to install it.
 * Dismissing it is remembered; Settings → Command line still has the button.
 */
export function CliInstallCard({ run, platform }: { run: Run; platform: string }) {
  const toast = useToast();
  const [show, setShow] = useState(false);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (platform !== "macOS") return;
    try { if (localStorage.getItem(CARD_DISMISSED) === "1") return; } catch { /* show it */ }
    api.cliStatus()
      .then((s) => setShow(s.supported && s.state === "none" && !s.homebrew && s.canInstall))
      .catch(() => {});
  }, [platform]);

  if (!show) return null;
  const dismiss = () => {
    try { localStorage.setItem(CARD_DISMISSED, "1"); } catch { /* shows again next start */ }
    setShow(false);
  };
  const install = async () => {
    setBusy(true);
    const s = await run(api.cliInstall);
    setBusy(false);
    if (s) {
      toast("Installed. Open a new Terminal window to use keylo.");
      setShow(false);
    }
  };
  return (
    <div className="policy-protect">
      <Terminal size={18} />
      <span><b>Use Keylo from the terminal:</b> install the keylo command. macOS asks for an administrator's password.</span>
      <button className="button primary small" disabled={busy} onClick={install}>Install the keylo command</button>
      <button className="icon-button" onClick={dismiss} aria-label="Dismiss"><X size={16} /></button>
    </div>
  );
}
