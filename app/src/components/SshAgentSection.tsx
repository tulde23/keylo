import { useCallback, useEffect, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { AlertTriangle, CheckCircle2, KeyRound, KeySquare, Loader2, SquareTerminal, Terminal, Undo2, Wrench } from "lucide-react";
import { api, type SshAgentStatus, type SshKeyStatus } from "../api";
import type { Run } from "../App";
import { useToast } from "./ui";

/** Windows' own ssh: the one that uses the agent's pipe. */
const WINDOWS_SSH = "C:/Windows/System32/OpenSSH/ssh.exe";

/**
 * Settings → SSH agent: turn Keylo's SSH agent on or off, choose which SSH keys it offers, and set up
 * what uses it (Windows' agent service, Git for Windows, WSL; `~/.ssh/config` on macOS and Linux).
 */
export default function SshAgentSection({ run, verifierName }: { run: Run; verifierName: string }) {
  const toast = useToast();
  const [status, setStatus] = useState<SshAgentStatus | null>(null);
  const [busy, setBusy] = useState(false);
  /** The setup step running now, shown in its row: which row, and what it's doing. */
  const [working, setWorking] = useState<{ row: string; step: string } | null>(null);

  const load = useCallback(() => { api.sshAgentStatus().then(setStatus).catch(() => {}); }, []);
  useEffect(() => {
    load();
    // A key added or edited while this is open shows up here.
    const stop = listen("keylo://data-changed", load);
    return () => { stop.then((f) => f()); };
  }, [load]);

  /** Runs an action. With `row`, that row shows a spinner and `step` (which `f` can update as it goes). */
  const act = async (f: (step: (text: string) => void) => Promise<SshAgentStatus>, done?: (s: SshAgentStatus) => string | null,
    row?: string, step?: string) => {
    setBusy(true);
    if (row) setWorking({ row, step: step ?? "Working…" });
    const next = await run(() => f((text) => { if (row) setWorking({ row, step: text }); }));
    setBusy(false);
    setWorking(null);
    if (next) {
      setStatus(next);
      const message = done?.(next);
      if (message) toast(message);
    }
  };

  const fill = async () => {
    setBusy(true);
    setWorking({ row: "fill", step: "Reading your keys…" });
    const r = await run(api.sshAgentFillPublicKeys);
    setBusy(false);
    setWorking(null);
    if (!r) return;
    const [next, problems] = r;
    setStatus(next);
    toast(problems.length === 0 ? "Filled in the public keys." : `Couldn't read ${problems.map(([n, why]) => `${n} (${why})`).join(", ")}.`);
  };

  if (!status) return null;
  const windows = status.service !== null;
  const missing = status.keys.filter((k) => k.state !== "ready");

  return (
    <>
      <section className="card hl">
        <div className="card-header">
          <div>
            <h2 className="critical-title neutral"><Terminal size={18} aria-hidden /> Use your keys for SSH</h2>
            <p className="muted">
              <span className="mono">ssh</span> and <span className="mono">git</span> sign in with the keys in your vault, so
              they don't sit in files. Keylo asks for {verifierName} the first time a program uses a key, and logs each
              use in Activity.{" "}
              <button type="button" className="link-button" onClick={() => api.openDocs("ssh-agent").catch(() => {})}>How it works</button>
            </p>
          </div>
          {status.enabled && (
            <span className={`hl-pill ${status.listening ? "on" : "warn"}`} title={status.listening ? status.address : status.problem ?? undefined}>
              {status.listening ? <CheckCircle2 size={13} aria-hidden /> : <AlertTriangle size={13} aria-hidden />}
              {status.listening ? "Running" : "Not running"}
            </span>
          )}
        </div>
        <label className="switch-row">
          <span className="switch-text">
            <strong>Use Keylo as my SSH agent</strong>
          </span>
          <input type="checkbox" role="switch" className="switch" checked={status.enabled} disabled={busy}
            onChange={(e) => act(() => api.sshAgentSetEnabled(e.target.checked), (s) => s.enabled ? (s.listening ? "Keylo's SSH agent is on." : null) : "Keylo's SSH agent is off.")} />
        </label>
        {status.enabled && status.problem && (
          <div className="critical-note"><AlertTriangle size={16} /> {status.problem}</div>
        )}
      </section>

      <section className="card">
        <h2 className="critical-title neutral"><KeyRound size={18} aria-hidden /> Keys</h2>
        <p className="muted">
          Offer only the keys you use: <span className="mono">ssh</span> tries each one in turn, and servers stop after a
          few. A key with no host isn't offered until you choose.
        </p>
        {status.keys.length === 0 ? (
          <p className="muted">No SSH keys yet. Add one with the SSH key type, and paste its private key.</p>
        ) : (
          <ul className="key-list">
            {status.keys.map((k) => <KeyRow key={k.name} k={k} busy={busy}
              onOffer={(offer) => act(() => api.sshAgentSetOffer(k.name, offer))} />)}
          </ul>
        )}
        {missing.length > 0 && (
          <>
            <p className="muted">
              {missing.length === 1 ? "One key has" : `${missing.length} keys have`} no public key saved, so the agent
              can't list {missing.length === 1 ? "it" : "them"}. Keylo can read the private {missing.length === 1 ? "key" : "keys"} and fill {missing.length === 1 ? "it" : "them"} in.
            </p>
            <div className="form-actions start">
              <button className="button" disabled={busy} onClick={fill}>
                {working?.row === "fill" ? <><Loader2 size={14} className="spin" aria-hidden /> {working.step}</> : "Fill in public keys"}
              </button>
            </div>
          </>
        )}
      </section>

      <section className="card">
        <h2 className="critical-title neutral"><Wrench size={18} aria-hidden /> Set up</h2>
        {windows ? (
          <ul className="key-list">
            <SetupRow
              done={status.service === "missing" || status.service === "disabled"}
              title="Windows' own SSH agent"
              text={status.service === "running" ? "Running, so Keylo's agent can't start. Turning it off asks for an administrator."
                : status.service === "stopped" ? "Stopped, but set to start again. Turning it off asks for an administrator."
                : status.service === "missing" ? "Not installed. Nothing to do."
                : status.serviceBefore ? `Turned off by Keylo. Restore puts it back (${status.serviceBefore}) and turns Keylo's agent off.` : "Turned off."}
              action="Turn it off" busy={busy}
              working={working?.row === "service" ? working.step : undefined}
              onClick={() => act(api.sshAgentFixService, (s) => s.listening ? "Windows' agent is off. Keylo's SSH agent is running." : "Windows' agent is off.",
                "service", "Waiting for Windows to approve, then turning it off…")}
              onRestore={status.serviceBefore ? () => act(api.sshAgentRestoreService, () => "Windows' own SSH agent is back as it was.",
                "service", "Waiting for Windows to approve, then putting it back…") : undefined} />
            {status.gitSsh !== null && (
              <SetupRow
                done={status.gitSsh.replace(/\\/g, "/").toLowerCase() === WINDOWS_SSH.toLowerCase()}
                title="Git for Windows"
                text={status.gitSsh === "" ? "Uses its own ssh, which can't reach the agent."
                  : status.gitSsh.replace(/\\/g, "/").toLowerCase() === WINDOWS_SSH.toLowerCase() ? "Uses Windows' ssh."
                  : `Uses ${status.gitSsh}, not Windows' ssh.`}
                action="Use Windows' ssh" busy={busy}
                working={working?.row === "git" ? working.step : undefined}
                onClick={() => act(api.sshAgentSetupGit, () => "Git now uses Windows' ssh.", "git", "Changing Git's setting…")}
                onRestore={status.gitSshBefore !== null ? () => act(api.sshAgentRestoreGit, () => "Git's ssh setting is back as it was.", "git", "Putting Git's setting back…") : undefined} />
            )}
            {status.wsl.map((d) => (
              <SetupRow key={d.name} title={`WSL: ${d.name}`}
                text={d.setUp ? (d.hasSocat ? "Ready. Try ssh-add -l in a new terminal there." : "Set up, but socat is missing. Choose Set up again to install it.")
                  : d.hasSocat ? "Not set up." : "Not set up. Set up also installs socat, which it needs."}
                action={d.hasSocat ? "Set up" : "Install socat and set up"} busy={busy} done={d.setUp && d.hasSocat}
                working={working?.row === `wsl:${d.name}` ? working.step : undefined}
                onClick={() => act(async (step) => {
                  if (!d.hasSocat) {
                    step("Installing socat. This can take a minute…");
                    await api.sshAgentWslInstallSocat(d.name);
                  }
                  step("Adding the lines to your shell profile…");
                  return api.sshAgentSetupWsl(d.name);
                }, () => `Set up ${d.name}. Open a terminal there to try it.`, `wsl:${d.name}`, "Starting WSL…")}
                onOpen={d.setUp && d.hasSocat ? () => void run(() => api.sshAgentOpenWsl(d.name)) : undefined}
                onRestore={d.setUp ? () => act(() => api.sshAgentRestoreWsl(d.name), () => `Took Keylo's lines out of ${d.name}'s shell profile.`,
                  `wsl:${d.name}`, "Taking Keylo's lines out…") : undefined} />
            ))}
          </ul>
        ) : (
          <>
            <ul className="key-list">
              <SetupRow
                done={status.sshConfig === "set"}
                title="SSH config"
                text={status.sshConfig === "set" ? "Your ~/.ssh/config points ssh at Keylo's agent."
                  : status.sshConfig === "other" ? "Your ~/.ssh/config points ssh at another agent first. Keylo can add its lines above it."
                  : "Add these lines to the top of ~/.ssh/config, so ssh and git use Keylo's agent. Keylo keeps a copy of the old file."}
                action="Add the lines" busy={busy}
                working={working?.row === "sshconfig" ? working.step : undefined}
                onClick={() => act(api.sshAgentSetupSshConfig, () => "Updated ~/.ssh/config.", "sshconfig", "Updating ~/.ssh/config…")} />
            </ul>
            {status.sshConfig !== "set" && status.sshConfigLines && <pre className="ssh-config-lines">{status.sshConfigLines}</pre>}
          </>
        )}
      </section>
    </>
  );
}

function KeyRow({ k, busy, onOffer }: { k: SshKeyStatus; busy: boolean; onOffer: (o: "always" | "never") => void }) {
  return (
    <li className="key-row">
      <KeySquare size={18} />
      <div className="key-text">
        <strong>{k.name}</strong>
        <span className="muted mono">{k.fingerprint ?? "No public key saved"}</span>
      </div>
      <select value={k.offer} disabled={busy} aria-label={`Offer ${k.name} to SSH`} onChange={(e) => onOffer(e.target.value as "always" | "never")}>
        <option value="always">Offer to SSH</option>
        <option value="never">Don't offer</option>
      </select>
    </li>
  );
}

function SetupRow(p: { done: boolean; title: string; text: string; action: string; busy: boolean; onClick: () => void; onRestore?: () => void;
  /** What this row is doing now: shown with a spinner in place of its buttons. */
  working?: string;
  /** Opens a terminal there (a WSL distribution that's ready). */
  onOpen?: () => void }) {
  return (
    <li className="key-row">
      {p.done ? <CheckCircle2 size={18} className="ok" aria-hidden /> : <AlertTriangle size={18} className="ssh-warn" aria-hidden />}
      <div className="key-text">
        <strong>{p.title}</strong>
        <span className="muted" aria-live="polite">{p.working ?? p.text}</span>
      </div>
      {p.working ? <Loader2 size={18} className="spin ssh-working" aria-label="Working" /> : <>
      {p.onOpen && <button className="button small" disabled={p.busy} onClick={p.onOpen}><SquareTerminal size={14} aria-hidden /> Open terminal</button>}
      {p.onRestore && <button className="button small" disabled={p.busy} onClick={p.onRestore}><Undo2 size={14} aria-hidden /> Restore</button>}
      {!p.done && <button className="button small primary" disabled={p.busy} onClick={p.onClick}>{p.action}</button>}
      </>}
    </li>
  );
}
