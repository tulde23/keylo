import { useCallback, useEffect, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { AlertTriangle, CheckCircle2, Copy, KeyRound, KeySquare, Loader2, Plus, SquareTerminal, Terminal, Undo2, Wrench } from "lucide-react";
import { api, type SshAgentStatus, type SshKeyStatus, type SshOffer, type SshWslDistro } from "../api";
import { NewSshKeyDialog, OfferSelect, SSH_KEY_CHANGED } from "./SshKeyParts";
import type { Run } from "../App";
import { useToast } from "./ui";
import Loading from "./Loading";

/** Windows' own ssh: the one that uses the agent's pipe. */
const WINDOWS_SSH = "C:/Windows/System32/OpenSSH/ssh.exe";

/**
 * Settings → SSH agent: turn Keylo's SSH agent on or off, choose which SSH keys it offers, and set up
 * what uses it (Windows' agent service, Git for Windows, WSL; `~/.ssh/config` on macOS and Linux).
 */
export default function SshAgentSection({ run, verifierName, onOpenKey }: { run: Run; verifierName: string;
  /** Opens a key's own page (its Rules tab), over this one. */
  onOpenKey?: (name: string) => void }) {
  const toast = useToast();
  const [status, setStatus] = useState<SshAgentStatus | null>(null);
  const [busy, setBusy] = useState(false);
  const [making, setMaking] = useState(false);
  /** The setup step running now, shown in its row: which row, and what it's doing. */
  const [working, setWorking] = useState<{ row: string; step: string } | null>(null);

  // WSL is checked on its own, once, since starting each distribution takes seconds: the rest of
  // the page doesn't wait for it, and only the WSL actions check it again.
  const [wsl, setWsl] = useState<SshWslDistro[] | null>(null);
  const load = useCallback(() => { api.sshAgentStatus().then(setStatus).catch(() => {}); }, []);
  useEffect(() => {
    if (/win/i.test(navigator.platform || navigator.userAgent)) api.sshAgentWsl().then(setWsl).catch(() => setWsl([]));
    else setWsl([]);
  }, []);
  useEffect(() => {
    load();
    // A key added or edited while this is open shows up here.
    const stop = listen("keylo://data-changed", load);
    // ...and so does a change made in a key's own panel, opened over this page.
    window.addEventListener(SSH_KEY_CHANGED, load);
    return () => { stop.then((f) => f()); window.removeEventListener(SSH_KEY_CHANGED, load); };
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
      if (row?.startsWith("wsl:")) setWsl(next.wsl);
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

  if (!status) return <Loading label="Checking the SSH agent…" />;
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
        {status.enabled && (
          <label className="switch-row">
            <span className="switch-text">
              <strong>Remember approvals until Keylo locks</strong>
              <span className="muted">
                Once you allow a program to use a key, Keylo doesn't ask again until it locks, instead of only for your
                session. Paranoid still asks every time.
              </span>
            </span>
            <input type="checkbox" role="switch" className="switch" checked={status.rememberUntilLock} disabled={busy}
              onChange={(e) => act(() => api.sshAgentSetRememberUntilLock(e.target.checked),
                (s) => s.rememberUntilLock ? "SSH approvals now last until Keylo locks." : "SSH approvals now last for your session.")} />
          </label>
        )}
        {status.enabled && status.problem && (
          <div className="critical-note"><AlertTriangle size={16} /> {status.problem}</div>
        )}
        {status.enabled && status.listening && (
          // Where programs reach it: the socket for SSH_AUTH_SOCK (macOS, Linux), or Windows' pipe.
          <div className="about-folder">
            <Terminal size={16} aria-hidden />
            <span className="muted small-text">{status.address.startsWith("\\\\.\\pipe\\") ? "Pipe" : "Socket"}</span>
            <code className="about-folder-path">{status.address}</code>
            <button className="icon-button small" title="Copy" aria-label="Copy the agent's address"
              onClick={async () => { await navigator.clipboard.writeText(status.address); toast("Copied."); }}><Copy size={14} /></button>
          </div>
        )}
      </section>

      <section className="card">
        <div className="card-head-row">
          <h2 className="critical-title neutral"><KeyRound size={18} aria-hidden /> Keys</h2>
          <button className="button small" disabled={busy} onClick={() => setMaking(true)}><Plus size={14} aria-hidden /> New SSH key</button>
        </div>
        <p className="muted">
          Offer only the keys you use: <span className="mono">ssh</span> tries each one in turn, and servers stop after a
          few. A key with no host isn't offered until you choose. <b>Only for its hosts</b> offers a key only when ssh
          connects to one of them.
        </p>
        {making && <NewSshKeyDialog run={run} onClose={() => setMaking(false)} onMade={load} />}
        {status.keys.length === 0 ? (
          <p className="muted">No SSH keys yet. Make one with <b>New SSH key</b>, or add one with the SSH key type and paste its private key.</p>
        ) : (
          <ul className="key-list">
            {status.keys.map((k) => <KeyRow key={k.name} k={k} busy={busy}
              onOpen={onOpenKey ? () => onOpenKey(k.name) : undefined}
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
            {wsl === null && <li className="key-row"><Loading inline label="Checking WSL…" /></li>}
            {(wsl ?? []).map((d) => (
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

function KeyRow({ k, busy, onOffer, onOpen }: { k: SshKeyStatus; busy: boolean; onOffer: (o: SshOffer) => void; onOpen?: () => void }) {
  return (
    <li className="key-row">
      <KeySquare size={18} />
      <div className="key-text">
        {onOpen
          ? <button type="button" className="link-button ssh-key-name" onClick={onOpen} title={`Open ${k.name}: its servers, Git signing and more`}>{k.name}</button>
          : <strong>{k.name}</strong>}
        <span className="muted mono">{k.fingerprint ?? "No public key saved"}</span>
        <span className="muted small-text">{k.hosts.length ? `Signs in only to ${k.hosts.join(", ")}` : "Signs in to any server"}</span>
      </div>
      <OfferSelect name={k.name} offer={k.offer} hosts={k.hosts} busy={busy} onOffer={onOffer} />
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
