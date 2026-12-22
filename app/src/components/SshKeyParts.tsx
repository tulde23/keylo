import { useEffect, useState } from "react";
import { Check, Copy, ExternalLink, GitCommitHorizontal, Loader2, Lock, Plus, Server, Undo2, X, KeySquare } from "lucide-react";
import { api, type GitSigning, type Secret, type SshOffer } from "../api";
import type { Run } from "../App";
import { Modal, useToast } from "./ui";
import Select from "./Select";

/** The public key with a Copy button, and where to add it. */
export function PublicKeyBox({ publicKey }: { publicKey: string }) {
  const toast = useToast();
  return (
    <div className="ssh-public">
      <div className="ssh-public-line">
        <code className="mono">{publicKey}</code>
        <button className="icon-button small" aria-label="Copy the public key" title="Copy"
          onClick={() => navigator.clipboard.writeText(publicKey).then(() => toast("Public key copied."))}><Copy size={15} /></button>
      </div>
      <div className="form-actions start">
        <button className="button small" onClick={() => api.sshAgentOpenKeyPage("github").catch(() => {})}><ExternalLink size={14} aria-hidden /> Add on GitHub</button>
        <button className="button small" onClick={() => api.sshAgentOpenKeyPage("gitlab").catch(() => {})}><ExternalLink size={14} aria-hidden /> Add on GitLab</button>
      </div>
    </div>
  );
}

/**
 * New SSH key: Keylo makes the key in the vault (Ed25519 unless you ask for RSA), and shows the public
 * key to copy. The private key is never shown or written to a file.
 */
export function NewSshKeyDialog({ run, onClose, onMade }: { run: Run; onClose: () => void; onMade: () => void }) {
  const [name, setName] = useState("ssh/");
  const [kind, setKind] = useState<"ed25519" | "rsa">("ed25519");
  const [host, setHost] = useState("");
  const [username, setUsername] = useState("");
  const [offer, setOffer] = useState(true);
  const [busy, setBusy] = useState(false);
  const [made, setMade] = useState<string | null>(null);

  const make = async () => {
    setBusy(true);
    const r = await run(() => api.sshAgentNewKey({ name: name.trim(), kind, host: host.trim() || null, username: username.trim() || null, offer }));
    setBusy(false);
    if (r) { setMade(r.publicKey); onMade(); }
  };
  const ready = name.trim().replace(/\/+$/, "").length > 0 && !name.trim().endsWith("/");

  if (made) {
    return (
      <Modal icon={KeySquare} title="New SSH key" onClose={onClose} footer={<button className="button primary" onClick={onClose}>Done</button>}>
        <p><Check size={16} className="ok" aria-hidden /> Saved as <b>{name.trim()}</b>. Add its public key where you sign in:</p>
        <PublicKeyBox publicKey={made} />
        <p className="muted small-text">The private key stays in Keylo. Keylo's SSH agent signs with it when you approve.</p>
      </Modal>
    );
  }
  return (
    <Modal icon={KeySquare} title="New SSH key" onClose={onClose}
      footer={<>
        <button className="button" onClick={onClose}>Cancel</button>
        <button className="button primary" disabled={!ready || busy} onClick={make}>
          {busy ? <><Loader2 size={14} className="spin" aria-hidden /> Making the key…</> : "Make key"}
        </button>
      </>}>
      <div className="ssh-new-key">
      <label className="form-row">
        <span>Name</span>
        <input className="mono" autoFocus value={name} spellCheck={false} autoComplete="off" placeholder="ssh/github"
          onChange={(e) => setName(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter" && ready && !busy) make(); }} />
      </label>
      <label className="form-row">
        <span>Host (optional)</span>
        <input className="mono" value={host} spellCheck={false} autoComplete="off" placeholder="github.com" onChange={(e) => setHost(e.target.value)} />
        <small className="muted">The key signs in only to its host, and to any you add later.</small>
      </label>
      <label className="form-row">
        <span>User name (optional)</span>
        <input className="mono" value={username} spellCheck={false} autoComplete="off" placeholder="git" onChange={(e) => setUsername(e.target.value)} />
      </label>
      <label className="form-row">
        <span>Kind</span>
        <Select value={kind} onChange={(v) => setKind(v as "ed25519" | "rsa")} ariaLabel="Kind of key"
          options={[{ value: "ed25519", label: "Ed25519", hint: "Recommended" }, { value: "rsa", label: "RSA, 4096 bits", hint: "For servers that need RSA" }]} />
      </label>
      <label className="check-row">
        <input type="checkbox" checked={offer} onChange={(e) => setOffer(e.target.checked)} />
        <span>Offer it to SSH</span>
      </label>
      </div>
    </Modal>
  );
}

/** The offer choice, in words. */
export function OfferSelect({ name, offer, hosts, busy, onOffer }: { name: string; offer: SshOffer; hosts: string[]; busy: boolean; onOffer: (o: SshOffer) => void }) {
  return (
    <Select compact value={offer} disabled={busy} ariaLabel={`Offer ${name} to SSH`} onChange={(v) => onOffer(v as SshOffer)}
      options={[
        { value: "always", label: "Offer to SSH" },
        { value: "hosts", label: "Only for its hosts", disabled: hosts.length === 0, title: hosts.length === 0 ? "Add its hosts first" : undefined },
        { value: "never", label: "Don't offer" },
      ]} />
  );
}

/**
 * An SSH key's SSH box, on its Rules tab: the servers it can sign in to (its Host field, its own
 * rules and its folder's), whether the agent offers it, and Git commit signing.
 */
/** Fired on window when a key's hosts or offer change here, so the SSH agent page under it updates. */
export const SSH_KEY_CHANGED = "keylo-ssh-key-changed";
const changed = () => window.dispatchEvent(new Event(SSH_KEY_CHANGED));

export function SshKeyBox({ secret, inherited, run, onChanged }: { secret: Secret; inherited: string[]; run: Run; onChanged: (selectName?: string | null) => Promise<void> }) {
  const toast = useToast();
  const [adding, setAdding] = useState(false);
  const [draft, setDraft] = useState("");
  const [offer, setOffer] = useState<SshOffer | null>(null);
  const [git, setGit] = useState<GitSigning | null>(null);
  const [gitBusy, setGitBusy] = useState(false);
  const rules = secret.egress ?? [];
  const host = (secret.fields?.host ?? "").trim();
  const lower = (r: string) => r.toLowerCase();
  const fromFolder = inherited.filter((r) => !rules.some((o) => lower(o) === lower(r)));
  const hosts = [...(host ? [host] : []), ...rules, ...fromFolder];
  const limited = hosts.length > 0;
  const hasPublic = !!(secret.fields?.public_key ?? "").trim();

  useEffect(() => {
    api.sshAgentStatus().then((s) => setOffer(s.keys.find((k) => k.name === secret.name)?.offer ?? null)).catch(() => {});
    api.sshAgentGitSigning(secret.name).then(setGit).catch(() => {});
  }, [secret.name, secret.egress, secret.fields?.host]);

  const apply = async (next: string[]) => {
    const saved = await run(() => api.setEgress(secret.name, next));
    if (saved) { changed(); await onChanged(secret.name); }
    return !!saved;
  };
  const add = async () => {
    const v = draft.trim();
    if (!v) return;
    if (hosts.some((h) => lower(h) === lower(v))) { setDraft(""); setAdding(false); return; }
    if (await apply([...rules, v])) { toast(`This key can now sign in to ${v}.`); setDraft(""); setAdding(false); }
  };
  const remove = async (r: string) => {
    if (await apply(rules.filter((x) => x !== r))) toast(`Removed ${r}.`);
  };
  const setOfferTo = async (o: SshOffer) => {
    const s = await run(() => api.sshAgentSetOffer(secret.name, o));
    if (s) { setOffer(s.keys.find((k) => k.name === secret.name)?.offer ?? o); changed(); }
  };
  const gitAct = async (f: () => Promise<GitSigning>, done: string) => {
    setGitBusy(true);
    const g = await run(f);
    setGitBusy(false);
    if (g) { setGit(g); toast(done); }
  };

  return (
    <div className={`egress-box${limited ? " on" : ""}`}>
      <div className="egress-top">
        <span className="egress-glyph"><Server size={16} /></span>
        <div className="egress-lead">
          <h3><Server size={15} aria-hidden /> Which servers it can sign in to</h3>
          <p className="muted">
            {!limited
              ? <><b className="state-open">Any server.</b> Add a host and Keylo's SSH agent signs in only there. It checks the server against your <code>known_hosts</code>.</>
              : <><b className="state-limited">Only the servers below.</b> Keylo's SSH agent refuses any other, before it asks you.</>}
          </p>
        </div>
        <span className={`egress-state ${limited ? "limited" : "any"}`}>{limited ? "Limited" : "Any"}</span>
      </div>
      <div className="egress-sites">
        {host && (
          <span className="egress-site inherited" title="From its Host field. Change it under Details.">
            <Lock size={12} /><code>{host}</code><span className="egress-from">· its host</span>
          </span>
        )}
        {fromFolder.map((r) => (
          <span className="egress-site inherited" key={`i-${r}`} title={`Set on the ${secret.category ?? "parent"} folder. Change it there.`}>
            <Lock size={12} /><code>{r}</code><span className="egress-from">· from folder</span>
          </span>
        ))}
        {rules.map((r) => (
          <span className="egress-site" key={r}>
            <code>{r}</code>
            <button className="icon-button small" aria-label={`Remove ${r}`} title="Remove" onClick={() => remove(r)}><X size={14} /></button>
          </span>
        ))}
        {adding ? (
          <span className="egress-add">
            <input className="mono" autoFocus value={draft} spellCheck={false} autoComplete="off" placeholder="github.com"
              onChange={(e) => setDraft(e.target.value)}
              onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); add(); } if (e.key === "Escape") { setDraft(""); setAdding(false); } }} />
            <button type="button" className="button small primary" onClick={add}>Add</button>
            <button type="button" className="button small" onClick={() => { setDraft(""); setAdding(false); }}>Cancel</button>
          </span>
        ) : (
          <button type="button" className="button small" onClick={() => setAdding(true)}>
            <Plus size={14} /> {limited ? "Add a host" : "Limit to a host"}
          </button>
        )}
      </div>
      {adding && (
        <p className="muted small-text">
          A host as you type it after <code>ssh</code>, like <code>github.com</code> or a name from your ssh config. Add a port
          when it isn't 22: <code>git.example.com:2222</code>. <code>*.example.com</code> covers its subdomains.
        </p>
      )}
      <div className="ssh-key-rows">
        {offer && (
          <div className="ssh-key-row">
            <span>Offered to SSH</span>
            <OfferSelect name={secret.name} offer={offer} hosts={hosts} busy={false} onOffer={setOfferTo} />
          </div>
        )}
        {git && !git.noGit && (
          <div className="ssh-key-row">
            <span>
              <GitCommitHorizontal size={15} aria-hidden /> Git commit signing
              <span className="muted small-text">
                {git.on ? " Git signs your commits with this key." : git.otherKey ? " Git signs with another SSH key now." : " Git doesn't sign your commits with it."}
              </span>
            </span>
            <span className="form-actions start">
              {gitBusy && <Loader2 size={16} className="spin ssh-working" aria-label="Working" />}
              {!git.on && hasPublic && <button className="button small" disabled={gitBusy}
                onClick={() => gitAct(() => api.sshAgentSetupGitSigning(secret.name), "Git now signs your commits with this key.")}>Use for Git commit signing</button>}
              {git.canRestore && <button className="button small" disabled={gitBusy}
                onClick={() => gitAct(() => api.sshAgentRestoreGitSigning(secret.name), "Git's signing settings are back as they were.")}><Undo2 size={14} aria-hidden /> Restore</button>}
            </span>
          </div>
        )}
      </div>
    </div>
  );
}
