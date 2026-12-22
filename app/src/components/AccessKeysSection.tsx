import { useEffect, useState } from "react";
import { AlertTriangle, CheckCircle2, Folder, KeyRound, LockKeyhole, LockKeyholeOpen, Monitor, Pencil, Play, Plus, ShieldQuestion, SquareTerminal, Trash2 } from "lucide-react";
import { api, timeAgo, type AccessKey, type ClaudeStatus } from "../api";

/**
 * Settings → Access keys: what each agent key can reach, at a glance. Your own keys first, as cards;
 * sandboxes' temporary keys in their own group; how keys work, folded away.
 */
export default function AccessKeysSection({ keys, claude, platform, verifierName, onNew, onEdit, onRevoke, onOpenAgents }: {
  keys: AccessKey[];
  claude: ClaudeStatus | null;
  platform: string;
  verifierName: string;
  onNew: () => void;
  onEdit: (k: AccessKey) => void;
  onRevoke: (k: AccessKey) => void;
  onOpenAgents?: () => void;
}) {
  const isTemporary = (k: AccessKey) => k.sandboxed || !!k.app || /^keylo (shell|sandbox) /.test(k.name);
  const own = keys.filter((k) => !isTemporary(k));
  const temporary = keys.filter(isTemporary);
  const claudeOk = !!(claude?.registered && claude.keyName && claude.pointsAt);
  // Claude Code set up for another Keylo (another install, or a test copy) with a key this vault
  // doesn't have: not a problem with this vault, so no warning.
  const claudeElsewhere = !!(claude?.registered && !claude.keyName && !claude.pointsAt);

  return (
    <>
      <section className="card">
        <div className="card-header">
          <div>
            <h2 className="critical-title"><KeyRound size={18} aria-hidden /> Access keys</h2>
            <p className="muted">
              A key lets an agent, such as Claude Code, run commands with the secrets it covers without asking you each time.
              Agents never see the values, and they never reach secrets set to Keylo app only.
            </p>
          </div>
          {own.length > 0 && <button className="button primary" onClick={onNew}><Plus size={16} /> New key</button>}
        </div>
        {claude && claude.registered && (
          <div className={`status-strip ${claudeOk || claudeElsewhere ? "ok" : "warn"}`}>
            {claudeOk || claudeElsewhere ? <CheckCircle2 size={16} aria-hidden /> : <AlertTriangle size={16} aria-hidden />}
            <span>
              {claudeElsewhere
                ? <><strong>Claude Code</strong> is set up for another Keylo install, not this one.</>
                : <><strong>Claude Code:</strong> {claude.summary}{claude.keyCovers && ` (${claude.keyCovers}, run only)`}.</>}
              {!claudeOk && !claudeElsewhere && " Create a key and choose Add to Claude Code."}
            </span>
            {onOpenAgents && <button className="button small" onClick={onOpenAgents}>Open Agents</button>}
          </div>
        )}
      </section>

      {own.length === 0 ? (
        <section className="card key-empty">
          <KeyRound size={28} aria-hidden />
          <strong>No access keys yet</strong>
          <p className="muted">Without a key, every use by an agent asks you first. Make one for an agent you trust with a few secrets.</p>
          <button className="button primary" onClick={onNew}><Plus size={16} /> New key</button>
        </section>
      ) : (
        <div className="key-cards">
          {own.map((k) => <KeyCard key={k.id} k={k} onEdit={() => onEdit(k)} onRevoke={() => onRevoke(k)} />)}
        </div>
      )}

      {temporary.length > 0 && (
        <section className="card">
          <h3 className="key-group-title"><SquareTerminal size={16} aria-hidden /> Temporary keys</h3>
          <p className="muted small-text">
            Each sandbox, and each run of an app Keylo starts, gets its own key, revoked when it ends. Revoking one now cuts it off from your secrets.
            {onOpenAgents && <> <button className="linklike" onClick={onOpenAgents}>See sandboxes</button></>}
          </p>
          <ul className="key-list">
            {temporary.map((k) => (
              <li key={k.id} className="key-row temporary">
                <SquareTerminal size={16} aria-hidden />
                <div className="key-text">
                  <strong>{k.name}</strong>
                  <span className="muted">{scopeText(k)} · started {timeAgo(k.created)}</span>
                </div>
                <button className="icon-button danger" onClick={() => onRevoke(k)} aria-label={`Revoke ${k.name}`} title="Revoke: cuts it off from your secrets"><Trash2 size={16} /></button>
              </li>
            ))}
          </ul>
        </section>
      )}

      <HowKeysWork platform={platform} verifierName={verifierName} />
    </>
  );
}

/** How keys work, in three facts and a side-by-side of when they work (this vault's case marked). */
function HowKeysWork({ platform, verifierName }: { platform: string; verifierName: string }) {
  const [hasPassphrase, setHasPassphrase] = useState<boolean | null>(null);
  useEffect(() => { api.vaultHasPassphrase().then(setHasPassphrase).catch(() => {}); }, []);
  const facts = [
    { icon: Play, title: "Runs, never shows", text: "A key can only run commands and API calls with its secrets. It can't show, copy or change them." },
    { icon: ShieldQuestion, title: "Everything else asks", text: `Using a secret the key doesn't cover asks you with ${verifierName} first.` },
    { icon: Monitor, title: "App-only stays out", text: "Secrets set to Keylo app only are out of reach, even for a key that covers every secret." },
  ];
  return (
    <section className="card how-keys">
      <h2><KeyRound size={18} aria-hidden /> How keys work</h2>
      <div className="how-keys-facts">
        {facts.map((f) => (
          <div key={f.title} className="how-keys-fact">
            <span className="how-keys-icon"><f.icon size={18} aria-hidden /></span>
            <strong>{f.title}</strong>
            <p className="muted">{f.text}</p>
          </div>
        ))}
      </div>
      <h3 className="how-keys-sub">When keys work</h3>
      <div className="how-keys-when">
        <div className={`how-keys-case${hasPassphrase === false ? " current" : ""}`}>
          <div className="how-keys-case-head">
            <LockKeyholeOpen size={16} aria-hidden /> <strong>No master passphrase</strong>
            {hasPassphrase === false && <span className="chip">Your vault</span>}
          </div>
          <p className="big">Any time</p>
          <p className="muted">The vault opens with your {platform} account, so keys work whenever an agent runs.</p>
        </div>
        <div className={`how-keys-case${hasPassphrase ? " current" : ""}`}>
          <div className="how-keys-case-head">
            <LockKeyhole size={16} aria-hidden /> <strong>With a master passphrase</strong>
            {hasPassphrase && <span className="chip">Your vault</span>}
          </div>
          <p className="big">While unlocked</p>
          <p className="muted">About 15 minutes after you unlock, shared by the app, <code>keylo</code> and agents. <code>keylo lock</code> ends it early.</p>
        </div>
      </div>
      <p className="muted small-text how-keys-foot">{verifierName} unlock only saves typing the passphrase. It doesn't change what a key can reach.</p>
    </section>
  );
}

function KeyCard({ k, onEdit, onRevoke }: { k: AccessKey; onEdit: () => void; onRevoke: () => void }) {
  const status = keyStatus(k);
  const broad = k.scope === "all";
  return (
    <article className={`key-card${k.expired ? " expired" : ""}`}>
      <div className="key-card-top">
        <span className="key-card-icon"><KeyRound size={18} aria-hidden /></span>
        <strong className="key-card-name">{k.name}</strong>
        <span className={`posture-chip ${status.level}`}>{status.label}</span>
      </div>
      <div className="key-card-scope">
        <span className={`posture-chip ${broad ? "consider" : k.categories.length + k.secrets.length ? "strong" : "reasonable"}`}>
          {broad ? "Every secret" : `${count(k.categories.length, "folder")} · ${count(k.secrets.length, "secret")}`}
        </span>
        {!broad && (
          <span className="key-card-items">
            {k.categories.map((c) => <span key={`c-${c}`} className="chip chip-soft"><Folder size={11} aria-hidden /> {c}</span>)}
            {k.secrets.slice(0, 6).map((s) => <span key={`s-${s}`} className="chip chip-soft">{s}</span>)}
            {k.secrets.length > 6 && <span className="chip chip-soft">+{k.secrets.length - 6} more</span>}
            {k.categories.length + k.secrets.length === 0 && <span className="muted small-text">Nothing yet: asks each time</span>}
          </span>
        )}
        {broad && <span className="muted small-text">Can run with any secret an agent can reach. Consider limiting it.</span>}
        {k.codes?.length > 0 && (
          <span className="muted small-text">2FA codes it may ask for (each use asks you): {k.codes.join(", ")}</span>
        )}
      </div>
      <div className="key-card-foot">
        <span className="muted small-text">Created {timeAgo(k.created)}</span>
        <span className="key-card-actions">
          <button className="button small" onClick={onEdit}><Pencil size={14} /> Change</button>
          <button className="button small danger" onClick={onRevoke} aria-label={`Revoke ${k.name}`}><Trash2 size={14} /> Revoke</button>
        </span>
      </div>
    </article>
  );
}

function keyStatus(k: AccessKey): { label: string; level: "strong" | "reasonable" | "consider" } {
  if (k.expired) return { label: "Expired", level: "consider" };
  if (!k.expires) return { label: "No end date", level: "reasonable" };
  const days = Math.ceil((new Date(k.expires).getTime() - Date.now()) / 86_400_000);
  if (days <= 7) return { label: days <= 1 ? "Ends today" : `Ends in ${days} days`, level: "reasonable" };
  return { label: `Ends ${new Date(k.expires).toLocaleDateString()}`, level: "strong" };
}

function scopeText(k: AccessKey): string {
  if (k.scope === "all") return "Every secret";
  return `${count(k.categories.length, "folder")}, ${count(k.secrets.length, "secret")}`;
}

function count(n: number, noun: string) {
  return `${n} ${noun}${n === 1 ? "" : "s"}`;
}
