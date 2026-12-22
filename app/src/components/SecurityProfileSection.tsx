import { api, type SecurityProfile } from "../api";
import { ShieldHalf, Timer } from "lucide-react";
import type { Run } from "../App";
import { describe, LEVELS, levelInfo, USAGES, type Level, type Usage } from "../profile";
import Shield from "./Shield";
import { useToast } from "./ui";
import Loading from "./Loading";

/**
 * Settings → Security profile: the level (Relaxed to Paranoid) with what it sets, Custom when a
 * setting was changed by hand (with the way back), and "How will you use Keylo?". The settings
 * themselves are fine-tuned below this section (SettingsView's Identity check card).
 */
export default function SecurityProfileSection({ profile, verifierName, score, run, onChanged }: {
  profile: SecurityProfile | null;
  verifierName: string;
  score: number | null;
  run: Run;
  onChanged: (p: SecurityProfile) => void;
}) {
  const toast = useToast();
  if (!profile) return <Loading />;
  const custom = profile.level === null;
  const shown = custom ? null : levelInfo(profile.level);
  const base = levelInfo(profile.nearest)!;
  const baseSettings = profile.levels.find((l) => l.id === profile.nearest)!.settings;
  const rows = describe(profile.current, verifierName);
  const baseRows = describe(baseSettings, verifierName);
  const differs = rows.filter((r, i) => r.value !== baseRows[i].value);

  const choose = async (level: Level | null, usage: Usage | null) => {
    const p = await run(() => api.setSecurityProfile(level, usage));
    if (p) {
      onChanged(p);
      toast(level ? `Security profile: ${levelInfo(level)?.label}.` : "Saved.");
    }
  };

  return (
    <>
      <section className={`card profile-card lvl-${custom ? "custom" : profile.level}`} aria-label="Security profile">
        <div className="profile-head">
          <Shield level={custom ? null : profile.level} size={56} />
          <div className="profile-head-text">
            <div className="profile-name">{shown ? shown.label : "Custom"}</div>
            <div className="muted small-text">{shown ? shown.blurb : `Your own mix of settings. Closest to ${base.label}.`}</div>
          </div>
          {score !== null && <div className="profile-score muted small-text">Security score<br /><b>{score}</b></div>}
        </div>

        {custom && (
          <div className="profile-custom" role="status">
            <span>
              You changed {differs.length === 1 ? <b>{differs[0].label}</b> : <b>{differs.length} settings</b>} by hand, so this is a
              Custom profile. The closest level is <b className={`lvl-text lvl-${base.id}`}>{base.label}</b>.
            </span>
            <button type="button" className="button small" onClick={() => choose(base.id, null)}>Back to {base.label}</button>
          </div>
        )}

        <div role="radiogroup" aria-label="Level" className="profile-levels">
          {LEVELS.map((l) => {
            const on = !custom && profile.level === l.id;
            return (
              <button key={l.id} type="button" role="radio" aria-checked={on} className={`profile-level lvl-${l.id}${on ? " on" : ""}`}
                onClick={() => !on && choose(l.id, null)}>
                <Shield level={l.id} size={26} />
                <span><b>{l.label}</b><small className="muted">{l.short}</small></span>
              </button>
            );
          })}
        </div>
        <p className="muted small-text">A stricter level asks for {verifierName} as any settings change does. A looser one always asks for it, even when Keylo is set to never ask.</p>

        <table className="profile-table">
          <tbody>
            {rows.map((r, i) => (
              <tr key={r.key} className={custom && r.value !== baseRows[i].value ? "changed" : undefined}>
                <td>{r.label}</td>
                <td>{r.value}{custom && r.value !== baseRows[i].value && <small className="muted"> ({base.label}: {baseRows[i].value})</small>}</td>
              </tr>
            ))}
          </tbody>
        </table>
        <p className="muted small-text">
          Always on, at every level: encryption, {verifierName} to unlock, locking when the screen locks or Keylo quits, and your
          approval before an agent gets a secret it hasn't had. Your master passphrase isn't part of a profile: set it under General.
        </p>
      </section>

      <section className="card" aria-label="Where to keep 2FA codes">
        <h2><Timer size={18} aria-hidden /> Where to keep 2FA codes</h2>
        <p className="muted">
          Keylo can keep a login's one-time code next to its password. That's handy, but anyone who gets into Keylo then has
          both. For your email, bank and other key accounts, a passkey or a separate authenticator app is safer. Doctor lists
          the ones to look at.
        </p>
        <label className="switch-row">
          <span className="switch-text">
            <strong>Keep 2FA codes separate</strong>
            <small className="muted">
              {profile.current.keepCodesSeparate
                ? "Keylo won't save a one-time code in a login that has a password, anywhere: the app, your phone, the keylo command or an import. Codes you already saved stay."
                : "Off: you can keep a login's code with its password. The Paranoid level turns this on."}
            </small>
          </span>
          <input type="checkbox" role="switch" className="switch" checked={profile.current.keepCodesSeparate}
            onChange={async (e) => {
              const on = e.target.checked;
              const p = await run(() => api.setKeepCodesSeparate(on));
              if (p) {
                onChanged(p);
                toast(on ? "Keylo will keep 2FA codes separate." : "2FA codes can go with passwords again.");
              }
            }} />
        </label>
      </section>

      <section className="card" aria-label="How will you use Keylo?">
        <h2><ShieldHalf size={18} aria-hidden /> How will you use Keylo?</h2>
        <p className="muted">
          What you leave out is refused outright, not just hidden: the keylo command, agents and apps get a short message saying
          why, and Activity lists each try. The browser extension and your phone's autofill always work.
        </p>
        <div className="usage-choices">
          {USAGES.map((u) => (
            <button key={u.id} type="button" aria-pressed={profile.usage === u.id} className={`usage-choice${profile.usage === u.id ? " on" : ""}`}
              onClick={() => profile.usage !== u.id && choose(null, u.id)}>
              <b>{u.title}</b>
              <small className="muted">{u.sub}</small>
            </button>
          ))}
        </div>
      </section>
    </>
  );
}
