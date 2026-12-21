import { useEffect, useRef, useState, type CSSProperties } from "react";
import { Check, Eye, EyeOff, KeyRound, MonitorSmartphone, PartyPopper, ShieldCheck, Sparkles, Wand2, type LucideIcon } from "lucide-react";
import { api, type SecurityProfile } from "../api";
import type { Run } from "../App";
import { describe, dismissSetup, LEVELS, levelInfo, USAGES, usageInfo, type Level, type Usage } from "../profile";
import Shield from "./Shield";
import { PrintPassphraseButton } from "./PaperExport";

/** The wizard's stops, each with a glyph; the passphrase stop only where the vault asks for one. */
const stops = (askPass: boolean): [string, LucideIcon][] => [
  ["Welcome", Sparkles], ["Use", MonitorSmartphone], ["Protection", ShieldCheck],
  ...(askPass ? [["Passphrase", KeyRound] as [string, LucideIcon]] : []), ["Done", PartyPopper],
];

/**
 * First run, on an empty vault: welcome → "How will you use Keylo?" → "How careful should Keylo
 * be?" (a slider of the four levels, with what the picked one sets) → a master passphrase (Windows
 * and macOS, when the vault has none; skippable) → done. The profile is saved when you leave the
 * slider. There's no way past it without choosing: Balanced and "All of it" are preselected.
 */
export function SetupWizard({ profile, verifierName, platform, run, onDone, onImport }: {
  profile: SecurityProfile;
  verifierName: string;
  platform: string;
  run: Run;
  onDone: (p: SecurityProfile | null) => void;
  onImport: () => void;
}) {
  const [step, setStep] = useState(0);
  // The step before this one, so the next step drifts in from the side you're heading to.
  const prevStep = useRef(0);
  useEffect(() => { prevStep.current = step; }, [step]);
  const [usage, setUsage] = useState<Usage>(profile.usage);
  const [level, setLevel] = useState<Level>(profile.level ?? profile.nearest);
  const [saved, setSaved] = useState<SecurityProfile | null>(null);
  // The level's first few settings say what it means day to day; the rest wait behind "See all".
  const [allSettings, setAllSettings] = useState(false);
  const idx = LEVELS.findIndex((l) => l.id === level);
  const cur = LEVELS[idx];
  const settings = profile.levels.find((l) => l.id === level)!.settings;
  const base = describe(profile.levels.find((l) => l.id === "balanced")!.settings, verifierName);
  const rows = describe(settings, verifierName);

  // The passphrase step shows where the vault can take one (Windows, macOS) and has none yet.
  const [askPass, setAskPass] = useState(false);
  useEffect(() => {
    if (platform !== "Windows" && platform !== "macOS") return;
    api.vaultHasPassphrase().then((h) => setAskPass(!h)).catch(() => setAskPass(false));
  }, [platform]);
  const [passSet, setPassSet] = useState(false);
  const steps = askPass ? 5 : 4;
  const done = steps - 1;

  const finish = async () => {
    const p = await run(() => api.setSecurityProfile(level, usage));
    if (p) { dismissSetup(); setSaved(p); setStep(3); }
  };

  return (
    <div className="setup-backdrop" role="dialog" aria-modal="true" aria-label="Set up Keylo">
      <div className="setup-card">
        {/* Stops on a track that fills as you go: each has a glyph, done ones show a check, the current one glows. */}
        <ol className="setup-steps" aria-label={`Step ${step + 1} of ${steps}`}
          style={{ "--fill": step / (steps - 1) } as CSSProperties}>
          {stops(askPass).map(([label, Icon], i) => (
            <li key={label} className={i < step ? "done" : i === step ? "now" : undefined} aria-current={i === step ? "step" : undefined}>
              <span className="setup-dot" aria-hidden="true">
                {i < step ? <Check size={15} strokeWidth={3} /> : <Icon size={15} strokeWidth={2.2} />}
              </span>
              <span className="setup-label">{label}</span>
            </li>
          ))}
        </ol>

        {/* Keyed by step, so each step fades in, drifting from the side you're heading to. */}
        <div key={step} className={`setup-stage${step < prevStep.current ? " back" : ""}`}>
        {step === 0 && (
          <div className="setup-center">
            <Shield level={level} size={64} />
            <h1>Welcome to Keylo</h1>
            <p className="muted">{askPass ? "A few quick steps" : "Two quick questions"}, then you're in. You can change all of it later in Settings.</p>
            <ol className="setup-list">
              <li>How will you use Keylo? This sets what Keylo lets other programs do.</li>
              <li>How careful should Keylo be? This sets how often it asks for {verifierName}.</li>
              {askPass && <li>A master passphrase, so a copy of your vault is useless without it.</li>}
            </ol>
            <div className="setup-row">
              <button type="button" className="button primary" onClick={() => setStep(1)}>Get started</button>
            </div>
          </div>
        )}

        {step === 1 && (
          <div className="setup-body">
            <h1>How will you use Keylo?</h1>
            <p className="muted">What you leave out is refused, not just hidden: if a program tries it, Keylo says no and lists the try in Activity.</p>
            <div className="setup-usages" role="radiogroup" aria-label="How will you use Keylo?">
              {USAGES.map((u) => (
                <button key={u.id} type="button" role="radio" aria-checked={usage === u.id} className={`usage-choice${usage === u.id ? " on" : ""}`}
                  onClick={() => setUsage(u.id)}>
                  <b>{u.title}</b>
                  <small className="muted">{u.sub}</small>
                </button>
              ))}
            </div>
            <p className="muted small-text">The browser extension and your phone's autofill work with every choice.</p>
          </div>
        )}

        {step === 2 && (
          <div className="setup-body">
            <h1>How careful should Keylo be?</h1>
            <p className="muted">Slide toward Paranoid and Keylo asks for {verifierName} more often. Balanced suits most people.</p>
            <div className="setup-slider-wrap">
              <div className={`setup-shield lvl-${level}`}>
                <Shield level={level} size={120} />
                <b className="lvl-text">{cur.label}</b>
                <span className="muted small-text">{cur.blurb}</span>
              </div>
              <div className="setup-slider-side">
                <div role="radiogroup" aria-label="Security profile" className={`setup-slider lvl-${level}`}
                  onKeyDown={(e) => {
                    const d = e.key === "ArrowRight" || e.key === "ArrowUp" ? 1 : e.key === "ArrowLeft" || e.key === "ArrowDown" ? -1 : 0;
                    if (d) { e.preventDefault(); setLevel(LEVELS[Math.min(3, Math.max(0, idx + d))].id); }
                  }}>
                  <div className="setup-track">{LEVELS.map((l, i) => <span key={l.id} className={i <= idx ? "on" : undefined} />)}</div>
                  <div className="setup-stops">
                    {LEVELS.map((l) => (
                      <button key={l.id} type="button" role="radio" aria-checked={l.id === level} tabIndex={l.id === level ? 0 : -1}
                        className={`setup-stop lvl-${l.id}${l.id === level ? " on" : ""}`} onClick={() => setLevel(l.id)}>{l.label}</button>
                    ))}
                  </div>
                </div>
                <div className={`setup-rows lvl-${level}`}>
                  {rows.map((r, i) => (allSettings || i < 4) && (
                    <div key={r.key} className={level !== "balanced" && r.value !== base[i].value ? "changed" : undefined}>
                      <span className="muted">{r.label}</span><b>{r.value}</b>
                    </div>
                  ))}
                </div>
                <button type="button" className="link-button small-text setup-all" aria-expanded={allSettings} onClick={() => setAllSettings((a) => !a)}>
                  {allSettings ? "Show fewer settings" : `See all ${rows.length} settings`}
                </button>
              </div>
            </div>
            <p className="muted small-text">Every level keeps your secrets encrypted, unlocks with {verifierName}, and asks you before an agent gets a secret it hasn't had.</p>
          </div>
        )}

        {askPass && step === 3 && (
          <PassphraseStep verifierName={verifierName} platform={platform} run={run}
            onDone={(set) => { setPassSet(set); setStep(4); }} />
        )}

        {step === done && (
          <div className="setup-center">
            <Shield level={saved?.level ?? level} size={72} />
            <h1>You're all set</h1>
            <div className="setup-row">
              <span className="setup-pill">{usageInfo(saved?.usage ?? usage).title}</span>
              <span className={`setup-pill lvl lvl-${level}`}>{levelInfo(level)?.label} profile</span>
              {passSet && <span className="setup-pill">Master passphrase</span>}
            </div>
            <p className="muted">The shield in the bottom corner shows your profile. Change either choice any time in Settings → Security profile.</p>
            <div className="setup-row">
              <button type="button" className="button" onClick={() => { onDone(saved); onImport(); }}>Import passwords</button>
              <button type="button" className="button primary" onClick={() => onDone(saved)}>Open Keylo</button>
            </div>
          </div>
        )}

        {(step === 1 || step === 2) && (
          <div className="setup-nav">
            <button type="button" className="button" onClick={() => setStep(step - 1)}>Back</button>
            <button type="button" className="button primary" onClick={() => (step === 1 ? setStep(2) : finish())}>Continue</button>
          </div>
        )}
        </div>
      </div>
    </div>
  );
}

/**
 * For someone who already uses Keylo: a dialog, shown once, that has to be answered. It starts on
 * "Keep mine" (nothing changes) and says which level their settings are closest to. Esc and a click
 * outside don't close it.
 */
export function PickProfileCard({ profile, verifierName, run, onDone }: {
  profile: SecurityProfile;
  verifierName: string;
  run: Run;
  onDone: (p: SecurityProfile | null) => void;
}) {
  const [pick, setPick] = useState<Level | null>(null);
  const [usage, setUsage] = useState<Usage>(profile.usage);
  const near = levelInfo(profile.nearest)!;
  const now = describe(profile.current, verifierName);
  const nearRows = describe(profile.levels.find((l) => l.id === profile.nearest)!.settings, verifierName);
  const differs = now.map((r, i) => ({ ...r, near: nearRows[i].value })).filter((r) => r.value !== r.near);
  const changing = pick !== null || usage !== profile.usage;

  const save = async () => {
    if (!changing) { dismissSetup(); onDone(null); return; }
    const p = await run(() => api.setSecurityProfile(pick, usage !== profile.usage ? usage : null));
    if (p) { dismissSetup(); onDone(p); }
  };

  return (
    <div className="setup-backdrop" role="dialog" aria-modal="true" aria-label="Pick your security profile">
    <section className="pick-card">
      <div className="pick-head">
        <Shield level={profile.level} size={40} />
        <div>
          <h2>New: pick a security profile</h2>
          <p className="muted">
            A profile sets how often Keylo asks for {verifierName}, in one choice. Nothing has changed yet.{" "}
            {profile.level
              ? <>Your settings match <b className={`lvl-text lvl-${near.id}`}>{near.label}</b>.</>
              : <>Your settings are closest to <b className={`lvl-text lvl-${near.id}`}>{near.label}</b>, with {differs.length === 1 ? "one difference" : `${differs.length} differences`}.</>}
          </p>
        </div>
      </div>
      {!profile.level && differs.length > 0 && (
        <div className="pick-diff">
          {differs.slice(0, 3).map((d) => (
            <div key={d.key}><span className="muted">{d.label}</span><span><b>{d.value}</b> <span className="muted">({near.label}: {d.near})</span></span></div>
          ))}
          <div><span className="muted">Everything else</span><b>Same as {near.label}</b></div>
        </div>
      )}
      <div className="pick-options" role="radiogroup" aria-label="Security profile">
        <button type="button" role="radio" aria-checked={pick === null} className={`pick-option${pick === null ? " on" : ""}`} onClick={() => setPick(null)}>
          <Shield level={profile.level} size={28} /><b>Keep mine</b><small className="muted">{profile.level ? levelInfo(profile.level)?.label : "Custom"}</small>
        </button>
        {LEVELS.map((l) => (
          <button key={l.id} type="button" role="radio" aria-checked={pick === l.id} className={`pick-option${pick === l.id ? " on" : ""}`} onClick={() => setPick(l.id)}>
            <Shield level={l.id} size={28} /><b>{l.label}</b><small className="muted">{l.id === profile.nearest ? "Closest" : l.short}</small>
          </button>
        ))}
      </div>
      <h3 className="pick-subhead">How will you use Keylo?</h3>
      <div className="usage-choices" role="radiogroup" aria-label="How will you use Keylo?">
        {USAGES.map((u) => (
          <button key={u.id} type="button" role="radio" aria-checked={usage === u.id} className={`usage-choice${usage === u.id ? " on" : ""}`} onClick={() => setUsage(u.id)}>
            <b>{u.title}</b><small className="muted">{u.sub}</small>
          </button>
        ))}
      </div>
      <div className="pick-foot">
        <span className="muted small-text">What you leave out is refused, and each try is listed in Activity.</span>
        <span className="spacer" />
        <button type="button" className="button primary" autoFocus onClick={save}>{changing ? (pick ? `Use ${levelInfo(pick)?.label}` : "Save") : "Keep my settings"}</button>
      </div>
    </section>
    </div>
  );
}

/**
 * A profile chosen on another device: apply it here (with the identity check, as any settings change)
 * or keep this device's. A looser one says plainly that it asks less.
 */
export function ProfileOfferDialog({ profile, verifierName, run, onDone }: {
  profile: SecurityProfile;
  verifierName: string;
  run: Run;
  onDone: (p: SecurityProfile) => void;
}) {
  const offer = profile.offer!;
  const level = levelInfo(offer.level)!;
  const here = levelInfo(profile.level);
  const usageChanges = !!offer.usage && offer.usage !== profile.usage;
  const levelChanges = offer.level !== profile.level;
  const apply = async () => {
    const p = await run(() => api.setSecurityProfile(levelChanges ? offer.level : null, usageChanges ? offer.usage! : null, true));
    if (p) onDone(p);
  };
  const keep = async () => {
    const p = await run(() => api.dismissProfileOffer());
    if (p) onDone(p);
  };
  return (
    <div className="setup-backdrop" role="dialog" aria-modal="true" aria-label="Security profile from another device">
      <section className="pick-card">
        <div className="pick-head">
          <Shield level={offer.level} size={40} />
          <div>
            <h2>{offer.device} changed your security profile</h2>
            <p className="muted">
              {levelChanges && <>It's now <b className={`lvl-text lvl-${level.id}`}>{level.label}</b> there; here it's {here ? here.label : "Custom"}. </>}
              {usageChanges && <>It also uses Keylo for "{usageInfo(offer.usage!).title}". </>}
              {offer.looser
                ? `That asks for ${verifierName} less often, or lets more programs use your secrets. Apply it here only if you made that change.`
                : `Applying it here asks for ${verifierName}, as any settings change does.`}
            </p>
          </div>
        </div>
        <div className="pick-foot">
          <span className="spacer" />
          <button type="button" className="button" onClick={keep}>Keep this device's</button>
          <button type="button" className="button primary" autoFocus onClick={apply}>Apply here</button>
        </div>
      </section>
    </div>
  );
}

/**
 * The wizard's passphrase step: set one now (typed or generated), optionally with Windows Hello /
 * Touch ID unlock on top, or skip it. Saving asks for the identity check, as in Settings.
 */
function PassphraseStep({ verifierName, platform, run, onDone }: {
  verifierName: string;
  platform: string;
  run: Run;
  onDone: (set: boolean) => void;
}) {
  const [next, setNext] = useState("");
  const [again, setAgain] = useState("");
  const [show, setShow] = useState(false);
  const [busy, setBusy] = useState(false);
  const [helloOk, setHelloOk] = useState(false);
  const [hello, setHello] = useState(true);
  const [saved, setSaved] = useState(false);
  useEffect(() => { api.helloAvailable().then(setHelloOk).catch(() => setHelloOk(false)); }, []);

  const generate = async () => {
    const p = await run(() => api.generatePassphrase(6));
    if (p) { setNext(p); setAgain(p); setShow(true); }
  };
  const short = next.length > 0 && next.length < 10;
  const mismatch = again.length > 0 && again !== next;
  const ready = next.length >= 10 && again === next;

  const save = async () => {
    setBusy(true);
    const ok = await run(() => api.setVaultPassphrase(null, next));
    if (ok !== undefined && helloOk && hello) {
      // Unlocking with the gesture is a convenience on top; if it fails, the passphrase still stands.
      await run(() => api.setVaultHello(true, next));
    }
    setBusy(false);
    // Before moving on: a nudge to put it on paper, since nobody can recover it.
    if (ok !== undefined) setSaved(true);
  };

  if (saved) {
    return (
      <>
        <div className="setup-body">
          <h1>Keep a copy of your passphrase</h1>
          <p className="muted">
            Keylo can't recover your passphrase. If you forget it, the vault can't be opened. Print it or
            write it down, and keep the paper somewhere safe, like a locked safe, away from this computer.
          </p>
          <div className="pass-input">
            <input type={show ? "text" : "password"} value={next} readOnly aria-label="Your passphrase" className="mono" />
            <span className="pass-input-actions">
              <button type="button" className="icon-button small" onClick={() => setShow(!show)} title={show ? "Hide" : "Show"} aria-label={show ? "Hide" : "Show"}>{show ? <EyeOff size={15} /> : <Eye size={15} />}</button>
            </span>
          </div>
        </div>
        <div className="setup-nav">
          <PrintPassphraseButton passphrase={next} label="Print it" />
          <button type="button" className="button primary" onClick={() => onDone(true)}>I've saved it</button>
        </div>
      </>
    );
  }

  return (
    <>
      <div className="setup-body">
        <h1>Add a master passphrase</h1>
        <p className="muted">
          Your vault is already encrypted and tied to your {platform} account. A passphrase adds a second lock: a copy
          of the vault, or someone signed in as you, can't open it without it.
        </p>
        <form className="form" onSubmit={(e) => { e.preventDefault(); if (ready && !busy) save(); }}>
          <label className="form-row">
            <span>Passphrase</span>
            {/* The buttons sit inside the field, so both fields line up at full width. */}
            <div className="pass-input">
              <input type={show ? "text" : "password"} value={next} onChange={(e) => setNext(e.target.value)} autoFocus aria-label="Passphrase" autoComplete="new-password" />
              <span className="pass-input-actions">
                <button type="button" className="icon-button small" onClick={() => setShow(!show)} title={show ? "Hide" : "Show"} aria-label={show ? "Hide" : "Show"}>{show ? <EyeOff size={15} /> : <Eye size={15} />}</button>
                <button type="button" className="icon-button small" onClick={generate} title="Make a strong, memorable one" aria-label="Make a strong, memorable one"><Wand2 size={15} /></button>
              </span>
            </div>
          </label>
          {short && <small className="muted">At least 10 characters. A few words work well, or use the wand.</small>}
          <label className="form-row">
            <span>Again</span>
            <div className="pass-input">
              <input type={show ? "text" : "password"} value={again} onChange={(e) => setAgain(e.target.value)} aria-label="Confirm passphrase" autoComplete="new-password"
                aria-invalid={mismatch || undefined} />
            </div>
          </label>
          {mismatch && <small className="bad">The passphrases don't match.</small>}
          {helloOk && (
            <label className="check-row">
              <input type="checkbox" checked={hello} onChange={(e) => setHello(e.target.checked)} />
              <span>Unlock with {verifierName} too, so you rarely type it</span>
            </label>
          )}
          <button type="submit" hidden />
        </form>
        <p className="muted small-text">If you forget it, the vault can't be opened. Next, you can print it to keep somewhere safe.</p>
      </div>
      <div className="setup-nav">
        <button type="button" className="button" onClick={() => onDone(false)}>Skip for now</button>
        <button type="button" className="button primary" disabled={busy || !ready} onClick={save}>{busy ? "Working…" : "Set passphrase"}</button>
      </div>
    </>
  );
}
