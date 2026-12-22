import { useEffect, useMemo, useState } from "react";
import { AlertOctagon, Check, ExternalLink, Eye, KeyRound, Lock, Mail, MonitorSmartphone, Smartphone, Vault, type LucideIcon, Siren } from "lucide-react";
import { api, message, type DeviceReads, type Exposure, type PanicPlan, type PanicState, type Secret, type SyncStatus } from "../api";
import type { Run } from "../App";
import InfoTip from "./InfoTip";
import { useToast } from "./ui";
import Select from "./Select";

type Choice = "email" | "password" | "device" | "vault";

const CHOICES: { id: Choice; label: string; hint: string; icon: LucideIcon; reach: string }[] = [
  { id: "email", label: "An email account", hint: "Someone may be able to reset your other passwords through it.", icon: Mail, reach: "Every account it can reset" },
  { id: "password", label: "One password", hint: "It leaked, or you typed it somewhere you shouldn't have.", icon: KeyRound, reach: "Every login that uses it" },
  { id: "device", label: "A phone or computer", hint: "Lost, stolen, or running something you don't trust.", icon: MonitorSmartphone, reach: "That device's access" },
  { id: "vault", label: "My whole Keylo vault", hint: "Your passphrase or a copy of your vault may be out there.", icon: Vault, reach: "Everything in Keylo" },
];

/**
 * Security → Panic button. Three steps: cut off access now, remove your other devices, then change
 * the passwords that matter most, in order. The vault key is replaced when you lock.
 */
export default function PanicTab({ run, secrets, onLock, onOpenSecret }: {
  run: Run;
  secrets: Secret[];
  onLock: () => Promise<void>;
  onOpenSecret: (name: string) => void;
}) {
  const toast = useToast();
  const [state, setState] = useState<PanicState | null>(null);
  const [plan, setPlan] = useState<PanicPlan | null>(null);
  const [sync, setSync] = useState<SyncStatus | null>(null);
  const [kinds, setKinds] = useState<{ id: string; label: string }[]>([]);
  const [choice, setChoice] = useState<Choice>("email");
  const [value, setValue] = useState("");
  const [busy, setBusy] = useState(false);
  const [preview, setPreview] = useState<PanicPlan | null>(null);
  const [removing, setRemoving] = useState<Set<string>>(new Set());
  // Which devices read secrets (the exposed one, for a password) in the last 30 days, from the
  // activity they shared.
  const [reads, setReads] = useState<DeviceReads[]>([]);

  const load = async () => {
    const s = await api.panicStatus();
    setState(s);
    if (s.started) setPlan(await api.panicPlan().catch(() => null));
    const st = await api.syncStatus().catch(() => null);
    setSync(st);
    setRemoving(new Set((st?.devices ?? []).filter((d) => !d.thisDevice && d.standing !== "removed").map((d) => d.id)));
    const secret = s.exposure?.kind === "password" ? s.exposure.value : null;
    if (st) setReads(await api.secretReaders(secret, 30).catch(() => []));
  };
  useEffect(() => {
    load().catch(() => {});
    api.panicKinds().then(setKinds).catch(() => {});
  }, []);

  const emails = useMemo(() => {
    const out = new Set<string>();
    for (const s of secrets) if (s.username?.includes("@")) out.add(s.username.trim().toLowerCase());
    return [...out].sort();
  }, [secrets]);

  const exposure = (): Exposure | null => {
    if (choice === "device" || choice === "vault") return { kind: choice };
    const v = value.trim();
    return v ? { kind: choice, value: v } : null;
  };

  const cutOff = () => {
    const e = exposure();
    if (!e) return;
    run(async () => {
      setBusy(true);
      try {
        const r = await api.panicCutoff(e);
        setState(r.state);
        setPlan(await api.panicPlan(e));
        toast(`Access cut off: ${r.state.keysRevoked} key${r.state.keysRevoked === 1 ? "" : "s"} revoked, ${r.stopped} agent program${r.stopped === 1 ? "" : "s"} stopped.`);
        if (r.problems.length) toast(r.problems.join(" "));
      } finally {
        setBusy(false);
      }
    });
  };

  const removeDevices = () => run(async () => {
    const removed = await api.panicRemoveDevices([...removing]);
    toast(removed.length ? `Removed ${removed.join(", ")}. The devices left have a new sync key.` : "No devices removed.");
    await load();
  });

  const mark = (name: string, done: boolean) => {
    setPlan((p) => p && {
      ...p,
      accounts: p.accounts.map((a) => (a.name === name ? { ...a, done } : a)),
      keys: p.keys.map((k) => (k.name === name ? { ...k, done } : k)),
      done: p.done + (done ? 1 : -1),
    });
    api.panicMark(name, done).catch((e) => toast(message(e)));
  };

  const setKind = (name: string, kind: string) => run(async () => {
    await api.panicSetKind(name, kind || null);
    if (preview) setPreview(await api.panicPreview(preview.exposure));
    else setPlan(await api.panicPlan());
  });

  const showPreview = () => {
    const e = exposure();
    if (!e) return;
    run(async () => {
      setBusy(true);
      try {
        setPreview(await api.panicPreview(e));
      } finally {
        setBusy(false);
      }
    });
  };

  const finish = () => run(async () => {
    await api.panicFinish();
    setState(await api.panicStatus());
    setPlan(null);
  });

  const others = (sync?.devices ?? []).filter((d) => !d.thisDevice && d.standing !== "removed");

  return (
    <main className="page wide security-page panic-page">
      <div className="card-header security-head">
        <div>
          <h1 className="page-title"><AlertOctagon size={22} /> Panic button <InfoTip topic="security.panic" /></h1>
          <p className="muted">
            Think an account, a device or your vault was exposed? Cut off access now, then change the passwords that
            matter most, in order.
          </p>
        </div>
      </div>

      {!state?.started ? (
        <>
        <section className="card panic-start">
          <h2><Siren size={18} aria-hidden /> What do you think was exposed?</h2>
          <div className="panic-choices" role="radiogroup">
            {CHOICES.map((c) => (
              <label key={c.id} className={`choice-tile panic-choice ${c.id}${choice === c.id ? " selected" : ""}`}>
                <input type="radio" name="exposure" checked={choice === c.id} onChange={() => { setChoice(c.id); setValue(""); setPreview(null); }} />
                <span className="panic-choice-icon" aria-hidden><c.icon size={22} /></span>
                {choice === c.id && <span className="panic-choice-check" aria-hidden><Check size={14} /></span>}
                <strong>{c.label}</strong>
                <small className="muted">{c.hint}</small>
                <span className="panic-choice-reach">{c.reach}</span>
              </label>
            ))}
          </div>
          {choice === "email" && (
            <label className="field panic-field">
              <span>Which email address?</span>
              <input list="panic-emails" value={value} onChange={(e) => { setValue(e.target.value); setPreview(null); }} placeholder="you@gmail.com" />
              <datalist id="panic-emails">{emails.map((e) => <option key={e} value={e} />)}</datalist>
            </label>
          )}
          {choice === "password" && (
            <label className="field panic-field">
              <span>Which secret's password?</span>
              <input list="panic-secrets" value={value} onChange={(e) => { setValue(e.target.value); setPreview(null); }} placeholder="Start typing a name" />
              <datalist id="panic-secrets">{secrets.map((s) => <option key={s.name} value={s.name} />)}</datalist>
            </label>
          )}
          <p className="muted">
            Cutting off access revokes every agent's key, stops agents and sandboxes, and ends access for apps Keylo
            started. This computer stays unlocked. When you lock, Keylo replaces its vault key and you choose a new
            passphrase.
          </p>
          <div className="panic-actions">
            <button className="button danger-fill" disabled={busy || !exposure()} onClick={cutOff}>
              <AlertOctagon size={16} /> Cut off access now
            </button>
            <button className="button" disabled={busy || !exposure()} onClick={showPreview}>
              <Eye size={16} /> Preview the plan
            </button>
          </div>
          <p className="muted small-text">Preview the plan to see what you'd change, in order. It changes nothing.</p>
        </section>
        {preview && (
          <section className="card panic-step panic-preview">
            <h2><Eye size={18} /> Preview: the passwords you'd change</h2>
            <p className="muted">
              Nothing has been cut off or changed. Use this to check the order, fix any account that's the wrong kind,
              and try the Change password links. Kinds you pick here are kept.
            </p>
            <PlanList plan={preview} kinds={kinds} onSetKind={setKind} onOpenSecret={onOpenSecret} run={run} />
          </section>
        )}
        </>
      ) : (
        <>
          <section className="card panic-step">
            <h2><Check size={18} /> 1. Access cut off</h2>
            <p>
              {state.keysRevoked} access key{state.keysRevoked === 1 ? "" : "s"} revoked
              {state.cutoffAt && <> on {new Date(state.cutoffAt).toLocaleString()}</>}. Agents and apps have to be
              given access again.
            </p>
            {state.rekeyPending ? (
              <p>
                <strong>Still to do:</strong> replace the vault key. It happens when you lock, with a new passphrase.{" "}
                <button className="button" onClick={() => onLock()}><Lock size={15} /> Lock and replace it now</button>
              </p>
            ) : (
              <p><Check size={14} /> Vault key replaced{state.rekeyedAt && <> on {new Date(state.rekeyedAt).toLocaleString()}</>}.</p>
            )}
          </section>

          {sync && (
            <section className="card panic-step">
              <h2><Smartphone size={18} /> 2. Your other devices</h2>
              {others.length === 0 ? (
                <p className="muted">
                  {state.devicesRemoved.length ? `Removed: ${state.devicesRemoved.join(", ")}.` : "No other devices sync with this one."}
                </p>
              ) : (
                <>
                  <p>
                    Removing a device gives the devices left a new sync key, so a lost or stolen one can't read anything
                    saved after. You can add a device again later with a join code.
                  </p>
                  <ul className="panic-devices">
                    {others.map((d) => (
                      <li key={d.id}>
                        <label>
                          <input type="checkbox" checked={removing.has(d.id)} onChange={(e) => {
                            const next = new Set(removing);
                            if (e.target.checked) next.add(d.id); else next.delete(d.id);
                            setRemoving(next);
                          }} />
                          {" "}{d.name} <small className="muted">{d.platform}, last synced {new Date(d.syncedAt).toLocaleDateString()}</small>
                        </label>
                        <DeviceReadsNote r={reads.find((x) => x.deviceId === d.id)} secret={state.exposure?.kind === "password" ? state.exposure.value : null} />
                      </li>
                    ))}
                  </ul>
                  <p className="muted small-text">
                    Reads come from the activity each device shared. A device that keeps its activity to itself, or was
                    taken over, can leave reads out.
                  </p>
                  <button className="button danger" disabled={removing.size === 0} onClick={removeDevices}>
                    Remove {removing.size === others.length ? "all" : removing.size} from sync
                  </button>
                </>
              )}
            </section>
          )}

          {plan && (
            <section className="card panic-step">
              <h2><KeyRound size={18} /> {sync ? 3 : 2}. Change these passwords <span className="muted">({plan.done} of {plan.total} done)</span></h2>
              <p className="muted">
                Most important first. Change each one on the site itself, then save the new password in Keylo and check it
                off.
              </p>
              <PlanList plan={plan} kinds={kinds} onMark={mark} onSetKind={setKind} onOpenSecret={onOpenSecret} run={run} />
            </section>
          )}

          <section className="card panic-note">
            <p>
              <strong>What this can't undo:</strong> anything already copied stays readable to whoever has it. A copy of
              your vault opens with your old passphrase, an old backup with its password, and a password someone saw is
              theirs. That's why changing the passwords above is the step that protects you. Make a new backup when
              you're done, and publish again to servers you use with Keylo.
            </p>
            <button className="button" disabled={state.rekeyPending} onClick={finish}
              title={state.rekeyPending ? "Lock Keylo first, to replace its vault key." : undefined}>
              <Check size={15} /> I'm done
            </button>
          </section>
        </>
      )}
    </main>
  );
}

/** The ranked rows. Without `onMark` (a preview) there are no done boxes. */
function PlanList({ plan, kinds, onMark, onSetKind, onOpenSecret, run }: {
  plan: PanicPlan;
  kinds: { id: string; label: string }[];
  onMark?: (name: string, done: boolean) => void;
  onSetKind: (name: string, kind: string) => void;
  onOpenSecret: (name: string) => void;
  run: Run;
}) {
  return (
    <>
      {plan.accounts.length === 0 && <p className="muted">Nothing in your vault is tied to what was exposed.</p>}
      <ol className="panic-list">
        {plan.accounts.map((a) => (
          <li key={a.name} className={a.done ? "done" : undefined}>
            {onMark && <input type="checkbox" aria-label={`Done: ${a.name}`} checked={a.done} onChange={(e) => onMark(a.name, e.target.checked)} />}
            <div className="panic-item">
              <div className="panic-item-head">
                <button className="link-button" onClick={() => onOpenSecret(a.name)}>{a.name}</button>
                <Select compact value={a.kindSource === "chosen" ? a.kind : ""} ariaLabel="Kind of account"
                  onChange={(v) => onSetKind(a.name, v)}
                  options={[{ value: "", label: a.kindSource === "chosen" ? "Work it out" : a.kindLabel }, ...kinds.map((k) => ({ value: k.id, label: k.label }))]} />
              </div>
              <ul className="panic-why">{a.why.map((w) => <li key={w}>{w}</li>)}</ul>
            </div>
            {a.changeUrl && (
              <button className="button" onClick={() => run(() => api.panicOpenChange(a.name))}>
                Change password <ExternalLink size={14} />
              </button>
            )}
          </li>
        ))}
      </ol>
      {plan.keys.length > 0 && (
        <>
          <h3>Replace these keys too</h3>
          <p className="muted">API keys, SSH keys and similar. Make a new one where it was issued, save it, then delete the old one there.</p>
          <ul className="panic-list">
            {plan.keys.map((k) => (
              <li key={k.name} className={k.done ? "done" : undefined}>
                {onMark && <input type="checkbox" aria-label={`Done: ${k.name}`} checked={k.done} onChange={(e) => onMark(k.name, e.target.checked)} />}
                <div className="panic-item">
                  <button className="link-button" onClick={() => onOpenSecret(k.name)}>{k.name}</button>
                  {k.why.length > 0 && <ul className="panic-why">{k.why.map((w) => <li key={w}>{w}</li>)}</ul>}
                </div>
              </li>
            ))}
          </ul>
        </>
      )}
    </>
  );
}

/** What a device read in the last 30 days, from the activity it shared. */
function DeviceReadsNote({ r, secret }: { r: DeviceReads | undefined; secret: string | null }) {
  if (!r) return <div className="muted small-text">{secret ? `No reads of ${secret} shared in the last 30 days.` : "No reads shared in the last 30 days."}</div>;
  const times = `${r.reads} time${r.reads === 1 ? "" : "s"}`;
  const last = r.last ? `, last ${new Date(r.last).toLocaleString()}` : "";
  return (
    <div className="small-text">
      {secret ? `Read ${secret} ${times} in the last 30 days${last}.` : `Read ${r.secrets} secret${r.secrets === 1 ? "" : "s"} (${times}) in the last 30 days${last}.`}
    </div>
  );
}
