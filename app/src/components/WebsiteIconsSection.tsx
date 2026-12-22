import { useMemo, useState } from "react";
import { AlertTriangle, Check, Globe, Pause, Play, RotateCcw, ShieldCheck, Square, Images } from "lucide-react";
import { api, type Secret, type SecretType } from "../api";
import type { Run } from "../App";
import { isImageIcon } from "../iconImages";
import { baseDomain, iconRun, siteOf, unusualSite, useIconRun, type RunItem } from "../iconRun";
import { IconTile, Modal, useToast } from "./ui";

interface Candidate { name: string; host: string; why: string | null }

/**
 * Settings › Website icons: fetch each site's own icon for every secret that has a
 * website and no icon yet. Opt in each time; unusual addresses are held back; the results are
 * reviewed before any is kept. The run itself is in iconRun.ts, so it outlives this screen.
 */
export default function WebsiteIconsSection({ secrets, types, run, onDataChanged, only, onShowAll, bare }: {
  secrets: Secret[]; types: SecretType[]; run: Run; onDataChanged: () => void;
  /** Just these secrets (the ones an import just added), or null/undefined for all. */
  only?: string[] | null;
  onShowAll?: () => void;
  /** Drawn inside another dialog (the review opened from the import banner): no card or heading. */
  bare?: boolean;
}) {
  const toast = useToast();
  const state = useIconRun();
  const [confirm, setConfirm] = useState(false);
  const [include, setInclude] = useState<Set<string>>(new Set());
  // Review choices the person made by clicking a tile (otherwise flagged ones are left out).
  const [choice, setChoice] = useState<Map<string, boolean>>(new Map());
  const [saving, setSaving] = useState(false);

  const { candidates, withIcon } = useMemo(() => {
    const candidates: Candidate[] = [];
    let withIcon = 0;
    const scope = only ? new Set(only) : null;
    for (const s of secrets) {
      if (s.linked || (scope && !scope.has(s.name))) continue;
      const site = siteOf(s, types);
      if (!site) continue;
      if (s.icon) { withIcon++; continue; }
      candidates.push({ name: s.name, host: site.host, why: unusualSite(site.raw) });
    }
    return { candidates, withIcon };
  }, [secrets, types, only]);
  const ordinary = candidates.filter((c) => !c.why);
  const held = candidates.filter((c) => c.why);
  const chosen = [...ordinary, ...held.filter((c) => include.has(c.name))];

  // A spoof check: the same picture already used for a different site (another secret's icon, or
  // another result in this run) is left out until the person looks at it.
  const flags = useMemo(() => {
    const byIcon = new Map<string, { base: string; name: string }[]>();
    const add = (icon: string, host: string, name: string) => {
      const list = byIcon.get(icon) ?? [];
      list.push({ base: baseDomain(host), name });
      byIcon.set(icon, list);
    };
    for (const s of secrets) {
      const site = isImageIcon(s.icon) ? siteOf(s, types) : null;
      if (site) add(s.icon!, site.host, s.name);
    }
    for (const i of state.items) if (i.icon) add(i.icon, i.host, i.name);
    const out = new Map<string, string>();
    for (const i of state.items) {
      if (!i.icon) continue;
      const other = byIcon.get(i.icon)!.find((o) => o.base !== baseDomain(i.host));
      if (other) out.set(i.name, `Same picture as ${leafOf(other.name)}, from a different site`);
    }
    return out;
  }, [secrets, types, state.items]);

  const done = state.items.filter((i) => i.status === "done");
  const failed = state.items.filter((i) => i.status === "failed");
  const working = state.items.filter((i) => i.status === "working");
  const waiting = state.items.filter((i) => i.status === "waiting");
  const keeps = (i: RunItem) => choice.get(i.name) ?? !flags.has(i.name);
  const kept = done.filter(keeps);

  const start = () => {
    setConfirm(false);
    setChoice(new Map());
    iconRun.start(chosen.map(({ name, host }) => ({ name, host })));
  };

  const keep = async () => {
    setSaving(true);
    const ok = await run(async () => {
      for (const i of kept) {
        const s = secrets.find((x) => x.name === i.name);
        // Only secrets that still have no icon: one picked meanwhile is the person's choice.
        if (s && !s.icon) await api.setSecretStyle(i.name, i.icon!, s.color ?? null);
      }
      return true;
    });
    setSaving(false);
    if (ok) {
      toast(kept.length === 1 ? "Kept 1 website icon." : `Kept ${kept.length} website icons.`);
      iconRun.clear();
      onDataChanged();
    }
  };

  return (
    <section className={bare ? "wi" : "card wi"} aria-labelledby={bare ? undefined : "wi-title"}>
      {!bare && <>
        <h2 id="wi-title"><Images size={18} aria-hidden /> Website icons</h2>
        <p className="muted">
          Fetch each site's own icon for secrets that don't have one, so your list is easier to scan.
          Keylo only does this when you ask, and you look over the icons before any is kept.
        </p>
      </>}

      {state.phase === "idle" && (
        <div className="wi-idle">
          {only && (
            <div className="wi-scope">
              <span>Just the secrets you imported</span>
              <button type="button" className="link-button" onClick={onShowAll}>Show all</button>
            </div>
          )}
          <div className="wi-stats">
            <span><b>{candidates.length}</b> without an icon</span>
            <span><b>{withIcon}</b> already have one</span>
          </div>
          <button className="button primary" disabled={candidates.length === 0} onClick={() => { setInclude(new Set()); setConfirm(true); }}>
            <Globe size={15} /> Get website icons…
          </button>
          {candidates.length === 0 && <small className="muted">Every secret with a website already has an icon.</small>}
        </div>
      )}

      {(state.phase === "running" || state.phase === "paused") && (
        <div className="wi-run" aria-live="polite">
          <div className="wi-run-head">
            <strong>{state.phase === "paused" ? "Paused" : "Getting website icons…"}</strong>
            <span className="muted small-text">{done.length + failed.length} of {state.items.length}</span>
          </div>
          <div className="wi-bar" role="progressbar" aria-valuemin={0} aria-valuemax={state.items.length} aria-valuenow={done.length + failed.length}>
            <span className="ok" style={{ width: `${(done.length / state.items.length) * 100}%` }} />
            <span className="bad" style={{ width: `${(failed.length / state.items.length) * 100}%` }} />
          </div>
          <div className="wi-stats">
            <span><b>{done.length}</b> done</span>
            {failed.length > 0 && <span className="wi-bad"><b>{failed.length}</b> couldn't get</span>}
            <span><b>{working.length}</b> working</span>
            <span><b>{waiting.length}</b> waiting</span>
          </div>
          <ul className="wi-list">
            {[...working, ...failed, ...done.slice(-6).reverse(), ...waiting.slice(0, 4)].map((i) => (
              <li key={i.name}>
                <IconTile icon={i.icon ?? null} color={null} size={24} fallback={Globe} />
                <span className="wi-name"><strong>{leafOf(i.name)}</strong><small className="muted">{i.host}</small></span>
                <span className={`wi-state ${i.status}`}>{STATUS[i.status](i)}</span>
              </li>
            ))}
          </ul>
          <div className="wi-actions">
            {state.phase === "running"
              ? <button className="button" onClick={iconRun.pause}><Pause size={14} /> Pause</button>
              : <button className="button" onClick={iconRun.resume}><Play size={14} /> Resume</button>}
            <button className="button" onClick={iconRun.stop}><Square size={13} /> Stop and review</button>
          </div>
          <small className="muted">You can close Settings; it keeps going.</small>
        </div>
      )}

      {state.phase === "review" && (
        <div className="wi-review">
          <strong>{done.length === 0 ? "No icons this time" : `${done.length} new ${done.length === 1 ? "icon" : "icons"}. Look them over`}</strong>
          {done.length > 0 && <small className="muted">Click any that look wrong to leave them out.{failed.length > 0 && ` ${failed.length} ${failed.length === 1 ? "site" : "sites"} had none.`}</small>}
          {done.length > 0 && (
            <div className="wi-grid">
              {done.map((i) => {
                const on = keeps(i);
                return (
                  <button key={i.name} type="button" aria-pressed={on} className={`wi-tile${on ? "" : " off"}`}
                    title={`${i.name} · ${i.host}`}
                    onClick={() => setChoice((m) => new Map(m).set(i.name, !on))}>
                    <IconTile icon={i.icon} color={null} size={36} />
                    <span className="wi-tile-name">{leafOf(i.name)}</span>
                    <small className={on ? "wi-keep" : "wi-left"}>{on ? <><Check size={11} /> Keep</> : "Left out"}</small>
                  </button>
                );
              })}
            </div>
          )}
          {[...flags].filter(([n]) => done.some((d) => d.name === n)).map(([n, why]) => (
            <div key={n} className="wi-warn"><AlertTriangle size={15} /><span><b>{leafOf(n)}</b>: {why}. Left out until you click it.</span></div>
          ))}
          <div className="wi-actions">
            {failed.length > 0 && <button className="link-button wi-retry" onClick={iconRun.retryFailed}><RotateCcw size={13} /> Try the {failed.length} again</button>}
            <button className="button" disabled={saving} onClick={iconRun.clear}>{done.length ? "Discard all" : "Done"}</button>
            {done.length > 0 && (
              <button className="button primary" disabled={saving || kept.length === 0} onClick={keep}>
                Keep {kept.length} {kept.length === 1 ? "icon" : "icons"}
              </button>
            )}
          </div>
        </div>
      )}

      {confirm && (
        <Modal icon={Images} title="Get website icons" onClose={() => setConfirm(false)}
          footer={<>
            <button className="button" onClick={() => setConfirm(false)}>Cancel</button>
            <button className="button primary" disabled={chosen.length === 0} onClick={start}>
              Get {chosen.length} {chosen.length === 1 ? "icon" : "icons"}
            </button>
          </>}>
          <div className="wi-confirm">
            <div className="wi-stats big">
              <span><b>{ordinary.length}</b> will get an icon</span>
              <span><b>{withIcon}</b> already have one (kept)</span>
              {held.length > 0 && <span className="wi-held-count"><b>{held.length}</b> held back</span>}
            </div>
            {held.length > 0 && (
              <div className="wi-held">
                <div className="wi-held-head"><AlertTriangle size={14} /> Held back: these addresses look unusual</div>
                {held.map((c) => (
                  <label key={c.name}>
                    <span><b>{leafOf(c.name)}</b> <span className="muted">· {c.host}. {c.why}</span></span>
                    <span className="wi-include">
                      <input type="checkbox" checked={include.has(c.name)}
                        onChange={(e) => setInclude((s) => { const n = new Set(s); if (e.target.checked) n.add(c.name); else n.delete(c.name); return n; })} />
                      Include
                    </span>
                  </label>
                ))}
              </div>
            )}
            <div className="wi-note">
              <ShieldCheck size={16} />
              <span>
                Keylo asks each site directly, so each site sees a visit from you. Nothing about your secrets
                is sent. Every picture is checked and redrawn by Keylo before it's shown, and nothing is kept
                until you look the icons over.
              </span>
            </div>
          </div>
        </Modal>
      )}
    </section>
  );
}

const leafOf = (name: string) => name.split("/").pop() ?? name;

const STATUS: Record<RunItem["status"], (i: RunItem) => string> = {
  waiting: () => "Waiting",
  working: () => "Asking the site…",
  done: () => "Got it",
  failed: (i) => i.error ?? "No icon found",
};
