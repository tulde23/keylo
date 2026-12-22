import { useMemo, useState } from "react";
import { ArrowLeft, Check, Eye, EyeOff, Merge } from "lucide-react";
import { api, type Secret, type SecretType } from "../api";
import { leaf } from "../categoryTree";
import type { Run } from "../App";
import { Modal, useToast } from "./ui";

// A conflict copy is a secret Keylo saved as "<name> (conflict <device> <YYYY-MM-DD HHMM>)" when two
// devices changed the same secret between syncs — the newest won, this is the losing version.
const CONFLICT_RE = / \(conflict (.+) (\d{4}-\d{2}-\d{2} \d{4})\)$/;

/** The base (winning) name a conflict copy belongs to, plus its device/time, or null if not a copy. */
export function conflictOf(name: string): { base: string; device: string; when: string } | null {
  const m = name.match(CONFLICT_RE);
  return m ? { base: name.slice(0, m.index), device: m[1], when: m[2] } : null;
}

export interface ConflictPair {
  loser: Secret;
  base: string;
  device: string;
  when: string;
  winner: Secret | null; // the kept version at `base` (absent if it was deleted)
}

/** The unresolved sync conflicts in the current secret list. */
export function conflictPairs(secrets: Secret[]): ConflictPair[] {
  const byName = new Map(secrets.map((s) => [s.name, s]));
  return secrets
    .map((loser) => {
      const c = conflictOf(loser.name);
      return c ? { loser, base: c.base, device: c.device, when: c.when, winner: byName.get(c.base) ?? null } : null;
    })
    .filter((p): p is ConflictPair => p !== null)
    .sort((a, b) => a.base.localeCompare(b.base));
}

/**
 * Resolve sync conflicts: for each secret two devices changed, show the kept (newest) version beside
 * the conflict copy and let the user keep one — or both. Nothing is destroyed until the user chooses.
 */
export default function MergeConflicts({ secrets, typeOf, run, onResolved, onClose }: {
  secrets: Secret[];
  typeOf: (s: Secret) => SecretType | undefined;
  run: Run;
  onResolved: () => Promise<void>;
  onClose: () => void;
}) {
  const toast = useToast();
  const pairs = useMemo(() => conflictPairs(secrets), [secrets]);
  const [busy, setBusy] = useState<string | null>(null);

  if (pairs.length === 0) return null;

  const done = async (msg: string) => {
    await onResolved();
    toast(msg);
  };

  // The two resolutions, without UI state, so one conflict and "all from a device" share them.
  const discardCopy = (p: ConflictPair) => api.remove(p.loser.name);
  const adoptCopy = async (p: ConflictPair) => {
    const fields = await api.reveal(p.loser.name, true);
    // A binary value never comes to the window, so it can't be copied across: the copy itself takes
    // the name instead (its bytes move with it, untouched).
    if (p.loser.binary || (!p.loser.type && !("value" in fields))) {
      await api.remove(p.base);
      await api.save({
        originalName: p.loser.name,
        name: p.base,
        typeId: p.loser.type,
        fields,
        category: p.winner?.category ?? p.loser.category,
        notes: p.loser.notes,
        icon: p.winner?.icon ?? p.loser.icon,
        color: p.winner?.color ?? p.loser.color,
      });
      return;
    }
    await api.save({
      originalName: p.base,
      name: p.base,
      typeId: p.loser.type,
      fields,
      category: p.winner?.category ?? p.loser.category,
      notes: p.loser.notes,
      icon: p.winner?.icon ?? p.loser.icon,
      color: p.winner?.color ?? p.loser.color,
    });
    await api.remove(p.loser.name);
  };

  // Keep the kept version, discard the conflict copy.
  const keepWinner = async (p: ConflictPair) => {
    setBusy(p.loser.name);
    const ok = await run(() => discardCopy(p));
    setBusy(null);
    if (ok !== undefined) await done(`Kept the current '${leaf(p.base)}'.`);
  };

  // Replace the kept version with the conflict copy's value, then discard the copy.
  const useLoser = async (p: ConflictPair) => {
    setBusy(p.loser.name);
    const ok = await run(() => adoptCopy(p));
    setBusy(null);
    if (ok !== undefined) await done(`'${leaf(p.base)}' now uses the version from ${p.device}.`);
  };

  // Resolve many at once: when every change from one device (or every current version) is right.
  // Stops at the first failure, so a denied approval doesn't run through the rest.
  const resolveAll = async (list: ConflictPair[], action: (p: ConflictPair) => Promise<unknown>, message: (n: number) => string) => {
    setBusy("*");
    let n = 0;
    for (const p of list) {
      if ((await run(() => action(p))) === undefined) break;
      n++;
    }
    setBusy(null);
    if (n > 0) await done(message(n));
  };
  const devices = [...new Set(pairs.map((p) => p.device))].sort();
  const plural = (n: number) => `${n} secret${n === 1 ? "" : "s"}`;

  // Promote the copy to a secret of its own (keep both): drop the "(conflict …)" suffix onto a free
  // name so it stops being flagged.
  const keepBoth = async (p: ConflictPair) => {
    setBusy(p.loser.name);
    const taken = new Set(secrets.map((s) => s.name.toLowerCase()));
    let name = `${p.base} (${p.device})`;
    for (let i = 2; taken.has(name.toLowerCase()); i++) name = `${p.base} (${p.device} ${i})`;
    const ok = await run(async () => {
      const fields = await api.reveal(p.loser.name, true);
      await api.save({
        originalName: p.loser.name, name,
        typeId: p.loser.type, fields,
        category: p.loser.category, notes: p.loser.notes, icon: p.loser.icon, color: p.loser.color,
      });
    });
    setBusy(null);
    if (ok !== undefined) await done(`Kept both — the copy is now '${leaf(name)}'.`);
  };

  return (
    <Modal icon={Merge} title={`Resolve sync conflicts (${pairs.length})`} onClose={onClose} wide>
      <p className="muted" style={{ marginTop: 0 }}>
        Two devices changed these secrets at the same time. The newest change was kept; choose what to keep for each.
      </p>
      {pairs.length > 1 && (
        <div className="conflict-bulk">
          <span className="muted">All at once:</span>
          <button className="button small" disabled={busy !== null}
            onClick={() => resolveAll(pairs, discardCopy, (n) => `Kept the current version of ${plural(n)}.`)}>
            <Check size={14} /> Keep all current
          </button>
          {devices.map((d) => {
            const fromDevice = pairs.filter((p) => p.device === d);
            return (
              <button key={d} className="button small" disabled={busy !== null}
                onClick={() => resolveAll(fromDevice, adoptCopy, (n) => `${plural(n)} now use the version from ${d}.`)}>
                <ArrowLeft size={14} /> Use all from {d} ({fromDevice.length})
              </button>
            );
          })}
        </div>
      )}
      <div className="conflict-list">
        {pairs.map((p) => (
          <ConflictRow key={p.loser.name} pair={p} typeOf={typeOf} run={run}
            busy={busy === p.loser.name || busy === "*"}
            onKeepWinner={() => keepWinner(p)} onUseLoser={() => useLoser(p)} onKeepBoth={() => keepBoth(p)} />
        ))}
      </div>
    </Modal>
  );
}

function ConflictRow({ pair, typeOf, run, busy, onKeepWinner, onUseLoser, onKeepBoth }: {
  pair: ConflictPair;
  typeOf: (s: Secret) => SecretType | undefined;
  run: Run;
  busy: boolean;
  onKeepWinner: () => void;
  onUseLoser: () => void;
  onKeepBoth: () => void;
}) {
  const { loser, winner, device, when } = pair;
  const [shown, setShown] = useState<Record<string, string> | null>(null);
  const [shownLoser, setShownLoser] = useState<Record<string, string> | null>(null);
  const [revealing, setRevealing] = useState(false);

  const primary = (s: Secret) => typeOf(s)?.fields.find((f) => f.main)?.id ?? "main";

  const revealBoth = async () => {
    setRevealing(true);
    const w = winner ? await run(() => api.reveal(winner.name, true)) : {};
    const l = await run(() => api.reveal(loser.name, true));
    setRevealing(false);
    if (w !== undefined) setShown(w);
    if (l !== undefined) setShownLoser(l);
  };

  const valueCol = (s: Secret | null, vals: Record<string, string> | null) => {
    if (!s) return <span className="muted">— no longer here —</span>;
    if (!vals) return <span className="muted mono">••••••••</span>;
    const p = primary(s);
    return <span className="mono conflict-value">{vals[p] ?? Object.values(vals)[0] ?? "(empty)"}</span>;
  };

  return (
    <div className="conflict-row">
      <div className="conflict-head">
        <strong>{leaf(pair.base)}</strong>
        <button className="button small ghost" onClick={shown || shownLoser ? () => { setShown(null); setShownLoser(null); } : revealBoth} disabled={revealing}>
          {shown || shownLoser ? <><EyeOff size={14} /> Hide</> : <><Eye size={14} /> {revealing ? "…" : "Compare values"}</>}
        </button>
      </div>
      <div className="conflict-cols">
        <div className="conflict-side">
          <div className="conflict-label">Current — kept{winner ? ` · updated ${new Date(winner.updatedAt).toLocaleString()}` : ""}</div>
          {valueCol(winner, shown)}
          <button className="button small" disabled={busy} onClick={onKeepWinner}><Check size={14} /> Keep this</button>
        </div>
        <div className="conflict-side">
          <div className="conflict-label">{device} · {when.replace(/(\d{2})(\d{2})$/, "$1:$2")}</div>
          {valueCol(loser, shownLoser)}
          <button className="button small" disabled={busy} onClick={onUseLoser}><ArrowLeft size={14} /> Use this</button>
        </div>
      </div>
      <button className="button small ghost conflict-both" disabled={busy} onClick={onKeepBoth}>Keep both separately</button>
    </div>
  );
}
