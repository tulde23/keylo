import { useEffect, useMemo, useState } from "react";
import { AlertTriangle, ArrowRight, Folder, FolderPlus, Home, Search, ShieldCheck, FolderInput } from "lucide-react";
import { api, message, type CategorySummary, type MoveInput, type MovePlan } from "../api";
import type { Run } from "../App";
import { buildCategoryTree, leaf, visibleNodes } from "../categoryTree";
import { IconView, Modal, useToast } from "./ui";

/** What's being moved: secrets (into a folder the user picks), or a folder to a fixed new path. */
export type MoveSubject =
  | { kind: "secrets"; names: string[]; target?: string | null }
  | { kind: "folder"; from: string; to: string };

/** The references a move rewrites, as a sentence ("3 agent grants and 1 headless entry"). */
export function describeReferences(plan: MovePlan): string | null {
  const r = plan.references;
  const parts: string[] = [];
  const add = (n: number, one: string, many: string) => { if (n > 0) parts.push(`${n} ${n === 1 ? one : many}`); };
  add(r.grants + r.folderGrants, "agent grant", "agent grants");
  add(r.headless, "headless entry", "headless entries");
  add(r.sandboxEntries, "sandbox profile entry", "sandbox profile entries");
  add(r.pins, "pin", "pins");
  add(r.folderEntries, "folder setting", "folder settings");
  if (parts.length === 0) return null;
  return parts.length === 1 ? parts[0] : `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}`;
}

/** Whether a plan changes anything other tools rely on (so it's worth confirming first). */
export function planNeedsConfirmation(plan: MovePlan): boolean {
  const r = plan.references;
  return plan.needsApproval || r.grants + r.folderGrants + r.headless + r.sandboxEntries > 0;
}

function inputFor(subject: MoveSubject, target: string, overwrite: boolean): MoveInput {
  return subject.kind === "secrets"
    ? { names: subject.names, intoFolder: target, overwrite }
    : { folders: [[subject.from, subject.to]], overwrite };
}

/**
 * Move secrets to a folder (or confirm a folder move): pick a folder from the tree — search it, or
 * make a new one — then see what changes before anything does: the new paths and the references that
 * follow them (agent grants, headless entries, sandbox profiles, pins). One approval for the lot when
 * it changes signed policy.
 */
export default function MoveDialog({ subject, categories, run, onClose, onMoved }: {
  subject: MoveSubject;
  categories: CategorySummary[];
  run: Run;
  onClose: () => void;
  onMoved: (moved: [string, string][]) => void;
}) {
  const toast = useToast();
  // null: still choosing; "" is the top level.
  const [target, setTarget] = useState<string | null>(subject.kind === "folder" ? subject.to : subject.target ?? null);
  const [filter, setFilter] = useState("");
  const [creating, setCreating] = useState(false);
  const [newName, setNewName] = useState("");
  const [plan, setPlan] = useState<MovePlan | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [overwrite, setOverwrite] = useState(false);
  const [busy, setBusy] = useState(false);

  const nodes = useMemo(() => visibleNodes(buildCategoryTree(categories), () => true), [categories]);
  const q = filter.trim().toLowerCase();
  const shown = q ? nodes.filter((n) => n.path.toLowerCase().includes(q)) : nodes;
  const count = subject.kind === "secrets" ? subject.names.length : null;
  const currentFolders = subject.kind === "secrets"
    ? new Set(subject.names.map((n) => (n.includes("/") ? n.slice(0, n.lastIndexOf("/")) : "").toLowerCase()))
    : new Set<string>();

  // Work out what the move would do whenever the target (or overwrite) changes. Keyed by value, so a
  // caller passing a fresh subject object each render doesn't re-plan in a loop.
  const subjectKey = JSON.stringify(subject);
  useEffect(() => {
    if (target === null) { setPlan(null); setProblem(null); return; }
    let live = true;
    setPlan(null);
    setProblem(null);
    api.planMove(inputFor(subject, target, overwrite))
      .then((p) => { if (live) setPlan(p); })
      .catch((e) => { if (live) setProblem(message(e)); });
    return () => { live = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [subjectKey, target, overwrite]);

  const taken = !!problem && /already exist/i.test(problem);

  const go = async () => {
    if (target === null || !plan) return;
    setBusy(true);
    const result = await run(() => api.moveSecrets(inputFor(subject, target, overwrite)));
    setBusy(false);
    if (!result) return;
    const n = result.moved.length;
    const refs = describeReferences({ ...plan, references: result.references });
    toast(`Moved ${n === 1 ? `'${leaf(result.moved[0][0])}'` : `${n} secrets`}${subject.kind === "folder" ? ` (folder '${leaf(subject.from)}')` : ""} to ${target || "the top level"}.${refs ? ` Updated ${refs}.` : ""}`);
    if (result.warnings.length) toast(result.warnings.join(" "), true);
    onMoved(result.moved);
  };

  const pickNew = () => {
    const lf = newName.trim().replace(/^\/+|\/+$/g, "");
    if (!lf) return;
    setTarget(lf);
    setCreating(false);
  };

  const title = subject.kind === "folder"
    ? `Move folder '${leaf(subject.from)}'`
    : count === 1 ? `Move '${leaf(subject.names[0])}'` : `Move ${count} secrets`;

  const refs = plan ? describeReferences(plan) : null;
  const renames = plan?.renames ?? [];

  return (
    <Modal icon={FolderInput} title={title} onClose={onClose} wide
      footer={
        <>
          {target !== null && subject.kind === "secrets" && <button className="button" onClick={() => setTarget(null)} disabled={busy}>Back</button>}
          <button className="button" onClick={onClose} disabled={busy}>Cancel</button>
          <button className="button primary" onClick={go} disabled={busy || !plan || renames.length + plan.folders.length === 0}>
            {busy ? "Moving…" : "Move"}
          </button>
        </>
      }>
      {target === null ? (
        <div className="move-picker">
          <div className="move-search">
            <Search size={14} />
            <input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Find a folder…" aria-label="Find a folder" autoFocus spellCheck={false} />
          </div>
          <div className="move-tree" role="listbox" aria-label="Folders">
            {!q && (
              <button className="move-row" role="option" aria-selected={false} onClick={() => setTarget("")}
                disabled={currentFolders.size === 1 && currentFolders.has("")}>
                <Home size={15} /> <span className="move-row-name">Top level (no folder)</span>
              </button>
            )}
            {shown.map((n) => (
              <button key={n.path} className="move-row" role="option" aria-selected={false} title={n.path}
                style={{ paddingLeft: 10 + (q ? 0 : (n.depth - 1) * 16) }}
                onClick={() => setTarget(n.path)}
                disabled={currentFolders.size === 1 && currentFolders.has(n.path.toLowerCase())}>
                <IconView icon={n.icon} size={15} fallback={Folder} style={n.color ? { color: n.color } : undefined} />
                <span className="move-row-name">{q ? n.path : n.name}</span>
                <span className="move-row-count">{n.total}</span>
              </button>
            ))}
            {shown.length === 0 && q && <p className="muted small-text move-none">No folder matches “{filter}”. Make it with New folder.</p>}
          </div>
          {creating ? (
            <form className="move-new" onSubmit={(e) => { e.preventDefault(); pickNew(); }}>
              <input value={newName} onChange={(e) => setNewName(e.target.value)} placeholder="Folder path, e.g. AppStore or Mobile/AppStore"
                aria-label="New folder path" maxLength={64} autoFocus />
              <button className="button primary small" type="submit" disabled={!newName.trim()}>Use it</button>
              <button className="button small" type="button" onClick={() => setCreating(false)}>Cancel</button>
            </form>
          ) : (
            <button className="button small move-new-btn" onClick={() => { setCreating(true); setNewName(filter.trim()); }}>
              <FolderPlus size={14} /> New folder…
            </button>
          )}
        </div>
      ) : (
        <div className="move-confirm">
          <p className="move-dest">
            <ArrowRight size={15} /> To <b>{target || "the top level"}</b>
            {subject.kind === "secrets" && !categories.some((c) => c.name.toLowerCase() === target.toLowerCase()) && target !== "" &&
              <span className="muted small-text"> (a new folder)</span>}
          </p>
          {problem ? (
            <div className="move-problem">
              <AlertTriangle size={15} /> <span>{problem}</span>
            </div>
          ) : !plan ? (
            <p className="muted small-text">Working out what changes…</p>
          ) : (
            <>
              <p>
                {renames.length === 0 && plan.folders.length > 0
                  ? "The folder is empty: only its settings move."
                  : `${renames.length === 1 ? "1 secret" : `${renames.length} secrets`} will move.`}
                {refs ? ` ${refs} will be updated.` : ""}
              </p>
              {renames.length > 0 && (
                <ul className="move-list">
                  {renames.slice(0, 50).map((r) => (
                    <li key={r.from}><span className="muted">{r.from}</span> <ArrowRight size={12} /> {r.to}{r.replaces && <b className="move-replaces"> (replaces it)</b>}</li>
                  ))}
                  {renames.length > 50 && <li className="muted">…and {renames.length - 50} more</li>}
                </ul>
              )}
              {plan.references.floorChanges > 0 && (
                <p className="small-text move-note"><ShieldCheck size={13} /> {plan.references.floorChanges === 1 ? "It moves" : `${plan.references.floorChanges} move`} to a folder with different allowlists.</p>
              )}
              {plan.needsApproval && <p className="small-text muted">This changes signed policy, so Keylo asks you to approve it once.</p>}
              <p className="small-text muted">Anything outside Keylo that names the old paths (keylo: references in projects, fluxon.yaml) needs updating by hand.</p>
            </>
          )}
          {(taken || overwrite) && (
            <label className="check move-overwrite">
              <input type="checkbox" checked={overwrite} onChange={(e) => setOverwrite(e.target.checked)} />
              <span>Replace the secrets already there</span>
            </label>
          )}
        </div>
      )}
    </Modal>
  );
}
