import { useId, useState } from "react";
import { Hash, Plus, X, Tag, Trash2 } from "lucide-react";
import { Modal } from "./ui";
import { cleanTag, MAX_TAG_LENGTH, MAX_TAGS, sameTag, tagsProblem } from "../tags";

/**
 * A secret's tags as chips you can remove, with a box to add more (Enter or a comma adds one; a
 * known tag is suggested as you type). Each change saves at once. The limits (16 tags, 40 characters,
 * 256 bytes in all) are checked here first, so the message says why before anything is saved.
 */
export function TagEditor({ tags, suggestions, onSave, onOpenTag }: {
  tags: string[];
  /** Tags other secrets have, offered as you type. */
  suggestions: string[];
  /** Saves the new list; resolves false when it didn't save (the caller shows why). */
  onSave: (tags: string[]) => Promise<boolean>;
  /** Shows the secrets with a tag. */
  onOpenTag?: (tag: string) => void;
}) {
  const [draft, setDraft] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const listId = useId();

  const save = async (next: string[]) => {
    const why = tagsProblem(next);
    setProblem(why);
    if (why) return false;
    setBusy(true);
    try { return await onSave(next); } finally { setBusy(false); }
  };
  const add = async () => {
    const parts = draft.split(",").map(cleanTag).filter(Boolean);
    if (!parts.length) return;
    const next = [...tags];
    for (const p of parts) if (!next.some((t) => sameTag(t, p))) next.push(p);
    if (next.length === tags.length) { setDraft(""); setProblem(null); return; }
    if (await save(next)) setDraft("");
  };
  const remove = (tag: string) => save(tags.filter((t) => t !== tag));
  const offered = suggestions.filter((s) => !tags.some((t) => sameTag(t, s)));

  return (
    <div className="tag-editor">
      <div className="tag-chips">
        {tags.map((t) => (
          <span key={t} className="tag-chip">
            {onOpenTag
              ? <button className="tag-chip-label" onClick={() => onOpenTag(t)} title={`Show the secrets tagged ${t}`}><Hash size={11} />{t}</button>
              : <span className="tag-chip-label"><Hash size={11} />{t}</span>}
            <button className="tag-chip-x" onClick={() => remove(t)} disabled={busy} aria-label={`Remove the tag ${t}`} title="Remove"><X size={11} /></button>
          </span>
        ))}
        {tags.length < MAX_TAGS && (
          <span className="tag-add">
            <input value={draft} list={listId} disabled={busy} spellCheck={false} maxLength={MAX_TAG_LENGTH * 4}
              placeholder={tags.length ? "Add a tag" : "Add tags, like work or banking"} aria-label="Add a tag"
              onChange={(e) => { setDraft(e.target.value); setProblem(null); }}
              // Enter or a comma ends a tag (a pasted "a, b" adds both).
              onKeyDown={(e) => {
                if (e.key === "Enter" || e.key === ",") { e.preventDefault(); void add(); }
                else if (e.key === "Escape") { setDraft(""); setProblem(null); }
                else if (e.key === "Backspace" && !draft && tags.length) { e.preventDefault(); void remove(tags[tags.length - 1]); }
              }} />
            {draft.trim() && <button className="icon-button small" onClick={add} disabled={busy} aria-label="Add the tag"><Plus size={13} /></button>}
            <datalist id={listId}>{offered.map((s) => <option key={s} value={s} />)}</datalist>
          </span>
        )}
      </div>
      {problem && <p className="tag-problem" role="alert">{problem}</p>}
      {tags.length >= MAX_TAGS && !problem && <p className="muted small-text">That's the most tags a secret can have ({MAX_TAGS}).</p>}
    </div>
  );
}

/** Asks for a tag to add to or remove from several secrets. */
export function TagPickDialog({ mode, count, suggestions, onClose, onPick }: {
  mode: "add" | "remove";
  count: number;
  suggestions: string[];
  onClose: () => void;
  onPick: (tag: string) => Promise<void>;
}) {
  const [tag, setTag] = useState("");
  const [busy, setBusy] = useState(false);
  const listId = useId();
  const clean = cleanTag(tag);
  const tooLong = [...clean].length > MAX_TAG_LENGTH;
  const go = async () => {
    if (!clean || tooLong) return;
    setBusy(true);
    try { await onPick(clean); } finally { setBusy(false); }
  };
  const what = count === 1 ? "1 secret" : `${count} secrets`;
  return (
    <Modal icon={Tag} title={mode === "add" ? `Add a tag to ${what}` : `Remove a tag from ${what}`} onClose={onClose}
      footer={<>
        <button className="button" onClick={onClose}>Cancel</button>
        <button className="button primary" disabled={!clean || tooLong || busy} onClick={go}>{mode === "add" ? "Add tag" : "Remove tag"}</button>
      </>}>
      <form className="form" onSubmit={(e) => { e.preventDefault(); void go(); }}>
        <label className="form-row">
          <span>Tag</span>
          <input value={tag} onChange={(e) => setTag(e.target.value)} list={listId} autoFocus spellCheck={false}
            placeholder={mode === "add" ? "work" : suggestions[0] ?? "work"} />
          <datalist id={listId}>{suggestions.map((s) => <option key={s} value={s} />)}</datalist>
        </label>
        {tooLong && <p className="tag-problem">A tag can be up to {MAX_TAG_LENGTH} characters.</p>}
        {mode === "add" && <p className="muted small-text">A secret with no room for another tag (up to {MAX_TAGS}) is skipped, and Keylo tells you which.</p>}
      </form>
    </Modal>
  );
}

/** Renames a tag on every secret that has it, or removes it from all of them. */
export function TagManageDialog({ tag, count, mode, onClose, onRename, onDelete }: {
  tag: string;
  count: number;
  mode: "rename" | "delete";
  onClose: () => void;
  onRename: (to: string) => Promise<void>;
  onDelete: () => Promise<void>;
}) {
  const [to, setTo] = useState(tag);
  const [busy, setBusy] = useState(false);
  const clean = cleanTag(to);
  const tooLong = [...clean].length > MAX_TAG_LENGTH;
  const what = count === 1 ? "1 secret" : `${count} secrets`;
  const go = async () => {
    setBusy(true);
    try { await (mode === "rename" ? onRename(clean) : onDelete()); } finally { setBusy(false); }
  };
  if (mode === "delete") {
    return (
      <Modal icon={Trash2} danger title={`Delete the tag ${tag}?`} onClose={onClose}
        footer={<>
          <button className="button" onClick={onClose}>Cancel</button>
          <button className="button danger" disabled={busy} onClick={go}>Delete tag</button>
        </>}>
        <p>This removes the tag from {what}. The secrets stay.</p>
      </Modal>
    );
  }
  return (
    <Modal icon={Tag} title={`Rename the tag ${tag}`} onClose={onClose}
      footer={<>
        <button className="button" onClick={onClose}>Cancel</button>
        <button className="button primary" disabled={!clean || tooLong || clean === tag || busy} onClick={go}>Rename</button>
      </>}>
      <form className="form" onSubmit={(e) => { e.preventDefault(); if (clean && !tooLong && clean !== tag) void go(); }}>
        <label className="form-row">
          <span>New name</span>
          <input value={to} onChange={(e) => setTo(e.target.value)} autoFocus spellCheck={false} />
        </label>
        {tooLong && <p className="tag-problem">A tag can be up to {MAX_TAG_LENGTH} characters.</p>}
        <p className="muted small-text">Changes it on {what}. A secret that already has the new name keeps one.</p>
      </form>
    </Modal>
  );
}
