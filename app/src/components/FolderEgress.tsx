import { useState } from "react";
import { Globe, Lock, Plus, X } from "lucide-react";
import { api, type CategorySummary } from "../api";
import type { Run } from "../App";
import { useToast } from "./ui";
import EgressSuggest from "./EgressSuggest";

/**
 * "Where agents can send secrets in this folder" — a folder's egress allowlist, in plain language.
 * Its rules apply to every secret inside (and its subfolders). Rules inherited from a parent folder
 * show as locked chips: they always apply and are edited on the parent, not here. Adding or removing
 * a site saves immediately.
 */
export default function FolderEgress({ folder, run, onChanged }: {
  folder: CategorySummary;
  run: Run;
  onChanged: (cats: CategorySummary[]) => void;
}) {
  const toast = useToast();
  const [adding, setAdding] = useState(false);
  const [draft, setDraft] = useState("");
  const own = folder.ownEgress ?? [];
  // Inherited = what applies minus this folder's own = the ancestors' rules (locked here).
  const inherited = (folder.inheritedEgress ?? []).filter((r) => !own.some((o) => o.toLowerCase() === r.toLowerCase()));
  const limited = own.length > 0 || inherited.length > 0;

  const apply = async (next: string[]) => {
    const cats = await run(() => api.setCategoryEgress(folder.name, next));
    if (cats) onChanged(cats);
    return !!cats;
  };
  const add = async () => {
    const v = draft.trim();
    if (!v) return;
    if (own.some((o) => o.toLowerCase() === v.toLowerCase())) { setDraft(""); setAdding(false); return; }
    if (await apply([...own, v])) { toast(`Secrets in ${leafName(folder.name)} can now reach ${v}.`); setDraft(""); setAdding(false); }
  };
  const removeSite = async (r: string) => {
    if (await apply(own.filter((x) => x !== r))) toast(`Removed ${r} from ${leafName(folder.name)}.`);
  };

  return (
    <div className={`egress-box folder-egress${limited ? " on" : ""}`}>
      <div className="egress-top">
        <span className="egress-glyph"><Globe size={16} /></span>
        <div className="egress-lead">
          <h3>Where agents can send secrets in this folder</h3>
          <p className="muted">
            {limited
              ? "Only the sites below. Every other request is blocked before the value is read."
              : "Anywhere. Add a site to limit every secret in this folder at once."}
          </p>
        </div>
        <span className={`egress-state ${limited ? "limited" : "any"}`}>{limited ? "Limited" : "Anywhere"}</span>
      </div>
      <div className="egress-sites">
        {inherited.map((r) => (
          <span className="egress-site inherited" key={`i-${r}`} title="Set on a parent folder — change it there">
            <Lock size={12} /><code>{r}</code><span className="egress-from">· from parent</span>
          </span>
        ))}
        {own.map((r) => (
          <span className="egress-site" key={r}>
            <code>{r}</code>
            <button className="icon-button small" aria-label={`Remove ${r}`} title="Remove" onClick={() => removeSite(r)}><X size={14} /></button>
          </span>
        ))}
        {adding ? (
          <span className="egress-add">
            <input className="mono" autoFocus value={draft} spellCheck={false} autoComplete="off" placeholder="example.com"
              onChange={(e) => setDraft(e.target.value)}
              onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); add(); } if (e.key === "Escape") { setDraft(""); setAdding(false); } }} />
            <button type="button" className="button small primary" onClick={add}>Add</button>
            <button type="button" className="button small" onClick={() => { setDraft(""); setAdding(false); }}>Cancel</button>
          </span>
        ) : (
          <button type="button" className="button small" onClick={() => setAdding(true)}>
            <Plus size={14} /> {own.length === 0 ? "Limit to a site" : "Add a site"}
          </button>
        )}
      </div>
      <EgressSuggest
        hints={[leafName(folder.name), folder.name]}
        existing={[...own, ...inherited]}
        onAdd={(hosts) => apply([...own, ...hosts.filter((h) => !own.some((o) => o.toLowerCase() === h.toLowerCase()))])}
      />
      <p className="egress-foot muted small-text">
        Applies to every secret in <b>{leafName(folder.name)}</b> and its subfolders.
        {inherited.length > 0 && ` ${inherited.length} ${inherited.length === 1 ? "site is" : "sites are"} inherited from a parent and locked here.`}
        {" "}A secret can add its own sites, but can't remove these.
      </p>
    </div>
  );
}

function leafName(path: string) {
  return path.split("/").pop() ?? path;
}
