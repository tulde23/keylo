import { useState } from "react";
import { Bot, Globe, Lock, Monitor, Plus, Terminal, X } from "lucide-react";
import { api, type CategorySummary, type Service } from "../api";
import type { Run } from "../App";
import { useToast } from "./ui";
import EgressSuggest from "./EgressSuggest";

/**
 * A folder's access control, in plain language: where agents can send its secrets (API control), and
 * which commands may use them (Command control). Both are "floors" — they apply to every secret in the
 * folder and its subfolders; a secret can add its own but can't remove these. Rules inherited from a
 * parent folder show as locked chips (edited on the parent). Adding or removing saves immediately.
 */
export default function FolderEgress({ folder, run, onChanged, categories, onOpenFolder, stacked }: {
  folder: CategorySummary;
  run: Run;
  onChanged: (cats: CategorySummary[]) => void;
  /** Every folder: lets an inherited rule name the folder that set it. */
  categories?: CategorySummary[];
  /** Given with `categories`: the folder's name on an inherited rule links to it. */
  onOpenFolder?: (path: string) => void;
  /** Both boxes one under the other (the Folders screen's Rules tab), not behind tabs. */
  stacked?: boolean;
}) {
  const [tab, setTab] = useState<"api" | "command">("api");
  const source = { categories, onOpenFolder };
  if (stacked) {
    const ownOf = (k: "api" | "command") => (k === "api" ? folder.ownEgress ?? [] : folder.ownCommands ?? []);
    const inheritedOf = (k: "api" | "command") => {
      const own = ownOf(k);
      return (k === "api" ? folder.inheritedEgress ?? [] : folder.inheritedCommands ?? []).filter((r) => !own.some((o) => o.toLowerCase() === r.toLowerCase()));
    };
    return (
      <div className="folder-rules-stack">
        <FolderVisibility folder={folder} run={run} onChanged={onChanged} source={source} />
        {!folder.appOnly && (["api", "command"] as const).map((k) => (
          <FolderBox key={k} kind={k} folder={folder} own={ownOf(k)} inherited={inheritedOf(k)} run={run} onChanged={onChanged} source={source} />
        ))}
      </div>
    );
  }
  const own = tab === "api" ? folder.ownEgress ?? [] : folder.ownCommands ?? [];
  const inheritedAll = tab === "api" ? folder.inheritedEgress ?? [] : folder.inheritedCommands ?? [];
  const inherited = inheritedAll.filter((r) => !own.some((o) => o.toLowerCase() === r.toLowerCase()));
  const apiOn = (folder.ownEgress?.length ?? 0) > 0 || (folder.inheritedEgress?.length ?? 0) > 0;
  const cmdOn = (folder.ownCommands?.length ?? 0) > 0 || (folder.inheritedCommands?.length ?? 0) > 0;

  return (
    <>
    <FolderVisibility folder={folder} run={run} onChanged={onChanged} source={source} />
    {!folder.appOnly && <div className="access-control">
      <div className="access-tabs" role="tablist" aria-label="Folder access control">
        <button role="tab" aria-selected={tab === "api"} className={`access-tab${tab === "api" ? " active" : ""}`} onClick={() => setTab("api")}>
          <Globe size={14} /> API control {apiOn && <span className="access-dot" title="Limited" />}
        </button>
        <button role="tab" aria-selected={tab === "command"} className={`access-tab${tab === "command" ? " active" : ""}`} onClick={() => setTab("command")}>
          <Terminal size={14} /> Command control {cmdOn && <span className="access-dot" title="Limited" />}
        </button>
      </div>
      <FolderBox kind={tab} folder={folder} own={own} inherited={inherited} run={run} onChanged={onChanged} source={source} />
    </div>}
    </>
  );
}

/**
 * Keylo app only, for a whole folder: every secret in it and its subfolders is hidden from agents, the
 * command line and headless vaults, whatever the secret says. A parent folder set to app only locks it.
 */
function FolderVisibility({ folder, run, onChanged, source }: { folder: CategorySummary; run: Run; onChanged: (cats: CategorySummary[]) => void; source: Source }) {
  const toast = useToast();
  const fromParent = folder.appOnly && !folder.ownAppOnly;
  const setBy = fromParent ? setter(folder.name, source.categories, (c) => !!c.ownAppOnly) : null;
  const choose = async (app: boolean) => {
    if (app === folder.appOnly || fromParent) return;
    const cats = await run(() => api.setCategoryAppOnly(folder.name, app));
    if (cats) {
      onChanged(cats);
      toast(app ? `${leafName(folder.name)} is now Keylo app only.` : `Agents can use secrets in ${leafName(folder.name)} again.`);
    }
  };
  return (
    <div className={`visibility-box${folder.appOnly ? " app-only" : ""}`}>
      <div className="visibility-top">
        <h3>Who can use secrets in this folder</h3>
        <div className="visibility-choice" role="radiogroup" aria-label="Who can use secrets in this folder">
          <button role="radio" aria-checked={folder.appOnly} className={folder.appOnly ? "active" : ""} disabled={fromParent} onClick={() => choose(true)}>
            <Monitor size={14} /> Keylo app only
          </button>
          <button role="radio" aria-checked={!folder.appOnly} className={!folder.appOnly ? "active" : ""} disabled={fromParent} onClick={() => choose(false)}>
            <Bot size={14} /> Agents and command line
          </button>
        </div>
      </div>
      <p className="muted small-text">
        {folder.appOnly
          ? <>Agents, the command line and headless vaults can't see or use anything in <b>{leafName(folder.name)}</b> or its subfolders.{fromParent && (setBy
              ? <> Set on <FolderLink path={setBy} source={source} />: change it there.</>
              : " A parent folder is set to app only: change it there.")}</>
          : "Set it to app only for things like passports and bank details: every secret inside stays in the Keylo app."}
      </p>
    </div>
  );
}

/** One tab's allowlist (egress or command) for a folder, edited in place. */
function FolderBox({ kind, folder, own, inherited, run, onChanged, source }: {
  kind: "api" | "command";
  folder: CategorySummary;
  own: string[];
  inherited: string[];
  run: Run;
  onChanged: (cats: CategorySummary[]) => void;
  source: Source;
}) {
  const toast = useToast();
  const [adding, setAdding] = useState(false);
  const [draft, setDraft] = useState("");
  const limited = own.length > 0 || inherited.length > 0;
  const t = kind === "api" ? apiText : commandText;

  const apply = async (next: string[]) => {
    const cats = await run(() =>
      kind === "api" ? api.setCategoryEgress(folder.name, next) : api.setCategoryCommands(folder.name, next));
    if (cats) onChanged(cats);
    return !!cats;
  };
  const add = async () => {
    const v = draft.trim();
    if (!v) return;
    if (own.some((o) => o.toLowerCase() === v.toLowerCase())) { setDraft(""); setAdding(false); return; }
    if (await apply([...own, v])) { toast(t.added(leafName(folder.name), v)); setDraft(""); setAdding(false); }
  };
  const removeOne = async (r: string) => {
    if (await apply(own.filter((x) => x !== r))) toast(`Removed ${r} from ${leafName(folder.name)}.`);
  };

  return (
    <div className={`egress-box folder-egress${limited ? " on" : ""}`}>
      <div className="egress-top">
        <span className="egress-glyph">{kind === "api" ? <Globe size={16} /> : <Terminal size={16} />}</span>
        <div className="egress-lead">
          <h3>{t.heading}</h3>
          <p className="muted">
            {limited
              ? <><b className="state-limited">{t.limitedLead}</b> {t.limitedTail}</>
              : <><b className="state-open">{t.openLead}</b> {t.openTail}</>}
          </p>
        </div>
        <span className={`egress-state ${limited ? "limited" : "any"}`}>{limited ? "Limited" : t.openState}</span>
      </div>
      <div className="egress-sites">
        {inherited.map((r) => {
          const by = setter(folder.name, source.categories, (c) =>
            (kind === "api" ? c.ownEgress ?? [] : c.ownCommands ?? []).some((x) => x.toLowerCase() === r.toLowerCase()));
          return (
            <span className="egress-site inherited" key={`i-${r}`} title={by ? `Set on ${by}: change it there` : "Set on a parent folder: change it there"}>
              <Lock size={12} /><code>{r}</code>
              <span className="egress-from">· from {by ? <FolderLink path={by} source={source} /> : "parent"}</span>
            </span>
          );
        })}
        {own.map((r) => (
          <span className="egress-site" key={r}>
            <code>{r}</code>
            <button className="icon-button small" aria-label={`Remove ${r}`} title="Remove" onClick={() => removeOne(r)}><X size={14} /></button>
          </span>
        ))}
        {adding ? (
          <span className="egress-add">
            <input className="mono" autoFocus value={draft} spellCheck={false} autoComplete="off" placeholder={t.placeholder}
              onChange={(e) => setDraft(e.target.value)}
              onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); add(); } if (e.key === "Escape") { setDraft(""); setAdding(false); } }} />
            <button type="button" className="button small primary" onClick={add}>Add</button>
            <button type="button" className="button small" onClick={() => { setDraft(""); setAdding(false); }}>Cancel</button>
          </span>
        ) : (
          <button type="button" className="button small" onClick={() => setAdding(true)}>
            <Plus size={14} /> {own.length === 0 ? t.limitLabel : t.addLabel}
          </button>
        )}
      </div>
      <EgressSuggest
        hints={[leafName(folder.name), folder.name]}
        existing={[...own, ...inherited]}
        valuesOf={(s: Service) => (kind === "api" ? s.egress ?? [] : s.commands ?? [])}
        programs={kind === "command"}
        onAdd={(vals) => apply([...own, ...vals.filter((h) => !own.some((o) => o.toLowerCase() === h.toLowerCase()))])}
      />
      <p className="egress-foot muted small-text">
        Applies to every secret in <b>{leafName(folder.name)}</b> and its subfolders.
        {inherited.length > 0 && ` ${inherited.length} ${t.inheritedNoun(inherited.length)} inherited from a parent and locked here.`}
        {" "}{t.footTail}
      </p>
    </div>
  );
}

const apiText = {
  heading: "Where agents can send secrets in this folder",
  openLead: "Anywhere.",
  openTail: "Add a site to limit every secret in this folder at once.",
  openState: "Anywhere",
  limitedLead: "Only the sites below.",
  limitedTail: "Every other request is blocked before the value is read.",
  placeholder: "example.com",
  limitLabel: "Limit to a site",
  addLabel: "Add a site",
  added: (folder: string, v: string) => `Secrets in ${folder} can now reach ${v}.`,
  inheritedNoun: (n: number) => (n === 1 ? "site is" : "sites are"),
  footTail: "A secret can add its own sites, but can't remove these.",
};

const commandText = {
  heading: "Which commands can use secrets in this folder",
  openLead: "Any command.",
  openTail: "Add a command to limit every secret in this folder at once.",
  openState: "Any command",
  limitedLead: "Only the commands below,",
  limitedTail: "each run on its own, directly rather than through a shell (no pipes or chaining). Every other command is blocked before the value is read.",
  placeholder: "aws",
  limitLabel: "Limit to a command",
  addLabel: "Add a command",
  added: (folder: string, v: string) => `Secrets in ${folder} can now be used with ${v}.`,
  inheritedNoun: (n: number) => (n === 1 ? "command is" : "commands are"),
  footTail: "A secret can add its own commands, but can't remove these.",
};

type Source = { categories?: CategorySummary[]; onOpenFolder?: (path: string) => void };

/** The nearest folder above `path` that sets a rule (`has`), or null when it can't tell. */
function setter(path: string, categories: CategorySummary[] | undefined, has: (c: CategorySummary) => boolean): string | null {
  if (!categories) return null;
  let p = path.includes("/") ? path.slice(0, path.lastIndexOf("/")) : "";
  while (p) {
    const at = p;
    const c = categories.find((x) => x.name.toLowerCase() === at.toLowerCase());
    if (c && has(c)) return c.name;
    p = p.includes("/") ? p.slice(0, p.lastIndexOf("/")) : "";
  }
  return null;
}

/** A folder's name, as a link to it when the screen can open folders. */
function FolderLink({ path, source }: { path: string; source: Source }) {
  if (!source.onOpenFolder) return <b>{leafName(path)}</b>;
  return <button type="button" className="linklike" title={`Open ${path}`} onClick={() => source.onOpenFolder!(path)}>{leafName(path)}</button>;
}

function leafName(path: string) {
  return path.split("/").pop() ?? path;
}
