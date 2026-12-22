import { useEffect, useMemo, useRef, useState } from "react";
import { ArrowDownUp, Check, ChevronDown, ChevronRight, Copy, FileBox, FileDown, Folder, FolderCog, FolderDown, FolderInput, Hash, Merge, Pencil, Pin, Plus, Search, SquareCheck, Tag, Trash2, X } from "lucide-react";
import { api, dateLabel, type CategorySummary, type DoctorGroup, type RecentUse, type SearchResult, type Secret, type SecretType } from "../api";
import { GroupPanel } from "./DoctorTab";
import { isUnder, leaf } from "../categoryTree";
import { IconView, IS_MAC, Modal, SecretIcon, shortcut, useToast } from "./ui";
import { TagManageDialog, TagPickDialog } from "./TagEditor";
import { hasTag, outcomeText, sameTag, tagCounts } from "../tags";
import { TAGLINE } from "./TopBar";
import { FolderRulesSummary } from "./FolderEgress";
import { MenuButton } from "./ContextMenu";
import EmptyVaultArt from "./EmptyVaultArt";
import type { Run } from "../App";
import { folderDates, saveSort, savedSort, SORTS, sortSecrets, type SortKey } from "../dates";


/** "home", "cat:PATH", "tag:NAME", "activity", "security", or "settings" — the top-level view. */
export type View = string;

/** The drag type for secrets dragged onto a folder (a JSON list of their paths). */
export const SECRETS_DRAG_TYPE = "application/x-keylo-secrets";

/**
 * Secrets are searched by Keylo's one search in the core (search_secrets): the same as the phone, the
 * CLI, agents and the browser extension. Case, accents, spaces and punctuation don't matter; nicknames
 * ("amex") and small typos count; the best matches come first.
 */
function useSearch(query: string, secrets: Secret[]): (SearchResult & { query: string }) | null {
  const [found, setFound] = useState<(SearchResult & { query: string }) | null>(null);
  useEffect(() => {
    const q = query.trim();
    if (!q) { setFound(null); return; }
    let live = true;
    const timer = window.setTimeout(() => {
      api.searchSecrets(q)
        .then((r) => { if (live) setFound({ ...r, query: q }); })
        .catch(() => { if (live) setFound({ names: [], didYouMean: null, query: q }); });
    }, 60);
    return () => { live = false; window.clearTimeout(timer); };
  }, [query, secrets]);
  return found;
}
function folderMatches(path: string, query: string): boolean {
  const p = path.toLowerCase();
  return query.toLowerCase().split(/\s+/).filter(Boolean).every((term) => {
    if (term.startsWith("type:")) return false;
    const t = term.startsWith("cat:") ? term.slice(4) : term;
    return t === "" || p.includes(t);
  });
}

export default function HomeView(props: {
  view: View;
  query: string;
  onQuery: (q: string) => void;
  secrets: Secret[];
  categories: CategorySummary[];
  recent: RecentUse[];
  typeOf: (s: Secret) => SecretType | undefined;
  categoryOf: (s: Secret) => CategorySummary | undefined;
  selected: string | null;
  onSelectSecret: (name: string) => void;
  onOpenFolder: (path: string) => void;
  onClearFolder: () => void;
  onTogglePin: (name: string, pinned: boolean) => void;
  onToggleFolderPin: (path: string, pinned: boolean) => void;
  onNew: () => void;
  run: Run;
  onCategoriesChanged: (cats: CategorySummary[]) => void;
  /** Opens the folder picker to move these secrets. */
  onMoveSecrets: (names: string[]) => void;
  /** After secrets were deleted from the select bar: refresh, and close any that was open. */
  onSecretsDeleted: (names: string[]) => Promise<void>;
  /** Opens the Folders page at this folder. */
  onManageFolder: (path: string) => void;
  /** Opens the Folders page at this folder's Rules. */
  onFolderRules: (path: string) => void;
  /** Picks files (or a folder) to import. */
  onImport: (folder: boolean) => void;
  /** Shows the secrets with a tag. */
  onOpenTag: (tag: string) => void;
  /** Tags changed (added, removed, renamed): reload the secrets. */
  onTagsChanged: () => Promise<void>;
  /** Start renaming or deleting the shown tag (asked for from the folder rail). */
  tagRequest?: { action: "rename" | "delete"; nonce: number } | null;
}) {
  const input = useRef<HTMLInputElement>(null);
  // Select mode: tick several secrets, then move or tag them together.
  const [selecting, setSelecting] = useState(false);
  const [checked, setChecked] = useState<Set<string>>(new Set());
  const [sort, setSort] = useState<SortKey>(savedSort);
  const { query, secrets, categories } = props;
  const searching = !!query.trim();
  const folderView = props.view.startsWith("cat:") ? props.view.slice(4) : null;
  const tagView = props.view.startsWith("tag:") ? props.view.slice(4) : null;
  // "All secrets" in the rail: every secret in one sorted list (also the ones in no folder).
  const allView = !searching && props.view === "all";
  const idle = !searching && !folderView && !tagView && !allView;
  const toast = useToast();
  // Adding or removing a tag on the ticked secrets; renaming or deleting the shown tag.
  const [picking, setPicking] = useState<"add" | "remove" | null>(null);
  const [managing, setManaging] = useState<"rename" | "delete" | null>(null);
  const allTags = useMemo(() => tagCounts(secrets).map((t) => t.tag), [secrets]);
  useEffect(() => { if (props.tagRequest) setManaging(props.tagRequest.action); }, [props.tagRequest]);

  // Focus the search on ⌘K / Ctrl+K / "/".
  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      const typing = e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement;
      const ctrl = IS_MAC ? e.metaKey && !e.ctrlKey : e.ctrlKey && !e.metaKey;
      const k = e.key.toLowerCase();
      if ((ctrl && (k === "k" || k === "f")) || (e.key === "/" && !typing)) {
        e.preventDefault();
        input.current?.focus();
        input.current?.select();
      }
    };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, []);

  const lastUsed = useMemo(() => {
    const m = new Map<string, number>();
    for (const r of props.recent) {
      const t = Date.parse(r.time);
      if (!Number.isNaN(t)) m.set(r.name, Math.max(m.get(r.name) ?? 0, t));
    }
    return m;
  }, [props.recent]);

  const found = useSearch(query, secrets);
  const matchKeys = useMemo(() => {
    if (!searching || !found) return [];
    const byName = new Map(secrets.map((s) => [s.name, s]));
    return found.names.map((n) => byName.get(n)).filter((s): s is Secret => !!s);
  }, [searching, found, secrets]);
  // Until the first answer comes, say nothing rather than "Nothing matches".
  const searched = !!found && found.query === query.trim();
  const matchFolders = useMemo(
    () => (searching
      ? categories.filter((c) => folderMatches(c.name, query))
        .map((c) => ({ path: c.name, icon: c.icon, color: c.color, count: secrets.filter((s) => s.category != null && isUnder(s.category, c.name)).length }))
        .sort((a, b) => b.count - a.count || a.path.localeCompare(b.path))
        .slice(0, 6)
      : []),
    [searching, categories, secrets, query],
  );
  const folderKeys = useMemo(
    () => (folderView ? sortSecrets(secrets.filter((s) => s.category != null && isUnder(s.category, folderView)), sort) : []),
    [folderView, secrets, sort],
  );

  const tagKeys = useMemo(
    () => (tagView ? sortSecrets(secrets.filter((s) => hasTag(s, tagView)), sort) : []),
    [tagView, secrets, sort],
  );
  // The shown tag as most of its secrets spell it.
  const tagName = tagView ? (tagCounts(tagKeys).find((t) => sameTag(t.tag, tagView))?.tag ?? tagView) : null;

  // Leaving a list (another folder, a new search) ends select mode.
  useEffect(() => { setSelecting(false); setChecked(new Set()); }, [props.view, query]);
  const allKeys = useMemo(() => (allView ? sortSecrets(secrets, sort) : []), [allView, secrets, sort]);
  const listed = searching ? matchKeys : tagView ? tagKeys : allView ? allKeys : folderKeys;
  const toggleChecked = (name: string) => setChecked((c) => {
    const next = new Set(c);
    if (next.has(name)) next.delete(name); else next.add(name);
    return next;
  });
  // Copy names: the full names (folder path included), one per line, for an agent's access list or
  // `keylo run`. Names only: values never go to the clipboard in bulk.
  const copyNames = async () => {
    const names = listed.map((s) => s.name).filter((n) => checked.has(n));
    try {
      await navigator.clipboard.writeText(names.join("\n"));
      toast(names.length === 1 ? "Copied 1 name." : `Copied ${names.length} names.`);
    } catch {
      toast("Couldn't copy the names.");
    }
  };
  // Merge: the picked secrets side by side, as the Doctor shows duplicates, to combine into one.
  const [merging, setMerging] = useState<DoctorGroup | null>(null);
  const [mergeBusy, setMergeBusy] = useState(false);
  const startMerge = async () => {
    const g = await props.run(() => api.doctorGroupOf([...checked]));
    if (g) setMerging(g);
  };
  const merge = async (keeper: string, choices: Record<string, string>) => {
    if (!merging) return;
    const others = merging.members.map((m) => m.name).filter((n) => n !== keeper);
    setMergeBusy(true);
    try {
      const r = await props.run(() => api.doctorMerge(keeper, others, choices));
      if (!r) return;
      setMerging(null);
      setChecked(new Set());
      setSelecting(false);
      toast(`Combined into ${r.keeper}.${r.keptInHistory ? " The other password is in its history." : ""}`);
      await props.onSecretsDeleted(others);
    } finally {
      setMergeBusy(false);
    }
  };
  const [confirmBulkDelete, setConfirmBulkDelete] = useState(false);
  const deleteChecked = async () => {
    setConfirmBulkDelete(false);
    const names = [...checked];
    const gone: string[] = [];
    // One at a time; the identity check is asked once, then the session covers the rest. A failure
    // stops there and says how far it got.
    const ok = await props.run(async () => { for (const n of names) { await api.remove(n); gone.push(n); } return true; });
    if (gone.length) {
      toast(ok ? `Deleted ${gone.length === 1 ? "1 secret" : `${gone.length} secrets`}.` : `Deleted ${gone.length} of ${names.length}.`);
      setChecked(new Set());
      setSelecting(false);
      await props.onSecretsDeleted(gone);
    }
  };
  const selectBar = selecting ? (
    <div className="select-bar" role="toolbar" aria-label="Selected secrets">
      <span className="select-count">{checked.size === 0 ? "Select secrets to move or tag" : `${checked.size} selected`}</span>
      <button className="linklike" onClick={() => setChecked(checked.size === listed.length ? new Set() : new Set(listed.map((s) => s.name)))}>
        {checked.size === listed.length && listed.length > 0 ? "Select none" : "Select all"}
      </button>
      <button className="button small primary" disabled={checked.size === 0} onClick={() => props.onMoveSecrets([...checked])}>
        <FolderInput size={14} /> Move to folder…
      </button>
      {/* Move is the common one; the rest wait in a menu so the bar stays one short row. */}
      <MenuButton className="button small" label="More actions for the selected secrets" title="More: tags, copy names, merge, delete" align="right"
        items={checked.size === 0 ? [{ label: "Select secrets first", disabled: true, run: () => {} }] : [
          { label: "Add tag…", icon: <Hash size={15} />, run: () => setPicking("add") },
          { label: "Remove tag…", icon: <X size={15} />, run: () => setPicking("remove") },
          { label: "Copy names", icon: <Copy size={15} />, run: copyNames },
          checked.size < 2
            ? { label: "Merge (select 2 or more)", icon: <Merge size={15} />, disabled: true, run: () => {} }
            : { label: `Merge ${checked.size} secrets…`, icon: <Merge size={15} />, run: startMerge },
          "separator",
          { label: `Delete ${checked.size === 1 ? "1 secret" : `${checked.size} secrets`}…`, icon: <Trash2 size={15} />, danger: true, run: () => setConfirmBulkDelete(true) },
        ]}>
        More <ChevronDown size={14} className="muted" aria-hidden />
      </MenuButton>
      <button className="button small" onClick={() => { setSelecting(false); setChecked(new Set()); }}>Done</button>
    </div>
  ) : null;
  const selectButton = !selecting && listed.length > 0 ? (
    <button className="button small" aria-label="Select" onClick={() => setSelecting(true)} title="Select several secrets to move, tag, copy names of or delete together">
      <SquareCheck size={14} aria-hidden /> <span className="btn-label">Select</span>
    </button>
  ) : null;

  const pinnedFolders = useMemo(() => categories.filter((c) => c.pinned), [categories]);
  const pinnedSecrets = useMemo(
    () => secrets.filter((s) => s.pinned).sort((a, b) => (lastUsed.get(b.name) ?? 0) - (lastUsed.get(a.name) ?? 0)),
    [secrets, lastUsed],
  );
  // The 5 most-recently-used secrets that aren't pinned (pinned ones already have their own section).
  const recentSecrets = useMemo(() => {
    const byName = new Map(secrets.map((s) => [s.name.toLowerCase(), s]));
    const out: Secret[] = [];
    for (const r of props.recent) {
      const s = byName.get(r.name.toLowerCase());
      if (s && !s.pinned && !out.some((o) => o.name === s.name)) out.push(s);
      if (out.length >= 5) break;
    }
    return out;
  }, [props.recent, secrets]);
  const havePins = pinnedFolders.length > 0 || pinnedSecrets.length > 0;

  // The 3 most-recently-used types, as quick filters.
  const recentTypes = useMemo(() => {
    const byName = new Map(secrets.map((s) => [s.name.toLowerCase(), s]));
    const seen = new Set<string>();
    const out: SecretType[] = [];
    for (const r of props.recent) {
      const t = (() => { const s = byName.get(r.name.toLowerCase()); return s ? props.typeOf(s) : undefined; })();
      if (t && !seen.has(t.id)) { seen.add(t.id); out.push(t); }
      if (out.length >= 3) break;
    }
    return out;
  }, [props.recent, secrets, props.typeOf]);

  // A div acting as a button, not a <button>: the Pin button inside it can't sit in another button.
  const keyRow = (s: Secret) => (
    <div key={s.name} className={`res-row${props.selected === s.name ? " active" : ""}${selecting && checked.has(s.name) ? " checked" : ""}`}
      role="button" tabIndex={0}
      onClick={() => (selecting ? toggleChecked(s.name) : props.onSelectSecret(s.name))} title={s.name} data-secret={s.name}
      onKeyDown={(e) => {
        if (e.target !== e.currentTarget || (e.key !== "Enter" && e.key !== " ")) return;
        e.preventDefault();
        e.currentTarget.click();
      }}
      aria-pressed={selecting ? checked.has(s.name) : undefined}
      draggable
      onDragStart={(e) => {
        // Drag onto a folder in the folder tree to move it (or every ticked secret, if it's ticked).
        const names = selecting && checked.has(s.name) ? [...checked] : [s.name];
        e.dataTransfer.effectAllowed = "move";
        e.dataTransfer.setData(SECRETS_DRAG_TYPE, JSON.stringify(names));
        e.dataTransfer.setData("text/plain", names.join("\n"));
        // A small label for what's moving, not the browser's faded copy of the whole row.
        const label = document.createElement("div");
        label.className = "drag-label";
        label.textContent = names.length === 1 ? leaf(names[0]) : `${names.length} secrets`;
        document.body.appendChild(label);
        e.dataTransfer.setDragImage(label, 14, 14);
        setTimeout(() => label.remove(), 0);
        // The folder list lights up its drop targets while this is set (styles: body.dragging-secrets).
        document.body.classList.add("dragging-secrets");
      }}
      onDragEnd={() => document.body.classList.remove("dragging-secrets")}>
      {selecting && <input type="checkbox" className="res-check" checked={checked.has(s.name)} readOnly tabIndex={-1} aria-hidden="true" />}
      <SecretIcon secret={s} type={props.typeOf(s)} category={props.categoryOf(s)} size={22} />
      <span className="res-text">
        <span className="res-name">{leaf(s.name)}</span>
        <span className="res-sub">
          {s.binary && <span className="res-binary" title={`A file's bytes (${s.binary}), not text`}><FileBox size={11} /> {s.binary === "Binary" ? "binary" : s.binary} · </span>}
          {[s.category, props.typeOf(s)?.name].filter(Boolean).join(" · ") || "Secret"}
          {!!s.tags?.length && <span className="res-tags">{s.tags.slice(0, 4).map((t) => <span key={t} className="res-tag">#{t}</span>)}{s.tags.length > 4 && <span className="res-tag">+{s.tags.length - 4}</span>}</span>}
        </span>
      </span>
      <span className="res-trail">
        <button className={`res-pin${s.pinned ? " on" : ""}`} onClick={(e) => { e.stopPropagation(); props.onTogglePin(s.name, !s.pinned); }}
          title={s.pinned ? "Unpin" : "Pin"} aria-label={s.pinned ? `Unpin ${leaf(s.name)}` : `Pin ${leaf(s.name)}`} aria-pressed={s.pinned}>
          <Pin size={13} />
        </button>
      </span>
    </div>
  );

  const folderResultRow = (f: { path: string; icon: string | null; color: string | null; count: number }) => (
    <button key={f.path} className="res-row res-folder" onClick={() => props.onOpenFolder(f.path)} title={f.path}>
      <IconView icon={f.icon} size={20} fallback={Folder} style={f.color ? { color: f.color } : undefined} />
      <span className="res-text">
        <span className="res-name">{leaf(f.path)}</span>
        <span className="res-sub">
          {f.path.includes("/") && <>{f.path.slice(0, f.path.lastIndexOf("/")).split("/").join(" / ")} · </>}
          {f.count === 1 ? "1 secret" : `${f.count} secrets`}
        </span>
      </span>
      <ChevronRight size={16} className="res-chevron" />
    </button>
  );

  const secretTile = (s: Secret) => (
    <div key={s.name} className="home-tile-wrap">
      <button className="home-tile" onClick={() => props.onSelectSecret(s.name)} title={s.name}>
        <SecretIcon secret={s} type={props.typeOf(s)} category={props.categoryOf(s)} size={34} />
        <span className="home-tile-text">
          <span className="home-tile-name">{leaf(s.name)}</span>
          <span className="home-tile-sub">
            {s.binary && <span className="res-binary" title={`A file's bytes (${s.binary}), not text`}><FileBox size={11} /> </span>}
            {[s.category, props.typeOf(s)?.name].filter(Boolean).join(" · ") || "Secret"}
          </span>
        </span>
      </button>
      <button className="home-tile-pin" onClick={() => props.onTogglePin(s.name, false)}
        title="Unpin" aria-label={`Unpin ${leaf(s.name)}`}><Pin size={13} /></button>
    </div>
  );
  const folderTile = (c: CategorySummary) => {
    // Recursive total (this folder + all nested subfolders), matching the tree and search rows.
    const total = secrets.filter((s) => s.category != null && isUnder(s.category, c.name)).length;
    return (
    <div key={c.name} className="home-tile-wrap">
      <button className="home-tile" onClick={() => props.onOpenFolder(c.name)} title={c.name}>
        <span className="home-tile-icon"><IconView icon={c.icon} size={18} fallback={Folder} style={c.color ? { color: c.color } : undefined} /></span>
        <span className="home-tile-text">
          <span className="home-tile-name">{leaf(c.name)}</span>
          <span className="home-tile-sub">{total === 1 ? "1 secret" : `${total} secrets`}</span>
        </span>
      </button>
      <button className="home-tile-pin" onClick={() => props.onToggleFolderPin(c.name, false)}
        title="Unpin" aria-label={`Unpin ${leaf(c.name)}`}><Pin size={13} /></button>
    </div>
    );
  };

  // Sort: the app's own menu button (not the browser's dropdown), the current order checked.
  const sortMenu = (
    <MenuButton className="button small sort-button" label="Sort by" title="Sort the list" align="right"
      items={SORTS.map((o) => ({ label: o.label, icon: o.key === sort ? <Check size={15} /> : <span className="context-icon-gap" />,
        run: () => { setSort(o.key); saveSort(o.key); } }))}>
      <ArrowDownUp size={14} aria-hidden /> <span className="btn-label">{SORTS.find((o) => o.key === sort)?.label}</span> <ChevronDown size={14} className="muted" aria-hidden />
    </MenuButton>
  );

  // A new vault: add one, or bring them in from where they are now.
  const emptyVault = (
    <div className="home-empty home-start">
      <EmptyVaultArt />
      <h2 className="home-start-title">Your vault is empty</h2>
      <p className="muted home-start-sub">Add your first secret, or bring everything over from where you keep it now.</p>
      {/* The same tiles as Backup and Sync in Settings: icon, title, one line on what it does. */}
      <div className="action-tiles home-start-tiles">
        <button className="action-tile primary" onClick={props.onNew}>
          <span className="action-tile-icon"><Plus size={22} aria-hidden /></span>
          <strong>New secret</strong>
          <small>Add a password, an API key or a note.</small>
        </button>
        <button className="action-tile" onClick={() => props.onImport(false)}>
          <span className="action-tile-icon"><FileDown size={22} aria-hidden /></span>
          <strong>Import from a password manager…</strong>
          <small>Pick an export from 1Password, Bitwarden, LastPass, KeePass, a browser and more.</small>
        </button>
        <button className="action-tile" onClick={() => props.onImport(true)}>
          <span className="action-tile-icon"><FolderDown size={22} aria-hidden /></span>
          <strong>Import a folder…</strong>
          <small>Each file in it becomes a secret.</small>
        </button>
      </div>
    </div>
  );

  return (
    <div className={`home${idle ? " idle" : ""}`}>
      <div className="home-search-wrap">
        {idle && (
          <div className="home-mark">
            <div className="home-mark-row"><img src="/keylo.svg" alt="" width={46} height={46} /><h1>Keylo</h1></div>
            <p className="home-tagline">{TAGLINE}</p>
          </div>
        )}
        <div className="home-search">
          <Search size={idle ? 18 : 16} />
          <input ref={input} value={query} onChange={(e) => props.onQuery(e.target.value)}
            onKeyDown={(e) => { if (e.key === "Escape") props.onQuery(""); }}
            placeholder="Search secrets, or paste a reference…" aria-label="Search secrets" spellCheck={false} autoFocus />
          {query
            ? <button className="icon-button small" onClick={() => props.onQuery("")} aria-label="Clear search"><X size={15} /></button>
            : <kbd>{shortcut("K")}</kbd>}
        </div>
        {idle && recentTypes.length > 0 && (
          <div className="home-quick">
            {recentTypes.map((t) => (
              <button key={t.id} className="home-type-chip" onClick={() => props.onQuery(`type:${t.id}`)}
                title={`Show ${t.name} secrets`}>
                <IconView icon={t.icon} size={14} fallback={Tag} /> {t.name}
              </button>
            ))}
          </div>
        )}
      </div>

      <div className="home-body">
        {searching ? (
          matchFolders.length === 0 && matchKeys.length === 0 ? (
            searched ? (
              <p className="home-empty muted">
                Nothing matches “{query.trim()}”.
                {found?.didYouMean && (
                  <> Did you mean <button className="linklike" onClick={() => props.onQuery(found.didYouMean!)}>{found.didYouMean}</button>?</>
                )}
              </p>
            ) : null
          ) : (
            <div className="res-card">
              {matchFolders.length > 0 && (
                <>
                  <h2 className="res-group">Folders</h2>
                  {matchFolders.map(folderResultRow)}
                </>
              )}
              {matchKeys.length > 0 && (
                <>
                  <h2 className="res-group">Secrets {selectButton}</h2>
                  {selectBar}
                  {matchKeys.map(keyRow)}
                </>
              )}
            </div>
          )
        ) : tagView ? (
          <div className="home-folder">
            <div className="home-folder-head tag-head">
              <button className="button small" onClick={props.onClearFolder}><ChevronRight size={14} className="flip" /> All secrets</button>
              <h2 className="home-tag-title"><Hash size={17} />{tagName}</h2>
              <span className="muted">{tagKeys.length === 1 ? "1 secret" : `${tagKeys.length} secrets`}</span>
              <span className="toolbar-gap" />
              {sortMenu}
              {selectButton}
              {tagKeys.length > 0 && <>
                <button className="button small" onClick={() => setManaging("rename")} title="Rename this tag on every secret that has it"><Pencil size={14} /> Rename tag</button>
                <button className="button small" onClick={() => setManaging("delete")} title="Remove this tag from every secret that has it"><Trash2 size={14} /> Delete tag</button>
              </>}
            </div>
            {selectBar}
            {tagKeys.length === 0
              ? <p className="home-empty muted">No secrets have this tag.</p>
              : <div className="res-card">{tagKeys.map(keyRow)}</div>}
          </div>
        ) : allView ? (
          <div className="home-folder">
            <div className="home-folder-head">
              <h2>All secrets</h2>
              <span className="muted">{allKeys.length === 1 ? "1 secret" : `${allKeys.length} secrets`}</span>
              <span className="toolbar-gap" />
              {sortMenu}
              {selectButton}
            </div>
            {selectBar}
            {allKeys.length === 0
              ? emptyVault
              : <div className="res-card">{allKeys.map(keyRow)}</div>}
          </div>
        ) : folderView ? (
          <div className="home-folder">
            <div className="home-folder-head">
              <button className="button small" onClick={props.onClearFolder} aria-label="All secrets" title="Back to all secrets">
                <ChevronRight size={14} className="flip" aria-hidden /> <span className="btn-label">All secrets</span>
              </button>
              <h2 title={folderView}>{folderView}</h2>
              <span className="muted home-folder-count">{folderKeys.length === 1 ? "1 secret" : `${folderKeys.length} secrets`}</span>
              <span className="toolbar-gap" />
              {sortMenu}
              {selectButton}
              <button className="button small" onClick={() => props.onManageFolder(folderView)} aria-label="Manage folder" title="Rename, move, delete or restyle this folder on the Folders page">
                <FolderCog size={14} aria-hidden /> <span className="btn-label">Manage folder</span>
              </button>
            </div>
            {(() => {
              const f = categories.find((c) => c.name.toLowerCase() === folderView.toLowerCase());
              return f ? (
                <>
                  {f.description && <p className="home-folder-desc">{f.description}</p>}
                  <FolderRulesSummary folder={f} onEdit={() => props.onFolderRules(f.name)} />
                </>
              ) : null;
            })()}
            {folderKeys.length > 0 && (() => {
              const d = folderDates(folderKeys);
              return (
                <p className="home-folder-dates muted small-text">
                  {d.added && <>Added {d.addedBefore ? "before " : ""}{dateLabel(d.added)}</>}
                  {d.changed && <> · Last changed {dateLabel(d.changed)}</>}
                  {" · "}{d.used ? <>Last used {dateLabel(d.used)}</> : "No use on record"}
                </p>
              );
            })()}
            {selectBar}
            {folderKeys.length === 0
              ? <p className="home-empty muted">No secrets in this folder yet.</p>
              : <div className="res-card">{folderKeys.map(keyRow)}</div>}
          </div>
        ) : (
          <>
            {havePins && (
              <div className="home-pinned">
                <div className="home-plabel">Pinned</div>
                <div className="home-tiles">
                  {pinnedFolders.map(folderTile)}
                  {pinnedSecrets.map(secretTile)}
                </div>
              </div>
            )}
            {recentSecrets.length > 0 && (
              <div className="home-recent">
                <div className="home-plabel">Recent</div>
                <div className="res-card">{recentSecrets.map(keyRow)}</div>
              </div>
            )}
            {secrets.length === 0 && emptyVault}
          </>
        )}
      </div>
      {merging && (
        <GroupPanel g={merging} picked busy={mergeBusy} onClose={() => setMerging(null)}
          onOpenSecret={(n) => { setMerging(null); props.onSelectSecret(n); }} onCombine={merge} />
      )}
      {confirmBulkDelete && (
        <Modal icon={Trash2} danger title={checked.size === 1 ? "Delete 1 secret?" : `Delete ${checked.size} secrets?`} onClose={() => setConfirmBulkDelete(false)}
          footer={<>
            {/* Focus starts on Cancel: Enter never deletes by accident. */}
            <button className="button" onClick={() => setConfirmBulkDelete(false)} autoFocus>Cancel</button>
            <button className="button danger-fill" onClick={deleteChecked}>Delete</button>
          </>}>
          <p>Commands and agents using them will stop working. This can't be undone.</p>
          <ul className="bulk-delete-list">{[...checked].sort().map((n) => <li key={n}>{n}</li>)}</ul>
        </Modal>
      )}
      {picking && (
        <TagPickDialog mode={picking} count={checked.size} onClose={() => setPicking(null)}
          suggestions={picking === "add" ? allTags : tagCounts(secrets.filter((s) => checked.has(s.name))).map((t) => t.tag)}
          onPick={async (tag) => {
            const names = [...checked];
            const out = await props.run(() => (picking === "add" ? api.editTags(names, [tag], []) : api.editTags(names, [], [tag])));
            if (!out) return;
            setPicking(null);
            toast(outcomeText(out, picking === "add" ? `Tagged ${tag}:` : `Removed ${tag} from`), out.skipped.length > 0);
            await props.onTagsChanged();
          }} />
      )}
      {managing && tagName && (
        <TagManageDialog tag={tagName} count={tagKeys.length} mode={managing} onClose={() => setManaging(null)}
          onRename={async (to) => {
            const out = await props.run(() => api.renameTag(tagName, to));
            if (!out) return;
            setManaging(null);
            toast(outcomeText(out, `Renamed ${tagName} to ${to} on`), out.skipped.length > 0);
            await props.onTagsChanged();
            props.onOpenTag(to);
          }}
          onDelete={async () => {
            const out = await props.run(() => api.deleteTag(tagName));
            if (!out) return;
            setManaging(null);
            toast(outcomeText(out, `Removed ${tagName} from`), out.skipped.length > 0);
            await props.onTagsChanged();
            props.onClearFolder();
          }} />
      )}
    </div>
  );
}
