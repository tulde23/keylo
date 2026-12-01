import { useMemo, useState } from "react";
import { ChevronRight, Folder, Home, Layers, Pencil, Star } from "lucide-react";
import { timeAgo, type CategorySummary, type RecentUse, type Secret, type SecretType } from "../api";
import { ancestors, buildCategoryTree, leaf, visibleNodes, type CatNode } from "../categoryTree";
import { IconView, SecretIcon } from "./ui";

/** "home", "all", "cat:PATH", "type:ID", "activity", "security", or "settings" (from the top bar). */
export type View = string;

const MAX_JUMP = 7;

export default function Sidebar(props: {
  view: View;
  onView: (v: View) => void;
  categories: CategorySummary[];
  secrets: Secret[];
  recent: RecentUse[];
  typeOf: (s: Secret) => SecretType | undefined;
  categoryOf: (s: Secret) => CategorySummary | undefined;
  selectedSecret: string | null;
  onSelectSecret: (name: string) => void;
  onManageCategories: () => void;
}) {
  const { view, onView } = props;

  // "Jump back in": pinned secrets first, then the most-recently-used ones not already pinned.
  const byName = useMemo(() => new Map(props.secrets.map((s) => [s.name, s])), [props.secrets]);
  const lastUsed = useMemo(() => {
    const m = new Map<string, number>();
    for (const r of props.recent) {
      const t = Date.parse(r.time);
      if (!Number.isNaN(t)) m.set(r.name, Math.max(m.get(r.name) ?? 0, t));
    }
    return m;
  }, [props.recent]);

  const jump = useMemo(() => {
    const pinned = props.secrets
      .filter((s) => s.pinned)
      .sort((a, b) => (lastUsed.get(b.name) ?? 0) - (lastUsed.get(a.name) ?? 0) || a.name.localeCompare(b.name));
    const seen = new Set(pinned.map((s) => s.name));
    const recent: Secret[] = [];
    for (const r of props.recent) {
      if (recent.length + pinned.length >= MAX_JUMP) break;
      const s = byName.get(r.name);
      if (s && !seen.has(s.name)) { seen.add(s.name); recent.push(s); }
    }
    return [...pinned, ...recent].slice(0, MAX_JUMP).map((s) => ({ s, pinned: s.pinned, when: lastUsed.get(s.name) }));
  }, [props.secrets, props.recent, byName, lastUsed]);

  // Folder tree, with the top level ordered by last use (children stay A-Z for stable muscle memory).
  const tree = useMemo(() => buildCategoryTree(props.categories), [props.categories]);
  const folderLastUse = useMemo(() => {
    const m = new Map<string, number>();
    for (const [name, t] of lastUsed) {
      const cat = byName.get(name)?.category;
      if (!cat) continue;
      for (const p of [...ancestors(cat), cat]) {
        const k = p.toLowerCase();
        m.set(k, Math.max(m.get(k) ?? 0, t));
      }
    }
    return m;
  }, [lastUsed, byName]);
  const roots = useMemo(() => {
    const use = (n: CatNode) => folderLastUse.get(n.path.toLowerCase()) ?? 0;
    return [...tree].sort((a, b) => use(b) - use(a) || a.name.localeCompare(b.name, undefined, { sensitivity: "base" }));
  }, [tree, folderLastUse]);

  const activeCat = view.startsWith("cat:") ? view.slice(4) : null;
  const [browseOpen, setBrowseOpen] = useState(false);
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());
  const forcedOpen = useMemo(
    () => new Set(activeCat ? ancestors(activeCat).map((p) => p.toLowerCase()) : []),
    [activeCat],
  );
  const isOpen = (path: string) => forcedOpen.has(path.toLowerCase()) || !collapsed.has(path.toLowerCase());
  const toggle = (path: string) =>
    setCollapsed((prev) => {
      const next = new Set(prev);
      const k = path.toLowerCase();
      if (next.has(k)) next.delete(k); else next.add(k);
      return next;
    });

  const browseShown = browseOpen || activeCat !== null;
  const rows = visibleNodes(roots, isOpen);

  return (
    <nav className="sidebar" aria-label="Secrets">
      <div className="nav-section nav-top">
        <button className={`nav-item${view === "home" ? " active" : ""}`} onClick={() => onView("home")}
          aria-current={view === "home" ? "page" : undefined}>
          <Home size={16} /><span className="nav-label">Home</span>
        </button>
        <button className={`nav-item${view === "all" ? " active" : ""}`} onClick={() => onView("all")}
          aria-current={view === "all" ? "page" : undefined}>
          <Layers size={16} /><span className="nav-label">All secrets</span>
          <span className="nav-count">{props.secrets.length}</span>
        </button>
      </div>

      <div className="nav-section">
        <h3>Jump back in</h3>
        {jump.length === 0 ? (
          <p className="nav-empty">Use a secret and it shows up here.</p>
        ) : (
          jump.map(({ s, pinned, when }) => (
            <button key={s.name} className={`nav-item nav-jump${props.selectedSecret === s.name ? " active" : ""}`}
              onClick={() => props.onSelectSecret(s.name)} title={s.name}>
              <SecretIcon secret={s} type={props.typeOf(s)} category={props.categoryOf(s)} size={18} />
              <span className="nav-label nav-jump-label">
                <span className="nav-jump-name">{leaf(s.name)}</span>
                {s.category && <span className="nav-jump-crumb">{s.category}</span>}
              </span>
              {pinned
                ? <Star size={13} className="nav-jump-pin" aria-label="Pinned" />
                : when && <span className="nav-jump-when">{timeAgo(new Date(when).toISOString())}</span>}
            </button>
          ))
        )}
      </div>

      <div className="nav-section nav-browse">
        <div className="nav-browse-head">
          <button className="nav-browse-toggle" onClick={() => setBrowseOpen((o) => !o)}
            aria-expanded={browseShown} disabled={activeCat !== null && !browseOpen}>
            <ChevronRight size={14} className={browseShown ? "open" : ""} />
            <Folder size={15} />
            <span className="nav-label">Browse folders</span>
          </button>
          <button className="nav-manage" onClick={props.onManageCategories}
            title="Create, rename, merge, delete, and set icons">
            <Pencil size={12} /> Manage
          </button>
        </div>

        {browseShown && (
          <div className="nav-browse-tree">
            {rows.length === 0 && <p className="nav-empty">No folders yet.</p>}
            {rows.map((node) => {
              const key = `cat:${node.path}`;
              const open = isOpen(node.path);
              return (
                <div key={node.path} className="nav-tree-row" style={{ marginLeft: (node.depth - 1) * 14 }}>
                  {node.children.length > 0 ? (
                    <button className="nav-twisty" onClick={() => toggle(node.path)} aria-expanded={open}
                      aria-label={`${open ? "Collapse" : "Expand"} ${node.name}`}>
                      <ChevronRight size={13} className={open ? "open" : ""} />
                    </button>
                  ) : (
                    <span className="nav-twisty-spacer" />
                  )}
                  <button className={`nav-item${view === key ? " active" : ""}`} onClick={() => onView(key)}
                    aria-current={view === key ? "page" : undefined} title={node.path}>
                    <IconView icon={node.icon} size={16} fallback={Folder} style={node.color ? { color: node.color } : undefined} />
                    <span className="nav-label">{node.name}</span>
                    <span className="nav-count">{node.total}</span>
                  </button>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </nav>
  );
}
