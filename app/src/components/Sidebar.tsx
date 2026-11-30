import { useMemo, useState } from "react";
import { ChevronRight, Folder, Home, Layers, Pencil } from "lucide-react";
import type { CategorySummary, Secret, SecretType } from "../api";
import { ancestors, buildCategoryTree, visibleNodes } from "../categoryTree";
import { IconView } from "./ui";

/** "home", "all", "cat:PATH", "type:ID", "activity", "security", or "settings" (from the top bar). */
export type View = string;

export default function Sidebar(props: {
  view: View;
  onView: (v: View) => void;
  categories: CategorySummary[];
  types: SecretType[];
  secrets: Secret[];
  onManageCategories: () => void;
}) {
  const { view, onView } = props;
  const usedTypes = props.types
    .map((t) => [t, props.secrets.filter((s) => s.type === t.id).length] as const)
    .filter(([, n]) => n > 0);

  const item = (key: View, label: string, icon: typeof Home | string | null, count?: number, color?: string | null) => (
    <button key={key} className={`nav-item${view === key ? " active" : ""}`} onClick={() => onView(key)}
      aria-current={view === key ? "page" : undefined}>
      {typeof icon === "string" || icon === null
        ? <IconView icon={icon} size={16} fallback={Folder} style={color ? { color } : undefined} />
        : (() => { const Icon = icon; return <Icon size={16} style={color ? { color } : undefined} />; })()}
      <span className="nav-label">{label}</span>
      {count !== undefined && <span className="nav-count">{count}</span>}
    </button>
  );

  // Categories are a tree, derived from the slash-delimited paths.
  const tree = useMemo(() => buildCategoryTree(props.categories), [props.categories]);
  const activeCat = view.startsWith("cat:") ? view.slice(4) : null;
  const [collapsed, setCollapsed] = useState<Set<string>>(new Set());
  // The active category's ancestors stay open, so a selected sub-category is always visible.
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

  const rows = visibleNodes(tree, isOpen);

  return (
    <nav className="sidebar" aria-label="Secrets">
      <div className="nav-section nav-top">
        {item("home", "Home", Home)}
        {item("all", "All secrets", Layers, props.secrets.length)}
      </div>

      <div className="nav-section">
        <div className="nav-heading">
          <h3>Categories</h3>
          <button className="nav-manage" onClick={props.onManageCategories} title="Create, rename, merge, delete, and set icons">
            <Pencil size={12} /> Manage
          </button>
        </div>
        {rows.length === 0 && <p className="nav-empty">No categories yet.</p>}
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

      {usedTypes.length > 0 && (
        <div className="nav-section">
          <h3>Types</h3>
          {usedTypes.map(([t, n]) => item(`type:${t.id}`, t.name, t.icon, n))}
        </div>
      )}
    </nav>
  );
}
