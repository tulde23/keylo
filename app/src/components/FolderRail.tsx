import { useMemo, useState } from "react";
import { ChevronDown, ChevronLeft, ChevronRight, Folder, Globe, PanelLeft, Search, Settings2, Star, X } from "lucide-react";
import type { CategorySummary } from "../api";
import { ancestors, buildCategoryTree, leaf, visibleNodes, type CatNode } from "../categoryTree";
import { IconView } from "./ui";
import { SECRETS_DRAG_TYPE } from "./HomeView";

/**
 * The persistent folder tree beside the search view: filter folders, click one to scope the search to
 * it. A folder with an egress policy shows a globe. Collapses to an icon strip so search keeps the room.
 */
export default function FolderRail(props: {
  categories: CategorySummary[];
  totalSecrets: number;
  selected: string | null;              // the scoped folder path, or null for "All secrets"
  onSelect: (path: string | null) => void;
  onManage: () => void;
  collapsed: boolean;
  onToggleCollapse: () => void;
  /** Secrets dragged from the list and dropped on a folder: move them there (after confirming). */
  onDropSecrets: (names: string[], folder: string) => void;
}) {
  const { categories, selected, collapsed } = props;
  const [filter, setFilter] = useState("");
  const [open, setOpen] = useState<Record<string, boolean>>({});

  const roots = useMemo(() => buildCategoryTree(categories), [categories]);
  const q = filter.trim().toLowerCase();

  // When filtering, keep any folder that matches plus its ancestors, and force those open.
  const keep = useMemo(() => {
    if (!q) return null;
    const set = new Set<string>();
    for (const c of categories) {
      if (c.name.toLowerCase().includes(q) || leaf(c.name).toLowerCase().includes(q)) {
        set.add(c.name.toLowerCase());
        ancestors(c.name).forEach((a) => set.add(a.toLowerCase()));
      }
    }
    return set;
  }, [q, categories]);

  // Top level always visible; deeper levels show when their parent is expanded (or filtering keeps them).
  const expandedFn = (path: string) => (keep ? keep.has(path.toLowerCase()) : !!open[path.toLowerCase()]);
  const nodes = visibleNodes(roots, expandedFn).filter((n) => (keep ? keep.has(n.path.toLowerCase()) : true));

  if (collapsed) {
    return (
      <aside className="folder-rail collapsed">
        <button className="rail-icon" title="Expand folders" aria-label="Expand folders" onClick={props.onToggleCollapse}>
          <PanelLeft size={17} />
        </button>
        <button className={`rail-icon${selected === null ? " active" : ""}`} title="All secrets" aria-label="All secrets" onClick={() => props.onSelect(null)}>
          <Star size={16} />
        </button>
        <div className="rail-strip">
          {roots.map((n) => (
            <button key={n.path} className={`rail-icon${selected === n.path ? " active" : ""}${n.inheritedEgress.length ? " has-egress" : ""}`}
              title={n.description ? `${n.path}\n${n.description}` : n.path} aria-label={n.path} onClick={() => props.onSelect(n.path)}>
              <span className="frow-chip" style={tint(n.color).box}>
                <IconView icon={n.icon} size={15} fallback={Folder} style={{ color: tint(n.color).fg }} />
              </span>
            </button>
          ))}
        </div>
        <button className="rail-icon" title="Manage folders" aria-label="Manage folders" onClick={props.onManage}><Settings2 size={16} /></button>
      </aside>
    );
  }

  return (
    <aside className="folder-rail">
      <div className="rail-head">
        <div className="rail-head-row">
          <button className="icon-button" title="Collapse folders" aria-label="Collapse folders" onClick={props.onToggleCollapse}><ChevronLeft size={16} /></button>
          <span className="rail-title">Folders</span>
          <button className="icon-button" title="Manage folders (add, rename, nest, delete)" aria-label="Manage folders" onClick={props.onManage}><Settings2 size={15} /></button>
        </div>
        <div className="rail-filter">
          <Search size={13} />
          <input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Filter folders…"
            aria-label="Filter folders" spellCheck={false}
            onKeyDown={(e) => { if (e.key === "Escape") setFilter(""); }} />
          {filter && <button className="rail-filter-clr" aria-label="Clear" onClick={() => setFilter("")}><X size={13} /></button>}
        </div>
      </div>

      <div className="rail-tree">
        {!q && (
          <button className={`frow${selected === null ? " active" : ""}`} onClick={() => props.onSelect(null)}>
            <span className="frow-tw" />
            <span className="frow-chip" style={tint(null).box}><Star size={14} style={{ color: tint(null).fg }} /></span>
            <span className="frow-name">All secrets</span>
            <span className="frow-count">{props.totalSecrets}</span>
          </button>
        )}
        {nodes.length === 0 && q && <p className="rail-nohits muted small-text">No folders match “{filter}”.</p>}
        {nodes.map((n) => <RailRow key={n.path} node={n} selected={selected} expanded={expandedFn(n.path)}
          filtering={!!q} onSelect={props.onSelect} onDropSecrets={props.onDropSecrets}
          onToggle={() => setOpen((o) => ({ ...o, [n.path.toLowerCase()]: !o[n.path.toLowerCase()] }))} />)}
      </div>
    </aside>
  );
}

/** A soft, rounded tile for a folder icon: a faint tint of the folder's own colour (never gray),
 *  or a faint accent for a folder with no colour. */
function tint(color: string | null): { box: { background: string }; fg: string } {
  return color
    ? { box: { background: `color-mix(in srgb, ${color} 16%, transparent)` }, fg: color }
    : { box: { background: "var(--accent-soft)" }, fg: "var(--accent)" };
}

function RailRow({ node, selected, expanded, filtering, onSelect, onToggle, onDropSecrets }: {
  node: CatNode; selected: string | null; expanded: boolean; filtering: boolean;
  onSelect: (p: string) => void; onToggle: () => void; onDropSecrets: (names: string[], folder: string) => void;
}) {
  const hasKids = node.children.length > 0;
  const [over, setOver] = useState(false);
  const carriesSecrets = (e: React.DragEvent) => e.dataTransfer.types.includes(SECRETS_DRAG_TYPE);
  return (
    <div className={`frow depth${Math.min(node.depth, 3)}${selected === node.path ? " active" : ""}${over ? " drop-over" : ""}`}
      role="button" tabIndex={0} onClick={() => onSelect(node.path)}
      title={node.description ? `${node.path}\n${node.description}` : node.path}
      onDragOver={(e) => { if (carriesSecrets(e)) { e.preventDefault(); e.dataTransfer.dropEffect = "move"; setOver(true); } }}
      onDragLeave={() => setOver(false)}
      onDrop={(e) => {
        setOver(false);
        if (!carriesSecrets(e)) return;
        e.preventDefault();
        try {
          const names = JSON.parse(e.dataTransfer.getData(SECRETS_DRAG_TYPE));
          if (Array.isArray(names) && names.length) onDropSecrets(names.map(String), node.path);
        } catch { /* not ours */ }
      }}
      onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onSelect(node.path); } }}>
      <button className="frow-tw" aria-label={expanded ? "Collapse" : "Expand"}
        onClick={(e) => { e.stopPropagation(); if (hasKids && !filtering) onToggle(); }}>
        {hasKids ? (expanded ? <ChevronDown size={12} /> : <ChevronRight size={12} />) : null}
      </button>
      <span className="frow-chip" style={tint(node.color).box}>
        <IconView icon={node.icon} size={15} fallback={Folder} style={{ color: tint(node.color).fg }} />
      </span>
      <span className="frow-name">{node.name}</span>
      {node.inheritedEgress.length > 0 && (
        <span className="frow-globe" title={`Agents limited to ${node.inheritedEgress.length} ${node.inheritedEgress.length === 1 ? "site" : "sites"}`}><Globe size={13} /></span>
      )}
      {node.pinned && <span className="frow-pin" title="Pinned"><Star size={12} /></span>}
      <span className="frow-count">{node.total}</span>
    </div>
  );
}
