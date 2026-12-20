import { useEffect, useMemo, useRef, useState } from "react";
import { ChevronDown, ChevronLeft, ChevronRight, ChevronUp, Folder, FolderCog, FolderPlus, Globe, Hash, PanelLeft, Pencil, Pin, Search, Star, Trash2, X } from "lucide-react";
import ContextMenu, { type MenuItem } from "./ContextMenu";
import type { CategorySummary } from "../api";
import { ancestors, buildCategoryTree, leaf, visibleNodes, type CatNode } from "../categoryTree";
import { IconView } from "./ui";
import { SECRETS_DRAG_TYPE } from "./HomeView";

/** How many folder rows the rail shows before "Show N more folders". */
const RAIL_ROWS = 12;

/**
 * The persistent folder tree beside the search view: filter folders, click one to scope the search to
 * it. A folder with an egress policy shows a globe. Collapses to an icon strip so search keeps the room.
 * The list scrolls on its own under the filter, fading at an edge while there's more past it; subfolders
 * start collapsed. Managing folders happens on the Folders page: a folder's right-click menu opens it
 * there, and "Manage folders" at the bottom opens the whole tree. Below the folders, every tag with
 * how many secrets have it: click one to list them; its right-click menu renames or deletes it.
 */
export default function FolderRail(props: {
  categories: CategorySummary[];
  totalSecrets: number;
  selected: string | null;              // the scoped folder path, or null for "All secrets"
  /** "All secrets" (the full list) is open. */
  allActive?: boolean;
  onSelect: (path: string | null) => void;
  /** Opens the Folders page at a folder ("" for all of them), optionally starting a rename or a new subfolder. */
  onManage: (path: string, action?: "new" | "rename") => void;
  /** Pins or unpins a folder. */
  onTogglePin: (path: string, pinned: boolean) => void;
  collapsed: boolean;
  onToggleCollapse: () => void;
  /** Secrets dragged from the list and dropped on a folder: move them there (after confirming). */
  onDropSecrets: (names: string[], folder: string) => void;
  /** Every tag, with how many secrets have it. */
  tags: { tag: string; count: number }[];
  /** The tag whose secrets are shown, if one is. */
  selectedTag: string | null;
  /** Shows a tag's secrets, optionally starting a rename or delete of it. */
  onSelectTag: (tag: string, action?: "rename" | "delete") => void;
}) {
  const { categories, selected, collapsed, selectedTag } = props;
  const [filter, setFilter] = useState("");
  // A drag of secrets is over "All secrets" (it takes them out of their folder).
  const [overAll, setOverAll] = useState(false);
  const [open, setOpen] = useState<Record<string, boolean>>({});
  // "Show more folders", remembered between visits.
  const [showAll, setShowAllState] = useState(() => localStorage.getItem("keylo.rail.showAll") === "1");
  const setShowAll = (v: boolean) => { setShowAllState(v); localStorage.setItem("keylo.rail.showAll", v ? "1" : "0"); };
  const [menu, setMenu] = useState<{ path: string; pinned: boolean; x: number; y: number } | null>(null);
  const [tagMenu, setTagMenu] = useState<{ tag: string; x: number; y: number } | null>(null);
  const treeRef = useRef<HTMLDivElement>(null);
  const [fade, setFade] = useState({ top: false, bottom: false });
  const measure = () => {
    const el = treeRef.current;
    if (!el) return;
    const top = el.scrollTop > 2;
    const bottom = el.scrollTop + el.clientHeight < el.scrollHeight - 2;
    setFade((f) => (f.top === top && f.bottom === bottom ? f : { top, bottom }));
  };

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

  const shownTags = q ? props.tags.filter((t) => t.tag.toLowerCase().includes(q)) : props.tags;

  // Top level always visible; deeper levels show when their parent is expanded (or filtering keeps them).
  const expandedFn = (path: string) => (keep ? keep.has(path.toLowerCase()) : !!open[path.toLowerCase()]);
  const nodes = visibleNodes(roots, expandedFn).filter((n) => (keep ? keep.has(n.path.toLowerCase()) : true));

  // The fades follow the list's size as well as its scrolling.
  useEffect(() => {
    measure();
    const el = treeRef.current;
    if (!el || typeof ResizeObserver === "undefined") return;
    const ro = new ResizeObserver(measure);
    ro.observe(el);
    return () => ro.disconnect();
  });
  // The selected folder stays in view (opening its parents first).
  useEffect(() => {
    if (!selected) return;
    setOpen((o) => {
      const n = { ...o };
      let changed = false;
      ancestors(selected).forEach((a) => { if (!n[a.toLowerCase()]) { n[a.toLowerCase()] = true; changed = true; } });
      return changed ? n : o;
    });
    requestAnimationFrame(() => treeRef.current?.querySelector<HTMLElement>(".frow.active")?.scrollIntoView({ block: "nearest" }));
  }, [selected]);

  const tagMenuItems = (tag: string): MenuItem[] => [
    { label: "Show its secrets", icon: <Hash size={15} />, run: () => props.onSelectTag(tag) },
    { label: "Rename…", icon: <Pencil size={15} />, run: () => props.onSelectTag(tag, "rename") },
    { label: "Delete…", icon: <Trash2 size={15} />, run: () => props.onSelectTag(tag, "delete") },
  ];

  /** Up and Down move between folders; Right opens one, Left closes it. */
  const rowKeys = (e: React.KeyboardEvent) => {
    if (!["ArrowDown", "ArrowUp", "Home", "End"].includes(e.key)) return;
    const rows = [...(treeRef.current?.querySelectorAll<HTMLElement>(".frow") ?? [])];
    const i = rows.indexOf(document.activeElement as HTMLElement);
    const next = e.key === "Home" ? 0 : e.key === "End" ? rows.length - 1 : i + (e.key === "ArrowDown" ? 1 : -1);
    if (next < 0 || next >= rows.length) return;
    e.preventDefault();
    rows[next].focus();
    rows[next].scrollIntoView({ block: "nearest" });
  };
  const menuItems = (path: string, pinned: boolean): MenuItem[] => [
    { label: "Manage…", icon: <FolderCog size={15} />, run: () => props.onManage(path) },
    { label: "Add a sub-folder", icon: <FolderPlus size={15} />, run: () => props.onManage(path, "new") },
    { label: "Rename", icon: <Pencil size={15} />, run: () => props.onManage(path, "rename") },
    { label: pinned ? "Unpin" : "Pin to the top", icon: <Pin size={15} />, run: () => props.onTogglePin(path, !pinned) },
  ];

  // A long list shows its first rows and "Show N more folders"; filtering shows every match, and
  // the selected folder is never hidden.
  const limited = !q && !showAll && nodes.length > RAIL_ROWS + 2;
  const selIndex = selected ? nodes.findIndex((n) => n.path === selected) : -1;
  const shownNodes = limited ? nodes.slice(0, Math.max(RAIL_ROWS, selIndex + 1)) : nodes;
  const hidden = nodes.length - shownNodes.length;

  if (collapsed) {
    return (
      <aside className="folder-rail collapsed">
        <button className="rail-icon" title="Expand folders" aria-label="Expand folders" onClick={props.onToggleCollapse}>
          <PanelLeft size={17} />
        </button>
        <button className={`rail-icon${props.allActive ? " active" : ""}`} title="All secrets" aria-label="All secrets" onClick={() => props.onSelect(null)}>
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
      </aside>
    );
  }

  return (
    <aside className="folder-rail">
      <div className="rail-head">
        <div className="rail-head-row">
          <button className="icon-button" title="Collapse folders" aria-label="Collapse folders" onClick={props.onToggleCollapse}><ChevronLeft size={16} /></button>
          <span className="rail-title">Folders</span>
        </div>
        <div className="rail-filter">
          <Search size={13} />
          <input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder={props.tags.length ? "Filter folders and tags…" : "Filter folders…"}
            aria-label={props.tags.length ? "Filter folders and tags" : "Filter folders"} spellCheck={false}
            onKeyDown={(e) => { if (e.key === "Escape") setFilter(""); }} />
          {filter && <button className="rail-filter-clr" aria-label="Clear" onClick={() => setFilter("")}><X size={13} /></button>}
        </div>
      </div>

      <div ref={treeRef} className={`rail-tree${fade.top ? " fade-top" : ""}${fade.bottom ? " fade-bottom" : ""}`}
        onScroll={measure} onKeyDown={rowKeys}>
        <p className="rail-drop-hint" aria-hidden="true">Drop on a folder to move</p>
        {!q && (
          // Also a drop target: secrets dropped here leave their folder for the top level.
          <button className={`frow${props.allActive ? " active" : ""}${overAll ? " drop-over" : ""}`} onClick={() => props.onSelect(null)}
            title="All secrets. Drop secrets here to take them out of their folder."
            onDragOver={(e) => { if (e.dataTransfer.types.includes(SECRETS_DRAG_TYPE)) { e.preventDefault(); e.dataTransfer.dropEffect = "move"; setOverAll(true); } }}
            onDragLeave={() => setOverAll(false)}
            onDrop={(e) => {
              setOverAll(false);
              if (!e.dataTransfer.types.includes(SECRETS_DRAG_TYPE)) return;
              e.preventDefault();
              try {
                const names = JSON.parse(e.dataTransfer.getData(SECRETS_DRAG_TYPE));
                if (Array.isArray(names) && names.length) props.onDropSecrets(names.map(String), "");
              } catch { /* not ours */ }
            }}>
            <span className="frow-tw" />
            <span className="frow-chip" style={tint(null).box}><Star size={14} style={{ color: tint(null).fg }} /></span>
            <span className="frow-name">All secrets</span>
            <span className="frow-count">{props.totalSecrets}</span>
          </button>
        )}
        {nodes.length === 0 && q && shownTags.length === 0 && <p className="rail-nohits muted small-text">No folders or tags match “{filter}”.</p>}
        {shownNodes.map((n) => <RailRow key={n.path} node={n} selected={selected} expanded={expandedFn(n.path)}
          filtering={!!q} onSelect={props.onSelect} onDropSecrets={props.onDropSecrets}
          onMenu={(x, y) => setMenu({ path: n.path, pinned: n.pinned, x, y })}
          onToggle={(to) => setOpen((o) => ({ ...o, [n.path.toLowerCase()]: to ?? !o[n.path.toLowerCase()] }))} />)}
        {hidden > 0 && (
          <button type="button" className="rail-more" onClick={() => setShowAll(true)}>
            <ChevronDown size={14} /> Show {hidden} more folder{hidden === 1 ? "" : "s"}
          </button>
        )}
        {showAll && !q && nodes.length > RAIL_ROWS && (
          <button type="button" className="rail-more" onClick={() => setShowAll(false)}>
            <ChevronUp size={14} /> Show fewer
          </button>
        )}
        {shownTags.length > 0 && (
          <div className="rail-tags" role="group" aria-label="Tags">
            <div className="rail-subtitle">Tags</div>
            {shownTags.map((t) => (
              <button key={t.tag} className={`frow trow${selectedTag && selectedTag.toLowerCase() === t.tag.toLowerCase() ? " active" : ""}`}
                onClick={() => props.onSelectTag(t.tag)} title={`Secrets tagged ${t.tag} (right-click to rename or delete)`}
                onContextMenu={(e) => { e.preventDefault(); setTagMenu({ tag: t.tag, x: e.clientX, y: e.clientY }); }}
                onKeyDown={(e) => {
                  if (e.key === "ContextMenu" || (e.key === "F10" && e.shiftKey)) {
                    e.preventDefault();
                    const r = e.currentTarget.getBoundingClientRect();
                    setTagMenu({ tag: t.tag, x: r.left + 24, y: r.bottom });
                  }
                }}>
                <span className="frow-tw" />
                <span className="frow-chip trow-chip"><Hash size={13} /></span>
                <span className="frow-name">{t.tag}</span>
                <span className="frow-count">{t.count}</span>
              </button>
            ))}
          </div>
        )}
      </div>
      {menu && <ContextMenu x={menu.x} y={menu.y} label={`Folder ${leaf(menu.path)}`} items={menuItems(menu.path, menu.pinned)} onClose={() => setMenu(null)} />}
      {tagMenu && <ContextMenu x={tagMenu.x} y={tagMenu.y} label={`Tag ${tagMenu.tag}`} items={tagMenuItems(tagMenu.tag)} onClose={() => setTagMenu(null)} />}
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

function RailRow({ node, selected, expanded, filtering, onSelect, onToggle, onDropSecrets, onMenu }: {
  node: CatNode; selected: string | null; expanded: boolean; filtering: boolean;
  onSelect: (p: string) => void; onToggle: (to?: boolean) => void; onDropSecrets: (names: string[], folder: string) => void;
  /** Opens the folder's menu at a point on screen. */
  onMenu: (x: number, y: number) => void;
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
      onContextMenu={(e) => { e.preventDefault(); onMenu(e.clientX, e.clientY); }}
      onKeyDown={(e) => {
        if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onSelect(node.path); }
        else if (e.key === "ArrowRight" && hasKids && !filtering && !expanded) { e.preventDefault(); onToggle(true); }
        else if (e.key === "ArrowLeft" && hasKids && !filtering && expanded) { e.preventDefault(); onToggle(false); }
        else if (e.key === "ContextMenu" || (e.key === "F10" && e.shiftKey)) {
          e.preventDefault();
          const r = e.currentTarget.getBoundingClientRect();
          onMenu(r.left + 24, r.bottom);
        }
      }}>
      <button className="frow-tw" tabIndex={-1} aria-label={expanded ? "Collapse" : "Expand"}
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
