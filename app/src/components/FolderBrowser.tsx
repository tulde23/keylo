import { useMemo, useState } from "react";
import { ChevronRight, Folder, Pencil, Pin } from "lucide-react";
import type { CategorySummary, RecentUse, Secret } from "../api";
import { ancestors, buildCategoryTree, visibleNodes, type CatNode } from "../categoryTree";
import { Drawer, IconView } from "./ui";

/**
 * Browse and pick a folder, in a modal so the left rail stays uncluttered. Folders are pinned-first,
 * then by most recent use (children stay A-Z); each can be pinned or opened to filter the list.
 */
export default function FolderBrowser(props: {
  categories: CategorySummary[];
  secrets: Secret[];
  recent: RecentUse[];
  activeView: string;
  onPick: (path: string) => void;
  onToggleFolderPin: (path: string, pinned: boolean) => void;
  onManage: () => void;
  onClose: () => void;
}) {
  const tree = useMemo(() => buildCategoryTree(props.categories), [props.categories]);

  // A folder's "last use" is the most recent use of any secret under it.
  const lastUse = useMemo(() => {
    const catOf = new Map(props.secrets.map((s) => [s.name, s.category] as const));
    const m = new Map<string, number>();
    for (const r of props.recent) {
      const cat = catOf.get(r.name);
      const t = Date.parse(r.time);
      if (!cat || Number.isNaN(t)) continue;
      for (const p of [...ancestors(cat), cat]) {
        const k = p.toLowerCase();
        m.set(k, Math.max(m.get(k) ?? 0, t));
      }
    }
    return m;
  }, [props.recent, props.secrets]);

  const roots = useMemo(() => {
    const use = (n: CatNode) => lastUse.get(n.path.toLowerCase()) ?? 0;
    return [...tree].sort((a, b) =>
      Number(b.pinned) - Number(a.pinned) || use(b) - use(a) || a.name.localeCompare(b.name, undefined, { sensitivity: "base" }));
  }, [tree, lastUse]);

  const activeCat = props.activeView.startsWith("cat:") ? props.activeView.slice(4) : null;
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

  const rows = visibleNodes(roots, isOpen);

  return (
    <Drawer title="Folders" onClose={props.onClose}
      footer={<button className="button" onClick={props.onManage}><Pencil size={14} /> Manage folders</button>}>
      {rows.length === 0 ? (
        <p className="muted">No folders yet.</p>
      ) : (
        <ul className="browse-list">
          {rows.map((node) => {
            const key = `cat:${node.path}`;
            const open = isOpen(node.path);
            return (
              <li key={node.path} className="browse-row" style={{ marginLeft: (node.depth - 1) * 16 }}>
                {node.children.length > 0 ? (
                  <button className="nav-twisty" onClick={() => toggle(node.path)} aria-expanded={open}
                    aria-label={`${open ? "Collapse" : "Expand"} ${node.name}`}>
                    <ChevronRight size={14} className={open ? "open" : ""} />
                  </button>
                ) : (
                  <span className="nav-twisty-spacer" />
                )}
                <button className={`browse-item${props.activeView === key ? " active" : ""}${node.pinned ? " pinned" : ""}`}
                  onClick={() => props.onPick(node.path)} title={node.path}>
                  <span className="browse-ico"><IconView icon={node.icon} size={17} fallback={Folder} style={node.color ? { color: node.color } : undefined} /></span>
                  <span className="browse-name">{node.name}</span>
                  <span className="browse-count">{node.total}</span>
                </button>
                <button className={`browse-pin${node.pinned ? " on" : ""}`}
                  onClick={() => props.onToggleFolderPin(node.path, !node.pinned)}
                  title={node.pinned ? "Unpin" : "Pin to top"}
                  aria-label={node.pinned ? `Unpin ${node.name}` : `Pin ${node.name} to top`} aria-pressed={node.pinned}>
                  <Pin size={14} />
                </button>
              </li>
            );
          })}
        </ul>
      )}
    </Drawer>
  );
}
