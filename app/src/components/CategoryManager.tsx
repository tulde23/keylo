import { useMemo, useState } from "react";
import { Check, Folder, FolderPlus, GripVertical, Plus, Trash2 } from "lucide-react";
import { api, MAX_FOLDER_DESCRIPTION, message, type CategorySummary } from "../api";
import MoveDialog, { planNeedsConfirmation } from "./MoveDialog";
import type { Run } from "../App";
import { ColorPicker, Drawer, IconPicker, IconTile, useToast } from "./ui";
import { buildCategoryTree, isUnder, leaf, parentPath, segments, visibleNodes, type CatNode } from "../categoryTree";

/** Indents an <option> label by its depth with non-breaking spaces. */
const indent = (depth: number) => "  ".repeat(Math.max(0, depth - 1));
const TOP = "\u0000"; // sentinel for "Top level" in a <select> (distinct from the empty placeholder)

/**
 * Create, nest, rename, style and delete categories. Categories are slash-paths under the hood, but
 * here you pick a parent, drag to re-nest, and rename just the leaf — never type a path.
 */
export default function CategoryManager({ categories, run, onChanged, onClose }: {
  categories: CategorySummary[];
  run: Run;
  onChanged: (categories: CategorySummary[]) => void;
  onClose: () => void;
}) {
  const toast = useToast();
  const [openPath, setOpenPath] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [parent, setParent] = useState("");
  const [dragging, setDragging] = useState<string | null>(null);
  const [dropTarget, setDropTarget] = useState<string | null>(null); // a path, or "" for the top level
  // A folder move that rewrites references other tools rely on (agent grants, headless entries,
  // sandbox profiles) or signed rules: shown first, then confirmed.
  const [confirmMove, setConfirmMove] = useState<{ from: string; to: string } | null>(null);
  const nodes = useMemo(() => visibleNodes(buildCategoryTree(categories), () => true), [categories]);
  // Choosing a parent in the Add form also focuses the list on that parent's subtree, so when you add
  // to a parent in a long list you see exactly where the new folder lands. "Top level" shows everything.
  const scope = parent && nodes.some((n) => n.path.toLowerCase() === parent.toLowerCase()) ? parent : "";
  const shown = scope ? nodes.filter((n) => isUnder(n.path, scope)) : nodes;
  const depthBase = scope ? Math.max(0, segments(scope).length - 1) : 0;

  const apply = async (call: () => Promise<CategorySummary[]>, done?: string) => {
    const updated = await run(call);
    if (updated) {
      onChanged(updated);
      if (done) toast(done);
    }
    return !!updated;
  };

  /** Renames or moves a folder: straight away when nothing else refers to it, else after showing what changes. */
  const moveFolder = async (from: string, to: string, done: string) => {
    let plan;
    try {
      plan = await api.planMove({ folders: [[from, to]] });
    } catch (e) {
      // The rename itself reports the problem (a taken name, a folder into itself…).
      toast(message(e), true);
      return false;
    }
    if (planNeedsConfirmation(plan)) {
      setConfirmMove({ from, to });
      return false;
    }
    return apply(() => api.renameCategory(from, to), done);
  };

  const create = async () => {
    const lf = name.trim();
    if (!lf) return;
    const path = parent ? `${parent}/${lf}` : lf;
    if (await apply(() => api.createCategory(path, null, null), `Added '${path}'.`)) setName("");
  };

  // Drag a category onto another to nest it under it, or onto "Top level" to un-nest.
  const canDrop = (src: string, targetParent: string) =>
    src.toLowerCase() !== targetParent.toLowerCase() && // not onto itself
    !isUnder(targetParent, src) && // not under its own descendant
    (parentPath(src) ?? "").toLowerCase() !== targetParent.toLowerCase(); // not its current parent (a no-op)
  const reparent = (src: string, targetParent: string) =>
    moveFolder(src, targetParent ? `${targetParent}/${leaf(src)}` : leaf(src), `Moved '${leaf(src)}'.`);
  const drop = (targetParent: string) => {
    const src = dragging;
    setDragging(null);
    setDropTarget(null);
    if (src && canDrop(src, targetParent)) void reparent(src, targetParent);
  };

  return (
    <Drawer title="Folders" onClose={onClose} footer={<button className="button primary" onClick={onClose}>Done</button>}>
      <div className="add-category-label">New folder</div>
      <form className="add-category" onSubmit={(e) => { e.preventDefault(); create(); }}>
        <input className="add-name" value={name} onChange={(e) => setName(e.target.value)}
          placeholder="Name it…" aria-label="New folder name" maxLength={64} autoFocus />
        <span className="add-conn">in</span>
        <select value={parent} onChange={(e) => setParent(e.target.value)} aria-label="Parent folder" title="Where to put it">
          <option value="">Top level</option>
          {nodes.map((n) => <option key={n.path} value={n.path}>{indent(n.depth) + n.name}</option>)}
        </select>
        <button className="button primary" type="submit" disabled={!name.trim()}><Plus size={15} /> Add</button>
      </form>

      {scope && (
        <p className="category-scope-hint muted small-text">
          Showing <b>{leaf(scope)}</b> and its subfolders.{" "}
          <button type="button" className="linklike" onClick={() => setParent("")}>Show all folders</button>
        </p>
      )}

      {shown.length === 0 ? (
        <p className="muted">{scope ? "No subfolders here yet." : "No folders yet."}</p>
      ) : (
        <>
          <div className={`category-droptop${dragging ? " armed" : ""}${dropTarget === "" ? " over" : ""}`}
            onDragOver={(e) => { if (dragging && parentPath(dragging)) { e.preventDefault(); setDropTarget(""); } }}
            onDragLeave={() => setDropTarget((t) => (t === "" ? null : t))}
            onDrop={(e) => { e.preventDefault(); drop(""); }}>
            Drop here to move to the top level
          </div>
          <ul className="category-list">
            {shown.map((node) => (
              <CategoryRow
                key={node.path}
                node={node}
                nodes={nodes}
                depthBase={depthBase}
                expanded={openPath === node.path}
                onToggle={() => setOpenPath(openPath === node.path ? null : node.path)}
                onAddSub={() => { setParent(node.path); setName(""); }}
                apply={apply}
                moveFolder={moveFolder}
                canDrop={canDrop}
                isDragging={dragging === node.path}
                isDropTarget={dropTarget === node.path}
                onDragStart={(e) => { e.dataTransfer.effectAllowed = "move"; e.dataTransfer.setData("text/plain", node.path); setDragging(node.path); }}
                onDragEnd={() => { setDragging(null); setDropTarget(null); }}
                onDragOver={(e) => { if (dragging && canDrop(dragging, node.path)) { e.preventDefault(); setDropTarget(node.path); } }}
                onDrop={(e) => { e.preventDefault(); drop(node.path); }}
              />
            ))}
          </ul>
        </>
      )}
      {confirmMove && (
        <MoveDialog
          subject={{ kind: "folder", from: confirmMove.from, to: confirmMove.to }}
          categories={categories}
          run={run}
          onClose={() => setConfirmMove(null)}
          onMoved={async () => {
            setConfirmMove(null);
            const updated = await run(() => api.categories());
            if (updated) onChanged(updated);
          }}
        />
      )}
    </Drawer>
  );
}

function CategoryRow({ node, nodes, depthBase, expanded, onToggle, onAddSub, apply, moveFolder, canDrop, isDragging, isDropTarget, onDragStart, onDragEnd, onDragOver, onDrop }: {
  node: CatNode;
  nodes: CatNode[];
  depthBase: number;
  expanded: boolean;
  onToggle: () => void;
  onAddSub: () => void;
  apply: (call: () => Promise<CategorySummary[]>, done?: string) => Promise<boolean>;
  moveFolder: (from: string, to: string, done: string) => Promise<boolean>;
  canDrop: (src: string, targetParent: string) => boolean;
  isDragging: boolean;
  isDropTarget: boolean;
  onDragStart: (e: React.DragEvent) => void;
  onDragEnd: () => void;
  onDragOver: (e: React.DragEvent) => void;
  onDrop: (e: React.DragEvent) => void;
}) {
  const [leafName, setLeafName] = useState(node.name);
  const [deleting, setDeleting] = useState(false);
  const [moveTo, setMoveTo] = useState("");
  const [description, setDescription] = useState(node.description ?? "");
  const saveDescription = () => {
    const text = description.trim();
    if (text === (node.description ?? "")) return;
    apply(() => api.setCategoryDescription(node.path, text || null), text ? "Description saved." : "Description removed.");
  };

  const parent = parentPath(node.path);
  const newPath = (lf: string) => (parent ? `${parent}/${lf}` : lf);
  const merging = nodes.find((n) =>
    n.path.toLowerCase() === newPath(leafName.trim()).toLowerCase() && n.path.toLowerCase() !== node.path.toLowerCase());

  const rename = () => {
    const lf = leafName.trim();
    if (!lf || lf === node.name) return setLeafName(node.name);
    void moveFolder(node.path, newPath(lf), merging ? `Merged into '${merging.path}'.` : `Renamed to '${lf}'.`).then((ok) => { if (!ok) setLeafName(node.name); });
  };

  const moveUnder = (value: string) => {
    if (!value) return;
    const target = value === TOP ? "" : value;
    void moveFolder(node.path, target ? `${target}/${node.name}` : node.name, `Moved '${node.name}'.`);
  };

  const remove = (deleteSecrets: boolean) =>
    apply(() => api.deleteCategory(node.path, deleteSecrets ? null : moveTo || null, deleteSecrets),
      deleteSecrets ? `Deleted '${node.name}' and its secrets.` : `Deleted '${node.name}'.`);

  return (
    <li className={`category-row${expanded ? " expanded" : ""}${isDropTarget ? " drop-over" : ""}${isDragging ? " dragging" : ""}`}
      style={{ marginLeft: Math.max(0, node.depth - 1 - depthBase) * 16 }}
      draggable onDragStart={onDragStart} onDragEnd={onDragEnd} onDragOver={onDragOver} onDrop={onDrop}>
      <div className="category-main">
        <span className="category-grip" title="Drag onto another folder to nest it"><GripVertical size={15} /></span>
        <button className="category-style" onClick={onToggle} title="Icon, colour, move" aria-label={`Options for ${node.name}`} aria-expanded={expanded}>
          <IconTile icon={node.icon} color={node.color} size={32} fallback={Folder} />
        </button>
        <input value={leafName} onChange={(e) => setLeafName(e.target.value)} onBlur={rename}
          onKeyDown={(e) => {
            if (e.key === "Enter") e.currentTarget.blur();
            if (e.key === "Escape") { e.stopPropagation(); setLeafName(node.name); }
          }}
          aria-label={`Name of ${node.path}`} maxLength={64} />
        <span className="muted category-count">{node.total === 1 ? "1 secret" : `${node.total} secrets`}</span>
        <button className="icon-button" onClick={onAddSub} title={`Add a subfolder under ${node.name}`} aria-label={`Add subfolder under ${node.name}`}>
          <FolderPlus size={16} />
        </button>
        <button className="icon-button danger" onClick={() => setDeleting(!deleting)} aria-label={`Delete ${node.name}`} title="Delete"><Trash2 size={16} /></button>
      </div>

      {merging && leafName.trim() !== node.name && (
        <p className="muted small-text">'{merging.path}' already exists: this will merge them.</p>
      )}

      {expanded && (
        <div className="category-style-pickers">
          <IconPicker value={node.ownIcon} allowDefault onChange={(icon) => apply(() => api.setCategoryStyle(node.path, icon, node.ownColor))} />
          <ColorPicker value={node.ownColor} onChange={(color) => apply(() => api.setCategoryStyle(node.path, node.ownIcon, color))} />
          <label className="form-row category-desc">
            <span>Description</span>
            <textarea value={description} onChange={(e) => setDescription(e.target.value)} onBlur={saveDescription}
              maxLength={MAX_FOLDER_DESCRIPTION} rows={2} placeholder="What's in this folder, e.g. App Store Connect keys for the iOS release"
              onKeyDown={(e) => { if (e.key === "Escape") { e.stopPropagation(); setDescription(node.description ?? ""); } }} />
            <span className="hint muted small-text">
              <span>Visible to agents — don't put secrets here.</span>
              <span>{description.trim().length}/{MAX_FOLDER_DESCRIPTION}</span>
            </span>
          </label>
          <label className="form-row">
            <span>Move under</span>
            <select value="" onChange={(e) => moveUnder(e.target.value)}>
              <option value="" disabled>Choose a parent…</option>
              {parent !== null && <option value={TOP}>Top level</option>}
              {nodes.filter((n) => canDrop(node.path, n.path) && n.path !== parent).map((n) =>
                <option key={n.path} value={n.path}>{indent(n.depth) + n.name}</option>)}
            </select>
          </label>
        </div>
      )}

      {deleting && (
        <div className="category-delete">
          {node.total === 0 ? (
            <button className="button danger-fill small" onClick={() => remove(false)}><Check size={14} /> Delete '{node.name}'</button>
          ) : (
            <>
              <label className="form-row">
                <span>Move its {node.total === 1 ? "secret" : `${node.total} secrets`} to</span>
                <select value={moveTo} onChange={(e) => setMoveTo(e.target.value)}>
                  <option value="">No folder</option>
                  {nodes.filter((n) => !isUnder(n.path, node.path)).map((n) =>
                    <option key={n.path} value={n.path}>{indent(n.depth) + n.name}</option>)}
                </select>
              </label>
              <div className="category-delete-actions">
                <button className="button small" onClick={() => remove(false)}>Delete the folder, keep the secrets</button>
                <button className="button danger-fill small" onClick={() => remove(true)}>Delete it and its secrets</button>
              </div>
            </>
          )}
        </div>
      )}
    </li>
  );
}
