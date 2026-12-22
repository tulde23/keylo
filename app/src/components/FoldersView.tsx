import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import {
  ArrowRight, Palette, ChevronDown, ChevronRight, Folder, FolderInput, FolderPlus, FolderTree, Globe, Monitor, MoreHorizontal,
  Pencil, Pin, Plus, Search, ShieldCheck, Star, Trash2, X,
} from "lucide-react";
import {
  api, MAX_FOLDER_DESCRIPTION, message, timeAgo, type AppInfo, type CategorySummary, type MovePlan,
  type RecentUse, type Secret, type SecretType,
} from "../api";
import type { Run } from "../App";
import { ruleHosts, sitesOf } from "../iconImages";
import { ancestors, buildCategoryTree, isUnder, leaf, parentPath, visibleNodes, type CatNode } from "../categoryTree";
import ContextMenu, { MenuButton, type MenuItem } from "./ContextMenu";
import FolderEgress from "./FolderEgress";
import EmptyVaultArt from "./EmptyVaultArt";
import DetailDock, { DetailSlideover, useDockable } from "./DetailDock";
import { describeReferences } from "./MoveDialog";
import { PAGE_PURPOSE } from "./TopBar";
import { ColorPicker, IconPicker, IconTile, IconView, IS_MAC, Modal, SecretIcon, shortcut, TabPanel, Tabs, useToast } from "./ui";
import CategoryDropdown from "./CategoryDropdown";

/** The drag types inside the Folders screen: a folder, or a JSON list of secrets. */
const FOLDER_DRAG = "application/x-keylo-folder";
const SECRETS_DRAG = "application/x-keylo-secrets";

/** Opens Folders at a folder ("" is All folders), optionally starting a rename or a new subfolder there. */
export type FoldersFocus = { path: string; action?: "new" | "rename" | "rules"; nonce: number };

type Drag = { kind: "folder"; path: string } | { kind: "secrets"; names: string[] };
type Picker = { kind: "folder"; path: string } | { kind: "secrets"; names: string[] };
type Renaming = { path: string; draft: string; isNew: boolean };
type Undo = { label: string; run: () => Promise<unknown> };
type Tab = "contents" | "rules";
/** One folder's rule that a held change would change. */
type HeldRule = { rule: string; now: string; proposed: string };
type Held = { from: string | null; byFolder: Map<string, { folder: string; rules: HeldRule[] }> };

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
/** "Work / AWS", or "the top level". */
const nice = (path: string) => (path ? path.split("/").join(" / ") : "the top level");
const join = (parent: string, name: string) => (parent ? `${parent}/${name}` : name);
const eq = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();
const tint = (color: string | null) => color
  ? { box: { background: `color-mix(in srgb, ${color} 16%, transparent)` }, fg: color }
  : { box: { background: "var(--accent-soft)" }, fg: "var(--accent)" };
const modKey = (e: KeyboardEvent | React.KeyboardEvent) => (IS_MAC ? e.metaKey && !e.ctrlKey : e.ctrlKey && !e.metaKey);
const typingIn = (t: EventTarget | null) =>
  t instanceof HTMLInputElement || t instanceof HTMLTextAreaElement || t instanceof HTMLSelectElement || (t instanceof HTMLElement && t.isContentEditable);

/**
 * The Folders screen, laid out like the Secrets page: the folders as one centered list, and the folder
 * you click in a panel (Contents, Look, Rules) beside the list on wide windows, over it on narrow
 * ones. Create, rename, move and delete happen here, by click, drag or key, and each reversible
 * change offers Undo instead of asking first.
 */
export default function FoldersView(props: {
  info: AppInfo;
  categories: CategorySummary[];
  secrets: Secret[];
  recent: RecentUse[];
  typeOf: (s: Secret) => SecretType | undefined;
  categoryOf: (s: Secret) => CategorySummary | undefined;
  run: Run;
  focus: FoldersFocus | null;
  /** Reloads secrets and folders after a change. */
  refresh: () => Promise<void>;
  onCategoriesChanged: (cats: CategorySummary[]) => void;
  onOpenSecret: (name: string) => void;
  onNewSecret: (folder: string | undefined) => void;
  /** The folder open here, so the footer and the Secrets page can follow it. */
  onSelected: (path: string) => void;
}) {
  const { categories, secrets, run, refresh } = props;
  const toast = useToast();
  const [sel, setSel] = useState(props.focus?.path ?? "");
  const [open, setOpen] = useState<Record<string, boolean>>(() => {
    const o: Record<string, boolean> = {};
    if (props.focus?.path) ancestors(props.focus.path).forEach((a) => { o[a.toLowerCase()] = true; });
    return o;
  });
  const [filter, setFilter] = useState("");
  const [renaming, setRenaming] = useState<Renaming | null>(null);
  // The New folder dialog: name it (and where it goes, and a color) before it exists, so there's
  // never an unnamed folder half-made in the tree while its details show on the right.
  const [newFolder, setNewFolder] = useState<{ parent: string; name: string; color: string | null } | null>(null);
  const [menu, setMenu] = useState<{ path: string; x: number; y: number } | null>(null);
  const [checked, setChecked] = useState<Set<string>>(new Set());
  const [drag, setDrag] = useState<Drag | null>(null);
  const [over, setOver] = useState<string | null>(null);
  const [picker, setPicker] = useState<Picker | null>(null);
  const [deleting, setDeleting] = useState<string | null>(null);
  const [tab, setTab] = useState<Tab>(props.focus?.action === "rules" ? "rules" : "contents");
  // The open folder's panel: `sel` is the folder, or "" for the secrets that aren't in one.
  const [panelOpen, setPanelOpen] = useState(!!props.focus?.path);
  // The row that has the keyboard (arrow keys move it; Enter opens it).
  const [cur, setCur] = useState(props.focus?.path ?? "");
  const dockable = useDockable();
  const [busy, setBusy] = useState(false);
  // The open folder's Icon and color dialog (its icon in the panel, with the palette badge).
  const [styling, setStyling] = useState(false);
  const undos = useRef<Undo[]>([]);
  const rowRefs = useRef(new Map<string, HTMLDivElement>());

  const roots = useMemo(() => buildCategoryTree(categories), [categories]);
  const nodes = useMemo(() => {
    const m = new Map<string, CatNode>();
    const walk = (n: CatNode) => { m.set(n.path.toLowerCase(), n); n.children.forEach(walk); };
    roots.forEach(walk);
    return m;
  }, [roots]);
  const nodeOf = (path: string) => nodes.get(path.toLowerCase());
  const childrenOf = (path: string) => (path ? nodeOf(path)?.children ?? [] : roots);
  const summaryOf = (path: string) => categories.find((c) => eq(c.name, path));
  const secretsIn = (path: string) => secrets.filter((s) => (path ? !!s.category && eq(s.category, path) : !s.category));
  const descendants = (path: string) => [...nodes.values()].filter((n) => isUnder(n.path, path) && !eq(n.path, path)).length;
  const total = (path: string) => (path ? nodeOf(path)?.total ?? 0 : secrets.length);

  // The selected folder can vanish (renamed elsewhere, deleted by the CLI): fall back to its nearest
  // ancestor that's still here.
  useEffect(() => {
    if (!sel || nodeOf(sel)) return;
    let p = parentPath(sel);
    while (p && !nodeOf(p)) p = parentPath(p);
    setSel(p ?? "");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [nodes]);
  useEffect(() => { setChecked(new Set()); }, [sel]);
  // The folder you're in, for New in the top bar and the footer: the open one, or none when it's closed.
  useEffect(() => { props.onSelected(panelOpen ? sel : ""); /* eslint-disable-next-line react-hooks/exhaustive-deps */ }, [sel, panelOpen]);

  /** Opens a folder's panel ("" is the secrets that aren't in a folder) and opens the list down to it. */
  const select = useCallback((path: string) => {
    setSel((was) => { if (!eq(was, path)) setTab("contents"); return path; });
    setCur(path);
    setPanelOpen(true);
    setOpen((o) => { const n = { ...o }; ancestors(path).forEach((a) => { n[a.toLowerCase()] = true; }); return n; });
    setMenu(null);
  }, []);
  /** Back to a folder's parent, or closes the panel when it was a top-level folder. */
  const selectUp = (path: string) => { const up = parentPath(path); if (up) select(up); else { setPanelOpen(false); setSel(""); } };
  const closePanel = useCallback(() => { setPanelOpen(false); setChecked(new Set()); }, []);

  // Opened from somewhere else (the footer, the rail's menu): go to that folder, and start what was asked.
  useEffect(() => {
    if (!props.focus) return;
    if (props.focus.path) select(props.focus.path);
    else setPanelOpen(false);
    if (props.focus.action === "rename" && props.focus.path) setRenaming({ path: props.focus.path, draft: leaf(props.focus.path), isNew: false });
    if (props.focus.action === "new") void createFolder(props.focus.path);
    if (props.focus.action === "rules") setTab("rules");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [props.focus?.nonce]);

  // Keep the selected row in view and focused after keyboard moves.
  const focusRow = (path: string) => requestAnimationFrame(() => {
    const el = rowRefs.current.get(path.toLowerCase());
    el?.focus();
    el?.scrollIntoView({ block: "nearest" });
  });

  // ------------------------------------------------------------------ undo

  const doUndo = async () => {
    const last = undos.current.pop();
    if (!last) { toast("Nothing to undo."); return; }
    setBusy(true);
    const ok = await run(async () => { await last.run(); return true; });
    setBusy(false);
    await run(refresh);
    if (ok) toast(`Undone: ${last.label.replace(/\.$/, "")}.`);
  };
  /** A change you can take back: a toast with Undo, and Ctrl+Z. */
  const done = (label: string, undo?: () => Promise<unknown>) => {
    if (undo) {
      undos.current.push({ label, run: undo });
      if (undos.current.length > 30) undos.current.shift();
      toast(label, false, { label: "Undo", hint: shortcut("Z"), run: () => void doUndo() });
    } else {
      toast(label);
    }
  };
  /** Runs a change, then reloads. Returns its result, or undefined if it failed (the error shows). */
  const change = async <T,>(call: () => Promise<T>): Promise<T | undefined> => {
    setBusy(true);
    const result = await run(call);
    setBusy(false);
    await run(refresh);
    return result;
  };

  // ------------------------------------------------------------------ names

  /** Why `name` can't be a folder inside `parent` (or null if it can). `self`: the folder being renamed. */
  const nameProblem = (parent: string, name: string, self?: string): string | null => {
    const n = name.trim();
    if (!n) return "A folder needs a name.";
    if (n.includes("/")) return "Names can't contain /. Use Add a sub-folder to nest one.";
    if (n.length > 64) return "Keep it under 64 characters.";
    const taken = childrenOf(parent).find((c) => eq(c.name, n) && !(self && eq(c.path, self)));
    if (taken) return `There's already a ${taken.name} in ${nice(parent)}.`;
    return null;
  };

  // ------------------------------------------------------------------ changes

  /** Undoing a new folder: remove it, but only while it's still empty. */
  const removeIfEmpty = async (path: string) => {
    const under = (await api.categories()).filter((c) => isUnder(c.name, path));
    if (under.length > 1 || under.some((c) => c.count > 0)) throw new Error(`${leaf(path)} has things in it now, so it stays.`);
    return api.deleteCategory(path, null, false);
  };

  /** New folder: with a name (typed in the filter), made at once; without one, the dialog asks first. */
  async function createFolder(parent: string, name?: string, color: string | null = null) {
    if (!name?.trim()) { setNewFolder({ parent, name: "", color: null }); return; }
    const n = name.trim();
    const problem = nameProblem(parent, n);
    if (problem) { toast(problem, true); return; }
    const path = join(parent, n);
    const cats = await change(() => api.createCategory(path, null, color));
    if (!cats) return;
    props.onCategoriesChanged(cats);
    setNewFolder(null);
    select(path);
    setFilter("");
    focusRow(path);
    done(`Added ${nice(path)}.`, () => removeIfEmpty(path));
  }

  const commitRename = async () => {
    if (!renaming) return;
    const { path, draft, isNew } = renaming;
    const parent = parentPath(path) ?? "";
    const n = draft.trim();
    if (n === leaf(path)) { setRenaming(null); focusRow(path); return; }
    if (nameProblem(parent, n, path)) return; // the note under the box says why
    const to = join(parent, n);
    setRenaming(null);
    const cats = await change(() => api.renameCategory(path, to));
    if (!cats) return;
    props.onCategoriesChanged(cats);
    const now = isUnder(sel, path) ? to + sel.slice(path.length) : sel;
    select(eq(now, to) || isNew ? to : now);
    focusRow(to);
    if (isNew) {
      // A folder just made and named: one step to undo, removing it.
      const last = undos.current[undos.current.length - 1];
      if (last?.label === `Added ${nice(path)}.`) undos.current.pop();
      done(`Added ${nice(to)}.`, () => removeIfEmpty(to));
    } else {
      done(`Renamed ${leaf(path)} to ${n}.`, () => api.renameCategory(to, path));
    }
  };

  /** Why a drop or a Move to… can't put `d` in `target` ("" is the top level), or null if it can. */
  const cannot = (d: Drag | Picker, target: string): string | null => {
    if (d.kind === "folder") {
      if (eq(target, d.path) || isUnder(target, d.path)) return "Can't go inside itself";
      if (eq(parentPath(d.path) ?? "", target)) return "Already here";
      if (childrenOf(target).some((c) => eq(c.name, leaf(d.path)))) return `${nice(target)} has a ${leaf(d.path)}`;
      return null;
    }
    if (d.names.every((n) => eq(parentPath(n) ?? "", target))) return "Already here";
    return null;
  };
  const dropText = (d: Drag, target: string) =>
    cannot(d, target) ?? (d.kind === "secrets" ? `Move ${plural(d.names.length, "secret")} here` : `Move ${leaf(d.path)} here`);

  const moveFolder = async (src: string, dest: string) => {
    const why = cannot({ kind: "folder", path: src }, dest);
    if (why) {
      if (why !== "Already here") toast(why === "Can't go inside itself" ? "A folder can't go inside itself." : `${nice(dest)} already has a folder called ${leaf(src)}. Rename one first.`, true);
      return;
    }
    const to = join(dest, leaf(src));
    const cats = await change(() => api.renameCategory(src, to));
    if (!cats) return;
    props.onCategoriesChanged(cats);
    if (isUnder(sel, src)) select(to + sel.slice(src.length));
    done(`Moved ${leaf(src)} to ${nice(dest)}.`, () => api.renameCategory(to, src));
  };

  const moveSecrets = async (names: string[], dest: string) => {
    const moving = names.filter((n) => !eq(parentPath(n) ?? "", dest));
    if (moving.length === 0) return;
    const result = await change(() => api.moveSecrets({ names: moving, intoFolder: dest }));
    if (!result) return;
    setChecked(new Set());
    const refs = describeReferences({ renames: [], folders: [], references: result.references, needsApproval: false, overwrite: false });
    const back = result.moved.map(([from, to]) => [to, from] as [string, string]);
    done(`Moved ${result.moved.length === 1 ? leaf(result.moved[0][0]) : plural(result.moved.length, "secret")} to ${nice(dest)}.${refs ? ` Updated ${refs}.` : ""}`,
      () => api.moveSecrets({ secrets: back }));
    if (result.warnings.length) toast(result.warnings.join(" "), true);
  };

  const setPinned = async (path: string, pinned: boolean) => {
    const cats = await change(() => api.setCategoryPinned(path, pinned));
    if (!cats) return;
    props.onCategoriesChanged(cats);
    done(pinned ? `Pinned ${leaf(path)} to the top of Secrets.` : `Unpinned ${leaf(path)}.`, () => api.setCategoryPinned(path, !pinned));
  };

  const setStyle = async (path: string, icon: string | null, color: string | null) => {
    const before = summaryOf(path);
    const cats = await change(() => api.setCategoryStyle(path, icon, color));
    if (!cats) return;
    props.onCategoriesChanged(cats);
    done(`Changed the look of ${leaf(path)}.`, () => api.setCategoryStyle(path, before?.ownIcon ?? null, before?.ownColor ?? null));
  };

  // ------------------------------------------------------------------ keys

  /** The folder the keys act on: the open one while the panel has focus, else the row with the keyboard. */
  const keyTarget = () => (panelOpen && document.activeElement?.closest(".fm-pane") ? sel : cur || (panelOpen ? sel : ""));
  const startMove = () => {
    if (checked.size > 0) setPicker({ kind: "secrets", names: [...checked] });
    else if (keyTarget()) setPicker({ kind: "folder", path: keyTarget() });
  };
  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      if (e.defaultPrevented) return;
      if (picker || deleting || menu || newFolder || styling) return; // their own keys
      const typing = typingIn(e.target);
      const k = e.key.toLowerCase();
      if (modKey(e) && e.shiftKey && k === "n") { e.preventDefault(); void createFolder(panelOpen ? sel : ""); return; }
      if (modKey(e) && e.shiftKey && k === "m") { e.preventDefault(); startMove(); return; }
      if (typing) return;
      if (modKey(e) && !e.shiftKey && k === "z") { e.preventDefault(); if (!busy) void doUndo(); return; }
      const target = keyTarget();
      if (e.key === "F2" && target) { e.preventDefault(); setRenaming({ path: target, draft: leaf(target), isNew: false }); return; }
      if ((e.key === "Delete" || (IS_MAC && e.key === "Backspace" && e.metaKey)) && target) { e.preventDefault(); setDeleting(target); return; }
    };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  });
  // Esc: first clears the chosen secrets, then closes the panel (the docked panel closes itself; the
  // one over the list closes here). A secret open over the page takes Esc first. Capture runs before
  // the panel's own listener, so clearing a selection doesn't also close it.
  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      if (e.key !== "Escape" || e.defaultPrevented || typingIn(e.target)) return;
      if (picker || deleting || menu || newFolder || renaming) return;
      if (document.querySelector(".detail-overlay:not(.fm-overlay), .modal-backdrop, .drawer-backdrop, .context-menu")) return;
      if (checked.size > 0) { e.preventDefault(); setChecked(new Set()); return; }
      if (panelOpen && !dockable) { e.preventDefault(); closePanel(); }
    };
    window.addEventListener("keydown", key, true);
    return () => window.removeEventListener("keydown", key, true);
  });

  // ------------------------------------------------------------------ held rule changes

  const [held, setHeld] = useState<Held | null>(null);
  const loadHeld = useCallback(async () => {
    try {
      const status = await api.policyStatus();
      if (!status.tampered.includes("categories.json")) { setHeld(null); return; }
      const review = await api.policyReview("categories.json");
      const from = status.documents.find((d) => d.name === "categories.json")?.fromSync ?? null;
      setHeld({ from, byFolder: heldByFolder(review.good, review.onDisk) });
    } catch {
      setHeld(null);
    }
  }, []);
  useEffect(() => {
    void loadHeld();
    const files = listen("keylo://data-changed", () => void loadHeld());
    const synced = listen("keylo://synced", () => void loadHeld());
    return () => { files.then((f) => f()); synced.then((f) => f()); };
  }, [loadHeld]);
  const heldFor = (path: string) => (held && path ? held.byFolder.get(path.toLowerCase()) ?? null : null);
  const decideHeld = async (allow: boolean) => {
    const status = await change(() => (allow ? api.policyAccept("categories.json") : api.policyDiscard("categories.json")));
    if (!status) return;
    await loadHeld();
    toast(allow ? "Allowed. The new folder rules apply here now." : "Turned down. The folder rules you had stay, and go to your other devices.");
  };

  // ------------------------------------------------------------------ tree

  const q = filter.trim().toLowerCase();
  const keep = useMemo(() => {
    if (!q) return null;
    const set = new Set<string>();
    for (const n of nodes.values()) {
      if (n.path.toLowerCase().includes(q)) { set.add(n.path.toLowerCase()); ancestors(n.path).forEach((a) => set.add(a.toLowerCase())); }
    }
    return set;
  }, [q, nodes]);
  const expanded = (path: string) => (keep ? keep.has(path.toLowerCase()) : !!open[path.toLowerCase()]);
  const visible = visibleNodes(roots, expanded).filter((n) => !keep || keep.has(n.path.toLowerCase()));
  const loose = secretsIn("");
  // Everything filed away: the "Not in a folder" panel has nothing left to show.
  useEffect(() => { if (panelOpen && sel === "" && loose.length === 0) setPanelOpen(false); }, [panelOpen, sel, loose.length]);
  const order = [...visible.map((n) => n.path), ...(loose.length && !q ? [""] : [])];

  const treeKey = (e: React.KeyboardEvent, path: string) => {
    if (typingIn(e.target)) return;
    const i = order.findIndex((p) => eq(p, path));
    const go = (p: string | undefined) => { if (p === undefined) return; e.preventDefault(); setCur(p); focusRow(p); };
    const n = path ? nodeOf(path) : null;
    switch (e.key) {
      case "ArrowDown": go(order[i + 1]); break;
      case "ArrowUp": go(order[i - 1]); break;
      case "Home": go(order[0]); break;
      case "End": go(order[order.length - 1]); break;
      case "ArrowRight":
        e.preventDefault();
        if (n && n.children.length && !expanded(path)) setOpen((o) => ({ ...o, [path.toLowerCase()]: true }));
        else if (n?.children.length) go(n.children[0].path);
        break;
      case "ArrowLeft":
        e.preventDefault();
        if (n && n.children.length && expanded(path) && !keep) setOpen((o) => ({ ...o, [path.toLowerCase()]: false }));
        else if (path && parentPath(path)) go(parentPath(path)!);
        break;
      case "Enter": case " ": e.preventDefault(); select(path); break;
      case "ContextMenu": openMenuAtRow(e, path); break;
      case "F10": if (e.shiftKey) openMenuAtRow(e, path); break;
    }
  };
  const openMenuAtRow = (e: React.KeyboardEvent, path: string) => {
    if (!path) return;
    e.preventDefault();
    const r = (e.currentTarget as HTMLElement).getBoundingClientRect();
    setCur(path);
    setMenu({ path, x: r.left + 24, y: r.bottom });
  };

  /** Drag and drop on a folder (`target`; "" is the top level). */
  const dropProps = (target: string) => ({
    onDragOver: (e: React.DragEvent) => {
      if (!drag) return;
      e.stopPropagation(); // the innermost folder under the pointer is the target
      if (!cannot(drag, target)) { e.preventDefault(); e.dataTransfer.dropEffect = "move"; }
      if (over !== target) setOver(target);
    },
    onDragLeave: (e: React.DragEvent) => {
      if (!(e.currentTarget as HTMLElement).contains(e.relatedTarget as Node)) setOver((o) => (o === target ? null : o));
    },
    onDrop: (e: React.DragEvent) => {
      e.preventDefault();
      e.stopPropagation();
      const d = drag;
      setDrag(null);
      setOver(null);
      if (!d || cannot(d, target)) return;
      if (d.kind === "folder") void moveFolder(d.path, target);
      else void moveSecrets(d.names, target);
    },
  });
  const dropState = (target: string) =>
    drag && over !== null && eq(over, target) ? (cannot(drag, target) ? " drop-no" : " drop-ok") : "";
  const startFolderDrag = (e: React.DragEvent, path: string) => {
    e.dataTransfer.effectAllowed = "move";
    e.dataTransfer.setData(FOLDER_DRAG, path);
    e.dataTransfer.setData("text/plain", path);
    setDrag({ kind: "folder", path });
    setMenu(null);
  };
  const endDrag = () => { setDrag(null); setOver(null); };

  const menuItems = (path: string): MenuItem[] => {
    const s = summaryOf(path);
    return [
      { label: "Add a sub-folder", icon: <FolderPlus size={15} />, hint: shortcut("Shift+N"), run: () => { select(path); void createFolder(path); } },
      { label: "Rename", icon: <Pencil size={15} />, hint: "F2", run: () => setRenaming({ path, draft: leaf(path), isNew: false }) },
      { label: "Move to…", icon: <FolderInput size={15} />, hint: shortcut("Shift+M"), run: () => setPicker({ kind: "folder", path }) },
      { label: s?.pinned ? "Unpin" : "Pin to the top of Secrets", icon: <Pin size={15} />, run: () => void setPinned(path, !s?.pinned) },
      "separator",
      { label: "Delete…", icon: <Trash2 size={15} />, hint: IS_MAC ? "⌘⌫" : "Del", danger: true, run: () => setDeleting(path) },
    ];
  };

  const renameNote = renaming ? (() => {
    const parent = parentPath(renaming.path) ?? "";
    return nameProblem(parent, renaming.draft, renaming.path) ?? "Enter to save, Esc to cancel.";
  })() : "";
  const renameOk = renaming ? !nameProblem(parentPath(renaming.path) ?? "", renaming.draft, renaming.path) : false;

  /** The name box while a folder is renamed: in its row, or in the panel's header when it's open there. */
  const renameBox = (path: string, name: string) => (
    <span className="fm-rename">
      <input autoFocus value={renaming!.draft} aria-label={`New name for ${name}`} maxLength={64} spellCheck={false}
        aria-invalid={!renameOk} aria-describedby="fm-rename-note"
        onFocus={(e) => e.currentTarget.select()}
        onClick={(e) => e.stopPropagation()}
        onChange={(e) => setRenaming({ ...renaming!, draft: e.target.value })}
        onKeyDown={(e) => {
          e.stopPropagation();
          if (e.key === "Enter") { e.preventDefault(); void commitRename(); }
          if (e.key === "Escape") { e.preventDefault(); setRenaming(null); focusRow(path); }
        }}
        // Clicking away keeps the old name: only Enter renames.
        onBlur={() => setRenaming((r) => (r && eq(r.path, path) ? null : r))} />
      <span id="fm-rename-note" className={`fm-rename-note${renameOk ? "" : " bad"}`}>{renameNote}</span>
    </span>
  );
  const inPanel = (path: string) => panelOpen && eq(sel, path);

  const treeRow = (n: CatNode) => {
    const active = panelOpen && eq(n.path, sel);
    const kids = n.children.length > 0;
    const isOpen = expanded(n.path);
    const t = tint(n.color);
    const showDrop = drag && over !== null && eq(over, n.path);
    const h = heldFor(n.path);
    const isRenaming = !!renaming && eq(renaming.path, n.path) && !inPanel(n.path);
    return (
      <div key={n.path}
        ref={(el) => { if (el) rowRefs.current.set(n.path.toLowerCase(), el); else rowRefs.current.delete(n.path.toLowerCase()); }}
        className={`fm-row${active ? " active" : ""}${dropState(n.path)}${drag?.kind === "folder" && eq(drag.path, n.path) ? " dragging" : ""}`}
        style={{ paddingLeft: 8 + (n.depth - 1) * 20 }}
        role="treeitem" aria-level={n.depth} aria-selected={active} aria-expanded={kids ? isOpen : undefined}
        data-folder={n.path} tabIndex={eq(n.path, cur) || (!cur && n === visible[0]) ? 0 : -1}
        title={n.description ? `${n.path}\n${n.description}` : n.path}
        draggable={!isRenaming}
        onDragStart={(e) => startFolderDrag(e, n.path)} onDragEnd={endDrag}
        {...dropProps(n.path)}
        onClick={() => select(n.path)}
        onFocus={(e) => { if (e.target === e.currentTarget) setCur(n.path); }}
        onDoubleClick={() => setRenaming({ path: n.path, draft: n.name, isNew: false })}
        onContextMenu={(e) => { e.preventDefault(); setCur(n.path); setMenu({ path: n.path, x: e.clientX, y: e.clientY }); }}
        onKeyDown={(e) => treeKey(e, n.path)}>
        <button type="button" className="fm-tw" tabIndex={-1} aria-hidden={!kids} aria-label={isOpen ? "Collapse" : "Expand"}
          onClick={(e) => { e.stopPropagation(); if (kids && !keep) setOpen((o) => ({ ...o, [n.path.toLowerCase()]: !isOpen })); }}>
          {kids ? (isOpen ? <ChevronDown size={13} /> : <ChevronRight size={13} />) : null}
        </button>
        <span className="frow-chip" style={t.box}><IconView icon={n.icon} size={14} fallback={Folder} style={{ color: t.fg }} /></span>
        {isRenaming ? renameBox(n.path, n.name) : (
          <span className="frow-text">
            <span className="frow-name">{n.name}</span>
            {n.description && <span className="frow-desc muted">{n.description}</span>}
          </span>
        )}
        {!isRenaming && (
          <span className="fm-marks">
            {n.pinned && <Star size={12} aria-label="Pinned" />}
            {(n.inheritedEgress.length > 0 || (summaryOf(n.path)?.inheritedCommands?.length ?? 0) > 0) && <Globe size={12} aria-label="Has rules" />}
            {summaryOf(n.path)?.appOnly && <Monitor size={12} aria-label="Keylo app only" />}
            {h && <span className="fm-held-dot" title="A rule change is waiting for you" aria-label="Rule change waiting" />}
          </span>
        )}
        {!isRenaming && <span className={`fm-count${showDrop ? " drop" : ""}`}>{showDrop ? dropText(drag!, n.path) : n.total}</span>}
        {!isRenaming && (
          <button type="button" className="fm-more icon-button small" tabIndex={-1} aria-label={`More for ${n.name}`}
            onClick={(e) => { e.stopPropagation(); setCur(n.path); const r = e.currentTarget.getBoundingClientRect(); setMenu({ path: n.path, x: r.left, y: r.bottom + 2 }); }}>
            <MoreHorizontal size={14} />
          </button>
        )}
      </div>
    );
  };

  // A folder opening over the list (narrow windows) takes focus with it.
  useEffect(() => {
    if (panelOpen && !dockable) requestAnimationFrame(() => document.querySelector<HTMLElement>(".fm-overlay .fm-pane-head h2, .fm-overlay .detail-close")?.focus());
  }, [panelOpen, sel, dockable]);

  // ------------------------------------------------------------------ middle

  const node = sel ? nodeOf(sel) : null;
  const subs = childrenOf(sel);
  const here = secretsIn(sel);
  const lastUsed = useMemo(() => {
    const m = new Map<string, string>();
    for (const r of props.recent) if (!m.has(r.name.toLowerCase())) m.set(r.name.toLowerCase(), r.time);
    return m;
  }, [props.recent]);
  // In a new vault nothing's been used: no column of dashes then.
  const anyUsed = here.some((s) => lastUsed.has(s.name.toLowerCase()));
  const crumbs = [{ name: "All folders", path: "" }, ...(sel ? [...ancestors(sel), sel].map((p) => ({ name: leaf(p), path: p })) : [])];
  const allChecked = here.length > 0 && here.every((s) => checked.has(s.name));
  const toggle = (name: string) => setChecked((c) => { const n = new Set(c); if (n.has(name)) n.delete(name); else n.add(name); return n; });
  const startSecretDrag = (e: React.DragEvent, name: string) => {
    const names = checked.has(name) ? [...checked] : [name];
    e.dataTransfer.effectAllowed = "move";
    e.dataTransfer.setData(SECRETS_DRAG, JSON.stringify(names));
    e.dataTransfer.setData("text/plain", names.join("\n"));
    setDrag({ kind: "secrets", names });
  };

  const selTint = tint(node?.color ?? null);
  const meta = sel
    ? [plural(total(sel), "secret"), plural(subs.length, "subfolder")].join(" · ")
    : [plural(nodes.size, "folder"), plural(secrets.length, "secret")].join(" · ");

  const appOnly = !!summaryOf(sel)?.appOnly;
  const pinned = !!summaryOf(sel)?.pinned;
  const sites = sel ? [...new Set([
    ...sitesOf(secrets.filter((s) => s.category && isUnder(s.category, sel)).map((s) => s.fields.url)),
    ...ruleHosts([...(summaryOf(sel)?.ownEgress ?? []), ...(summaryOf(sel)?.inheritedEgress ?? [])]),
  ])] : [];
  const contents = (
    <>
      {checked.size > 0 && (
        <div className="select-bar fm-select-bar" role="toolbar" aria-label="Selected secrets">
          <span className="select-count">{plural(checked.size, "secret")} selected. Drag them onto a folder, or</span>
          <button type="button" className="button small primary" onClick={startMove}><FolderInput size={14} /> Move to… <kbd>{shortcut("Shift+M")}</kbd></button>
          <button type="button" className="button small" onClick={() => setChecked(new Set())}>Clear</button>
        </div>
      )}
      {(sel ? subs.length : 0) === 0 && here.length === 0 ? (
        <div className={`fm-empty${dropState(sel)}`} {...dropProps(sel)}>
          <FolderTree size={28} className="muted" />
          <p><b>Nothing in {leaf(sel)} yet.</b></p>
          <p className="muted small-text">Drag secrets or folders onto it in the list, or start one here.</p>
          <div className="fm-empty-actions">
            <button type="button" className="button small" onClick={() => props.onNewSecret(sel || undefined)}><Plus size={14} /> New secret here</button>
            <button type="button" className="button small" onClick={() => void createFolder(sel)}><FolderPlus size={14} /> Add a sub-folder</button>
          </div>
          {drag && over !== null && eq(over, sel) && <p className="fm-drop-hint">{dropText(drag, sel)}</p>}
        </div>
      ) : (
        <div className="fm-table" role="table" aria-label={sel ? `Contents of ${leaf(sel)}` : "Secrets not in a folder"} {...dropProps(sel)}>
          <div className="fm-tr fm-th" role="row">
            <span role="columnheader" className="fm-check">
              {here.length > 0 && (
                <input type="checkbox" checked={allChecked} aria-label="Select every secret here"
                  onChange={() => setChecked(allChecked ? new Set() : new Set(here.map((s) => s.name)))} />
              )}
            </span>
            <span role="columnheader">Name</span>
            <span role="columnheader">Type</span>
            <span role="columnheader">{anyUsed ? "Used" : ""}</span>
          </div>
          {sel && subs.map((f) => {
            const t = tint(f.color);
            const showDrop = drag && over !== null && eq(over, f.path);
            return (
              <div key={f.path} role="row" className={`fm-tr fm-folder-row${dropState(f.path)}`} draggable
                onDragStart={(e) => startFolderDrag(e, f.path)} onDragEnd={endDrag} {...dropProps(f.path)}
                onContextMenu={(e) => { e.preventDefault(); setCur(f.path); setMenu({ path: f.path, x: e.clientX, y: e.clientY }); }}>
                <span role="cell" className="fm-check" />
                <span role="cell" className="fm-name">
                  <span className="frow-chip" style={t.box}><IconView icon={f.icon} size={14} fallback={Folder} style={{ color: t.fg }} /></span>
                  <button type="button" className="linklike plain" onClick={() => select(f.path)} title={`Open ${f.path}`}>{f.name}</button>
                </span>
                <span role="cell" className={showDrop ? "fm-drop-label" : "muted"}>{showDrop ? dropText(drag!, f.path) : "Folder"}</span>
                <span role="cell" className="muted">{plural(f.total, "secret")}</span>
              </div>
            );
          })}
          {here.map((s) => {
            const used = lastUsed.get(s.name.toLowerCase());
            return (
              <div key={s.name} role="row" className={`fm-tr fm-secret-row${checked.has(s.name) ? " checked" : ""}${drag?.kind === "secrets" && drag.names.includes(s.name) ? " dragging" : ""}`}
                draggable onDragStart={(e) => startSecretDrag(e, s.name)} onDragEnd={endDrag}
                onClick={(e) => { if (!(e.target as HTMLElement).closest("button, input")) toggle(s.name); }}>
                <span role="cell" className="fm-check">
                  <input type="checkbox" checked={checked.has(s.name)} onChange={() => toggle(s.name)} aria-label={`Select ${leaf(s.name)}`} />
                </span>
                <span role="cell" className="fm-name">
                  <SecretIcon secret={s} type={props.typeOf(s)} category={props.categoryOf(s)} size={22} />
                  <button type="button" className="linklike plain" onClick={() => props.onOpenSecret(s.name)} title={`Open ${s.name}`}>{leaf(s.name)}</button>
                </span>
                <span role="cell" className="muted">{props.typeOf(s)?.name ?? "Secret"}</span>
                <span role="cell" className="muted">{used ? timeAgo(used) : anyUsed ? "—" : ""}</span>
              </div>
            );
          })}
        </div>
      )}
    </>
  );

  const pane = (
    <div className="fm-pane">
      <header className="fm-pane-head">
        {sel ? (
          <button type="button" className="detail-icon-button" onClick={() => setStyling(true)}
            title="Change its icon and color" aria-label={`Change the icon and color of ${leaf(sel)}`}>
            <span className="fm-head-chip" style={selTint.box}><IconView icon={node?.icon ?? null} size={22} fallback={Folder} style={{ color: selTint.fg }} /></span>
            <span className="detail-icon-badge" aria-hidden="true"><Palette size={12} /></span>
          </button>
        ) : (
          <span className="fm-head-chip" style={selTint.box}><FolderInput size={22} style={{ color: selTint.fg }} /></span>
        )}
        <div className="fm-head-text">
          {sel && (
            <nav className="fm-crumbs" aria-label="Folder path">
              {crumbs.slice(0, -1).map((c, i) => (
                <span key={c.path || "top"} className="fm-crumb">
                  {i > 0 && <ChevronRight size={11} className="muted" aria-hidden />}
                  <button type="button" className="linklike plain" onClick={() => (c.path ? select(c.path) : closePanel())} {...dropProps(c.path)}>
                    {c.path ? c.name : "Top level"}
                  </button>
                </span>
              ))}
            </nav>
          )}
          {renaming && inPanel(renaming.path) ? renameBox(renaming.path, leaf(renaming.path)) : (
            <h2 tabIndex={-1} title={sel || undefined}>{sel ? leaf(sel) : "Not in a folder"}</h2>
          )}
          <span className="muted small-text fm-pane-meta">
            {sel ? meta : `${plural(here.length, "secret")}. Drag them onto a folder in the list.`}{appOnly ? " · Keylo app only" : ""}
          </span>
        </div>
        {sel && (
          <div className="fm-pane-tools" role="toolbar" aria-label={`${leaf(sel)} actions`}>
            <button type="button" className={`icon-button${pinned ? " on" : ""}`} aria-pressed={pinned} onClick={() => void setPinned(sel, !pinned)}
              aria-label={pinned ? "Unpin from the top of Secrets" : "Pin to the top of Secrets"} title={pinned ? "Unpin from the top of Secrets" : "Pin to the top of Secrets"}>
              <Pin size={17} fill={pinned ? "currentColor" : "none"} />
            </button>
            <MenuButton className="icon-button" label={`More for ${leaf(sel)}`} title="More" align="right"
              items={menuItems(sel).filter((i) => i === "separator" || !i.label.startsWith("Pin") && i.label !== "Unpin")}>
              <MoreHorizontal size={17} />
            </MenuButton>
          </div>
        )}
      </header>
      {sel && (
        <FolderDescription key={sel} path={sel} summary={summaryOf(sel)}
          onSave={async (text) => {
            const before = summaryOf(sel)?.description ?? null;
            const cats = await change(() => api.setCategoryDescription(sel, text));
            if (cats) { props.onCategoriesChanged(cats); done(text ? "Description saved." : "Description removed.", () => api.setCategoryDescription(sel, before)); }
          }} />
      )}
      {sel ? (
        <>
          <Tabs id="fm" label={`${leaf(sel)}`} className="fm-tabs" value={tab} onChange={setTab}
            tabs={[
              { id: "contents", label: "Contents" },
              { id: "rules", label: "Rules", badge: heldFor(sel) ? <span className="fm-held-dot" aria-hidden="true" /> : undefined,
                ariaLabel: heldFor(sel) ? "Rules, a change is waiting" : undefined },
            ]} />
          <TabPanel id="fm" value={tab} className="fm-tabpanel">
            {tab === "contents" && contents}
            {tab === "rules" && (
              <>
                {heldFor(sel) && <HeldCard folder={sel} held={held!} rules={heldFor(sel)!.rules} busy={busy} onDecide={(a) => void decideHeld(a)} />}
                <FolderEgress folder={summaryOf(sel) ?? syntheticSummary(sel, categories)} run={run}
                  onChanged={(cats) => { props.onCategoriesChanged(cats); void run(refresh); }}
                  categories={categories} onOpenFolder={select} />
                <p className="muted small-text fm-rules-foot">
                  Rules apply to everything inside {leaf(sel)}. A secret can add sites or commands, never remove these.
                  Changing a rule asks for {props.info.verifierName}.
                </p>
              </>
            )}
          </TabPanel>
        </>
      ) : (
        <div className="fm-tabpanel">{contents}</div>
      )}
    </div>
  );

  return (
    <div className={`folders-view${drag ? " is-dragging" : ""}`}>
      <div className="fm-list-pane">
        <div className="fm-list-col">
          <header className="fm-page-head">
            <h1><FolderTree size={18} aria-hidden /> Folders</h1>
            <p className="page-purpose">{PAGE_PURPOSE.folders}</p>
          </header>
          {/* With no folders yet, the welcome's New folder tile is the one way in: no filter or button here. */}
          {nodes.size > 0 && (
            <div className="fm-toolbar">
              <div className="fm-filter">
                <Search size={14} />
                <input value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Filter folders…" aria-label="Filter folders" spellCheck={false}
                  onKeyDown={(e) => { if (e.key === "Escape" && filter) { e.preventDefault(); e.stopPropagation(); setFilter(""); } }} />
                {filter && <button type="button" className="rail-filter-clr" aria-label="Clear filter" onClick={() => setFilter("")}><X size={13} /></button>}
              </div>
              <button type="button" className="button primary" onClick={() => void createFolder("")} disabled={busy}
                title={`New folder at the top level (${shortcut("Shift+N")} makes one inside the open folder)`}>
                <FolderPlus size={15} /> New folder
              </button>
            </div>
          )}
          {drag && (
            <div className={`fm-root-drop${dropState("")}`} {...dropProps("")} role="status">
              {over === "" ? dropText(drag, "") : "Drop here to move to the top level"}
            </div>
          )}
          {nodes.size > 0 && (
            <div className="fm-list" role="tree" aria-label="Folders">
              {visible.map(treeRow)}
              {q && visible.length === 0 && (
                <div className="fm-nohits">
                  <p className="muted small-text">No folder matches “{filter.trim()}”.</p>
                  {!nameProblem("", filter) && (
                    <button type="button" className="button small" onClick={() => void createFolder("", filter)}>
                      <Plus size={14} /> Create “{filter.trim()}”
                    </button>
                  )}
                </div>
              )}
              {!q && loose.length > 0 && (
                <div ref={(el) => { if (el) rowRefs.current.set("", el); else rowRefs.current.delete(""); }}
                  className={`fm-row fm-loose${panelOpen && sel === "" ? " active" : ""}`}
                  role="treeitem" aria-level={1} aria-selected={panelOpen && sel === ""} tabIndex={cur === "" && !visible.length ? 0 : -1}
                  data-folder="" onClick={() => select("")} onFocus={(e) => { if (e.target === e.currentTarget) setCur(""); }}
                  onKeyDown={(e) => treeKey(e, "")} onContextMenu={(e) => e.preventDefault()}>
                  <span className="fm-tw" />
                  <span className="frow-chip" style={tint(null).box}><FolderInput size={14} style={{ color: "var(--accent)" }} /></span>
                  <span className="frow-text"><span className="frow-name">Not in a folder</span></span>
                  <span className="fm-count">{loose.length}</span>
                  <ChevronRight size={14} className="muted fm-go" aria-hidden />
                </div>
              )}
            </div>
          )}
          {nodes.size === 0 && !q && (
            // No folders at all: the same welcome as an empty vault on the Secrets page.
            <div className="home-empty home-start fm-start">
              <EmptyVaultArt glyph="folder" />
              <h2 className="home-start-title">No folders yet</h2>
              <p className="muted home-start-sub">Folders keep secrets apart and give them shared rules, like where agents can send them.</p>
              <div className="action-tiles home-start-tiles">
                <button className="action-tile primary" onClick={() => void createFolder("")}>
                  <span className="action-tile-icon"><FolderPlus size={22} aria-hidden /></span>
                  <strong>New folder</strong>
                  <small>Name it, then drag secrets onto it.</small>
                </button>
                <button className="action-tile" onClick={() => props.onNewSecret(undefined)}>
                  <span className="action-tile-icon"><Plus size={22} aria-hidden /></span>
                  <strong>New secret</strong>
                  <small>Add a password, an API key or a note.</small>
                </button>
              </div>
            </div>
          )}
          {nodes.size > 0 && (
            <p className="fm-keys muted" aria-hidden="true">
              <kbd>Enter</kbd> open <kbd>F2</kbd> rename <kbd>{IS_MAC ? "⌘⌫" : "Del"}</kbd> delete <kbd>{shortcut("Z")}</kbd> undo · Drag to move
            </p>
          )}
          {drag && <div className="fm-drag-hint" role="status">{drag.kind === "secrets" ? `Moving ${plural(drag.names.length, "secret")}: drop on a folder` : `Moving ${leaf(drag.path)}: drop on a folder`}</div>}
        </div>
      </div>

      {panelOpen && (dockable ? (
        <DetailDock name={sel} onClose={closePanel} label={sel ? `Folder ${leaf(sel)}` : "Secrets not in a folder"}>{pane}</DetailDock>
      ) : (
        <div className="detail-overlay fm-overlay" onMouseDown={(e) => e.target === e.currentTarget && closePanel()}>
          <DetailSlideover name={sel} onClose={closePanel} label={sel ? `Folder ${leaf(sel)}` : "Secrets not in a folder"}>{pane}</DetailSlideover>
        </div>
      ))}

      {menu && <ContextMenu x={menu.x} y={menu.y} label={`Folder ${leaf(menu.path)}`} items={menuItems(menu.path)} onClose={() => setMenu(null)} />}
      {newFolder && (() => {
        const problem = newFolder.name.trim() ? nameProblem(newFolder.parent, newFolder.name) : null;
        const ok = !!newFolder.name.trim() && !problem;
        const create = () => { if (ok) void createFolder(newFolder.parent, newFolder.name, newFolder.color); };
        return (
          <Modal icon={FolderPlus} title={newFolder.parent ? `New folder in ${leaf(newFolder.parent)}` : "New folder"} onClose={() => setNewFolder(null)}
            footer={<>
              <button type="button" className="button" onClick={() => setNewFolder(null)}>Cancel</button>
              <button type="button" className="button primary" disabled={!ok || busy} onClick={create}>Create folder</button>
            </>}>
            <form className="form nf-form" onSubmit={(e) => { e.preventDefault(); create(); }}>
              <div className="nf-preview">
                <IconTile icon={null} color={newFolder.color} size={44} fallback={Folder} />
                <span className="nf-preview-text">
                  <small className="muted">{newFolder.parent ? newFolder.parent.split("/").join(" / ") : "Top level"}</small>
                  <strong className={newFolder.name.trim() ? undefined : "muted"}>{newFolder.name.trim() || "Name it below"}</strong>
                </span>
              </div>
              <label className="form-row">
                <span>Name</span>
                <input autoFocus value={newFolder.name} maxLength={64} spellCheck={false} placeholder="Work, Banking, Side project…"
                  aria-invalid={!!problem} onChange={(e) => setNewFolder({ ...newFolder, name: e.target.value })} />
                {problem && <small className="nf-problem">{problem}</small>}
              </label>
              <div className="form-row">
                <span>Inside</span>
                <CategoryDropdown value={newFolder.parent} noneLabel="Top level"
                  categories={categories} onChange={(parent) => setNewFolder({ ...newFolder, parent })} />
              </div>
              <div className="form-row">
                <span>Color</span>
                <ColorPicker value={newFolder.color} onChange={(color) => setNewFolder({ ...newFolder, color })} />
                <small className="muted">Pick an icon and its rules after it's made, on the right.</small>
              </div>
              <button type="submit" hidden />
            </form>
          </Modal>
        );
      })()}
      {styling && sel && (
        <FolderStyleDialog path={sel} summary={summaryOf(sel)} node={node ?? null} sites={sites}
          onClose={() => setStyling(false)}
          onSave={async (icon, color) => { await setStyle(sel, icon, color); setStyling(false); }} />
      )}
      {picker && (
        <FolderPicker subject={picker} roots={roots} cannot={(t) => cannot(picker, t)}
          onClose={() => setPicker(null)}
          onPick={(target) => {
            const p = picker;
            setPicker(null);
            if (p.kind === "folder") void moveFolder(p.path, target);
            else void moveSecrets(p.names, target);
          }} />
      )}
      {deleting && (
        <DeleteSheet path={deleting} node={nodeOf(deleting) ?? null} summary={summaryOf(deleting)} total={total(deleting)}
          subfolders={descendants(deleting)} verifier={props.info.verifierName} exists={(p) => !!nodeOf(p)}
          onClose={() => { const p = deleting; setDeleting(null); focusRow(p); }}
          onDeleteAll={async () => {
            const p = deleting;
            const cats = await change(() => api.deleteCategory(p, null, true));
            if (!cats) return;
            setDeleting(null);
            props.onCategoriesChanged(cats);
            selectUp(p);
            done(`Deleted ${leaf(p)} and everything in it.`);
          }}
          onKeep={async (merges) => {
            const p = deleting;
            const before = summaryOf(p);
            const result = await change(() => api.dissolveCategory(p));
            if (!result) return;
            setDeleting(null);
            props.onCategoriesChanged(result.categories);
            const up = parentPath(p) ?? "";
            selectUp(p);
            const n = result.moved.length;
            const label = n || result.folders.length
              ? `Deleted ${leaf(p)}. Its contents moved to ${nice(up)}.`
              : `Deleted ${leaf(p)}.`;
            // Undo puts the folder back with its look and rules, and moves what was in it back. Not
            // after a merge: what joined another folder can't be told apart from what was there.
            done(label, merges > 0 ? undefined : async () => {
              await api.createCategory(p, before?.ownIcon ?? null, before?.ownColor ?? null);
              if (before?.description) await api.setCategoryDescription(p, before.description);
              if (before?.pinned) await api.setCategoryPinned(p, true);
              const secretsBack = result.moved.filter(([from]) => eq(parentPath(from) ?? "", p)).map(([from, to]) => [to, from] as [string, string]);
              const foldersBack = result.folders.map(([from, to]) => [to, from] as [string, string]);
              if (secretsBack.length || foldersBack.length) await api.moveSecrets({ secrets: secretsBack, folders: foldersBack });
              if (before?.ownEgress?.length) await api.setCategoryEgress(p, before.ownEgress);
              if (before?.ownCommands?.length) await api.setCategoryCommands(p, before.ownCommands);
              if (before?.ownAppOnly) await api.setCategoryAppOnly(p, true);
              select(p);
            });
            if (result.warnings.length) toast(result.warnings.join(" "), true);
          }} />
      )}
    </div>
  );
}

/** A folder that only exists because something is filed under it (no settings of its own yet). */
function syntheticSummary(path: string, categories: CategorySummary[]): CategorySummary {
  let p = parentPath(path);
  let up: CategorySummary | undefined;
  while (p && !up) { const at = p; up = categories.find((c) => eq(c.name, at)); p = parentPath(p); }
  return {
    name: path, count: 0, icon: up?.icon ?? null, color: up?.color ?? null, ownIcon: null, ownColor: null, pinned: false, description: null,
    ownEgress: [], inheritedEgress: up?.inheritedEgress ?? [], ownCommands: [], inheritedCommands: up?.inheritedCommands ?? [],
    ownAppOnly: false, appOnly: up?.appOnly ?? false,
  } as CategorySummary;
}

/** The folder rules a held `categories.json` would change, folder by folder (keys lowercased). */
function heldByFolder(good: string | null, onDisk: string | null): Map<string, { folder: string; rules: HeldRule[] }> {
  type R = { egress: string[]; commands: string[]; app: boolean };
  const parse = (text: string | null): Map<string, { name: string; r: R }> => {
    const m = new Map<string, { name: string; r: R }>();
    try {
      const json = JSON.parse((text ?? "{}").replace(/^﻿/, "")) as Record<string, { egress?: string[]; commands?: string[]; appOnly?: boolean }>;
      for (const [name, v] of Object.entries(json ?? {})) {
        m.set(name.toLowerCase(), { name, r: { egress: v?.egress ?? [], commands: v?.commands ?? [], app: !!v?.appOnly } });
      }
    } catch { /* unreadable: nothing to show per folder */ }
    return m;
  };
  const before = parse(good);
  const after = parse(onDisk);
  const set = (l: string[]) => [...new Set(l.map((x) => x.trim().toLowerCase()).filter(Boolean))].sort().join("\n");
  const words = (l: string[], any: string) => (l.length ? l.join(", ") : any);
  const out = new Map<string, { folder: string; rules: HeldRule[] }>();
  const none: R = { egress: [], commands: [], app: false };
  for (const key of new Set([...before.keys(), ...after.keys()])) {
    const b = before.get(key)?.r ?? none;
    const a = after.get(key)?.r ?? none;
    const rules: HeldRule[] = [];
    if (set(b.egress) !== set(a.egress)) rules.push({ rule: "Where agents can send it", now: words(b.egress, "Anywhere"), proposed: words(a.egress, "Anywhere") });
    if (set(b.commands) !== set(a.commands)) rules.push({ rule: "Which commands can use it", now: words(b.commands, "Any command"), proposed: words(a.commands, "Any command") });
    if (b.app !== a.app) rules.push({ rule: "Keylo app only", now: b.app ? "Yes" : "No", proposed: a.app ? "Yes" : "No" });
    if (rules.length) out.set(key, { folder: after.get(key)?.name ?? before.get(key)!.name, rules });
  }
  return out;
}

function HeldCard({ folder, held, rules, busy, onDecide }: {
  folder: string; held: Held; rules: HeldRule[]; busy: boolean; onDecide: (allow: boolean) => void;
}) {
  const others = held.byFolder.size - 1;
  return (
    <div className="fm-held" role="region" aria-label="Rule change waiting for you">
      <div className="fm-held-title"><ShieldCheck size={15} /> Waiting for you</div>
      <p className="small-text">
        {held.from ? <>From <b>{held.from}</b>: </> : <>Changed outside Keylo: </>}
        a change that gives agents more room in {leaf(folder)}. It waits here until you allow it.
      </p>
      <ul className="fm-held-list">
        {rules.map((r) => (
          <li key={r.rule}><span className="muted">{r.rule}:</span> {r.now} <ArrowRight size={11} /> <b>{r.proposed}</b></li>
        ))}
      </ul>
      {others > 0 && <p className="muted small-text">It also changes {plural(others, "other folder")}. Allow or Turn down applies to all of them.</p>}
      <div className="fm-held-actions">
        <button type="button" className="button small primary" disabled={busy} onClick={() => onDecide(true)}>Allow</button>
        <button type="button" className="button small" disabled={busy} onClick={() => onDecide(false)}>Turn down</button>
      </div>
    </div>
  );
}

/**
 * A folder's description, under its name in the panel: plain text until you click it. Saved when you
 * leave the box (Esc puts it back). Agents read it, so it's no place for a secret.
 */
function FolderDescription({ path, summary, onSave }: {
  path: string;
  summary: CategorySummary | undefined;
  onSave: (text: string | null) => Promise<void>;
}) {
  const saved = summary?.description ?? "";
  const [text, setText] = useState(saved);
  const [focused, setFocused] = useState(false);
  useEffect(() => setText(saved), [saved]);
  const box = useRef<HTMLTextAreaElement>(null);
  // Grow with the text, so it reads as a paragraph rather than a form field.
  useEffect(() => {
    const el = box.current;
    if (el) { el.style.height = "auto"; el.style.height = `${el.scrollHeight}px`; }
  }, [text, focused]);
  const save = () => {
    setFocused(false);
    const t = text.trim();
    if (t === saved) return;
    void onSave(t || null);
  };
  return (
    <div className={`fm-desc-box${focused ? " editing" : ""}`}>
      <textarea ref={box} value={text} rows={1} maxLength={MAX_FOLDER_DESCRIPTION}
        aria-label={`Description of ${leaf(path)}`} placeholder="Add a description…"
        onFocus={() => setFocused(true)} onChange={(e) => setText(e.target.value)} onBlur={save}
        onKeyDown={(e) => {
          if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); setText(saved); e.currentTarget.blur(); }
          if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); e.currentTarget.blur(); }
        }} />
      {focused && (
        <span className="muted small-text fm-desc-hint">
          <span>Agents can read this. Don't put secrets in it.</span>
          <span>{text.trim().length}/{MAX_FOLDER_DESCRIPTION}</span>
        </span>
      )}
    </div>
  );
}

/** Icon and color for a folder: the same dialog as a secret's. Subfolders without their own follow it. */
function FolderStyleDialog({ path, summary, node, sites, onClose, onSave }: {
  path: string;
  summary: CategorySummary | undefined;
  node: CatNode | null;
  sites: string[];
  onClose: () => void;
  onSave: (icon: string | null, color: string | null) => Promise<void>;
}) {
  const [icon, setIcon] = useState<string | null>(summary?.ownIcon ?? null);
  const [color, setColor] = useState<string | null>(summary?.ownColor ?? null);
  const [busy, setBusy] = useState(false);
  const changed = icon !== (summary?.ownIcon ?? null) || color !== (summary?.ownColor ?? null);
  // Without its own, it shows what it gets from the folder above.
  const parentColor = !summary?.ownColor ? node?.color ?? null : null;
  const parentIcon = !summary?.ownIcon ? node?.icon ?? null : null;
  const t = tint(color ?? parentColor);
  const save = async () => { setBusy(true); await onSave(icon, color); setBusy(false); };
  return (
    <Modal icon={Palette} title={`Icon and color for ${leaf(path)}`} onClose={onClose}
      footer={<>
        <button className="button" onClick={onClose}>Cancel</button>
        <button className="button primary" onClick={() => void save()} disabled={!changed || busy}>Save</button>
      </>}>
      <div className="style-preview">
        <span className="fm-head-chip" style={t.box}><IconView icon={icon ?? parentIcon} size={22} fallback={Folder} style={{ color: t.fg }} /></span>
        <span className="muted small-text">{icon || color ? "Its own" : parentColor || parentIcon ? "From the folder above" : "The default"}</span>
        {(icon || color) && (
          <button type="button" className="link-button" onClick={() => { setIcon(null); setColor(null); }}>Use the default</button>
        )}
      </div>
      <div className="form-row">
        <span className="form-label">Color</span>
        <ColorPicker value={color} onChange={setColor} />
      </div>
      <div className="form-row">
        <span className="form-label">Icon</span>
        <IconPicker value={icon} allowDefault sites={sites} onChange={setIcon} />
      </div>
      <p className="muted small-text fm-style-note">Subfolders and secrets without their own icon or color use these.</p>
    </Modal>
  );
}

/** Move to…: a folder tree to pick where something goes. Rows it can't go to say why. */
function FolderPicker({ subject, roots, cannot, onClose, onPick }: {
  subject: Picker;
  roots: CatNode[];
  cannot: (target: string) => string | null;
  onClose: () => void;
  onPick: (target: string) => void;
}) {
  const [filter, setFilter] = useState("");
  const q = filter.trim().toLowerCase();
  const all = useMemo(() => visibleNodes(roots, () => true), [roots]);
  const rows = [{ path: "", name: "Top level", depth: 0 }, ...all.map((n) => ({ path: n.path, name: n.name, depth: n.depth }))]
    .filter((r) => !q || r.path.toLowerCase().includes(q));
  const title = subject.kind === "folder" ? `Move ${leaf(subject.path)} to…` : `Move ${plural(subject.names.length, "secret")} to…`;
  return (
    <Sheet title={title} onClose={onClose}>
      <div className="move-search">
        <Search size={14} />
        <input autoFocus value={filter} onChange={(e) => setFilter(e.target.value)} placeholder="Find a folder…" aria-label="Find a folder" spellCheck={false}
          onKeyDown={(e) => {
            if (e.key === "Enter") { const first = rows.find((r) => !cannot(r.path)); if (first) onPick(first.path); }
          }} />
      </div>
      <div className="move-tree" role="listbox" aria-label="Folders">
        {rows.map((r) => {
          const why = cannot(r.path);
          return (
            <button key={r.path || "(top)"} type="button" role="option" aria-selected={false} className="move-row" disabled={!!why}
              style={{ paddingLeft: 10 + (q ? 0 : Math.max(0, r.depth - 1) * 16) }} onClick={() => onPick(r.path)}
              title={why ?? (r.path || "The top level")}>
              <Folder size={15} /> <span className="move-row-name">{q && r.path ? r.path : r.name}</span>
              {why && <span className="move-row-count">{why}</span>}
            </button>
          );
        })}
        {rows.length === 0 && <p className="muted small-text move-none">No folder matches “{filter.trim()}”.</p>}
      </div>
    </Sheet>
  );
}

/** Delete a folder: keep what's inside (it moves up a level) or delete everything in it. */
function DeleteSheet({ path, node, summary, total, subfolders, verifier, exists, onClose, onDeleteAll, onKeep }: {
  path: string;
  node: CatNode | null;
  summary: CategorySummary | undefined;
  total: number;
  subfolders: number;
  verifier: string;
  exists: (path: string) => boolean;
  onClose: () => void;
  onDeleteAll: () => Promise<void>;
  onKeep: (merges: number) => Promise<void>;
}) {
  const [mode, setMode] = useState<"keep" | "all">("keep");
  const [plan, setPlan] = useState<MovePlan | null>(null);
  const [problem, setProblem] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const up = parentPath(path) ?? "";
  const empty = total === 0 && subfolders === 0;
  useEffect(() => {
    let live = true;
    api.planDissolveCategory(path).then((p) => live && setPlan(p)).catch((e) => live && setProblem(message(e)));
    return () => { live = false; };
  }, [path]);
  const merges = plan ? plan.folders.filter(([, to]) => exists(to)) : [];
  const example = plan?.renames[0];
  const refs = plan ? describeReferences(plan) : null;
  const holds = [total > 0 && plural(total, "secret"), subfolders > 0 && plural(subfolders, "subfolder")].filter(Boolean).join(" and ");
  const ownRules = (summary?.ownEgress?.length ?? 0) + (summary?.ownCommands?.length ?? 0) > 0 || !!summary?.ownAppOnly;
  const go = async () => {
    setBusy(true);
    if (mode === "all" && !empty) await onDeleteAll(); else await onKeep(merges.length);
    setBusy(false);
  };
  const keepBlocked = !!problem;
  return (
    <Sheet title={`Delete ${node?.name ?? leaf(path)}?`} onClose={onClose}
      footer={<>
        <button type="button" className="button" onClick={onClose} disabled={busy}>Cancel</button>
        <button type="button" className={`button ${mode === "all" && !empty ? "danger-fill" : "primary"}`} onClick={go}
          disabled={busy || (mode === "keep" && (keepBlocked || (!plan && !empty)))}>
          {busy ? "Deleting…" : mode === "all" && !empty ? `Delete ${holds}` : "Delete folder"}
        </button>
      </>}>
      <p>{empty ? "It's empty." : `It holds ${holds}.`}</p>
      {empty ? (
        <p className="muted small-text">{ownRules ? `Its rules go with it. Secrets elsewhere aren't affected.` : "Nothing else changes."} You can undo this.</p>
      ) : (
        <div className="fm-del-choices" role="radiogroup" aria-label="What happens to what's inside">
          <label className={`fm-del-choice${mode === "keep" ? " active" : ""}${keepBlocked ? " blocked" : ""}`}>
            <input type="radio" name="fm-del" checked={mode === "keep"} onChange={() => setMode("keep")} />
            <span>
              <b>Keep what's inside</b>
              <span className="small-text">Moves {holds} up to {nice(up)}.</span>
              {example && <span className="small-text muted fm-del-example">{nice(example.from)} <ArrowRight size={11} /> {nice(example.to)}</span>}
              {merges.map(([from, to]) => (
                <span key={from} className="small-text fm-del-merge">{leaf(from)} joins the {nice(to)} that's already there.</span>
              ))}
              {refs && <span className="small-text muted">{refs} follow the moved secrets.</span>}
              {ownRules && <span className="small-text muted">Its own rules go away. What's inside keeps any rules from {up ? leaf(up) : "the folders it lands in"}.</span>}
              {problem && <span className="small-text error-text">{problem}</span>}
              {!problem && !plan && <span className="small-text muted">Working out what moves…</span>}
              {!problem && merges.length === 0 && <span className="small-text muted">You can undo this.</span>}
            </span>
          </label>
          <label className={`fm-del-choice danger${mode === "all" ? " active" : ""}`}>
            <input type="radio" name="fm-del" checked={mode === "all"} onChange={() => setMode("all")} />
            <span>
              <b>Delete everything in it</b>
              <span className="small-text">Deletes {holds}.</span>
              <span className="small-text muted">This can't be undone, so Keylo asks for {verifier}.</span>
            </span>
          </label>
        </div>
      )}
    </Sheet>
  );
}

/** A focused dialog for this screen: Esc or a click outside closes it. */
function Sheet({ title, onClose, children, footer }: { title: string; onClose: () => void; children: React.ReactNode; footer?: React.ReactNode }) {
  const ref = useRef<HTMLDivElement>(null);
  const closeRef = useRef(onClose);
  closeRef.current = onClose;
  useEffect(() => {
    const back = document.activeElement as HTMLElement | null;
    const first = ref.current?.querySelector<HTMLElement>("[autofocus], input, button:not(:disabled)");
    if (first && !ref.current?.contains(document.activeElement)) first.focus();
    const key = (e: KeyboardEvent) => { if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); closeRef.current(); } };
    window.addEventListener("keydown", key, true);
    return () => { window.removeEventListener("keydown", key, true); back?.focus?.(); };
  }, []);
  // Tab stays inside.
  const trap = (e: React.KeyboardEvent) => {
    if (e.key !== "Tab") return;
    const all = [...(ref.current?.querySelectorAll<HTMLElement>("input, button:not(:disabled), textarea, [tabindex='0']") ?? [])];
    if (!all.length) return;
    const i = all.indexOf(document.activeElement as HTMLElement);
    if (e.shiftKey && i <= 0) { e.preventDefault(); all[all.length - 1].focus(); }
    else if (!e.shiftKey && i === all.length - 1) { e.preventDefault(); all[0].focus(); }
  };
  return (
    <div className="modal-backdrop" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div ref={ref} className="modal fm-sheet" role="dialog" aria-modal="true" aria-label={title} onKeyDown={trap}>
        <header className="modal-header">
          <h2>{title}</h2>
          <button type="button" className="icon-button" onClick={onClose} aria-label="Close"><X size={18} /></button>
        </header>
        <div className="modal-body">{children}</div>
        {footer && <footer className="modal-footer">{footer}</footer>}
      </div>
    </div>
  );
}
