import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { Check, ChevronDown, Folder, Plus, Search, X } from "lucide-react";
import type { CategorySummary } from "../api";
import { leaf, segments } from "../categoryTree";
import { IconTile } from "./ui";
import { floatingStyle, useFloating } from "./Select";

type Row =
  | { kind: "category"; name: string; icon: string | null; color: string | null; count: number | null; depth: number; isNew?: boolean }
  | { kind: "create"; name: string }
  | { kind: "none" };

const same = (a: string, b: string) => a.localeCompare(b, undefined, { sensitivity: "base" }) === 0;
/** Tree order: a folder, then its subfolders, then its next sibling ("Work", "Work/Cloud", "Workshop"). */
const byPath = (a: string, b: string) => {
  const x = segments(a), y = segments(b);
  for (let i = 0; i < Math.min(x.length, y.length); i++) {
    const c = x[i].localeCompare(y[i], undefined, { sensitivity: "base", numeric: true });
    if (c) return c;
  }
  return x.length - y.length;
};
/** "Work/Cloud/AWS" → "Work / Cloud", for "in …" beside a folder's name. */
const parentOf = (path: string) => segments(path).slice(0, -1).join(" / ");

/**
 * Pick one category, or type a new one: a button with the category's icon, opening a list you can
 * filter by typing. "Create …" adds what was typed when nothing matches; the last row clears it.
 * Arrow keys, Enter and Esc work; Esc closes the list only.
 */
export default function CategoryDropdown({ value, onChange, categories, noneLabel = "None", allowCreate = true }: {
  value: string;
  onChange: (category: string) => void;
  categories: CategorySummary[];
  /** What no category means here: "None", or e.g. "From subfolders" when importing. */
  noneLabel?: string;
  /** Offer to make a new folder (off where only existing folders make sense, such as choosing what to export). */
  allowCreate?: boolean;
}) {
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);
  // When set, a typed name creates a sub-category under this path instead of a top-level one.
  const [subParent, setSubParent] = useState<string | null>(null);
  const root = useRef<HTMLDivElement>(null);
  const list = useRef<HTMLUListElement>(null);
  const search = useRef<HTMLInputElement>(null);
  const panel = useRef<HTMLDivElement>(null);
  const close = useCallback(() => setOpen(false), []);
  const place = useFloating(root, panel, open, close, { minWidth: 260 });

  const chosen = categories.find((c) => same(c.name, value));

  const rows = useMemo<Row[]>(() => {
    const q = query.trim();
    // One made in this form but not saved yet is listed (and chosen) in its place in the tree, marked
    // New; so are any folders on its path that don't exist yet ("Finance/Taxes/2026" under Finance).
    const pending = value && !chosen
      ? segments(value).map((_, i, all) => all.slice(0, i + 1).join("/")).filter((p) => !categories.some((c) => same(c.name, p)))
      : [];
    const all: Row[] = [
      ...categories.map((c) => ({ kind: "category" as const, name: c.name, icon: c.icon, color: c.color, count: c.count, depth: segments(c.name).length })),
      ...pending.map((p) => ({ kind: "category" as const, name: p, icon: null, color: null, count: null, depth: segments(p).length, isNew: true })),
    ]
      .sort((a, b) => byPath(a.name, b.name))
      .filter((c) => !q || c.name.toLowerCase().includes(q.toLowerCase()));
    const createPath = subParent ? `${subParent}/${q}` : q;
    if (allowCreate && q && !categories.some((c) => same(c.name, createPath)) && !(value && same(value, createPath))) all.unshift({ kind: "create", name: q });
    all.push({ kind: "none" });
    return all;
  }, [categories, query, value, chosen, subParent, allowCreate]);

  useEffect(() => {
    if (!open) return;
    const down = (e: MouseEvent) => {
      const t = e.target as Node;
      if (!root.current?.contains(t) && !panel.current?.contains(t)) setOpen(false);
    };
    window.addEventListener("mousedown", down);
    return () => window.removeEventListener("mousedown", down);
  }, [open]);

  useEffect(() => {
    if (open) list.current?.querySelector<HTMLElement>(`[data-index="${active}"]`)?.scrollIntoView({ block: "nearest" });
  }, [open, active]);

  // Typing moves the highlight to the first row (the "Create" row when there's one).
  useEffect(() => setActive(0), [query]);

  const show = () => {
    setQuery("");
    setSubParent(null);
    const i = rows.findIndex((r) => (r.kind === "category" && same(r.name, value)) || (r.kind === "none" && !value));
    setActive(Math.max(0, i));
    setOpen(true);
  };
  const choose = (r: Row) => {
    if (r.kind === "create") onChange(subParent ? `${subParent}/${r.name.trim()}` : r.name.trim());
    else onChange(r.kind === "none" ? "" : r.name.trim());
    setSubParent(null);
    setOpen(false);
  };
  const addSubUnder = (parent: string) => {
    setSubParent(parent);
    setQuery("");
    setActive(0);
    search.current?.focus();
  };

  const key = (e: React.KeyboardEvent) => {
    const handled = () => { e.preventDefault(); e.stopPropagation(); };
    if (!open) {
      if (["ArrowDown", "ArrowUp", "Enter"].includes(e.key)) { handled(); show(); }
      return;
    }
    switch (e.key) {
      case "ArrowDown": handled(); setActive((a) => Math.min(rows.length - 1, a + 1)); break;
      case "ArrowUp": handled(); setActive((a) => Math.max(0, a - 1)); break;
      case "Enter": handled(); if (rows[active]) choose(rows[active]); break;
      case "Escape": handled(); setOpen(false); break;
      case "Tab": setOpen(false); break;
    }
  };

  return (
    <div className="type-dropdown" ref={root} onKeyDown={key}>
      <button type="button" className="type-dropdown-button" aria-haspopup="listbox" aria-expanded={open}
        aria-label={`Folder: ${value || noneLabel}`} onClick={() => (open ? setOpen(false) : show())}>
        {value ? <IconTile icon={chosen?.icon ?? null} color={chosen?.color ?? null} size={18} fallback={Folder} />
          : <span className="dropdown-none-icon"><Folder size={14} /></span>}
        <span className={`dropdown-cat-label${value ? "" : " muted"}`}>
          {value ? <><span className="dropdown-leaf">{leaf(value)}</span>{parentOf(value) && <span className="dropdown-in">in {parentOf(value)}</span>}</> : noneLabel}
        </span>
        <ChevronDown size={16} className="muted" />
      </button>
      {open && place && createPortal(
        <div ref={panel} className="type-dropdown-list floating" style={floatingStyle(place)}>
          <div className="dropdown-search">
            <Search size={14} className="muted" />
            <input ref={search} autoFocus value={query} onChange={(e) => setQuery(e.target.value)} maxLength={64}
              placeholder={subParent ? `Name a subfolder of “${leaf(subParent)}”` : allowCreate ? "Find or create a folder" : "Find a folder"}
              aria-label={allowCreate ? "Find or create a folder" : "Find a folder"} spellCheck={false} />
          </div>
          {subParent && (
            <div className="dropdown-subparent">
              <span>Adding under <strong>{subParent}</strong></span>
              <button type="button" className="icon-button small" aria-label="Cancel subfolder"
                onMouseDown={(e) => { e.preventDefault(); setSubParent(null); }}><X size={13} /></button>
            </div>
          )}
          <ul role="listbox" aria-label="Folder" ref={list}>
            {rows.map((r, n) => {
              const selected = r.kind === "category" ? same(r.name, value) : r.kind === "none" && !value;
              return (
                <li key={r.kind === "none" ? "\u0000none" : `${r.kind}:${r.name}`} role="option" aria-selected={selected} data-index={n}
                  className={`type-dropdown-item${n === active ? " active" : ""}${r.kind === "none" ? " none-row" : ""}${r.kind === "category" && !query.trim() && r.depth > 1 ? " nested" : ""}`}
                  // The tree: each level indented one step, with faint guide lines (not while searching,
                  // when matches are flat and say where they live instead).
                  style={r.kind === "category" && !query.trim() && r.depth > 1 ? { "--depth": r.depth - 1 } as React.CSSProperties : undefined}
                  title={r.kind === "category" ? r.name : undefined}
                  onMouseEnter={() => setActive(n)} onMouseDown={(e) => { e.preventDefault(); choose(r); }}>
                  {r.kind === "category" && <IconTile icon={r.icon} color={r.color} size={18} fallback={Folder} />}
                  {r.kind === "create" && <span className="dropdown-none-icon accent"><Plus size={14} /></span>}
                  {r.kind === "none" && <span className="dropdown-none-icon" />}
                  <span className="dropdown-cat-label">
                    {r.kind === "category" && <>
                      <span className="dropdown-leaf">{leaf(r.name)}</span>
                      {query.trim() && parentOf(r.name) && <span className="dropdown-in">in {parentOf(r.name)}</span>}
                      {r.isNew && <span className="dropdown-new">New</span>}
                    </>}
                    {r.kind === "create" && (subParent
                      ? <>Create <strong>“{r.name}”</strong> under {leaf(subParent)}</>
                      : <>Create <strong>“{r.name}”</strong></>)}
                    {r.kind === "none" && <span className="muted">{noneLabel}</span>}
                  </span>
                  {r.kind === "category" && r.count !== null && <small className="muted">{r.count}</small>}
                  {r.kind === "category" && allowCreate && (
                    <button type="button" className="dropdown-addsub" title={`Add a subfolder under ${leaf(r.name)}`}
                      aria-label={`Add subfolder under ${r.name}`}
                      onMouseDown={(e) => { e.preventDefault(); e.stopPropagation(); addSubUnder(r.name); }}>
                      <Plus size={13} />
                    </button>
                  )}
                  {selected && <Check size={15} className="type-dropdown-check" />}
                </li>
              );
            })}
          </ul>
        </div>,
        document.body,
      )}
    </div>
  );
}
