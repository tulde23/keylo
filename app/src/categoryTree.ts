// Category paths, mirroring keylo_core::category. Categories are slash-delimited ("Product
// Development/AWS"); the tree in the sidebar and the key editor is derived from the flat paths.
import type { CategorySummary } from "./api";

export const SEP = "/";

export function segments(path: string): string[] {
  return path ? path.split(SEP) : [];
}

export function parentPath(path: string): string | null {
  const i = path.lastIndexOf(SEP);
  return i < 0 ? null : path.slice(0, i);
}

export function leaf(path: string): string {
  const i = path.lastIndexOf(SEP);
  return i < 0 ? path : path.slice(i + 1);
}

/** Whether `path` is `ancestor` itself or sits under it (case-insensitive) — the key-covers rule. */
export function isUnder(path: string, ancestor: string): boolean {
  const p = path.toLowerCase();
  const a = ancestor.toLowerCase();
  return p === a || p.startsWith(a + SEP);
}

/** Every ancestor path of `path`, nearest last: "a/b/c" → ["a", "a/b"]. */
export function ancestors(path: string): string[] {
  const out: string[] = [];
  let p = parentPath(path);
  while (p) { out.unshift(p); p = parentPath(p); }
  return out;
}

export interface CatNode {
  path: string;        // full path, e.g. "Product Development/AWS"
  name: string;        // leaf segment, e.g. "AWS"
  depth: number;       // 1 for a top-level category
  count: number;       // secrets directly in this category
  total: number;       // secrets in this category and everything under it
  icon: string | null;      // effective icon for display (may be inherited from a parent)
  color: string | null;     // effective color for display
  ownIcon: string | null;   // this category's own explicit icon (null where it only inherits)
  ownColor: string | null;  // this category's own explicit color
  pinned: boolean;     // pinned to the top of its sibling group
  description: string | null; // the folder's own description (shown as its tooltip)
  ownEgress: string[];        // egress allowlist set on this folder itself
  inheritedEgress: string[];  // what applies to its secrets: own plus every ancestor's (the floor)
  real: boolean;       // a real category (vs a parent implied only by a child's path)
  children: CatNode[];
}

/** Builds the category forest from the flat summaries, synthesising any parent a child implies. */
export function buildCategoryTree(categories: CategorySummary[]): CatNode[] {
  const nodes = new Map<string, CatNode>(); // keyed by lowercased path

  const ensure = (path: string): CatNode => {
    const key = path.toLowerCase();
    const existing = nodes.get(key);
    if (existing) return existing;
    const node: CatNode = {
      path, name: leaf(path), depth: segments(path).length,
      count: 0, total: 0, icon: null, color: null, ownIcon: null, ownColor: null, pinned: false, description: null, ownEgress: [], inheritedEgress: [], real: false, children: [],
    };
    nodes.set(key, node);
    const p = parentPath(path);
    if (p) ensure(p).children.push(node);
    return node;
  };

  for (const c of categories) {
    const node = ensure(c.name);
    node.count = c.count;
    node.icon = c.icon;
    node.color = c.color;
    node.ownIcon = c.ownIcon;
    node.ownColor = c.ownColor;
    node.pinned = c.pinned;
    node.description = c.description ?? null;
    node.ownEgress = c.ownEgress ?? [];
    node.inheritedEgress = c.inheritedEgress ?? [];
    node.real = true;
  }

  // Pinned folders sort to the top of their sibling group, then A-Z.
  const order = (a: CatNode, b: CatNode) =>
    Number(b.pinned) - Number(a.pinned) || a.name.localeCompare(b.name, undefined, { sensitivity: "base" });
  const finalize = (node: CatNode): number => {
    node.children.sort(order);
    node.total = node.count + node.children.reduce((s, ch) => s + finalize(ch), 0);
    return node.total;
  };

  const roots = [...nodes.values()].filter((n) => parentPath(n.path) === null).sort(order);
  roots.forEach(finalize);
  return roots;
}

/** Flattens the tree to the nodes that should show, given which paths are expanded (depth-first). */
export function visibleNodes(roots: CatNode[], expanded: (path: string) => boolean): CatNode[] {
  const out: CatNode[] = [];
  const walk = (node: CatNode) => {
    out.push(node);
    if (node.children.length && expanded(node.path)) node.children.forEach(walk);
  };
  roots.forEach(walk);
  return out;
}
