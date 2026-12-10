// Secrets' and folders' dates: sorting a list by them, and a folder's dates from what's in it.
import type { Secret } from "./api";
import { leaf } from "./categoryTree";

export type SortKey = "name" | "used" | "added" | "changed" | "updated";

export const SORTS: { key: SortKey; label: string }[] = [
  { key: "name", label: "Name" },
  { key: "used", label: "Last used" },
  { key: "added", label: "Newest" },
  { key: "changed", label: "Oldest password" },
  { key: "updated", label: "Recently updated" },
];

const time = (iso: string | null | undefined) => (iso ? Date.parse(iso) : NaN);

/** When its value last changed, as best Keylo knows: the change date, else its oldest date. */
export const valueDate = (s: Secret) => s.secretChangedAt ?? s.createdAt ?? s.updatedAt;

/** The list in this order. Secrets missing a date go last, by name. */
export function sortSecrets(list: Secret[], key: SortKey): Secret[] {
  const byName = (a: Secret, b: Secret) => leaf(a.name).localeCompare(leaf(b.name), undefined, { sensitivity: "base" });
  if (key === "name") return [...list].sort(byName);
  const pick: (s: Secret) => number = {
    used: (s: Secret) => time(s.lastUsedAt),
    added: (s: Secret) => time(s.createdAt),
    changed: (s: Secret) => -time(valueDate(s)), // oldest first
    updated: (s: Secret) => time(s.updatedAt),
  }[key];
  return [...list].sort((a, b) => {
    const [x, y] = [pick(a), pick(b)];
    if (Number.isNaN(x) || Number.isNaN(y)) return Number.isNaN(x) === Number.isNaN(y) ? byName(a, b) : Number.isNaN(x) ? 1 : -1;
    return y - x || byName(a, b);
  });
}

/** A folder's dates, from the secrets in it (and its subfolders): the oldest added (or "before"
 *  when some predate Keylo keeping it), the latest change, and the latest use. */
export function folderDates(list: Secret[]): { added: string | null; addedBefore: boolean; changed: string | null; used: string | null } {
  const max = (xs: (string | null)[]) => xs.filter((x): x is string => !!x).sort().pop() ?? null;
  const min = (xs: (string | null)[]) => xs.filter((x): x is string => !!x).sort()[0] ?? null;
  const unknown = list.some((s) => !s.createdAt);
  return {
    added: min(list.map((s) => s.createdAt ?? (unknown ? s.updatedAt : null))),
    addedBefore: unknown,
    changed: max(list.map((s) => s.updatedAt)),
    used: max(list.map((s) => s.lastUsedAt)),
  };
}

const STORE = "keylo.sort";
export const savedSort = (): SortKey => {
  const v = localStorage.getItem(STORE) as SortKey | null;
  return v && SORTS.some((s) => s.key === v) ? v : "name";
};
export const saveSort = (k: SortKey) => localStorage.setItem(STORE, k);
