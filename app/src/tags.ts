import type { Secret, TagOutcome } from "./api";

/**
 * Tags, as keylo_core::tags keeps them. A secret's tags are stored together in one attribute, and
 * Windows Credential Manager keeps at most 256 bytes in one, so a secret has up to 16 tags of up to
 * 40 characters, 256 bytes in all (one line each). Tags ignore case: "Work" and "work" are one tag.
 */
export const MAX_TAGS = 16;
export const MAX_TAG_LENGTH = 40;
export const MAX_TAGS_BYTES = 256;

const WHY = `A secret's tags are stored together in one ${MAX_TAGS_BYTES}-byte attribute, the most Windows Credential Manager keeps.`;

/** A tag as stored: trimmed, inner spaces collapsed. */
export function cleanTag(raw: string): string {
  return raw.split(/\s+/).filter(Boolean).join(" ");
}

export function sameTag(a: string, b: string): boolean {
  return a.toLowerCase() === b.toLowerCase();
}

/** Why `tags` can't be a secret's tags, or null when they can (the same checks as the core). */
export function tagsProblem(tags: string[]): string | null {
  for (const t of tags) {
    const n = [...t].length;
    if (n > MAX_TAG_LENGTH) return `“${t}” is ${n} characters long. A tag can be up to ${MAX_TAG_LENGTH}.`;
  }
  if (tags.length > MAX_TAGS) return `A secret can have up to ${MAX_TAGS} tags. ${WHY}`;
  const bytes = new TextEncoder().encode(tags.join("\n")).length;
  if (bytes > MAX_TAGS_BYTES) return `These tags are too long together. ${WHY} Remove a tag or use shorter ones.`;
  return null;
}

/** Every tag with how many secrets have it, by name; a tag's spelling is the one most use. */
export function tagCounts(secrets: Secret[]): { tag: string; count: number }[] {
  const groups = new Map<string, Map<string, number>>();
  for (const s of secrets) {
    for (const t of s.tags ?? []) {
      const key = t.toLowerCase();
      const spellings = groups.get(key) ?? new Map<string, number>();
      spellings.set(t, (spellings.get(t) ?? 0) + 1);
      groups.set(key, spellings);
    }
  }
  return [...groups.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([, spellings]) => {
      const sorted = [...spellings.entries()].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1));
      return { tag: sorted[0][0], count: sorted.reduce((n, [, c]) => n + c, 0) };
    });
}

export function hasTag(s: Secret, tag: string): boolean {
  return (s.tags ?? []).some((t) => sameTag(t, tag));
}

/** A short line for a toast: "Tagged 3 secrets." plus any that were skipped and why. */
export function outcomeText(o: TagOutcome, done: string): string {
  const n = o.changed.length;
  let text = n === 0 ? "No secrets changed." : `${done} ${n === 1 ? "1 secret" : `${n} secrets`}.`;
  if (o.skipped.length) text += ` Skipped ${o.skipped.map((s) => `${s.name} (${s.reason})`).join("; ")}`;
  return text;
}
