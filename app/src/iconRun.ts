// Getting website icons for many secrets at once (Settings › Website icons). The run
// lives here, outside any screen, so it keeps going when Settings closes; the screen subscribes.
//
// Safety: every download goes through Keylo's Rust code (https only, public addresses only, capped
// sizes, no SVG), which decodes the picture and redraws it as a fresh PNG before the app sees it.
// Nothing is applied until the person reviews the results and presses Keep.
import { useSyncExternalStore } from "react";
import type { Secret, SecretType } from "./api";
import { hostOf, importSiteIcon } from "./iconImages";

export type ItemStatus = "waiting" | "working" | "done" | "failed";

export interface RunItem {
  /** The secret's full name. */
  name: string;
  host: string;
  status: ItemStatus;
  /** The stored icon ("img…"), once it's done. */
  icon?: string;
  error?: string;
}

export interface RunState {
  phase: "idle" | "running" | "paused" | "review";
  items: RunItem[];
}

/** Sites asked at once. */
const AT_ONCE = 4;

let state: RunState = { phase: "idle", items: [] };
const listeners = new Set<() => void>();
let active = 0;

function set(next: RunState) {
  state = next;
  listeners.forEach((l) => l());
}
function patch(name: string, change: Partial<RunItem>) {
  set({ ...state, items: state.items.map((i) => (i.name === name ? { ...i, ...change } : i)) });
}

/** Starts the next waiting sites, up to AT_ONCE at a time; moves to review when all are through. */
function pump() {
  if (state.phase !== "running") return;
  while (active < AT_ONCE) {
    const next = state.items.find((i) => i.status === "waiting");
    if (!next) break;
    active++;
    patch(next.name, { status: "working", error: undefined });
    importSiteIcon(next.host)
      .then((icon) => patch(next.name, { status: "done", icon }))
      .catch((e) => patch(next.name, { status: "failed", error: shortError(e) }))
      .finally(() => {
        active--;
        pump();
      });
  }
  if (active === 0 && !state.items.some((i) => i.status === "waiting")) set({ ...state, phase: "review" });
}

function shortError(e: unknown): string {
  const text = String((e as Error)?.message ?? e);
  if (/too long|timed out/i.test(text)) return "The site didn't answer";
  if (/couldn't be read|isn't a|SVG/i.test(text)) return "No usable picture";
  return "No icon found";
}

export const iconRun = {
  start(items: { name: string; host: string }[]) {
    set({ phase: "running", items: items.map((i) => ({ ...i, status: "waiting" })) });
    pump();
  },
  pause() {
    if (state.phase === "running") set({ ...state, phase: "paused" });
  },
  resume() {
    if (state.phase === "paused") {
      set({ ...state, phase: "running" });
      pump();
    }
  },
  /** Stops asking more sites; what's done so far goes to review (sites already asked finish first). */
  stop() {
    set({ ...state, phase: "running", items: state.items.filter((i) => i.status !== "waiting") });
    pump();
  },
  retryFailed() {
    set({ ...state, phase: "running", items: state.items.map((i) => (i.status === "failed" ? { ...i, status: "waiting" } : i)) });
    pump();
  },
  /** Back to the start (after Keep or Discard). */
  clear() {
    set({ phase: "idle", items: [] });
  },
};

export function useIconRun(): RunState {
  return useSyncExternalStore((l) => { listeners.add(l); return () => listeners.delete(l); }, () => state);
}

// ---------------------------------------------------------------------------- choosing sites

/** Why a website address is held back until the person ticks it, or null when it looks ordinary. */
export function unusualSite(address: string): string | null {
  let url: URL;
  try {
    url = new URL(address.includes("://") ? address.trim() : `https://${address.trim()}`);
  } catch {
    return "It isn't a normal website address";
  }
  const host = url.hostname.toLowerCase();
  if (/^\d+(\.\d+){3}$/.test(host) || host.startsWith("[")) return "A bare network address, not a name";
  if (host.split(".").some((l) => l.startsWith("xn--"))) return "Uses letters that can imitate another name";
  if (url.port && url.port !== "443") return "Uses an unusual port";
  if (url.username || url.password) return "Has a user name built in";
  return null;
}

const SECOND_LEVEL = /\.(co|com|net|org|gov|ac|edu|ne|or)\.[a-z]{2}$/;

/** The part of a host a person registers ("mail.example.co.uk" → "example.co.uk"). */
export function baseDomain(host: string): string {
  const parts = host.split(".");
  return parts.slice(SECOND_LEVEL.test(host) ? -3 : -2).join(".");
}

/** Each secret's first website (from its type's website fields) and the raw address it came from. */
export function siteOf(s: Secret, types: SecretType[]): { host: string; raw: string } | null {
  const type = types.find((t) => t.id === s.type);
  for (const f of type?.fields ?? []) {
    if (f.kind !== "Url") continue;
    for (const line of (s.fields[f.id] ?? "").split(/\r?\n/)) {
      const host = hostOf(line);
      if (host) return { host, raw: line.trim() };
    }
  }
  return null;
}
