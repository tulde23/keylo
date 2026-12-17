import type { AccessKey, AuditRow, KeyloProcess, McpClient } from "./api";

/**
 * Which agents are connected right now, from what Keylo already knows: the MCP servers running on
 * this computer (`keylo mcp`, see RunningProcesses) and the audit log.
 *
 * A server is matched to an access key in two ways. Exactly, when the key's uses in the log came
 * from that server (each use records the chain of processes, the server's id among them). Else by
 * the key's name, which the server notes when it starts, or the app that started the server ("Claude
 * Code", "Cursor"), against the app the key belongs to, or for a plain key, its name.
 */

/** What an access key belongs to: an app Keylo connected (by its settings file), Claude Code, or neither. */
export type AgentKind = McpClient | "code" | "key";

/** A connected agent: since when, and the program of the app running its server, if known. */
export interface Live {
  since: number;
  /** The app that started its server, when that's the agent's own program (for its icon). */
  parentPath: string | null;
  servers: KeyloProcess[];
}

const norm = (s: string) => s.trim().toLowerCase().replace(/\.exe$/, "");

/** The names (as processes::app_name gives them) of the app that runs an agent's MCP server. */
const PARENTS: Record<string, string[]> = {
  "claude-desktop": ["claude"],
  codex: ["codex", "chatgpt"],
  vscode: ["vs code", "vs code insiders"],
  cursor: ["cursor"],
  windsurf: ["windsurf", "devin"],
  antigravity: ["antigravity"],
  kiro: ["kiro"],
  lmstudio: ["lm studio"],
  gemini: ["gemini cli"],
  "copilot-cli": ["copilot"],
};

export function parentNames(k: AccessKey, kind: AgentKind): string[] {
  if (typeof kind === "object") return PARENTS[kind.id] ?? [norm(kind.name)];
  if (kind === "code") return ["claude code"];
  return [norm(k.name)];
}

/** The client id for the icon lookup (api.agentProgram): a connected app's, "claude-code", or null. */
export function programIdOf(kind: AgentKind): string | null {
  return typeof kind === "object" ? kind.id : kind === "code" ? "claude-code" : null;
}

/** For each agent key that's connected now, since when. */
export function liveAgents(keys: AccessKey[], kindOf: (k: AccessKey) => AgentKind, audit: AuditRow[], processes: KeyloProcess[]): Map<string, Live> {
  const out = new Map<string, Live>();
  const ids = new Set(keys.map((k) => k.id));
  const add = (k: AccessKey, p: KeyloProcess, byName: boolean) => {
    const l = out.get(k.id) ?? { since: p.startedMs, parentPath: null, servers: [] };
    l.since = Math.min(l.since, p.startedMs);
    l.servers.push(p);
    if (byName && p.parentPath && !l.parentPath) l.parentPath = p.parentPath;
    out.set(k.id, l);
  };
  for (const p of processes) {
    if (p.role.kind !== "mcp") continue;
    const tags = [`(${p.pid})`, ...(p.parentPid ? [`(${p.parentPid})`] : [])];
    const exact = audit.find((r) => r.keyId && ids.has(r.keyId) && new Date(r.time).getTime() >= p.startedMs - 2000
      && r.chain.some((c) => tags.some((t) => c.endsWith(t))));
    const parent = p.parent ? norm(p.parent) : null;
    if (exact) {
      const k = keys.find((x) => x.id === exact.keyId)!;
      add(k, p, !!parent && parentNames(k, kindOf(k)).includes(parent));
      continue;
    }
    const named = p.note?.key ? keys.find((k) => k.name === p.note!.key) : undefined;
    if (named) {
      add(named, p, !!parent && parentNames(named, kindOf(named)).includes(parent));
      continue;
    }
    if (!parent) continue;
    for (const k of keys) if (!k.expired && parentNames(k, kindOf(k)).includes(parent)) add(k, p, true);
  }
  return out;
}

/** "9:12 AM" */
export const clock = (ms: number) => new Date(ms).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
