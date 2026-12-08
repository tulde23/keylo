import { useEffect, useState } from "react";
import { api, type ConnectedApp, type ProgramIcon } from "../api";

/**
 * A program's real icon in a rounded tile (read from the program by Keylo and kept in its data
 * folder), or, when it has none, a lettered tile in a colour of its own, the same every time.
 */

// One read per app (or program) per session; the backend keeps them across sessions.
const cache = new Map<string, Promise<ProgramIcon | null>>();

function useIcon(key: string | null, load: () => Promise<ProgramIcon | null>): ProgramIcon | null | undefined {
  const [icon, setIcon] = useState<ProgramIcon | null | undefined>(undefined);
  useEffect(() => {
    if (!key) { setIcon(null); return; }
    let live = true;
    let p = cache.get(key);
    if (!p) {
      p = load().catch(() => null);
      cache.set(key, p);
    }
    setIcon(undefined);
    p.then((i) => { if (live) setIcon(i); });
    return () => { live = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);
  return icon;
}

/** An added app's icon: undefined while it loads, null when it has none. */
export function useAppIcon(a: ConnectedApp | null): ProgramIcon | null | undefined {
  const key = a ? `app:${a.id}:${a.program}:${a.missing ? 1 : 0}:${a.changed ? 1 : 0}` : null;
  return useIcon(key, () => api.appIcon(a!.id));
}

/** An installed program's icon. */
export function useProgramIcon(path: string | null): ProgramIcon | null | undefined {
  return useIcon(path ? `program:${path}` : null, () => api.programIcon(path!));
}

// Where each AI app's program is, found once per session.
const programs = new Map<string, Promise<string | null>>();

/**
 * A connected AI app's program on this computer (a client id, or "claude-code"; null for a plain
 * access key, looked up by its name): undefined while it's looked up, null when it isn't found.
 */
export function useAgentProgram(id: string | null, name: string): string | null | undefined {
  const key = `${id ?? ""}|${id ? "" : name}`;
  const [path, setPath] = useState<string | null | undefined>(undefined);
  useEffect(() => {
    let live = true;
    let p = programs.get(key);
    if (!p) {
      p = api.agentProgram(id, name).catch(() => null);
      programs.set(key, p);
    }
    setPath(undefined);
    p.then((x) => { if (live) setPath(x); });
    return () => { live = false; };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key]);
  return path;
}

/** A stable hue for a name. */
function hueOf(name: string): number {
  let h = 0;
  for (const c of name.toLowerCase()) h = (h * 31 + c.charCodeAt(0)) >>> 0;
  return h % 360;
}

/** Up to two letters: "Market Desk" → "MD", "doughjo" → "D". */
function lettersOf(name: string): string {
  const words = name.trim().split(/[\s._-]+/).filter(Boolean);
  if (words.length === 0) return "?";
  if (words.length === 1) return words[0][0].toUpperCase();
  return (words[0][0] + words[1][0]).toUpperCase();
}

export function AppIconTile({ name, icon, size, dim = false }: {
  name: string;
  /** undefined: still loading (an empty tile); null: none (the lettered tile). */
  icon: ProgramIcon | null | undefined;
  size: number;
  dim?: boolean;
}) {
  const style = { width: size, height: size };
  const cls = `app-tile${dim ? " dim" : ""}`;
  if (icon === undefined) return <span className={`${cls} loading`} style={style} aria-hidden />;
  if (icon) {
    return (
      <span className={`${cls} has-image`} style={style} aria-hidden>
        <img src={icon.dataUrl} alt="" width={size} height={size} draggable={false} />
      </span>
    );
  }
  const hue = hueOf(name);
  return (
    <span className={`${cls} lettered`} aria-hidden
      style={{ ...style, background: `linear-gradient(160deg, hsl(${hue} 62% 56%), hsl(${hue} 58% 42%))`, fontSize: Math.round(size * 0.38) }}>
      {lettersOf(name)}
    </span>
  );
}

/** An added app's tile, loading its icon. */
export function ConnectedAppIcon({ a, size }: { a: ConnectedApp; size: number }) {
  const icon = useAppIcon(a);
  return <AppIconTile name={a.name} icon={icon} size={size} dim={a.missing} />;
}

/**
 * An AI agent's icon: its app's program (found by api.agentProgram, else the program running its MCP
 * server now), or a lettered tile when there's no program behind it.
 */
export function useAgentIcon(programId: string | null, name: string, livePath: string | null): { icon: ProgramIcon | null | undefined; found: boolean } {
  const program = useAgentProgram(programId, name);
  const path = program === undefined ? undefined : program ?? livePath ?? null;
  const icon = useProgramIcon(path ?? null);
  return { icon: path === undefined ? undefined : icon, found: !!path };
}

export function AgentIconTile({ programId, name, livePath, size, live = false }: { programId: string | null; name: string; livePath?: string | null; size: number; live?: boolean }) {
  const { icon } = useAgentIcon(programId, name, livePath ?? null);
  return (
    <span className="agent-tile">
      <AppIconTile name={name} icon={icon} size={size} />
      {live && <span className="agent-live-dot" aria-hidden />}
    </span>
  );
}

/** A tile with no program behind it (a sandbox, a saved setup), with the live dot. */
export function LetteredTile({ name, size, live = false }: { name: string; size: number; live?: boolean }) {
  return (
    <span className="agent-tile">
      <AppIconTile name={name} icon={null} size={size} />
      {live && <span className="agent-live-dot" aria-hidden />}
    </span>
  );
}
