import { useEffect, useMemo, useState } from "react";
import { AppWindow, Check, FileSearch, Loader2, Search } from "lucide-react";
import { api, type InstalledApp } from "../api";
import type { Run } from "../App";
import { useProgramIcon } from "./AppIcon";

/** The file name of a program path, for people. */
export const fileOf = (p: string) => p.split(/[\\/]/).pop() ?? p;

/** A program's own icon when it has one (read once and cached), else the generic app glyph. */
export function ProgramGlyph({ path, size = 18 }: { path: string | null; size?: number }) {
  const icon = useProgramIcon(path);
  return icon
    ? <img className="program-glyph" src={icon.dataUrl} alt="" width={size} height={size} draggable={false} aria-hidden />
    : <AppWindow size={size} className="muted" aria-hidden />;
}

/**
 * Pick a program on this computer: the installed apps (with a filter), or any program file through
 * the file picker. Used by Add an app (Apps page) and by the Use tab's command builder.
 */
export default function ProgramPicker({ program, run, onChoose, list = true, browseLabel }: {
  /** The chosen program's path, if any. */
  program: string;
  run: Run;
  /** A program was chosen: its path, and its app's name when it came from the installed list. */
  onChoose: (program: string, name: string | null) => void;
  /** Show the installed apps (off when changing an existing app: only "Change program…"). */
  list?: boolean;
  browseLabel?: string;
}) {
  const [installed, setInstalled] = useState<InstalledApp[] | null>(null);
  const [filter, setFilter] = useState("");

  useEffect(() => {
    if (!list) return;
    let live = true;
    api.installedApps().then((a) => { if (live) setInstalled(a); }).catch(() => { if (live) setInstalled([]); });
    return () => { live = false; };
  }, [list]);

  const shown = useMemo(() => {
    const words = filter.trim().toLowerCase().split(/\s+/).filter(Boolean);
    return (installed ?? []).filter((a) => {
      const hay = `${a.name} ${a.publisher ?? ""} ${a.program}`.toLowerCase();
      return words.every((w) => hay.includes(w));
    });
  }, [installed, filter]);

  const browse = async () => {
    const p = await run(() => api.pickProgram());
    if (p) onChoose(p, null);
  };

  return (
    <>
      {list && (
        <>
          <div className="pick-search">
            <Search size={14} className="muted" />
            <input value={filter} onChange={(ev) => setFilter(ev.target.value)} placeholder="Filter installed apps" aria-label="Filter installed apps" spellCheck={false} />
          </div>
          <ul className="pick-list scroll app-pick">
            {installed === null && <li className="muted small-text pick-empty"><Loader2 size={14} className="spin" /> Reading the apps installed on this computer…</li>}
            {shown.slice(0, 200).map((a) => {
              const on = program === a.program;
              return (
                <li key={a.program}>
                  <button type="button" className={`pick-row app-row${on ? " on" : ""}`} onClick={() => onChoose(a.program, a.name)} title={a.program} aria-pressed={on}>
                    <ProgramGlyph path={a.program} />
                    <span className="pick-name">{a.name}</span>
                    <small className="muted">{a.publisher ?? fileOf(a.program)}</small>
                    {on && <Check size={15} />}
                  </button>
                </li>
              );
            })}
            {installed !== null && shown.length === 0 && <li className="muted small-text pick-empty">No installed app matches.</li>}
          </ul>
        </>
      )}
      <div className="app-pick-foot">
        {program ? <span className="app-pick-chosen"><ProgramGlyph path={program} size={16} /><span className="small-text mono app-path" title={program}>{program}</span></span> : <span className="muted small-text">Not in the list?</span>}
        <button type="button" className="button small" onClick={browse}><FileSearch size={14} /> {browseLabel ?? "Choose the program file…"}</button>
      </div>
    </>
  );
}
