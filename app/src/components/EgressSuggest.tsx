import { useEffect, useMemo, useState } from "react";
import { AlertTriangle, Plus, Sparkles, X } from "lucide-react";
import { api, type LocalProgram, type Service } from "../api";

// Programs on this computer and their icons, read once per window: the PATH scan and icon reads
// are slow enough to notice.
let programsOnce: Promise<LocalProgram[]> | null = null;
const loadPrograms = () => (programsOnce ??= api.localPrograms().catch(() => { programsOnce = null; return []; }));
const iconCache = new Map<string, Promise<string | null>>();
const iconOf = (path: string) => {
  let p = iconCache.get(path);
  if (!p) { p = api.programIcon(path).then((i) => i?.dataUrl ?? null).catch(() => null); iconCache.set(path, p); }
  return p;
};

/** A program's own icon, or a lettered tile when it has none. */
function ProgramIcon({ program }: { program: LocalProgram }) {
  const [src, setSrc] = useState<string | null>(null);
  useEffect(() => {
    let live = true;
    iconOf(program.path).then((u) => { if (live) setSrc(u); });
    return () => { live = false; };
  }, [program.path]);
  return src
    ? <img className="prog-icon" src={src} alt="" />
    : <span className="prog-icon prog-letter" aria-hidden>{(program.label ?? program.rule).charAt(0).toUpperCase()}</span>;
}

/** Words from the hints (a secret's name, type, folder) a program's name could match. */
const hintWords = (hints: string[]) =>
  [...new Set(hints.join(" ").toLowerCase().split(/[^a-z0-9]+/).filter((w) => w.length >= 3))];


/**
 * Suggests egress rules from a known-service catalog. It auto-matches on the given hints (a secret's
 * or folder's name, type, path) and offers one-click chips to add a service's hosts; a "Known
 * service…" picker lists them all. Hosts already present are hidden, so a suggestion only shows what
 * it would add.
 */
export default function EgressSuggest({ hints, existing, onAdd, valuesOf = (s) => s.egress, programs = false }: {
  hints: string[];
  existing: string[];                   // rules already applied (own + inherited)
  onAdd: (hosts: string[]) => void;     // add these values to the secret/folder
  /** What a service contributes: its egress hosts (default) or, for command control, its CLIs. */
  valuesOf?: (s: Service) => string[];
  /** Command control: also offer programs on this computer (with their icons). */
  programs?: boolean;
}) {
  const [suggested, setSuggested] = useState<Service[]>([]);
  const [all, setAll] = useState<Service[] | null>(null);
  const [picking, setPicking] = useState(false);
  const [local, setLocal] = useState<LocalProgram[] | null>(null);
  const [query, setQuery] = useState("");
  const [confirming, setConfirming] = useState<string | null>(null);
  const key = hints.filter(Boolean).join("|");

  useEffect(() => {
    let live = true;
    api.suggestServices(hints.filter(Boolean)).then((s) => { if (live) setSuggested(s); }).catch(() => {});
    return () => { live = false; };
  }, [key]); // eslint-disable-line react-hooks/exhaustive-deps

  const has = (host: string) => existing.some((e) => e.toLowerCase() === host.toLowerCase());
  const missing = (s: Service) => valuesOf(s).filter((h) => !has(h));
  const auto = useMemo(() => suggested.filter((s) => missing(s).length > 0).slice(0, 3), [suggested, existing.join("|")]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    let live = true;
    if (programs) loadPrograms().then((p) => { if (live) setLocal(p); });
    return () => { live = false; };
  }, [programs]);

  const hasRule = (rule: string) => existing.some((e) => e.trim().toLowerCase() === rule);
  // Programs whose name fits the hints ("fastlane" for an Apple signing folder), apps first.
  const words = useMemo(() => hintWords(hints), [key]); // eslint-disable-line react-hooks/exhaustive-deps
  const fits = (p: LocalProgram) => words.some((w) => p.rule === w || (w.length >= 4 && (p.rule.includes(w) || (p.label ?? "").toLowerCase().includes(w))));
  const autoPrograms = useMemo(
    () => (local ?? []).filter((p) => !p.runsAny && !hasRule(p.rule) && fits(p)).slice(0, 2),
    [local, words, existing.join("|")], // eslint-disable-line react-hooks/exhaustive-deps
  );
  const q = query.trim().toLowerCase();
  const shown = useMemo(() => {
    const list = local ?? [];
    const hit = q
      ? list.filter((p) => p.rule.includes(q) || (p.label ?? "").toLowerCase().includes(q) || p.path.toLowerCase().includes(q))
      : list.filter((p) => p.source !== "path" || fits(p));
    return hit.slice(0, 60);
  }, [local, q, words]); // eslint-disable-line react-hooks/exhaustive-deps

  const addProgram = (p: LocalProgram) => {
    if (p.runsAny && confirming !== p.rule) { setConfirming(p.rule); return; }
    setConfirming(null);
    onAdd([p.rule]);
    setPicking(false);
  };

  const openPicker = async () => {
    setPicking(true);
    setQuery("");
    setConfirming(null);
    if (!all) setAll(await api.knownServices().catch(() => []));
  };

  return (
    <div className="egress-suggest">
      {auto.map((s) => (
        <button key={s.id} type="button" className="svc-chip" title={`Add ${missing(s).join(", ")}`}
          onClick={() => onAdd(missing(s))}>
          <Sparkles size={12} /> Limit to {s.name}
        </button>
      ))}
      {autoPrograms.map((p) => (
        <button key={p.rule} type="button" className="svc-chip" title={`Add ${p.rule} (${p.path})`} onClick={() => onAdd([p.rule])}>
          <ProgramIcon program={p} /> Allow {p.label ?? p.rule}
        </button>
      ))}
      <button type="button" className="svc-chip ghost" onClick={openPicker}
        title={programs ? "Pick a known service or a program on this computer" : "Pick from a list of known services"}>
        <Plus size={12} /> {programs ? "Known service or program…" : "Known service…"}
      </button>
      {picking && (
        <div className="svc-picker" role="dialog" aria-label="Known services">
          <div className="svc-picker-head">
            <span>{programs ? "Add a service or program" : "Add a known service"}</span>
            <button className="icon-button small" onClick={() => setPicking(false)} aria-label="Close"><X size={14} /></button>
          </div>
          {programs && (
            <div className="svc-list">
              <input className="prog-search" autoFocus placeholder="Search programs on this computer" value={query}
                onChange={(e) => { setQuery(e.target.value); setConfirming(null); }} />
              <div className="svc-section">On this computer</div>
              {local === null && <p className="muted small-text" style={{ padding: "6px 10px" }}>Looking…</p>}
              {local !== null && shown.length === 0 && (
                <p className="muted small-text" style={{ padding: "6px 10px" }}>{q ? "No program by that name." : "Type to search everything on PATH."}</p>
              )}
              {shown.map((p) => (
                <button key={p.rule} type="button" className="svc-row prog-row" disabled={hasRule(p.rule)} onClick={() => addProgram(p)}>
                  <ProgramIcon program={p} />
                  <span className="prog-text">
                    <span className="svc-row-name">
                      {p.label ?? p.rule}{p.label && <span className="mono muted"> {p.rule}</span>}
                      {p.source === "app" && <span className="prog-tag">In Keylo</span>}
                      {p.runsAny && <span className="prog-tag warn"><AlertTriangle size={11} /> Runs any script</span>}
                    </span>
                    <span className="svc-row-hosts mono">{p.path}</span>
                    {confirming === p.rule && (
                      <span className="prog-warn">Allowing {p.rule} lets every script it runs use this secret, not just one tool. Click again to add it.</span>
                    )}
                  </span>
                </button>
              ))}
              <div className="svc-section">Known services</div>
            </div>
          )}
          <div className="svc-list">
            {(all ?? []).filter((s) => valuesOf(s).length > 0).map((s) => {
              const add = missing(s);
              return (
                <button key={s.id} type="button" className="svc-row" disabled={add.length === 0}
                  onClick={() => { onAdd(add); setPicking(false); }}>
                  <span className="svc-row-name">{s.name}</span>
                  <span className="svc-row-hosts mono">{valuesOf(s).join(", ")}</span>
                </button>
              );
            })}
            {all && all.length === 0 && <p className="muted small-text" style={{ padding: "8px 10px" }}>No services available.</p>}
          </div>
        </div>
      )}
    </div>
  );
}
