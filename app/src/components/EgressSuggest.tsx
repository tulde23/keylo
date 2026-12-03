import { useEffect, useMemo, useState } from "react";
import { Plus, Sparkles, X } from "lucide-react";
import { api, type Service } from "../api";

/**
 * Suggests egress rules from a known-service catalog. It auto-matches on the given hints (a secret's
 * or folder's name, type, path) and offers one-click chips to add a service's hosts; a "Known
 * service…" picker lists them all. Hosts already present are hidden, so a suggestion only shows what
 * it would add.
 */
export default function EgressSuggest({ hints, existing, onAdd, valuesOf = (s) => s.egress }: {
  hints: string[];
  existing: string[];                   // rules already applied (own + inherited)
  onAdd: (hosts: string[]) => void;     // add these values to the secret/folder
  /** What a service contributes: its egress hosts (default) or, for command control, its CLIs. */
  valuesOf?: (s: Service) => string[];
}) {
  const [suggested, setSuggested] = useState<Service[]>([]);
  const [all, setAll] = useState<Service[] | null>(null);
  const [picking, setPicking] = useState(false);
  const key = hints.filter(Boolean).join("|");

  useEffect(() => {
    let live = true;
    api.suggestServices(hints.filter(Boolean)).then((s) => { if (live) setSuggested(s); }).catch(() => {});
    return () => { live = false; };
  }, [key]); // eslint-disable-line react-hooks/exhaustive-deps

  const has = (host: string) => existing.some((e) => e.toLowerCase() === host.toLowerCase());
  const missing = (s: Service) => valuesOf(s).filter((h) => !has(h));
  const auto = useMemo(() => suggested.filter((s) => missing(s).length > 0).slice(0, 3), [suggested, existing.join("|")]); // eslint-disable-line react-hooks/exhaustive-deps

  const openPicker = async () => {
    setPicking(true);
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
      <button type="button" className="svc-chip ghost" onClick={openPicker} title="Pick from a list of known services">
        <Plus size={12} /> Known service…
      </button>
      {picking && (
        <div className="svc-picker" role="dialog" aria-label="Known services">
          <div className="svc-picker-head">
            <span>Add a known service</span>
            <button className="icon-button small" onClick={() => setPicking(false)} aria-label="Close"><X size={14} /></button>
          </div>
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
