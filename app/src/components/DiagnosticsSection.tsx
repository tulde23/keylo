import { useCallback, useEffect, useMemo, useState } from "react";
import { AlertTriangle, CheckCircle2, ChevronRight, Copy, FolderOpen, Info, RefreshCw, Search, Stethoscope, Trash2, XCircle, ScrollText } from "lucide-react";
import { api, timeAgo, type DiagEntry, type DiagLevel } from "../api";
import type { Run } from "../App";
import { Modal, useToast } from "./ui";
import Loading from "./Loading";
import Select from "./Select";

const LEVELS: { id: DiagLevel; label: string }[] = [
  { id: "error", label: "Errors" },
  { id: "warn", label: "Errors and warnings" },
  { id: "info", label: "Everything" },
];

const COUNTS = [50, 200, 500, 2000];

const SOURCES: Record<string, string> = { app: "App", cli: "keylo command", mcp: "Agents (MCP)" };
const sourceLabel = (c: string) => SOURCES[c] ?? c;

const line = (e: DiagEntry) => `${e.time} ${e.level.toUpperCase().padEnd(5)} ${e.component}[${e.pid}] ${e.target}: ${e.message}`;

/**
 * Settings → Diagnostics: Keylo's diagnostic log (errors, warnings and notable events from the app,
 * the keylo command and the MCP servers), newest first. It never holds secret values, so it's safe to
 * copy into a bug report.
 */
export default function DiagnosticsSection({ run }: { run: Run }) {
  const toast = useToast();
  const [level, setLevel] = useState<DiagLevel>("warn");
  const [count, setCount] = useState(200);
  const [entries, setEntries] = useState<DiagEntry[] | null>(null);
  // The last 2000 errors and warnings, for the summary at the top whatever the list shows.
  const [recent, setRecent] = useState<DiagEntry[] | null>(null);
  const [path, setPath] = useState("");
  const [loading, setLoading] = useState(false);
  const [confirmClear, setConfirmClear] = useState(false);
  const [query, setQuery] = useState("");
  const [source, setSource] = useState<string | null>(null);
  const [open, setOpen] = useState<number | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    const [e, r] = await Promise.all([run(() => api.diagRead(count, level)), api.diagRead(2000, "warn").catch(() => null)]);
    setLoading(false);
    if (e) setEntries(e);
    setRecent(r);
    setOpen(null);
  }, [run, count, level]);

  useEffect(() => { load(); }, [load]);
  useEffect(() => { api.diagPath().then(setPath).catch(() => {}); }, []);

  const shown = useMemo(() => {
    const q = query.trim().toLowerCase();
    return (entries ?? []).filter((e) => (!source || e.component === source)
      && (!q || e.message.toLowerCase().includes(q) || e.target.toLowerCase().includes(q)));
  }, [entries, query, source]);
  const sources = useMemo(() => [...new Set((entries ?? []).map((e) => e.component))], [entries]);

  const dayAgo = Date.now() - 86_400_000;
  const errors = (recent ?? []).filter((e) => e.level === "error");
  const warnings = (recent ?? []).filter((e) => e.level === "warn");
  const errors24 = errors.filter((e) => new Date(e.time).getTime() > dayAgo).length;
  const warnings24 = warnings.filter((e) => new Date(e.time).getTime() > dayAgo).length;
  const lastError = errors[0];
  const tone = errors24 ? "bad" : warnings24 ? "warnish" : "ok";

  const copy = async (list: DiagEntry[]) => {
    if (!list.length) return;
    await navigator.clipboard.writeText(list.map(line).join("\n"));
    toast(`Copied ${list.length} entr${list.length === 1 ? "y" : "ies"}. They never contain secret values.`);
  };

  const clear = async () => {
    setConfirmClear(false);
    const n = await run(() => api.diagClear());
    if (n !== undefined) {
      toast(n === 0 ? "The log was already empty." : `Removed ${n} log file${n === 1 ? "" : "s"}.`);
      load();
    }
  };

  return (
    <>
      <section className="card">
        <h2 className="critical-title neutral"><Stethoscope size={18} aria-hidden /> Diagnostics</h2>
        <p className="muted">
          Errors, warnings and notable events from the app, the <code>keylo</code> command and agents. It never contains secret
          values, so it's safe to share in a bug report.
        </p>
        {recent && (
          <div className={`update-panel ${tone}`} role="status">
            <span className="update-panel-icon">
              {tone === "ok" ? <CheckCircle2 size={22} aria-hidden /> : tone === "bad" ? <XCircle size={22} aria-hidden /> : <AlertTriangle size={22} aria-hidden />}
            </span>
            <div className="update-panel-text">
              <strong>
                {tone === "ok" ? "No problems in the last 24 hours"
                  : errors24 ? `${errors24} error${errors24 === 1 ? "" : "s"} in the last 24 hours`
                  : `${warnings24} warning${warnings24 === 1 ? "" : "s"} in the last 24 hours`}
              </strong>
              <span className="muted small-text">
                {lastError ? <>Last error {timeAgo(lastError.time)}: {lastError.message.slice(0, 120)}{lastError.message.length > 120 ? "…" : ""}</> : "Keylo hasn't logged any errors."}
              </span>
            </div>
          </div>
        )}
        <div className="diag-stats">
          <div className="diag-stat bad"><XCircle size={16} aria-hidden /><strong>{errors24}</strong><span className="muted small-text">errors today</span></div>
          <div className="diag-stat warn"><AlertTriangle size={16} aria-hidden /><strong>{warnings24}</strong><span className="muted small-text">warnings today</span></div>
          <div className="diag-stat"><Info size={16} aria-hidden /><strong>{errors.length + warnings.length}</strong><span className="muted small-text">problems kept in the log</span></div>
        </div>
        {path && (
          <div className="about-folder">
            <FolderOpen size={16} aria-hidden />
            <span className="muted small-text">Log folder</span>
            <code className="about-folder-path">{path}</code>
            <button className="button small" onClick={() => run(() => api.diagOpenFolder())}>Open</button>
          </div>
        )}
      </section>

      <section className="card">
        <div className="card-header">
          <div>
            <h2><ScrollText size={18} aria-hidden /> Log</h2>
            <p className="muted small-text">Newest first. Click an entry to see all of it. Also in a terminal: <code>keylo log</code>.</p>
          </div>
          <span className="diag-actions">
            <button className="icon-button" onClick={load} disabled={loading} title="Refresh" aria-label="Refresh"><RefreshCw size={16} className={loading ? "spin" : undefined} /></button>
            <button className="button small" onClick={() => copy(shown)} disabled={!shown.length}><Copy size={14} /> Copy {shown.length === entries?.length ? "all" : `${shown.length}`}</button>
            <button className="button small danger" onClick={() => setConfirmClear(true)}><Trash2 size={14} /> Clear</button>
          </span>
        </div>

        <div className="diag-toolbar">
          <div className="seg" role="radiogroup" aria-label="Show">
            {LEVELS.map((l) => (
              <button key={l.id} type="button" role="radio" aria-checked={level === l.id}
                className={`seg-option${level === l.id ? " on" : ""}`} onClick={() => setLevel(l.id)}>{l.label}</button>
            ))}
          </div>
          <label className="diag-search">
            <Search size={14} aria-hidden />
            <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Search messages" aria-label="Search messages" spellCheck={false} />
          </label>
          <label className="diag-count">
            <span className="muted small-text">Latest</span>
            <Select compact value={String(count)} onChange={(v) => setCount(Number(v))} ariaLabel="Number of entries"
              options={COUNTS.map((c) => ({ value: String(c), label: String(c) }))} />
          </label>
        </div>
        {sources.length > 1 && (
          <div className="diag-sources">
            <button className={`pill-toggle${!source ? " on" : ""}`} onClick={() => setSource(null)}>All sources</button>
            {sources.map((s) => (
              <button key={s} className={`pill-toggle${source === s ? " on" : ""}`} onClick={() => setSource(source === s ? null : s)}>{sourceLabel(s)}</button>
            ))}
          </div>
        )}

        {entries === null ? <Loading inline /> : shown.length === 0 ? (
          <div className="diag-empty">
            <CheckCircle2 size={26} aria-hidden />
            <strong>
              {query || source ? "Nothing matches" : level === "error" ? "No errors logged" : level === "warn" ? "No errors or warnings logged" : "The log is empty"}
            </strong>
            {(query || source) && <button className="linklike" onClick={() => { setQuery(""); setSource(null); }}>Clear the filters</button>}
          </div>
        ) : (
          <ol className="diag-list" aria-label="Diagnostic log entries, newest first">
            {shown.map((e, i) => {
              const isOpen = open === i;
              return (
                <li key={`${e.time}-${e.pid}-${i}`} className={`diag-row ${e.level}${isOpen ? " open" : ""}`}>
                  <button className="diag-row-main" onClick={() => setOpen(isOpen ? null : i)} aria-expanded={isOpen}>
                    <span className={`diag-level ${e.level}`}>{e.level === "warn" ? "Warning" : e.level === "error" ? "Error" : "Info"}</span>
                    <span className="diag-message">{e.message}</span>
                    <span className="diag-meta muted" title={e.time}>{sourceLabel(e.component)} · {timeAgo(e.time)}</span>
                    <ChevronRight size={14} className="diag-chevron" aria-hidden />
                  </button>
                  {isOpen && (
                    <div className="diag-detail">
                      <dl>
                        <dt>Time</dt><dd className="mono">{e.time.replace("T", " ")}</dd>
                        <dt>Source</dt><dd>{sourceLabel(e.component)} <span className="muted">(process {e.pid})</span></dd>
                        <dt>Area</dt><dd className="mono">{e.target}</dd>
                      </dl>
                      <pre className="diag-full">{e.message}</pre>
                      <button className="button small" onClick={() => copy([e])}><Copy size={14} /> Copy entry</button>
                    </div>
                  )}
                </li>
              );
            })}
          </ol>
        )}
      </section>

      {confirmClear && (
        <Modal icon={Trash2} danger title="Clear the diagnostic log?" onClose={() => setConfirmClear(false)}
          footer={<>
            <button className="button" onClick={() => setConfirmClear(false)}>Cancel</button>
            <button className="button danger-fill" onClick={clear} autoFocus>Clear</button>
          </>}>
          <p>Every entry is deleted, including older files. The Activity log isn't affected.</p>
        </Modal>
      )}
    </>
  );
}
