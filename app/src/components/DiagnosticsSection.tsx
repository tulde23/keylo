import { useCallback, useEffect, useState } from "react";
import { Copy, FolderOpen, RefreshCw, Trash2 } from "lucide-react";
import { api, type DiagEntry, type DiagLevel } from "../api";
import type { Run } from "../App";
import { Modal, useToast } from "./ui";

const LEVELS: { id: DiagLevel; label: string }[] = [
  { id: "error", label: "Errors" },
  { id: "warn", label: "Errors and warnings" },
  { id: "info", label: "Everything" },
];

const COUNTS = [50, 200, 500, 2000];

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
  const [path, setPath] = useState("");
  const [loading, setLoading] = useState(false);
  const [confirmClear, setConfirmClear] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    const e = await run(() => api.diagRead(count, level));
    setLoading(false);
    if (e) setEntries(e);
  }, [run, count, level]);

  useEffect(() => { load(); }, [load]);
  useEffect(() => { api.diagPath().then(setPath).catch(() => {}); }, []);

  const copy = async () => {
    if (!entries?.length) return;
    await navigator.clipboard.writeText(entries.map(line).join("\n"));
    toast(`Copied ${entries.length} entr${entries.length === 1 ? "y" : "ies"}.`);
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
    <section className="card">
      <div className="card-header">
        <div>
          <h2>Diagnostic log</h2>
          <p className="muted">
            Errors, warnings and notable events from the app, the <code>keylo</code> command and agents' MCP servers, to help troubleshoot.
            It never contains secret values, so it's safe to share in a bug report. Also: <code>keylo log</code>.
          </p>
          {path && <p className="muted small-text mono diag-path">{path}</p>}
        </div>
      </div>

      <div className="diag-toolbar">
        <label>
          <span className="muted small-text">Show</span>
          <select value={level} onChange={(e) => setLevel(e.target.value as DiagLevel)} aria-label="Level">
            {LEVELS.map((l) => <option key={l.id} value={l.id}>{l.label}</option>)}
          </select>
        </label>
        <label>
          <span className="muted small-text">Latest</span>
          <select value={count} onChange={(e) => setCount(Number(e.target.value))} aria-label="Number of entries">
            {COUNTS.map((c) => <option key={c} value={c}>{c}</option>)}
          </select>
        </label>
        <span className="diag-spacer" />
        <button className="button small" onClick={load} disabled={loading}><RefreshCw size={14} /> Refresh</button>
        <button className="button small" onClick={copy} disabled={!entries?.length}><Copy size={14} /> Copy</button>
        <button className="button small" onClick={() => run(() => api.diagOpenFolder())}><FolderOpen size={14} /> Open folder</button>
        <button className="button small" onClick={() => setConfirmClear(true)}><Trash2 size={14} /> Clear</button>
      </div>

      {entries && entries.length === 0 ? (
        <p className="muted empty-inline">
          {level === "error" ? "No errors logged." : level === "warn" ? "No errors or warnings logged." : "The log is empty."}
        </p>
      ) : (
        <ol className="diag-list mono" aria-label="Diagnostic log entries, newest first">
          {entries?.map((e, i) => (
            <li key={`${e.time}-${e.pid}-${i}`} className={`diag-row ${e.level}`}>
              <span className="diag-time" title={e.time}>{e.time.replace("T", " ").slice(0, 23)}</span>
              <span className={`diag-level ${e.level}`}>{e.level.toUpperCase()}</span>
              <span className="diag-source" title={`process ${e.pid}`}>{e.component} · {e.target}</span>
              <span className="diag-message">{e.message}</span>
            </li>
          ))}
        </ol>
      )}

      {confirmClear && (
        <Modal title="Clear the diagnostic log?" onClose={() => setConfirmClear(false)}
          footer={<>
            <button className="button" onClick={() => setConfirmClear(false)}>Cancel</button>
            <button className="button danger-fill" onClick={clear} autoFocus>Clear</button>
          </>}>
          <p>Every entry is deleted, including older rotated files. The audit log (Activity) isn't affected.</p>
        </Modal>
      )}
    </section>
  );
}
