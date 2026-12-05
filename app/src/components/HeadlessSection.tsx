import { useCallback, useEffect, useMemo, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { Folder, KeyRound, Plus, RefreshCw, Search, Trash2, UploadCloud } from "lucide-react";
import { api, message, type HeadlessEntry, type HeadlessState, type HeadlessStatus, type Secret } from "../api";
import type { Run } from "../App";
import { Modal, SecretIcon, useToast } from "./ui";

const STATE_LABEL: Record<HeadlessState, string> = {
  pending: "Not published yet",
  inSync: "Published",
  drifted: "Changed — re-publish due",
  missing: "Deleted from the vault",
  fileBacked: "File-backed — can't publish",
  unknown: "Published",
};

/** A coloured status chip for one chosen secret. */
function StateChip({ state, live }: { state: HeadlessState; live: boolean }) {
  // Amber for drift, red for problems, accent for published, muted otherwise.
  const style: React.CSSProperties =
    state === "drifted" ? { background: "var(--accent-soft)", color: "#B45309" }
    : state === "missing" || state === "fileBacked" ? { background: "var(--accent-soft)", color: "var(--danger, #DC2626)" }
    : {};
  const cls = state === "inSync" ? "chip" : "chip chip-soft";
  const label = !live && state === "unknown" ? "Published (unlock to check)" : STATE_LABEL[state];
  return <span className={cls} style={style}>{label}</span>;
}

/**
 * Settings → Headless access: choose a subset of secrets to publish into a separate, passphrase-
 * encrypted headless vault file for use over SSH, in WSL, a container or CI. The
 * headless box only ever holds the secrets you pick. Windows publishes to a folder another machine reads; the chosen
 * set can be prepared anywhere.
 */
export default function HeadlessSection({ run, secrets, verifierName }: { run: Run; secrets: Secret[]; verifierName: string }) {
  const toast = useToast();
  const [status, setStatus] = useState<HeadlessStatus | null | undefined>(undefined);
  const [dialog, setDialog] = useState<"add" | "publish" | null>(null);

  const load = useCallback(() => {
    api.headlessStatus().then(setStatus).catch(() => setStatus(null));
  }, []);
  useEffect(() => {
    load();
    // Reload when a value changes (drift) or the plan file is touched outside the window.
    const stopData = listen("keylo://data-changed", load);
    // Auto-sync re-published some keep-in-sync secrets: say so and refresh.
    const stopSync = listen<number>("keylo://headless-synced", (e) => {
      const n = e.payload;
      toast(`Auto-sync: re-published ${n} changed secret${n === 1 ? "" : "s"} to the headless vault.`);
      load();
    });
    return () => { stopData.then((f) => f()); stopSync.then((f) => f()); };
  }, [load, toast]);

  if (!status) return null;

  const entries = status.entries;
  const hasPublished = entries.some((e) => e.state !== "pending");
  const publishable = entries.filter((e) => e.state !== "fileBacked" && e.state !== "missing");

  const remove = async (name: string) => {
    if (await run(() => api.headlessRemove(name)) !== undefined) {
      toast(`Removed '${name}' from headless access.`);
      load();
    }
  };
  const setSync = async (name: string, keep: boolean) => {
    if (await run(() => api.headlessSetSync(name, keep)) !== undefined) load();
  };
  const chooseFolder = async () => {
    const folder = await run(() => api.headlessPickFolder());
    if (folder && await run(() => api.headlessSetTarget(folder)) !== undefined) load();
  };
  const useThisMachine = async () => {
    if (await run(() => api.headlessSetTarget(null)) !== undefined) load();
  };

  return (
    <section className="card">
      <div className="card-header">
        <div>
          <h2>Headless access</h2>
          <p className="muted">
            Publish a few chosen secrets to a separate vault file (<span className="mono">headless-vault.json</span>) that
            unlocks with a passphrase. Use it where your system keychain can't reach: over SSH, in WSL, in a container or
            in CI. Only the secrets you pick go into it.
          </p>
        </div>
      </div>

      <div className="form-row" style={{ marginBottom: 12 }}>
        <span className="muted small-text">Publish to</span>
        <div style={{ display: "flex", alignItems: "center", gap: 8, flexWrap: "wrap" }}>
          {status.target
            ? <span className="mono small-text" style={{ wordBreak: "break-all" }}>{status.target}</span>
            : status.localTarget
              ? <span className="small-text">This machine (for SSH sessions here)</span>
              : <span className="small-text muted">No folder chosen yet</span>}
          <button className="button small" onClick={chooseFolder}>Choose folder…</button>
          {status.target && status.localTarget && (
            <button className="button small" onClick={useThisMachine}>Use this machine</button>
          )}
        </div>
        {!status.localTarget && !status.target && (
          <p className="muted small-text" style={{ marginTop: 6 }}>
            Choose the folder another machine reads. For WSL, that's{" "}
            <span className="mono">{"\\\\wsl$\\Ubuntu\\home\\you\\.local\\share\\Keylo"}</span>. For a container, pick
            a folder you mount into it.
          </p>
        )}
        {status.target && (
          <p className="muted small-text" style={{ marginTop: 6 }}>
            On that machine, Keylo reads it from <span className="mono">~/.local/share/Keylo</span>, or from the folder
            in <span className="mono">KEYLO_HOME</span>. Give it the passphrase with{" "}
            <span className="mono">KEYLO_PASSPHRASE_FILE</span> or at the prompt.
          </p>
        )}
      </div>

      {entries.length === 0 && status.folders.length === 0 ? (
        <p className="muted empty-inline">No secrets are chosen for headless access yet.</p>
      ) : (
        <ul className="key-list">
          {status.folders.map((f) => (
            <li key={f.name} className="key-row">
              <Folder size={18} />
              <div className="key-text">
                <strong>{f.name}</strong>
                <span className="muted small-text">
                  {f.count === 0 ? "No secrets in it yet" : `${f.count} secret${f.count === 1 ? "" : "s"}`}, including any added later
                </span>
              </div>
              <label className="muted small-text" style={{ display: "inline-flex", alignItems: "center", gap: 6 }}
                title="Publish changed and new secrets in this folder automatically.">
                <input type="checkbox" checked={f.keepInSync} onChange={(ev) => setSync(f.name, ev.target.checked)} />
                Keep in sync
              </label>
              <button className="icon-button danger" onClick={() => remove(f.name)} aria-label={`Remove ${f.name}`}
                title="Remove this folder (the next publish drops its secrets from the headless vault)">
                <Trash2 size={16} />
              </button>
            </li>
          ))}
          {entries.map((e) => {
            const secret = secrets.find((s) => s.name.toLowerCase() === e.name.toLowerCase());
            return (
              <li key={e.name} className="key-row">
                {secret ? <SecretIcon secret={secret} size={22} /> : <KeyRound size={18} />}
                <div className="key-text">
                  <strong>{e.name}</strong>
                  <span className="muted">
                    <StateChip state={e.state} live={status.live} />
                    {e.folder && <span className="small-text"> · in {e.folder}</span>}
                  </span>
                </div>
                {e.folder ? (
                  <span className="muted small-text" title="Set on its folder">{e.keepInSync ? "Kept in sync" : ""}</span>
                ) : (
                  <>
                    <label className="muted small-text" style={{ display: "inline-flex", alignItems: "center", gap: 6 }}
                      title="Publish this secret again automatically when it changes.">
                      <input type="checkbox" checked={e.keepInSync} onChange={(ev) => setSync(e.name, ev.target.checked)} />
                      Keep in sync
                    </label>
                    <button className="icon-button danger" onClick={() => remove(e.name)} aria-label={`Remove ${e.name}`}
                      title="Remove from headless access (the next publish drops it from the headless vault)">
                      <Trash2 size={16} />
                    </button>
                  </>
                )}
              </li>
            );
          })}
        </ul>
      )}

      {hasPublished && !status.live && (
        <p className="muted small-text" style={{ marginTop: 10 }}>Unlock Keylo to check whether any published secret has changed.</p>
      )}

      <div className="form-actions start" style={{ marginTop: 14 }}>
        <button className="button" onClick={() => setDialog("add")}><Plus size={16} /> Add…</button>
        <button className="button primary" disabled={!status.supported || publishable.length === 0}
          title={!status.supported ? "Choose the folder to publish to first." : publishable.length === 0 ? "Add a publishable secret first." : undefined}
          onClick={() => setDialog("publish")}>
          <UploadCloud size={16} /> Publish…
        </button>
      </div>

      {status.supported && entries.some((e) => e.keepInSync) && (
        <p className={`small-text ${status.armed ? "" : "muted"}`} style={{ marginTop: 10, display: "inline-flex", alignItems: "center", gap: 6 }}>
          <RefreshCw size={13} />
          {status.armed
            ? "Auto-sync is on: kept-in-sync secrets re-publish automatically while Keylo stays unlocked this session."
            : "Kept-in-sync secrets re-publish automatically after you publish — until Keylo locks or quits. Publish to arm it."}
        </p>
      )}

      {dialog === "add" && (
        <AddDialog secrets={secrets} chosen={entries} chosenFolders={status.folders.map((f) => f.name)} run={run} onClose={() => setDialog(null)} onAdded={(n) => {
          setDialog(null);
          toast(`Added ${n} to headless access.`);
          load();
        }} />
      )}
      {dialog === "publish" && (
        <PublishDialog creating={!status.exists} count={publishable.length} verifierName={verifierName}
          onClose={() => setDialog(null)} onDone={(r) => {
            setDialog(null);
            const parts = [`Published ${r.written} secret${r.written === 1 ? "" : "s"}`];
            if (r.removed) parts.push(`removed ${r.removed} stale`);
            if (r.skippedMissing.length) parts.push(`skipped ${r.skippedMissing.length} missing`);
            if (r.skippedFileBacked.length) parts.push(`skipped ${r.skippedFileBacked.length} file-backed`);
            toast(parts.join(", ") + ".");
            load();
          }} />
      )}
    </section>
  );
}

function AddDialog({ secrets, chosen, chosenFolders, run, onClose, onAdded }: {
  secrets: Secret[];
  chosen: HeadlessEntry[];
  chosenFolders: string[];
  run: Run;
  onClose: () => void;
  onAdded: (count: number) => void;
}) {
  const [query, setQuery] = useState("");
  const [picked, setPicked] = useState<string[]>([]);
  const [keepInSync, setKeepInSync] = useState(false);
  const [busy, setBusy] = useState(false);

  const q = query.trim().toLowerCase();
  const already = new Set(chosen.map((e) => e.name.toLowerCase()));
  const available = secrets.filter((s) => !already.has(s.name.toLowerCase()));
  const shown = available.filter((s) => !q || s.name.toLowerCase().includes(q) || (s.category ?? "").toLowerCase().includes(q));

  // Every folder (and the folders above it) with how many secrets are under it. Chosen as "path/".
  const folders = useMemo(() => {
    const counts = new Map<string, number>();
    for (const s of secrets) {
      const parts = (s.category ?? "").split("/").filter(Boolean);
      for (let i = 1; i <= parts.length; i++) {
        const path = parts.slice(0, i).join("/");
        counts.set(path, (counts.get(path) ?? 0) + 1);
      }
    }
    const taken = new Set(chosenFolders.map((f) => f.toLowerCase()));
    return [...counts.entries()]
      .filter(([path]) => !taken.has(`${path}/`.toLowerCase()))
      .sort(([a], [b]) => a.localeCompare(b));
  }, [secrets, chosenFolders]);
  const shownFolders = folders.filter(([path]) => !q || path.toLowerCase().includes(q));
  const toggle = (name: string) => setPicked((p) => (p.includes(name) ? p.filter((x) => x !== name) : [...p, name]));

  const add = async () => {
    setBusy(true);
    const done = await run(async () => { await api.headlessAdd(picked, keepInSync); return true; });
    setBusy(false);
    if (done) onAdded(picked.length);
  };

  return (
    <Modal title="Add to headless access" onClose={onClose} wide
      footer={<>
        <button className="button" onClick={onClose}>Cancel</button>
        <button className="button primary" disabled={picked.length === 0 || busy} onClick={add}>
          {busy ? "Adding…" : `Add ${picked.length || ""}`.trim()}
        </button>
      </>}>
      <p className="muted small-text">
        Choose a folder to include every secret in it, now and later. File-backed or large values (certificates,
        big files) can't be published yet and are shown disabled.
      </p>
      <div className="pick-search">
        <Search size={14} className="muted" />
        <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Filter folders and secrets" aria-label="Filter folders and secrets" spellCheck={false} />
      </div>
      <ul className="pick-list scroll">
        {shownFolders.map(([path, count]) => {
          const name = `${path}/`;
          const on = picked.includes(name);
          return (
            <li key={name}>
              <label className={`pick-row${on ? " on" : ""}`}>
                <input type="checkbox" checked={on} onChange={() => toggle(name)} />
                <Folder size={18} />
                <span className="pick-name">{path}</span>
                <small className="muted">folder · {count} secret{count === 1 ? "" : "s"}</small>
              </label>
            </li>
          );
        })}
        {shown.map((s) => {
          const on = picked.includes(s.name);
          return (
            <li key={s.name}>
              <label className={`pick-row${on ? " on" : ""}`} title={s.fileBacked ? "File-backed — can't be published yet" : undefined}>
                <input type="checkbox" checked={on} disabled={s.fileBacked} onChange={() => toggle(s.name)} />
                <SecretIcon secret={s} size={22} />
                <span className="pick-name">{s.name}</span>
                {s.fileBacked ? <small className="muted">file-backed</small> : s.category && <small className="muted">{s.category}</small>}
              </label>
            </li>
          );
        })}
        {shown.length === 0 && shownFolders.length === 0 && <li className="muted small-text pick-empty">{available.length === 0 ? "Every secret is already chosen." : "Nothing matches."}</li>}
      </ul>
      <label className="muted small-text" style={{ display: "inline-flex", alignItems: "center", gap: 6, marginTop: 10 }}>
        <input type="checkbox" checked={keepInSync} onChange={(e) => setKeepInSync(e.target.checked)} />
        Keep these in sync (publish changes, and new secrets in a folder, automatically)
      </label>
    </Modal>
  );
}

function PublishDialog({ creating, count, verifierName, onClose, onDone }: {
  creating: boolean;
  count: number;
  verifierName: string;
  onClose: () => void;
  onDone: (r: { written: number; removed: number; skippedMissing: string[]; skippedFileBacked: string[] }) => void;
}) {
  const [pass, setPass] = useState("");
  const [confirm, setConfirm] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const mismatch = creating && confirm.length > 0 && pass !== confirm;
  const ready = pass.length > 0 && (!creating || pass === confirm);

  const go = async () => {
    setBusy(true);
    setError(null);
    try {
      onDone(await api.headlessPublish(pass));
    } catch (e) {
      setError(message(e));
      setBusy(false);
    }
  };

  return (
    <Modal title={creating ? "Create the headless vault" : "Publish to the headless vault"} onClose={onClose}
      footer={<>
        <button className="button" onClick={onClose}>Cancel</button>
        <button className="button primary" disabled={!ready || busy} onClick={go}>{busy ? "Publishing…" : "Publish"}</button>
      </>}>
      <form className="form" onSubmit={(e) => { e.preventDefault(); if (ready && !busy) go(); }}>
        <p className="muted">
          Publishing writes {count} secret{count === 1 ? "" : "s"} into{" "}
          <span className="mono">headless-vault.json</span>, encrypted under the passphrase below. Whatever uses it (SSH, WSL, a container, CI) enters this
          same passphrase (in <span className="mono">KEYLO_PASSPHRASE_FILE</span>, <span className="mono">KEYLO_PASSPHRASE</span> or at the prompt) to use them. Keylo asks for{" "}
          {verifierName} first to read the values.
        </p>
        <label className="form-row">
          <span>{creating ? "New headless passphrase" : "Headless vault passphrase"}</span>
          <input type="password" value={pass} onChange={(e) => setPass(e.target.value)} autoFocus autoComplete="off"
            aria-label="Headless vault passphrase" />
        </label>
        {creating && (
          <label className="form-row">
            <span>Confirm passphrase</span>
            <input type="password" value={confirm} onChange={(e) => setConfirm(e.target.value)} autoComplete="off"
              aria-label="Confirm passphrase" />
          </label>
        )}
        {mismatch && <p className="update-notice-error">The passphrases don't match.</p>}
        {error && <p className="update-notice-error">{error}</p>}
        <p className="muted small-text">
          Keep this passphrase where the headless session can reach it — it's separate from your {verifierName} and your master
          passphrase, and it alone opens the headless vault.
        </p>
      </form>
    </Modal>
  );
}
