import { useCallback, useEffect, useMemo, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { AlertTriangle, CheckCircle2, Check, Copy, Folder, KeyRound, Monitor, Plus, RefreshCw, Search, Server, TerminalSquare, Trash2, UploadCloud, Upload } from "lucide-react";
import { api, message, type HeadlessEntry, type HeadlessPublishResult, type HeadlessSsh, type HeadlessState, type HeadlessStatus, type Secret } from "../api";
import type { Run } from "../App";
import { Modal, SecretIcon, useToast } from "./ui";
import Loading from "./Loading";

type Tone = "ok" | "warn" | "bad" | "idle";

const STATE: Record<HeadlessState, { label: string; tone: Tone }> = {
  pending: { label: "Not published", tone: "idle" },
  inSync: { label: "Published", tone: "ok" },
  drifted: { label: "Changed", tone: "warn" },
  missing: { label: "Deleted", tone: "bad" },
  unknown: { label: "Published", tone: "ok" },
};

const STATE_HINT: Partial<Record<HeadlessState, string>> = {
  drifted: "Changed since it was published. Publish again to update it.",
  missing: "No longer in your vault. The next publish removes it.",
  unknown: "Unlock Keylo to check whether it changed.",
};

function StateChip({ state }: { state: HeadlessState }) {
  const { label, tone } = STATE[state];
  return <span className={`hl-state ${tone}`} title={STATE_HINT[state]}>{label}</span>;
}

type Where = "machine" | "folder" | "server";

/**
 * Settings → Headless access: publish a few chosen secrets into a passphrase-locked vault file for a
 * machine without your keychain: this one over SSH, a folder (WSL, a container), or a server over SSH.
 */
export default function HeadlessSection({ run, secrets, verifierName }: { run: Run; secrets: Secret[]; verifierName: string }) {
  const toast = useToast();
  const [status, setStatus] = useState<HeadlessStatus | null | undefined>(undefined);
  const [dialog, setDialog] = useState<"add" | "publish" | null>(null);
  const [where, setWhere] = useState<Where | null>(null);

  const load = useCallback(() => {
    api.headlessStatus().then(setStatus).catch(() => setStatus(null));
  }, []);
  useEffect(() => {
    load();
    const stopData = listen("keylo://data-changed", load);
    const stopSync = listen<number>("keylo://headless-synced", (e) => {
      const n = e.payload;
      toast(`Auto-sync published ${n} changed secret${n === 1 ? "" : "s"}.`);
      load();
    });
    return () => { stopData.then((f) => f()); stopSync.then((f) => f()); };
  }, [load, toast]);

  if (!status) return <Loading />;

  const saved: Where | null = status.ssh ? "server" : status.target ? "folder" : status.localTarget ? "machine" : null;
  const shown = where ?? saved;
  const entries = status.entries;
  const publishable = entries.filter((e) => e.state !== "missing");
  const changed = entries.filter((e) => e.state === "drifted").length;
  const pending = entries.filter((e) => e.state === "pending").length;
  const anySync = entries.some((e) => e.keepInSync) || status.folders.some((f) => f.keepInSync);

  const remove = async (name: string) => {
    if (await run(() => api.headlessRemove(name)) !== undefined) {
      toast(`Removed ${name}.`);
      load();
    }
  };
  const setSync = async (name: string, keep: boolean) => {
    if (await run(() => api.headlessSetSync(name, keep)) !== undefined) load();
  };
  const chooseFolder = async () => {
    const folder = await run(() => api.headlessPickFolder());
    if (folder && await run(() => api.headlessSetTarget(folder)) !== undefined) { setWhere(null); load(); }
  };
  const pick = async (w: Where) => {
    setWhere(w);
    if (w === "machine" && saved !== "machine" && await run(() => api.headlessSetTarget(null)) !== undefined) { setWhere(null); load(); }
    if (w === "folder" && saved !== "folder") chooseFolder();
  };

  const place = status.ssh ? status.ssh.host : status.target ? "the folder" : saved === "machine" ? "this machine" : null;
  const publishNow = () => setDialog("publish");
  const canPublish = status.supported && publishable.length > 0;
  let tone = "idle";
  let headline = "Choose where to publish, then what";
  let detail: React.ReactNode = "Keylo writes a separate vault file there, locked with a passphrase, holding only the secrets you pick.";
  if (saved && publishable.length === 0) {
    headline = "Add the secrets it needs";
    detail = `They'll be published to ${place}.`;
  } else if (saved && !status.exists) {
    tone = "new";
    headline = `Ready to publish ${publishable.length} secret${publishable.length === 1 ? "" : "s"}`;
    detail = `Nothing is on ${place} yet. Publishing sets its passphrase.`;
  } else if (saved && (changed || pending)) {
    tone = "warnish";
    headline = [changed && `${changed} changed`, pending && `${pending} not published`].filter(Boolean).join(", ");
    detail = `Publish again to update ${place}.`;
  } else if (saved) {
    tone = "ok";
    headline = "Up to date";
    detail = `${publishable.length} secret${publishable.length === 1 ? "" : "s"} on ${place}.${anySync ? (status.armed ? " Changes publish on their own until Keylo locks." : " Publish once to turn on auto-sync for this session.") : ""}`;
  }

  return (
    <>
      <section className="card hl">
        <div className="card-header">
          <div>
            <h2 className="critical-title neutral"><TerminalSquare size={18} aria-hidden /> Headless access</h2>
            <p className="muted">
              <b>Headless</b> means somewhere with no screen to sign in on: a server, a container, WSL, or an SSH session into a
              computer. Windows Hello and your keychain don't work there, so Keylo copies just the secrets you pick into a separate
              vault file that opens with a passphrase.
            </p>
          </div>
          {anySync && (
            <span className={`hl-pill ${status.armed ? "on" : ""}`}
              title={status.armed ? "Changes publish on their own until Keylo locks or quits." : "Publish once to turn on auto-sync for this session."}>
              <RefreshCw size={13} /> {status.armed ? "Auto-sync on" : "Auto-sync off"}
            </span>
          )}
        </div>
        <div className={`update-panel ${tone}`} role="status">
          <span className="update-panel-icon">
            {tone === "ok" ? <CheckCircle2 size={22} aria-hidden /> : tone === "warnish" ? <AlertTriangle size={22} aria-hidden /> : <UploadCloud size={22} aria-hidden />}
          </span>
          <div className="update-panel-text">
            <strong>{headline}</strong>
            <span className="muted small-text">{detail}</span>
          </div>
          <div className="update-panel-actions">
            <button className={`button${tone === "ok" ? "" : " primary"}`} disabled={!canPublish} onClick={publishNow}
              title={!status.supported ? "Choose where to publish first." : publishable.length === 0 ? "Add a secret first." : undefined}>
              <UploadCloud size={15} /> {tone === "ok" ? "Publish again" : "Publish"}
            </button>
          </div>
        </div>
      </section>

      <section className="card hl">
        <h2 className="hl-card-title"><span className="hl-num">1</span> Where it goes</h2>
        <div className="hl-where" role="radiogroup" aria-label="Publish to">
          {status.localTarget && (
            <WhereTile icon={<Monitor size={20} />} title="This machine" sub="SSH sessions into it" on={shown === "machine"} onClick={() => pick("machine")} />
          )}
          <WhereTile icon={<Folder size={20} />} title="A folder" sub="WSL or a container" on={shown === "folder"} onClick={() => pick("folder")} />
          <WhereTile icon={<Server size={20} />} title="A server" sub="Sent over SSH" on={shown === "server"} onClick={() => pick("server")} />
        </div>
        {shown === "folder" && (
          <div className="about-folder">
            <Folder size={16} aria-hidden />
            {status.target
              ? <code className="about-folder-path">{status.target}</code>
              : <span className="muted small-text about-folder-path">For WSL, pick <span className="mono">{"\\\\wsl$\\Ubuntu\\home\\you\\.local\\share\\Keylo"}</span></span>}
            <button className="button small" onClick={chooseFolder}>{status.target ? "Change…" : "Choose folder…"}</button>
          </div>
        )}
        {shown === "server" && (
          <ServerForm saved={status.ssh} onSaved={() => { setWhere(null); toast("Connected. Publishing now goes to that server."); load(); }} />
        )}
      </section>

      <section className="card hl">
        <div className="card-header">
          <h2 className="hl-card-title"><span className="hl-num">2</span> What it gets
            {entries.length > 0 && <span className="muted hl-count">{entries.length} secret{entries.length === 1 ? "" : "s"}</span>}
          </h2>
          <button className="button small" onClick={() => setDialog("add")}><Plus size={15} /> Add</button>
        </div>
        {entries.length === 0 && status.folders.length === 0 ? (
          <button className="hl-empty" onClick={() => setDialog("add")}>
            <Plus size={18} /> Add the secrets or folders it needs
          </button>
        ) : (
          <ul className="hl-list">
            {status.folders.map((f) => (
              <li key={f.name} className="hl-row">
                <span className="hl-icon"><Folder size={17} /></span>
                <div className="hl-name">
                  <strong>{f.name}</strong>
                  <span className="muted small-text">{f.count} secret{f.count === 1 ? "" : "s"}, and any added later</span>
                </div>
                <span />
                <SyncToggle on={f.keepInSync} onChange={(v) => setSync(f.name, v)} />
                <button className="icon-button danger" onClick={() => remove(f.name)} aria-label={`Remove ${f.name}`} title="Remove">
                  <Trash2 size={16} />
                </button>
              </li>
            ))}
            {entries.map((e) => {
              const secret = secrets.find((s) => s.name.toLowerCase() === e.name.toLowerCase());
              return (
                <li key={e.name} className="hl-row">
                  <span className="hl-icon">{secret ? <SecretIcon secret={secret} size={22} /> : <KeyRound size={17} />}</span>
                  <div className="hl-name">
                    <strong>{e.name}</strong>
                    {e.folder && <span className="muted small-text">in {e.folder}</span>}
                  </div>
                  <StateChip state={e.state} />
                  {e.folder ? <span className="hl-sync-slot" /> : <SyncToggle on={e.keepInSync} onChange={(v) => setSync(e.name, v)} />}
                  {e.folder ? <span className="hl-trash-slot" /> : (
                    <button className="icon-button danger" onClick={() => remove(e.name)} aria-label={`Remove ${e.name}`} title="Remove">
                      <Trash2 size={16} />
                    </button>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </section>

      {saved && (
        <HowToUse where={saved} target={status.target} ssh={status.ssh} example={publishable[0]?.name ?? null} />
      )}

      {dialog === "add" && (
        <AddDialog secrets={secrets} chosen={entries} chosenFolders={status.folders.map((f) => f.name)} run={run} onClose={() => setDialog(null)} onAdded={(n) => {
          setDialog(null);
          toast(`Added ${n}.`);
          load();
        }} />
      )}
      {dialog === "publish" && (
        <PublishDialog creating={!status.exists} count={publishable.length} verifierName={verifierName}
          place={place ?? "this machine"}
          onClose={() => setDialog(null)} onDone={(r) => {
            setDialog(null);
            const parts = [`Published ${r.written} secret${r.written === 1 ? "" : "s"}`];
            if (r.removed) parts.push(`removed ${r.removed}`);
            const skipped = r.skippedMissing.length;
            if (skipped) parts.push(`skipped ${skipped}`);
            toast(parts.join(", ") + "." + (r.weak ? " Its passphrase is weak: publish again and set a new one." : ""), !!r.weak);
            load();
          }} />
      )}
    </>
  );
}

/** A shell command with a copy button. */
function Cmd({ children }: { children: string }) {
  const toast = useToast();
  return (
    <div className="hl-cmd">
      <pre>{children}</pre>
      <button className="icon-button small" aria-label="Copy" title="Copy"
        onClick={async () => { await navigator.clipboard.writeText(children); toast("Copied."); }}><Copy size={14} /></button>
    </div>
  );
}

/** How to use the published vault where it went: numbered steps with commands to copy. */
function HowToUse({ where, target, ssh, example }: { where: Where; target: string | null; ssh: HeadlessSsh | null; example: string | null }) {
  const name = example ?? "db-password";
  const envName = name.split("/").pop()!.replace(/[^A-Za-z0-9]+/g, "_").replace(/^_+|_+$/g, "").toUpperCase() || "SECRET";
  const run = `keylo run --env ${envName}=${name.includes(" ") ? `"${name}"` : name} -- ./your-command`;
  const isWsl = !!target && /^\\\\(wsl\$|wsl\.localhost)\\/i.test(target);
  const defaultDir = "~/.local/share/Keylo";
  const customDir = ssh && ssh.dir && ssh.dir !== defaultDir ? ssh.dir : null;

  let title: string;
  let steps: { title: string; text?: React.ReactNode; cmd?: string }[];
  if (where === "machine") {
    title = "Use it in an SSH session";
    steps = [
      { title: "Connect to this computer over SSH", text: "Keylo notices it's an SSH session and opens the headless vault instead. The desktop keeps using its own vault." },
      { title: "Use a secret", text: "Keylo asks for the headless vault's passphrase.", cmd: run },
    ];
  } else if (where === "server") {
    title = `Use it on ${ssh?.host ?? "the server"}`;
    steps = [
      { title: "Install Keylo there", text: <>The Linux package gives the server the <code>keylo</code> command. It doesn't need the app.</> },
      ...(customDir ? [{ title: "Point Keylo at the folder", text: "You published to a folder other than the usual one.", cmd: `export KEYLO_HOME=${customDir}` }] : []),
      { title: "Give it the passphrase in a file", text: "This reads it without showing it or saving it in shell history, into a file only you can read.", cmd: "(umask 077; read -rsp 'Passphrase: ' P; printf '%s' \"$P\" > ~/.keylo-pass)\nexport KEYLO_PASSPHRASE_FILE=~/.keylo-pass" },
      { title: "Use a secret", cmd: run },
    ];
  } else if (isWsl) {
    title = "Use it in WSL";
    steps = [
      { title: "Install Keylo in WSL", text: <>The Linux package gives WSL the <code>keylo</code> command. It finds the published file on its own.</> },
      { title: "Use a secret", text: "Keylo asks for the headless vault's passphrase.", cmd: run },
    ];
  } else {
    title = "Use it in a container";
    steps = [
      { title: "Install Keylo in the image", text: <>The Linux package gives the container the <code>keylo</code> command.</> },
      { title: "Mount the folder and pass the passphrase as a file", text: <>A file doesn't show up in <code>docker inspect</code>. In compose.yaml:</>,
        cmd: `volumes:\n  - ${target ?? "./keylo"}:/keylo:ro\nenvironment:\n  KEYLO_HOME: /keylo\n  KEYLO_PASSPHRASE_FILE: /run/secrets/keylo_passphrase\nsecrets:\n  - keylo_passphrase` },
      { title: "Use a secret", cmd: run },
    ];
  }

  return (
    <section className="card hl">
      <h2 className="hl-card-title"><span className="hl-num">3</span> {title}</h2>
      <ol className="hl-steps">
        {steps.map((s, i) => (
          <li key={i}>
            <span className="hl-step-num">{i + 1}</span>
            <div className="hl-step-body">
              <strong>{s.title}</strong>
              {s.text && <p className="muted small-text">{s.text}</p>}
              {s.cmd && <Cmd>{s.cmd}</Cmd>}
            </div>
          </li>
        ))}
      </ol>
      <p className="muted small-text hl-steps-foot">
        The file holds a copy: changes made there are replaced by your next publish. <button className="linklike" onClick={() => api.openDocs().catch(() => {})}>More in the docs</button>
      </p>
    </section>
  );
}

function WhereTile({ icon, title, sub, on, onClick }: { icon: React.ReactNode; title: string; sub: string; on: boolean; onClick: () => void }) {
  return (
    <button type="button" role="radio" aria-checked={on} className={`hl-tile${on ? " on" : ""}`} onClick={onClick}>
      <span className="hl-tile-icon">{icon}</span>
      <span className="hl-tile-text"><strong>{title}</strong><small>{sub}</small></span>
      {on && <Check size={16} className="hl-tile-check" />}
    </button>
  );
}

function SyncToggle({ on, onChange }: { on: boolean; onChange: (v: boolean) => void }) {
  return (
    <button type="button" className={`hl-sync${on ? " on" : ""}`} aria-pressed={on} onClick={() => onChange(!on)}
      title={on ? "Kept in sync: changes publish on their own. Click to stop." : "Click to publish changes on their own."}>
      <RefreshCw size={13} /> {on ? "Synced" : "Sync"}
    </button>
  );
}

/** The server to publish to over SSH, checked before it's saved. */
function ServerForm({ saved, onSaved }: { saved: HeadlessSsh | null; onSaved: () => void }) {
  const [host, setHost] = useState(saved?.host ?? "");
  const [port, setPort] = useState(saved?.port ? String(saved.port) : "");
  const [dir, setDir] = useState(saved?.dir ?? "");
  const [check, setCheck] = useState<{ state: "idle" | "busy" | "ok" | "bad"; text?: string }>({ state: "idle" });
  const [editing, setEditing] = useState(!saved);

  const portNum = port.trim() ? Number(port) : null;
  const portBad = portNum !== null && !(Number.isInteger(portNum) && portNum >= 1 && portNum <= 65535);
  const ready = host.trim().length > 0 && !portBad && check.state !== "busy";

  const test = async () => {
    setCheck({ state: "busy" });
    try {
      await api.headlessTestSsh(host, portNum, dir);
      setCheck({ state: "ok", text: "Connected" });
    } catch (e) {
      setCheck({ state: "bad", text: message(e) });
    }
  };
  const save = async () => {
    setCheck({ state: "busy" });
    try {
      await api.headlessSetSsh(host, portNum, dir);
      setCheck({ state: "idle" });
      setEditing(false);
      onSaved();
    } catch (e) {
      setCheck({ state: "bad", text: message(e) });
    }
  };

  if (saved && !editing) {
    return (
      <div className="hl-detail">
        <span className="mono hl-path">{saved.host}{saved.port ? `:${saved.port}` : ""} <span className="muted">→ {saved.dir}</span></span>
        <button className="button small" onClick={test}>{check.state === "busy" ? "Checking…" : "Test"}</button>
        <button className="button small" onClick={() => setEditing(true)}>Change…</button>
        {check.state === "ok" && <span className="hl-state ok"><Check size={12} /> Connected</span>}
        {check.state === "bad" && <p className="hl-error">{check.text}</p>}
      </div>
    );
  }
  return (
    <form className="hl-server" onSubmit={(e) => { e.preventDefault(); if (ready) save(); }}>
      <label className="hl-field grow">
        <span>Server</span>
        <input value={host} onChange={(e) => { setHost(e.target.value); setCheck({ state: "idle" }); }} placeholder="you@server or an SSH alias"
          spellCheck={false} autoCapitalize="off" autoFocus={!saved} />
      </label>
      <label className="hl-field port">
        <span>Port</span>
        <input value={port} onChange={(e) => { setPort(e.target.value); setCheck({ state: "idle" }); }} placeholder="22" inputMode="numeric" />
      </label>
      <label className="hl-field grow">
        <span>Folder there</span>
        <input value={dir} onChange={(e) => { setDir(e.target.value); setCheck({ state: "idle" }); }} placeholder="~/.local/share/Keylo" spellCheck={false} />
      </label>
      <div className="hl-server-actions">
        <button type="button" className="button small" disabled={!ready} onClick={test}>{check.state === "busy" ? "Checking…" : "Test"}</button>
        <button type="submit" className="button small primary" disabled={!ready}>Connect</button>
        {saved && <button type="button" className="button small" onClick={() => { setEditing(false); setCheck({ state: "idle" }); }}>Cancel</button>}
        {check.state === "ok" && <span className="hl-state ok"><Check size={12} /> Connected</span>}
      </div>
      {portBad && <p className="hl-error">The port is a number from 1 to 65535.</p>}
      {check.state === "bad" && <p className="hl-error">{check.text}</p>}
      <p className="hl-hint">Uses your SSH keys and config. Keylo never asks for a server password.</p>
    </form>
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
    <Modal icon={TerminalSquare} title="Add to headless access" onClose={onClose} wide
      footer={<>
        <button className="button" onClick={onClose}>Cancel</button>
        <button className="button primary" disabled={picked.length === 0 || busy} onClick={add}>
          {busy ? "Adding…" : `Add ${picked.length || ""}`.trim()}
        </button>
      </>}>
      <p className="muted small-text">
        Choose a folder to include every secret in it, now and later. App-only secrets, and files or large values
        (certificates, big files), can't be published and are shown disabled.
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
              <label className={`pick-row${on ? " on" : ""}`} title={s.appOnly ? "Set to Keylo app only: it can't be published" : undefined}>
                <input type="checkbox" checked={on} disabled={!!s.appOnly} onChange={() => toggle(s.name)} />
                <SecretIcon secret={s} size={22} />
                <span className="pick-name">{s.name}</span>
                {s.appOnly ? <small className="muted">app only</small> : s.category && <small className="muted">{s.category}</small>}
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

function PublishDialog({ creating: first, count, place, verifierName, onClose, onDone }: {
  creating: boolean;
  count: number;
  place: string;
  verifierName: string;
  onClose: () => void;
  onDone: (r: HeadlessPublishResult) => void;
}) {
  // A new passphrase makes a new file, so it's set (and repeated) like the first one.
  const [replace, setReplace] = useState(false);
  const creating = first || replace;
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
      onDone(await api.headlessPublish(pass, replace));
    } catch (e) {
      setError(message(e));
      setBusy(false);
    }
  };

  return (
    <Modal icon={Upload} title={`Publish ${count} secret${count === 1 ? "" : "s"} to ${place}`} onClose={onClose}
      footer={<>
        <button className="button" onClick={onClose}>Cancel</button>
        <button className="button primary" disabled={!ready || busy} onClick={go}>{busy ? "Publishing…" : "Publish"}</button>
      </>}>
      <form className="form" onSubmit={(e) => { e.preventDefault(); if (ready && !busy) go(); }}>
        <label className="form-row">
          <span>{replace ? "New passphrase" : creating ? "Set a passphrase for it" : "Its passphrase"}</span>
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
        {!first && (
          <label className="muted small-text" style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
            <input type="checkbox" checked={replace} onChange={(e) => { setReplace(e.target.checked); setPass(""); setConfirm(""); setError(null); }} />
            Set a new passphrase
          </label>
        )}
        {mismatch && <p className="update-notice-error">The passphrases don't match.</p>}
        {error && <p className="update-notice-error">{error}</p>}
        <p className="muted small-text">
          {replace ? "Give the new one to whatever reads this vault. Old copies of the file still open with the old passphrase." : creating ? "Only this passphrase opens the file, so keep it where the other machine can use it. Use a few words, at least 10 characters." : "The one set when it was first published."}{" "}
          Keylo asks for {verifierName} next.
        </p>
      </form>
    </Modal>
  );
}
