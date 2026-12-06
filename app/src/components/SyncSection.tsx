import { useCallback, useEffect, useMemo, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { AlertTriangle, CheckCircle2, Clock, Copy, FolderOpen, FolderSync, GitMerge, Laptop, LockKeyhole, LogOut, MonitorSmartphone, Plus, QrCode, RefreshCw, RotateCcw, Smartphone, Trash2, XCircle } from "lucide-react";
import qrcode from "qrcode-generator";
import { api, message, timeAgo, type PendingDeletions, type SyncReport, type SyncStatus } from "../api";
import type { Run } from "../App";
import { Modal, useToast } from "./ui";

export function reportText(r: SyncReport): string {
  const parts = [r.received === 0 ? "nothing new from other devices" : `${r.received} change${r.received === 1 ? "" : "s"} received`];
  if (r.sent) parts.push(`${r.sent} change${r.sent === 1 ? "" : "s"} sent`);
  if (r.deletedEverywhere) parts.push(`${r.deletedEverywhere} secret${r.deletedEverywhere === 1 ? "" : "s"} deleted on every device`);
  if (r.conflicts.length) parts.push(`${r.conflicts.length} conflict cop${r.conflicts.length === 1 ? "y" : "ies"} kept`);
  if (r.errors.length) parts.push(`${r.errors.length} couldn't be applied`);
  const s = parts.join(", ");
  return s[0].toUpperCase() + s.slice(1) + ".";
}

/** "N secrets deleted on this device aren't synced": a sync held back by the mass-deletion guard. */
export function pendingText(n: number): string {
  return `${n} secret${n === 1 ? "" : "s"} deleted on this device ${n === 1 ? "isn't" : "aren't"} synced`;
}

/**
 * Settings → Sync: keep secrets in step across your own devices through a folder they share
 * (OneDrive, iCloud Drive, Dropbox, Syncthing…). Keylo writes only encrypted files there.
 */
export default function SyncSection({ run, verifierName }: { run: Run; verifierName: string }) {
  const toast = useToast();
  const [status, setStatus] = useState<SyncStatus | null | undefined>(undefined);
  const [dialog, setDialog] = useState<"create" | "join" | "code" | "leave" | "delete" | "restore" | null>(null);
  const [syncing, setSyncing] = useState(false);
  // Show the loader only if reading the folder takes long enough to notice, so a quick answer doesn't flash.
  const [slow, setSlow] = useState(false);
  useEffect(() => { const t = setTimeout(() => setSlow(true), 150); return () => clearTimeout(t); }, []);

  const load = useCallback(() => {
    api.syncStatus().then(setStatus).catch(() => setStatus(null));
  }, []);
  useEffect(() => {
    load();
    const stop = listen("keylo://synced", load);
    return () => { stop.then((f) => f()); };
  }, [load]);

  const syncNow = async () => {
    setSyncing(true);
    const r = await run(() => api.syncNow());
    setSyncing(false);
    if (r) toast(reportText(r));
    load();
  };

  const forget = async (id: string, name: string) => {
    if (await run(() => api.syncForget(id)) !== undefined) {
      toast(`Removed '${name}' from the sync folder.`);
      load();
    }
  };

  if (status === undefined) {
    if (!slow) return null;
    return (
      <section className="card sync-loading" role="status" aria-live="polite">
        <h2 className="critical-title neutral"><FolderSync size={18} aria-hidden /> Sync</h2>
        <div className="update-panel">
          <span className="update-panel-icon"><RefreshCw size={22} className="spin" aria-hidden /></span>
          <div className="update-panel-text">
            <strong>Reading the sync folder…</strong>
            <span className="muted small-text">Keylo opens each device's encrypted file to see who's syncing. A cloud folder may need to download them first.</span>
          </div>
        </div>
        <div className="skeleton-row" /><div className="skeleton-row short" />
      </section>
    );
  }

  if (status === null) {
    return (
      <>
        <section className="card">
          <h2 className="critical-title neutral"><FolderSync size={18} aria-hidden /> Sync</h2>
          <p className="muted">
            Keep your secrets the same on all your computers and your phone. Keylo syncs through a folder they already share,
            and writes only encrypted files there.
          </p>
          <div className="action-tiles">
            <button className="action-tile primary" onClick={() => setDialog("create")}>
              <span className="action-tile-icon"><FolderSync size={22} aria-hidden /></span>
              <strong>Start syncing</strong>
              <small>This is your first device. Pick a shared folder and Keylo sets it up.</small>
            </button>
            <button className="action-tile" onClick={() => setDialog("join")}>
              <span className="action-tile-icon"><Laptop size={22} aria-hidden /></span>
              <strong>Join another device</strong>
              <small>Another device already syncs. You'll need the code from it.</small>
            </button>
          </div>
          <div className="source-chips" aria-label="Works with">
            {["OneDrive", "iCloud Drive", "Google Drive", "Dropbox", "Syncthing"].map((s) => (
              <span key={s} className="source-chip"><CheckCircle2 size={12} aria-hidden /> {s}</span>
            ))}
          </div>
        </section>
        <HowSyncWorks />
        {(dialog === "create" || dialog === "join") && (
          <SetUpDialog mode={dialog} run={run} onClose={() => setDialog(null)} onDone={(r) => {
            setDialog(null);
            toast(reportText(r));
            load();
          }} />
        )}
      </>
    );
  }

  const others = status.devices.filter((d) => !d.thisDevice);
  const me = status.devices.find((d) => d.thisDevice);
  const pending = status.last && !status.last.ok ? status.last.pendingDeletions ?? null : null;
  const failed = !!status.problem || (!!status.last && !status.last.ok && !pending);
  const tone = pending ? "warn" : failed ? "bad" : status.last ? "ok" : "warn";
  const headline = pending
    ? pendingText(pending)
    : status.problem
      ? "Keylo can't read the sync folder"
      : status.last
        ? (status.last.ok ? `Synced ${timeAgo(status.last.at)}` : `Last sync failed ${timeAgo(status.last.at)}`)
        : "Not synced yet";
  const detail = status.problem ?? (pending
    ? "Sync is holding back so they aren't deleted on your other devices too."
    : status.last?.summary ?? "The first sync runs in a few seconds.");
  return (
    <>
      <section className="card">
        <div className="card-header">
          <h2 className="critical-title neutral"><FolderSync size={18} aria-hidden /> Sync</h2>
          <span className="posture-chip strong">On</span>
        </div>
        <div className={`update-panel ${tone === "ok" ? "ok" : tone === "bad" ? "bad" : "warnish"}`} role="status" aria-live="polite">
          <span className="update-panel-icon">
            {syncing ? <RefreshCw size={22} className="spin" aria-hidden />
              : tone === "ok" ? <CheckCircle2 size={22} aria-hidden />
              : tone === "bad" ? <XCircle size={22} aria-hidden /> : <AlertTriangle size={22} aria-hidden />}
          </span>
          <div className="update-panel-text">
            <strong>{syncing ? "Syncing…" : headline}</strong>
            <span className="muted small-text">{detail}</span>
          </div>
          <div className="update-panel-actions">
            {pending ? (
              <>
                <button className="button" onClick={() => setDialog("restore")}><RotateCcw size={15} /> Restore them</button>
                <button className="button" onClick={() => setDialog("delete")}><Trash2 size={15} /> Review…</button>
              </>
            ) : (
              <button className="button primary" onClick={syncNow} disabled={syncing}><RefreshCw size={15} /> Sync now</button>
            )}
          </div>
        </div>
        <div className="about-folder">
          <FolderOpen size={16} aria-hidden />
          <span className="muted small-text">Folder</span>
          <code className="about-folder-path">{status.folder}</code>
          <button className="icon-button small" title="Copy" aria-label="Copy the sync folder path"
            onClick={async () => { await navigator.clipboard.writeText(status.folder); toast("Path copied."); }}><Copy size={14} /></button>
        </div>
        {!phoneReachable(status.folder) && (
          <p className="muted small-text sync-phone-hint"><Smartphone size={13} aria-hidden /> Keylo on your phone can't reach this folder. Phones sync through Google Drive or iCloud Drive.</p>
        )}
      </section>

      <section className="card">
        <div className="card-header">
          <div>
            <h2>Devices</h2>
            <p className="muted small-text">{status.devices.length} device{status.devices.length === 1 ? "" : "s"} share this vault.</p>
          </div>
          <button className="button primary" onClick={() => setDialog("code")}><Plus size={16} /> Add a device</button>
        </div>
        <div className="device-cards">
          <article className="device-card current">
            <span className="device-icon">{deviceIcon(me?.platform)}</span>
            <div className="device-text">
              <strong>{status.deviceName}</strong>
              <span className="muted small-text">{me?.platform ? `${me.platform} · ` : ""}this device</span>
            </div>
            <span className="chip">You're here</span>
          </article>
          {others.map((d) => (
            <article key={d.id} className="device-card">
              <span className="device-icon">{deviceIcon(d.platform)}</span>
              <div className="device-text">
                <strong>{d.name}</strong>
                <span className="muted small-text">{d.platform} · synced {timeAgo(d.syncedAt)}</span>
              </div>
              <button className="icon-button small danger" onClick={() => forget(d.id, d.name)} aria-label={`Remove ${d.name}`}
                title="Remove its file from the folder. It still knows the code, so if it syncs again, it comes back.">
                <Trash2 size={14} />
              </button>
            </article>
          ))}
          {others.length === 0 && (
            <button className="device-card add" onClick={() => setDialog("code")}>
              <span className="device-icon"><Plus size={18} aria-hidden /></span>
              <div className="device-text">
                <strong>Add your next device</strong>
                <span className="muted small-text">Get a code or QR code here, then join on the other device.</span>
              </div>
            </button>
          )}
        </div>
      </section>

      <HowSyncWorks />

      <section className="card sync-leave">
        <div>
          <strong>Stop syncing on this device</strong>
          <p className="muted small-text">Secrets stay here and on your other devices. Changes just stop flowing.</p>
        </div>
        <button className="button danger" onClick={() => setDialog("leave")}><LogOut size={15} /> Stop syncing…</button>
      </section>

      {dialog === "delete" && (
        <DeleteMissingDialog verifierName={verifierName} onClose={() => setDialog(null)} onDone={(r) => {
          setDialog(null);
          toast(reportText(r) + (r.backup ? ` A backup of them is in ${r.backup}.` : ""));
          load();
        }} />
      )}
      {dialog === "restore" && (
        <Modal title="Restore the deleted secrets?" onClose={() => setDialog(null)}
          footer={<>
            <button className="button" onClick={() => setDialog(null)}>Cancel</button>
            <button className="button primary" onClick={async () => {
              const n = await run(() => api.syncRestoreMissing());
              if (n !== undefined) {
                setDialog(null);
                toast(n === 1 ? "Restored 1 secret." : `Restored ${n} secrets.`);
                load();
              }
            }}><RotateCcw size={16} /> Restore them</button>
          </>}>
          <p>Keylo brings back the {pending ?? ""} secrets deleted on this device from their last synced copies in the sync folder,
            then syncs again. Nothing is deleted on any device.</p>
          <p className="muted">It's what stopping syncing here and joining again would do, without needing the code. Use it if
            this device's store was reset, or the secrets were deleted by mistake.</p>
        </Modal>
      )}
      {dialog === "code" && <CodeDialog run={run} verifierName={verifierName} onClose={() => setDialog(null)} />}
      {dialog === "leave" && (
        <Modal title="Stop syncing on this device?" onClose={() => setDialog(null)}
          footer={<>
            <button className="button" onClick={() => setDialog(null)}>Cancel</button>
            <button className="button danger-fill" onClick={async () => {
              if (await run(() => api.syncLeave()) !== undefined) {
                setDialog(null);
                toast("Stopped syncing on this device.");
                load();
              }
            }}>Stop syncing</button>
          </>}>
          <p>This device's secrets stay here, and the other devices keep theirs. Changes stop flowing to and from this device.</p>
          <p className="muted">The other devices still have the join code. To lock out a device you no longer trust, stop syncing on
            every device and start a new sync folder.</p>
        </Modal>
      )}
    </>
  );
}

function deviceIcon(platform?: string | null) {
  return /ios|iphone|ipad|android/i.test(platform ?? "") ? <Smartphone size={18} aria-hidden /> : <Laptop size={18} aria-hidden />;
}

/** How sync works, in four facts. */
function HowSyncWorks() {
  const facts = [
    { icon: LockKeyhole, title: "Encrypted in the folder", text: "Only devices you add with the code can read it. Your cloud provider sees noise." },
    { icon: Clock, title: "Every 30 seconds", text: "While Keylo is unlocked, and as soon as another device's changes arrive." },
    { icon: GitMerge, title: "Newest change wins", text: "If two devices change the same secret, the other version is kept as \"… (conflict …)\"." },
    { icon: MonitorSmartphone, title: "Some things stay put", text: "Access keys, the activity log and settings stay on each device." },
  ];
  return (
    <section className="card how-keys">
      <h2>How sync works</h2>
      <div className="how-keys-facts four">
        {facts.map((f) => (
          <div key={f.title} className="how-keys-fact">
            <span className="how-keys-icon"><f.icon size={18} aria-hidden /></span>
            <strong>{f.title}</strong>
            <p className="muted">{f.text}</p>
          </div>
        ))}
      </div>
    </section>
  );
}

function SetUpDialog({ mode, run, onClose, onDone }: {
  mode: "create" | "join";
  run: Run;
  onClose: () => void;
  onDone: (r: SyncReport) => void;
}) {
  const [folder, setFolder] = useState("");
  const [name, setName] = useState("");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => { api.syncDeviceName().then(setName).catch(() => {}); }, []);

  const pick = async () => {
    const f = await run(() => api.pickSyncFolder());
    if (f) setFolder(f);
  };
  const ready = folder && name.trim() && (mode === "create" || code.replace(/[\s-]/g, "").length === 52);
  const go = async () => {
    setBusy(true);
    setError(null);
    try {
      onDone(mode === "create" ? await api.syncCreate(folder, name.trim()) : await api.syncJoin(folder, name.trim(), code));
    } catch (e) {
      setError(message(e));
    }
    setBusy(false);
  };

  return (
    <Modal title={mode === "create" ? "Start syncing" : "Join another device"} onClose={onClose}
      footer={<>
        <button className="button" onClick={onClose}>Cancel</button>
        <button className="button primary" disabled={!ready || busy} onClick={go}>
          {busy ? "Syncing…" : mode === "create" ? "Start syncing" : "Join"}
        </button>
      </>}>
      <form className="form" onSubmit={(e) => { e.preventDefault(); if (ready && !busy) go(); }}>
        <p className="muted">
          {mode === "create"
            ? "Choose a folder that OneDrive, iCloud Drive, Dropbox or Syncthing keeps in sync on all your computers, such as a new \"Keylo\" folder inside it. Keylo puts an encrypted file per device there."
            : "Choose the same shared folder the other device syncs through, as it appears on this computer, and enter the code from Settings → Sync → Add a device on that device."}
        </p>
        <p className="muted small-text">To sync with your phone too, choose a folder inside Google Drive or iCloud Drive: those are the ones Keylo's phone app can reach.</p>
        <div className="form-row">
          <span>Folder</span>
          <div className="form-actions start">
            <button type="button" className="button" onClick={pick}>Choose folder…</button>
            {folder && <span className="mono small-text">{folder}</span>}
          </div>
        </div>
        {folder && !phoneReachable(folder) && (
          <p className="muted small-text">This folder doesn't look like it's in Google Drive or iCloud Drive, so Keylo on your phone won't be able to reach it. Your computers can still sync through it.</p>
        )}
        <label className="form-row">
          <span>This device's name</span>
          <input value={name} onChange={(e) => setName(e.target.value)} maxLength={40} aria-label="Device name" />
        </label>
        {mode === "join" && (
          <label className="form-row">
            <span>Join code</span>
            <input className="mono" value={code} onChange={(e) => setCode(e.target.value)} placeholder="ABCD-EFGH-…"
              autoComplete="off" spellCheck={false} aria-label="Join code" />
          </label>
        )}
        {mode === "join" && (
          <p className="muted small-text">
            Secrets on this computer are kept. If another device has a different secret with the same name, theirs is used
            and this computer's is kept as "… (conflict …)".
          </p>
        )}
        {error && <p className="update-notice-error">{error}</p>}
      </form>
    </Modal>
  );
}

/**
 * Whether a folder looks like it's in Google Drive or iCloud Drive, the folders Keylo's phone app
 * can reach (a hint only: any folder works between computers).
 */
export function phoneReachable(folder: string): boolean {
  const segs = folder.split(/[\\/]+/).map((s) => s.toLowerCase());
  const has = (name: string) => segs.includes(name);
  return has("my drive") || has("shared drives") || has("google drive") || has("icloud drive") || has("iclouddrive")
    || /library\/mobile documents\/com~apple~clouddocs/i.test(folder.replace(/\\/g, "/"));
}

/** What the QR code holds: the join code as a link Keylo's phone app opens (its scheme is `keylo`). */
export const joinLink = (code: string) => `keylo://sync/join?code=${encodeURIComponent(code)}`;

/** The join link as a QR code: an SVG path of its dark modules, drawn crisp at any size. */
function JoinQr({ code }: { code: string }) {
  const { size, path } = useMemo(() => {
    const qr = qrcode(0, "M");
    qr.addData(joinLink(code));
    qr.make();
    const n = qr.getModuleCount();
    let d = "";
    for (let y = 0; y < n; y++) for (let x = 0; x < n; x++) if (qr.isDark(y, x)) d += `M${x} ${y}h1v1h-1z`;
    return { size: n, path: d };
  }, [code]);
  // Four modules of quiet zone, dark on white whatever the theme: scanners need the contrast.
  return (
    <svg className="sync-qr" viewBox={`-4 -4 ${size + 8} ${size + 8}`} role="img" aria-label="QR code of the join code" shapeRendering="crispEdges">
      <rect x={-4} y={-4} width={size + 8} height={size + 8} fill="#fff" />
      <path d={path} fill="#000" />
    </svg>
  );
}

function CodeDialog({ run, verifierName, onClose }: { run: Run; verifierName: string; onClose: () => void }) {
  const [code, setCode] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const reveal = async () => {
    setBusy(true);
    const c = await run(() => api.syncCode());
    setBusy(false);
    if (c) setCode(c);
  };
  return (
    <Modal title="Add a device" onClose={onClose} wide
      footer={<button className="button primary" onClick={onClose}>Done</button>}>
      <ol className="add-device-steps">
        <li><span>1</span><div><strong>On the other device, open Keylo</strong><small className="muted">Go to Settings → Sync → Join another device.</small></div></li>
        <li><span>2</span><div><strong>Choose the shared folder</strong><small className="muted">The same folder, as it appears on that device.</small></div></li>
        <li><span>3</span><div><strong>Scan or type the code below</strong><small className="muted">A phone scans the QR code. A computer types the code.</small></div></li>
      </ol>

      {code ? (
        <div className="add-device-code">
          <figure className="add-device-qr">
            <JoinQr code={code} />
            <figcaption className="muted small-text"><Smartphone size={13} aria-hidden /> Scan with your phone</figcaption>
          </figure>
          <div className="add-device-typed">
            <span className="muted small-text"><Laptop size={13} aria-hidden /> Or type it on a computer</span>
            <p className="code-groups mono" aria-label={`Join code ${code}`}>
              {code.split("-").map((g, i) => <span key={i}>{g}</span>)}
            </p>
            <small className="muted">Dashes and case don't matter. From a terminal: <code>keylo sync join FOLDER</code></small>
          </div>
        </div>
      ) : (
        <div className="add-device-locked">
          <span className="add-device-locked-icon"><LockKeyhole size={22} aria-hidden /></span>
          <strong>The code is hidden until you confirm it's you</strong>
          <button className="button primary" disabled={busy} onClick={reveal}>
            <QrCode size={15} /> {busy ? "Waiting…" : `Show the code (${verifierName})`}
          </button>
        </div>
      )}

      <div className="status-strip warn">
        <AlertTriangle size={16} aria-hidden />
        <span>The code unlocks everything in the sync folder. Don't send it by email or chat, and don't save it in the shared folder.</span>
      </div>
    </Modal>
  );
}

/** Review the secrets deleted on this device, by folder, then delete them on every device. */
function DeleteMissingDialog({ verifierName, onClose, onDone }: {
  verifierName: string;
  onClose: () => void;
  onDone: (r: SyncReport) => void;
}) {
  const [pending, setPending] = useState<PendingDeletions | null>(null);
  const [open, setOpen] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    api.syncPendingDeletions().then(setPending).catch((e) => setError(message(e)));
  }, []);

  const go = async () => {
    if (!pending) return;
    setBusy(true);
    setError(null);
    try {
      onDone(await api.syncDeleteMissing(pending.count));
    } catch (e) {
      setError(message(e));
      // The count may have changed: show what's pending now.
      api.syncPendingDeletions().then(setPending).catch(() => {});
    }
    setBusy(false);
  };
  const n = pending?.count ?? 0;
  const missingCopies = pending ? pending.count - pending.recoverable : 0;

  return (
    <Modal title="Delete these secrets on every device?" onClose={onClose} wide
      footer={<>
        <button className="button" onClick={onClose}>Cancel</button>
        <button className="button danger-fill" disabled={!pending || n === 0 || busy} onClick={go}>
          {busy ? "Deleting…" : `Delete ${n} everywhere (${verifierName})`}
        </button>
      </>}>
      {!pending && !error && <p className="muted">Reading…</p>}
      {pending && n === 0 && <p>No secrets deleted on this device are waiting to sync.</p>}
      {pending && n > 0 && <>
        <p>
          {n} of the {pending.synced} synced secrets were deleted on this device. Sync is holding the deletion back, as it would
          also delete them on your other devices.
        </p>
        <ul className="key-list">
          {pending.folders.map((f) => (
            <li key={f.folder} className="key-row" style={{ alignItems: "flex-start", cursor: "pointer" }}
              onClick={() => setOpen(open === f.folder ? null : f.folder)}>
              <FolderSync size={18} />
              <div className="key-text">
                <strong>{f.folder || "(no folder)"}</strong>
                <span className="muted">
                  {f.count} secret{f.count === 1 ? "" : "s"}
                  {open === f.folder ? "" : ` · ${f.names.slice(0, 3).join(", ")}${f.names.length > 3 ? ", …" : ""}`}
                </span>
                {open === f.folder && (
                  <span className="mono small-text">{f.names.map((name) => <div key={name}>{name}</div>)}</span>
                )}
              </div>
            </li>
          ))}
        </ul>
        <p className="muted small-text" style={{ marginTop: 12 }}>
          {pending.recoverable > 0 && <>Before deleting, Keylo backs up the last synced copies of {pending.recoverable === n ? "them" : `${pending.recoverable} of them`} to
            the sync-backups folder in its data folder (restore it from Settings → Backup; its password is the sync join code). </>}
          {missingCopies > 0 && <>{missingCopies} have no synced copy left and can't be backed up. </>}
          Your other devices delete them too; this can't be undone except from a backup.
        </p>
      </>}
      {error && <p className="update-notice-error">{error}</p>}
    </Modal>
  );
}
