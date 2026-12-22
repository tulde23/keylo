import { Fragment, useState, type ReactNode } from "react";
import { ArrowUpCircle, BookOpen, Bug, CheckCircle2, Copy, ExternalLink, FileLock2, FolderOpen, HardDrive, Lightbulb, Mail, MessageCircleQuestion, RefreshCw, ScanFace, Sparkles, Terminal, XCircle, MessageSquare } from "lucide-react";
import { api, message, type AppInfo, type UpdateInfo } from "../api";
import { autoCheck, setAutoCheck } from "./UpdateNotice";
import { useToast } from "./ui";

/** Settings → About: who and what this is, whether it's current, and the details a bug report needs. */
export default function AboutSection({ info }: { info: AppInfo }) {
  const toast = useToast();

  const build: [string, string][] = ([
    ["Version", info.version],
    ["Platform", info.platform],
    ["Rust", info.rustVersion],
    ["Tauri", info.tauriVersion],
    ["WebView", info.webviewVersion],
    ["Target", info.target],
    ["Profile", info.profile],
  ] as [string, string][]).filter(([, v]) => !!v);
  const copyDetails = async () => {
    await navigator.clipboard.writeText(build.map(([k, v]) => `${k}: ${v}`).join("\n"));
    toast("Build details copied. Paste them into your bug report.");
  };

  const tiles = [
    { icon: ScanFace, label: "Identity check", value: info.verifierName },
    { icon: HardDrive, label: "Secrets are kept in", value: info.storeName },
    { icon: FileLock2, label: "Large values", value: `${info.fileProtection}-encrypted files` },
    { icon: Terminal, label: "Command line", value: info.keyloPath || "keylo", mono: true },
  ];

  return (
    <>
      <section className="card about-hero">
        <img src="/keylo.svg" alt="" width={64} height={64} className="about-logo" />
        <div className="about-hero-text">
          <h2>keylo <span className="chip about-version">v{info.version}</span></h2>
          <p className="muted">Your secrets, on your devices. Agents use them without ever seeing them.</p>
          <div className="about-actions">
            <button className="button" onClick={() => api.openDocs().catch(() => {})}><BookOpen size={15} /> Docs <ExternalLink size={12} /></button>
            <button className="button" onClick={() => api.openReleases().catch(() => {})}><Sparkles size={15} /> What's new <ExternalLink size={12} /></button>
          </div>
        </div>
      </section>

      <UpdatesCard />

      <section className="card">
        <h2><MessageSquare size={18} aria-hidden /> Send feedback</h2>
        <p className="muted small-text">
          Problems, ideas and questions go to Keylo's public GitHub page. Email stays between you and us.
          Keylo fills in its version and your system, never anything from your vault. Don't paste a secret's value.
        </p>
        <div className="about-actions">
          <button className="button" onClick={() => api.openFeedback("bug").catch(() => {})}><Bug size={15} /> Report a problem <ExternalLink size={12} /></button>
          <button className="button" onClick={() => api.openFeedback("idea").catch(() => {})}><Lightbulb size={15} /> Suggest an idea <ExternalLink size={12} /></button>
          <button className="button" onClick={() => api.openFeedback("question").catch(() => {})}><MessageCircleQuestion size={15} /> Ask a question <ExternalLink size={12} /></button>
          <button className="button" onClick={() => api.openFeedback("email").catch(() => {})}><Mail size={15} /> Email us</button>
        </div>
      </section>

      <section className="card">
        <h2><HardDrive size={18} aria-hidden /> This install</h2>
        <div className="about-tiles">
          {tiles.map((t) => (
            <div key={t.label} className="about-tile">
              <span className="about-tile-icon"><t.icon size={16} aria-hidden /></span>
              <span className="muted small-text">{t.label}</span>
              <strong className={t.mono ? "mono" : undefined}>{t.value}</strong>
            </div>
          ))}
        </div>
        <div className="about-folder">
          <FolderOpen size={16} aria-hidden />
          <span className="muted small-text">Data folder</span>
          <code className="about-folder-path">{info.dataDir}</code>
          <button className="icon-button small" title="Copy" aria-label="Copy the data folder path"
            onClick={async () => { await navigator.clipboard.writeText(info.dataDir); toast("Path copied."); }}><Copy size={14} /></button>
        </div>
      </section>

      <details className="card about-build">
        <summary>Build details</summary>
        <dl className="about">
          {build.map(([k, v]) => <Fragment key={k}><dt>{k}</dt><dd className="mono">{v}</dd></Fragment>)}
        </dl>
        <button className="button small" onClick={copyDetails}><Copy size={14} /> Copy details</button>
      </details>

      <p className="muted small-text about-legal">
        © {new Date().getFullYear()} Admonis LLC ·{" "}
        <button className="link-button" onClick={() => api.openLegal("terms").catch(() => {})}>Terms of use</button> ·{" "}
        <button className="link-button" onClick={() => api.openLegal("privacy").catch(() => {})}>Privacy</button> ·{" "}
        <button className="link-button" onClick={() => api.openLegal("license").catch(() => {})}>License</button>
      </p>
    </>
  );
}

type UpdateState =
  | { kind: "idle" }
  | { kind: "checking" }
  | { kind: "current"; info: UpdateInfo; at: Date }
  | { kind: "available"; info: UpdateInfo }
  | { kind: "installing"; info: UpdateInfo }
  | { kind: "error"; text: string };

/** Updates: one status panel (up to date, a new version, or couldn't check) and the automatic check. */
function UpdatesCard() {
  const [state, setState] = useState<UpdateState>({ kind: "idle" });
  const [auto, setAuto] = useState(autoCheck());

  const check = async () => {
    setState({ kind: "checking" });
    try {
      const u = await api.checkUpdate();
      setState(u.available ? { kind: "available", info: u } : { kind: "current", info: u, at: new Date() });
    } catch (e) {
      setState({ kind: "error", text: message(e) });
    }
  };
  const install = async (info: UpdateInfo) => {
    setState({ kind: "installing", info });
    try {
      await api.installUpdate(); // Keylo restarts when it's done.
    } catch (e) {
      setState({ kind: "error", text: message(e) });
    }
  };

  let icon = <RefreshCw size={22} aria-hidden />;
  let tone = "idle";
  let title = "Check for a newer Keylo";
  let detail: ReactNode = "Keylo looks for a new release on GitHub. Nothing about your vault is sent.";
  let actions: ReactNode = <button className="button primary" onClick={check}><RefreshCw size={15} /> Check now</button>;
  switch (state.kind) {
    case "checking":
      icon = <RefreshCw size={22} className="spin" aria-hidden />;
      title = "Checking…";
      detail = "Looking for the latest release.";
      actions = null;
      break;
    case "current":
      icon = <CheckCircle2 size={22} aria-hidden />;
      tone = "ok";
      title = "You're up to date";
      detail = `Keylo ${state.info.current} is the latest version. Checked at ${state.at.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" })}.`;
      actions = <button className="button" onClick={check}><RefreshCw size={15} /> Check again</button>;
      break;
    case "available":
    case "installing": {
      const u = state.info;
      icon = <ArrowUpCircle size={22} aria-hidden />;
      tone = "new";
      title = `Keylo ${u.latest} is available`;
      detail = <>You have {u.current}. {u.canInstall ? "Installing restarts Keylo; your vault stays as it is." : u.reason}</>;
      actions = (
        <>
          {u.canInstall ? (
            <button className="button primary" disabled={state.kind === "installing"} onClick={() => install(u)}>
              {state.kind === "installing" ? "Installing…" : "Install and restart"}
            </button>
          ) : (
            <button className="button primary" onClick={() => api.openReleases().catch(() => {})}>Download</button>
          )}
          <button className="button" onClick={() => api.openReleases().catch(() => {})}>What's new</button>
        </>
      );
      break;
    }
    case "error":
      icon = <XCircle size={22} aria-hidden />;
      tone = "bad";
      title = "Couldn't check for updates";
      detail = state.text;
      actions = <button className="button" onClick={check}><RefreshCw size={15} /> Try again</button>;
      break;
  }

  return (
    <section className="card">
      <h2><RefreshCw size={18} aria-hidden /> Updates</h2>
      <div className={`update-panel ${tone}`} role="status" aria-live="polite">
        <span className="update-panel-icon">{icon}</span>
        <div className="update-panel-text">
          <strong>{title}</strong>
          <span className="muted small-text">{detail}</span>
        </div>
        {actions && <div className="update-panel-actions">{actions}</div>}
      </div>
      {(state.kind === "available" || state.kind === "installing") && state.info.notes && (
        <UpdateNotes notes={state.info.notes} />
      )}
      <label className="switch-row">
        <span className="switch-text">
          <strong>Check automatically</strong>
          <small className="muted">A few seconds after Keylo starts, then every 6 hours. Keylo always asks before installing.</small>
        </span>
        <input type="checkbox" role="switch" className="switch" checked={auto}
          onChange={(e) => { setAuto(e.target.checked); setAutoCheck(e.target.checked); }} />
      </label>
    </section>
  );
}

/** What's new in an update: the merged pull request's bullets, as a list (other lines as text). */
function UpdateNotes({ notes }: { notes: string }) {
  const lines = notes.split("\n").map((l) => l.trimEnd()).filter(Boolean).slice(0, 12);
  const plain = (l: string) => l.replace(/\*\*(.+?)\*\*/g, "$1").replace(/`([^`]+)`/g, "$1").replace(/\[([^\]]+)\]\([^)]*\)/g, "$1");
  return (
    <div className="update-notes">
      <strong>What's new</strong>
      <ul>
        {lines.map((l, i) => {
          const bullet = /^\s*[-*]\s+/.test(l);
          return <li key={i} className={bullet ? undefined : "update-notes-text"}>{plain(l.replace(/^\s*[-*]\s+/, ""))}</li>;
        })}
      </ul>
    </div>
  );
}
