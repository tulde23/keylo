import { useEffect, useRef, useState } from "react";
import { AppWindow, Bot, ChevronDown, Command, FileDown, FolderDown, FolderTree, KeyRound, Link2, Lock, Plus, Settings, ShieldCheck } from "lucide-react";
import { IS_MAC, shortcut } from "./ui";

export const TAGLINE = "Secrets for you. Access for your agents.";

/** What each page is for: the tab's tooltip, and the line under the page's title. */
export const PAGE_PURPOSE = {
  secrets: "Find, add and use your secrets",
  folders: "Organize secrets and set rules for each folder",
  agents: "Choose what AI agents can use, and run them in a sandbox",
  apps: "Programs that sign in with your passwords and codes",
  security: "Your score, password checks and activity",
  settings: "How Keylo locks, syncs and looks",
} as const;

/**
 * The bar across the top: the page tabs (Secrets, Folders, Agents, Apps, Security) on the
 * left, each with an icon and its purpose as a tooltip, and the action buttons (New, Import, Lock) and Settings on
 * the right. Pages are destinations; actions do something, so they look different. Search lives on
 * the Secrets page itself.
 */
export default function TopBar(props: {
  /** How you use Keylo: Agents and Apps show only with "all"; vault links only with developer keys. */
  usage: string;
  onHome: () => void;
  homeActive: boolean;
  onFolders: () => void;
  foldersActive: boolean;
  onNew: () => void;
  /** Pick files (or, with `folder`, a folder) and import them. */
  onImport: (folder: boolean) => void;
  onLink: () => void;
  onSettings: () => void;
  onSandboxes: () => void;
  sandboxesActive: boolean;
  onApps: () => void;
  appsActive: boolean;
  /** Opens the command palette. */
  onPalette: () => void;
  onSecurity: () => void;
  securityActive: boolean;
  onLock: () => void;
  settingsActive: boolean;
  lockTitle: string;
}) {
  const { onNew, onLock } = props;
  // The Import menu: Files / Folder / Link from a vault are one idea (bring secrets in), so they live
  // under one button instead of three.
  const [importOpen, setImportOpen] = useState(false);
  const importRef = useRef<HTMLDivElement>(null);

  // Ctrl+N (⌘N) adds a secret; Ctrl+L locks. (Search focus lives on the Secrets page.) With Shift
  // they're someone else's (Ctrl+Shift+N is a new folder on the Folders page).
  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      const ctrl = (IS_MAC ? e.metaKey && !e.ctrlKey : e.ctrlKey && !e.metaKey) && !e.shiftKey && !e.altKey;
      const k = e.key.toLowerCase();
      if (ctrl && k === "n") { e.preventDefault(); onNew(); }
      else if (ctrl && k === "l") { e.preventDefault(); onLock(); }
    };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [onNew, onLock]);

  // Close the Import menu on an outside click or Escape.
  useEffect(() => {
    if (!importOpen) return;
    const down = (e: MouseEvent) => importRef.current && !importRef.current.contains(e.target as Node) && setImportOpen(false);
    const esc = (e: KeyboardEvent) => e.key === "Escape" && setImportOpen(false);
    window.addEventListener("mousedown", down);
    window.addEventListener("keydown", esc);
    return () => { window.removeEventListener("mousedown", down); window.removeEventListener("keydown", esc); };
  }, [importOpen]);

  return (
    <header className="topbar">
      <nav className="topbar-tabs" aria-label="Pages">
        <Tab label="Secrets" icon={<KeyRound size={16} />} purpose={PAGE_PURPOSE.secrets} active={props.homeActive} onClick={props.onHome} />
        <Tab label="Folders" icon={<FolderTree size={16} />} purpose={PAGE_PURPOSE.folders} active={props.foldersActive} onClick={props.onFolders} />
        {props.usage === "all" && <Tab label="Agents" icon={<Bot size={16} />} purpose={PAGE_PURPOSE.agents} active={props.sandboxesActive} onClick={props.onSandboxes} />}
        {props.usage === "all" && <Tab label="Apps" icon={<AppWindow size={16} />} purpose={PAGE_PURPOSE.apps} active={props.appsActive} onClick={props.onApps} />}
        <Tab label="Security" icon={<ShieldCheck size={16} />} purpose={PAGE_PURPOSE.security} active={props.securityActive} onClick={props.onSecurity} />
      </nav>

      <div className="topbar-actions">
        <button className="tile quiet" onClick={props.onPalette} title={`Command palette (${shortcut("K")})`} aria-label="Command palette">
          <Command size={16} /><span className="tile-label">{shortcut("K")}</span>
        </button>
        <button className="tile accent" onClick={props.onNew} title={`New secret (${shortcut("N")})`} aria-label="New secret">
          <Plus size={16} /><span className="tile-label">New</span>
        </button>
        <div className="topbar-menu" ref={importRef}>
          <button className="tile" onClick={() => setImportOpen((o) => !o)} aria-haspopup="menu" aria-expanded={importOpen}
            title="Bring secrets in from files, a folder, or another vault" aria-label="Import">
            <FileDown size={16} /><span className="tile-label">Import</span><ChevronDown size={14} className="muted" />
          </button>
          {importOpen && (
            <div className="menu-pop" role="menu" aria-label="Import">
              <button className="menu-item" role="menuitem" onClick={() => { setImportOpen(false); props.onImport(false); }}>
                <FileDown size={16} /><span>Files…</span>
              </button>
              <button className="menu-item" role="menuitem" onClick={() => { setImportOpen(false); props.onImport(true); }}>
                <FolderDown size={16} /><span>Folder…</span>
              </button>
              {props.usage !== "passwords" && (
                <button className="menu-item" role="menuitem" onClick={() => { setImportOpen(false); props.onLink(); }}>
                  <Link2 size={16} /><span>From a vault…</span>
                </button>
              )}
            </div>
          )}
        </div>
        <div className="tile-bar" role="group" aria-label="Session">
          <button className="tile quiet" onClick={props.onLock} title={`${props.lockTitle} (${shortcut("L")})`} aria-label="Lock">
            <Lock size={16} /><span className="tile-label">Lock</span>
          </button>
          <button className={`tile quiet${props.settingsActive ? " active" : ""}`} onClick={props.onSettings}
            aria-current={props.settingsActive ? "page" : undefined} title={`Settings: ${PAGE_PURPOSE.settings}`} aria-label="Settings" aria-description={PAGE_PURPOSE.settings}>
            <Settings size={16} /><span className="tile-label">Settings</span>
          </button>
        </div>
      </div>
    </header>
  );
}

/** A page tab: its icon and name, with what the page is for as the tooltip and accessible description. */
function Tab({ label, icon, purpose, active, onClick }: { label: string; icon: React.ReactNode; purpose: string; active: boolean; onClick: () => void }) {
  return (
    <button className={`topbar-tab${active ? " active" : ""}`} onClick={onClick} aria-current={active ? "page" : undefined}
      title={`${label}: ${purpose}`} aria-description={purpose}>
      {icon} {label}
    </button>
  );
}
