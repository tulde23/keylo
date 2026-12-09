import { useEffect, useRef, useState } from "react";
import { AppWindow, Bot, ChevronDown, Command, FileDown, FolderDown, Home, Link2, Lock, Plus, Settings, ShieldCheck } from "lucide-react";
import { IS_MAC, shortcut } from "./ui";

export const TAGLINE = "Secrets for you. Access for your agents.";

/**
 * The bar across the top: the brand (Home) on the left, the page tabs (Agents / Security / Settings)
 * next to it, and the action buttons (New, Import, Link, Lock) on the right. Pages are destinations;
 * actions do something — so they look different. Search lives on the Home surface itself.
 */
export default function TopBar(props: {
  onHome: () => void;
  homeActive: boolean;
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

  // Ctrl+N (⌘N) adds a secret; Ctrl+L locks. (Search focus lives on the Home surface.)
  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      const ctrl = IS_MAC ? e.metaKey && !e.ctrlKey : e.ctrlKey && !e.metaKey;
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
        <button className={`topbar-tab${props.homeActive ? " active" : ""}`} onClick={props.onHome}
          aria-current={props.homeActive ? "page" : undefined} title="Home">
          <Home size={16} /> Home
        </button>
        <button className={`topbar-tab${props.sandboxesActive ? " active" : ""}`} onClick={props.onSandboxes}
          aria-current={props.sandboxesActive ? "page" : undefined} title="AI apps and coding agents that can use your secrets">
          <Bot size={16} /> Agents
        </button>
        <button className={`topbar-tab${props.appsActive ? " active" : ""}`} onClick={props.onApps}
          aria-current={props.appsActive ? "page" : undefined} title="Programs that sign in with your passwords and codes">
          <AppWindow size={16} /> Apps
        </button>
        <button className={`topbar-tab${props.securityActive ? " active" : ""}`} onClick={props.onSecurity}
          aria-current={props.securityActive ? "page" : undefined} title="Your score, password check, activity and tools">
          <ShieldCheck size={16} /> Security
        </button>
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
              <button className="menu-item" role="menuitem" onClick={() => { setImportOpen(false); props.onLink(); }}>
                <Link2 size={16} /><span>From a vault…</span>
              </button>
            </div>
          )}
        </div>
        <div className="tile-bar" role="group" aria-label="Session">
          <button className="tile quiet" onClick={props.onLock} title={`${props.lockTitle} (${shortcut("L")})`} aria-label="Lock">
            <Lock size={16} /><span className="tile-label">Lock</span>
          </button>
          <button className={`tile quiet${props.settingsActive ? " active" : ""}`} onClick={props.onSettings}
            aria-current={props.settingsActive ? "page" : undefined} title="Settings" aria-label="Settings">
            <Settings size={16} /><span className="tile-label">Settings</span>
          </button>
        </div>
      </div>
    </header>
  );
}
