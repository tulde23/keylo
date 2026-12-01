import { useEffect } from "react";
import { Activity, FileDown, FolderDown, Home, Link2, Lock, Plus, Settings, ShieldCheck } from "lucide-react";
import { IS_MAC, shortcut } from "./ui";

export const TAGLINE = "Agents use them. Never see them.";

/**
 * The bar across the top: the brand (Home) on the left, the page tabs (Activity / Security / Settings)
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
  onActivity: () => void;
  activityActive: boolean;
  onSecurity: () => void;
  securityActive: boolean;
  onLock: () => void;
  settingsActive: boolean;
  lockTitle: string;
}) {
  const { onNew, onLock } = props;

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

  return (
    <header className="topbar">
      <nav className="topbar-tabs" aria-label="Pages">
        <button className={`topbar-tab${props.homeActive ? " active" : ""}`} onClick={props.onHome}
          aria-current={props.homeActive ? "page" : undefined} title="Home">
          <Home size={16} /> Home
        </button>
        <button className={`topbar-tab${props.activityActive ? " active" : ""}`} onClick={props.onActivity}
          aria-current={props.activityActive ? "page" : undefined} title="Every use of a secret by an agent or tool">
          <Activity size={16} /> Activity
        </button>
        <button className={`topbar-tab${props.securityActive ? " active" : ""}`} onClick={props.onSecurity}
          aria-current={props.securityActive ? "page" : undefined} title="Posture score and the tradeoffs behind it">
          <ShieldCheck size={16} /> Security
        </button>
        <button className={`topbar-tab${props.settingsActive ? " active" : ""}`} onClick={props.onSettings}
          aria-current={props.settingsActive ? "page" : undefined} title="Settings">
          <Settings size={16} /> Settings
        </button>
      </nav>

      <div className="topbar-actions">
        <button className="tile accent" onClick={props.onNew} title={`New secret (${shortcut("N")})`} aria-label="New secret">
          <Plus size={17} /><span className="tile-label">New</span>
        </button>
        <button className="tile quiet" onClick={() => props.onImport(false)} title="Import files as secrets" aria-label="Import files">
          <FileDown size={17} /><span className="tile-label">Import</span>
        </button>
        <button className="tile quiet" onClick={() => props.onImport(true)} title="Import a folder; subfolders become folders" aria-label="Import folder">
          <FolderDown size={17} /><span className="tile-label">Folder</span>
        </button>
        <button className="tile quiet" onClick={props.onLink} title="Link from 1Password or AWS Secrets Manager" aria-label="Link from a vault">
          <Link2 size={17} /><span className="tile-label">Link</span>
        </button>
        <button className="tile quiet" onClick={props.onLock} title={`${props.lockTitle} (${shortcut("L")})`} aria-label="Lock">
          <Lock size={17} /><span className="tile-label">Lock</span>
        </button>
      </div>
    </header>
  );
}
