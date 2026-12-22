import type { ReactNode } from "react";
import { File, FileUp, Folder, X } from "lucide-react";

/** A file's name and the folder it's in, for showing a chosen file. */
export function splitPath(path: string): { name: string; folder: string } {
  const i = Math.max(path.lastIndexOf("/"), path.lastIndexOf("\\"));
  return i < 0 ? { name: path, folder: "" } : { name: path.slice(i + 1), folder: path.slice(0, i) };
}

/**
 * Where to choose a file: what it takes, and buttons that open the system's picker (which only hands
 * Keylo the file you chose). Dashed, like a drop area, but files can't be dropped on Keylo's window
 * yet: the window turns the system's file drop off so its own drags (folders, secrets) work.
 */
export default function DropZone({ browse, title, hint, compact = false }: {
  /** The buttons ("Browse…", or "Add files" and "Add a folder"). */
  browse: ReactNode;
  title: string;
  /** What it takes ("CSV, 1PUX, JSON or a KeePass .kdbx"). */
  hint?: ReactNode;
  /** A slim one, once something has been chosen. */
  compact?: boolean;
}) {
  return (
    <div className={`drop-zone${compact ? " compact" : ""}`}>
      {!compact && <span className="drop-zone-icon" aria-hidden><FileUp size={22} /></span>}
      <div className="drop-zone-text">
        <strong>{title}</strong>
        {hint && !compact && <span className="muted small-text">{hint}</span>}
      </div>
      <div className="drop-zone-actions">{browse}</div>
    </div>
  );
}

/** A chosen file (or folder): its name, the folder it's in, and a way to take it off. */
export function ChosenFile({ path, folder = false, onRemove, action }: {
  path: string;
  folder?: boolean;
  onRemove?: () => void;
  /** Another button beside Remove ("Choose another…"). */
  action?: ReactNode;
}) {
  const { name, folder: where } = splitPath(path);
  const Icon = folder ? Folder : File;
  return (
    <div className="chosen-file" title={path}>
      <span className="chosen-file-icon" aria-hidden><Icon size={16} /></span>
      <span className="chosen-file-text">
        <strong>{name}</strong>
        {where && <span className="muted small-text">{where}</span>}
      </span>
      {action}
      {onRemove && (
        <button type="button" className="icon-button small" aria-label={`Remove ${name}`} title="Remove" onClick={onRemove}><X size={14} /></button>
      )}
    </div>
  );
}
