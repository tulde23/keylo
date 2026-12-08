import { useEffect, type ReactNode } from "react";
import { X } from "lucide-react";

/**
 * A panel that slides in from the right edge of its page (which must be `position: relative`), full
 * height: a header with an icon, title, a status line and a close button, then a body that scrolls on
 * its own. Escape closes it, unless `escape` is off (an editor open over the page owns Escape then).
 * At narrow widths it covers the whole page. Used by Apps and Security → Score.
 */
export default function SlidePanel({ label, icon, title, status, onClose, escape = true, children }: {
  label: string;
  icon: ReactNode;
  title: ReactNode;
  status?: ReactNode;
  onClose: () => void;
  escape?: boolean;
  children: ReactNode;
}) {
  useEffect(() => {
    if (!escape) return;
    const key = (e: KeyboardEvent) => { if (e.key === "Escape") onClose(); };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [escape, onClose]);
  return (
    <aside className="slide-panel" aria-label={label}>
      <header className="apps-info-head">
        {icon}
        <div className="apps-info-title">
          <strong>{title}</strong>
          {status}
        </div>
        <button className="icon-button" onClick={onClose} aria-label="Close details"><X size={16} /></button>
      </header>
      <div className="apps-info-body">{children}</div>
    </aside>
  );
}
