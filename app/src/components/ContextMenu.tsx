import { useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";

export type MenuItem =
  | { label: string; icon?: ReactNode; hint?: string; danger?: boolean; disabled?: boolean; run: () => void }
  | "separator";

/**
 * A small menu at a point on screen (a right-click, or under a row for the keyboard). Arrow keys move
 * between items, Enter picks, Esc or a click elsewhere closes it, and focus goes back where it was.
 */
export default function ContextMenu({ x, y, label, items, onClose }: {
  x: number;
  y: number;
  label: string;
  items: MenuItem[];
  onClose: () => void;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const [pos, setPos] = useState({ left: x, top: y });
  const closeRef = useRef(onClose);
  closeRef.current = onClose;

  // Keep it on screen.
  useLayoutEffect(() => {
    const el = ref.current;
    if (!el) return;
    const r = el.getBoundingClientRect();
    setPos({ left: Math.max(4, Math.min(x, window.innerWidth - r.width - 8)), top: Math.max(4, Math.min(y, window.innerHeight - r.height - 8)) });
  }, [x, y]);

  useEffect(() => {
    const back = document.activeElement as HTMLElement | null;
    const menu = ref.current;
    ref.current?.querySelector<HTMLButtonElement>("button:not(:disabled)")?.focus();
    const close = () => closeRef.current();
    const down = (e: MouseEvent) => { if (ref.current && !ref.current.contains(e.target as Node)) close(); };
    const key = (e: KeyboardEvent) => {
      if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); close(); }
    };
    window.addEventListener("mousedown", down);
    window.addEventListener("keydown", key, true);
    window.addEventListener("blur", close);
    return () => {
      window.removeEventListener("mousedown", down);
      window.removeEventListener("keydown", key, true);
      window.removeEventListener("blur", close);
      // Back to where it was, unless what was picked moved focus on (a rename box, say).
      const now = document.activeElement;
      if (!now || now === document.body || menu?.contains(now)) back?.focus?.();
    };
  }, []);

  const move = (e: React.KeyboardEvent) => {
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp" && e.key !== "Home" && e.key !== "End") return;
    e.preventDefault();
    const all = [...(ref.current?.querySelectorAll<HTMLButtonElement>("button:not(:disabled)") ?? [])];
    const i = all.indexOf(document.activeElement as HTMLButtonElement);
    const next = e.key === "Home" ? 0 : e.key === "End" ? all.length - 1
      : (i + (e.key === "ArrowDown" ? 1 : -1) + all.length) % all.length;
    all[next]?.focus();
  };

  return createPortal(
    <div ref={ref} className="context-menu" role="menu" aria-label={label} style={pos} onKeyDown={move}
      onContextMenu={(e) => e.preventDefault()}>
      {items.map((item, i) => item === "separator"
        ? <div key={i} className="context-sep" role="separator" />
        : (
          <button key={i} type="button" role="menuitem" className={`context-item${item.danger ? " danger" : ""}`} disabled={item.disabled}
            onClick={() => { onClose(); item.run(); }}>
            {item.icon}<span className="context-label">{item.label}</span>{item.hint && <kbd>{item.hint}</kbd>}
          </button>
        ))}
    </div>,
    document.body,
  );
}

/**
 * A button that opens a menu under it (Import, More). The same menu as a right-click: arrow keys,
 * Enter, Esc, and focus back on the button when it closes.
 */
export function MenuButton({ label, items, className = "button", title, children, align = "left" }: {
  /** The menu's accessible name, and the button's unless `title` is given. */
  label: string;
  items: MenuItem[];
  className?: string;
  title?: string;
  children: ReactNode;
  /** Which edge of the button the menu lines up with. */
  align?: "left" | "right";
}) {
  const [at, setAt] = useState<{ x: number; y: number } | null>(null);
  const button = useRef<HTMLButtonElement>(null);
  const open = () => {
    const r = button.current?.getBoundingClientRect();
    if (!r) return;
    // Lined up with the button's edge; ContextMenu keeps it on screen.
    setAt({ x: align === "right" ? r.right - 210 : r.left, y: r.bottom + 4 });
  };
  return (
    <>
      <button ref={button} type="button" className={className} aria-haspopup="menu" aria-expanded={!!at}
        title={title ?? label} aria-label={label}
        // While it's open, a press on the button closes it (rather than the menu closing, then reopening).
        onMouseDown={(e) => { if (at) e.stopPropagation(); }}
        onClick={() => (at ? setAt(null) : open())}
        onKeyDown={(e) => { if (e.key === "ArrowDown") { e.preventDefault(); open(); } }}>
        {children}
      </button>
      {at && <ContextMenu x={at.x} y={at.y} label={label} items={items} onClose={() => setAt(null)} />}
    </>
  );
}
