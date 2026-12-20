import { useEffect, useRef, useState, type ReactNode } from "react";
import { X } from "lucide-react";

/** Wide enough to show a secret beside the list instead of over it, with the list still roomy. */
const DOCK_QUERY = "(min-width: 1280px)";
const WIDTH_KEY = "keylo.detailWidth";
const DEFAULT_WIDTH = 520;
const MIN_WIDTH = 380;

/** Whether the window is wide enough for the docked panel; follows the window as it's resized. */
export function useDockable(): boolean {
  const [wide, setWide] = useState(() => window.matchMedia(DOCK_QUERY).matches);
  useEffect(() => {
    const m = window.matchMedia(DOCK_QUERY);
    const on = () => setWide(m.matches);
    m.addEventListener("change", on);
    return () => m.removeEventListener("change", on);
  }, []);
  return wide;
}

const maxWidth = () => Math.max(MIN_WIDTH, Math.min(960, Math.round(window.innerWidth * 0.6)));
const clamp = (w: number) => Math.min(maxWidth(), Math.max(MIN_WIDTH, Math.round(w)));

/**
 * A secret's details beside the list on the Secrets page (the window is wide): the list stays usable,
 * so choosing another secret just shows it here. Drag the left edge to resize (Keylo remembers the
 * width); double-click it, or press Home/End/arrows on it, to change it with the keyboard. Esc closes.
 */
/**
 * When the panel closes, focus goes back to the open secret's row in the list (or wherever it was
 * when the panel opened), so the keyboard picks up where it left off.
 */
function useFocusBack(name: string) {
  const nameRef = useRef(name);
  nameRef.current = name;
  useEffect(() => {
    const back = document.activeElement as HTMLElement | null;
    return () => {
      requestAnimationFrame(() => {
        const now = document.activeElement;
        if (now && now !== document.body && now.isConnected) return;
        const id = CSS.escape(nameRef.current);
        const row = document.querySelector<HTMLElement>(`[data-secret="${id}"], [data-folder="${id}"]`);
        (row ?? (back?.isConnected ? back : null))?.focus();
      });
    };
  }, []);
}

/** A secret's details over the page (narrow windows, and pages other than Secrets). */
export function DetailSlideover({ name, children, onClose, label = "Secret details" }: { name: string; children: ReactNode; onClose: () => void; label?: string }) {
  useFocusBack(name);
  return (
    <aside className="detail-slideover" aria-label={label}>
      <button className="detail-close icon-button" onClick={onClose} aria-label="Close the details" title="Close (Esc)"><X size={18} /></button>
      {children}
    </aside>
  );
}

export default function DetailDock({ name, children, onClose, label = "Secret details" }: { name: string; children: ReactNode; onClose: () => void; label?: string }) {
  useFocusBack(name);
  const [width, setWidth] = useState(() => clamp(Number(localStorage.getItem(WIDTH_KEY)) || DEFAULT_WIDTH));
  const dragging = useRef(false);
  const save = (w: number) => { const c = clamp(w); setWidth(c); localStorage.setItem(WIDTH_KEY, String(c)); };

  useEffect(() => {
    const key = (e: KeyboardEvent) => {
      // Esc closes the panel, unless something on top of it (a dialog, a menu) takes it first.
      // A secret open over the page (from a folder's panel) closes first.
      if (e.key === "Escape" && !e.defaultPrevented && !document.querySelector(".modal-backdrop, .drawer-backdrop, .detail-overlay, .context-menu")) onClose();
    };
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  }, [onClose]);
  // A smaller window can't keep a panel that's too wide for it.
  useEffect(() => {
    const fit = () => setWidth((w) => clamp(w));
    window.addEventListener("resize", fit);
    return () => window.removeEventListener("resize", fit);
  }, []);

  const startDrag = (e: React.PointerEvent<HTMLDivElement>) => {
    e.preventDefault();
    dragging.current = true;
    const startX = e.clientX, startW = width;
    const move = (ev: PointerEvent) => dragging.current && setWidth(clamp(startW + (startX - ev.clientX)));
    const up = (ev: PointerEvent) => {
      dragging.current = false;
      save(startW + (startX - ev.clientX));
      window.removeEventListener("pointermove", move);
      window.removeEventListener("pointerup", up);
      document.body.classList.remove("resizing");
    };
    document.body.classList.add("resizing");
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerup", up);
  };

  return (
    <aside className="detail-dock" style={{ width }} aria-label={label}>
      <div className="dock-resizer" role="separator" aria-orientation="vertical" aria-label="Resize the details panel"
        aria-valuenow={width} aria-valuemin={MIN_WIDTH} aria-valuemax={maxWidth()} tabIndex={0}
        title="Drag to resize. Double-click to reset."
        onPointerDown={startDrag}
        onDoubleClick={() => save(DEFAULT_WIDTH)}
        onKeyDown={(e) => {
          const step = e.shiftKey ? 80 : 20;
          if (e.key === "ArrowLeft") save(width + step);
          else if (e.key === "ArrowRight") save(width - step);
          else if (e.key === "Home") save(maxWidth());
          else if (e.key === "End") save(MIN_WIDTH);
          else return;
          e.preventDefault();
        }} />
      <button className="detail-close icon-button" onClick={onClose} aria-label="Close the details" title="Close (Esc)"><X size={18} /></button>
      {children}
    </aside>
  );
}
