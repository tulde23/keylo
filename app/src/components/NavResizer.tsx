import { useCallback, useEffect, useRef, useState } from "react";

const KEY = "keylo.navWidth";
const MIN = 180;
const MAX = 560;

const clamp = (w: number) => Math.min(MAX, Math.max(MIN, Math.round(w)));

/** Reads the saved nav width (clamped), or null to use the CSS default. */
export function savedNavWidth(): number | null {
  try {
    const raw = Number(localStorage.getItem(KEY));
    return raw ? clamp(raw) : null;
  } catch {
    return null;
  }
}

/**
 * A full-height handle over the sidebar's right edge. Dragging it sets `--nav-w` on the shell (the
 * grid's first column) and persists the width. Double-click resets to the default.
 */
export default function NavResizer({ shell, onWidth }: { shell: React.RefObject<HTMLElement | null>; onWidth: (w: number | null) => void }) {
  const [dragging, setDragging] = useState(false);
  const frame = useRef(0);

  const widthFromX = useCallback((clientX: number) => {
    const left = shell.current?.getBoundingClientRect().left ?? 0;
    return clamp(clientX - left);
  }, [shell]);

  useEffect(() => {
    if (!dragging) return;
    const move = (e: PointerEvent) => {
      cancelAnimationFrame(frame.current);
      frame.current = requestAnimationFrame(() => onWidth(widthFromX(e.clientX)));
    };
    const up = (e: PointerEvent) => {
      setDragging(false);
      const w = widthFromX(e.clientX);
      onWidth(w);
      try { localStorage.setItem(KEY, String(w)); } catch { /* storage may be unavailable */ }
    };
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerup", up);
    document.body.style.cursor = "col-resize";
    document.body.style.userSelect = "none";
    return () => {
      window.removeEventListener("pointermove", move);
      window.removeEventListener("pointerup", up);
      document.body.style.cursor = "";
      document.body.style.userSelect = "";
      cancelAnimationFrame(frame.current);
    };
  }, [dragging, widthFromX, onWidth]);

  return (
    <div
      className={`nav-resizer${dragging ? " dragging" : ""}`}
      role="separator"
      aria-orientation="vertical"
      aria-label="Resize the sidebar"
      onPointerDown={(e) => { e.preventDefault(); setDragging(true); }}
      onDoubleClick={() => { onWidth(null); try { localStorage.removeItem(KEY); } catch { /* ignore */ } }}
      title="Drag to resize · double-click to reset"
    />
  );
}
