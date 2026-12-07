import { useEffect, useId, useLayoutEffect, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { BookOpen, Info, X } from "lucide-react";
import { api } from "../api";
import { HELP, type HelpKey } from "../help";

const WIDTH = 288;

/**
 * The ⓘ beside a page or section heading. A click opens a short note on what the place is for,
 * with a link to its guide on keylo.dev. The note comes from `HELP`, so all the in-app help lives
 * in one file. Esc, a click outside, or the ⓘ again closes it.
 */
export default function InfoTip({ topic, label }: { topic: HelpKey; label?: string }) {
  const help = HELP[topic] as { title: string; text: string; doc?: string };
  const [open, setOpen] = useState(false);
  const [pos, setPos] = useState<{ top: number; left: number } | null>(null);
  const button = useRef<HTMLButtonElement>(null);
  const panel = useRef<HTMLDivElement>(null);
  const id = useId();

  // Fixed to the window (and portalled), so a scrolling or clipped sidebar can't cut it off.
  useLayoutEffect(() => {
    if (!open || !button.current) return;
    const r = button.current.getBoundingClientRect();
    const left = Math.max(8, Math.min(r.left - 12, window.innerWidth - WIDTH - 8));
    setPos({ top: r.bottom + 6, left });
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const away = (e: MouseEvent) => {
      const t = e.target as Node;
      if (!panel.current?.contains(t) && !button.current?.contains(t)) setOpen(false);
    };
    const key = (e: KeyboardEvent) => {
      if (e.key === "Escape") { e.stopPropagation(); setOpen(false); button.current?.focus(); }
    };
    const close = () => setOpen(false);
    document.addEventListener("mousedown", away);
    document.addEventListener("keydown", key, true);
    window.addEventListener("resize", close);
    return () => {
      document.removeEventListener("mousedown", away);
      document.removeEventListener("keydown", key, true);
      window.removeEventListener("resize", close);
    };
  }, [open]);

  return (
    <>
      <button ref={button} type="button" className={`info-tip${open ? " open" : ""}`}
        aria-label={label ?? `About ${help.title}`} aria-expanded={open} aria-controls={open ? id : undefined}
        onClick={(e) => { e.stopPropagation(); setOpen((o) => !o); }}>
        <Info size={14} aria-hidden />
      </button>
      {open && pos && createPortal(
        <div ref={panel} id={id} role="dialog" aria-label={help.title} className="info-tip-panel"
          style={{ top: pos.top, left: pos.left, width: WIDTH }}>
          <div className="info-tip-head">
            <strong>{help.title}</strong>
            <button type="button" className="icon-button" aria-label="Close" onClick={() => setOpen(false)}><X size={14} /></button>
          </div>
          <p>{help.text}</p>
          {help.doc && (
            <button type="button" className="info-tip-link" onClick={() => { api.openDocs(help.doc).catch(() => {}); setOpen(false); }}>
              <BookOpen size={14} aria-hidden /> Read the guide
            </button>
          )}
        </div>,
        document.body,
      )}
    </>
  );
}
