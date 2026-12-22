import { useCallback, useEffect, useLayoutEffect, useRef, useState, type ReactNode } from "react";
import { createPortal } from "react-dom";
import { Check, ChevronDown } from "lucide-react";

/** Where a dropdown's list floats: fixed to the page, under its button or above it when there isn't room. */
export type Floating = { left: number; width: number; top?: number; bottom?: number; maxHeight: number };

/**
 * Places an open dropdown's list over everything (dialogs and panels included), so it never pushes
 * their content down or gets clipped by their edges. Scrolling or resizing the page closes it.
 */
export function useFloating(anchor: React.RefObject<HTMLElement | null>, panel: React.RefObject<HTMLElement | null>,
  open: boolean, close: () => void, { minWidth = 180, maxHeight = 340 } = {}): Floating | null {
  const [place, setPlace] = useState<Floating | null>(null);
  useLayoutEffect(() => {
    if (!open) { setPlace(null); return; }
    const box = anchor.current?.getBoundingClientRect();
    if (!box) return;
    const below = window.innerHeight - box.bottom - 8, above = box.top - 8;
    const width = Math.max(box.width, minWidth);
    const left = Math.max(8, Math.min(box.left, window.innerWidth - width - 8));
    setPlace(below >= 240 || below >= above
      ? { left, width, top: box.bottom + 4, maxHeight: Math.min(maxHeight, below) }
      : { left, width, bottom: window.innerHeight - box.top + 4, maxHeight: Math.min(maxHeight, above) });
  }, [open, anchor, minWidth, maxHeight]);
  useEffect(() => {
    if (!open) return;
    const away = (e: Event) => { if (!panel.current?.contains(e.target as Node)) close(); };
    window.addEventListener("scroll", away, true);
    window.addEventListener("resize", away);
    return () => { window.removeEventListener("scroll", away, true); window.removeEventListener("resize", away); };
  }, [open, panel, close]);
  return place;
}

/** The style that puts a list where useFloating says. */
export const floatingStyle = (p: Floating): React.CSSProperties =>
  ({ position: "fixed", left: p.left, width: p.width, top: p.top ?? "auto", bottom: p.bottom ?? "auto", right: "auto", maxHeight: p.maxHeight });

export interface SelectOption {
  value: string;
  label: ReactNode;
  /** A second, quieter line under the label. */
  hint?: ReactNode;
  disabled?: boolean;
  /** Shown when hovering a disabled option: why it can't be picked. */
  title?: string;
}

/**
 * Keylo's own dropdown, in place of the system's: the same look as the folder and vault pickers.
 * The list opens in a layer over the page (so a dialog's or table's edges never clip it), below the
 * button or above it when there isn't room. Arrow keys, Home/End, Enter, Esc and typing a letter work;
 * disabled options are skipped.
 */
export default function Select({ value, onChange, options, ariaLabel, disabled = false, className = "", title, compact = false }: {
  value: string;
  onChange: (value: string) => void;
  options: SelectOption[];
  ariaLabel?: string;
  disabled?: boolean;
  className?: string;
  title?: string;
  /** A small one, for a filter bar or a table row. */
  compact?: boolean;
}) {
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const button = useRef<HTMLButtonElement>(null);
  const list = useRef<HTMLUListElement>(null);
  const chosen = options.find((o) => o.value === value);
  const ok = (i: number) => !!options[i] && !options[i].disabled;

  const close = useCallback(() => setOpen(false), []);
  const place = useFloating(button, list, open, close, { maxHeight: 320 });
  useEffect(() => {
    if (!open) return;
    const down = (e: MouseEvent) => {
      const t = e.target as Node;
      if (!button.current?.contains(t) && !list.current?.contains(t)) setOpen(false);
    };
    window.addEventListener("mousedown", down);
    return () => window.removeEventListener("mousedown", down);
  }, [open]);
  useEffect(() => {
    if (open) list.current?.querySelector<HTMLElement>(`[data-index="${active}"]`)?.scrollIntoView({ block: "nearest" });
  }, [open, active]);

  const show = () => {
    if (disabled) return;
    const i = options.findIndex((o) => o.value === value);
    setActive(i >= 0 ? i : Math.max(0, options.findIndex((o) => !o.disabled)));
    setOpen(true);
  };
  const choose = (i: number) => {
    if (!ok(i)) return;
    setOpen(false);
    button.current?.focus();
    if (options[i].value !== value) onChange(options[i].value);
  };
  const step = (from: number, by: number) => {
    for (let j = from + by; j >= 0 && j < options.length; j += by) if (ok(j)) return j;
    return from;
  };
  const textOf = (o: SelectOption) => (typeof o.label === "string" ? o.label : String(o.value));

  const key = (e: React.KeyboardEvent) => {
    const handled = () => { e.preventDefault(); e.stopPropagation(); };
    if (!open) {
      if (["ArrowDown", "ArrowUp", "Enter", " "].includes(e.key)) { handled(); show(); }
      return;
    }
    switch (e.key) {
      case "ArrowDown": handled(); setActive((a) => step(a, 1)); break;
      case "ArrowUp": handled(); setActive((a) => step(a, -1)); break;
      case "Home": handled(); setActive(step(-1, 1)); break;
      case "End": handled(); setActive(step(options.length, -1)); break;
      case "Enter": case " ": handled(); choose(active); break;
      case "Escape": handled(); setOpen(false); break;
      case "Tab": setOpen(false); break;
      default:
        if (e.key.length === 1 && /\S/.test(e.key)) {
          const k = e.key.toLowerCase();
          const n = options.length;
          for (let d = 1; d <= n; d++) {
            const j = (active + d) % n;
            if (ok(j) && textOf(options[j]).trim().toLowerCase().startsWith(k)) { setActive(j); break; }
          }
        }
    }
  };

  return (
    <div className={`ui-select${compact ? " compact" : ""} ${className}`.trim()} onKeyDown={key}>
      <button ref={button} type="button" className="type-dropdown-button ui-select-button" disabled={disabled}
        aria-haspopup="listbox" aria-expanded={open} aria-label={ariaLabel} title={title}
        onClick={() => (open ? setOpen(false) : show())}>
        <span className="ui-select-label">{chosen?.label ?? ""}</span>
        <ChevronDown size={compact ? 14 : 16} className="muted" />
      </button>
      {open && place && createPortal(
        <ul ref={list} role="listbox" aria-label={ariaLabel} className="type-dropdown-list ui-select-list"
          style={floatingStyle(place)}>
          {options.map((o, n) => (
            <li key={o.value} role="option" aria-selected={o.value === value} aria-disabled={o.disabled || undefined} data-index={n}
              className={`type-dropdown-item ui-select-item${n === active ? " active" : ""}${o.disabled ? " disabled" : ""}`}
              title={o.title} onMouseEnter={() => ok(n) && setActive(n)}
              onMouseDown={(e) => { e.preventDefault(); choose(n); }}>
              <span className="ui-select-text">
                <span>{o.label}</span>
                {o.hint && <small className="muted">{o.hint}</small>}
              </span>
              {o.value === value && <Check size={15} className="type-dropdown-check" />}
            </li>
          ))}
        </ul>,
        document.body,
      )}
    </div>
  );
}
