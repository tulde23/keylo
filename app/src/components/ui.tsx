// Small shared pieces: secret icons, toasts, modals.
import { createContext, useCallback, useContext, useEffect, useId, useRef, useState, type ReactNode } from "react";
import {
  Building2, ChevronDown, Cloud, CreditCard, Database, FileText, Fingerprint, Globe, IdCard, ImagePlus, KeyRound, LayoutGrid, Link2, Lock, Mail, Server,
  Shield, Smartphone, StickyNote, Terminal, User, Wallet, Wifi, X, type LucideIcon,
  Briefcase, HeartPulse, Landmark, Scale, ShoppingCart, TrendingUp, Users,
} from "lucide-react";
import type { CategorySummary, Secret, SecretType } from "../api";
import { createPortal } from "react-dom";
import { importImageFile, importImageUrl, importSiteIcon, isImageIcon, useIconImageInfo } from "../iconImages";

// Secrets store Fluent icon names ("Person24"); these are the lucide equivalents. The mobile app has
// the same map (SECRET_ICONS in mobile/src/ui.tsx): keep the two in step.
const ICONS: Record<string, LucideIcon> = {
  Person: User, Key: KeyRound, Database, Server, Note: StickyNote, Cloud, Globe, Mail, Lock, Shield,
  Payment: CreditCard, Wallet, Document: FileText, Code: Terminal, WindowConsole: Terminal, Link: Link2,
  Apps: LayoutGrid, LockClosed: Lock, Building: Building2, Phone: Smartphone, Wifi1: Wifi, Wifi,
  ContactCard: IdCard, Fingerprint,
  BuildingBank: Landmark, BuildingGovernment: Scale, ArrowTrending: TrendingUp, Heart: HeartPulse, Briefcase, Cart: ShoppingCart, People: Users,
};

/** Icons to choose from, by their stored Fluent names. */
export const ICON_CHOICES = [
  "Key24", "Person24", "Database24", "Server24", "Cloud24", "Globe24", "Mail24", "LockClosed24", "Shield24",
  "Payment24", "Wallet24", "ContactCard24", "Document24", "Code24", "Building24", "Phone24", "Wifi24", "Note24", "Apps24",
  "BuildingBank24", "BuildingGovernment24", "ArrowTrending24", "Heart24", "Briefcase24", "Cart24", "People24",
];

/** Accent colours to choose from (stored as #RRGGBB). */
export const COLOR_CHOICES = ["#6366F1", "#0EA5E9", "#10B981", "#84CC16", "#F59E0B", "#F97316", "#EF4444", "#EC4899", "#8B5CF6", "#64748B"];

export function iconFor(name: string | null | undefined): LucideIcon {
  if (!name) return KeyRound;
  const base = name.replace(/\d+$/, "").replace(/(Regular|Filled)$/, "");
  return ICONS[base] ?? KeyRound;
}

/** A secret's icon and colour: its own, else its category's, else its type's. */
export function SecretIcon({ secret, type, category, size = 36 }: {
  secret: Secret; type?: SecretType; category?: CategorySummary; size?: number;
}) {
  const icon = secret.icon ?? (secret.linked ? "Link24" : category?.icon ?? type?.icon ?? null);
  const color = secret.color ?? category?.color ?? type?.color ?? null;
  return <IconTile icon={icon} color={color} size={size} />;
}

/** An icon name drawn at `size`: a built-in symbol, or an uploaded image ("img…"). */
export function IconView({ icon, size, fallback, style }: {
  icon: string | null | undefined; size: number; fallback?: LucideIcon; style?: React.CSSProperties;
}) {
  const { url: image, dark } = useIconImageInfo(icon);
  if (isImageIcon(icon)) {
    return image
      ? <img src={image} alt="" width={size} height={size} className={`icon-image${dark ? " dark-mark" : ""}`}
          style={dark ? { ["--mark-pad" as string]: `${Math.max(2, Math.round(size * 0.12))}px`, ...style } : style} />
      : <span style={{ width: size, height: size, display: "inline-block", ...style }} />;
  }
  const Icon = icon ? iconFor(icon) : fallback ?? KeyRound;
  return <Icon size={size} strokeWidth={2} style={style} />;
}

/** The rounded tile secrets, categories and types show their icon on. Images fill it. */
export function IconTile({ icon, color, size = 36, fallback }: {
  icon: string | null | undefined; color: string | null | undefined; size?: number; fallback?: LucideIcon;
}) {
  const image = isImageIcon(icon);
  return (
    <span
      className={`secret-icon${image ? " has-image" : ""}`}
      style={{ width: size, height: size, ...(color && !image ? { background: color, color: "#fff" } : {}) }}
    >
      <IconView icon={icon} size={image ? size : size * 0.5} fallback={fallback} />
    </span>
  );
}

// ---------------------------------------------------------------------------- toasts

/** A button on a toast, such as Undo. */
export type ToastAction = { label: string; run: () => void; hint?: string };
type Toast = { id: number; text: string; error?: boolean; action?: ToastAction };
const ToastContext = createContext<(text: string, error?: boolean, action?: ToastAction) => void>(() => {});

export function ToastProvider({ children }: { children: ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const show = useCallback((text: string, error = false, action?: ToastAction) => {
    const id = Date.now() + Math.random();
    // A toast you can act on (Undo) replaces any earlier one: only the latest change can be undone there.
    setToasts((t) => [...(action ? t.filter((x) => !x.action) : t), { id, text, error, action }]);
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), action ? 8000 : error ? 6000 : 3000);
  }, []);
  const dismiss = (id: number) => setToasts((t) => t.filter((x) => x.id !== id));
  return (
    <ToastContext.Provider value={show}>
      {children}
      <div className="toasts" role="status" aria-live="polite">
        {toasts.map((t) => (
          <div key={t.id} className={`toast${t.error ? " toast-error" : ""}${t.action ? " toast-with-action" : ""}`}>
            <span>{t.text}</span>
            {t.action && (
              <button type="button" className="toast-action" onClick={() => { dismiss(t.id); t.action!.run(); }}>
                {t.action.label}{t.action.hint && <kbd>{t.action.hint}</kbd>}
              </button>
            )}
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  );
}

export const useToast = () => useContext(ToastContext);

// ---------------------------------------------------------------------------- modal

const FOCUSABLE = 'a[href], button:not(:disabled), input:not(:disabled), select:not(:disabled), textarea:not(:disabled), [tabindex]:not([tabindex="-1"])';

/** The open dialogs, newest last: only the top one answers Esc and keeps focus. */
const dialogStack: HTMLElement[] = [];

/**
 * Keeps keyboard focus inside a dialog while it's open: focuses it when it opens (unless a field in
 * it took focus already, such as an `autoFocus` button), wraps Tab at its ends, closes on Esc (only
 * the top dialog, so one Esc never closes two layers) and puts focus back where it was on close.
 */
export function useDialogFocus(ref: React.RefObject<HTMLElement | null>, onEscape: () => void) {
  const escape = useRef(onEscape);
  escape.current = onEscape;

  const handle = useCallback((e: KeyboardEvent | React.KeyboardEvent) => {
    const el = ref.current;
    if (!el || dialogStack[dialogStack.length - 1] !== el) return;
    if (e.key === "Escape") {
      // A field or menu inside that handled Esc itself keeps it.
      if (e.defaultPrevented) return;
      e.preventDefault();
      // Nothing under the dialog (a drawer, the details panel, the page) sees this Esc.
      e.stopPropagation();
      escape.current();
    } else if (e.key === "Tab") {
      const all = [...el.querySelectorAll<HTMLElement>(FOCUSABLE)].filter((x) => x.offsetParent !== null);
      if (all.length === 0) { e.preventDefault(); el.focus(); return; }
      const first = all[0], last = all[all.length - 1];
      const at = document.activeElement;
      const inside = el.contains(at);
      if (e.shiftKey && (!inside || at === first || at === el)) { e.preventDefault(); last.focus(); }
      else if (!e.shiftKey && (!inside || at === last)) { e.preventDefault(); first.focus(); }
    }
  }, [ref]);

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const back = document.activeElement as HTMLElement | null;
    dialogStack.push(el);
    if (!el.contains(document.activeElement)) {
      (el.querySelector<HTMLElement>("[data-autofocus]") ?? el.querySelector<HTMLElement>(`.modal-body ${FOCUSABLE}, .drawer-body ${FOCUSABLE}`) ?? el).focus();
    }
    // Focus that slipped out (a click on the page behind): keys still belong to the top dialog.
    const stray = (e: KeyboardEvent) => { if (!el.contains(e.target as Node)) handle(e); };
    window.addEventListener("keydown", stray);
    return () => {
      window.removeEventListener("keydown", stray);
      const i = dialogStack.lastIndexOf(el);
      if (i >= 0) dialogStack.splice(i, 1);
      const now = document.activeElement;
      if (back && back.isConnected && (!now || now === document.body || el.contains(now) || !now.isConnected)) back.focus();
    };
  }, [ref, handle]);

  return handle as (e: React.KeyboardEvent) => void;
}

/** Whether a dialog (Modal or Drawer) is open over the page: Esc is theirs then. */
export const dialogOpen = () => dialogStack.length > 0;

/**
 * A dialog over the page. Its title carries a glyph, as every panel's does; `danger` makes it red, for
 * a question about something that can't be undone easily (delete, stop, remove).
 */
export function Modal({ title, icon: Icon, danger = false, onClose, children, footer, wide }: {
  title: string; icon: LucideIcon; danger?: boolean; onClose: () => void; children: ReactNode; footer?: ReactNode; wide?: boolean;
}) {
  const ref = useRef<HTMLDivElement>(null);
  const onKeyDown = useDialogFocus(ref, onClose);
  // Rendered on the page itself, so the pane it's opened from can't clip or size it.
  return createPortal(
    <div className="modal-backdrop" onMouseDown={(e) => e.target === e.currentTarget && onClose()}>
      <div ref={ref} tabIndex={-1} className={`modal${wide ? " modal-wide" : ""}`} role="dialog" aria-modal="true" aria-label={title} onKeyDown={onKeyDown}>
        <header className="modal-header">
          <h2><Icon size={18} className={`drawer-title-icon${danger ? " danger" : ""}`} aria-hidden />{title}</h2>
          <button className="icon-button" onClick={onClose} aria-label="Close"><X size={18} /></button>
        </header>
        <div className="modal-body">{children}</div>
        {footer && <footer className="modal-footer">{footer}</footer>}
      </div>
    </div>,
    document.body,
  );
}

// ---------------------------------------------------------------------------- slide-in panel

/**
 * A full-height panel that slides in from the right, for adding and editing. Header and footer stay
 * put; only the body scrolls. Esc or a click outside closes it, asking first if there are unsaved
 * changes (`dirty`). Its title carries a glyph, as every panel's and page's does: the icon of what
 * opened it (the Import menu's, the Settings tab's…). With `stayOpen`, a click outside doesn't close
 * it (for a panel you work in a while, such as picking from a vault): Esc and its close button do.
 * With `busy`, it can't be closed at all (no close button, Esc does nothing): while work runs that
 * only its own Stop should end. It's drawn at the top of the page, as Modal is, so the window is
 * always what it covers, whatever area opened it (#319).
 */
export function Drawer({ title, icon: Icon, onClose, children, footer, dirty = false, stayOpen = false, busy = false }: {
  title: string; icon: LucideIcon; onClose: () => void; children: ReactNode; footer: ReactNode; dirty?: boolean; stayOpen?: boolean; busy?: boolean;
}) {
  const [confirming, setConfirming] = useState(false);
  const panel = useRef<HTMLDivElement>(null);
  const requestClose = useCallback(() => (busy ? undefined : dirty ? setConfirming(true) : onClose()), [busy, dirty, onClose]);
  const confirmingRef = useRef(confirming);
  confirmingRef.current = confirming;
  // Focus stays inside while it's open and goes back when it closes; Esc asks first when there are changes.
  const onKeyDown = useDialogFocus(panel, () => (confirmingRef.current ? setConfirming(false) : requestClose()));

  // Focus the first field when it opens.
  useEffect(() => {
    panel.current?.querySelector<HTMLElement>("input, textarea, select")?.focus();
  }, []);

  return createPortal(
    <div className="drawer-backdrop" onMouseDown={(e) => !stayOpen && !busy && e.target === e.currentTarget && requestClose()}>
      <aside ref={panel} tabIndex={-1} className="drawer" role="dialog" aria-modal="true" aria-label={title} onKeyDown={onKeyDown}>
        <header className="drawer-header">
          <h2><Icon size={18} className="drawer-title-icon" aria-hidden />{title}</h2>
          {!busy && <button className="icon-button" onClick={requestClose} aria-label="Close"><X size={18} /></button>}
        </header>
        <div className="drawer-body">{children}</div>
        <footer className="drawer-footer">
          {confirming ? (
            <>
              <span className="drawer-confirm">Discard your changes?</span>
              <button className="button" onClick={() => setConfirming(false)} autoFocus>Keep editing</button>
              <button className="button danger-fill" onClick={onClose}>Discard</button>
            </>
          ) : footer}
        </footer>
      </aside>
    </div>,
    document.body,
  );
}

// ---------------------------------------------------------------------------- icon and colour pickers

/**
 * Icon choices; `allowDefault` adds a "Default" choice (null: inherit). `sites` (hosts) adds "Use
 * the website's icon": Keylo fetches that one site's icon only when it's clicked.
 */
export function IconPicker({ value, onChange, allowDefault, sites = [] }: {
  value: string | null; onChange: (icon: string | null) => void; allowDefault?: boolean; sites?: string[];
}) {
  const toast = useToast();
  const [url, setUrl] = useState("");
  const [busy, setBusy] = useState<"" | "image" | "site">("");
  const [choosing, setChoosing] = useState(false);
  const file = useRef<HTMLInputElement>(null);

  const take = async (work: () => Promise<string>, kind: "image" | "site" = "image") => {
    setBusy(kind);
    try {
      onChange(await work());
      if (kind === "image") setUrl("");
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e), true);
    } finally {
      setBusy("");
    }
  };
  const fromSite = (site: string) => { setChoosing(false); void take(() => importSiteIcon(site), "site"); };

  // Ctrl+V with an image (or an image address) on the clipboard, anywhere in the picker.
  const onPaste = (e: React.ClipboardEvent) => {
    const image = [...e.clipboardData.items].find((i) => i.kind === "file" && i.type.startsWith("image/"))?.getAsFile();
    if (image) {
      e.preventDefault();
      take(() => importImageFile(image));
      return;
    }
    const text = e.clipboardData.getData("text").trim();
    if (/^(https?:\/\/|data:image\/)/i.test(text) && !(e.target instanceof HTMLInputElement)) {
      e.preventDefault();
      take(() => importImageUrl(text));
    }
  };

  return (
    <div className="icon-picker" onPaste={onPaste}>
    <div className="swatches" role="radiogroup" aria-label="Icon">
      {isImageIcon(value) && (
        <button type="button" role="radio" aria-checked className="icon-swatch active image" aria-label="Your image">
          <IconView icon={value} size={28} />
        </button>
      )}
      {allowDefault && (
        <button type="button" role="radio" aria-checked={value === null} className={`icon-swatch default${value === null ? " active" : ""}`}
          onClick={() => onChange(null)} title="Default (from its folder or type)">Auto</button>
      )}
      {ICON_CHOICES.map((choice) => {
        const Icon = iconFor(choice);
        return (
          <button type="button" key={choice} role="radio" aria-checked={value === choice} aria-label={choice.replace(/\d+$/, "")}
            className={`icon-swatch${value === choice ? " active" : ""}`} onClick={() => onChange(choice)}>
            <Icon size={17} />
          </button>
        );
      })}
    </div>
    <div className="image-sources">
      <div className="image-source">
        <button type="button" className="button small" onClick={() => file.current?.click()} disabled={!!busy}>
          <ImagePlus size={15} /> Upload image
        </button>
        <input ref={file} type="file" accept="image/*" hidden
          onChange={(e) => { const f = e.target.files?.[0]; e.target.value = ""; if (f) take(() => importImageFile(f)); }} />
        {sites.length > 0 && (
          <span className="site-icon-pick">
            <button type="button" className="button small" disabled={!!busy} aria-haspopup={sites.length > 1 ? "menu" : undefined}
              aria-expanded={sites.length > 1 ? choosing : undefined}
              title={sites.length === 1 ? `Get ${sites[0]}'s icon` : undefined}
              onClick={() => (sites.length === 1 ? fromSite(sites[0]) : setChoosing(!choosing))}>
              <Globe size={15} /> {busy === "site" ? "Getting the icon…" : "Use the website's icon"}
              {sites.length > 1 && <ChevronDown size={13} />}
            </button>
            {choosing && (
              <div className="site-icon-menu" role="menu" aria-label="Which website"
                onKeyDown={(e) => { if (e.key === "Escape") { e.stopPropagation(); setChoosing(false); } }}>
                {sites.map((site, i) => (
                  <button key={site} type="button" role="menuitem" className="context-item" autoFocus={i === 0}
                    onClick={() => fromSite(site)}>{site}</button>
                ))}
              </div>
            )}
          </span>
        )}
      </div>
      {sites.length > 0 && (
        <p className="muted small-text image-note">
          {sites.length === 1 ? "Keylo contacts this site once to get its icon." : "Keylo contacts the site you pick once to get its icon."}
        </p>
      )}
      <div className="image-source">
        <input className="small-input" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="…or paste an image address"
          aria-label="Image address" disabled={!!busy}
          onKeyDown={(e) => { if (e.key === "Enter" && url.trim()) { e.preventDefault(); take(() => importImageUrl(url)); } }} />
        <button type="button" className="button small" disabled={!!busy || !url.trim()} onClick={() => take(() => importImageUrl(url))}>
          {busy === "image" ? "Adding…" : "Use"}
        </button>
      </div>
    </div>
    </div>
  );
}

export function ColorPicker({ value, onChange }: { value: string | null; onChange: (color: string | null) => void }) {
  return (
    <div className="swatches" role="radiogroup" aria-label="Colour">
      <button type="button" role="radio" aria-checked={value === null} aria-label="Default"
        className={`color-swatch none${value === null ? " active" : ""}`} onClick={() => onChange(null)} />
      {COLOR_CHOICES.map((c) => (
        <button type="button" key={c} role="radio" aria-checked={value === c} aria-label={c}
          className={`color-swatch${value === c ? " active" : ""}`} style={{ background: c }} onClick={() => onChange(c)} />
      ))}
    </div>
  );
}

/** A keyboard shortcut as this platform writes it: "⌘K" on a Mac, "Ctrl+K" on Windows and Linux. */
export const IS_MAC = /mac/i.test(navigator.platform || navigator.userAgent);
export function shortcut(key: string) {
  return IS_MAC ? `⌘${key}` : `Ctrl+${key}`;
}

/**
 * A square setting tile: a label, a large number you can type, − / + steppers, and the unit. Typing is
 * free while focused; leaving the box (or Enter) snaps it into [min, max]. `zeroLabel` shows instead
 * of 0 when 0 has a meaning ("Forever").
 */
export function NumberTile({ label, unit, value, min, max, step = 1, zeroLabel, disabled, note, onChange }: {
  label: string;
  unit: (n: number) => string;
  value: number;
  min: number;
  max: number;
  step?: number;
  zeroLabel?: string;
  disabled?: boolean;
  note?: string;
  onChange: (n: number) => void;
}) {
  const [text, setText] = useState<string | null>(null);
  const clamp = (n: number) => Math.min(max, Math.max(min, Math.round(n)));
  const commit = () => {
    if (text === null) return;
    const n = Number(text.trim());
    onChange(text.trim() === "" || Number.isNaN(n) ? value : clamp(n));
    setText(null);
  };
  const shown = text ?? (value === 0 && zeroLabel ? zeroLabel : String(value));
  const id = useId();
  return (
    <div className={`number-tile${disabled ? " disabled" : ""}`}>
      <label htmlFor={id} className="number-tile-label">{label}</label>
      <div className="number-tile-row">
        <button type="button" className="number-tile-step" aria-label={`Less ${label.toLowerCase()}`} disabled={disabled || value <= min}
          onClick={() => onChange(clamp(value - step))}>−</button>
        <input id={id} className={`number-tile-value${/^[0-9]*$/.test(shown) ? "" : " word"}`} inputMode="numeric" disabled={disabled} value={shown}
          aria-describedby={`${id}-range`}
          onFocus={(e) => { setText(String(value)); requestAnimationFrame(() => e.target.select()); }}
          onChange={(e) => setText(e.target.value.replace(/[^0-9]/g, ""))}
          onBlur={commit}
          onKeyDown={(e) => {
            if (e.key === "Enter") (e.target as HTMLInputElement).blur();
            if (e.key === "Escape") { setText(null); (e.target as HTMLInputElement).blur(); }
            if (e.key === "ArrowUp") { e.preventDefault(); onChange(clamp(value + step)); setText(null); }
            if (e.key === "ArrowDown") { e.preventDefault(); onChange(clamp(value - step)); setText(null); }
          }} />
        <button type="button" className="number-tile-step" aria-label={`More ${label.toLowerCase()}`} disabled={disabled || value >= max}
          onClick={() => onChange(clamp(value + step))}>+</button>
      </div>
      <span className="number-tile-unit">{value === 0 && zeroLabel ? " " : unit(value)}</span>
      <small id={`${id}-range`} className="muted number-tile-range">{note ?? `${min}–${max}`}</small>
    </div>
  );
}

// ---------------------------------------------------------------------------- tabs

export interface TabItem<T extends string> {
  id: T;
  label: ReactNode;
  /** A small glyph before the label. */
  icon?: ReactNode;
  /** Something small after the label: a count, a dot. */
  badge?: ReactNode;
  /** Its accessible name when the label alone isn't enough (a count or a warning in the badge). */
  ariaLabel?: string;
}

/**
 * A row of tabs that switch the panel under them (see TabPanel). A proper tablist: one tab stop
 * (the selected tab), arrow keys, Home and End move between tabs and select them. `quiet` tabs
 * after the first read as secondary (muted, lighter underline).
 */
export function Tabs<T extends string>({ id, label, tabs, value, onChange, className }: {
  /** Prefix for the tab and panel ids; TabPanel takes the same one. */
  id: string;
  label: string;
  tabs: TabItem<T>[];
  value: T;
  onChange: (tab: T) => void;
  className?: string;
}) {
  const refs = useRef<(HTMLButtonElement | null)[]>([]);
  const key = (e: React.KeyboardEvent, i: number) => {
    const n = tabs.length;
    const next = e.key === "ArrowRight" ? (i + 1) % n : e.key === "ArrowLeft" ? (i - 1 + n) % n
      : e.key === "Home" ? 0 : e.key === "End" ? n - 1 : -1;
    if (next < 0) return;
    e.preventDefault();
    onChange(tabs[next].id);
    refs.current[next]?.focus();
  };
  return (
    <div className={`tabs${className ? ` ${className}` : ""}`} role="tablist" aria-label={label}>
      {tabs.map((t, i) => (
        <button key={t.id} ref={(el) => { refs.current[i] = el; }} type="button" role="tab"
          id={`${id}-tab-${t.id}`} aria-controls={`${id}-panel`} aria-selected={value === t.id} aria-label={t.ariaLabel}
          tabIndex={value === t.id ? 0 : -1}
          className={`tab${value === t.id ? " active" : ""}`}
          onClick={() => onChange(t.id)} onKeyDown={(e) => key(e, i)}>
          {t.icon}{t.label}{t.badge}
        </button>
      ))}
    </div>
  );
}

/** The panel a Tabs row controls: give it the same `id` and the selected tab. */
export function TabPanel<T extends string>({ id, value, className, children }: { id: string; value: T; className?: string; children: ReactNode }) {
  return (
    <div role="tabpanel" id={`${id}-panel`} aria-labelledby={`${id}-tab-${value}`} tabIndex={-1} className={className}>
      {children}
    </div>
  );
}
