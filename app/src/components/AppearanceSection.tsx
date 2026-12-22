import { useEffect, useState, type CSSProperties } from "react";
import { Check, Monitor, Moon, Sun, Palette, SunMoon } from "lucide-react";
import { invoke } from "@tauri-apps/api/core";
import type { Run } from "../App";
import { MODES, saveAppearance, THEMES, type Appearance, type ThemeMode } from "../theme";
import Loading from "./Loading";

const MODE_ICON: Record<ThemeMode, typeof Sun> = { System: Monitor, Light: Sun, Dark: Moon };
const MODE_HELP: Record<ThemeMode, string> = {
  System: "Follows your computer as it switches.",
  Light: "Always light.",
  Dark: "Always dark.",
};

/** Settings → Appearance: light or dark, and the colour theme. Each applies and saves as it's picked. */
export default function AppearanceSection({ run }: { run: Run }) {
  const [current, setCurrent] = useState<Appearance | null>(null);

  useEffect(() => {
    invoke<Appearance>("ui_theme").then(setCurrent).catch(() => setCurrent({ theme: "QuietViolet", mode: "System" }));
  }, []);

  const pick = async (change: Partial<Appearance>) => {
    if (!current) return;
    const next = { ...current, ...change };
    setCurrent(next);
    const saved = await run(() => saveAppearance(next));
    if (saved) setCurrent(saved);
  };

  if (!current) return <Loading />;
  const accent = THEMES.find((t) => t.value === current.theme)?.swatch ?? THEMES[0].swatch;
  return (
    <>
      <section className="card">
        <h2><SunMoon size={18} aria-hidden /> Light or dark</h2>
        <p className="muted">Changes right away.</p>
        <div className="choice-tiles appearance-tiles" role="radiogroup" aria-label="Light or dark">
          {MODES.map((m) => {
            const Icon = MODE_ICON[m.value];
            const on = current.mode === m.value;
            return (
              <button key={m.value} type="button" role="radio" aria-checked={on} className={`choice-tile${on ? " selected" : ""}`} onClick={() => pick({ mode: m.value })}>
                <MiniWindow mode={m.value} accent={accent} />
                <span className="choice-tile-top">
                  <strong><Icon size={15} aria-hidden /> {m.label}</strong>
                  {on && <Check size={16} className="choice-tile-check" aria-hidden />}
                </span>
                <small className="muted">{MODE_HELP[m.value]}</small>
              </button>
            );
          })}
        </div>
      </section>

      <section className="card">
        <h2><Palette size={18} aria-hidden /> Theme</h2>
        <p className="muted">The accent color and the tint of the surfaces.</p>
        <div className="theme-row" role="radiogroup" aria-label="Theme">
          {THEMES.map((t) => {
            const on = current.theme === t.value;
            return (
              <button key={t.value} type="button" role="radio" aria-checked={on} title={t.description}
                className={`theme-tile${on ? " selected" : ""}`} onClick={() => pick({ theme: t.value })}>
                <span className="theme-tile-color" style={{ background: `linear-gradient(135deg, ${t.swatch[0]}, ${t.swatch[1]})` }}>
                  {on && <Check size={18} aria-hidden />}
                </span>
                <strong>{t.label}</strong>
              </button>
            );
          })}
        </div>
        <p className="muted small-text theme-description">{THEMES.find((t) => t.value === current.theme)?.description}</p>
      </section>
    </>
  );
}

/** A tiny Keylo window: a sidebar, a few rows and an accent button, in light, dark or both. */
function MiniWindow({ mode, accent }: { mode: ThemeMode; accent: [string, string] }) {
  const style = { "--mini-accent": accent[0], "--mini-accent-2": accent[1] } as CSSProperties;
  if (mode === "System") {
    return (
      <span className="mini-window split" style={style} aria-hidden>
        <span className="mini-half light"><MiniBody /></span>
        <span className="mini-half dark"><MiniBody /></span>
      </span>
    );
  }
  return <span className={`mini-window ${mode === "Dark" ? "dark" : "light"}`} style={style} aria-hidden><MiniBody /></span>;
}

function MiniBody() {
  return (
    <>
      <span className="mini-side"><i /><i /><i /></span>
      <span className="mini-main">
        <span className="mini-row" /><span className="mini-row short" /><span className="mini-row" />
        <span className="mini-button" />
      </span>
    </>
  );
}
