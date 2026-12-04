import { useEffect, useRef } from "react";
import { listen } from "@tauri-apps/api/event";
import { Terminal } from "@xterm/xterm";
import { FitAddon } from "@xterm/addon-fit";
import "@xterm/xterm/css/xterm.css";
import { api } from "../api";

const decode = (b64: string) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));

/** Reads a CSS custom property off the page, so the terminal follows Keylo's theme. */
function cssVar(name: string, fallback: string) {
  const v = getComputedStyle(document.documentElement).getPropertyValue(name).trim();
  return v || fallback;
}

/**
 * The live terminal of one sandbox: draws what `keylo shell` prints (redrawing what it printed before
 * this view opened) and sends your keystrokes and the terminal's size back to it.
 */
export default function SandboxTerminal({ id, running }: { id: number; running: boolean }) {
  const host = useRef<HTMLDivElement>(null);
  const term = useRef<Terminal | null>(null);

  useEffect(() => {
    const el = host.current;
    if (!el) return;
    const dark = matchMedia("(prefers-color-scheme: dark)").matches || document.documentElement.dataset.mode === "dark";
    const t = new Terminal({
      fontFamily: '"Cascadia Mono", "SF Mono", Menlo, Consolas, ui-monospace, monospace',
      fontSize: 13,
      lineHeight: 1.25,
      cursorBlink: true,
      scrollback: 5000,
      allowProposedApi: false,
      theme: {
        background: dark ? "#0c0c0e" : "#16161a",
        foreground: "#e6e6ea",
        cursor: cssVar("--accent", "#a78bfa"),
        selectionBackground: "#3a3a48",
      },
    });
    const fit = new FitAddon();
    t.loadAddon(fit);
    t.open(el);
    term.current = t;
    let disposed = false;

    const resize = () => {
      if (disposed || !el.offsetParent) return;
      try {
        fit.fit();
        api.sandboxResize(id, t.cols, t.rows).catch(() => {});
      } catch { /* not laid out yet */ }
    };

    // Redraw what was printed while this view was closed, then follow live output.
    let ready = false;
    const queued: Uint8Array[] = [];
    const stopOutput = listen<{ id: number; data: string }>("keylo://sandbox-output", (e) => {
      if (e.payload.id !== id) return;
      const bytes = decode(e.payload.data);
      if (ready) t.write(bytes); else queued.push(bytes);
    });
    api.sandboxOutput(id).then((b64) => {
      if (disposed) return;
      t.write(decode(b64));
      ready = true;
      // Live chunks that arrived during the fetch are also in the snapshot; drop them.
      queued.length = 0;
      resize();
    }).catch(() => { ready = true; });

    const input = t.onData((data) => { api.sandboxWrite(id, data).catch(() => {}); });
    const observer = new ResizeObserver(() => resize());
    observer.observe(el);
    requestAnimationFrame(resize);
    t.focus();

    return () => {
      disposed = true;
      observer.disconnect();
      input.dispose();
      stopOutput.then((f) => f());
      t.dispose();
      term.current = null;
    };
  }, [id]);

  useEffect(() => {
    if (!running) term.current?.blur();
  }, [running]);

  return <div className="sandbox-terminal" ref={host} onClick={() => term.current?.focus()} />;
}
