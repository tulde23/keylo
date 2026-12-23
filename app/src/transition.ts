import { flushSync } from "react-dom";

/**
 * Changes screens with a short transition: the old screen fades out and the new one fades in, rising
 * a few pixels (styles.css, "Screen transitions"). Only the named areas move (the screen, a section's
 * pane); the top bar and side lists stay put. It uses the webview's own View Transitions: where they
 * aren't supported, or with reduced motion on, the change is instant.
 */
export function transition(update: () => void): void {
  const doc = document as Document & { startViewTransition?: (cb: () => void) => unknown };
  if (!doc.startViewTransition || window.matchMedia("(prefers-reduced-motion: reduce)").matches) {
    update();
    return;
  }
  // The areas are named only while a transition runs (styles.css: html.screen-transition). A name
  // makes its element a stacking context, and macOS 26's WebKit also makes it the box that fixed
  // overlays inside it are placed in: a side panel opened in Settings was cut to the pane (#319).
  // Counted, so a transition that cuts short an earlier one keeps its names.
  const root = document.documentElement;
  running++;
  root.classList.add("screen-transition");
  const done = () => {
    running = Math.max(0, running - 1);
    if (running === 0) root.classList.remove("screen-transition");
  };
  // The update has to be on screen when the callback returns, so the new view can be captured.
  const vt = doc.startViewTransition(() => flushSync(update)) as { finished?: Promise<unknown> } | undefined;
  if (vt?.finished) vt.finished.then(done, done);
  else done();
}

/** Transitions under way (one can start before the last ends). */
let running = 0;
