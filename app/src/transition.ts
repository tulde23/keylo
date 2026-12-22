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
  // The update has to be on screen when the callback returns, so the new view can be captured.
  doc.startViewTransition(() => flushSync(update));
}
