import { Mark } from "./VaultLoading";

/**
 * What a screen or a part of one shows while its data loads, so a slow load never looks empty or
 * stuck: the splash's mark (the key clicking in, the light sweeping the lock) with a glow behind it
 * that keeps pulsing, and a few words. `inline` is the small one, for a list or a line of text.
 */
export default function Loading({ label = "Loading…", inline = false }: { label?: string; inline?: boolean }) {
  return (
    <div className={inline ? "loading loading-inline" : "loading"} role="status" aria-live="polite">
      <span className="loading-mark" aria-hidden="true">
        <span className="loading-glow" />
        <Mark className="vi-mark loading-svg" />
      </span>
      <span className="muted">{label}</span>
    </div>
  );
}
