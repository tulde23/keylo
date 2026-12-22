// What an open Windows Hello prompt is for. Some of Hello's dialogs (unlocking the vault, approving a
// change to Keylo's rules) come from the hardware key and show only "Making sure it's you": Keylo
// says what it's asking for here while one is open (keylo://hello-prompt, from keylo-platform's
// on_hello_prompt). The other Hello prompts carry Keylo's text themselves and don't send this.
import { useEffect, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { Check, Fingerprint, X } from "lucide-react";

/** "Keylo: change the master passphrase" → "Change the master passphrase". */
function describe(message: string): string {
  const what = message.replace(/^Keylo:\s*/, "");
  return what.charAt(0).toUpperCase() + what.slice(1);
}

/** How long the outcome stays up once Hello's dialog has closed (a face match takes about a second). */
const LINGER_MS = 5000;

type Notice = { what: string; state: "open" | "confirmed" | "declined"; inPrompt: boolean };

/**
 * What a Windows Hello prompt was for, and how it went, for a few seconds after it closes: a face
 * match closes Hello's dialog in about a second, before you can read what you approved. While it's
 * open, Hello's own dialog shows the text where it can (inPrompt); where it can't, this card says it,
 * at the top of the window so the Windows Security dialog in the middle doesn't cover it. A click
 * dismisses it.
 */
export default function HelloNotice() {
  const [notice, setNotice] = useState<Notice | null>(null);
  const timer = useRef<number | undefined>(undefined);
  useEffect(() => {
    const stop = listen<{ what?: string; inPrompt?: boolean; confirmed?: boolean }>("keylo://hello-prompt", (e) => {
      window.clearTimeout(timer.current);
      const p = e.payload;
      if (p.what) {
        setNotice({ what: p.what, state: "open", inPrompt: !!p.inPrompt });
      } else {
        setNotice((n) => (n ? { ...n, state: p.confirmed ? "confirmed" : "declined" } : n));
        timer.current = window.setTimeout(() => setNotice(null), LINGER_MS);
      }
    });
    return () => {
      window.clearTimeout(timer.current);
      stop.then((f) => f());
    };
  }, []);
  if (!notice) return null;
  const open = notice.state === "open";
  // Hello's own dialog says what it's for: nothing to add while it's open, only how it went after.
  if (open && notice.inPrompt) return null;
  const dismiss = () => { if (!open) { window.clearTimeout(timer.current); setNotice(null); } };
  return (
    <div className={`hello-notice${open ? " open" : ""}${notice.inPrompt ? " after" : ""}`} role="status" aria-live="polite">
      <div className={`hello-notice-card ${notice.state}`} onClick={dismiss} title={open ? undefined : "Dismiss"}>
        <span className="hello-notice-icon" aria-hidden>
          {notice.state === "confirmed" ? <Check size={20} strokeWidth={2.5} /> : notice.state === "declined" ? <X size={20} strokeWidth={2.5} /> : <Fingerprint size={20} strokeWidth={2} />}
        </span>
        <div>
          <strong>{describe(notice.what)}</strong>
          <p className="muted">
            {open ? "Confirm it's you in the Windows Security window."
              : notice.state === "confirmed" ? "Allowed: you confirmed it with Windows Hello."
              : "Not allowed: Windows Hello was cancelled or didn't match."}
          </p>
        </div>
      </div>
    </div>
  );
}
