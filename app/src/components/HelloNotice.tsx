// What an open Windows Hello prompt is for. Some of Hello's dialogs (unlocking the vault, approving a
// change to Keylo's rules) come from the hardware key and show only "Making sure it's you": Keylo
// says what it's asking for here while one is open (keylo://hello-prompt, from keylo-platform's
// on_hello_prompt). The other Hello prompts carry Keylo's text themselves and don't send this.
import { useEffect, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { Fingerprint } from "lucide-react";

/** "Keylo: change the master passphrase" → "Change the master passphrase". */
function describe(message: string): string {
  const what = message.replace(/^Keylo:\s*/, "");
  return what.charAt(0).toUpperCase() + what.slice(1);
}

export default function HelloNotice() {
  const [what, setWhat] = useState<string | null>(null);
  useEffect(() => {
    const stop = listen<string | null>("keylo://hello-prompt", (e) => setWhat(e.payload));
    return () => {
      stop.then((f) => f());
    };
  }, []);
  if (!what) return null;
  return (
    <div className="modal-backdrop hello-notice" role="status" aria-live="polite">
      <div className="modal hello-notice-card">
        <span className="secret-icon" style={{ width: 44, height: 44 }}>
          <Fingerprint size={22} strokeWidth={2} />
        </span>
        <div>
          <strong>{describe(what)}</strong>
          <p className="muted">Confirm it's you in the Windows Security window.</p>
        </div>
      </div>
    </div>
  );
}
