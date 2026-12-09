import { useCallback, useEffect, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { api, message, type BrowserLinkRequest } from "../api";
import { Modal, useToast } from "./ui";

/**
 * A browser asking to be linked (its Keylo extension sent a code). Shown over everything, locked or
 * not: you compare the code with the one your browser shows, and approve with the identity check.
 */
export default function BrowserLinkPrompt() {
  const toast = useToast();
  const [requests, setRequests] = useState<BrowserLinkRequest[]>([]);
  const [busy, setBusy] = useState(false);
  const [verifier, setVerifier] = useState("your identity check");

  const load = useCallback(() => api.browserLinkRequests().then(setRequests).catch(() => {}), []);
  useEffect(() => {
    load();
    api.appInfo().then((i) => setVerifier(i.verifierName)).catch(() => {});
    const stop = listen("keylo://browser-link", load);
    // A request ends by itself after a few minutes: drop it from the screen too.
    const poll = setInterval(load, 15_000);
    return () => { stop.then((f) => f()); clearInterval(poll); };
  }, [load]);

  const request = requests[0];
  if (!request) return null;

  const answer = async (approve: boolean) => {
    setBusy(true);
    try {
      await api.browserLinkAnswer(request.id, approve);
      if (approve) toast(`Linked ${request.browser}.`);
    } catch (e) {
      toast(message(e), true);
    } finally {
      setBusy(false);
      load();
    }
  };

  return (
    <Modal
      title={`Link ${request.browser}?`}
      onClose={() => !busy && answer(false)}
      footer={
        <>
          <button className="button" disabled={busy} onClick={() => answer(false)}>Don't link</button>
          <button className="button primary" disabled={busy} onClick={() => answer(true)}>{busy ? `Confirm with ${verifier}…` : "Link"}</button>
        </>
      }
    >
      <p>The Keylo extension in {request.browser} wants to fill your logins.</p>
      <p className="link-code mono">{request.code}</p>
      <p className="muted">
        Link only if your browser shows this same code. Once linked, the extension can ask for a login only on the site
        it's saved for, and only when you click Fill. You can unlink it in Settings → Browser.
      </p>
    </Modal>
  );
}
