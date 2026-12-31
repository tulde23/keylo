import { useCallback, useEffect, useRef, useState } from "react";
import { ShieldAlert } from "lucide-react";
import { listen } from "@tauri-apps/api/event";
import { api, message, type BrowserConsentRequest } from "../api";
import { Modal, useToast } from "./ui";

/**
 * Your browser asks to fill (or copy, or save a new password) on a page Keylo flagged: a lookalike
 * of one of your sites, an address that hides its real site, or plain http on your own network.
 * Shown over everything. "Don't fill" is the default; going ahead takes the identity check every
 * time and allows only that one action, for a minute.
 */
export default function BrowserConsentPrompt() {
  const toast = useToast();
  const [requests, setRequests] = useState<BrowserConsentRequest[]>([]);
  const [busy, setBusy] = useState(false);
  const [verifier, setVerifier] = useState("your identity check");
  const refuse = useRef<HTMLButtonElement>(null);

  const load = useCallback(() => api.browserConsentRequests().then(setRequests).catch(() => {}), []);
  useEffect(() => {
    load();
    api.appInfo().then((i) => setVerifier(i.verifierName)).catch(() => {});
    const stop = listen("keylo://browser-consent", load);
    const poll = setInterval(load, 15_000);
    return () => { stop.then((f) => f()); clearInterval(poll); };
  }, [load]);

  const request = requests[0];
  useEffect(() => { if (request) refuse.current?.focus(); }, [request?.id]);
  if (!request) return null;

  const answer = async (approve: boolean) => {
    setBusy(true);
    try {
      await api.browserConsentAnswer(request.id, approve);
    } catch (e) {
      toast(message(e), true);
    } finally {
      setBusy(false);
      load();
    }
  };

  const verb = request.action === "copy" ? "Copy" : "Fill";
  const what =
    request.action === "new-password" ? "a new password Keylo suggested"
    : request.action === "new-alias" ? "a new email alias"
    : request.action === "copy" ? `'${request.name}' (to copy it)`
    : `'${request.name}'`;

  return (
    <Modal icon={ShieldAlert} danger
      title="This site may not be who it says it is"
      onClose={() => !busy && answer(false)}
      footer={
        <>
          <button ref={refuse} className="button" disabled={busy} onClick={() => answer(false)}>Don't {verb.toLowerCase()}</button>
          <button className="button danger" disabled={busy} onClick={() => answer(true)}>
            {busy ? `Confirm with ${verifier}…` : `${verb} on ${request.pageSite}`}
          </button>
        </>
      }
    >
      <p>{request.browser} wants to use {what} on this page. You're really on:</p>
      <p className="consent-site">{request.pageSite}</p>
      {request.looksLike && <p className="consent-like muted">It looks like {request.looksLike}.</p>}
      <p className="consent-warning">{request.message}</p>
      <p className="muted">
        Go ahead only if you trust this page and know why it looks this way. Keylo asks for {verifier} every time,
        and this allows only this one {request.action === "copy" ? "copy" : "fill"}.
      </p>
    </Modal>
  );
}
