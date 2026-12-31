import { useEffect, useRef, useState } from "react";
import { Fingerprint, ShieldAlert, HelpCircle, MessageSquare, Terminal } from "lucide-react";
import { api, message, type Approval } from "../api";

/** keylow --approve: an agent asks to use secrets its key doesn't cover (through MCP), or an agent's
 *  own `keylo run`, `get` or `set` asks (cli). Exits with the answer. */
export default function Approve() {
  const [request, setRequest] = useState<Approval | null>(null);
  // asking → (Allow) verifying: the system prompt is up → the app exits with the answer, or back
  // here with what went wrong (failed), offering Try again or Deny.
  const [phase, setPhase] = useState<"asking" | "verifying" | "failed">("asking");
  const [choice, setChoice] = useState<"once" | "always" | "trust">("once");
  const [error, setError] = useState<string | null>(null);
  const busy = phase === "verifying";
  // The window opens on top and takes focus; a click or key press meant for another window mustn't
  // answer it, so the buttons wake up a moment after it appears.
  const [ready, setReady] = useState(false);
  const deny = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (ready) deny.current?.focus(); // the safe answer has the keyboard
  }, [ready]);

  useEffect(() => {
    api.approval().then((r) => {
      setRequest(r);
      setTimeout(() => setReady(true), 800);
    });
  }, []);

  if (!request) return <div className="splash" />;

  const agent = request.keyName || "An agent";
  const count = request.secrets.length === 1 ? "a secret" : `${request.secrets.length} secrets`;
  const title = request.grantOnly ? `${agent} wants permanent access to ${count}`
    : request.change ? `${agent} wants to make a change with ${count}`
    : request.write === "overwrite" ? `${agent} wants to overwrite ${count}`
    : request.write === "add" ? `${agent} wants to add ${count}`
    : request.operation === "get" ? `${agent} wants to read ${count}`
    : `${agent} wants to use ${count}`;
  // What allowing does, in a sentence.
  const covers = request.write
    ? <>The agent gave the {request.write === "add" ? "value" : "new value"}; Keylo doesn't show it here. {request.write === "overwrite" && <strong>The current value is replaced. </strong>}Allowing saves this one change.</>
    : request.operation === "get"
    ? <><strong>The agent will see the {request.secrets.length === 1 ? "value" : "values"}.</strong> Allowing covers this one request; the next one asks again.</>
    : request.cli
    ? <>The agent won't see the values. Allowing covers this one command; the next one asks again.</>
    : <>The agent won't see the values. Allow once covers this exact command (or, for an API call, this method and address) until your Keylo session ends; anything else asks again.</>;

  const answer = async (c: "deny" | "once" | "always" | "trust") => {
    if (c !== "deny") {
      setChoice(c);
      setPhase("verifying"); // shown before the prompt opens, so the window never looks stuck
    }
    setError(null);
    try {
      await api.answerApproval(c); // an allow exits the app once verified: this window closes
    } catch (e) {
      setError(message(e));
      setPhase("failed");
    }
  };

  return (
    <main className="approve">
      <header className="approve-header">
        <ShieldAlert size={28} />
        <h1>{title}</h1>
      </header>
      {/* Everything about the request scrolls; the buttons below stay in view, however long it is. */}
      <div className="approve-body">
      {request.untrusted && (
        <section className="approve-untrusted" role="note">
          <h2><HelpCircle size={18} aria-hidden /> Why Keylo is asking</h2>
          <p className="approve-text">{request.untrusted}</p>
          <p className="muted small-text">If you didn't expect this request, deny it. <strong>Allow and trust again</strong> also stops these checks for the rest of this agent's session.</p>
        </section>
      )}
      <ul className="approve-secrets">
        {request.secrets.map((s) => <li key={s}><code>{s}</code></li>)}
      </ul>
      {request.cli && request.requester && (
        <p className="muted small-text">Asked through the <code>keylo</code> command. Keylo thinks an agent started it: {request.requester}.</p>
      )}
      {request.command && (
        <section>
          <h2><Terminal size={18} aria-hidden /> {request.change ? "Request" : "Command"}</h2>
          <pre className="approve-text">{request.command}</pre>
        </section>
      )}
      {!request.grantOnly || request.reason?.trim() ? (
        <section>
          <h2><MessageSquare size={18} aria-hidden /> Reason given by the agent</h2>
          {request.reason?.trim()
            ? <p className="approve-text">“{request.reason.trim()}”</p>
            : <p className="approve-text muted">None. The agent didn't say why it needs {request.secrets.length === 1 ? "this secret" : "these secrets"}.</p>}
        </section>
      ) : null}
      <p className="muted small-text">
        {request.change
          ? <>Check the address and the body: this request changes something. Allowing sends this one request; the next change asks again. Names in {"{{braces}}"} are filled in with the secret's value, which the agent never sees. Allowing asks for {request.verifierName}.</>
          : <>{covers} Allowing asks for {request.verifierName}.</>}
      </p>
      {phase === "failed" && <p className="error-text">{error ?? `${request.verifierName} didn't confirm.`} Nothing was allowed.</p>}
      </div>
      {phase === "verifying" ? (
        <div className="approve-waiting" role="status" aria-live="polite">
          <span className="approve-spinner" aria-hidden />
          <div>
            <strong>Confirm with {request.verifierName}…</strong>
            <p className="muted small-text">Its prompt is open in front of this window. Keylo goes ahead as soon as you confirm.</p>
          </div>
        </div>
      ) : phase === "failed" ? (
        <footer className="approve-actions">
          <button ref={deny} className="button" onClick={() => answer("deny")}>Deny</button>
          <span className="toolbar-gap" />
          <button className="button primary" onClick={() => answer(choice)} autoFocus>
            <Fingerprint size={16} /> Try again
          </button>
        </footer>
      ) : (
        <footer className="approve-actions">
          <button ref={deny} className="button" onClick={() => answer("deny")} disabled={busy || !ready}>Deny</button>
          <span className="toolbar-gap" />
          {request.grantOnly ? (
            <button className="button primary" onClick={() => answer("always")} disabled={busy || !ready}>Add to its key</button>
          ) : (
            <>
              {request.canAlwaysAllow && (
                <button className="button" onClick={() => answer("always")} disabled={busy || !ready} title="Adds these secrets to the agent's access key">
                  Always allow
                </button>
              )}
              {request.untrusted && (
                <button className="button" onClick={() => answer("trust")} disabled={busy || !ready} title="Allows this request and stops asking about untrusted input for the rest of this agent's session">
                  Allow and trust again
                </button>
              )}
              <button className="button primary" onClick={() => answer("once")} disabled={busy || !ready}>{request.change ? "Allow this request" : "Allow once"}</button>
            </>
          )}
        </footer>
      )}
    </main>
  );
}
