import { useEffect, useMemo, useState } from "react";
import { AtSign } from "lucide-react";
import { api, type AliasService, type AliasSettings, type Secret } from "../api";
import type { Run } from "../App";
import Select from "./Select";
import { useToast } from "./ui";
import Loading from "./Loading";

/** The choice in the key dropdown that adds a new secret for the key. */
const NEW = "\u0000new";

/**
 * Settings → Browser → Email aliases: connect one alias service (Addy.io, SimpleLogin, Fastmail,
 * Firefox Relay or DuckDuckGo), so the browser extension can offer a new address when you sign up on
 * a site. The service's API key is a Keylo secret; the setting names that secret and never holds the
 * key. A new key secret gets a site rule for the service's address, so Keylo sends it nowhere else.
 */
export default function EmailAliasSection({ run, secrets, onDataChanged }: { run: Run; secrets: Secret[]; onDataChanged: () => void }) {
  const toast = useToast();
  const [services, setServices] = useState<AliasService[] | null>(null);
  const [saved, setSaved] = useState<AliasSettings | null>(null);
  const [service, setService] = useState("");
  const [secret, setSecret] = useState("");
  const [domain, setDomain] = useState("");
  const [newKey, setNewKey] = useState("");
  const [busy, setBusy] = useState(false);
  const [checked, setChecked] = useState<string | null>(null);

  useEffect(() => {
    api.emailAliasServices().then(setServices).catch(() => setServices([]));
    api.emailAliasSettings().then((s) => {
      setSaved(s);
      if (s) {
        setService(s.service);
        setSecret(s.secret);
        setDomain(s.domain ?? "");
      }
    }).catch(() => {});
  }, []);

  const chosen = services?.find((s) => s.id === service) ?? null;
  // Secrets that can hold a key: not links to another vault, not files.
  const keyOptions = useMemo(() => {
    const usable = secrets.filter((s) => !s.linked && !s.binary).map((s) => s.name).sort((a, b) => a.localeCompare(b));
    if (secret && secret !== NEW && !usable.includes(secret)) usable.unshift(secret);
    return [
      { value: NEW, label: "New secret for the key…" },
      ...usable.map((n) => ({ value: n, label: n })),
    ];
  }, [secrets, secret]);

  const pickService = (id: string) => {
    setService(id);
    setChecked(null);
    if (!secret) setSecret(NEW);
  };

  const dirty = !!chosen && (!saved || saved.service !== service || saved.secret !== secret || (saved.domain ?? "") !== domain.trim() || secret === NEW);
  const ready = !!chosen && !!secret && (secret !== NEW || newKey.trim() !== "") && (!chosen.needsDomain || domain.trim() !== "");

  const save = async () => {
    if (!chosen || !ready) return;
    setBusy(true);
    let name = secret;
    if (secret === NEW) {
      // The key goes into a new API key secret, allowed to go only to the service.
      const made = await run(() => api.save({
        originalName: null,
        name: `${chosen.name} API key`,
        typeId: "api_key",
        fields: { secret: newKey.trim(), endpoint: `https://${chosen.host}` },
        category: "Email aliases",
        notes: `Keylo makes email aliases with this key (Settings → Browser).`,
        icon: null,
        color: null,
        egress: [chosen.host],
      }));
      if (!made) { setBusy(false); return; }
      name = made.name;
      setNewKey("");
      setSecret(name);
      onDataChanged();
    }
    const next = await run(() => api.emailAliasSave({ service: chosen.id, secret: name, domain: chosen.needsDomain ? domain.trim() : null }));
    setBusy(false);
    if (next !== undefined) {
      setSaved(next);
      setChecked(null);
      toast(`Connected ${chosen.name}. The browser extension can now offer a new email alias when you sign up.`);
    }
  };

  const disconnect = async () => {
    const next = await run(() => api.emailAliasSave(null));
    if (next === undefined) return;
    setSaved(null);
    setService("");
    setSecret("");
    setDomain("");
    setChecked(null);
    toast("Email aliases are off. The key stays in Keylo.");
  };

  const check = async () => {
    setBusy(true);
    const said = await run(() => api.emailAliasCheck());
    setBusy(false);
    if (said) setChecked(said);
  };

  return (
    <section className="card">
      <h2><AtSign size={18} aria-hidden /> Email aliases</h2>
      <p className="muted">
        Give each site its own email address. Connect an alias service, and when the Keylo extension suggests a new
        password on a sign-up form, it can also fill in a new alias for the email field. Mail sent to the alias
        reaches your inbox. The service's API key stays in Keylo: the extension never sees it.
      </p>
      {services === null ? <Loading inline /> : (
        <>
          <label className="form-row">
            <span>Service</span>
            <Select value={service} onChange={pickService} ariaLabel="Alias service"
              options={[{ value: "", label: "None", disabled: !!saved }, ...services.map((s) => ({ value: s.id, label: s.name }))]} />
          </label>
          {chosen && (
            <>
              <label className="form-row">
                <span>API key</span>
                <Select value={secret} onChange={(v) => { setSecret(v); setChecked(null); }} ariaLabel="Secret that holds the API key" options={keyOptions} />
              </label>
              {secret === NEW && (
                <label className="form-row">
                  <span>Paste the key</span>
                  <input type="password" className="mono" value={newKey} onChange={(e) => setNewKey(e.target.value)}
                    autoComplete="off" spellCheck={false} aria-label={`${chosen.name} API key`} />
                </label>
              )}
              <p className="muted small-text">
                {chosen.keyHelp} <span className="mono">{chosen.keyUrl.replace(/^https:\/\//, "")}</span>
                {secret === NEW && <> Keylo saves it as "{chosen.name} API key" in the Email aliases folder, and only sends it to {chosen.host}.</>}
              </p>
              {chosen.needsDomain && (
                <label className="form-row">
                  <span>Alias domain</span>
                  <input className="mono" value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="anonaddy.me"
                    autoComplete="off" spellCheck={false} aria-label="Alias domain" />
                </label>
              )}
              {chosen.needsDomain && (
                <p className="muted small-text">The domain your new aliases end in: a shared one like anonaddy.me, your username's domain, or your own.</p>
              )}
              {checked && <p className="muted" role="status">{checked}</p>}
              <div className="form-actions start">
                <button className="button primary" disabled={busy || !ready || !dirty} onClick={save}>{saved ? "Save" : "Connect"}</button>
                {saved && !dirty && chosen.canCheck && <button className="button" disabled={busy} onClick={check}>Test the key</button>}
                {saved && <button className="button" disabled={busy} onClick={disconnect}>Turn off</button>}
              </div>
            </>
          )}
        </>
      )}
    </section>
  );
}
